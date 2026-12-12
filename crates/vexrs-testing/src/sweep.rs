//! Varredura que coleta (fase 1 do ADR 032).
//!
//! [`TestApp::sweep`] percorre todos os métodos do modelo, dispara sondas reais pelo
//! pipeline e compara cada resposta com a expectativa calculada por
//! [`vexrs_policy::explain`]. Diferente de [`TestApp::sweep_policy`], não interrompe no
//! primeiro erro: devolve um [`SweepReport`] com todas as divergências.
//!
//! Existe apenas no harness de testes (ADR 023): nada aqui é exposto pelo servidor.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt;

use http::{Request, Response};
use tower_service::Service;
use vexrs_core::Role;
use vexrs_errors::Code;
use vexrs_policy::{
    explain, format_explain, ApiKeyAccess, Auth, ExplainRequest, ExplainResult, MinRole, Scope,
    SimulatedActor, StepStatus,
};
use vexrs_server::{Decision, ReasonCode, SecurityEvent, Stage, StageOutcome, StageRecord};

use crate::{to_core_role, MethodEntry, TestApp, TestIdentity};

/// Todos os `ReasonCode`, para o relatório de cobertura.
const ALL_REASON_CODES: [ReasonCode; 15] = [
    ReasonCode::Unauthenticated,
    ReasonCode::CredentialConflict,
    ReasonCode::NotAMember,
    ReasonCode::InsufficientRole,
    ReasonCode::ApiKeyDenied,
    ReasonCode::SurfaceMismatch,
    ReasonCode::RateLimited,
    ReasonCode::ClientIpUnavailable,
    ReasonCode::IdempotencyConflict,
    ReasonCode::IdempotencyResponseTooLarge,
    ReasonCode::StoreUnavailable,
    ReasonCode::PolicyMissing,
    ReasonCode::EngineDenied,
    ReasonCode::EngineError,
    ReasonCode::EngineNotConsulted,
];

/// Como divergências de `reason_code` entram no resultado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReasonCheck {
    /// Motivo diferente do previsto pelo `explain` reprova a varredura.
    #[default]
    Strict,
    /// Motivo diferente vira aviso; não reprova.
    Lenient,
    /// Motivo não é conferido (comportamento de `sweep_policy`).
    Off,
}

/// Opções de [`TestApp::sweep`].
#[derive(Debug, Clone)]
pub struct SweepOptions {
    /// Organização usada nas sondas autenticadas.
    pub organization: String,
    /// Tenant usado nas sondas autenticadas.
    pub tenant: String,
    /// API key usada nas sondas com API key e de conflito de credencial.
    pub api_key: String,
    /// Política para divergências de `reason_code`.
    pub reasons: ReasonCheck,
    /// Inclui sondas que devem ser permitidas (papel exato, API key permitida).
    pub positive_path: bool,
    /// Inclui a sonda com duas credenciais na mesma requisição.
    pub credential_conflict: bool,
    /// Orçamento opcional para análise contrafactual e `ddmin` em células com `Finding`.
    /// Desligado por padrão (`None`).
    pub counterfactuals: Option<CounterfactualBudget>,
    /// `ReasonCode`s cuja cobertura é obrigatória: a varredura falha se algum não for exercitado.
    pub require_reason_coverage: Vec<ReasonCode>,
}

impl Default for SweepOptions {
    fn default() -> Self {
        Self {
            organization: "org_sweep".to_string(),
            tenant: "ten_sweep".to_string(),
            api_key: "key_sweep".to_string(),
            reasons: ReasonCheck::Strict,
            positive_path: true,
            credential_conflict: true,
            counterfactuals: None,
            require_reason_coverage: Vec::new(),
        }
    }
}

/// Dimensão de segurança/controle variada nos contrafactuais (ADR 032, fase 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dimension {
    Credential,
    Role,
    Membership,
    Context,
    Idempotency,
}

impl Dimension {
    pub fn is_security(self) -> bool {
        matches!(
            self,
            Dimension::Credential | Dimension::Role | Dimension::Membership | Dimension::Context
        )
    }
}

impl fmt::Display for Dimension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Dimension::Credential => f.write_str("credencial"),
            Dimension::Role => f.write_str("papel"),
            Dimension::Membership => f.write_str("pertencimento"),
            Dimension::Context => f.write_str("contexto"),
            Dimension::Idempotency => f.write_str("idempotência"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialValue {
    Anonymous,
    Bearer,
    ApiKey,
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipValue {
    Member,
    Outsider,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContextValue {
    OwnTenant,
    OtherTenant,
    OtherOrganization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdempotencyValue {
    None,
    FreshKey,
    RepeatedKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DimensionValue {
    Credential(CredentialValue),
    Role(Role),
    Membership(MembershipValue),
    Context(ContextValue),
    Idempotency(IdempotencyValue),
}

impl fmt::Display for DimensionValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DimensionValue::Credential(v) => write!(f, "{:?}", v),
            DimensionValue::Role(r) => write!(f, "{:?}", r),
            DimensionValue::Membership(m) => write!(f, "{:?}", m),
            DimensionValue::Context(c) => write!(f, "{:?}", c),
            DimensionValue::Idempotency(i) => write!(f, "{:?}", i),
        }
    }
}

/// Resultado de variar uma dimensão isolada a partir da sonda original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterfactual {
    pub dimension: Dimension,
    pub value: DimensionValue,
    pub got: Code,
    pub flipped: bool,
}

/// Orçamento de chamadas para contrafactuais e `ddmin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterfactualBudget {
    pub max_calls_per_cell: usize,
    pub max_total_calls: usize,
}

impl Default for CounterfactualBudget {
    fn default() -> Self {
        Self {
            max_calls_per_cell: 16,
            max_total_calls: 2000,
        }
    }
}

/// Estado da análise contrafactual de uma célula.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CounterfactualStatus {
    #[default]
    NotRun,
    Complete,
    Inconclusive,
}

/// Uma sonda: a identidade usada em uma chamada da varredura.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Sem credencial.
    Anonymous,
    /// Bearer e API key na mesma requisição.
    CredentialConflict,
    /// Bearer com o papel indicado, membro do escopo.
    Role(Role),
    /// Bearer fora da organização/tenant.
    Outsider,
    /// API key membro do tenant.
    ApiKey,
}

impl fmt::Display for Probe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Probe::Anonymous => f.write_str("anônimo"),
            Probe::CredentialConflict => f.write_str("conflito de credencial"),
            Probe::Role(role) => write!(f, "papel {:?}", role),
            Probe::Outsider => f.write_str("outsider"),
            Probe::ApiKey => f.write_str("API key"),
        }
    }
}

/// Divergência entre o previsto pelo `explain` e o observado no pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// O código gRPC público difere do mapeado a partir do motivo previsto.
    CodeMismatch { expected: Code, got: Code },
    /// O `explain` nega, mas o gate não emitiu evento de negação.
    MissingDenyEvent,
    /// O `explain` permite, mas o gate negou fora do motor.
    UnexpectedDeny {
        reason: Option<&'static str>,
        layer: &'static str,
    },
    /// Ambos negam, mas por motivos diferentes.
    ReasonMismatch {
        expected: &'static str,
        got: Option<&'static str>,
    },
    /// `x-vexrs-source-details-bin` chegou na resposta.
    SourceDetailsLeak,
    /// Negação estática consultou o motor de autorização.
    EngineConsultedOnStaticDeny,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Finding::CodeMismatch { expected, got } => {
                write!(f, "código esperado {:?}, obtido {:?}", expected, got)
            }
            Finding::MissingDenyEvent => f.write_str(
                "explain nega, mas o gate não emitiu evento de negação (gate não montado ou camada de erro?)",
            ),
            Finding::UnexpectedDeny { reason, layer } => write!(
                f,
                "explain permite, mas o gate negou na camada `{}` com {}",
                layer,
                reason.unwrap_or("motivo ausente")
            ),
            Finding::ReasonMismatch { expected, got } => write!(
                f,
                "motivo esperado {}, gate registrou {}",
                expected,
                got.unwrap_or("motivo ausente")
            ),
            Finding::SourceDetailsLeak => {
                f.write_str("header de detalhes internos chegou ao cliente")
            }
            Finding::EngineConsultedOnStaticDeny => {
                f.write_str("negação estática consultou o motor de autorização")
            }
        }
    }
}

/// Observação que não reprova, mas ajuda a localizar a causa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// Política estática permite; o motor negou (o `explain` não modela o motor).
    EngineDenied {
        layer: &'static str,
        policies: Vec<String>,
    },
    /// Gate permitiu; a resposta veio do domínio com código diferente de `Ok`.
    DomainResponse {
        code: Code,
        origin: Option<&'static str>,
    },
    /// Nenhuma dimensão de segurança alterou o resultado da chamada (D-008).
    SecurityNotApplied,
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::EngineDenied { layer, policies } => {
                write!(
                    f,
                    "motor negou em `{}` (políticas: {})",
                    layer,
                    policies.join(", ")
                )
            }
            Note::DomainResponse { code, origin } => match origin {
                Some(orig) => write!(
                    f,
                    "gate permitiu; domínio respondeu {:?} (origem: `{}`)",
                    code, orig
                ),
                None => write!(f, "gate permitiu; domínio respondeu {:?}", code),
            },
            Note::SecurityNotApplied => f.write_str(
                "nenhuma dimensão de segurança altera o resultado; verificar registro no builder",
            ),
        }
    }
}

/// Camada provável onde a divergência ou negação ocorreu (ADR 032, fase 2).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Culprit {
    None,
    GateNotMounted,
    IdentityResolution,
    StaticPolicy,
    RateLimit,
    Idempotency,
    EngineGate { policies: Vec<String> },
    EngineResource { policies: Vec<String> },
    ErrorLayer,
    Domain { origin: Option<&'static str> },
}

impl Culprit {
    fn kind_name(&self) -> Option<&'static str> {
        match self {
            Culprit::None => None,
            Culprit::GateNotMounted => Some("GateNotMounted"),
            Culprit::IdentityResolution => Some("IdentityResolution"),
            Culprit::StaticPolicy => Some("StaticPolicy"),
            Culprit::RateLimit => Some("RateLimit"),
            Culprit::Idempotency => Some("Idempotency"),
            Culprit::EngineGate { .. } => Some("EngineGate"),
            Culprit::EngineResource { .. } => Some("EngineResource"),
            Culprit::ErrorLayer => Some("ErrorLayer"),
            Culprit::Domain { .. } => Some("Domain"),
        }
    }
}

impl fmt::Display for Culprit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Culprit::None => f.write_str("None"),
            Culprit::GateNotMounted => f.write_str("GateNotMounted"),
            Culprit::IdentityResolution => f.write_str("IdentityResolution"),
            Culprit::StaticPolicy => f.write_str("StaticPolicy"),
            Culprit::RateLimit => f.write_str("RateLimit"),
            Culprit::Idempotency => f.write_str("Idempotency"),
            Culprit::EngineGate { policies } => {
                if policies.is_empty() {
                    f.write_str("EngineGate")
                } else {
                    write!(f, "EngineGate ({})", policies.join(", "))
                }
            }
            Culprit::EngineResource { policies } => {
                if policies.is_empty() {
                    f.write_str("EngineResource")
                } else {
                    write!(f, "EngineResource ({})", policies.join(", "))
                }
            }
            Culprit::ErrorLayer => f.write_str("ErrorLayer"),
            Culprit::Domain { origin } => match origin {
                Some(orig) => write!(f, "Domain ({})", orig),
                None => f.write_str("Domain"),
            },
        }
    }
}

/// Resultado de uma sonda em um método.
#[derive(Debug, Clone)]
pub struct SweepCell {
    pub method: String,
    pub probe: Probe,
    pub expected: ExplainResult,
    pub got: Code,
    pub events: Vec<SecurityEvent>,
    pub findings: Vec<Finding>,
    pub notes: Vec<Note>,
    pub culprit: Culprit,
    pub stages: Vec<StageRecord>,
    pub counterfactuals: Vec<Counterfactual>,
    pub minimal_cause: Vec<(Dimension, DimensionValue)>,
    pub counterfactual_status: CounterfactualStatus,
}

/// Relatório completo da varredura.
#[derive(Debug, Clone)]
pub struct SweepReport {
    pub cells: Vec<SweepCell>,
    pub reasons: ReasonCheck,
    /// Métodos sem sondas autenticadas nesta fase, com o motivo.
    pub skipped: Vec<(String, &'static str)>,
    /// `ReasonCode`s exigidos por `SweepOptions::require_reason_coverage` que não foram exercitados.
    pub missing_required_reasons: Vec<ReasonCode>,
}

impl SweepReport {
    fn is_failure(&self, finding: &Finding) -> bool {
        match finding {
            Finding::ReasonMismatch { .. } => self.reasons == ReasonCheck::Strict,
            _ => true,
        }
    }

    fn is_warning(&self, finding: &Finding) -> bool {
        matches!(finding, Finding::ReasonMismatch { .. }) && self.reasons == ReasonCheck::Lenient
    }

    /// Divergências que reprovam a varredura.
    pub fn failures(&self) -> Vec<(&SweepCell, &Finding)> {
        self.cells
            .iter()
            .flat_map(|c| c.findings.iter().map(move |f| (c, f)))
            .filter(|(_, f)| self.is_failure(f))
            .collect()
    }

    /// Divergências registradas como aviso.
    pub fn warnings(&self) -> Vec<(&SweepCell, &Finding)> {
        self.cells
            .iter()
            .flat_map(|c| c.findings.iter().map(move |f| (c, f)))
            .filter(|(_, f)| self.is_warning(f))
            .collect()
    }

    pub fn is_clean(&self) -> bool {
        self.failures().is_empty() && self.missing_required_reasons.is_empty()
    }

    /// Reprova com a tabela completa se houver qualquer falha.
    pub fn assert_clean(&self) {
        assert!(self.is_clean(), "{}", self);
    }

    /// `ReasonCode` emitidos pelo gate durante a varredura.
    pub fn reason_codes_hit(&self) -> BTreeSet<&'static str> {
        self.cells
            .iter()
            .flat_map(|c| c.events.iter())
            .filter_map(|e| e.reason_code.map(ReasonCode::as_str))
            .collect()
    }

    /// `ReasonCode` nunca exercitados pela varredura.
    pub fn reason_codes_missing(&self) -> Vec<&'static str> {
        let hit = self.reason_codes_hit();
        ALL_REASON_CODES
            .iter()
            .map(|r| r.as_str())
            .filter(|r| !hit.contains(r))
            .collect()
    }

    /// Contagem de células por camada culpada (exclui `Culprit::None`).
    pub fn by_culprit(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for cell in &self.cells {
            if let Some(name) = cell.culprit.kind_name() {
                *counts.entry(name.to_string()).or_insert(0) += 1;
            }
        }
        counts
    }
}

impl fmt::Display for SweepReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let failures = self.failures();
        let warnings = self.warnings();
        writeln!(
            f,
            "Varredura Vexrs: {} sondas, {} falhas, {} avisos",
            self.cells.len(),
            failures.len(),
            warnings.len()
        )?;

        for cell in &self.cells {
            let failing: Vec<&Finding> = cell
                .findings
                .iter()
                .filter(|x| self.is_failure(x))
                .collect();
            let warning: Vec<&Finding> = cell
                .findings
                .iter()
                .filter(|x| self.is_warning(x))
                .collect();
            if failing.is_empty() && warning.is_empty() && cell.notes.is_empty() {
                continue;
            }
            let tag = if !failing.is_empty() {
                "FALHA"
            } else if !warning.is_empty() {
                "AVISO"
            } else {
                "NOTA "
            };
            let expected = match cell.expected.reason_code {
                Some(reason) => format!("DENY {}", reason),
                None => "ALLOW".to_string(),
            };
            writeln!(f)?;
            writeln!(f, "{}  {}  como {}", tag, cell.method, cell.probe)?;
            writeln!(f, "  explain: {}   obtido: {:?}", expected, cell.got)?;
            writeln!(f, "  culpado: {}", cell.culprit)?;
            if !failing.is_empty() {
                if let Some(div_stage) = first_divergent_stage(&cell.expected, &cell.stages) {
                    writeln!(f, "  etapa divergente: {:?}", div_stage)?;
                }
            }
            for finding in failing.iter().chain(warning.iter()) {
                writeln!(f, "  - {}", finding)?;
            }
            for note in &cell.notes {
                writeln!(f, "  · {}", note)?;
            }
            if !cell.counterfactuals.is_empty() {
                writeln!(f, "  contrafactuais:")?;
                for cf in &cell.counterfactuals {
                    let flip = if cf.flipped { " (INVERTE)" } else { "" };
                    writeln!(
                        f,
                        "    {} -> {} = {:?}{}",
                        cf.dimension, cf.value, cf.got, flip
                    )?;
                }
            }
            if !cell.minimal_cause.is_empty() {
                let parts: Vec<String> = cell
                    .minimal_cause
                    .iter()
                    .map(|(d, v)| format!("{}={}", d, v))
                    .collect();
                writeln!(f, "  causa mínima (ddmin): {}", parts.join(" + "))?;
            }
            if cell.counterfactual_status == CounterfactualStatus::Inconclusive {
                writeln!(f, "  contrafactuais: inconclusivo (orçamento esgotado)")?;
            }
            if !failing.is_empty() {
                writeln!(f, "  etapas do explain:")?;
                for line in format_explain(&cell.expected).lines() {
                    if !line.is_empty() {
                        writeln!(f, "    {}", line)?;
                    }
                }
            }
        }

        if !self.skipped.is_empty() {
            writeln!(f)?;
            writeln!(f, "Sem sondas autenticadas nesta fase:")?;
            for (method, why) in &self.skipped {
                writeln!(f, "  {}: {}", method, why)?;
            }
        }

        let missing = self.reason_codes_missing();
        if !missing.is_empty() {
            writeln!(f)?;
            writeln!(f, "ReasonCode não exercitados: {}", missing.join(", "))?;
        }
        if !self.missing_required_reasons.is_empty() {
            let names: Vec<&str> = self
                .missing_required_reasons
                .iter()
                .map(|r| r.as_str())
                .collect();
            writeln!(
                f,
                "FALHA cobertura obrigatória de ReasonCode ausente: {}",
                names.join(", ")
            )?;
        }
        Ok(())
    }
}

fn role_token(role: Role) -> &'static str {
    match role {
        Role::Member => "member",
        Role::Admin => "admin",
        Role::PlatformAdmin => "platform_admin",
    }
}

fn to_min_role(role: Role) -> MinRole {
    match role {
        Role::Member => MinRole::Member,
        Role::Admin => MinRole::AdminRole,
        Role::PlatformAdmin => MinRole::PlatformAdmin,
    }
}

/// Código público que o gate deve devolver para um motivo de negação.
fn public_code(reason: &str) -> Code {
    match reason {
        "UNAUTHENTICATED" | "CREDENTIAL_CONFLICT" => Code::Unauthenticated,
        "RATE_LIMITED" => Code::ResourceExhausted,
        "STORE_UNAVAILABLE" => Code::Unavailable,
        "CLIENT_IP_UNAVAILABLE" | "ENGINE_ERROR" | "ENGINE_NOT_CONSULTED" => Code::Internal,
        _ => Code::PermissionDenied,
    }
}

fn context_for(scope: Scope, opts: &SweepOptions) -> Option<String> {
    match scope {
        Scope::Tenant | Scope::User => Some(format!("{}/{}", opts.organization, opts.tenant)),
        Scope::Organization => Some(format!("{}/", opts.organization)),
        Scope::Resource | Scope::None | Scope::Unspecified => None,
    }
}

/// Sondas da fase 1 para um método, ou o motivo para não ter sondas autenticadas.
fn probes_for(m: &MethodEntry, opts: &SweepOptions) -> (Vec<Probe>, Option<&'static str>) {
    let mut probes = vec![Probe::Anonymous];
    if m.policy.auth != Auth::Required {
        return (probes, None);
    }
    if matches!(m.scope, Scope::Resource | Scope::None | Scope::Unspecified) {
        return (
            probes,
            Some("escopo RESOURCE/NONE ainda não coberto pela varredura que coleta"),
        );
    }

    if opts.credential_conflict {
        probes.push(Probe::CredentialConflict);
    }
    if let Some(min_role) = to_core_role(m.policy.min_role) {
        if let Some(lower) = min_role.below() {
            probes.push(Probe::Role(lower));
        }
        // PLATFORM_ADMIN é outro eixo: o papel de organização mais alto não o satisfaz.
        if min_role == Role::PlatformAdmin {
            probes.push(Probe::Role(Role::Admin));
        }
        if opts.positive_path {
            probes.push(Probe::Role(min_role));
        }
    }
    if matches!(m.scope, Scope::Tenant | Scope::Organization) {
        probes.push(Probe::Outsider);
    }
    if m.policy.api_key == ApiKeyAccess::Denied || (opts.positive_path && m.scope == Scope::Tenant)
    {
        probes.push(Probe::ApiKey);
    }
    (probes, None)
}

fn simulate(probe: Probe) -> (SimulatedActor, bool) {
    match probe {
        Probe::Anonymous => (SimulatedActor::Anonymous, false),
        Probe::CredentialConflict => (SimulatedActor::CredentialConflict, false),
        Probe::Role(role) => (
            SimulatedActor::Bearer {
                role: to_min_role(role),
            },
            true,
        ),
        Probe::Outsider => (
            SimulatedActor::Bearer {
                role: MinRole::Member,
            },
            false,
        ),
        Probe::ApiKey => (
            SimulatedActor::ApiKey {
                role: MinRole::Member,
            },
            true,
        ),
    }
}

fn identity_for(probe: Probe, context: Option<String>, opts: &SweepOptions) -> TestIdentity {
    match probe {
        Probe::Anonymous => TestIdentity::Anonymous,
        Probe::CredentialConflict => TestIdentity::Conflict {
            token: role_token(Role::Member).to_string(),
            api_key: opts.api_key.clone(),
            context,
        },
        Probe::Role(role) => TestIdentity::Bearer {
            token: role_token(role).to_string(),
            context,
        },
        Probe::Outsider => TestIdentity::Bearer {
            token: "outsider".to_string(),
            context,
        },
        Probe::ApiKey => TestIdentity::ApiKey {
            key: opts.api_key.clone(),
            context,
        },
    }
}

/// Compara o previsto com o observado. Função pura, testável sem pipeline.
pub(crate) fn evaluate(
    expected: &ExplainResult,
    got: Code,
    events: &[SecurityEvent],
    source_details_leaked: bool,
    has_engine: bool,
) -> (Vec<Finding>, Vec<Note>) {
    let mut findings = Vec::new();
    let mut notes = Vec::new();

    if source_details_leaked {
        findings.push(Finding::SourceDetailsLeak);
    }

    let first_gate_deny = events
        .iter()
        .find(|e| e.decision == Decision::Deny && !e.layer.starts_with("engine:"));
    let engine_denies: Vec<&SecurityEvent> = events
        .iter()
        .filter(|e| {
            e.decision == Decision::Deny
                && e.layer.starts_with("engine:")
                && e.layer != "engine:shadow"
        })
        .collect();
    let engine_touched = events
        .iter()
        .any(|e| e.layer.starts_with("engine:") && e.layer != "engine:shadow");

    match expected.reason_code {
        Some(reason) => {
            let expected_code = public_code(reason);
            if got != expected_code {
                findings.push(Finding::CodeMismatch {
                    expected: expected_code,
                    got,
                });
            }
            match first_gate_deny {
                None => findings.push(Finding::MissingDenyEvent),
                Some(ev) => {
                    let got_reason = ev.reason_code.map(ReasonCode::as_str);
                    if got_reason != Some(reason) {
                        findings.push(Finding::ReasonMismatch {
                            expected: reason,
                            got: got_reason,
                        });
                    }
                }
            }
            if has_engine && engine_touched {
                findings.push(Finding::EngineConsultedOnStaticDeny);
            }
        }
        None => {
            if let Some(ev) = first_gate_deny {
                findings.push(Finding::UnexpectedDeny {
                    reason: ev.reason_code.map(ReasonCode::as_str),
                    layer: ev.layer,
                });
            } else if !engine_denies.is_empty() {
                let layer = engine_denies[0].layer;
                notes.push(Note::EngineDenied {
                    layer,
                    policies: engine_denies
                        .iter()
                        .flat_map(|e| e.engine_determining_policies.iter().cloned())
                        .collect(),
                });
            } else if got != Code::Ok {
                notes.push(Note::DomainResponse {
                    code: got,
                    origin: None,
                });
            }
        }
    }

    (findings, notes)
}

/// Classifica a camada culpada a partir dos oráculos, `Finding`s e `Note`s (ADR 032, fase 2).
///
/// Quando há múltiplos `Finding`s, vence o primeiro na ordem da tabela de classificação.
pub fn classify(
    _expected: &ExplainResult,
    got: Code,
    events: &[SecurityEvent],
    findings: &[Finding],
    notes: &[Note],
) -> Culprit {
    if findings.is_empty() && notes.is_empty() {
        return Culprit::None;
    }

    if findings
        .iter()
        .any(|f| matches!(f, Finding::MissingDenyEvent))
    {
        return if got == Code::Ok {
            Culprit::GateNotMounted
        } else {
            Culprit::ErrorLayer
        };
    }

    let has_deny_event = events.iter().any(|e| e.decision == Decision::Deny);
    if has_deny_event
        && findings
            .iter()
            .any(|f| matches!(f, Finding::CodeMismatch { .. }))
    {
        return Culprit::ErrorLayer;
    }

    if findings
        .iter()
        .any(|f| matches!(f, Finding::SourceDetailsLeak))
    {
        return Culprit::ErrorLayer;
    }

    let gate_deny_layer = events
        .iter()
        .find(|e| e.decision == Decision::Deny && !e.layer.starts_with("engine:"))
        .map(|e| e.layer);
    let has_reason_mismatch = findings
        .iter()
        .any(|f| matches!(f, Finding::ReasonMismatch { .. }));

    if (has_reason_mismatch && matches!(gate_deny_layer, Some("auth" | "context")))
        || findings.iter().any(|f| {
            matches!(
                f,
                Finding::UnexpectedDeny {
                    layer: "auth" | "context",
                    ..
                }
            )
        })
    {
        return Culprit::IdentityResolution;
    }

    if (has_reason_mismatch && gate_deny_layer == Some("policy"))
        || findings.iter().any(|f| {
            matches!(
                f,
                Finding::UnexpectedDeny {
                    layer: "policy",
                    ..
                }
            )
        })
    {
        return Culprit::StaticPolicy;
    }

    if findings.iter().any(|f| {
        matches!(
            f,
            Finding::UnexpectedDeny {
                layer: "rate_limit",
                ..
            }
        )
    }) {
        return Culprit::RateLimit;
    }

    if findings.iter().any(|f| {
        matches!(
            f,
            Finding::UnexpectedDeny {
                layer: "idempotency",
                ..
            }
        )
    }) {
        return Culprit::Idempotency;
    }

    if let Some(Note::EngineDenied { layer, policies }) = notes
        .iter()
        .find(|n| matches!(n, Note::EngineDenied { .. }))
    {
        return if *layer == "engine:resource" {
            Culprit::EngineResource {
                policies: policies.clone(),
            }
        } else {
            Culprit::EngineGate {
                policies: policies.clone(),
            }
        };
    }

    if findings
        .iter()
        .any(|f| matches!(f, Finding::EngineConsultedOnStaticDeny))
    {
        let policies = events
            .iter()
            .filter(|e| e.layer.starts_with("engine:") && e.layer != "engine:shadow")
            .flat_map(|e| e.engine_determining_policies.iter().cloned())
            .collect();
        return Culprit::EngineGate { policies };
    }

    if let Some(origin) = notes.iter().find_map(|n| match n {
        Note::DomainResponse { origin, .. } => Some(*origin),
        _ => None,
    }) {
        return Culprit::Domain { origin };
    }

    Culprit::None
}

fn stages_for_explain_step(step_stage: &str) -> &'static [Stage] {
    match step_stage {
        "Autenticação" => &[Stage::Credential, Stage::Authenticate],
        "API key" => &[Stage::ApiKey],
        "Pertencimento ao escopo" => &[Stage::Context, Stage::Membership],
        "Superfície" => &[Stage::Surface],
        "Papel mínimo" => &[Stage::Role],
        "Política" => &[Stage::Surface, Stage::Role],
        _ => &[],
    }
}

/// Compara as etapas previstas por `explain` com o trace gravado pelo gate e devolve
/// a primeira [`Stage`] onde os dois divergem (ADR 032, fase 4).
pub fn first_divergent_stage(expected: &ExplainResult, stages: &[StageRecord]) -> Option<Stage> {
    if stages.is_empty() {
        return None;
    }

    for step in &expected.steps {
        if step.status == StepStatus::Skip {
            continue;
        }
        let mapped = stages_for_explain_step(step.stage);
        if mapped.is_empty() {
            continue;
        }
        let matched: Vec<&StageRecord> = stages
            .iter()
            .filter(|r| mapped.contains(&r.stage))
            .collect();

        match step.status {
            StepStatus::Pass => {
                if let Some(failed) = matched.iter().find(|r| r.outcome == StageOutcome::Fail) {
                    return Some(failed.stage);
                }
                if matched.is_empty() {
                    if let Some(earlier_fail) =
                        stages.iter().find(|r| r.outcome == StageOutcome::Fail)
                    {
                        return Some(earlier_fail.stage);
                    }
                }
            }
            StepStatus::Fail => {
                let any_failed = matched.iter().any(|r| r.outcome == StageOutcome::Fail);
                if !any_failed {
                    if let Some(earlier_fail) =
                        stages.iter().find(|r| r.outcome == StageOutcome::Fail)
                    {
                        return Some(earlier_fail.stage);
                    }
                    if let Some(passed) = matched.iter().find(|r| r.outcome == StageOutcome::Pass) {
                        return Some(passed.stage);
                    }
                    return Some(mapped[0]);
                }
                return None;
            }
            StepStatus::Skip => {}
        }
    }

    if let Some(failed) = stages.iter().find(|r| r.outcome == StageOutcome::Fail) {
        return Some(failed.stage);
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProbeState {
    credential: CredentialValue,
    role: Role,
    membership: MembershipValue,
    context: ContextValue,
    idempotency: IdempotencyValue,
}

impl ProbeState {
    fn from_probe(probe: Probe) -> Self {
        match probe {
            Probe::Anonymous => Self {
                credential: CredentialValue::Anonymous,
                role: Role::Member,
                membership: MembershipValue::Member,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
            Probe::CredentialConflict => Self {
                credential: CredentialValue::Conflict,
                role: Role::Member,
                membership: MembershipValue::Member,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
            Probe::Role(role) => Self {
                credential: CredentialValue::Bearer,
                role,
                membership: MembershipValue::Member,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
            Probe::Outsider => Self {
                credential: CredentialValue::Bearer,
                role: Role::Member,
                membership: MembershipValue::Outsider,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
            Probe::ApiKey => Self {
                credential: CredentialValue::ApiKey,
                role: Role::Member,
                membership: MembershipValue::Member,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
        }
    }

    fn get(self, dim: Dimension) -> DimensionValue {
        match dim {
            Dimension::Credential => DimensionValue::Credential(self.credential),
            Dimension::Role => DimensionValue::Role(self.role),
            Dimension::Membership => DimensionValue::Membership(self.membership),
            Dimension::Context => DimensionValue::Context(self.context),
            Dimension::Idempotency => DimensionValue::Idempotency(self.idempotency),
        }
    }

    fn with_value(mut self, val: DimensionValue) -> Self {
        match val {
            DimensionValue::Credential(c) => self.credential = c,
            DimensionValue::Role(r) => self.role = r,
            DimensionValue::Membership(m) => self.membership = m,
            DimensionValue::Context(ctx) => self.context = ctx,
            DimensionValue::Idempotency(i) => self.idempotency = i,
        }
        self
    }

    fn apply_diffs(mut self, diffs: &[(Dimension, DimensionValue)]) -> Self {
        for &(_, val) in diffs {
            self = self.with_value(val);
        }
        self
    }

    fn diffs_to(self, target: Self) -> Vec<(Dimension, DimensionValue)> {
        let mut out = Vec::new();
        for dim in [
            Dimension::Credential,
            Dimension::Role,
            Dimension::Membership,
            Dimension::Context,
            Dimension::Idempotency,
        ] {
            let tv = target.get(dim);
            if self.get(dim) != tv {
                out.push((dim, tv));
            }
        }
        out
    }
}

fn discrete_values(dim: Dimension) -> &'static [DimensionValue] {
    match dim {
        Dimension::Credential => &[
            DimensionValue::Credential(CredentialValue::Anonymous),
            DimensionValue::Credential(CredentialValue::Bearer),
            DimensionValue::Credential(CredentialValue::ApiKey),
            DimensionValue::Credential(CredentialValue::Conflict),
        ],
        Dimension::Role => &[
            DimensionValue::Role(Role::Member),
            DimensionValue::Role(Role::Admin),
            DimensionValue::Role(Role::PlatformAdmin),
        ],
        Dimension::Membership => &[
            DimensionValue::Membership(MembershipValue::Member),
            DimensionValue::Membership(MembershipValue::Outsider),
        ],
        Dimension::Context => &[
            DimensionValue::Context(ContextValue::OwnTenant),
            DimensionValue::Context(ContextValue::OtherTenant),
            DimensionValue::Context(ContextValue::OtherOrganization),
        ],
        Dimension::Idempotency => &[
            DimensionValue::Idempotency(IdempotencyValue::None),
            DimensionValue::Idempotency(IdempotencyValue::FreshKey),
            DimensionValue::Idempotency(IdempotencyValue::RepeatedKey),
        ],
    }
}

fn context_for_state(ctx: ContextValue, scope: Scope, opts: &SweepOptions) -> Option<String> {
    match ctx {
        ContextValue::OwnTenant => context_for(scope, opts),
        ContextValue::OtherTenant => Some(format!("{}/ten_other", opts.organization)),
        ContextValue::OtherOrganization => match scope {
            Scope::Organization => Some("org_forbidden/".to_string()),
            _ => Some(format!("org_forbidden/{}", opts.tenant)),
        },
    }
}

fn identity_for_state(
    state: ProbeState,
    scope: Scope,
    opts: &SweepOptions,
) -> (TestIdentity, Option<String>) {
    let context = context_for_state(state.context, scope, opts);
    let identity = match state.credential {
        CredentialValue::Anonymous => TestIdentity::Anonymous,
        CredentialValue::Bearer => {
            let token = if state.membership == MembershipValue::Outsider {
                "outsider".to_string()
            } else {
                role_token(state.role).to_string()
            };
            TestIdentity::Bearer { token, context }
        }
        CredentialValue::ApiKey => {
            let key = if state.membership == MembershipValue::Outsider {
                "outsider".to_string()
            } else {
                opts.api_key.clone()
            };
            TestIdentity::ApiKey { key, context }
        }
        CredentialValue::Conflict => {
            let token = if state.membership == MembershipValue::Outsider {
                "outsider".to_string()
            } else {
                role_token(state.role).to_string()
            };
            TestIdentity::Conflict {
                token,
                api_key: opts.api_key.clone(),
                context,
            }
        }
    };
    let idem_key = match state.idempotency {
        IdempotencyValue::None => None,
        IdempotencyValue::FreshKey => Some("cf_fresh_key_0001".to_string()),
        IdempotencyValue::RepeatedKey => Some("cf_repeat_key_0001".to_string()),
    };
    (identity, idem_key)
}

struct ProbeRunner<'a, F> {
    budget: CounterfactualBudget,
    cell_calls: usize,
    total_calls: &'a mut usize,
    cache: HashMap<ProbeState, Code>,
    call_fn: F,
}

impl<'a, F, Fut> ProbeRunner<'a, F>
where
    F: FnMut(ProbeState) -> Fut,
    Fut: std::future::Future<Output = Code>,
{
    async fn eval(&mut self, state: ProbeState) -> Option<Code> {
        if let Some(&cached) = self.cache.get(&state) {
            return Some(cached);
        }
        if self.cell_calls >= self.budget.max_calls_per_cell
            || *self.total_calls >= self.budget.max_total_calls
        {
            return None;
        }
        self.cell_calls += 1;
        *self.total_calls += 1;
        let got = (self.call_fn)(state).await;
        self.cache.insert(state, got);
        Some(got)
    }
}

fn effect_flipped(original: Code, got: Code) -> bool {
    (original == Code::Ok) != (got == Code::Ok)
}

/// Implementação de `ddmin` (Zeller & Hildebrandt, 2002) com orçamento limitado.
///
/// Devolve `Ok(conjunto_1_minimo)` ou `Err(())` quando o orçamento estoura.
async fn ddmin_states<F, Fut>(
    base: ProbeState,
    original_got: Code,
    mut diffs: Vec<(Dimension, DimensionValue)>,
    runner: &mut ProbeRunner<'_, F>,
) -> Result<Vec<(Dimension, DimensionValue)>, ()>
where
    F: FnMut(ProbeState) -> Fut,
    Fut: std::future::Future<Output = Code>,
{
    if diffs.len() <= 1 {
        return Ok(diffs);
    }

    let mut n = 2usize;
    while diffs.len() >= 2 {
        let len = diffs.len();
        let n_chunks = n.min(len);
        let chunk_size = len.div_ceil(n_chunks);
        let mut ranges = Vec::new();
        let mut start = 0;
        while start < len {
            let end = (start + chunk_size).min(len);
            ranges.push(start..end);
            start = end;
        }

        let mut reduced = false;
        for range in &ranges {
            let candidate = diffs[range.clone()].to_vec();
            let state = base.apply_diffs(&candidate);
            let Some(got) = runner.eval(state).await else {
                return Err(());
            };
            if effect_flipped(original_got, got) {
                diffs = candidate;
                n = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        if ranges.len() > 2 {
            for range in &ranges {
                let mut complement = Vec::with_capacity(len - range.len());
                complement.extend_from_slice(&diffs[..range.start]);
                complement.extend_from_slice(&diffs[range.end..]);
                let state = base.apply_diffs(&complement);
                let Some(got) = runner.eval(state).await else {
                    return Err(());
                };
                if effect_flipped(original_got, got) {
                    diffs = complement;
                    n = (n - 1).max(2);
                    reduced = true;
                    break;
                }
            }
        }

        if !reduced {
            if n >= diffs.len() {
                break;
            }
            n = (n * 2).min(diffs.len());
        }
    }

    Ok(diffs)
}

async fn analyze_counterfactuals<F, Fut>(
    base: ProbeState,
    original_got: Code,
    budget: CounterfactualBudget,
    total_calls: &mut usize,
    call_fn: F,
) -> (
    Vec<Counterfactual>,
    Vec<(Dimension, DimensionValue)>,
    CounterfactualStatus,
    bool,
)
where
    F: FnMut(ProbeState) -> Fut,
    Fut: std::future::Future<Output = Code>,
{
    let mut cache = HashMap::new();
    cache.insert(base, original_got);
    let mut runner = ProbeRunner {
        budget,
        cell_calls: 0,
        total_calls,
        cache,
        call_fn,
    };

    let mut counterfactuals = Vec::new();
    let mut exhausted = false;

    for dim in [
        Dimension::Credential,
        Dimension::Role,
        Dimension::Membership,
        Dimension::Context,
        Dimension::Idempotency,
    ] {
        let orig_val = base.get(dim);
        for &val in discrete_values(dim) {
            if val == orig_val {
                continue;
            }
            let candidate = base.with_value(val);
            let Some(got) = runner.eval(candidate).await else {
                exhausted = true;
                break;
            };
            counterfactuals.push(Counterfactual {
                dimension: dim,
                value: val,
                got,
                flipped: effect_flipped(original_got, got),
            });
        }
        if exhausted {
            break;
        }
    }

    if exhausted {
        return (
            counterfactuals,
            Vec::new(),
            CounterfactualStatus::Inconclusive,
            false,
        );
    }

    let any_security_single_flipped = counterfactuals
        .iter()
        .any(|c| c.dimension.is_security() && c.flipped);

    if any_security_single_flipped {
        return (
            counterfactuals,
            Vec::new(),
            CounterfactualStatus::Complete,
            false,
        );
    }

    // Nenhuma dimensão isolada inverteu: procura combinação âncora que inverta e aplica `ddmin`.
    let anchors: Vec<ProbeState> = if original_got == Code::Ok {
        vec![
            ProbeState {
                credential: CredentialValue::Anonymous,
                role: Role::Member,
                membership: MembershipValue::Outsider,
                context: ContextValue::OtherOrganization,
                idempotency: IdempotencyValue::None,
            },
            ProbeState {
                credential: CredentialValue::ApiKey,
                role: Role::Member,
                membership: MembershipValue::Member,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
            ProbeState {
                credential: CredentialValue::ApiKey,
                role: Role::Member,
                membership: MembershipValue::Member,
                context: ContextValue::OtherTenant,
                idempotency: IdempotencyValue::None,
            },
            ProbeState {
                credential: CredentialValue::ApiKey,
                role: Role::Member,
                membership: MembershipValue::Member,
                context: ContextValue::OtherOrganization,
                idempotency: IdempotencyValue::None,
            },
        ]
    } else {
        vec![
            ProbeState {
                credential: CredentialValue::Bearer,
                role: Role::Admin,
                membership: MembershipValue::Member,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
            ProbeState {
                credential: CredentialValue::Bearer,
                role: Role::PlatformAdmin,
                membership: MembershipValue::Member,
                context: ContextValue::OwnTenant,
                idempotency: IdempotencyValue::None,
            },
            ProbeState {
                credential: CredentialValue::Bearer,
                role: Role::Member,
                membership: MembershipValue::Member,
                context: ContextValue::OtherTenant,
                idempotency: IdempotencyValue::None,
            },
        ]
    };

    let mut flipping_diffs: Option<Vec<(Dimension, DimensionValue)>> = None;
    for anchor in anchors {
        let diffs = base.diffs_to(anchor);
        if diffs.len() < 2 {
            continue;
        }
        let Some(got) = runner.eval(anchor).await else {
            return (
                counterfactuals,
                Vec::new(),
                CounterfactualStatus::Inconclusive,
                false,
            );
        };
        if effect_flipped(original_got, got) {
            flipping_diffs = Some(diffs);
            break;
        }
    }

    if let Some(diffs) = flipping_diffs {
        let min_res = ddmin_states(base, original_got, diffs, &mut runner).await;
        return match min_res {
            Ok(minimal) => {
                let any_sec = minimal.iter().any(|(d, _)| d.is_security());
                (
                    counterfactuals,
                    minimal,
                    CounterfactualStatus::Complete,
                    !any_sec,
                )
            }
            Err(()) => (
                counterfactuals,
                Vec::new(),
                CounterfactualStatus::Inconclusive,
                false,
            ),
        };
    }

    // Nem dimensões isoladas nem combinações de segurança alteraram o resultado -> SecurityNotApplied.
    (
        counterfactuals,
        Vec::new(),
        CounterfactualStatus::Complete,
        true,
    )
}

impl<S> TestApp<S>
where
    S: Service<
            Request<tonic::body::Body>,
            Response = Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    /// Varredura que coleta: todas as sondas rodam, a expectativa de cada uma vem do
    /// `explain` e o resultado é um [`SweepReport`]. Use `.assert_clean()` no teste.
    pub async fn sweep(&self, opts: &SweepOptions) -> SweepReport {
        let has_engine = self.vexrs.engine().is_some();
        let mut cells = Vec::new();
        let mut skipped = Vec::new();
        let mut cf_total_calls = 0usize;
        let mut fresh_seq = 0usize;

        for m in self.methods() {
            let (probes, skip_reason) = probes_for(&m, opts);
            if let Some(why) = skip_reason {
                skipped.push((m.full_name.clone(), why));
            }
            let context = context_for(m.scope, opts);

            for probe in probes {
                let (actor, is_member) = simulate(probe);
                let expected = explain(
                    self.vexrs.model(),
                    &ExplainRequest {
                        method: m.full_name.clone(),
                        actor,
                        scope: None,
                        is_member,
                    },
                );

                let before = self.events.events().len();
                let before_stages = self.stages.lock().unwrap().len();
                let resp = self
                    .call(&m.full_name)
                    .with_identity(identity_for(probe, context.clone(), opts))
                    .send()
                    .await;
                let events = self.events.events()[before..].to_vec();
                let stages = self.stages.lock().unwrap()[before_stages..].to_vec();
                let got = resp.code();

                let (findings, mut notes) = evaluate(
                    &expected,
                    got,
                    &events,
                    resp.has_source_details(),
                    has_engine,
                );
                if let Some(orig) = resp.domain_origin() {
                    for note in &mut notes {
                        if let Note::DomainResponse { origin, .. } = note {
                            *origin = Some(orig);
                        }
                    }
                }
                let culprit = classify(&expected, got, &events, &findings, &notes);

                let mut counterfactuals = Vec::new();
                let mut minimal_cause = Vec::new();
                let mut counterfactual_status = CounterfactualStatus::NotRun;

                if let Some(budget) = opts.counterfactuals {
                    if !findings.is_empty() {
                        let base = ProbeState::from_probe(probe);
                        let method_name = &m.full_name;
                        let scope = m.scope;
                        let (cfs, min_cause, status, sec_not_applied) = analyze_counterfactuals(
                            base,
                            got,
                            budget,
                            &mut cf_total_calls,
                            |state| {
                                fresh_seq += 1;
                                let seq_id = fresh_seq;
                                async move {
                                    let (id, idem) = identity_for_state(state, scope, opts);
                                    let mut builder = self.call(method_name).with_identity(id);
                                    if let Some(k) = idem {
                                        let key = if state.idempotency == IdempotencyValue::FreshKey
                                        {
                                            format!("{}_{}", k, seq_id)
                                        } else {
                                            k
                                        };
                                        builder = builder.idempotency_key(&key);
                                    }
                                    builder.send().await.code()
                                }
                            },
                        )
                        .await;
                        counterfactuals = cfs;
                        minimal_cause = min_cause;
                        counterfactual_status = status;
                        if sec_not_applied {
                            notes.push(Note::SecurityNotApplied);
                        }
                    }
                }

                cells.push(SweepCell {
                    method: m.full_name.clone(),
                    probe,
                    expected,
                    got,
                    events,
                    findings,
                    notes,
                    culprit,
                    stages,
                    counterfactuals,
                    minimal_cause,
                    counterfactual_status,
                });
            }
        }

        let hit: BTreeSet<&'static str> = cells
            .iter()
            .flat_map(|c| c.events.iter())
            .filter_map(|e| e.reason_code.map(ReasonCode::as_str))
            .collect();
        let missing_required_reasons = opts
            .require_reason_coverage
            .iter()
            .copied()
            .filter(|r| !hit.contains(r.as_str()))
            .collect();

        SweepReport {
            cells,
            reasons: opts.reasons,
            skipped,
            missing_required_reasons,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_policy::{demo, Surface};

    fn event(decision: Decision, reason: Option<ReasonCode>, layer: &'static str) -> SecurityEvent {
        SecurityEvent {
            decision,
            reason_code: reason,
            layer,
            method: "svc/M".to_string(),
            surface: Some(Surface::Api),
            scope: Some(Scope::Tenant),
            required_role: Some(MinRole::AdminRole),
            actor_kind: None,
            actor_id: None,
            tenant_id: None,
            trace_id: None,
            engine_policy_hash: None,
            engine_determining_policies: Vec::new(),
        }
    }

    fn deny_expected(reason: &'static str) -> ExplainResult {
        ExplainResult {
            allowed: false,
            reason_code: Some(reason),
            steps: Vec::new(),
        }
    }

    fn allow_expected() -> ExplainResult {
        ExplainResult {
            allowed: true,
            reason_code: None,
            steps: Vec::new(),
        }
    }

    #[test]
    fn agreeing_oracles_produce_no_findings() {
        let ev = event(Decision::Deny, Some(ReasonCode::InsufficientRole), "policy");
        let (f, n) = evaluate(
            &deny_expected("INSUFFICIENT_ROLE"),
            Code::PermissionDenied,
            &[ev],
            false,
            false,
        );
        assert!(f.is_empty() && n.is_empty());
    }

    #[test]
    fn deny_without_event_is_missing_deny_event() {
        let (f, _) = evaluate(
            &deny_expected("INSUFFICIENT_ROLE"),
            Code::Ok,
            &[],
            false,
            false,
        );
        assert!(f.contains(&Finding::MissingDenyEvent));
        assert!(f.contains(&Finding::CodeMismatch {
            expected: Code::PermissionDenied,
            got: Code::Ok
        }));
    }

    #[test]
    fn right_code_wrong_reason_is_reason_mismatch() {
        let ev = event(Decision::Deny, Some(ReasonCode::NotAMember), "context");
        let (f, _) = evaluate(
            &deny_expected("INSUFFICIENT_ROLE"),
            Code::PermissionDenied,
            &[ev],
            false,
            false,
        );
        assert_eq!(
            f,
            vec![Finding::ReasonMismatch {
                expected: "INSUFFICIENT_ROLE",
                got: Some("NOT_A_MEMBER")
            }]
        );
    }

    #[test]
    fn allowed_by_policy_but_denied_by_gate_is_unexpected_deny() {
        let ev = event(Decision::Deny, Some(ReasonCode::InsufficientRole), "policy");
        let (f, _) = evaluate(
            &allow_expected(),
            Code::PermissionDenied,
            &[ev],
            false,
            false,
        );
        assert!(matches!(
            f[0],
            Finding::UnexpectedDeny {
                layer: "policy",
                ..
            }
        ));
    }

    #[test]
    fn allowed_and_domain_denies_is_a_note_not_a_failure() {
        let (f, n) = evaluate(&allow_expected(), Code::NotFound, &[], false, false);
        assert!(f.is_empty());
        assert_eq!(
            n,
            vec![Note::DomainResponse {
                code: Code::NotFound,
                origin: None,
            }]
        );
    }

    #[test]
    fn engine_deny_on_allowed_path_is_a_note() {
        let ev = event(
            Decision::Deny,
            Some(ReasonCode::EngineDenied),
            "engine:gate",
        );
        let (f, n) = evaluate(
            &allow_expected(),
            Code::PermissionDenied,
            &[ev],
            false,
            true,
        );
        assert!(f.is_empty());
        assert!(matches!(n[0], Note::EngineDenied { .. }));
    }

    #[test]
    fn static_deny_that_touches_engine_is_a_finding() {
        let deny = event(Decision::Deny, Some(ReasonCode::Unauthenticated), "auth");
        let engine = event(Decision::Allow, None, "engine:gate");
        let (f, _) = evaluate(
            &deny_expected("UNAUTHENTICATED"),
            Code::Unauthenticated,
            &[deny, engine],
            false,
            true,
        );
        assert_eq!(f, vec![Finding::EngineConsultedOnStaticDeny]);
    }

    #[test]
    fn leaked_source_details_is_a_finding() {
        let ev = event(Decision::Deny, Some(ReasonCode::Unauthenticated), "auth");
        let (f, _) = evaluate(
            &deny_expected("UNAUTHENTICATED"),
            Code::Unauthenticated,
            &[ev],
            true,
            false,
        );
        assert_eq!(f, vec![Finding::SourceDetailsLeak]);
    }

    #[test]
    fn lenient_mode_turns_reason_mismatch_into_warning() {
        let cell = SweepCell {
            method: "svc/M".to_string(),
            probe: Probe::Outsider,
            expected: deny_expected("SURFACE_MISMATCH"),
            got: Code::PermissionDenied,
            events: Vec::new(),
            findings: vec![Finding::ReasonMismatch {
                expected: "SURFACE_MISMATCH",
                got: Some("NOT_A_MEMBER"),
            }],
            notes: Vec::new(),
            culprit: Culprit::IdentityResolution,
            stages: Vec::new(),
            counterfactuals: Vec::new(),
            minimal_cause: Vec::new(),
            counterfactual_status: CounterfactualStatus::NotRun,
        };
        let strict = SweepReport {
            cells: vec![cell.clone()],
            reasons: ReasonCheck::Strict,
            skipped: Vec::new(),
            missing_required_reasons: Vec::new(),
        };
        let lenient = SweepReport {
            cells: vec![cell],
            reasons: ReasonCheck::Lenient,
            skipped: Vec::new(),
            missing_required_reasons: Vec::new(),
        };
        assert!(!strict.is_clean());
        assert!(lenient.is_clean());
        assert_eq!(lenient.warnings().len(), 1);
    }

    #[tokio::test]
    async fn sweep_is_clean_on_valid_demo_model() {
        let app = TestApp::with_model(demo::valid_model()).unwrap();
        let report = app.sweep(&SweepOptions::default()).await;
        report.assert_clean();

        let hit = report.reason_codes_hit();
        for code in [
            "UNAUTHENTICATED",
            "CREDENTIAL_CONFLICT",
            "NOT_A_MEMBER",
            "INSUFFICIENT_ROLE",
            "API_KEY_DENIED",
        ] {
            assert!(hit.contains(code), "{} não exercitado:\n{}", code, report);
        }
    }

    #[tokio::test]
    async fn sweep_exercises_positive_path() {
        let app = TestApp::with_model(demo::valid_model()).unwrap();
        let report = app.sweep(&SweepOptions::default()).await;
        let admin_delete_allowed = report.cells.iter().any(|c| {
            c.method.ends_with("WidgetService/DeleteWidget")
                && c.probe == Probe::Role(Role::Admin)
                && c.expected.allowed
                && c.got == Code::Ok
        });
        assert!(admin_delete_allowed, "{}", report);
    }

    #[tokio::test]
    async fn sweep_is_strictly_clean_on_internal_service() {
        use vexrs_policy::{MethodInfo, MethodPolicy, PolicyModel, ServiceInfo, ServicePolicy};
        let model = PolicyModel {
            services: vec![ServiceInfo {
                package: "app.internal.sync.v1".to_string(),
                name: "SyncService".to_string(),
                policy: Some(ServicePolicy {
                    surface: Surface::Internal,
                    default_scope: Scope::Tenant,
                    ..ServicePolicy::default()
                }),
                methods: vec![MethodInfo {
                    name: "Push".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Denied,
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                }],
            }],
            ..PolicyModel::default()
        };
        let app = TestApp::with_model(model).unwrap();
        let report = app.sweep(&SweepOptions::default()).await;
        // Antes do alinhamento do `explain` com o gate, outsider e API key davam ReasonMismatch.
        report.assert_clean();
        assert!(report.warnings().is_empty(), "{}", report);
    }

    // D-004: um teste unitário por linha da tabela de classificação de Culprit.

    #[test]
    fn classify_clean_cell_is_none() {
        let events = [event(
            Decision::Deny,
            Some(ReasonCode::InsufficientRole),
            "policy",
        )];
        let expected = deny_expected("INSUFFICIENT_ROLE");
        let (f, n) = evaluate(&expected, Code::PermissionDenied, &events, false, false);
        assert_eq!(
            classify(&expected, Code::PermissionDenied, &events, &f, &n),
            Culprit::None
        );
    }

    #[test]
    fn classify_missing_deny_event_with_ok_is_gate_not_mounted() {
        let expected = deny_expected("INSUFFICIENT_ROLE");
        let (f, n) = evaluate(&expected, Code::Ok, &[], false, false);
        assert_eq!(
            classify(&expected, Code::Ok, &[], &f, &n),
            Culprit::GateNotMounted
        );
    }

    #[test]
    fn classify_missing_deny_event_with_non_ok_is_error_layer() {
        let expected = deny_expected("INSUFFICIENT_ROLE");
        let (f, n) = evaluate(&expected, Code::Internal, &[], false, false);
        assert_eq!(
            classify(&expected, Code::Internal, &[], &f, &n),
            Culprit::ErrorLayer
        );
    }

    #[test]
    fn classify_code_mismatch_with_deny_event_is_error_layer() {
        let events = [event(
            Decision::Deny,
            Some(ReasonCode::InsufficientRole),
            "policy",
        )];
        let expected = deny_expected("INSUFFICIENT_ROLE");
        let (f, n) = evaluate(&expected, Code::Internal, &events, false, false);
        assert_eq!(
            classify(&expected, Code::Internal, &events, &f, &n),
            Culprit::ErrorLayer
        );
    }

    #[test]
    fn classify_source_details_leak_is_error_layer() {
        let events = [event(
            Decision::Deny,
            Some(ReasonCode::Unauthenticated),
            "auth",
        )];
        let expected = deny_expected("UNAUTHENTICATED");
        let (f, n) = evaluate(&expected, Code::Unauthenticated, &events, true, false);
        assert_eq!(
            classify(&expected, Code::Unauthenticated, &events, &f, &n),
            Culprit::ErrorLayer
        );
    }

    #[test]
    fn classify_reason_mismatch_or_unexpected_deny_in_auth_or_context_is_identity_resolution() {
        let auth_events = [event(
            Decision::Deny,
            Some(ReasonCode::Unauthenticated),
            "auth",
        )];
        let expected = deny_expected("INSUFFICIENT_ROLE");
        let (f, n) = evaluate(
            &expected,
            Code::PermissionDenied,
            &auth_events,
            false,
            false,
        );
        assert_eq!(
            classify(&expected, Code::PermissionDenied, &auth_events, &f, &n),
            Culprit::IdentityResolution
        );

        let ctx_events = [event(
            Decision::Deny,
            Some(ReasonCode::NotAMember),
            "context",
        )];
        let (f, n) = evaluate(&expected, Code::PermissionDenied, &ctx_events, false, false);
        assert_eq!(
            classify(&expected, Code::PermissionDenied, &ctx_events, &f, &n),
            Culprit::IdentityResolution
        );

        let allow = allow_expected();
        let (f, n) = evaluate(&allow, Code::PermissionDenied, &ctx_events, false, false);
        assert_eq!(
            classify(&allow, Code::PermissionDenied, &ctx_events, &f, &n),
            Culprit::IdentityResolution
        );
    }

    #[test]
    fn classify_reason_mismatch_or_unexpected_deny_in_policy_is_static_policy() {
        let events = [event(
            Decision::Deny,
            Some(ReasonCode::ApiKeyDenied),
            "policy",
        )];
        let expected = deny_expected("INSUFFICIENT_ROLE");
        let (f, n) = evaluate(&expected, Code::PermissionDenied, &events, false, false);
        assert_eq!(
            classify(&expected, Code::PermissionDenied, &events, &f, &n),
            Culprit::StaticPolicy
        );

        let allow = allow_expected();
        let unexp_pol = [event(
            Decision::Deny,
            Some(ReasonCode::InsufficientRole),
            "policy",
        )];
        let (f, n) = evaluate(&allow, Code::PermissionDenied, &unexp_pol, false, false);
        assert_eq!(
            classify(&allow, Code::PermissionDenied, &unexp_pol, &f, &n),
            Culprit::StaticPolicy
        );
    }

    #[test]
    fn classify_unexpected_deny_in_rate_limit_is_rate_limit() {
        let events = [event(
            Decision::Deny,
            Some(ReasonCode::RateLimited),
            "rate_limit",
        )];
        let allow = allow_expected();
        let (f, n) = evaluate(&allow, Code::ResourceExhausted, &events, false, false);
        assert_eq!(
            classify(&allow, Code::ResourceExhausted, &events, &f, &n),
            Culprit::RateLimit
        );
    }

    #[test]
    fn classify_unexpected_deny_in_idempotency_is_idempotency() {
        let events = [event(
            Decision::Deny,
            Some(ReasonCode::IdempotencyConflict),
            "idempotency",
        )];
        let allow = allow_expected();
        let (f, n) = evaluate(&allow, Code::AlreadyExists, &events, false, false);
        assert_eq!(
            classify(&allow, Code::AlreadyExists, &events, &f, &n),
            Culprit::Idempotency
        );
    }

    #[test]
    fn classify_engine_denied_gate_and_resource() {
        let mut gate_ev = event(
            Decision::Deny,
            Some(ReasonCode::EngineDenied),
            "engine:gate",
        );
        gate_ev.engine_determining_policies = vec!["pol_gate".to_string()];
        let gate_events = [gate_ev];
        let allow = allow_expected();
        let (f, n) = evaluate(&allow, Code::PermissionDenied, &gate_events, false, true);
        assert_eq!(
            classify(&allow, Code::PermissionDenied, &gate_events, &f, &n),
            Culprit::EngineGate {
                policies: vec!["pol_gate".to_string()]
            }
        );

        let mut res_ev = event(
            Decision::Deny,
            Some(ReasonCode::EngineDenied),
            "engine:resource",
        );
        res_ev.engine_determining_policies = vec!["pol_res".to_string()];
        let res_events = [res_ev];
        let (f, n) = evaluate(&allow, Code::PermissionDenied, &res_events, false, true);
        assert_eq!(
            classify(&allow, Code::PermissionDenied, &res_events, &f, &n),
            Culprit::EngineResource {
                policies: vec!["pol_res".to_string()]
            }
        );
    }

    #[test]
    fn classify_engine_consulted_on_static_deny_is_engine_gate() {
        let deny = event(Decision::Deny, Some(ReasonCode::Unauthenticated), "auth");
        let mut engine = event(Decision::Allow, None, "engine:gate");
        engine.engine_determining_policies = vec!["pol_allow".to_string()];
        let expected = deny_expected("UNAUTHENTICATED");
        let events = [deny, engine];
        let (f, n) = evaluate(&expected, Code::Unauthenticated, &events, false, true);
        assert_eq!(
            classify(&expected, Code::Unauthenticated, &events, &f, &n),
            Culprit::EngineGate {
                policies: vec!["pol_allow".to_string()]
            }
        );
    }

    #[test]
    fn classify_domain_response_is_domain() {
        let allow = allow_expected();
        let (f, n) = evaluate(&allow, Code::NotFound, &[], false, false);
        assert_eq!(
            classify(&allow, Code::NotFound, &[], &f, &n),
            Culprit::Domain { origin: None }
        );

        let with_origin = [Note::DomainResponse {
            code: Code::PermissionDenied,
            origin: Some("widget.only_owner_can_delete"),
        }];
        let culprit = classify(&allow, Code::PermissionDenied, &[], &[], &with_origin);
        assert_eq!(
            culprit,
            Culprit::Domain {
                origin: Some("widget.only_owner_can_delete")
            }
        );
        assert_eq!(culprit.to_string(), "Domain (widget.only_owner_can_delete)");
    }

    #[test]
    fn classify_respects_table_priority_on_multiple_findings() {
        let expected = deny_expected("INSUFFICIENT_ROLE");
        let events = [event(
            Decision::Deny,
            Some(ReasonCode::NotAMember),
            "context",
        )];
        // CodeMismatch + ReasonMismatch + SourceDetailsLeak -> CodeMismatch (com deny event) vem antes.
        let (f, n) = evaluate(&expected, Code::Internal, &events, true, false);
        assert!(f.len() >= 3);
        assert_eq!(
            classify(&expected, Code::Internal, &events, &f, &n),
            Culprit::ErrorLayer
        );
    }

    #[test]
    fn report_display_prints_culprit_and_aggregates_by_culprit() {
        let cell_policy = SweepCell {
            method: "svc/A".to_string(),
            probe: Probe::Role(Role::Member),
            expected: allow_expected(),
            got: Code::PermissionDenied,
            events: Vec::new(),
            findings: vec![Finding::UnexpectedDeny {
                reason: Some("INSUFFICIENT_ROLE"),
                layer: "policy",
            }],
            notes: Vec::new(),
            culprit: Culprit::StaticPolicy,
            stages: Vec::new(),
            counterfactuals: Vec::new(),
            minimal_cause: Vec::new(),
            counterfactual_status: CounterfactualStatus::NotRun,
        };
        let cell_clean = SweepCell {
            method: "svc/B".to_string(),
            probe: Probe::Role(Role::Admin),
            expected: allow_expected(),
            got: Code::Ok,
            events: Vec::new(),
            findings: Vec::new(),
            notes: Vec::new(),
            culprit: Culprit::None,
            stages: Vec::new(),
            counterfactuals: Vec::new(),
            minimal_cause: Vec::new(),
            counterfactual_status: CounterfactualStatus::NotRun,
        };
        let report = SweepReport {
            cells: vec![cell_policy, cell_clean],
            reasons: ReasonCheck::Strict,
            skipped: Vec::new(),
            missing_required_reasons: Vec::new(),
        };
        let rendered = report.to_string();
        assert!(rendered.contains("culpado: StaticPolicy"), "{}", rendered);
        let counts = report.by_culprit();
        assert_eq!(counts.get("StaticPolicy"), Some(&1));
        assert!(!counts.contains_key("None"));
    }

    #[test]
    fn first_divergent_stage_finds_matching_and_diverging_stages() {
        use vexrs_policy::ExplainStep;

        let expected_role_deny = ExplainResult {
            allowed: false,
            reason_code: Some("INSUFFICIENT_ROLE"),
            steps: vec![
                ExplainStep {
                    status: StepStatus::Pass,
                    stage: "Autenticação",
                    detail: String::new(),
                },
                ExplainStep {
                    status: StepStatus::Pass,
                    stage: "Pertencimento ao escopo",
                    detail: String::new(),
                },
                ExplainStep {
                    status: StepStatus::Fail,
                    stage: "Papel mínimo",
                    detail: String::new(),
                },
            ],
        };

        // Quando gate e explain concordam no papel, não há etapa divergente.
        let matching = vec![
            StageRecord {
                stage: Stage::Credential,
                outcome: StageOutcome::Pass,
                seq: 0,
            },
            StageRecord {
                stage: Stage::Authenticate,
                outcome: StageOutcome::Pass,
                seq: 1,
            },
            StageRecord {
                stage: Stage::Context,
                outcome: StageOutcome::Pass,
                seq: 2,
            },
            StageRecord {
                stage: Stage::Membership,
                outcome: StageOutcome::Pass,
                seq: 3,
            },
            StageRecord {
                stage: Stage::Role,
                outcome: StageOutcome::Fail,
                seq: 4,
            },
        ];
        assert_eq!(first_divergent_stage(&expected_role_deny, &matching), None);

        // Quando o gate falha antes em Membership, aponta Stage::Membership.
        let membership_failed = vec![
            StageRecord {
                stage: Stage::Credential,
                outcome: StageOutcome::Pass,
                seq: 0,
            },
            StageRecord {
                stage: Stage::Authenticate,
                outcome: StageOutcome::Pass,
                seq: 1,
            },
            StageRecord {
                stage: Stage::Context,
                outcome: StageOutcome::Pass,
                seq: 2,
            },
            StageRecord {
                stage: Stage::Membership,
                outcome: StageOutcome::Fail,
                seq: 3,
            },
        ];
        assert_eq!(
            first_divergent_stage(&expected_role_deny, &membership_failed),
            Some(Stage::Membership)
        );

        // Quando explain permite mas RateLimit barra, aponta Stage::RateLimit.
        let expected_allow = ExplainResult {
            allowed: true,
            reason_code: None,
            steps: vec![ExplainStep {
                status: StepStatus::Pass,
                stage: "Autenticação",
                detail: String::new(),
            }],
        };
        let rate_limited = vec![
            StageRecord {
                stage: Stage::Credential,
                outcome: StageOutcome::Pass,
                seq: 0,
            },
            StageRecord {
                stage: Stage::Authenticate,
                outcome: StageOutcome::Pass,
                seq: 1,
            },
            StageRecord {
                stage: Stage::RateLimit,
                outcome: StageOutcome::Fail,
                seq: 2,
            },
        ];
        assert_eq!(
            first_divergent_stage(&expected_allow, &rate_limited),
            Some(Stage::RateLimit)
        );
    }

    #[tokio::test]
    async fn sweep_collects_stage_records_with_monotonic_seq() {
        let app = TestApp::with_model(demo::valid_model()).unwrap();
        let report = app.sweep(&SweepOptions::default()).await;
        report.assert_clean();
        for cell in &report.cells {
            assert!(
                !cell.stages.is_empty(),
                "célula sem etapas: {:?}",
                cell.method
            );
            assert!(
                cell.stages.windows(2).all(|w| w[0].seq < w[1].seq),
                "seq não monotônico em {:?}",
                cell.stages
            );
            assert_eq!(
                first_divergent_stage(&cell.expected, &cell.stages),
                None,
                "divergência inesperada em {} ({})",
                cell.method,
                cell.probe
            );
        }
    }

    // D-008: nenhuma dimensão de segurança altera o efeito -> Note::SecurityNotApplied.
    #[tokio::test]
    async fn counterfactuals_detect_security_not_applied_when_no_dimension_flips() {
        let base = ProbeState::from_probe(Probe::Role(Role::Member));
        let mut total = 0;
        let (cfs, minimal, status, sec_not_applied) = analyze_counterfactuals(
            base,
            Code::Ok,
            CounterfactualBudget::default(),
            &mut total,
            |_st| async { Code::Ok },
        )
        .await;

        assert_eq!(status, CounterfactualStatus::Complete);
        assert!(sec_not_applied);
        assert!(minimal.is_empty());
        assert!(cfs.iter().all(|c| !c.flipped));
        assert!(total <= 16);
    }

    // D-009: causa composta isolada em conjunto 1-mínimo com engine de teste.
    #[tokio::test]
    async fn ddmin_isolates_compound_cause_for_org_api_key_engine() {
        use vexrs_core::AuthorizedState;
        use vexrs_policy::{
            EnginePolicy, EngineStage, MethodInfo, MethodPolicy, PolicyModel, ServiceInfo,
            ServicePolicy, Violation,
        };
        use vexrs_server::{
            AuthorizationEngine, BoxFuture, EngineCredential, EngineDecision, EngineError,
            EngineQuery,
        };

        // 1) Pipeline real TestApp + AuthorizationEngine:
        //    Motor nega API key na organização `org_sweep`. Partindo de `ApiKey + OtherOrganization`
        //    (`org_forbidden`), nenhuma dimensão isolada inverte (sempre PermissionDenied);
        //    `ddmin` isola o conjunto 1-mínimo `{Credential=Bearer, Context=OwnTenant}`.
        struct OrgApiKeyDenyEngine;
        impl AuthorizationEngine for OrgApiKeyDenyEngine {
            fn decide<'a>(
                &'a self,
                query: &'a EngineQuery,
            ) -> BoxFuture<'a, Result<EngineDecision, EngineError>> {
                Box::pin(async move {
                    let is_org_sweep = matches!(
                        query.state(),
                        AuthorizedState::Tenant { organization, .. }
                            if organization.as_str() == "org_sweep"
                    );
                    if query.credential() == EngineCredential::ApiKey && is_org_sweep {
                        Ok(EngineDecision::Deny {
                            determining: vec!["forbid_org_api_key".into()],
                        })
                    } else {
                        Ok(EngineDecision::Allow {
                            determining: vec!["allow_default".into()],
                        })
                    }
                })
            }
            fn verify(&self, _: &PolicyModel) -> Result<(), Vec<Violation>> {
                Ok(())
            }
        }

        let model = PolicyModel {
            services: vec![ServiceInfo {
                package: "app.api.org.v1".to_string(),
                name: "OrgService".to_string(),
                policy: Some(ServicePolicy {
                    surface: Surface::Api,
                    default_scope: Scope::Tenant,
                    ..ServicePolicy::default()
                }),
                methods: vec![MethodInfo {
                    name: "Inspect".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Allowed,
                        engine: Some(EnginePolicy {
                            stage: EngineStage::Gate,
                            ..EnginePolicy::default()
                        }),
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                }],
            }],
            ..PolicyModel::default()
        };

        let app = TestApp::with_engine(model, OrgApiKeyDenyEngine).unwrap();
        let opts = SweepOptions::default();
        let base = ProbeState {
            credential: CredentialValue::ApiKey,
            role: Role::Member,
            membership: MembershipValue::Member,
            context: ContextValue::OtherOrganization,
            idempotency: IdempotencyValue::None,
        };
        let mut total = 0;
        let (cfs, minimal, status, sec_not_applied) = analyze_counterfactuals(
            base,
            Code::PermissionDenied,
            CounterfactualBudget::default(),
            &mut total,
            |state| {
                let (id, _) = identity_for_state(state, Scope::Tenant, &opts);
                let fut = app
                    .call("app.api.org.v1.OrgService/Inspect")
                    .with_identity(id)
                    .send();
                async move { fut.await.code() }
            },
        )
        .await;

        assert_eq!(status, CounterfactualStatus::Complete);
        assert!(!sec_not_applied);
        assert!(
            cfs.iter().all(|c| !c.flipped),
            "nenhuma dimensão isolada devia inverter: {:?}",
            cfs
        );
        assert_eq!(
            minimal.len(),
            2,
            "esperado conjunto 1-mínimo de 2 dimensões: {:?}",
            minimal
        );
        assert!(minimal.iter().any(|(d, v)| {
            *d == Dimension::Credential && *v == DimensionValue::Credential(CredentialValue::Bearer)
        }));
        assert!(minimal.iter().any(|(d, _)| *d == Dimension::Context));

        // 2) Causa composta (Ok -> PermissionDenied) quando só `ApiKey + OtherOrganization`
        //    (escopo ORGANIZATION simulado) nega.
        let mut total2 = 0;
        let base2 = ProbeState::from_probe(Probe::Role(Role::Member));
        let (cfs2, minimal2, status2, _) = analyze_counterfactuals(
            base2,
            Code::Ok,
            CounterfactualBudget::default(),
            &mut total2,
            |state| async move {
                if state.credential == CredentialValue::ApiKey
                    && state.context == ContextValue::OtherOrganization
                {
                    Code::PermissionDenied
                } else {
                    Code::Ok
                }
            },
        )
        .await;
        assert_eq!(status2, CounterfactualStatus::Complete);
        assert!(cfs2.iter().all(|c| !c.flipped));
        assert_eq!(
            minimal2,
            vec![
                (
                    Dimension::Credential,
                    DimensionValue::Credential(CredentialValue::ApiKey)
                ),
                (
                    Dimension::Context,
                    DimensionValue::Context(ContextValue::OtherOrganization)
                ),
            ]
        );
    }

    #[tokio::test]
    async fn counterfactual_budget_exhaustion_marks_cell_inconclusive() {
        let base = ProbeState::from_probe(Probe::Anonymous);
        let mut total = 0;
        let budget = CounterfactualBudget {
            max_calls_per_cell: 2,
            max_total_calls: 2000,
        };
        let (cfs, _, status, sec_not_applied) =
            analyze_counterfactuals(base, Code::Ok, budget, &mut total, |_| async { Code::Ok })
                .await;
        assert_eq!(status, CounterfactualStatus::Inconclusive);
        assert!(!sec_not_applied);
        assert_eq!(cfs.len(), 2);
        assert_eq!(total, 2);
    }

    #[tokio::test]
    async fn require_reason_coverage_fails_when_expected_reason_not_hit() {
        let app = TestApp::with_model(demo::valid_model()).unwrap();
        let ok_opts = SweepOptions {
            require_reason_coverage: vec![
                ReasonCode::Unauthenticated,
                ReasonCode::InsufficientRole,
            ],
            ..SweepOptions::default()
        };
        app.sweep(&ok_opts).await.assert_clean();

        let missing_opts = SweepOptions {
            require_reason_coverage: vec![ReasonCode::RateLimited],
            ..SweepOptions::default()
        };
        let failed = app.sweep(&missing_opts).await;
        assert!(!failed.is_clean());
        assert_eq!(
            failed.missing_required_reasons,
            vec![ReasonCode::RateLimited]
        );
        assert!(failed
            .to_string()
            .contains("FALHA cobertura obrigatória de ReasonCode ausente: RATE_LIMITED"));
    }

    #[tokio::test]
    async fn domain_origin_propagates_to_sweep_culprit_and_passes_d010() {
        use std::convert::Infallible;
        use std::future::Ready;
        use std::task::{Context, Poll};
        use tower_service::Service;
        use vexrs_errors::VexrsError;

        #[derive(Debug, thiserror::Error, VexrsError)]
        enum DomainTestError {
            #[error("only owner can delete widget")]
            #[code(PermissionDenied)]
            #[public("operação não permitida")]
            #[origin("widget.only_owner_can_delete")]
            OnlyOwner,
        }

        #[derive(Clone)]
        struct DomainDenyService;

        impl Service<http::Request<tonic::body::Body>> for DomainDenyService {
            type Response = http::Response<tonic::body::Body>;
            type Error = Infallible;
            type Future = Ready<Result<Self::Response, Infallible>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _req: http::Request<tonic::body::Body>) -> Self::Future {
                let status: tonic::Status = DomainTestError::OnlyOwner.into();
                std::future::ready(Ok(status.into_http()))
            }
        }

        let app = TestApp::with_model_and_service(demo::valid_model(), DomainDenyService).unwrap();
        let report = app
            .sweep(&SweepOptions {
                positive_path: true,
                ..SweepOptions::default()
            })
            .await;
        report.assert_clean();

        let domain_cells: Vec<&SweepCell> = report
            .cells
            .iter()
            .filter(|c| matches!(c.culprit, Culprit::Domain { origin: Some(_) }))
            .collect();
        assert!(!domain_cells.is_empty());
        for cell in domain_cells {
            assert_eq!(
                cell.culprit,
                Culprit::Domain {
                    origin: Some("widget.only_owner_can_delete"),
                }
            );
        }

        // D-010: relatórios e eventos de segurança não vazam credenciais, payloads secretos nem a origem interna.
        app.security_events().assert_no_secrets(&[
            "Bearer",
            "key_test",
            "widget.only_owner_can_delete",
        ]);
        let rendered = report.to_string();
        assert!(!rendered.contains("Bearer"));
        assert!(!rendered.contains("key_test"));
    }
}
