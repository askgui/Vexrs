//! Varredura que coleta (fase 1 do ADR 032).
//!
//! [`TestApp::sweep`] percorre todos os métodos do modelo, dispara sondas reais pelo
//! pipeline e compara cada resposta com a expectativa calculada por
//! [`vexrs_policy::explain`]. Diferente de [`TestApp::sweep_policy`], não interrompe no
//! primeiro erro: devolve um [`SweepReport`] com todas as divergências.
//!
//! Existe apenas no harness de testes (ADR 023): nada aqui é exposto pelo servidor.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fmt;

use http::{Request, Response};
use tower_service::Service;
use vexrs_core::Role;
use vexrs_errors::Code;
use vexrs_policy::{
    explain, format_explain, ApiKeyAccess, Auth, ExplainRequest, ExplainResult, MinRole, Scope,
    SimulatedActor,
};
use vexrs_server::{Decision, ReasonCode, SecurityEvent};

use crate::{to_core_role, MethodEntry, TestApp, TestIdentity};

/// Todos os `ReasonCode`, para o relatório de cobertura.
const ALL_REASON_CODES: [ReasonCode; 12] = [
    ReasonCode::Unauthenticated,
    ReasonCode::CredentialConflict,
    ReasonCode::NotAMember,
    ReasonCode::InsufficientRole,
    ReasonCode::ApiKeyDenied,
    ReasonCode::SurfaceMismatch,
    ReasonCode::RateLimited,
    ReasonCode::IdempotencyConflict,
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
        }
    }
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
    EngineDenied { policies: Vec<String> },
    /// Gate permitiu; a resposta veio do domínio com código diferente de `Ok`.
    DomainResponse { code: Code },
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::EngineDenied { policies } => {
                write!(f, "motor negou (políticas: {})", policies.join(", "))
            }
            Note::DomainResponse { code } => {
                write!(f, "gate permitiu; domínio respondeu {:?}", code)
            }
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
}

/// Relatório completo da varredura.
#[derive(Debug, Clone)]
pub struct SweepReport {
    pub cells: Vec<SweepCell>,
    pub reasons: ReasonCheck,
    /// Métodos sem sondas autenticadas nesta fase, com o motivo.
    pub skipped: Vec<(String, &'static str)>,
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
        self.failures().is_empty()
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
            for finding in failing.iter().chain(warning.iter()) {
                writeln!(f, "  - {}", finding)?;
            }
            for note in &cell.notes {
                writeln!(f, "  · {}", note)?;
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
                notes.push(Note::EngineDenied {
                    policies: engine_denies
                        .iter()
                        .flat_map(|e| e.engine_determining_policies.iter().cloned())
                        .collect(),
                });
            } else if got != Code::Ok {
                notes.push(Note::DomainResponse { code: got });
            }
        }
    }

    (findings, notes)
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
                let resp = self
                    .call(&m.full_name)
                    .with_identity(identity_for(probe, context.clone(), opts))
                    .send()
                    .await;
                let events = self.events.events()[before..].to_vec();
                let got = resp.code();

                let (findings, notes) = evaluate(
                    &expected,
                    got,
                    &events,
                    resp.has_source_details(),
                    has_engine,
                );

                cells.push(SweepCell {
                    method: m.full_name.clone(),
                    probe,
                    expected,
                    got,
                    events,
                    findings,
                    notes,
                });
            }
        }

        SweepReport {
            cells,
            reasons: opts.reasons,
            skipped,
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
                code: Code::NotFound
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
        };
        let strict = SweepReport {
            cells: vec![cell.clone()],
            reasons: ReasonCheck::Strict,
            skipped: Vec::new(),
        };
        let lenient = SweepReport {
            cells: vec![cell],
            reasons: ReasonCheck::Lenient,
            skipped: Vec::new(),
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
            c.method.ends_with("NotesService/DeleteNote")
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
}
