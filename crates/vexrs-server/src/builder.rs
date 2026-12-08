//! `Vexrs::builder()...build()`: boot-time policy and wiring verification.
//!
//! Roda as invariantes estáticas de `vexrs-policy` e as que dependem da configuração:
//! - I1 (parte do boot): todo serviço registrado existe no descriptor.
//! - I10: existe `Authenticator` para cada credencial que a política exige.

use std::fmt;
#[cfg(feature = "diagnostics")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use vexrs_policy::{
    effective_engine_stage, format_violations, validate, ApiKeyAccess, Auth, EngineStage,
    Invariant, PolicyModel, Surface, ValidateOptions, Violation,
};

use crate::auth::{Authenticator, ContextResolver, CredentialKind, CredentialMode};
#[cfg(feature = "diagnostics")]
use crate::diagnostics::{Stage, StageOutcome, StageRecord, StageRecorder};
use crate::engine::AuthorizationEngine;
use crate::events::{SecurityEventSink, TracingSecurityEventSink};
use crate::idempotency::{IdempotencyStore, InMemoryIdempotencyStore};
use crate::rate_limit::{InMemoryRateLimiter, RateLimiter, TrustedProxies};

#[derive(Debug)]
pub enum BuildError {
    /// Faltou configurar algo obrigatório.
    Missing(&'static str),
    /// Uma ou mais invariantes foram violadas. Todas são listadas.
    Violations(Vec<Violation>),
    /// Modelo de política incompatível (decoder de versão diferente da esperada).
    IncompatibleModelVersion { expected: u32, found: u32 },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::Missing(what) => {
                write!(f, "vexrs: configuração incompleta: falta {}", what)
            }
            BuildError::Violations(vs) => write!(f, "{}", format_violations(vs)),
            BuildError::IncompatibleModelVersion { expected, found } => write!(
                f,
                "vexrs: versão incompatível do modelo de política (esperado v{}, encontrado v{}; recompile o descriptor com a versão atual de `vexrs-build`)",
                expected, found
            ),
        }
    }
}

impl std::error::Error for BuildError {}

pub struct Vexrs {
    model: PolicyModel,
    authenticators: Vec<Box<dyn Authenticator>>,
    resolver: Box<dyn ContextResolver>,
    credential_mode: CredentialMode,
    event_sink: Box<dyn SecurityEventSink>,
    emit_allow_events: bool,
    idempotency_store: Box<dyn IdempotencyStore>,
    rate_limiter: Box<dyn RateLimiter>,
    trusted_proxies: TrustedProxies,
    engine: Option<Arc<dyn AuthorizationEngine>>,
    #[cfg(feature = "diagnostics")]
    stage_recorder: Option<Arc<dyn StageRecorder>>,
    #[cfg(feature = "diagnostics")]
    stage_seq: AtomicU64,
}

impl Vexrs {
    pub fn builder() -> VexrsBuilder {
        VexrsBuilder::default()
    }

    pub fn model(&self) -> &PolicyModel {
        &self.model
    }

    pub fn credential_mode(&self) -> CredentialMode {
        self.credential_mode
    }

    pub fn authenticators(&self) -> &[Box<dyn Authenticator>] {
        &self.authenticators
    }

    pub fn resolver(&self) -> &dyn ContextResolver {
        self.resolver.as_ref()
    }

    pub fn event_sink(&self) -> &dyn SecurityEventSink {
        self.event_sink.as_ref()
    }

    pub fn emit_allow_events(&self) -> bool {
        self.emit_allow_events
    }

    pub fn idempotency_store(&self) -> &dyn IdempotencyStore {
        self.idempotency_store.as_ref()
    }

    pub fn rate_limiter(&self) -> &dyn RateLimiter {
        self.rate_limiter.as_ref()
    }

    pub fn trusted_proxies(&self) -> &TrustedProxies {
        &self.trusted_proxies
    }

    pub fn engine(&self) -> Option<&Arc<dyn AuthorizationEngine>> {
        self.engine.as_ref()
    }

    #[cfg(feature = "diagnostics")]
    pub(crate) fn record_stage(&self, stage: Stage, outcome: StageOutcome) {
        if let Some(recorder) = &self.stage_recorder {
            let seq = self.stage_seq.fetch_add(1, Ordering::Relaxed);
            recorder.record(StageRecord {
                stage,
                outcome,
                seq,
            });
        }
    }
}

#[derive(Default)]
pub struct VexrsBuilder {
    model: Option<PolicyModel>,
    options: ValidateOptions,
    authenticators: Vec<Box<dyn Authenticator>>,
    resolver: Option<Box<dyn ContextResolver>>,
    registered_services: Vec<String>,
    credential_mode: CredentialMode,
    event_sink: Option<Box<dyn SecurityEventSink>>,
    emit_allow_events: bool,
    idempotency_store: Option<Box<dyn IdempotencyStore>>,
    rate_limiter: Option<Box<dyn RateLimiter>>,
    trusted_proxies: TrustedProxies,
    engine: Option<Arc<dyn AuthorizationEngine>>,
    #[cfg(feature = "diagnostics")]
    stage_recorder: Option<Arc<dyn StageRecorder>>,
}

impl VexrsBuilder {
    /// Policy model produced by `vexrs-build` or `vexrs_policy::demo`.
    pub fn policy_model(mut self, model: PolicyModel) -> Self {
        self.model = Some(model);
        self
    }

    pub fn validate_options(mut self, options: ValidateOptions) -> Self {
        self.options = options;
        self
    }

    pub fn authenticator(mut self, authenticator: impl Authenticator + 'static) -> Self {
        self.authenticators.push(Box::new(authenticator));
        self
    }

    pub fn context_resolver(mut self, resolver: impl ContextResolver + 'static) -> Self {
        self.resolver = Some(Box::new(resolver));
        self
    }

    /// Nome completo do serviço registrado (`pacote.Servico`). Com tonic, vem de `NamedService::NAME`.
    pub fn service_name(mut self, name: impl Into<String>) -> Self {
        self.registered_services.push(name.into());
        self
    }

    pub fn credential_mode(mut self, mode: CredentialMode) -> Self {
        self.credential_mode = mode;
        self
    }

    pub fn event_sink(mut self, sink: impl SecurityEventSink + 'static) -> Self {
        self.event_sink = Some(Box::new(sink));
        self
    }

    pub fn emit_allow_events(mut self, emit: bool) -> Self {
        self.emit_allow_events = emit;
        self
    }

    pub fn idempotency_store(mut self, store: impl IdempotencyStore + 'static) -> Self {
        self.idempotency_store = Some(Box::new(store));
        self
    }

    pub fn rate_limiter(mut self, limiter: impl RateLimiter + 'static) -> Self {
        self.rate_limiter = Some(Box::new(limiter));
        self
    }

    /// Configura proxies confiáveis para extração de IP em políticas `BY_IP`.
    ///
    /// Por padrão ([`TrustedProxies::None`]), usa apenas o endereço da conexão
    /// (`remote_addr`) e ignora `x-forwarded-for` / `x-real-ip`.
    pub fn trusted_proxies(mut self, proxies: TrustedProxies) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Registra o motor de autorização plugável e ativa as invariantes opt-in I14–I18.
    pub fn engine(mut self, engine: impl AuthorizationEngine + 'static) -> Self {
        self.engine = Some(Arc::new(engine));
        self
    }

    /// Registra um coletor de etapas para diagnóstico no harness (disponível apenas com `diagnostics`).
    #[cfg(feature = "diagnostics")]
    pub fn stage_recorder(mut self, recorder: impl StageRecorder + 'static) -> Self {
        self.stage_recorder = Some(Arc::new(recorder));
        self
    }

    pub fn build(self) -> Result<Vexrs, BuildError> {
        let model = self
            .model
            .ok_or(BuildError::Missing("o modelo de política"))?;

        if model.schema_version != PolicyModel::CURRENT_SCHEMA_VERSION {
            return Err(BuildError::IncompatibleModelVersion {
                expected: PolicyModel::CURRENT_SCHEMA_VERSION,
                found: model.schema_version,
            });
        }

        let mut options = self.options;
        if self.engine.is_some() {
            options.engine_required = true;
        }
        let mut violations = validate(&model, &options);

        // I1 (boot): serviço registrado precisa existir no descriptor.
        for name in &self.registered_services {
            if !model.services.iter().any(|s| &s.full_name() == name) {
                violations.push(Violation {
                    invariant: Invariant::I1,
                    target: name.clone(),
                    message: "serviço registrado não existe no descriptor".to_string(),
                });
            }
        }

        // I10: autenticador para cada credencial exigida pela política.
        check_authenticators(&model, &self.authenticators, &mut violations);

        // I15: método com estágio ativo exige motor registrado e verificação do motor.
        match &self.engine {
            Some(engine) => {
                if let Err(engine_violations) = engine.verify(&model) {
                    violations.extend(engine_violations);
                }
            }
            None => check_no_active_engine_stage(&model, &mut violations),
        }

        if !violations.is_empty() {
            return Err(BuildError::Violations(violations));
        }

        let resolver = self
            .resolver
            .ok_or(BuildError::Missing("o `ContextResolver`"))?;

        Ok(Vexrs {
            model,
            authenticators: self.authenticators,
            resolver,
            credential_mode: self.credential_mode,
            event_sink: self
                .event_sink
                .unwrap_or_else(|| Box::new(TracingSecurityEventSink)),
            emit_allow_events: self.emit_allow_events,
            idempotency_store: self
                .idempotency_store
                .unwrap_or_else(|| Box::new(InMemoryIdempotencyStore::default())),
            rate_limiter: self
                .rate_limiter
                .unwrap_or_else(|| Box::new(InMemoryRateLimiter::default())),
            trusted_proxies: self.trusted_proxies,
            engine: self.engine,
            #[cfg(feature = "diagnostics")]
            stage_recorder: self.stage_recorder,
            #[cfg(feature = "diagnostics")]
            stage_seq: AtomicU64::new(0),
        })
    }
}

fn check_no_active_engine_stage(model: &PolicyModel, out: &mut Vec<Violation>) {
    for service in &model.services {
        for method in &service.methods {
            let Some(policy) = &method.policy else {
                continue;
            };
            let stage = effective_engine_stage(policy, service.policy.as_ref());
            if stage != EngineStage::Unspecified && stage != EngineStage::Off {
                out.push(Violation {
                    invariant: Invariant::I15,
                    target: service.method_full_name(method),
                    message: format!(
                        "método declara estágio `{}` mas nenhum `AuthorizationEngine` foi registrado",
                        stage.as_str()
                    ),
                });
            }
        }
    }
}

fn check_authenticators(
    model: &PolicyModel,
    authenticators: &[Box<dyn Authenticator>],
    out: &mut Vec<Violation>,
) {
    let mut need_bearer: Option<String> = None;
    let mut need_api_key: Option<String> = None;
    let mut need_scoped: Option<String> = None;

    for service in &model.services {
        let surface = service
            .policy
            .as_ref()
            .map(|p| p.surface)
            .unwrap_or(Surface::Unspecified);
        for method in &service.methods {
            let Some(policy) = &method.policy else {
                continue;
            };
            if policy.auth != Auth::Required {
                continue;
            }
            let name = service.method_full_name(method);
            match surface {
                Surface::Api | Surface::Admin => {
                    need_bearer.get_or_insert_with(|| name.clone());
                }
                Surface::Portal => {
                    need_scoped.get_or_insert_with(|| name.clone());
                }
                _ => {}
            }
            if policy.api_key == ApiKeyAccess::Allowed {
                need_api_key.get_or_insert_with(|| name.clone());
            }
        }
    }

    let has = |kind: CredentialKind| authenticators.iter().any(|a| a.kind() == kind);
    let mut require = |needed: Option<String>, kind: CredentialKind, label: &str| {
        if let Some(target) = needed {
            if !has(kind) {
                out.push(Violation {
                    invariant: Invariant::I10,
                    target,
                    message: format!("nenhum `Authenticator` {} registrado", label),
                });
            }
        }
    };
    require(need_bearer, CredentialKind::Bearer, "Bearer");
    require(need_api_key, CredentialKind::ApiKey, "ApiKey");
    require(need_scoped, CredentialKind::ScopedToken, "ScopedToken");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{DenyAllResolver, FakeAuthenticator};
    use vexrs_core::headers;
    use vexrs_policy::demo;

    fn bearer() -> FakeAuthenticator {
        FakeAuthenticator::new(CredentialKind::Bearer, "authorization")
    }

    fn api_key() -> FakeAuthenticator {
        FakeAuthenticator::new(CredentialKind::ApiKey, headers::API_KEY)
    }

    #[test]
    fn fails_without_policy_model() {
        let err = Vexrs::builder().build().err().unwrap();
        assert!(matches!(err, BuildError::Missing(_)));
    }

    #[test]
    fn builds_with_valid_model_and_authenticators() {
        let v = Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .service_name("app.api.notes.v1.NotesService")
            .build();
        assert!(v.is_ok());
    }

    #[test]
    fn refuses_to_boot_with_broken_model_and_lists_everything() {
        let err = Vexrs::builder()
            .policy_model(demo::broken_model())
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .build()
            .err()
            .unwrap();
        match err {
            BuildError::Violations(vs) => {
                let codes: Vec<Invariant> = vs.iter().map(|v| v.invariant).collect();
                assert!(codes.contains(&Invariant::I1));
                assert!(codes.contains(&Invariant::I7));
                assert!(codes.contains(&Invariant::I8));
            }
            other => panic!("esperava Violations, veio {:?}", other),
        }
    }

    #[test]
    fn i10_missing_api_key_authenticator() {
        let err = Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(bearer())
            .context_resolver(DenyAllResolver)
            .build()
            .err()
            .unwrap();
        match err {
            BuildError::Violations(vs) => {
                assert!(vs.iter().any(|v| v.invariant == Invariant::I10));
            }
            other => panic!("esperava Violations, veio {:?}", other),
        }
    }

    #[test]
    fn i1_registered_service_must_exist_in_descriptor() {
        let err = Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .service_name("app.api.ghost.v1.GhostService")
            .build()
            .err()
            .unwrap();
        assert!(matches!(err, BuildError::Violations(_)));
    }

    #[test]
    fn missing_resolver_is_reported() {
        let err = Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(bearer())
            .authenticator(api_key())
            .build()
            .err()
            .unwrap();
        assert!(matches!(err, BuildError::Missing(_)));
    }

    #[test]
    fn refuses_to_boot_with_incompatible_model_schema_version() {
        let mut stale = demo::valid_model();
        stale.schema_version = 1;
        let err = Vexrs::builder()
            .policy_model(stale)
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .build()
            .err()
            .unwrap();
        assert!(matches!(
            err,
            BuildError::IncompatibleModelVersion {
                expected: PolicyModel::CURRENT_SCHEMA_VERSION,
                found: 1,
            }
        ));
    }

    struct StubEngine {
        fail_verify: bool,
    }

    impl AuthorizationEngine for StubEngine {
        fn decide<'a>(
            &'a self,
            _query: &'a crate::engine::EngineQuery,
        ) -> crate::auth::BoxFuture<
            'a,
            Result<crate::engine::EngineDecision, crate::engine::EngineError>,
        > {
            Box::pin(async {
                Ok(crate::engine::EngineDecision::Allow {
                    determining: vec!["stub.allow".to_string()],
                })
            })
        }

        fn verify(&self, _model: &PolicyModel) -> Result<(), Vec<Violation>> {
            if self.fail_verify {
                Err(vec![Violation {
                    invariant: Invariant::I15,
                    target: "app.api.notes.v1.NotesService/ListNotes".to_string(),
                    message: "nenhuma política permit cobre o método".to_string(),
                }])
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn i15_active_engine_stage_without_registered_engine_fails_boot() {
        let mut model = demo::valid_model();
        model.services[0].methods[0].policy.as_mut().unwrap().engine =
            Some(vexrs_policy::EnginePolicy {
                stage: EngineStage::Gate,
                resource_type: String::new(),
            });

        let err = Vexrs::builder()
            .policy_model(model)
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .build()
            .err()
            .unwrap();

        match err {
            BuildError::Violations(vs) => {
                assert!(vs.iter().any(|v| v.invariant == Invariant::I15));
            }
            other => panic!("esperava Violations(I15), veio {:?}", other),
        }
    }

    #[test]
    fn registered_engine_enables_opt_in_invariants_and_runs_verify() {
        // `demo::valid_model()` não declara estágios de motor, então com engine ligado falha I14.
        let err = Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .engine(StubEngine { fail_verify: false })
            .build()
            .err()
            .unwrap();
        match err {
            BuildError::Violations(vs) => {
                assert!(vs.iter().any(|v| v.invariant == Invariant::I14));
            }
            other => panic!("esperava Violations(I14), veio {:?}", other),
        }

        // Com default_engine_stage = Off, engine.verify que falha ainda bloqueia o boot (I15).
        let mut model = demo::valid_model();
        model.services[0]
            .policy
            .as_mut()
            .unwrap()
            .default_engine_stage = EngineStage::Off;
        let err = Vexrs::builder()
            .policy_model(model.clone())
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .engine(StubEngine { fail_verify: true })
            .build()
            .err()
            .unwrap();
        match err {
            BuildError::Violations(vs) => {
                assert!(vs.iter().any(|v| v.invariant == Invariant::I15));
            }
            other => panic!("esperava Violations(I15), veio {:?}", other),
        }

        // Com verify OK, sobe normalmente e expõe o motor.
        let ok = Vexrs::builder()
            .policy_model(model)
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .engine(StubEngine { fail_verify: false })
            .build()
            .unwrap();
        assert!(ok.engine().is_some());
    }
}
