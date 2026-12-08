//! `Vexrs::builder()...build()`: boot-time policy and wiring verification.
//!
//! Roda as invariantes estáticas de `vexrs-policy` e as que dependem da configuração:
//! - I1 (parte do boot): todo serviço registrado existe no descriptor.
//! - I10: existe `Authenticator` para cada credencial que a política exige.

use std::fmt;
#[cfg(feature = "diagnostics")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use vexrs_policy::{
    effective_engine_stage, format_violations, validate, ApiKeyAccess, Auth, EngineStage,
    Invariant, PolicyModel, Surface, ValidateOptions, Violation,
};

use crate::auth::{Authenticator, ContextResolver, CredentialKind, CredentialMode};
#[cfg(feature = "diagnostics")]
use crate::diagnostics::{Stage, StageOutcome, StageRecord, StageRecorder};
use crate::engine::AuthorizationEngine;
use crate::events::{SecurityEventSink, TracingSecurityEventSink};
use crate::idempotency::{
    IdempotencyStore, InMemoryIdempotencyStore, DEFAULT_MAX_CACHED_RESPONSE_BYTES,
};
use crate::rate_limit::{InMemoryRateLimiter, RateLimiter, TrustedProxies};
use crate::role_cache::{CachedContextResolver, RoleCache, DEFAULT_ROLE_CACHE_TTL};
use crate::store::{DeploymentMode, StoreFailurePolicy};

#[derive(Debug)]
pub enum BuildError {
    /// Faltou configurar algo obrigatório.
    Missing(&'static str),
    /// Uma ou mais invariantes foram violadas. Todas são listadas.
    Violations(Vec<Violation>),
    /// Modelo de política incompatível (decoder de versão diferente da esperada).
    IncompatibleModelVersion { expected: u32, found: u32 },
    /// Implantação multi-instância configurada com stores em memória (por processo).
    InMemoryStoresInMultiInstance(Vec<&'static str>),
    /// Configuração de ambiente/builder inválida.
    InvalidConfiguration(String),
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
            BuildError::InMemoryStoresInMultiInstance(stores) => write!(
                f,
                "vexrs: implantação MultiInstance (ou VEXRS_REPLICAS > 1) recusa stores em memória por processo ({}); configure backends compartilhados",
                stores.join(", ")
            ),
            BuildError::InvalidConfiguration(msg) => write!(f, "vexrs: configuração inválida: {}", msg),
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
    role_cache: Option<Arc<dyn RoleCache>>,
    idempotency_failure_policy: StoreFailurePolicy,
    rate_limit_failure_policy: StoreFailurePolicy,
    max_idempotency_response_bytes: usize,
    deployment: DeploymentMode,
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

    pub fn role_cache(&self) -> Option<&Arc<dyn RoleCache>> {
        self.role_cache.as_ref()
    }

    pub fn idempotency_failure_policy(&self) -> StoreFailurePolicy {
        self.idempotency_failure_policy
    }

    pub fn rate_limit_failure_policy(&self) -> StoreFailurePolicy {
        self.rate_limit_failure_policy
    }

    pub fn max_idempotency_response_bytes(&self) -> usize {
        self.max_idempotency_response_bytes
    }

    pub fn deployment(&self) -> DeploymentMode {
        self.deployment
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
    role_cache: Option<Arc<dyn RoleCache>>,
    role_cache_ttl: Option<Duration>,
    role_cache_failure_policy: Option<StoreFailurePolicy>,
    idempotency_failure_policy: StoreFailurePolicy,
    rate_limit_failure_policy: StoreFailurePolicy,
    max_idempotency_response_bytes: Option<usize>,
    deployment: Option<DeploymentMode>,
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

    /// Registra um cache de papéis ([`RoleCache`]) envolvendo o [`ContextResolver`]
    /// configurado com [`CachedContextResolver`].
    pub fn role_cache(mut self, cache: impl RoleCache + 'static) -> Self {
        self.role_cache = Some(Arc::new(cache));
        self
    }

    /// Define o TTL do cache de papéis quando [`VexrsBuilder::role_cache`] é utilizado
    /// (padrão: 60 s; `Duration::ZERO` desativa o cache).
    pub fn role_cache_ttl(mut self, ttl: Duration) -> Self {
        self.role_cache_ttl = Some(ttl);
        self
    }

    /// Política de falha para [`RoleCache`] quando configurado via [`VexrsBuilder::role_cache`]
    /// (padrão: `FailOpen` no cache, recorrendo ao `ContextResolver` autoritativo).
    pub fn role_cache_failure_policy(mut self, policy: StoreFailurePolicy) -> Self {
        self.role_cache_failure_policy = Some(policy);
        self
    }

    /// Define a política de falha para `IdempotencyStore` e `RateLimiter` (padrão: `FailClosed`).
    pub fn store_failure_policy(mut self, policy: StoreFailurePolicy) -> Self {
        self.idempotency_failure_policy = policy;
        self.rate_limit_failure_policy = policy;
        self
    }

    /// Política de falha aplicada em erros de `IdempotencyStore` (padrão: `FailClosed`).
    pub fn idempotency_failure_policy(mut self, policy: StoreFailurePolicy) -> Self {
        self.idempotency_failure_policy = policy;
        self
    }

    /// Política de falha aplicada em erros de `RateLimiter` (padrão: `FailClosed`).
    pub fn rate_limit_failure_policy(mut self, policy: StoreFailurePolicy) -> Self {
        self.rate_limit_failure_policy = policy;
        self
    }

    /// Teto de bytes por resposta armazenada em `IdempotencyStore`
    /// (padrão: [`DEFAULT_MAX_CACHED_RESPONSE_BYTES`], 1 MiB).
    pub fn max_idempotency_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_idempotency_response_bytes = Some(max_bytes);
        self
    }

    /// Define a topologia de implantação verificada no boot ([`DeploymentMode`]).
    pub fn deployment(mut self, mode: DeploymentMode) -> Self {
        self.deployment = Some(mode);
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

        let raw_resolver = self
            .resolver
            .ok_or(BuildError::Missing("o `ContextResolver`"))?;

        let idempotency_store = self
            .idempotency_store
            .unwrap_or_else(|| Box::new(InMemoryIdempotencyStore::default()));
        let rate_limiter = self
            .rate_limiter
            .unwrap_or_else(|| Box::new(InMemoryRateLimiter::default()));

        let role_cache = self.role_cache;
        let resolver: Box<dyn ContextResolver> = match role_cache.clone() {
            Some(cache) => Box::new(
                CachedContextResolver::with_cache_and_ttl(
                    raw_resolver,
                    cache,
                    self.role_cache_ttl.unwrap_or(DEFAULT_ROLE_CACHE_TTL),
                )
                .with_failure_policy(
                    self.role_cache_failure_policy
                        .unwrap_or(StoreFailurePolicy::FailOpen),
                ),
            ),
            None => raw_resolver,
        };

        let env_replicas = std::env::var("VEXRS_REPLICAS").ok();
        let deployment = resolve_deployment_from(self.deployment, env_replicas.as_deref())?;
        if deployment == DeploymentMode::MultiInstance {
            let mut non_shared = Vec::new();
            if !idempotency_store.is_shared() {
                non_shared.push("IdempotencyStore");
            }
            if !rate_limiter.is_shared() {
                non_shared.push("RateLimiter");
            }
            if resolver.uses_in_memory_cache() {
                non_shared.push("RoleCache");
            }
            if !non_shared.is_empty() {
                return Err(BuildError::InMemoryStoresInMultiInstance(non_shared));
            }
        }

        Ok(Vexrs {
            model,
            authenticators: self.authenticators,
            resolver,
            credential_mode: self.credential_mode,
            event_sink: self
                .event_sink
                .unwrap_or_else(|| Box::new(TracingSecurityEventSink)),
            emit_allow_events: self.emit_allow_events,
            idempotency_store,
            rate_limiter,
            role_cache,
            idempotency_failure_policy: self.idempotency_failure_policy,
            rate_limit_failure_policy: self.rate_limit_failure_policy,
            max_idempotency_response_bytes: self
                .max_idempotency_response_bytes
                .unwrap_or(DEFAULT_MAX_CACHED_RESPONSE_BYTES),
            deployment,
            trusted_proxies: self.trusted_proxies,
            engine: self.engine,
            #[cfg(feature = "diagnostics")]
            stage_recorder: self.stage_recorder,
            #[cfg(feature = "diagnostics")]
            stage_seq: AtomicU64::new(0),
        })
    }
}

fn resolve_deployment_from(
    configured: Option<DeploymentMode>,
    env_replicas: Option<&str>,
) -> Result<DeploymentMode, BuildError> {
    if configured == Some(DeploymentMode::MultiInstance) {
        return Ok(DeploymentMode::MultiInstance);
    }
    if let Some(raw) = env_replicas.map(str::trim).filter(|s| !s.is_empty()) {
        let replicas: usize = raw.parse().map_err(|_| {
            BuildError::InvalidConfiguration(format!(
                "VEXRS_REPLICAS=`{}` deve ser um inteiro positivo",
                raw
            ))
        })?;
        if replicas == 0 {
            return Err(BuildError::InvalidConfiguration(
                "VEXRS_REPLICAS deve ser >= 1".to_string(),
            ));
        }
        if replicas > 1 {
            return Ok(DeploymentMode::MultiInstance);
        }
    }
    Ok(configured.unwrap_or(DeploymentMode::SingleInstance))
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

    #[test]
    fn multi_instance_deployment_rejects_in_memory_stores_and_accepts_shared() {
        use crate::idempotency::{
            CachedResponse, IdempotencyKey, IdempotencyLookup, OwnershipToken,
        };
        use crate::rate_limit::{RateLimitDecision, RateLimiter};
        use crate::role_cache::{InMemoryRoleCache, RoleCacheKey};
        use crate::store::StoreError;

        struct SharedIdem;
        impl IdempotencyStore for SharedIdem {
            fn is_shared(&self) -> bool {
                true
            }
            fn acquire<'a>(
                &'a self,
                _key: &'a IdempotencyKey,
            ) -> crate::auth::BoxFuture<'a, Result<IdempotencyLookup, StoreError>> {
                Box::pin(async { Ok(IdempotencyLookup::Acquired(OwnershipToken::new("t"))) })
            }
            fn complete<'a>(
                &'a self,
                _key: &'a IdempotencyKey,
                _token: &'a OwnershipToken,
                _response: CachedResponse,
            ) -> crate::auth::BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Ok(()) })
            }
            fn release<'a>(
                &'a self,
                _key: &'a IdempotencyKey,
                _token: &'a OwnershipToken,
            ) -> crate::auth::BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Ok(()) })
            }
        }

        struct SharedRate;
        impl RateLimiter for SharedRate {
            fn is_shared(&self) -> bool {
                true
            }
            fn check_and_record<'a>(
                &'a self,
                _bucket_key: &'a str,
                _limit: &'a vexrs_policy::RateLimit,
            ) -> crate::auth::BoxFuture<'a, Result<RateLimitDecision, StoreError>> {
                Box::pin(async { Ok(RateLimitDecision::Allowed) })
            }
        }

        struct SharedRoleCache;
        impl RoleCache for SharedRoleCache {
            fn is_shared(&self) -> bool {
                true
            }
            fn get<'a>(
                &'a self,
                _key: &'a RoleCacheKey,
            ) -> crate::auth::BoxFuture<'a, Result<Option<vexrs_core::AuthorizedState>, StoreError>>
            {
                Box::pin(async { Ok(None) })
            }
            fn put<'a>(
                &'a self,
                _key: RoleCacheKey,
                _state: vexrs_core::AuthorizedState,
                _ttl: Duration,
            ) -> crate::auth::BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Ok(()) })
            }
            fn invalidate_user<'a>(
                &'a self,
                _user_id: &'a str,
            ) -> crate::auth::BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Ok(()) })
            }
            fn invalidate_org<'a>(
                &'a self,
                _org_id: &'a str,
            ) -> crate::auth::BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Ok(()) })
            }
        }

        // Default InMemory* stores devem ser recusados em MultiInstance.
        let err = Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .role_cache(InMemoryRoleCache::default())
            .deployment(DeploymentMode::MultiInstance)
            .build()
            .err()
            .unwrap();
        match err {
            BuildError::InMemoryStoresInMultiInstance(stores) => {
                assert!(stores.contains(&"IdempotencyStore"));
                assert!(stores.contains(&"RateLimiter"));
                assert!(stores.contains(&"RoleCache"));
            }
            other => panic!("esperava InMemoryStoresInMultiInstance, veio {:?}", other),
        }

        // Com todos os stores compartilhados, sobe normalmente.
        let ok = Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(bearer())
            .authenticator(api_key())
            .context_resolver(DenyAllResolver)
            .idempotency_store(SharedIdem)
            .rate_limiter(SharedRate)
            .role_cache(SharedRoleCache)
            .deployment(DeploymentMode::MultiInstance)
            .build()
            .unwrap();
        assert_eq!(ok.deployment(), DeploymentMode::MultiInstance);
        assert!(ok.role_cache().is_some());
    }

    #[test]
    fn resolve_deployment_detects_vexrs_replicas() {
        assert_eq!(
            resolve_deployment_from(None, None).unwrap(),
            DeploymentMode::SingleInstance
        );
        assert_eq!(
            resolve_deployment_from(None, Some("1")).unwrap(),
            DeploymentMode::SingleInstance
        );
        assert_eq!(
            resolve_deployment_from(None, Some("2")).unwrap(),
            DeploymentMode::MultiInstance
        );
        assert!(matches!(
            resolve_deployment_from(None, Some("0")),
            Err(BuildError::InvalidConfiguration(_))
        ));
        assert!(matches!(
            resolve_deployment_from(None, Some("abc")),
            Err(BuildError::InvalidConfiguration(_))
        ));
    }
}
