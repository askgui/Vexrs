//! `Vexrs::builder()...build()`: a verificação no boot (spec §8).
//!
//! Roda as invariantes estáticas de `vexrs-policy` e as que dependem da configuração:
//! - I1 (parte do boot): todo serviço registrado existe no descriptor.
//! - I10: existe `Authenticator` para cada credencial que a política exige.

use std::fmt;

use vexrs_policy::{
    format_violations, validate, ApiKeyAccess, Auth, Invariant, PolicyModel, Surface,
    ValidateOptions, Violation,
};

use crate::auth::{Authenticator, ContextResolver, CredentialKind, CredentialMode};
use crate::events::{SecurityEventSink, TracingSecurityEventSink};
use crate::idempotency::{IdempotencyStore, InMemoryIdempotencyStore};
use crate::rate_limit::{InMemoryRateLimiter, RateLimiter};

#[derive(Debug)]
pub enum BuildError {
    /// Faltou configurar algo obrigatório.
    Missing(&'static str),
    /// Uma ou mais invariantes foram violadas. Todas são listadas.
    Violations(Vec<Violation>),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::Missing(what) => {
                write!(f, "vexrs: configuração incompleta: falta {}", what)
            }
            BuildError::Violations(vs) => write!(f, "{}", format_violations(vs)),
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
}

impl VexrsBuilder {
    /// Modelo de política. Vem do `vexrs-build` (protótipo da §8) ou de `vexrs_policy::demo`.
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

    pub fn build(self) -> Result<Vexrs, BuildError> {
        let model = self
            .model
            .ok_or(BuildError::Missing("o modelo de política"))?;

        let mut violations = validate(&model, &self.options);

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
        })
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
}
