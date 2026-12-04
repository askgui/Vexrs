//! Eventos estruturados de decisão de segurança (spec §7.12, ADR-022).
//!
//! Cada decisão do portão gera um [`SecurityEvent`] com `reason_code` interno estável.
//! Regra: eventos **nunca** contêm tokens, chaves, senhas ou corpo da requisição.

use vexrs_core::{Actor, AuthorizedState};
use vexrs_policy::{MinRole, Scope, Surface};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonCode {
    Unauthenticated,
    CredentialConflict,
    NotAMember,
    InsufficientRole,
    ApiKeyDenied,
    SurfaceMismatch,
    RateLimited,
    IdempotencyConflict,
    PolicyMissing,
}

impl ReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ReasonCode::Unauthenticated => "UNAUTHENTICATED",
            ReasonCode::CredentialConflict => "CREDENTIAL_CONFLICT",
            ReasonCode::NotAMember => "NOT_A_MEMBER",
            ReasonCode::InsufficientRole => "INSUFFICIENT_ROLE",
            ReasonCode::ApiKeyDenied => "API_KEY_DENIED",
            ReasonCode::SurfaceMismatch => "SURFACE_MISMATCH",
            ReasonCode::RateLimited => "RATE_LIMITED",
            ReasonCode::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            ReasonCode::PolicyMissing => "POLICY_MISSING",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    pub decision: Decision,
    pub reason_code: Option<ReasonCode>,
    pub layer: &'static str,
    pub method: String,
    pub surface: Option<Surface>,
    pub scope: Option<Scope>,
    pub required_role: Option<MinRole>,
    pub actor_kind: Option<&'static str>,
    pub actor_id: Option<String>,
    pub tenant_id: Option<String>,
}

impl SecurityEvent {
    /// Preenche `actor_kind`, `actor_id` e `tenant_id` a partir do estado autorizado (apenas IDs opacos).
    pub fn with_state(mut self, state: &AuthorizedState) -> Self {
        let actor = state.actor();
        let (kind, id) = match &actor {
            Actor::User(u) => ("User", u.as_str().to_string()),
            Actor::ApiKey { id } => ("ApiKey", id.clone()),
            Actor::ResourceHolder { resource } => ("ResourceHolder", resource.clone()),
            Actor::Service { name } => ("Service", name.clone()),
        };
        self.actor_kind = Some(kind);
        self.actor_id = Some(id);
        self.tenant_id = state.tenant().ok().map(|t| t.as_str().to_string());
        self
    }
}

pub trait SecurityEventSink: Send + Sync {
    fn emit(&self, event: &SecurityEvent);
}

/// Sink padrão: emite eventos estruturados via `tracing`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingSecurityEventSink;

impl SecurityEventSink for TracingSecurityEventSink {
    fn emit(&self, event: &SecurityEvent) {
        match event.decision {
            Decision::Deny => tracing::warn!(
                event = "authorization.decision",
                decision = event.decision.as_str(),
                reason_code = event.reason_code.map(ReasonCode::as_str).unwrap_or(""),
                layer = event.layer,
                method = %event.method,
                surface = event.surface.map(Surface::as_str).unwrap_or(""),
                scope = event.scope.map(Scope::as_str).unwrap_or(""),
                required_role = event.required_role.map(MinRole::as_str).unwrap_or(""),
                actor_kind = event.actor_kind.unwrap_or(""),
                actor_id = event.actor_id.as_deref().unwrap_or(""),
                tenant_id = event.tenant_id.as_deref().unwrap_or(""),
                "requisição negada pelo portão"
            ),
            Decision::Allow => tracing::info!(
                event = "authorization.decision",
                decision = event.decision.as_str(),
                layer = event.layer,
                method = %event.method,
                surface = event.surface.map(Surface::as_str).unwrap_or(""),
                scope = event.scope.map(Scope::as_str).unwrap_or(""),
                actor_kind = event.actor_kind.unwrap_or(""),
                actor_id = event.actor_id.as_deref().unwrap_or(""),
                tenant_id = event.tenant_id.as_deref().unwrap_or(""),
                "requisição autorizada pelo portão"
            ),
        }
    }
}
