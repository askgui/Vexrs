//! Engine-neutral authorization interface (`AuthorizationEngine`, `EngineQuery`, `EngineDecision`).
//!
//! O `vexrs-server` não conhece `cedar-policy`: qualquer motor plugável (ex.: `vexrs-cedar`)
//! implementa [`AuthorizationEngine`]. O [`EngineQuery`] tem campos privados e só pode ser
//! construído dentro de `vexrs-server` a partir do [`AuthorizedState`] e do [`PolicyModel`].

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use vexrs_core::{Actor, AuthorizedState};
use vexrs_policy::{PolicyModel, Scope, Surface, Violation};

use crate::auth::BoxFuture;

/// Estágio em que uma consulta ao motor é executada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineQueryStage {
    Gate,
    Resource,
}

impl EngineQueryStage {
    pub fn layer_name(self) -> &'static str {
        match self {
            EngineQueryStage::Gate => "engine:gate",
            EngineQueryStage::Resource => "engine:resource",
        }
    }
}

/// Tipo de credencial derivado exclusivamente do [`AuthorizedState`] verificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineCredential {
    Bearer,
    ApiKey,
    ScopedToken,
    Service,
}

impl EngineCredential {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineCredential::Bearer => "Bearer",
            EngineCredential::ApiKey => "ApiKey",
            EngineCredential::ScopedToken => "ScopedToken",
            EngineCredential::Service => "Service",
        }
    }

    pub fn from_state(state: &AuthorizedState) -> Self {
        match state {
            AuthorizedState::Service { .. } => EngineCredential::Service,
            AuthorizedState::Resource { .. } => EngineCredential::ScopedToken,
            AuthorizedState::Organization { .. } | AuthorizedState::User { .. } => {
                EngineCredential::Bearer
            }
            AuthorizedState::Tenant { actor, .. } => match actor {
                Actor::User(_) => EngineCredential::Bearer,
                Actor::ApiKey { .. } => EngineCredential::ApiKey,
                Actor::ResourceHolder { .. } => EngineCredential::ScopedToken,
                Actor::Service { .. } => EngineCredential::Service,
            },
        }
    }
}

/// Decisão devolvida por um [`AuthorizationEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineDecision {
    Allow { determining: Vec<String> },
    Deny { determining: Vec<String> },
}

/// Erro interno do motor; resulta sempre em negação fechada (`ENGINE_ERROR` / `Internal`).
///
/// A mensagem interna é apenas para diagnóstico interno/local e nunca deve ser enviada ao cliente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineError {
    pub message: String,
}

impl EngineError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EngineError {}

/// Modo de aplicação da decisão do motor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineEnforcement {
    #[default]
    Enforce,
    Shadow,
}

/// Código gRPC devolvido quando uma decisão do motor nega acesso a um recurso.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DenyAs {
    #[default]
    PermissionDenied,
    NotFound,
}

/// Consulta opaca passada ao [`AuthorizationEngine`].
///
/// Código fora de `vexrs-server` não consegue instanciar este tipo diretamente:
/// ```compile_fail
/// use vexrs_core::{AuthorizedState, UserId};
/// use vexrs_policy::{Scope, Surface};
/// use vexrs_server::engine::{EngineCredential, EngineQuery, EngineQueryStage};
/// let q = EngineQuery {
///     stage: EngineQueryStage::Gate,
///     method: "app.api.notes.v1.NotesService/ExportNotes".to_string(),
///     state: AuthorizedState::User { user: UserId::from_proto("usr_1").unwrap() },
///     surface: Surface::Api,
///     scope: Scope::User,
///     credential: EngineCredential::Bearer,
///     read_only: false,
///     request_time_secs: 0,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineQuery {
    stage: EngineQueryStage,
    method: String,
    state: AuthorizedState,
    surface: Surface,
    scope: Scope,
    credential: EngineCredential,
    read_only: bool,
    request_time_secs: i64,
}

impl EngineQuery {
    pub(crate) fn for_gate(
        method: impl Into<String>,
        state: AuthorizedState,
        surface: Surface,
        scope: Scope,
        read_only: bool,
    ) -> Self {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let credential = EngineCredential::from_state(&state);
        Self {
            stage: EngineQueryStage::Gate,
            method: method.into(),
            state,
            surface,
            scope,
            credential,
            read_only,
            request_time_secs: now_secs,
        }
    }

    pub fn stage(&self) -> EngineQueryStage {
        self.stage
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn state(&self) -> &AuthorizedState {
        &self.state
    }

    pub fn surface(&self) -> Surface {
        self.surface
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn credential(&self) -> EngineCredential {
        self.credential
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn request_time_secs(&self) -> i64 {
        self.request_time_secs
    }
}

/// Trait neutro para motores de autorização plugáveis (ADR-030).
pub trait AuthorizationEngine: Send + Sync {
    fn decide<'a>(
        &'a self,
        query: &'a EngineQuery,
    ) -> BoxFuture<'a, Result<EngineDecision, EngineError>>;

    /// Chamado no boot para validar cobertura/schema/políticas (I15/I17).
    fn verify(&self, model: &PolicyModel) -> Result<(), Vec<Violation>>;

    /// Hash SHA-256 (hex) do snapshot de políticas ativo, quando aplicável.
    fn policy_hash(&self) -> Option<String> {
        None
    }

    /// Modo de aplicação (`Enforce` por padrão; `Shadow` registra sem bloquear).
    fn enforcement(&self) -> EngineEnforcement {
        EngineEnforcement::Enforce
    }

    /// Mapeamento de negação para `RESOURCE` (`PermissionDenied` ou `NotFound`).
    fn resource_deny_as(&self, _method: &str) -> DenyAs {
        DenyAs::PermissionDenied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_core::{OrganizationId, Role, TenantId, UserId};

    #[test]
    fn credential_mapping_covers_all_authorized_states() {
        let org = OrganizationId::from_proto("org_1").unwrap();
        let ten = TenantId::from_proto("ten_1").unwrap();
        let usr = UserId::from_proto("usr_1").unwrap();

        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Tenant {
                tenant: ten.clone(),
                organization: org.clone(),
                actor: Actor::User(usr.clone()),
                role: Role::Member,
            }),
            EngineCredential::Bearer
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Tenant {
                tenant: ten,
                organization: org.clone(),
                actor: Actor::ApiKey {
                    id: "key_1".to_string()
                },
                role: Role::Member,
            }),
            EngineCredential::ApiKey
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Organization {
                organization: org,
                user: usr.clone(),
                role: Role::Admin,
            }),
            EngineCredential::Bearer
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::User { user: usr }),
            EngineCredential::Bearer
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Resource {
                resource: "doc_1".to_string(),
            }),
            EngineCredential::ScopedToken
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Service {
                name: "worker".to_string(),
            }),
            EngineCredential::Service
        );
    }

    #[test]
    fn engine_query_exposes_verified_server_fields() {
        let state = AuthorizedState::User {
            user: UserId::from_proto("usr_1").unwrap(),
        };
        let q = EngineQuery::for_gate(
            "app.api.notes.v1.NotesService/ExportNotes",
            state.clone(),
            Surface::Api,
            Scope::User,
            true,
        );
        assert_eq!(q.stage(), EngineQueryStage::Gate);
        assert_eq!(q.method(), "app.api.notes.v1.NotesService/ExportNotes");
        assert_eq!(q.state(), &state);
        assert_eq!(q.surface(), Surface::Api);
        assert_eq!(q.scope(), Scope::User);
        assert_eq!(q.credential(), EngineCredential::Bearer);
        assert!(q.read_only());
        assert!(q.request_time_secs() > 0);
    }
}
