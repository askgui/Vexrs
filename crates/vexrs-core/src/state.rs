//! Estado autorizado: resultado de autenticação + resolução de contexto (spec §2.5).
//!
//! O handler obtém escopo e ator **apenas** daqui, nunca do corpo da requisição.

use crate::{OrganizationId, Role, TenantId, UserId};
use std::fmt;

/// Quem está agindo (auditoria e idempotência).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    User(UserId),
    ApiKey { id: String },
    ResourceHolder { resource: String },
    Service { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizedState {
    Tenant {
        tenant: TenantId,
        organization: OrganizationId,
        actor: Actor,
        role: Role,
    },
    Organization {
        organization: OrganizationId,
        user: UserId,
        role: Role,
    },
    User {
        user: UserId,
    },
    Resource {
        resource: String,
    },
    Service {
        name: String,
    },
}

/// Escopo de tenant opaco: só pode ser construído a partir de [`AuthorizedState`] (spec §7.11).
///
/// Código da aplicação não consegue instanciar este tipo diretamente:
/// ```compile_fail
/// use vexrs_core::{OrganizationId, TenantId, TenantScope};
/// let s = TenantScope {
///     organization: OrganizationId::from_proto("acme").unwrap(),
///     tenant: TenantId::from_proto("prod").unwrap(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TenantScope {
    organization: OrganizationId,
    tenant: TenantId,
}

impl TenantScope {
    pub fn organization(&self) -> &OrganizationId {
        &self.organization
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    pub fn as_pair(&self) -> (&OrganizationId, &TenantId) {
        (&self.organization, &self.tenant)
    }
}

/// O estado autorizado não tem o escopo pedido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeError {
    pub wanted: &'static str,
    pub state: &'static str,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "escopo `{}` indisponível no estado autorizado `{}`",
            self.wanted, self.state
        )
    }
}

impl std::error::Error for ScopeError {}

impl AuthorizedState {
    pub fn kind(&self) -> &'static str {
        match self {
            AuthorizedState::Tenant { .. } => "tenant",
            AuthorizedState::Organization { .. } => "organization",
            AuthorizedState::User { .. } => "user",
            AuthorizedState::Resource { .. } => "resource",
            AuthorizedState::Service { .. } => "service",
        }
    }

    fn missing(&self, wanted: &'static str) -> ScopeError {
        ScopeError {
            wanted,
            state: self.kind(),
        }
    }

    pub fn tenant(&self) -> Result<&TenantId, ScopeError> {
        match self {
            AuthorizedState::Tenant { tenant, .. } => Ok(tenant),
            other => Err(other.missing("tenant")),
        }
    }

    pub fn organization(&self) -> Result<&OrganizationId, ScopeError> {
        match self {
            AuthorizedState::Tenant { organization, .. }
            | AuthorizedState::Organization { organization, .. } => Ok(organization),
            other => Err(other.missing("organization")),
        }
    }

    pub fn actor_user(&self) -> Result<&UserId, ScopeError> {
        match self {
            AuthorizedState::Organization { user, .. } | AuthorizedState::User { user } => Ok(user),
            AuthorizedState::Tenant {
                actor: Actor::User(user),
                ..
            } => Ok(user),
            other => Err(other.missing("actor_user")),
        }
    }

    pub fn role(&self) -> Result<Role, ScopeError> {
        match self {
            AuthorizedState::Tenant { role, .. } | AuthorizedState::Organization { role, .. } => {
                Ok(*role)
            }
            other => Err(other.missing("role")),
        }
    }

    pub fn actor(&self) -> Actor {
        match self {
            AuthorizedState::Tenant { actor, .. } => actor.clone(),
            AuthorizedState::Organization { user, .. } | AuthorizedState::User { user } => {
                Actor::User(user.clone())
            }
            AuthorizedState::Resource { resource } => Actor::ResourceHolder {
                resource: resource.clone(),
            },
            AuthorizedState::Service { name } => Actor::Service { name: name.clone() },
        }
    }

    pub fn resource(&self) -> Result<&str, ScopeError> {
        match self {
            AuthorizedState::Resource { resource } => Ok(resource.as_str()),
            other => Err(other.missing("resource")),
        }
    }

    pub fn tenant_scope(&self) -> Result<TenantScope, ScopeError> {
        match self {
            AuthorizedState::Tenant {
                organization,
                tenant,
                ..
            } => Ok(TenantScope {
                organization: organization.clone(),
                tenant: tenant.clone(),
            }),
            other => Err(other.missing("tenant")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant_state() -> AuthorizedState {
        AuthorizedState::Tenant {
            tenant: TenantId::from_proto("prod").unwrap(),
            organization: OrganizationId::from_proto("acme").unwrap(),
            actor: Actor::User(UserId::from_proto("usr_1").unwrap()),
            role: Role::Member,
        }
    }

    #[test]
    fn tenant_state_exposes_all_scopes() {
        let s = tenant_state();
        assert_eq!(s.tenant().unwrap().as_str(), "prod");
        assert_eq!(s.organization().unwrap().as_str(), "acme");
        assert_eq!(s.actor_user().unwrap().as_str(), "usr_1");
        assert_eq!(s.role().unwrap(), Role::Member);
        let scope = s.tenant_scope().unwrap();
        assert_eq!(scope.organization().as_str(), "acme");
        assert_eq!(scope.tenant().as_str(), "prod");
    }

    #[test]
    fn user_state_has_no_tenant() {
        let s = AuthorizedState::User {
            user: UserId::from_proto("usr_1").unwrap(),
        };
        let err = s.tenant().unwrap_err();
        assert_eq!(err.wanted, "tenant");
        assert_eq!(err.state, "user");
        assert!(s.role().is_err());
    }

    #[test]
    fn api_key_actor_has_no_user() {
        let s = AuthorizedState::Tenant {
            tenant: TenantId::from_proto("prod").unwrap(),
            organization: OrganizationId::from_proto("acme").unwrap(),
            actor: Actor::ApiKey { id: "key_1".into() },
            role: Role::Member,
        };
        assert!(s.actor_user().is_err());
        assert_eq!(s.actor(), Actor::ApiKey { id: "key_1".into() });
    }

    #[test]
    fn resource_state_exposes_resource_and_actor() {
        let s = AuthorizedState::Resource {
            resource: "inv_123".into(),
        };
        assert_eq!(s.resource().unwrap(), "inv_123");
        assert_eq!(
            s.actor(),
            Actor::ResourceHolder {
                resource: "inv_123".into()
            }
        );
        assert!(s.tenant().is_err());
    }
}
