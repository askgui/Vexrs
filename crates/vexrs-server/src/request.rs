//! Extension trait on `tonic::Request<T>` for extracting verified [`AuthorizedState`].
//!
//! O handler nunca lê escopo ou ator do corpo da requisição: lê apenas do
//! [`AuthorizedState`] inserido pelo portão nas extensions da requisição.

use tonic::{Request, Status};
use vexrs_core::{
    Actor, AuthorizedState, OrganizationId, Role, ScopeError, TenantId, TenantScope, UserId,
};

use crate::engine::AuthzHandle;

fn map_scope_err(err: ScopeError) -> Status {
    Status::permission_denied(err.to_string())
}

fn state_from<T>(req: &Request<T>) -> Result<&AuthorizedState, Status> {
    req.extensions()
        .get::<AuthorizedState>()
        .ok_or_else(|| Status::unauthenticated("estado autorizado ausente na requisição"))
}

pub trait RequestExt {
    fn authorized_state(&self) -> Result<&AuthorizedState, Status>;
    fn actor(&self) -> Result<Actor, Status>;
    fn actor_user(&self) -> Result<UserId, Status>;
    fn tenant(&self) -> Result<TenantId, Status>;
    fn tenant_scope(&self) -> Result<TenantScope, Status>;
    fn organization(&self) -> Result<OrganizationId, Status>;
    fn role(&self) -> Result<Role, Status>;
    fn resource(&self) -> Result<&str, Status>;
    fn require_role(&self, min: Role) -> Result<(), Status>;
    fn authz(&self) -> Result<AuthzHandle, Status>;
}

impl<T> RequestExt for Request<T> {
    fn authorized_state(&self) -> Result<&AuthorizedState, Status> {
        state_from(self)
    }

    fn actor(&self) -> Result<Actor, Status> {
        Ok(state_from(self)?.actor())
    }

    fn actor_user(&self) -> Result<UserId, Status> {
        state_from(self)?
            .actor_user()
            .cloned()
            .map_err(map_scope_err)
    }

    fn tenant(&self) -> Result<TenantId, Status> {
        state_from(self)?.tenant().cloned().map_err(map_scope_err)
    }

    fn tenant_scope(&self) -> Result<TenantScope, Status> {
        state_from(self)?.tenant_scope().map_err(map_scope_err)
    }

    fn organization(&self) -> Result<OrganizationId, Status> {
        state_from(self)?
            .organization()
            .cloned()
            .map_err(map_scope_err)
    }

    fn role(&self) -> Result<Role, Status> {
        state_from(self)?.role().map_err(map_scope_err)
    }

    fn resource(&self) -> Result<&str, Status> {
        state_from(self)?.resource().map_err(map_scope_err)
    }

    fn require_role(&self, min: Role) -> Result<(), Status> {
        let role = self.role()?;
        if role.satisfies(min) {
            Ok(())
        } else {
            Err(Status::permission_denied("papel insuficiente"))
        }
    }

    fn authz(&self) -> Result<AuthzHandle, Status> {
        let _ = state_from(self)?;
        self.extensions()
            .get::<AuthzHandle>()
            .cloned()
            .ok_or_else(|| Status::internal("internal error"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Code;

    fn tenant_state() -> AuthorizedState {
        AuthorizedState::Tenant {
            tenant: TenantId::from_proto("ten_1").unwrap(),
            organization: OrganizationId::from_proto("org_1").unwrap(),
            actor: Actor::User(UserId::from_proto("usr_1").unwrap()),
            role: Role::Member,
        }
    }

    #[test]
    fn request_without_state_returns_unauthenticated() {
        let req = Request::new(());
        assert_eq!(req.tenant().unwrap_err().code(), Code::Unauthenticated);
        assert_eq!(
            req.organization().unwrap_err().code(),
            Code::Unauthenticated
        );
        assert_eq!(req.actor_user().unwrap_err().code(), Code::Unauthenticated);
        assert_eq!(req.actor().unwrap_err().code(), Code::Unauthenticated);
        assert_eq!(req.role().unwrap_err().code(), Code::Unauthenticated);
        assert_eq!(req.resource().unwrap_err().code(), Code::Unauthenticated);
        assert_eq!(
            req.require_role(Role::Member).unwrap_err().code(),
            Code::Unauthenticated
        );
    }

    #[test]
    fn tenant_request_exposes_scope_actor_and_role() {
        let mut req = Request::new(());
        req.extensions_mut().insert(tenant_state());

        assert_eq!(req.tenant().unwrap().as_str(), "ten_1");
        let scope = req.tenant_scope().unwrap();
        assert_eq!(scope.organization().as_str(), "org_1");
        assert_eq!(scope.tenant().as_str(), "ten_1");
        assert_eq!(req.organization().unwrap().as_str(), "org_1");
        assert_eq!(req.actor_user().unwrap().as_str(), "usr_1");
        assert_eq!(
            req.actor().unwrap(),
            Actor::User(UserId::from_proto("usr_1").unwrap())
        );
        assert_eq!(req.role().unwrap(), Role::Member);
        assert!(req.require_role(Role::Member).is_ok());
        assert_eq!(
            req.require_role(Role::Admin).unwrap_err().code(),
            Code::PermissionDenied
        );
    }

    #[test]
    fn missing_scope_returns_permission_denied() {
        let mut req = Request::new(());
        req.extensions_mut().insert(AuthorizedState::User {
            user: UserId::from_proto("usr_1").unwrap(),
        });

        assert_eq!(req.actor_user().unwrap().as_str(), "usr_1");
        assert_eq!(req.tenant().unwrap_err().code(), Code::PermissionDenied);
        assert_eq!(
            req.tenant_scope().unwrap_err().code(),
            Code::PermissionDenied
        );
        assert_eq!(req.role().unwrap_err().code(), Code::PermissionDenied);
    }

    #[test]
    fn resource_request_exposes_resource() {
        let mut req = Request::new(());
        req.extensions_mut().insert(AuthorizedState::Resource {
            resource: "inv_42".to_string(),
        });

        assert_eq!(req.resource().unwrap(), "inv_42");
        assert_eq!(
            req.actor().unwrap(),
            Actor::ResourceHolder {
                resource: "inv_42".to_string()
            }
        );
        assert_eq!(req.tenant().unwrap_err().code(), Code::PermissionDenied);
    }
}
