//! Construtores tipados de UIDs Cedar (proibido `format!` + `parse`).

use std::str::FromStr;

use cedar_policy::{EntityId, EntityTypeName, EntityUid};
use vexrs_core::{OrganizationId, TenantId, UserId};

use crate::error::CedarBuildError;

pub const TYPE_GLOBAL: &str = "Vexrs::Global";
pub const TYPE_ORGANIZATION: &str = "Vexrs::Organization";
pub const TYPE_TENANT: &str = "Vexrs::Tenant";
pub const TYPE_SCOPED_RESOURCE: &str = "Vexrs::ScopedResource";
pub const TYPE_USER: &str = "Vexrs::User";
pub const TYPE_API_KEY: &str = "Vexrs::ApiKey";
pub const TYPE_RESOURCE_HOLDER: &str = "Vexrs::ResourceHolder";
pub const TYPE_SERVICE: &str = "Vexrs::Service";
pub const TYPE_ACTION: &str = "Vexrs::Action";

/// Analisa apenas o nome de tipo Cedar (nunca concatena IDs de usuário).
pub fn entity_type_name(raw: &str) -> Result<EntityTypeName, CedarBuildError> {
    EntityTypeName::from_str(raw).map_err(|e| {
        CedarBuildError::InvalidConfig(format!("tipo de entidade Cedar inválido `{}`: {}", raw, e))
    })
}

/// Constrói [`EntityUid`] via componente tipado (`EntityTypeName` + `EntityId::new`), imune a injeção.
pub fn make_uid(type_name: &EntityTypeName, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(type_name.clone(), EntityId::new(id))
}

pub fn make_uid_str(type_name: &str, id: &str) -> Result<EntityUid, CedarBuildError> {
    let ty = entity_type_name(type_name)?;
    Ok(make_uid(&ty, id))
}

pub fn global_root_uid() -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_GLOBAL).expect("Vexrs::Global é nome de tipo válido");
    make_uid(&ty, "root")
}

pub fn organization_uid(id: &OrganizationId) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_ORGANIZATION)
        .expect("Vexrs::Organization é nome de tipo válido");
    make_uid(&ty, id.as_str())
}

pub fn tenant_uid(id: &TenantId) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_TENANT).expect("Vexrs::Tenant é nome de tipo válido");
    make_uid(&ty, id.as_str())
}

pub fn scoped_resource_uid(id: &str) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_SCOPED_RESOURCE)
        .expect("Vexrs::ScopedResource é nome de tipo válido");
    make_uid(&ty, id)
}

pub fn user_uid(id: &UserId) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_USER).expect("Vexrs::User é nome de tipo válido");
    make_uid(&ty, id.as_str())
}

pub fn api_key_uid(id: &str) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_API_KEY).expect("Vexrs::ApiKey é nome de tipo válido");
    make_uid(&ty, id)
}

pub fn resource_holder_uid(id: &str) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_RESOURCE_HOLDER)
        .expect("Vexrs::ResourceHolder é nome de tipo válido");
    make_uid(&ty, id)
}

pub fn service_uid(name: &str) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_SERVICE).expect("Vexrs::Service é nome de tipo válido");
    make_uid(&ty, name)
}

pub fn action_uid(action_id: &str) -> EntityUid {
    let ty = EntityTypeName::from_str(TYPE_ACTION).expect("Vexrs::Action é nome de tipo válido");
    make_uid(&ty, action_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_uid_constructors_prevent_injection_with_special_characters() {
        let hostile = "usr_1\"; permit(principal, action, resource); //";
        let uid = api_key_uid(hostile);
        assert_eq!(uid.type_name().to_string(), TYPE_API_KEY);
        assert_eq!(uid.id().unescaped(), hostile);

        let colon = "org::nested\"quote";
        let sc = scoped_resource_uid(colon);
        assert_eq!(sc.type_name().to_string(), TYPE_SCOPED_RESOURCE);
        assert_eq!(sc.id().unescaped(), colon);
    }
}
