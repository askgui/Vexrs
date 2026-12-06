//! Mapeamento exaustivo de [`AuthorizedState`] e [`Actor`] para entidades Cedar.

use std::collections::{HashMap, HashSet};

use cedar_policy::{Entity, EntityUid, RestrictedExpression};
use vexrs_core::{Actor, AuthorizedState, Role};
use vexrs_server::EngineError;

use crate::uid;

/// Anexos opcionais de perfil vindos de um [`crate::EntityProvider`].
#[derive(Debug, Clone, Default)]
pub struct ProfileRefs {
    pub tenant_profile: Option<EntityUid>,
    pub user_profile: Option<EntityUid>,
}

/// Resultado do mapeamento de um [`AuthorizedState`] para entidades Cedar.
#[derive(Debug, Clone)]
pub struct MappedPrincipal {
    pub principal_uid: EntityUid,
    pub scope_uid: EntityUid,
    pub entities: Vec<Entity>,
}

fn role_meta(role: Role) -> (&'static str, i64) {
    match role {
        Role::Member => ("MEMBER", 1),
        Role::Admin => ("ADMIN_ROLE", 2),
        Role::PlatformAdmin => ("PLATFORM_ADMIN", 3),
    }
}

fn build_actor_attrs(
    role: Role,
    tenant: Option<EntityUid>,
    organization: Option<EntityUid>,
    profile: Option<EntityUid>,
) -> HashMap<String, RestrictedExpression> {
    let (role_str, role_rank) = role_meta(role);
    let mut attrs = HashMap::new();
    attrs.insert(
        "role".to_string(),
        RestrictedExpression::new_string(role_str.to_string()),
    );
    attrs.insert(
        "role_rank".to_string(),
        RestrictedExpression::new_long(role_rank),
    );
    if let Some(t) = tenant {
        attrs.insert(
            "tenant".to_string(),
            RestrictedExpression::new_entity_uid(t),
        );
    }
    if let Some(o) = organization {
        attrs.insert(
            "organization".to_string(),
            RestrictedExpression::new_entity_uid(o),
        );
    }
    if let Some(p) = profile {
        attrs.insert(
            "profile".to_string(),
            RestrictedExpression::new_entity_uid(p),
        );
    }
    attrs
}

fn build_tenant_entity(
    t_uid: EntityUid,
    o_uid: EntityUid,
    profile: Option<EntityUid>,
) -> Result<Entity, EngineError> {
    let mut attrs = HashMap::new();
    if let Some(p) = profile {
        attrs.insert(
            "profile".to_string(),
            RestrictedExpression::new_entity_uid(p),
        );
    }
    Entity::new(t_uid, attrs, HashSet::from([o_uid]))
        .map_err(|e| EngineError::new(format!("erro ao construir entidade Tenant: {}", e)))
}

/// Mapeia exaustivamente `AuthorizedState` + `Actor` para entidades Cedar (sem wildcard `_ =>`).
pub fn map_authorized_state(
    state: &AuthorizedState,
    profiles: &ProfileRefs,
) -> Result<MappedPrincipal, EngineError> {
    match state {
        AuthorizedState::Tenant {
            tenant,
            organization,
            actor,
            role,
        } => {
            let org_uid = uid::organization_uid(organization);
            let ten_uid = uid::tenant_uid(tenant);
            let org_entity = Entity::new_no_attrs(org_uid.clone(), HashSet::new());
            let ten_entity = build_tenant_entity(
                ten_uid.clone(),
                org_uid.clone(),
                profiles.tenant_profile.clone(),
            )?;
            let parents = HashSet::from([ten_uid.clone(), org_uid.clone()]);

            let p_uid = match actor {
                Actor::User(u) => uid::user_uid(u),
                Actor::ApiKey { id } => uid::api_key_uid(id),
                Actor::ResourceHolder { .. } | Actor::Service { .. } => {
                    return Err(EngineError::new(
                        "ator incompatível com AuthorizedState::Tenant",
                    ));
                }
            };
            let attrs = build_actor_attrs(
                *role,
                Some(ten_uid.clone()),
                Some(org_uid),
                profiles.user_profile.clone(),
            );
            let principal_entity = Entity::new(p_uid.clone(), attrs, parents).map_err(|e| {
                EngineError::new(format!("erro ao construir entidade principal: {}", e))
            })?;

            Ok(MappedPrincipal {
                principal_uid: p_uid,
                scope_uid: ten_uid,
                entities: vec![org_entity, ten_entity, principal_entity],
            })
        }
        AuthorizedState::Organization {
            organization,
            user,
            role,
        } => {
            let org_uid = uid::organization_uid(organization);
            let org_entity = Entity::new_no_attrs(org_uid.clone(), HashSet::new());
            let p_uid = uid::user_uid(user);
            let attrs = build_actor_attrs(
                *role,
                None,
                Some(org_uid.clone()),
                profiles.user_profile.clone(),
            );
            let principal_entity =
                Entity::new(p_uid.clone(), attrs, HashSet::from([org_uid.clone()])).map_err(
                    |e| EngineError::new(format!("erro ao construir entidade User: {}", e)),
                )?;

            Ok(MappedPrincipal {
                principal_uid: p_uid,
                scope_uid: org_uid,
                entities: vec![org_entity, principal_entity],
            })
        }
        AuthorizedState::User { user } => {
            let p_uid = uid::user_uid(user);
            let attrs = build_actor_attrs(Role::Member, None, None, profiles.user_profile.clone());
            let principal_entity = Entity::new(p_uid.clone(), attrs, HashSet::new())
                .map_err(|e| EngineError::new(format!("erro ao construir entidade User: {}", e)))?;
            Ok(MappedPrincipal {
                principal_uid: p_uid.clone(),
                scope_uid: p_uid,
                entities: vec![principal_entity],
            })
        }
        AuthorizedState::Resource { resource } => {
            let sc_uid = uid::scoped_resource_uid(resource);
            let sc_entity = Entity::new_no_attrs(sc_uid.clone(), HashSet::new());
            let p_uid = uid::resource_holder_uid(resource);
            let principal_entity =
                Entity::new_no_attrs(p_uid.clone(), HashSet::from([sc_uid.clone()]));
            Ok(MappedPrincipal {
                principal_uid: p_uid,
                scope_uid: sc_uid,
                entities: vec![sc_entity, principal_entity],
            })
        }
        AuthorizedState::Service { name } => {
            let g_uid = uid::global_root_uid();
            let g_entity = Entity::new_no_attrs(g_uid.clone(), HashSet::new());
            let p_uid = uid::service_uid(name);
            let principal_entity = Entity::new_no_attrs(p_uid.clone(), HashSet::new());
            Ok(MappedPrincipal {
                principal_uid: p_uid,
                scope_uid: g_uid,
                entities: vec![g_entity, principal_entity],
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_core::{OrganizationId, TenantId, UserId};

    #[test]
    fn exhaustive_mapping_covers_all_authorized_states_and_actors() {
        let org = OrganizationId::from_proto("org_1").unwrap();
        let ten = TenantId::from_proto("ten_1").unwrap();
        let usr = UserId::from_proto("usr_1").unwrap();

        let ten_user = map_authorized_state(
            &AuthorizedState::Tenant {
                tenant: ten.clone(),
                organization: org.clone(),
                actor: Actor::User(usr.clone()),
                role: Role::Admin,
            },
            &ProfileRefs::default(),
        )
        .unwrap();
        assert_eq!(ten_user.principal_uid, uid::user_uid(&usr));
        assert_eq!(ten_user.scope_uid, uid::tenant_uid(&ten));

        let ten_key = map_authorized_state(
            &AuthorizedState::Tenant {
                tenant: ten.clone(),
                organization: org.clone(),
                actor: Actor::ApiKey {
                    id: "key_1".to_string(),
                },
                role: Role::Member,
            },
            &ProfileRefs::default(),
        )
        .unwrap();
        assert_eq!(ten_key.principal_uid, uid::api_key_uid("key_1"));
        assert_eq!(ten_key.scope_uid, uid::tenant_uid(&ten));

        // ResourceHolder e Service não são válidos em Tenant -> falha fechada.
        assert!(map_authorized_state(
            &AuthorizedState::Tenant {
                tenant: ten.clone(),
                organization: org.clone(),
                actor: Actor::ResourceHolder {
                    resource: "r1".to_string(),
                },
                role: Role::Member,
            },
            &ProfileRefs::default(),
        )
        .is_err());
        assert!(map_authorized_state(
            &AuthorizedState::Tenant {
                tenant: ten,
                organization: org.clone(),
                actor: Actor::Service {
                    name: "svc".to_string(),
                },
                role: Role::Member,
            },
            &ProfileRefs::default(),
        )
        .is_err());

        let org_state = map_authorized_state(
            &AuthorizedState::Organization {
                organization: org.clone(),
                user: usr.clone(),
                role: Role::PlatformAdmin,
            },
            &ProfileRefs::default(),
        )
        .unwrap();
        assert_eq!(org_state.principal_uid, uid::user_uid(&usr));
        assert_eq!(org_state.scope_uid, uid::organization_uid(&org));

        let usr_state = map_authorized_state(
            &AuthorizedState::User { user: usr.clone() },
            &ProfileRefs::default(),
        )
        .unwrap();
        assert_eq!(usr_state.principal_uid, uid::user_uid(&usr));
        assert_eq!(usr_state.scope_uid, uid::user_uid(&usr));

        let res_state = map_authorized_state(
            &AuthorizedState::Resource {
                resource: "doc_9".to_string(),
            },
            &ProfileRefs::default(),
        )
        .unwrap();
        assert_eq!(res_state.principal_uid, uid::resource_holder_uid("doc_9"));
        assert_eq!(res_state.scope_uid, uid::scoped_resource_uid("doc_9"));

        let svc_state = map_authorized_state(
            &AuthorizedState::Service {
                name: "billing".to_string(),
            },
            &ProfileRefs::default(),
        )
        .unwrap();
        assert_eq!(svc_state.principal_uid, uid::service_uid("billing"));
        assert_eq!(svc_state.scope_uid, uid::global_root_uid());
    }
}
