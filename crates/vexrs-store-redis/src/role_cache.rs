use std::time::Duration;

use redis::aio::ConnectionManager;
use redis::Script;
use serde::{Deserialize, Serialize};
use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_server::{BoxFuture, RoleCache, RoleCacheKey, StoreError};

use crate::{hex_encode, store_err, DEFAULT_KEY_PREFIX};

const PUT_LUA: &str = r#"
local ttl_ms = tonumber(ARGV[2])
redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl_ms)
for i = 2, #KEYS do
  redis.call('SADD', KEYS[i], KEYS[1])
  local cur_pttl = redis.call('PTTL', KEYS[i])
  if cur_pttl < ttl_ms then
    redis.call('PEXPIRE', KEYS[i], ttl_ms)
  end
end
return 1
"#;

const INVALIDATE_IDX_LUA: &str = r#"
local members = redis.call('SMEMBERS', KEYS[1])
for _, k in ipairs(members) do
  redis.call('DEL', k)
end
redis.call('DEL', KEYS[1])
return #members
"#;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum StoredRole {
    Member,
    Admin,
    PlatformAdmin,
}

impl From<Role> for StoredRole {
    fn from(r: Role) -> Self {
        match r {
            Role::Member => StoredRole::Member,
            Role::Admin => StoredRole::Admin,
            Role::PlatformAdmin => StoredRole::PlatformAdmin,
        }
    }
}

impl From<StoredRole> for Role {
    fn from(r: StoredRole) -> Self {
        match r {
            StoredRole::Member => Role::Member,
            StoredRole::Admin => Role::Admin,
            StoredRole::PlatformAdmin => Role::PlatformAdmin,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
enum StoredActor {
    User(String),
    ApiKey { id: String },
    ResourceHolder { resource: String },
    Service { name: String },
}

impl From<&Actor> for StoredActor {
    fn from(actor: &Actor) -> Self {
        match actor {
            Actor::User(u) => StoredActor::User(u.as_str().to_string()),
            Actor::ApiKey { id } => StoredActor::ApiKey { id: id.clone() },
            Actor::ResourceHolder { resource } => StoredActor::ResourceHolder {
                resource: resource.clone(),
            },
            Actor::Service { name } => StoredActor::Service { name: name.clone() },
        }
    }
}

impl StoredActor {
    fn into_actor(self) -> Result<Actor, StoreError> {
        match self {
            StoredActor::User(u) => {
                Ok(Actor::User(UserId::from_proto(&u).map_err(|e| {
                    StoreError::new(format!("invalid user: {e}"))
                })?))
            }
            StoredActor::ApiKey { id } => Ok(Actor::ApiKey { id }),
            StoredActor::ResourceHolder { resource } => Ok(Actor::ResourceHolder { resource }),
            StoredActor::Service { name } => Ok(Actor::Service { name }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
enum StoredAuthorizedState {
    Tenant {
        tenant: String,
        organization: String,
        actor: StoredActor,
        role: StoredRole,
    },
    Organization {
        organization: String,
        user: String,
        role: StoredRole,
    },
    User {
        user: String,
    },
    Resource {
        resource: String,
    },
    Service {
        name: String,
    },
}

impl From<&AuthorizedState> for StoredAuthorizedState {
    fn from(state: &AuthorizedState) -> Self {
        match state {
            AuthorizedState::Tenant {
                tenant,
                organization,
                actor,
                role,
            } => StoredAuthorizedState::Tenant {
                tenant: tenant.as_str().to_string(),
                organization: organization.as_str().to_string(),
                actor: StoredActor::from(actor),
                role: StoredRole::from(*role),
            },
            AuthorizedState::Organization {
                organization,
                user,
                role,
            } => StoredAuthorizedState::Organization {
                organization: organization.as_str().to_string(),
                user: user.as_str().to_string(),
                role: StoredRole::from(*role),
            },
            AuthorizedState::User { user } => StoredAuthorizedState::User {
                user: user.as_str().to_string(),
            },
            AuthorizedState::Resource { resource } => StoredAuthorizedState::Resource {
                resource: resource.clone(),
            },
            AuthorizedState::Service { name } => {
                StoredAuthorizedState::Service { name: name.clone() }
            }
        }
    }
}

impl StoredAuthorizedState {
    fn into_state(self) -> Result<AuthorizedState, StoreError> {
        match self {
            StoredAuthorizedState::Tenant {
                tenant,
                organization,
                actor,
                role,
            } => Ok(AuthorizedState::Tenant {
                tenant: TenantId::from_proto(&tenant)
                    .map_err(|e| StoreError::new(format!("invalid tenant id: {e}")))?,
                organization: OrganizationId::from_proto(&organization)
                    .map_err(|e| StoreError::new(format!("invalid org id: {e}")))?,
                actor: actor.into_actor()?,
                role: role.into(),
            }),
            StoredAuthorizedState::Organization {
                organization,
                user,
                role,
            } => Ok(AuthorizedState::Organization {
                organization: OrganizationId::from_proto(&organization)
                    .map_err(|e| StoreError::new(format!("invalid org id: {e}")))?,
                user: UserId::from_proto(&user)
                    .map_err(|e| StoreError::new(format!("invalid user id: {e}")))?,
                role: role.into(),
            }),
            StoredAuthorizedState::User { user } => Ok(AuthorizedState::User {
                user: UserId::from_proto(&user)
                    .map_err(|e| StoreError::new(format!("invalid user id: {e}")))?,
            }),
            StoredAuthorizedState::Resource { resource } => {
                Ok(AuthorizedState::Resource { resource })
            }
            StoredAuthorizedState::Service { name } => Ok(AuthorizedState::Service { name }),
        }
    }
}

/// Shared Redis implementation of [`RoleCache`].
///
/// Maintains secondary Redis `SET` indexes per user and organization so
/// `invalidate_user` and `invalidate_org` remove cached entries immediately
/// across all server replicas.
#[derive(Clone)]
pub struct RedisRoleCache {
    conn: ConnectionManager,
    prefix: String,
}

impl RedisRoleCache {
    pub fn new(conn: ConnectionManager) -> Self {
        Self {
            conn,
            prefix: DEFAULT_KEY_PREFIX.to_string(),
        }
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn entry_key(&self, key: &RoleCacheKey) -> String {
        let tenant = key.tenant.as_deref().unwrap_or("");
        format!(
            "{}rc:e:{}:{}:{}:{}",
            self.prefix,
            hex_encode(key.kind.as_bytes()),
            hex_encode(key.subject.as_bytes()),
            hex_encode(key.organization.as_bytes()),
            hex_encode(tenant.as_bytes()),
        )
    }

    fn user_index_key(&self, user_id: &str) -> String {
        format!("{}rc:idx:u:{}", self.prefix, hex_encode(user_id.as_bytes()))
    }

    fn org_index_key(&self, org_id: &str) -> String {
        format!("{}rc:idx:o:{}", self.prefix, hex_encode(org_id.as_bytes()))
    }
}

impl RoleCache for RedisRoleCache {
    fn is_shared(&self) -> bool {
        true
    }

    fn get<'a>(
        &'a self,
        key: &'a RoleCacheKey,
    ) -> BoxFuture<'a, Result<Option<AuthorizedState>, StoreError>> {
        Box::pin(async move {
            let ekey = self.entry_key(key);
            let mut conn = self.conn.clone();
            let raw: Option<String> = redis::cmd("GET")
                .arg(ekey)
                .query_async(&mut conn)
                .await
                .map_err(|e| store_err("role_cache get", e))?;

            match raw {
                Some(json) => {
                    let stored: StoredAuthorizedState = serde_json::from_str(&json)
                        .map_err(|e| StoreError::new(format!("corrupt role cache entry: {e}")))?;
                    Ok(Some(stored.into_state()?))
                }
                None => Ok(None),
            }
        })
    }

    fn put<'a>(
        &'a self,
        key: RoleCacheKey,
        state: AuthorizedState,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if ttl.is_zero() {
                return Ok(());
            }
            let json = serde_json::to_string(&StoredAuthorizedState::from(&state))
                .map_err(|e| StoreError::new(format!("failed to serialize role cache: {e}")))?;
            let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
            let ekey = self.entry_key(&key);

            let script = Script::new(PUT_LUA);
            let mut inv = script.key(ekey);
            inv.key(self.user_index_key(&key.subject));
            if let Ok(actor_user) = state.actor_user() {
                if actor_user.as_str() != key.subject {
                    inv.key(self.user_index_key(actor_user.as_str()));
                }
            }
            if !key.organization.is_empty() {
                inv.key(self.org_index_key(&key.organization));
            }
            inv.arg(json).arg(ttl_ms);

            let mut conn = self.conn.clone();
            let _: i32 = inv
                .invoke_async(&mut conn)
                .await
                .map_err(|e| store_err("role_cache put", e))?;
            Ok(())
        })
    }

    fn invalidate_user<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let idx = self.user_index_key(user_id);
            let mut conn = self.conn.clone();
            let _: i64 = Script::new(INVALIDATE_IDX_LUA)
                .key(idx)
                .invoke_async(&mut conn)
                .await
                .map_err(|e| store_err("role_cache invalidate_user", e))?;
            Ok(())
        })
    }

    fn invalidate_org<'a>(&'a self, org_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let idx = self.org_index_key(org_id);
            let mut conn = self.conn.clone();
            let _: i64 = Script::new(INVALIDATE_IDX_LUA)
                .key(idx)
                .invoke_async(&mut conn)
                .await
                .map_err(|e| store_err("role_cache invalidate_org", e))?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorized_state_roundtrips_all_variants() {
        let states = [
            AuthorizedState::Tenant {
                tenant: TenantId::from_proto("ten_a").unwrap(),
                organization: OrganizationId::from_proto("org_a").unwrap(),
                actor: Actor::User(UserId::from_proto("usr_1").unwrap()),
                role: Role::Admin,
            },
            AuthorizedState::Tenant {
                tenant: TenantId::from_proto("ten_b").unwrap(),
                organization: OrganizationId::from_proto("org_a").unwrap(),
                actor: Actor::ApiKey {
                    id: "key_1".to_string(),
                },
                role: Role::Member,
            },
            AuthorizedState::Organization {
                organization: OrganizationId::from_proto("org_a").unwrap(),
                user: UserId::from_proto("usr_2").unwrap(),
                role: Role::PlatformAdmin,
            },
            AuthorizedState::User {
                user: UserId::from_proto("usr_3").unwrap(),
            },
            AuthorizedState::Resource {
                resource: "doc_123".to_string(),
            },
            AuthorizedState::Service {
                name: "worker_1".to_string(),
            },
        ];

        for state in states {
            let json = serde_json::to_string(&StoredAuthorizedState::from(&state)).unwrap();
            let parsed: StoredAuthorizedState = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.into_state().unwrap(), state);
        }
    }
}
