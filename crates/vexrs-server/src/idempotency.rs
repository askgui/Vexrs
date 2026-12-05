//! Idempotency keyed by `(method, idempotency-key, actor, scope)`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use vexrs_core::{Actor, AuthorizedState};

use crate::auth::BoxFuture;

pub const MIN_KEY_LEN: usize = 8;
pub const MAX_KEY_LEN: usize = 64;

pub fn validate_idempotency_key(raw: &str) -> Result<&str, &'static str> {
    if raw.len() < MIN_KEY_LEN || raw.len() > MAX_KEY_LEN {
        return Err("`idempotency-key` deve ter entre 8 e 64 caracteres");
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("`idempotency-key` deve conter apenas ASCII visível");
    }
    Ok(raw)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdempotencyKey {
    pub method: String,
    pub key: String,
    pub actor: String,
    pub scope: String,
}

impl IdempotencyKey {
    pub fn from_state(method: &str, key: &str, state: Option<&AuthorizedState>) -> Self {
        let (actor, scope) = match state {
            Some(s) => (actor_key(&s.actor()), scope_key(s)),
            None => ("anonymous".to_string(), "none".to_string()),
        };
        Self {
            method: method.to_string(),
            key: key.to_string(),
            actor,
            scope,
        }
    }
}

pub fn actor_key(actor: &Actor) -> String {
    match actor {
        Actor::User(id) => format!("user:{}", id.as_str()),
        Actor::ApiKey { id } => format!("apikey:{}", id),
        Actor::ResourceHolder { resource } => format!("resource:{}", resource),
        Actor::Service { name } => format!("service:{}", name),
    }
}

pub fn scope_key(state: &AuthorizedState) -> String {
    match state {
        AuthorizedState::Tenant {
            organization,
            tenant,
            ..
        } => format!("tenant:{}/{}", organization.as_str(), tenant.as_str()),
        AuthorizedState::Organization { organization, .. } => {
            format!("org:{}", organization.as_str())
        }
        AuthorizedState::User { user } => format!("user:{}", user.as_str()),
        AuthorizedState::Resource { resource } => format!("resource:{}", resource),
        AuthorizedState::Service { name } => format!("service:{}", name),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub trailers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyLookup {
    Hit(CachedResponse),
    InFlight,
    Acquired,
}

pub trait IdempotencyStore: Send + Sync {
    fn acquire<'a>(&'a self, key: &'a IdempotencyKey) -> BoxFuture<'a, IdempotencyLookup>;
    fn complete<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        response: CachedResponse,
    ) -> BoxFuture<'a, ()>;
    fn release<'a>(&'a self, key: &'a IdempotencyKey) -> BoxFuture<'a, ()>;
}

enum Entry {
    InFlight,
    Completed {
        response: CachedResponse,
        expires_at: Instant,
    },
}

pub struct InMemoryIdempotencyStore {
    ttl: Duration,
    entries: Mutex<HashMap<IdempotencyKey, Entry>>,
}

impl InMemoryIdempotencyStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for InMemoryIdempotencyStore {
    fn default() -> Self {
        Self::new(Duration::from_secs(24 * 60 * 60))
    }
}

impl IdempotencyStore for InMemoryIdempotencyStore {
    fn acquire<'a>(&'a self, key: &'a IdempotencyKey) -> BoxFuture<'a, IdempotencyLookup> {
        Box::pin(async move {
            let now = Instant::now();
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(key) {
                match entry {
                    Entry::InFlight => return IdempotencyLookup::InFlight,
                    Entry::Completed {
                        response,
                        expires_at,
                    } if *expires_at > now => return IdempotencyLookup::Hit(response.clone()),
                    Entry::Completed { .. } => {}
                }
            }
            map.insert(key.clone(), Entry::InFlight);
            IdempotencyLookup::Acquired
        })
    }

    fn complete<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        response: CachedResponse,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                key.clone(),
                Entry::Completed {
                    response,
                    expires_at: Instant::now() + self.ttl,
                },
            );
        })
    }

    fn release<'a>(&'a self, key: &'a IdempotencyKey) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(map.get(key), Some(Entry::InFlight)) {
                map.remove(key);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_core::{OrganizationId, Role, TenantId, UserId};

    fn tenant_state(org: &str, ten: &str, usr: &str) -> AuthorizedState {
        AuthorizedState::Tenant {
            tenant: TenantId::from_proto(ten).unwrap(),
            organization: OrganizationId::from_proto(org).unwrap(),
            actor: Actor::User(UserId::from_proto(usr).unwrap()),
            role: Role::Member,
        }
    }

    #[test]
    fn validates_key_length_and_characters() {
        assert!(validate_idempotency_key("1234567").is_err());
        assert!(validate_idempotency_key("12345678").is_ok());
        assert!(validate_idempotency_key(&"a".repeat(64)).is_ok());
        assert!(validate_idempotency_key(&"a".repeat(65)).is_err());
        assert!(validate_idempotency_key("has space123").is_err());
    }

    #[test]
    fn key_isolates_by_actor_and_tenant() {
        let s1 = tenant_state("org_1", "ten_a", "usr_1");
        let s2 = tenant_state("org_1", "ten_b", "usr_1");
        let s3 = tenant_state("org_1", "ten_a", "usr_2");

        let k1 = IdempotencyKey::from_state("m", "0123456789", Some(&s1));
        let k2 = IdempotencyKey::from_state("m", "0123456789", Some(&s2));
        let k3 = IdempotencyKey::from_state("m", "0123456789", Some(&s3));

        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k2, k3);
    }

    #[tokio::test]
    async fn in_memory_store_handles_inflight_complete_and_release() {
        let store = InMemoryIdempotencyStore::default();
        let key = IdempotencyKey::from_state("m", "0123456789", None);

        assert_eq!(store.acquire(&key).await, IdempotencyLookup::Acquired);
        assert_eq!(store.acquire(&key).await, IdempotencyLookup::InFlight);

        store.release(&key).await;
        assert_eq!(store.acquire(&key).await, IdempotencyLookup::Acquired);

        let resp = CachedResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/grpc".into())],
            body: Bytes::from_static(b"ok"),
            trailers: vec![("grpc-status".into(), "0".into())],
        };
        store.complete(&key, resp.clone()).await;
        assert_eq!(store.acquire(&key).await, IdempotencyLookup::Hit(resp));
    }

    #[tokio::test]
    async fn recovers_from_poisoned_mutex() {
        let store = std::sync::Arc::new(InMemoryIdempotencyStore::default());
        let cloned = store.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.entries.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        let key = IdempotencyKey::from_state("m", "0123456789", None);
        assert_eq!(store.acquire(&key).await, IdempotencyLookup::Acquired);
        store.release(&key).await;
    }

    #[tokio::test]
    async fn bounds_memory_when_receiving_many_distinct_keys() {
        let store = InMemoryIdempotencyStore::default();
        let resp = CachedResponse {
            status: 200,
            headers: vec![],
            body: Bytes::from_static(b"ok"),
            trailers: vec![],
        };
        for i in 0..10_005u32 {
            let key = IdempotencyKey::from_state("m", &format!("key_{i:08}"), None);
            assert_eq!(store.acquire(&key).await, IdempotencyLookup::Acquired);
            store.complete(&key, resp.clone()).await;
        }
        let len = store.entries.lock().unwrap_or_else(|e| e.into_inner()).len();
        assert!(len <= 10_000, "expected bounded entries, got {len}");
    }
}
