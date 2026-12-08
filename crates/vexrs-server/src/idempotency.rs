//! Idempotency keyed by `(method, idempotency-key, actor, scope)`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::Bytes;
use vexrs_core::{Actor, AuthorizedState};

use crate::auth::BoxFuture;
use crate::store::StoreError;
use crate::store_bounds::{evict_to_fit, DEFAULT_MAX_ENTRIES};

pub const MIN_KEY_LEN: usize = 8;
pub const MAX_KEY_LEN: usize = 64;
pub const DEFAULT_INFLIGHT_LEASE: Duration = Duration::from_secs(30);
/// Teto padrão de bytes para armazenar uma resposta completa em `IdempotencyStore` (1 MiB).
pub const DEFAULT_MAX_CACHED_RESPONSE_BYTES: usize = 1024 * 1024;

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

impl CachedResponse {
    /// Tamanho aproximado em bytes (corpo + headers + trailers) usado para impor o teto de cache.
    pub fn approx_size_bytes(&self) -> usize {
        let headers_bytes: usize = self.headers.iter().map(|(k, v)| k.len() + v.len()).sum();
        let trailers_bytes: usize = self.trailers.iter().map(|(k, v)| k.len() + v.len()).sum();
        self.body
            .len()
            .saturating_add(headers_bytes)
            .saturating_add(trailers_bytes)
    }
}

/// Token opaco de posse emitido no `acquire` para impedir que uma réplica cujo
/// lease expirou sobrescreva (`complete`) ou apague (`release`) a posse de outra réplica.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OwnershipToken(String);

impl OwnershipToken {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyLookup {
    Hit(CachedResponse),
    InFlight,
    Acquired(OwnershipToken),
}

/// Armazena chaves de idempotência em andamento (`InFlight`) e respostas cacheadas.
///
/// Contrato de implementação para backends compartilhados (ex.: Redis):
/// - `acquire` deve ser **atômico** (ex.: `SET key InFlight:<token> NX PX <lease>`):
///   - se a chave não existir (ou o lease tiver expirado), grava `InFlight` com o token
///     de posse e retorna `Ok(IdempotencyLookup::Acquired(token))`;
///   - se existir um `InFlight` ativo, retorna `Ok(IdempotencyLookup::InFlight)`;
///   - se existir uma resposta concluída dentro do TTL, retorna `Ok(IdempotencyLookup::Hit(resp))`.
/// - `complete` deve sobrescrever a entrada com a resposta + `PX <ttl>` **apenas se o token
///   de posse ainda corresponder** (ex.: script Lua comparando o token antes do `SET`),
///   evitando que uma réplica lenta com lease expirado sobrescreva uma execução mais recente.
/// - `release` deve apagar a entrada `InFlight` **apenas se o token de posse corresponder**
///   (ex.: script Lua `GET` + `DEL`), evitando apagar o lock de outra réplica.
/// - [`CachedResponse`] armazena corpo, headers e trailers inteiros; o portão aplica o teto
///   configurado (`DEFAULT_MAX_CACHED_RESPONSE_BYTES`, 1 MiB por padrão) antes de chamar
///   `complete`, liberando a chave e emitindo [`ReasonCode::IdempotencyResponseTooLarge`](crate::ReasonCode::IdempotencyResponseTooLarge)
///   quando excedido.
/// - Implementações compartilhadas entre processos devem sobrescrever [`IdempotencyStore::is_shared`]
///   para retornar `true`.
/// - Falhas de backend devem retornar `Err(StoreError)` para o portão aplicar [`StoreFailurePolicy`](crate::StoreFailurePolicy).
pub trait IdempotencyStore: Send + Sync {
    /// Indica se o backend é compartilhado entre instâncias (`false` por padrão).
    fn is_shared(&self) -> bool {
        false
    }

    fn acquire<'a>(
        &'a self,
        key: &'a IdempotencyKey,
    ) -> BoxFuture<'a, Result<IdempotencyLookup, StoreError>>;

    fn complete<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        token: &'a OwnershipToken,
        response: CachedResponse,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    fn release<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        token: &'a OwnershipToken,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
}

enum EntryState {
    InFlight {
        token: OwnershipToken,
        lease_until: Instant,
    },
    Completed {
        response: CachedResponse,
        expires_at: Instant,
    },
}

struct Entry {
    state: EntryState,
    seq: u64,
}

struct IdempotencyMap {
    map: HashMap<IdempotencyKey, Entry>,
    next_seq: u64,
}

impl IdempotencyMap {
    fn next_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }
}

pub struct InMemoryIdempotencyStore {
    ttl: Duration,
    inflight_lease: Duration,
    max_entries: usize,
    entries: Mutex<IdempotencyMap>,
}

impl InMemoryIdempotencyStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inflight_lease: DEFAULT_INFLIGHT_LEASE,
            max_entries: DEFAULT_MAX_ENTRIES,
            entries: Mutex::new(IdempotencyMap {
                map: HashMap::new(),
                next_seq: 0,
            }),
        }
    }

    pub fn with_inflight_lease(mut self, lease: Duration) -> Self {
        self.inflight_lease = lease;
        self
    }

    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for InMemoryIdempotencyStore {
    fn default() -> Self {
        Self::new(Duration::from_secs(24 * 60 * 60))
    }
}

impl IdempotencyStore for InMemoryIdempotencyStore {
    fn acquire<'a>(
        &'a self,
        key: &'a IdempotencyKey,
    ) -> BoxFuture<'a, Result<IdempotencyLookup, StoreError>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut state = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let next_seq = state.next_seq();
            if let Some(entry) = state.map.get_mut(key) {
                match &entry.state {
                    EntryState::InFlight { lease_until, .. } if *lease_until > now => {
                        return Ok(IdempotencyLookup::InFlight);
                    }
                    EntryState::InFlight { .. } => {
                        state.map.remove(key);
                    }
                    EntryState::Completed {
                        response,
                        expires_at,
                    } if *expires_at > now => {
                        let resp = response.clone();
                        entry.seq = next_seq;
                        return Ok(IdempotencyLookup::Hit(resp));
                    }
                    EntryState::Completed { .. } => {
                        state.map.remove(key);
                    }
                }
            }
            evict_to_fit(
                &mut state.map,
                self.max_entries,
                |e| match &e.state {
                    EntryState::InFlight { lease_until, .. } => *lease_until > now,
                    EntryState::Completed { expires_at, .. } => *expires_at > now,
                },
                |e| match &e.state {
                    // Evict completed entries before active in-flight entries.
                    EntryState::Completed { .. } => (0, e.seq),
                    EntryState::InFlight { .. } => (1, e.seq),
                },
            );
            let token = OwnershipToken::new(format!("inmem-{next_seq}"));
            state.map.insert(
                key.clone(),
                Entry {
                    state: EntryState::InFlight {
                        token: token.clone(),
                        lease_until: now + self.inflight_lease,
                    },
                    seq: next_seq,
                },
            );
            Ok(IdempotencyLookup::Acquired(token))
        })
    }

    fn complete<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        token: &'a OwnershipToken,
        response: CachedResponse,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut state = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let next_seq = state.next_seq();
            let owns_inflight = matches!(
                state.map.get(key).map(|e| &e.state),
                Some(EntryState::InFlight { token: current, .. }) if current == token
            );
            if !owns_inflight {
                return Ok(());
            }
            state.map.insert(
                key.clone(),
                Entry {
                    state: EntryState::Completed {
                        response,
                        expires_at: now + self.ttl,
                    },
                    seq: next_seq,
                },
            );
            Ok(())
        })
    }

    fn release<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        token: &'a OwnershipToken,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut state = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                state.map.get(key).map(|e| &e.state),
                Some(EntryState::InFlight { token: current, .. }) if current == token
            ) {
                state.map.remove(key);
            }
            Ok(())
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

        let token1 = match store.acquire(&key).await.unwrap() {
            IdempotencyLookup::Acquired(tok) => tok,
            other => panic!("esperava Acquired, veio {:?}", other),
        };
        assert_eq!(
            store.acquire(&key).await.unwrap(),
            IdempotencyLookup::InFlight
        );

        store.release(&key, &token1).await.unwrap();
        let token2 = match store.acquire(&key).await.unwrap() {
            IdempotencyLookup::Acquired(tok) => tok,
            other => panic!("esperava Acquired, veio {:?}", other),
        };
        assert_ne!(token1, token2);

        let resp = CachedResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/grpc".into())],
            body: Bytes::from_static(b"ok"),
            trailers: vec![("grpc-status".into(), "0".into())],
        };
        store.complete(&key, &token2, resp.clone()).await.unwrap();
        assert_eq!(
            store.acquire(&key).await.unwrap(),
            IdempotencyLookup::Hit(resp)
        );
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
        let token = match store.acquire(&key).await.unwrap() {
            IdempotencyLookup::Acquired(t) => t,
            other => panic!("esperava Acquired, veio {:?}", other),
        };
        store.release(&key, &token).await.unwrap();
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
            let tok = match store.acquire(&key).await.unwrap() {
                IdempotencyLookup::Acquired(t) => t,
                other => panic!("esperava Acquired, veio {:?}", other),
            };
            store.complete(&key, &tok, resp.clone()).await.unwrap();
        }
        assert!(
            store.len() <= DEFAULT_MAX_ENTRIES,
            "expected bounded entries, got {}",
            store.len()
        );

        let small = InMemoryIdempotencyStore::default().with_max_entries(2);
        for i in 0..3u32 {
            let key = IdempotencyKey::from_state("m", &format!("small_{i:08}"), None);
            let tok = match small.acquire(&key).await.unwrap() {
                IdempotencyLookup::Acquired(t) => t,
                other => panic!("esperava Acquired, veio {:?}", other),
            };
            small.complete(&key, &tok, resp.clone()).await.unwrap();
        }
        assert_eq!(small.len(), 2);
    }

    #[tokio::test]
    async fn inflight_lease_expires_and_allows_reacquire() {
        let store =
            InMemoryIdempotencyStore::default().with_inflight_lease(Duration::from_millis(25));
        let key = IdempotencyKey::from_state("m", "lease-key-1", None);

        let stale_token = match store.acquire(&key).await.unwrap() {
            IdempotencyLookup::Acquired(t) => t,
            other => panic!("esperava Acquired, veio {:?}", other),
        };
        assert_eq!(
            store.acquire(&key).await.unwrap(),
            IdempotencyLookup::InFlight
        );

        tokio::time::sleep(Duration::from_millis(40)).await;
        let fresh_token = match store.acquire(&key).await.unwrap() {
            IdempotencyLookup::Acquired(t) => t,
            other => panic!("esperava Acquired após expirar lease, veio {:?}", other),
        };
        assert_ne!(stale_token, fresh_token);

        // Token antigo não pode liberar nem sobrescrever a posse da nova réplica.
        store.release(&key, &stale_token).await.unwrap();
        assert_eq!(
            store.acquire(&key).await.unwrap(),
            IdempotencyLookup::InFlight
        );

        let stale_resp = CachedResponse {
            status: 200,
            headers: vec![],
            body: Bytes::from_static(b"stale"),
            trailers: vec![],
        };
        store
            .complete(&key, &stale_token, stale_resp)
            .await
            .unwrap();
        assert_eq!(
            store.acquire(&key).await.unwrap(),
            IdempotencyLookup::InFlight
        );

        let fresh_resp = CachedResponse {
            status: 200,
            headers: vec![],
            body: Bytes::from_static(b"fresh"),
            trailers: vec![],
        };
        store
            .complete(&key, &fresh_token, fresh_resp.clone())
            .await
            .unwrap();
        assert_eq!(
            store.acquire(&key).await.unwrap(),
            IdempotencyLookup::Hit(fresh_resp)
        );
    }
}
