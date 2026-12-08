//! Role and membership cache with configurable TTL and explicit invalidation.
//!
//! TTL padrão de 60 s (`Duration::ZERO` desliga o cache). `invalidate_user` e
//! `invalidate_org` permitem revogação imediata.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vexrs_core::AuthorizedState;

use crate::auth::{AuthError, BoxFuture, ContextResolver, CredentialKind, Principal};
use crate::context::RequestedContext;
use crate::store::{StoreError, StoreFailurePolicy};
use crate::store_bounds::{evict_to_fit, DEFAULT_MAX_ENTRIES};

pub const DEFAULT_ROLE_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoleCacheKey {
    pub kind: &'static str,
    pub subject: String,
    pub organization: String,
    pub tenant: Option<String>,
}

impl RoleCacheKey {
    pub fn new(principal: &Principal, context: &RequestedContext) -> Self {
        let kind = match principal.kind {
            CredentialKind::Bearer => "bearer",
            CredentialKind::ApiKey => "api_key",
            CredentialKind::ScopedToken => "scoped_token",
        };
        Self {
            kind,
            subject: principal.subject.clone(),
            organization: context.organization.clone(),
            tenant: context.tenant.clone(),
        }
    }
}

/// Cache assíncrono de papéis e pertencimento com TTL e invalidação explícita.
///
/// Contrato de implementação para backends compartilhados (ex.: Redis):
/// - Todos os métodos retornam `Result<_, StoreError>` via [`BoxFuture`] para não
///   bloquear o runtime Tokio com I/O síncrono.
/// - Backends compartilhados devem sobrescrever [`RoleCache::is_shared`] para retornar `true`.
/// - `invalidate_user` e `invalidate_org` devem propagar entre réplicas (ex.: índice
///   de chaves no Redis + `DEL`, pub/sub para invalidar cache L1, ou TTL curto).
pub trait RoleCache: Send + Sync {
    /// Indica se o cache é compartilhado entre instâncias (`false` por padrão).
    fn is_shared(&self) -> bool {
        false
    }

    fn get<'a>(
        &'a self,
        key: &'a RoleCacheKey,
    ) -> BoxFuture<'a, Result<Option<AuthorizedState>, StoreError>>;

    fn put<'a>(
        &'a self,
        key: RoleCacheKey,
        state: AuthorizedState,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    fn invalidate_user<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>>;

    fn invalidate_org<'a>(&'a self, org_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>>;
}

struct CachedEntry {
    state: AuthorizedState,
    expires_at: Instant,
    seq: u64,
}

#[derive(Default)]
struct RoleCacheMap {
    map: HashMap<RoleCacheKey, CachedEntry>,
    next_seq: u64,
}

impl RoleCacheMap {
    fn next_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }
}

pub struct InMemoryRoleCache {
    max_entries: usize,
    entries: Mutex<RoleCacheMap>,
}

impl Default for InMemoryRoleCache {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            entries: Mutex::new(RoleCacheMap::default()),
        }
    }
}

impl InMemoryRoleCache {
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    pub fn len(&self) -> usize {
        self.lock_entries().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock_entries(&self) -> std::sync::MutexGuard<'_, RoleCacheMap> {
        self.entries.lock().unwrap_or_else(|e| {
            // Clear potentially half-updated cache entries when recovering from a panic.
            let mut guard = e.into_inner();
            guard.map.clear();
            guard
        })
    }
}

impl RoleCache for InMemoryRoleCache {
    fn get<'a>(
        &'a self,
        key: &'a RoleCacheKey,
    ) -> BoxFuture<'a, Result<Option<AuthorizedState>, StoreError>> {
        Box::pin(async move {
            let now = Instant::now();
            let mut state = self.lock_entries();
            let seq = state.next_seq();
            match state.map.get_mut(key) {
                Some(entry) if entry.expires_at > now => {
                    let res = entry.state.clone();
                    entry.seq = seq;
                    Ok(Some(res))
                }
                Some(_) => {
                    state.map.remove(key);
                    Ok(None)
                }
                None => Ok(None),
            }
        })
    }

    fn put<'a>(
        &'a self,
        key: RoleCacheKey,
        state_val: AuthorizedState,
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if ttl.is_zero() {
                return Ok(());
            }
            let now = Instant::now();
            let mut state = self.lock_entries();
            let seq = state.next_seq();
            if !state.map.contains_key(&key) {
                evict_to_fit(
                    &mut state.map,
                    self.max_entries,
                    |e| e.expires_at > now,
                    |e| (0, e.seq),
                );
            }
            state.map.insert(
                key,
                CachedEntry {
                    state: state_val,
                    expires_at: now + ttl,
                    seq,
                },
            );
            Ok(())
        })
    }

    fn invalidate_user<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut state = self.lock_entries();
            state.map.retain(|k, v| {
                k.subject != user_id
                    && v.state.actor_user().ok().map(|u| u.as_str()) != Some(user_id)
            });
            Ok(())
        })
    }

    fn invalidate_org<'a>(&'a self, org_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut state = self.lock_entries();
            state.map.retain(|k, _| k.organization != org_id);
            Ok(())
        })
    }
}

/// Envolve um [`ContextResolver`] com cache de papéis/pertencimento.
pub struct CachedContextResolver<R> {
    inner: R,
    cache: Arc<dyn RoleCache>,
    ttl: Duration,
    failure_policy: StoreFailurePolicy,
}

impl<R> CachedContextResolver<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            cache: Arc::new(InMemoryRoleCache::default()),
            ttl: DEFAULT_ROLE_CACHE_TTL,
            failure_policy: StoreFailurePolicy::FailOpen,
        }
    }

    pub fn with_cache_and_ttl(inner: R, cache: Arc<dyn RoleCache>, ttl: Duration) -> Self {
        Self {
            inner,
            cache,
            ttl,
            failure_policy: StoreFailurePolicy::FailOpen,
        }
    }

    pub fn with_failure_policy(mut self, policy: StoreFailurePolicy) -> Self {
        self.failure_policy = policy;
        self
    }

    pub fn cache(&self) -> &dyn RoleCache {
        self.cache.as_ref()
    }
}

impl<R: ContextResolver> ContextResolver for CachedContextResolver<R> {
    fn uses_in_memory_cache(&self) -> bool {
        !self.cache.is_shared()
    }

    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            if self.ttl.is_zero() {
                return self.inner.resolve(principal, context).await;
            }
            let key = RoleCacheKey::new(principal, context);
            match self.cache.get(&key).await {
                Ok(Some(hit)) => return Ok(hit),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        event = "role_cache.error",
                        op = "get",
                        error = %err,
                        policy = ?self.failure_policy,
                        "falha no backend de RoleCache"
                    );
                    if self.failure_policy == StoreFailurePolicy::FailClosed {
                        return Err(AuthError::Unavailable(err.to_string()));
                    }
                }
            }
            let resolved = self.inner.resolve(principal, context).await?;
            if let Err(err) = self.cache.put(key, resolved.clone(), self.ttl).await {
                tracing::warn!(
                    event = "role_cache.error",
                    op = "put",
                    error = %err,
                    policy = ?self.failure_policy,
                    "falha ao gravar no backend de RoleCache"
                );
                if self.failure_policy == StoreFailurePolicy::FailClosed {
                    return Err(AuthError::Unavailable(err.to_string()));
                }
            }
            Ok(resolved)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use vexrs_core::{Actor, OrganizationId, Role, TenantId, UserId};

    struct RevocableResolver {
        calls: AtomicUsize,
        revoked: AtomicBool,
    }

    impl ContextResolver for RevocableResolver {
        fn resolve<'a>(
            &'a self,
            principal: &'a Principal,
            context: &'a RequestedContext,
        ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.revoked.load(Ordering::SeqCst) {
                    return Err(AuthError::PermissionDenied("revogado".into()));
                }
                Ok(AuthorizedState::Tenant {
                    tenant: TenantId::from_proto(context.tenant.as_deref().unwrap_or("ten_1"))
                        .unwrap(),
                    organization: OrganizationId::from_proto(&context.organization).unwrap(),
                    actor: Actor::User(UserId::from_proto(&principal.subject).unwrap()),
                    role: Role::Member,
                })
            })
        }
    }

    fn sample_principal() -> Principal {
        Principal {
            kind: CredentialKind::Bearer,
            subject: "usr_1".into(),
            role: None,
        }
    }

    fn sample_ctx() -> RequestedContext {
        RequestedContext {
            organization: "org_1".into(),
            tenant: Some("ten_1".into()),
        }
    }

    #[tokio::test]
    async fn cache_hit_skips_inner_and_invalidate_user_revokes_immediately() {
        let resolver = CachedContextResolver::new(RevocableResolver {
            calls: AtomicUsize::new(0),
            revoked: AtomicBool::new(false),
        });
        let p = sample_principal();
        let ctx = sample_ctx();

        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        assert_eq!(resolver.inner.calls.load(Ordering::SeqCst), 1);

        resolver.inner.revoked.store(true, Ordering::SeqCst);
        // Ainda em cache antes da invalidação
        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        assert_eq!(resolver.inner.calls.load(Ordering::SeqCst), 1);

        // After invalidate_user, denial is immediate.
        resolver.cache().invalidate_user("usr_1").await.unwrap();
        assert!(resolver.resolve(&p, &ctx).await.is_err());
        assert_eq!(resolver.inner.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn invalidate_org_evicts_cached_entries() {
        let resolver = CachedContextResolver::new(RevocableResolver {
            calls: AtomicUsize::new(0),
            revoked: AtomicBool::new(false),
        });
        let p = sample_principal();
        let ctx = sample_ctx();

        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        resolver.cache().invalidate_org("org_1").await.unwrap();
        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        assert_eq!(resolver.inner.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn zero_ttl_disables_cache() {
        let resolver = CachedContextResolver::with_cache_and_ttl(
            RevocableResolver {
                calls: AtomicUsize::new(0),
                revoked: AtomicBool::new(false),
            },
            Arc::new(InMemoryRoleCache::default()),
            Duration::ZERO,
        );
        let p = sample_principal();
        let ctx = sample_ctx();

        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        assert_eq!(resolver.inner.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn expires_after_ttl() {
        let resolver = CachedContextResolver::with_cache_and_ttl(
            RevocableResolver {
                calls: AtomicUsize::new(0),
                revoked: AtomicBool::new(false),
            },
            Arc::new(InMemoryRoleCache::default()),
            Duration::from_millis(20),
        );
        let p = sample_principal();
        let ctx = sample_ctx();

        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(resolver.resolve(&p, &ctx).await.is_ok());
        assert_eq!(resolver.inner.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn poisoned_mutex_clears_cache_and_does_not_panic() {
        let cache = Arc::new(InMemoryRoleCache::default());
        let key = RoleCacheKey::new(&sample_principal(), &sample_ctx());
        let state = AuthorizedState::User {
            user: UserId::from_proto("usr_1").unwrap(),
        };
        cache
            .put(key.clone(), state, Duration::from_secs(60))
            .await
            .unwrap();

        let cloned = cache.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.entries.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        assert!(cache.get(&key).await.unwrap().is_none());
        cache.invalidate_user("usr_1").await.unwrap();
        cache.invalidate_org("org_1").await.unwrap();
    }

    #[tokio::test]
    async fn bounds_memory_when_receiving_many_distinct_keys() {
        let cache = InMemoryRoleCache::default();
        let state = AuthorizedState::User {
            user: UserId::from_proto("usr_1").unwrap(),
        };
        for i in 0..10_005u32 {
            let key = RoleCacheKey {
                kind: "bearer",
                subject: format!("usr_{i}"),
                organization: "org_1".into(),
                tenant: None,
            };
            cache
                .put(key, state.clone(), Duration::from_secs(60))
                .await
                .unwrap();
        }
        assert!(
            cache.len() <= DEFAULT_MAX_ENTRIES,
            "expected bounded cache entries, got {}",
            cache.len()
        );

        let small = InMemoryRoleCache::default().with_max_entries(2);
        for i in 0..3u32 {
            let key = RoleCacheKey {
                kind: "bearer",
                subject: format!("small_{i}"),
                organization: "org_1".into(),
                tenant: None,
            };
            small
                .put(key, state.clone(), Duration::from_secs(60))
                .await
                .unwrap();
        }
        assert_eq!(small.len(), 2);
    }

    #[tokio::test]
    async fn role_cache_error_respects_fail_open_and_fail_closed() {
        struct FailingCache;
        impl RoleCache for FailingCache {
            fn is_shared(&self) -> bool {
                true
            }
            fn get<'a>(
                &'a self,
                _key: &'a RoleCacheKey,
            ) -> BoxFuture<'a, Result<Option<AuthorizedState>, StoreError>> {
                Box::pin(async { Err(StoreError::new("redis down")) })
            }
            fn put<'a>(
                &'a self,
                _key: RoleCacheKey,
                _state: AuthorizedState,
                _ttl: Duration,
            ) -> BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Err(StoreError::new("redis down")) })
            }
            fn invalidate_user<'a>(
                &'a self,
                _user_id: &'a str,
            ) -> BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Err(StoreError::new("redis down")) })
            }
            fn invalidate_org<'a>(
                &'a self,
                _org_id: &'a str,
            ) -> BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Err(StoreError::new("redis down")) })
            }
        }

        let p = sample_principal();
        let ctx = sample_ctx();

        let open = CachedContextResolver::with_cache_and_ttl(
            RevocableResolver {
                calls: AtomicUsize::new(0),
                revoked: AtomicBool::new(false),
            },
            Arc::new(FailingCache),
            Duration::from_secs(60),
        );
        assert!(open.resolve(&p, &ctx).await.is_ok());

        let closed = CachedContextResolver::with_cache_and_ttl(
            RevocableResolver {
                calls: AtomicUsize::new(0),
                revoked: AtomicBool::new(false),
            },
            Arc::new(FailingCache),
            Duration::from_secs(60),
        )
        .with_failure_policy(StoreFailurePolicy::FailClosed);
        assert!(matches!(
            closed.resolve(&p, &ctx).await,
            Err(AuthError::Unavailable(_))
        ));
    }
}
