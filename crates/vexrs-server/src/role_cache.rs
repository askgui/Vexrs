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

pub trait RoleCache: Send + Sync {
    fn get(&self, key: &RoleCacheKey) -> Option<AuthorizedState>;
    fn put(&self, key: RoleCacheKey, state: AuthorizedState, ttl: Duration);
    fn invalidate_user(&self, user_id: &str);
    fn invalidate_org(&self, org_id: &str);
}

struct CachedEntry {
    state: AuthorizedState,
    expires_at: Instant,
}

#[derive(Default)]
pub struct InMemoryRoleCache {
    entries: Mutex<HashMap<RoleCacheKey, CachedEntry>>,
}

impl InMemoryRoleCache {
    fn lock_entries(&self) -> std::sync::MutexGuard<'_, HashMap<RoleCacheKey, CachedEntry>> {
        self.entries.lock().unwrap_or_else(|e| {
            // Clear potentially half-updated cache entries when recovering from a panic.
            let mut guard = e.into_inner();
            guard.clear();
            guard
        })
    }
}

impl RoleCache for InMemoryRoleCache {
    fn get(&self, key: &RoleCacheKey) -> Option<AuthorizedState> {
        let now = Instant::now();
        let mut map = self.lock_entries();
        match map.get(key) {
            Some(entry) if entry.expires_at > now => Some(entry.state.clone()),
            Some(_) => {
                map.remove(key);
                None
            }
            None => None,
        }
    }

    fn put(&self, key: RoleCacheKey, state: AuthorizedState, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let mut map = self.lock_entries();
        map.insert(
            key,
            CachedEntry {
                state,
                expires_at: Instant::now() + ttl,
            },
        );
    }

    fn invalidate_user(&self, user_id: &str) {
        let mut map = self.lock_entries();
        map.retain(|k, v| {
            k.subject != user_id && v.state.actor_user().ok().map(|u| u.as_str()) != Some(user_id)
        });
    }

    fn invalidate_org(&self, org_id: &str) {
        let mut map = self.lock_entries();
        map.retain(|k, _| k.organization != org_id);
    }
}

/// Envolve um [`ContextResolver`] com cache de papéis/pertencimento.
pub struct CachedContextResolver<R> {
    inner: R,
    cache: Arc<dyn RoleCache>,
    ttl: Duration,
}

impl<R> CachedContextResolver<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            cache: Arc::new(InMemoryRoleCache::default()),
            ttl: DEFAULT_ROLE_CACHE_TTL,
        }
    }

    pub fn with_cache_and_ttl(inner: R, cache: Arc<dyn RoleCache>, ttl: Duration) -> Self {
        Self { inner, cache, ttl }
    }

    pub fn cache(&self) -> &dyn RoleCache {
        self.cache.as_ref()
    }
}

impl<R: ContextResolver> ContextResolver for CachedContextResolver<R> {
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
            if let Some(hit) = self.cache.get(&key) {
                return Ok(hit);
            }
            let resolved = self.inner.resolve(principal, context).await?;
            self.cache.put(key, resolved.clone(), self.ttl);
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
        resolver.cache().invalidate_user("usr_1");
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
        resolver.cache().invalidate_org("org_1");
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

    #[test]
    fn poisoned_mutex_clears_cache_and_does_not_panic() {
        let cache = Arc::new(InMemoryRoleCache::default());
        let key = RoleCacheKey::new(&sample_principal(), &sample_ctx());
        let state = AuthorizedState::User {
            user: UserId::from_proto("usr_1").unwrap(),
        };
        cache.put(key.clone(), state, Duration::from_secs(60));

        let cloned = cache.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.entries.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        assert!(cache.get(&key).is_none());
        cache.invalidate_user("usr_1");
        cache.invalidate_org("org_1");
    }

    #[test]
    fn bounds_memory_when_receiving_many_distinct_keys() {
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
            cache.put(key, state.clone(), Duration::from_secs(60));
        }
        let len = cache.entries.lock().unwrap_or_else(|e| e.into_inner()).len();
        assert!(len <= 10_000, "expected bounded cache entries, got {len}");
    }
}
