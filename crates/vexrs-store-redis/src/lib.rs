//! # vexrs-store-redis
//!
//! Optional shared Redis backend for multi-instance Vexrs deployments.
//!
//! Implements all four state store contracts across replicas:
//! - [`RedisIdempotencyStore`] ([`IdempotencyStore`](vexrs_server::IdempotencyStore))
//! - [`RedisRateLimiter`] ([`RateLimiter`](vexrs_server::RateLimiter))
//! - [`RedisRoleCache`] ([`RoleCache`](vexrs_server::RoleCache))
//! - [`RedisReplayGuard`] ([`ReplayGuard`](vexrs_outbox::ReplayGuard))

mod idempotency;
mod rate_limit;
mod replay_guard;
mod role_cache;

use std::fmt::Write as _;

use redis::aio::ConnectionManager;
use vexrs_server::StoreError;

pub use idempotency::RedisIdempotencyStore;
pub use rate_limit::RedisRateLimiter;
pub use replay_guard::RedisReplayGuard;
pub use role_cache::RedisRoleCache;

/// Default Redis key prefix used by all adapters in this crate.
pub const DEFAULT_KEY_PREFIX: &str = "vexrs:";

/// Opens a reconnecting async [`ConnectionManager`] for the given Redis URL.
pub async fn connect(url: &str) -> Result<ConnectionManager, StoreError> {
    let client =
        redis::Client::open(url).map_err(|e| StoreError::new(format!("invalid Redis URL: {e}")))?;
    ConnectionManager::new(client)
        .await
        .map_err(|e| StoreError::new(format!("failed to connect to Redis: {e}")))
}

/// Convenience bundle constructing all four Redis-backed stores sharing one
/// [`ConnectionManager`] and key prefix.
#[derive(Clone)]
pub struct RedisStores {
    conn: ConnectionManager,
    prefix: String,
}

impl RedisStores {
    pub fn new(conn: ConnectionManager) -> Self {
        Self {
            conn,
            prefix: DEFAULT_KEY_PREFIX.to_string(),
        }
    }

    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        Ok(Self::new(connect(url).await?))
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn idempotency_store(&self) -> RedisIdempotencyStore {
        RedisIdempotencyStore::new(self.conn.clone()).with_prefix(self.prefix.clone())
    }

    pub fn rate_limiter(&self) -> RedisRateLimiter {
        RedisRateLimiter::new(self.conn.clone()).with_prefix(self.prefix.clone())
    }

    pub fn role_cache(&self) -> RedisRoleCache {
        RedisRoleCache::new(self.conn.clone()).with_prefix(self.prefix.clone())
    }

    pub fn replay_guard(&self) -> RedisReplayGuard {
        RedisReplayGuard::new(self.conn.clone()).with_prefix(self.prefix.clone())
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn store_err(op: &str, err: redis::RedisError) -> StoreError {
    StoreError::new(format!("redis {op}: {err}"))
}
