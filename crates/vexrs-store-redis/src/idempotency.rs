use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use bytes::Bytes;
use redis::aio::ConnectionManager;
use redis::Script;
use serde::{Deserialize, Serialize};
use vexrs_server::{
    BoxFuture, CachedResponse, IdempotencyKey, IdempotencyLookup, IdempotencyStore, OwnershipToken,
    StoreError, DEFAULT_INFLIGHT_LEASE,
};

use crate::{hex_encode, store_err, DEFAULT_KEY_PREFIX};

const DEFAULT_IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

const ACQUIRE_LUA: &str = r#"
local cur = redis.call('GET', KEYS[1])
if cur then
  local prefix = string.sub(cur, 1, 2)
  if prefix == 'I:' then
    return { 'INFLIGHT', '' }
  elseif prefix == 'C:' then
    return { 'HIT', string.sub(cur, 3) }
  end
end
redis.call('SET', KEYS[1], 'I:' .. ARGV[1], 'PX', tonumber(ARGV[2]))
return { 'ACQUIRED', ARGV[1] }
"#;

const COMPLETE_LUA: &str = r#"
local cur = redis.call('GET', KEYS[1])
if cur == 'I:' .. ARGV[1] then
  redis.call('SET', KEYS[1], 'C:' .. ARGV[2], 'PX', tonumber(ARGV[3]))
  return 1
end
return 0
"#;

const RELEASE_LUA: &str = r#"
if redis.call('GET', KEYS[1]) == 'I:' .. ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"#;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct StoredResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body_b64: String,
    trailers: Vec<(String, String)>,
}

impl StoredResponse {
    fn from_cached(resp: &CachedResponse) -> Self {
        Self {
            status: resp.status,
            headers: resp.headers.clone(),
            body_b64: BASE64.encode(&resp.body),
            trailers: resp.trailers.clone(),
        }
    }

    fn into_cached(self) -> Result<CachedResponse, StoreError> {
        let body = BASE64
            .decode(&self.body_b64)
            .map_err(|e| StoreError::new(format!("invalid cached idempotency body: {e}")))?;
        Ok(CachedResponse {
            status: self.status,
            headers: self.headers,
            body: Bytes::from(body),
            trailers: self.trailers,
        })
    }
}

/// Shared Redis implementation of [`IdempotencyStore`].
#[derive(Clone)]
pub struct RedisIdempotencyStore {
    conn: ConnectionManager,
    prefix: String,
    ttl: Duration,
    inflight_lease: Duration,
}

impl RedisIdempotencyStore {
    pub fn new(conn: ConnectionManager) -> Self {
        Self {
            conn,
            prefix: DEFAULT_KEY_PREFIX.to_string(),
            ttl: DEFAULT_IDEMPOTENCY_TTL,
            inflight_lease: DEFAULT_INFLIGHT_LEASE,
        }
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn with_inflight_lease(mut self, lease: Duration) -> Self {
        self.inflight_lease = lease;
        self
    }

    fn redis_key(&self, key: &IdempotencyKey) -> String {
        format!(
            "{}idem:{}:{}:{}:{}",
            self.prefix,
            hex_encode(key.method.as_bytes()),
            hex_encode(key.actor.as_bytes()),
            hex_encode(key.scope.as_bytes()),
            hex_encode(key.key.as_bytes()),
        )
    }
}

fn generate_ownership_token() -> Result<OwnershipToken, StoreError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|e| StoreError::new(format!("failed to generate ownership token: {e}")))?;
    Ok(OwnershipToken::new(hex_encode(&raw)))
}

fn duration_ms_nonzero(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
}

impl IdempotencyStore for RedisIdempotencyStore {
    fn is_shared(&self) -> bool {
        true
    }

    fn acquire<'a>(
        &'a self,
        key: &'a IdempotencyKey,
    ) -> BoxFuture<'a, Result<IdempotencyLookup, StoreError>> {
        Box::pin(async move {
            let token = generate_ownership_token()?;
            let lease_ms = duration_ms_nonzero(self.inflight_lease);
            let rkey = self.redis_key(key);
            let mut conn = self.conn.clone();

            let (kind, payload): (String, String) = Script::new(ACQUIRE_LUA)
                .key(rkey)
                .arg(token.as_str())
                .arg(lease_ms)
                .invoke_async(&mut conn)
                .await
                .map_err(|e| store_err("idempotency acquire", e))?;

            match kind.as_str() {
                "INFLIGHT" => Ok(IdempotencyLookup::InFlight),
                "ACQUIRED" => Ok(IdempotencyLookup::Acquired(token)),
                "HIT" => {
                    let stored: StoredResponse = serde_json::from_str(&payload).map_err(|e| {
                        StoreError::new(format!("corrupt idempotency cache entry: {e}"))
                    })?;
                    Ok(IdempotencyLookup::Hit(stored.into_cached()?))
                }
                other => Err(StoreError::new(format!(
                    "unexpected idempotency acquire state `{other}`"
                ))),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        token: &'a OwnershipToken,
        response: CachedResponse,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let stored = StoredResponse::from_cached(&response);
            let json = serde_json::to_string(&stored).map_err(|e| {
                StoreError::new(format!("failed to serialize cached response: {e}"))
            })?;
            let ttl_ms = duration_ms_nonzero(self.ttl);
            let rkey = self.redis_key(key);
            let mut conn = self.conn.clone();

            let _: i32 = Script::new(COMPLETE_LUA)
                .key(rkey)
                .arg(token.as_str())
                .arg(json)
                .arg(ttl_ms)
                .invoke_async(&mut conn)
                .await
                .map_err(|e| store_err("idempotency complete", e))?;
            Ok(())
        })
    }

    fn release<'a>(
        &'a self,
        key: &'a IdempotencyKey,
        token: &'a OwnershipToken,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let rkey = self.redis_key(key);
            let mut conn = self.conn.clone();

            let _: i32 = Script::new(RELEASE_LUA)
                .key(rkey)
                .arg(token.as_str())
                .invoke_async(&mut conn)
                .await
                .map_err(|e| store_err("idempotency release", e))?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_response_roundtrips_binary_body_headers_and_trailers() {
        let orig = CachedResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/grpc".into())],
            body: Bytes::from_static(&[0, 0, 0, 0, 3, 1, 2, 255]),
            trailers: vec![("grpc-status".into(), "0".into())],
        };
        let encoded = serde_json::to_string(&StoredResponse::from_cached(&orig)).unwrap();
        let decoded: StoredResponse = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.into_cached().unwrap(), orig);
    }

    #[test]
    fn collision_free_keys_avoid_delimiter_ambiguity() {
        let k1 = IdempotencyKey {
            method: "a:b".into(),
            key: "c".into(),
            actor: "u".into(),
            scope: "s".into(),
        };
        let k2 = IdempotencyKey {
            method: "a".into(),
            key: "b:c".into(),
            actor: "u".into(),
            scope: "s".into(),
        };
        assert_ne!(
            format!(
                "{}:{}:{}:{}",
                hex_encode(k1.method.as_bytes()),
                hex_encode(k1.actor.as_bytes()),
                hex_encode(k1.scope.as_bytes()),
                hex_encode(k1.key.as_bytes())
            ),
            format!(
                "{}:{}:{}:{}",
                hex_encode(k2.method.as_bytes()),
                hex_encode(k2.actor.as_bytes()),
                hex_encode(k2.scope.as_bytes()),
                hex_encode(k2.key.as_bytes())
            )
        );
    }
}
