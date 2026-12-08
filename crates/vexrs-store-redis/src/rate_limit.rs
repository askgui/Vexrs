use redis::aio::ConnectionManager;
use redis::Script;
use vexrs_policy::RateLimit;
use vexrs_server::{BoxFuture, RateLimitDecision, RateLimiter, StoreError};

use crate::{hex_encode, store_err, DEFAULT_KEY_PREFIX};

const GCRA_LUA: &str = r#"
if redis.replicate_commands then
  redis.replicate_commands()
end
local reqs = tonumber(ARGV[1])
local per_s = tonumber(ARGV[2])
if reqs <= 0 then
  return { 0, per_s }
end
local t = redis.call('TIME')
local now_us = tonumber(t[1]) * 1000000 + tonumber(t[2])
local window_us = per_s * 1000000
local tau_us = math.max(1, math.floor(window_us / reqs))
local burst_us = tau_us * (reqs - 1)
local cur = redis.call('GET', KEYS[1])
local tat_us = now_us
if cur then
  local stored = tonumber(cur)
  if stored and stored > now_us then
    tat_us = stored
  end
end
local allow_deadline_us = now_us + burst_us
if tat_us <= allow_deadline_us then
  local new_tat_us = tat_us + tau_us
  local ttl_ms = math.max(1, math.ceil((new_tat_us - now_us) / 1000))
  redis.call('SET', KEYS[1], string.format('%.0f', new_tat_us), 'PX', ttl_ms)
  return { 1, 0 }
end
local wait_us = tat_us - allow_deadline_us
local retry_secs = math.max(1, math.ceil(wait_us / 1000000))
return { 0, retry_secs }
"#;

/// Shared Redis GCRA implementation of [`RateLimiter`].
///
/// Uses a single atomic Lua script with Redis server `TIME` so all replicas
/// enforce identical rate limits without inter-node clock skew.
#[derive(Clone)]
pub struct RedisRateLimiter {
    conn: ConnectionManager,
    prefix: String,
}

impl RedisRateLimiter {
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

    fn redis_key(&self, bucket_key: &str) -> String {
        format!("{}rl:{}", self.prefix, hex_encode(bucket_key.as_bytes()))
    }
}

impl RateLimiter for RedisRateLimiter {
    fn is_shared(&self) -> bool {
        true
    }

    fn check_and_record<'a>(
        &'a self,
        bucket_key: &'a str,
        limit: &'a RateLimit,
    ) -> BoxFuture<'a, Result<RateLimitDecision, StoreError>> {
        Box::pin(async move {
            let rkey = self.redis_key(bucket_key);
            let mut conn = self.conn.clone();
            let per_secs = u64::from(limit.per_seconds.max(1));

            let (allowed, retry_after_secs): (i64, u64) = Script::new(GCRA_LUA)
                .key(rkey)
                .arg(limit.requests)
                .arg(per_secs)
                .invoke_async(&mut conn)
                .await
                .map_err(|e| store_err("rate_limit", e))?;

            if allowed == 1 {
                Ok(RateLimitDecision::Allowed)
            } else {
                Ok(RateLimitDecision::Exceeded {
                    retry_after_secs: retry_after_secs.max(1),
                })
            }
        })
    }
}
