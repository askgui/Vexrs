//! Method-level rate limiting (`ByIp`, `ByActor`, `ByTenant`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use http::HeaderMap;
use vexrs_core::AuthorizedState;
use vexrs_policy::{RateKey, RateLimit};

use crate::auth::{BoxFuture, HeaderView};
use crate::idempotency::actor_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Exceeded { retry_after_secs: u64 },
}

pub trait RateLimiter: Send + Sync {
    fn check_and_record<'a>(
        &'a self,
        bucket_key: &'a str,
        limit: &'a RateLimit,
    ) -> BoxFuture<'a, RateLimitDecision>;
}

struct Window {
    started_at: Instant,
    count: u32,
}

#[derive(Default)]
pub struct InMemoryRateLimiter {
    windows: Mutex<HashMap<String, Window>>,
}

impl RateLimiter for InMemoryRateLimiter {
    fn check_and_record<'a>(
        &'a self,
        bucket_key: &'a str,
        limit: &'a RateLimit,
    ) -> BoxFuture<'a, RateLimitDecision> {
        Box::pin(async move {
            let window_len = Duration::from_secs(u64::from(limit.per_seconds.max(1)));
            let now = Instant::now();
            let mut map = self.windows.lock().unwrap_or_else(|e| e.into_inner());

            let entry = map.entry(bucket_key.to_string()).or_insert(Window {
                started_at: now,
                count: 0,
            });

            let elapsed = now.saturating_duration_since(entry.started_at);
            if elapsed >= window_len {
                entry.started_at = now;
                entry.count = 1;
                return RateLimitDecision::Allowed;
            }

            if entry.count < limit.requests {
                entry.count += 1;
                return RateLimitDecision::Allowed;
            }

            let remaining = window_len.saturating_sub(elapsed).as_secs().max(1);
            RateLimitDecision::Exceeded {
                retry_after_secs: remaining,
            }
        })
    }
}

pub fn rate_bucket_key(
    method: &str,
    key_kind: RateKey,
    headers: &HeaderMap,
    state: Option<&AuthorizedState>,
) -> String {
    let subject = match key_kind {
        RateKey::ByIp | RateKey::Unspecified => {
            let ip = HeaderView::get(headers, "x-forwarded-for")
                .and_then(|v| v.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| HeaderView::get(headers, "x-real-ip"))
                .unwrap_or("unknown");
            format!("ip:{}", ip)
        }
        RateKey::ByActor => match state {
            Some(s) => actor_key(&s.actor()),
            None => "ip:unknown".to_string(),
        },
        RateKey::ByTenant => match state {
            Some(s) => {
                if let Ok(t) = s.tenant() {
                    format!("tenant:{}", t.as_str())
                } else if let Ok(o) = s.organization() {
                    format!("org:{}", o.as_str())
                } else {
                    actor_key(&s.actor())
                }
            }
            None => "ip:unknown".to_string(),
        },
    };
    format!("{}::{}", method, subject)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn allows_up_to_limit_and_rejects_excess() {
        let limiter = InMemoryRateLimiter::default();
        let limit = RateLimit {
            requests: 2,
            per_seconds: 60,
            key: RateKey::ByIp,
        };

        assert_eq!(
            limiter.check_and_record("m::ip:1.2.3.4", &limit).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_and_record("m::ip:1.2.3.4", &limit).await,
            RateLimitDecision::Allowed
        );
        match limiter.check_and_record("m::ip:1.2.3.4", &limit).await {
            RateLimitDecision::Exceeded { retry_after_secs } => assert!(retry_after_secs >= 1),
            RateLimitDecision::Allowed => panic!("deveria bloquear a 3a requisição"),
        }
        assert_eq!(
            limiter.check_and_record("m::ip:5.6.7.8", &limit).await,
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn recovers_from_poisoned_mutex() {
        let limiter = std::sync::Arc::new(InMemoryRateLimiter::default());
        let cloned = limiter.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.windows.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        let limit = RateLimit {
            requests: 1,
            per_seconds: 60,
            key: RateKey::ByIp,
        };
        assert_eq!(
            limiter.check_and_record("m::ip:1.2.3.4", &limit).await,
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn bounds_memory_when_receiving_many_distinct_buckets() {
        let limiter = InMemoryRateLimiter::default();
        let limit = RateLimit {
            requests: 5,
            per_seconds: 60,
            key: RateKey::ByIp,
        };
        for i in 0..10_005u32 {
            let bucket = format!("m::ip:10.0.{}.{}", i / 256, i % 256);
            assert_eq!(
                limiter.check_and_record(&bucket, &limit).await,
                RateLimitDecision::Allowed
            );
        }
        let len = limiter
            .windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        assert!(len <= 10_000, "expected bounded windows, got {len}");
    }
}
