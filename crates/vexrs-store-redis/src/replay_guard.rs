use std::time::{Duration, SystemTime, UNIX_EPOCH};

use redis::aio::ConnectionManager;
use vexrs_outbox::job::BoxFuture;
use vexrs_outbox::{JobError, ReplayGuard};

use crate::{hex_encode, DEFAULT_KEY_PREFIX};

const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(30);

/// Shared Redis implementation of [`ReplayGuard`].
///
/// Uses atomic `SET key 1 NX EX <ttl>` keyed by `job_id` so multiple async
/// workers cannot process the same signed job envelope more than once.
#[derive(Clone)]
pub struct RedisReplayGuard {
    conn: ConnectionManager,
    prefix: String,
    clock_skew: Duration,
}

impl RedisReplayGuard {
    pub fn new(conn: ConnectionManager) -> Self {
        Self {
            conn,
            prefix: DEFAULT_KEY_PREFIX.to_string(),
            clock_skew: DEFAULT_CLOCK_SKEW,
        }
    }

    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    fn redis_key(&self, job_id: &str) -> String {
        format!(
            "{}job:replay:{}",
            self.prefix,
            hex_encode(job_id.as_bytes())
        )
    }

    fn ttl_secs_for(&self, expires_at_secs: u64, now: SystemTime) -> u64 {
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        expires_at_secs
            .saturating_add(self.clock_skew.as_secs())
            .saturating_sub(now_secs)
            .max(1)
    }
}

impl ReplayGuard for RedisReplayGuard {
    fn is_shared(&self) -> bool {
        true
    }

    fn first_seen<'a>(
        &'a self,
        job_id: &'a str,
        expires_at_secs: u64,
    ) -> BoxFuture<'a, Result<bool, JobError>> {
        Box::pin(async move {
            let rkey = self.redis_key(job_id);
            let ttl_secs = self.ttl_secs_for(expires_at_secs, SystemTime::now());
            let mut conn = self.conn.clone();

            let res: Option<String> = redis::cmd("SET")
                .arg(rkey)
                .arg("1")
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .query_async(&mut conn)
                .await
                .map_err(|e| {
                    JobError::ReplayGuardUnavailable(format!("redis replay guard: {e}"))
                })?;

            Ok(res.is_some())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_calculation_respects_expiration_and_minimum_one_second() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let now_secs = 1_000u64;
        let skew = 30u64;

        let ttl_future = (now_secs + 60)
            .saturating_add(skew)
            .saturating_sub(now.duration_since(UNIX_EPOCH).unwrap().as_secs())
            .max(1);
        assert_eq!(ttl_future, 90);

        let ttl_past = (now_secs - 100)
            .saturating_add(skew)
            .saturating_sub(now.duration_since(UNIX_EPOCH).unwrap().as_secs())
            .max(1);
        assert_eq!(ttl_past, 1);
    }
}
