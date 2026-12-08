# vexrs-store-redis

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Optional shared Redis adapters for multi-instance Vexrs deployments:

- `RedisIdempotencyStore`: atomic `acquire`/`complete`/`release` with `InFlight` lease (`PX`) and `OwnershipToken` verification via Lua scripts.
- `RedisRateLimiter`: atomic single-round-trip GCRA rate limiter using Redis server `TIME`.
- `RedisRoleCache`: TTL-backed role/membership cache with user/org key indexes for immediate cross-replica invalidation (`invalidate_user` / `invalidate_org`).
- `RedisReplayGuard`: atomic `SET NX EX` anti-replay guard for `JobContext` v2.

## Running Live Redis Integration Tests

```powershell
$env:VEXRS_TEST_REDIS_URL = "redis://127.0.0.1:6379"
$env:VEXRS_REQUIRE_LIVE_REDIS = "1"
cargo test -p vexrs-store-redis --locked
```
