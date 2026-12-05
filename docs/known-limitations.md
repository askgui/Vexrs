# Known Limitations (Pre-`v1.0`)

This document summarizes current architectural and implementation boundaries of Vexrs before `v1.0`.

## 1. Single-Instance In-Memory Stores

The default server stores in `vexrs-server` are **in-memory and process-local**:

- `InMemoryIdempotencyStore` (bounded to `10,000` entries by default; prunes expired entries first, then evicts oldest completed entries).
- `InMemoryRateLimiter` (bounded to `10,000` buckets by default; prunes expired windows first, then oldest buckets).
- `InMemoryRoleCache` (bounded to `10,000` entries by default with 60 s TTL; explicit invalidation affects only the local process).
- `SamplingSecurityEventSink` (bounded to `10,000` burst buckets by default).

**Impact:** Running multiple server replicas behind a load balancer does **not** share rate-limit counters, idempotency keys, or role-cache invalidations across instances unless you supply shared implementations of `IdempotencyStore`, `RateLimiter`, and `RoleCache` (e.g. Redis, planned post-`v0.x` per [ADR 007](adr/007-backend-idempotencia-rate-limit.md)).

## 2. Experimental `JobContext` Cryptography (`vexrs-outbox`)

`crates/vexrs-outbox/src/job.rs` currently uses pure-Rust SHA-256 and HMAC-SHA256 primitives. **Do not use `JobContext` in production** until those primitives are replaced with audited RustCrypto crates (`sha2`, `hmac`, `zeroize`) as tracked in [`docs/roadmap.md`](roadmap.md).

## 3. Persistence Isolation & Live Postgres (`vexrs-store`)

`vexrs-store` provides `TenantScope` helpers and SQL/DDL statement generation for Postgres RLS (`PostgresRls`), verified in memory. A concrete `sqlx` driver crate (`vexrs-store-postgres`, [ADR 028](adr/028-driver-postgres-vexrs-store.md)) and adversarial tests against a live Postgres container remain pending.

## 4. Browser End-to-End & MSRV Measurement

- Browser client code generation (`examples/notes/web`) and live browser Playwright tests await `buf` in CI.
- `rust-version = "1.75"` in `Cargo.toml` has not yet been compiled with a `1.75.0` toolchain (see [`docs/msrv.md`](msrv.md)).

## 5. Protobuf Extension Numbers

`proto/vexrs/policy/v1/policy.proto` uses internal-range extension numbers `50100..=50102`. Global registration is tracked before `v1.0` ([ADR 009](adr/009-numeros-extensao-protobuf.md)).
