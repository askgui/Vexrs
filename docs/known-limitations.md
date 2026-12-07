# Known Limitations (Pre-`v1.0`)

This document summarizes current architectural and implementation boundaries of Vexrs before `v1.0`.

## 1. Single-Instance In-Memory Stores

The default server stores in `vexrs-server` are **in-memory and process-local**:

- `InMemoryIdempotencyStore` (bounded to `10,000` entries by default; prunes expired entries first, then evicts oldest completed entries).
- `InMemoryRateLimiter` (bounded to `10,000` buckets by default; prunes expired windows first, then oldest buckets).
- `InMemoryRoleCache` (bounded to `10,000` entries by default with 60 s TTL; explicit invalidation affects only the local process).
- `SamplingSecurityEventSink` (bounded to `10,000` burst buckets by default).

**Impact:** Running multiple server replicas behind a load balancer does **not** share rate-limit counters, idempotency keys, or role-cache invalidations across instances unless you supply shared implementations of `IdempotencyStore`, `RateLimiter`, and `RoleCache` (e.g. Redis, planned post-`v0.x` per [ADR 007](adr/007-backend-idempotencia-rate-limit.md)).

## 2. MSRV & Supply-Chain Audit Execution in CI

- `Cargo.toml` sets `rust-version = "1.88"` based on the highest `rust-version` declared by locked dependencies (`tonic 0.14.6`, `icu_* 2.4.0`), but actual compilation with `rustc 1.88.0` and `cargo deny` / `cargo audit` execution remain to be run in GitHub Actions CI.

## 3. Protobuf Extension Numbers

`proto/vexrs/policy/v1/policy.proto` uses internal-range extension numbers `50100..=50102`. Global registration is tracked before `v1.0` ([ADR 009](adr/009-numeros-extensao-protobuf.md)).

## 4. Test Harness Diagnostics

- `TestApp::sweep_policy` stops at the first mismatch, compares gRPC codes only (not `reason_code`), does not exercise the positive path, and skips the lower-role check for `Member` and `PlatformAdmin` methods (`Role::below` returns `None`).
- `TestApp::assert_isolated` only runs the supplied closure; it does not seed data or search responses for another tenant's data.
- A failing test reports the observed code, not the layer that produced it.
- `TestApp::sweep` (phase 1) addresses the sweep limits above; `vexrs explain` still checks the `INTERNAL` surface before API key and membership, unlike the gate, so strict reason checks flag those probes on `INTERNAL` services.

Planned evolution: [`docs/spec/diagnostico-causal.md`](spec/diagnostico-causal.md) ([ADR 032](adr/032-diagnostico-causal-em-testes.md)).
