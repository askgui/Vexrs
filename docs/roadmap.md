# Vexrs Roadmap

> **Current stage:** Pre-`v1.0` (`v0.x`, `publish = false`). Core Rust crates, TypeScript packages, CLI, and offline conformance tests (`C-001`..`C-010`) are implemented and verified offline.

## Pre-`v1.0` Release Gates

| Area | Status | What remains |
|---|---|---|
| **Cargo & npm publication prep** | In progress | Metadata, doc cleanup, bounded in-memory stores, `cargo package --dry-run` |
| **MSRV verification (`ADR 029`)** | Pending toolchain | Measure workspace MSRV with `cargo +<version> check --locked` and update `rust-version` & [`docs/msrv.md`](msrv.md) |
| **`JobContext` cryptography (`vexrs-outbox`)** | Experimental | Replace pure-Rust SHA-256/HMAC primitives in `job.rs` with audited RustCrypto (`sha2`, `hmac`, `zeroize`) + differential tests |
| **Postgres RLS adapter (`ADR 028`)** | Pending Docker | Implement `vexrs-store-postgres` with `sqlx` (zero ORM) and run adversarial RLS tests against live Postgres |
| **Browser end-to-end (`examples/notes/web`)** | Pending `buf` | Run `buf generate` in CI, build `examples/notes/web`, and test live browser gRPC-Web calls via Playwright |
| **Protobuf extension registry (`ADR 009`)** | Pending release | Register global Protobuf extension numbers (replacing `50100..=50102`) before `v1.0` |
| **Security review & crate audit** | Pending network/review | Run `cargo deny check` / `cargo audit` in CI and perform external review of `vexrs-server/src/gate.rs` |

## Post-`v1.0` (Deferred)

- Optional shared Redis backends for `IdempotencyStore` and `RateLimiter` ([ADR 007](adr/007-backend-idempotencia-rate-limit.md)).
- Pluggable policy decision engine interface (`OPA` / `Cedar`) ([ADR 012](adr/012-motor-autorizacao-plugavel.md)).
- Additional client SDKs (Go, Python, Kotlin, Swift) and sidecar proxy validated by `tests/conformance/`.
