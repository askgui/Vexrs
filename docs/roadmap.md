# Vexrs Roadmap

> **Current stage:** Pre-`v1.0` (`v0.x`, `publish = false`). Core Rust crates, RustCrypto-backed `JobContext`, `vexrs-store-postgres` (verified against Postgres 16 RLS), TypeScript packages, `examples/notes/web` (verified via Playwright + `buf`), CLI, and offline conformance tests (`C-001`..`C-010`) are implemented.

## Pre-`v1.0` Release Gates

| Area | Status | What remains |
|---|---|---|
| **Cargo & npm publication prep** | Ready for `0.0.x` name reservation ([ADR 030](adr/030-reserva-de-nomes-em-registros.md)) | Execute `scripts/publish-crates.sh --execute`, `scripts/publish-npm.sh --execute`, and `buf push --exclude-unnamed` ([releasing guide](releasing.md)) |
| **`JobContext` cryptography (`vexrs-outbox`)** | Done | Uses RustCrypto (`sha2`, `hmac`, `zeroize`) verified against FIPS 180-4 and RFC 4231 vectors |
| **Postgres RLS adapter (`vexrs-store-postgres`)** | Done | Implemented with `sqlx` (`verify_role_is_safe`, parameterized `set_config`) and tested against Postgres 16 in Docker |
| **Browser end-to-end (`examples/notes/web`)** | Done | Vite/React app with local `buf generate` and Playwright Chromium E2E against `notes-server` |
| **MSRV verification (`ADR 029`)** | Pending CI run | Updated `rust-version = "1.88"` from `Cargo.lock` dependency metadata; run `msrv` job in GitHub Actions |
| **Supply-chain audit (`cargo-deny` / `cargo-audit`)** | Pending CI run | `deny.toml` license allowlist updated for `sqlx`/`rustls` graph; run in GitHub Actions |
| **Protobuf extension registry (`ADR 009`)** | Pending release | Submit global extension registration PR to `protocolbuffers/protobuf` once repository is public |
| **External security review & release** | Pending | External review of `vexrs-server/src/gate.rs`, tag `0.1.0-rc.1`, publish crates and npm packages |

## Post-`v1.0` (Deferred)

- Optional shared Redis backends for `IdempotencyStore` and `RateLimiter` ([ADR 007](adr/007-backend-idempotencia-rate-limit.md)).
- Pluggable policy decision engine interface (`OPA` / `Cedar`) ([ADR 012](adr/012-motor-autorizacao-plugavel.md)).
- Additional client SDKs (Go, Python, Kotlin, Swift) and sidecar proxy validated by `tests/conformance/`.
