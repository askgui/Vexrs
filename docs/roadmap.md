# Vexrs Roadmap

> **Current stage:** Pre-`v1.0` (`0.2.0` preview release; API unstable, not for production use). Core Rust crates, RustCrypto-backed `JobContext`, `vexrs-store-postgres`, `vexrs-store-redis`, the opt-in `vexrs-cedar` engine, `vexrs-loadtest`, TypeScript packages, `examples/notes/web`, the CLI, and the language-independent conformance suite (`C-001`..`C-032`, [ADR 036](adr/036-suite-de-conformidade-independente.md)) are implemented. Rows marked *CI pending* are implemented and wired into CI, but have not had their first full run yet.

## Pre-`v1.0` Release Gates

| Area | Status | What remains |
|---|---|---|
| **Crates release (`0.1.0` on crates.io)** | Published (`0.2.0` ready) | Initial 14 Rust crates (`0.1.0`) published on `crates.io`; `0.2.0` (15 crates, adding `vexrs-loadtest`) ready ([releasing guide](releasing.md)) |
| **`JobContext` cryptography (`vexrs-outbox`)** | Implemented | Uses RustCrypto (`sha2`, `hmac`, `zeroize`) with FIPS 180-4 and RFC 4231 test vectors; external review pending |
| **Postgres RLS adapter (`vexrs-store-postgres`)** | Implemented, *CI pending* | Run the live adversarial suite (`tests/rls_live.rs`, `VEXRS_TEST_POSTGRES_URL`) in the CI `postgres-rls` job |
| **Remaining registry releases (`0.2.0`)** | Pending | Publish npm packages (`scripts/publish-npm.ps1` / `scripts/publish-npm.sh --execute`) and BSR module (`buf push --exclude-unnamed`) |
| **Browser end-to-end (`examples/notes/web`)** | Implemented, *CI pending* | Run the Playwright flow in the CI `browser-e2e` job |
| **MSRV verification ([ADR 029](adr/029-politica-msrv.md))** | *CI pending* | Run the `msrv` job (`rustc 1.88.0`; `1.89.0` for `vexrs-cedar` and `vexrs-cli`) |
| **Supply-chain audit (`cargo-deny` / `cargo-audit`)** | *CI pending* | Run the `deny` job and review the license allowlist in `deny.toml` |
| **Protobuf extension registry ([ADR 009](adr/009-numeros-extensao-protobuf.md))** | Pending release | Submit the global extension registration PR to `protocolbuffers/protobuf` once the repository is public |
| **External security review & release** | Pending | External review of `vexrs-server/src/gate.rs`, tag `0.2.0-rc.1`, publish release candidates |

## Causal Diagnostics in `vexrs-testing` ([ADR 032](adr/032-diagnostico-causal-em-testes.md))

| Phase | Status | Scope |
|---|---|---|
| **1. Collecting sweep** | Implemented | `TestApp::sweep` + `SweepReport`: no mid-run panic, `reason_code` checks (with `explain` aligned to gate order), positive path, generated fixtures, credential conflict |
| **2. Three oracles** | Implemented | Compare `explain`, `SecurityEvent` and response code; classify the culprit layer (`Culprit` + `classify`) |
| **3. Canary isolation** | Implemented (*Postgres live CI pending*) | `TestApp::prove_isolation` with `TenantSeeder`, response body inspection and optional `StoreIsolationProbe` (`DomainLeak` vs `StoreLeak`) |
| **4. Stage trace** | Implemented | Per-stage pipeline trace behind Cargo feature `diagnostics` in `vexrs-server` (`first_divergent_stage`, zero cost when off) |
| **5. Counterfactuals** | Implemented | Discrete `Dimension` counterfactuals, `Note::SecurityNotApplied` and `ddmin` under `CounterfactualBudget` |
| **6. Tooling** | Implemented | `vexrs diff` (`--base-ref`, `--engine cedar`, `--waivers`), `TestApp::assert_monotonic()`, `mutate()` / `TestApp::mutation_score()`, `require_reason_coverage`, `shadow_disagreements()` |
| **7. Domain origin** | Implemented | Optional `#[origin("dominio.regra")]` in `vexrs-errors-derive`, `DomainOrigin` stripped by `StripSourceDetailsLayer`, `Culprit::Domain { origin }` |

## Post-`v1.0` (Deferred)

- Additional authorization engines (for example OPA) behind the `AuthorizationEngine` trait; Cedar already ships as the opt-in `vexrs-cedar` crate ([ADR 012](adr/012-motor-autorizacao-plugavel.md), [ADR 030](adr/030-motor-cedar-plugavel.md)).
- Additional client SDKs (Go, Python, Kotlin, Swift) and sidecar proxy validated by `tests/conformance/`.
