# Vexrs

> **Rust + TypeScript RPC boundary framework for frontend-to-backend systems.** Single `.proto` contract,
> **access policy declared next to the contract**, server-resolved identity, and compile/boot checks
> that **refuse to compile or start** when the policy is incomplete.

> **Status:** Rust + TypeScript core (`v0.0`–`v0.8`) implemented and tested offline; pre-`v1.0` (**not published to `crates.io`/`npm` yet**).
> **License:** `MIT OR Apache-2.0` + DCO 1.1 (`Signed-off-by`, see [ADR-008](docs/adr/008-licenca-e-dco.md), [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), and [CONTRIBUTING.md](CONTRIBUTING.md)). `publish = false` until `v1.0`.

[Versão em Português](README.md) · Documentation: [`docs/QUICKSTART.md`](docs/QUICKSTART.md) (< 15 min) · [`docs/Whitepaper.en.md`](docs/Whitepaper.en.md) (current architecture) · [`docs/Whitepaper.md`](docs/Whitepaper.md) (PT-BR) · [`CONVENTIONS.md`](CONVENTIONS.md) · [`docs/HARDENING.md`](docs/HARDENING.md) (pre-v1.0 hardening) ·
[`docs/spec/wire-protocol.md`](docs/spec/wire-protocol.md) · [`docs/spec/jobcontext.md`](docs/spec/jobcontext.md) · [`docs/spec/rls.md`](docs/spec/rls.md) · [`docs/msrv.md`](docs/msrv.md) · [`docs/adr/`](docs/adr/README.md) · [`skills/`](skills/README.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md)

## Prerequisites (`protoc >= 3.15`)

- **Linux (Debian/Ubuntu):** `sudo apt-get install -y protobuf-compiler`
- **macOS (Homebrew):** `brew install protobuf`
- **Windows (winget):** `winget install Google.Protobuf` (or set `PROTOC=C:\path\to\protoc.exe`)

See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) for the full 15-minute walkthrough.

## Quick start (offline verification)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --offline
cargo bench -p vexrs-server --offline
cargo run -q -p vexrs-cli -- check --report
cargo run -q -p vexrs-cli -- doctor
pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint   # when `buf` is available in PATH
```

## What is already built

| Component | Status |
|---|---|
| `vexrs-core`: `Role`, `Actor`, `AuthorizedState`, `TenantScope`, `typed_id!`, `SecretString`, headers, common types | implemented & tested |
| `vexrs-policy`: policy model, **invariants I1–I9, I11–I13**, `scan_depth` (nested I7), report (`text`/`markdown`/`json`, warnings, `target` exceptions), offline `explain` | implemented & tested |
| `vexrs-errors` + `vexrs-errors-derive`: `Code`, `#[derive(VexrsError)]` (`#[code]`, `#[public]`), `compile_fail` doctests | implemented & tested |
| `vexrs-build`: compiles `proto3` contracts (`package` mandatory) via `protoc` (`>= 3.15`) preserving extensions `50100..=50102`, streaming (I13), nested subfields (`scan_depth`), fail-closed on missing `input_type` (`UnresolvedRequestType`), depth/length guards + fixture matrix and hostile-input tests | implemented & tested |
| `vexrs-server`: `Vexrs::builder()` (I1 + I10), `VexrsGateLayer`, `RequestExt`, `StripSourceDetailsLayer`, `VexrsTelemetryLayer` (skips `grpc.health.v1`), `SecurityEventSink` w/ sampling, `JwtBearer`/`ApiKeyAuthenticator`/`ScopedTokenAuthenticator`, `IdempotencyStore`, `RateLimiter`, `RoleCache`, `x-vexrs-version`, `gate_bench` | implemented & tested |
| `vexrs-testing`: `TestApp`, `sweep_policy`, `assert_isolated`, conformance scenarios `C-001`..`C-010`, and security suite (§13.3) | implemented & tested |
| `vexrs-outbox`: opt-in transactional outbox, payload credential rejection, `OutboxWorker`, and signed `JobContext` v2 (128-bit `job_id` + `ReplayGuard`, `SecretBytes`, `MAX_ENVELOPE_LEN`, `max_ttl`, `clock_skew`, `>= 32B` keys, per-actor revocation, FIPS 180-4 + RFC 4231 vectors) | implemented (`JobContext` **experimental** until H1.2 RustCrypto, see [`docs/HARDENING.md`](docs/HARDENING.md) H1 and [`docs/spec/jobcontext.md`](docs/spec/jobcontext.md)) |
| `vexrs-store`: opt-in `TenantScope`, `ScopedRecord<T>`, `InMemoryScopedTable`, `PostgresRls` (`SET LOCAL` + DDL helpers), `InMemoryRlsAdapter` | implemented & tested |
| `vexrs` (CLI): `check` (`--report`, `--format`, `--strict-package`), `report`, `explain`, `doctor`, `new app|service`, `gen` | implemented & tested |
| `@vexrs/client` & `@vexrs/react`: gRPC-Web transport, interceptors (`context`, `error`, `idempotency`, `retry`, `redactingLogger`), `common.ts`, `VexrsProvider`, `useQuery` (mandatory `input` when fields exist), `useMutation` | implemented & tested |
| `examples/notes/server`: Tonic + gRPC-Web server + `vexrs-build` + `vexrs-store` + `vexrs-outbox`, `VEXRS_ALLOWED_ORIGINS` deny-by-default CORS, and live TCP L1 tests | implemented & tested |
| `skills/`: `vexrs-add-service`, `vexrs-security-review`, `vexrs-write-security-tests` | implemented |

## What remains / depends on external tooling

- **Browser app `examples/notes/web` (Day 5) & `buf lint`/`buf generate`:** depend on `buf` in `PATH` + live browser end-to-end call.
- **Live Postgres in `examples/notes` (Day 6):** Docker/Postgres container + concrete SQL driver (`sqlx`) in `vexrs-store` / optional Redis backend in `vexrs-server` (ADR-007).
- **`prost-reflect` / `protox` / `trybuild`:** optional replacements once `crates.io` is reachable.
- **Pre-`v1.0` / Post-`v0.x` (§17, §19):** switch `publish = true` for `v1.0` release, global Protobuf extension number registration (ADR-009), pluggable OPA/Cedar engine (ADR-012), and non-TS/Rust clients (§19).

## Repository layout

```text
vexrs/
├─ CONVENTIONS.md              # normative rules (MUST / MUST NOT)
├─ CONTRIBUTING.md             # contribution policy (MIT OR Apache-2.0 + DCO 1.1)
├─ LICENSE-MIT / LICENSE-APACHE # official dual-license texts
├─ README.md / README.en.md    # PT-BR and English entry points
├─ docs/
│  ├─ QUICKSTART.md              # 15-min walkthrough (prerequisites, new app, check, call)
│  ├─ Whitepaper.md / .en.md   # architecture & current status (v0.0–v0.8 offline)
│  ├─ SPEC.md                  # original historical v0.4-draft design spec
│  ├─ FIRST-TASKS.md           # build roadmap (Days 0–7) & remaining gaps
│  ├─ HARDENING.md             # pre-v1.0 hardening plan (H1–H5)
│  ├─ msrv.md                  # MSRV policy & crate table (ADR-029)
│  ├─ spec/                    # wire-protocol.md, jobcontext.md, rls.md
│  └─ adr/                     # architectural decision records (ADRs 001–029)
├─ proto/vexrs/{policy,common}/v1
├─ crates/
│  ├─ vexrs-core/
│  ├─ vexrs-policy/
│  ├─ vexrs-errors/
│  ├─ vexrs-errors-derive/
│  ├─ vexrs-build/
│  ├─ vexrs-server/            # incl. benches/gate_bench.rs
│  ├─ vexrs-testing/
│  ├─ vexrs-outbox/
│  └─ vexrs-store/
├─ packages/{client,react}/    # @vexrs/client, @vexrs/react
├─ cli/                        # `vexrs` binary
├─ skills/                     # official AI coding skills (§14.1)
├─ tests/{conformance,security}/
└─ examples/notes/             # proof server (Tonic/gRPC-Web)
```
