![Vexrs — Verified EXposure Rules for Services](docs/REV.png)

# Vexrs

**Verified EXposure Rules for Services.**

> **Rust + TypeScript RPC boundary framework.** Single `.proto` contract, access policy declared next to each method, server-resolved identity, and compile/boot checks that **refuse to start** when the policy is incomplete.
> *"Verified" means checked automatically at build, boot, and test time. It is not a formal proof.*

> **Status:** Pre-`v1.0` (`v0.x`, `publish = false`). Core Rust crates, TypeScript packages, CLI, and offline conformance tests are implemented; external integration gates (RustCrypto `JobContext`, MSRV measurement, real Postgres RLS, live browser e2e) are tracked on the [Roadmap](docs/roadmap.md).
> **License:** `MIT OR Apache-2.0` + DCO 1.1 (`Signed-off-by`; see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

[Versão em Português](README.pt-BR.md) · [Quickstart (< 15 min)](docs/QUICKSTART.md) · [Architecture](docs/architecture/README.md) · [Specs](docs/spec/wire-protocol.md) · [ADRs](docs/adr/README.md) · [Known Limitations](docs/known-limitations.md) · [Roadmap](docs/roadmap.md) · [Conventions](CONVENTIONS.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## Why Vexrs

Typed RPC contracts guarantee data **shape**, not **authorization**. Vexrs binds access policy (`surface`, `auth`, `scope`, `min_role`, `api_key`, `rate`, `idempotent`) directly to `.proto` options, verifies invariants I1–I13 at build and server boot, resolves identity/scope exclusively on the server (`AuthorizedState` / `RequestExt`), and generates a matching TypeScript/React client.

## Prerequisites (`protoc >= 3.15`)

- **Linux (Debian/Ubuntu):** `sudo apt-get install -y protobuf-compiler`
- **macOS (Homebrew):** `brew install protobuf`
- **Windows (winget):** `winget install Google.Protobuf` (or set `PROTOC=/path/to/protoc`)

See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) for the full walkthrough.

## Verify Locally

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --offline
cargo run -q -p vexrs-cli --locked -- check --report
pnpm install --frozen-lockfile && pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint   # when `buf` is installed in PATH
```

## Workspace Map

- `crates/vexrs-core`, `vexrs-policy`, `vexrs-errors` (+ `-derive`), `vexrs-build`: Contract types, raw descriptor policy decoder, invariants I1–I13, typed non-leaking errors.
- `crates/vexrs-server`, `vexrs-testing`: Gate pipeline (`Vexrs::builder()`, `RequestExt`, authenticators, `RoleCache`, idempotency, rate limit, `SecurityEventSink`) and `TestApp` (`sweep_policy`, `assert_isolated`).
- `crates/vexrs-outbox`, `vexrs-store`: Opt-in transactional outbox (+ experimental `JobContext`) and `TenantScope` / Postgres RLS helpers.
- `crates/vexrs-cedar`: Opt-in in-process Cedar authorization engine (`AuthorizationEngine`, `GATE` + `RESOURCE` stages, invariants I14–I18, strict validation, `EntityProvider`).
- `cli/` (`vexrs`): `check` (`--engine cedar`), `report`, `explain` (`--engine cedar`), `doctor`, `new app|service`, `gen` (`--cedar-schema`).
- `packages/{client,react}`: `@vexrs/client` (gRPC-Web transport & interceptors) and `@vexrs/react` (`VexrsProvider`, `useQuery`, `useMutation`).
- `examples/notes/server`, `skills/`, `tests/{conformance,security}/`: Reference Tonic/gRPC-Web server, AI agent skills, and protocol conformance tests (`C-001`..`C-020`).

See [`CHANGELOG.md`](CHANGELOG.md) for implemented details and [`docs/roadmap.md`](docs/roadmap.md) for remaining pre-`v1.0` work.
