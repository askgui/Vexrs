![Vexrs — Verified EXposure Rules for Services](docs/REV.png)

**Official sites:** [vexrs.com](https://vexrs.com) · [rust.engineering](https://rust.engineering)

# Vexrs

**Verified EXposure Rules for Services.**

> **Rust + TypeScript RPC boundary framework.** Single `.proto` contract, access policy declared next to each method, server-resolved identity, and compile/boot checks that **refuse to start** when the policy is incomplete.
> *"Verified" means checked automatically at build, boot, and test time. It is not a formal proof.*

> **Status:** Pre-`v1.0` (`0.1.0` preview published on [crates.io](https://crates.io/crates/vexrs); API unstable, not for production use). All 14 Rust crates (including `vexrs-cli`), TypeScript packages, and conformance tests are implemented; remaining CI/release gates (first CI runs for MSRV, supply-chain audit, live Postgres RLS and browser e2e, plus an external security review) are tracked on the [Roadmap](docs/roadmap.md).
> **License:** `MIT OR Apache-2.0` + DCO 1.1 (`Signed-off-by`; see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

[Versão em Português](README.pt-BR.md) · [Quickstart (< 15 min)](docs/QUICKSTART.md) · [Architecture](docs/architecture/README.md) · [Specs](docs/spec/wire-protocol.md) · [ADRs](docs/adr/README.md) · [Known Limitations](docs/known-limitations.md) · [Roadmap](docs/roadmap.md) · [Conventions](CONVENTIONS.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## Why Vexrs

Typed RPC contracts guarantee data **shape**, not **authorization**. Vexrs binds access policy (`surface`, `auth`, `scope`, `min_role`, `api_key`, `rate`, `idempotent`) directly to `.proto` options, verifies invariants I1–I13 at build and server boot, resolves identity/scope exclusively on the server (`AuthorizedState` / `RequestExt`), and generates a matching TypeScript/React client.

![Vexrs — Three-layer security](docs/vexrs-seguranca-tres-camadas.png)

## Prerequisites (`protoc >= 3.15`)

- **Linux (Debian/Ubuntu):** `sudo apt-get install -y protobuf-compiler`
- **macOS (Homebrew):** `brew install protobuf`
- **Windows (winget):** `winget install Google.Protobuf` (or set `PROTOC=/path/to/protoc`)

See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) for the full walkthrough.

## Verify Locally

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -q -p vexrs-cli --locked -- check --report
pnpm install --frozen-lockfile && pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint   # when `buf` is installed in PATH
```

## Workspace Map

- `crates/vexrs` (+ `vexrs-core`, `vexrs-policy`, `vexrs-errors`, `vexrs-errors-derive`, `vexrs-build`): Umbrella crate, contract types, raw descriptor policy decoder, invariants I1–I13, typed non-leaking errors.
- `crates/vexrs-server`, `vexrs-testing`: Gate pipeline (`Vexrs::builder()`, `RequestExt`, authenticators, `RoleCache`, idempotency, GCRA rate limit, `DeploymentMode::MultiInstance`, `SecurityEventSink`) and `TestApp` (`sweep`, `prove_isolation`, `sweep_policy`, `assert_isolated`).
- `crates/vexrs-outbox`, `vexrs-store`, `vexrs-store-postgres`, `vexrs-store-redis`: Opt-in transactional outbox (+ experimental `JobContext` v2), `TenantScope` / `sqlx` Postgres RLS adapter, and shared Redis backends (`RedisIdempotencyStore`, `RedisRateLimiter`, `RedisRoleCache`, `RedisReplayGuard`).
- `crates/vexrs-cedar`: Opt-in in-process Cedar authorization engine (`AuthorizationEngine`, `GATE` + `RESOURCE` stages, invariants I14–I18, strict validation, `EntityProvider`).
- `cli/` (`vexrs-cli`, binary `vexrs`): `check` (`--engine cedar`), `report`, `diff` (`--base-ref`, `--engine cedar`, `--waivers`, `--lang`), `explain` (`--engine cedar`), `doctor`, `new app|service`, `gen` (`--cedar-schema`).
- `packages/{client,react}`: `@vexrs/client` (gRPC-Web transport & interceptors) and `@vexrs/react` (`VexrsProvider`, `useQuery`, `useMutation`).
- `examples/{notes,playground}`, `skills/`, `tests/{conformance,security}/`: Reference Tonic/gRPC-Web server, interactive browser playground, AI agent skills, and executable language-independent conformance suite (`C-001`..`C-032` across `spec/`, `scenarios/`, `fixtures/`, `fixture-server/`, `runner/`).

See [`CHANGELOG.md`](CHANGELOG.md) for implemented details and [`docs/roadmap.md`](docs/roadmap.md) for remaining pre-`v1.0` work.
