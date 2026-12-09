![Vexrs — Verified EXposure Rules for Services](docs/REV.png)

**Sites oficiais:** [vexrs.com](https://vexrs.com) · [rust.engineering](https://rust.engineering)

# Vexrs

**Verified EXposure Rules for Services** *(regras de exposição verificadas para serviços)*.

> **Framework Rust + TypeScript para a fronteira RPC entre front-end e back-end.** Contrato único (`.proto`), política de acesso declarada ao lado de cada método, identidade resolvida no servidor e verificação em build/boot que **recusa iniciar** quando a política está incompleta.
> *"Verified" significa verificado automaticamente no build, no boot e nos testes. Não é prova formal.*

> **Status:** Pré-`v1.0` (prévia `0.1.0` publicada no [crates.io](https://crates.io/crates/vexrs); API instável, não use em produção). As 14 crates Rust (incluindo `vexrs-cli`), pacotes TypeScript e suíte de conformidade estão implementados; os portões restantes (primeiras execuções de CI para MSRV, auditoria de dependências, Postgres real e e2e em navegador, mais revisão de segurança externa) estão em [`docs/roadmap.md`](docs/roadmap.md).
> **Licença:** `MIT OR Apache-2.0` + DCO 1.1 (`Signed-off-by`; veja [`CONTRIBUTING.md`](CONTRIBUTING.md)).

[English version](README.md) · [Quickstart (< 15 min)](docs/QUICKSTART.md) · [Arquitetura](docs/architecture/README.md) · [Especificações](docs/spec/wire-protocol.md) · [ADRs](docs/adr/README.md) · [Limitações conhecidas](docs/known-limitations.md) · [Roadmap](docs/roadmap.md) · [Convenções](CONVENTIONS.md) · [Segurança](SECURITY.md) · [Changelog](CHANGELOG.md)

## Pré-requisitos (`protoc >= 3.15`)

- **Linux (Debian/Ubuntu):** `sudo apt-get install -y protobuf-compiler`
- **macOS (Homebrew):** `brew install protobuf`
- **Windows (winget):** `winget install Google.Protobuf` (ou defina `PROTOC=C:\caminho\para\protoc.exe`)

Veja o passo a passo completo em [`docs/QUICKSTART.md`](docs/QUICKSTART.md).

## Verificação local

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -q -p vexrs-cli --locked -- check --report
pnpm install --frozen-lockfile && pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint   # quando `buf` estiver no PATH
```

## Estrutura do workspace

- `crates/vexrs` (+ `vexrs-core`, `vexrs-policy`, `vexrs-errors`, `vexrs-errors-derive`, `vexrs-build`): crate guarda-chuva, tipos do contrato, decoder de política, invariantes I1–I13 e erros tipados sem vazamento.
- `crates/vexrs-server`, `vexrs-testing`: pipeline do gate (`Vexrs::builder()`, `RequestExt`, autenticadores, `RoleCache`, idempotência, rate limit GCRA, `DeploymentMode::MultiInstance`, `SecurityEventSink`) e `TestApp` (`sweep`, `prove_isolation`, `sweep_policy`, `assert_isolated`).
- `crates/vexrs-outbox`, `vexrs-store`, `vexrs-store-postgres`, `vexrs-store-redis`: outbox transacional opt-in (+ `JobContext` v2 experimental), helpers `TenantScope` / adaptador `sqlx` Postgres RLS e backends compartilhados em Redis (`RedisIdempotencyStore`, `RedisRateLimiter`, `RedisRoleCache`, `RedisReplayGuard`).
- `crates/vexrs-cedar`: plugin opt-in de motor de autorização Cedar em processo (`AuthorizationEngine`, estágios `GATE` + `RESOURCE`, invariantes I14–I18, validação estrita, `EntityProvider`).
- `cli/` (`vexrs-cli`, binário `vexrs`): `check` (`--engine cedar`), `report`, `diff` (`--base-ref`, `--engine cedar`, `--waivers`, `--lang`), `explain` (`--engine cedar`), `doctor`, `new app|service`, `gen` (`--cedar-schema`).
- `packages/{client,react}`: `@vexrs/client` (gRPC-Web e interceptors) e `@vexrs/react` (`VexrsProvider`, `useQuery`, `useMutation`).
- `examples/{notes,playground}`, `skills/`, `tests/{conformance,security}/`: servidor de prova, playground interativo no navegador, skills para agentes e suíte executável de conformidade independente de linguagem (`C-001`..`C-032` em `spec/`, `scenarios/`, `fixtures/`, `fixture-server/`, `runner/`).

Consulte o [`CHANGELOG.md`](CHANGELOG.md) para o histórico do que já existe e [`docs/roadmap.md`](docs/roadmap.md) para as pendências pré-`v1.0`.
