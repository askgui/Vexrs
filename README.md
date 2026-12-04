# Vexrs

> **Framework Rust + TypeScript para a fronteira entre front-end e back-end.** Contrato único (`.proto`),
> **política de acesso declarada ao lado do contrato**, identidade resolvida no servidor, e verificação
> que **recusa compilar/subir** quando a política está incompleta.

> Status: especificação v0.4-draft com implementação núcleo Rust + TypeScript. **Não é um pacote publicado ainda.**
> Licença: `MIT OR Apache-2.0` + DCO (`Signed-off-by`, veja [ADR-008](docs/adr/008-licenca-e-dco.md) e [CONTRIBUTING.md](CONTRIBUTING.md)). `publish = false` até a v1.0.

Documentação: [`docs/SPEC.md`](docs/SPEC.md) · Convenções: [`CONVENTIONS.md`](CONVENTIONS.md) ·
Protocolo de fio: [`docs/spec/wire-protocol.md`](docs/spec/wire-protocol.md) · ADRs: [`docs/adr/`](docs/adr/README.md) ·
Skills: [`skills/`](skills/README.md)

## Comece por aqui

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -q -p vexrs-cli -- check --report
cargo run -q -p vexrs-cli -- doctor
pnpm install && pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint
```

## O que existe

| Parte | Estado |
|---|---|
| `vexrs-core`: `Role`, `Actor`, `AuthorizedState`, `TenantScope`, `typed_id!`, `SecretString`, headers | implementado e testado |
| `vexrs-policy`: tipos, **invariantes I1–I9, I11, I12**, relatório (`text`/`markdown`/`json`, avisos, exceções `target`), `explain` offline | implementado e testado |
| `vexrs-errors` + `vexrs-errors-derive`: `Code`, `#[derive(VexrsError)]` (`#[code]`, `#[public]`), testes `compile_fail` | implementado e testado |
| `vexrs-build`: compilação de `.proto` via `protoc` preservando extensões `50100..=50102` em bytes brutos + regressão `prost_types` | implementado e testado |
| `vexrs-server`: `Vexrs::builder()` (I1 + I10), `VexrsGateLayer`, `RequestExt`, `StripSourceDetailsLayer`, `VexrsTelemetryLayer` (`grpc.health.v1` ignorado), `SecurityEventSink` c/ amostragem, `JwtBearer`/`ApiKeyAuthenticator`/`ScopedTokenAuthenticator`, `IdempotencyStore`, `RateLimiter`, `RoleCache`, `x-vexrs-version` | implementado e testado |
| `vexrs-testing`: `TestApp`, `sweep_policy`, cenários C-001..C-010 e suíte de segurança (§13.3) | implementado e testado |
| `vexrs-outbox`: outbox transacional, bloqueio de credenciais no payload, `OutboxWorker` + `JobContext` assinado (HMAC-SHA256 + `key_id` + revogação + delegação) | implementado e testado |
| `vexrs-store`: `TenantScope`, `ScopedRecord<T>`, `InMemoryScopedTable`, `PostgresRls` (`SET LOCAL` + DDL) | implementado e testado |
| `vexrs` (CLI): `check` (`--report`, `--format`), `report`, `explain`, `doctor`, `new app/service`, `gen` | implementado e testado |
| `@vexrs/client` e `@vexrs/react`: transporte gRPC-Web, interceptors (`context`, `error`, `idempotency`, `retry`, `redactingLogger`), `VexrsProvider`, `useQuery`/`useMutation` c/ input obrigatório | implementado e testado |
| `examples/notes/server`: servidor Tonic + gRPC-Web + `vexrs-build` + `vexrs-store` + `vexrs-outbox` | implementado e testado |
| `skills/`: `vexrs-add-service`, `vexrs-security-review`, `vexrs-write-security-tests` | implementado |

## O que falta / depende de ambiente externo

- **App browser `examples/notes/web` (Dia 5) e `buf lint`/`buf generate`:** dependem de `buf` no `PATH` + teste ponta a ponta em navegador real.
- **Postgres real em `examples/notes` (Dia 6):** docker/banco de teste e driver SQL concreto em `vexrs-store` / `IdempotencyStore` Redis (ADR-007).
- **`prost-reflect` / `protox` / `trybuild`:** substituição opcional caso o ambiente tenha acesso ao `crates.io`.
- **Pós-v0.x / Publicação (§17, §19):** licença (ADR-008), registro global da extensão Protobuf (ADR-009) e clientes para outras linguagens.

## Estrutura

```text
vexrs/
├─ CONVENTIONS.md              # regras normativas (DEVE / NÃO DEVE)
├─ docs/
│  ├─ SPEC.md                  # especificação de design
│  ├─ spec/wire-protocol.md    # protocolo de fio v1 (§11)
│  └─ adr/                     # decisões arquiteturais
├─ proto/vexrs/{policy,common}/v1
├─ crates/
│  ├─ vexrs-core/
│  ├─ vexrs-policy/
│  ├─ vexrs-errors/
│  ├─ vexrs-errors-derive/
│  ├─ vexrs-build/
│  ├─ vexrs-server/
│  ├─ vexrs-testing/
│  ├─ vexrs-outbox/
│  └─ vexrs-store/
├─ packages/{client,react}/    # @vexrs/client, @vexrs/react
├─ cli/                        # binário `vexrs`
├─ skills/                     # skills oficiais para agentes (§14.1)
├─ tests/{conformance,security}/
└─ examples/notes/             # servidor Tonic/gRPC-Web de prova
```
