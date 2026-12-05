# Vexrs

> **Framework Rust + TypeScript para a fronteira entre front-end e back-end.** Contrato único (`.proto`),
> **política de acesso declarada ao lado do contrato**, identidade resolvida no servidor, e verificação
> que **recusa compilar/subir** quando a política está incompleta.

> **Status:** núcleo Rust + TypeScript (`v0.0`–`v0.8`) implementado e testado offline; pré-lançamento `v1.0` (**não é um pacote publicado ainda**).
> **Licença:** `MIT OR Apache-2.0` + DCO 1.1 (`Signed-off-by`, veja [ADR-008](docs/adr/008-licenca-e-dco.md) e [CONTRIBUTING.md](CONTRIBUTING.md)). `publish = false` até a `v1.0`.

[English version](README.en.md) · Documentação: [`docs/QUICKSTART.md`](docs/QUICKSTART.md) (< 15 min) · [`docs/Whitepaper.md`](docs/Whitepaper.md) (arquitetura atualizada) · [`docs/Whitepaper.en.md`](docs/Whitepaper.en.md) (EN) · [`docs/SPEC.md`](docs/SPEC.md) (design original `v0.4-draft`) · [`CONVENTIONS.md`](CONVENTIONS.md) · [`docs/FIRST-TASKS.md`](docs/FIRST-TASKS.md) · [`docs/HARDENING.md`](docs/HARDENING.md) (plano pré-v1.0) ·
[`docs/spec/wire-protocol.md`](docs/spec/wire-protocol.md) · [`docs/spec/jobcontext.md`](docs/spec/jobcontext.md) · [`docs/spec/rls.md`](docs/spec/rls.md) · [`docs/msrv.md`](docs/msrv.md) · [`docs/adr/`](docs/adr/README.md) · [`skills/`](skills/README.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md)

## Pré-requisitos (`protoc >= 3.15`)

- **Linux (Debian/Ubuntu):** `sudo apt-get install -y protobuf-compiler`
- **macOS (Homebrew):** `brew install protobuf`
- **Windows (winget):** `winget install Google.Protobuf` (ou defina `PROTOC=C:\caminho\para\protoc.exe`)

Veja o passo a passo completo em [`docs/QUICKSTART.md`](docs/QUICKSTART.md).

## Comece por aqui

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --offline
cargo bench -p vexrs-server --offline
cargo run -q -p vexrs-cli -- check --report
cargo run -q -p vexrs-cli -- doctor
pnpm install --frozen-lockfile && pnpm -r typecheck && pnpm -r test && pnpm -r build
buf lint
```

## O que existe

| Parte | Estado |
|---|---|
| `vexrs-core`: `Role`, `Actor`, `AuthorizedState`, `TenantScope`, `typed_id!`, `SecretString`, headers | implementado e testado |
| `vexrs-policy`: tipos, **invariantes I1–I9, I11–I13**, `scan_depth` (I7 aninhada), relatório (`text`/`markdown`/`json`, avisos, exceções `target`), `explain` offline | implementado e testado |
| `vexrs-errors` + `vexrs-errors-derive`: `Code`, `#[derive(VexrsError)]` (`#[code]`, `#[public]`), testes `compile_fail` | implementado e testado |
| `vexrs-build`: compilação de `.proto` (`syntax = "proto3"` + `package` obrigatórios) via `protoc` (`>= 3.15`) preservando extensões `50100..=50102`, streaming (I13), subcampos (`scan_depth`), falha fechada em `input_type` ausente (`UnresolvedRequestType`), guarda de profundidade/tamanho + matriz de fixtures e testes de entrada hostil | implementado e testado |
| `vexrs-server`: `Vexrs::builder()` (I1 + I10), `VexrsGateLayer`, `RequestExt`, `StripSourceDetailsLayer`, `VexrsTelemetryLayer` (`grpc.health.v1` ignorado), `SecurityEventSink` c/ amostragem, `JwtBearer`/`ApiKeyAuthenticator`/`ScopedTokenAuthenticator`, `IdempotencyStore`, `RateLimiter`, `RoleCache`, `x-vexrs-version` | implementado e testado |
| `vexrs-testing`: `TestApp`, `sweep_policy`, cenários C-001..C-010 e suíte de segurança (§13.3) | implementado e testado |
| `vexrs-outbox`: outbox transacional, bloqueio de credenciais no payload, `OutboxWorker` + `JobContext` v2 (`job_id` 128-bit + `ReplayGuard`, `SecretBytes`, `MAX_ENVELOPE_LEN`, `max_ttl`, `clock_skew`, chave `>= 32B`, revogação por ator, vetores FIPS 180-4 + RFC 4231) | implementado (`JobContext` **experimental** até H1.2 RustCrypto, veja [`docs/HARDENING.md`](docs/HARDENING.md) H1 e [`docs/spec/jobcontext.md`](docs/spec/jobcontext.md)) |
| `vexrs-store`: `TenantScope`, `ScopedRecord<T>`, `InMemoryScopedTable`, `PostgresRls` (`SET LOCAL` + DDL) | implementado e testado |
| `vexrs` (CLI): `check` (`--report`, `--format`), `report`, `explain`, `doctor`, `new app/service`, `gen` | implementado e testado |
| `@vexrs/client` e `@vexrs/react`: transporte gRPC-Web, interceptors (`context`, `error`, `idempotency`, `retry`, `redactingLogger`), `VexrsProvider`, `useQuery`/`useMutation` c/ input obrigatório | implementado e testado |
| `examples/notes/server`: servidor Tonic + gRPC-Web + `vexrs-build` + `vexrs-store` + `vexrs-outbox`, CORS por `VEXRS_ALLOWED_ORIGINS` (negar por padrão) e testes L1 por TCP real | implementado e testado |
| `skills/`: `vexrs-add-service`, `vexrs-security-review`, `vexrs-write-security-tests` | implementado |

## O que falta / depende de ambiente externo

- **App browser `examples/notes/web` (Dia 5) e `buf lint`/`buf generate`:** dependem de `buf` no `PATH` + teste ponta a ponta em navegador real (`examples/notes/server` em Rust já está pronto e testado).
- **Postgres real em `examples/notes` (Dia 6):** docker/banco de teste e driver SQL concreto (`sqlx`) em `vexrs-store` / backend Redis opcional em `vexrs-server` (ADR-007).
- **`prost-reflect` / `protox` / `trybuild`:** substituição opcional caso o ambiente tenha acesso ao `crates.io`.
- **Pré-v1.0 / Pós-v0.x (§17, §19):** mudar `publish = true` na publicação `v1.0` (`LICENSE-MIT` / `LICENSE-APACHE` e DCO já na raiz, ADR-008), registro global da extensão Protobuf (ADR-009), motor plugável OPA/Cedar (ADR-012) e clientes para outras linguagens.

## Estrutura

```text
vexrs/
├─ CONVENTIONS.md              # regras normativas (DEVE / NÃO DEVE)
├─ CONTRIBUTING.md             # política de contribuição (MIT OR Apache-2.0 + DCO 1.1)
├─ LICENSE-MIT / LICENSE-APACHE # textos oficiais da dupla licença
├─ README.md / README.en.md    # entrada PT-BR e inglês
├─ docs/
│  ├─ QUICKSTART.md              # guia rápido de 15 min (pré-requisitos, new app, check, chamada)
│  ├─ Whitepaper.md / .en.md   # arquitetura e status atual (v0.0–v0.8 offline)
│  ├─ SPEC.md                  # especificação original v0.4-draft (histórica)
│  ├─ FIRST-TASKS.md           # roteiro de execução (Dias 0–7) e pendências externas
│  ├─ HARDENING.md             # plano de endurecimento pré-v1.0 (H1–H5)
│  ├─ msrv.md                  # política e tabela de MSRV (ADR-029)
│  ├─ spec/                    # wire-protocol.md, jobcontext.md, rls.md
│  └─ adr/                     # decisões arquiteturais (ADRs 001–029)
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
