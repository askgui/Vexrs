# Vexrs

Framework **Rust + TypeScript** para a fronteira entre front-end e back-end: contrato único (`.proto`),
**política de acesso declarada ao lado do contrato**, identidade resolvida no servidor, e verificação
que **recusa compilar/subir** quando a política está incompleta.

> Status: especificação v0.4-draft + scaffold inicial. **Não é um pacote publicado.**
> Licença: a decidir (ADR-008). `publish = false` em todos os crates por enquanto.

Documentação: [`docs/SPEC.md`](docs/SPEC.md) · Convenções: [`CONVENTIONS.md`](CONVENTIONS.md) ·
Primeiros passos: [`docs/FIRST-TASKS.md`](docs/FIRST-TASKS.md) · ADRs: [`docs/adr/`](docs/adr/README.md)

## Comece por aqui

```bash
cargo test --workspace
cargo run -p vexrs-cli -- check --demo      # modelo com violações: lista todas e sai com 1
cargo run -p vexrs-cli -- check --demo-ok   # modelo válido
cargo run -p vexrs-cli -- report --demo     # matriz de política por método
pnpm install && pnpm -r typecheck && pnpm -r test
buf lint
```

## O que existe

| Parte | Estado |
|---|---|
| `vexrs-core`: `Role`, `Actor`, `AuthorizedState`, `typed_id!`, `SecretString`, headers | escrito, com testes |
| `vexrs-policy`: tipos, **invariantes I1–I9, I11, I12**, formato de erro da spec, matriz/relatório | escrito, com testes |
| `vexrs-errors`: `Code`, `VexrsError`, mensagem pública (Internal nunca vaza) | escrito, com testes (derive ainda não) |
| `vexrs-server`: builder, `Authenticator`, `ContextResolver`, escolha de credencial, **I10 e I1 no boot** | escrito, com testes (**sem tonic ainda**) |
| `vexrs-testing`: esqueleto | só a matriz de papéis |
| `vexrs` (CLI): `check`, `report` | só com `--demo` |
| `proto/vexrs/policy/v1/policy.proto`, `common.proto`, `examples/notes` | escrito |
| `@vexrs/client`: headers, `formatContext`, `redact`, interceptors, transporte gRPC-Web | escrito |
| `@vexrs/react` | esqueleto |

## O que NÃO existe ainda (e é o trabalho)

- **Leitura real dos `.proto`** (`crates/vexrs-build`): o protótipo da §8, prioridade nº 1.
- Camada tonic/tower, `RequestExt`, `#[derive(VexrsError)]`, harness `TestApp`, eventos de decisão,
  idempotência, rate limit, exemplo ponta a ponta.

## Honestidade sobre a verificação deste scaffold

- **Rust: não foi compilado.** O scaffold foi gerado em um ambiente sem `cargo`/`rustc`. O código foi
  revisado à mão, mas **espere pequenos erros de compilação** no primeiro `cargo test`. Corrigir isso é o Dia 0.
- **TypeScript:** `format.ts` e `redact.ts` foram compilados em modo `strict` e testados com Node.
  Os demais arquivos (`@connectrpc/*`) **não** foram typechecados (sem instalar dependências).
- **Protobuf/buf:** não validados (sem `buf`/`protoc`). Rode `buf lint`.
- O CI (`.github/workflows/ci.yml`) é padrão e também não foi executado.

## Diferenças entre o scaffold e a spec

1. O `.proto` de política fica em `proto/vexrs/policy/v1/policy.proto` e é importado como
   `vexrs/policy/v1/policy.proto` (convenção do `buf`). A spec mostra `vexrs/policy.proto`.
2. `AuthorizedState::Tenant` inclui `role` (a spec lista `role()` no `RequestExt`).
3. Na I2, `api_key` só é exigido em métodos `REQUIRED`, e `min_role` é coberto pela I8. Assim, métodos
   `ANONYMOUS` não precisam de campos sem sentido.
4. `vexrs_core::Role::Admin` corresponde a `ADMIN_ROLE` no `.proto`.
5. `vexrs-server` ainda não depende de tonic: `HeaderView` abstrai os headers.

## Estrutura

```
vexrs/
├─ crates/{vexrs-core,vexrs-policy,vexrs-errors,vexrs-server,vexrs-testing,vexrs-build}
├─ cli/                       # binário `vexrs`
├─ packages/{client,react}    # @vexrs/client, @vexrs/react
├─ proto/vexrs/{policy,common}/v1
├─ examples/notes/            # contrato de prova
├─ tests/{conformance,security}
├─ docs/{SPEC.md,FIRST-TASKS.md,adr/}
├─ CONVENTIONS.md  CLAUDE.md
└─ buf.yaml  buf.gen.yaml  Cargo.toml  package.json  Makefile  .github/
```
