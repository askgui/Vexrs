# Tarefas de construção (Dias 0–7)

Roteiro original da construção do Vexrs atualizado com o que **já foi concluído offline** (`v0.0`–`v0.8`) e com as **pendências externas restantes** (veja também [`docs/Whitepaper.md`](Whitepaper.md)).

## Dia 0: conferir e compilar o workspace — ✅ Concluído

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --workspace --locked --offline      # todos os testes Rust + doctests passando
cargo run -q -p vexrs-cli -- check --demo-ok    # exit 0
cargo run -q -p vexrs-cli -- check --demo       # exit 1, lista as violações
cargo run -q -p vexrs-cli -- report --demo      # matriz de política
pnpm -r typecheck && pnpm -r test && pnpm -r build
```

- [x] Todos os crates Rust (`vexrs-core`, `vexrs-policy`, `vexrs-errors`, `vexrs-errors-derive`, `vexrs-build`, `vexrs-server`, `vexrs-testing`, `vexrs-outbox`, `vexrs-store`, `vexrs-cli`, `notes-server`) compilam e passam nos testes offline.
- [ ] `buf lint` nos contratos `.proto` *(aguarda binário `buf` instalado no `PATH`; já validado sintaticamente via `protoc`)*.

## Dia 1: convenções e ADRs — ✅ Concluído
- [x] `CONVENTIONS.md` revisado e ADRs decididos e documentados em [`docs/adr/`](adr/README.md) (`001`–`029`).

## Dia 2: `vexrs-core` + `RequestExt` — ✅ Concluído
- [x] `tonic` integrado em `vexrs-server` com `VexrsGateLayer` e `RequestExt` para `tonic::Request<T>` (`authorized_state()`, `tenant()`, `tenant_scope()`, `organization()`, `actor()`, `actor_user()`, `role()`, `resource()`, `require_role()`).
- [x] Testado: requisição sem `AuthorizedState` devolve `Status::unauthenticated`.

## Dia 3: erros e redação — ✅ Concluído *(substituição opcional por `trybuild` aguarda `crates.io`)*
- [x] Proc-macro `#[derive(VexrsError)]` em `crates/vexrs-errors-derive` com `#[code(...)]` e `#[public("...")]` obrigatórios em compilação (`4` doctests `compile_fail` em `vexrs-errors`).
- [x] `StripSourceDetailsLayer` registrando e removendo `x-vexrs-source-details-bin` antes da resposta (`vexrs-server` + `notes-server`).
- [ ] Adicionar suíte extra com `trybuild` *(opcional, aguarda acesso ao `crates.io`)*.

## Dia 4: leitura de `.proto` e checagem build/boot (§8) — ✅ Concluído *(troca opcional por `prost-reflect`/`protox` aguarda `crates.io`)*

Em `crates/vexrs-build` (no workspace):

- [x] Compilar `proto/` e `examples/notes/proto` com `protoc --include_imports` preservando os bytes brutos (`DESCRIPTOR_BYTES`).
- [x] **Regressão da armadilha do `prost_types`:** teste em `vexrs-build` prova que decodificar/reencodar via `prost_types` descarta extensões, enquanto a leitura direta via `prost::encoding` preserva `50100..=50102`.
- [x] Ler `ServicePolicy`, `MethodPolicy` e `FieldPolicy` dos wire bytes e montar `PolicyModel` (`policy_model_from_descriptor_bytes`).
- [x] Rodar `vexrs_policy::validate` no `build.rs` falhando a compilação em violações, com erro explícito quando nenhuma option é encontrada.
- [x] Teste de ponta a ponta confirmando sobrevivência das options no ciclo `build.rs` → binário em `notes-server`.
- [x] Mapeamento dos serviços registrados no tonic via `NamedService::NAME` em `Vexrs::builder()`.
- [x] Ligar `vexrs check`, `vexrs report` e `vexrs explain` ao descriptor real.
- [x] Decisão documentada nos ADRs [002](adr/002-leitura-de-politica-com-prost-reflect.md) e [011](adr/011-carregamento-de-descriptor-sem-perder-options.md).
- [ ] Substituição opcional por `prost-reflect` + `protox` *(quando houver acesso ao `crates.io`)*.

## Dia 5: cliente TypeScript e browser — 🚧 Parcial
- [x] `@vexrs/client` e `@vexrs/react` implementados e testados offline (`16` testes Vitest + `typecheck` + `build`).
- [x] `examples/notes/server` com `tonic-web` (HTTP/1.1 + gRPC-Web), CORS configurável (`VEXRS_ALLOWED_ORIGINS`) e testes L1 por TCP real.
- [ ] Instalar `buf` no `PATH`, rodar `buf lint` + `buf generate --path examples/notes/proto`, criar `examples/notes/web` (Vite + React) e validar chamada real de navegador (ADR-014).

## Dia 6: exemplo ponta a ponta com Postgres — 🚧 Parcial
- [x] `examples/notes/server` conectado a `Vexrs::builder()`, `vexrs-store` (`TenantScope` + `PostgresRls`/`InMemoryRlsAdapter`) e `vexrs-outbox` em memória.
- [ ] Subir `docker compose` com Postgres real e plugar driver SQL concreto (`sqlx`) em `examples/notes` / `vexrs-store`.

## Dia 7: teste de varredura e conformidade — ✅ Concluído
- [x] `vexrs-testing`: `TestApp`, `TenantFixture`, `assert_isolated`, `sweep_policy`, `SecurityEventsView`, `TestApp::explain`.
- [x] Cenários `C-001`..`C-010` de `tests/conformance/scenarios.yaml` e fuzz de erros executados em `tests/security/security_suite.rs` via `cargo test -p vexrs-testing --offline`.

## Blocos seguintes (`v0.3`–`v0.8`) — ✅ Concluídos offline / 🚧 Pré-v1.0
- [x] Eventos de decisão (`§7.12`), idempotência e rate limit (`v0.3`), hooks `@vexrs/react` (`v0.4`), CLI `new`/`gen`/`doctor`/`check --report` (`v0.5`), `vexrs-outbox` (`v0.6`), `skills/` + `vexrs explain` + `vexrs-store` (`v0.7`), `JobContext` assinado (`v0.8`), `x-vexrs-version` (ADR-005) e licenciamento `MIT OR Apache-2.0` (`LICENSE-MIT`/`LICENSE-APACHE`) + DCO (`CONTRIBUTING.md`, ADR-008).
- [ ] **Pré-v1.0 / Pós-v0.x:** estabilizar e publicar (`publish = true`), registro global da extensão Protobuf (ADR-009), backend Redis opcional (ADR-007), motor plugável OPA/Cedar (ADR-012) e clientes em outras linguagens (§19).
