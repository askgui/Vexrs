# Primeiras tarefas

Ordem recomendada. **A regra de escopo da spec (§17): a v0.2 é o coração.** Se o tempo for curto,
faça os Dias 1 a 4 e pare.

## Dia 0: conferir o scaffold

```bash
cargo test --workspace                          # deve passar; se algo não compilar, corrija primeiro
cargo run -p vexrs-cli -- check --demo-ok       # exit 0
cargo run -p vexrs-cli -- check --demo          # exit 1, lista as violações
cargo run -p vexrs-cli -- report --demo         # matriz de política
pnpm install && pnpm -r typecheck               # TypeScript
buf lint                                         # contratos
```

> O scaffold foi escrito sem compilador Rust disponível. Se `cargo test` acusar erro, ele deve ser
> pequeno (tipos, lifetimes). Corrigir isso é o Dia 0.

## Dia 1: convenções
Revisar `CONVENTIONS.md` e fechar os ADRs 001, 002, 006, 011 em `docs/adr/`.

## Dia 2: `vexrs-core` + `RequestExt`
Adicionar `tonic` ao `vexrs-server` e implementar `RequestExt` para `tonic::Request<T>`
(`tenant()`, `organization()`, `actor_user()`, `role()`) lendo `AuthorizedState` das extensions.
Teste: request sem estado devolve `Status::unauthenticated`.

## Dia 3: erros
Transformar o trait `VexrsError` em `#[derive(VexrsError)]` (crate proc-macro `vexrs-errors-derive`),
com `#[code(...)]` e `#[public("...")]` obrigatórios. Erro de compilação se faltar. Teste com `trybuild`.
Camada que remove `x-vexrs-source-details-bin` antes da resposta (spec §7.5).

## Dia 4: **o protótipo da §8 (o mais importante)**
Em `crates/vexrs-build` (hoje fora do workspace):

- [ ] `cargo add prost-reflect protox`; adicionar `vexrs-policy` por path; mover o crate para `members`.
- [ ] Compilar `proto/` e `examples/notes/proto` com `protox`, mantendo o `DescriptorPool`.
- [ ] **Reproduzir a armadilha:** decodificar/reencodar o `FileDescriptorSet` via `prost_types` e
      mostrar que as options de política somem. Deixar isso como teste de regressão.
- [ ] Ler `ServicePolicy`, `MethodPolicy` e `FieldPolicy` do pool e montar um `PolicyModel`.
- [ ] Rodar `vexrs_policy::validate` no `build.rs` e falhar a compilação se houver violações.
- [ ] Falha específica quando **nenhuma** option é encontrada
      ("o descriptor pode ter perdido as extensões"), em vez de I1 em todos os métodos.
- [ ] Teste: as options sobrevivem ao ciclo `build.rs` → binário.
- [ ] Confirmar como obter os serviços registrados no tonic (`NamedService::NAME`); senão, registro próprio.
- [ ] Ligar `vexrs check` e `vexrs report` ao `vexrs-build` (sem `--demo`).
- [ ] Documentar o resultado nos ADRs 002 e 011.

**Critério de pronto:** o projeto exemplo não compila com política incompleta, compila com política
completa, e o `vexrs check` lista todas as violações de uma vez.

## Dia 5: cliente TypeScript
`pnpm install`, rodar `pnpm -r test`. Gerar os tipos (`buf generate --path examples/notes/proto`) e
criar `examples/notes/web` (Vite + React) usando `createVexrsTransport` + `contextInterceptor`.
Primeira chamada real do navegador ao servidor Rust (gRPC-Web via `tonic-web`, ADR-014).
Confirmar a lista de headers expostos do CORS.

## Dia 6: exemplo ponta a ponta
`examples/notes/server`: tonic + `Vexrs::builder()` + Postgres. `docker compose up` e funciona.

## Dia 7: teste de varredura
`vexrs-testing`: `TestApp`, identidades, e o teste que percorre todos os métodos
(sem credencial, papel inferior, fora do escopo, API key proibida). Ver spec §13.1 e §13.5.
Rodar os cenários de `tests/conformance/scenarios.yaml`.

## Depois (não antes)
Eventos de decisão (§7.12), idempotência e rate limit (v0.3); hooks React (v0.4); CLI `new`/`gen` (v0.5).
