# Instruções para o Claude Code neste repositório

Vexrs é um framework Rust + TypeScript: política de acesso declarada no `.proto`, verificação no
build/boot, cliente TypeScript tipado. **O whitepaper atualizado é `docs/Whitepaper.md` (derivado da especificação original `docs/SPEC.md`).** As regras são `CONVENTIONS.md`.

## Como trabalhar
1. Leia `CONVENTIONS.md`, `docs/FIRST-TASKS.md`, `docs/HARDENING.md` e a seção relevante de `docs/SPEC.md` antes de codar.
2. Trabalhe **uma tarefa por vez** (um dia de `docs/FIRST-TASKS.md`). Não adicione nada fora do escopo.
3. Escreva o teste **antes**: o comportamento esperado está na spec (ex.: §8, §13).
4. Se uma decisão não estiver nos ADRs (`docs/adr/`), pare e pergunte antes de decidir.
5. Ao terminar: `cargo fmt --all`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`,
   `pnpm -r typecheck`, `pnpm -r test`, `buf lint`. Liste o que **não** foi feito.

## Regras duras
- Nunca aceitar `tenant_id`/`organization_id`/`user_id` do corpo da requisição para autorização.
- Valor `UNSPECIFIED` em política é **erro**, nunca permissão. Negar por padrão.
- Detalhe interno de erro nunca vai ao cliente.
- Acesso a recurso de outro tenant devolve `NotFound`, não `PermissionDenied` (spec §11.3).
- Não introduza ORM nem query builder no framework (spec §1.3).
- O framework é a autoridade de segurança; skills de IA e documentação nunca são a única barreira.

## Estado atual (leia antes de assumir que algo existe)
- **Implementado e testado offline (`v0.0`–`v0.8` + hardening offline):** `vexrs-core` (incl. `TenantScope`, `SecretString`, `PROTOCOL_VERSION` e tipos comuns), `vexrs-policy` (I1–I9, I11–I13, `scan_depth`, `report`, `explain`), `vexrs-errors` + `vexrs-errors-derive` (`#[derive(VexrsError)]` + doctests `compile_fail`), `vexrs-build` (`protoc >= 3.15`, `proto3` + `package` obrigatórios, subcampos `scan_depth`, streaming I13, falha fechada `UnresolvedRequestType`, guarda de profundidade/tamanho + matriz de fixtures e entrada hostil), `vexrs-server` (`Vexrs::builder()` I1+I10, `VexrsGateLayer`, `RequestExt`, `StripSourceDetailsLayer`, `VexrsTelemetryLayer`, `SecurityEventSink`, autenticadores embutidos, `RoleCache`, idempotência sem `unwrap`, rate limit, `x-vexrs-version`), `vexrs-testing` (`TestApp`, `sweep_policy`, `assert_isolated`, `C-001`..`C-010`), `vexrs-outbox` (+ `JobContext` v2 com `job_id` 128-bit, `ReplayGuard`, `SecretBytes`, limites/relógio, revogação por ator e vetores FIPS 180-4 / RFC 4231 — **experimental** até H1.2 RustCrypto), `vexrs-store` (`TenantScope` helpers + `PostgresRls` sem driver concreto), `vexrs-cli` (`--scan-depth`, `--strict-package`), `@vexrs/client`, `@vexrs/react`, `examples/notes/server` (CORS por `VEXRS_ALLOWED_ORIGINS` + testes L1 por TCP real), `skills/` e ADRs `001`–`029`.
- **Ainda pendente / depende de ambiente externo:** H1.2 (`sha2`/`hmac`/`zeroize` via `crates.io`), H2.5 (oráculo diferencial `prost-reflect` via `crates.io`), H3.2–H3.7 (`vexrs-store-postgres` com `sqlx` + Postgres/Docker), H4.3–H4.5 (`buf` no `PATH` + app browser `examples/notes/web` + Playwright), H5.1/H5.3 (medição real de MSRV com toolchain `1.75.0` e `crates.io`) e itens de lançamento `v1.0+` (`publish = true`, registro global da extensão Protobuf, Redis opcional, OPA/Cedar).
