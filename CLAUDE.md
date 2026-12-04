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
- **Implementado e testado offline (`v0.0`–`v0.8` + hardening inicial):** `vexrs-core` (incl. `TenantScope`, `SecretString`, `PROTOCOL_VERSION` e tipos comuns), `vexrs-policy` (I1–I9, I11–I12, `report`, `explain`), `vexrs-errors` + `vexrs-errors-derive` (`#[derive(VexrsError)]` + doctests `compile_fail`), `vexrs-build` (`protoc >= 3.15` preservando `DESCRIPTOR_BYTES`, falha fechada `UnresolvedRequestType`, guarda de profundidade/tamanho + matriz de fixtures e entrada hostil), `vexrs-server` (`Vexrs::builder()` I1+I10, `VexrsGateLayer`, `RequestExt`, `StripSourceDetailsLayer`, `VexrsTelemetryLayer`, `SecurityEventSink`, autenticadores embutidos, `RoleCache`, idempotência, rate limit, `x-vexrs-version`), `vexrs-testing` (`TestApp`, `sweep_policy`, `assert_isolated`, `C-001`..`C-010`), `vexrs-outbox` (+ `JobContext` assinado, **experimental** até H1.2/H1.4 — com `SecretBytes`, limites/relógio, revogação por ator e vetores FIPS 180-4 / RFC 4231), `vexrs-store` (`TenantScope` helpers + `PostgresRls` sem driver concreto), `vexrs-cli`, `@vexrs/client`, `@vexrs/react`, `examples/notes/server` (CORS por `VEXRS_ALLOWED_ORIGINS` + testes L1 por TCP real) e `skills/`.
- **Ainda pendente / depende de ambiente externo:** `buf` no `PATH` (`buf lint`, `buf generate` e app browser `examples/notes/web`), acesso ao `crates.io` (`prost-reflect`/`protox`/`trybuild` opcionais), Postgres/Docker + driver `sqlx` real e itens de lançamento `v1.0+` (`publish = true`, registro global da extensão Protobuf, Redis opcional, OPA/Cedar e outras linguagens).
