# ADR 028: Driver Postgres e crate separado para RLS real

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
O `vexrs-store` define `TenantScope`, `PostgresRls` (`session_bindings` + DDL) e o trait `RlsSessionAdapter`, mas possui apenas `InMemoryRlsAdapter`. Falta escolher o driver SQL concreto e onde ele deve morar sem violar a regra de zero ORM no núcleo (ADR-020).

## Alternativas
1. Criar um crate separado **`vexrs-store-postgres`** usando **`sqlx`** (assíncrono, SQL puro via `sqlx::query`, sem ORM), implementando `RlsSessionAdapter` com `set_config($1, $2, true)` parametrizado.
2. Usar `tokio-postgres` em crate separado.
3. Adicionar o driver SQL diretamente dentro do `vexrs-store`.

## Decisão
Escolhida a **alternativa 1**:
- O `vexrs-store` permanece livre de drivers SQL e dependências de banco.
- O adaptador real viverá no crate separado **`vexrs-store-postgres`**, usando **`sqlx`** com SQL puro parametrizado (`SELECT set_config($1, $2, true), set_config($3, $4, true)` a partir de `PostgresRls::session_bindings`), transação explícita que reverte no `Drop` sem `commit()`, e verificação obrigatória de boot `verify_role_is_safe()` (`!rolsuper && !rolbypassrls`).

## Consequências
- Quem usa apenas in-memory ou outro banco não paga o grafo de dependências do `sqlx`.
- A implementação está em `crates/vexrs-store-postgres`; a suíte adversarial (`tests/rls_live.rs`) roda contra Postgres 16+ definindo `VEXRS_TEST_POSTGRES_URL` e no job `postgres-rls` do CI.
