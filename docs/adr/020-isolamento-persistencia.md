# ADR 020: Isolamento na persistência (`TenantScope` e RLS opt-in)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
O portão (`VexrsGateLayer`) entrega o estado autorizado (`AuthorizedState`), mas esquecer de passar ou filtrar pelo tenant na camada de domínio/persistência causa vazamento silencioso entre tenants. Ao mesmo tempo, o framework não deve impor um banco de dados específico nem virar um ORM/query builder (spec §1.3).

## Alternativas
1. **Apenas convenção + `TenantId` cru** passado manualmente entre camadas.
2. **ORM ou query builder embutido no framework** (rejeitado em §1.3 e Apêndice D).
3. **Pacote opt-in (`vexrs-store`) com `TenantScope` opaco + helpers Postgres RLS** sem query builder.

## Decisão
Adotar a alternativa **3**, mantendo o pacote `vexrs-store` separado e opcional (spec §7.11):
- `TenantScope` possui campos privados e só é construído pelo framework a partir de `AuthorizedState::tenant_scope()` (exposto em handlers via `RequestExt::tenant_scope()`). Código da aplicação não consegue instanciar `TenantScope` a partir de `String` ou do corpo da requisição.
- `vexrs-store` oferece:
  - wrappers de escrita (`ScopedRow<T>`) em que organização e tenant vêm exclusivamente de `&TenantScope`;
  - vínculo de sessão/transação (`RlsSessionAdapter`, `ScopedSession`) para executar `SET LOCAL app.organization_id` e `SET LOCAL app.tenant_id` em Postgres com Row-Level Security;
  - adaptador em memória (`InMemoryScopedTable`) que devolve `NotFound` em acessos cruzados entre tenants (§11.3).

## Consequências
- Omitir o escopo em métodos de repositório que recebem `&TenantScope` vira erro de compilação no código da aplicação.
- O pacote permanece zero-ORM e não acopla `vexrs-core` ou `vexrs-server` a drivers SQL.
- Os testes de isolamento entre tenants (§13.2) continuam obrigatórios.
