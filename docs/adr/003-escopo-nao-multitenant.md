# ADR 003: Escopo para aplicações não multi-tenant

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
O exemplo canônico e vários invariantes de segurança do Vexrs tratam de isolamento por tenant (`TENANT`), mas nem todo sistema precisa de multi-tenancy (apps B2C por usuário único, ferramentas internas por organização, serviços públicos `ANONYMOUS`, ou tokens escopados a um recurso específico). Se `TenantId` fosse obrigatório em toda requisição, o framework ficaria inutilizável fora de SaaS B2B multi-tenant.

## Alternativas
1. **Exigir `tenant_id` sempre**, usando um tenant sintético `"default"` em apps single-tenant.
2. **Tornar `TENANT` um entre vários valores de `Scope`**, aceitando `ORGANIZATION`, `USER`, `RESOURCE` e `NONE` nativamente em `AuthorizedState` e `RequestExt`.

## Decisão
Adotar a alternativa **2**:
- `Scope` em `policy.proto` suporta `TENANT`, `ORGANIZATION`, `USER`, `RESOURCE` e `NONE` (além de `SCOPE_UNSPECIFIED = 0`, que falha no build/boot).
- `AuthorizedState` em `vexrs-core` modela explicitamente cada variante (`Tenant`, `Organization`, `User`, `Resource`, `Service`).
- `RequestExt::tenant()` e `RequestExt::tenant_scope()` falham com `PermissionDenied` se chamados em métodos sem escopo de tenant, enquanto `actor_user()`, `organization()`, `resource()` e `require_role()` atendem apps sem tenant.
- A invariante `I9` restringe `api_key: ALLOWED` a métodos `TENANT` porque chaves de API no Vexrs são escopadas a tenant; outros escopos continuam usando `JwtBearer` ou `ScopedTokenAuthenticator`.

## Consequências
- Aplicações single-tenant ou centradas em usuário/recurso usam o Vexrs sem inventar tenant artificial.
- Qualquer erro de compatibilidade entre o `Scope` declarado no `.proto` e o método acessado no handler (`request.tenant()` vs `request.actor_user()`) aparece em teste de varredura (`sweep_policy`) e em `vexrs explain`.
