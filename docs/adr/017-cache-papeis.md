# ADR 017: Cache de papéis e invalidação explícita (`RoleCache`)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Consultar banco/provedor de identidade para resolver papel e pertencimento em toda requisição RPC onera a latência, mas um cache sem limite ou sem invalidação mantém usuários revogados autorizados por tempo indefinido.

## Alternativas
1. Sem cache.
2. Cache apenas com TTL fixo.
3. Cache atrás do trait `RoleCache` com TTL padrão de **60 s** (desligável com `0`) e métodos explícitos `invalidate_user` / `invalidate_org`.

## Decisão
Adotar a alternativa **3**: `RoleCache` é uma trait assíncrona (`BoxFuture<Result<..., StoreError>>`), configurável diretamente via `Vexrs::builder().role_cache(...)` (ou envolvendo o resolver em `CachedContextResolver`), com `DEFAULT_ROLE_CACHE_TTL = 60s` por padrão (`InMemoryRoleCache`) e métodos explícitos `invalidate_user(user)` e `invalidate_org(org)`.

## Consequências
- Sem invalidação explícita, a janela máxima de atraso para revogação de papel é limitada ao TTL configurado.
- Em `InMemoryRoleCache`, a invalidação é **por processo**: em implantações com múltiplas réplicas, `Vexrs::builder().build()` recusa `InMemoryRoleCache` (`DeploymentMode::MultiInstance` / `VEXRS_REPLICAS > 1`), exigindo um backend compartilhado (`is_shared() -> true`) com propagação de invalidação (ex.: índice no Redis + `DEL`, pub/sub ou TTL curto).
- `CachedContextResolver` aplica `StoreFailurePolicy::FailOpen` por padrão em erros do cache (recorrendo ao `ContextResolver` autoritativo) e permite optar por `FailClosed` (`AuthError::Unavailable`).
- Coberto pelos testes unitários de `vexrs-server::role_cache` e teste de revogação imediata em `security_suite`.
