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
Adotar a alternativa **3** (spec §7.2): `CachedContextResolver` usa `DEFAULT_ROLE_CACHE_TTL = 60s` por padrão (`InMemoryRoleCache`) e expõe `invalidate_user(user)` e `invalidate_org(org)` para revogação imediata quando houver mudança de papel ou remoção de membro.

## Consequências
- Sem invalidação explícita, a janela máxima de atraso para revogação de papel é limitada ao TTL configurado.
- Coberto pelos testes unitários de `vexrs-server::role_cache` e teste de revogação imediata em `security_suite`.
