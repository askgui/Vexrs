# ADR 018: Papel de principal autenticado por API key

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Chaves de API operam sempre no escopo `TENANT` (invariante I9), mas diferentes sistemas precisam decidir se toda API key entra como `MEMBER` fixo ou se pode carregar um papel explícito (ex.: automação administrativa).

## Alternativas
1. **Sempre `MEMBER`**, impedindo API keys administrativas.
2. **Definido pelo `ApiKeyVerifier`**, usando `Role::Member` como padrão quando o verificador não informar papel.

## Decisão
Adotar a alternativa **2** (spec §6.2.1 regra 5):
- `ApiKeyVerifier::verify` retorna `ApiKeyIdentity { id, role: Option<Role> }`.
- `ApiKeyAuthenticator` aplica `identity.role.unwrap_or(Role::Member)` ao construir o `Principal`.
- Métodos com `api_key: DENIED` continuam bloqueando qualquer API key na camada de política (I2 / `VexrsGateLayer`).

## Consequências
- O menor privilégio (`MEMBER`) é garantido por padrão quando o app não especifica papel na chave.
- Implementado e testado em `vexrs-server::auth`.
