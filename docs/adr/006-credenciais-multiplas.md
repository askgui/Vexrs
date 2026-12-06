# ADR 006: Credenciais múltiplas na mesma requisição

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Uma requisição pode chegar com mais de um header de autenticação ao mesmo tempo (por exemplo, `Authorization: Bearer ...` e `x-api-key: ...`). Aceitar silenciosamente um deles pode mascarar erros de cliente ou causar confusão sobre qual principal foi autenticado.

## Alternativas
1. **Rejeitar por padrão (`strict`)** com `Unauthenticated` quando mais de um autenticador reconhecer credencial na mesma chamada.
2. **Primeira credencial vence (`first_wins`)** seguindo a ordem fixa da [especificação do protocolo](../spec/wire-protocol.md) (`x-api-key` → `x-vexrs-token` → `Authorization: Bearer`).

## Decisão
O padrão do servidor é **`CredentialMode::Strict`**: se mais de um `Authenticator` der `matches(headers) == true`, a requisição é rejeitada com `AuthError::Unauthenticated` (`Unauthenticated` no gRPC). O modo **`CredentialMode::FirstWins`** existe como opção explícita na configuração do servidor, aplicando essa mesma ordem. Clientes oficiais Vexrs enviam sempre no máximo uma credencial por chamada.

## Consequências
- Comportamento previsível e seguro por padrão, já implementado e testado em `vexrs-server::auth`.
- Servidores legados em migração podem optar explicitamente por `CredentialMode::FirstWins` sem alterar a regra padrão.
