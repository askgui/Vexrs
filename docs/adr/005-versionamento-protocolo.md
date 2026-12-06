# ADR 005: Versionamento do protocolo de fio (`x-vexrs-version`)

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
O protocolo de fio do Vexrs ([especificação](../spec/wire-protocol.md)) trafega headers padronizados (`Authorization`, `x-api-key`, `x-vexrs-token`, `x-vexrs-context`, `idempotency-key`, `retry-after`) independentemente do nome do pacote Protobuf de negócio. Sem versionamento explícito do protocolo, mudanças futuras na semântica dos headers ou regras de negociação podem quebrar clientes antigos silenciosamente.

## Alternativas
1. **Usar `x-vexrs-version` desde o início** (versão `"1"`), com adoção gradual (header ausente tratado como `"1"`) e rejeição explícita para versões incompatíveis.
2. **Exigir `x-vexrs-version` obrigatório desde a v0.x** (rejeitando qualquer chamada sem header, inclusive testes manuais com `curl`/`grpcurl`).
3. **Versionar apenas pelo pacote `.proto`**.

## Decisão
Adotar a alternativa **1** (`PROTOCOL_VERSION = "1"`):
- Clientes oficiais (`@vexrs/client`) enviam `x-vexrs-version: 1` em toda requisição (via `contextInterceptor` / `createVexrsTransport`).
- O portão do servidor (`VexrsGateLayer`):
  - aceita requisições sem `x-vexrs-version` como versão `"1"` (compatibilidade gradual);
  - se `x-vexrs-version` estiver presente e for diferente de `"1"`, rejeita antes da autenticação com gRPC `FailedPrecondition`;
  - anexa sempre `x-vexrs-version: 1` nos headers de resposta (incluindo respostas expostas em CORS para gRPC-Web).

## Consequências
- Clientes antigos ou ferramentas simples continuam operando na v1, enquanto versões futuras incompatíveis (`"2"`, etc.) falham de forma explícita com `FailedPrecondition` informando `x-vexrs-version: 1` na resposta.
- O cabeçalho e sua regra passam a compor [`docs/spec/wire-protocol.md`](../spec/wire-protocol.md).
