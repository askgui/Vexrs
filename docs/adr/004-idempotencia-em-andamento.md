# ADR 004: Chamada idempotente duplicada em andamento

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Quando duas requisições idênticas com a mesma `idempotency-key` chegam simultaneamente antes da primeira concluir, o servidor precisa evitar execução dupla sem travar conexões indefinidamente.

## Alternativas
1. Retornar **`Aborted` com `retry-after: 1`**.
2. Aguardar a conclusão da primeira chamada na mesma conexão.
3. Reprocessar a segunda chamada.

## Decisão
Adotar a alternativa **1**: `InMemoryIdempotencyStore` marca a chave como `InFlight` via `acquire`; chamadas concorrentes recebem gRPC `Aborted` com `retry-after: 1` e evento `ReasonCode::IdempotencyConflict`, enquanto o `@vexrs/client` (`retryInterceptor`) retenta respeitando `retry-after` com a mesma chave.

## Consequências
- Evita deadlocks e exaustão de pool no servidor sob rajadas de retry.
- Coberto pelos testes em `vexrs-server::gate` (`c007_inflight_duplicate_returns_aborted_with_retry_after`).
