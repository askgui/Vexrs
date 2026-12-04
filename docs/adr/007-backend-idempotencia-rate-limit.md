# ADR 007: Backend de idempotência e rate limit

- **Status:** aceita
- **Data:** 2026-12-04

## Problema
Idempotência e rate limit precisam funcionar imediatamente em desenvolvimento/testes sem infraestrutura externa, mas também permitir troca por backend distribuído (ex.: Redis) em produção multi-instância.

## Alternativas
1. Acoplar `vexrs-server` diretamente ao Redis.
2. Apenas armazenamento em memória.
3. Traits `IdempotencyStore` e `RateLimiter` com implementações em memória como padrão e adaptadores externos plugáveis no `Vexrs::builder()`.

## Decisão
Adotar a alternativa **3**: `vexrs-server` expõe os traits assíncronos `IdempotencyStore` e `RateLimiter`, utilizando `InMemoryIdempotencyStore` e `InMemoryRateLimiter` como padrão no `Vexrs::builder()`, substituíveis por `.idempotency_store(...)` e `.rate_limiter(...)`.

## Consequências
- Testes ponta a ponta e instâncias únicas sobem sem Redis.
- Adaptador Redis pode ser adicionado como crate/módulo opcional sem alterar `VexrsGateLayer`.
