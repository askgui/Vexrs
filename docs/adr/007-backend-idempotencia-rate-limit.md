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

### Contrato para backends compartilhados
- **`IdempotencyStore`**:
  - `acquire` deve ser atômico (`SET key InFlight:<token> NX PX <lease>`), gravando um lease limitado (`DEFAULT_INFLIGHT_LEASE`, 30 s) e devolvendo `IdempotencyLookup::Acquired(OwnershipToken)`.
  - `complete` e `release` recebem o `OwnershipToken` e só podem sobrescrever ou apagar a entrada `InFlight` se o token corresponder (ex.: script Lua), impedindo que uma réplica lenta após expiração do lease corrompa a posse de outra réplica.
  - O portão impõe um teto de bytes em `CachedResponse` (`DEFAULT_MAX_CACHED_RESPONSE_BYTES`, 1 MiB, configurável via `.max_idempotency_response_bytes(...)`); acima do teto, libera a chave e emite `ReasonCode::IdempotencyResponseTooLarge`.
- **`RateLimiter`**: `check_and_record` deve executar atomicamente em uma única ida ao backend (ex.: script Lua ou GCRA).
- **Falhas de backend e implantação**:
  - Os métodos dos traits retornam `Result<_, StoreError>` e o portão aplica `StoreFailurePolicy` (`FailClosed` por padrão, configurável para `FailOpen` via `.store_failure_policy(...)`), emitindo `ReasonCode::StoreUnavailable`.
  - Implementações compartilhadas declaram `is_shared() -> true`; quando `DeploymentMode::MultiInstance` ou `VEXRS_REPLICAS > 1` está ativo, `Vexrs::builder().build()` recusa subir com stores em memória.

## Consequências
- Testes ponta a ponta e instâncias únicas sobem sem Redis.
- Adaptador Redis pode ser adicionado como crate/módulo opcional sem alterar `VexrsGateLayer`.
- Implantações multi-instância falham fechado no boot se algum store ainda for em memória.
