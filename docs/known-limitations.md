# Known Limitations (Pre-`v1.0`)

This document summarizes current architectural and implementation boundaries of Vexrs before `v1.0`.

## 1. Single-Instance In-Memory Stores

The default server stores in `vexrs-server` are **in-memory and process-local**:

- `InMemoryIdempotencyStore` (bounded to `10,000` entries by default; prunes expired entries first, then evicts oldest completed entries).
- `InMemoryRateLimiter` (bounded to `10,000` buckets by default; prunes expired windows first, then oldest buckets).
- `InMemoryRoleCache` (bounded to `10,000` entries by default with 60 s TTL; explicit invalidation affects only the local process).
- `SamplingSecurityEventSink` (bounded to `10,000` burst buckets by default).

**Impact:** Running multiple server replicas behind a load balancer does **not** share rate-limit counters, idempotency keys, or role-cache invalidations across instances when using the default in-memory stores. Configure `DeploymentMode::MultiInstance` (or `VEXRS_REPLICAS > 1`) with shared adapters such as [`vexrs-store-redis`](../crates/vexrs-store-redis/README.md) (`RedisIdempotencyStore`, `RedisRateLimiter`, `RedisRoleCache`, `RedisReplayGuard`) ([ADR 007](adr/007-backend-idempotencia-rate-limit.md)).

## 2. MSRV & Supply-Chain Audit Execution in CI

- `Cargo.toml` sets `rust-version = "1.88"` based on the highest `rust-version` declared by locked dependencies (`tonic 0.14.6`, `icu_* 2.4.0`), but actual compilation with `rustc 1.88.0` and `cargo deny` / `cargo audit` execution remain to be run in GitHub Actions CI.

## 3. Protobuf Extension Numbers

`proto/vexrs/policy/v1/policy.proto` uses internal-range extension numbers `50100..=50102`. Global registration is tracked before `v1.0` ([ADR 009](adr/009-numeros-extensao-protobuf.md)).

## 4. Test Harness Diagnostics

- `TestApp::sweep_policy` and `TestApp::assert_isolated` are kept as legacy APIs until `0.1.0` (`sweep_policy` stops at the first mismatch without `reason_code` checks; `assert_isolated` only runs the user closure).
- New suites should use `TestApp::sweep(&SweepOptions::default())` and `TestApp::prove_isolation`, which provide causal culprit classification (`Culprit`), `Stage` traces (under the `diagnostics` feature), counterfactuals/`ddmin`, canary isolation, and domain origin tracking; see [`docs/spec/diagnostico-causal.md`](spec/diagnostico-causal.md) ([ADR 032](adr/032-diagnostico-causal-em-testes.md)).
- The live Postgres store probe in `tests/rls_live.rs` requires `VEXRS_TEST_POSTGRES_URL` (CI job `postgres-rls`); when unset, it records `"não executada"` without failing or using `#[ignore]`.

## 5. Diff de políticas Cedar (`vexrs diff --engine cedar`)

- **Sem prova de equivalência semântica:** `vexrs diff --engine cedar` normaliza cada política estática via `Policy::to_json()` (insensível a formatação e comentários) e aplica regras estruturais conservadoras por `@id` ([ADR 034](adr/034-diff-ref-git-protoc-e-cedar.md)). Sem provador SMT, qualquer alteração cuja monotonicidade não decorra da estrutura (como troca no corpo de uma expressão `when`/`unless`, combinações de alargamento e estreitamento ou referências a grupos de ação) é classificada como `REVISAR` (exit `1` apenas com `--fail-on review`).
- **`Enforcement::Shadow` e opções de runtime invisíveis:** alternar entre imposição e `Enforcement::Shadow { until }` ou alterar `EntityProvider` / `EngineLimits` no builder do servidor não é visível aos contratos `.proto`/`.cedar` comparados pelo `vexrs diff`.
