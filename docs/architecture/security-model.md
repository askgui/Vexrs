# Wire Protocol, Security Model & Testing

## 1. Wire Protocol Summary

See [`docs/spec/wire-protocol.md`](../spec/wire-protocol.md) for the full normative specification.

- **Protocol version:** `x-vexrs-version: 1` (absent accepted as `"1"`; mismatched returns `FailedPrecondition`).
- **Credentials:** `x-api-key`, `x-vexrs-token`, `Authorization: Bearer <jwt>`. Multiple credentials on the same request fail with `Unauthenticated` in default `strict` mode.
- **Cross-tenant failure mapping:** Access to a resource belonging to another tenant returns `NotFound` rather than `PermissionDenied` to avoid confirming existence.

## 2. Security Model

### Threats & Mitigations

| Threat | Mitigation |
|---|---|
| Forged `tenant_id` in request body | Forbidden by I7; handlers read scope only from `AuthorizedState` |
| Forged `x-vexrs-context` | `ContextResolver` validates caller membership; returns `PermissionDenied` |
| New service/RPC forgotten without policy | Build/boot fails closed (I1, I2, I3) |
| API key accessing human-only RPC | Explicit `api_key: ALLOWED \| DENIED` per method (I2, I9) |
| Internal stack/SQL error leaked to client | `StripSourceDetailsLayer` logs and strips binary details; mandatory `#[public]` |
| Brute force on anonymous RPC | Mandatory `rate` declaration enforced at boot (I5) |
| Secrets in logs | `SecretString` / `SecretBytes` redaction on server; `redactingLogger` on client |
| Revoked role lingering | `RoleCache` TTL (60 s default) + `invalidate_user` / `invalidate_org` |

### Out of Scope & Limits of Guarantees

- **Application responsibilities:** JWT/API key issuance and rotation, row-level ownership within a tenant (e.g. "only resource owner"), input sanitization, encryption at rest, TLS/WAF.
- **What cannot be proven at compile time:** Whether database row `X` belongs to tenant `Y`. Vexrs guarantees the gate delivers a verified `TenantScope`, while isolation is verified at runtime via scoped queries/RLS and automated isolation tests.
- **Known pre-`v1.0` limitations:** Default in-memory stores (`IdempotencyStore`, `RateLimiter`, `RoleCache`) are single-process only; see [`docs/known-limitations.md`](../known-limitations.md).

## 3. Testing & Conformance (`vexrs-testing`)

`TestApp` executes requests through the real server pipeline without mocking the gate ([ADR 032](../adr/032-diagnostico-causal-em-testes.md)):

1. **Collecting sweep (`sweep`):** Runs every probe across all registered methods, derives the expected code and `reason_code` from `explain`, includes the positive path and credential conflicts, captures internal `StageRecord`s (via the `diagnostics` feature in `vexrs-server`), classifies the culprit layer (`Culprit`, including typed `#[origin("dominio.regra")]` domain errors stripped by `StripSourceDetailsLayer`), optionally runs single-dimension counterfactuals and `ddmin` (`SweepOptions::counterfactuals`), checks mandatory `ReasonCode` coverage (`require_reason_coverage`), and returns a complete `SweepReport`.
2. **Cross-tenant isolation (`prove_isolation` & `assert_isolated`):** Prefer [`TestApp::prove_isolation`](../../crates/vexrs-testing/src/isolation.rs), which generates random per-tenant canaries (`vxc-<tenant>-<16 hex>`), seeds data via `TenantSeeder`, probes `read_only = true` methods as another tenant (including same tenant slug across distinct organizations) checking body/headers/trailers/`SecurityEvent`, verifies ID-based access returns `NotFound`, and supports direct `StoreIsolationProbe` checks (`DomainLeak` vs `StoreLeak`). The legacy `assert_isolated` only executes the user-supplied closure and is preserved until `0.1.0`.
3. **Monotonicity, mutation & shadow reports:** `TestApp::assert_monotonic()` checks role, membership, and `INTERNAL` invariants; `mutate()` and `TestApp::mutation_score()` evaluate test suites against valid policy mutants; `SecurityEventsView::shadow_disagreements()` summarizes `engine:shadow` divergences; and `vexrs diff` compares `.proto` and Cedar policy matrices across builds/PRs (with git refs and versioned `.vexrs/waivers.toml`).
4. **Legacy policy sweep (`sweep_policy`):** Preserved for backward compatibility until `0.1.0`; stops at the first mismatch and checks gRPC codes only (see [Known Limitations](../known-limitations.md#4-test-harness-diagnostics)).
5. **Security & conformance suites:** `tests/conformance/` (`C-001`..`C-032`, spec versionada + runner *black-box* e adaptador `vexrs-testing::conformance`) and `tests/security/` verify wire protocol rules, error stripping, idempotency isolation, credential conflict/precedence, rate limiting, store failure policies, CORS, Cedar engine behavior, and event redaction.

## 4. Baseline Benchmarks

Reproducible local offline benchmarks (`cargo bench -p vexrs-server --bench gate_bench`) measured on 2026-12-04 (`--release`, demo model, in-memory stores):

| Benchmark | Mean (ns) | p50 (ns) | p99 (ns) | Throughput (ops/s) |
|---|---:|---:|---:|---:|
| `policy_validate_demo` | 8107.2 | 6100 | 16700 | 123,348 |
| `policy_explain_offline` | 5471.0 | 4800 | 11800 | 182,781 |
| `gate_authorize_uncached` | 3868.1 | 3600 | 5500 | 258,523 |
| `gate_layer_allow_cached` | 8568.8 | 8000 | 17900 | 116,702 |
| `gate_deny_unauthenticated` | 2354.0 | 2100 | 5200 | 424,816 |
| `gate_layer_idempotency_replay` | 13386.4 | 11800 | 32100 | 74,703 |
