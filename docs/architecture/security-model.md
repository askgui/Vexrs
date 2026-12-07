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

- **Application responsibilities:** JWT/API key issuance and rotation, row-level ownership within a tenant (e.g. "only note author"), input sanitization, encryption at rest, TLS/WAF.
- **What cannot be proven at compile time:** Whether database row `X` belongs to tenant `Y`. Vexrs guarantees the gate delivers a verified `TenantScope`, while isolation is verified at runtime via scoped queries/RLS and automated isolation tests.
- **Known pre-`v1.0` limitations:** Default in-memory stores (`IdempotencyStore`, `RateLimiter`, `RoleCache`) are single-process only; see [`docs/known-limitations.md`](../known-limitations.md).

## 3. Testing & Conformance (`vexrs-testing`)

`TestApp` executes requests through the real server pipeline without mocking the gate:

1. **Policy sweep (`sweep_policy`):** Iterates every registered method and verifies unauthenticated calls return `Unauthenticated`, lower roles return `PermissionDenied`, out-of-scope principals return `PermissionDenied`, and disallowed API keys return `PermissionDenied`. It stops at the first mismatch, checks the gRPC code only (not `reason_code`), and does not test the positive path; see [Known Limitations](../known-limitations.md#4-test-harness-diagnostics).
2. **Cross-tenant isolation (`assert_isolated` & `prove_isolation`):** `assert_isolated` only executes the user-supplied closure with two tenant fixtures — it does not seed data, inspect responses for foreign data, or touch the store, so the isolation guarantee depends entirely on that closure. Prefer [`TestApp::prove_isolation`](../../crates/vexrs-testing/src/isolation.rs), which generates random per-tenant canaries, seeds data via `TenantSeeder`, probes `read_only = true` methods as another tenant (including same tenant slug across distinct organizations) checking body/headers/trailers/`SecurityEvent`, verifies ID-based access returns `NotFound`, and supports direct store checks ([ADR 032](../adr/032-diagnostico-causal-em-testes.md), phase 3).
3. **Collecting sweep (`sweep`):** Runs every probe, derives the expected code and `reason_code` from `explain`, includes the positive path, and returns a `SweepReport` instead of panicking on the first mismatch ([ADR 032](../adr/032-diagnostico-causal-em-testes.md), phase 1).
4. **Security & conformance suites:** `tests/conformance/` (`C-001`..`C-010`) and `tests/security/` verify error stripping, idempotency isolation, credential conflict rejection, rate limiting, and event redaction.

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
