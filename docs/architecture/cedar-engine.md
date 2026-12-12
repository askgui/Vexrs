# Pluggable Authorization Engine & Cedar Plugin (`vexrs-cedar`)

Vexrs supports an **opt-in** in-process ABAC engine through the `AuthorizationEngine` trait in `vexrs-server` and its reference implementation in `crates/vexrs-cedar` (using `cedar-policy`).

Projects that only need `.proto` access rules (`I1`–`I13`) do not need `vexrs-cedar`. When enabled, static `.proto` rules **always run first**; Cedar policies can further restrict access based on domain attributes and never weaken `.proto` guarantees.

## Two Execution Stages

Declare engine participation next to the RPC in `.proto` using `vexrs.policy.v1.EngineStage` and `EnginePolicy`:

- `ENGINE_OFF` (default): only `.proto` rules run.
- `ENGINE_GATE`: Stage 7b runs inside `VexrsGateLayer` after authentication, surface/scope membership, role check, API key access, rate limit, and idempotency lock. The Cedar target resource is the caller's verified scope entity (`Vexrs::Tenant`, `Vexrs::Organization`, `Vexrs::User`, `Vexrs::ScopedResource`, or `Vexrs::Global`).
- `ENGINE_RESOURCE`: the handler receives an opaque `AuthzHandle` via `req.authz()` and proves authorization over a loaded `CedarResource` (`handle.check(&resource).await?`) returning `Allowed<T>`. Returning success from an `ENGINE_RESOURCE` handler without calling `check` fails closed at the gate with `Code::Internal` (`ReasonCode::EngineNotConsulted`) and skips idempotency caching.
- `ENGINE_GATE_AND_RESOURCE`: runs both Stage 7b (`GATE`) and requires `AuthzHandle::check` (`RESOURCE`).

## Opt-In Invariants (`I14`–`I18`)

Enabled automatically when `.engine(...)` is registered on `Vexrs::builder()` or `--engine cedar` is passed to the CLI:

- **I14**: explicit non-`UNSPECIFIED` `EngineStage`; `RESOURCE` stages require a valid Cedar `resource_type` (for example `App::Widget`).
- **I15**: active engine stages require a registered `AuthorizationEngine`, valid policies without unresolved `forbid`/`permit` gaps on covered actions, and valid shadow-mode bounds.
- **I16**: `auth: ANONYMOUS` methods cannot enable active engine stages.
- **I17**: declared `resource_type` names and application schema extensions must match cleanly without reserved Vexrs attribute names (`tenant`, `organization`, `vexrs_*`).
- **I18**: `RESOURCE` stages are disallowed on client-streaming and bidirectional-streaming RPCs.

## Workflow with `vexrs` CLI

1. Generate the Vexrs Cedar schema fragment from `.proto`:
   ```bash
   vexrs gen --cedar-schema --proto proto --out policies/generated/vexrs.cedarschema
   vexrs gen --cedar-schema --check --proto proto --out policies/generated/vexrs.cedarschema
   ```
2. Author static `.cedar` policies with `@id("...")` and optional `@vexrs_reviewed("YYYY-MM-DD")` annotations (policy templates with `?principal` / `?resource` slots are rejected).
3. Validate `.proto` invariants, Cedar strict schema validation, method coverage, and review dates:
   ```bash
   vexrs check --engine cedar --deny-warnings --report
   ```
4. Simulate requests offline through both static gate and Cedar engine:
   ```bash
   vexrs explain WidgetService/ListWidgets --as MEMBER --engine cedar
   vexrs explain WidgetService/UpdateWidget --as MEMBER --engine cedar --resource-type App::Widget --resource-attr archived=false
   ```
5. Compare `.proto` and `.cedar` changes on pull requests with `vexrs diff --engine cedar` (see [`docs/ci-diff.md`](../ci-diff.md)):
   ```bash
   vexrs diff --base-ref origin/main --engine cedar --policies-path policies --format markdown --fail-on opening
   ```

## Runtime Hardening in `vexrs-cedar`

- **Fail closed**: any Cedar evaluation diagnostic error, `EntityProvider` failure, timeout (`EngineLimits::decide_timeout`), entity limit overflow, or missing `AuthzHandle` check results in denial (`ENGINE_DENIED`, `ENGINE_ERROR`, or `ENGINE_NOT_CONSULTED`).
- **Injection-safe UIDs**: entity UIDs are constructed from structured types (`EntityTypeName` + `EntityId::new`), never via formatted Cedar strings.
- **Shadow mode**: `Enforcement::Shadow { until }` emits `layer: "engine:shadow"` audit events without blocking traffic and refuses expiration windows longer than 30 days.
- **Atomic reload**: `CedarEngine::reload()` retains the last known-good snapshot if any schema or policy fails strict validation.
