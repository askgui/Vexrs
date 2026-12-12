# Vexrs: Verified EXposure Rules for Services

> **Rust + TypeScript framework for the front-end / back-end RPC boundary.** Single `.proto` contract, access policy declared next to each method, server-resolved identity, and compile/boot checks that refuse to start when the policy is incomplete.
> *"Verified" means checked automatically at build, boot, and test time. It is not a formal proof.*

**Stage:** Pre-`v1.0` (`0.1.0` preview release; API unstable). The core Rust crates, TypeScript packages, CLI, and conformance suite are implemented. First CI runs (MSRV, supply-chain audit, live Postgres RLS, browser end-to-end) and an external security review are tracked on the [Roadmap](../roadmap.md).

## The Name

**V**erified · **EX**posure · **R**ules for **S**ervices (**Vexrs**):

| Word | What it means in the codebase |
|---|---|
| **Verified** | Invariants I1–I13 (`vexrs-policy`), build/boot refusal (`vexrs-build`, `Vexrs::builder().build()`), policy sweeps and isolation tests (`vexrs-testing`). Checked automatically at build, boot, and test time — not a formal proof |
| **EXposure** | What each RPC exposes and to whom: `auth`, `min_role`, `scope`, `api_key`, `rate`, `idempotent` |
| **Rules** | `ServicePolicy`, `MethodPolicy`, and `FieldPolicy` declared in `.proto` |
| **Services** | gRPC services (`WidgetService`, etc.) |

## Documentation Map

- [Core Concepts & Design Principles](concepts.md) — Contract, Surface, Scope, Actor, `AuthorizedState`, three security pillars, and related work.
- [Contract, Policy & Boot Verification](policy-reference.md) — `.proto` option definitions, resolution rules, `target` exceptions, and invariants I1–I13.
- [Rust Server](server.md) — Builder, authenticators, `RequestExt`, thin handlers, `VexrsError`, typed IDs, idempotency, rate limit, telemetry, outbox, persistence isolation, decision events, and `JobContext`.
- [Pluggable Cedar Engine](cedar-engine.md) — Opt-in ABAC with `vexrs-cedar`, `GATE`/`RESOURCE` stages, invariants I14–I18, shadow mode, and Cedar CLI checks.
- [TypeScript Client, Interop & CLI](client.md) — `@vexrs/client`, `@vexrs/react`, gRPC-Web transport, `buf` codegen, CLI commands, and AI agent skills.
- [Wire Protocol, Security Model & Testing](security-model.md) — Threats & mitigations, guarantees/limits, `TestApp`, `sweep_policy`, conformance suite (`C-001`..`C-020`), benchmarks, and FAQ.
- [Normative Specs](../spec/wire-protocol.md) — [`wire-protocol.md`](../spec/wire-protocol.md), [`jobcontext.md`](../spec/jobcontext.md), [`rls.md`](../spec/rls.md), [`diagnostico-causal.md`](../spec/diagnostico-causal.md) (proposed).
- [Architectural Decision Records](../adr/README.md) — ADRs `001`–`035`.

## Layer Stack

```text
┌──────────────────────────────────────────────────────────────────────┐
│ CLIENT    React + @vexrs/client + @vexrs/react                       │
│   transport (Connect / gRPC-Web) · interceptors · typed hooks        │
└────────────────────────────┬─────────────────────────────────────────┘
                             │  .proto contract (+ policy)
                             │  Authorization | x-api-key | x-vexrs-token
                             │  x-vexrs-context: <org>/<tenant>
┌────────────────────────────▼─────────────────────────────────────────┐
│ GATE      vexrs-server (tower layer pipeline)                        │
│   CORS → gRPC-Web → metrics → AUTH → POLICY → rate limit             │
│   → idempotency → error logger → tracing                             │
│   Output: AuthorizedState                                            │
└────────────────────────────┬─────────────────────────────────────────┘
│ SERVICE   thin handler (app code)                                    │
│   RequestExt: tenant() · tenant_scope() · organization() · actor()   │
└────────────────────────────┬─────────────────────────────────────────┘
│ DOMAIN / STORE   rules, transactions, outbox (app code)              │
└────────────────────────────┬─────────────────────────────────────────┘
│ DATABASE                                                             │
└──────────────────────────────────────────────────────────────────────┘
```

Vexrs owns the client transport/hooks, the gate pipeline, and the `RequestExt` boundary. The application owns handlers, domain logic, and the database.

## Request Lifecycle

Example: a JWT-authenticated user calls `WidgetService/DeleteWidget`.

| # | Stage | What happens | Failure |
|---|---|---|---|
| 1 | **Client** | `useMutation` fires; interceptor attaches `Authorization` and `x-vexrs-context` | — |
| 2 | **CORS / gRPC-Web** | Adapts browser protocol and enforces allowed origins | `403` / CORS error |
| 3 | **Metrics** | Starts per-method count and latency tracking | — |
| 4 | **Authentication** | Selects authenticator by present header and validates credential | `Unauthenticated` |
| 5 | **Context** | Resolves `<org>/<tenant>`, checks membership, loads role | `PermissionDenied` |
| 6 | **Policy** | Checks method table: existence, credential type, role, scope compatibility | `PermissionDenied` |
| 7 | **Rate limit** | Applies declared limit (by IP, actor, or tenant) | `ResourceExhausted` |
| 8 | **Idempotency** | If `idempotency-key` is present, replays cached result or rejects in-flight duplicate | cached / `Aborted` |
| 9 | **Handler** | Extracts scope/actor from `AuthorizedState`; validates input; calls domain | domain error |
| 10 | **Domain** | Transaction mutates data and optionally records outbox event | domain error |
| 11 | **Error** | `VexrsError` maps `#[code]` to `Status`; internal details are logged and stripped | clean `Status` |
| 12 | **Client** | Receives typed response or handles `Unauthenticated` in `errorInterceptor` | — |

## Crates and Packages

| Package | Responsibility |
|---|---|
| `vexrs` | Umbrella crate re-exporting `vexrs-core`, `vexrs-policy`, and `vexrs-errors` |
| `vexrs-core` | `AuthorizedState`, `Actor`, `Role`, `TenantScope`, `SecretString`, `typed_id!`, wire header constants, common types |
| `vexrs-policy` | Policy model, raw `FileDescriptorSet` decoder, invariants I1–I13 & opt-in I14–I18, `scan_depth`, report, offline `explain` |
| `vexrs-errors` + `vexrs-errors-derive` | `Code`, `#[derive(VexrsError)]` (`#[code]`, `#[public]`, `#[origin]`), internal detail stripping |
| `vexrs-build` | `build.rs` helper: compiles `.proto` via `protoc` preserving options (`50100..=50102`) and runs static invariants |
| `vexrs-server` | `Vexrs::builder()`, `RequestExt`, `AuthorizationEngine`, authenticators, `RoleCache`, `IdempotencyStore`, GCRA `RateLimiter`, `DeploymentMode::MultiInstance`, telemetry, `SecurityEventSink` |
| `vexrs-cedar` | Opt-in in-process Cedar ABAC engine (`cedar-policy` `4.15`, MSRV `1.89`), strict loader, `EntityProvider`, shadow mode |
| `vexrs-testing` | `TestApp` (`sweep`, `prove_isolation`, `Culprit`, counterfactuals + `ddmin`, `sweep_policy`, `assert_isolated`), `SecurityEventsView`, `TestApp::explain` |
| `vexrs-outbox` | Opt-in transactional outbox, credential blocking, `OutboxWorker`, and experimental signed `JobContext` v2 |
| `vexrs-store` | Opt-in `TenantScope` persistence helpers, `InMemoryScopedTable`, `PostgresRls` (`SET LOCAL` + DDL helpers) |
| `vexrs-store-postgres` | Concrete `sqlx` PostgreSQL RLS transaction adapter (`PostgresRlsStore::verify_role_is_safe`, parameterized `begin_scoped`) |
| `vexrs-store-redis` | Shared Redis adapters (`RedisIdempotencyStore`, `RedisRateLimiter`, `RedisRoleCache`, `RedisReplayGuard`) for `DeploymentMode::MultiInstance` |
| `vexrs-cli` (`vexrs`) | `check`, `report`, `diff`, `explain`, `doctor`, `new app\|service`, `gen` |
| `@vexrs/client` | gRPC-Web transport, `contextInterceptor`, `errorInterceptor`, `retryInterceptor`, `idempotencyInterceptor`, `redactingLogger` |
| `@vexrs/react` | `VexrsProvider`, `useQuery` (mandatory input when fields exist), `useMutation` |

## Glossary

| Term | Definition |
|---|---|
| **Exposure rule** | Access policy declared in `.proto` for a service, method, or field (`ServicePolicy`, `MethodPolicy`, `FieldPolicy`): who may call, in what scope, with what role, and under what limits |
| **Verified** | Checked automatically at build (`vexrs-build`), boot (`Vexrs::builder().build()`), and test time (`vexrs-testing`). Not a formal proof |
| **Contract** | `.proto` files defining services, messages, and access policy |
| **Descriptor set** | Compiled binary representation of `.proto` files including custom options |
| **Surface** | Service grouping sharing caller kind and authentication (`API`, `PORTAL`, `ADMIN`, `INTERNAL`) |
| **Scope** | Data slice operated on (`TENANT`, `ORGANIZATION`, `USER`, `RESOURCE`, `NONE`) |
| **Actor** | Authenticated caller identity (`User`, `ApiKey`, `ResourceHolder`, `Service`) |
| **AuthorizedState** | Server-verified authentication and context output attached to each request |
| **Invariant** | Automatically verified policy rule enforced at build/boot/test time |
| **Decision event** | Structured security audit event (`allow`/`deny`) with internal `reason_code` and no secrets |
| **Conformance suite** | Declarative protocol scenarios (`C-001`..`C-020`) executed against the pipeline |
