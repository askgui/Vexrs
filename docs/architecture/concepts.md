# Core Concepts & Design Principles

## 1. The Problem Vexrs Solves

Typed contracts (Protobuf, OpenAPI, tRPC) guarantee that front-end and back-end agree on data **shape**. They do not guarantee **policy**: who can call what, in which scope, and with which role. Vexrs moves policy verification into code at four stages:

| Stage | What is verified | Mechanism |
|---|---|---|
| **Compile / build** | Contract and type rules: missing/contradictory policy, forbidden scope fields, errors missing `#[code]` | Proc-macros, `TenantScope`, and `vexrs-build` |
| **Boot** | Live server wiring: all registered services covered, authenticators match allowed credentials | `Vexrs::builder().build()` |
| **Runtime** | Per-request enforcement: identity, role, scope membership, rate limits, idempotency | Tower gate pipeline |
| **Test / CI** | Ongoing regression coverage | `sweep_policy`, tenant isolation tests, `vexrs check` |

Runtime database state (such as whether resource `X` belongs to tenant `Y`) cannot be proven at compile time. Vexrs delivers the verified scope to the domain and makes cross-tenant testing automatic.

## 2. What Vexrs Is Not

- Not a replacement for gRPC, Tonic, or Connect — it builds on Tonic and gRPC-Web.
- Not an ORM, CRUD generator, or hosted platform.
- Does not dictate your database, identity provider, or UI router.

## 3. Core Concepts

### Surface

Groups services that share the same caller class and authentication strategy. Declared explicitly on each service (never inferred from package naming alone):

| Surface | Typical caller | Default authentication |
|---|---|---|
| `API` | Logged-in user or API key | Bearer JWT or API key |
| `PORTAL` | End customer accessing one resource | Resource-scoped token |
| `ADMIN` | Platform operators | Bearer JWT + `min_role: PLATFORM_ADMIN` |
| `INTERNAL` | Another backend service | Service credential |

### Scope

The slice of data an operation targets:

| Scope | Meaning | Handler accessor (`RequestExt`) |
|---|---|---|
| `TENANT` | A tenant within an organization | `tenant()` / `tenant_scope()` |
| `ORGANIZATION` | The entire organization | `organization()` |
| `USER` | The user themselves (no organization) | `actor_user()` |
| `RESOURCE` | A specific resource (portal token) | `resource()` |
| `NONE` | Unscoped (anonymous/public methods only) | — |

Non-multi-tenant apps can use `USER` and `ORGANIZATION` without `TENANT`.

### Actor and `AuthorizedState`

`Actor` identifies who is acting (`User`, `ApiKey`, `ResourceHolder`, `Service`). After authentication and context resolution, the gate attaches `AuthorizedState` to the request — the **only** source handlers use for scope and identity:

```rust
pub enum AuthorizedState {
    Tenant       { tenant: TenantId, organization: OrganizationId, actor: Actor },
    Organization { organization: OrganizationId, user: UserId, role: Role },
    User         { user: UserId },
    Resource     (ResourceAccess),
    Service      { name: String },
}
```

### Context (`x-vexrs-context`)

Client header indicating the target `<org>/<tenant>` (or `<org>/` for organization scope). The server never trusts this header; `ContextResolver` validates membership against the authenticated principal.

## 4. Design Principles & Three Security Pillars

1. **Contract as source of truth** — Types and policy live together in `.proto`.
2. **Server-resolved identity** — Request bodies never carry authorization scope or actor IDs.
3. **Deny by default** — Missing policy or `*_UNSPECIFIED` enum values fail build/boot.
4. **Typed, non-leaking errors** — Every variant declares a gRPC `Code` and static public message.
5. **Nominal typed IDs** — `typed_id!` prevents mixing raw strings across layers.
6. **Thin handlers & strict layering** — Handlers extract scope, validate input, call one domain function, and map output.
7. **Fail early, stay observable** — Catch omissions at compile/boot time and emit structured security events.

| Pillar | Question | Mechanisms |
|---|---|---|
| **Secure by default** | What if someone forgets a setting? | Deny-by-default, `UNSPECIFIED` errors, invariants I1–I3, explicit `api_key`, mandatory `rate` on anonymous RPCs (I5) |
| **Secure by construction** | Is the safe path the natural one? | `AuthorizedState`, `RequestExt`, `TenantScope`, `typed_id!`, mandatory `#[code]`/`#[public]`, invariant I7 |
| **Secure by verification** | How do we know it still holds? | Build/boot checks, `sweep_policy`, cross-tenant isolation tests, `vexrs check` |

## 5. Related Work

The "policy in `.proto` + fail at boot" pattern is proven in ecosystems like Go (`devedge-sdk`, `grappa`, `grpc.authz`). Vexrs brings declarative `.proto` policy enforcement with boot-time refusal to Rust, paired with a TypeScript/React client generated from the same contract (see [ADR 013](../adr/013-posicionamento-projetos-existentes.md)).
