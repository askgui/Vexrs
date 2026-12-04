# Vexrs

> **Rust + TypeScript framework for the front-end / back-end boundary.** Single contract, declared policy, server-resolved identity, verification before startup. ([Versão em Português](Whitepaper.md))

**Document status:** post-implementation architecture and reference (`v0.0`–`v0.8` offline verified; pre-`v1.0` release). Evolved from the original `v0.4-draft` specification (see revision history in Appendix D). **Marker convention used throughout the text:**

| Marker | Meaning |
| --- | --- |
| ✅ | Implemented and covered by the workspace offline tests (`cargo test --workspace --offline`, `pnpm -r test`) |
| 🚧 | Partial or externally blocked: core implemented, but depends on external tooling/infrastructure (`buf`, real browser, Postgres/Docker, `crates.io`) or pre-v1.0 finalization |
| 🧭 | Future direction / post-v1.0 (out of current scope) |

The source code, security suite, and CLI described with ✅ already exist today in this repository. Items marked with 🚧 or 🧭 transparently indicate what still remains to be validated on external infrastructure or built before/after public release.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Core concepts](#2-core-concepts)
3. [Design principles](#3-design-principles)
4. [Architecture](#4-architecture)
5. [Request lifecycle](#5-request-lifecycle)
6. [Contract and policy (`.proto`)](#6-contract-and-policy-proto)
7. [Rust server](#7-rust-server)
8. [Boot verification](#8-boot-verification)
9. [TypeScript and React client](#9-typescript-and-react-client)
10. [Rust ↔ TypeScript interoperability](#10-rust--typescript-interoperability)
11. [Wire protocol](#11-wire-protocol)
12. [Security model](#12-security-model)
13. [Testing](#13-testing)
14. [CLI](#14-cli)
15. [Getting started](#15-getting-started)
16. [Repository structure](#16-repository-structure)
17. [Roadmap](#17-roadmap)
18. [Architectural decisions (ADRs)](#18-architectural-decisions-adrs)
19. [Future: other stacks](#19-future-other-stacks)
20. [Glossary](#20-glossary)

---

## 1. Overview

### 1.1 What it is

Vexrs is a set of Rust crates and TypeScript packages that implement an **RPC boundary with declarative policy**:

- The **contract** between client and server is a `.proto` file.
- Each method's **access policy** (who can call, in which scope, with which role) is declared **in the same file**.
- The **Rust server** reads that policy and enforces it in a layered pipeline, **before** any business logic or database code runs.
- The **TypeScript/React client** uses types generated from the same contract, with interceptors that handle credentials, context, and errors.
- If the policy is incomplete, the server **refuses to start**.

### 1.2 The problem it solves

Typed contracts (Protobuf, OpenAPI, tRPC) guarantee that front-end and back-end agree on data **shape**. They do not guarantee **policy**: who can call what, in which scope, with which role. That part usually lives in docs, conventions, and code review, and fails silently when someone forgets a check.

Vexrs moves that part into code, at four points in time:

| Stage | What is verified | Mechanism |
| --- | --- | --- |
| **Compile / build** | What is known solely from contracts and types: missing or contradictory policy, forbidden scope fields, error without code | Derives, types, and descriptor checking in `build.rs` (§8.1) |
| **Boot** | What depends on live configuration: registered services, authenticators | Server `build()` |
| **Runtime** | What is only known per request: identity, role, scope membership, rate limits | Gate pipeline (§5) |
| **Test / CI** | That the rules above continue to hold | Policy sweep test, isolation, `vexrs check` |

What does **not** shift stages: knowing whether resource X belongs to tenant Y is database state, only known at runtime. The framework delivers the right scope to the domain and tests isolation, but does not prove it at compile time (§12.3).

### 1.3 What Vexrs is **not**

- It does not replace gRPC, tonic, or Connect. It uses tonic on the server and Connect libraries on the client, over gRPC-Web transport (see §10.6).
- It is not an ORM, a CRUD generator, or a hosted platform.
- It does not dictate a database, UI framework, or identity provider.
- It is not (yet) multi-language on the server. The server is Rust; target clients are TypeScript/React. See [§19](#19-future-other-stacks).

### 1.4 Who it is for

Teams that:

- write their back-end in Rust and front-end in TypeScript/React;
- have more than one kind of caller (logged-in user, API key, end customer, internal service);
- need to isolate data by organization, tenant, or resource;
- want the architecture to **defend itself** rather than rely on human code review.

### 1.5 Scope and domain independence

Vexrs is designed to turn RPC boundary architectural rules into automated compiler, boot, and test checks, independently of any specific business domain.

### 1.6 Related work

The core idea (access policy declared in `.proto` and refusing to start when missing) is **not novel**. A survey verified on **2026-12-04** found the following (to be re-checked before each public release per [ADR-013](adr/013-posicionamento-projetos-existentes.md)):

| Project | Language | What it does | Relationship to Vexrs |
| --- | --- | --- | --- |
| [devedge-sdk](https://pkg.go.dev/github.com/infobloxopen/devedge-sdk) | Go | Annotates each RPC with an authorization rule in proto; the service **does not start** if any served method lacks a declaration. Includes tenant isolation, transactional outbox, and a CI security check package | **Closest reference.** Same thesis, different ecosystem. Worth studying its CI check model and pluggable authorization layer |
| [grappa](https://pkg.go.dev/github.com/stevecallear/grappa) | Go | Generates per-method authorization rules from a `MethodOptions` extension and enforces them in a JWT interceptor | Confirms the "policy in proto options" pattern. Smaller scope (JWT/scopes only) |
| [grpc.authz](https://github.com/o3co/grpc.authz) | Go | Policy (resource + action) in proto options, enforced via interceptor, with adapters for OPA and Cedar | Shows the path for delegating decisions to an external engine (relevant for a future ADR) |
| [Casbin (gRPC tutorial)](https://casbin.apache.org/docs/grpc-rbac-tutorial/) | Go | Per-method authorization in an interceptor, with policy in an external file | Alternative "policy outside proto" approach (ADR-001) |
| [rspc](https://docs.rs/rspc) | Rust + TS | tRPC-style typed backend based on Specta, with middleware and per-request context | **Direct competitor on the Rust ↔ TS bridge**, but without Protobuf and, as far as observed, without declared policy verified at boot |
| [grpc-jwt-tonic](https://lib.rs/crates/grpc-jwt-tonic) | Rust | JWT middleware for tonic protecting selected methods | Covers only part of authentication |
| [udb-client](https://docs.rs/crate/udb-client/latest) | Rust | Client that reads operation kind and idempotency contract **from the descriptor** to decide retry policy | Validates the §9.5 idea (client decides retry from contract policy) |
| [proto-build-kit](https://docs.rs/crate/proto-build-kit/latest) | Rust | Compiles protos and reads `MethodOptions` extension values via `prost-reflect` | Technical reference for §8 (optional `prost-reflect` alternative to the current raw-bytes path) |

**Vexrs's honest positioning:** bringing this pattern to **Rust** and coupling it with a **TypeScript/React client generated from the same contract**, with policy metadata (idempotency, read-only) reaching the client. In the consulted materials, none of the Go projects offers the TypeScript side, and no Rust project found combines declared policy with boot-time refusal to start. This is an observation from a short survey, not a claim of absolute novelty.

**Lessons incorporated:**

1. Treating missing declarations as a boot failure (already in §8) is a pattern validated by another project.
2. A CI security assertion suite (cross-account isolation, leak-free errors, unknown method denied) should be part of the product, not just example tests (§13).
3. The decision engine should be swappable (ADR-012).

---

## 2. Core concepts

### 2.1 Contract

`.proto` files containing services and messages. Single source of truth for Rust and TypeScript types.

### 2.2 Surface

Groups services that share the same caller type and authentication strategy.

| Surface | Typical caller | Default authentication |
| --- | --- | --- |
| `API` | Logged-in user or API key | Bearer JWT or API key |
| `PORTAL` | End customer accessing a specific resource | Resource-scoped token |
| `ADMIN` | Platform operators | Bearer JWT + `min_role: PLATFORM_ADMIN` (§6.2.1) |
| `INTERNAL` | Another service | Service credential |

The surface is declared **explicitly** on the service (§6). The package name may be validated against it, but **does not define it** (avoids the risk of "non-standard package = no authentication").

### 2.3 Scope

The "slice" of data the call operates on.

| Scope | Meaning | Key the handler receives |
| --- | --- | --- |
| `TENANT` | A tenant within an organization | `tenant()` |
| `ORGANIZATION` | The entire organization | `organization()` |
| `USER` | The user themselves, without an organization | `actor_user()` |
| `RESOURCE` | A specific resource (via portal token) | `resource()` |
| `NONE` | No scope (declared public methods only) | — |

Non-multi-tenant apps only use `USER` and/or `ORGANIZATION`. `TENANT` is optional.

### 2.4 Actor

Who is acting: `User`, `ApiKey`, `ResourceHolder`, `Service`. Used for auditing and idempotency.

### 2.5 Authorized state (`AuthorizedState`)

Result of authentication + context resolution. It is the **only** place from which the handler obtains scope and actor. ✅

```rust
pub enum AuthorizedState {
    Tenant       { tenant: TenantId, organization: OrganizationId, actor: Actor },
    Organization { organization: OrganizationId, user: UserId, role: Role },
    User         { user: UserId },
    Resource     (ResourceAccess),   // extensible by the app
    Service      { name: String },
}
```

### 2.6 Context (`x-vexrs-context`)

Header sent by the client stating **which organization/tenant** it wants to act in. Format `<org>/<tenant>`; empty tenant means organization scope. The server **never trusts** it: it validates against what the credential permits.

### 2.7 Policy

Per-method declaration: authentication, scope, minimum role, API key access, idempotency, rate limit. Details in [§6](#6-contract-and-policy-proto).

---

## 3. Design principles

1. **The contract is the source of truth.** Types and policy originate from `.proto`. Nobody writes the same DTO twice.
2. **Identity comes from the server.** Request messages do not carry scope or actor for authorization purposes. The handler asks the framework.
3. **Deny by default.** A method without a policy does not exist for the server. An "unspecified" value is an error, never a permission.
4. **Policy lives next to the contract.** Whoever changes one sees the other.
5. **Errors are typed and do not leak.** Every error variant declares its code; internal details never reach the client.
6. **Strong types instead of strings.** IDs are nominal types.
7. **Thin handlers.** Extract scope, validate, call **one** domain operation, map the response.
8. **Each layer knows only the one below.** Handlers do not touch the database; the domain does not know Protobuf; the client does not bypass RPC.
9. **Fail early and loudly.** Prefer compile errors, then boot errors, then test failures, in that order.
10. **Observable by default.** Metrics, error logs, and tracing are part of the pipeline, not an add-on.

### 3.1 Three security pillars

The ten principles above organize into three pillars, useful for communicating the project and deciding where to invest:

| Pillar | Question | Vexrs principles and mechanisms |
| --- | --- | --- |
| **Secure by default** | What happens when someone forgets to configure something? | Deny by default (3), `UNSPECIFIED` is an error (§6.2), I1–I3, explicit `api_key`, mandatory `rate` on anonymous methods (I5) |
| **Secure by construction** | Is the natural path the safe one? | Identity comes from the server (2), `AuthorizedState` and `RequestExt` (§2.5, §7.3), typed IDs (6), thin handlers (7), mandatory `#[code]`/`#[public]` (§7.5), I7 |
| **Secure by verification** | How do we prove it still holds? | Build and boot checks (§8), sweep and isolation tests (§13), `vexrs check` (§14) |

Defaults prevent errors of **omission**, construction prevents errors of **misuse**, and verification catches what slipped through.

**Note on naming.** Similar terms (*secure by design*, *secure by default*) are already used in industry, and "correct by construction" comes from formal software engineering. Here the three pillars are **a way to organize the project**, not a trademark or a promise of formal proof. Vexrs does not prove security: it makes omissions and misuse detectable early (§12.3).

---

## 4. Architecture

### 4.1 Layers

```
┌──────────────────────────────────────────────────────────────────────┐
│ CLIENT    React + @vexrs/client + @vexrs/react                       │
│   transport (Connect / gRPC-Web) · interceptors · typed hooks        │
└────────────────────────────┬─────────────────────────────────────────┘
                             │  .proto contract (+ policy)
                             │  Authorization | x-api-key | x-vexrs-token
                             │  x-vexrs-context: <org>/<tenant>
┌────────────────────────────▼─────────────────────────────────────────┐
│ GATE     vexrs-server (tower layer pipeline)                         │
│   CORS → gRPC-Web → metrics → AUTH → POLICY → rate limit             │
│   → idempotency → error logger → tracing                             │
│   Output: AuthorizedState                                            │
└────────────────────────────┬─────────────────────────────────────────┘
┌────────────────────────────▼─────────────────────────────────────────┐
│ SERVICE   thin handler (app code)                                    │
│   RequestExt: tenant() · tenant_scope() · organization() · actor() · role() │
└────────────────────────────┬─────────────────────────────────────────┘
┌────────────────────────────▼─────────────────────────────────────────┐
│ DOMAIN / STORE   rules, transactions, outbox (app code)              │
└────────────────────────────┬─────────────────────────────────────────┘
┌────────────────────────────▼─────────────────────────────────────────┐
│ DATABASE                                                             │
└──────────────────────────────────────────────────────────────────────┘
```

What belongs to **Vexrs**: client, gate, and the `RequestExt` contract visible to the handler. What belongs to the **app**: handlers, domain, and database.

### 4.2 Crates and packages

| Package | Responsibility | Status |
| --- | --- | --- |
| `vexrs-core` | `AuthorizedState`, `Actor`, `Role`, `TenantScope`, `SecretString`, `typed_id!` macro, header names (`PROTOCOL_VERSION`), and common types | ✅ |
| `vexrs-policy` | Policy types, reading options directly from raw `FileDescriptorSet`, validation (I1–I9, I11, I12), reporting, and offline `explain` | ✅ |
| `vexrs-errors` + `vexrs-errors-derive` | `#[derive(VexrsError)]` (compile-time mandatory `#[code]`, `#[public]`), internal detail stripping | ✅ |
| `vexrs-server` | Builder, `RequestExt`, built-in authenticators (`JwtBearer`, `ApiKeyAuthenticator`, `ScopedTokenAuthenticator`), `RoleCache`, layers (auth, policy, `x-vexrs-version`, rate limit, in-memory idempotency, telemetry, `SecurityEventSink`) | ✅ *(future Redis backend 🧭)* |
| `vexrs-testing` | `TestApp`, `TenantFixture`, assertions, policy sweep (`sweep_policy`), `SecurityEventsView`, `TestApp::explain` | ✅ |
| `vexrs-build` | `build.rs` helper: compiles protos via `protoc` preserving extensions `50100..=50102` and runs static invariants (§8.1) | ✅ *(optional swap to `prost-reflect`/`protox` awaits `crates.io`)* |
| `vexrs-outbox` | Opt-in transactional outbox, credential blocking, `OutboxWorker`, and signed `JobContext` (`HMAC-SHA256` + rotation + `RevocationChecker`) | ✅ |
| `vexrs-store` | `TenantScope`, `ScopedRecord<T>`, `InMemoryScopedTable`, `PostgresRls` helpers (`SET LOCAL` + DDL), and `InMemoryRlsAdapter` (zero ORM) | 🚧 *(concrete SQL/`sqlx` driver + real Postgres pending)* |
| `@vexrs/client` | gRPC-Web transport, `contextInterceptor` (`x-vexrs-version`, refresh), `errorInterceptor`, `retryInterceptor`, `idempotencyInterceptor`, `redactingLogger`, `common.ts` | ✅ |
| `@vexrs/react` | `VexrsProvider`, `useQuery` with mandatory input, `useMutation` | ✅ *(smoke test in real Vite app awaits `buf`)* |
| `vexrs` (CLI) | `check` (`--report`, `--format`, `--strict-package`), `report`, `explain`, `doctor`, `new app|service`, `gen --descriptor-only` | 🚧 *(full TS `gen` via `buf` awaits `buf` in `PATH`)* |
| `proto/vexrs/*.proto` | `policy.proto`, `common.proto` | ✅ *(global extension registration pending for v1.0, ADR-009)* |

---

## 5. Request lifecycle

Example: a JWT-authenticated user calls `NotesService/DeleteNote`.

| # | Stage | What happens | Failure → |
| --- | --- | --- | --- |
| 1 | **Client** | `useMutation` fires; interceptor attaches `Authorization` and `x-vexrs-context` | — |
| 2 | **CORS / gRPC-Web** | Adapts browser protocol | `403` / CORS error |
| 3 | **Metrics** | Starts per-method count and latency tracking | — |
| 4 | **Authentication** | Selects strategy by present header and validates credential | `Unauthenticated` |
| 5 | **Context** | Resolves `<org>/<tenant>`, confirms the principal belongs to it, loads role | `PermissionDenied` |
| 6 | **Policy** | Consults table: does method exist? Credential allowed? Sufficient role? Compatible scope? | `PermissionDenied` |
| 7 | **Rate limit** | Applies declared limit (by IP, actor, or tenant) | `ResourceExhausted` |
| 8 | **Idempotency** | If `idempotency-key` is present, returns cached result or marks "in progress" | cached response |
| 9 | **Handler** | Extracts scope/actor from `AuthorizedState`; validates input; calls domain | domain error |
| 10 | **Domain** | Transaction: mutates data + records outbox event | domain error |
| 11 | **Error?** | Enum with `#[code(...)]` → `Status`; internal detail is logged and **stripped** from response | clean `Status` |
| 12 | **Client** | Receives generated types; error interceptor handles `Unauthenticated` | — |

---

## 6. Contract and policy (`.proto`)

### 6.1 Why in `.proto`

Policy in a separate file tends to drift from the contract. Right next to the method, it is reviewed together, and a single generator produces both the Rust table **and** the TypeScript types. The alternative (a TOML file) is recorded as ADR-001 ([§18](#18-architectural-decisions-adrs)).

### 6.2 Option definitions ✅

```protobuf
// proto/vexrs/policy.proto
syntax = "proto3";
package vexrs.policy.v1;

import "google/protobuf/descriptor.proto";

extend google.protobuf.ServiceOptions { ServicePolicy service = 50100; }
extend google.protobuf.MethodOptions  { MethodPolicy  method  = 50101; }
extend google.protobuf.FieldOptions   { FieldPolicy   field   = 50102; }

enum Surface { SURFACE_UNSPECIFIED = 0; API = 1; PORTAL = 2; ADMIN = 3; INTERNAL = 4; }
enum Auth    { AUTH_UNSPECIFIED = 0; REQUIRED = 1; ANONYMOUS = 2; }
enum Scope   { SCOPE_UNSPECIFIED = 0; TENANT = 1; ORGANIZATION = 2; USER = 3; RESOURCE = 4; NONE = 5; }
enum Role    { ROLE_UNSPECIFIED = 0; MEMBER = 1; ADMIN_ROLE = 2; PLATFORM_ADMIN = 3; }
enum ApiKeyAccess { API_KEY_UNSPECIFIED = 0; ALLOWED = 1; DENIED = 2; }
enum RateKey { RATE_KEY_UNSPECIFIED = 0; BY_IP = 1; BY_ACTOR = 2; BY_TENANT = 3; }

message RateLimit { uint32 requests = 1; uint32 per_seconds = 2; RateKey key = 3; }

message ServicePolicy {
  Surface surface = 1;
  Scope   default_scope = 2;     // inherited by methods that omit `scope` (§6.2.1)
}

message MethodPolicy {
  Auth          auth = 1;
  Scope         scope = 2;
  Role          min_role = 3;
  ApiKeyAccess  api_key = 4;
  bool          idempotent = 5;
  RateLimit     rate = 6;
  bool          read_only = 7;   // metadata: method does not mutate state (used by client retry/cache). Does NOT waive min_role
}

// Marks a request field as "operation target" (rather than caller identity). See §6.4.
message FieldPolicy {
  bool   target = 1;
  string reason = 2;             // required when target = true
}
```

**Golden rule:** every enum has `*_UNSPECIFIED = 0`, and `UNSPECIFIED` **is a boot error**. Because Protobuf's default value is zero, "forgot to fill in" never turns into permission.

> 🚧 **Extension number (ADR-009).** Numbers `50000`–`99999` are reserved for internal use within an organization (`50100..=50102` in `policy.proto`). To publish Vexrs at v1.0 so other projects can combine it with other extensions without collision, registration in the global Protobuf extension registry remains pending for release.

### 6.2.1 Policy resolution rules

1. **Scope inheritance.** A method's `scope` overrides the service's `default_scope`. If both are `UNSPECIFIED`, that violates I2.
2. **`min_role` on every authenticated method.** Every method with `auth: REQUIRED` declares `min_role`, including read-only ones. `read_only` is only client metadata (retry, cache) and **does not waive** the role. Reason: omitting it cannot mean "any principal in the scope".
3. **Explicit `api_key`.** Omitting the field is a boot error (I2). Only `ALLOWED` permits API keys; `DENIED` must be written explicitly.
4. **Roles.** The order is `MEMBER < ADMIN_ROLE` (organization roles). `PLATFORM_ADMIN` belongs only to the `ADMIN` surface: every `ADMIN` method requires `PLATFORM_ADMIN`, and no other method may use it (I11). Who holds that role is decided by `ContextResolver`, and it does **not** grant automatic access to organization scopes.
5. **API key role** comes from `ApiKeyVerifier`; if omitted, it defaults to `MEMBER` (ADR-018, implemented in `ApiKeyAuthenticator`).

### 6.3 Usage example

```protobuf
syntax = "proto3";
package app.api.notes.v1;

import "vexrs/policy.proto";

service NotesService {
  option (vexrs.policy.v1.service) = { surface: API default_scope: TENANT };

  rpc ListNotes(ListNotesRequest) returns (ListNotesResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: MEMBER  api_key: ALLOWED  read_only: true
    };
  }

  rpc CreateNote(CreateNoteRequest) returns (CreateNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: MEMBER  api_key: ALLOWED  idempotent: true
    };
  }

  rpc DeleteNote(DeleteNoteRequest) returns (DeleteNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED  min_role: ADMIN_ROLE  api_key: DENIED
    };
  }
}

message CreateNoteRequest { NoteInput data = 1; }   // no tenant_id, no user_id
```

### 6.4 Contract rules

- Request messages **must not** contain scope or actor fields used for authorization. Invariant I7 forbids a configurable list of **names** (default: `tenant_id`, `organization_id`, `org_id`, `user_id`, `actor_id`). Checked at boot (§8).
- **Operations on another user or tenant** (e.g. an admin suspending a member) are legitimate and have two paths, both visible in the `.proto` diff:
  1. use a different name describing the field's role (`target_user_id`); or
  2. keep the name and mark the field as a target, with a mandatory justification:

```protobuf
message ListMembersRequest {
  string user_id = 1 [(vexrs.policy.v1.field) = {
    target: true
    reason: "admin filter by member"
  }];
}
```

Marking rules (I12): `reason` must not be empty; `user_id` as target requires `min_role` ≥ `ADMIN_ROLE`; `tenant_id`/`organization_id` as target only on the `ADMIN` surface. The framework **never** uses a `target` field as scope or actor. All exceptions appear in `vexrs check --report` for review (ADR-015).

- Existing fields do not change number or type. Use `buf breaking` in CI.
- Every service is versioned in the package (`...v1`).
- Monetary and decimal values use `vexrs.common.v1.Decimal` (string), never `double`.

---

## 7. Rust server

### 7.1 Startup ✅

```rust
use vexrs_server::Vexrs;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let store = Store::connect(&config.database_url).await?;

    let server = Vexrs::builder()
        .config(config.vexrs)
        .descriptor_bytes(app_proto::DESCRIPTOR_BYTES)   // raw bytes from vexrs-build preserve options (§8)
        .authenticator(JwtBearer::new(config.jwt_secret))
        .authenticator(ApiKeyAuthenticator::new(ApiKeyVerifierImpl::new(store.clone())))
        .context_resolver(MyContextResolver::new(store.clone()))
        .service(notes::service(store.clone()))
        .service(users::service(store.clone()))
        .build()?;                         // fails here if the policy is incomplete

    server.serve("0.0.0.0:8080".parse()?).await
}
```

### 7.2 Extensible authentication ✅

The framework defines the extension points; the app provides concrete verification (database, secret, etc.).

```rust
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Returns true if this authenticator recognizes the credential present in headers.
    fn matches(&self, headers: &HeaderMap) -> bool;
    async fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, AuthError>;
}

#[async_trait]
pub trait ContextResolver: Send + Sync {
    /// Given the principal and requested context, returns the authorized state
    /// or denies. This is where "does this user belong to this organization?" lives.
    async fn resolve(&self, principal: &Principal, ctx: RequestedContext<'_>)
        -> Result<AuthorizedState, AuthError>;
}
```

Built-in, implemented authenticators: `JwtBearer`, `ApiKeyAuthenticator` (via `ApiKeyVerifier`), `ScopedTokenAuthenticator` (portal token). Selection is based on the **present header**. By default, **more than one credential on the same request is rejected** with `Unauthenticated` (`CredentialMode::Strict`); the optional `CredentialMode::FirstWins` mode applies the order from §11.2 (ADR-006).

**Role cache.** `ContextResolver` may cache role and membership behind `RoleCache`: default TTL of **60 s** (configurable; `0` disables) and `invalidate_user(user)` / `invalidate_org(org)` for immediate revocation. Without explicit invalidation, the maximum revocation delay is the TTL, and this must be documented in the operations manual. Covered by the mandatory tests in §13.3 (ADR-017).

### 7.3 What the handler sees: `RequestExt` ✅

In `vexrs-server`, `RequestExt` exposes the authorized state attached by the gate to `tonic::Request`:

```rust
pub trait RequestExt {
    fn authorized_state(&self) -> Result<&AuthorizedState, Status>;
    fn actor(&self)            -> Result<Actor, Status>;
    fn actor_user(&self)       -> Result<UserId, Status>;
    fn tenant(&self)           -> Result<TenantId, Status>;
    fn tenant_scope(&self)     -> Result<TenantScope, Status>;
    fn organization(&self)     -> Result<OrganizationId, Status>;
    fn role(&self)             -> Result<Role, Status>;
    fn resource(&self)         -> Result<&str, Status>;
    fn require_role(&self, min: Role) -> Result<(), Status>;   // fine-grained refinements
}
```

If a method was declared with `TENANT` scope and the handler calls `organization()` when it cannot be derived, the framework returns a clear error (and the sweep test catches it).

### 7.4 Thin handler ✅

```rust
async fn create_note(
    &self,
    request: Request<CreateNoteRequest>,
) -> Result<Response<CreateNoteResponse>, Status> {
    let tenant = request.tenant()?;
    let actor  = request.actor()?;

    let input = request.into_inner().data
        .ok_or(NoteError::MissingArgument("data".into()))?;

    let note = self.domain
        .create_note(tenant, actor, NoteNew::try_from(input)?)
        .await
        .map_err(NoteError::from)?;

    Ok(Response::new(CreateNoteResponse { note: Some(note.into()) }))
}
```

### 7.5 Errors ✅

```rust
#[derive(Debug, thiserror::Error, VexrsError)]
pub enum NoteError {
    #[error("missing argument: {0}")]            // LOG detail: never sent to client
    #[code(InvalidArgument)]
    #[public("missing required argument")]        // only message sent to client
    MissingArgument(String),

    #[error("note {0} not found for tenant {1}")]
    #[code(NotFound)]
    #[public("note not found")]
    NotFound(NoteId, TenantId),

    #[error("storage error")]
    #[code(Internal)]                             // Internal: fixed generic public message
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
    // Variant without #[code(...)] or without #[public(...)] (except Internal) = compile error.
}
```

Behavior:

- `From<NoteError> for tonic::Status` is generated.
- `#[error(...)]` (thiserror) is the **log** message. It **never** goes to the client.
- `#[public("...")]` is the **only** message sent to the client. It accepts only a static literal (no interpolation in v0.x) and is mandatory on every variant except `Internal`, which always uses a fixed generic message. Omitting it is a compile error, on the same principle as `#[code]` (ADR-016).
- The source error (`#[source]`), file, and line travel in internal binary metadata to `StripSourceDetailsLayer`, which **logs and removes** that metadata before responding. Covered by dedicated tests (including `compile_fail` doctests for missing `#[code]`/`#[public]`).

### 7.6 Typed IDs ✅

```rust
vexrs_core::typed_id!(TenantId, OrganizationId, UserId, NoteId);

let id = NoteId::from_proto(&req.note_id)?;   // validates format
```

Rule: raw `String`/`Uuid` values do not cross layer boundaries.

### 7.7 Idempotency ✅

- `idempotency-key` header, 8 to 64 characters.
- Cache key: `(method, idempotency-key, actor, scope)`, where `scope` is the resolved scope identifier (tenant, organization, or user). One actor never sees another's response, and the same actor operating in different tenants with the same key does **not** share a cache entry.
- Trait-based storage (`IdempotencyStore`); default in-memory implementation with TTL included (`InMemoryIdempotencyStore`); Redis remains a future optional backend 🧭 (ADR-007).
- Replayed responses include the `x-vexrs-idempotent-replay: true` header.
- An **in-flight** duplicate call is rejected with `Aborted` and header `retry-after: 1` (ADR-004).

### 7.8 Rate limit ✅

Declared in policy (`rate`). Keys: IP, actor, or tenant. Mandatory for `ANONYMOUS` methods. Response: `ResourceExhausted`, with `retry-after` in metadata. Implemented in memory (`RateLimiter`); a distributed/Redis backend remains future and optional 🧭 (ADR-007).

### 7.9 Observability ✅

- Per-method and per-code metrics (`VexrsTelemetryLayer`: latency, counts, errors).
- OpenTelemetry-compatible tracing.
- Health check (`grpc.health.v1`) ignored by metrics/tracing filters.
- Secret redaction in server logs (`SecretString` type).

### 7.10 External side effects: outbox ✅

Optional `vexrs-outbox` crate: the data change and the event to be dispatched (webhook, email, integration) are recorded in the same operation (`OutboxStore` / `InMemoryOutboxStore::commit_with`); `OutboxWorker` dispatches later with explicit credential blocking (`ensure_no_credentials`). Prevents the "wrote to database but notification failed" state. Concrete SQL adapters arrive alongside external persistence 🚧.

### 7.11 Persistence isolation 🚧

The gate delivers the right scope; ensuring **the database query uses it** relies on domain convention and now also has opt-in support in `vexrs-store`:

1. **Scope as a type (`TenantScope`).** Defined in `vexrs-core` (private fields; constructible only from `AuthorizedState`, also enforced by a `compile_fail` doctest), returned by `RequestExt::tenant_scope()` and `VerifiedJob::tenant_scope()`. Domain and repository methods can require this type instead of a raw `TenantId`: forgetting the scope becomes a **compile error in app code**. It does not prove the SQL filters by tenant, only that the scope was passed through.
2. **Database-level defense (Postgres RLS).** `vexrs-store` provides `PostgresRls` (generating `SET LOCAL app.tenant_id = ...` statements and RLS DDL helpers) and `InMemoryRlsAdapter` as a reference, along with `ScopedRecord<T>` and `InMemoryScopedTable`. Wiring a concrete SQL driver (`sqlx` + real Postgres container) remains pending 🚧.

Both live in a separate, opt-in crate (`vexrs-store`), so the framework imposes no database (§1.3). The isolation test (§13.2) remains mandatory with or without them (ADR-020).

**Crate scope.** `vexrs-store` is **not** a query builder or an ORM (§1.3). It provides: (a) use of the `TenantScope` type; (b) write *helpers* that **assign the tenant from the scope** (the client never passes tenant on insert) and require scope on update and delete; (c) binding the transaction to the scope; (d) per-database session adapters, starting with Postgres/RLS. An API like `ctx.database().invoices().find(id)` would require modeling each app's domain and is out of scope.

### 7.12 Security decision events ✅

The gate emits **one structured event per decision**, keeping four outputs separate (`SecurityEventSink` + `SamplingSecurityEventSink` implemented in `vexrs-server`):

| Output | Destination | Contents |
| --- | --- | --- |
| Public message | Client | gRPC code and `#[public]` or generic text (§7.5). **Never** the internal reason |
| Internal reason | Decision event | Stable `reason_code` |
| Audit event | `SecurityEventSink` | Who, what, decision, reason, applied policy |
| Tracing | OpenTelemetry | Attributes and events on the request span |

Illustrative schema:

```json
{
  "event": "authorization.decision",
  "decision": "deny",
  "reason_code": "INSUFFICIENT_ROLE",
  "layer": "policy",
  "method": "app.api.notes.v1.NotesService/DeleteNote",
  "surface": "API",
  "scope": "TENANT",
  "required_role": "ADMIN_ROLE",
  "actor_kind": "User",
  "actor_id": "usr_01…",
  "tenant_id": "ten_01…",
  "trace_id": "…"
}
```

Initial `reason_code` values: `UNAUTHENTICATED`, `CREDENTIAL_CONFLICT`, `NOT_A_MEMBER`, `INSUFFICIENT_ROLE`, `API_KEY_DENIED`, `SURFACE_MISMATCH`, `RATE_LIMITED`, `IDEMPOTENCY_CONFLICT`, and `POLICY_MISSING` (defensive: should not happen at runtime since I1 blocks it earlier).

Rules:

- Events **never** contain tokens, keys, passwords, or request bodies. A test sweeps emitted events to guarantee this.
- The actor is identified by opaque ID, not by email or personal data.
- Distinguishing "not a member" from "non-existent resource" is sensitive information: `reason_code` exists only in the internal event, and the client receives the same status in both cases (§11.3).
- `deny` events are always emitted (with sampling of identical repeats so logs are not flooded under attack). `allow` events are off by default or sampled due to volume.
- `SecurityEventSink` is a trait: the default is structured logging and OpenTelemetry; the app can plug in its own audit trail (ADR-022).

The same decision engine produces both these events and the `vexrs explain` diagnostics (§14.2), so the two never diverge.

### 7.13 Security context propagation to jobs 🚧 (experimental)

> **Notice (H1.0):** implemented, **experimental** (custom cryptography in `crates/vexrs-outbox/src/job.rs`; do not use in production until H1.2/H1.3 in [`docs/HARDENING.md`](HARDENING.md) are completed).

A job (worker, queue, outbox dispatch §7.10) runs outside the request. In `vexrs-outbox`, propagated context follows the rules decided in ADR-024:

1. **Do not copy credentials.** Session tokens and API keys never go into queues or the outbox (`ensure_no_credentials` rejects sensitive metadata).
2. **What travels is a `JobContext`:** scope (`tenant`/`organization`), `on_behalf_of` (original actor, for auditing), `correlation_id` (links to trace and §7.12 events), `purpose` (the operation the job is allowed to run), `issued_at`, and `expires_at`.
3. **Worker identity ≠ user identity.** The worker acts as `Actor::Service`, *on behalf of* whoever initiated it. The original actor is an audit record, not a credential.
4. **Integrity and signature.** Every `JobContext` is signed in pure Rust via `HMAC-SHA256` with a rotatable `key_id` (`JobKeyRing`) and verified before use.
5. **Least privilege, TTL, revocation, and delegation.** Default TTL `DEFAULT_JOB_TTL` of **15 minutes**; `verify()` checks a `RevocationChecker` before accepting the job; chained delegation (a job spawning another job) is **denied by default**, requiring explicit authorization (`allow_delegation`).
6. **Only `JobContext::verify()` produces `VerifiedJob`, whose `tenant_scope()` method yields `TenantScope`** (§7.11) inside the worker. Without valid verification, the job obtains no scope and cannot execute.

---

## 8. Boot verification

`Vexrs::builder()...build()` runs the invariants below and returns **all** violations at once (does not stop on the first). ✅

| # | Invariant | How it is verified |
| --- | --- | --- |
| I1 | Every registered method has `MethodPolicy` | Compares router × descriptor set |
| I2 | No policy enum field is `UNSPECIFIED` | Reads options |
| I3 | Every service declares `surface` | Reads options |
| I4 | Service package is compatible with surface (if naming check is enabled) | Configurable prefix |
| I5 | `ANONYMOUS` method declares `rate` | Policy |
| I6 | `ANONYMOUS` method has `scope: NONE` | Policy |
| I7 | No request message of an authenticated method has a field on the forbidden name list (§6.4), unless marked `target` | Message descriptors |
| I8 | Every method with `auth: REQUIRED` declares `min_role` (including reads) | Policy |
| I9 | `api_key: ALLOWED` only on methods with `TENANT` scope | Policy (API keys are tenant-scoped) |
| I10 | An `Authenticator` exists for every credential the policy allows | Builder |
| I11 | `PLATFORM_ADMIN` appears only on `ADMIN` surface methods, and every `ADMIN` method requires it | Policy |
| I12 | Every `target` field has a non-empty `reason` and obeys §6.4 rules | Message descriptors + policy |

**Expected output on failure:**

```
vexrs: 3 policy violations, server refuses to start.

  [I1] app.api.notes.v1.NotesService/ArchiveNote
       registered method missing `option (vexrs.policy.v1.method)`
  [I7] app.api.notes.v1.CreateNoteRequest.tenant_id
       scope field not allowed in authenticated request
  [I8] app.api.notes.v1.NotesService/RestoreNote
       authenticated method missing `min_role`

Fix the .proto files and run `vexrs check`.
```

### 8.1 When each invariant runs ✅

Nearly all invariants depend only on descriptors, which already exist at build time. This allows catching them **before** boot, during compilation or in CI:

| Invariant | Build (`build.rs` / `vexrs check`) | Boot (server `build()`) |
| --- | --- | --- |
| I1 method without policy | ✅ every method in descriptor | ✅ registered services × descriptor |
| I2, I3, I4, I5, I6 | ✅ | repeated (defense in depth) |
| I7, I12 (scope and `target` fields) | ✅ | repeated |
| I8, I9, I11 (roles and API key) | ✅ | repeated |
| I10 authenticator exists | no (depends on configuration) | ✅ |

Thus, `vexrs_build::check()` in `build.rs` makes the project **fail to compile** when `.proto` has an incomplete policy, and boot `build()` remains as a second barrier (and the only one for configuration-dependent checks). The repetition is deliberate: `.proto` may reach the server via a path that bypassed `build.rs` (ADR-019).

What **neither** stage verifies: whether the handler uses the scope properly, or whether the requested data slice belongs to that scope. That is runtime and testing (§12.3).

> ✅ **Prototype validated in implementation (`ADR-011`).** Reading custom options at build time and boot time has been implemented and tested end-to-end.

> ⚠️ **Confirmed and mitigated pitfall: custom options are lost when passing through `prost_types`.** A `FileDescriptorSet` decoded and re-encoded via `prost_types` drops unknown extension fields, silently losing policy options. In `vexrs-build` and `vexrs-policy`, the current implementation uses **`protoc` preserving raw bytes (`DESCRIPTOR_BYTES`)** and direct decoding of wire bytes via `prost::encoding` (keeping `prost-reflect` + `protox` as a future optional alternative once `crates.io` access is available). Consequences already applied in Vexrs:
>
> 1. The builder receives the **raw bytes** of the `FileDescriptorSet` via `.descriptor_bytes(...)`, never a re-encoded `prost_types::FileDescriptorSet`.
> 2. If no policy options are found at all, boot fails with an explicit error instead of masking the loss behind a generic I1.
> 3. `vexrs-build` has a regression test reproducing the `prost_types` loss and validating the full build cycle.

> ✅ **How I1 identifies registered methods in tonic.** Each `.service(...)` call on `Vexrs::builder()` captures `tonic::server::NamedService::NAME`, and the builder matches registered services against the services and methods in the descriptor, covering the entire tree served by the process.

---

## 9. TypeScript and React client

### 9.1 Transport and interceptors ✅

```ts
import {
  createVexrsTransport,
  contextInterceptor,
  errorInterceptor,
  redactingLogger,
} from '@vexrs/client'

export const transport = createVexrsTransport({
  baseUrl: import.meta.env.VITE_API_URL,
  interceptors: [
    contextInterceptor({
      getToken:   () => session.token(),                           // Bearer
      getContext: () => ({ org: current.org(), tenant: current.tenant() }),
    }),
    errorInterceptor({
      onUnauthenticated: () => session.logout(),
      onError: (e) => toast.error(e.userMessage),
    }),
    redactingLogger({ fields: ['password', 'apiKey', 'clientSecret', 'accessToken'] }),
  ],
})
```

Important decision: context comes from an **injected function** (`getContext`), not from a router. The framework knows nothing about `react-router`, `next/router`, or any other router. `contextInterceptor` also supports `getApiKey`, `getPortalToken`, `refreshToken` (ADR-010), and attaches `x-vexrs-version: 1` (ADR-005).

### 9.2 Provided interceptors ✅

| Interceptor | Function |
| --- | --- |
| `contextInterceptor` | Attaches credential (`getToken` / `getApiKey` / `getPortalToken`), `x-vexrs-context`, `x-vexrs-version`, and `refreshToken` flow |
| `errorInterceptor` | Maps `ConnectError` to typed error; handles `Unauthenticated` via callback, guarded against repeated redirects |
| `redactingLogger` | Development logger with **masking** of sensitive fields (skipped in production) |
| `idempotencyInterceptor` | Generates `idempotency-key` for methods marked `idempotent` and reuses it on retries |
| `retryInterceptor` | Retries with backoff, **only** for idempotent or read-only methods |

### 9.3 React hooks ✅

```tsx
import { VexrsProvider, useQuery, useMutation } from '@vexrs/react'
import { listNotes, createNote } from './gen/notes_pb'

function Notes() {
  // Input is REQUIRED when the request has fields (type error if omitted)
  const { data, isLoading } = useQuery(listNotes, { pageSize: 20 })

  const create = useMutation(createNote)   // automatic idempotency-key
  return (
    <button onClick={() => create.mutate({ data: { title: 'Hello' } })}>
      New note
    </button>
  )
}
```

`@vexrs/react` is a thin layer over `@connectrpc/connect-query` and TanStack Query, with two extra guarantees: mandatory input when fields exist, and integration with the interceptors above.

### 9.4 Client errors

```ts
import { isVexrsError, Code } from '@vexrs/client'

try {
  await client.deleteNote({ noteId })
} catch (e) {
  if (isVexrsError(e, Code.PermissionDenied)) { /* ... */ }
}
```

User-facing messages go through i18n in the app. The framework exposes a stable `code`; server text is for diagnostics, not final UI display.

### 9.5 Policy on the client 🚧

Because policy lives in `.proto`, the interceptors (`idempotencyInterceptor`, `retryInterceptor`) and method metadata in `@vexrs/client` already act on the `idempotent` and `readOnly` flags (covered by Vitest tests). Automated batch extraction of that metadata from `protobuf-es`-generated code in a real web app still depends on running `buf generate` in the environment (externally blocked by the absence of `buf` in `PATH`).

> **Rule:** the client is **never** access control. Hiding a button improves UX; the gate is what protects.

---

## 10. Rust ↔ TypeScript interoperability

The "bridge" between the two languages is the **contract**, not a shared runtime library.

### 10.1 Generation pipeline 🚧

The Rust side (`build.rs` via `vexrs-build`, `vexrs check`, and `vexrs gen --descriptor-only`) already works offline with `protoc`. The full TypeScript pipeline using `buf generate` (`buf.yaml` + `buf.gen.yaml` already configured at root) awaits only the `buf` binary installed in `PATH`.

```
        app/proto/**/*.proto  +  vexrs/policy.proto
                     │
                     ▼
                 buf generate
          ┌──────────┴───────────┐
          ▼                      ▼
  Rust (prost + tonic)     TypeScript (protobuf-es + connect-query)
  + FILE_DESCRIPTOR_SET    + descriptors with policy options
```

Reference `buf.gen.yaml`:

```yaml
version: v2
plugins:
  - remote: buf.build/bufbuild/es
    out: web/src/gen
    opt: [target=ts, import_extension=none]
  - remote: buf.build/connectrpc/query-es
    out: web/src/gen
    opt: [target=ts, import_extension=none]
# Rust: generated via build.rs with vexrs-build (tonic-build/prost-build).
# For Vexrs boot, keep raw descriptor bytes (DESCRIPTOR_BYTES)
# or a prost-reflect DescriptorPool: prost_types drops options (see §8).
```

### 10.2 Type mapping

| Concept | Protobuf | Rust | TypeScript |
| --- | --- | --- | --- |
| Typed ID | `string` | `NoteId` (newtype) | `string` (optional branded type 🧭) |
| Decimal / money | `vexrs.common.v1.Decimal { string value }` | `rust_decimal::Decimal` | `string` (+ conversion to `decimal.js` in app) |
| Calendar date | `vexrs.common.v1.Date { year, month, day }` | `chrono::NaiveDate` | `{year, month, day}` object |
| Timestamp | `google.protobuf.Timestamp` | `chrono::DateTime<Utc>` | `Date` |
| Pagination | `vexrs.common.v1.Pagination` | dedicated struct | typed object |
| Enum | `enum` | Rust `enum` | generated TS `enum` |
| `int64` | `int64` | `i64` | `bigint` |

**Watch out for `int64` in TypeScript:** `protobuf-es` uses `bigint`. JSON serialization and arithmetic require care; document this in the app.

### 10.3 Cross-language errors

| Rust | Wire | TypeScript |
| --- | --- | --- |
| `#[code(NotFound)]` | `Status` with gRPC code | `ConnectError` with `code === Code.NotFound` |
| Internal detail | stripped before response | never arrives |
| Public message | `status.message` | `e.rawMessage` / `e.userMessage` |

### 10.4 Contract evolution

- `buf lint` and `buf breaking` mandatory in CI.
- A **policy** change on a method (e.g. `min_role` from `MEMBER` to `ADMIN_ROLE`) is a behavior change: it must appear in the `.proto` diff and be treated in code review as a security change.

### 10.5 Not just React

Any TypeScript environment consumes the same contract: Vite, Next.js, React Native, Node (scripts, tests, BFF). `@vexrs/client` does not depend on React; only `@vexrs/react` does.

### 10.6 Browser transport 🚧

Browsers do not speak raw gRPC. Combination adopted in v0.x and already implemented in code in `examples/notes/server` and `@vexrs/client`:

- **Server:** tonic with gRPC-Web layer (`tonic-web`), accepting HTTP/1.1 and covered by CORS tests in `examples/notes/server` ✅.
- **Client:** `@connectrpc/connect-web` with `createGrpcWebTransport` (not `createConnectTransport`), compatible with `connect-query` ✅.
- **Connect protocol (JSON/HTTP) on the Rust server:** out of scope for v0.x. Would require additional tonic support 🧭 (ADR-014).
- **CORS:** headers needed for gRPC-Web (such as `grpc-status`, `grpc-message`, `x-vexrs-version`, `x-vexrs-idempotent-replay`, `retry-after`) are covered in `vexrs-server` and the Rust example ✅.
- **External blocker:** the browser frontend in `examples/notes/web` and a **real browser call** to the Rust server await `buf generate` in the environment 🚧.

---

## 11. Wire protocol

This section is the **language-independent specification** — also consolidated in [docs/spec/wire-protocol.md](spec/wire-protocol.md). Any client or server complying with it is compatible with Vexrs. ✅

### 11.1 Headers

| Header | Direction | Description |
| --- | --- | --- |
| `Authorization: Bearer <jwt>` | req | User credential |
| `x-api-key: <key>` | req | API key (always tenant-scoped) |
| `x-vexrs-token: <token>` | req | Resource-scoped token (portal) |
| `x-vexrs-context: <org>/<tenant>` | req | Requested scope. Empty tenant = organization |
| `idempotency-key: <8..64 chars>` | req | Idempotency key |
| `x-vexrs-idempotent-replay: true` | resp | Response came from cache |
| `x-vexrs-version: <n>` | req/resp | Protocol version (`"1"` current, ADR-005): missing header is accepted as `"1"` for compatibility; mismatched version returns `FailedPrecondition`; server echoes version in response |
| `retry-after: <s>` | resp | On `ResourceExhausted` and in-flight duplicate (`Aborted`) |

### 11.2 Credential selection order

1. `x-api-key`
2. `x-vexrs-token`
3. `Authorization: Bearer`

**Normative rule:** if more than one credential is present, the request is rejected with `Unauthenticated` (`strict` mode, default). Servers may opt into `first_wins` mode, where the first in the list above wins. Vexrs clients always send **one** credential per request.

### 11.3 Failure mapping

| Condition | gRPC code | HTTP equivalent |
| --- | --- | --- |
| Missing / invalid credential | `Unauthenticated` | 401 |
| Valid credential, lacking permission (role, scope, surface) | `PermissionDenied` | 403 |
| Resource non-existent **or not visible to scope** | `NotFound` | 404 |
| Invalid input | `InvalidArgument` | 400 |
| State prevents operation | `FailedPrecondition` | 400/412 |
| Limit exceeded | `ResourceExhausted` | 429 |
| Internal failure | `Internal` | 500 (no detail) |

> Recommendation: when accessing a resource belonging to **another** tenant, respond with `NotFound`, not `PermissionDenied`, to avoid confirming the resource exists.

### 11.4 Surfaces

Each service declares its surface in policy. Optionally, the package name follows `<app>.<surface>.<feature>.v<N>` (e.g. `app.api.notes.v1`), and invariant I4 checks consistency.

---

## 12. Security model

### 12.1 Threats and mitigations

| Threat | Mitigation in Vexrs |
| --- | --- |
| Client forges `tenant_id` in body | I7: field forbidden in authenticated messages; handler reads only from `AuthorizedState` |
| Client forges `x-vexrs-context` for another tenant | Resolver validates principal membership; failure = `PermissionDenied` |
| New service forgotten without protection | I1/I2/I3: server refuses to start |
| API key accesses human-only service | `api_key` is a per-method *allowlist*: omitting the field is a boot error (I2), and only explicit `ALLOWED` grants access |
| Member performs admin action | `min_role` enforced at the gate (I8) |
| SQL/stack leak in error | Layer strips internal metadata; dedicated test |
| Replay duplicates side effect | Idempotency by (method, key, actor) |
| Brute force on anonymous method | I5: mandatory `rate` |
| Secrets in logs | `SecretString` on server; `redactingLogger` on client |
| Revoked role still active | `RoleCache` with 60 s default TTL and `invalidate_user`/`invalidate_org`; max delay without invalidation is TTL (§7.2) |
| Resource existence leaked across tenants | `NotFound` instead of `PermissionDenied` |
| Untraced abuse or access attempt | Decision event per denial, with internal `reason_code` (§7.12) |
| Async job loses context or inherits excess privilege | Minimal, expirable (15 min) `JobContext`, signed with HMAC-SHA256, `RevocationChecker`, and no copied credentials (§7.13) ✅ |

### 12.2 Out of scope (app responsibility)

- Issuing and rotating JWTs and API keys.
- Row-level authorization **within** a scope (e.g. "only the note owner can edit").
- Sanitization of user-generated content.
- Encryption of data at rest.
- Network protection (TLS, WAF).

### 12.3 Limits of guarantees

Vexrs reduces the likelihood of **omission** and **misuse**. It does not prove the application is secure. What each stage can guarantee, in the `delete_invoice(ctx, invoice_id)` example:

| Question | Who answers | When |
| --- | --- | --- |
| Did the operation declare a policy? | Descriptor check | Build |
| Is the policy valid (role, scope, API key)? | Invariants | Build and boot |
| Is the caller authenticated, in scope, and holding sufficient role? | Gate pipeline | Runtime |
| Does invoice `invoice_id` belong to the caller's organization? | Domain/database (scoped query) | **Runtime** |
| Does this stay true after code changes? | Isolation and unauthorized-access tests | CI |

The fourth row **cannot** be verified at compile time: the data lives in the database. The framework delivers the right scope and (optionally, §7.11) makes it hard to forget, but the final guarantee comes from a scoped query plus a negative test (another tenant trying to access must get `NotFound`).

Also outside the guarantees: anyone reaching the database or another process without going through the gate; app code that ignores `AuthorizedState` and reads identity elsewhere (I7 reduces, does not eliminate); and developers or AI agents who ignore conventions. That is why automated verification exists.

### 12.4 Anonymous methods

Allowed only when: `auth: ANONYMOUS`, `scope: NONE`, with `rate` declared and no parameters that alter authorization. **Anonymous methods carry no identity**: if the response depends on the user, use a separate authenticated method. "Optional authentication" is a security decision requiring its own ADR.

---

## 13. Testing

### 13.1 Policy sweep test ✅

Iterates over all registered methods and attempts to violate policy:

```rust
#[tokio::test]
async fn policy_sweep() {
    let app = vexrs_testing::TestApp::start(build_server).await;

    for m in app.methods() {
        let p = app.policy_of(&m);

        // 1. No credential
        if p.auth_required() {
            assert_eq!(app.call(&m).anonymous().await.code(), Code::Unauthenticated,
                       "{m} accepted unauthenticated call");
        }
        // 2. Insufficient role (only when a role below minimum exists)
        if let Some(lower) = p.min_role().and_then(|r| r.below()) {
            let r = app.call(&m).as_role(lower).await;
            assert_eq!(r.code(), Code::PermissionDenied, "{m} accepted lower role");
        }
        // 3. Authenticated, but OUTSIDE requested scope (covers lowest role, MEMBER)
        if p.scope().requires_membership() {
            let r = app.call(&m).as_outsider().await;
            assert_eq!(r.code(), Code::PermissionDenied, "{m} accepted out-of-scope principal");
        }
        // 4. API key where denied
        if p.api_key_denied() {
            assert_eq!(app.call(&m).with_api_key().await.code(), Code::PermissionDenied,
                       "{m} accepted API key");
        }
    }
}
```

`Role::below()` returns `None` for the lowest role (`MEMBER`); in that case item 3 protects the method. Whenever someone adds a service, this test covers it automatically.

### 13.2 Cross-tenant isolation ✅

*(In the current repository, the harness and example run isolation tests against in-memory stores `InMemoryScopedTable` / `InMemoryRlsAdapter`; running against a real Postgres container remains for the external stage 🚧.)*

```rust
app.assert_isolated(|t1, t2| async {
    let note = t1.client().create_note(...).await?;
    // Tenant 2 cannot see or modify tenant 1's note
    assert_eq!(t2.client().get_note(note.id).await.code(), Code::NotFound);
});
```

Uses offline in-memory reference stores (`vexrs-testing` / `examples/notes`); in production, requires an equivalent suite against the real database (Postgres container pending 🚧).

### 13.3 Other mandatory framework tests

- Internal detail **never** appears in responses (per method, via error fuzzing).
- Idempotency: replay returns the same response; different actors do not share cache, and the same actor in different tenants with the same key does not either.
- Context: user outside the organization is denied.
- Revoked role: after `invalidate_user`, denial is immediate; without invalidation, within at most the `RoleCache` TTL.
- Multiple credentials: request with two credentials is rejected in `strict` mode.
- Rate limit: excess traffic receives `ResourceExhausted`.

### 13.4 Client tests

- Context interceptor attaches the right headers per surface.
- `useQuery` fails to compile without input when the request has fields (type test).
- `redactingLogger` masks all configured fields.
- `errorInterceptor` does not trigger repeated logouts.

### 13.5 Test harness API ✅

`vexrs-testing` runs **real requests through the full pipeline** (not mocks), with ready-made identities and test data. The API below is illustrative:

```rust
#[tokio::test]
async fn tenant_isolation() {
    let app = TestApp::start(build_server).await;

    let acme   = app.tenant("acme").await;        // test organization + tenant
    let globex = app.tenant("globex").await;
    let ana    = acme.user(Role::Member).await;
    let bruno  = globex.user(Role::Admin).await;

    let note = app.as_(&ana).client().create_note(input()).await?;

    // Other tenant: resource "does not exist" (§11.3)
    app.as_(&bruno).client().get_note(note.id).await.assert_code(Code::NotFound);
    // No credential
    app.anonymous().client().get_note(note.id).await.assert_code(Code::Unauthenticated);
    // API key from another tenant
    let key = globex.api_key().await;
    app.with_api_key(&key).client().get_note(note.id).await.assert_code(Code::NotFound);

    // Internal reason stays in event, not response (§7.12)
    app.security_events().assert_denied(Reason::NotAMember);
}
```

Capabilities:

| Capability | Detail |
| --- | --- |
| **Identities** | Users by role, API keys, portal tokens, service credentials |
| **Fixtures** | Organizations and tenants with isolated data, created and torn down per test |
| **Real pipeline** | Authentication, context, policy, rate limit, and idempotency executed for real |
| **Assertions** | `assert_code`, `assert_denied`, `assert_replayed` (idempotency), `assert_rate_limited` |
| **Security events** | Inspection of emitted events (§7.12), to test the **reason** for denial and ensure no secret leaks |

Consistency note: accessing a resource from **another** tenant returns `NotFound`, not `PermissionDenied` (§11.3). Harness assertions follow this rule.

### 13.6 Conformance suite ✅

Beyond unit and integration tests in each crate and `tests/security/security_suite.rs`, the project maintains **declarative scenarios** in `tests/conformance/` (`C-001` through `C-010`) executed automatically by the workspace Rust test suite. This provides a verifiable baseline for future implementations (§19).

```yaml
- id: C-001
  name: protected method without credential
  when: { credentials: [] }
  then: { code: Unauthenticated }
- id: C-004
  name: tenant does not see another tenant's record
  given: { tenant_resource: A }
  when:  { credentials: [tenant_B_user] }
  then:  { code: NotFound }
```

Initial scenarios:

1. Request without credential cannot access a protected operation.
2. Request body cannot alter caller identity.
3. Context (`x-vexrs-context`) for an organization the principal does not belong to is denied.
4. One tenant cannot access another's records.
5. API key cannot exceed what policy permits (`DENIED` method, different scope).
6. Role below `min_role` is denied.
7. Replay with the same `idempotency-key` does not execute twice.
8. Excess rate limit traffic receives `ResourceExhausted`.
9. Two credentials in the same request are rejected (`strict` mode).
10. `INTERNAL` service is not reachable from public surface without service credential.

---

## 14. CLI 🚧

| Command | Status | What it does |
| --- | --- | --- |
| `vexrs new app <name>` | ✅ | Creates Rust workspace + web app + base proto + `buf.gen.yaml` |
| `vexrs new service <name> --surface api` | ✅ | Generates `.proto` with policy **filled with TODOs that fail at boot**, Rust module, and TS hooks |
| `vexrs gen` | 🚧 | `vexrs gen --descriptor-only` compiles descriptor set via `protoc` offline ✅; full TS generation awaits `buf` in `PATH` |
| `vexrs check` | ✅ | Runs invariants I1–I12 **without starting the server** (includes `--demo`, `--demo-ok`, `--proto`, `--strict-package`) |
| `vexrs doctor` | ✅ | Checks versions of `protoc`, `buf`, Rust, Node, and environment tools |
| `vexrs check --report` / `vexrs report` | ✅ | Per-method policy matrix (`--format text|markdown|json`), warnings, and `target` exceptions (§14.2) |
| `vexrs explain <Service/Method>` | ✅ | Explains step by step what policy requires and simulates a decision offline (§14.2) |

`vexrs new service` does not generate a "permissive for convenience" policy. The generated `.proto` comes with `UNSPECIFIED` values on purpose: the developer has to decide.

### 14.1 Skills for AI agents ✅

Many developers use coding agents to write Vexrs services. The repository includes the official *skills* pack in `skills/` (`ADR-021`):

|  | Skill | Framework | Verifier |
| --- | --- | --- | --- |
| **Role** | Guides whoever writes code | Enforces rules at build, boot, and runtime | Confirms the rules hold |
| **Authority** | None: advisory only | Yes | Yes |
| **Can be ignored?** | Yes | No | No, if in CI |

**Design rule: the framework is the authority, and the skill is never the sole barrier.** An agent (or a human) may ignore the skill, and `vexrs check` and the sweep test still catch the mistake.

Set implemented in `skills/`, organized by **workflow** (not by principle), because that is how an agent is triggered:

| Skill | When to use | What it does (§3.1 pillar reinforced) |
| --- | --- | --- |
| `vexrs-add-service` | Create or modify a service | Declares `ServicePolicy`/`MethodPolicy` without `UNSPECIFIED`, thin handler with `RequestExt`, errors with `#[code]`/`#[public]`, scope passed to domain (default + construction) |
| `vexrs-security-review` | Review changes | Checks diff against `CONVENTIONS.md` (Appendix A): scope fields in body, missing `min_role`, `target` exceptions, error messages (construction + verification) |
| `vexrs-write-security-tests` | Cover a service | Generates negative tests: no credential, insufficient role, out of scope, cross-tenant isolation, forbidden API key (verification) |

**Single source of truth.** Skills do **not** duplicate rules: they point to `CONVENTIONS.md`, run `vexrs check` and `cargo test`, and treat the output of those commands as the final answer. Rules duplicated in a skill drift from the framework over time.

### 14.2 Policy reporting and explanation ✅

**`vexrs check --report`** ✅ uses the descriptor to build the **policy matrix** across all methods, in text, Markdown, or JSON (for CI and code review):

```
vexrs report: 80 methods · 78 valid · 2 errors · 3 warnings · 1 `target` exception

Method                               Auth      Role    Scope    API key  Rate     Idemp.
NotesService/CreateNote              REQUIRED  MEMBER  TENANT   ALLOWED  —        yes
NotesService/DeleteNote              REQUIRED  ADMIN   TENANT   DENIED   —        no
PublicService/GetStatus              ANONYMOUS —       NONE     —        60/60s   —

ERROR  NotesService/ArchiveNote      missing MethodPolicy (I1)
WARN   NotesService/ImportNotes      `api_key: ALLOWED` on mutation without `idempotent`
WARN   PublicService/GetStatus       high rate limit for anonymous method
```

Severities: **error** = violates an invariant (fails build and CI); **warning** = suspicious pattern, but valid (does not fail, surfaced for review). The report shows that **declarations** exist and are coherent. It does **not** prove behavior: that is the role of tests (§12.3, §13).

**`vexrs explain`** ✅ evaluates a simulated call against the policy table, without a server or database, and shows each step:

```
$ vexrs explain NotesService/DeleteNote --as MEMBER --scope TENANT

[PASS] Authentication            simulated Bearer credential
[PASS] Surface                   API
[PASS] Scope membership          simulated tenant
[FAIL] Minimum role              requires ADMIN_ROLE, simulated MEMBER
[SKIP] Resource authorization    domain responsibility (§12.3)

Decision: DENY  ·  reason_code: INSUFFICIENT_ROLE
```

The `SKIP` is intentional: it makes visible what the framework does **not** decide. Restrictions: `explain` runs only in the CLI and test harness (`app.explain(...)`), **never as a server endpoint**, because explaining rules to an external caller would leak policy (ADR-023). It uses the same decision engine as §7.12 events.

---

## 15. Getting started

> The Rust crates, TypeScript packages, and CLI subcommands below already exist and work offline (`cargo test --workspace --offline`, `pnpm -r test`). The complete flow with automatic TypeScript generation (full `vexrs gen`) and web frontend in the browser still depends on installing `buf` in `PATH` 🚧.

```bash
# 1. create the project
vexrs new app notes && cd notes

# 2. create a service
vexrs new service notes --surface api

# 3. fill in the policy in .proto (server won't start without it)
vexrs check          # lists what is missing

# 4. generate code (use `--descriptor-only` to run only `protoc` offline)
vexrs gen

# 5. implement the domain and thin handlers
# 6. run
cargo run -p server   # backend
pnpm --dir web dev    # frontend (after `buf generate`)
```

Expected outcome: a React app that lists and creates notes, with authentication, organization context, typed errors, and idempotency, and a green `vexrs check` in CI. In this repository, `examples/notes/server` already validates the server side with `vexrs-build`, `vexrs-store`, and `vexrs-outbox`; `examples/notes/web` and real browser testing await `buf` 🚧.

---

## 16. Repository structure

```
vexrs/
├─ CONVENTIONS.md              # normative rules (MUST / MUST NOT)
├─ CONTRIBUTING.md             # contribution policy (MIT OR Apache-2.0 + DCO 1.1)
├─ LICENSE-MIT / LICENSE-APACHE # ✅ official dual-license texts at root (ADR-008)
├─ docs/
│  ├─ adr/                     # architectural decisions (accepted + pending ADRs)
│  ├─ spec/wire-protocol.md    # §11 as canonical specification
│  └─ Whitepaper.md            # Portuguese edition of this document
├─ proto/vexrs/
│  ├─ policy.proto
│  └─ common.proto             # Decimal, Date, Pagination
├─ crates/
│  ├─ vexrs-core/              # ✅ domain types, TenantScope, SecretString, headers
│  ├─ vexrs-policy/            # ✅ policy, wire-bytes parser, I1–I12, report, explain
│  ├─ vexrs-errors/            # ✅ Code, gRPC/Status mapping, compile_fail doctests
│  ├─ vexrs-errors-derive/     # ✅ #[derive(VexrsError)] proc-macro
│  ├─ vexrs-build/             # ✅ build.rs helper with protoc and static checks
│  ├─ vexrs-server/            # ✅ Tower/Tonic gate, auth, policy, telemetry, events
│  ├─ vexrs-testing/           # ✅ TestApp, sweep, isolation, explain, events
│  ├─ vexrs-outbox/            # ✅ transactional outbox + signed JobContext (optional)
│  └─ vexrs-store/             # 🚧 TenantScope helpers and PostgresRls (SQL driver pending)
├─ packages/
│  ├─ client/                  # ✅ @vexrs/client
│  └─ react/                   # ✅ @vexrs/react
├─ cli/                        # 🚧 `vexrs` binary (offline ✅; TS `gen` awaits `buf`)
├─ skills/                     # ✅ official skills for AI agents (ADR-021)
├─ tests/
│  ├─ security/                # ✅ Rust tests of framework guarantees and error fuzzing
│  └─ conformance/             # ✅ declarative scenarios C-001..C-010 (§13.6)
└─ examples/
   └─ notes/                   # 🚧 `proto/` and `server/` ✅; `web/` + Postgres Docker pending
```

---

## 17. Roadmap

| Version | Status | Deliverable | Current state / done criteria |
| --- | --- | --- | --- |
| **v0.0** | ✅ | `CONVENTIONS.md`, initial ADRs decided | Documents reviewed and accepted in `docs/adr/` |
| **v0.1** | 🚧 | `vexrs-core`, `vexrs-errors`, basic `@vexrs/client` | Core and offline tests ✅; real browser call to example awaits `buf` (ADR-014) |
| **v0.2** | ✅ | **Policy + build and boot verification** (`vexrs-policy`, `vexrs-build`, `build()`), `vexrs check` | Project fails to compile and server refuses to start without policy; I1–I12 verified |
| **v0.3** | ✅ | `vexrs-testing` (identities, fixtures, assertions, sweep, isolation), decision events (§7.12), idempotency, rate limit, conformance C-001..C-010 | Sweep and conformance green; tests inspect denial `reason_code` |
| **v0.4** | ✅ | `@vexrs/react`, `retryInterceptor`, policy metadata in TS | Hooks with mandatory input and interceptors tested offline in Vitest / `tsc` |
| **v0.5** | 🚧 | CLI (`new`, `gen`, `doctor`, `check --report`) | `check`, `report`, `doctor`, `new`, and `gen --descriptor-only` ✅; TS `gen` awaits `buf` |
| **v0.6** | ✅ | `vexrs-outbox` (optional) | `OutboxStore`, credential blocking, and `OutboxWorker` tested in memory and in `examples/notes/server` |
| **v0.7** | 🚧 | Agent skills (§14.1), `vexrs explain` (§14.2), and `vexrs-store` with opt-in `TenantScope`/RLS (§7.11) | Skills, `explain`, and `vexrs-store` API ✅; real `sqlx`/Postgres driver pending |
| **v0.8** | ✅ | Security context propagation for jobs (§7.13), on top of outbox | `JobContext` with 15 min TTL, HMAC-SHA256 + `key_id`, `RevocationChecker`, and delegation denied by default |
| **v1.0** | 🚧 | Stable API (`publish = true`), Protobuf extension registration, optional Postgres/Redis drivers, and browser+Docker example | `MIT OR Apache-2.0` (`LICENSE-MIT`/`LICENSE-APACHE` at root) + `CONTRIBUTING.md` (DCO) ready; publishing and registration await release |
| **later** | 🧭 | Pluggable OPA/Cedar decision engine (ADR-012) and clients/sidecar for other languages (§19) | Out of current scope until v1.0 stabilizes |

**Note on `crates.io`:** eventually replacing `protoc` + `prost::encoding` / doctests with `prost-reflect`, `protox`, and `trybuild` remains an optional improvement once registry access is available.

---

## 18. Architectural decisions (ADRs)

| ADR | Question | Options | Status / Current decision |
| --- | --- | --- | --- |
| 001 | Where does policy live? | Options in `.proto` · TOML file | ✅ **Accepted:** options in `.proto` |
| 002 | How does Rust read policy? | `prost-reflect` at boot · raw bytes · `build.rs` codegen | ✅ **Accepted:** read at boot from preserved descriptor (current cut uses raw bytes + `prost::encoding`; see ADR-011) |
| 003 | Scope for non-multi-tenant apps | Optional tenant · configurable scopes | ✅ **Accepted:** `TENANT` optional; `USER`/`ORGANIZATION`/`RESOURCE`/`NONE` supported in `AuthorizedState` and `RequestExt` |
| 004 | In-flight duplicate call | `Aborted` · wait · reprocess | ✅ **Accepted:** returns `Aborted` with `retry-after: 1` |
| 005 | Protocol versioning | Version header · proto package only | ✅ **Accepted:** `x-vexrs-version: 1` header (missing treated as `"1"`, incompatible -> `FailedPrecondition`) |
| 006 | Multiple credentials on same call | First wins · error | ✅ **Accepted:** default = error (`CredentialMode::Strict`); `FirstWins` optional |
| 007 | Idempotency/rate-limit backend | Memory · Redis · trait | ✅ **Accepted:** traits with in-memory default; optional Redis backend deferred post-v0.x 🚧 |
| 008 | Framework license | MIT/Apache-2.0 · other | ✅ **Accepted:** `MIT OR Apache-2.0` (`LICENSE-MIT`/`LICENSE-APACHE` at root) + DCO 1.1 (`CONTRIBUTING.md` and `Cargo.toml` configured; `publish = false` until v1.0 release) |
| 009 | Protobuf extension number | Internal range · global registry | 🚧 **Accepted for dev:** `50100..=50102` until v1.0; register before publication |
| 010 | Token refresh on client | Inside `contextInterceptor` · separate hook | ✅ **Accepted:** `refreshToken` callback in `contextInterceptor` |
| 011 | How Rust loads descriptor without losing options | `prost-reflect` `DescriptorPool` · raw bytes · `protox` at build | ✅ **Accepted:** raw `DESCRIPTOR_BYTES` via `protoc` in `vexrs-build`; `prost-reflect`/`protox` optional after `crates.io` access |
| 012 | Authorization decision engine | Built-in (role + scope) · pluggable interface (OPA/Cedar/etc.) | ✅ **Accepted (v0.x):** built-in engine; pluggable interface (`OPA`/`Cedar`) deferred post-v1.0 (§1.6, §17) |
| 013 | Positioning vs. existing projects | Cite related work (§1.6) · omit | ✅ **Accepted:** always cite and re-verify per release (last reviewed 2026-12-04) |
| 014 | Browser transport | gRPC-Web (`tonic-web` + `createGrpcWebTransport`) · Connect on server | 🚧 **Accepted:** gRPC-Web in v0.x (`tonic-web` + CORS tested in Rust; real browser test awaits `buf`) |
| 015 | I7 rule exception | Different name · `target` field with `reason` · exception report | ✅ **Accepted:** alternative name or `FieldPolicy { target, reason }` with I12 and report in `vexrs check --report` |
| 016 | Public error messages | `Display` to client · mandatory `#[public]` | ✅ **Accepted:** mandatory literal `#[public("...")]` in `VexrsError` (except `Internal`) |
| 017 | Role cache | No cache · fixed TTL · TTL + invalidation | ✅ **Accepted:** `RoleCache` with 60 s default TTL + `invalidate_user`/`invalidate_org` |
| 018 | Role of API-key-authenticated principal | Always `MEMBER` · defined by `ApiKeyVerifier` | ✅ **Accepted:** defined by `ApiKeyVerifier`; defaults to `MEMBER` |
| 019 | Static invariant verification | Boot only · also in `build.rs`/`vexrs check` | ✅ **Accepted:** build (`vexrs-build` / `vexrs check`) + boot (`build()`) |
| 020 | Persistence isolation | Convention only · `TenantScope` as type · opt-in Postgres RLS | 🚧 **Accepted:** `TenantScope` + opt-in `vexrs-store` without ORM (helpers ready; concrete SQL driver pending) |
| 021 | Skills for AI agents | Outside project · official optional pack | ✅ **Accepted:** pack in `skills/` using `vexrs check` and `CONVENTIONS.md` as arbiters |
| 022 | Security decision events | No events · event per decision via trait | ✅ **Accepted:** `SecurityEventSink` + `SamplingSecurityEventSink`; `deny` always, `allow` sampled; no secrets |
| 023 | Policy diagnostics (`explain`) | Server endpoint · CLI and harness only | ✅ **Accepted:** `vexrs explain` and `TestApp::explain` offline only; never an endpoint |
| 024 | Security context in jobs | Copy credentials · minimal, expirable, verified `JobContext` | ✅ **Accepted:** `JobContext` (15 min TTL, HMAC-SHA256 + `key_id`, `RevocationChecker`, delegation denied by default) |

All architectural decisions from `001` to `024` have their own document at `docs/adr/NNNN-title.md` (indexed in [`docs/adr/README.md`](adr/README.md)).

---

## 19. Future: other stacks 🧭

Future interoperability rests on two language-independent pillars:

1. **The contract** (`.proto` + policy).
2. **The wire protocol** (§11).

This enables:

| Target | Path |
| --- | --- |
| **Clients** in Kotlin, Swift, Go, Python | Generation via `buf` + implementing §11 conventions (context, credentials, idempotency, errors). Can be a small library per language |
| **Policy generator** for other ecosystems | The policy table is derived from the descriptor set and can be read by any language |
| **Servers** in other languages | Research hypothesis: implement the gate as a process/proxy (sidecar) enforcing policy in front of any gRPC backend. Would require the conformance suite (§13.6) |

To ensure compatibility, the project will maintain a **protocol conformance suite** (test cases in declarative files) that any implementation can run.

None of this lands before v1.0.

---

## 20. Glossary

| Term | Definition |
| --- | --- |
| **RPC** | Remote Procedure Call: invoking a function on the server with contract-defined types |
| **gRPC / Connect / gRPC-Web** | RPC protocols; the latter two work in browsers |
| **Protobuf / `.proto`** | Contract language; generates code in multiple languages |
| **Descriptor set** | Binary representation of the contract, including options, embedded in the server |
| **Interceptor** | Code that runs before/after every call on the client |
| **Layer (tower)** | Rust server equivalent: wraps a service with behavior |
| **Surface** | Group of services sharing the same caller type and authentication |
| **Scope** | The slice of data the call operates on |
| **Actor** | Who performs the action (for auditing and idempotency) |
| **Principal** | Authenticated identity, prior to context resolution |
| **Context** | Organization/tenant requested by the client, always validated by the server |
| **Idempotency** | Repeating the call does not repeat the side effect |
| **Outbox** | Recording external side effects in the same transaction and dispatching later |
| **Deny-by-default** | Without explicit authorization, the answer is "no" |
| **Invariant** | Automatically verified rule (boot or test) |
| **ADR** | Architectural Decision Record |
| **Decision event** | Structured record of a security decision (allow/deny), with internal reason and no secrets (§7.12) |
| **`JobContext`** | Minimal, expirable, verifiable security context carried by an async job (§7.13) |
| **Conformance suite** | Declarative scenarios any protocol implementation must pass (§13.6) |

---

## Appendix A — Normative conventions (summarized `CONVENTIONS.md`)

**MUST**

- Declare `surface` on every service and `MethodPolicy` on every method.
- Obtain scope and actor **only** from `AuthorizedState`.
- Use typed IDs between layers.
- Use `#[derive(VexrsError)]` with `#[code(...)]` on all variants.
- Cover every new service with the policy sweep test.
- Pass `vexrs check`, `buf lint`, `buf breaking`, `cargo clippy`, `tsc --noEmit` in CI.

**MUST NOT**

- Accept `tenant_id`, `organization_id`, or `user_id` from the body to decide authorization.
- Put business logic in the handler.
- Access the database from the handler.
- Make direct `fetch`/`axios` calls for business data on the client (use the Vexrs transport).
- Weaken CI (broad `#[allow]`, `ignoreBuildErrors`, ignored tests).
- Expose internal error details in the public message.

**Exceptions:** only via approved ADR, with a test covering the exceptional case and a comment referencing the ADR in code.

## Appendix B — Checklist for adding a feature

- [ ] `.proto` with versioned package and **no** scope fields
- [ ] `ServicePolicy` and `MethodPolicy` populated, no `UNSPECIFIED`
- [ ] `min_role` on every authenticated method; explicit `api_key` (`ALLOWED` or `DENIED`)
- [ ] Domain takes scope as a parameter on every method
- [ ] Errors with `#[code(...)]`
- [ ] Thin handler
- [ ] Service registered on builder
- [ ] TS hooks using `@vexrs/react`
- [ ] Tests: happy path, no credential, insufficient role, cross-tenant isolation
- [ ] Green `vexrs check`

## Appendix C — Frequently asked questions

**Why not just use tRPC?** tRPC is great when the server is also TypeScript. Vexrs assumes a Rust server and a Protobuf contract, and adds verifiable policy.

**Why not just middleware?** Middleware without a policy table pushes the problem downstream: someone has to remember to wire it onto every method. The core of Vexrs is refusing to start when something is missing.

**Does it work without multi-tenancy?** Yes. Use `USER` and/or `ORGANIZATION` scopes. `TENANT` is optional.

**Do I have to use Postgres?** No. The framework stops at the domain; the database belongs to the app. `vexrs-store` offers optional helpers for Postgres RLS, still without a concrete SQL driver coupled 🚧.

**Can I use it with REST?** The focus is RPC. The scope and identity model applies to REST, but contract-driven verification is not covered in v0.x.

**What about performance?** The gate and policy engine now have a reproducible local suite with no external dependencies in [`crates/vexrs-server/benches/gate_bench.rs`](../crates/vexrs-server/benches/gate_bench.rs) (`cargo bench -p vexrs-server --bench gate_bench --offline` or `make bench`). In a local `--release` measurement (2026-12-04, demo model and in-memory stores):

| Benchmark | Iters | Mean (ns) | p50 (ns) | p99 (ns) | Throughput (ops/s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `policy_validate_demo` | 20000 | 8107.2 | 6100 | 16700 | 123348 |
| `policy_explain_offline` | 20000 | 5471.0 | 4800 | 11800 | 182781 |
| `gate_authorize_uncached` | 10000 | 3868.1 | 3600 | 5500 | 258523 |
| `gate_layer_allow_cached` | 10000 | 8568.8 | 8000 | 17900 | 116702 |
| `gate_deny_unauthenticated` | 10000 | 2354.0 | 2100 | 5200 | 424816 |
| `gate_layer_idempotency_replay` | 10000 | 13386.4 | 11800 | 32100 | 74703 |

*(End-to-end measurements with real Postgres I/O and browser remain pending for the external stage 🚧.)*

**Does Vexrs validate security at compile time?** Part of it. What depends solely on contracts and types (missing or contradictory policy, forbidden scope fields, error without code, improper `TenantScope` creation) fails at build time or Rust compilation. What depends on configuration fails at boot. What depends on data ("does this invoice belong to this tenant?") is only known at runtime and is covered by tests. See §1.2, §8.1, and §12.3.

**Do AI skills replace the framework?** No. Skills guide agents (in `skills/`); the framework and `vexrs check` enforce and verify. See §14.1.

**Does tenant isolation reach the database?** Through domain convention, the `TenantScope` type, and opt-in Postgres RLS helpers in `vexrs-store` (§7.11), plus mandatory tests (§13.2). Integration with a real Postgres driver (`sqlx` + container) is still pending 🚧.

**How do I find out why a request was denied?** Every gate decision emits a structured event with `reason_code` (§7.12), and `vexrs explain` simulates the decision offline (§14.2). The detailed reason never goes to the client.

**Does security context reach workers?** Implemented, **experimental** (see [`docs/HARDENING.md`](HARDENING.md) H1), in `vexrs-outbox` (§7.13, ADR-024). Credentials are never copied to queues; what travels is a signed `JobContext` (HMAC-SHA256 + `key_id`, 15 min default TTL), verified with `RevocationChecker` and with chained delegation denied by default, yielding `TenantScope` only via `JobContext::verify()`.

**Does this already exist?** The idea of declaring policy in `.proto` and refusing to start without it exists in Go projects (see §1.6). In Rust, combined with a TypeScript/React client generated from the same contract, the full Vexrs core (`v0.0`–`v0.8`) is already implemented and offline-tested in this repository. It is **not** yet published on `crates.io` or `npm` (`publish = false` until v1.0), awaiting closure of external items (`buf`, real browser call, Postgres container, and Protobuf extension registration).

---

## Appendix D — Revision history

### Post-implementation update (`v0.0`–`v0.8` offline)

Origin: synchronization of this document with the actual workspace state after delivering the `v0.0`–`v0.8` offline blocks and protocol and licensing decisions:

- Replaced draft markers (`📐`/`🔬`/`🧭`) with verifiable statuses (`✅` implemented and offline-tested, `🚧` partial/external blocker, `🧭` post-v1.0).
- Updated `RequestExt` (§7.3 in `vexrs-server`), `DESCRIPTOR_BYTES` via `protoc` + `prost::encoding` (§8 / ADR-011), `IdempotencyStore` / `Aborted` (ADR-004), `x-vexrs-version` (ADR-005), `vexrs-outbox` + `JobContext` (ADR-024), `vexrs-store` (ADR-020), `skills/` (ADR-021), `vexrs` CLI, `tests/conformance/` (`C-001`..`C-010`), and `MIT OR Apache-2.0` licensing (`LICENSE-MIT`/`LICENSE-APACHE`) + DCO 1.1 (ADR-008).
- Added the full texts [`LICENSE-MIT`](../LICENSE-MIT) and [`LICENSE-APACHE`](../LICENSE-APACHE) at root, the remaining ADRs (`003`, `012`, `013`), the reproducible local `gate_bench` suite, and initial English documentation ([`README.en.md`](../README.en.md) and [`Whitepaper.en.md`](Whitepaper.en.md)).
- Explicitly recorded external items pending for v1.0: `buf` in `PATH` + `examples/notes/web` app in a real browser, `crates.io` access (`prost-reflect`/`protox`/`trybuild`), real `sqlx`/Postgres driver in container, `publish = true`, and global Protobuf extension registration (ADR-009).

### v0.4-draft (historical archive)

Origin: proposal with six mechanisms (testkit, policy coverage, isolation layer, decision trace, policy explainability, context propagation) and a conformance suite, evaluated against the document.

| Proposal | Decision | Where it landed |
| --- | --- | --- |
| Security Testkit | Accepted, though it **already existed** as `vexrs-testing` (sweep and isolation). Added: identities, fixtures, assertions, event inspection. Crate name unchanged | §13.5 |
| Policy Coverage | Accepted under another name: **policy report/matrix**, because "coverage" implies proof of behavior | §14.2 (`check --report`) |
| Tenant Isolation Layer | Partially. Already listed as 🧭 (§7.11). Added: tenant assigned by server on inserts, scope required on update/delete, adapters. **Rejected:** query API like `ctx.database().invoices().find()`, which would become an ORM (§1.3) | §7.11, ADR-020 |
| Security Decision Trace | Accepted. Real gap: the text only had generic metrics and tracing | §7.12, ADR-022 |
| Policy Explainability | Accepted with restriction: offline only (CLI and harness), **never a server endpoint**, with a `SKIP` step for what the domain decides | §14.2, ADR-023 |
| Security Context Propagation | Accepted as 🧭. Real gap: the outbox did not specify how context reaches the worker. High complexity and open questions recorded | §7.13, ADR-024 |
| Conformance suite | Accepted. Already mentioned in §19; now has format and initial scenarios | §13.6, §16 |
| Suggested order (verification, then diagnostics, then advanced isolation) | Accepted in the roadmap, with the §8 prototype always first | §17 |
| Note: `forbidden` assertion in test example | Adjusted: accessing another tenant's resource returns `NotFound` (§11.3) | §13.5 |

### v0.3-draft

Origin: proposal on security engineering principles (default, construction, verification) and AI agent skills, evaluated against the document.

| Proposal point | Decision | Where it landed |
| --- | --- | --- |
| Three principles (default, construction, verification) | Accepted as an **organization** of existing principles, without replacing them or creating a new mechanism | §3.1 |
| Four verification stages | Accepted. "Runtime" was missing from the text | §1.2 |
| "The compiler doesn't prove everything" (does the invoice belong to the tenant?) | Accepted. Limits of guarantees made explicit | §12.3 |
| Validate at compile time | Accepted and deepened: static invariants run in `build.rs` | §8.1, `vexrs-build`, ADR-019 |
| Persistence isolation | Accepted as opt-in 🧭 (`TenantScope`, RLS) | §7.11, ADR-020 |
| Three skills, one per principle | Partially accepted: skills by **workflow**, single source of rules, never the sole barrier | §14.1, ADR-021 |
| "Security by ..." names | Kept as internal organization, unbranded (similar terms already exist in industry) | §3.1 |
| Five questions for maintainers | Answered in the items above and in the FAQ | FAQ |

### v0.2-draft

Origin: external review of v0.1-draft, based solely on the specification text (without running code or testing cited projects). All points were evaluated against the document. Result:

| Review point | Decision | Where it landed |
| --- | --- | --- |
| `api_key`: default `DENIED` vs. error | Accepted. Omitting is an error | §6.2.1 (3), §12.1 |
| `read_only` and `min_role` ambiguous | Accepted. `min_role` mandatory on every authenticated method; `read_only` becomes metadata only | §6.2, §6.2.1 (2), I8, Appendix B |
| Platform role on `ADMIN` surface | Accepted. New role `PLATFORM_ADMIN` and invariant I11 | §2.2, §6.2, §6.2.1 (4), §8 |
| Credential order (§11.2 × ADR-006 × §7.2) | Accepted. Default = reject (`strict`), single normative source | §7.2, §11.2, ADR-006 |
| Sweep with `min.below()` | Accepted. `below()` may be `None`; new "authenticated out of scope" case | §13.1 |
| `default_scope` inheritance | Accepted. Resolution rule written down | §6.2.1 (1) |
| Idempotency key without scope | Accepted as plausible risk. Scope added to key; **confirm with test** | §7.7, §13.3 |
| I7 could block legitimate cases | Accepted. Configurable name list + `target` with `reason` + exception report | §6.2, §6.4, I7, I12, ADR-015 |
| Error message sent to client by convention | Accepted. Mandatory structural `#[public]` | §7.5, ADR-016 |
| Ambiguous browser transport | Accepted. gRPC-Web in v0.x and real-browser example | §10.6, §17, ADR-014 |
| Role cache without values | Accepted. 60 s TTL and invalidation | §7.2, §12.1, §13.3, ADR-017 |
| How tonic exposes registered methods (I1) | Accepted as hypothesis. Plan via `NamedService`, **to confirm** in prototype | §8 |
| License and external contributions | Accepted. DCO/CLA before accepting contributions | ADR-008 |
| Missing links in §1.6 | Fixed | §1.6 |
| Protobuf extension number | Already covered | ADR-009 |

**Pending (outside this file):** keep this file synchronized with [`Whitepaper.md`](Whitepaper.md) in future edits; re-verify the §1.6 survey at the v1.0 release (ADR-013); execute and validate the external items (`buf generate`, real browser, Postgres Docker, `crates.io`, publishing).
