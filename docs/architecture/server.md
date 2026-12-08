# Rust Server (`vexrs-server`, `vexrs-errors`, `vexrs-outbox`, `vexrs-store`)

## 1. Builder and Startup

```rust
let server = Vexrs::builder()
    .config(config.vexrs)
    .descriptor_bytes(app_proto::DESCRIPTOR_BYTES)
    .authenticator(JwtBearer::new(config.jwt_secret))
    .authenticator(ApiKeyAuthenticator::new(verifier))
    .context_resolver(resolver)
    .service(notes::service(store.clone()))
    .build()?; // validates invariants I1–I13

server.serve("0.0.0.0:8080".parse()?).await
```

## 2. Authentication and Context Resolution

The framework defines `Authenticator` (credential parsing/validation) and `ContextResolver` (mapping `(Principal, RequestedContext)` to `AuthorizedState`):

- Built-in authenticators: `JwtBearer`, `ApiKeyAuthenticator`, and `ScopedTokenAuthenticator`.
- Multiple credentials on one request are rejected by default (`CredentialMode::Strict`); `CredentialMode::FirstWins` is opt-in ([ADR 006](../adr/006-credenciais-multiplas.md)).
- `RoleCache` caches resolved roles/membership with a default **60 s TTL** (`0` disables) and supports immediate eviction via `invalidate_user` / `invalidate_org` ([ADR 017](../adr/017-cache-papeis.md)).

## 3. Handler Boundary (`RequestExt` & Typed IDs)

Handlers extract verified state exclusively through `RequestExt` on `tonic::Request<T>`:

- `authorized_state()`, `actor()`, `actor_user()`, `tenant()`, `tenant_scope()`, `organization()`, `role()`, `resource()`, `require_role(min)`.
- Nominal IDs (`vexrs_core::typed_id!(TenantId, OrganizationId, UserId, NoteId)`) prevent raw string mix-ups across layers.

## 4. Non-Leaking Typed Errors (`VexrsError`)

```rust
#[derive(Debug, thiserror::Error, VexrsError)]
pub enum NoteError {
    #[error("note {0} not found for tenant {1}")]
    #[code(NotFound)]
    #[public("note not found")]
    NotFound(NoteId, TenantId),

    #[error("storage error")]
    #[code(Internal)]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
}
```

- `#[error(...)]` stays in server logs and **never** reaches the client.
- `#[public("...")]` is compile-time required for every non-`Internal` variant; `Internal` always emits a fixed generic message ([ADR 016](../adr/016-mensagens-publicas-erro.md)).
- `StripSourceDetailsLayer` logs and strips internal binary metadata before returning `tonic::Status`.

## 5. Idempotency, Rate Limiting & Telemetry

- **Idempotency:** `IdempotencyStore` (default `InMemoryIdempotencyStore` with TTL and 30 s `InFlight` lease via `DEFAULT_INFLIGHT_LEASE`) keys entries by `(method, idempotency-key, actor, scope)`. Replays set `x-vexrs-idempotent-replay: true`; in-flight duplicates return `Aborted` with `retry-after: 1` ([ADR 004](../adr/004-idempotencia-em-andamento.md)), and `VexrsGateLayer` releases `InFlight` keys on handler cancellation via a `Drop` guard.
- **Rate limit:** `RateLimiter` (default `InMemoryRateLimiter` using GCRA) enforces `BY_IP`, `BY_ACTOR`, or `BY_TENANT` limits, returning `ResourceExhausted` with `retry-after`. For `BY_IP`, the gate uses `remote_addr` (`TcpConnectInfo` / `PeerAddr`) by default and only reads `x-forwarded-for` right-to-left when `.trusted_proxies(...)` is configured, failing closed (`Internal`) if no IP source exists.
- **Observability:** `VexrsTelemetryLayer` records per-method/per-code metrics and OpenTelemetry tracing (skipping `grpc.health.v1`). `SecretString` redacts sensitive values in `Debug`/`Display`.

> **Single-instance note:** Default in-memory stores (`InMemoryIdempotencyStore`, `RateLimiter`, `RoleCache`) are per-process and bounded in capacity. Shared/Redis backends are planned post-`v0.x` ([ADR 007](../adr/007-backend-idempotencia-rate-limit.md)).

## 6. Security Decision Events

`SecurityEventSink` (with `SamplingSecurityEventSink`) emits structured `authorization.decision` events containing `reason_code` (`UNAUTHENTICATED`, `CREDENTIAL_CONFLICT`, `NOT_A_MEMBER`, `INSUFFICIENT_ROLE`, `API_KEY_DENIED`, `SURFACE_MISMATCH`, `RATE_LIMITED`, `CLIENT_IP_UNAVAILABLE`, `IDEMPOTENCY_CONFLICT`, `POLICY_MISSING`), method, surface, scope, and opaque IDs — never tokens, keys, or request bodies ([ADR 022](../adr/022-eventos-decisao-seguranca.md)).

## 7. Persistence Isolation & Outbox (`vexrs-store`, `vexrs-outbox`)

- **`TenantScope`** (`vexrs-core`) has private fields and is only constructed from `AuthorizedState` or `VerifiedJob::tenant_scope()`.
- **`vexrs-store`** (opt-in, zero ORM) provides `ScopedRecord<T>`, `InMemoryScopedTable`, and `PostgresRls` (`SET LOCAL` / `set_config` + DDL helpers); **`vexrs-store-postgres`** implements the concrete `sqlx` transaction adapter with `verify_role_is_safe()` and parameterized `set_config($1, $2, true)` (see [RLS Spec](../spec/rls.md)).
- **`vexrs-outbox`** records side-effect events alongside mutations and blocks raw credentials (`ensure_no_credentials`).
- **`JobContext`:** Signed HMAC-SHA256 v2 context propagation using RustCrypto (`sha2`, `hmac`, `zeroize`) with 128-bit `job_id`, `ReplayGuard`, `RevocationChecker`, 15 min default TTL, and delegation denied by default (see [JobContext Spec](../spec/jobcontext.md)).
