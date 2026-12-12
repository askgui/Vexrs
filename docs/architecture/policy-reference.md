# Contract, Policy & Boot Verification

## 1. Policy Schema (`.proto`)

Policy options are defined in `proto/vexrs/policy/v1/policy.proto`:

```protobuf
syntax = "proto3";
package vexrs.policy.v1;

import "google/protobuf/descriptor.proto";

extend google.protobuf.ServiceOptions { ServicePolicy service = 50100; }
extend google.protobuf.MethodOptions  { MethodPolicy  method  = 50101; }
extend google.protobuf.FieldOptions   { FieldPolicy   field   = 50102; }

enum Surface      { SURFACE_UNSPECIFIED = 0; API = 1; PORTAL = 2; ADMIN = 3; INTERNAL = 4; }
enum Auth         { AUTH_UNSPECIFIED = 0; REQUIRED = 1; ANONYMOUS = 2; }
enum Scope        { SCOPE_UNSPECIFIED = 0; TENANT = 1; ORGANIZATION = 2; USER = 3; RESOURCE = 4; NONE = 5; }
enum Role         { ROLE_UNSPECIFIED = 0; MEMBER = 1; ADMIN_ROLE = 2; PLATFORM_ADMIN = 3; }
enum ApiKeyAccess { API_KEY_UNSPECIFIED = 0; ALLOWED = 1; DENIED = 2; }
enum RateKey      { RATE_KEY_UNSPECIFIED = 0; BY_IP = 1; BY_ACTOR = 2; BY_TENANT = 3; }

message RateLimit { uint32 requests = 1; uint32 per_seconds = 2; RateKey key = 3; }

message ServicePolicy {
  Surface surface = 1;
  Scope   default_scope = 2;
}

message MethodPolicy {
  Auth         auth = 1;
  Scope        scope = 2;
  Role         min_role = 3;
  ApiKeyAccess api_key = 4;
  bool         idempotent = 5;
  RateLimit    rate = 6;
  bool         read_only = 7;
}

message FieldPolicy {
  bool   target = 1;
  string reason = 2;
}
```

> **Note:** Extension numbers `50100..=50102` are in Protobuf's internal range for pre-`v1.0` development. Global registration is tracked before `v1.0` ([ADR 009](../adr/009-numeros-extensao-protobuf.md)).

## 2. Policy Resolution Rules

1. **Every enum defaults to `*_UNSPECIFIED = 0`, which is an error.** Omitting a required field never grants implicit access.
2. **Scope inheritance:** A method's `scope` overrides `ServicePolicy.default_scope`. If both are `UNSPECIFIED`, invariant I2 rejects it.
3. **`min_role` on every authenticated method:** `read_only` only guides client retry/cache behavior and never waives `min_role`.
4. **Explicit `api_key`:** Every `REQUIRED` method must explicitly set `ALLOWED` or `DENIED`.
5. **Roles:** `MEMBER < ADMIN_ROLE`. `PLATFORM_ADMIN` is restricted exclusively to the `ADMIN` surface (I11).
6. **API key role:** Determined by `ApiKeyVerifier`, defaulting to `Role::Member` ([ADR 018](../adr/018-papel-api-key.md)).

## 3. Usage Example and Target Fields

```protobuf
service WidgetService {
  option (vexrs.policy.v1.service) = { surface: API default_scope: TENANT };

  rpc ListWidgets(ListWidgetsRequest) returns (ListWidgetsResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED min_role: MEMBER api_key: ALLOWED read_only: true
    };
  }
}

message ListMembersRequest {
  string user_id = 1 [(vexrs.policy.v1.field) = {
    target: true
    reason: "admin filter by member"
  }];
}
```

Authenticated request messages must not contain forbidden identity/scope field names (`tenant_id`, `organization_id`, `org_id`, `user_id`, `actor_id`) up to `scan_depth` (default `1`) unless named differently (e.g. `target_user_id`) or annotated with `FieldPolicy { target: true, reason: "..." }`:

- `reason` must be non-empty (I12).
- `user_id` as target requires `min_role >= ADMIN_ROLE`.
- `tenant_id` / `organization_id` as target is only permitted on the `ADMIN` surface.
- Exceptions are surfaced in `vexrs check --report`.

### Rate Limiting Semantics (`RateLimit`)

- **Algorithm (`InMemoryRateLimiter`):** uses **GCRA** (Generic Cell Rate Algorithm / continuous token bucket). A method with `requests = N` and `per_seconds = T` allows an initial burst of up to `N` requests and refills at a steady interval of `T / N` (`tau`), preventing the 2× burst across fixed-window boundaries.
- **Client IP resolution (`BY_IP`):** by default (`TrustedProxies::None`), `VexrsGateLayer` reads only the connection peer address (`TcpConnectInfo` from `tonic::transport::Server` or `PeerAddr`) and ignores `x-forwarded-for` / `x-real-ip`. Reverse proxies require explicit `.trusted_proxies(TrustedProxies::Hops(n) | TrustedProxies::Cidrs(...))` on `Vexrs::builder()`, which parses `x-forwarded-for` from right to left. If no IP source is available, the gate fails closed (`Internal` + `CLIENT_IP_UNAVAILABLE` security event) instead of collapsing callers into a shared bucket.

## 4. Static & Boot Invariants (I1–I13)

`Vexrs::builder().build()` and `vexrs-build` collect **all** violations rather than stopping at the first:

| ID | Invariant | Build (`vexrs-build` / `vexrs check`) | Boot (`build()`) |
|---|---|---|---|
| **I1** | Every registered method has `MethodPolicy` | Yes (all descriptor methods) | Yes (router × descriptor) |
| **I2** | No policy enum field is `UNSPECIFIED` | Yes | Yes |
| **I3** | Every service declares `surface` | Yes | Yes |
| **I4** | Service package matches surface (when strict prefix check enabled) | Yes | Yes |
| **I5** | `ANONYMOUS` method declares `rate` | Yes | Yes |
| **I6** | `ANONYMOUS` method has `scope: NONE` | Yes | Yes |
| **I7** | No forbidden scope/actor field in authenticated request messages (respecting `scan_depth`) | Yes | Yes |
| **I8** | Every `REQUIRED` method declares `min_role` | Yes | Yes |
| **I9** | `api_key: ALLOWED` only with `TENANT` scope | Yes | Yes |
| **I10** | An `Authenticator` is registered for each allowed credential type | No (runtime config) | Yes |
| **I11** | `PLATFORM_ADMIN` restricted to `ADMIN` surface (and required there) | Yes | Yes |
| **I12** | `target` fields have non-empty `reason` and obey role/surface rules | Yes | Yes |
| **I13** | Streaming RPCs cannot set `idempotent: true` | Yes | Yes |

### Preserving Custom Options (`DESCRIPTOR_BYTES`)

`prost_types::FileDescriptorSet` strips unknown extension fields during decode/re-encode. To prevent silent policy loss, `vexrs-build` preserves raw `protoc` descriptor bytes (`DESCRIPTOR_BYTES`) and decodes policy extensions directly via `prost::encoding`. If a descriptor set contains no policy options at all, boot fails explicitly rather than masking the loss ([ADR 011](../adr/011-carregamento-de-descriptor-sem-perder-options.md)).
