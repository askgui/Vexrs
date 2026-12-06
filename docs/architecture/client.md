# TypeScript Client, Interop & CLI

## 1. TypeScript & React Client (`@vexrs/client`, `@vexrs/react`)

`@vexrs/client` wraps `@connectrpc/connect-web` (`createGrpcWebTransport`) with policy-aware interceptors, without coupling to any UI router:

- `contextInterceptor`: attaches `Authorization` / `x-api-key` / `x-vexrs-token`, `x-vexrs-context: <org>/<tenant>`, `x-vexrs-version: 1`, and coordinates `refreshToken` ([ADR 010](../adr/010-renovacao-token-cliente.md)).
- `errorInterceptor`: maps `ConnectError` to typed errors and invokes `onUnauthenticated` without redirect storms.
- `idempotencyInterceptor`: attaches `idempotency-key` on methods marked `idempotent` and reuses it across retries.
- `retryInterceptor`: retries with backoff only on `idempotent` or `readOnly` methods.
- `redactingLogger`: development logger masking configured sensitive fields.

`@vexrs/react` provides `VexrsProvider`, `useQuery` (compile-time required input when the request has fields), and `useMutation`. Note that client-side checks improve UX only; access control is always enforced on the server gate.

## 2. Rust ↔ TypeScript Interoperability

Code generation rests on the shared `.proto` contract:

- **Rust:** `vexrs-build` invokes `protoc` (`>= 3.15`) in `build.rs` and embeds raw `DESCRIPTOR_BYTES`.
- **TypeScript:** `buf generate` (configured in `buf.yaml` and `buf.gen.yaml`) produces `protobuf-es` and `connect-query` bindings (browser end-to-end validation runs in the CI `browser-e2e` job with Playwright; first run pending).
- **Browser transport:** Tonic serves gRPC-Web via `tonic-web` with deny-by-default CORS (`VEXRS_ALLOWED_ORIGINS`) exposing `grpc-status`, `grpc-message`, `x-vexrs-version`, `x-vexrs-idempotent-replay`, and `retry-after` ([ADR 014](../adr/014-transporte-navegador.md)).
- **Types & Errors:** `int64` maps to `bigint` in `protobuf-es`; `vexrs.common.v1.Decimal` carries decimal strings; Rust `VexrsError` `#[code]` maps directly to Connect `Code` with `#[public]` text as the message.

## 3. CLI (`vexrs`)

| Command | Purpose |
|---|---|
| `vexrs new app <name>` | Scaffolds Rust workspace + web app + base `.proto` + `buf.gen.yaml` |
| `vexrs new service <name> --surface api` | Generates `.proto` with `UNSPECIFIED` placeholders forcing explicit policy choices |
| `vexrs gen` | Generates descriptors (`--descriptor-only` offline) and TypeScript bindings via `buf` |
| `vexrs check` | Runs static policy invariants I1–I9, I11–I13 (`--strict-package`, `--scan-depth`) |
| `vexrs check --report` / `vexrs report` | Prints per-method policy matrix (`text`, `markdown`, `json`), warnings, and `target` exceptions |
| `vexrs explain <Service/Method>` | Offline decision simulator showing `[PASS]`, `[FAIL]`, and `[SKIP] Resource authorization` ([ADR 023](../adr/023-diagnostico-offline-explain.md)) |
| `vexrs doctor` | Checks `protoc`, `buf`, Rust, and Node/pnpm tooling versions |

## 4. Skills for AI Coding Agents (`skills/`)

Vexrs ships optional workflow skills (`vexrs-add-service`, `vexrs-security-review`, `vexrs-write-security-tests`) in `skills/`. By rule ([ADR 021](../adr/021-skills-agentes-ia.md)), skills never duplicate normative rules from `CONVENTIONS.md` and are never the security barrier — `vexrs check`, `vexrs-build`, and the server gate enforce invariants even if an agent ignores a skill.
