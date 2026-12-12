# Architectural Decision Records (ADRs)

An **Architectural Decision Record (ADR)** is a short document capturing a single architectural choice, the options considered, the decision taken, and its trade-offs. Recording decisions alongside the codebase lets contributors and security auditors understand *why* Vexrs behaves the way it does without reopening settled debates.

To propose a new decision, copy [`TEMPLATE.md`](TEMPLATE.md) to `NNN-short-title.md` and add it to the appropriate topic section below.

> **Numbering note:** ADR `031` (v0.0.x registry name reservation) was retired and removed as obsolete in commit `0194ed5`; numbering intentionally continues from `032`.

---

## Contract & Policy

| ADR | Title | Status |
|---|---|---|
| [001](001-politica-no-proto.md) | Declare access policy inside `.proto` options | Accepted |
| [002](002-leitura-de-politica-com-prost-reflect.md) | Read policy descriptors at build/boot time | Accepted |
| [003](003-escopo-nao-multitenant.md) | Optional `TENANT` scope for non-multi-tenant apps | Accepted |
| [009](009-numeros-extensao-protobuf.md) | Protobuf extension numbers (`50100..=50102` pre-v1.0) | Accepted (v0.x) |
| [011](011-carregamento-de-descriptor-sem-perder-options.md) | Preserve custom options via raw `DESCRIPTOR_BYTES` | Accepted |
| [015](015-excecoes-i7-target.md) | Explicit `target` field exceptions for invariant I7 | Accepted |
| [019](019-verificacao-build-e-boot.md) | Static invariant verification at build time and boot | Accepted |
| [026](026-semantica-decoder-streaming-i7.md) | Streaming RPCs (I13), nested `scan_depth`, and strict `proto3` | Accepted |
| [027](027-decoder-manual-e-protoc.md) | Manual wire decoder with `protoc >= 3.15` | Accepted |

## Authentication, Authorization & Wire Protocol

| ADR | Title | Status |
|---|---|---|
| [005](005-versionamento-protocolo.md) | Wire protocol versioning via `x-vexrs-version` | Accepted |
| [006](006-credenciais-multiplas.md) | Reject multiple credentials by default (`Strict` mode) | Accepted |
| [012](012-motor-autorizacao-plugavel.md) | Built-in authorization engine in v0.x; pluggable post-v1.0 (evolved by [030](030-motor-cedar-plugavel.md)) | Accepted |
| [017](017-cache-papeis.md) | `RoleCache` with 60 s TTL and explicit invalidation | Accepted |
| [018](018-papel-api-key.md) | API key principal role resolved by `ApiKeyVerifier` | Accepted |
| [030](030-motor-cedar-plugavel.md) | Opt-in pluggable `AuthorizationEngine` & `vexrs-cedar` (I14–I18) | Accepted |

## Server Resilience, Errors & Observability

| ADR | Title | Status |
|---|---|---|
| [004](004-idempotencia-em-andamento.md) | Return `Aborted` (`retry-after: 1`) on in-flight duplicate calls | Accepted |
| [007](007-backend-idempotencia-rate-limit.md) | Trait-based idempotency/rate-limit stores (in-memory default) | Accepted |
| [016](016-mensagens-publicas-erro.md) | Mandatory literal `#[public("...")]` error messages | Accepted |
| [022](022-eventos-decisao-seguranca.md) | Structured `SecurityEventSink` audit events without secrets | Accepted |
| [023](023-diagnostico-offline-explain.md) | Offline-only `vexrs explain` diagnostics (never an endpoint) | Accepted |

## Persistence & Async Jobs

| ADR | Title | Status |
|---|---|---|
| [020](020-isolamento-persistencia.md) | Opt-in persistence isolation (`TenantScope` + RLS, no ORM) | Accepted |
| [024](024-contexto-seguranca-jobs.md) | Signed, expirable `JobContext` propagation for async jobs | Accepted |
| [025](025-protecao-replay-jobcontext.md) | `JobContext` v2 (`job_id` + `ReplayGuard`) | Accepted |
| [028](028-driver-postgres-vexrs-store.md) | Separate `vexrs-store-postgres` crate using `sqlx` | Accepted |

## Client, Tooling & Governance

| ADR | Title | Status |
|---|---|---|
| [008](008-licenca-e-dco.md) | Dual license (`MIT OR Apache-2.0`) and DCO 1.1 (`Signed-off-by`) | Accepted |
| [010](010-renovacao-token-cliente.md) | Client token refresh via `contextInterceptor` hook | Accepted |
| [013](013-posicionamento-projetos-existentes.md) | Positioning relative to existing RPC authorization projects | Accepted |
| [014](014-transporte-navegador.md) | Browser transport via `tonic-web` and gRPC-Web | Accepted |
| [021](021-skills-agentes-ia.md) | Official AI coding agent skills in `skills/` | Accepted |
| [029](029-politica-msrv.md) | Workspace MSRV verification policy | Accepted |
| [032](032-diagnostico-causal-em-testes.md) | Diagnóstico causal no harness de testes | Accepted |
| [033](033-vexrs-diff-como-gate-de-pr.md) | `vexrs diff` as PR gate (exit code, lost policy, Markdown output) | Proposed |
| [034](034-diff-ref-git-protoc-e-cedar.md) | `vexrs diff`: git refs, `protoc` in CI, semantic Cedar diff | Proposed |
| [035](035-semantica-completa-waiver-e-governanca-diff.md) | Full `vexrs diff` semantics, versioned waivers, validation & i18n | Proposed |
| [036](036-suite-de-conformidade-independente.md) | Language-independent, versioned executable conformance suite | Accepted |
| [037](037-teste-de-carga-orientado-a-politica.md) | Policy-aware load testing (`vexrs loadtest`): personas, gate-aware outcomes, security violations under load | Proposed |
