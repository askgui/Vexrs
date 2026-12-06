# vexrs-cedar

Opt-in [Cedar](https://docs.cedarpolicy.com) authorization engine plugin for [Vexrs](https://github.com/askgui/Vexrs).

> **Status: design only.** This crate does not exist yet. The normative design is in [`docs/spec/cedar.md`](../../docs/spec/cedar.md) and [ADR 030](../../docs/adr/030-motor-cedar-plugavel.md); implementation is planned after `v1.0` (see [ADR 012](../../docs/adr/012-motor-autorizacao-plugavel.md)).

## What it will do

- Implements the engine-neutral `AuthorizationEngine` trait from `vexrs-server`, so `vexrs-server` itself never depends on `cedar-policy`.
- **Only restricts.** The `.proto` policy stays the source of truth; the engine is consulted only after the static gate allowed the call, and the final decision is `static AND engine`.
- Two declared stages per method (`MethodPolicy.engine`): `GATE` (coarse, before the handler, resource = scope entity) and `RESOURCE` (fine, in the domain, through an opaque `AuthzHandle`).
- **Fail closed**, including when a single policy errors during evaluation (Cedar skips erroring policies, so any evaluation error becomes a denial).
- Generates the `Vexrs` Cedar schema from the `.proto` (`vexrs gen --cedar-schema`) and validates every policy in strict mode at build and boot.
- Atomic policy reload: a new snapshot is fully validated before it replaces the active one.

## What it will not do

- It is not a tenant-isolation barrier: isolation stays with `TenantScope` + RLS.
- It does not authenticate or resolve identity.
- No per-tenant policies or policy templates in the first version.
- It is not a formal proof of security.

## Layout (planned)

```
policies/
  generated/vexrs.cedarschema   # generated, never edited
  app.cedarschema               # application resource types
  *.cedar                       # policies (every policy has a unique @id)
```
