# vexrs-cedar

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Opt-in [Cedar](https://docs.cedarpolicy.com) authorization engine plugin for Vexrs.

Implements `vexrs_server::AuthorizationEngine` without adding `cedar-policy` to `vexrs-server`.

- Pinned `cedar-policy = "=4.15.0"` with isolated `rust-version = "1.89"` (core crates keep `1.88`).
- Supports `GATE` and `RESOURCE` authorization stages, strict validation, schema generation, atomic reload, `EntityProvider` + cache, defensive limits, and 30-day bounded shadow mode.
- Guide: [`docs/architecture/cedar-engine.md`](https://github.com/askgui/Vexrs/blob/main/docs/architecture/cedar-engine.md) and [`docs/adr/030-motor-cedar-plugavel.md`](https://github.com/askgui/Vexrs/blob/main/docs/adr/030-motor-cedar-plugavel.md).
