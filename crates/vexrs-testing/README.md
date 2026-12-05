# vexrs-testing

> **Pré-lançamento (`0.0.x`).** Esta versão reserva o nome do crate. A API é instável e
> pode mudar sem aviso até a `v1.0`. Veja o [repositório](https://github.com/askgui/Vexrs).

Security test harness and conformance assertions for [Vexrs](https://github.com/askgui/Vexrs):

- `TestApp` runs requests through the real `vexrs-server` gate pipeline.
- `sweep_policy` verifies every registered method rejects missing credentials, lower roles, out-of-scope callers, and disallowed API keys.
- `assert_isolated` verifies cross-tenant access returns `NotFound`.
- `SecurityEventsView` and `TestApp::explain` inspect denial `reason_code`s and ensure no secrets leak.
