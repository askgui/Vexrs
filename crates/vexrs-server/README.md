# vexrs-server

> **Pré-lançamento (`0.0.x`).** Esta versão reserva o nome do crate. A API é instável e
> pode mudar sem aviso até a `v1.0`. Veja o [repositório](https://github.com/askgui/Vexrs).

Tonic / Tower server gate and policy runtime for [Vexrs](https://github.com/askgui/Vexrs):

- `Vexrs::builder()` verifies invariants **I1–I13** at startup and refuses to boot if any registered RPC lacks policy or a matching authenticator.
- `VexrsGateLayer` enforces protocol version (`x-vexrs-version`), authentication (`JwtBearer`, `ApiKeyAuthenticator`, `ScopedTokenAuthenticator`), context resolution (`RoleCache`), policy, rate limiting, and idempotency.
- `RequestExt` exposes verified scope, actor, and role (`AuthorizedState`) to handlers.
- `StripSourceDetailsLayer`, `VexrsTelemetryLayer`, and `SecurityEventSink` provide non-leaking error stripping, observability, and structured decision events.
