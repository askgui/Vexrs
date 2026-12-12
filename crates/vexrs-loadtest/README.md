# vexrs-loadtest

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Policy-aware load testing engine for [Vexrs](https://github.com/askgui/Vexrs) (`vexrs loadtest`).

- Generates `loadtest.toml` from `.proto` exposure rules (`init`) and validates journeys, roles, body identity rules, and rate-limit saturation before sending traffic (`plan`).
- Runs closed-loop virtual users over gRPC (HTTP/2 h2c) and gRPC-Web (HTTP/1.1), separating gate `ResourceExhausted` shedding from capacity failures and treating security regressions under concurrency (`DeniedAccessSucceeded`, `ExistenceLeak`, `ReplayMiss`) as zero-tolerance failures.
- Invalidates results automatically when client generator lag exceeds `max_client_lag_ms`.
