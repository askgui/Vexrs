# vexrs-errors

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Typed gRPC error codes and non-leaking public error mapping for [Vexrs](https://github.com/askgui/Vexrs):

- `Code` enum aligned with gRPC / Connect error semantics.
- Runtime support for `#[derive(VexrsError)]`, separating internal log errors (`thiserror::Error`) from safe client messages (`#[public("...")]`).
- Strips internal source metadata (`x-vexrs-source-details-bin`) before returning responses to clients.
