# vexrs-errors

Typed gRPC error codes and non-leaking public error mapping for [Vexrs](https://github.com/askgui/Vexrs):

- `Code` enum aligned with gRPC / Connect error semantics.
- Runtime support for `#[derive(VexrsError)]`, separating internal log errors (`thiserror::Error`) from safe client messages (`#[public("...")]`).
- Strips internal source metadata (`x-vexrs-source-details-bin`) before returning responses to clients.
