# vexrs-errors

> **Pré-lançamento (`0.0.x`).** Esta versão reserva o nome do crate. A API é instável e
> pode mudar sem aviso até a `v1.0`. Veja o [repositório](https://github.com/askgui/Vexrs).

Typed gRPC error codes and non-leaking public error mapping for [Vexrs](https://github.com/askgui/Vexrs):

- `Code` enum aligned with gRPC / Connect error semantics.
- Runtime support for `#[derive(VexrsError)]`, separating internal log errors (`thiserror::Error`) from safe client messages (`#[public("...")]`).
- Strips internal source metadata (`x-vexrs-source-details-bin`) before returning responses to clients.
