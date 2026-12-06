# vexrs-errors-derive

> **Pré-lançamento (`0.0.x`).** Esta versão reserva o nome do crate. A API é instável e
> pode mudar sem aviso até a `v1.0`. Veja o [repositório](https://github.com/askgui/Vexrs).

Procedural macro `#[derive(VexrsError)]` for [Vexrs](https://github.com/askgui/Vexrs).

Enforces at compile time that every error enum variant declares `#[code(...)]` and a static literal `#[public("...")]` message (except `#[code(Internal)]`, which always emits a generic message).
