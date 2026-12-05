# vexrs-errors-derive

Procedural macro `#[derive(VexrsError)]` for [Vexrs](https://github.com/askgui/Vexrs).

Enforces at compile time that every error enum variant declares `#[code(...)]` and a static literal `#[public("...")]` message (except `#[code(Internal)]`, which always emits a generic message).
