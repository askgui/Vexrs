# vexrs-errors-derive

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Procedural macro `#[derive(VexrsError)]` for [Vexrs](https://github.com/askgui/Vexrs).

Enforces at compile time that every error enum variant declares `#[code(...)]` and a static literal `#[public("...")]` message (except `#[code(Internal)]`, which always emits a generic message).
