# vexrs-build

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

`build.rs` helper for [Vexrs](https://github.com/askgui/Vexrs).

- Requires `protoc >= 3.15` in `PATH` (or `PROTOC`).
- Compiles `proto3` files while preserving raw `FileDescriptorSet` bytes (`DESCRIPTOR_BYTES`) so custom policy extensions are not dropped by `prost_types`.
- Rejects unresolved request types (`UnresolvedRequestType`), missing `package` declarations, and `proto2` files, and runs static policy invariants at compile time.
