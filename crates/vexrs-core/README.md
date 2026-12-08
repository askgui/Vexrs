# vexrs-core

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Core domain and boundary types for [Vexrs](https://github.com/askgui/Vexrs):

- `Role`, `Actor`, `Principal`, `ResourceAccess`, and `AuthorizedState`.
- `TenantScope` (fields private; constructed only from `AuthorizedState` or verified job contexts).
- `typed_id!` macro for nominal ID types across layers.
- `SecretString` with redacted `Debug` and `Display`.
- Wire protocol header constants (`PROTOCOL_VERSION`) and common decimal/date/pagination types.
