# vexrs-core

Core domain and boundary types for [Vexrs](https://github.com/askgui/Vexrs):

- `Role`, `Actor`, `Principal`, `ResourceAccess`, and `AuthorizedState`.
- `TenantScope` (fields private; constructed only from `AuthorizedState` or verified job contexts).
- `typed_id!` macro for nominal ID types across layers.
- `SecretString` with redacted `Debug` and `Display`.
- Wire protocol header constants (`PROTOCOL_VERSION`) and common decimal/date/pagination types.
