# vexrs-core

> **Pré-lançamento (`0.0.x`).** Esta versão reserva o nome do crate. A API é instável e
> pode mudar sem aviso até a `v1.0`. Veja o [repositório](https://github.com/askgui/Vexrs).

Core domain and boundary types for [Vexrs](https://github.com/askgui/Vexrs):

- `Role`, `Actor`, `Principal`, `ResourceAccess`, and `AuthorizedState`.
- `TenantScope` (fields private; constructed only from `AuthorizedState` or verified job contexts).
- `typed_id!` macro for nominal ID types across layers.
- `SecretString` with redacted `Debug` and `Display`.
- Wire protocol header constants (`PROTOCOL_VERSION`) and common decimal/date/pagination types.
