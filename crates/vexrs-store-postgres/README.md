# vexrs-store-postgres

Concrete PostgreSQL Row-Level Security (RLS) transaction adapter for [Vexrs](https://github.com/askgui/Vexrs), built on `sqlx` with pure parameterized SQL (no ORM, no query builder).

- `PostgresRlsStore::verify_role_is_safe()`: refuses startup if `current_user` has `SUPERUSER` or `BYPASSRLS`.
- `PostgresRlsStore::begin_scoped(&TenantScope)`: opens a transaction and executes parameterized `SELECT set_config($1, $2, true), set_config($3, $4, true)` so tenant context never leaks across pooled connections.
