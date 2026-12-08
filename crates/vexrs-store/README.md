# vexrs-store

> **Pre-release (`0.1.0`).** The API is unstable and may change without notice until `v1.0`. See the [repository](https://github.com/askgui/Vexrs).

Opt-in persistence isolation helpers for [Vexrs](https://github.com/askgui/Vexrs) (no ORM, no query builder).

> **Pre-`v1.0` status:** Provides `TenantScope`-guarded in-memory tables (`InMemoryScopedTable`), `PostgresRls` SQL/DDL statement helpers, and `InMemoryRlsAdapter`. Live Postgres execution is provided by the companion `vexrs-store-postgres` crate.
