# vexrs-store

Opt-in persistence isolation helpers for [Vexrs](https://github.com/askgui/Vexrs) (no ORM, no query builder).

> **Pre-`v1.0` status:** Provides `TenantScope`-guarded in-memory tables (`InMemoryScopedTable`), `PostgresRls` SQL/DDL statement helpers, and `InMemoryRlsAdapter`. Live Postgres execution via a concrete `sqlx` driver crate is pending integration tests against Postgres.
