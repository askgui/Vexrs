//! # vexrs-store-postgres
//!
//! Concrete PostgreSQL Row-Level Security (RLS) transaction adapter using `sqlx`
//! and [`TenantScope`] with pure parameterized SQL (zero ORM, zero query builder).

use sqlx::{PgPool, Postgres, Row, Transaction};
use vexrs_core::TenantScope;
use vexrs_store::{PostgresRls, StoreError};

/// Parameterized SQL executed at the start of every scoped transaction.
pub const SET_CONFIG_SQL: &str = "SELECT set_config($1, $2, true), set_config($3, $4, true)";

/// Role privilege verification SQL executed at startup.
pub const VERIFY_ROLE_SQL: &str =
    "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user";

/// Concrete Postgres RLS store backed by a `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresRlsStore {
    pool: PgPool,
    rls: PostgresRls,
}

impl PostgresRlsStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            rls: PostgresRls::default(),
        }
    }

    pub fn with_rls(pool: PgPool, rls: PostgresRls) -> Self {
        Self { pool, rls }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn rls(&self) -> &PostgresRls {
        &self.rls
    }

    /// Refuses startup if the active database role has `SUPERUSER` or `BYPASSRLS`,
    /// because those privileges silently bypass `FORCE ROW LEVEL SECURITY`.
    pub async fn verify_role_is_safe(&self) -> Result<(), StoreError> {
        let row = sqlx::query(VERIFY_ROLE_SQL)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(format!("failed to verify Postgres role: {e}")))?;
        let rolsuper: bool = row
            .try_get("rolsuper")
            .map_err(|e| StoreError::Backend(format!("missing rolsuper column: {e}")))?;
        let rolbypassrls: bool = row
            .try_get("rolbypassrls")
            .map_err(|e| StoreError::Backend(format!("missing rolbypassrls column: {e}")))?;

        if rolsuper || rolbypassrls {
            return Err(StoreError::Backend(
                "refusing to start: database role must not have SUPERUSER or BYPASSRLS".to_string(),
            ));
        }
        Ok(())
    }

    /// Opens an explicit transaction bound to `scope` via transaction-local `set_config`.
    /// Dropping the returned [`PostgresScopedTx`] without calling `commit` rolls back
    /// automatically, preventing tenant state leakage across pooled connections.
    pub async fn begin_scoped<'a>(
        &'a self,
        scope: &'a TenantScope,
    ) -> Result<PostgresScopedTx<'a>, StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StoreError::Backend(format!("failed to begin transaction: {e}")))?;

        let [(org_key, org_val), (ten_key, ten_val)] = self.rls.session_bindings(scope);
        sqlx::query(SET_CONFIG_SQL)
            .bind(org_key)
            .bind(org_val)
            .bind(ten_key)
            .bind(ten_val)
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Backend(format!("failed to bind tenant RLS context: {e}")))?;

        Ok(PostgresScopedTx { scope, tx })
    }
}

/// Active Postgres transaction whose `app.organization_id` and `app.tenant_id`
/// settings are transaction-local (`is_local = true`).
pub struct PostgresScopedTx<'a> {
    scope: &'a TenantScope,
    tx: Transaction<'a, Postgres>,
}

impl<'a> PostgresScopedTx<'a> {
    pub fn scope(&self) -> &TenantScope {
        self.scope
    }

    pub fn tx_mut(&mut self) -> &mut Transaction<'a, Postgres> {
        &mut self.tx
    }

    pub async fn commit(self) -> Result<(), StoreError> {
        self.tx
            .commit()
            .await
            .map_err(|e| StoreError::Backend(format!("failed to commit scoped tx: {e}")))
    }

    pub async fn rollback(self) -> Result<(), StoreError> {
        self.tx
            .rollback()
            .await
            .map_err(|e| StoreError::Backend(format!("failed to rollback scoped tx: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_config_sql_uses_parameterized_local_bindings() {
        assert!(SET_CONFIG_SQL.contains("set_config($1, $2, true)"));
        assert!(SET_CONFIG_SQL.contains("set_config($3, $4, true)"));
        assert!(VERIFY_ROLE_SQL.contains("rolsuper"));
        assert!(VERIFY_ROLE_SQL.contains("rolbypassrls"));
    }
}
