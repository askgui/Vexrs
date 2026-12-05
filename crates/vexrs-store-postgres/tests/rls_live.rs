//! Adversarial RLS integration tests against a live PostgreSQL instance.
//!
//! Set `VEXRS_TEST_POSTGRES_URL` (superuser admin URL used only for test setup)
//! to run against live Postgres (e.g. `postgres://postgres:postgres@127.0.0.1:55432/vexrs_test`).

use sqlx::postgres::PgPoolOptions;
use sqlx::Row;
use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, TenantScope, UserId};
use vexrs_store::{PostgresRls, StoreError};
use vexrs_store_postgres::PostgresRlsStore;

fn make_scope(org: &str, tenant: &str) -> TenantScope {
    AuthorizedState::Tenant {
        organization: OrganizationId::from_proto(org).unwrap(),
        tenant: TenantId::from_proto(tenant).unwrap(),
        actor: Actor::User(UserId::from_proto("usr_1").unwrap()),
        role: Role::Member,
    }
    .tenant_scope()
    .unwrap()
}

#[tokio::test]
async fn live_postgres_rls_enforces_cross_tenant_isolation_and_role_safety() {
    let Ok(admin_url) = std::env::var("VEXRS_TEST_POSTGRES_URL") else {
        eprintln!("skipping live Postgres RLS test: VEXRS_TEST_POSTGRES_URL is not set");
        return;
    };

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect admin Postgres");

    // 1. Superuser must be rejected by verify_role_is_safe().
    let admin_store = PostgresRlsStore::new(admin_pool.clone());
    let err = admin_store.verify_role_is_safe().await.unwrap_err();
    assert!(
        matches!(err, StoreError::Backend(_)),
        "expected superuser role to fail safety check, got: {err:?}"
    );

    // Provision non-privileged application role and multi-tenant table with RLS.
    sqlx::raw_sql(
        r#"
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vexrs_app_test') THEN
                CREATE ROLE vexrs_app_test LOGIN PASSWORD 'vexrs_app_pw'
                    NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
            END IF;
        END
        $$;

        DROP TABLE IF EXISTS rls_notes_test;
        CREATE TABLE rls_notes_test (
            id              text PRIMARY KEY,
            organization_id text NOT NULL,
            tenant_id       text NOT NULL,
            title           text NOT NULL,
            CHECK (organization_id <> '' AND tenant_id <> '')
        );
        GRANT SELECT, INSERT, UPDATE, DELETE ON rls_notes_test TO vexrs_app_test;
        "#,
    )
    .execute(&admin_pool)
    .await
    .expect("setup schema and role");

    let rls_sql = PostgresRls::default()
        .table_policy_sql("rls_notes_test")
        .expect("valid table policy sql");
    sqlx::raw_sql(&rls_sql)
        .execute(&admin_pool)
        .await
        .expect("apply RLS policy");

    // Build app URL by swapping credentials to vexrs_app_test:vexrs_app_pw.
    let app_url = admin_url.replacen("postgres:postgres@", "vexrs_app_test:vexrs_app_pw@", 1);
    // Single-connection pool intentionally tests connection reuse without context leakage.
    let app_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&app_url)
        .await
        .expect("connect app Postgres");

    let app_store = PostgresRlsStore::new(app_pool.clone());
    app_store
        .verify_role_is_safe()
        .await
        .expect("non-privileged app role must pass verify_role_is_safe");

    let acme = make_scope("acme", "prod");
    let globex = make_scope("globex", "prod");

    // 2. Tenant A inserts a row inside its scoped transaction.
    {
        let mut tx = app_store.begin_scoped(&acme).await.unwrap();
        sqlx::query("INSERT INTO rls_notes_test (id, organization_id, tenant_id, title) VALUES ($1, $2, $3, $4)")
            .bind("note_acme_1")
            .bind(acme.organization().as_str())
            .bind(acme.tenant().as_str())
            .bind("Acme Secret")
            .execute(&mut **tx.tx_mut())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // 3. Tenant B runs SELECT WITHOUT a WHERE clause: RLS returns 0 rows.
    {
        let mut tx = app_store.begin_scoped(&globex).await.unwrap();
        let rows = sqlx::query("SELECT id FROM rls_notes_test")
            .fetch_all(&mut **tx.tx_mut())
            .await
            .unwrap();
        assert!(rows.is_empty(), "Tenant B must not see Tenant A rows");

        // 4. Tenant B attempts UPDATE/DELETE without WHERE: 0 rows affected.
        let upd = sqlx::query("UPDATE rls_notes_test SET title = 'pwned'")
            .execute(&mut **tx.tx_mut())
            .await
            .unwrap();
        assert_eq!(upd.rows_affected(), 0);

        let del = sqlx::query("DELETE FROM rls_notes_test")
            .execute(&mut **tx.tx_mut())
            .await
            .unwrap();
        assert_eq!(del.rows_affected(), 0);

        // 5. Tenant B attempts spoofed INSERT targeting Tenant A: rejected by WITH CHECK.
        let spoof = sqlx::query(
            "INSERT INTO rls_notes_test (id, organization_id, tenant_id, title) VALUES ('note_spoof', 'acme', 'prod', 'spoof')",
        )
        .execute(&mut **tx.tx_mut())
        .await;
        assert!(
            spoof.is_err(),
            "RLS WITH CHECK must reject cross-tenant INSERT"
        );
    }

    // 6. Connection reuse after rollback: unscoped query on the same single pooled connection sees 0 rows.
    let unscoped_rows = sqlx::query("SELECT id FROM rls_notes_test")
        .fetch_all(&app_pool)
        .await
        .unwrap();
    assert!(
        unscoped_rows.is_empty(),
        "unscoped connection reuse must not retain prior tenant context"
    );

    // 7. Unscoped insert with empty tenant fails CHECK constraint or RLS policy.
    let empty_insert = sqlx::query(
        "INSERT INTO rls_notes_test (id, organization_id, tenant_id, title) VALUES ('note_empty', '', '', 'bad')",
    )
    .execute(&app_pool)
    .await;
    assert!(empty_insert.is_err());

    // 8. Tenant A still sees its intact note.
    {
        let mut tx = app_store.begin_scoped(&acme).await.unwrap();
        let row = sqlx::query("SELECT title FROM rls_notes_test WHERE id = $1")
            .bind("note_acme_1")
            .fetch_one(&mut **tx.tx_mut())
            .await
            .unwrap();
        let title: String = row.try_get("title").unwrap();
        assert_eq!(title, "Acme Secret");
    }
}
