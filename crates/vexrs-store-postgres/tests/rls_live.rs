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

// D-006: RLS desligado no teste live gera `StoreLeak`; sem VEXRS_TEST_POSTGRES_URL,
// registra a variante de store como "não executada" sem falhar e sem #[ignore].
#[tokio::test]
async fn prove_isolation_detects_store_leak_when_rls_disabled_or_reports_not_executed() {
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http::{Request, Response};
    use http_body_util::{BodyExt, Full};
    use tower_service::Service;
    use vexrs_core::AuthorizedState;
    use vexrs_policy::demo;
    use vexrs_server::BoxFuture;
    use vexrs_testing::{
        IsolationOptions, LeakKind, SeededIds, StoreIsolationProbe, StoreProbeStatus,
        TenantFixture, TenantSeeder, TestApp,
    };

    struct NoopSeeder;
    impl<S: Send + Sync> TenantSeeder<S> for NoopSeeder {
        fn seed<'a>(
            &'a self,
            _app: &'a TestApp<S>,
            _tenant: &'a TenantFixture,
            _canary: &'a str,
        ) -> BoxFuture<'a, SeededIds> {
            Box::pin(async move { SeededIds::new() })
        }
    }

    let Ok(admin_url) = std::env::var("VEXRS_TEST_POSTGRES_URL") else {
        let app = TestApp::with_model(demo::valid_model()).unwrap();
        let report = app
            .prove_isolation(&NoopSeeder, &IsolationOptions::default())
            .await;
        assert!(report
            .store_status
            .iter()
            .all(|(_, st)| matches!(st, StoreProbeStatus::NotExecuted { .. })));
        let rendered = report.to_string();
        assert!(rendered.contains("não executada"), "{}", rendered);
        return;
    };

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect admin Postgres");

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

        DROP TABLE IF EXISTS rls_leak_test;
        CREATE TABLE rls_leak_test (
            id              text PRIMARY KEY,
            organization_id text NOT NULL,
            tenant_id       text NOT NULL,
            title           text NOT NULL
        );
        ALTER TABLE rls_leak_test DISABLE ROW LEVEL SECURITY;
        GRANT SELECT, INSERT, UPDATE, DELETE ON rls_leak_test TO vexrs_app_test;
        "#,
    )
    .execute(&admin_pool)
    .await
    .expect("setup unisolated table");

    let app_url = admin_url.replacen("postgres:postgres@", "vexrs_app_test:vexrs_app_pw@", 1);
    let app_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&app_url)
        .await
        .expect("connect app Postgres");
    let app_store = PostgresRlsStore::new(app_pool);

    #[derive(Clone)]
    struct PgNotesSvc {
        store: PostgresRlsStore,
    }

    impl Service<Request<tonic::body::Body>> for PgNotesSvc {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
            let store = self.store.clone();
            let path = req.uri().path().to_string();
            let scope = req
                .extensions()
                .get::<AuthorizedState>()
                .and_then(|s| s.tenant_scope().ok());
            Box::pin(async move {
                let body_bytes = req
                    .into_body()
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                let Some(scope) = scope else {
                    return Ok(Response::builder()
                        .status(http::StatusCode::OK)
                        .header("grpc-status", "7")
                        .body(tonic::body::Body::empty())
                        .unwrap());
                };
                if path.ends_with("/CreateNote") {
                    let title = String::from_utf8_lossy(&body_bytes).into_owned();
                    let mut tx = store.begin_scoped(&scope).await.unwrap();
                    sqlx::query(
                        "INSERT INTO rls_leak_test (id, organization_id, tenant_id, title) VALUES ($1, $2, $3, $4)",
                    )
                    .bind(&title)
                    .bind(scope.organization().as_str())
                    .bind(scope.tenant().as_str())
                    .bind(&title)
                    .execute(&mut **tx.tx_mut())
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                    return Ok(Response::builder()
                        .status(http::StatusCode::OK)
                        .header("grpc-status", "0")
                        .body(tonic::body::Body::empty())
                        .unwrap());
                }
                if path.ends_with("/ListNotes") {
                    let mut tx = store.begin_scoped(&scope).await.unwrap();
                    let rows = sqlx::query("SELECT title FROM rls_leak_test")
                        .fetch_all(&mut **tx.tx_mut())
                        .await
                        .unwrap();
                    let joined: Vec<String> = rows
                        .iter()
                        .map(|r| r.try_get::<String, _>("title").unwrap())
                        .collect();
                    return Ok(Response::builder()
                        .status(http::StatusCode::OK)
                        .header("grpc-status", "0")
                        .body(tonic::body::Body::new(
                            Full::new(Bytes::from(joined.join("\n")))
                                .map_err(|never: Infallible| -> tonic::Status { match never {} }),
                        ))
                        .unwrap());
                }
                Ok(Response::builder()
                    .status(http::StatusCode::OK)
                    .header("grpc-status", "5")
                    .body(tonic::body::Body::empty())
                    .unwrap())
            })
        }
    }

    struct PgSeeder;
    impl TenantSeeder<PgNotesSvc> for PgSeeder {
        fn seed<'a>(
            &'a self,
            app: &'a TestApp<PgNotesSvc>,
            tenant: &'a TenantFixture,
            canary: &'a str,
        ) -> BoxFuture<'a, SeededIds> {
            Box::pin(async move {
                app.call("app.api.notes.v1.NotesService/CreateNote")
                    .with_identity(tenant.user(Role::Member))
                    .body(canary.as_bytes().to_vec())
                    .send()
                    .await
                    .assert_code(vexrs_errors::Code::Ok);
                SeededIds::new()
            })
        }
    }

    struct PgProbe(PostgresRlsStore);
    impl StoreIsolationProbe for PgProbe {
        fn check_canary<'a>(
            &'a self,
            scope_b: &'a TenantScope,
            canary_a: &'a str,
        ) -> BoxFuture<'a, StoreProbeStatus> {
            Box::pin(async move {
                let mut tx = self.0.begin_scoped(scope_b).await.unwrap();
                let rows = sqlx::query("SELECT title FROM rls_leak_test WHERE title = $1")
                    .bind(canary_a)
                    .fetch_all(&mut **tx.tx_mut())
                    .await
                    .unwrap();
                StoreProbeStatus::Executed {
                    canary_found: !rows.is_empty(),
                }
            })
        }
    }

    let app = TestApp::with_model_and_service(
        demo::valid_model(),
        PgNotesSvc {
            store: app_store.clone(),
        },
    )
    .unwrap();
    let opts = IsolationOptions {
        store_probe: Some(Arc::new(PgProbe(app_store))),
        ..IsolationOptions::default()
    };
    let report = app.prove_isolation(&PgSeeder, &opts).await;
    assert!(!report.is_clean(), "{}", report);
    assert!(
        report.leaks.iter().any(|l| l.kind == LeakKind::StoreLeak),
        "{}",
        report
    );
}
