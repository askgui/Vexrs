//! # vexrs-store
//!
//! Opt-in persistence isolation helpers.
//! **Not** an ORM or query builder.
//!
//! Oferece:
//! - Reexportação de [`TenantScope`] (só o framework sabe construir via `AuthorizedState`).
//! - [`ScopedRecord<T>`]: escrita em que `organization` e `tenant` vêm exclusivamente do escopo.
//! - [`InMemoryScopedTable<Id, T>`]: repositório escopado que devolve `NotFound` em acessos entre tenants.
//! - [`PostgresRls`] e [`RlsSessionAdapter`]: vínculo de sessão/transação para RLS em Postgres (`SET LOCAL`).

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use vexrs_core::ids::validate_id;
use vexrs_core::{OrganizationId, TenantId};
use vexrs_errors::VexrsError;

pub use vexrs_core::TenantScope;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, thiserror::Error, VexrsError)]
pub enum StoreError {
    #[error("recurso `{0}` não encontrado no escopo")]
    #[code(NotFound)]
    #[public("recurso não encontrado")]
    NotFound(String),

    #[error("identificador SQL inválido: {0}")]
    #[code(InvalidArgument)]
    #[public("identificador inválido")]
    InvalidSqlIdentifier(String),

    #[error("falha interna de sessão/persistência: {0}")]
    #[code(Internal)]
    Backend(String),
}

/// Registro vinculado de forma imutável ao [`TenantScope`] em que foi criado.
/// O cliente/chamador nunca informa `organization` nem `tenant` manualmente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedRecord<T> {
    organization: OrganizationId,
    tenant: TenantId,
    pub data: T,
}

impl<T> ScopedRecord<T> {
    /// Assigns `organization` and `tenant` exclusively from `&TenantScope`.
    pub fn bind(scope: &TenantScope, data: T) -> Self {
        Self {
            organization: scope.organization().clone(),
            tenant: scope.tenant().clone(),
            data,
        }
    }

    pub fn organization(&self) -> &OrganizationId {
        &self.organization
    }

    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }
}

type ScopedRowMap<Id, T> = HashMap<(OrganizationId, TenantId, Id), ScopedRecord<T>>;

/// In-memory table scoped by [`TenantScope`]: every operation requires `&TenantScope`,
/// and cross-tenant lookups return `NotFound`.
#[derive(Debug, Clone)]
pub struct InMemoryScopedTable<Id, T>
where
    Id: Eq + Hash,
{
    rows: Arc<Mutex<ScopedRowMap<Id, T>>>,
}

impl<Id, T> Default for InMemoryScopedTable<Id, T>
where
    Id: Eq + Hash,
{
    fn default() -> Self {
        Self {
            rows: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<Id, T> InMemoryScopedTable<Id, T>
where
    Id: Clone + Eq + Hash + std::fmt::Display,
    T: Clone,
{
    pub fn new() -> Self {
        Self::default()
    }

    /// Insere atribuindo organização e tenant apenas a partir de `scope`.
    pub fn insert(&self, scope: &TenantScope, id: Id, data: T) -> ScopedRecord<T> {
        let rec = ScopedRecord::bind(scope, data);
        self.rows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                (scope.organization().clone(), scope.tenant().clone(), id),
                rec.clone(),
            );
        rec
    }

    pub fn get(&self, scope: &TenantScope, id: &Id) -> Result<ScopedRecord<T>, StoreError> {
        self.rows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(
                scope.organization().clone(),
                scope.tenant().clone(),
                id.clone(),
            ))
            .cloned()
            .ok_or_else(|| StoreError::NotFound(id.to_string()))
    }

    pub fn list(&self, scope: &TenantScope) -> Vec<(Id, ScopedRecord<T>)> {
        self.rows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((o, t, _), _)| o == scope.organization() && t == scope.tenant())
            .map(|((_, _, id), rec)| (id.clone(), rec.clone()))
            .collect()
    }

    pub fn update<F>(
        &self,
        scope: &TenantScope,
        id: &Id,
        mutate: F,
    ) -> Result<ScopedRecord<T>, StoreError>
    where
        F: FnOnce(&mut T),
    {
        let mut guard = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            scope.organization().clone(),
            scope.tenant().clone(),
            id.clone(),
        );
        let rec = guard
            .get_mut(&key)
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        mutate(&mut rec.data);
        Ok(rec.clone())
    }

    pub fn delete(&self, scope: &TenantScope, id: &Id) -> Result<(), StoreError> {
        let removed = self
            .rows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(
                scope.organization().clone(),
                scope.tenant().clone(),
                id.clone(),
            ));
        if removed.is_none() {
            return Err(StoreError::NotFound(id.to_string()));
        }
        Ok(())
    }
}

/// Postgres RLS configuration and safe `set_config` / DDL statement generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresRls {
    pub org_setting: &'static str,
    pub tenant_setting: &'static str,
}

impl Default for PostgresRls {
    fn default() -> Self {
        Self {
            org_setting: "app.organization_id",
            tenant_setting: "app.tenant_id",
        }
    }
}

fn validate_sql_identifier(ident: &str) -> Result<(), StoreError> {
    if ident.is_empty() || ident.len() > 128 {
        return Err(StoreError::InvalidSqlIdentifier(ident.to_string()));
    }
    let valid = ident.split('.').all(|part| {
        let mut chars = part.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    if !valid {
        return Err(StoreError::InvalidSqlIdentifier(ident.to_string()));
    }
    Ok(())
}

impl PostgresRls {
    /// Pares `(setting, valor)` prontos para `set_config($1, $2, true)` parametrizado.
    pub fn session_bindings<'a>(&self, scope: &'a TenantScope) -> [(&'static str, &'a str); 2] {
        [
            (self.org_setting, scope.organization().as_str()),
            (self.tenant_setting, scope.tenant().as_str()),
        ]
    }

    /// Gera os dois `SET LOCAL` para abrir a transação em Postgres.
    /// `OrganizationId` e `TenantId` restringem caracteres a `[A-Za-z0-9_-]`,
    /// eliminando risco de injeção SQL.
    pub fn set_local_statements(&self, scope: &TenantScope) -> Result<[String; 2], StoreError> {
        validate_id(scope.organization().as_str())
            .map_err(|e| StoreError::InvalidSqlIdentifier(e.to_string()))?;
        validate_id(scope.tenant().as_str())
            .map_err(|e| StoreError::InvalidSqlIdentifier(e.to_string()))?;
        Ok([
            format!(
                "SET LOCAL {} = '{}';",
                self.org_setting,
                scope.organization()
            ),
            format!("SET LOCAL {} = '{}';", self.tenant_setting, scope.tenant()),
        ])
    }

    /// Gera o DDL de RLS sugerido para uma tabela multi-tenant em Postgres.
    pub fn table_policy_sql(&self, table: &str) -> Result<String, StoreError> {
        validate_sql_identifier(table)?;
        let policy_name = format!("{}_tenant_isolation", table.replace('.', "_"));
        Ok(format!(
            "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;\n\
             ALTER TABLE {table} FORCE ROW LEVEL SECURITY;\n\
             DROP POLICY IF EXISTS {policy_name} ON {table};\n\
             CREATE POLICY {policy_name} ON {table}\n\
             \x20 USING (\n\
             \x20   organization_id = current_setting('{org}', true)\n\
             \x20   AND tenant_id = current_setting('{ten}', true)\n\
             \x20 )\n\
             \x20 WITH CHECK (\n\
             \x20   organization_id = current_setting('{org}', true)\n\
             \x20   AND tenant_id = current_setting('{ten}', true)\n\
             \x20 );\n",
            table = table,
            policy_name = policy_name,
            org = self.org_setting,
            ten = self.tenant_setting,
        ))
    }
}

pub trait ScopedSession: Send + Sync {
    fn scope(&self) -> &TenantScope;
    fn applied_statements(&self) -> &[String];
}

pub trait RlsSessionAdapter: Send + Sync {
    fn begin_scoped<'a>(
        &'a self,
        scope: &'a TenantScope,
    ) -> BoxFuture<'a, Result<Box<dyn ScopedSession>, StoreError>>;
}

pub struct MemoryScopedSession {
    scope: TenantScope,
    statements: Vec<String>,
}

impl ScopedSession for MemoryScopedSession {
    fn scope(&self) -> &TenantScope {
        &self.scope
    }

    fn applied_statements(&self) -> &[String] {
        &self.statements
    }
}

pub type OpenedRlsSession = (OrganizationId, TenantId, Vec<String>);

#[derive(Debug, Default, Clone)]
pub struct InMemoryRlsAdapter {
    pub rls: PostgresRls,
    pub opened_sessions: Arc<Mutex<Vec<OpenedRlsSession>>>,
}

impl RlsSessionAdapter for InMemoryRlsAdapter {
    fn begin_scoped<'a>(
        &'a self,
        scope: &'a TenantScope,
    ) -> BoxFuture<'a, Result<Box<dyn ScopedSession>, StoreError>> {
        Box::pin(async move {
            let stmts = self.rls.set_local_statements(scope)?.to_vec();
            self.opened_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((
                scope.organization().clone(),
                scope.tenant().clone(),
                stmts.clone(),
            ));
            Ok(Box::new(MemoryScopedSession {
                scope: scope.clone(),
                statements: stmts,
            }) as Box<dyn ScopedSession>)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_core::{Actor, AuthorizedState, Role, UserId};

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

    #[test]
    fn scoped_table_assigns_tenant_from_scope_and_isolates_cross_tenant() {
        let table: InMemoryScopedTable<String, String> = InMemoryScopedTable::new();
        let acme = make_scope("acme", "prod");
        let globex = make_scope("globex", "prod");

        let rec = table.insert(&acme, "note_1".into(), "Segredo Acme".into());
        assert_eq!(rec.organization().as_str(), "acme");
        assert_eq!(rec.tenant().as_str(), "prod");

        assert!(table.get(&acme, &"note_1".into()).is_ok());

        // Same tenant slug ("prod") under a different organization -> NotFound.
        let err = table.get(&globex, &"note_1".into()).unwrap_err();
        assert_eq!(err.code(), vexrs_errors::Code::NotFound);

        let upd = table.update(&globex, &"note_1".into(), |v| *v = "hack".into());
        assert_eq!(upd.unwrap_err().code(), vexrs_errors::Code::NotFound);

        let del = table.delete(&globex, &"note_1".into());
        assert_eq!(del.unwrap_err().code(), vexrs_errors::Code::NotFound);
    }

    #[test]
    fn postgres_rls_generates_set_local_and_validates_table_identifier() {
        let rls = PostgresRls::default();
        let scope = make_scope("acme", "prod");

        let stmts = rls.set_local_statements(&scope).unwrap();
        assert_eq!(stmts[0], "SET LOCAL app.organization_id = 'acme';");
        assert_eq!(stmts[1], "SET LOCAL app.tenant_id = 'prod';");

        let sql = rls.table_policy_sql("public.notes").unwrap();
        assert!(sql.contains("ENABLE ROW LEVEL SECURITY"));
        assert!(sql.contains("FORCE ROW LEVEL SECURITY"));
        assert!(sql.contains("current_setting('app.tenant_id', true)"));

        // Identificador inválido/injeção deve falhar antes de gerar DDL.
        let bad = rls.table_policy_sql("notes; DROP TABLE users;--");
        assert!(matches!(bad, Err(StoreError::InvalidSqlIdentifier(_))));
    }

    #[tokio::test]
    async fn rls_session_adapter_records_local_statements() {
        let adapter = InMemoryRlsAdapter::default();
        let scope = make_scope("acme", "staging");
        let session = adapter.begin_scoped(&scope).await.unwrap();
        assert_eq!(session.scope().tenant().as_str(), "staging");
        assert_eq!(session.applied_statements().len(), 2);
        assert_eq!(adapter.opened_sessions.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn scoped_table_and_rls_adapter_recover_from_poisoned_mutex() {
        let table: InMemoryScopedTable<String, String> = InMemoryScopedTable::new();
        let acme = make_scope("acme", "prod");
        table.insert(&acme, "note_1".into(), "ok".into());

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = table.update(&acme, &"note_1".into(), |_| panic!("boom"));
        }));
        assert!(table.get(&acme, &"note_1".into()).is_ok());
        assert_eq!(table.list(&acme).len(), 1);
        assert!(table.delete(&acme, &"note_1".into()).is_ok());

        let adapter = InMemoryRlsAdapter::default();
        let cloned = adapter.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.opened_sessions.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(adapter.begin_scoped(&acme).await.is_ok());
    }
}
