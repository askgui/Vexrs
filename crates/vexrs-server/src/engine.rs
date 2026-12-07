//! Engine-neutral authorization interface (`AuthorizationEngine`, `EngineQuery`, `EngineDecision`).
//!
//! O `vexrs-server` não conhece `cedar-policy`: qualquer motor plugável (ex.: `vexrs-cedar`)
//! implementa [`AuthorizationEngine`]. O [`EngineQuery`] tem campos privados e só pode ser
//! construído dentro de `vexrs-server` a partir do [`AuthorizedState`] e do [`PolicyModel`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tonic::Status;
use vexrs_core::{Actor, AuthorizedState};
use vexrs_policy::{MinRole, PolicyModel, Scope, Surface, Violation};

use crate::auth::BoxFuture;
use crate::events::{Decision, ReasonCode, SecurityEvent, SecurityEventSink};

/// Estágio em que uma consulta ao motor é executada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineQueryStage {
    Gate,
    Resource,
}

impl EngineQueryStage {
    pub fn layer_name(self) -> &'static str {
        match self {
            EngineQueryStage::Gate => "engine:gate",
            EngineQueryStage::Resource => "engine:resource",
        }
    }
}

/// Tipo de credencial derivado exclusivamente do [`AuthorizedState`] verificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineCredential {
    Bearer,
    ApiKey,
    ScopedToken,
    Service,
}

impl EngineCredential {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineCredential::Bearer => "Bearer",
            EngineCredential::ApiKey => "ApiKey",
            EngineCredential::ScopedToken => "ScopedToken",
            EngineCredential::Service => "Service",
        }
    }

    pub fn from_state(state: &AuthorizedState) -> Self {
        match state {
            AuthorizedState::Service { .. } => EngineCredential::Service,
            AuthorizedState::Resource { .. } => EngineCredential::ScopedToken,
            AuthorizedState::Organization { .. } | AuthorizedState::User { .. } => {
                EngineCredential::Bearer
            }
            AuthorizedState::Tenant { actor, .. } => match actor {
                Actor::User(_) => EngineCredential::Bearer,
                Actor::ApiKey { .. } => EngineCredential::ApiKey,
                Actor::ResourceHolder { .. } => EngineCredential::ScopedToken,
                Actor::Service { .. } => EngineCredential::Service,
            },
        }
    }
}

/// Decisão devolvida por um [`AuthorizationEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineDecision {
    Allow { determining: Vec<String> },
    Deny { determining: Vec<String> },
}

/// Erro interno do motor; resulta sempre em negação fechada (`ENGINE_ERROR` / `Internal`).
///
/// A mensagem interna é apenas para diagnóstico interno/local e nunca deve ser enviada ao cliente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineError {
    pub message: String,
}

impl EngineError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EngineError {}

/// Modo de aplicação da decisão do motor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineEnforcement {
    #[default]
    Enforce,
    Shadow,
}

/// Código gRPC devolvido quando uma decisão do motor nega acesso a um recurso.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DenyAs {
    #[default]
    PermissionDenied,
    NotFound,
}

/// Valor tipado de atributo de recurso enviado ao motor de autorização.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceAttrValue {
    String(String),
    Long(i64),
    Bool(bool),
    EntityRef { type_name: String, id: String },
    Set(Vec<ResourceAttrValue>),
    Record(BTreeMap<String, ResourceAttrValue>),
}

/// Mapa tipado de atributos de um recurso de domínio (`PolicyResource` / `CedarResource`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResourceAttrs(BTreeMap<String, ResourceAttrValue>);

impl ResourceAttrs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn string(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.0
            .insert(name.into(), ResourceAttrValue::String(value.into()));
        self
    }

    pub fn long(mut self, name: impl Into<String>, value: i64) -> Self {
        self.0.insert(name.into(), ResourceAttrValue::Long(value));
        self
    }

    pub fn bool(mut self, name: impl Into<String>, value: bool) -> Self {
        self.0.insert(name.into(), ResourceAttrValue::Bool(value));
        self
    }

    pub fn entity_ref(
        mut self,
        name: impl Into<String>,
        type_name: impl Into<String>,
        id: impl Into<String>,
    ) -> Self {
        self.0.insert(
            name.into(),
            ResourceAttrValue::EntityRef {
                type_name: type_name.into(),
                id: id.into(),
            },
        );
        self
    }

    pub fn set(mut self, name: impl Into<String>, values: Vec<ResourceAttrValue>) -> Self {
        self.0.insert(name.into(), ResourceAttrValue::Set(values));
        self
    }

    pub fn record(
        mut self,
        name: impl Into<String>,
        fields: BTreeMap<String, ResourceAttrValue>,
    ) -> Self {
        self.0
            .insert(name.into(), ResourceAttrValue::Record(fields));
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &ResourceAttrValue)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Recurso de domínio autorizável no estágio `RESOURCE`.
pub trait PolicyResource {
    /// Tipo do recurso no schema do motor (ex.: `"App::Note"`).
    const TYPE: &'static str;
    fn id(&self) -> String;
    fn attrs(&self) -> ResourceAttrs;
}

/// Dados de recurso carregados dentro de [`EngineQuery`] (somente leitura para o motor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineResourceData {
    resource_type: String,
    id: String,
    attrs: ResourceAttrs,
}

impl EngineResourceData {
    pub fn resource_type(&self) -> &str {
        &self.resource_type
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn attrs(&self) -> &ResourceAttrs {
        &self.attrs
    }
}

/// Prova em tipo de que o recurso `T` foi autorizado pelo motor para o método atual.
///
/// Código da aplicação não consegue instanciar este tipo diretamente:
/// ```compile_fail
/// use vexrs_server::engine::Allowed;
/// let fake = Allowed("nota".to_string());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed<T>(T);

impl<T> Allowed<T> {
    pub fn inner(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> std::ops::Deref for Allowed<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Erro devolvido por [`AuthzHandle::check`] / [`AuthzHandle::check_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzError {
    Denied { deny_as: DenyAs },
    EngineError,
}

impl fmt::Display for AuthzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthzError::Denied { .. } => f.write_str("operação não permitida"),
            AuthzError::EngineError => f.write_str("internal error"),
        }
    }
}

impl std::error::Error for AuthzError {}

impl From<AuthzError> for Status {
    fn from(err: AuthzError) -> Self {
        match err {
            AuthzError::Denied {
                deny_as: DenyAs::PermissionDenied,
            } => Status::permission_denied("operação não permitida"),
            AuthzError::Denied {
                deny_as: DenyAs::NotFound,
            } => Status::not_found("não encontrado"),
            AuthzError::EngineError => Status::internal("internal error"),
        }
    }
}

/// Consulta opaca passada ao [`AuthorizationEngine`].
///
/// Código fora de `vexrs-server` não consegue instanciar este tipo diretamente:
/// ```compile_fail
/// use vexrs_core::{AuthorizedState, UserId};
/// use vexrs_policy::{Scope, Surface};
/// use vexrs_server::engine::{EngineCredential, EngineQuery, EngineQueryStage};
/// let q = EngineQuery {
///     stage: EngineQueryStage::Gate,
///     method: "app.api.notes.v1.NotesService/ExportNotes".to_string(),
///     state: AuthorizedState::User { user: UserId::from_proto("usr_1").unwrap() },
///     surface: Surface::Api,
///     scope: Scope::User,
///     credential: EngineCredential::Bearer,
///     read_only: false,
///     request_time_secs: 0,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineQuery {
    stage: EngineQueryStage,
    method: String,
    state: AuthorizedState,
    surface: Surface,
    scope: Scope,
    credential: EngineCredential,
    read_only: bool,
    request_time_secs: i64,
    resource: Option<EngineResourceData>,
}

impl EngineQuery {
    pub(crate) fn for_gate(
        method: impl Into<String>,
        state: AuthorizedState,
        surface: Surface,
        scope: Scope,
        read_only: bool,
    ) -> Self {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let credential = EngineCredential::from_state(&state);
        Self {
            stage: EngineQueryStage::Gate,
            method: method.into(),
            state,
            surface,
            scope,
            credential,
            read_only,
            request_time_secs: now_secs,
            resource: None,
        }
    }

    pub(crate) fn for_resource(
        method: impl Into<String>,
        state: AuthorizedState,
        surface: Surface,
        scope: Scope,
        read_only: bool,
        resource: EngineResourceData,
    ) -> Self {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let credential = EngineCredential::from_state(&state);
        Self {
            stage: EngineQueryStage::Resource,
            method: method.into(),
            state,
            surface,
            scope,
            credential,
            read_only,
            request_time_secs: now_secs,
            resource: Some(resource),
        }
    }

    pub fn stage(&self) -> EngineQueryStage {
        self.stage
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn state(&self) -> &AuthorizedState {
        &self.state
    }

    pub fn surface(&self) -> Surface {
        self.surface
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn credential(&self) -> EngineCredential {
        self.credential
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn request_time_secs(&self) -> i64 {
        self.request_time_secs
    }

    pub fn resource(&self) -> Option<&EngineResourceData> {
        self.resource.as_ref()
    }
}

/// Handle opaco para decisão fina por instância no estágio `RESOURCE`.
///
/// Código da aplicação não consegue instanciar este tipo diretamente:
/// ```compile_fail
/// use vexrs_server::engine::AuthzHandle;
/// let h = AuthzHandle {
///     method: "x".to_string(),
/// };
/// ```
#[derive(Clone)]
pub struct AuthzHandle {
    method: String,
    declared_resource_type: String,
    state: AuthorizedState,
    surface: Surface,
    scope: Scope,
    required_role: Option<MinRole>,
    read_only: bool,
    engine: Arc<dyn AuthorizationEngine>,
    event_sink: Arc<dyn SecurityEventSink>,
    emit_allow_events: bool,
    consulted: Arc<AtomicBool>,
    #[cfg(feature = "diagnostics")]
    vexrs: Arc<crate::builder::Vexrs>,
}

/// Adaptador interno para compartilhar um `&dyn SecurityEventSink` ou usar `Vexrs`.
struct SinkRef(Arc<crate::builder::Vexrs>);

impl SecurityEventSink for SinkRef {
    fn emit(&self, event: &SecurityEvent) {
        self.0.event_sink().emit(event);
    }
}

pub(crate) struct AuthzHandleContext {
    pub method: String,
    pub declared_resource_type: String,
    pub state: AuthorizedState,
    pub surface: Surface,
    pub scope: Scope,
    pub required_role: Option<MinRole>,
    pub read_only: bool,
}

impl AuthzHandle {
    pub(crate) fn from_vexrs(
        vexrs: Arc<crate::builder::Vexrs>,
        ctx: AuthzHandleContext,
        consulted: Arc<AtomicBool>,
    ) -> Option<Self> {
        let engine = vexrs.engine()?.clone();
        let emit_allow_events = vexrs.emit_allow_events();
        Some(Self {
            method: ctx.method,
            declared_resource_type: ctx.declared_resource_type,
            state: ctx.state,
            surface: ctx.surface,
            scope: ctx.scope,
            required_role: ctx.required_role,
            read_only: ctx.read_only,
            engine,
            event_sink: Arc::new(SinkRef(vexrs.clone())),
            emit_allow_events,
            consulted,
            #[cfg(feature = "diagnostics")]
            vexrs,
        })
    }

    fn emit_event(
        &self,
        decision: Decision,
        reason_code: Option<ReasonCode>,
        layer: &'static str,
        policy_hash: Option<String>,
        determining: Vec<String>,
    ) {
        let event = SecurityEvent {
            decision,
            reason_code,
            layer,
            method: self.method.clone(),
            surface: Some(self.surface),
            scope: Some(self.scope),
            required_role: self.required_role,
            actor_kind: None,
            actor_id: None,
            tenant_id: None,
            trace_id: None,
            engine_policy_hash: policy_hash,
            engine_determining_policies: determining,
        }
        .with_state(&self.state);
        self.event_sink.emit(&event);
    }

    async fn check_single<R: PolicyResource>(&self, resource: &R) -> Result<(), AuthzError> {
        let policy_hash = self.engine.policy_hash();
        let shadow = self.engine.enforcement() == EngineEnforcement::Shadow;
        let layer = if shadow {
            "engine:shadow"
        } else {
            "engine:resource"
        };

        if R::TYPE != self.declared_resource_type {
            self.emit_event(
                Decision::Deny,
                Some(ReasonCode::EngineError),
                layer,
                policy_hash,
                Vec::new(),
            );
            stage!(
                self.vexrs,
                crate::diagnostics::Stage::EngineResource,
                crate::diagnostics::StageOutcome::Fail
            );
            return Err(AuthzError::EngineError);
        }

        let attrs = resource.attrs();
        let query = EngineQuery::for_resource(
            &self.method,
            self.state.clone(),
            self.surface,
            self.scope,
            self.read_only,
            EngineResourceData {
                resource_type: R::TYPE.to_string(),
                id: resource.id(),
                attrs,
            },
        );

        match self.engine.decide(&query).await {
            Ok(EngineDecision::Allow { determining }) => {
                if self.emit_allow_events {
                    self.emit_event(Decision::Allow, None, layer, policy_hash, determining);
                }
                stage!(
                    self.vexrs,
                    crate::diagnostics::Stage::EngineResource,
                    crate::diagnostics::StageOutcome::Pass
                );
                Ok(())
            }
            Ok(EngineDecision::Deny { determining }) => {
                self.emit_event(
                    Decision::Deny,
                    Some(ReasonCode::EngineDenied),
                    layer,
                    policy_hash,
                    determining,
                );
                if shadow {
                    stage!(
                        self.vexrs,
                        crate::diagnostics::Stage::EngineResource,
                        crate::diagnostics::StageOutcome::Pass
                    );
                    Ok(())
                } else {
                    stage!(
                        self.vexrs,
                        crate::diagnostics::Stage::EngineResource,
                        crate::diagnostics::StageOutcome::Fail
                    );
                    Err(AuthzError::Denied {
                        deny_as: self.engine.resource_deny_as(&self.method),
                    })
                }
            }
            Err(_) => {
                self.emit_event(
                    Decision::Deny,
                    Some(ReasonCode::EngineError),
                    layer,
                    policy_hash,
                    Vec::new(),
                );
                if shadow {
                    stage!(
                        self.vexrs,
                        crate::diagnostics::Stage::EngineResource,
                        crate::diagnostics::StageOutcome::Pass
                    );
                    Ok(())
                } else {
                    stage!(
                        self.vexrs,
                        crate::diagnostics::Stage::EngineResource,
                        crate::diagnostics::StageOutcome::Fail
                    );
                    Err(AuthzError::EngineError)
                }
            }
        }
    }

    /// Autoriza um único recurso para a ação do método atual, devolvendo [`Allowed<R>`].
    pub async fn check<R: PolicyResource + Clone>(
        &self,
        resource: &R,
    ) -> Result<Allowed<R>, AuthzError> {
        self.check_single(resource).await?;
        self.consulted.store(true, Ordering::SeqCst);
        Ok(Allowed(resource.clone()))
    }

    /// Autoriza todos os recursos do lote (v1: tudo ou nada, sem resultado parcial).
    pub async fn check_all<R: PolicyResource + Clone>(
        &self,
        resources: &[R],
    ) -> Result<Vec<Allowed<R>>, AuthzError> {
        let mut allowed = Vec::with_capacity(resources.len());
        for item in resources {
            self.check_single(item).await?;
            allowed.push(Allowed(item.clone()));
        }
        self.consulted.store(true, Ordering::SeqCst);
        Ok(allowed)
    }
}

/// Trait neutro para motores de autorização plugáveis.
pub trait AuthorizationEngine: Send + Sync {
    fn decide<'a>(
        &'a self,
        query: &'a EngineQuery,
    ) -> BoxFuture<'a, Result<EngineDecision, EngineError>>;

    /// Chamado no boot para validar cobertura/schema/políticas (I15/I17).
    fn verify(&self, model: &PolicyModel) -> Result<(), Vec<Violation>>;

    /// Hash SHA-256 (hex) do snapshot de políticas ativo, quando aplicável.
    fn policy_hash(&self) -> Option<String> {
        None
    }

    /// Modo de aplicação (`Enforce` por padrão; `Shadow` registra sem bloquear).
    fn enforcement(&self) -> EngineEnforcement {
        EngineEnforcement::Enforce
    }

    /// Mapeamento de negação para `RESOURCE` (`PermissionDenied` ou `NotFound`).
    fn resource_deny_as(&self, _method: &str) -> DenyAs {
        DenyAs::PermissionDenied
    }
}

impl<T: AuthorizationEngine + ?Sized> AuthorizationEngine for std::sync::Arc<T> {
    fn decide<'a>(
        &'a self,
        query: &'a EngineQuery,
    ) -> BoxFuture<'a, Result<EngineDecision, EngineError>> {
        (**self).decide(query)
    }

    fn verify(&self, model: &PolicyModel) -> Result<(), Vec<Violation>> {
        (**self).verify(model)
    }

    fn policy_hash(&self) -> Option<String> {
        (**self).policy_hash()
    }

    fn enforcement(&self) -> EngineEnforcement {
        (**self).enforcement()
    }

    fn resource_deny_as(&self, method: &str) -> DenyAs {
        (**self).resource_deny_as(method)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_core::{OrganizationId, Role, TenantId, UserId};

    #[test]
    fn credential_mapping_covers_all_authorized_states() {
        let org = OrganizationId::from_proto("org_1").unwrap();
        let ten = TenantId::from_proto("ten_1").unwrap();
        let usr = UserId::from_proto("usr_1").unwrap();

        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Tenant {
                tenant: ten.clone(),
                organization: org.clone(),
                actor: Actor::User(usr.clone()),
                role: Role::Member,
            }),
            EngineCredential::Bearer
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Tenant {
                tenant: ten,
                organization: org.clone(),
                actor: Actor::ApiKey {
                    id: "key_1".to_string()
                },
                role: Role::Member,
            }),
            EngineCredential::ApiKey
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Organization {
                organization: org,
                user: usr.clone(),
                role: Role::Admin,
            }),
            EngineCredential::Bearer
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::User { user: usr }),
            EngineCredential::Bearer
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Resource {
                resource: "doc_1".to_string(),
            }),
            EngineCredential::ScopedToken
        );
        assert_eq!(
            EngineCredential::from_state(&AuthorizedState::Service {
                name: "worker".to_string(),
            }),
            EngineCredential::Service
        );
    }

    #[test]
    fn engine_query_exposes_verified_server_fields() {
        let state = AuthorizedState::User {
            user: UserId::from_proto("usr_1").unwrap(),
        };
        let q = EngineQuery::for_gate(
            "app.api.notes.v1.NotesService/ExportNotes",
            state.clone(),
            Surface::Api,
            Scope::User,
            true,
        );
        assert_eq!(q.stage(), EngineQueryStage::Gate);
        assert_eq!(q.method(), "app.api.notes.v1.NotesService/ExportNotes");
        assert_eq!(q.state(), &state);
        assert_eq!(q.surface(), Surface::Api);
        assert_eq!(q.scope(), Scope::User);
        assert_eq!(q.credential(), EngineCredential::Bearer);
        assert!(q.read_only());
        assert!(q.request_time_secs() > 0);
    }
}
