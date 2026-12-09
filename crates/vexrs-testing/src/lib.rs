//! # vexrs-testing
//!
//! Security test harness running requests through the real `vexrs-server` pipeline.
//!
//! - [`TestApp`]: executes live requests through `VexrsGateLayer` and `StripSourceDetailsLayer`.
//! - [`TestApp::sweep_policy`]: automated policy sweep across all registered methods.
//! - [`TestApp::sweep`]: collecting sweep that checks every probe against `explain` and
//!   returns a [`SweepReport`] (ADR 032, phase 1).
//! - [`SecurityEventsView`]: decision event inspection and secret-leak checks.
//! - [`TestResponse`]: assertions (`assert_code`, `assert_replayed`, `assert_rate_limited`).

use std::convert::Infallible;
use std::future::Ready;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response};
use http_body_util::{BodyExt, Full};
use tower_layer::Layer;
use tower_service::Service;
use vexrs_core::{
    headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, TenantScope, UserId,
};
use vexrs_errors::Code;
use vexrs_policy::{
    explain, ApiKeyAccess, Auth, ExplainRequest, ExplainResult, MethodPolicy, MinRole, PolicyModel,
    Scope, Surface,
};
use vexrs_server::{
    AuthError, Authenticator, AuthorizationEngine, BoxFuture, BuildError, ContextResolver,
    CredentialKind, HeaderView, Principal, ReasonCode, RequestedContext, SecurityEvent,
    SecurityEventSink, StageRecord, StageRecorder, StripSourceDetailsLayer,
    StripSourceDetailsService, Vexrs, VexrsBuilder, VexrsGateLayer, VexrsGateService,
};

#[cfg(feature = "conformance")]
pub mod conformance;
mod isolation;
mod mutate;
mod sweep;

pub use isolation::{
    IsolationCell, IsolationLeak, IsolationOptions, IsolationReport, LeakChannel, LeakKind,
    SeededIds, StoreIsolationProbe, StoreProbeStatus, TenantSeeder,
};
pub use mutate::{mutate, MutationDesc, MutationReport};
pub use sweep::{
    classify, first_divergent_stage, ContextValue, Counterfactual, CounterfactualBudget,
    CounterfactualStatus, CredentialValue, Culprit, Dimension, DimensionValue, Finding,
    IdempotencyValue, MembershipValue, Note, Probe, ReasonCheck, SweepCell, SweepOptions,
    SweepReport,
};
pub use vexrs_server::{Stage, StageOutcome};

/// Organization roles from lowest to highest, used for insufficient-role sweep checks.
pub fn org_roles() -> [Role; 2] {
    [Role::Member, Role::Admin]
}

fn code_from_grpc_i32(raw: i32) -> Code {
    match raw {
        0 => Code::Ok,
        1 => Code::Cancelled,
        2 => Code::Unknown,
        3 => Code::InvalidArgument,
        4 => Code::DeadlineExceeded,
        5 => Code::NotFound,
        6 => Code::AlreadyExists,
        7 => Code::PermissionDenied,
        8 => Code::ResourceExhausted,
        9 => Code::FailedPrecondition,
        10 => Code::Aborted,
        11 => Code::OutOfRange,
        12 => Code::Unimplemented,
        13 => Code::Internal,
        14 => Code::Unavailable,
        15 => Code::DataLoss,
        16 => Code::Unauthenticated,
        _ => Code::Unknown,
    }
}

/// Resposta capturada do pipeline real, com asserções ergonômicas.
pub struct TestResponse {
    pub status: http::StatusCode,
    pub headers: HeaderMap,
    trailers: HeaderMap,
    body: Vec<u8>,
    domain_origin: Option<&'static str>,
}

impl TestResponse {
    /// Corpo bruto capturado da resposta do pipeline.
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    /// Trailers gRPC capturados da resposta.
    pub fn trailers(&self) -> &HeaderMap {
        &self.trailers
    }

    /// Origem interna de domínio capturada por `StripSourceDetailsLayer` antes do cliente.
    pub fn domain_origin(&self) -> Option<&'static str> {
        self.domain_origin
    }

    pub fn code(&self) -> Code {
        match self
            .headers
            .get("grpc-status")
            .or_else(|| self.trailers.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok())
        {
            Some(n) => code_from_grpc_i32(n),
            None if self.status.is_success() => Code::Ok,
            None => Code::Unknown,
        }
    }

    pub fn is_replayed(&self) -> bool {
        self.headers
            .get(headers::IDEMPOTENT_REPLAY)
            .and_then(|v| v.to_str().ok())
            == Some("true")
    }

    pub fn retry_after(&self) -> Option<&str> {
        self.headers
            .get(headers::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
    }

    pub fn has_source_details(&self) -> bool {
        self.headers.contains_key(headers::SOURCE_DETAILS_BIN)
            || self.trailers.contains_key(headers::SOURCE_DETAILS_BIN)
    }

    pub fn assert_code(&self, expected: Code) -> &Self {
        assert_eq!(
            self.code(),
            expected,
            "código gRPC esperado {:?}, obtido {:?} (headers: {:?})",
            expected,
            self.code(),
            self.headers
        );
        self
    }

    pub fn assert_replayed(&self) -> &Self {
        assert!(
            self.is_replayed(),
            "esperado header `{}` = true (headers: {:?})",
            headers::IDEMPOTENT_REPLAY,
            self.headers
        );
        self
    }

    pub fn assert_rate_limited(&self) -> &Self {
        self.assert_code(Code::ResourceExhausted);
        assert!(
            self.retry_after().is_some(),
            "esperado header `{}` em ResourceExhausted",
            headers::RETRY_AFTER
        );
        self
    }
}

/// Divergência registrada no modo sombra (`engine:shadow`), agrupada por método e política.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowDisagreement {
    pub method: String,
    pub policy: String,
    pub reason_code: Option<ReasonCode>,
    pub count: usize,
}

#[derive(Clone, Default)]
pub struct SecurityEventsView {
    events: Arc<Mutex<Vec<SecurityEvent>>>,
}

impl SecurityEventsView {
    pub fn events(&self) -> Vec<SecurityEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn clear(&self) {
        self.events.lock().unwrap().clear();
    }

    pub fn assert_denied(&self, reason: ReasonCode) {
        let guard = self.events.lock().unwrap();
        assert!(
            guard.iter().any(|e| e.reason_code == Some(reason)),
            "nenhum evento de negação com reason_code {:?}; eventos: {:?}",
            reason,
            *guard
        );
    }

    pub fn assert_engine_denied(&self, reason: ReasonCode) {
        let guard = self.events.lock().unwrap();
        assert!(
            guard
                .iter()
                .any(|e| e.layer.starts_with("engine:") && e.reason_code == Some(reason)),
            "nenhum evento de negação do motor com reason_code {:?}; eventos: {:?}",
            reason,
            *guard
        );
    }

    pub fn assert_engine_consulted(&self) {
        let guard = self.events.lock().unwrap();
        assert!(
            guard.iter().any(|e| {
                e.layer == "engine:gate"
                    || e.layer == "engine:resource"
                    || e.layer == "engine:shadow"
            }),
            "esperado ao menos uma consulta registrada ao motor; eventos: {:?}",
            *guard
        );
    }

    pub fn assert_no_secrets(&self, secrets: &[&str]) {
        let guard = self.events.lock().unwrap();
        for ev in guard.iter() {
            let debug = format!("{:?}", ev);
            for secret in secrets {
                assert!(
                    !debug.contains(secret),
                    "segredo `{}` vazou no evento de segurança: {:?}",
                    secret,
                    ev
                );
            }
        }
    }

    /// Agrupa eventos `engine:shadow` cuja decisão diverge do caminho efetivo
    /// (ex.: shadow negou enquanto a chamada seguiu adiante), por método e política determinante.
    pub fn shadow_disagreements(&self) -> Vec<ShadowDisagreement> {
        use std::collections::BTreeMap;
        use vexrs_server::Decision;

        type ShadowKey = (String, String, Option<&'static str>);
        let guard = self.events.lock().unwrap();
        let mut grouped: BTreeMap<ShadowKey, (Option<ReasonCode>, usize)> = BTreeMap::new();

        for ev in guard.iter() {
            if ev.layer != "engine:shadow" || ev.decision != Decision::Deny {
                continue;
            }
            let reason_key = ev.reason_code.map(ReasonCode::as_str);
            if ev.engine_determining_policies.is_empty() {
                let entry = grouped
                    .entry((
                        ev.method.clone(),
                        "<sem política determinante>".to_string(),
                        reason_key,
                    ))
                    .or_insert((ev.reason_code, 0));
                entry.1 += 1;
            } else {
                for pol in &ev.engine_determining_policies {
                    let entry = grouped
                        .entry((ev.method.clone(), pol.clone(), reason_key))
                        .or_insert((ev.reason_code, 0));
                    entry.1 += 1;
                }
            }
        }

        grouped
            .into_iter()
            .map(
                |((method, policy, _), (reason_code, count))| ShadowDisagreement {
                    method,
                    policy,
                    reason_code,
                    count,
                },
            )
            .collect()
    }
}

struct CollectingSink(Arc<Mutex<Vec<SecurityEvent>>>);

impl SecurityEventSink for CollectingSink {
    fn emit(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

struct CollectingStageRecorder(Arc<Mutex<Vec<StageRecord>>>);

impl StageRecorder for CollectingStageRecorder {
    fn record(&self, rec: StageRecord) {
        self.0.lock().unwrap().push(rec);
    }
}

#[derive(Debug, Clone)]
pub struct MethodEntry {
    pub full_name: String,
    pub surface: Surface,
    pub scope: Scope,
    pub policy: MethodPolicy,
}

#[derive(Debug, Clone)]
pub enum TestIdentity {
    Anonymous,
    Bearer {
        token: String,
        context: Option<String>,
    },
    ApiKey {
        key: String,
        context: Option<String>,
    },
    ScopedToken {
        token: String,
    },
    Conflict {
        token: String,
        api_key: String,
        context: Option<String>,
    },
}

/// Serviço mínimo de eco para varredura quando o teste não fornece um router real.
#[derive(Clone, Default)]
pub struct OkService;

impl Service<Request<tonic::body::Body>> for OkService {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Ready<Result<Response<tonic::body::Body>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<tonic::body::Body>) -> Self::Future {
        std::future::ready(Ok(Response::builder()
            .status(http::StatusCode::OK)
            .header("grpc-status", "0")
            .body(tonic::body::Body::empty())
            .unwrap()))
    }
}

/// Autenticador padrão de teste para Bearer (`tok:member`, `tok:admin`, `tok:platform`, `tok:outsider`).
struct TestBearerAuth;

impl Authenticator for TestBearerAuth {
    fn kind(&self) -> CredentialKind {
        CredentialKind::Bearer
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get("authorization").is_some()
    }

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let raw = headers.get("authorization").unwrap_or("").to_string();
        Box::pin(async move {
            let tok = raw.strip_prefix("Bearer ").unwrap_or(&raw);
            if tok.is_empty() || tok == "invalid" {
                return Err(AuthError::Unauthenticated("token inválido".into()));
            }
            Ok(Principal {
                kind: CredentialKind::Bearer,
                subject: tok.to_string(),
                role: None,
            })
        })
    }
}

struct TestApiKeyAuth;

impl Authenticator for TestApiKeyAuth {
    fn kind(&self) -> CredentialKind {
        CredentialKind::ApiKey
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get(headers::API_KEY).is_some()
    }

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let key = headers.get(headers::API_KEY).unwrap_or("").to_string();
        Box::pin(async move {
            if key.is_empty() || key == "invalid" {
                return Err(AuthError::Unauthenticated("API key inválida".into()));
            }
            Ok(Principal {
                kind: CredentialKind::ApiKey,
                subject: key,
                role: Some(Role::Member),
            })
        })
    }
}

struct TestPortalAuth;

impl Authenticator for TestPortalAuth {
    fn kind(&self) -> CredentialKind {
        CredentialKind::ScopedToken
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get(headers::PORTAL_TOKEN).is_some()
    }

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let tok = headers.get(headers::PORTAL_TOKEN).unwrap_or("").to_string();
        Box::pin(async move {
            Ok(Principal {
                kind: CredentialKind::ScopedToken,
                subject: tok,
                role: None,
            })
        })
    }
}

struct TestContextResolver;

impl ContextResolver for TestContextResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            if principal.subject == "outsider" || context.organization == "org_forbidden" {
                return Err(AuthError::PermissionDenied(
                    "principal fora do escopo".into(),
                ));
            }

            if principal.kind == CredentialKind::ScopedToken {
                return Ok(AuthorizedState::Resource {
                    resource: principal.subject.clone(),
                });
            }

            let role = match principal.subject.as_str() {
                "admin" => Role::Admin,
                "platform_admin" => Role::PlatformAdmin,
                _ => Role::Member,
            };

            if context.organization.is_empty() {
                return Ok(AuthorizedState::User {
                    user: UserId::from_proto(&principal.subject)
                        .unwrap_or_else(|_| UserId::from_proto("usr_test").unwrap()),
                });
            }

            let org = OrganizationId::from_proto(&context.organization)
                .map_err(|_| AuthError::PermissionDenied("org inválida".into()))?;
            let actor = match principal.kind {
                CredentialKind::ApiKey => Actor::ApiKey {
                    id: principal.subject.clone(),
                },
                _ => Actor::User(
                    UserId::from_proto(&principal.subject)
                        .unwrap_or_else(|_| UserId::from_proto("usr_test").unwrap()),
                ),
            };

            match &context.tenant {
                Some(ten) => Ok(AuthorizedState::Tenant {
                    tenant: TenantId::from_proto(ten)
                        .map_err(|_| AuthError::PermissionDenied("tenant inválido".into()))?,
                    organization: org,
                    actor,
                    role,
                }),
                None => {
                    let Actor::User(user) = actor else {
                        return Err(AuthError::PermissionDenied(
                            "API key exige escopo de tenant".into(),
                        ));
                    };
                    Ok(AuthorizedState::Organization {
                        organization: org,
                        user,
                        role,
                    })
                }
            }
        })
    }
}

type GatePipeline<S> = StripSourceDetailsService<VexrsGateService<S>>;

pub struct TestApp<S = OkService> {
    vexrs: Arc<Vexrs>,
    service: Mutex<GatePipeline<S>>,
    events: SecurityEventsView,
    stages: Arc<Mutex<Vec<StageRecord>>>,
    origins: Arc<Mutex<Vec<&'static str>>>,
}

impl<S> TestApp<S>
where
    S: Service<
            Request<tonic::body::Body>,
            Response = Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    pub fn from_builder(builder: VexrsBuilder, inner: S) -> Result<Self, BuildError> {
        let events_buf = Arc::new(Mutex::new(Vec::new()));
        let stages_buf = Arc::new(Mutex::new(Vec::new()));
        let origins_buf = Arc::new(Mutex::new(Vec::new()));
        let origins_sink_buf = origins_buf.clone();
        let vexrs = Arc::new(
            builder
                .event_sink(CollectingSink(events_buf.clone()))
                .stage_recorder(CollectingStageRecorder(stages_buf.clone()))
                .build()?,
        );
        let pipeline = StripSourceDetailsLayer::new()
            .with_origin_sink(Arc::new(move |origin| {
                origins_sink_buf.lock().unwrap().push(origin);
            }))
            .layer(VexrsGateLayer::new(vexrs.clone()).layer(inner));
        Ok(Self {
            vexrs,
            service: Mutex::new(pipeline),
            events: SecurityEventsView { events: events_buf },
            stages: stages_buf,
            origins: origins_buf,
        })
    }

    pub fn with_model_and_service(model: PolicyModel, inner: S) -> Result<Self, BuildError> {
        let builder = Vexrs::builder()
            .policy_model(model)
            .authenticator(TestBearerAuth)
            .authenticator(TestApiKeyAuth)
            .authenticator(TestPortalAuth)
            .context_resolver(TestContextResolver);
        Self::from_builder(builder, inner)
    }

    pub fn with_engine_and_service(
        model: PolicyModel,
        engine: impl AuthorizationEngine + 'static,
        inner: S,
    ) -> Result<Self, BuildError> {
        let builder = Vexrs::builder()
            .policy_model(model)
            .authenticator(TestBearerAuth)
            .authenticator(TestApiKeyAuth)
            .authenticator(TestPortalAuth)
            .context_resolver(TestContextResolver)
            .engine(engine);
        Self::from_builder(builder, inner)
    }

    pub fn security_events(&self) -> &SecurityEventsView {
        &self.events
    }

    /// Registros por etapa do portão coletados durante as chamadas deste [`TestApp`].
    pub fn stage_records(&self) -> Vec<StageRecord> {
        self.stages.lock().unwrap().clone()
    }

    /// Simulates an offline policy decision against the loaded policy table.
    pub fn explain(&self, req: &ExplainRequest) -> ExplainResult {
        explain(self.vexrs.model(), req)
    }

    pub fn tenant(&self, org: impl Into<String>, tenant: impl Into<String>) -> TenantFixture {
        TenantFixture {
            org: org.into(),
            tenant: tenant.into(),
        }
    }

    /// Executa apenas a closure fornecida com duas fixtures de tenant.
    ///
    /// Este método **não** semeia dados, **não** inspeciona respostas nem toca no store;
    /// toda a garantia depende do que a closure testar. Prefira [`TestApp::prove_isolation`]
    /// para prova automática de isolamento com canários e verificação de `NotFound`.
    pub async fn assert_isolated<'a, F, Fut>(
        &'a self,
        t1: TenantFixture,
        t2: TenantFixture,
        check: F,
    ) where
        F: FnOnce(&'a Self, TenantFixture, TenantFixture) -> Fut,
        Fut: std::future::Future<Output = ()> + 'a,
    {
        check(self, t1, t2).await;
    }

    pub fn methods(&self) -> Vec<MethodEntry> {
        let mut out = Vec::new();
        for svc in &self.vexrs.model().services {
            let Some(svc_policy) = &svc.policy else {
                continue;
            };
            for method in &svc.methods {
                let Some(method_policy) = &method.policy else {
                    continue;
                };
                let scope = if method_policy.scope != Scope::Unspecified {
                    method_policy.scope
                } else {
                    svc_policy.default_scope
                };
                out.push(MethodEntry {
                    full_name: svc.method_full_name(method),
                    surface: svc_policy.surface,
                    scope,
                    policy: method_policy.clone(),
                });
            }
        }
        out
    }

    pub fn call(&self, full_method: &str) -> CallBuilder<'_, S> {
        CallBuilder {
            app: self,
            method: full_method.to_string(),
            identity: TestIdentity::Anonymous,
            headers: HeaderMap::new(),
            body: None,
            peer_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        }
    }

    /// Runs the automated policy sweep across all registered methods.
    pub async fn sweep_policy(&self) {
        let has_engine = self.vexrs.engine().is_some();
        for m in self.methods() {
            let before = self.events.events().len();
            if m.policy.auth == Auth::Required {
                let r = self.call(&m.full_name).anonymous().send().await;
                r.assert_code(Code::Unauthenticated);
                assert!(!r.has_source_details());

                if let Some(min_role) = to_core_role(m.policy.min_role) {
                    if let Some(lower) = min_role.below() {
                        let r = self
                            .call(&m.full_name)
                            .as_role(lower, "org_test", "ten_test")
                            .send()
                            .await;
                        r.assert_code(Code::PermissionDenied);
                    }
                }

                if matches!(m.scope, Scope::Tenant | Scope::Organization) {
                    let r = self.call(&m.full_name).as_outsider().send().await;
                    r.assert_code(Code::PermissionDenied);
                }

                if m.policy.api_key == ApiKeyAccess::Denied {
                    let r = self
                        .call(&m.full_name)
                        .with_api_key("key_test", "org_test", "ten_test")
                        .send()
                        .await;
                    r.assert_code(Code::PermissionDenied);
                }
            }

            if m.surface == Surface::Internal {
                let r = self
                    .call(&m.full_name)
                    .as_role(Role::Admin, "org_test", "ten_test")
                    .send()
                    .await;
                r.assert_code(Code::PermissionDenied);
            }

            if has_engine {
                let new_events = &self.events.events()[before..];
                assert!(
                    !new_events.iter().any(|e| e.layer.starts_with("engine:")),
                    "negação estática em `{}` não deve consultar o motor de autorização: {:?}",
                    m.full_name,
                    new_events
                );
            }
        }
    }
}

/// Fluent organization + tenant fixture for cross-tenant isolation tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantFixture {
    pub org: String,
    pub tenant: String,
}

impl TenantFixture {
    pub fn context(&self) -> String {
        format!("{}/{}", self.org, self.tenant)
    }

    pub fn user(&self, role: Role) -> TestIdentity {
        let token = match role {
            Role::Member => "member",
            Role::Admin => "admin",
            Role::PlatformAdmin => "platform_admin",
        };
        TestIdentity::Bearer {
            token: token.to_string(),
            context: Some(self.context()),
        }
    }

    pub fn api_key(&self, key: impl Into<String>) -> TestIdentity {
        TestIdentity::ApiKey {
            key: key.into(),
            context: Some(self.context()),
        }
    }

    /// Constrói um [`TenantScope`] de teste correspondente a este tenant.
    pub fn tenant_scope(&self) -> TenantScope {
        AuthorizedState::Tenant {
            organization: OrganizationId::from_proto(&self.org).expect("org de fixture válida"),
            tenant: TenantId::from_proto(&self.tenant).expect("tenant de fixture válido"),
            actor: Actor::User(UserId::from_proto("usr_fixture").unwrap()),
            role: Role::Member,
        }
        .tenant_scope()
        .unwrap()
    }
}

impl TestApp<OkService> {
    pub fn with_model(model: PolicyModel) -> Result<Self, BuildError> {
        Self::with_model_and_service(model, OkService)
    }

    pub fn with_engine(
        model: PolicyModel,
        engine: impl AuthorizationEngine + 'static,
    ) -> Result<Self, BuildError> {
        Self::with_engine_and_service(model, engine, OkService)
    }
}

fn to_core_role(role: MinRole) -> Option<Role> {
    match role {
        MinRole::Unspecified => None,
        MinRole::Member => Some(Role::Member),
        MinRole::AdminRole => Some(Role::Admin),
        MinRole::PlatformAdmin => Some(Role::PlatformAdmin),
    }
}

pub struct CallBuilder<'a, S> {
    app: &'a TestApp<S>,
    method: String,
    identity: TestIdentity,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
    peer_addr: Option<SocketAddr>,
}

impl<'a, S> CallBuilder<'a, S>
where
    S: Service<
            Request<tonic::body::Body>,
            Response = Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    pub fn anonymous(mut self) -> Self {
        self.identity = TestIdentity::Anonymous;
        self
    }

    pub fn as_role(mut self, role: Role, org: &str, tenant: &str) -> Self {
        let token = match role {
            Role::Member => "member",
            Role::Admin => "admin",
            Role::PlatformAdmin => "platform_admin",
        };
        let ctx = if tenant.is_empty() {
            format!("{}/", org)
        } else {
            format!("{}/{}", org, tenant)
        };
        self.identity = TestIdentity::Bearer {
            token: token.to_string(),
            context: Some(ctx),
        };
        self
    }

    pub fn as_outsider(mut self) -> Self {
        self.identity = TestIdentity::Bearer {
            token: "outsider".to_string(),
            context: Some("org_test/ten_test".to_string()),
        };
        self
    }

    pub fn with_api_key(mut self, key: &str, org: &str, tenant: &str) -> Self {
        self.identity = TestIdentity::ApiKey {
            key: key.to_string(),
            context: Some(format!("{}/{}", org, tenant)),
        };
        self
    }

    pub fn with_identity(mut self, identity: TestIdentity) -> Self {
        self.identity = identity;
        self
    }

    pub fn idempotency_key(self, key: &str) -> Self {
        self.header(headers::IDEMPOTENCY_KEY, key)
    }

    /// Define o IP de conexão simulado (`PeerAddr`) para esta chamada.
    pub fn remote_addr(mut self, ip: IpAddr) -> Self {
        self.peer_addr = Some(SocketAddr::new(ip, 0));
        self
    }

    /// Define o `SocketAddr` de conexão simulado (`PeerAddr`) para esta chamada.
    pub fn peer_addr(mut self, addr: SocketAddr) -> Self {
        self.peer_addr = Some(addr);
        self
    }

    /// Remove o `PeerAddr` simulado para testar ausência de origem de IP.
    pub fn without_peer_addr(mut self) -> Self {
        self.peer_addr = None;
        self
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            self.headers.insert(n, v);
        }
        self
    }

    /// Define o corpo bruto da requisição.
    pub fn body(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.body = Some(bytes.into());
        self
    }

    /// Codifica um payload protobuf dentro de um frame gRPC de 5 bytes e ajusta `content-type`.
    pub fn grpc_frame(mut self, payload: &[u8]) -> Self {
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(0);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        self.body = Some(frame);
        if !self.headers.contains_key("content-type") {
            self.headers
                .insert("content-type", HeaderValue::from_static("application/grpc"));
        }
        self
    }

    pub async fn send(mut self) -> TestResponse {
        match self.identity {
            TestIdentity::Anonymous => {}
            TestIdentity::Bearer { token, context } => {
                self.headers.insert(
                    "authorization",
                    HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
                );
                if let Some(ctx) = context {
                    self.headers
                        .insert(headers::CONTEXT, HeaderValue::from_str(&ctx).unwrap());
                }
            }
            TestIdentity::ApiKey { key, context } => {
                self.headers
                    .insert(headers::API_KEY, HeaderValue::from_str(&key).unwrap());
                if let Some(ctx) = context {
                    self.headers
                        .insert(headers::CONTEXT, HeaderValue::from_str(&ctx).unwrap());
                }
            }
            TestIdentity::ScopedToken { token } => {
                self.headers.insert(
                    headers::PORTAL_TOKEN,
                    HeaderValue::from_str(&token).unwrap(),
                );
            }
            TestIdentity::Conflict {
                token,
                api_key,
                context,
            } => {
                self.headers.insert(
                    "authorization",
                    HeaderValue::from_str(&format!("Bearer {}", token)).unwrap(),
                );
                self.headers
                    .insert(headers::API_KEY, HeaderValue::from_str(&api_key).unwrap());
                if let Some(ctx) = context {
                    self.headers
                        .insert(headers::CONTEXT, HeaderValue::from_str(&ctx).unwrap());
                }
            }
        }

        let body_bytes = match self.body {
            Some(bytes) => Bytes::from(bytes),
            None => {
                if !self.headers.contains_key("content-type") {
                    self.headers
                        .insert("content-type", HeaderValue::from_static("application/grpc"));
                }
                Bytes::from_static(&[0, 0, 0, 0, 0])
            }
        };
        let body = tonic::body::Body::new(
            Full::new(body_bytes).map_err(|never: Infallible| -> tonic::Status { match never {} }),
        );

        let mut req = Request::new(body);
        let path = if self.method.starts_with('/') {
            self.method
        } else {
            format!("/{}", self.method)
        };
        *req.uri_mut() = path.parse().unwrap();
        *req.headers_mut() = self.headers;
        if let Some(addr) = self.peer_addr {
            req.extensions_mut().insert(vexrs_server::PeerAddr(addr));
        }

        let before_origins = self.app.origins.lock().unwrap().len();
        let fut = {
            let mut svc = self.app.service.lock().unwrap();
            svc.call(req)
        };
        let resp = fut.await.unwrap();
        let domain_origin = {
            let guard = self.app.origins.lock().unwrap();
            guard[before_origins..].last().copied()
        };
        let (parts, resp_body) = resp.into_parts();
        let collected = resp_body.collect().await.unwrap();
        let trailers = collected.trailers().cloned().unwrap_or_default();
        let bytes = collected.to_bytes().to_vec();
        TestResponse {
            status: parts.status,
            headers: parts.headers,
            trailers,
            body: bytes,
            domain_origin,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_policy::demo;

    #[test]
    fn org_roles_are_ascending() {
        let [low, high] = org_roles();
        assert!(high.satisfies(low));
        assert!(!low.satisfies(high));
        assert_eq!(high.below(), Some(low));
    }

    #[tokio::test]
    async fn sweep_policy_passes_on_valid_demo_model() {
        let app = TestApp::with_model(demo::valid_model()).unwrap();
        app.sweep_policy().await;

        app.security_events()
            .assert_denied(ReasonCode::Unauthenticated);
        app.security_events()
            .assert_denied(ReasonCode::InsufficientRole);
        app.security_events().assert_denied(ReasonCode::NotAMember);
        app.security_events()
            .assert_denied(ReasonCode::ApiKeyDenied);
        app.security_events()
            .assert_no_secrets(&["Bearer", "key_test"]);
    }

    #[tokio::test]
    async fn conformance_scenarios_on_demo_model() {
        let app = TestApp::with_model(demo::valid_model()).unwrap();

        // C-001
        app.call("app.api.notes.v1.NotesService/ListNotes")
            .anonymous()
            .send()
            .await
            .assert_code(Code::Unauthenticated);

        // C-003
        app.call("app.api.notes.v1.NotesService/ListNotes")
            .as_role(Role::Member, "org_forbidden", "ten_1")
            .send()
            .await
            .assert_code(Code::PermissionDenied);

        // C-005
        app.call("app.api.notes.v1.NotesService/DeleteNote")
            .with_api_key("key_1", "acme", "prod")
            .send()
            .await
            .assert_code(Code::PermissionDenied);

        // C-006
        app.call("app.api.notes.v1.NotesService/DeleteNote")
            .as_role(Role::Member, "acme", "prod")
            .send()
            .await
            .assert_code(Code::PermissionDenied);

        // C-007
        let first = app
            .call("app.api.notes.v1.NotesService/CreateNote")
            .as_role(Role::Member, "acme", "prod")
            .idempotency_key("0123456789ab")
            .send()
            .await;
        first.assert_code(Code::Ok);
        assert!(!first.is_replayed());

        let second = app
            .call("app.api.notes.v1.NotesService/CreateNote")
            .as_role(Role::Member, "acme", "prod")
            .idempotency_key("0123456789ab")
            .send()
            .await;
        second.assert_code(Code::Ok).assert_replayed();

        // C-009
        app.call("app.api.notes.v1.NotesService/ListNotes")
            .with_identity(TestIdentity::Conflict {
                token: "member".into(),
                api_key: "key_1".into(),
                context: Some("acme/prod".into()),
            })
            .send()
            .await
            .assert_code(Code::Unauthenticated);

        // Cross-tenant isolation helper + TenantFixture
        let t1 = app.tenant("acme", "prod");
        let t2 = app.tenant("globex", "prod");
        app.assert_isolated(t1, t2, |app, acme, globex| async move {
            app.call("app.api.notes.v1.NotesService/ListNotes")
                .with_identity(acme.user(Role::Member))
                .send()
                .await
                .assert_code(Code::Ok);
            app.call("app.api.notes.v1.NotesService/DeleteNote")
                .with_identity(globex.user(Role::Member))
                .send()
                .await
                .assert_code(Code::PermissionDenied);
        })
        .await;
    }

    #[tokio::test]
    async fn shadow_disagreements_groups_engine_shadow_denies_by_method_and_policy() {
        use vexrs_policy::{
            EnginePolicy, EngineStage, MethodInfo, MethodPolicy, ServiceInfo, ServicePolicy,
            Violation,
        };
        use vexrs_server::{
            AuthorizationEngine, EngineDecision, EngineEnforcement, EngineError, EngineQuery,
        };

        struct ShadowDenyEngine;
        impl AuthorizationEngine for ShadowDenyEngine {
            fn decide<'a>(
                &'a self,
                query: &'a EngineQuery,
            ) -> BoxFuture<'a, Result<EngineDecision, EngineError>> {
                Box::pin(async move {
                    if query.method().ends_with("/CreateNote") {
                        Ok(EngineDecision::Deny {
                            determining: vec!["pol_forbid_create".into()],
                        })
                    } else {
                        Ok(EngineDecision::Allow {
                            determining: vec!["pol_allow_list".into()],
                        })
                    }
                })
            }
            fn verify(&self, _: &PolicyModel) -> Result<(), Vec<Violation>> {
                Ok(())
            }
            fn enforcement(&self) -> EngineEnforcement {
                EngineEnforcement::Shadow
            }
        }

        let model = PolicyModel {
            services: vec![ServiceInfo {
                package: "app.api.notes.v1".to_string(),
                name: "NotesService".to_string(),
                policy: Some(ServicePolicy {
                    surface: Surface::Api,
                    default_scope: Scope::Tenant,
                    ..ServicePolicy::default()
                }),
                methods: vec![
                    MethodInfo {
                        name: "ListNotes".to_string(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            min_role: MinRole::Member,
                            api_key: ApiKeyAccess::Allowed,
                            engine: Some(EnginePolicy {
                                stage: EngineStage::Gate,
                                ..EnginePolicy::default()
                            }),
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                    MethodInfo {
                        name: "CreateNote".to_string(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            min_role: MinRole::Member,
                            api_key: ApiKeyAccess::Allowed,
                            engine: Some(EnginePolicy {
                                stage: EngineStage::Gate,
                                ..EnginePolicy::default()
                            }),
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                ],
            }],
            ..PolicyModel::default()
        };

        let app = TestApp::with_engine(model, ShadowDenyEngine).unwrap();
        // Duas chamadas em CreateNote (shadow nega, efetivo permite) e uma em ListNotes (shadow permite).
        for _ in 0..2 {
            app.call("app.api.notes.v1.NotesService/CreateNote")
                .as_role(Role::Member, "acme", "prod")
                .send()
                .await
                .assert_code(Code::Ok);
        }
        app.call("app.api.notes.v1.NotesService/ListNotes")
            .as_role(Role::Member, "acme", "prod")
            .send()
            .await
            .assert_code(Code::Ok);

        let disagreements = app.security_events().shadow_disagreements();
        assert_eq!(
            disagreements,
            vec![ShadowDisagreement {
                method: "app.api.notes.v1.NotesService/CreateNote".to_string(),
                policy: "pol_forbid_create".to_string(),
                reason_code: Some(ReasonCode::EngineDenied),
                count: 2,
            }]
        );
    }
}
