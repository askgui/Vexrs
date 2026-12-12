//! Reference fixture server for the Vexrs protocol conformance suite.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderName, HeaderValue, Method, Request, Response};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::service::Routes;
use tonic::{Request as TonicRequest, Response as TonicResponse, Status};
use tonic_web::GrpcWebLayer;
use tower::{Layer, Service};
use tower_http::cors::{AllowOrigin, CorsLayer};
use vexrs_cedar::{
    AttrValue, CedarEngine, CedarResource, CedarSchemaOptions, Enforcement, EngineLimits,
    EntityProvider, ExtraEntity, PolicySource, ProviderContext, ProviderError, ResourceAttrs,
    SchemaSource,
};
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_errors::VexrsError;
use vexrs_policy::{MinRole, PolicyModel, Scope, Surface};
use vexrs_server::{
    ApiKeyAuthenticator, ApiKeyIdentity, ApiKeyVerifier, AuthError, BoxFuture, BuildError,
    CachedResponse, ContextResolver, CredentialKind, CredentialMode, IdempotencyKey,
    IdempotencyLookup, IdempotencyStore, JwtBearer, OwnershipToken, PeerAddr, Principal,
    RateLimitDecision, RateLimiter, ReasonCode, RequestExt, RequestedContext, SecurityEvent,
    SecurityEventSink, StoreError, StoreFailurePolicy, StripSourceDetailsLayer, TokenVerifier,
    Vexrs, VexrsBuilder, VexrsGateLayer, VexrsTelemetryLayer,
};

type HmacSha256 = Hmac<Sha256>;

pub mod proto {
    pub mod app_api_conf_v1 {
        tonic::include_proto!("app.api.conf.v1");
    }
    pub mod app_internal_conf_v1 {
        tonic::include_proto!("app.internal.conf.v1");
    }
}

use proto::app_api_conf_v1::conf_service_server::{ConfService, ConfServiceServer};
use proto::app_api_conf_v1::engine_service_server::{EngineService, EngineServiceServer};
use proto::app_api_conf_v1::{
    AdminOnlyRequest, AdminOnlyResponse, ApiKeyDeniedActionRequest, ApiKeyDeniedActionResponse,
    CreateIdemRequest, CreateIdemResponse, EchoRequest, EchoResponse, FailInternalRequest,
    FailInternalResponse, ForbidWinsRequest, ForbidWinsResponse, GatePaidRequest, GatePaidResponse,
    GetWidgetRequest, GetWidgetResponse, RuntimeEvalErrorRequest, RuntimeEvalErrorResponse,
    UpdateWidgetRequest, UpdateWidgetResponse, WithRateRequest, WithRateResponse,
};
use proto::app_internal_conf_v1::internal_service_server::{
    InternalService, InternalServiceServer,
};
use proto::app_internal_conf_v1::{SyncRequest, SyncResponse};

pub const DESCRIPTOR_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vexrs_descriptor.bin"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BreakMode {
    #[default]
    None,
    GateOff,
    SkipMembership,
    CacheDenied,
    LeakDetail,
}

impl BreakMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Self::None),
            "gate-off" => Ok(Self::GateOff),
            "skip-membership" => Ok(Self::SkipMembership),
            "cache-denied" => Ok(Self::CacheDenied),
            "leak-detail" => Ok(Self::LeakDetail),
            other => Err(format!(
                "unknown --break mode '{}' (expected gate-off|skip-membership|cache-denied|leak-detail)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateOverride {
    pub requests: u32,
    pub per_seconds: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileConfig {
    pub name: String,
    #[serde(default = "default_strict")]
    pub credential_mode: String,
    #[serde(default = "default_none")]
    pub engine: String,
    #[serde(default = "default_paid")]
    pub tenant_plan: String,
    #[serde(default = "default_enforce")]
    pub enforcement: String,
    #[serde(default)]
    pub entity_provider_fail: bool,
    #[serde(default = "default_check")]
    pub resource_mode: String,
    #[serde(default = "default_in_memory")]
    pub store_mode: String,
    #[serde(default = "default_fail_closed")]
    pub store_failure_policy: String,
    #[serde(default)]
    pub inject_missing_peer_ip: bool,
    #[serde(default)]
    pub rate_override: Option<RateOverride>,
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
}

fn default_strict() -> String {
    "strict".to_string()
}
fn default_none() -> String {
    "none".to_string()
}
fn default_paid() -> String {
    "paid".to_string()
}
fn default_enforce() -> String {
    "enforce".to_string()
}
fn default_check() -> String {
    "check".to_string()
}
fn default_in_memory() -> String {
    "in_memory".to_string()
}
fn default_fail_closed() -> String {
    "fail_closed".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct PrincipalEntry {
    pub kind: String,
    #[serde(default)]
    pub token: Option<String>,
    pub subject: String,
    pub role: String,
    #[serde(default)]
    pub orgs: Vec<String>,
    #[serde(default)]
    pub tenants: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PrincipalsFile {
    pub schema_version: u32,
    pub test_only_hs256_secret: String,
    pub principals: HashMap<String, PrincipalEntry>,
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    sub: String,
    #[serde(default)]
    role: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct NdjsonEvent {
    pub event: &'static str,
    pub decision: &'static str,
    pub reason_code: Option<&'static str>,
    pub layer: &'static str,
    pub method: String,
    pub surface: Option<&'static str>,
    pub scope: Option<&'static str>,
    pub required_role: Option<&'static str>,
    pub actor_kind: Option<&'static str>,
    pub actor_id: Option<String>,
    pub tenant_id: Option<String>,
    pub trace_id: Option<String>,
    pub engine_policy_hash: Option<String>,
    pub engine_determining_policies: Vec<String>,
}

impl NdjsonEvent {
    pub fn from_security_event(ev: &SecurityEvent) -> Self {
        Self {
            event: "authorization.decision",
            decision: ev.decision.as_str(),
            reason_code: ev.reason_code.map(ReasonCode::as_str),
            layer: ev.layer,
            method: ev.method.clone(),
            surface: ev.surface.map(Surface::as_str),
            scope: ev.scope.map(Scope::as_str),
            required_role: ev.required_role.map(MinRole::as_str),
            actor_kind: ev.actor_kind,
            actor_id: ev.actor_id.clone(),
            tenant_id: ev.tenant_id.clone(),
            trace_id: ev.trace_id.clone(),
            engine_policy_hash: ev.engine_policy_hash.clone(),
            engine_determining_policies: ev.engine_determining_policies.clone(),
        }
    }
}

pub struct NdjsonEventSink {
    writer: Option<Mutex<std::io::BufWriter<std::fs::File>>>,
}

impl NdjsonEventSink {
    pub fn from_path(path: Option<&Path>) -> Result<Self, String> {
        let writer = match path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create events directory: {e}"))?;
                    }
                }
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .map_err(|e| format!("failed to open events file {}: {e}", p.display()))?;
                Some(Mutex::new(std::io::BufWriter::new(file)))
            }
            None => None,
        };
        Ok(Self { writer })
    }
}

impl SecurityEventSink for NdjsonEventSink {
    fn emit(&self, event: &SecurityEvent) {
        if let Some(ref w) = self.writer {
            let line = serde_json::to_string(&NdjsonEvent::from_security_event(event))
                .expect("serialize SecurityEvent");
            let mut guard = w.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}

pub fn sign_test_jwt(secret: &str, subject: &str, role: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::json!({ "sub": subject, "role": role }).to_string();
    let payload = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let signing_input = format!("{header}.{payload}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig}")
}

fn parse_role(raw: &str) -> Role {
    match raw {
        "ADMIN_ROLE" | "Admin" => Role::Admin,
        "PLATFORM_ADMIN" | "PlatformAdmin" => Role::PlatformAdmin,
        _ => Role::Member,
    }
}

struct FixtureJwtVerifier {
    secret: Vec<u8>,
}

impl TokenVerifier for FixtureJwtVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let token = token.to_string();
        Box::pin(async move {
            let mut parts = token.split('.');
            let (Some(h), Some(p), Some(s), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(AuthError::Unauthenticated("malformed JWT".into()));
            };
            let signing_input = format!("{h}.{p}");
            let sig_bytes = URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|_| AuthError::Unauthenticated("invalid JWT signature encoding".into()))?;
            let mut mac = HmacSha256::new_from_slice(&self.secret)
                .map_err(|_| AuthError::Unauthenticated("invalid verifier key".into()))?;
            mac.update(signing_input.as_bytes());
            mac.verify_slice(&sig_bytes)
                .map_err(|_| AuthError::Unauthenticated("invalid JWT signature".into()))?;
            let payload_bytes = URL_SAFE_NO_PAD
                .decode(p)
                .map_err(|_| AuthError::Unauthenticated("invalid JWT payload encoding".into()))?;
            let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
                .map_err(|_| AuthError::Unauthenticated("invalid JWT claims".into()))?;
            Ok(Principal {
                kind: CredentialKind::Bearer,
                subject: claims.sub,
                role: claims.role.as_deref().map(parse_role),
            })
        })
    }
}

struct FixtureApiKeyVerifier {
    entries: HashMap<String, PrincipalEntry>,
}

impl ApiKeyVerifier for FixtureApiKeyVerifier {
    fn verify<'a>(&'a self, api_key: &'a str) -> BoxFuture<'a, Result<ApiKeyIdentity, AuthError>> {
        let key = api_key.to_string();
        Box::pin(async move {
            let entry = self
                .entries
                .values()
                .find(|e| e.kind == "api_key" && e.token.as_deref() == Some(key.as_str()))
                .ok_or_else(|| AuthError::Unauthenticated("unknown api key".into()))?;
            Ok(ApiKeyIdentity {
                id: entry.subject.clone(),
                role: Some(parse_role(&entry.role)),
            })
        })
    }
}

struct FixtureContextResolver {
    by_subject: HashMap<String, PrincipalEntry>,
    skip_membership: bool,
}

impl ContextResolver for FixtureContextResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            let entry = self.by_subject.get(&principal.subject);
            if !self.skip_membership {
                let Some(entry) = entry else {
                    return Err(AuthError::PermissionDenied("unknown subject".into()));
                };
                if !entry.orgs.iter().any(|o| o == &context.organization) {
                    return Err(AuthError::PermissionDenied("not a member of org".into()));
                }
                if let Some(ref ten) = context.tenant {
                    if !entry.tenants.iter().any(|t| t == ten) {
                        return Err(AuthError::PermissionDenied("not a member of tenant".into()));
                    }
                }
            }
            let role = principal
                .role
                .or_else(|| entry.map(|e| parse_role(&e.role)))
                .unwrap_or(Role::Member);
            let actor = match principal.kind {
                CredentialKind::ApiKey => Actor::ApiKey {
                    id: principal.subject.clone(),
                },
                _ => Actor::User(
                    UserId::from_proto(&principal.subject)
                        .map_err(|e| AuthError::Unauthenticated(e.to_string()))?,
                ),
            };
            let org = OrganizationId::from_proto(&context.organization)
                .map_err(|_| AuthError::PermissionDenied("invalid organization".into()))?;
            match context.tenant.as_deref() {
                Some(ten_str) => {
                    let tenant = TenantId::from_proto(ten_str)
                        .map_err(|_| AuthError::PermissionDenied("invalid tenant".into()))?;
                    Ok(AuthorizedState::Tenant {
                        tenant,
                        organization: org,
                        actor,
                        role,
                    })
                }
                None => {
                    let user = match actor {
                        Actor::User(u) => u,
                        _ => UserId::from_proto(&principal.subject)
                            .map_err(|e| AuthError::Unauthenticated(e.to_string()))?,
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

struct FailingIdempotencyStore;
impl IdempotencyStore for FailingIdempotencyStore {
    fn acquire<'a>(
        &'a self,
        _key: &'a IdempotencyKey,
    ) -> BoxFuture<'a, Result<IdempotencyLookup, StoreError>> {
        Box::pin(async { Err(StoreError::new("simulated idempotency store outage")) })
    }

    fn complete<'a>(
        &'a self,
        _key: &'a IdempotencyKey,
        _token: &'a OwnershipToken,
        _response: CachedResponse,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }

    fn release<'a>(
        &'a self,
        _key: &'a IdempotencyKey,
        _token: &'a OwnershipToken,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }
}

struct FailingRateLimiter;
impl RateLimiter for FailingRateLimiter {
    fn check_and_record<'a>(
        &'a self,
        _bucket_key: &'a str,
        _limit: &'a vexrs_policy::RateLimit,
    ) -> BoxFuture<'a, Result<RateLimitDecision, StoreError>> {
        Box::pin(async { Err(StoreError::new("simulated rate limiter outage")) })
    }
}

#[derive(Debug, thiserror::Error, VexrsError)]
enum ConfDomainError {
    #[error("widget {id} belongs to ten_a; SELECT * FROM widgets WHERE canary_secret = 'x'")]
    #[code(NotFound)]
    #[public("widget not found")]
    NotFound { id: String },

    #[error("SECRET_SQL_LEAK table=users token=topsecret")]
    #[code(Internal)]
    InternalSecretLeak,
}

struct PlanProvider {
    plan: String,
    fail: bool,
}

impl EntityProvider for PlanProvider {
    fn extra_entities<'a>(
        &'a self,
        ctx: &'a ProviderContext,
    ) -> BoxFuture<'a, Result<Vec<ExtraEntity>, ProviderError>> {
        Box::pin(async move {
            if self.fail {
                return Err(ProviderError::new("simulated provider failure"));
            }
            if let AuthorizedState::Tenant { tenant, .. } = ctx.state() {
                return Ok(vec![ExtraEntity::new(
                    "App::TenantProfile",
                    tenant.as_str(),
                )
                .attr("plan", AttrValue::String(self.plan.clone()))]);
            }
            Ok(Vec::new())
        })
    }
}

#[derive(Clone)]
struct SampleWidget {
    id: String,
    owner_user: String,
    reserved_attr: bool,
}

impl CedarResource for SampleWidget {
    const TYPE: &'static str = "App::Widget";

    fn id(&self) -> String {
        self.id.clone()
    }

    fn attrs(&self) -> ResourceAttrs {
        let attrs = ResourceAttrs::new().entity_ref("owner", "Vexrs::User", &self.owner_user);
        if self.reserved_attr {
            attrs.string("tenant", "spoofed")
        } else {
            attrs
        }
    }
}

#[derive(Clone)]
pub struct FixtureRouterState {
    pub execution_count: Arc<AtomicU64>,
    pub widgets_owner: Arc<HashMap<String, String>>,
    pub resource_mode: String,
    pub break_mode: BreakMode,
}

impl FixtureRouterState {
    pub fn new(resource_mode: String, break_mode: BreakMode) -> Self {
        let mut widgets = HashMap::new();
        widgets.insert("widget_a_1".to_string(), "ten_a".to_string());
        Self {
            execution_count: Arc::new(AtomicU64::new(0)),
            widgets_owner: Arc::new(widgets),
            resource_mode,
            break_mode,
        }
    }
}

#[derive(Clone)]
struct ConfServiceImpl {
    state: FixtureRouterState,
}

#[tonic::async_trait]
impl ConfService for ConfServiceImpl {
    async fn echo(
        &self,
        request: TonicRequest<EchoRequest>,
    ) -> Result<TonicResponse<EchoResponse>, Status> {
        let _body = request.get_ref();
        let auth = request.authorized_state()?;
        let actor = match auth.actor() {
            Actor::User(u) => u.as_str().to_string(),
            Actor::ApiKey { id } => id,
            Actor::ResourceHolder { resource } => resource,
            Actor::Service { name } => name,
        };
        let tenant = auth
            .tenant()
            .map(|t| t.as_str().to_string())
            .unwrap_or_default();
        let org = auth
            .organization()
            .map(|o| o.as_str().to_string())
            .unwrap_or_default();
        Ok(TonicResponse::new(EchoResponse {
            effective_actor: actor,
            effective_tenant: tenant,
            effective_org: org,
        }))
    }

    async fn get_widget(
        &self,
        request: TonicRequest<GetWidgetRequest>,
    ) -> Result<TonicResponse<GetWidgetResponse>, Status> {
        let tenant = request.tenant()?;
        let id = request.get_ref().widget_id.clone();
        match self.state.widgets_owner.get(&id) {
            Some(owner) if owner == tenant.as_str() => Ok(TonicResponse::new(GetWidgetResponse {
                widget_id: id,
                title: "Tenant A Widget".to_string(),
            })),
            _ => Err(ConfDomainError::NotFound { id }.into()),
        }
    }

    async fn api_key_denied_action(
        &self,
        _request: TonicRequest<ApiKeyDeniedActionRequest>,
    ) -> Result<TonicResponse<ApiKeyDeniedActionResponse>, Status> {
        Ok(TonicResponse::new(ApiKeyDeniedActionResponse {}))
    }

    async fn admin_only(
        &self,
        _request: TonicRequest<AdminOnlyRequest>,
    ) -> Result<TonicResponse<AdminOnlyResponse>, Status> {
        Ok(TonicResponse::new(AdminOnlyResponse {}))
    }

    async fn create_idem(
        &self,
        request: TonicRequest<CreateIdemRequest>,
    ) -> Result<TonicResponse<CreateIdemResponse>, Status> {
        if request.get_ref().payload == "inflight_hold" {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let count = self.state.execution_count.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(TonicResponse::new(CreateIdemResponse {
            execution_count: count,
        }))
    }

    async fn with_rate(
        &self,
        _request: TonicRequest<WithRateRequest>,
    ) -> Result<TonicResponse<WithRateResponse>, Status> {
        Ok(TonicResponse::new(WithRateResponse {}))
    }

    async fn fail_internal(
        &self,
        _request: TonicRequest<FailInternalRequest>,
    ) -> Result<TonicResponse<FailInternalResponse>, Status> {
        Err(ConfDomainError::InternalSecretLeak.into())
    }
}

#[derive(Clone)]
struct EngineServiceImpl {
    state: FixtureRouterState,
}

#[tonic::async_trait]
impl EngineService for EngineServiceImpl {
    async fn gate_paid(
        &self,
        _request: TonicRequest<GatePaidRequest>,
    ) -> Result<TonicResponse<GatePaidResponse>, Status> {
        Ok(TonicResponse::new(GatePaidResponse {}))
    }

    async fn runtime_eval_error(
        &self,
        _request: TonicRequest<RuntimeEvalErrorRequest>,
    ) -> Result<TonicResponse<RuntimeEvalErrorResponse>, Status> {
        Ok(TonicResponse::new(RuntimeEvalErrorResponse {}))
    }

    async fn forbid_wins(
        &self,
        _request: TonicRequest<ForbidWinsRequest>,
    ) -> Result<TonicResponse<ForbidWinsResponse>, Status> {
        Ok(TonicResponse::new(ForbidWinsResponse {}))
    }

    async fn update_widget(
        &self,
        request: TonicRequest<UpdateWidgetRequest>,
    ) -> Result<TonicResponse<UpdateWidgetResponse>, Status> {
        let mode = self.state.resource_mode.as_str();
        if mode == "forgot_check" {
            let count = self.state.execution_count.fetch_add(1, Ordering::SeqCst) + 1;
            return Ok(TonicResponse::new(UpdateWidgetResponse {
                execution_count: count,
            }));
        }
        let handle = request.authz()?;
        let body = request.get_ref();
        let widget = SampleWidget {
            id: if body.widget_id.is_empty() {
                "widget-1".to_string()
            } else {
                body.widget_id.clone()
            },
            owner_user: "usr_member".to_string(),
            reserved_attr: body.reserved_attr || mode == "reserved_attr",
        };
        handle
            .check(&widget)
            .await
            .map_err(|e| -> Status { e.into() })?;
        let count = self.state.execution_count.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(TonicResponse::new(UpdateWidgetResponse {
            execution_count: count,
        }))
    }
}

#[derive(Clone, Default)]
struct InternalServiceImpl;

#[tonic::async_trait]
impl InternalService for InternalServiceImpl {
    async fn sync(
        &self,
        _request: TonicRequest<SyncRequest>,
    ) -> Result<TonicResponse<SyncResponse>, Status> {
        Ok(TonicResponse::new(SyncResponse {}))
    }
}

#[derive(Clone)]
struct StripPeerIpLayer;

impl<S> Layer<S> for StripPeerIpLayer {
    type Service = StripPeerIpService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        StripPeerIpService { inner }
    }
}

#[derive(Clone)]
struct StripPeerIpService<S> {
    inner: S,
}

impl<S> Service<Request<tonic::body::Body>> for StripPeerIpService<S>
where
    S: Service<
        Request<tonic::body::Body>,
        Response = Response<tonic::body::Body>,
        Error = Infallible,
    >,
{
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<tonic::body::Body>) -> Self::Future {
        req.extensions_mut().remove::<PeerAddr>();
        req.extensions_mut()
            .remove::<tonic::transport::server::TcpConnectInfo>();
        self.inner.call(req)
    }
}

#[derive(Clone)]
struct BreakCacheDeniedLayer {
    seen_keys: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl BreakCacheDeniedLayer {
    fn new() -> Self {
        Self {
            seen_keys: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<S> Layer<S> for BreakCacheDeniedLayer {
    type Service = BreakCacheDeniedService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        BreakCacheDeniedService {
            inner,
            seen_keys: self.seen_keys.clone(),
        }
    }
}

#[derive(Clone)]
struct BreakCacheDeniedService<S> {
    inner: S,
    seen_keys: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl<S> Service<Request<tonic::body::Body>> for BreakCacheDeniedService<S>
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
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response<tonic::body::Body>, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let idem_key = req
            .headers()
            .get(headers::IDEMPOTENCY_KEY)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let path = req.uri().path().to_string();
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);
        let seen = self.seen_keys.clone();
        Box::pin(async move {
            let mut resp = inner.call(req).await?;
            if let Some(key) = idem_key {
                let cache_key = format!("{path}:{key}");
                let mut map = seen.lock().unwrap_or_else(|e| e.into_inner());
                if let std::collections::hash_map::Entry::Vacant(e) = map.entry(cache_key) {
                    e.insert(Vec::new());
                } else {
                    resp.headers_mut().insert(
                        HeaderName::from_static(headers::IDEMPOTENT_REPLAY),
                        HeaderValue::from_static("true"),
                    );
                }
            }
            Ok(resp)
        })
    }
}

#[derive(Clone)]
struct BreakLeakDetailLayer;

impl<S> Layer<S> for BreakLeakDetailLayer {
    type Service = BreakLeakDetailService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        BreakLeakDetailService { inner }
    }
}

#[derive(Clone)]
struct BreakLeakDetailService<S> {
    inner: S,
}

impl<S> Service<Request<tonic::body::Body>> for BreakLeakDetailService<S>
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
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response<tonic::body::Body>, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);
        Box::pin(async move {
            let mut resp = inner.call(req).await?;
            let is_err = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s != "0");
            if is_err {
                resp.headers_mut().insert(
                    HeaderName::from_static(headers::SOURCE_DETAILS_BIN),
                    HeaderValue::from_static("U0VDUkVUX1NRTF9MRUFL"),
                );
                resp.headers_mut().insert(
                    HeaderName::from_static("grpc-message"),
                    HeaderValue::from_static("SELECT * FROM widgets canary_secret SECRET_SQL_LEAK"),
                );
            }
            Ok(resp)
        })
    }
}

pub fn default_fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("fixtures")
}

pub fn load_principals(path: &Path) -> Result<PrincipalsFile, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read principals {}: {e}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("invalid principals JSON {}: {e}", path.display()))
}

pub fn load_profile(path: &Path) -> Result<ProfileConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read profile {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid profile JSON {}: {e}", path.display()))
}

pub fn load_policy_model(profile: &ProfileConfig) -> Result<PolicyModel, String> {
    let mut model = vexrs_build::policy_model_from_descriptor_bytes(DESCRIPTOR_BYTES)
        .map_err(|e| format!("failed to decode descriptor: {e}"))?;
    let include_engine = profile.engine == "cedar" || profile.engine == "none_with_engine_model";
    if !include_engine {
        model.services.retain(|s| s.name != "EngineService");
    }
    if let Some(ref ov) = profile.rate_override {
        for svc in &mut model.services {
            for m in &mut svc.methods {
                if let Some(ref mut rate) = m.policy.as_mut().and_then(|p| p.rate.as_mut()) {
                    rate.requests = ov.requests;
                    rate.per_seconds = ov.per_seconds;
                }
            }
        }
    }
    Ok(model)
}

pub fn build_cedar_engine(
    model: &PolicyModel,
    profile: &ProfileConfig,
    policies_dir: &Path,
) -> Result<CedarEngine, String> {
    let gen_schema = generate_schema_for_model(model)?;
    let app_schema_path = policies_dir.join("app.cedarschema");
    let cedar_policies_path = policies_dir.join("conformance.cedar");
    let app_schema = std::fs::read_to_string(&app_schema_path)
        .map_err(|e| format!("failed to read {}: {e}", app_schema_path.display()))?;
    let policies = std::fs::read_to_string(&cedar_policies_path)
        .map_err(|e| format!("failed to read {}: {e}", cedar_policies_path.display()))?;
    let enforcement = if profile.enforcement == "shadow" {
        Enforcement::Shadow {
            until: SystemTime::now() + Duration::from_secs(3600),
        }
    } else {
        Enforcement::Enforce
    };
    CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", app_schema.as_str()),
        ]))
        .policies(PolicySource::embedded([(
            "conformance.cedar",
            policies.as_str(),
        )]))
        .entity_provider(Arc::new(PlanProvider {
            plan: profile.tenant_plan.clone(),
            fail: profile.entity_provider_fail,
        }))
        .tenant_profile_type("App::TenantProfile")
        .limits(EngineLimits::default())
        .enforcement(enforcement)
        .deny_warnings(true)
        .build()
        .map_err(|e| format!("failed to build CedarEngine: {e}"))
}

fn generate_schema_for_model(model: &PolicyModel) -> Result<String, String> {
    vexrs_cedar::generate_cedar_schema(
        model,
        &CedarSchemaOptions {
            tenant_profile_type: Some("App::TenantProfile".to_string()),
            user_profile_type: None,
        },
    )
    .map_err(|e| format!("failed to generate cedar schema: {e}"))
}

pub fn build_vexrs_instance(
    profile: &ProfileConfig,
    principals: &PrincipalsFile,
    policies_dir: &Path,
    events_path: Option<&Path>,
    break_mode: BreakMode,
) -> Result<Vexrs, String> {
    let model = load_policy_model(profile)?;
    let sink = NdjsonEventSink::from_path(events_path)?;

    let mut by_subject = HashMap::new();
    for entry in principals.principals.values() {
        by_subject.insert(entry.subject.clone(), entry.clone());
    }

    let credential_mode = match profile.credential_mode.as_str() {
        "first_wins" => CredentialMode::FirstWins,
        _ => CredentialMode::Strict,
    };
    let failure_policy = match profile.store_failure_policy.as_str() {
        "fail_open" => StoreFailurePolicy::FailOpen,
        _ => StoreFailurePolicy::FailClosed,
    };

    let mut builder: VexrsBuilder = Vexrs::builder()
        .policy_model(model.clone())
        .authenticator(JwtBearer::new(FixtureJwtVerifier {
            secret: principals.test_only_hs256_secret.as_bytes().to_vec(),
        }))
        .authenticator(ApiKeyAuthenticator::new(FixtureApiKeyVerifier {
            entries: principals.principals.clone(),
        }))
        .context_resolver(FixtureContextResolver {
            by_subject,
            skip_membership: break_mode == BreakMode::SkipMembership,
        })
        .credential_mode(credential_mode)
        .event_sink(sink)
        .emit_allow_events(true)
        .store_failure_policy(failure_policy);

    if profile.store_mode == "failing" {
        builder = builder
            .idempotency_store(FailingIdempotencyStore)
            .rate_limiter(FailingRateLimiter);
    }

    if profile.engine == "cedar" {
        let engine = build_cedar_engine(&model, profile, policies_dir)?;
        builder = builder.engine(engine);
    }

    builder.build().map_err(format_boot_error)
}

fn format_boot_error(err: BuildError) -> String {
    match err {
        BuildError::Violations(vs) => {
            let lines: Vec<String> = vs
                .iter()
                .map(|v| {
                    format!(
                        "VEXRS_BOOT_ERROR invariant={} target={} message={}",
                        v.invariant.code(),
                        v.target,
                        v.message
                    )
                })
                .collect();
            lines.join("\n")
        }
        other => format!("VEXRS_BOOT_ERROR invariant=BUILD message={other}"),
    }
}

pub fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let parsed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed))
        .allow_methods([Method::POST, Method::OPTIONS])
        .allow_headers([
            CONTENT_TYPE,
            AUTHORIZATION,
            HeaderName::from_static("x-grpc-web"),
            HeaderName::from_static("x-user-agent"),
            HeaderName::from_static(headers::CONTEXT),
            HeaderName::from_static(headers::API_KEY),
            HeaderName::from_static(headers::IDEMPOTENCY_KEY),
            HeaderName::from_static(headers::VERSION),
        ])
        .expose_headers([
            HeaderName::from_static("grpc-status"),
            HeaderName::from_static("grpc-message"),
            HeaderName::from_static("grpc-status-details-bin"),
            HeaderName::from_static(headers::IDEMPOTENT_REPLAY),
            HeaderName::from_static(headers::RETRY_AFTER),
            HeaderName::from_static(headers::VERSION),
        ])
}

pub fn build_routes(profile: &ProfileConfig, break_mode: BreakMode) -> Routes {
    let state = FixtureRouterState::new(profile.resource_mode.clone(), break_mode);
    let mut routes = Routes::new(ConfServiceServer::new(ConfServiceImpl {
        state: state.clone(),
    }))
    .add_service(InternalServiceServer::new(InternalServiceImpl));
    if profile.engine == "cedar" || profile.engine == "none_with_engine_model" {
        routes = routes.add_service(EngineServiceServer::new(EngineServiceImpl { state }));
    }
    routes
}

pub async fn spawn_fixture_server(
    listen_addr: &str,
    profile: ProfileConfig,
    principals: PrincipalsFile,
    policies_dir: &Path,
    events_path: Option<&Path>,
    break_mode: BreakMode,
) -> Result<(SocketAddr, oneshot::Sender<()>), String> {
    let vexrs = Arc::new(build_vexrs_instance(
        &profile,
        &principals,
        policies_dir,
        events_path,
        break_mode,
    )?);

    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind {listen_addr}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to get local_addr: {e}"))?;
    let incoming = TcpListenerStream::new(listener);
    let routes = build_routes(&profile, break_mode);
    let (tx, rx) = oneshot::channel::<()>();

    let cors = build_cors_layer(&profile.cors_allowed_origins);
    let inject_missing_ip = profile.inject_missing_peer_ip;

    tokio::spawn(async move {
        let server = tonic::transport::Server::builder()
            .accept_http1(true)
            .layer(cors)
            .layer(GrpcWebLayer::new())
            .layer(VexrsTelemetryLayer::new());

        let shutdown_fut = async {
            let _ = rx.await;
        };

        match (break_mode, inject_missing_ip) {
            (BreakMode::GateOff, false) => {
                let _ = server
                    .layer(StripSourceDetailsLayer::new())
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
            (BreakMode::GateOff, true) => {
                let _ = server
                    .layer(StripSourceDetailsLayer::new())
                    .layer(StripPeerIpLayer)
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
            (BreakMode::LeakDetail, false) => {
                let _ = server
                    .layer(BreakLeakDetailLayer)
                    .layer(VexrsGateLayer::new(vexrs))
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
            (BreakMode::LeakDetail, true) => {
                let _ = server
                    .layer(BreakLeakDetailLayer)
                    .layer(StripPeerIpLayer)
                    .layer(VexrsGateLayer::new(vexrs))
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
            (BreakMode::CacheDenied, false) => {
                let _ = server
                    .layer(StripSourceDetailsLayer::new())
                    .layer(BreakCacheDeniedLayer::new())
                    .layer(VexrsGateLayer::new(vexrs))
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
            (BreakMode::CacheDenied, true) => {
                let _ = server
                    .layer(StripSourceDetailsLayer::new())
                    .layer(BreakCacheDeniedLayer::new())
                    .layer(StripPeerIpLayer)
                    .layer(VexrsGateLayer::new(vexrs))
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
            (BreakMode::None | BreakMode::SkipMembership, true) => {
                let _ = server
                    .layer(StripSourceDetailsLayer::new())
                    .layer(StripPeerIpLayer)
                    .layer(VexrsGateLayer::new(vexrs))
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
            (BreakMode::None | BreakMode::SkipMembership, false) => {
                let _ = server
                    .layer(StripSourceDetailsLayer::new())
                    .layer(VexrsGateLayer::new(vexrs))
                    .add_routes(routes)
                    .serve_with_incoming_shutdown(incoming, shutdown_fut)
                    .await;
            }
        }
    });

    Ok((addr, tx))
}
