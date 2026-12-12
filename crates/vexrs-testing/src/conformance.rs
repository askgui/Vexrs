//! In-process `TestApp` conformance adapter executing the canonical JSON suite.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use http::{HeaderName, Request, Response, StatusCode};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tower_service::Service;
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_errors::{Code, VexrsError};
use vexrs_policy::{
    ApiKeyAccess, Auth, EnginePolicy, EngineStage, MethodInfo, MethodPolicy, MinRole, PolicyModel,
    RateKey, RateLimit, Scope, ServiceInfo, ServicePolicy, Surface,
};
use vexrs_server::{
    ApiKeyAuthenticator, ApiKeyIdentity, ApiKeyVerifier, AuthError, AuthorizationEngine,
    AuthzHandle, BoxFuture, BuildError, CachedResponse, ContextResolver, CredentialKind,
    CredentialMode, IdempotencyKey, IdempotencyLookup, IdempotencyStore, JwtBearer, OwnershipToken,
    Principal, RateLimitDecision, RateLimiter, ReasonCode, RequestExt, RequestedContext,
    SecurityEvent, StoreError, StoreFailurePolicy, TokenVerifier, Vexrs,
};

use crate::{TestApp, TestResponse};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, PartialEq, prost::Message)]
pub struct EchoRequestMsg {
    #[prost(string, tag = "1")]
    pub spoof_actor: String,
    #[prost(string, tag = "2")]
    pub spoof_tenant: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct EchoResponseMsg {
    #[prost(string, tag = "1")]
    pub effective_actor: String,
    #[prost(string, tag = "2")]
    pub effective_tenant: String,
    #[prost(string, tag = "3")]
    pub effective_org: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetWidgetRequestMsg {
    #[prost(string, tag = "1")]
    pub widget_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetWidgetResponseMsg {
    #[prost(string, tag = "1")]
    pub widget_id: String,
    #[prost(string, tag = "2")]
    pub title: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CreateIdemRequestMsg {
    #[prost(string, tag = "1")]
    pub payload: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CreateIdemResponseMsg {
    #[prost(uint64, tag = "1")]
    pub execution_count: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct UpdateWidgetRequestMsg {
    #[prost(string, tag = "1")]
    pub widget_id: String,
    #[prost(bool, tag = "2")]
    pub reserved_attr: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct UpdateWidgetResponseMsg {
    #[prost(uint64, tag = "1")]
    pub execution_count: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScenarioFile {
    pub schema_version: u32,
    pub suite_version: String,
    pub protocol_version: String,
    pub area: String,
    pub scenarios: Vec<Scenario>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub name: String,
    pub status: String,
    pub introduced_in: String,
    #[serde(default = "default_subject")]
    pub subject: String,
    pub tier: Vec<String>,
    pub requires: Vec<String>,
    pub profile: String,
    #[serde(default)]
    pub adapters: Option<Vec<String>>,
    #[serde(default)]
    pub given: GivenConfig,
    pub when: WhenConfig,
    pub then: ThenConfig,
}

fn default_subject() -> String {
    "server".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GivenConfig {
    #[serde(default)]
    pub seed_tenant_a_widget: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WhenConfig {
    pub action: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub credentials: Vec<String>,
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub per_call_headers: Vec<BTreeMap<String, String>>,
    #[serde(default)]
    pub body: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub repeat: Option<usize>,
    #[serde(default)]
    pub concurrent_inflight: bool,
}

fn default_transport() -> String {
    "grpc".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ThenConfig {
    #[serde(default)]
    pub grpc_status: Option<String>,
    #[serde(default)]
    pub per_call_grpc_status: Option<Vec<String>>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub event_layer: Option<String>,
    #[serde(default)]
    pub event_decision: Option<String>,
    #[serde(default)]
    pub forbidden_event_layers_prefix: Vec<String>,
    #[serde(default)]
    pub required_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub required_headers_last_call: BTreeMap<String, String>,
    #[serde(default)]
    pub forbidden_headers: Vec<String>,
    #[serde(default)]
    pub grpc_message_not_contains: Vec<String>,
    #[serde(default)]
    pub grpc_message_equals: Option<String>,
    #[serde(default)]
    pub body_assertions: Option<BodyAssertions>,
    #[serde(default)]
    pub boot: Option<BootExpectation>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BodyAssertions {
    #[serde(default)]
    pub effective_actor: Option<String>,
    #[serde(default)]
    pub effective_tenant: Option<String>,
    #[serde(default)]
    pub execution_count: Option<u64>,
    #[serde(default)]
    pub execution_counts_per_call: Option<Vec<u64>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BootExpectation {
    pub expect_failure: bool,
    pub invariant: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateOverride {
    pub requests: u32,
    pub per_seconds: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileSpec {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictStatus {
    Pass,
    Fail,
    Skipped,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub id: String,
    pub name: String,
    pub status: VerdictStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub tiers_checked: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub skipped: usize,
    pub not_applicable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub schema_version: u32,
    pub suite_version: String,
    pub protocol_version: String,
    pub adapter: String,
    pub tiers: Vec<String>,
    pub capabilities: Vec<String>,
    pub summary: ReportSummary,
    pub results: Vec<ScenarioResult>,
}

impl ConformanceReport {
    pub fn is_clean(&self) -> bool {
        self.summary.fail == 0 && self.summary.skipped == 0
    }
}

pub type EngineFactory = Arc<
    dyn Fn(&PolicyModel, &ProfileSpec) -> Result<Arc<dyn AuthorizationEngine>, String>
        + Send
        + Sync,
>;

pub type ResourceChecker = Arc<
    dyn Fn(&AuthzHandle, &str, bool) -> BoxFuture<'static, Result<(), tonic::Status>> + Send + Sync,
>;

#[derive(Clone)]
pub struct InProcessOptions {
    pub scenarios_dir: PathBuf,
    pub principals_path: PathBuf,
    pub profiles_dir: PathBuf,
    pub area_filter: Option<BTreeSet<String>>,
    pub capabilities: BTreeSet<String>,
    pub tiers: BTreeSet<String>,
    pub engine_factory: Option<EngineFactory>,
    pub resource_checker: Option<ResourceChecker>,
}

impl InProcessOptions {
    pub fn from_conformance_root(root: &Path) -> Self {
        Self {
            scenarios_dir: root.join("scenarios"),
            principals_path: root.join("fixtures").join("principals.json"),
            profiles_dir: root.join("fixtures").join("profiles"),
            area_filter: None,
            capabilities: ["core", "events", "store-failure-injection"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            tiers: ["W", "E", "B"].into_iter().map(str::to_string).collect(),
            engine_factory: None,
            resource_checker: None,
        }
    }
}

pub fn conformance_policy_model(profile: &ProfileSpec) -> PolicyModel {
    let rate = profile.rate_override.as_ref().map_or(
        RateLimit {
            requests: 2,
            per_seconds: 60,
            key: RateKey::ByIp,
        },
        |r| RateLimit {
            requests: r.requests,
            per_seconds: r.per_seconds,
            key: RateKey::ByIp,
        },
    );

    let conf_service = ServiceInfo {
        package: "app.api.conf.v1".to_string(),
        name: "ConfService".to_string(),
        policy: Some(ServicePolicy {
            surface: Surface::Api,
            default_scope: Scope::Tenant,
            default_engine_stage: EngineStage::Off,
        }),
        methods: vec![
            MethodInfo {
                name: "Echo".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Required,
                    min_role: MinRole::Member,
                    api_key: ApiKeyAccess::Allowed,
                    read_only: true,
                    ..MethodPolicy::default()
                }),
                ..MethodInfo::default()
            },
            MethodInfo {
                name: "GetWidget".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Required,
                    min_role: MinRole::Member,
                    api_key: ApiKeyAccess::Allowed,
                    read_only: true,
                    ..MethodPolicy::default()
                }),
                ..MethodInfo::default()
            },
            MethodInfo {
                name: "ApiKeyDeniedAction".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Required,
                    min_role: MinRole::Member,
                    api_key: ApiKeyAccess::Denied,
                    read_only: true,
                    ..MethodPolicy::default()
                }),
                ..MethodInfo::default()
            },
            MethodInfo {
                name: "AdminOnly".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Required,
                    min_role: MinRole::AdminRole,
                    api_key: ApiKeyAccess::Denied,
                    read_only: true,
                    ..MethodPolicy::default()
                }),
                ..MethodInfo::default()
            },
            MethodInfo {
                name: "CreateIdem".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Required,
                    min_role: MinRole::Member,
                    api_key: ApiKeyAccess::Allowed,
                    idempotent: true,
                    ..MethodPolicy::default()
                }),
                ..MethodInfo::default()
            },
            MethodInfo {
                name: "WithRate".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Anonymous,
                    scope: Scope::None,
                    read_only: true,
                    rate: Some(rate),
                    ..MethodPolicy::default()
                }),
                ..MethodInfo::default()
            },
            MethodInfo {
                name: "FailInternal".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Required,
                    min_role: MinRole::Member,
                    api_key: ApiKeyAccess::Allowed,
                    read_only: true,
                    ..MethodPolicy::default()
                }),
                ..MethodInfo::default()
            },
        ],
    };

    let internal_service = ServiceInfo {
        package: "app.internal.conf.v1".to_string(),
        name: "InternalService".to_string(),
        policy: Some(ServicePolicy {
            surface: Surface::Internal,
            default_scope: Scope::None,
            default_engine_stage: EngineStage::Off,
        }),
        methods: vec![MethodInfo {
            name: "Sync".to_string(),
            policy: Some(MethodPolicy {
                auth: Auth::Required,
                min_role: MinRole::Member,
                api_key: ApiKeyAccess::Denied,
                read_only: true,
                ..MethodPolicy::default()
            }),
            ..MethodInfo::default()
        }],
    };

    let mut services = vec![conf_service, internal_service];
    if profile.engine == "cedar" || profile.engine == "none_with_engine_model" {
        services.push(ServiceInfo {
            package: "app.api.conf.v1".to_string(),
            name: "EngineService".to_string(),
            policy: Some(ServicePolicy {
                surface: Surface::Api,
                default_scope: Scope::Tenant,
                default_engine_stage: EngineStage::Off,
            }),
            methods: vec![
                MethodInfo {
                    name: "GatePaid".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::AdminRole,
                        api_key: ApiKeyAccess::Denied,
                        read_only: true,
                        engine: Some(EnginePolicy {
                            stage: EngineStage::Gate,
                            resource_type: String::new(),
                        }),
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                },
                MethodInfo {
                    name: "RuntimeEvalError".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Allowed,
                        read_only: true,
                        engine: Some(EnginePolicy {
                            stage: EngineStage::Gate,
                            resource_type: String::new(),
                        }),
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                },
                MethodInfo {
                    name: "ForbidWins".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Allowed,
                        read_only: true,
                        engine: Some(EnginePolicy {
                            stage: EngineStage::Gate,
                            resource_type: String::new(),
                        }),
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                },
                MethodInfo {
                    name: "UpdateWidget".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Denied,
                        idempotent: true,
                        engine: Some(EnginePolicy {
                            stage: EngineStage::Resource,
                            resource_type: "App::Widget".to_string(),
                        }),
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                },
            ],
        });
    }

    PolicyModel {
        services,
        ..PolicyModel::default()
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

struct InProcessJwtVerifier {
    secret: Vec<u8>,
}

impl TokenVerifier for InProcessJwtVerifier {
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

struct InProcessApiKeyVerifier {
    entries: HashMap<String, PrincipalEntry>,
}

impl ApiKeyVerifier for InProcessApiKeyVerifier {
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

struct InProcessContextResolver {
    by_subject: HashMap<String, PrincipalEntry>,
}

impl ContextResolver for InProcessContextResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            let Some(entry) = self.by_subject.get(&principal.subject) else {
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
            let role = principal.role.unwrap_or_else(|| parse_role(&entry.role));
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
        Box::pin(async { Err(StoreError::new("simulated idempotency outage")) })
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
        _limit: &'a RateLimit,
    ) -> BoxFuture<'a, Result<RateLimitDecision, StoreError>> {
        Box::pin(async { Err(StoreError::new("simulated rate limiter outage")) })
    }
}

#[derive(Debug)]
enum ConfDomainError {
    NotFound { id: String },
    InternalSecretLeak,
}

impl fmt::Display for ConfDomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfDomainError::NotFound { id } => write!(
                f,
                "widget {id} belongs to ten_a; SELECT * FROM widgets WHERE canary_secret = 'x'"
            ),
            ConfDomainError::InternalSecretLeak => {
                write!(f, "SECRET_SQL_LEAK table=users token=topsecret")
            }
        }
    }
}

impl std::error::Error for ConfDomainError {}

impl VexrsError for ConfDomainError {
    fn code(&self) -> Code {
        match self {
            ConfDomainError::NotFound { .. } => Code::NotFound,
            ConfDomainError::InternalSecretLeak => Code::Internal,
        }
    }

    fn public_message(&self) -> Option<&'static str> {
        match self {
            ConfDomainError::NotFound { .. } => Some("widget not found"),
            ConfDomainError::InternalSecretLeak => None,
        }
    }
}

#[derive(Clone)]
struct InProcessConfRouter {
    execution_count: Arc<AtomicU64>,
    resource_mode: String,
    resource_checker: Option<ResourceChecker>,
}

impl Service<Request<tonic::body::Body>> for InProcessConfRouter {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Response<tonic::body::Body>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let execution_count = self.execution_count.clone();
        let resource_mode = self.resource_mode.clone();
        let resource_checker = self.resource_checker.clone();

        Box::pin(async move {
            use http_body_util::BodyExt as _;
            let path = req.uri().path().to_string();
            let (parts, body) = req.into_parts();
            let raw_bytes = body
                .collect()
                .await
                .map(|b| b.to_bytes().to_vec())
                .unwrap_or_default();
            let payload_bytes = if raw_bytes.len() >= 5 {
                &raw_bytes[5..]
            } else {
                &[]
            };
            let tonic_req =
                tonic::Request::from_http(Request::from_parts(parts, tonic::body::Body::empty()));

            let resp = match path.as_str() {
                "/app.api.conf.v1.ConfService/Echo" => {
                    let state = match tonic_req.authorized_state() {
                        Ok(s) => s,
                        Err(st) => return Ok(st.into_http::<tonic::body::Body>()),
                    };
                    let actor = match state.actor() {
                        Actor::User(u) => u.as_str().to_string(),
                        Actor::ApiKey { id } => id,
                        Actor::ResourceHolder { resource } => resource,
                        Actor::Service { name } => name,
                    };
                    let tenant = state
                        .tenant()
                        .map(|t| t.as_str().to_string())
                        .unwrap_or_default();
                    let org = state
                        .organization()
                        .map(|o| o.as_str().to_string())
                        .unwrap_or_default();
                    ok_grpc_msg(&EchoResponseMsg {
                        effective_actor: actor,
                        effective_tenant: tenant,
                        effective_org: org,
                    })
                }
                "/app.api.conf.v1.ConfService/GetWidget" => {
                    let tenant = match tonic_req.tenant() {
                        Ok(t) => t,
                        Err(st) => return Ok(st.into_http::<tonic::body::Body>()),
                    };
                    let req_msg = GetWidgetRequestMsg::decode(payload_bytes).unwrap_or_default();
                    if req_msg.widget_id == "widget_a_1" && tenant.as_str() == "ten_a" {
                        ok_grpc_msg(&GetWidgetResponseMsg {
                            widget_id: req_msg.widget_id,
                            title: "Tenant A Widget".to_string(),
                        })
                    } else {
                        let st = vexrs_errors::to_tonic_status(&ConfDomainError::NotFound {
                            id: req_msg.widget_id,
                        });
                        st.into_http::<tonic::body::Body>()
                    }
                }
                "/app.api.conf.v1.ConfService/CreateIdem" => {
                    let req_msg = CreateIdemRequestMsg::decode(payload_bytes).unwrap_or_default();
                    if req_msg.payload == "inflight_hold" {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    let count = execution_count.fetch_add(1, Ordering::SeqCst) + 1;
                    ok_grpc_msg(&CreateIdemResponseMsg {
                        execution_count: count,
                    })
                }
                "/app.api.conf.v1.ConfService/FailInternal" => {
                    let st = vexrs_errors::to_tonic_status(&ConfDomainError::InternalSecretLeak);
                    st.into_http::<tonic::body::Body>()
                }
                "/app.api.conf.v1.EngineService/UpdateWidget" => {
                    if resource_mode == "forgot_check" {
                        let count = execution_count.fetch_add(1, Ordering::SeqCst) + 1;
                        return Ok(ok_grpc_msg(&UpdateWidgetResponseMsg {
                            execution_count: count,
                        }));
                    }
                    let handle = match tonic_req.authz() {
                        Ok(h) => h,
                        Err(st) => return Ok(st.into_http::<tonic::body::Body>()),
                    };
                    let req_msg = UpdateWidgetRequestMsg::decode(payload_bytes).unwrap_or_default();
                    let widget_id = if req_msg.widget_id.is_empty() {
                        "widget-1".to_string()
                    } else {
                        req_msg.widget_id
                    };
                    let reserved = req_msg.reserved_attr || resource_mode == "reserved_attr";
                    if let Some(ref checker) = resource_checker {
                        if let Err(st) = checker(&handle, &widget_id, reserved).await {
                            return Ok(st.into_http::<tonic::body::Body>());
                        }
                    }
                    let count = execution_count.fetch_add(1, Ordering::SeqCst) + 1;
                    ok_grpc_msg(&UpdateWidgetResponseMsg {
                        execution_count: count,
                    })
                }
                _ => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "0")
                    .body(tonic::body::Body::empty())
                    .unwrap(),
            };
            Ok(resp)
        })
    }
}

fn ok_grpc_msg<M: prost::Message>(msg: &M) -> Response<tonic::body::Body> {
    use http_body_util::BodyExt as _;
    let payload = msg.encode_to_vec();
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    let body = tonic::body::Body::new(
        http_body_util::Full::new(bytes::Bytes::from(frame))
            .map_err(|never: Infallible| -> tonic::Status { match never {} }),
    );
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", "0")
        .body(body)
        .unwrap()
}

fn decode_grpc_frame<M: prost::Message + Default>(bytes: &[u8]) -> Result<M, String> {
    if bytes.len() < 5 {
        return Err(format!("gRPC frame too short ({} bytes)", bytes.len()));
    }
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if bytes.len() < 5 + len {
        return Err(format!(
            "truncated gRPC frame (need {}, got {})",
            5 + len,
            bytes.len()
        ));
    }
    M::decode(&bytes[5..5 + len]).map_err(|e| format!("protobuf decode failed: {e}"))
}

fn grpc_code_name(code: Code) -> &'static str {
    match code {
        Code::Ok => "Ok",
        Code::Cancelled => "Cancelled",
        Code::Unknown => "Unknown",
        Code::InvalidArgument => "InvalidArgument",
        Code::DeadlineExceeded => "DeadlineExceeded",
        Code::NotFound => "NotFound",
        Code::AlreadyExists => "AlreadyExists",
        Code::PermissionDenied => "PermissionDenied",
        Code::ResourceExhausted => "ResourceExhausted",
        Code::FailedPrecondition => "FailedPrecondition",
        Code::Aborted => "Aborted",
        Code::OutOfRange => "OutOfRange",
        Code::Unimplemented => "Unimplemented",
        Code::Internal => "Internal",
        Code::Unavailable => "Unavailable",
        Code::DataLoss => "DataLoss",
        Code::Unauthenticated => "Unauthenticated",
    }
}

fn encode_request_payload(
    method: &str,
    body: &serde_json::Map<String, serde_json::Value>,
) -> Vec<u8> {
    let get_str = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let get_bool = |k: &str| body.get(k).and_then(|v| v.as_bool()).unwrap_or(false);

    match method {
        "app.api.conf.v1.ConfService/Echo" => EchoRequestMsg {
            spoof_actor: get_str("spoof_actor"),
            spoof_tenant: get_str("spoof_tenant"),
        }
        .encode_to_vec(),
        "app.api.conf.v1.ConfService/GetWidget" => GetWidgetRequestMsg {
            widget_id: get_str("widget_id"),
        }
        .encode_to_vec(),
        "app.api.conf.v1.ConfService/CreateIdem" => CreateIdemRequestMsg {
            payload: get_str("payload"),
        }
        .encode_to_vec(),
        "app.api.conf.v1.EngineService/UpdateWidget" => UpdateWidgetRequestMsg {
            widget_id: get_str("widget_id"),
            reserved_attr: get_bool("reserved_attr"),
        }
        .encode_to_vec(),
        _ => Vec::new(),
    }
}

fn load_scenarios(
    dir: &Path,
    area_filter: Option<&BTreeSet<String>>,
) -> Result<(String, Vec<Scenario>), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read scenarios dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|p| p.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    entries.sort();
    let mut suite_version = String::new();
    let mut all = Vec::new();
    for path in entries {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let parsed: ScenarioFile = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid scenario JSON {}: {e}", path.display()))?;
        if let Some(filter) = area_filter {
            if !filter.contains(&parsed.area) {
                continue;
            }
        }
        if suite_version.is_empty() {
            suite_version = parsed.suite_version;
        }
        all.extend(parsed.scenarios);
    }
    Ok((suite_version, all))
}

fn load_principals(path: &Path) -> Result<PrincipalsFile, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read principals {}: {e}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("invalid principals JSON {}: {e}", path.display()))
}

pub fn load_profile(profiles_dir: &Path, name: &str) -> Result<ProfileSpec, String> {
    let path = profiles_dir.join(format!("{name}.json"));
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("failed to read profile {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid profile JSON {}: {e}", path.display()))
}

pub async fn run_inprocess_suite(opts: &InProcessOptions) -> Result<ConformanceReport, String> {
    let (suite_version, scenarios) =
        load_scenarios(&opts.scenarios_dir, opts.area_filter.as_ref())?;
    let principals = load_principals(&opts.principals_path)?;

    let mut by_subject = HashMap::new();
    for entry in principals.principals.values() {
        by_subject.insert(entry.subject.clone(), entry.clone());
    }

    let mut results = Vec::new();
    let mut summary = ReportSummary::default();

    for sc in &scenarios {
        summary.total += 1;

        if sc.status == "retired" {
            summary.not_applicable += 1;
            results.push(ScenarioResult {
                id: sc.id.clone(),
                name: sc.name.clone(),
                status: VerdictStatus::NotApplicable,
                reason: Some("retired".to_string()),
                tiers_checked: Vec::new(),
                profile: Some(sc.profile.clone()),
                duration_ms: Some(0),
            });
            continue;
        }

        if let Some(ref adapters) = sc.adapters {
            if !adapters.iter().any(|a| a == "rust") {
                summary.not_applicable += 1;
                results.push(ScenarioResult {
                    id: sc.id.clone(),
                    name: sc.name.clone(),
                    status: VerdictStatus::NotApplicable,
                    reason: Some("adapter 'rust' excluded by scenario".to_string()),
                    tiers_checked: Vec::new(),
                    profile: Some(sc.profile.clone()),
                    duration_ms: Some(0),
                });
                continue;
            }
        }

        let missing_caps: Vec<String> = sc
            .requires
            .iter()
            .filter(|c| !opts.capabilities.contains(*c))
            .cloned()
            .collect();
        if !missing_caps.is_empty() {
            summary.not_applicable += 1;
            results.push(ScenarioResult {
                id: sc.id.clone(),
                name: sc.name.clone(),
                status: VerdictStatus::NotApplicable,
                reason: Some(format!("missing capability: {}", missing_caps.join(", "))),
                tiers_checked: Vec::new(),
                profile: Some(sc.profile.clone()),
                duration_ms: Some(0),
            });
            continue;
        }

        let active_tiers: Vec<String> = sc
            .tier
            .iter()
            .filter(|t| opts.tiers.contains(*t))
            .cloned()
            .collect();
        if active_tiers.is_empty() {
            summary.not_applicable += 1;
            results.push(ScenarioResult {
                id: sc.id.clone(),
                name: sc.name.clone(),
                status: VerdictStatus::NotApplicable,
                reason: Some("no selected tiers apply".to_string()),
                tiers_checked: Vec::new(),
                profile: Some(sc.profile.clone()),
                duration_ms: Some(0),
            });
            continue;
        }

        let t0 = Instant::now();
        let profile = load_profile(&opts.profiles_dir, &sc.profile)?;
        let model = conformance_policy_model(&profile);

        let credential_mode = match profile.credential_mode.as_str() {
            "first_wins" => CredentialMode::FirstWins,
            _ => CredentialMode::Strict,
        };
        let failure_policy = match profile.store_failure_policy.as_str() {
            "fail_open" => StoreFailurePolicy::FailOpen,
            _ => StoreFailurePolicy::FailClosed,
        };

        let mut builder = Vexrs::builder()
            .policy_model(model.clone())
            .authenticator(JwtBearer::new(InProcessJwtVerifier {
                secret: principals.test_only_hs256_secret.as_bytes().to_vec(),
            }))
            .authenticator(ApiKeyAuthenticator::new(InProcessApiKeyVerifier {
                entries: principals.principals.clone(),
            }))
            .context_resolver(InProcessContextResolver {
                by_subject: by_subject.clone(),
            })
            .credential_mode(credential_mode)
            .emit_allow_events(true)
            .store_failure_policy(failure_policy);

        if profile.store_mode == "failing" {
            builder = builder
                .idempotency_store(FailingIdempotencyStore)
                .rate_limiter(FailingRateLimiter);
        }

        if profile.engine == "cedar" {
            let Some(ref factory) = opts.engine_factory else {
                record_verdict(
                    &mut summary,
                    &mut results,
                    sc,
                    VerdictStatus::Skipped,
                    Some("no engine_factory provided for profile".to_string()),
                    active_tiers,
                    t0.elapsed().as_millis() as u64,
                );
                continue;
            };
            let engine = factory(&model, &profile)?;
            builder = builder.engine(engine);
        }

        let router = InProcessConfRouter {
            execution_count: Arc::new(AtomicU64::new(0)),
            resource_mode: profile.resource_mode.clone(),
            resource_checker: opts.resource_checker.clone(),
        };

        if sc.when.action == "boot" {
            let res = TestApp::from_builder(builder, router);
            let outcome = verify_boot(res.err(), sc.then.boot.as_ref());
            let (status, reason) = match outcome {
                Ok(()) => (VerdictStatus::Pass, None),
                Err(e) => (VerdictStatus::Fail, Some(e)),
            };
            record_verdict(
                &mut summary,
                &mut results,
                sc,
                status,
                reason,
                active_tiers,
                t0.elapsed().as_millis() as u64,
            );
            continue;
        }

        let app = TestApp::from_builder(builder, router)
            .map_err(|e| format!("failed to build TestApp for {}: {e}", sc.id))?;
        let eval = run_and_verify_inprocess(sc, &app, &profile, &principals, &active_tiers).await;
        let (status, reason) = match eval {
            Ok(()) => (VerdictStatus::Pass, None),
            Err(e) => (VerdictStatus::Fail, Some(e)),
        };
        record_verdict(
            &mut summary,
            &mut results,
            sc,
            status,
            reason,
            active_tiers,
            t0.elapsed().as_millis() as u64,
        );
    }

    Ok(ConformanceReport {
        schema_version: 1,
        suite_version,
        protocol_version: "1".to_string(),
        adapter: "rust".to_string(),
        tiers: opts.tiers.iter().cloned().collect(),
        capabilities: opts.capabilities.iter().cloned().collect(),
        summary,
        results,
    })
}

fn verify_boot(err: Option<BuildError>, expected: Option<&BootExpectation>) -> Result<(), String> {
    let Some(boot) = expected else {
        return Err("missing then.boot expectation".to_string());
    };
    match (boot.expect_failure, err) {
        (true, Some(BuildError::Violations(vs))) => {
            if vs.iter().any(|v| v.invariant.code() == boot.invariant) {
                Ok(())
            } else {
                Err(format!(
                    "expected invariant {}, got {:?}",
                    boot.invariant, vs
                ))
            }
        }
        (true, Some(other)) => Err(format!("expected BuildError::Violations, got {other}")),
        (true, None) => Err("expected boot failure, but builder succeeded".to_string()),
        (false, Some(e)) => Err(format!("expected boot success, got {e}")),
        (false, None) => Ok(()),
    }
}

fn build_inprocess_call<'a>(
    app: &'a TestApp<InProcessConfRouter>,
    sc: &Scenario,
    call_idx: usize,
    profile: &ProfileSpec,
    principals: &PrincipalsFile,
) -> Result<(crate::CallBuilder<'a, InProcessConfRouter>, Vec<String>), String> {
    let method = sc
        .when
        .method
        .as_deref()
        .ok_or_else(|| "missing when.method".to_string())?;
    let payload = encode_request_payload(method, &sc.when.body);
    let mut call = app.call(method).grpc_frame(&payload);

    if profile.inject_missing_peer_ip {
        call = call.without_peer_addr();
    } else {
        let addr: SocketAddr = "198.51.100.7:12345".parse().unwrap();
        call = call.remote_addr(addr.ip());
    }

    let mut secrets = Vec::new();
    for cred in &sc.when.credentials {
        let entry = principals
            .principals
            .get(cred)
            .ok_or_else(|| format!("unknown principal '{cred}'"))?;
        match entry.kind.as_str() {
            "bearer" => {
                let jwt = sign_test_jwt(
                    &principals.test_only_hs256_secret,
                    &entry.subject,
                    &entry.role,
                );
                secrets.push(jwt.clone());
                call = call.header("authorization", &format!("Bearer {jwt}"));
            }
            "api_key" => {
                let tok = entry
                    .token
                    .clone()
                    .ok_or_else(|| format!("api_key '{cred}' missing token"))?;
                secrets.push(tok.clone());
                call = call.header(headers::API_KEY, &tok);
            }
            other => return Err(format!("unsupported credential kind '{other}'")),
        }
    }

    if let Some(ref ctx) = sc.when.context {
        call = call.header(headers::CONTEXT, ctx);
    }

    let mut merged = sc.when.headers.clone();
    if let Some(per_call) = sc.when.per_call_headers.get(call_idx) {
        for (k, v) in per_call {
            merged.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &merged {
        call = call.header(k, v);
    }

    Ok((call, secrets))
}

async fn run_and_verify_inprocess(
    sc: &Scenario,
    app: &TestApp<InProcessConfRouter>,
    profile: &ProfileSpec,
    principals: &PrincipalsFile,
    active_tiers: &[String],
) -> Result<(), String> {
    app.security_events().clear();
    let repeat = sc.when.repeat.unwrap_or(1);
    let mut responses: Vec<TestResponse> = Vec::with_capacity(repeat);
    let mut secrets_used = Vec::new();

    if sc.when.concurrent_inflight {
        let (c1, s1) = build_inprocess_call(app, sc, 0, profile, principals)?;
        let (c2, s2) = build_inprocess_call(app, sc, 1, profile, principals)?;
        secrets_used.extend(s1);
        secrets_used.extend(s2);
        let f1 = c1.send();
        let f2 = async {
            tokio::time::sleep(Duration::from_millis(40)).await;
            c2.send().await
        };
        let (r1, r2) = tokio::join!(f1, f2);
        responses.push(r1);
        responses.push(r2);
    } else {
        for idx in 0..repeat {
            let (call, s) = build_inprocess_call(app, sc, idx, profile, principals)?;
            secrets_used.extend(s);
            responses.push(call.send().await);
        }
    }

    if active_tiers.iter().any(|t| t == "W") {
        verify_inprocess_wire(sc, &responses)?;
    }
    if active_tiers.iter().any(|t| t == "E") {
        let events = app.security_events().events();
        verify_inprocess_events(sc, app, &events, &secrets_used)?;
    }
    Ok(())
}

fn header_value(resp: &TestResponse, key: &str) -> Option<String> {
    let name = HeaderName::from_bytes(key.as_bytes()).ok()?;
    resp.headers
        .get(&name)
        .or_else(|| resp.trailers().get(&name))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn verify_inprocess_wire(sc: &Scenario, responses: &[TestResponse]) -> Result<(), String> {
    let last = responses
        .last()
        .ok_or_else(|| "no responses recorded".to_string())?;

    if let Some(ref per_call) = sc.then.per_call_grpc_status {
        if per_call.len() != responses.len() {
            return Err(format!(
                "expected {} calls, got {}",
                per_call.len(),
                responses.len()
            ));
        }
        for (idx, (exp, resp)) in per_call.iter().zip(responses.iter()).enumerate() {
            let actual = grpc_code_name(resp.code());
            if actual != exp {
                return Err(format!("call #{idx}: expected {exp}, got {actual}"));
            }
        }
    } else if let Some(ref exp) = sc.then.grpc_status {
        let actual = grpc_code_name(last.code());
        if actual != exp {
            return Err(format!("expected {exp}, got {actual}"));
        }
    }

    for (k, v) in &sc.then.required_headers {
        check_inprocess_header(last, k, v)?;
    }
    for (k, v) in &sc.then.required_headers_last_call {
        check_inprocess_header(last, k, v)?;
    }

    for resp in responses {
        for forbidden in &sc.then.forbidden_headers {
            if header_value(resp, forbidden).is_some() {
                return Err(format!("forbidden header '{forbidden}' present"));
            }
        }
        let msg = header_value(resp, "grpc-message").unwrap_or_default();
        for needle in &sc.then.grpc_message_not_contains {
            if msg.contains(needle) {
                return Err(format!("grpc-message leaked '{needle}': '{msg}'"));
            }
        }
    }

    if let Some(ref exact) = sc.then.grpc_message_equals {
        let msg = percent_decode(&header_value(last, "grpc-message").unwrap_or_default());
        if &msg != exact {
            return Err(format!("expected grpc-message '{exact}', got '{msg}'"));
        }
    }

    if let Some(ref body_assert) = sc.then.body_assertions {
        let method = sc.when.method.as_deref().unwrap_or("");
        if body_assert.effective_actor.is_some() || body_assert.effective_tenant.is_some() {
            let echo: EchoResponseMsg = decode_grpc_frame(last.body_bytes())?;
            if let Some(ref exp_actor) = body_assert.effective_actor {
                if &echo.effective_actor != exp_actor {
                    return Err(format!(
                        "expected effective_actor '{exp_actor}', got '{}'",
                        echo.effective_actor
                    ));
                }
            }
            if let Some(ref exp_tenant) = body_assert.effective_tenant {
                if &echo.effective_tenant != exp_tenant {
                    return Err(format!(
                        "expected effective_tenant '{exp_tenant}', got '{}'",
                        echo.effective_tenant
                    ));
                }
            }
        }
        if let Some(ref exp_counts) = body_assert.execution_counts_per_call {
            for (idx, (exp_c, resp)) in exp_counts.iter().zip(responses.iter()).enumerate() {
                let actual = decode_exec_count(method, resp.body_bytes())?;
                if actual != *exp_c {
                    return Err(format!(
                        "call #{idx}: expected execution_count {exp_c}, got {actual}"
                    ));
                }
            }
        }
        if let Some(exp_c) = body_assert.execution_count {
            let actual = decode_exec_count(method, last.body_bytes())?;
            if actual != exp_c {
                return Err(format!("expected execution_count {exp_c}, got {actual}"));
            }
        }
    }

    Ok(())
}

fn decode_exec_count(method: &str, bytes: &[u8]) -> Result<u64, String> {
    if method.ends_with("/CreateIdem") {
        let msg: CreateIdemResponseMsg = decode_grpc_frame(bytes)?;
        Ok(msg.execution_count)
    } else {
        let msg: UpdateWidgetResponseMsg = decode_grpc_frame(bytes)?;
        Ok(msg.execution_count)
    }
}

fn check_inprocess_header(resp: &TestResponse, key: &str, expected: &str) -> Result<(), String> {
    let Some(actual) = header_value(resp, key) else {
        return Err(format!("missing required header '{key}'"));
    };
    if expected != "<present>" && actual != expected {
        return Err(format!(
            "header '{key}': expected '{expected}', got '{actual}'"
        ));
    }
    Ok(())
}

fn verify_inprocess_events(
    sc: &Scenario,
    app: &TestApp<InProcessConfRouter>,
    events: &[SecurityEvent],
    secrets: &[String],
) -> Result<(), String> {
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    if !secret_refs.is_empty() {
        app.security_events().assert_no_secrets(&secret_refs);
    }

    for prefix in &sc.then.forbidden_event_layers_prefix {
        if let Some(ev) = events.iter().find(|e| e.layer.starts_with(prefix.as_str())) {
            return Err(format!(
                "forbidden event layer matching '{prefix}' emitted: {}",
                ev.layer
            ));
        }
    }

    if sc.then.reason_code.is_some()
        || sc.then.event_layer.is_some()
        || sc.then.event_decision.is_some()
    {
        let matched = events.iter().any(|ev| {
            let rc_ok = sc
                .then
                .reason_code
                .as_ref()
                .is_none_or(|rc| ev.reason_code.map(ReasonCode::as_str) == Some(rc.as_str()));
            let layer_ok = sc
                .then
                .event_layer
                .as_ref()
                .is_none_or(|l| ev.layer == l.as_str());
            let dec_ok = sc
                .then
                .event_decision
                .as_ref()
                .is_none_or(|d| ev.decision.as_str() == d.as_str());
            rc_ok && layer_ok && dec_ok
        });
        if !matched {
            return Err(format!(
                "no SecurityEvent matched (reason_code={:?}, layer={:?}, decision={:?}); events={:?}",
                sc.then.reason_code, sc.then.event_layer, sc.then.event_decision, events
            ));
        }
    }

    Ok(())
}

fn record_verdict(
    summary: &mut ReportSummary,
    results: &mut Vec<ScenarioResult>,
    sc: &Scenario,
    status: VerdictStatus,
    reason: Option<String>,
    tiers_checked: Vec<String>,
    duration_ms: u64,
) {
    match status {
        VerdictStatus::Pass => summary.pass += 1,
        VerdictStatus::Fail => summary.fail += 1,
        VerdictStatus::Skipped => summary.skipped += 1,
        VerdictStatus::NotApplicable => summary.not_applicable += 1,
    }
    results.push(ScenarioResult {
        id: sc.id.clone(),
        name: sc.name.clone(),
        status,
        reason,
        tiers_checked,
        profile: Some(sc.profile.clone()),
        duration_ms: Some(duration_ms),
    });
}
