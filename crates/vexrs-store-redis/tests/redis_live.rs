//! Live multi-replica integration and conformance tests against Redis.
//!
//! Set `VEXRS_TEST_REDIS_URL` (e.g. `redis://127.0.0.1:6379`) to run against live Redis.
//! Set `VEXRS_REQUIRE_LIVE_REDIS=1` in CI to fail loudly if the URL is missing.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Ready;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use tower_service::Service;
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_errors::{Code, VexrsError};
use vexrs_outbox::{JobContext, JobError, JobKeyRing, JobVerifier, DEFAULT_JOB_TTL};
use vexrs_policy::{
    demo, ApiKeyAccess, Auth, MethodInfo, MinRole, PolicyModel, RateKey, RateLimit, Scope,
    ServiceInfo, ServicePolicy, Surface,
};
use vexrs_server::{
    AuthError, Authenticator, BoxFuture, CachedContextResolver, CachedResponse, ContextResolver,
    CredentialKind, DeploymentMode, HeaderView, IdempotencyKey, IdempotencyLookup,
    IdempotencyStore, Principal, RequestExt, RequestedContext, RoleCache, RoleCacheKey, Vexrs,
};
use vexrs_store_redis::RedisStores;
use vexrs_testing::{SweepOptions, TestApp};

fn redis_test_url() -> Option<String> {
    let require = std::env::var("VEXRS_REQUIRE_LIVE_REDIS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    match std::env::var("VEXRS_TEST_REDIS_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ if require => {
            panic!("VEXRS_TEST_REDIS_URL must be set when VEXRS_REQUIRE_LIVE_REDIS=1");
        }
        _ => {
            eprintln!("skipping live Redis test: VEXRS_TEST_REDIS_URL is not set");
            None
        }
    }
}

fn unique_prefix(label: &str) -> String {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).expect("random prefix");
    let mut hex = String::with_capacity(16);
    for b in raw {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("vexrs_test:{label}:{hex}:")
}

#[derive(Debug, VexrsError)]
enum WidgetDomainError {
    #[code(NotFound)]
    #[public("item não encontrado")]
    NotFound { id: String },
}

impl std::fmt::Display for WidgetDomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WidgetDomainError::NotFound { id } => {
                write!(f, "widget {id} belongs to another tenant")
            }
        }
    }
}

impl std::error::Error for WidgetDomainError {}

#[derive(Clone, Default)]
struct SharedWidgetsRouter {
    widgets_owner_tenant: Arc<Mutex<HashMap<String, String>>>,
    create_calls: Arc<AtomicUsize>,
}

impl Service<Request<tonic::body::Body>> for SharedWidgetsRouter {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Ready<Result<Response<tonic::body::Body>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let path = req.uri().path().to_string();
        let tonic_req = tonic::Request::from_http(req);

        match path.as_str() {
            "/fixture.v1.WidgetService/CreateWidget" => {
                let tenant = tonic_req.tenant().unwrap();
                self.create_calls.fetch_add(1, Ordering::SeqCst);
                self.widgets_owner_tenant
                    .lock()
                    .unwrap()
                    .insert("widget_1".to_string(), tenant.as_str().to_string());
                std::future::ready(Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("grpc-status", "0")
                    .body(tonic::body::Body::empty())
                    .unwrap()))
            }
            "/fixture.v1.WidgetService/ListWidgets" => {
                let tenant = tonic_req.tenant().unwrap();
                let owners = self.widgets_owner_tenant.lock().unwrap();
                if let Some(owner) = owners.get("widget_1") {
                    if owner != tenant.as_str() {
                        let status: tonic::Status = WidgetDomainError::NotFound {
                            id: "widget_1".into(),
                        }
                        .into();
                        return std::future::ready(Ok(status.into_http::<tonic::body::Body>()));
                    }
                }
                std::future::ready(Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("grpc-status", "0")
                    .body(tonic::body::Body::empty())
                    .unwrap()))
            }
            _ => std::future::ready(Ok(Response::builder()
                .status(StatusCode::OK)
                .header("grpc-status", "0")
                .body(tonic::body::Body::empty())
                .unwrap())),
        }
    }
}

struct BearerAuth;
impl Authenticator for BearerAuth {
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
        let tok = headers
            .get("authorization")
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("")
            .to_string();
        Box::pin(async move {
            if tok.is_empty() {
                return Err(AuthError::Unauthenticated("vazio".into()));
            }
            Ok(Principal {
                kind: CredentialKind::Bearer,
                subject: tok,
                role: None,
            })
        })
    }
}

struct ApiKeyAuth;
impl Authenticator for ApiKeyAuth {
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
            Ok(Principal {
                kind: CredentialKind::ApiKey,
                subject: key,
                role: Some(Role::Member),
            })
        })
    }
}

struct MultiReplicaResolver {
    calls: Arc<AtomicUsize>,
    revoked_member: Arc<AtomicBool>,
}

impl ContextResolver for MultiReplicaResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if principal.subject == "outsider" || context.organization == "org_forbidden" {
                return Err(AuthError::PermissionDenied("outsider".into()));
            }
            if principal.subject == "member" && self.revoked_member.load(Ordering::SeqCst) {
                return Err(AuthError::PermissionDenied("revoked".into()));
            }
            if principal.subject == "usr_a" && context.organization == "org_b" {
                return Err(AuthError::PermissionDenied("not member of org_b".into()));
            }
            let role = match principal.subject.as_str() {
                "admin" | "usr_admin" => Role::Admin,
                "platform_admin" => Role::PlatformAdmin,
                _ => Role::Member,
            };
            let actor = match principal.kind {
                CredentialKind::ApiKey => Actor::ApiKey {
                    id: principal.subject.clone(),
                },
                _ => Actor::User(UserId::from_proto(&principal.subject).unwrap()),
            };
            match &context.tenant {
                Some(ten) => Ok(AuthorizedState::Tenant {
                    tenant: TenantId::from_proto(ten).unwrap(),
                    organization: OrganizationId::from_proto(&context.organization).unwrap(),
                    actor,
                    role,
                }),
                None => {
                    let Actor::User(user) = actor else {
                        return Err(AuthError::PermissionDenied(
                            "api key requires tenant".into(),
                        ));
                    };
                    Ok(AuthorizedState::Organization {
                        organization: OrganizationId::from_proto(&context.organization).unwrap(),
                        user,
                        role,
                    })
                }
            }
        })
    }
}

fn full_model() -> PolicyModel {
    let mut model = demo::valid_model();
    model.services[1].methods[0].policy.as_mut().unwrap().rate = Some(RateLimit {
        requests: 2,
        per_seconds: 60,
        key: RateKey::ByIp,
    });
    model.services.push(ServiceInfo {
        package: "app.internal.jobs.v1".into(),
        name: "InternalService".into(),
        policy: Some(ServicePolicy {
            surface: Surface::Internal,
            default_scope: Scope::Tenant,
            ..ServicePolicy::default()
        }),
        methods: vec![MethodInfo {
            name: "Sync".into(),
            policy: Some(vexrs_policy::MethodPolicy {
                auth: Auth::Required,
                scope: Scope::Tenant,
                min_role: MinRole::Member,
                api_key: ApiKeyAccess::Denied,
                idempotent: false,
                rate: None,
                read_only: false,
                ..vexrs_policy::MethodPolicy::default()
            }),
            request_fields: vec![],
            ..MethodInfo::default()
        }],
    });
    model
}

fn build_replica(
    stores: &RedisStores,
    resolver_calls: Arc<AtomicUsize>,
    revoked_member: Arc<AtomicBool>,
    router: SharedWidgetsRouter,
) -> TestApp<SharedWidgetsRouter> {
    let builder = Vexrs::builder()
        .policy_model(full_model())
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(MultiReplicaResolver {
            calls: resolver_calls,
            revoked_member,
        })
        .idempotency_store(stores.idempotency_store())
        .rate_limiter(stores.rate_limiter())
        .role_cache(stores.role_cache())
        .deployment(DeploymentMode::MultiInstance);

    TestApp::from_builder(builder, router).expect("MultiInstance with Redis stores must boot")
}

#[tokio::test]
async fn live_redis_multi_replica_testapp_conformance_and_idempotency() {
    let Some(url) = redis_test_url() else {
        return;
    };

    let prefix = unique_prefix("multi_replica");
    let stores_a = RedisStores::connect(&url)
        .await
        .expect("connect Redis A")
        .with_prefix(prefix.clone());
    let stores_b = RedisStores::connect(&url)
        .await
        .expect("connect Redis B")
        .with_prefix(prefix.clone());

    let shared_router = SharedWidgetsRouter::default();
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let revoked = Arc::new(AtomicBool::new(false));

    let replica_a = build_replica(
        &stores_a,
        resolver_calls.clone(),
        revoked.clone(),
        shared_router.clone(),
    );
    let replica_b = build_replica(&stores_b, resolver_calls, revoked, shared_router.clone());

    // Automated policy sweep must pass cleanly on both MultiInstance replicas.
    replica_a
        .sweep(&SweepOptions::default())
        .await
        .assert_clean();
    replica_b
        .sweep(&SweepOptions::default())
        .await
        .assert_clean();
    shared_router.create_calls.store(0, Ordering::SeqCst);
    shared_router.widgets_owner_tenant.lock().unwrap().clear();

    // C-001: unauthenticated rejected on replica A.
    replica_a
        .call("fixture.v1.WidgetService/ListWidgets")
        .anonymous()
        .send()
        .await
        .assert_code(Code::Unauthenticated);

    // C-007 across replicas: CreateWidget hits replica A, retry hits replica B -> replayed without re-running handler!
    let r1 = replica_a
        .call("fixture.v1.WidgetService/CreateWidget")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .idempotency_key("cross-replica-idem-01")
        .send()
        .await;
    r1.assert_code(Code::Ok);
    assert_eq!(shared_router.create_calls.load(Ordering::SeqCst), 1);

    let r2 = replica_b
        .call("fixture.v1.WidgetService/CreateWidget")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .idempotency_key("cross-replica-idem-01")
        .send()
        .await;
    r2.assert_code(Code::Ok).assert_replayed();
    assert_eq!(
        shared_router.create_calls.load(Ordering::SeqCst),
        1,
        "retry em réplica B não pode re-executar CreateWidget"
    );

    // C-004: cross-tenant isolation on replica B returns NotFound without source details.
    let r_iso = replica_b
        .call("fixture.v1.WidgetService/ListWidgets")
        .header("authorization", "Bearer usr_b")
        .header(headers::CONTEXT, "org_b/ten_b")
        .send()
        .await;
    r_iso.assert_code(Code::NotFound);
    assert!(!r_iso.has_source_details());

    // Same idempotency key in a different tenant still executes normally on replica B.
    let r3 = replica_b
        .call("fixture.v1.WidgetService/CreateWidget")
        .header("authorization", "Bearer usr_b")
        .header(headers::CONTEXT, "org_b/ten_b")
        .idempotency_key("cross-replica-idem-01")
        .send()
        .await;
    r3.assert_code(Code::Ok);
    assert!(!r3.is_replayed());
    assert_eq!(shared_router.create_calls.load(Ordering::SeqCst), 2);

    // C-005 & C-006 on replica B & A.
    replica_b
        .call("fixture.v1.WidgetService/DeleteWidget")
        .with_api_key("key_secret_999", "org_a", "ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);
    replica_a
        .call("fixture.v1.WidgetService/DeleteWidget")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    // C-008 across replicas: 2/60s limit shared across replica A and replica B.
    let client_ip: IpAddr = "198.51.100.77".parse().unwrap();
    replica_a
        .call("app.api.status.v1.StatusService/GetStatus")
        .remote_addr(client_ip)
        .send()
        .await
        .assert_code(Code::Ok);
    replica_b
        .call("app.api.status.v1.StatusService/GetStatus")
        .remote_addr(client_ip)
        .send()
        .await
        .assert_code(Code::Ok);
    replica_a
        .call("app.api.status.v1.StatusService/GetStatus")
        .remote_addr(client_ip)
        .send()
        .await
        .assert_rate_limited();
    replica_b
        .call("app.api.status.v1.StatusService/GetStatus")
        .remote_addr(client_ip)
        .send()
        .await
        .assert_rate_limited();

    // C-009 & C-010 across replicas.
    replica_b
        .call("fixture.v1.WidgetService/ListWidgets")
        .header("authorization", "Bearer usr_a")
        .header(headers::API_KEY, "key_secret_999")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::Unauthenticated);
    replica_a
        .call("app.internal.jobs.v1.InternalService/Sync")
        .header("authorization", "Bearer usr_admin")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);
}

#[tokio::test]
async fn live_redis_inflight_ownership_token_and_lease_expiration() {
    let Some(url) = redis_test_url() else {
        return;
    };

    let prefix = unique_prefix("idem_lease");
    let store_a = RedisStores::connect(&url)
        .await
        .expect("connect Redis A")
        .with_prefix(prefix.clone())
        .idempotency_store()
        .with_inflight_lease(Duration::from_millis(100));
    let store_b = RedisStores::connect(&url)
        .await
        .expect("connect Redis B")
        .with_prefix(prefix)
        .idempotency_store()
        .with_inflight_lease(Duration::from_millis(5_000));

    let key = IdempotencyKey::from_state("m", "idem-lease-001", None);
    let stale_token = match store_a.acquire(&key).await.unwrap() {
        IdempotencyLookup::Acquired(t) => t,
        other => panic!("expected Acquired on A, got {other:?}"),
    };
    assert_eq!(
        store_b.acquire(&key).await.unwrap(),
        IdempotencyLookup::InFlight
    );

    // Wait for replica A's lease to expire in Redis.
    tokio::time::sleep(Duration::from_millis(160)).await;

    let fresh_token = match store_b.acquire(&key).await.unwrap() {
        IdempotencyLookup::Acquired(t) => t,
        other => panic!("expected Acquired on B after lease expiry, got {other:?}"),
    };
    assert_ne!(stale_token, fresh_token);

    // Replica A's stale release/complete must NOT clobber replica B's ownership.
    store_a.release(&key, &stale_token).await.unwrap();
    assert_eq!(
        store_a.acquire(&key).await.unwrap(),
        IdempotencyLookup::InFlight
    );

    let stale_resp = CachedResponse {
        status: 200,
        headers: vec![],
        body: Bytes::from_static(b"stale"),
        trailers: vec![],
    };
    store_a
        .complete(&key, &stale_token, stale_resp)
        .await
        .unwrap();
    assert_eq!(
        store_a.acquire(&key).await.unwrap(),
        IdempotencyLookup::InFlight
    );

    let fresh_resp = CachedResponse {
        status: 200,
        headers: vec![("x-replica".into(), "b".into())],
        body: Bytes::from_static(b"fresh"),
        trailers: vec![],
    };
    store_b
        .complete(&key, &fresh_token, fresh_resp.clone())
        .await
        .unwrap();
    assert_eq!(
        store_a.acquire(&key).await.unwrap(),
        IdempotencyLookup::Hit(fresh_resp)
    );
}

#[tokio::test]
async fn live_redis_role_cache_propagates_invalidations_across_replicas() {
    let Some(url) = redis_test_url() else {
        return;
    };

    let prefix = unique_prefix("role_cache");
    let cache_a = RedisStores::connect(&url)
        .await
        .expect("connect Redis A")
        .with_prefix(prefix.clone())
        .role_cache();
    let cache_b = RedisStores::connect(&url)
        .await
        .expect("connect Redis B")
        .with_prefix(prefix)
        .role_cache();

    let calls_a = Arc::new(AtomicUsize::new(0));
    let calls_b = Arc::new(AtomicUsize::new(0));
    let revoked_a = Arc::new(AtomicBool::new(false));
    let revoked_b = Arc::new(AtomicBool::new(false));

    let resolver_a = CachedContextResolver::with_cache_and_ttl(
        MultiReplicaResolver {
            calls: calls_a.clone(),
            revoked_member: revoked_a.clone(),
        },
        Arc::new(cache_a.clone()),
        Duration::from_secs(60),
    );
    let resolver_b = CachedContextResolver::with_cache_and_ttl(
        MultiReplicaResolver {
            calls: calls_b.clone(),
            revoked_member: revoked_b.clone(),
        },
        Arc::new(cache_b.clone()),
        Duration::from_secs(60),
    );

    let principal = Principal {
        kind: CredentialKind::Bearer,
        subject: "member".to_string(),
        role: None,
    };
    let ctx = RequestedContext {
        organization: "org_a".to_string(),
        tenant: Some("ten_a".to_string()),
    };

    // Replica A populates Redis cache; replica B hits it without calling its inner resolver.
    assert!(resolver_a.resolve(&principal, &ctx).await.is_ok());
    assert_eq!(calls_a.load(Ordering::SeqCst), 1);
    assert!(resolver_b.resolve(&principal, &ctx).await.is_ok());
    assert_eq!(calls_b.load(Ordering::SeqCst), 0);

    // Revoke user and invalidate via replica A -> replica B immediately sees the denial.
    revoked_a.store(true, Ordering::SeqCst);
    revoked_b.store(true, Ordering::SeqCst);
    cache_a.invalidate_user("member").await.unwrap();
    assert!(resolver_b.resolve(&principal, &ctx).await.is_err());
    assert_eq!(calls_b.load(Ordering::SeqCst), 1);

    // Re-allow, populate via B, then invalidate_org via A.
    revoked_a.store(false, Ordering::SeqCst);
    revoked_b.store(false, Ordering::SeqCst);
    assert!(resolver_b.resolve(&principal, &ctx).await.is_ok());
    assert_eq!(calls_b.load(Ordering::SeqCst), 2);
    assert!(cache_a
        .get(&RoleCacheKey::new(&principal, &ctx))
        .await
        .unwrap()
        .is_some());
    cache_a.invalidate_org("org_a").await.unwrap();
    assert!(cache_b
        .get(&RoleCacheKey::new(&principal, &ctx))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn live_redis_replay_guard_blocks_cross_worker_replay() {
    let Some(url) = redis_test_url() else {
        return;
    };

    let prefix = unique_prefix("replay");
    let guard_a = RedisStores::connect(&url)
        .await
        .expect("connect Redis A")
        .with_prefix(prefix.clone())
        .replay_guard();
    let guard_b = RedisStores::connect(&url)
        .await
        .expect("connect Redis B")
        .with_prefix(prefix)
        .replay_guard();

    let t0 = UNIX_EPOCH
        + Duration::from_secs(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
    let ring = JobKeyRing::new("k1", [0x55u8; 32]).unwrap();
    let state = AuthorizedState::Tenant {
        tenant: TenantId::from_proto("ten_a").unwrap(),
        organization: OrganizationId::from_proto("org_a").unwrap(),
        actor: Actor::User(UserId::from_proto("usr_a").unwrap()),
        role: Role::Member,
    };
    let ctx1 = JobContext::from_state(&state, "corr_1", "widget.sync", t0).unwrap();
    let ctx2 = JobContext::from_state(&state, "corr_2", "widget.sync", t0).unwrap();
    let enc1 = ctx1.sign(&ring).unwrap().encode();
    let enc2 = ctx2.sign(&ring).unwrap().encode();

    let worker_a = JobVerifier::new(&ring, "worker-a").with_replay_guard(&guard_a);
    let worker_b = JobVerifier::new(&ring, "worker-b").with_replay_guard(&guard_b);

    let verified = worker_a
        .verify_encoded(&enc1, t0 + Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(verified.job_id(), ctx1.job_id());

    assert!(matches!(
        worker_b
            .verify_encoded(&enc1, t0 + Duration::from_secs(2))
            .await,
        Err(JobError::Replayed(ref id)) if id == ctx1.job_id()
    ));

    assert!(
        DEFAULT_JOB_TTL.as_secs() > 0
            && worker_b
                .verify_encoded(&enc2, t0 + Duration::from_secs(2))
                .await
                .is_ok()
    );
}
