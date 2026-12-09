//! Security and protocol conformance suite (`C-001`..`C-010`, `C-021`..`C-029` via `vexrs-testing` adapter)
//! plus Rust-only framework guarantees (`explain`, `RoleCache` invalidation, cross-actor idempotency,
//! and `StripSourceDetailsLayer` across all 16 gRPC codes).

use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::future::Ready;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http::{Request, Response, StatusCode};
use tower_service::Service;
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_errors::{Code, VexrsError};
use vexrs_policy::{demo, ExplainRequest, MinRole, PolicyModel, Scope};
use vexrs_server::{
    AuthError, Authenticator, BoxFuture, CachedContextResolver, ContextResolver, CredentialKind,
    HeaderView, Principal, RequestExt, RequestedContext, Vexrs,
};
use vexrs_testing::conformance::{run_inprocess_suite, InProcessOptions, VerdictStatus};
use vexrs_testing::TestApp;

fn conformance_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("conformance")
}

#[tokio::test]
async fn inprocess_adapter_passes_core_and_protocol_conformance_scenarios() {
    let mut opts = InProcessOptions::from_conformance_root(&conformance_root());
    opts.area_filter = Some(
        ["core", "protocol"]
            .into_iter()
            .map(str::to_string)
            .collect(),
    );
    opts.capabilities = ["core", "events", "store-failure-injection"]
        .into_iter()
        .map(str::to_string)
        .collect();

    let report = run_inprocess_suite(&opts).await.expect("run conformance");
    assert!(
        report.is_clean(),
        "in-process conformance failures: {:?}",
        report
            .results
            .iter()
            .filter(|r| matches!(r.status, VerdictStatus::Fail | VerdictStatus::Skipped))
            .collect::<Vec<_>>()
    );
    assert!(report.summary.pass >= 17);
}

#[derive(Clone, Default)]
struct NotesRouter {
    create_calls: Arc<AtomicUsize>,
}

impl Service<Request<tonic::body::Body>> for NotesRouter {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Ready<Result<Response<tonic::body::Body>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let path = req.uri().path().to_string();
        let tonic_req = tonic::Request::from_http(req);

        if path == "/app.api.notes.v1.NotesService/CreateNote" {
            let _tenant = tonic_req.tenant().unwrap();
            let _actor = tonic_req.actor().unwrap();
            self.create_calls.fetch_add(1, Ordering::SeqCst);
        }
        std::future::ready(Ok(Response::builder()
            .status(StatusCode::OK)
            .header("grpc-status", "0")
            .body(tonic::body::Body::empty())
            .unwrap()))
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

struct OrgResolver {
    revoked_user_a: Arc<AtomicBool>,
}

impl ContextResolver for OrgResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            if principal.subject == "usr_a" && self.revoked_user_a.load(Ordering::SeqCst) {
                return Err(AuthError::PermissionDenied("revogado".into()));
            }
            let role = if principal.subject == "usr_admin" {
                Role::Admin
            } else {
                Role::Member
            };
            let actor = Actor::User(UserId::from_proto(&principal.subject).unwrap());
            Ok(AuthorizedState::Tenant {
                tenant: TenantId::from_proto(context.tenant.as_deref().unwrap_or("ten_a")).unwrap(),
                organization: OrganizationId::from_proto(&context.organization).unwrap(),
                actor,
                role,
            })
        })
    }
}

#[tokio::test]
async fn rust_only_guarantees_explain_role_cache_and_actor_isolated_idempotency() {
    let revoked = Arc::new(AtomicBool::new(false));
    let cached_resolver = Arc::new(CachedContextResolver::new(OrgResolver {
        revoked_user_a: revoked.clone(),
    }));

    struct SharedResolver(Arc<CachedContextResolver<OrgResolver>>);
    impl ContextResolver for SharedResolver {
        fn uses_in_memory_cache(&self) -> bool {
            self.0.uses_in_memory_cache()
        }

        fn resolve<'a>(
            &'a self,
            principal: &'a Principal,
            context: &'a RequestedContext,
        ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
            self.0.resolve(principal, context)
        }
    }

    let model: PolicyModel = demo::valid_model();
    let router = NotesRouter::default();
    let builder = Vexrs::builder()
        .policy_model(model)
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(SharedResolver(cached_resolver.clone()));

    let app = TestApp::from_builder(builder, router.clone()).unwrap();

    // C-006 Rust-only check: gate denial agrees with offline app.explain()
    app.call("app.api.notes.v1.NotesService/DeleteNote")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    let explained = app.explain(&ExplainRequest {
        method: "NotesService/DeleteNote".into(),
        actor: vexrs_policy::SimulatedActor::Bearer {
            role: MinRole::Member,
        },
        scope: Some(Scope::Tenant),
        is_member: true,
    });
    assert!(!explained.allowed);
    assert_eq!(explained.reason_code, Some("INSUFFICIENT_ROLE"));

    // Immediate revocation after invalidate_user on RoleCache
    app.call("app.api.notes.v1.NotesService/ListNotes")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::Ok);
    revoked.store(true, Ordering::SeqCst);
    cached_resolver
        .cache()
        .invalidate_user("usr_a")
        .await
        .unwrap();
    app.call("app.api.notes.v1.NotesService/ListNotes")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    // Different actors in the same tenant do not share idempotency cache entries.
    app.call("app.api.notes.v1.NotesService/CreateNote")
        .header("authorization", "Bearer usr_b")
        .header(headers::CONTEXT, "org_a/ten_a")
        .idempotency_key("0123456789ab")
        .send()
        .await
        .assert_code(Code::Ok);
    let before_actor_calls = router.create_calls.load(Ordering::SeqCst);
    let r_other_actor = app
        .call("app.api.notes.v1.NotesService/CreateNote")
        .header("authorization", "Bearer usr_admin")
        .header(headers::CONTEXT, "org_a/ten_a")
        .idempotency_key("0123456789ab")
        .send()
        .await;
    r_other_actor.assert_code(Code::Ok);
    assert!(
        !r_other_actor.is_replayed(),
        "ator diferente no mesmo tenant não pode receber replay cacheado"
    );
    assert_eq!(
        router.create_calls.load(Ordering::SeqCst),
        before_actor_calls + 1
    );
}

#[tokio::test]
async fn strip_source_details_never_leaks_internal_display_across_all_error_codes() {
    use tower_layer::Layer;
    use vexrs_errors::to_tonic_status;
    use vexrs_server::StripSourceDetailsLayer;

    #[derive(Debug, thiserror::Error)]
    #[error("SECRET_SQL_LEAK table=users token=topsecret")]
    struct InternalLeak(Code);

    impl VexrsError for InternalLeak {
        fn code(&self) -> Code {
            self.0
        }

        fn public_message(&self) -> Option<&'static str> {
            match self.0 {
                Code::Internal => None,
                _ => Some("erro público seguro"),
            }
        }
    }

    #[derive(Clone)]
    struct FuzzErrorService;
    impl Service<Request<tonic::body::Body>> for FuzzErrorService {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = Ready<Result<Response<tonic::body::Body>, Infallible>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
            let code_num: i32 = req
                .uri()
                .path()
                .trim_start_matches('/')
                .parse()
                .unwrap_or(13);
            let code = match code_num {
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
                _ => Code::Unauthenticated,
            };
            let status = to_tonic_status(&InternalLeak(code));
            std::future::ready(Ok(status.into_http::<tonic::body::Body>()))
        }
    }

    let mut svc = StripSourceDetailsLayer::new().layer(FuzzErrorService);
    let mut seen_codes = BTreeSet::new();
    for code_num in 1..=16 {
        let req = Request::builder()
            .uri(format!("/{}", code_num))
            .body(tonic::body::Body::empty())
            .unwrap();
        let resp = svc.call(req).await.unwrap();
        seen_codes.insert(code_num);
        assert!(!resp.headers().contains_key(headers::SOURCE_DETAILS_BIN));
        let msg = resp
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(!msg.contains("SECRET_SQL_LEAK"));
        assert!(!msg.contains("topsecret"));
    }
    assert_eq!(seen_codes.len(), 16);
    let _unused: HashMap<String, String> = HashMap::new();
    let _unused_m: Mutex<()> = Mutex::new(());
}
