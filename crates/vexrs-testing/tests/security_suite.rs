//! Suíte de segurança e conformidade C-001..C-010 (spec §13.3, §13.6).

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Ready;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http::{Request, Response, StatusCode};
use tower_service::Service;
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_errors::{Code, VexrsError};
use vexrs_policy::{
    demo, ApiKeyAccess, Auth, ExplainRequest, MethodInfo, MinRole, PolicyModel, RateKey, RateLimit,
    Scope, ServiceInfo, ServicePolicy, SimulatedActor, Surface,
};
use vexrs_server::{
    AuthError, Authenticator, BoxFuture, CachedContextResolver, ContextResolver, CredentialKind,
    HeaderView, Principal, ReasonCode, RequestExt, RequestedContext, Vexrs,
};
use vexrs_testing::TestApp;

#[derive(Debug, thiserror::Error, VexrsError)]
enum NotesDomainError {
    #[error("note {id} belongs to another tenant; query SELECT * FROM notes")]
    #[code(NotFound)]
    #[public("nota não encontrada")]
    NotFound { id: String },
}

#[derive(Clone, Default)]
struct NotesRouter {
    notes_owner_tenant: Arc<Mutex<HashMap<String, String>>>,
    create_calls: Arc<AtomicUsize>,
    last_actor: Arc<Mutex<Option<String>>>,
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

        match path.as_str() {
            "/app.api.notes.v1.NotesService/CreateNote" => {
                let tenant = tonic_req.tenant().unwrap();
                let actor = tonic_req.actor().unwrap();
                self.create_calls.fetch_add(1, Ordering::SeqCst);
                *self.last_actor.lock().unwrap() = Some(format!("{:?}", actor));
                self.notes_owner_tenant
                    .lock()
                    .unwrap()
                    .insert("note_1".to_string(), tenant.as_str().to_string());
                std::future::ready(Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("grpc-status", "0")
                    .body(tonic::body::Body::empty())
                    .unwrap()))
            }
            "/app.api.notes.v1.NotesService/ListNotes" => {
                let tenant = tonic_req.tenant().unwrap();
                let owners = self.notes_owner_tenant.lock().unwrap();
                if let Some(owner) = owners.get("note_1") {
                    if owner != tenant.as_str() {
                        let status: tonic::Status = NotesDomainError::NotFound {
                            id: "note_1".into(),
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
            if principal.subject == "usr_a" && context.organization == "org_b" {
                return Err(AuthError::PermissionDenied("não pertence a org_b".into()));
            }
            let role = if principal.subject == "usr_admin" {
                Role::Admin
            } else {
                Role::Member
            };
            let actor = match principal.kind {
                CredentialKind::ApiKey => Actor::ApiKey {
                    id: principal.subject.clone(),
                },
                _ => Actor::User(UserId::from_proto(&principal.subject).unwrap()),
            };
            Ok(AuthorizedState::Tenant {
                tenant: TenantId::from_proto(context.tenant.as_deref().unwrap_or("ten_a")).unwrap(),
                organization: OrganizationId::from_proto(&context.organization).unwrap(),
                actor,
                role,
            })
        })
    }
}

fn full_model() -> PolicyModel {
    let mut model = demo::valid_model();
    // Rate limit menor no StatusService para testar C-008 sem esperar 60 reqs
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
            }),
            request_fields: vec![],
        }],
    });
    model
}

#[tokio::test]
async fn conforms_to_all_protocol_scenarios_and_security_guarantees() {
    let revoked = Arc::new(AtomicBool::new(false));
    let cached_resolver = Arc::new(CachedContextResolver::new(OrgResolver {
        revoked_user_a: revoked.clone(),
    }));

    struct SharedResolver(Arc<CachedContextResolver<OrgResolver>>);
    impl ContextResolver for SharedResolver {
        fn resolve<'a>(
            &'a self,
            principal: &'a Principal,
            context: &'a RequestedContext,
        ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
            self.0.resolve(principal, context)
        }
    }

    let router = NotesRouter::default();
    let builder = Vexrs::builder()
        .policy_model(full_model())
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(SharedResolver(cached_resolver.clone()));

    let app = TestApp::from_builder(builder, router.clone()).unwrap();

    // C-001: sem credencial -> Unauthenticated
    app.call("app.api.notes.v1.NotesService/ListNotes")
        .anonymous()
        .send()
        .await
        .assert_code(Code::Unauthenticated);

    // C-002 + C-007: cria nota como usr_a no tenant ten_a com idempotency-key
    let r1 = app
        .call("app.api.notes.v1.NotesService/CreateNote")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .idempotency_key("0123456789ab")
        .send()
        .await;
    r1.assert_code(Code::Ok);
    assert!(router
        .last_actor
        .lock()
        .unwrap()
        .as_deref()
        .unwrap()
        .contains("usr_a"));

    // Repetição C-007: replay sem re-executar o handler
    let r2 = app
        .call("app.api.notes.v1.NotesService/CreateNote")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .idempotency_key("0123456789ab")
        .send()
        .await;
    r2.assert_code(Code::Ok).assert_replayed();
    assert_eq!(router.create_calls.load(Ordering::SeqCst), 1);

    // C-003: contexto de organização à qual não pertence -> PermissionDenied
    app.call("app.api.notes.v1.NotesService/ListNotes")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_b/ten_b")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    // C-004 + §7.5: tenant B não vê nota de tenant A -> NotFound sem vazar detalhes internos
    let r_other = app
        .call("app.api.notes.v1.NotesService/ListNotes")
        .header("authorization", "Bearer usr_b")
        .header(headers::CONTEXT, "org_b/ten_b")
        .send()
        .await;
    r_other.assert_code(Code::NotFound);
    assert!(!r_other.has_source_details());
    let grpc_msg = r_other
        .headers
        .get("grpc-message")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(!grpc_msg.contains("SELECT"));

    // C-005: API key em método DENIED
    app.call("app.api.notes.v1.NotesService/DeleteNote")
        .with_api_key("key_secret_999", "org_a", "ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    // C-006: papel inferior ao min_role + consistência com app.explain()
    app.call("app.api.notes.v1.NotesService/DeleteNote")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    let explained = app.explain(&ExplainRequest {
        method: "NotesService/DeleteNote".into(),
        actor: SimulatedActor::Bearer {
            role: MinRole::Member,
        },
        scope: Some(Scope::Tenant),
        is_member: true,
    });
    assert!(!explained.allowed);
    assert_eq!(explained.reason_code, Some("INSUFFICIENT_ROLE"));

    // C-008: excedente de rate limit -> ResourceExhausted + retry-after
    for _ in 0..2 {
        app.call("app.api.status.v1.StatusService/GetStatus")
            .header("x-forwarded-for", "198.51.100.7")
            .send()
            .await
            .assert_code(Code::Ok);
    }
    app.call("app.api.status.v1.StatusService/GetStatus")
        .header("x-forwarded-for", "198.51.100.7")
        .send()
        .await
        .assert_rate_limited();

    // C-009: duas credenciais em modo strict -> Unauthenticated
    app.call("app.api.notes.v1.NotesService/ListNotes")
        .header("authorization", "Bearer usr_a")
        .header(headers::API_KEY, "key_secret_999")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::Unauthenticated);

    // C-010: serviço INTERNAL rejeita credencial de usuário
    app.call("app.internal.jobs.v1.InternalService/Sync")
        .header("authorization", "Bearer usr_admin")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    // §13.3: revogação imediata após invalidate_user no RoleCache
    app.call("app.api.notes.v1.NotesService/ListNotes")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::Ok);
    revoked.store(true, Ordering::SeqCst);
    cached_resolver.cache().invalidate_user("usr_a");
    app.call("app.api.notes.v1.NotesService/ListNotes")
        .header("authorization", "Bearer usr_a")
        .header(headers::CONTEXT, "org_a/ten_a")
        .send()
        .await
        .assert_code(Code::PermissionDenied);

    // Eventos de decisão e ausência de vazamento de segredos
    app.security_events().assert_denied(ReasonCode::RateLimited);
    app.security_events()
        .assert_denied(ReasonCode::CredentialConflict);
    app.security_events()
        .assert_denied(ReasonCode::SurfaceMismatch);
    app.security_events()
        .assert_no_secrets(&["key_secret_999", "Bearer"]);
}
