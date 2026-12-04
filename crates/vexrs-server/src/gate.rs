//! Portão de autorização tower/tonic (spec §5, §7.2, §7.12, §11.2, §11.3).
//!
//! Executa autenticação, validação de API key, resolução de contexto,
//! checagem de superfície/escopo/papel e emissão de [`SecurityEvent`].

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{HeaderMap, Request, Response};
use tonic::Status;
use tower_layer::Layer;
use tower_service::Service;
use vexrs_core::{headers, AuthorizedState, Role};
use vexrs_policy::{ApiKeyAccess, Auth, MethodInfo, MinRole, Scope, ServiceInfo, Surface};

use crate::auth::{matching_authenticators, AuthError, CredentialKind, CredentialMode, HeaderView};
use crate::builder::Vexrs;
use crate::context::RequestedContext;
use crate::events::{Decision, ReasonCode, SecurityEvent};

#[derive(Clone)]
pub struct VexrsGateLayer {
    vexrs: Arc<Vexrs>,
}

impl VexrsGateLayer {
    pub fn new(vexrs: Arc<Vexrs>) -> Self {
        Self { vexrs }
    }
}

impl<S> Layer<S> for VexrsGateLayer {
    type Service = VexrsGateService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        VexrsGateService {
            inner,
            vexrs: self.vexrs.clone(),
        }
    }
}

#[derive(Clone)]
pub struct VexrsGateService<S> {
    inner: S,
    vexrs: Arc<Vexrs>,
}

impl<S, ReqBody> Service<Request<ReqBody>> for VexrsGateService<S>
where
    S: Service<Request<ReqBody>, Response = Response<tonic::body::Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let mut inner = self.inner.clone();
        // Garante que o clone usado já teve poll_ready; padrão tower Buffer/Service.
        std::mem::swap(&mut self.inner, &mut inner);
        let vexrs = self.vexrs.clone();

        Box::pin(async move {
            let path = req.uri().path().to_string();
            match authorize_request(&vexrs, &path, req.headers()).await {
                Ok(maybe_state) => {
                    if let Some(state) = maybe_state {
                        req.extensions_mut().insert(state);
                    }
                    inner.call(req).await
                }
                Err(status) => Ok(status.into_http::<tonic::body::Body>()),
            }
        })
    }
}

fn parse_grpc_path(path: &str) -> Option<(&str, &str)> {
    let trimmed = path.strip_prefix('/')?;
    let (service, method) = trimmed.split_once('/')?;
    if service.is_empty() || method.is_empty() || method.contains('/') {
        return None;
    }
    Some((service, method))
}

fn lookup_method<'a>(
    vexrs: &'a Vexrs,
    service_name: &str,
    method_name: &str,
) -> Option<(&'a ServiceInfo, &'a MethodInfo)> {
    let service = vexrs
        .model()
        .services
        .iter()
        .find(|s| s.full_name() == service_name)?;
    let method = service.methods.iter().find(|m| m.name == method_name)?;
    Some((service, method))
}

fn to_core_role(min_role: MinRole) -> Option<Role> {
    match min_role {
        MinRole::Unspecified => None,
        MinRole::Member => Some(Role::Member),
        MinRole::AdminRole => Some(Role::Admin),
        MinRole::PlatformAdmin => Some(Role::PlatformAdmin),
    }
}

#[derive(Clone, Copy, Default)]
struct PolicyMeta {
    surface: Option<Surface>,
    scope: Option<Scope>,
    required_role: Option<MinRole>,
}

fn deny(
    vexrs: &Vexrs,
    method: &str,
    meta: PolicyMeta,
    layer: &'static str,
    reason: ReasonCode,
    status: Status,
    state: Option<&AuthorizedState>,
) -> Status {
    let mut event = SecurityEvent {
        decision: Decision::Deny,
        reason_code: Some(reason),
        layer,
        method: method.to_string(),
        surface: meta.surface,
        scope: meta.scope,
        required_role: meta.required_role,
        actor_kind: None,
        actor_id: None,
        tenant_id: None,
    };
    if let Some(s) = state {
        event = event.with_state(s);
    }
    vexrs.event_sink().emit(&event);
    status
}

fn emit_allow(
    vexrs: &Vexrs,
    method: &str,
    surface: Surface,
    scope: Scope,
    required_role: Option<MinRole>,
    state: Option<&AuthorizedState>,
) {
    if !vexrs.emit_allow_events() {
        return;
    }
    let mut event = SecurityEvent {
        decision: Decision::Allow,
        reason_code: None,
        layer: "policy",
        method: method.to_string(),
        surface: Some(surface),
        scope: Some(scope),
        required_role,
        actor_kind: None,
        actor_id: None,
        tenant_id: None,
    };
    if let Some(s) = state {
        event = event.with_state(s);
    }
    vexrs.event_sink().emit(&event);
}

fn pick_from_headers<'a>(
    vexrs: &'a Vexrs,
    headers_map: &HeaderMap,
) -> Result<Option<&'a dyn crate::auth::Authenticator>, (ReasonCode, Status)> {
    let mut matched = matching_authenticators(vexrs.authenticators(), headers_map);
    match matched.len() {
        0 => Ok(None),
        1 => Ok(Some(matched[0])),
        _ => match vexrs.credential_mode() {
            CredentialMode::Strict => Err((
                ReasonCode::CredentialConflict,
                Status::unauthenticated("mais de uma credencial na mesma requisição"),
            )),
            CredentialMode::FirstWins => {
                matched.sort_by_key(|a| match a.kind() {
                    CredentialKind::ApiKey => 0u8,
                    CredentialKind::ScopedToken => 1u8,
                    CredentialKind::Bearer => 2u8,
                });
                Ok(Some(matched[0]))
            }
        },
    }
}

fn parse_requested_context(
    headers_map: &HeaderMap,
    scope: Scope,
) -> Result<RequestedContext, (ReasonCode, Status)> {
    let raw = HeaderView::get(headers_map, headers::CONTEXT);
    match scope {
        Scope::Tenant => {
            let raw = raw.ok_or_else(|| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto obrigatório ausente"),
                )
            })?;
            let ctx = RequestedContext::parse(raw).map_err(|_| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto inválido"),
                )
            })?;
            if ctx.tenant.is_none() {
                return Err((
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("escopo exige tenant"),
                ));
            }
            Ok(ctx)
        }
        Scope::Organization => {
            let raw = raw.ok_or_else(|| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto obrigatório ausente"),
                )
            })?;
            RequestedContext::parse(raw).map_err(|_| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto inválido"),
                )
            })
        }
        Scope::User | Scope::Resource | Scope::None | Scope::Unspecified => match raw {
            Some(r) => RequestedContext::parse(r).map_err(|_| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto inválido"),
                )
            }),
            None => Ok(RequestedContext {
                organization: String::new(),
                tenant: None,
            }),
        },
    }
}

fn state_matches_scope_and_surface(
    state: &AuthorizedState,
    surface: Surface,
    scope: Scope,
) -> Result<Role, ReasonCode> {
    if surface == Surface::Internal && !matches!(state, AuthorizedState::Service { .. }) {
        return Err(ReasonCode::SurfaceMismatch);
    }

    match scope {
        Scope::Tenant => match state {
            AuthorizedState::Tenant { role, .. } => Ok(*role),
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::Organization => match state {
            AuthorizedState::Organization { role, .. } | AuthorizedState::Tenant { role, .. } => {
                Ok(*role)
            }
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::User => match state {
            AuthorizedState::User { .. } => Ok(Role::Member),
            AuthorizedState::Organization { role, .. } | AuthorizedState::Tenant { role, .. } => {
                Ok(*role)
            }
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::Resource => match state {
            AuthorizedState::Resource { .. } => Ok(Role::Member),
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::None | Scope::Unspecified => Err(ReasonCode::SurfaceMismatch),
    }
}

/// Avalia uma requisição contra o modelo de política e os autenticadores configurados.
pub async fn authorize_request(
    vexrs: &Vexrs,
    path: &str,
    headers_map: &HeaderMap,
) -> Result<Option<AuthorizedState>, Status> {
    let Some((service_name, method_name)) = parse_grpc_path(path) else {
        return Err(deny(
            vexrs,
            path,
            PolicyMeta::default(),
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    };

    let full_method = format!("{}/{}", service_name, method_name);
    let Some((service, method)) = lookup_method(vexrs, service_name, method_name) else {
        return Err(deny(
            vexrs,
            &full_method,
            PolicyMeta::default(),
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    };

    let (Some(svc_policy), Some(method_policy)) = (&service.policy, &method.policy) else {
        return Err(deny(
            vexrs,
            &full_method,
            PolicyMeta {
                surface: service.policy.as_ref().map(|p| p.surface),
                ..PolicyMeta::default()
            },
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    };

    let surface = svc_policy.surface;
    let scope = if method_policy.scope != Scope::Unspecified {
        method_policy.scope
    } else {
        svc_policy.default_scope
    };
    let anon_meta = PolicyMeta {
        surface: Some(surface),
        scope: Some(scope),
        required_role: None,
    };

    if method_policy.auth == Auth::Anonymous {
        if surface == Surface::Internal {
            return Err(deny(
                vexrs,
                &full_method,
                anon_meta,
                "policy",
                ReasonCode::SurfaceMismatch,
                Status::permission_denied("acesso negado"),
                None,
            ));
        }
        emit_allow(vexrs, &full_method, surface, scope, None, None);
        return Ok(None);
    }

    if method_policy.auth != Auth::Required {
        return Err(deny(
            vexrs,
            &full_method,
            anon_meta,
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    }

    let req_role = Some(method_policy.min_role);
    let meta = PolicyMeta {
        surface: Some(surface),
        scope: Some(scope),
        required_role: req_role,
    };

    let auth = match pick_from_headers(vexrs, headers_map) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                ReasonCode::Unauthenticated,
                Status::unauthenticated("credencial ausente"),
                None,
            ));
        }
        Err((reason, status)) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                reason,
                status,
                None,
            ));
        }
    };

    let principal = match auth.authenticate(headers_map).await {
        Ok(p) => p,
        Err(AuthError::Unauthenticated(_)) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                ReasonCode::Unauthenticated,
                Status::unauthenticated("credencial inválida"),
                None,
            ));
        }
        Err(AuthError::PermissionDenied(_)) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                ReasonCode::NotAMember,
                Status::permission_denied("acesso negado"),
                None,
            ));
        }
    };

    if principal.kind == CredentialKind::ApiKey && method_policy.api_key != ApiKeyAccess::Allowed {
        return Err(deny(
            vexrs,
            &full_method,
            meta,
            "policy",
            ReasonCode::ApiKeyDenied,
            Status::permission_denied("API key não permitida neste método"),
            None,
        ));
    }

    let requested_ctx = match parse_requested_context(headers_map, scope) {
        Ok(c) => c,
        Err((reason, status)) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "context",
                reason,
                status,
                None,
            ));
        }
    };

    let state = match vexrs.resolver().resolve(&principal, &requested_ctx).await {
        Ok(s) => s,
        Err(AuthError::Unauthenticated(_)) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "context",
                ReasonCode::Unauthenticated,
                Status::unauthenticated("credencial inválida"),
                None,
            ));
        }
        Err(AuthError::PermissionDenied(_)) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "context",
                ReasonCode::NotAMember,
                Status::permission_denied("acesso negado"),
                None,
            ));
        }
    };

    let state_role = match state_matches_scope_and_surface(&state, surface, scope) {
        Ok(r) => r,
        Err(reason) => {
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "policy",
                reason,
                Status::permission_denied("escopo ou superfície incompatível"),
                Some(&state),
            ));
        }
    };

    let Some(required_role) = to_core_role(method_policy.min_role) else {
        return Err(deny(
            vexrs,
            &full_method,
            meta,
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            Some(&state),
        ));
    };

    if surface == Surface::Admin && state_role != Role::PlatformAdmin {
        return Err(deny(
            vexrs,
            &full_method,
            meta,
            "policy",
            ReasonCode::InsufficientRole,
            Status::permission_denied("papel insuficiente"),
            Some(&state),
        ));
    }

    if !state_role.satisfies(required_role) {
        return Err(deny(
            vexrs,
            &full_method,
            meta,
            "policy",
            ReasonCode::InsufficientRole,
            Status::permission_denied("papel insuficiente"),
            Some(&state),
        ));
    }

    emit_allow(vexrs, &full_method, surface, scope, req_role, Some(&state));
    Ok(Some(state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tonic::Code;
    use vexrs_core::{Actor, OrganizationId, TenantId, UserId};
    use vexrs_policy::{demo, MethodPolicy, PolicyModel, ServicePolicy};

    use crate::auth::{Authenticator, BoxFuture, ContextResolver, Principal};
    use crate::events::SecurityEventSink;
    use crate::request::RequestExt;
    use crate::testutil::FakeAuthenticator;

    struct CollectingSink(Arc<Mutex<Vec<SecurityEvent>>>);

    impl SecurityEventSink for CollectingSink {
        fn emit(&self, event: &SecurityEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    struct SecretAwareBearerAuth;

    impl Authenticator for SecretAwareBearerAuth {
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
                match raw.as_str() {
                    "Bearer tok_member" => Ok(Principal {
                        kind: CredentialKind::Bearer,
                        subject: "usr_member".to_string(),
                        role: None,
                    }),
                    "Bearer tok_admin" => Ok(Principal {
                        kind: CredentialKind::Bearer,
                        subject: "usr_admin".to_string(),
                        role: None,
                    }),
                    _ => Err(AuthError::Unauthenticated("token inválido".to_string())),
                }
            })
        }
    }

    struct TestResolver;

    impl ContextResolver for TestResolver {
        fn resolve<'a>(
            &'a self,
            principal: &'a Principal,
            context: &'a RequestedContext,
        ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
            Box::pin(async move {
                if context.organization == "org_other" {
                    return Err(AuthError::PermissionDenied("não pertence".to_string()));
                }
                let role = if principal.subject == "usr_admin" {
                    Role::Admin
                } else {
                    Role::Member
                };
                let actor = match principal.kind {
                    CredentialKind::ApiKey => Actor::ApiKey {
                        id: "key_1".to_string(),
                    },
                    _ => Actor::User(UserId::from_proto(&principal.subject).unwrap()),
                };
                Ok(AuthorizedState::Tenant {
                    tenant: TenantId::from_proto(context.tenant.as_deref().unwrap_or("ten_1"))
                        .unwrap(),
                    organization: OrganizationId::from_proto(&context.organization).unwrap(),
                    actor,
                    role,
                })
            })
        }
    }

    fn model_with_internal() -> PolicyModel {
        let mut model = demo::valid_model();
        model.services.push(ServiceInfo {
            package: "app.internal.jobs.v1".to_string(),
            name: "JobService".to_string(),
            policy: Some(ServicePolicy {
                surface: Surface::Internal,
                default_scope: Scope::Tenant,
            }),
            methods: vec![MethodInfo {
                name: "Run".to_string(),
                policy: Some(MethodPolicy {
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

    fn build_gate(emit_allow: bool) -> (Arc<Vexrs>, Arc<Mutex<Vec<SecurityEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let vexrs = Vexrs::builder()
            .policy_model(model_with_internal())
            .authenticator(SecretAwareBearerAuth)
            .authenticator(FakeAuthenticator::new(
                CredentialKind::ApiKey,
                headers::API_KEY,
            ))
            .context_resolver(TestResolver)
            .event_sink(CollectingSink(events.clone()))
            .emit_allow_events(emit_allow)
            .build()
            .expect("modelo válido deve subir");
        (Arc::new(vexrs), events)
    }

    #[derive(Clone)]
    struct EchoHandler;

    impl Service<Request<tonic::body::Body>> for EchoHandler {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Response<tonic::body::Body>, Infallible>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
            let tonic_req = tonic::Request::from_http(req);
            let tenant = tonic_req.tenant().unwrap();
            assert_eq!(tenant.as_str(), "ten_1");
            std::future::ready(Ok(Response::new(tonic::body::Body::empty())))
        }
    }

    #[tokio::test]
    async fn c001_protected_method_without_credential_is_unauthenticated() {
        let (vexrs, events) = build_gate(false);
        let headers = HeaderMap::new();
        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/ListNotes", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        let ev = events.lock().unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].decision, Decision::Deny);
        assert_eq!(ev[0].reason_code, Some(ReasonCode::Unauthenticated));
    }

    #[tokio::test]
    async fn c003_non_member_context_returns_permission_denied() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_other/ten_1".parse().unwrap());

        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/ListNotes", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::NotAMember));
        assert_ne!(ev[0].actor_id.as_deref(), Some("Bearer tok_member"));
    }

    #[tokio::test]
    async fn c005_api_key_on_denied_method_returns_permission_denied() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert(headers::API_KEY, "secret_key_value".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let err = authorize_request(
            &vexrs,
            "/app.api.notes.v1.NotesService/DeleteNote",
            &headers,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::ApiKeyDenied));
        let serialized = format!("{:?}", ev[0]);
        assert!(!serialized.contains("secret_key_value"));
    }

    #[tokio::test]
    async fn c006_insufficient_role_returns_permission_denied() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let err = authorize_request(
            &vexrs,
            "/app.api.notes.v1.NotesService/DeleteNote",
            &headers,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::InsufficientRole));
        assert_eq!(ev[0].required_role, Some(MinRole::AdminRole));
    }

    #[tokio::test]
    async fn c009_two_credentials_in_strict_mode_is_unauthenticated_with_conflict() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::API_KEY, "k_1".parse().unwrap());

        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/ListNotes", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::CredentialConflict));
    }

    #[tokio::test]
    async fn c010_internal_surface_rejects_user_credential() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let err = authorize_request(&vexrs, "/app.internal.jobs.v1.JobService/Run", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::SurfaceMismatch));
    }

    #[tokio::test]
    async fn unknown_method_is_denied_with_policy_missing() {
        let (vexrs, events) = build_gate(false);
        let headers = HeaderMap::new();
        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/Unknown", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        assert_eq!(
            events.lock().unwrap()[0].reason_code,
            Some(ReasonCode::PolicyMissing)
        );
    }

    #[tokio::test]
    async fn anonymous_method_passes_without_credentials() {
        let (vexrs, events) = build_gate(true);
        let headers = HeaderMap::new();
        let res = authorize_request(
            &vexrs,
            "/app.api.status.v1.StatusService/GetStatus",
            &headers,
        )
        .await
        .unwrap();
        assert!(res.is_none());
        assert_eq!(events.lock().unwrap()[0].decision, Decision::Allow);
    }

    #[tokio::test]
    async fn gate_layer_injects_authorized_state_for_handler() {
        let (vexrs, events) = build_gate(true);
        let mut svc = VexrsGateLayer::new(vexrs).layer(EchoHandler);

        let mut req = Request::new(tonic::body::Body::empty());
        *req.uri_mut() = "/app.api.notes.v1.NotesService/DeleteNote".parse().unwrap();
        req.headers_mut()
            .insert("authorization", "Bearer tok_admin".parse().unwrap());
        req.headers_mut()
            .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let resp = svc.call(req).await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);

        let ev = events.lock().unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].decision, Decision::Allow);
        assert_eq!(ev[0].actor_id.as_deref(), Some("usr_admin"));
        assert_eq!(ev[0].tenant_id.as_deref(), Some("ten_1"));
    }
}
