//! Testes de feature gate `diagnostics` em `vexrs-server` (D-007).

#[cfg(not(feature = "diagnostics"))]
#[test]
fn gate_builds_and_runs_without_diagnostics_feature() {
    use std::convert::Infallible;
    use std::task::{Context, Poll};
    use tower_layer::Layer;
    use tower_service::Service;
    use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
    use vexrs_policy::demo;
    use vexrs_server::{
        AuthError, Authenticator, BoxFuture, ContextResolver, CredentialKind, HeaderView,
        Principal, RequestedContext, Vexrs, VexrsGateLayer,
    };

    struct DummyAuth;
    impl Authenticator for DummyAuth {
        fn kind(&self) -> CredentialKind {
            CredentialKind::Bearer
        }
        fn matches(&self, headers: &dyn HeaderView) -> bool {
            headers.get("authorization").is_some()
        }
        fn authenticate<'a>(
            &'a self,
            _: &'a dyn HeaderView,
        ) -> BoxFuture<'a, Result<Principal, AuthError>> {
            Box::pin(async {
                Ok(Principal {
                    kind: CredentialKind::Bearer,
                    subject: "usr_1".into(),
                    role: None,
                })
            })
        }
    }

    struct DummyResolver;
    impl ContextResolver for DummyResolver {
        fn resolve<'a>(
            &'a self,
            _: &'a Principal,
            ctx: &'a RequestedContext,
        ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
            let org = ctx.organization.clone();
            let ten = ctx.tenant.clone().unwrap_or_else(|| "ten_1".into());
            Box::pin(async move {
                Ok(AuthorizedState::Tenant {
                    organization: OrganizationId::from_proto(&org).unwrap(),
                    tenant: TenantId::from_proto(&ten).unwrap(),
                    actor: Actor::User(UserId::from_proto("usr_1").unwrap()),
                    role: Role::Member,
                })
            })
        }
    }

    #[derive(Clone)]
    struct OkSvc;
    impl Service<http::Request<tonic::body::Body>> for OkSvc {
        type Response = http::Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Infallible>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: http::Request<tonic::body::Body>) -> Self::Future {
            std::future::ready(Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .header("grpc-status", "0")
                .body(tonic::body::Body::empty())
                .unwrap()))
        }
    }

    struct DummyApiKeyAuth;
    impl Authenticator for DummyApiKeyAuth {
        fn kind(&self) -> CredentialKind {
            CredentialKind::ApiKey
        }
        fn matches(&self, headers: &dyn HeaderView) -> bool {
            headers.get("x-api-key").is_some()
        }
        fn authenticate<'a>(
            &'a self,
            _: &'a dyn HeaderView,
        ) -> BoxFuture<'a, Result<Principal, AuthError>> {
            Box::pin(async {
                Ok(Principal {
                    kind: CredentialKind::ApiKey,
                    subject: "key_1".into(),
                    role: Some(Role::Member),
                })
            })
        }
    }

    let vexrs = std::sync::Arc::new(
        Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(DummyAuth)
            .authenticator(DummyApiKeyAuth)
            .context_resolver(DummyResolver)
            .build()
            .unwrap(),
    );
    let _svc = VexrsGateLayer::new(vexrs).layer(OkSvc);
}

#[cfg(feature = "diagnostics")]
#[tokio::test]
async fn stage_recorder_captures_gate_stages_with_diagnostics_feature() {
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tower_layer::Layer;
    use tower_service::Service;
    use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
    use vexrs_policy::demo;
    use vexrs_server::{
        AuthError, Authenticator, BoxFuture, ContextResolver, CredentialKind, HeaderView,
        Principal, RequestedContext, Stage, StageOutcome, StageRecord, StageRecorder, Vexrs,
        VexrsGateLayer,
    };

    struct VecRecorder(Arc<Mutex<Vec<StageRecord>>>);
    impl StageRecorder for VecRecorder {
        fn record(&self, rec: StageRecord) {
            self.0.lock().unwrap().push(rec);
        }
    }

    struct DummyAuth;
    impl Authenticator for DummyAuth {
        fn kind(&self) -> CredentialKind {
            CredentialKind::Bearer
        }
        fn matches(&self, headers: &dyn HeaderView) -> bool {
            headers.get("authorization").is_some()
        }
        fn authenticate<'a>(
            &'a self,
            _: &'a dyn HeaderView,
        ) -> BoxFuture<'a, Result<Principal, AuthError>> {
            Box::pin(async {
                Ok(Principal {
                    kind: CredentialKind::Bearer,
                    subject: "usr_1".into(),
                    role: None,
                })
            })
        }
    }

    struct DummyResolver;
    impl ContextResolver for DummyResolver {
        fn resolve<'a>(
            &'a self,
            _: &'a Principal,
            ctx: &'a RequestedContext,
        ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
            let org = ctx.organization.clone();
            let ten = ctx.tenant.clone().unwrap_or_else(|| "ten_1".into());
            Box::pin(async move {
                Ok(AuthorizedState::Tenant {
                    organization: OrganizationId::from_proto(&org).unwrap(),
                    tenant: TenantId::from_proto(&ten).unwrap(),
                    actor: Actor::User(UserId::from_proto("usr_1").unwrap()),
                    role: Role::Member,
                })
            })
        }
    }

    #[derive(Clone)]
    struct OkSvc;
    impl Service<http::Request<tonic::body::Body>> for OkSvc {
        type Response = http::Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Infallible>>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, _: http::Request<tonic::body::Body>) -> Self::Future {
            std::future::ready(Ok(http::Response::builder()
                .status(http::StatusCode::OK)
                .header("grpc-status", "0")
                .body(tonic::body::Body::empty())
                .unwrap()))
        }
    }

    struct DummyApiKeyAuth;
    impl Authenticator for DummyApiKeyAuth {
        fn kind(&self) -> CredentialKind {
            CredentialKind::ApiKey
        }
        fn matches(&self, headers: &dyn HeaderView) -> bool {
            headers.get("x-api-key").is_some()
        }
        fn authenticate<'a>(
            &'a self,
            _: &'a dyn HeaderView,
        ) -> BoxFuture<'a, Result<Principal, AuthError>> {
            Box::pin(async {
                Ok(Principal {
                    kind: CredentialKind::ApiKey,
                    subject: "key_1".into(),
                    role: Some(Role::Member),
                })
            })
        }
    }

    let buf = Arc::new(Mutex::new(Vec::new()));
    let vexrs = Arc::new(
        Vexrs::builder()
            .policy_model(demo::valid_model())
            .authenticator(DummyAuth)
            .authenticator(DummyApiKeyAuth)
            .context_resolver(DummyResolver)
            .stage_recorder(VecRecorder(buf.clone()))
            .build()
            .unwrap(),
    );
    let mut svc = VexrsGateLayer::new(vexrs).layer(OkSvc);
    let mut req = http::Request::new(tonic::body::Body::empty());
    *req.uri_mut() = "/app.api.notes.v1.NotesService/ListNotes".parse().unwrap();
    let _ = svc.call(req).await.unwrap();

    let records = buf.lock().unwrap();
    assert!(records
        .iter()
        .any(|r| r.stage == Stage::Version && r.outcome == StageOutcome::Pass));
    assert!(records
        .iter()
        .any(|r| r.stage == Stage::Credential && r.outcome == StageOutcome::Fail));
    assert!(records
        .iter()
        .any(|r| r.stage == Stage::Response && r.outcome == StageOutcome::Fail));
    assert!(records.windows(2).all(|w| w[0].seq < w[1].seq));
}
