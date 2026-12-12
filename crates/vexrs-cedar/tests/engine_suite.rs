use std::convert::Infallible;
use std::future::{ready, Ready};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use http::{Request, Response};
use tower_layer::Layer;
use tower_service::Service;
use vexrs_cedar::{
    generate_cedar_schema, Allowed, AttrValue, CedarBuildError, CedarEngine, CedarResource,
    CedarSchemaOptions, Enforcement, EngineLimits, EntityProvider, ExtraEntity, PolicyProvider,
    PolicySource, ProviderContext, ProviderError, ResourceAttrs, SchemaSource,
};
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_policy::{
    ApiKeyAccess, Auth, EnginePolicy, EngineStage, Invariant, MethodInfo, MethodPolicy, MinRole,
    PolicyModel, Scope, ServiceInfo, ServicePolicy, Surface,
};
use vexrs_server::{
    AuthError, Authenticator, BoxFuture, BuildError, ContextResolver, CredentialKind, Decision,
    DenyAs, HeaderView, Principal, ReasonCode, RequestExt, RequestedContext, SecurityEvent,
    SecurityEventSink, Vexrs, VexrsGateLayer,
};

const APP_SCHEMA: &str = r#"
namespace App {
  entity TenantProfile {
    plan: String,
    suspended: Bool,
    score?: Long,
  };
  entity Widget {
    owner: Vexrs::User,
    archived: Bool,
  };
}
"#;

fn widget_model() -> PolicyModel {
    PolicyModel {
        services: vec![ServiceInfo {
            package: "fixture.v1".to_string(),
            name: "WidgetService".to_string(),
            policy: Some(ServicePolicy {
                surface: Surface::Api,
                default_scope: Scope::Tenant,
                default_engine_stage: EngineStage::Off,
            }),
            methods: vec![
                MethodInfo {
                    name: "ListWidgets".to_string(),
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
                    name: "ExportWidgets".to_string(),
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
            ],
        }],
        ..PolicyModel::default()
    }
}

fn generated_schema(model: &PolicyModel) -> String {
    generate_cedar_schema(
        model,
        &CedarSchemaOptions {
            tenant_profile_type: Some("App::TenantProfile".to_string()),
            user_profile_type: None,
        },
    )
    .unwrap()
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
        let tok = headers.get("authorization").unwrap_or("").to_string();
        Box::pin(async move {
            match tok.as_str() {
                "Bearer admin" => Ok(Principal {
                    kind: CredentialKind::Bearer,
                    subject: "usr_admin".to_string(),
                    role: None,
                }),
                "Bearer member" => Ok(Principal {
                    kind: CredentialKind::Bearer,
                    subject: "usr_member".to_string(),
                    role: None,
                }),
                _ => Err(AuthError::Unauthenticated("invalid".to_string())),
            }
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
        _headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        Box::pin(async move {
            Ok(Principal {
                kind: CredentialKind::ApiKey,
                subject: "key_1".to_string(),
                role: Some(Role::Admin),
            })
        })
    }
}

struct Resolver;
impl ContextResolver for Resolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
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
        let ten = TenantId::from_proto(context.tenant.as_deref().unwrap_or("ten_pro")).unwrap();
        let org = OrganizationId::from_proto(&context.organization).unwrap();
        Box::pin(async move {
            Ok(AuthorizedState::Tenant {
                tenant: ten,
                organization: org,
                actor,
                role,
            })
        })
    }
}

#[derive(Clone, Default)]
struct OkEchoService;
impl Service<Request<tonic::body::Body>> for OkEchoService {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Ready<Result<Self::Response, Infallible>>;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _req: Request<tonic::body::Body>) -> Self::Future {
        let mut resp = Response::new(tonic::body::Body::empty());
        resp.headers_mut()
            .insert("grpc-status", "0".parse().unwrap());
        ready(Ok(resp))
    }
}

struct CollectingSink(Arc<Mutex<Vec<SecurityEvent>>>);
impl SecurityEventSink for CollectingSink {
    fn emit(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

struct PlanProvider {
    plan: Mutex<String>,
    suspended: Mutex<bool>,
    score: Mutex<Option<i64>>,
    delay: Mutex<Duration>,
    fail: Mutex<bool>,
    calls: AtomicUsize,
}

impl PlanProvider {
    fn new(plan: &str) -> Self {
        Self {
            plan: Mutex::new(plan.to_string()),
            suspended: Mutex::new(false),
            score: Mutex::new(None),
            delay: Mutex::new(Duration::ZERO),
            fail: Mutex::new(false),
            calls: AtomicUsize::new(0),
        }
    }
}

impl EntityProvider for PlanProvider {
    fn extra_entities<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<ExtraEntity>, ProviderError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let plan = self.plan.lock().unwrap().clone();
        let suspended = *self.suspended.lock().unwrap();
        let score = *self.score.lock().unwrap();
        let delay = *self.delay.lock().unwrap();
        let fail = *self.fail.lock().unwrap();
        let tenant = ctx.state().tenant().unwrap().as_str().to_string();

        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if fail {
                return Err(ProviderError::new("provider unavailable"));
            }
            let mut entity = ExtraEntity::new("App::TenantProfile", tenant)
                .attr("plan", AttrValue::String(plan))
                .attr("suspended", AttrValue::Bool(suspended));
            if let Some(s) = score {
                entity = entity.attr("score", AttrValue::Long(s));
            }
            Ok(vec![entity])
        })
    }
}

fn build_app_with_cedar(
    model: PolicyModel,
    policies: &[(&str, &str)],
    provider: Option<Arc<dyn EntityProvider>>,
    limits: EngineLimits,
    cache_ttl: Duration,
    enforcement: Enforcement,
) -> (Vexrs, Arc<Mutex<Vec<SecurityEvent>>>) {
    let gen_schema = generated_schema(&model);
    let mut cb = CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", APP_SCHEMA),
        ]))
        .policies(PolicySource::embedded(policies.iter().copied()))
        .tenant_profile_type("App::TenantProfile")
        .limits(limits)
        .entity_cache_ttl(cache_ttl)
        .enforcement(enforcement)
        .deny_warnings(true);

    if let Some(p) = provider {
        cb = cb.entity_provider(p);
    }
    let cedar = cb.build().expect("cedar engine deve construir");
    let events = Arc::new(Mutex::new(Vec::new()));
    let vexrs = Vexrs::builder()
        .policy_model(model)
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(Resolver)
        .event_sink(CollectingSink(events.clone()))
        .emit_allow_events(true)
        .engine(cedar)
        .build()
        .expect("Vexrs com Cedar deve subir");
    (vexrs, events)
}

fn export_request(auth_header: &str) -> Request<tonic::body::Body> {
    let mut req = Request::new(tonic::body::Body::empty());
    *req.uri_mut() = "/fixture.v1.WidgetService/ExportWidgets"
        .parse()
        .unwrap();
    req.headers_mut()
        .insert("authorization", auth_header.parse().unwrap());
    req.headers_mut()
        .insert(headers::CONTEXT, "org_1/ten_pro".parse().unwrap());
    req
}

#[tokio::test]
async fn c013_evaluation_error_in_forbid_policy_causes_denial_even_if_permit_matches() {
    // Política `permit` casa, mas política `forbid` causa erro de avaliação (acessa `score` opcional sem `has`
    // ou overflow em runtime: `1000000000000 * 1000000000000` -> integer overflow em avaliação Cedar!).
    // Pela semântica padrão do Cedar, o forbid com erro é ignorado e a decisão seria Allow;
    // o vexrs-cedar DEVE converter qualquer erro em diagnostics para ENGINE_ERROR (falha fechada).
    let model = widget_model();
    let policy = r#"
        @id("widget.export.allow-admin")
        permit (
          principal is Vexrs::User,
          action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets",
          resource is Vexrs::Tenant
        ) when { principal.role_rank >= 2 };

        @id("widget.export.forbid-overflow")
        forbid (
          principal is Vexrs::User,
          action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets",
          resource is Vexrs::Tenant
        ) when {
          resource has profile &&
          resource.profile has score &&
          (resource.profile.score * 1000000000000) > 0
        };
    "#;

    let provider = Arc::new(PlanProvider::new("pro"));
    *provider.score.lock().unwrap() = Some(1_000_000_000_000);

    let (vexrs, events) = build_app_with_cedar(
        model,
        &[("widget.cedar", policy)],
        Some(provider),
        EngineLimits::default(),
        Duration::ZERO,
        Enforcement::Enforce,
    );
    let mut svc = VexrsGateLayer::new(Arc::new(vexrs)).layer(OkEchoService);

    let resp = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(resp.headers().get("grpc-status").unwrap(), "13"); // Internal
    let msg = resp
        .headers()
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(msg, "internal%20error");

    let ev = events.lock().unwrap().last().cloned().unwrap();
    assert_eq!(ev.decision, Decision::Deny);
    assert_eq!(ev.reason_code, Some(ReasonCode::EngineError));
    assert_eq!(ev.layer, "engine:gate");
}

#[tokio::test]
async fn end_to_end_gate_allows_pro_plan_denies_free_and_respects_timeout_c020() {
    let model = widget_model();
    let policy = r#"
        @id("widget.export.admin-on-pro-plan")
        permit (
          principal is Vexrs::User,
          action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets",
          resource is Vexrs::Tenant
        ) when {
          principal.role_rank >= 2 &&
          resource has profile &&
          !resource.profile.suspended &&
          resource.profile.plan == "pro"
        };
    "#;

    let provider = Arc::new(PlanProvider::new("pro"));
    let (vexrs, events) = build_app_with_cedar(
        model,
        &[("widget.cedar", policy)],
        Some(provider.clone()),
        EngineLimits {
            decide_timeout: Duration::from_millis(25),
            ..EngineLimits::default()
        },
        Duration::ZERO,
        Enforcement::Enforce,
    );
    let mut svc = VexrsGateLayer::new(Arc::new(vexrs)).layer(OkEchoService);

    // 1) Pro plan -> Allow com policy_hash e determining @id
    let ok = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(ok.headers().get("grpc-status").unwrap(), "0");
    let gate_allow = events
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.layer == "engine:gate")
        .cloned()
        .unwrap();
    assert!(gate_allow.engine_policy_hash.is_some());
    assert_eq!(
        gate_allow.engine_determining_policies,
        vec!["widget.export.admin-on-pro-plan".to_string()]
    );

    // 2) Free plan -> PermissionDenied (ENGINE_DENIED) com mensagem literal fixa
    *provider.plan.lock().unwrap() = "free".to_string();
    let denied = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(denied.headers().get("grpc-status").unwrap(), "7");
    let msg = denied
        .headers()
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(!msg.contains("widget.export"));
    assert_eq!(
        events.lock().unwrap().last().unwrap().reason_code,
        Some(ReasonCode::EngineDenied)
    );

    // 3) C-020: Timeout do provedor -> Internal (ENGINE_ERROR)
    *provider.plan.lock().unwrap() = "pro".to_string();
    *provider.delay.lock().unwrap() = Duration::from_millis(80);
    let timed_out = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(timed_out.headers().get("grpc-status").unwrap(), "13");
    assert_eq!(
        events.lock().unwrap().last().unwrap().reason_code,
        Some(ReasonCode::EngineError)
    );
}

#[test]
fn loader_enforces_annotations_no_templates_strict_validation_and_i15() {
    let model = widget_model();
    let gen_schema = generated_schema(&model);
    let schema = SchemaSource::embedded([
        ("vexrs.cedarschema", gen_schema.as_str()),
        ("app.cedarschema", APP_SCHEMA),
    ]);

    // Sem @id -> erro
    let no_id = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([(
            "p.cedar",
            r#"permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#,
        )]))
        .build();
    assert!(matches!(
        no_id.err().unwrap(),
        CedarBuildError::MissingAnnotation { .. }
    ));

    // @id duplicado -> erro
    let dup_id = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([
            (
                "a.cedar",
                r#"@id("dup.id") permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#,
            ),
            (
                "b.cedar",
                r#"@id("dup.id") permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#,
            ),
        ]))
        .build();
    assert!(matches!(
        dup_id.err().unwrap(),
        CedarBuildError::DuplicatePolicyId(_)
    ));

    // @vexrs_todo -> erro
    let todo = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([(
            "t.cedar",
            r#"@id("widget.todo") @vexrs_todo("preencher") permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#,
        )]))
        .build();
    assert!(matches!(
        todo.err().unwrap(),
        CedarBuildError::PolicyParse { .. }
    ));

    // Template -> rejeitado na v1
    let tpl = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([(
            "tpl.cedar",
            r#"@id("widget.tpl") permit(principal == ?principal, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#,
        )]))
        .build();
    assert!(matches!(
        tpl.err().unwrap(),
        CedarBuildError::TemplateNotAllowed(_)
    ));

    // Validação estrita: erro de tipo (role_rank é Long, não String) falha mesmo sem deny_warnings!
    let type_err = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([(
            "bad_type.cedar",
            r#"@id("widget.bad-type") permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant) when { principal.role_rank == "admin" };"#,
        )]))
        .build();
    assert!(matches!(
        type_err.err().unwrap(),
        CedarBuildError::ValidationFailed(_)
    ));

    // Validação estrita com --deny-warnings: ExportWidgets tem api_key: DENIED, logo ApiKey gera ImpossiblePolicy e falha!
    let bad_principal = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([(
            "bad.cedar",
            r#"@id("widget.bad-principal") permit(principal is Vexrs::ApiKey, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#,
        )]))
        .deny_warnings(true)
        .build();
    assert!(matches!(
        bad_principal.err().unwrap(),
        CedarBuildError::ValidationFailed(_)
    ));

    // C-014 / I15: política válida, mas não cobre ExportWidgets -> Vexrs::builder().build() recusa boot!
    let unrelated_permit = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([(
            "forbid_only.cedar",
            r#"@id("widget.forbid") forbid(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#,
        )]))
        .build()
        .unwrap();
    let boot_err = Vexrs::builder()
        .policy_model(model.clone())
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(Resolver)
        .engine(unrelated_permit)
        .build()
        .err()
        .unwrap();
    match boot_err {
        BuildError::Violations(vs) => {
            assert!(vs.iter().any(|v| v.invariant == Invariant::I15));
        }
        other => panic!("esperava Violations(I15), veio {:?}", other),
    }

    // `permit` com ação irrestrita sem @vexrs_allow_all falha I15; com @vexrs_allow_all passa.
    let allow_all_no_reason = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([(
            "all.cedar",
            r#"@id("widget.all") permit(principal, action, resource);"#,
        )]))
        .build()
        .unwrap();
    assert!(Vexrs::builder()
        .policy_model(model.clone())
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(Resolver)
        .engine(allow_all_no_reason)
        .build()
        .is_err());

    let allow_all_with_reason = CedarEngine::builder()
        .schema(schema)
        .policies(PolicySource::embedded([(
            "all.cedar",
            r#"@id("widget.all") @vexrs_allow_all("emergência controlada") permit(principal, action, resource);"#,
        )]))
        .build()
        .unwrap();
    assert!(Vexrs::builder()
        .policy_model(model)
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(Resolver)
        .engine(allow_all_with_reason)
        .build()
        .is_ok());
}

#[test]
fn c015_atomic_reload_retains_previous_snapshot_on_invalid_policy() {
    struct MutableProvider(Mutex<String>);
    impl PolicyProvider for MutableProvider {
        fn load_policies(&self) -> Result<Vec<(String, String)>, CedarBuildError> {
            Ok(vec![(
                "dyn.cedar".to_string(),
                self.0.lock().unwrap().clone(),
            )])
        }
    }

    let model = widget_model();
    let gen_schema = generated_schema(&model);
    let provider = Arc::new(MutableProvider(Mutex::new(
        r#"@id("widget.v1") permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);"#.to_string(),
    )));

    let engine = CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", APP_SCHEMA),
        ]))
        .policies(PolicySource::custom(provider.clone()))
        .build()
        .unwrap();

    let hash_v1 = engine.current_policy_hash();

    // Política inválida -> reload falha e hash anterior é preservado.
    *provider.0.lock().unwrap() = "permit ( broken syntax ;;;".to_string();
    assert!(engine.reload().is_err());
    assert_eq!(engine.current_policy_hash(), hash_v1);

    // Política válida -> reload atualiza snapshot e hash.
    *provider.0.lock().unwrap() =
        r#"@id("widget.v2") permit(principal is Vexrs::User, action in Vexrs::Action::"read_only", resource is Vexrs::Tenant);"#.to_string();
    let hash_v2 = engine.reload().unwrap();
    assert_ne!(hash_v1, hash_v2);
    assert_eq!(engine.current_policy_hash(), hash_v2);
}

#[tokio::test]
async fn hostile_provider_limits_reserved_attrs_and_cache_invalidation() {
    struct HostileProvider(Mutex<Vec<ExtraEntity>>);
    impl EntityProvider for HostileProvider {
        fn extra_entities<'a>(
            &'a self,
            _ctx: &'a ProviderContext<'a>,
        ) -> BoxFuture<'a, Result<Vec<ExtraEntity>, ProviderError>> {
            let items = self.0.lock().unwrap().clone();
            Box::pin(async move { Ok(items) })
        }
    }

    let model = widget_model();
    let policy = r#"
        @id("widget.export.allow")
        permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets", resource is Vexrs::Tenant);
    "#;

    let hostile = Arc::new(HostileProvider(Mutex::new(vec![ExtraEntity::new(
        "App::TenantProfile",
        "ten_pro",
    )
    .attr("tenant", AttrValue::String("spoof".to_string()))])));

    let (vexrs, _) = build_app_with_cedar(
        model.clone(),
        &[("p.cedar", policy)],
        Some(hostile.clone()),
        EngineLimits {
            max_attr_string_bytes: 16,
            ..EngineLimits::default()
        },
        Duration::ZERO,
        Enforcement::Enforce,
    );
    let mut svc = VexrsGateLayer::new(Arc::new(vexrs)).layer(OkEchoService);

    // Atributo reservado `tenant` -> falha fechada (Internal)
    let r1 = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(r1.headers().get("grpc-status").unwrap(), "13");

    // Emitir entidade dentro do namespace fechado `Vexrs::*` -> falha fechada
    *hostile.0.lock().unwrap() = vec![ExtraEntity::new("Vexrs::Tenant", "ten_pro")];
    let r2 = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(r2.headers().get("grpc-status").unwrap(), "13");

    // String maior que max_attr_string_bytes (16) -> falha fechada
    *hostile.0.lock().unwrap() = vec![ExtraEntity::new("App::TenantProfile", "ten_pro")
        .attr("plan", AttrValue::String("x".repeat(32)))
        .attr("suspended", AttrValue::Bool(false))];
    let r3 = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(r3.headers().get("grpc-status").unwrap(), "13");

    // Testar cache com TTL > 0 e invalidação explícita
    let counting_provider = Arc::new(PlanProvider::new("pro"));
    let gen_schema = generated_schema(&model);
    let cedar = CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", APP_SCHEMA),
        ]))
        .policies(PolicySource::embedded([("p.cedar", policy)]))
        .tenant_profile_type("App::TenantProfile")
        .entity_provider(counting_provider.clone())
        .entity_cache_ttl(Duration::from_secs(60))
        .build()
        .unwrap();

    let cedar_ref = Arc::new(cedar);
    let vexrs_cached = Vexrs::builder()
        .policy_model(model)
        .authenticator(BearerAuth)
        .authenticator(ApiKeyAuth)
        .context_resolver(Resolver)
        .engine(cedar_ref.clone())
        .build()
        .unwrap();
    let mut cached_svc = VexrsGateLayer::new(Arc::new(vexrs_cached)).layer(OkEchoService);

    let _ = cached_svc
        .call(export_request("Bearer admin"))
        .await
        .unwrap();
    let _ = cached_svc
        .call(export_request("Bearer admin"))
        .await
        .unwrap();
    assert_eq!(counting_provider.calls.load(Ordering::SeqCst), 1);

    cedar_ref.invalidate_entity("App::TenantProfile", "ten_pro");
    let _ = cached_svc
        .call(export_request("Bearer admin"))
        .await
        .unwrap();
    assert_eq!(counting_provider.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn shadow_mode_validates_expiration_and_emits_shadow_event() {
    let model = widget_model();
    let gen_schema = generated_schema(&model);
    let schema = SchemaSource::embedded([
        ("vexrs.cedarschema", gen_schema.as_str()),
        ("app.cedarschema", APP_SCHEMA),
    ]);
    let policy = r#"
        @id("widget.export.only-pro")
        permit(
          principal is Vexrs::User,
          action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets",
          resource is Vexrs::Tenant
        ) when { resource has profile && resource.profile.plan == "pro" };
    "#;

    // Expirado -> recusa
    let expired = CedarEngine::builder()
        .schema(schema.clone())
        .policies(PolicySource::embedded([("p.cedar", policy)]))
        .enforcement(Enforcement::Shadow {
            until: SystemTime::now() - Duration::from_secs(10),
        })
        .build();
    assert!(matches!(
        expired.err().unwrap(),
        CedarBuildError::ShadowExpiredOrInvalid(_)
    ));

    // > 30 dias -> recusa
    let too_long = CedarEngine::builder()
        .schema(schema)
        .policies(PolicySource::embedded([("p.cedar", policy)]))
        .enforcement(Enforcement::Shadow {
            until: SystemTime::now() + Duration::from_secs(31 * 24 * 60 * 60),
        })
        .build();
    assert!(matches!(
        too_long.err().unwrap(),
        CedarBuildError::ShadowExpiredOrInvalid(_)
    ));

    // Dentro do prazo: negação do Cedar deixa requisição passar e emite layer = "engine:shadow"
    let provider = Arc::new(PlanProvider::new("free"));
    let (vexrs, events) = build_app_with_cedar(
        model,
        &[("p.cedar", policy)],
        Some(provider),
        EngineLimits::default(),
        Duration::ZERO,
        Enforcement::Shadow {
            until: SystemTime::now() + Duration::from_secs(3600),
        },
    );
    let mut svc = VexrsGateLayer::new(Arc::new(vexrs)).layer(OkEchoService);
    let resp = svc.call(export_request("Bearer admin")).await.unwrap();
    assert_eq!(resp.headers().get("grpc-status").unwrap(), "0");
    let shadow_ev = events
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.layer == "engine:shadow")
        .cloned()
        .unwrap();
    assert_eq!(shadow_ev.decision, Decision::Deny);
    assert_eq!(shadow_ev.reason_code, Some(ReasonCode::EngineDenied));
}

#[derive(Clone)]
struct WidgetEntity {
    id: String,
    owner: String,
    archived: bool,
}

impl CedarResource for WidgetEntity {
    const TYPE: &'static str = "App::Widget";
    fn id(&self) -> String {
        self.id.clone()
    }
    fn attrs(&self) -> ResourceAttrs {
        ResourceAttrs::new()
            .entity_ref("owner", "Vexrs::User", &self.owner)
            .bool("archived", self.archived)
    }
}

#[derive(Clone)]
struct WrongResource;
impl CedarResource for WrongResource {
    const TYPE: &'static str = "App::Other";
    fn id(&self) -> String {
        "other_1".to_string()
    }
    fn attrs(&self) -> ResourceAttrs {
        ResourceAttrs::new()
    }
}

#[derive(Clone)]
struct ReservedAttrWidget;
impl CedarResource for ReservedAttrWidget {
    const TYPE: &'static str = "App::Widget";
    fn id(&self) -> String {
        "widget_bad".to_string()
    }
    fn attrs(&self) -> ResourceAttrs {
        ResourceAttrs::new()
            .entity_ref("owner", "Vexrs::User", "usr_member")
            .bool("archived", false)
            .string("tenant", "spoof")
    }
}

fn widget_resource_model() -> PolicyModel {
    let mut m = widget_model();
    m.services[0].methods.push(MethodInfo {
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
    });
    m
}

#[derive(Clone)]
struct ResourceHandler {
    behavior: Arc<Mutex<&'static str>>,
    store_writes: Arc<AtomicUsize>,
}

impl Service<Request<tonic::body::Body>> for ResourceHandler {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let mode = *self.behavior.lock().unwrap();
        let writes = self.store_writes.clone();
        Box::pin(async move {
            let tonic_req = tonic::Request::from_http(req);
            let authz = match tonic_req.authz() {
                Ok(a) => a,
                Err(status) => return Ok(status.into_http::<tonic::body::Body>()),
            };

            fn write_store(_allowed: Allowed<WidgetEntity>, writes: &AtomicUsize) {
                writes.fetch_add(1, Ordering::SeqCst);
            }

            let res = match mode {
                "owner_widget" => {
                    let widget = WidgetEntity {
                        id: "widget_1".to_string(),
                        owner: "usr_member".to_string(),
                        archived: false,
                    };
                    authz.check(&widget).await.map(|a| write_store(a, &writes))
                }
                "other_widget" => {
                    let widget = WidgetEntity {
                        id: "widget_2".to_string(),
                        owner: "usr_someone_else".to_string(),
                        archived: false,
                    };
                    authz.check(&widget).await.map(|a| write_store(a, &writes))
                }
                "archived_widget" => {
                    let widget = WidgetEntity {
                        id: "widget_3".to_string(),
                        owner: "usr_member".to_string(),
                        archived: true,
                    };
                    authz.check(&widget).await.map(|a| write_store(a, &writes))
                }
                "wrong_type" => authz.check(&WrongResource).await.map(|_| ()),
                "reserved_attr" => authz.check(&ReservedAttrWidget).await.map(|_| ()),
                "forgot_check" => {
                    // Simula handler que esqueceu de chamar authz.check(&widget) e devolve OK!
                    Ok(())
                }
                "batch_ok" => {
                    let widgets = vec![
                        WidgetEntity {
                            id: "w1".to_string(),
                            owner: "usr_member".to_string(),
                            archived: false,
                        },
                        WidgetEntity {
                            id: "w2".to_string(),
                            owner: "usr_member".to_string(),
                            archived: false,
                        },
                    ];
                    authz.check_all(&widgets).await.map(|list| {
                        for a in list {
                            write_store(a, &writes);
                        }
                    })
                }
                "batch_one_denied" => {
                    let widgets = vec![
                        WidgetEntity {
                            id: "w1".to_string(),
                            owner: "usr_member".to_string(),
                            archived: false,
                        },
                        WidgetEntity {
                            id: "w2".to_string(),
                            owner: "usr_other".to_string(),
                            archived: false,
                        },
                    ];
                    authz.check_all(&widgets).await.map(|_| ())
                }
                _ => Ok(()),
            };

            match res {
                Ok(()) => {
                    let mut resp = Response::new(tonic::body::Body::empty());
                    resp.headers_mut()
                        .insert("grpc-status", "0".parse().unwrap());
                    Ok(resp)
                }
                Err(err) => {
                    let status: tonic::Status = err.into();
                    Ok(status.into_http::<tonic::body::Body>())
                }
            }
        })
    }
}

fn update_widget_request(auth_header: &str, idem_key: Option<&str>) -> Request<tonic::body::Body> {
    let mut req = Request::new(tonic::body::Body::empty());
    *req.uri_mut() = "/fixture.v1.WidgetService/UpdateWidget".parse().unwrap();
    req.headers_mut()
        .insert("authorization", auth_header.parse().unwrap());
    req.headers_mut()
        .insert(headers::CONTEXT, "org_1/ten_pro".parse().unwrap());
    if let Some(k) = idem_key {
        req.headers_mut()
            .insert(headers::IDEMPOTENCY_KEY, k.parse().unwrap());
    }
    req
}

#[tokio::test]
async fn resource_stage_enforces_owner_admin_forbid_not_found_and_c018_guard() {
    let model = widget_resource_model();
    let policy = r#"
        @id("widget.export.allow")
        permit(
          principal is Vexrs::User,
          action == Vexrs::Action::"fixture.v1.WidgetService/ExportWidgets",
          resource is Vexrs::Tenant
        );

        @id("widget.update.owner-or-admin")
        permit(
          principal is Vexrs::User,
          action == Vexrs::Action::"fixture.v1.WidgetService/UpdateWidget",
          resource is App::Widget
        ) when { resource.owner == principal || principal.role_rank >= 2 };

        @id("widget.mutating.never-on-archived")
        forbid(
          principal,
          action in Vexrs::Action::"mutating",
          resource is App::Widget
        ) when { resource.archived };
    "#;

    let gen_schema = generated_schema(&model);
    let cedar = CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", APP_SCHEMA),
        ]))
        .policies(PolicySource::embedded([("widget.cedar", policy)]))
        .method_resource_deny_as(
            "fixture.v1.WidgetService/UpdateWidget",
            DenyAs::PermissionDenied,
        )
        .deny_warnings(true)
        .build()
        .unwrap();

    let events = Arc::new(Mutex::new(Vec::new()));
    let vexrs = Arc::new(
        Vexrs::builder()
            .policy_model(model.clone())
            .authenticator(BearerAuth)
            .authenticator(ApiKeyAuth)
            .context_resolver(Resolver)
            .event_sink(CollectingSink(events.clone()))
            .emit_allow_events(true)
            .engine(cedar)
            .build()
            .unwrap(),
    );

    let behavior = Arc::new(Mutex::new("owner_widget"));
    let store_writes = Arc::new(AtomicUsize::new(0));
    let mut svc = VexrsGateLayer::new(vexrs).layer(ResourceHandler {
        behavior: behavior.clone(),
        store_writes: store_writes.clone(),
    });

    // 1) Dono edita o próprio recurso -> OK (Allowed<WidgetEntity> entregue ao store)
    let r_owner = svc
        .call(update_widget_request("Bearer member", None))
        .await
        .unwrap();
    assert_eq!(r_owner.headers().get("grpc-status").unwrap(), "0");
    assert_eq!(store_writes.load(Ordering::SeqCst), 1);
    assert!(events
        .lock()
        .unwrap()
        .iter()
        .any(|e| e.layer == "engine:resource" && e.decision == Decision::Allow));

    // 2) Outro membro tenta editar recurso de terceiro -> PermissionDenied (ENGINE_DENIED)
    *behavior.lock().unwrap() = "other_widget";
    let r_other = svc
        .call(update_widget_request("Bearer member", None))
        .await
        .unwrap();
    assert_eq!(r_other.headers().get("grpc-status").unwrap(), "7");
    assert_eq!(
        events.lock().unwrap().last().unwrap().reason_code,
        Some(ReasonCode::EngineDenied)
    );

    // 3) Admin edita recurso de terceiro -> OK
    let r_admin = svc
        .call(update_widget_request("Bearer admin", None))
        .await
        .unwrap();
    assert_eq!(r_admin.headers().get("grpc-status").unwrap(), "0");
    assert_eq!(store_writes.load(Ordering::SeqCst), 2);

    // 4) Recurso arquivado -> negado até para admin (forbid vence permit)
    *behavior.lock().unwrap() = "archived_widget";
    let r_arch = svc
        .call(update_widget_request("Bearer admin", None))
        .await
        .unwrap();
    assert_eq!(r_arch.headers().get("grpc-status").unwrap(), "7");

    // 5) Tipo errado de recurso (App::Other em vez de App::Widget) -> ENGINE_ERROR (Internal = 13)
    *behavior.lock().unwrap() = "wrong_type";
    let r_wrong = svc
        .call(update_widget_request("Bearer admin", None))
        .await
        .unwrap();
    assert_eq!(r_wrong.headers().get("grpc-status").unwrap(), "13");
    assert_eq!(
        events.lock().unwrap().last().unwrap().reason_code,
        Some(ReasonCode::EngineError)
    );

    // 6) Atributo reservado `tenant` no recurso -> falha fechada (Internal = 13)
    *behavior.lock().unwrap() = "reserved_attr";
    let r_res = svc
        .call(update_widget_request("Bearer member", None))
        .await
        .unwrap();
    assert_eq!(r_res.headers().get("grpc-status").unwrap(), "13");

    // 7) check_all: lote todo permitido vs lote com 1 item negado
    *behavior.lock().unwrap() = "batch_ok";
    let r_batch_ok = svc
        .call(update_widget_request("Bearer member", None))
        .await
        .unwrap();
    assert_eq!(r_batch_ok.headers().get("grpc-status").unwrap(), "0");
    assert_eq!(store_writes.load(Ordering::SeqCst), 4);

    *behavior.lock().unwrap() = "batch_one_denied";
    let r_batch_deny = svc
        .call(update_widget_request("Bearer member", None))
        .await
        .unwrap();
    assert_eq!(r_batch_deny.headers().get("grpc-status").unwrap(), "7");
    assert_eq!(store_writes.load(Ordering::SeqCst), 4);

    // 8) C-018: handler esquece authz.check e retorna sucesso -> gate troca por Internal e emite ENGINE_NOT_CONSULTED
    *behavior.lock().unwrap() = "forgot_check";
    let r_forgot = svc
        .call(update_widget_request("Bearer member", None))
        .await
        .unwrap();
    assert_eq!(r_forgot.headers().get("grpc-status").unwrap(), "13");
    assert_eq!(
        events.lock().unwrap().last().unwrap().reason_code,
        Some(ReasonCode::EngineNotConsulted)
    );

    // 9) C-018 também vale com chave de idempotência: não pode cachear resposta sem consulta!
    let r_forgot_idem = svc
        .call(update_widget_request("Bearer member", Some("idem-c018-01")))
        .await
        .unwrap();
    assert_eq!(r_forgot_idem.headers().get("grpc-status").unwrap(), "13");

    // Se o handler passar a consultar com a mesma chave de idempotência, a chave foi liberada e agora funciona.
    *behavior.lock().unwrap() = "owner_widget";
    let r_fixed_idem = svc
        .call(update_widget_request("Bearer member", Some("idem-c018-01")))
        .await
        .unwrap();
    assert_eq!(r_fixed_idem.headers().get("grpc-status").unwrap(), "0");

    // 10) Oráculo de existência: deny_as = NotFound devolve grpc-status = 5 (NotFound)
    let cedar_nf = CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", APP_SCHEMA),
        ]))
        .policies(PolicySource::embedded([("widget.cedar", policy)]))
        .resource_deny_as(DenyAs::NotFound)
        .deny_warnings(true)
        .build()
        .unwrap();
    let vexrs_nf = Arc::new(
        Vexrs::builder()
            .policy_model(model)
            .authenticator(BearerAuth)
            .authenticator(ApiKeyAuth)
            .context_resolver(Resolver)
            .engine(cedar_nf)
            .build()
            .unwrap(),
    );
    *behavior.lock().unwrap() = "other_widget";
    let mut svc_nf = VexrsGateLayer::new(vexrs_nf).layer(ResourceHandler {
        behavior,
        store_writes,
    });
    let r_nf = svc_nf
        .call(update_widget_request("Bearer member", None))
        .await
        .unwrap();
    assert_eq!(r_nf.headers().get("grpc-status").unwrap(), "5");
}
