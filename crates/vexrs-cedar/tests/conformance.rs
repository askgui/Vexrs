//! Executor de conformidade C-001..C-020 lendo `tests/conformance/scenarios.yaml`.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use http::{Request, Response};
use tower_service::Service;
use vexrs_cedar::{
    generate_cedar_schema, AttrValue, CedarEngine, CedarResource, CedarSchemaOptions, Enforcement,
    EngineLimits, EntityProvider, ExtraEntity, PolicySource, ProviderContext, ProviderError,
    ResourceAttrs, SchemaSource,
};
use vexrs_core::{AuthorizedState, Role};
use vexrs_errors::Code;
use vexrs_policy::{
    ApiKeyAccess, Auth, EnginePolicy, EngineStage, Invariant, MethodInfo, MethodPolicy, MinRole,
    PolicyModel, RateKey, RateLimit, Scope, ServiceInfo, ServicePolicy, Surface,
};
use vexrs_server::{BuildError, ReasonCode, RequestExt, Vexrs};
use vexrs_testing::TestApp;

const SCENARIOS_YAML: &str = include_str!("../../../tests/conformance/scenarios.yaml");

const APP_SCHEMA: &str = r#"
namespace App {
  entity TenantProfile {
    plan: String,
  };
  entity Note in [Vexrs::Tenant] {
    owner: Vexrs::User,
  };
}
"#;

#[derive(Clone, Copy)]
enum Mode {
    ReservedAttr,
    ForgotCheck,
}

#[derive(Clone)]
struct SampleNote {
    id: String,
    owner_user: String,
    reserved_attr: bool,
}

impl CedarResource for SampleNote {
    const TYPE: &'static str = "App::Note";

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

fn empty_ok_http() -> Response<tonic::body::Body> {
    Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .header("grpc-status", "0")
        .body(tonic::body::Body::empty())
        .unwrap()
}

fn status_to_http(status: tonic::Status) -> Response<tonic::body::Body> {
    Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .header("grpc-status", (status.code() as i32).to_string())
        .header("grpc-message", status.message())
        .body(tonic::body::Body::empty())
        .unwrap()
}

#[derive(Clone)]
struct AsyncConformanceRouter {
    mode: Mode,
    side_effects: Arc<AtomicUsize>,
}

impl Service<Request<tonic::body::Body>> for AsyncConformanceRouter {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = vexrs_server::BoxFuture<'static, Result<Response<tonic::body::Body>, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
        let mode = self.mode;
        let side_effects = self.side_effects.clone();
        Box::pin(async move {
            let path = req.uri().path().to_string();
            let tonic_req = tonic::Request::from_http(req);
            match path.as_str() {
                "/app.api.conf.v1.ConfService/UpdateNote" => {
                    if matches!(mode, Mode::ForgotCheck) {
                        return Ok(empty_ok_http());
                    }
                    let handle = match tonic_req.authz() {
                        Ok(h) => h,
                        Err(e) => return Ok(status_to_http(e)),
                    };
                    let note = SampleNote {
                        id: "note-1".to_string(),
                        owner_user: "user_member".to_string(),
                        reserved_attr: matches!(mode, Mode::ReservedAttr),
                    };
                    match handle.check(&note).await {
                        Ok(_allowed) => {
                            side_effects.fetch_add(1, Ordering::SeqCst);
                            Ok(empty_ok_http())
                        }
                        Err(e) => Ok(status_to_http(e.into())),
                    }
                }
                "/app.api.conf.v1.ConfService/CreateIdem" => {
                    side_effects.fetch_add(1, Ordering::SeqCst);
                    Ok(empty_ok_http())
                }
                _ => Ok(empty_ok_http()),
            }
        })
    }
}

struct PlanProvider {
    plan: &'static str,
    fail: bool,
}

impl EntityProvider for PlanProvider {
    fn extra_entities<'a>(
        &'a self,
        ctx: &'a ProviderContext,
    ) -> vexrs_server::BoxFuture<'a, Result<Vec<ExtraEntity>, ProviderError>> {
        Box::pin(async move {
            if self.fail {
                return Err(ProviderError::new("falha simulada no provider"));
            }
            if let AuthorizedState::Tenant { tenant, .. } = ctx.state() {
                return Ok(vec![ExtraEntity::new(
                    "App::TenantProfile",
                    tenant.as_str(),
                )
                .attr("plan", AttrValue::String(self.plan.to_string()))]);
            }
            Ok(Vec::new())
        })
    }
}

fn conformance_model() -> PolicyModel {
    PolicyModel {
        services: vec![
            ServiceInfo {
                package: "app.api.conf.v1".to_string(),
                name: "ConfService".to_string(),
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
                        name: "UpdateNote".to_string(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            min_role: MinRole::Member,
                            api_key: ApiKeyAccess::Denied,
                            engine: Some(EnginePolicy {
                                stage: EngineStage::Resource,
                                resource_type: "App::Note".to_string(),
                            }),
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
                            rate: Some(RateLimit {
                                requests: 2,
                                per_seconds: 60,
                                key: RateKey::ByActor,
                            }),
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                ],
            },
            ServiceInfo {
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
            },
        ],
        ..PolicyModel::default()
    }
}

const CONFORMANCE_POLICIES: &str = r#"
@id("conf.gate_paid")
@vexrs_reviewed("2026-12-01")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.ConfService/GatePaid",
  resource is Vexrs::Tenant
) when {
  resource has profile && resource.profile.plan == "paid"
};

@id("conf.eval_error")
@vexrs_reviewed("2026-12-01")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.ConfService/RuntimeEvalError",
  resource is Vexrs::Tenant
) when {
  9223372036854775807 + context.request_time > 0
};

@id("conf.forbid_permit")
@vexrs_reviewed("2026-12-01")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.ConfService/ForbidWins",
  resource
);

@id("conf.forbid_deny")
@vexrs_reviewed("2026-12-01")
forbid (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.ConfService/ForbidWins",
  resource
);

@id("conf.update_note")
@vexrs_reviewed("2026-12-01")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.conf.v1.ConfService/UpdateNote",
  resource is App::Note
);
"#;

fn build_engine(plan: &'static str, fail: bool, enforcement: Enforcement) -> CedarEngine {
    let model = conformance_model();
    let gen_schema = generate_cedar_schema(
        &model,
        &CedarSchemaOptions {
            tenant_profile_type: Some("App::TenantProfile".to_string()),
            user_profile_type: None,
        },
    )
    .unwrap();
    CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", APP_SCHEMA),
        ]))
        .policies(PolicySource::embedded([(
            "conf.cedar",
            CONFORMANCE_POLICIES,
        )]))
        .entity_provider(Arc::new(PlanProvider { plan, fail }))
        .tenant_profile_type("App::TenantProfile")
        .limits(EngineLimits::default())
        .enforcement(enforcement)
        .deny_warnings(true)
        .build()
        .unwrap()
}

#[test]
fn conformance_yaml_lists_c001_through_c020() {
    for n in 1..=20 {
        let id = format!("C-{:03}", n);
        assert!(
            SCENARIOS_YAML.contains(&format!("id: {}", id)),
            "cenário {} ausente em tests/conformance/scenarios.yaml",
            id
        );
    }
}

#[tokio::test]
async fn conformance_suite_c011_through_c020_and_sweep() {
    let model = conformance_model();

    // C-011 & C-012 & C-015 & C-016 + sweep (C-001, C-003, C-005, C-006, C-010, etc.)
    let side_effects = Arc::new(AtomicUsize::new(0));
    let app_free = TestApp::with_engine_and_service(
        model.clone(),
        build_engine("free", false, Enforcement::Enforce),
        AsyncConformanceRouter {
            mode: Mode::ForgotCheck,
            side_effects: side_effects.clone(),
        },
    )
    .unwrap();
    app_free.sweep_policy().await;

    // C-011: Admin no tenant free -> negado pelo motor no estágio GATE (ENGINE_DENIED)
    app_free.security_events().clear();
    let r11 = app_free
        .call("/app.api.conf.v1.ConfService/GatePaid")
        .as_role(Role::Admin, "org_a", "ten_a")
        .send()
        .await;
    r11.assert_code(Code::PermissionDenied);
    app_free
        .security_events()
        .assert_engine_denied(ReasonCode::EngineDenied);

    // C-012: Member em GatePaid -> negado por min_role antes do motor (motor não é consultado)
    app_free.security_events().clear();
    let r12 = app_free
        .call("/app.api.conf.v1.ConfService/GatePaid")
        .as_role(Role::Member, "org_a", "ten_a")
        .send()
        .await;
    r12.assert_code(Code::PermissionDenied);
    app_free
        .security_events()
        .assert_denied(ReasonCode::InsufficientRole);
    assert!(
        !app_free
            .security_events()
            .events()
            .iter()
            .any(|e| e.layer.starts_with("engine:")),
        "C-012: negação estática não pode acionar o motor"
    );

    // C-015: forbid sempre vence permit
    app_free.security_events().clear();
    let r15 = app_free
        .call("/app.api.conf.v1.ConfService/ForbidWins")
        .as_role(Role::Member, "org_a", "ten_a")
        .send()
        .await;
    r15.assert_code(Code::PermissionDenied);
    app_free
        .security_events()
        .assert_engine_denied(ReasonCode::EngineDenied);

    // C-016: outsider não atravessa tenant mesmo com permit amplo
    app_free.security_events().clear();
    let r16 = app_free
        .call("/app.api.conf.v1.ConfService/UpdateNote")
        .as_outsider()
        .send()
        .await;
    r16.assert_code(Code::PermissionDenied);
    app_free
        .security_events()
        .assert_denied(ReasonCode::NotAMember);

    // C-013: erro de avaliação em RUNTIME (overflow de inteiro no contexto) falha fechado
    app_free.security_events().clear();
    let r13 = app_free
        .call("/app.api.conf.v1.ConfService/RuntimeEvalError")
        .as_role(Role::Member, "org_a", "ten_a")
        .send()
        .await;
    r13.assert_code(Code::Internal);
    app_free
        .security_events()
        .assert_engine_denied(ReasonCode::EngineError);

    // C-014: erro no EntityProvider falha fechado (Internal / ENGINE_ERROR)
    let app_provider_fail = TestApp::with_engine(
        model.clone(),
        build_engine("paid", true, Enforcement::Enforce),
    )
    .unwrap();
    let r14 = app_provider_fail
        .call("/app.api.conf.v1.ConfService/GatePaid")
        .as_role(Role::Admin, "org_a", "ten_a")
        .send()
        .await;
    r14.assert_code(Code::Internal);
    app_provider_fail
        .security_events()
        .assert_engine_denied(ReasonCode::EngineError);

    // C-017: atributo reservado `tenant` rejeitado em recurso
    let app_reserved = TestApp::with_engine_and_service(
        model.clone(),
        build_engine("paid", false, Enforcement::Enforce),
        AsyncConformanceRouter {
            mode: Mode::ReservedAttr,
            side_effects: side_effects.clone(),
        },
    )
    .unwrap();
    let r17 = app_reserved
        .call("/app.api.conf.v1.ConfService/UpdateNote")
        .as_role(Role::Member, "org_a", "ten_a")
        .send()
        .await;
    r17.assert_code(Code::Internal);
    app_reserved
        .security_events()
        .assert_engine_denied(ReasonCode::EngineError);

    // C-018: handler com estágio RESOURCE que conclui sem authz.check -> ENGINE_NOT_CONSULTED
    let app_forgot = TestApp::with_engine_and_service(
        model.clone(),
        build_engine("paid", false, Enforcement::Enforce),
        AsyncConformanceRouter {
            mode: Mode::ForgotCheck,
            side_effects: side_effects.clone(),
        },
    )
    .unwrap();
    let r18 = app_forgot
        .call("/app.api.conf.v1.ConfService/UpdateNote")
        .as_role(Role::Member, "org_a", "ten_a")
        .send()
        .await;
    r18.assert_code(Code::Internal);
    app_forgot
        .security_events()
        .assert_engine_denied(ReasonCode::EngineNotConsulted);

    // C-019: startup falha quando método declara estágio ativo sem motor registrado (I15)
    let missing_engine = Vexrs::builder().policy_model(model.clone()).build();
    match missing_engine {
        Err(BuildError::Violations(vs)) => {
            assert!(vs.iter().any(|v| v.invariant == Invariant::I15));
        }
        other => panic!(
            "esperado BuildError::Violations(I15), obtido {:?}",
            other.err()
        ),
    }

    // C-020: modo sombra registra engine:shadow e permite a chamada mesmo negada pelo Cedar
    let until = SystemTime::now() + Duration::from_secs(3600);
    let app_shadow = TestApp::with_engine(
        model,
        build_engine("free", false, Enforcement::Shadow { until }),
    )
    .unwrap();
    let r20 = app_shadow
        .call("/app.api.conf.v1.ConfService/GatePaid")
        .as_role(Role::Admin, "org_a", "ten_a")
        .send()
        .await;
    r20.assert_code(Code::Ok);
    app_shadow.security_events().assert_engine_consulted();
    assert!(app_shadow
        .security_events()
        .events()
        .iter()
        .any(|e| e.layer == "engine:shadow" && e.reason_code == Some(ReasonCode::EngineDenied)));
}
