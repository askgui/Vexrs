//! Executor de conformidade em processo (`C-001`..`C-029` com motor Cedar)
//! consumindo os cenários canônicos em `tests/conformance/scenarios/`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use vexrs_cedar::{
    generate_cedar_schema, AttrValue, CedarEngine, CedarResource, CedarSchemaOptions, Enforcement,
    EngineLimits, EntityProvider, ExtraEntity, PolicySource, ProviderContext, ProviderError,
    ResourceAttrs, SchemaSource,
};
use vexrs_core::AuthorizedState;
use vexrs_policy::{Invariant, PolicyModel};
use vexrs_server::{AuthorizationEngine, BuildError, Vexrs};
use vexrs_testing::conformance::{
    conformance_policy_model, load_profile, run_inprocess_suite, InProcessOptions, ProfileSpec,
    VerdictStatus,
};
use vexrs_testing::{SweepOptions, TestApp};

fn conformance_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("conformance")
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

struct PlanProvider {
    plan: String,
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
                .attr("plan", AttrValue::String(self.plan.clone()))]);
            }
            Ok(Vec::new())
        })
    }
}

fn build_cedar_engine_for_profile(
    model: &PolicyModel,
    profile: &ProfileSpec,
) -> Result<Arc<dyn AuthorizationEngine>, String> {
    let policies_dir = conformance_root().join("fixtures").join("policies");
    let app_schema = std::fs::read_to_string(policies_dir.join("app.cedarschema"))
        .map_err(|e| format!("failed to read app.cedarschema: {e}"))?;
    let cedar_policies = std::fs::read_to_string(policies_dir.join("conformance.cedar"))
        .map_err(|e| format!("failed to read conformance.cedar: {e}"))?;
    let gen_schema = generate_cedar_schema(
        model,
        &CedarSchemaOptions {
            tenant_profile_type: Some("App::TenantProfile".to_string()),
            user_profile_type: None,
        },
    )
    .map_err(|e| format!("failed to generate cedar schema: {e}"))?;
    let enforcement = if profile.enforcement == "shadow" {
        Enforcement::Shadow {
            until: SystemTime::now() + Duration::from_secs(3600),
        }
    } else {
        Enforcement::Enforce
    };
    let engine = CedarEngine::builder()
        .schema(SchemaSource::embedded([
            ("vexrs.cedarschema", gen_schema.as_str()),
            ("app.cedarschema", app_schema.as_str()),
        ]))
        .policies(PolicySource::embedded([(
            "conformance.cedar",
            cedar_policies.as_str(),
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
        .map_err(|e| format!("failed to build CedarEngine: {e}"))?;
    Ok(Arc::new(engine))
}

#[tokio::test]
async fn conformance_suite_passes_with_cedar_adapter_and_sweep() {
    let root = conformance_root();
    let mut opts = InProcessOptions::from_conformance_root(&root);
    opts.capabilities = [
        "core",
        "events",
        "engine",
        "engine:cedar",
        "engine:shadow",
        "store-failure-injection",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    opts.engine_factory = Some(Arc::new(build_cedar_engine_for_profile));
    opts.resource_checker = Some(Arc::new(|handle, widget_id, reserved_attr| {
        let handle = handle.clone();
        let widget = SampleWidget {
            id: widget_id.to_string(),
            owner_user: "usr_member".to_string(),
            reserved_attr,
        };
        Box::pin(async move {
            handle
                .check(&widget)
                .await
                .map(|_| ())
                .map_err(|e| -> tonic::Status { e.into() })
        })
    }));

    let report = run_inprocess_suite(&opts).await.expect("run conformance");
    assert!(
        report.is_clean(),
        "Cedar conformance failures: {:?}",
        report
            .results
            .iter()
            .filter(|r| matches!(r.status, VerdictStatus::Fail | VerdictStatus::Skipped))
            .collect::<Vec<_>>()
    );
    assert!(report.summary.pass >= 29);

    // Varredura completa (substitui `sweep_policy()` legado, conferindo `reason_code` e estágios).
    let profile =
        load_profile(&root.join("fixtures").join("profiles"), "engine-gate-free").unwrap();
    let model = conformance_policy_model(&profile);
    let engine = build_cedar_engine_for_profile(&model, &profile).unwrap();
    let app = TestApp::with_engine(model.clone(), engine).unwrap();
    app.sweep(&SweepOptions::default()).await.assert_clean();

    // Checagem Rust específica de BuildError::Violations(I15) (C-019)
    let missing_engine = Vexrs::builder().policy_model(model).build();
    match missing_engine {
        Err(BuildError::Violations(vs)) => {
            assert!(vs.iter().any(|v| v.invariant == Invariant::I15));
        }
        other => panic!(
            "esperado BuildError::Violations(I15), obtido {:?}",
            other.err()
        ),
    }
}
