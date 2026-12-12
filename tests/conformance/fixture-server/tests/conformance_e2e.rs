use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use vexrs_cedar::{
    generate_cedar_schema, AttrValue, CedarEngine, CedarResource, CedarSchemaOptions, Enforcement,
    EngineLimits, EntityProvider, ExtraEntity, PolicySource, ProviderContext, ProviderError,
    ResourceAttrs, SchemaSource,
};
use vexrs_conformance_runner::{
    load_scenarios, run_suite as run_wire_suite, RunConfig, VerdictStatus as WireVerdict,
};
use vexrs_core::AuthorizedState;
use vexrs_policy::PolicyModel;
use vexrs_server::AuthorizationEngine;
use vexrs_testing::conformance::{
    run_inprocess_suite, InProcessOptions, ProfileSpec, VerdictStatus as RustVerdict,
};

fn conformance_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn fixture_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vexrs-conformance-fixture")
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

fn build_cedar_engine(
    model: &PolicyModel,
    profile: &ProfileSpec,
) -> Result<Arc<dyn AuthorizationEngine>, String> {
    let policies_dir = conformance_root().join("fixtures").join("policies");
    let app_schema =
        std::fs::read_to_string(policies_dir.join("app.cedarschema")).map_err(|e| e.to_string())?;
    let cedar_policies = std::fs::read_to_string(policies_dir.join("conformance.cedar"))
        .map_err(|e| e.to_string())?;
    let gen_schema = generate_cedar_schema(
        model,
        &CedarSchemaOptions {
            tenant_profile_type: Some("App::TenantProfile".to_string()),
            user_profile_type: None,
        },
    )
    .map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(engine))
}

#[tokio::test]
async fn wire_and_rust_adapters_agree_on_all_shared_scenarios() {
    let root = conformance_root();
    let bin = fixture_bin();

    let wire_cfg = RunConfig {
        scenarios_dir: root.join("scenarios"),
        principals_path: root.join("fixtures").join("principals.json"),
        sut_cmd: Some(format!(
            "\"{}\" --profile {{profile}} --events-out {{events_out}} --listen {{listen}}",
            bin
        )),
        work_dir: std::env::temp_dir().join("vexrs-conf-e2e-wire"),
        ..RunConfig::default()
    };

    let wire_report = run_wire_suite(&wire_cfg).await.expect("run wire suite");
    assert!(
        wire_report.is_clean(),
        "wire suite failures: {:?}",
        wire_report
            .results
            .iter()
            .filter(|r| matches!(r.status, WireVerdict::Fail | WireVerdict::Skipped))
            .collect::<Vec<_>>()
    );
    assert_eq!(wire_report.summary.pass, 31);
    assert_eq!(wire_report.summary.not_applicable, 1);

    let mut rust_opts = InProcessOptions::from_conformance_root(&root);
    rust_opts.capabilities = [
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
    rust_opts.engine_factory = Some(Arc::new(build_cedar_engine));
    rust_opts.resource_checker = Some(Arc::new(|handle, widget_id, reserved| {
        let handle = handle.clone();
        let widget = SampleWidget {
            id: widget_id.to_string(),
            owner_user: "usr_member".to_string(),
            reserved_attr: reserved,
        };
        Box::pin(async move {
            handle
                .check(&widget)
                .await
                .map(|_| ())
                .map_err(|e| -> tonic::Status { e.into() })
        })
    }));

    let rust_report = run_inprocess_suite(&rust_opts)
        .await
        .expect("run rust suite");
    assert!(
        rust_report.is_clean(),
        "rust suite failures: {:?}",
        rust_report
            .results
            .iter()
            .filter(|r| matches!(r.status, RustVerdict::Fail | RustVerdict::Skipped))
            .collect::<Vec<_>>()
    );

    let (_, scenarios) = load_scenarios(&root.join("scenarios")).unwrap();
    let wire_by_id: BTreeMap<String, WireVerdict> = wire_report
        .results
        .iter()
        .map(|r| (r.id.clone(), r.status))
        .collect();
    let rust_by_id: BTreeMap<String, RustVerdict> = rust_report
        .results
        .iter()
        .map(|r| (r.id.clone(), r.status))
        .collect();

    for sc in scenarios {
        let adapters: BTreeSet<String> = sc
            .adapters
            .unwrap_or_else(|| vec!["wire".to_string(), "rust".to_string()])
            .into_iter()
            .collect();
        if adapters.contains("wire") && adapters.contains("rust") {
            let w = wire_by_id.get(&sc.id).expect("wire result");
            let r = rust_by_id.get(&sc.id).expect("rust result");
            assert_eq!(
                format!("{w:?}"),
                format!("{r:?}"),
                "cross-adapter verdict mismatch on {}",
                sc.id
            );
            assert_eq!(*w, WireVerdict::Pass, "shared scenario {} must pass", sc.id);
        }
    }
}

#[tokio::test]
async fn negative_controls_fail_on_expected_scenarios() {
    let root = conformance_root();
    let bin = fixture_bin();

    let cases: &[(&str, &[&str])] = &[
        ("gate-off", &["C-001", "C-005", "C-006", "C-010", "C-011"]),
        ("skip-membership", &["C-003", "C-016"]),
        ("cache-denied", &["C-018"]),
        ("leak-detail", &["C-004", "C-026"]),
    ];

    for (break_mode, expected_failed) in cases {
        let cfg = RunConfig {
            scenarios_dir: root.join("scenarios"),
            principals_path: root.join("fixtures").join("principals.json"),
            sut_cmd: Some(format!(
                "\"{}\" --profile {{profile}} --events-out {{events_out}} --listen {{listen}} --break {}",
                bin, break_mode
            )),
            work_dir: std::env::temp_dir().join(format!("vexrs-conf-neg-{break_mode}")),
            ..RunConfig::default()
        };

        let report = run_wire_suite(&cfg).await.expect("run negative control");
        assert!(
            !report.is_clean(),
            "negative control --break {break_mode} unexpectedly passed!"
        );

        let failed_ids: BTreeSet<String> = report
            .results
            .iter()
            .filter(|r| r.status == WireVerdict::Fail)
            .map(|r| r.id.clone())
            .collect();
        for exp in *expected_failed {
            assert!(
                failed_ids.contains(*exp),
                "--break {break_mode} should fail {exp}, but failed={failed_ids:?}"
            );
        }
    }
}
