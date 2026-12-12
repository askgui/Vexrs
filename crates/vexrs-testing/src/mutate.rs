//! Verificação de monotonicidade e mutação de política (ADR 032, fase 6).

use std::convert::Infallible;
use std::fmt;

use http::{Request, Response};
use tower_service::Service;
#[cfg(test)]
use vexrs_core::Role;
use vexrs_errors::Code;
use vexrs_policy::{
    effective_scope, validate, ApiKeyAccess, Auth, MinRole, PolicyModel, Scope, Surface,
    ValidateOptions,
};
use vexrs_server::{BoxFuture, Decision};

use crate::{SweepOptions, TestApp, TestIdentity};

/// Descrição de uma mutação aplicada ao [`PolicyModel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationDesc {
    pub target: String,
    pub kind: &'static str,
    pub detail: String,
}

impl fmt::Display for MutationDesc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{}]: {}", self.target, self.kind, self.detail)
    }
}

/// Relatório da execução da suíte contra mutantes válidos da política.
#[derive(Debug, Clone)]
pub struct MutationReport {
    pub total_mutants: usize,
    pub killed: usize,
    pub survivors: Vec<MutationDesc>,
}

impl MutationReport {
    /// Fração de mutantes eliminados (`0.0`..=`1.0`).
    pub fn score(&self) -> f64 {
        if self.total_mutants == 0 {
            1.0
        } else {
            (self.killed as f64) / (self.total_mutants as f64)
        }
    }

    pub fn is_clean(&self) -> bool {
        self.survivors.is_empty()
    }

    pub fn assert_all_killed(&self) {
        assert!(self.is_clean(), "{}", self);
    }
}

impl fmt::Display for MutationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Mutação de política Vexrs: {}/{} eliminados ({:.1}%)",
            self.killed,
            self.total_mutants,
            self.score() * 100.0
        )?;
        for s in &self.survivors {
            writeln!(f, "  SOBREVIVENTE {}", s)?;
        }
        Ok(())
    }
}

fn push_if_valid(
    out: &mut Vec<(MutationDesc, PolicyModel)>,
    desc: MutationDesc,
    candidate: PolicyModel,
) {
    if validate(&candidate, &ValidateOptions::default()).is_empty() {
        out.push((desc, candidate));
    }
}

/// Gera mutantes de política válidos segundo [`vexrs_policy::validate()`].
///
/// Mutantes gerados:
/// - baixar `min_role` (`PLATFORM_ADMIN -> ADMIN_ROLE/MEMBER`, `ADMIN_ROLE -> MEMBER`);
/// - trocar `api_key` de `DENIED` para `ALLOWED`;
/// - alterar `scope` do método;
/// - alterar `surface` do serviço.
///
/// Qualquer mutante rejeitado por `validate` é descartado automaticamente.
pub fn mutate(model: &PolicyModel) -> Vec<(MutationDesc, PolicyModel)> {
    let mut out = Vec::new();

    for (svc_idx, svc) in model.services.iter().enumerate() {
        if let Some(svc_policy) = &svc.policy {
            for target_surface in [
                Surface::Api,
                Surface::Portal,
                Surface::Admin,
                Surface::Internal,
            ] {
                if target_surface == svc_policy.surface {
                    continue;
                }
                let mut mutated = model.clone();
                mutated.services[svc_idx].policy.as_mut().unwrap().surface = target_surface;
                push_if_valid(
                    &mut out,
                    MutationDesc {
                        target: svc.full_name(),
                        kind: "surface",
                        detail: format!(
                            "{} -> {}",
                            svc_policy.surface.as_str(),
                            target_surface.as_str()
                        ),
                    },
                    mutated,
                );
            }
        }

        for (m_idx, m) in svc.methods.iter().enumerate() {
            let Some(method_policy) = &m.policy else {
                continue;
            };
            let full_method = svc.method_full_name(m);

            if method_policy.auth == Auth::Required {
                let lower_roles: &[MinRole] = match method_policy.min_role {
                    MinRole::PlatformAdmin => &[MinRole::AdminRole, MinRole::Member],
                    MinRole::AdminRole => &[MinRole::Member],
                    MinRole::Member | MinRole::Unspecified => &[],
                };
                for &lower in lower_roles {
                    let mut mutated = model.clone();
                    mutated.services[svc_idx].methods[m_idx]
                        .policy
                        .as_mut()
                        .unwrap()
                        .min_role = lower;
                    push_if_valid(
                        &mut out,
                        MutationDesc {
                            target: full_method.clone(),
                            kind: "min_role",
                            detail: format!(
                                "{} -> {}",
                                method_policy.min_role.as_str(),
                                lower.as_str()
                            ),
                        },
                        mutated,
                    );
                }

                if method_policy.api_key == ApiKeyAccess::Denied {
                    let mut mutated = model.clone();
                    mutated.services[svc_idx].methods[m_idx]
                        .policy
                        .as_mut()
                        .unwrap()
                        .api_key = ApiKeyAccess::Allowed;
                    push_if_valid(
                        &mut out,
                        MutationDesc {
                            target: full_method.clone(),
                            kind: "api_key",
                            detail: "DENIED -> ALLOWED".to_string(),
                        },
                        mutated,
                    );
                }
            }

            let cur_scope = effective_scope(method_policy, svc.policy.as_ref());
            for target_scope in [
                Scope::Tenant,
                Scope::Organization,
                Scope::User,
                Scope::Resource,
                Scope::None,
            ] {
                if target_scope == cur_scope {
                    continue;
                }
                let mut mutated = model.clone();
                mutated.services[svc_idx].methods[m_idx]
                    .policy
                    .as_mut()
                    .unwrap()
                    .scope = target_scope;
                push_if_valid(
                    &mut out,
                    MutationDesc {
                        target: full_method.clone(),
                        kind: "scope",
                        detail: format!("{} -> {}", cur_scope.as_str(), target_scope.as_str()),
                    },
                    mutated,
                );
            }
        }
    }

    out
}

impl<S> TestApp<S>
where
    S: Service<
            Request<tonic::body::Body>,
            Response = Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    async fn gate_allows(&self, method: &str, identity: TestIdentity) -> (Code, bool) {
        let before = self.events.events().len();
        let resp = self.call(method).with_identity(identity).send().await;
        let code = resp.code();
        let denied_by_gate = self.events.events()[before..]
            .iter()
            .any(|e| e.decision == Decision::Deny);
        (code, !denied_by_gate && code == Code::Ok)
    }

    /// Verifica propriedades de monotonicidade por enumeração exaustiva em cada método:
    /// - `Admin` nunca tem menos acesso que `Member`;
    /// - virar membro nunca remove acesso (em relação a `outsider`);
    /// - superfície `INTERNAL` nunca aceita credencial Bearer ou API key.
    pub async fn assert_monotonic(&self) {
        for m in self.methods() {
            let ctx = match m.scope {
                Scope::Tenant | Scope::User => Some("org_mono/ten_mono".to_string()),
                Scope::Organization => Some("org_mono/".to_string()),
                Scope::Resource | Scope::None | Scope::Unspecified => None,
            };

            if m.surface == Surface::Internal {
                for token in ["member", "admin", "platform_admin", "outsider"] {
                    let (code, allowed) = self
                        .gate_allows(
                            &m.full_name,
                            TestIdentity::Bearer {
                                token: token.to_string(),
                                context: ctx.clone(),
                            },
                        )
                        .await;
                    assert!(
                        !allowed && code != Code::Ok,
                        "violação de monotonicidade em `{}` (INTERNAL): Bearer `{}` obteve {:?}",
                        m.full_name,
                        token,
                        code
                    );
                }
                let (key_code, key_allowed) = self
                    .gate_allows(
                        &m.full_name,
                        TestIdentity::ApiKey {
                            key: "key_mono".to_string(),
                            context: ctx.clone(),
                        },
                    )
                    .await;
                assert!(
                    !key_allowed && key_code != Code::Ok,
                    "violação de monotonicidade em `{}` (INTERNAL): API key obteve {:?}",
                    m.full_name,
                    key_code
                );
            }

            if m.policy.auth != Auth::Required
                || matches!(m.scope, Scope::Resource | Scope::None | Scope::Unspecified)
            {
                continue;
            }

            // 1. Admin nunca tem menos acesso que Member.
            let (mem_code, mem_allowed) = self
                .gate_allows(
                    &m.full_name,
                    TestIdentity::Bearer {
                        token: "member".to_string(),
                        context: ctx.clone(),
                    },
                )
                .await;
            let (adm_code, adm_allowed) = self
                .gate_allows(
                    &m.full_name,
                    TestIdentity::Bearer {
                        token: "admin".to_string(),
                        context: ctx.clone(),
                    },
                )
                .await;
            if mem_allowed {
                assert!(
                    adm_allowed,
                    "violação de monotonicidade em `{}`: Member foi permitido ({:?}) mas Admin recebeu {:?}",
                    m.full_name, mem_code, adm_code
                );
            }

            // 2. Virar membro nunca remove acesso (outsider <= member).
            let (out_code, out_allowed) = self
                .gate_allows(
                    &m.full_name,
                    TestIdentity::Bearer {
                        token: "outsider".to_string(),
                        context: ctx.clone(),
                    },
                )
                .await;
            if out_allowed {
                assert!(
                    mem_allowed,
                    "violação de monotonicidade em `{}`: outsider foi permitido ({:?}) mas member recebeu {:?}",
                    m.full_name, out_code, mem_code
                );
            }
        }
    }

    /// Executa `sweep` e a suíte de testes fornecida em cada mutante válido do modelo,
    /// devolvendo [`MutationReport`] com a taxa de eliminação e os mutantes sobreviventes.
    pub async fn mutation_score<B, F>(&self, build_app: B, suite: F) -> MutationReport
    where
        B: Fn(PolicyModel) -> TestApp<S>,
        F: for<'a> Fn(&'a TestApp<S>) -> BoxFuture<'a, bool>,
    {
        let mutants = mutate(self.vexrs.model());
        let total_mutants = mutants.len();
        let mut killed = 0usize;
        let mut survivors = Vec::new();

        for (desc, mutant_model) in mutants {
            let mutant_app = build_app(mutant_model);
            let sweep_report = mutant_app.sweep(&SweepOptions::default()).await;
            let suite_passed = suite(&mutant_app).await;
            if !sweep_report.is_clean() || !suite_passed {
                killed += 1;
            } else {
                survivors.push(desc);
            }
        }

        MutationReport {
            total_mutants,
            killed,
            survivors,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_policy::{
        demo, EnginePolicy, EngineStage, MethodInfo, MethodPolicy, ServiceInfo, ServicePolicy,
        Violation,
    };
    use vexrs_server::{AuthorizationEngine, EngineDecision, EngineError, EngineQuery};

    #[tokio::test]
    async fn assert_monotonic_passes_on_demo_and_internal_models() {
        let demo_app = TestApp::with_model(demo::valid_model()).unwrap();
        demo_app.assert_monotonic().await;

        let internal_model = PolicyModel {
            services: vec![ServiceInfo {
                package: "app.internal.sync.v1".to_string(),
                name: "SyncService".to_string(),
                policy: Some(ServicePolicy {
                    surface: Surface::Internal,
                    default_scope: Scope::Tenant,
                    ..ServicePolicy::default()
                }),
                methods: vec![MethodInfo {
                    name: "Push".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Denied,
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                }],
            }],
            ..PolicyModel::default()
        };
        let internal_app = TestApp::with_model(internal_model).unwrap();
        internal_app.assert_monotonic().await;
    }

    #[tokio::test]
    #[should_panic(expected = "violação de monotonicidade")]
    async fn assert_monotonic_detects_non_monotonic_engine() {
        struct NonMonotonicEngine;
        impl AuthorizationEngine for NonMonotonicEngine {
            fn decide<'a>(
                &'a self,
                query: &'a EngineQuery,
            ) -> BoxFuture<'a, Result<EngineDecision, EngineError>> {
                Box::pin(async move {
                    let is_admin = matches!(
                        query.state(),
                        vexrs_core::AuthorizedState::Tenant {
                            role: Role::Admin,
                            ..
                        }
                    );
                    if is_admin {
                        Ok(EngineDecision::Deny {
                            determining: vec!["forbid_admin".into()],
                        })
                    } else {
                        Ok(EngineDecision::Allow {
                            determining: vec!["allow_member".into()],
                        })
                    }
                })
            }
            fn verify(&self, _: &PolicyModel) -> Result<(), Vec<Violation>> {
                Ok(())
            }
        }

        let model = PolicyModel {
            services: vec![ServiceInfo {
                package: "fixture.v1".to_string(),
                name: "WidgetService".to_string(),
                policy: Some(ServicePolicy {
                    surface: Surface::Api,
                    default_scope: Scope::Tenant,
                    ..ServicePolicy::default()
                }),
                methods: vec![MethodInfo {
                    name: "ListWidgets".to_string(),
                    policy: Some(MethodPolicy {
                        auth: Auth::Required,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Allowed,
                        engine: Some(EnginePolicy {
                            stage: EngineStage::Gate,
                            ..EnginePolicy::default()
                        }),
                        ..MethodPolicy::default()
                    }),
                    ..MethodInfo::default()
                }],
            }],
            ..PolicyModel::default()
        };

        let app = TestApp::with_engine(model, NonMonotonicEngine).unwrap();
        app.assert_monotonic().await;
    }

    #[test]
    fn mutate_generates_only_validate_clean_mutants() {
        let mutants = mutate(&demo::valid_model());
        assert!(!mutants.is_empty());
        for (desc, m) in &mutants {
            assert!(
                validate(m, &ValidateOptions::default()).is_empty(),
                "mutante inválido gerado: {}",
                desc
            );
        }
        assert!(mutants
            .iter()
            .any(|(d, _)| d.kind == "min_role" && d.target.ends_with("DeleteWidget")));
        assert!(mutants
            .iter()
            .any(|(d, _)| d.kind == "api_key" && d.target.ends_with("DeleteWidget")));
        assert!(mutants.iter().any(|(d, _)| d.kind == "surface"));
        assert!(mutants.iter().any(|(d, _)| d.kind == "scope"));
    }

    #[tokio::test]
    async fn mutation_score_identifies_killed_and_surviving_mutants() {
        let base = TestApp::with_model(demo::valid_model()).unwrap();

        // Suíte vazia deixa todos os mutantes válidos sobreviverem.
        let empty_report = base
            .mutation_score(
                |m| TestApp::with_model(m).unwrap(),
                |_app| Box::pin(async move { true }),
            )
            .await;
        assert_eq!(empty_report.killed, 0);
        assert_eq!(empty_report.survivors.len(), empty_report.total_mutants);

        // Suíte que verifica apenas DeleteWidget com Member -> mata o mutante `min_role` de DeleteWidget,
        // mas deixa `api_key` de DeleteWidget sobreviver.
        let partial_report = base
            .mutation_score(
                |m| TestApp::with_model(m).unwrap(),
                |app| {
                    Box::pin(async move {
                        let resp = app
                            .call("fixture.v1.WidgetService/DeleteWidget")
                            .as_role(Role::Member, "acme", "prod")
                            .send()
                            .await;
                        resp.code() == Code::PermissionDenied
                    })
                },
            )
            .await;
        assert!(partial_report.killed >= 1);
        assert!(!partial_report
            .survivors
            .iter()
            .any(|d| d.kind == "min_role" && d.target.ends_with("DeleteWidget")));
        assert!(partial_report
            .survivors
            .iter()
            .any(|d| d.kind == "api_key" && d.target.ends_with("DeleteWidget")));
    }
}
