//! Offline policy diagnostics (`vexrs explain`).
//!
//! Roda apenas na CLI e no harness de testes (`TestApp::explain`), nunca como
//! endpoint do servidor.

use crate::model::{MethodInfo, PolicyModel, ServiceInfo};
use crate::types::{ApiKeyAccess, Auth, MinRole, Scope, Surface};
use crate::validate::effective_scope;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimulatedActor {
    Anonymous,
    Bearer { role: MinRole },
    ApiKey { role: MinRole },
    Service,
    CredentialConflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainRequest {
    pub method: String,
    pub actor: SimulatedActor,
    pub scope: Option<Scope>,
    pub is_member: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Pass,
    Fail,
    Skip,
}

impl StepStatus {
    pub fn tag(self) -> &'static str {
        match self {
            StepStatus::Pass => "PASS",
            StepStatus::Fail => "FAIL",
            StepStatus::Skip => "SKIP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainStep {
    pub status: StepStatus,
    pub stage: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainResult {
    pub allowed: bool,
    pub reason_code: Option<&'static str>,
    pub steps: Vec<ExplainStep>,
}

fn find_method<'a>(
    model: &'a PolicyModel,
    target: &str,
) -> Option<(&'a ServiceInfo, &'a MethodInfo)> {
    let target = target.trim_start_matches('/');
    for svc in &model.services {
        let short_prefix = format!("{}/", svc.name);
        let full_prefix = format!("{}/", svc.full_name());
        for method in &svc.methods {
            if target == format!("{}{}", full_prefix, method.name)
                || target == format!("{}{}", short_prefix, method.name)
            {
                return Some((svc, method));
            }
        }
    }
    None
}

fn role_satisfies(have: MinRole, required: MinRole) -> bool {
    match (have, required) {
        (MinRole::Unspecified, _) | (_, MinRole::Unspecified) => false,
        (MinRole::PlatformAdmin, MinRole::PlatformAdmin) => true,
        (MinRole::PlatformAdmin, _) | (_, MinRole::PlatformAdmin) => false,
        (MinRole::AdminRole, MinRole::Member | MinRole::AdminRole) => true,
        (MinRole::Member, MinRole::Member) => true,
        (MinRole::Member, MinRole::AdminRole) => false,
    }
}

fn deny(steps: Vec<ExplainStep>, reason_code: &'static str) -> ExplainResult {
    ExplainResult {
        allowed: false,
        reason_code: Some(reason_code),
        steps,
    }
}

pub fn explain(model: &PolicyModel, req: &ExplainRequest) -> ExplainResult {
    let mut steps = Vec::new();

    let Some((svc, method)) = find_method(model, &req.method) else {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Política",
            detail: format!("método `{}` não encontrado no modelo", req.method),
        });
        return deny(steps, "POLICY_MISSING");
    };

    let (Some(svc_policy), Some(method_policy)) = (&svc.policy, &method.policy) else {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Política",
            detail: "serviço ou método sem declaração de política".to_string(),
        });
        return deny(steps, "POLICY_MISSING");
    };

    let surface = svc_policy.surface;
    let scope = effective_scope(method_policy, Some(svc_policy));

    if method_policy.auth == Auth::Anonymous {
        if surface == Surface::Internal {
            steps.push(ExplainStep {
                status: StepStatus::Fail,
                stage: "Superfície",
                detail: "INTERNAL não aceita chamadas anônimas".to_string(),
            });
            return deny(steps, "SURFACE_MISMATCH");
        }
        steps.push(ExplainStep {
            status: StepStatus::Pass,
            stage: "Autenticação",
            detail: "método anônimo".to_string(),
        });
        steps.push(ExplainStep {
            status: StepStatus::Pass,
            stage: "Superfície",
            detail: surface.as_str().to_string(),
        });
        steps.push(ExplainStep {
            status: StepStatus::Skip,
            stage: "Autorização do recurso",
            detail: "responsabilidade do domínio".to_string(),
        });
        return ExplainResult {
            allowed: true,
            reason_code: None,
            steps,
        };
    }

    if method_policy.auth != Auth::Required {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Política",
            detail: "auth está UNSPECIFIED".to_string(),
        });
        return deny(steps, "POLICY_MISSING");
    }

    let (actor_role, is_api_key, is_service) = match req.actor {
        SimulatedActor::Anonymous => {
            steps.push(ExplainStep {
                status: StepStatus::Fail,
                stage: "Autenticação",
                detail: "credencial ausente em método REQUIRED".to_string(),
            });
            return deny(steps, "UNAUTHENTICATED");
        }
        SimulatedActor::CredentialConflict => {
            steps.push(ExplainStep {
                status: StepStatus::Fail,
                stage: "Autenticação",
                detail: "múltiplas credenciais em modo strict".to_string(),
            });
            return deny(steps, "CREDENTIAL_CONFLICT");
        }
        SimulatedActor::Bearer { role } => {
            steps.push(ExplainStep {
                status: StepStatus::Pass,
                stage: "Autenticação",
                detail: "credencial Bearer avaliada".to_string(),
            });
            (role, false, false)
        }
        SimulatedActor::ApiKey { role } => {
            steps.push(ExplainStep {
                status: StepStatus::Pass,
                stage: "Autenticação",
                detail: "credencial API key avaliada".to_string(),
            });
            (role, true, false)
        }
        SimulatedActor::Service => {
            steps.push(ExplainStep {
                status: StepStatus::Pass,
                stage: "Autenticação",
                detail: "credencial de serviço avaliada".to_string(),
            });
            (MinRole::Member, false, true)
        }
    };

    // A ordem abaixo segue a do gate (`vexrs-server/src/gate.rs`): API key, pertencimento
    // (resolvedor de contexto), superfície/escopo do estado, papel. Mantenha as duas em
    // sincronia: `TestApp::sweep` compara os `reason_code` de ambas (ADR 032).
    if is_api_key && method_policy.api_key != ApiKeyAccess::Allowed {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "API key",
            detail: format!("API key é {} neste método", method_policy.api_key.as_str()),
        });
        return deny(steps, "API_KEY_DENIED");
    }

    if matches!(scope, Scope::Tenant | Scope::Organization) && !req.is_member {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Pertencimento ao escopo",
            detail: "principal não pertence ao escopo".to_string(),
        });
        return deny(steps, "NOT_A_MEMBER");
    }

    steps.push(ExplainStep {
        status: StepStatus::Pass,
        stage: "Pertencimento ao escopo",
        detail: format!(
            "cenário avaliado no escopo {}",
            scope.as_str().to_lowercase()
        ),
    });

    if surface == Surface::Internal && !is_service {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Superfície",
            detail: "INTERNAL exige credencial de serviço".to_string(),
        });
        return deny(steps, "SURFACE_MISMATCH");
    }

    if let Some(requested_scope) = req.scope {
        if requested_scope != scope {
            steps.push(ExplainStep {
                status: StepStatus::Fail,
                stage: "Superfície",
                detail: format!(
                    "exige escopo {}, avaliado {}",
                    scope.as_str(),
                    requested_scope.as_str()
                ),
            });
            return deny(steps, "SURFACE_MISMATCH");
        }
    }

    steps.push(ExplainStep {
        status: StepStatus::Pass,
        stage: "Superfície",
        detail: surface.as_str().to_string(),
    });

    if method_policy.min_role == MinRole::Unspecified {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Papel mínimo",
            detail: "min_role está UNSPECIFIED".to_string(),
        });
        return deny(steps, "POLICY_MISSING");
    }

    // Defesa em profundidade do gate; em modelos válidos o I11 já exige PLATFORM_ADMIN.
    if surface == Surface::Admin && actor_role != MinRole::PlatformAdmin {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Papel mínimo",
            detail: format!(
                "superfície ADMIN exige PLATFORM_ADMIN, avaliado {}",
                actor_role.as_str()
            ),
        });
        return deny(steps, "INSUFFICIENT_ROLE");
    }

    if !role_satisfies(actor_role, method_policy.min_role) {
        steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Papel mínimo",
            detail: format!(
                "exige {}, avaliado {}",
                method_policy.min_role.as_str(),
                actor_role.as_str()
            ),
        });
        return deny(steps, "INSUFFICIENT_ROLE");
    }

    steps.push(ExplainStep {
        status: StepStatus::Pass,
        stage: "Papel mínimo",
        detail: format!(
            "exige {}, avaliado {}",
            method_policy.min_role.as_str(),
            actor_role.as_str()
        ),
    });
    steps.push(ExplainStep {
        status: StepStatus::Skip,
        stage: "Autorização do recurso",
        detail: "responsabilidade do domínio".to_string(),
    });

    ExplainResult {
        allowed: true,
        reason_code: None,
        steps,
    }
}

pub fn format_explain(res: &ExplainResult) -> String {
    let mut out = String::new();
    for step in &res.steps {
        out.push_str(&format!(
            "[{}] {:<24} {}\n",
            step.status.tag(),
            step.stage,
            step.detail
        ));
    }
    out.push('\n');
    if res.allowed {
        out.push_str("Decisão: ALLOW\n");
    } else {
        out.push_str(&format!(
            "Decisão: DENY  ·  reason_code: {}\n",
            res.reason_code.unwrap_or("UNKNOWN")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo;

    #[test]
    fn member_on_delete_widget_is_denied_with_insufficient_role() {
        let model = demo::valid_model();
        let res = explain(
            &model,
            &ExplainRequest {
                method: "WidgetService/DeleteWidget".into(),
                actor: SimulatedActor::Bearer {
                    role: MinRole::Member,
                },
                scope: Some(Scope::Tenant),
                is_member: true,
            },
        );
        assert!(!res.allowed);
        assert_eq!(res.reason_code, Some("INSUFFICIENT_ROLE"));
        let rendered = format_explain(&res);
        assert!(rendered.contains("[FAIL] Papel mínimo"));
        assert!(rendered.contains("reason_code: INSUFFICIENT_ROLE"));
    }

    #[test]
    fn admin_on_delete_widget_is_allowed_with_domain_skip() {
        let model = demo::valid_model();
        let res = explain(
            &model,
            &ExplainRequest {
                method: "fixture.v1.WidgetService/DeleteWidget".into(),
                actor: SimulatedActor::Bearer {
                    role: MinRole::AdminRole,
                },
                scope: Some(Scope::Tenant),
                is_member: true,
            },
        );
        assert!(res.allowed);
        assert!(res.reason_code.is_none());
        let rendered = format_explain(&res);
        assert!(rendered.contains("[SKIP] Autorização do recurso"));
        assert!(rendered.contains("Decisão: ALLOW"));
    }

    fn internal_model() -> PolicyModel {
        use crate::model::{MethodInfo, ServiceInfo};
        use crate::types::{MethodPolicy, ServicePolicy};
        PolicyModel {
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
        }
    }

    fn explain_internal(actor: SimulatedActor, is_member: bool) -> ExplainResult {
        explain(
            &internal_model(),
            &ExplainRequest {
                method: "app.internal.sync.v1.SyncService/Push".into(),
                actor,
                scope: None,
                is_member,
            },
        )
    }

    // Ordem do gate: API key e pertencimento vêm antes da superfície INTERNAL (ADR 032).
    #[test]
    fn internal_api_key_is_denied_as_api_key_like_the_gate() {
        let res = explain_internal(
            SimulatedActor::ApiKey {
                role: MinRole::Member,
            },
            true,
        );
        assert_eq!(res.reason_code, Some("API_KEY_DENIED"));
    }

    #[test]
    fn internal_outsider_is_denied_as_not_a_member_like_the_gate() {
        let res = explain_internal(
            SimulatedActor::Bearer {
                role: MinRole::Member,
            },
            false,
        );
        assert_eq!(res.reason_code, Some("NOT_A_MEMBER"));
    }

    #[test]
    fn internal_member_bearer_is_denied_by_surface() {
        let res = explain_internal(
            SimulatedActor::Bearer {
                role: MinRole::Member,
            },
            true,
        );
        assert_eq!(res.reason_code, Some("SURFACE_MISMATCH"));
    }
}
