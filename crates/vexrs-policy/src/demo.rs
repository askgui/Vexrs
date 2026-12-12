//! Modelos de exemplo, usados em testes e em `vexrs check --demo`.

use crate::model::{FieldInfo, MethodInfo, PolicyModel, ServiceInfo};
use crate::types::{
    ApiKeyAccess, Auth, MethodPolicy, MinRole, RateKey, RateLimit, Scope, ServicePolicy, Surface,
};

fn authenticated(min_role: MinRole, api_key: ApiKeyAccess) -> MethodPolicy {
    MethodPolicy {
        auth: Auth::Required,
        min_role,
        api_key,
        ..MethodPolicy::default()
    }
}

fn widget_service(methods: Vec<MethodInfo>) -> ServiceInfo {
    ServiceInfo {
        package: "fixture.v1".to_string(),
        name: "WidgetService".to_string(),
        policy: Some(ServicePolicy {
            surface: Surface::Api,
            default_scope: Scope::Tenant,
            ..ServicePolicy::default()
        }),
        methods,
    }
}

fn valid_widget_methods() -> Vec<MethodInfo> {
    let mut list = authenticated(MinRole::Member, ApiKeyAccess::Allowed);
    list.read_only = true;

    let mut create = authenticated(MinRole::Member, ApiKeyAccess::Allowed);
    create.idempotent = true;

    let delete = authenticated(MinRole::AdminRole, ApiKeyAccess::Denied);

    vec![
        MethodInfo {
            name: "ListWidgets".to_string(),
            policy: Some(list),
            ..MethodInfo::default()
        },
        MethodInfo {
            name: "CreateWidget".to_string(),
            policy: Some(create),
            request_fields: vec![FieldInfo {
                name: "data".to_string(),
                ..FieldInfo::default()
            }],
            ..MethodInfo::default()
        },
        MethodInfo {
            name: "DeleteWidget".to_string(),
            policy: Some(delete),
            request_fields: vec![FieldInfo {
                name: "widget_id".to_string(),
                ..FieldInfo::default()
            }],
            ..MethodInfo::default()
        },
    ]
}

fn status_service() -> ServiceInfo {
    ServiceInfo {
        package: "app.api.status.v1".to_string(),
        name: "StatusService".to_string(),
        policy: Some(ServicePolicy {
            surface: Surface::Api,
            default_scope: Scope::None,
            ..ServicePolicy::default()
        }),
        methods: vec![MethodInfo {
            name: "GetStatus".to_string(),
            policy: Some(MethodPolicy {
                auth: Auth::Anonymous,
                scope: Scope::None,
                rate: Some(RateLimit {
                    requests: 60,
                    per_seconds: 60,
                    key: RateKey::ByIp,
                }),
                read_only: true,
                ..MethodPolicy::default()
            }),
            ..MethodInfo::default()
        }],
    }
}

/// Modelo que passa em todas as invariantes.
pub fn valid_model() -> PolicyModel {
    PolicyModel {
        services: vec![widget_service(valid_widget_methods()), status_service()],
        ..PolicyModel::default()
    }
}

/// Modelo com violações de propósito: I1 (ArchiveWidget), I8 e I7 (RestoreWidget).
pub fn broken_model() -> PolicyModel {
    let mut methods = valid_widget_methods();
    methods.push(MethodInfo {
        name: "ArchiveWidget".to_string(),
        policy: None,
        ..MethodInfo::default()
    });
    methods.push(MethodInfo {
        name: "RestoreWidget".to_string(),
        policy: Some(MethodPolicy {
            auth: Auth::Required,
            api_key: ApiKeyAccess::Denied,
            ..MethodPolicy::default()
        }),
        request_fields: vec![FieldInfo {
            name: "tenant_id".to_string(),
            ..FieldInfo::default()
        }],
        ..MethodInfo::default()
    });
    PolicyModel {
        services: vec![widget_service(methods), status_service()],
        ..PolicyModel::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::{validate, Invariant, ValidateOptions};

    #[test]
    fn valid_model_is_valid() {
        assert!(validate(&valid_model(), &ValidateOptions::default()).is_empty());
    }

    #[test]
    fn broken_model_triggers_expected_invariants() {
        let vs = validate(&broken_model(), &ValidateOptions::default());
        let codes: Vec<Invariant> = vs.iter().map(|v| v.invariant).collect();
        assert!(codes.contains(&Invariant::I1));
        assert!(codes.contains(&Invariant::I7));
        assert!(codes.contains(&Invariant::I8));
    }
}
