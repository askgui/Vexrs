//! Static policy invariants I1–I13 (and opt-in I14–I18) enforced at build time and server boot.
//!
//! Aqui ficam as que dependem só do contrato (rodam no build e no boot).
//! A I10 (autenticador existe) e partes de I1/I15/I17 dependem da configuração
//! e são verificadas no builder do `vexrs-server` / CLI.

use crate::model::{MethodInfo, PolicyModel, ServiceInfo};
use crate::types::{
    ApiKeyAccess, Auth, EngineStage, MethodPolicy, MinRole, Scope, ServicePolicy, Surface,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Invariant {
    I1,
    I2,
    I3,
    I4,
    I5,
    I6,
    I7,
    I8,
    I9,
    I10,
    I11,
    I12,
    I13,
    I14,
    I15,
    I16,
    I17,
    I18,
}

impl Invariant {
    pub fn code(self) -> &'static str {
        match self {
            Invariant::I1 => "I1",
            Invariant::I2 => "I2",
            Invariant::I3 => "I3",
            Invariant::I4 => "I4",
            Invariant::I5 => "I5",
            Invariant::I6 => "I6",
            Invariant::I7 => "I7",
            Invariant::I8 => "I8",
            Invariant::I9 => "I9",
            Invariant::I10 => "I10",
            Invariant::I11 => "I11",
            Invariant::I12 => "I12",
            Invariant::I13 => "I13",
            Invariant::I14 => "I14",
            Invariant::I15 => "I15",
            Invariant::I16 => "I16",
            Invariant::I17 => "I17",
            Invariant::I18 => "I18",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub invariant: Invariant,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ValidateOptions {
    /// Nomes de campo proibidos em requisições autenticadas (I7), sem diferenciar maiúsculas.
    pub forbidden_field_names: Vec<String>,
    /// Liga a I4: o pacote deve seguir `<app>.<superfície>.<feature>.vN`.
    pub check_package_surface: bool,
    /// Maximum nesting depth inspected for I7/I12 on request messages (default: `1`).
    pub scan_depth: usize,
    /// Opt-in check for pluggable authorization engine invariants I14–I18 (default: `false`).
    pub engine_required: bool,
}

impl Default for ValidateOptions {
    fn default() -> Self {
        Self {
            forbidden_field_names: [
                "tenant_id",
                "organization_id",
                "org_id",
                "user_id",
                "actor_id",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            check_package_surface: false,
            scan_depth: 1,
            engine_required: false,
        }
    }
}

/// Effective scope: the method's `scope`, or the service's `default_scope` when omitted.
pub fn effective_scope(method: &MethodPolicy, service: Option<&ServicePolicy>) -> Scope {
    if method.scope != Scope::Unspecified {
        method.scope
    } else {
        service
            .map(|s| s.default_scope)
            .unwrap_or(Scope::Unspecified)
    }
}

/// Effective engine stage: the method's `engine.stage`, or the service's `default_engine_stage` when omitted.
pub fn effective_engine_stage(
    method: &MethodPolicy,
    service: Option<&ServicePolicy>,
) -> EngineStage {
    let method_stage = method
        .engine
        .as_ref()
        .map(|e| e.stage)
        .unwrap_or(EngineStage::Unspecified);
    if method_stage != EngineStage::Unspecified {
        method_stage
    } else {
        service
            .map(|s| s.default_engine_stage)
            .unwrap_or(EngineStage::Unspecified)
    }
}

/// Checks whether `raw` is a valid Cedar entity type name (e.g. `App::Widget`).
pub fn is_valid_cedar_type_name(raw: &str) -> bool {
    const RESERVED: [&str; 10] = [
        "true", "false", "if", "then", "else", "in", "is", "like", "has", "__cedar",
    ];
    if raw.is_empty() {
        return false;
    }
    raw.split("::").all(|seg| {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        !RESERVED.contains(&seg)
    })
}

fn violation(invariant: Invariant, target: &str, message: &str) -> Violation {
    Violation {
        invariant,
        target: target.to_string(),
        message: message.to_string(),
    }
}

/// Roda as invariantes estáticas e devolve **todas** as violações (não para na primeira).
pub fn validate(model: &PolicyModel, opts: &ValidateOptions) -> Vec<Violation> {
    let mut out = Vec::new();
    for service in &model.services {
        validate_service(service, opts, &mut out);
    }
    out
}

fn validate_service(service: &ServiceInfo, opts: &ValidateOptions, out: &mut Vec<Violation>) {
    let name = service.full_name();

    // I3: todo serviço declara `surface`.
    let surface = match &service.policy {
        None => {
            out.push(violation(
                Invariant::I3,
                &name,
                "serviço sem `option (vexrs.policy.v1.service)`",
            ));
            Surface::Unspecified
        }
        Some(p) if p.surface == Surface::Unspecified => {
            out.push(violation(Invariant::I3, &name, "`surface` é UNSPECIFIED"));
            Surface::Unspecified
        }
        Some(p) => p.surface,
    };

    // I4: pacote compatível com a superfície (opcional).
    if opts.check_package_surface {
        if let Some(segment) = surface.package_segment() {
            if service.package.split('.').nth(1) != Some(segment) {
                out.push(violation(
                    Invariant::I4,
                    &name,
                    &format!(
                        "pacote `{}` não segue `<app>.{}.<feature>.vN`",
                        service.package, segment
                    ),
                ));
            }
        }
    }

    for method in &service.methods {
        validate_method(service, method, surface, opts, out);
    }
}

fn validate_method(
    service: &ServiceInfo,
    method: &MethodInfo,
    surface: Surface,
    opts: &ValidateOptions,
    out: &mut Vec<Violation>,
) {
    let full = service.method_full_name(method);

    // I1: todo método tem `MethodPolicy`.
    let Some(policy) = &method.policy else {
        out.push(violation(
            Invariant::I1,
            &full,
            "método sem `option (vexrs.policy.v1.method)`",
        ));
        return;
    };

    let scope = effective_scope(policy, service.policy.as_ref());
    let required = policy.auth == Auth::Required;
    let anonymous = policy.auth == Auth::Anonymous;

    // I2: nenhum campo aplicável é UNSPECIFIED.
    // `api_key` só se aplica a métodos autenticados; `min_role` é coberto pela I8.
    if policy.auth == Auth::Unspecified {
        out.push(violation(Invariant::I2, &full, "`auth` é UNSPECIFIED"));
    }
    if scope == Scope::Unspecified {
        out.push(violation(
            Invariant::I2,
            &full,
            "`scope` é UNSPECIFIED e o serviço não define `default_scope`",
        ));
    }
    if required && policy.api_key == ApiKeyAccess::Unspecified {
        out.push(violation(
            Invariant::I2,
            &full,
            "`api_key` é UNSPECIFIED (declare ALLOWED ou DENIED)",
        ));
    }

    if anonymous {
        // I5: método anônimo declara `rate` válido.
        let rate_ok = matches!(&policy.rate, Some(r) if r.requests > 0 && r.per_seconds > 0);
        if !rate_ok {
            out.push(violation(
                Invariant::I5,
                &full,
                "método ANONYMOUS sem `rate` válido",
            ));
        }
        // I6: método anônimo tem `scope: NONE`.
        if scope != Scope::None && scope != Scope::Unspecified {
            out.push(violation(
                Invariant::I6,
                &full,
                "método ANONYMOUS deve ter `scope: NONE`",
            ));
        }
    }

    if required {
        // I8: todo método autenticado declara `min_role` (leitura inclusive).
        if policy.min_role == MinRole::Unspecified {
            out.push(violation(
                Invariant::I8,
                &full,
                "método autenticado sem `min_role`",
            ));
        }
        // I9: `api_key: ALLOWED` só com escopo TENANT.
        if policy.api_key == ApiKeyAccess::Allowed
            && scope != Scope::Tenant
            && scope != Scope::Unspecified
        {
            out.push(violation(
                Invariant::I9,
                &full,
                "`api_key: ALLOWED` exige `scope: TENANT`",
            ));
        }
        // I7 and I12: scope/actor fields in request messages up to `opts.scan_depth`.
        check_fields_recursive(
            &full,
            "",
            &method.request_fields,
            policy,
            surface,
            opts,
            1,
            out,
        );
    }

    // I13: streaming methods must not declare `idempotent: true`.
    if (method.client_streaming || method.server_streaming) && policy.idempotent {
        out.push(violation(
            Invariant::I13,
            &full,
            "método com streaming não pode declarar `idempotent: true`",
        ));
    }

    // I11: PLATFORM_ADMIN só na superfície ADMIN, e todo método ADMIN o exige.
    if surface != Surface::Unspecified {
        if policy.min_role == MinRole::PlatformAdmin && surface != Surface::Admin {
            out.push(violation(
                Invariant::I11,
                &full,
                "`PLATFORM_ADMIN` só é válido na superfície ADMIN",
            ));
        }
        if surface == Surface::Admin
            && required
            && policy.min_role != MinRole::PlatformAdmin
            && policy.min_role != MinRole::Unspecified
        {
            out.push(violation(
                Invariant::I11,
                &full,
                "método da superfície ADMIN deve exigir `PLATFORM_ADMIN`",
            ));
        }
    }

    if opts.engine_required {
        let engine_stage = effective_engine_stage(policy, service.policy.as_ref());
        let method_engine = policy.engine.as_ref();

        if required {
            // I14: com opt-in, método REQUIRED tem estágio efetivo ≠ UNSPECIFIED;
            // estágio que inclui RESOURCE exige `resource_type` Cedar válido e não vazio.
            if engine_stage == EngineStage::Unspecified {
                out.push(violation(
                    Invariant::I14,
                    &full,
                    "`engine.stage` é UNSPECIFIED e o serviço não define `default_engine_stage`",
                ));
            } else if engine_stage.includes_resource() {
                let resource_type = method_engine
                    .map(|e| e.resource_type.as_str())
                    .unwrap_or("");
                if !is_valid_cedar_type_name(resource_type) {
                    out.push(violation(
                        Invariant::I14,
                        &full,
                        "`ENGINE_RESOURCE`/`ENGINE_GATE_AND_RESOURCE` exige `engine.resource_type` Cedar válido e não vazio (ex.: `App::Widget`)",
                    ));
                }
            }
        }

        if anonymous {
            // I16: método ANONYMOUS só pode ter estágio OFF (v1 sem principal para o motor).
            let explicit_unspecified =
                method_engine.is_some_and(|e| e.stage == EngineStage::Unspecified);
            if engine_stage != EngineStage::Off
                && (engine_stage != EngineStage::Unspecified || explicit_unspecified)
            {
                out.push(violation(
                    Invariant::I16,
                    &full,
                    "método ANONYMOUS só pode ter estágio `OFF`",
                ));
            }
        }

        // I18: RESOURCE e GATE_AND_RESOURCE não são permitidos em streaming de cliente ou bidirecional.
        if method.client_streaming && engine_stage.includes_resource() {
            out.push(violation(
                Invariant::I18,
                &full,
                "método com streaming de cliente ou bidirecional não pode usar estágio `RESOURCE`",
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_fields_recursive(
    method_full: &str,
    prefix: &str,
    fields: &[crate::model::FieldInfo],
    policy: &MethodPolicy,
    surface: Surface,
    opts: &ValidateOptions,
    depth: usize,
    out: &mut Vec<Violation>,
) {
    if depth > opts.scan_depth {
        return;
    }
    for field in fields {
        let field_path = if prefix.is_empty() {
            field.name.clone()
        } else {
            format!("{}.{}", prefix, field.name)
        };
        check_field(method_full, &field_path, field, policy, surface, opts, out);
        if depth < opts.scan_depth && !field.nested_fields.is_empty() {
            check_fields_recursive(
                method_full,
                &field_path,
                &field.nested_fields,
                policy,
                surface,
                opts,
                depth + 1,
                out,
            );
        }
    }
}

fn check_field(
    method_full: &str,
    field_path: &str,
    field: &crate::model::FieldInfo,
    policy: &MethodPolicy,
    surface: Surface,
    opts: &ValidateOptions,
    out: &mut Vec<Violation>,
) {
    let name = field.name.as_str();
    let forbidden = opts
        .forbidden_field_names
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name));
    let location = format!("{} (campo `{}`)", method_full, field_path);
    let target = field.policy.as_ref().filter(|p| p.target);

    match target {
        None => {
            if forbidden {
                out.push(violation(
                    Invariant::I7,
                    &location,
                    "campo de escopo/ator proibido em requisição autenticada; \
                     use outro nome (ex.: `target_...`) ou marque como `target`",
                ));
            }
        }
        Some(field_policy) => {
            let lower = name.to_ascii_lowercase();
            if field_policy.reason.trim().is_empty() {
                out.push(violation(
                    Invariant::I12,
                    &location,
                    "campo `target` sem `reason`",
                ));
            }
            if lower == "user_id"
                && !matches!(policy.min_role, MinRole::AdminRole | MinRole::PlatformAdmin)
            {
                out.push(violation(
                    Invariant::I12,
                    &location,
                    "`user_id` como alvo exige `min_role` >= ADMIN_ROLE",
                ));
            }
            if matches!(lower.as_str(), "tenant_id" | "organization_id" | "org_id")
                && surface != Surface::Admin
            {
                out.push(violation(
                    Invariant::I12,
                    &location,
                    "`tenant_id`/`organization_id` como alvo só na superfície ADMIN",
                ));
            }
        }
    }
}

/// Formats policy violations for build/boot failure output; returns empty string when none exist.
pub fn format_violations(violations: &[Violation]) -> String {
    if violations.is_empty() {
        return String::new();
    }
    let n = violations.len();
    let noun = if n == 1 { "violação" } else { "violações" };
    let mut s = format!(
        "vexrs: {} {} de política, o servidor não sobe.\n\n",
        n, noun
    );
    for v in violations {
        s.push_str(&format!(
            "  [{}] {}\n       {}\n",
            v.invariant.code(),
            v.target,
            v.message
        ));
    }
    s.push_str("\nCorrija os .proto e rode `vexrs check`.\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FieldInfo;
    use crate::types::{FieldPolicy, RateKey, RateLimit};

    fn valid_policy() -> MethodPolicy {
        MethodPolicy {
            auth: Auth::Required,
            min_role: MinRole::Member,
            api_key: ApiKeyAccess::Allowed,
            ..MethodPolicy::default()
        }
    }

    fn method(name: &str, policy: Option<MethodPolicy>) -> MethodInfo {
        MethodInfo {
            name: name.to_string(),
            policy,
            ..MethodInfo::default()
        }
    }

    fn service_with(surface: Surface, methods: Vec<MethodInfo>) -> ServiceInfo {
        ServiceInfo {
            package: "fixture.v1".to_string(),
            name: "WidgetService".to_string(),
            policy: Some(ServicePolicy {
                surface,
                default_scope: Scope::Tenant,
                ..ServicePolicy::default()
            }),
            methods,
        }
    }

    fn model(service: ServiceInfo) -> PolicyModel {
        PolicyModel {
            services: vec![service],
            ..PolicyModel::default()
        }
    }

    fn codes(vs: &[Violation]) -> Vec<Invariant> {
        vs.iter().map(|v| v.invariant).collect()
    }

    fn run(service: ServiceInfo) -> Vec<Violation> {
        validate(&model(service), &ValidateOptions::default())
    }

    #[test]
    fn valid_model_has_no_violations() {
        let svc = service_with(Surface::Api, vec![method("List", Some(valid_policy()))]);
        assert!(run(svc).is_empty());
    }

    #[test]
    fn i1_method_without_policy() {
        let svc = service_with(Surface::Api, vec![method("Archive", None)]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I1]);
    }

    #[test]
    fn i2_unspecified_auth_and_api_key() {
        let mut p = valid_policy();
        p.api_key = ApiKeyAccess::Unspecified;
        let svc = service_with(Surface::Api, vec![method("A", Some(p))]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I2]);

        let svc = service_with(
            Surface::Api,
            vec![method("B", Some(MethodPolicy::default()))],
        );
        assert!(codes(&run(svc)).contains(&Invariant::I2));
    }

    #[test]
    fn i2_scope_unspecified_without_service_default() {
        let mut svc = service_with(Surface::Api, vec![method("A", Some(valid_policy()))]);
        svc.policy.as_mut().unwrap().default_scope = Scope::Unspecified;
        assert_eq!(codes(&run(svc)), vec![Invariant::I2]);
    }

    #[test]
    fn method_scope_overrides_service_default() {
        let mut p = valid_policy();
        p.scope = Scope::Organization;
        p.api_key = ApiKeyAccess::Denied;
        let svc = service_with(Surface::Api, vec![method("A", Some(p))]);
        assert!(run(svc).is_empty());
    }

    #[test]
    fn i3_service_without_surface() {
        let mut svc = service_with(Surface::Api, vec![]);
        svc.policy = None;
        assert_eq!(codes(&run(svc)), vec![Invariant::I3]);

        let svc = service_with(Surface::Unspecified, vec![]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I3]);
    }

    #[test]
    fn i4_package_must_match_surface_when_enabled() {
        let mut svc = service_with(Surface::Portal, vec![]);
        svc.package = "app.api.widget.v1".to_string();
        let opts = ValidateOptions {
            check_package_surface: true,
            ..ValidateOptions::default()
        };
        let vs = validate(&model(svc), &opts);
        assert_eq!(codes(&vs), vec![Invariant::I4]);
    }

    #[test]
    fn i5_and_i6_anonymous_rules() {
        let p = MethodPolicy {
            auth: Auth::Anonymous,
            scope: Scope::Tenant,
            ..MethodPolicy::default()
        };
        let svc = service_with(Surface::Api, vec![method("Status", Some(p))]);
        let c = codes(&run(svc));
        assert!(c.contains(&Invariant::I5));
        assert!(c.contains(&Invariant::I6));

        let ok = MethodPolicy {
            auth: Auth::Anonymous,
            scope: Scope::None,
            rate: Some(RateLimit {
                requests: 60,
                per_seconds: 60,
                key: RateKey::ByIp,
            }),
            ..MethodPolicy::default()
        };
        let svc = service_with(Surface::Api, vec![method("Status", Some(ok))]);
        assert!(run(svc).is_empty());
    }

    #[test]
    fn i8_authenticated_method_needs_min_role() {
        let mut p = valid_policy();
        p.min_role = MinRole::Unspecified;
        p.read_only = true; // read_only não dispensa min_role
        let svc = service_with(Surface::Api, vec![method("List", Some(p))]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I8]);
    }

    #[test]
    fn i9_api_key_allowed_requires_tenant_scope() {
        let mut p = valid_policy();
        p.scope = Scope::Organization;
        let svc = service_with(Surface::Api, vec![method("A", Some(p))]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I9]);
    }

    #[test]
    fn i11_platform_admin_only_on_admin_surface() {
        let mut p = valid_policy();
        p.min_role = MinRole::PlatformAdmin;
        p.api_key = ApiKeyAccess::Denied;
        let svc = service_with(Surface::Api, vec![method("A", Some(p))]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I11]);

        let mut q = valid_policy();
        q.min_role = MinRole::AdminRole;
        q.api_key = ApiKeyAccess::Denied;
        q.scope = Scope::None;
        let svc = service_with(Surface::Admin, vec![method("B", Some(q))]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I11]);
    }

    fn with_field(name: &str, policy: Option<FieldPolicy>, p: MethodPolicy) -> ServiceInfo {
        let mut m = method("A", Some(p));
        m.request_fields.push(FieldInfo {
            name: name.to_string(),
            policy,
            ..FieldInfo::default()
        });
        service_with(Surface::Api, vec![m])
    }

    #[test]
    fn i7_forbidden_scope_field() {
        let svc = with_field("tenant_id", None, valid_policy());
        assert_eq!(codes(&run(svc)), vec![Invariant::I7]);

        // nome diferente é permitido
        let svc = with_field("target_user_id", None, valid_policy());
        assert!(run(svc).is_empty());
    }

    #[test]
    fn i7_does_not_apply_to_anonymous_methods() {
        let p = MethodPolicy {
            auth: Auth::Anonymous,
            scope: Scope::None,
            rate: Some(RateLimit {
                requests: 10,
                per_seconds: 60,
                key: RateKey::ByIp,
            }),
            ..MethodPolicy::default()
        };
        let svc = with_field("user_id", None, p);
        assert!(run(svc).is_empty());
    }

    #[test]
    fn i12_target_field_rules() {
        let target = |reason: &str| {
            Some(FieldPolicy {
                target: true,
                reason: reason.to_string(),
            })
        };

        // admin pode usar user_id como alvo, com justificativa
        let mut p = valid_policy();
        p.min_role = MinRole::AdminRole;
        let svc = with_field("user_id", target("filtro administrativo"), p);
        assert!(run(svc).is_empty());

        // sem justificativa
        let mut p = valid_policy();
        p.min_role = MinRole::AdminRole;
        let svc = with_field("user_id", target("  "), p);
        assert_eq!(codes(&run(svc)), vec![Invariant::I12]);

        // member não pode
        let svc = with_field("user_id", target("x"), valid_policy());
        assert_eq!(codes(&run(svc)), vec![Invariant::I12]);

        // tenant_id como alvo fora da superfície ADMIN
        let svc = with_field("tenant_id", target("x"), valid_policy());
        assert_eq!(codes(&run(svc)), vec![Invariant::I12]);
    }

    #[test]
    fn reports_all_violations_not_only_the_first() {
        let svc = service_with(
            Surface::Api,
            vec![method("A", None), method("B", None), method("C", None)],
        );
        assert_eq!(run(svc).len(), 3);
    }

    #[test]
    fn format_matches_spec_shape() {
        let svc = service_with(Surface::Api, vec![method("Archive", None)]);
        let text = format_violations(&run(svc));
        assert!(text.starts_with("vexrs: 1 violação de política"));
        assert!(text.contains("[I1] fixture.v1.WidgetService/Archive"));
        assert!(text.contains("vexrs check"));
        assert_eq!(format_violations(&[]), "");
    }

    #[test]
    fn i13_streaming_cannot_be_idempotent() {
        let mut p = valid_policy();
        p.idempotent = true;

        let mut client_stream = method("Upload", Some(p.clone()));
        client_stream.client_streaming = true;
        let svc = service_with(Surface::Api, vec![client_stream]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I13]);

        let mut server_stream = method("Watch", Some(p));
        server_stream.server_streaming = true;
        let svc = service_with(Surface::Api, vec![server_stream]);
        assert_eq!(codes(&run(svc)), vec![Invariant::I13]);

        let mut ok_stream = method("WatchOk", Some(valid_policy()));
        ok_stream.server_streaming = true;
        let svc = service_with(Surface::Api, vec![ok_stream]);
        assert!(run(svc).is_empty());
    }

    #[test]
    fn i7_nested_fields_respect_scan_depth() {
        let mut m = method("Create", Some(valid_policy()));
        m.request_fields.push(FieldInfo {
            name: "data".to_string(),
            policy: None,
            nested_fields: vec![FieldInfo {
                name: "tenant_id".to_string(),
                policy: None,
                nested_fields: vec![],
            }],
        });
        let svc = service_with(Surface::Api, vec![m]);

        // Padrão scan_depth = 1 olha apenas o nível superior.
        assert!(run(svc.clone()).is_empty());

        // scan_depth = 2 detects `data.tenant_id`.
        let opts = ValidateOptions {
            scan_depth: 2,
            ..ValidateOptions::default()
        };
        let vs = validate(&model(svc), &opts);
        assert_eq!(codes(&vs), vec![Invariant::I7]);
        assert!(vs[0].target.contains("data.tenant_id"));
    }

    fn engine_opts() -> ValidateOptions {
        ValidateOptions {
            engine_required: true,
            ..ValidateOptions::default()
        }
    }

    fn with_engine(stage: EngineStage, resource_type: &str) -> MethodPolicy {
        let mut p = valid_policy();
        p.engine = Some(crate::types::EnginePolicy {
            stage,
            resource_type: resource_type.to_string(),
        });
        p
    }

    #[test]
    fn engine_invariants_are_opt_in_only() {
        let mut svc = service_with(Surface::Api, vec![method("List", Some(valid_policy()))]);
        let vs = validate(&model(svc.clone()), &ValidateOptions::default());
        assert!(vs.is_empty());

        // Mesmo `RESOURCE` sem `resource_type` não dispara I14 sem opt-in (comportamento I1–I13 inalterado).
        svc.methods = vec![method("Edit", Some(with_engine(EngineStage::Resource, "")))];
        assert!(validate(&model(svc), &ValidateOptions::default()).is_empty());
    }

    #[test]
    fn i14_requires_explicit_stage_and_valid_resource_type_when_opt_in() {
        // Sem engine nem default_engine_stage -> I14
        let svc = service_with(Surface::Api, vec![method("List", Some(valid_policy()))]);
        let vs = validate(&model(svc), &engine_opts());
        assert_eq!(codes(&vs), vec![Invariant::I14]);

        // Herda default_engine_stage = Off -> válido
        let mut svc_default_off =
            service_with(Surface::Api, vec![method("List", Some(valid_policy()))]);
        svc_default_off
            .policy
            .as_mut()
            .unwrap()
            .default_engine_stage = EngineStage::Off;
        assert!(validate(&model(svc_default_off), &engine_opts()).is_empty());

        // RESOURCE com resource_type vazio ou inválido -> I14
        for bad in [
            "",
            "App::",
            "::Widget",
            "App::123",
            "App::if",
            "App::Widget-1",
        ] {
            let svc_bad = service_with(
                Surface::Api,
                vec![method(
                    "Edit",
                    Some(with_engine(EngineStage::Resource, bad)),
                )],
            );
            let vs = validate(&model(svc_bad), &engine_opts());
            assert_eq!(
                codes(&vs),
                vec![Invariant::I14],
                "esperado I14 para `{}`",
                bad
            );
        }

        // GATE sem resource_type -> válido; RESOURCE e GATE_AND_RESOURCE com "App::Widget" -> válido
        let svc_ok = service_with(
            Surface::Api,
            vec![
                method("Export", Some(with_engine(EngineStage::Gate, ""))),
                method(
                    "Update",
                    Some(with_engine(EngineStage::Resource, "App::Widget")),
                ),
                method(
                    "Delete",
                    Some(with_engine(EngineStage::GateAndResource, "App::Widget")),
                ),
            ],
        );
        assert!(validate(&model(svc_ok), &engine_opts()).is_empty());
    }

    #[test]
    fn i16_anonymous_cannot_use_active_engine_stage() {
        let anon_base = MethodPolicy {
            auth: Auth::Anonymous,
            scope: Scope::None,
            rate: Some(RateLimit {
                requests: 10,
                per_seconds: 60,
                key: RateKey::ByIp,
            }),
            ..MethodPolicy::default()
        };

        // ANONYMOUS sem engine e sem default_engine_stage -> válido
        let svc_omitted = service_with(Surface::Api, vec![method("Ping", Some(anon_base.clone()))]);
        assert!(validate(&model(svc_omitted), &engine_opts()).is_empty());

        // ANONYMOUS com ENGINE_OFF explícito -> válido
        let mut anon_off = anon_base.clone();
        anon_off.engine = Some(crate::types::EnginePolicy {
            stage: EngineStage::Off,
            resource_type: String::new(),
        });
        let svc_off = service_with(Surface::Api, vec![method("Ping", Some(anon_off))]);
        assert!(validate(&model(svc_off), &engine_opts()).is_empty());

        // ANONYMOUS herdando default_engine_stage = GATE -> I16
        let mut svc_inherit =
            service_with(Surface::Api, vec![method("Ping", Some(anon_base.clone()))]);
        svc_inherit.policy.as_mut().unwrap().default_engine_stage = EngineStage::Gate;
        assert_eq!(
            codes(&validate(&model(svc_inherit), &engine_opts())),
            vec![Invariant::I16]
        );

        // ANONYMOUS com ENGINE_GATE explícito -> I16
        let mut anon_gate = anon_base;
        anon_gate.engine = Some(crate::types::EnginePolicy {
            stage: EngineStage::Gate,
            resource_type: String::new(),
        });
        let svc_gate = service_with(Surface::Api, vec![method("Ping", Some(anon_gate))]);
        assert_eq!(
            codes(&validate(&model(svc_gate), &engine_opts())),
            vec![Invariant::I16]
        );
    }

    #[test]
    fn i18_resource_stage_rejected_on_client_or_bidi_streaming() {
        let mut client_res = method(
            "Upload",
            Some(with_engine(EngineStage::Resource, "App::Chunk")),
        );
        client_res.client_streaming = true;
        assert_eq!(
            codes(&validate(
                &model(service_with(Surface::Api, vec![client_res])),
                &engine_opts()
            )),
            vec![Invariant::I18]
        );

        let mut bidi_both = method(
            "Chat",
            Some(with_engine(EngineStage::GateAndResource, "App::Message")),
        );
        bidi_both.client_streaming = true;
        bidi_both.server_streaming = true;
        assert_eq!(
            codes(&validate(
                &model(service_with(Surface::Api, vec![bidi_both])),
                &engine_opts()
            )),
            vec![Invariant::I18]
        );

        // server_streaming com RESOURCE é permitido; client_streaming com GATE é permitido.
        let mut server_res = method(
            "Watch",
            Some(with_engine(EngineStage::Resource, "App::Widget")),
        );
        server_res.server_streaming = true;
        let mut client_gate = method("Ingest", Some(with_engine(EngineStage::Gate, "")));
        client_gate.client_streaming = true;
        let svc_ok = service_with(Surface::Api, vec![server_res, client_gate]);
        assert!(validate(&model(svc_ok), &engine_opts()).is_empty());
    }
}
