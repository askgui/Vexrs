//! Comparação de matrizes de política entre dois descriptors ou diretórios `.proto` (`vexrs diff`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use vexrs_policy::{
    effective_engine_stage, effective_scope, ApiKeyAccess, Auth, EngineStage, MinRole, PolicyModel,
    RateKey, RateLimit, Scope, Surface,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSnapshot {
    pub auth: Auth,
    pub min_role: MinRole,
    pub api_key: ApiKeyAccess,
    pub scope: Scope,
    pub surface: Surface,
    pub rate: Option<RateLimit>,
    pub idempotent: bool,
    pub engine_stage: EngineStage,
    pub engine_resource_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldChange {
    pub field: &'static str,
    pub before: String,
    pub after: String,
    pub opening: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodChangeKind {
    Added,
    Removed,
    Modified,
}

impl MethodChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MethodChangeKind::Added => "added",
            MethodChangeKind::Removed => "removed",
            MethodChangeKind::Modified => "modified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodDiff {
    pub method: String,
    pub kind: MethodChangeKind,
    pub opening: bool,
    pub changes: Vec<FieldChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub methods: Vec<MethodDiff>,
}

impl DiffReport {
    pub fn opening_count(&self) -> usize {
        self.methods
            .iter()
            .map(|m| {
                let field_openings = m.changes.iter().filter(|c| c.opening).count();
                if m.kind == MethodChangeKind::Added && m.opening && field_openings == 0 {
                    1
                } else {
                    field_openings
                }
            })
            .sum()
    }
}

pub fn load_model_from_source(path: &Path) -> Result<PolicyModel, String> {
    if path.is_file() {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("falha ao ler descriptor `{}`: {}", path.display(), e))?;
        return vexrs_build::policy_model_from_descriptor_bytes(&bytes).map_err(|e| e.to_string());
    }
    if path.is_dir() {
        let std_proto = Path::new("proto");
        if !path.join("vexrs/policy/v1/policy.proto").exists()
            && std_proto.join("vexrs/policy/v1/policy.proto").exists()
        {
            return vexrs_build::load_policy_model(&[path, std_proto]).map_err(|e| e.to_string());
        }
        return vexrs_build::load_policy_model(&[path]).map_err(|e| e.to_string());
    }
    Err(format!("caminho `{}` não encontrado", path.display()))
}

fn collect_snapshots(model: &PolicyModel) -> BTreeMap<String, MethodSnapshot> {
    let mut map = BTreeMap::new();
    for svc in &model.services {
        let svc_policy = svc.policy.as_ref();
        let surface = svc_policy
            .map(|p| p.surface)
            .unwrap_or(Surface::Unspecified);
        for m in &svc.methods {
            let full = svc.method_full_name(m);
            let Some(mp) = &m.policy else {
                continue;
            };
            let scope = effective_scope(mp, svc_policy);
            let engine_stage = effective_engine_stage(mp, svc_policy);
            let engine_resource_type = mp
                .engine
                .as_ref()
                .map(|e| e.resource_type.clone())
                .unwrap_or_default();
            map.insert(
                full,
                MethodSnapshot {
                    auth: mp.auth,
                    min_role: mp.min_role,
                    api_key: mp.api_key,
                    scope,
                    surface,
                    rate: mp.rate.clone(),
                    idempotent: mp.idempotent,
                    engine_stage,
                    engine_resource_type,
                },
            );
        }
    }
    map
}

fn role_rank(role: MinRole) -> u8 {
    match role {
        MinRole::Unspecified => 0,
        MinRole::Member => 1,
        MinRole::AdminRole => 2,
        MinRole::PlatformAdmin => 3,
    }
}

fn scope_rank(scope: Scope) -> u8 {
    match scope {
        Scope::Unspecified | Scope::None => 0,
        Scope::User => 1,
        Scope::Organization => 2,
        Scope::Tenant => 3,
        Scope::Resource => 4,
    }
}

fn format_rate_key(key: RateKey) -> &'static str {
    match key {
        RateKey::Unspecified => "UNSPECIFIED",
        RateKey::ByIp => "BY_IP",
        RateKey::ByActor => "BY_ACTOR",
        RateKey::ByTenant => "BY_TENANT",
    }
}

fn format_rate(rate: &Option<RateLimit>) -> String {
    match rate {
        None => "none".to_string(),
        Some(r) => format!(
            "{}/{}s ({})",
            r.requests,
            r.per_seconds,
            format_rate_key(r.key)
        ),
    }
}

fn rate_widened(old: &Option<RateLimit>, new: &Option<RateLimit>) -> bool {
    match (old, new) {
        (Some(_), None) => true,
        (Some(o), Some(n)) => {
            let lhs = u64::from(n.requests) * u64::from(o.per_seconds.max(1));
            let rhs = u64::from(o.requests) * u64::from(n.per_seconds.max(1));
            lhs > rhs
        }
        _ => false,
    }
}

fn format_engine(stage: EngineStage, resource_type: &str) -> String {
    if resource_type.is_empty() {
        stage.as_str().to_string()
    } else {
        format!("{} ({})", stage.as_str(), resource_type)
    }
}

fn engine_widened(old: EngineStage, new: EngineStage) -> bool {
    let old_gate = old.includes_gate();
    let old_res = old.includes_resource();
    let new_gate = new.includes_gate();
    let new_res = new.includes_resource();
    (old_gate && !new_gate) || (old_res && !new_res)
}

pub fn diff_models(base: &PolicyModel, target: &PolicyModel) -> DiffReport {
    let base_map = collect_snapshots(base);
    let target_map = collect_snapshots(target);
    let mut methods = Vec::new();

    for (name, b) in &base_map {
        match target_map.get(name) {
            None => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::Removed,
                    opening: false,
                    changes: Vec::new(),
                });
            }
            Some(t) => {
                let mut changes = Vec::new();
                if b.auth != t.auth {
                    let opening = (b.auth == Auth::Required && t.auth == Auth::Anonymous)
                        || t.auth == Auth::Unspecified;
                    changes.push(FieldChange {
                        field: "auth",
                        before: b.auth.as_str().to_string(),
                        after: t.auth.as_str().to_string(),
                        opening,
                    });
                }
                if b.min_role != t.min_role {
                    let opening = role_rank(t.min_role) < role_rank(b.min_role);
                    changes.push(FieldChange {
                        field: "min_role",
                        before: b.min_role.as_str().to_string(),
                        after: t.min_role.as_str().to_string(),
                        opening,
                    });
                }
                if b.api_key != t.api_key {
                    let opening =
                        b.api_key == ApiKeyAccess::Denied && t.api_key == ApiKeyAccess::Allowed;
                    changes.push(FieldChange {
                        field: "api_key",
                        before: b.api_key.as_str().to_string(),
                        after: t.api_key.as_str().to_string(),
                        opening,
                    });
                }
                if b.scope != t.scope {
                    let opening = scope_rank(t.scope) < scope_rank(b.scope);
                    changes.push(FieldChange {
                        field: "scope",
                        before: b.scope.as_str().to_string(),
                        after: t.scope.as_str().to_string(),
                        opening,
                    });
                }
                if b.surface != t.surface {
                    let opening = (b.surface == Surface::Internal
                        && t.surface != Surface::Internal)
                        || (b.surface == Surface::Admin
                            && matches!(t.surface, Surface::Api | Surface::Portal));
                    changes.push(FieldChange {
                        field: "surface",
                        before: b.surface.as_str().to_string(),
                        after: t.surface.as_str().to_string(),
                        opening,
                    });
                }
                if b.rate != t.rate {
                    let opening = rate_widened(&b.rate, &t.rate);
                    changes.push(FieldChange {
                        field: "rate",
                        before: format_rate(&b.rate),
                        after: format_rate(&t.rate),
                        opening,
                    });
                }
                if b.idempotent != t.idempotent {
                    changes.push(FieldChange {
                        field: "idempotent",
                        before: b.idempotent.to_string(),
                        after: t.idempotent.to_string(),
                        opening: false,
                    });
                }
                if b.engine_stage != t.engine_stage
                    || b.engine_resource_type != t.engine_resource_type
                {
                    let opening = engine_widened(b.engine_stage, t.engine_stage);
                    changes.push(FieldChange {
                        field: "engine",
                        before: format_engine(b.engine_stage, &b.engine_resource_type),
                        after: format_engine(t.engine_stage, &t.engine_resource_type),
                        opening,
                    });
                }

                if !changes.is_empty() {
                    let opening = changes.iter().any(|c| c.opening);
                    methods.push(MethodDiff {
                        method: name.clone(),
                        kind: MethodChangeKind::Modified,
                        opening,
                        changes,
                    });
                }
            }
        }
    }

    for (name, t) in &target_map {
        if !base_map.contains_key(name) {
            let opening = t.auth == Auth::Anonymous;
            methods.push(MethodDiff {
                method: name.clone(),
                kind: MethodChangeKind::Added,
                opening,
                changes: vec![
                    FieldChange {
                        field: "auth",
                        before: "-".to_string(),
                        after: t.auth.as_str().to_string(),
                        opening,
                    },
                    FieldChange {
                        field: "min_role",
                        before: "-".to_string(),
                        after: t.min_role.as_str().to_string(),
                        opening: false,
                    },
                ],
            });
        }
    }

    methods.sort_by(|a, b| a.method.cmp(&b.method));
    DiffReport { methods }
}

impl fmt::Display for DiffReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.methods.is_empty() {
            return writeln!(f, "vexrs diff: nenhuma mudança de política.");
        }
        writeln!(
            f,
            "vexrs diff: {} método(s) alterado(s) · {} abertura(s)",
            self.methods.len(),
            self.opening_count()
        )?;
        for m in &self.methods {
            let tag = match m.kind {
                MethodChangeKind::Added => {
                    if m.opening {
                        "ADICIONADO [ABERTURA]"
                    } else {
                        "ADICIONADO"
                    }
                }
                MethodChangeKind::Removed => "REMOVIDO",
                MethodChangeKind::Modified => {
                    if m.opening {
                        "ALTERADO [ABERTURA]"
                    } else {
                        "ALTERADO"
                    }
                }
            };
            writeln!(f, "\n{}  {}", tag, m.method)?;
            for c in &m.changes {
                let open = if c.opening { " [ABERTURA]" } else { "" };
                writeln!(f, "  {}: {} -> {}{}", c.field, c.before, c.after, open)?;
            }
        }
        Ok(())
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_diff_json(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!(
        "  \"changed_methods\": {},\n  \"openings\": {},\n  \"methods\": [",
        report.methods.len(),
        report.opening_count()
    ));
    for (idx, m) in report.methods.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    {\n");
        out.push_str(&format!("      \"method\": {},\n", json_escape(&m.method)));
        out.push_str(&format!(
            "      \"status\": {},\n",
            json_escape(m.kind.as_str())
        ));
        out.push_str(&format!("      \"opening\": {},\n", m.opening));
        out.push_str("      \"changes\": [");
        for (c_idx, c) in m.changes.iter().enumerate() {
            if c_idx > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"field\":{},\"before\":{},\"after\":{},\"opening\":{}}}",
                json_escape(c.field),
                json_escape(&c.before),
                json_escape(&c.after),
                c.opening
            ));
        }
        out.push_str("]\n    }");
    }
    if !report.methods.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    out
}
