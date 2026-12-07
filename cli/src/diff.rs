//! Comparação de matrizes de política entre dois descriptors ou diretórios `.proto` (`vexrs diff`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use vexrs_cedar::{
    count_policies_for_action, diff_snapshots, CedarDiff, PolicyChangeKind, PolicySnapshot,
};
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
    pub review: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodChangeKind {
    Added,
    Removed,
    Modified,
    PolicyRemoved,
    PolicyAdded,
    AddedWithoutPolicy,
}

impl MethodChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MethodChangeKind::Added => "added",
            MethodChangeKind::Removed => "removed",
            MethodChangeKind::Modified => "modified",
            MethodChangeKind::PolicyRemoved => "policy_removed",
            MethodChangeKind::PolicyAdded => "policy_added",
            MethodChangeKind::AddedWithoutPolicy => "added_without_policy",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodDiff {
    pub method: String,
    pub kind: MethodChangeKind,
    pub opening: bool,
    pub review: bool,
    pub changes: Vec<FieldChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiffReport {
    pub methods: Vec<MethodDiff>,
    pub cedar: Option<CedarDiff>,
}

impl DiffReport {
    pub fn has_openings(&self) -> bool {
        self.methods
            .iter()
            .any(|m| m.opening || m.changes.iter().any(|c| c.opening))
            || self
                .cedar
                .as_ref()
                .is_some_and(|c| c.policies.iter().any(|p| p.opening))
    }

    pub fn has_reviews(&self) -> bool {
        self.methods
            .iter()
            .any(|m| m.review || m.changes.iter().any(|c| c.review))
            || self
                .cedar
                .as_ref()
                .is_some_and(|c| c.policies.iter().any(|p| p.review))
    }

    pub fn review_count(&self) -> usize {
        let method_reviews: usize = self
            .methods
            .iter()
            .map(|m| m.changes.iter().filter(|c| c.review).count())
            .sum();
        let cedar_reviews: usize = self
            .cedar
            .as_ref()
            .map(|c| c.policies.iter().filter(|p| p.review).count())
            .unwrap_or(0);
        method_reviews + cedar_reviews
    }

    pub fn opening_count(&self) -> usize {
        let method_openings: usize = self
            .methods
            .iter()
            .map(|m| {
                let field_openings = m.changes.iter().filter(|c| c.opening).count();
                if m.kind == MethodChangeKind::Added && m.opening && field_openings == 0 {
                    1
                } else {
                    field_openings
                }
            })
            .sum();
        let cedar_openings: usize = self
            .cedar
            .as_ref()
            .map(|c| c.policies.iter().filter(|p| p.opening).count())
            .unwrap_or(0);
        method_openings + cedar_openings
    }

    fn has_cedar_changes(&self) -> bool {
        self.cedar.as_ref().is_some_and(|c| {
            !c.policies.is_empty()
                || !c.schema_types_added.is_empty()
                || !c.schema_types_removed.is_empty()
        })
    }
}

fn dir_has_cedar_policies_at(dir: &Path, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() && dir_has_cedar_policies_at(&path, depth + 1) {
            return true;
        }
        if meta.is_file() && path.extension().and_then(|s| s.to_str()) == Some("cedar") {
            return true;
        }
    }
    false
}

pub fn dir_has_cedar_policies(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    dir_has_cedar_policies_at(dir, 0)
}

fn collect_effective_stages(model: &PolicyModel) -> BTreeMap<String, EngineStage> {
    let mut map = BTreeMap::new();
    for svc in &model.services {
        let svc_policy = svc.policy.as_ref();
        for m in &svc.methods {
            if let Some(mp) = &m.policy {
                map.insert(
                    svc.method_full_name(m),
                    effective_engine_stage(mp, svc_policy),
                );
            }
        }
    }
    map
}

fn is_active_stage(stage: EngineStage) -> bool {
    stage.includes_gate() || stage.includes_resource()
}

pub fn diff_models_with_cedar(
    base: &PolicyModel,
    target: &PolicyModel,
    base_snap: Option<&PolicySnapshot>,
    target_snap: Option<&PolicySnapshot>,
) -> DiffReport {
    let mut report = diff_models(base, target);
    let base_stages = collect_effective_stages(base);
    let target_stages = collect_effective_stages(target);

    let mut method_index: BTreeMap<String, usize> = report
        .methods
        .iter()
        .enumerate()
        .map(|(i, m)| (m.method.clone(), i))
        .collect();

    for (name, &b_stage) in &base_stages {
        let Some(&t_stage) = target_stages.get(name) else {
            continue;
        };
        let b_active = is_active_stage(b_stage);
        let t_active = is_active_stage(t_stage);
        if !b_active && !t_active {
            continue;
        }

        let (b_permits, b_forbids) = base_snap
            .map(|s| count_policies_for_action(s, name))
            .unwrap_or((0, 0));
        let (t_permits, t_forbids) = target_snap
            .map(|s| count_policies_for_action(s, name))
            .unwrap_or((0, 0));

        let mut extra = Vec::new();
        if b_permits != t_permits {
            extra.push(FieldChange {
                field: "cedar_permits",
                before: b_permits.to_string(),
                after: t_permits.to_string(),
                opening: false,
                review: false,
            });
        }
        if b_forbids != t_forbids {
            extra.push(FieldChange {
                field: "cedar_forbids",
                before: b_forbids.to_string(),
                after: t_forbids.to_string(),
                opening: false,
                review: false,
            });
        }
        if b_active && !t_active && b_forbids > 0 {
            extra.push(FieldChange {
                field: "cedar_forbids_inativos",
                before: b_forbids.to_string(),
                after: "0 aplicados".to_string(),
                opening: true,
                review: false,
            });
        } else if !b_active && t_active && t_forbids > 0 {
            extra.push(FieldChange {
                field: "cedar_forbids_inativos",
                before: "0 aplicados".to_string(),
                after: t_forbids.to_string(),
                opening: false,
                review: false,
            });
        }

        if extra.is_empty() {
            continue;
        }

        if let Some(&idx) = method_index.get(name) {
            let entry = &mut report.methods[idx];
            entry.changes.extend(extra);
            entry.opening = entry.opening || entry.changes.iter().any(|c| c.opening);
            entry.review = !entry.opening && entry.changes.iter().any(|c| c.review);
        } else {
            let opening = extra.iter().any(|c| c.opening);
            let review = !opening && extra.iter().any(|c| c.review);
            let idx = report.methods.len();
            report.methods.push(MethodDiff {
                method: name.clone(),
                kind: MethodChangeKind::Modified,
                opening,
                review,
                changes: extra,
            });
            method_index.insert(name.clone(), idx);
        }
    }

    report.methods.sort_by(|a, b| a.method.cmp(&b.method));
    report.cedar = Some(diff_snapshots(base_snap, target_snap));
    report
}

pub fn resolve_proto_dirs_with_fallback_at(
    path: &Path,
    fallback_dir: &Path,
) -> (Vec<PathBuf>, bool) {
    if !path.join("vexrs/policy/v1/policy.proto").exists()
        && fallback_dir.join("vexrs/policy/v1/policy.proto").exists()
    {
        (vec![path.to_path_buf(), fallback_dir.to_path_buf()], true)
    } else {
        (vec![path.to_path_buf()], false)
    }
}

pub fn resolve_proto_dirs_with_fallback(path: &Path) -> (Vec<PathBuf>, bool) {
    resolve_proto_dirs_with_fallback_at(path, Path::new("proto"))
}

pub fn load_model_from_dirs(dirs: &[&Path], protoc: Option<&str>) -> Result<PolicyModel, String> {
    match protoc {
        Some(bin) => vexrs_build::load_policy_model_with_protoc(dirs, bin),
        None => vexrs_build::load_policy_model(dirs),
    }
    .map_err(|e| e.to_string())
}

pub fn load_model_from_source(path: &Path, protoc: Option<&str>) -> Result<PolicyModel, String> {
    if path.is_file() {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("falha ao ler descriptor `{}`: {}", path.display(), e))?;
        return vexrs_build::policy_model_from_descriptor_bytes(&bytes).map_err(|e| e.to_string());
    }
    if path.is_dir() {
        let (dirs, used_fallback) = resolve_proto_dirs_with_fallback(path);
        if used_fallback {
            eprintln!(
                "vexrs diff: aviso: policy.proto ausente em {}; usando ./proto do diretório atual",
                path.display()
            );
        }
        let dir_refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        return load_model_from_dirs(&dir_refs, protoc);
    }
    Err(format!("caminho `{}` não encontrado", path.display()))
}

fn collect_snapshots(model: &PolicyModel) -> BTreeMap<String, Option<MethodSnapshot>> {
    let mut map = BTreeMap::new();
    for svc in &model.services {
        let svc_policy = svc.policy.as_ref();
        let surface = svc_policy
            .map(|p| p.surface)
            .unwrap_or(Surface::Unspecified);
        for m in &svc.methods {
            let full = svc.method_full_name(m);
            let Some(mp) = &m.policy else {
                map.insert(full, None);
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
                Some(MethodSnapshot {
                    auth: mp.auth,
                    min_role: mp.min_role,
                    api_key: mp.api_key,
                    scope,
                    surface,
                    rate: mp.rate.clone(),
                    idempotent: mp.idempotent,
                    engine_stage,
                    engine_resource_type,
                }),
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

fn diff_fields(b: &MethodSnapshot, t: &MethodSnapshot) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    if b.auth != t.auth {
        let opening =
            (b.auth == Auth::Required && t.auth == Auth::Anonymous) || t.auth == Auth::Unspecified;
        changes.push(FieldChange {
            field: "auth",
            before: b.auth.as_str().to_string(),
            after: t.auth.as_str().to_string(),
            opening,
            review: false,
        });
    }
    if b.min_role != t.min_role {
        let opening = role_rank(t.min_role) < role_rank(b.min_role);
        changes.push(FieldChange {
            field: "min_role",
            before: b.min_role.as_str().to_string(),
            after: t.min_role.as_str().to_string(),
            opening,
            review: false,
        });
    }
    if b.api_key != t.api_key {
        let opening = b.api_key == ApiKeyAccess::Denied && t.api_key == ApiKeyAccess::Allowed;
        changes.push(FieldChange {
            field: "api_key",
            before: b.api_key.as_str().to_string(),
            after: t.api_key.as_str().to_string(),
            opening,
            review: false,
        });
    }
    if b.scope != t.scope {
        let opening = scope_rank(t.scope) < scope_rank(b.scope);
        changes.push(FieldChange {
            field: "scope",
            before: b.scope.as_str().to_string(),
            after: t.scope.as_str().to_string(),
            opening,
            review: false,
        });
    }
    if b.surface != t.surface {
        let opening = (b.surface == Surface::Internal && t.surface != Surface::Internal)
            || (b.surface == Surface::Admin && matches!(t.surface, Surface::Api | Surface::Portal));
        changes.push(FieldChange {
            field: "surface",
            before: b.surface.as_str().to_string(),
            after: t.surface.as_str().to_string(),
            opening,
            review: false,
        });
    }
    if b.rate != t.rate {
        let opening = rate_widened(&b.rate, &t.rate);
        changes.push(FieldChange {
            field: "rate",
            before: format_rate(&b.rate),
            after: format_rate(&t.rate),
            opening,
            review: false,
        });
    }
    if b.idempotent != t.idempotent {
        changes.push(FieldChange {
            field: "idempotent",
            before: b.idempotent.to_string(),
            after: t.idempotent.to_string(),
            opening: false,
            review: false,
        });
    }
    if b.engine_stage != t.engine_stage || b.engine_resource_type != t.engine_resource_type {
        let opening = engine_widened(b.engine_stage, t.engine_stage);
        let review = !opening
            && b.engine_stage == t.engine_stage
            && b.engine_resource_type != t.engine_resource_type;
        changes.push(FieldChange {
            field: "engine",
            before: format_engine(b.engine_stage, &b.engine_resource_type),
            after: format_engine(t.engine_stage, &t.engine_resource_type),
            opening,
            review,
        });
    }
    changes
}

pub fn diff_models(base: &PolicyModel, target: &PolicyModel) -> DiffReport {
    let base_map = collect_snapshots(base);
    let target_map = collect_snapshots(target);
    let keys: BTreeSet<&String> = base_map.keys().chain(target_map.keys()).collect();
    let mut methods = Vec::new();

    for name in keys {
        match (base_map.get(name), target_map.get(name)) {
            (None, None) => {}
            (None, Some(Some(t))) => {
                let opening = t.auth == Auth::Anonymous;
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::Added,
                    opening,
                    review: false,
                    changes: vec![
                        FieldChange {
                            field: "auth",
                            before: "-".to_string(),
                            after: t.auth.as_str().to_string(),
                            opening,
                            review: false,
                        },
                        FieldChange {
                            field: "min_role",
                            before: "-".to_string(),
                            after: t.min_role.as_str().to_string(),
                            opening: false,
                            review: false,
                        },
                    ],
                });
            }
            (None, Some(None)) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::AddedWithoutPolicy,
                    opening: true,
                    review: false,
                    changes: vec![FieldChange {
                        field: "policy",
                        before: "-".to_string(),
                        after: "ausente".to_string(),
                        opening: true,
                        review: false,
                    }],
                });
            }
            (Some(_), None) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::Removed,
                    opening: false,
                    review: false,
                    changes: Vec::new(),
                });
            }
            (Some(Some(b)), Some(Some(t))) => {
                let changes = diff_fields(b, t);
                if !changes.is_empty() {
                    let opening = changes.iter().any(|c| c.opening);
                    let review = changes.iter().any(|c| c.review);
                    methods.push(MethodDiff {
                        method: name.clone(),
                        kind: MethodChangeKind::Modified,
                        opening,
                        review,
                        changes,
                    });
                }
            }
            (Some(Some(_)), Some(None)) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::PolicyRemoved,
                    opening: true,
                    review: false,
                    changes: vec![FieldChange {
                        field: "policy",
                        before: "declarada".to_string(),
                        after: "ausente".to_string(),
                        opening: true,
                        review: false,
                    }],
                });
            }
            (Some(None), Some(Some(_))) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::PolicyAdded,
                    opening: false,
                    review: false,
                    changes: vec![FieldChange {
                        field: "policy",
                        before: "ausente".to_string(),
                        after: "declarada".to_string(),
                        opening: false,
                        review: false,
                    }],
                });
            }
            (Some(None), Some(None)) => {}
        }
    }

    DiffReport {
        methods,
        cedar: None,
    }
}

impl fmt::Display for DiffReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_cedar = self.has_cedar_changes();
        if self.methods.is_empty() && !has_cedar {
            return writeln!(f, "vexrs diff: nenhuma mudança de política.");
        }
        if let Some(cedar) = &self.cedar {
            writeln!(
                f,
                "vexrs diff: {} método(s) alterado(s), {} política(s) Cedar · {} abertura(s)",
                self.methods.len(),
                cedar.policies.len(),
                self.opening_count()
            )?;
        } else {
            writeln!(
                f,
                "vexrs diff: {} método(s) alterado(s) · {} abertura(s)",
                self.methods.len(),
                self.opening_count()
            )?;
        }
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
                    } else if m.review {
                        "ALTERADO [REVISAR]"
                    } else {
                        "ALTERADO"
                    }
                }
                MethodChangeKind::PolicyRemoved => "POLÍTICA REMOVIDA [ABERTURA]",
                MethodChangeKind::PolicyAdded => "POLÍTICA ADICIONADA",
                MethodChangeKind::AddedWithoutPolicy => "ADICIONADO SEM POLÍTICA [ABERTURA]",
            };
            writeln!(f, "\n{}  {}", tag, m.method)?;
            for c in &m.changes {
                let flag = if c.opening {
                    " [ABERTURA]"
                } else if c.review {
                    " [REVISAR]"
                } else {
                    ""
                };
                writeln!(f, "  {}: {} -> {}{}", c.field, c.before, c.after, flag)?;
            }
        }
        if let Some(cedar) = &self.cedar {
            if has_cedar {
                writeln!(f, "\nPolíticas Cedar:")?;
                for p in &cedar.policies {
                    let tag = match p.kind {
                        PolicyChangeKind::Added => "ADICIONADA",
                        PolicyChangeKind::Removed => "REMOVIDA",
                        PolicyChangeKind::Modified => "ALTERADA",
                        PolicyChangeKind::Renamed => "RENOMEADA",
                    };
                    let sev = if p.opening {
                        " [ABERTURA]"
                    } else if p.review {
                        " [REVISAR]"
                    } else {
                        ""
                    };
                    let detail = if p.details.is_empty() {
                        p.effect.clone()
                    } else {
                        format!("{} ({})", p.details.join("; "), p.effect)
                    };
                    writeln!(f, "  {} {}{}: {}", tag, p.id, sev, detail)?;
                }
                if !cedar.schema_types_added.is_empty() || !cedar.schema_types_removed.is_empty() {
                    writeln!(
                        f,
                        "  Schema: +{} tipos, -{} tipos",
                        cedar.schema_types_added.len(),
                        cedar.schema_types_removed.len()
                    )?;
                }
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
        "  \"changed_methods\": {},\n  \"openings\": {},\n  \"reviews\": {},\n  \"methods\": [",
        report.methods.len(),
        report.opening_count(),
        report.review_count()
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
        out.push_str(&format!("      \"review\": {},\n", m.review));
        out.push_str("      \"changes\": [");
        for (c_idx, c) in m.changes.iter().enumerate() {
            if c_idx > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"field\":{},\"before\":{},\"after\":{},\"opening\":{},\"review\":{}}}",
                json_escape(c.field),
                json_escape(&c.before),
                json_escape(&c.after),
                c.opening,
                c.review
            ));
        }
        out.push_str("]\n    }");
    }
    if !report.methods.is_empty() {
        out.push_str("\n  ");
    }
    out.push(']');
    if let Some(cedar) = &report.cedar {
        out.push_str(",\n  \"cedar\": {\n");
        out.push_str(&format!(
            "    \"base_present\": {},\n    \"target_present\": {},\n    \"policies\": [",
            cedar.base_present, cedar.target_present
        ));
        for (p_idx, p) in cedar.policies.iter().enumerate() {
            if p_idx > 0 {
                out.push(',');
            }
            let details_json: Vec<String> = p.details.iter().map(|d| json_escape(d)).collect();
            out.push_str(&format!(
                "\n      {{\"id\":{},\"status\":{},\"effect\":{},\"opening\":{},\"review\":{},\"details\":[{}]}}",
                json_escape(&p.id),
                json_escape(p.kind.as_str()),
                json_escape(&p.effect),
                p.opening,
                p.review,
                details_json.join(",")
            ));
        }
        if !cedar.policies.is_empty() {
            out.push_str("\n    ");
        }
        let added_json: Vec<String> = cedar
            .schema_types_added
            .iter()
            .map(|t| json_escape(t))
            .collect();
        let removed_json: Vec<String> = cedar
            .schema_types_removed
            .iter()
            .map(|t| json_escape(t))
            .collect();
        out.push_str(&format!(
            "],\n    \"schema\": {{\"types_added\":[{}],\"types_removed\":[{}]}}\n  }}",
            added_json.join(","),
            removed_json.join(",")
        ));
    }
    out.push_str("\n}\n");
    out
}

pub const MARKDOWN_MAX_CHARS: usize = 60_000;

fn md_code(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('`');
    for ch in s.chars() {
        match ch {
            '`' => out.push('\''),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('`');
    out
}

fn change_label(kind: MethodChangeKind) -> &'static str {
    match kind {
        MethodChangeKind::Added => "ADICIONADO",
        MethodChangeKind::Removed => "REMOVIDO",
        MethodChangeKind::Modified => "ALTERADO",
        MethodChangeKind::PolicyRemoved => "POLÍTICA REMOVIDA",
        MethodChangeKind::PolicyAdded => "POLÍTICA ADICIONADA",
        MethodChangeKind::AddedWithoutPolicy => "ADICIONADO SEM POLÍTICA",
    }
}

fn format_md_row(
    method: &str,
    label: &str,
    field: &str,
    before: &str,
    after: &str,
    opening: bool,
    review: bool,
) -> String {
    let sev_col = if opening {
        "**ABERTURA**"
    } else if review {
        "REVISAR"
    } else {
        ""
    };
    if sev_col.is_empty() {
        format!(
            "| {} | {} | {} | {} | {} | |\n",
            md_code(method),
            label,
            md_code(field),
            md_code(before),
            md_code(after),
        )
    } else {
        format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            md_code(method),
            label,
            md_code(field),
            md_code(before),
            md_code(after),
            sev_col,
        )
    }
}

pub fn format_diff_markdown(report: &DiffReport) -> String {
    let mut out = String::from("<!-- vexrs-diff -->\n## vexrs diff\n\n");
    let has_cedar = report.has_cedar_changes();
    if report.methods.is_empty() && !has_cedar {
        out.push_str("Nenhuma mudança de política.\n");
        return out;
    }

    let reviews = report.review_count();
    if reviews > 0 {
        out.push_str(&format!(
            "**Resultado:** {} método(s) alterado(s) · {} abertura(s) · {} revisão(ões)\n\n",
            report.methods.len(),
            report.opening_count(),
            reviews
        ));
    } else {
        out.push_str(&format!(
            "**Resultado:** {} método(s) alterado(s) · {} abertura(s)\n\n",
            report.methods.len(),
            report.opening_count()
        ));
    }

    let budget = MARKDOWN_MAX_CHARS.saturating_sub(500);
    let mut omitted = 0usize;

    if !report.methods.is_empty() {
        out.push_str("| Método | Mudança | Campo | Antes | Depois | Abertura / Revisar |\n");
        out.push_str("|---|---|---|---|---|---|\n");

        let mut ordered: Vec<&MethodDiff> = report.methods.iter().collect();
        ordered.sort_by(|a, b| {
            let a_open = a.opening || a.changes.iter().any(|c| c.opening);
            let b_open = b.opening || b.changes.iter().any(|c| c.opening);
            let a_rev = !a_open && (a.review || a.changes.iter().any(|c| c.review));
            let b_rev = !b_open && (b.review || b.changes.iter().any(|c| c.review));
            b_open
                .cmp(&a_open)
                .then_with(|| b_rev.cmp(&a_rev))
                .then_with(|| a.method.cmp(&b.method))
        });

        for (idx, m) in ordered.iter().enumerate() {
            let label = change_label(m.kind);
            let mut block = String::new();
            if m.changes.is_empty() {
                block.push_str(&format_md_row(
                    &m.method, label, "-", "-", "-", m.opening, m.review,
                ));
            } else {
                for c in &m.changes {
                    block.push_str(&format_md_row(
                        &m.method, label, c.field, &c.before, &c.after, c.opening, c.review,
                    ));
                }
            }
            if out.len() + block.len() > budget {
                omitted = ordered.len() - idx;
                break;
            }
            out.push_str(&block);
        }
    }

    if let Some(cedar) = &report.cedar {
        if has_cedar {
            if omitted > 0 {
                omitted += cedar.policies.len();
            } else {
                let sec_header = if report.methods.is_empty() {
                    "### Políticas Cedar\n\n| Política | Mudança | Detalhe | Abertura / Revisar |\n|---|---|---|---|\n"
                } else {
                    "\n### Políticas Cedar\n\n| Política | Mudança | Detalhe | Abertura / Revisar |\n|---|---|---|---|\n"
                };
                if !cedar.policies.is_empty() {
                    if out.len() + sec_header.len() > budget {
                        omitted += cedar.policies.len();
                    } else {
                        out.push_str(sec_header);
                        let mut pols: Vec<&_> = cedar.policies.iter().collect();
                        pols.sort_by(|a, b| {
                            b.opening
                                .cmp(&a.opening)
                                .then_with(|| b.review.cmp(&a.review))
                                .then_with(|| a.id.cmp(&b.id))
                        });
                        for (idx, p) in pols.iter().enumerate() {
                            let label = match p.kind {
                                PolicyChangeKind::Added => "ADICIONADA",
                                PolicyChangeKind::Removed => "REMOVIDA",
                                PolicyChangeKind::Modified => "ALTERADA",
                                PolicyChangeKind::Renamed => "RENOMEADA",
                            };
                            let sev = if p.opening {
                                "**ABERTURA**"
                            } else if p.review {
                                "REVISAR"
                            } else {
                                ""
                            };
                            let detail_txt = if p.details.is_empty() {
                                p.effect.clone()
                            } else {
                                format!("{} ({})", p.details.join("; "), p.effect)
                            };
                            let row = if sev.is_empty() {
                                format!(
                                    "| {} | {} | {} | |\n",
                                    md_code(&p.id),
                                    label,
                                    md_code(&detail_txt)
                                )
                            } else {
                                format!(
                                    "| {} | {} | {} | {} |\n",
                                    md_code(&p.id),
                                    label,
                                    md_code(&detail_txt),
                                    sev
                                )
                            };
                            if out.len() + row.len() > budget {
                                omitted += pols.len() - idx;
                                break;
                            }
                            out.push_str(&row);
                        }
                    }
                }
                if omitted == 0
                    && (!cedar.schema_types_added.is_empty()
                        || !cedar.schema_types_removed.is_empty())
                {
                    let schema_line = format!(
                        "\n**Schema Cedar:** +{} tipo(s), -{} tipo(s)\n",
                        cedar.schema_types_added.len(),
                        cedar.schema_types_removed.len()
                    );
                    if out.len() + schema_line.len() <= budget {
                        out.push_str(&schema_line);
                    }
                }
            }
        }
    }

    if omitted > 0 {
        out.push_str(&format!(
            "\n> … {} método(s) omitido(s) por limite de tamanho do comentário. Use `vexrs diff --format json` para o relatório completo.\n",
            omitted
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_policy::{
        EnginePolicy, MethodInfo, MethodPolicy, PolicyModel, ServiceInfo, ServicePolicy,
    };

    fn svc(methods: Vec<MethodInfo>) -> ServiceInfo {
        ServiceInfo {
            package: "app.api.notes.v1".into(),
            name: "NotesService".into(),
            policy: Some(ServicePolicy {
                surface: Surface::Api,
                default_scope: Scope::Tenant,
                default_engine_stage: EngineStage::Off,
            }),
            methods,
        }
    }

    fn model(methods: Vec<MethodInfo>) -> PolicyModel {
        PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![svc(methods)],
        }
    }

    fn method(name: &str, policy: Option<MethodPolicy>) -> MethodInfo {
        MethodInfo {
            name: name.into(),
            policy,
            ..Default::default()
        }
    }

    fn strict() -> MethodPolicy {
        MethodPolicy {
            auth: Auth::Required,
            scope: Scope::Tenant,
            min_role: MinRole::Member,
            api_key: ApiKeyAccess::Denied,
            ..Default::default()
        }
    }

    fn unescaped_pipe_count(line: &str) -> usize {
        let chars: Vec<char> = line.chars().collect();
        let mut count = 0;
        for (i, &c) in chars.iter().enumerate() {
            if c == '|' && (i == 0 || chars[i - 1] != '\\') {
                count += 1;
            }
        }
        count
    }

    #[test]
    fn policy_lost_is_opening_not_removed() {
        let base = model(vec![method("Delete", Some(strict()))]);
        let target = model(vec![method("Delete", None)]);
        let report = diff_models(&base, &target);
        assert_eq!(report.methods.len(), 1);
        let m = &report.methods[0];
        assert_eq!(m.method, "app.api.notes.v1.NotesService/Delete");
        assert_eq!(m.kind, MethodChangeKind::PolicyRemoved);
        assert!(m.opening);
        assert_eq!(report.opening_count(), 1);
        assert!(report.has_openings());
    }

    #[test]
    fn method_gone_is_removed_without_opening() {
        let base = model(vec![method("Delete", Some(strict()))]);
        let target = model(vec![]);
        let report = diff_models(&base, &target);
        assert_eq!(report.methods.len(), 1);
        let m = &report.methods[0];
        assert_eq!(m.method, "app.api.notes.v1.NotesService/Delete");
        assert_eq!(m.kind, MethodChangeKind::Removed);
        assert!(!m.opening);
        assert!(!report.has_openings());
    }

    #[test]
    fn new_method_without_policy_is_opening() {
        let base = model(vec![]);
        let target = model(vec![method("Delete", None)]);
        let report = diff_models(&base, &target);
        assert_eq!(report.methods.len(), 1);
        let m = &report.methods[0];
        assert_eq!(m.method, "app.api.notes.v1.NotesService/Delete");
        assert_eq!(m.kind, MethodChangeKind::AddedWithoutPolicy);
        assert!(m.opening);
        assert!(report.has_openings());
    }

    #[test]
    fn policy_gained_is_not_opening() {
        let base = model(vec![method("Delete", None)]);
        let target = model(vec![method("Delete", Some(strict()))]);
        let report = diff_models(&base, &target);
        assert_eq!(report.methods.len(), 1);
        let m = &report.methods[0];
        assert_eq!(m.method, "app.api.notes.v1.NotesService/Delete");
        assert_eq!(m.kind, MethodChangeKind::PolicyAdded);
        assert!(!m.opening);
        assert!(!report.has_openings());
    }

    #[test]
    fn no_policy_on_both_sides_is_silent() {
        let base = model(vec![method("Delete", None)]);
        let target = model(vec![method("Delete", None)]);
        let report = diff_models(&base, &target);
        assert!(report.methods.is_empty());
    }

    #[test]
    fn removed_method_without_policy_in_base_is_removed() {
        let base = model(vec![method("Delete", None)]);
        let target = model(vec![]);
        let report = diff_models(&base, &target);
        assert_eq!(report.methods.len(), 1);
        let m = &report.methods[0];
        assert_eq!(m.kind, MethodChangeKind::Removed);
        assert!(!m.opening);
    }

    #[test]
    fn modified_still_works() {
        let base_pol = MethodPolicy {
            min_role: MinRole::AdminRole,
            api_key: ApiKeyAccess::Denied,
            idempotent: false,
            engine: Some(EnginePolicy {
                stage: EngineStage::Gate,
                ..Default::default()
            }),
            ..strict()
        };
        let target_pol = MethodPolicy {
            min_role: MinRole::Member,
            api_key: ApiKeyAccess::Allowed,
            idempotent: true,
            engine: Some(EnginePolicy {
                stage: EngineStage::Off,
                ..Default::default()
            }),
            ..strict()
        };
        let base = model(vec![method("Delete", Some(base_pol))]);
        let target = model(vec![method("Delete", Some(target_pol))]);
        let report = diff_models(&base, &target);
        assert_eq!(report.methods.len(), 1);
        assert_eq!(report.methods[0].kind, MethodChangeKind::Modified);
        assert!(report.methods[0].opening);
        assert_eq!(report.opening_count(), 3);
        assert!(report.has_openings());
    }

    #[test]
    fn identical_models_have_no_changes() {
        let m = model(vec![method("Delete", Some(strict()))]);
        let report = diff_models(&m, &m);
        assert!(report.methods.is_empty());
        assert!(!report.has_openings());
    }

    #[test]
    fn display_tags_for_new_kinds() {
        let base = model(vec![
            method("LosePolicy", Some(strict())),
            method("GainPolicy", None),
        ]);
        let target = model(vec![
            method("LosePolicy", None),
            method("GainPolicy", Some(strict())),
            method("BornWithoutPolicy", None),
        ]);
        let text = diff_models(&base, &target).to_string();
        assert!(text.contains("POLÍTICA REMOVIDA [ABERTURA]"), "{}", text);
        assert!(
            text.contains("ADICIONADO SEM POLÍTICA [ABERTURA]"),
            "{}",
            text
        );
        assert!(text.contains("POLÍTICA ADICIONADA"), "{}", text);
    }

    #[test]
    fn json_status_values_for_new_kinds() {
        let base = model(vec![
            method("LosePolicy", Some(strict())),
            method("GainPolicy", None),
        ]);
        let target = model(vec![
            method("LosePolicy", None),
            method("GainPolicy", Some(strict())),
            method("BornWithoutPolicy", None),
        ]);
        let json = format_diff_json(&diff_models(&base, &target));
        assert!(json.contains("\"status\": \"policy_removed\""), "{}", json);
        assert!(json.contains("\"status\": \"policy_added\""), "{}", json);
        assert!(
            json.contains("\"status\": \"added_without_policy\""),
            "{}",
            json
        );
    }

    #[test]
    fn markdown_has_marker_first_line() {
        let base = model(vec![method("Delete", Some(strict()))]);
        let target = model(vec![method("Delete", None)]);
        let report = diff_models(&base, &target);
        let md = format_diff_markdown(&report);
        assert_eq!(md.lines().next(), Some("<!-- vexrs-diff -->"));
    }

    #[test]
    fn markdown_empty_report() {
        let m = model(vec![method("Delete", Some(strict()))]);
        let report = diff_models(&m, &m);
        let md = format_diff_markdown(&report);
        assert!(md.contains("<!-- vexrs-diff -->"), "{}", md);
        assert!(md.contains("Nenhuma mudança de política."), "{}", md);
        assert!(!md.contains("| Método |"), "{}", md);
    }

    #[test]
    fn markdown_lists_openings_first() {
        let base = model(vec![method("Alpha", None), method("Zeta", Some(strict()))]);
        let target = model(vec![method("Alpha", Some(strict())), method("Zeta", None)]);
        let report = diff_models(&base, &target);
        let md = format_diff_markdown(&report);
        let zeta_pos = md.find("NotesService/Zeta").expect("Zeta missing");
        let alpha_pos = md.find("NotesService/Alpha").expect("Alpha missing");
        assert!(zeta_pos < alpha_pos, "expected Zeta before Alpha:\n{}", md);
    }

    #[test]
    fn markdown_escapes_cells() {
        let report = DiffReport {
            methods: vec![MethodDiff {
                method: "app.api.notes.v1.NotesService/Weird|Name".into(),
                kind: MethodChangeKind::Modified,
                opening: true,
                review: false,
                changes: vec![FieldChange {
                    field: "engine",
                    before: "GATE (`App::Note`\n|v1)".into(),
                    after: "OFF".into(),
                    opening: true,
                    review: false,
                }],
            }],
            cedar: None,
        };
        let md = format_diff_markdown(&report);
        let table_lines: Vec<&str> = md.lines().filter(|l| l.starts_with('|')).collect();
        assert!(table_lines.len() >= 3, "expected table lines:\n{}", md);
        let expected_pipes = unescaped_pipe_count(table_lines[0]);
        for line in &table_lines {
            assert_eq!(
                unescaped_pipe_count(line),
                expected_pipes,
                "broken row in table:\n{}",
                line
            );
        }
    }

    #[test]
    fn markdown_truncates_below_limit() {
        let mut base_methods = Vec::new();
        let mut target_methods = Vec::new();
        for i in 0..3 {
            let name = format!("Open{:04}", i);
            base_methods.push(method(&name, Some(strict())));
            target_methods.push(method(&name, None));
        }
        for i in 0..1500 {
            let name = format!("Closed{:04}", i);
            base_methods.push(method(&name, None));
            target_methods.push(method(&name, Some(strict())));
        }
        let report = diff_models(&model(base_methods), &model(target_methods));
        let md = format_diff_markdown(&report);
        assert!(
            md.len() <= MARKDOWN_MAX_CHARS,
            "len {} > {}",
            md.len(),
            MARKDOWN_MAX_CHARS
        );
        assert!(md.contains("omitido(s)"), "{}", md);
        for i in 0..3 {
            let needle = format!("Open{:04}", i);
            assert!(
                md.contains(&needle),
                "missing opening {} in truncated md",
                needle
            );
        }
    }

    #[test]
    fn markdown_summary_counts_match_text() {
        let base = model(vec![
            method("LosePolicy", Some(strict())),
            method("GainPolicy", None),
        ]);
        let target = model(vec![
            method("LosePolicy", None),
            method("GainPolicy", Some(strict())),
        ]);
        let report = diff_models(&base, &target);
        let md = format_diff_markdown(&report);
        let expected = format!(
            "{} método(s) alterado(s) · {} abertura(s)",
            report.methods.len(),
            report.opening_count()
        );
        assert!(
            md.contains(&expected),
            "expected `{}` in:\n{}",
            expected,
            md
        );
    }

    #[test]
    fn review_does_not_count_as_opening() {
        let report = DiffReport {
            methods: vec![MethodDiff {
                method: "app.api.notes.v1.NotesService/Update".into(),
                kind: MethodChangeKind::Modified,
                opening: false,
                review: true,
                changes: vec![FieldChange {
                    field: "engine",
                    before: "RESOURCE (App::Note)".into(),
                    after: "RESOURCE (App::Doc)".into(),
                    opening: false,
                    review: true,
                }],
            }],
            cedar: None,
        };
        assert!(!report.has_openings());
        assert_eq!(report.opening_count(), 0);
        assert!(report.has_reviews());
        assert_eq!(report.review_count(), 1);
    }

    #[test]
    fn engine_resource_type_change_is_review() {
        let base_pol = MethodPolicy {
            engine: Some(EnginePolicy {
                stage: EngineStage::Resource,
                resource_type: "App::Note".into(),
            }),
            ..strict()
        };
        let target_pol = MethodPolicy {
            engine: Some(EnginePolicy {
                stage: EngineStage::Resource,
                resource_type: "App::Document".into(),
            }),
            ..strict()
        };
        let report = diff_models(
            &model(vec![method("Update", Some(base_pol))]),
            &model(vec![method("Update", Some(target_pol))]),
        );
        assert_eq!(report.methods.len(), 1);
        let m = &report.methods[0];
        assert!(!m.opening);
        assert!(m.review);
        assert_eq!(m.changes.len(), 1);
        assert!(!m.changes[0].opening);
        assert!(m.changes[0].review);
        assert!(!report.has_openings());
        assert!(report.has_reviews());
        let text = report.to_string();
        assert!(text.contains("ALTERADO [REVISAR]"), "{}", text);
        assert!(text.contains("[REVISAR]"), "{}", text);
    }

    #[test]
    fn markdown_orders_openings_then_reviews() {
        let base = model(vec![
            method("Alpha", None),
            method(
                "Beta",
                Some(MethodPolicy {
                    engine: Some(EnginePolicy {
                        stage: EngineStage::Resource,
                        resource_type: "App::Note".into(),
                    }),
                    ..strict()
                }),
            ),
            method("Zeta", Some(strict())),
        ]);
        let target = model(vec![
            method("Alpha", Some(strict())),
            method(
                "Beta",
                Some(MethodPolicy {
                    engine: Some(EnginePolicy {
                        stage: EngineStage::Resource,
                        resource_type: "App::Doc".into(),
                    }),
                    ..strict()
                }),
            ),
            method("Zeta", None),
        ]);
        let report = diff_models(&base, &target);
        let md = format_diff_markdown(&report);
        let zeta_pos = md.find("NotesService/Zeta").unwrap();
        let beta_pos = md.find("NotesService/Beta").unwrap();
        let alpha_pos = md.find("NotesService/Alpha").unwrap();
        assert!(zeta_pos < beta_pos && beta_pos < alpha_pos, "{}", md);
        assert!(md.contains("| REVISAR |"), "{}", md);
    }

    #[test]
    fn json_has_review_fields_and_reviews_count() {
        let base_pol = MethodPolicy {
            engine: Some(EnginePolicy {
                stage: EngineStage::Resource,
                resource_type: "App::Note".into(),
            }),
            ..strict()
        };
        let target_pol = MethodPolicy {
            engine: Some(EnginePolicy {
                stage: EngineStage::Resource,
                resource_type: "App::Doc".into(),
            }),
            ..strict()
        };
        let report = diff_models(
            &model(vec![method("Update", Some(base_pol))]),
            &model(vec![method("Update", Some(target_pol))]),
        );
        let json = format_diff_json(&report);
        assert!(json.contains("\"reviews\": 1"), "{}", json);
        assert!(json.contains("\"review\": true"), "{}", json);
        assert!(json.contains("\"review\":true"), "{}", json);
    }
}
