//! Comparação de matrizes de política entre dois descriptors ou diretórios `.proto` (`vexrs diff`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use vexrs_cedar::{
    count_policies_for_action, diff_snapshots, CedarDiff, PolicyChangeKind, PolicySnapshot,
};
use vexrs_policy::{
    effective_engine_stage, effective_scope, json_escape, validate, ApiKeyAccess, Auth,
    EngineStage, FieldInfo, MinRole, PolicyModel, RateKey, RateLimit, Scope, ServiceInfo,
    ServicePolicy, Surface, ValidateOptions,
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
    pub read_only: bool,
    pub client_streaming: bool,
    pub server_streaming: bool,
    pub request_fields: Vec<String>,
    pub target_fields: BTreeMap<String, String>,
    pub engine_stage: EngineStage,
    pub engine_resource_type: String,
    pub service_default_engine_stage: EngineStage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffLang {
    #[default]
    Pt,
    En,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldChange {
    pub field: &'static str,
    pub before: String,
    pub after: String,
    pub opening: bool,
    pub review: bool,
    pub waived: bool,
    pub rule: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDiff {
    pub service: String,
    pub kind: MethodChangeKind,
    pub opening: bool,
    pub review: bool,
    pub details: Vec<String>,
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
    pub waived: bool,
    pub correlation: Option<String>,
    pub changes: Vec<FieldChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiffReport {
    pub methods: Vec<MethodDiff>,
    pub services: Vec<ServiceDiff>,
    pub cedar: Option<CedarDiff>,
    pub base_schema_version: u32,
    pub target_schema_version: u32,
    pub base_violations: usize,
    pub target_violations: usize,
    pub waived_cedar: BTreeMap<String, String>,
}

impl DiffReport {
    pub fn waived_count(&self) -> usize {
        let method_waived: usize = self
            .methods
            .iter()
            .map(|m| {
                let fw = m
                    .changes
                    .iter()
                    .filter(|c| c.waived && (c.opening || c.review))
                    .count();
                if fw == 0 && m.waived && (m.opening || m.review) {
                    1
                } else {
                    fw
                }
            })
            .sum();
        method_waived + self.waived_cedar.len()
    }

    pub fn apply_waivers(&mut self, waivers: &[crate::waiver::Waiver]) {
        if waivers.is_empty() {
            return;
        }
        for m in &mut self.methods {
            for c in &mut m.changes {
                if (c.opening || c.review)
                    && waivers
                        .iter()
                        .any(|w| w.matches_method_field(&m.method, Some(c.field)))
                {
                    c.waived = true;
                }
            }
            let any_whole_method = waivers
                .iter()
                .any(|w| w.matches_method_field(&m.method, None));
            if any_whole_method {
                for c in &mut m.changes {
                    if c.opening || c.review {
                        c.waived = true;
                    }
                }
                m.waived = true;
            } else if (m.opening || m.review)
                && !m.changes.is_empty()
                && m.changes
                    .iter()
                    .filter(|c| c.opening || c.review)
                    .all(|c| c.waived)
            {
                m.waived = true;
            }
        }
        if let Some(ref cedar) = self.cedar {
            for p in &cedar.policies {
                if p.opening || p.review {
                    if let Some(w) = waivers.iter().find(|w| w.matches_policy(&p.id)) {
                        self.waived_cedar.insert(p.id.clone(), w.reason.clone());
                    }
                }
            }
        }
    }

    pub fn format_text(&self, lang: DiffLang) -> String {
        format_diff_text_lang(self, lang)
    }

    pub fn format_markdown(&self, lang: DiffLang) -> String {
        format_diff_markdown_lang(self, lang)
    }

    pub fn has_openings(&self) -> bool {
        self.methods
            .iter()
            .any(|m| (!m.waived && m.opening) || m.changes.iter().any(|c| c.opening && !c.waived))
            || self.services.iter().any(|s| s.opening)
            || self.cedar.as_ref().is_some_and(|c| {
                c.policies
                    .iter()
                    .any(|p| p.opening && !self.waived_cedar.contains_key(&p.id))
            })
    }

    pub fn has_reviews(&self) -> bool {
        self.methods
            .iter()
            .any(|m| (!m.waived && m.review) || m.changes.iter().any(|c| c.review && !c.waived))
            || self.services.iter().any(|s| s.review)
            || self.cedar.as_ref().is_some_and(|c| {
                c.policies
                    .iter()
                    .any(|p| p.review && !self.waived_cedar.contains_key(&p.id))
            })
    }

    pub fn review_count(&self) -> usize {
        let method_reviews: usize = self
            .methods
            .iter()
            .map(|m| m.changes.iter().filter(|c| c.review && !c.waived).count())
            .sum();
        let service_reviews = self.services.iter().filter(|s| s.review).count();
        let cedar_reviews: usize = self
            .cedar
            .as_ref()
            .map(|c| {
                c.policies
                    .iter()
                    .filter(|p| p.review && !self.waived_cedar.contains_key(&p.id))
                    .count()
            })
            .unwrap_or(0);
        method_reviews + service_reviews + cedar_reviews
    }

    pub fn opening_count(&self) -> usize {
        let method_openings: usize = self
            .methods
            .iter()
            .map(|m| {
                let field_openings = m.changes.iter().filter(|c| c.opening && !c.waived).count();
                if field_openings == 0 && m.opening && !m.waived {
                    1
                } else {
                    field_openings
                }
            })
            .sum();
        let service_openings = self.services.iter().filter(|s| s.opening).count();
        let cedar_openings: usize = self
            .cedar
            .as_ref()
            .map(|c| {
                c.policies
                    .iter()
                    .filter(|p| p.opening && !self.waived_cedar.contains_key(&p.id))
                    .count()
            })
            .unwrap_or(0);
        method_openings + service_openings + cedar_openings
    }

    fn has_cedar_changes(&self) -> bool {
        self.cedar.as_ref().is_some_and(|c| {
            !c.policies.is_empty()
                || !c.schema_types_added.is_empty()
                || !c.schema_types_removed.is_empty()
        })
    }

    fn has_any_changes(&self) -> bool {
        !self.methods.is_empty() || !self.services.is_empty() || self.has_cedar_changes()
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
                waived: false,
                rule: Some("engine-policy"),
            });
        }
        if b_forbids != t_forbids {
            extra.push(FieldChange {
                field: "cedar_forbids",
                before: b_forbids.to_string(),
                after: t_forbids.to_string(),
                opening: false,
                review: false,
                waived: false,
                rule: Some("engine-policy"),
            });
        }
        if b_active && !t_active && b_forbids > 0 {
            extra.push(FieldChange {
                field: "cedar_forbids_inativos",
                before: b_forbids.to_string(),
                after: "0 aplicados".to_string(),
                opening: true,
                review: false,
                waived: false,
                rule: Some("engine-policy"),
            });
        } else if !b_active && t_active && t_forbids > 0 {
            extra.push(FieldChange {
                field: "cedar_forbids_inativos",
                before: "0 aplicados".to_string(),
                after: t_forbids.to_string(),
                opening: false,
                review: false,
                waived: false,
                rule: Some("engine-policy"),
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
                waived: false,
                correlation: None,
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

fn collect_field_metadata(
    fields: &[FieldInfo],
    prefix: &str,
    field_names: &mut Vec<String>,
    target_fields: &mut BTreeMap<String, String>,
) {
    for f in fields {
        let path = if prefix.is_empty() {
            f.name.clone()
        } else {
            format!("{}.{}", prefix, f.name)
        };
        field_names.push(path.clone());
        if let Some(fp) = &f.policy {
            if fp.target {
                target_fields.insert(path.clone(), fp.reason.clone());
            }
        }
        if !f.nested_fields.is_empty() {
            collect_field_metadata(&f.nested_fields, &path, field_names, target_fields);
        }
    }
}

fn collect_snapshots(model: &PolicyModel) -> BTreeMap<String, Option<MethodSnapshot>> {
    let mut map = BTreeMap::new();
    for svc in &model.services {
        let svc_policy = svc.policy.as_ref();
        let surface = svc_policy
            .map(|p| p.surface)
            .unwrap_or(Surface::Unspecified);
        let svc_default_engine = svc_policy
            .map(|p| p.default_engine_stage)
            .unwrap_or(EngineStage::Unspecified);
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
            let mut request_fields = Vec::new();
            let mut target_fields = BTreeMap::new();
            collect_field_metadata(
                &m.request_fields,
                "",
                &mut request_fields,
                &mut target_fields,
            );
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
                    read_only: mp.read_only,
                    client_streaming: m.client_streaming,
                    server_streaming: m.server_streaming,
                    request_fields,
                    target_fields,
                    engine_stage,
                    engine_resource_type,
                    service_default_engine_stage: svc_default_engine,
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

fn rate_classification(old: &Option<RateLimit>, new: &Option<RateLimit>) -> (bool, bool) {
    match (old, new) {
        (Some(_), None) => (true, false),
        (None, Some(n)) => (n.per_seconds == 0 || n.key == RateKey::Unspecified, false),
        (Some(o), Some(n)) => {
            if n.per_seconds == 0 || n.key == RateKey::Unspecified {
                return (true, false);
            }
            let lhs = u64::from(n.requests) * u64::from(o.per_seconds.max(1));
            let rhs = u64::from(o.requests) * u64::from(n.per_seconds);
            if lhs > rhs {
                (true, false)
            } else if o.key != n.key {
                (false, true)
            } else {
                (false, false)
            }
        }
        (None, None) => (false, false),
    }
}

fn format_streaming(client: bool, server: bool) -> String {
    match (client, server) {
        (false, false) => "unary".to_string(),
        (true, false) => "client_streaming".to_string(),
        (false, true) => "server_streaming".to_string(),
        (true, true) => "bidi_streaming".to_string(),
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

fn scope_classification(old: Scope, new: Scope) -> (bool, bool) {
    if new == Scope::Unspecified || new == Scope::None {
        (true, false)
    } else if old != new {
        (false, true)
    } else {
        (false, false)
    }
}

fn surface_classification(old: Surface, new: Surface) -> (bool, bool) {
    if new == Surface::Unspecified {
        return (true, false);
    }
    if old == Surface::Internal && new != Surface::Internal {
        return (true, false);
    }
    if old == Surface::Admin && matches!(new, Surface::Api | Surface::Portal) {
        return (true, false);
    }
    if old != new {
        let narrows =
            matches!(new, Surface::Internal) || (old != Surface::Internal && new == Surface::Admin);
        if narrows {
            (false, false)
        } else {
            (false, true)
        }
    } else {
        (false, false)
    }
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
            waived: false,
            rule: Some("I2"),
        });
    }
    if b.min_role != t.min_role {
        let opening =
            t.min_role == MinRole::Unspecified || role_rank(t.min_role) < role_rank(b.min_role);
        changes.push(FieldChange {
            field: "min_role",
            before: b.min_role.as_str().to_string(),
            after: t.min_role.as_str().to_string(),
            opening,
            review: false,
            waived: false,
            rule: Some("I8"),
        });
    }
    if b.api_key != t.api_key {
        let opening = t.api_key == ApiKeyAccess::Unspecified
            || (b.api_key == ApiKeyAccess::Denied && t.api_key == ApiKeyAccess::Allowed);
        changes.push(FieldChange {
            field: "api_key",
            before: b.api_key.as_str().to_string(),
            after: t.api_key.as_str().to_string(),
            opening,
            review: false,
            waived: false,
            rule: Some("I9"),
        });
    }
    if b.scope != t.scope {
        let (opening, review) = scope_classification(b.scope, t.scope);
        changes.push(FieldChange {
            field: "scope",
            before: b.scope.as_str().to_string(),
            after: t.scope.as_str().to_string(),
            opening,
            review,
            waived: false,
            rule: Some("scope-isolation"),
        });
    }
    if b.surface != t.surface {
        let (opening, review) = surface_classification(b.surface, t.surface);
        changes.push(FieldChange {
            field: "surface",
            before: b.surface.as_str().to_string(),
            after: t.surface.as_str().to_string(),
            opening,
            review,
            waived: false,
            rule: Some("I3"),
        });
    }
    if b.rate != t.rate {
        let (opening, review) = rate_classification(&b.rate, &t.rate);
        changes.push(FieldChange {
            field: "rate",
            before: format_rate(&b.rate),
            after: format_rate(&t.rate),
            opening,
            review,
            waived: false,
            rule: Some("I5"),
        });
    }
    if b.idempotent != t.idempotent {
        changes.push(FieldChange {
            field: "idempotent",
            before: b.idempotent.to_string(),
            after: t.idempotent.to_string(),
            opening: false,
            review: !b.idempotent && t.idempotent,
            waived: false,
            rule: Some("idempotency"),
        });
    }
    if b.read_only != t.read_only {
        changes.push(FieldChange {
            field: "read_only",
            before: b.read_only.to_string(),
            after: t.read_only.to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: Some("I8"),
        });
    }
    if b.client_streaming != t.client_streaming || b.server_streaming != t.server_streaming {
        let enabled = (!b.client_streaming && t.client_streaming)
            || (!b.server_streaming && t.server_streaming);
        changes.push(FieldChange {
            field: "streaming",
            before: format_streaming(b.client_streaming, b.server_streaming),
            after: format_streaming(t.client_streaming, t.server_streaming),
            opening: false,
            review: enabled,
            waived: false,
            rule: Some("I13/I18"),
        });
    }
    if b.request_fields != t.request_fields {
        changes.push(FieldChange {
            field: "request_fields",
            before: format!("[{}]", b.request_fields.join(", ")),
            after: format!("[{}]", t.request_fields.join(", ")),
            opening: false,
            review: false,
            waived: false,
            rule: Some("I7"),
        });
    }
    let target_keys: BTreeSet<&String> = b
        .target_fields
        .keys()
        .chain(t.target_fields.keys())
        .collect();
    for field_name in target_keys {
        match (
            b.target_fields.get(field_name),
            t.target_fields.get(field_name),
        ) {
            (None, Some(reason)) => {
                changes.push(FieldChange {
                    field: "field_target",
                    before: format!("{}: false", field_name),
                    after: format!("{}: true ({})", field_name, reason),
                    opening: true,
                    review: false,
                    waived: false,
                    rule: Some("I7/field-target"),
                });
            }
            (Some(old_r), Some(new_r)) if old_r != new_r => {
                changes.push(FieldChange {
                    field: "field_target",
                    before: format!("{}: true ({})", field_name, old_r),
                    after: format!("{}: true ({})", field_name, new_r),
                    opening: false,
                    review: true,
                    waived: false,
                    rule: Some("I7/field-target"),
                });
            }
            (Some(old_r), None) => {
                changes.push(FieldChange {
                    field: "field_target",
                    before: format!("{}: true ({})", field_name, old_r),
                    after: format!("{}: false", field_name),
                    opening: false,
                    review: false,
                    waived: false,
                    rule: Some("I7/field-target"),
                });
            }
            _ => {}
        }
    }
    if b.engine_stage != t.engine_stage || b.engine_resource_type != t.engine_resource_type {
        let opening = (t.engine_stage == EngineStage::Unspecified
            && b.engine_stage != EngineStage::Unspecified)
            || engine_widened(b.engine_stage, t.engine_stage);
        let review = !opening
            && b.engine_stage == t.engine_stage
            && b.engine_resource_type != t.engine_resource_type;
        changes.push(FieldChange {
            field: "engine",
            before: format_engine(b.engine_stage, &b.engine_resource_type),
            after: format_engine(t.engine_stage, &t.engine_resource_type),
            opening,
            review,
            waived: false,
            rule: Some("engine-policy"),
        });
    }
    changes
}

fn added_method_changes(t: &MethodSnapshot) -> Vec<FieldChange> {
    let mut changes = vec![
        FieldChange {
            field: "surface",
            before: "-".to_string(),
            after: t.surface.as_str().to_string(),
            opening: t.surface == Surface::Unspecified,
            review: false,
            waived: false,
            rule: Some("I3"),
        },
        FieldChange {
            field: "auth",
            before: "-".to_string(),
            after: t.auth.as_str().to_string(),
            opening: matches!(t.auth, Auth::Anonymous | Auth::Unspecified),
            review: false,
            waived: false,
            rule: Some("I2"),
        },
        FieldChange {
            field: "scope",
            before: "-".to_string(),
            after: t.scope.as_str().to_string(),
            opening: matches!(t.scope, Scope::None | Scope::Unspecified),
            review: false,
            waived: false,
            rule: Some("scope-isolation"),
        },
        FieldChange {
            field: "min_role",
            before: "-".to_string(),
            after: t.min_role.as_str().to_string(),
            opening: (t.auth == Auth::Required && t.min_role == MinRole::Unspecified)
                || (t.min_role == MinRole::Member
                    && matches!(t.surface, Surface::Admin | Surface::Internal)),
            review: false,
            waived: false,
            rule: Some("I8"),
        },
        FieldChange {
            field: "api_key",
            before: "-".to_string(),
            after: t.api_key.as_str().to_string(),
            opening: matches!(t.api_key, ApiKeyAccess::Allowed | ApiKeyAccess::Unspecified),
            review: false,
            waived: false,
            rule: Some("I9"),
        },
        FieldChange {
            field: "rate",
            before: "-".to_string(),
            after: format_rate(&t.rate),
            opening: (t.auth == Auth::Anonymous && t.rate.is_none())
                || t.rate
                    .as_ref()
                    .is_some_and(|r| r.per_seconds == 0 || r.key == RateKey::Unspecified),
            review: false,
            waived: false,
            rule: Some("I5"),
        },
        FieldChange {
            field: "idempotent",
            before: "-".to_string(),
            after: t.idempotent.to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: Some("idempotency"),
        },
        FieldChange {
            field: "engine",
            before: "-".to_string(),
            after: format_engine(t.engine_stage, &t.engine_resource_type),
            opening: t.engine_stage == EngineStage::Unspecified
                && t.service_default_engine_stage != EngineStage::Off
                && t.service_default_engine_stage != EngineStage::Unspecified,
            review: is_active_stage(t.service_default_engine_stage)
                && !is_active_stage(t.engine_stage),
            waived: false,
            rule: Some("engine-policy"),
        },
        FieldChange {
            field: "read_only",
            before: "-".to_string(),
            after: t.read_only.to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: Some("I8"),
        },
    ];
    if t.client_streaming || t.server_streaming {
        changes.push(FieldChange {
            field: "streaming",
            before: "-".to_string(),
            after: format_streaming(t.client_streaming, t.server_streaming),
            opening: false,
            review: true,
            waived: false,
            rule: Some("I13/I18"),
        });
    }
    for (field_name, reason) in &t.target_fields {
        changes.push(FieldChange {
            field: "field_target",
            before: "-".to_string(),
            after: format!("{}: true ({})", field_name, reason),
            opening: true,
            review: false,
            waived: false,
            rule: Some("I7/field-target"),
        });
    }
    changes
}

fn removed_method_changes(b: &MethodSnapshot) -> Vec<FieldChange> {
    vec![
        FieldChange {
            field: "surface",
            before: b.surface.as_str().to_string(),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
        FieldChange {
            field: "auth",
            before: b.auth.as_str().to_string(),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
        FieldChange {
            field: "scope",
            before: b.scope.as_str().to_string(),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
        FieldChange {
            field: "min_role",
            before: b.min_role.as_str().to_string(),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
        FieldChange {
            field: "api_key",
            before: b.api_key.as_str().to_string(),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
        FieldChange {
            field: "rate",
            before: format_rate(&b.rate),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
        FieldChange {
            field: "idempotent",
            before: b.idempotent.to_string(),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
        FieldChange {
            field: "engine",
            before: format_engine(b.engine_stage, &b.engine_resource_type),
            after: "-".to_string(),
            opening: false,
            review: false,
            waived: false,
            rule: None,
        },
    ]
}

fn format_service_policy(p: &ServicePolicy) -> String {
    format!(
        "surface={}, default_scope={}, default_engine={}",
        p.surface.as_str(),
        p.default_scope.as_str(),
        p.default_engine_stage.as_str()
    )
}

fn diff_services(base: &PolicyModel, target: &PolicyModel) -> Vec<ServiceDiff> {
    let base_svcs: BTreeMap<String, &ServiceInfo> =
        base.services.iter().map(|s| (s.full_name(), s)).collect();
    let target_svcs: BTreeMap<String, &ServiceInfo> =
        target.services.iter().map(|s| (s.full_name(), s)).collect();
    let keys: BTreeSet<&String> = base_svcs.keys().chain(target_svcs.keys()).collect();
    let mut out = Vec::new();

    for name in keys {
        match (base_svcs.get(name), target_svcs.get(name)) {
            (None, Some(t)) => match &t.policy {
                None => out.push(ServiceDiff {
                    service: name.clone(),
                    kind: MethodChangeKind::AddedWithoutPolicy,
                    opening: true,
                    review: false,
                    details: vec!["serviço adicionado sem ServicePolicy (I3)".to_string()],
                }),
                Some(tp) => {
                    let opening = tp.surface == Surface::Unspecified;
                    out.push(ServiceDiff {
                        service: name.clone(),
                        kind: MethodChangeKind::Added,
                        opening,
                        review: false,
                        details: vec![format!(
                            "serviço adicionado ({})",
                            format_service_policy(tp)
                        )],
                    });
                }
            },
            (Some(b), None) => {
                let detail = b
                    .policy
                    .as_ref()
                    .map(format_service_policy)
                    .unwrap_or_else(|| "sem ServicePolicy".to_string());
                out.push(ServiceDiff {
                    service: name.clone(),
                    kind: MethodChangeKind::Removed,
                    opening: false,
                    review: false,
                    details: vec![format!("serviço removido ({})", detail)],
                });
            }
            (Some(b), Some(t)) => match (&b.policy, &t.policy) {
                (Some(_), None) => out.push(ServiceDiff {
                    service: name.clone(),
                    kind: MethodChangeKind::PolicyRemoved,
                    opening: true,
                    review: false,
                    details: vec!["ServicePolicy removida (I3)".to_string()],
                }),
                (None, Some(tp)) => out.push(ServiceDiff {
                    service: name.clone(),
                    kind: MethodChangeKind::PolicyAdded,
                    opening: false,
                    review: false,
                    details: vec![format!(
                        "ServicePolicy adicionada ({})",
                        format_service_policy(tp)
                    )],
                }),
                (None, None) => out.push(ServiceDiff {
                    service: name.clone(),
                    kind: MethodChangeKind::Modified,
                    opening: true,
                    review: false,
                    details: vec!["serviço sem ServicePolicy em ambos os lados (I3)".to_string()],
                }),
                (Some(bp), Some(tp)) if bp != tp => {
                    let mut details = Vec::new();
                    let mut opening = false;
                    let mut review = false;
                    if bp.surface != tp.surface {
                        let (o, r) = surface_classification(bp.surface, tp.surface);
                        opening |= o;
                        review |= r;
                        details.push(format!(
                            "surface: {} -> {}",
                            bp.surface.as_str(),
                            tp.surface.as_str()
                        ));
                    }
                    if bp.default_scope != tp.default_scope {
                        let (o, r) = scope_classification(bp.default_scope, tp.default_scope);
                        opening |= o;
                        review |= r;
                        details.push(format!(
                            "default_scope: {} -> {}",
                            bp.default_scope.as_str(),
                            tp.default_scope.as_str()
                        ));
                    }
                    if bp.default_engine_stage != tp.default_engine_stage {
                        let o = tp.default_engine_stage == EngineStage::Unspecified
                            || engine_widened(bp.default_engine_stage, tp.default_engine_stage);
                        opening |= o;
                        details.push(format!(
                            "default_engine_stage: {} -> {}",
                            bp.default_engine_stage.as_str(),
                            tp.default_engine_stage.as_str()
                        ));
                    }
                    if opening {
                        review = false;
                    }
                    out.push(ServiceDiff {
                        service: name.clone(),
                        kind: MethodChangeKind::Modified,
                        opening,
                        review,
                        details,
                    });
                }
                _ => {}
            },
            (None, None) => {}
        }
    }

    out
}

fn strip_version_segment(full_method: &str) -> (String, String) {
    let (svc, m) = full_method.rsplit_once('/').unwrap_or((full_method, ""));
    let stripped_parts: Vec<&str> = svc
        .split('.')
        .filter(|seg| {
            !(seg.starts_with('v') && seg.len() > 1 && seg[1..].bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    (stripped_parts.join("."), m.to_string())
}

fn correlate_renamed_or_versioned(
    methods: &mut [MethodDiff],
    base_map: &BTreeMap<String, Option<MethodSnapshot>>,
    target_map: &BTreeMap<String, Option<MethodSnapshot>>,
) {
    let removed_indices: Vec<usize> = methods
        .iter()
        .enumerate()
        .filter(|(_, m)| m.kind == MethodChangeKind::Removed)
        .map(|(i, _)| i)
        .collect();
    let added_indices: Vec<usize> = methods
        .iter()
        .enumerate()
        .filter(|(_, m)| m.kind == MethodChangeKind::Added)
        .map(|(i, _)| i)
        .collect();

    let mut used_added = BTreeSet::new();
    for &r_idx in &removed_indices {
        let r_name = methods[r_idx].method.clone();
        let (r_base_svc, r_method) = strip_version_segment(&r_name);
        let r_svc_exact = r_name.rsplit_once('/').map(|(s, _)| s).unwrap_or("");

        let matched = added_indices
            .iter()
            .copied()
            .find(|&a_idx| {
                if used_added.contains(&a_idx) {
                    return false;
                }
                let (a_base_svc, a_method) = strip_version_segment(&methods[a_idx].method);
                a_base_svc == r_base_svc && a_method == r_method
            })
            .or_else(|| {
                added_indices.iter().copied().find(|&a_idx| {
                    if used_added.contains(&a_idx) {
                        return false;
                    }
                    let a_svc_exact = methods[a_idx]
                        .method
                        .rsplit_once('/')
                        .map(|(s, _)| s)
                        .unwrap_or("");
                    a_svc_exact == r_svc_exact
                })
            });

        if let Some(a_idx) = matched {
            used_added.insert(a_idx);
            let a_name = methods[a_idx].method.clone();
            methods[r_idx].correlation =
                Some(format!("possível renomeação/versão para {}", a_name));
            methods[a_idx].correlation = Some(format!("possível renomeação/versão de {}", r_name));

            if let (Some(Some(b)), Some(Some(t))) = (base_map.get(&r_name), target_map.get(&a_name))
            {
                let extra = diff_fields(b, t);
                for c in extra {
                    if c.opening {
                        if let Some(existing) = methods[a_idx]
                            .changes
                            .iter_mut()
                            .find(|ec| ec.field == c.field)
                        {
                            existing.opening = true;
                            existing.before = c.before;
                            existing.rule = c.rule;
                        } else {
                            methods[a_idx].changes.push(c);
                        }
                        methods[a_idx].opening = true;
                    } else if c.review {
                        if let Some(existing) = methods[a_idx]
                            .changes
                            .iter_mut()
                            .find(|ec| ec.field == c.field)
                        {
                            if !existing.opening {
                                existing.review = true;
                            }
                        }
                        if !methods[a_idx].opening {
                            methods[a_idx].review = true;
                        }
                    }
                }
            }
        }
    }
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
                let changes = added_method_changes(t);
                let opening = changes.iter().any(|c| c.opening);
                let review = !opening && changes.iter().any(|c| c.review);
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::Added,
                    opening,
                    review,
                    waived: false,
                    correlation: None,
                    changes,
                });
            }
            (None, Some(None)) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::AddedWithoutPolicy,
                    opening: true,
                    review: false,
                    waived: false,
                    correlation: None,
                    changes: vec![FieldChange {
                        field: "policy",
                        before: "-".to_string(),
                        after: "ausente".to_string(),
                        opening: true,
                        review: false,
                        waived: false,
                        rule: Some("I1"),
                    }],
                });
            }
            (Some(Some(b)), None) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::Removed,
                    opening: false,
                    review: false,
                    waived: false,
                    correlation: None,
                    changes: removed_method_changes(b),
                });
            }
            (Some(None), None) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::Removed,
                    opening: false,
                    review: false,
                    waived: false,
                    correlation: None,
                    changes: Vec::new(),
                });
            }
            (Some(Some(b)), Some(Some(t))) => {
                let changes = diff_fields(b, t);
                if !changes.is_empty() {
                    let opening = changes.iter().any(|c| c.opening);
                    let review = !opening && changes.iter().any(|c| c.review);
                    methods.push(MethodDiff {
                        method: name.clone(),
                        kind: MethodChangeKind::Modified,
                        opening,
                        review,
                        waived: false,
                        correlation: None,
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
                    waived: false,
                    correlation: None,
                    changes: vec![FieldChange {
                        field: "policy",
                        before: "declarada".to_string(),
                        after: "ausente".to_string(),
                        opening: true,
                        review: false,
                        waived: false,
                        rule: Some("I1"),
                    }],
                });
            }
            (Some(None), Some(Some(_))) => {
                methods.push(MethodDiff {
                    method: name.clone(),
                    kind: MethodChangeKind::PolicyAdded,
                    opening: false,
                    review: false,
                    waived: false,
                    correlation: None,
                    changes: vec![FieldChange {
                        field: "policy",
                        before: "ausente".to_string(),
                        after: "declarada".to_string(),
                        opening: false,
                        review: false,
                        waived: false,
                        rule: Some("I1"),
                    }],
                });
            }
            (Some(None), Some(None)) => {}
        }
    }

    correlate_renamed_or_versioned(&mut methods, &base_map, &target_map);
    let mut services = diff_services(base, target);
    if base.schema_version != target.schema_version {
        services.push(ServiceDiff {
            service: "<PolicyModel>".to_string(),
            kind: MethodChangeKind::Modified,
            opening: false,
            review: true,
            details: vec![format!(
                "schema_version alterado: {} -> {}",
                base.schema_version, target.schema_version
            )],
        });
    }

    let base_violations = validate(base, &ValidateOptions::default()).len();
    let target_violations = validate(target, &ValidateOptions::default()).len();

    DiffReport {
        methods,
        services,
        cedar: None,
        base_schema_version: base.schema_version,
        target_schema_version: target.schema_version,
        base_violations,
        target_violations,
        waived_cedar: BTreeMap::new(),
    }
}

fn kind_tag(
    kind: MethodChangeKind,
    opening: bool,
    review: bool,
    waived: bool,
    lang: DiffLang,
) -> String {
    let base = match (lang, kind) {
        (DiffLang::Pt, MethodChangeKind::Added) => "ADICIONADO",
        (DiffLang::Pt, MethodChangeKind::Removed) => "REMOVIDO",
        (DiffLang::Pt, MethodChangeKind::Modified) => "ALTERADO",
        (DiffLang::Pt, MethodChangeKind::PolicyRemoved) => "POLÍTICA REMOVIDA",
        (DiffLang::Pt, MethodChangeKind::PolicyAdded) => "POLÍTICA ADICIONADA",
        (DiffLang::Pt, MethodChangeKind::AddedWithoutPolicy) => "ADICIONADO SEM POLÍTICA",
        (DiffLang::En, MethodChangeKind::Added) => "ADDED",
        (DiffLang::En, MethodChangeKind::Removed) => "REMOVED",
        (DiffLang::En, MethodChangeKind::Modified) => "MODIFIED",
        (DiffLang::En, MethodChangeKind::PolicyRemoved) => "POLICY REMOVED",
        (DiffLang::En, MethodChangeKind::PolicyAdded) => "POLICY ADDED",
        (DiffLang::En, MethodChangeKind::AddedWithoutPolicy) => "ADDED WITHOUT POLICY",
    };
    let suffix = match (lang, waived, opening, review) {
        (_, true, _, _) => " [WAIVED]",
        (DiffLang::Pt, false, true, _) => " [ABERTURA]",
        (DiffLang::En, false, true, _) => " [OPENING]",
        (DiffLang::Pt, false, false, true) => " [REVISAR]",
        (DiffLang::En, false, false, true) => " [REVIEW]",
        (_, false, false, false) => "",
    };
    format!("{}{}", base, suffix)
}

pub fn format_diff_text_lang(report: &DiffReport, lang: DiffLang) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if !report.has_any_changes() {
        match lang {
            DiffLang::Pt => {
                let _ = writeln!(out, "vexrs diff: nenhuma mudança de política.");
            }
            DiffLang::En => {
                let _ = writeln!(out, "vexrs diff: no policy changes.");
            }
        }
        return out;
    }
    match (lang, &report.cedar) {
        (DiffLang::Pt, Some(cedar)) => {
            let _ = writeln!(
                out,
                "vexrs diff: {} método(s) alterado(s), {} política(s) Cedar · {} abertura(s)",
                report.methods.len(),
                cedar.policies.len(),
                report.opening_count()
            );
        }
        (DiffLang::Pt, None) => {
            let _ = writeln!(
                out,
                "vexrs diff: {} método(s) alterado(s) · {} abertura(s)",
                report.methods.len(),
                report.opening_count()
            );
        }
        (DiffLang::En, Some(cedar)) => {
            let _ = writeln!(
                out,
                "vexrs diff: {} method(s) changed, {} Cedar policy(ies) · {} opening(s)",
                report.methods.len(),
                cedar.policies.len(),
                report.opening_count()
            );
        }
        (DiffLang::En, None) => {
            let _ = writeln!(
                out,
                "vexrs diff: {} method(s) changed · {} opening(s)",
                report.methods.len(),
                report.opening_count()
            );
        }
    }
    if !report.services.is_empty() {
        let heading = match lang {
            DiffLang::Pt => "\nServiços:",
            DiffLang::En => "\nServices:",
        };
        let _ = writeln!(out, "{}", heading);
        for s in &report.services {
            let tag = kind_tag(s.kind, s.opening, s.review, false, lang);
            let _ = writeln!(out, "  {}  {}: {}", tag, s.service, s.details.join("; "));
        }
    }
    for m in &report.methods {
        let tag = kind_tag(m.kind, m.opening, m.review, m.waived, lang);
        let _ = writeln!(out, "\n{}  {}", tag, m.method);
        if let Some(ref corr) = m.correlation {
            let _ = writeln!(out, "  ({})", corr);
        }
        for c in &m.changes {
            let flag = match (lang, c.waived, c.opening, c.review) {
                (_, true, _, _) => " [WAIVED]",
                (DiffLang::Pt, false, true, _) => " [ABERTURA]",
                (DiffLang::En, false, true, _) => " [OPENING]",
                (DiffLang::Pt, false, false, true) => " [REVISAR]",
                (DiffLang::En, false, false, true) => " [REVIEW]",
                (_, false, false, false) => "",
            };
            let rule_note = c.rule.map(|r| format!(" ({})", r)).unwrap_or_default();
            let _ = writeln!(
                out,
                "  {}: {} -> {}{}{}",
                c.field, c.before, c.after, flag, rule_note
            );
        }
    }
    if let Some(cedar) = &report.cedar {
        if report.has_cedar_changes() {
            let heading = match lang {
                DiffLang::Pt => "\nPolíticas Cedar:",
                DiffLang::En => "\nCedar Policies:",
            };
            let _ = writeln!(out, "{}", heading);
            for p in &cedar.policies {
                let waived = report.waived_cedar.contains_key(&p.id);
                let tag = match (lang, p.kind) {
                    (DiffLang::Pt, PolicyChangeKind::Added) => "ADICIONADA",
                    (DiffLang::Pt, PolicyChangeKind::Removed) => "REMOVIDA",
                    (DiffLang::Pt, PolicyChangeKind::Modified) => "ALTERADA",
                    (DiffLang::Pt, PolicyChangeKind::Renamed) => "RENOMEADA",
                    (DiffLang::En, PolicyChangeKind::Added) => "ADDED",
                    (DiffLang::En, PolicyChangeKind::Removed) => "REMOVED",
                    (DiffLang::En, PolicyChangeKind::Modified) => "MODIFIED",
                    (DiffLang::En, PolicyChangeKind::Renamed) => "RENAMED",
                };
                let sev = match (lang, waived, p.opening, p.review) {
                    (_, true, _, _) => " [WAIVED]",
                    (DiffLang::Pt, false, true, _) => " [ABERTURA]",
                    (DiffLang::En, false, true, _) => " [OPENING]",
                    (DiffLang::Pt, false, false, true) => " [REVISAR]",
                    (DiffLang::En, false, false, true) => " [REVIEW]",
                    (_, false, false, false) => "",
                };
                let detail = if p.details.is_empty() {
                    p.effect.clone()
                } else {
                    format!("{} ({})", p.details.join("; "), p.effect)
                };
                let _ = writeln!(out, "  {} {}{}: {}", tag, p.id, sev, detail);
            }
            if !cedar.schema_types_added.is_empty() || !cedar.schema_types_removed.is_empty() {
                let _ = writeln!(
                    out,
                    "  Schema: +{} tipos, -{} tipos",
                    cedar.schema_types_added.len(),
                    cedar.schema_types_removed.len()
                );
            }
        }
    }
    out
}

impl fmt::Display for DiffReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_diff_text_lang(self, DiffLang::Pt))
    }
}

pub fn format_diff_json(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema_version\": 1,\n");
    out.push_str(&format!(
        "  \"tool_version\": {},\n",
        json_escape(env!("CARGO_PKG_VERSION"))
    ));
    out.push_str(&format!(
        "  \"model_schema_versions\": {{\"base\": {}, \"target\": {}}},\n",
        report.base_schema_version, report.target_schema_version
    ));
    out.push_str(&format!(
        "  \"validation\": {{\"base_violations\": {}, \"target_violations\": {}}},\n",
        report.base_violations, report.target_violations
    ));
    out.push_str(&format!(
        "  \"gate\": {{\"waived_count\": {}}},\n",
        report.waived_count()
    ));
    out.push_str(&format!(
        "  \"changed_methods\": {},\n  \"openings\": {},\n  \"reviews\": {},\n",
        report.methods.len(),
        report.opening_count(),
        report.review_count()
    ));
    out.push_str("  \"services\": [");
    for (s_idx, s) in report.services.iter().enumerate() {
        if s_idx > 0 {
            out.push(',');
        }
        let d_json: Vec<String> = s.details.iter().map(|d| json_escape(d)).collect();
        out.push_str(&format!(
            "\n    {{\"service\":{},\"status\":{},\"opening\":{},\"review\":{},\"details\":[{}]}}",
            json_escape(&s.service),
            json_escape(s.kind.as_str()),
            s.opening,
            s.review,
            d_json.join(",")
        ));
    }
    if !report.services.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n  \"methods\": [");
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
        out.push_str(&format!("      \"waived\": {},\n", m.waived));
        if let Some(ref corr) = m.correlation {
            out.push_str(&format!("      \"correlation\": {},\n", json_escape(corr)));
        }
        out.push_str("      \"changes\": [");
        for (c_idx, c) in m.changes.iter().enumerate() {
            if c_idx > 0 {
                out.push(',');
            }
            let rule_json = c
                .rule
                .map(json_escape)
                .unwrap_or_else(|| "null".to_string());
            out.push_str(&format!(
                "{{\"field\":{},\"before\":{},\"after\":{},\"opening\":{},\"review\":{},\"waived\":{},\"rule\":{}}}",
                json_escape(c.field),
                json_escape(&c.before),
                json_escape(&c.after),
                c.opening,
                c.review,
                c.waived,
                rule_json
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
            let waived = report.waived_cedar.contains_key(&p.id);
            let details_json: Vec<String> = p.details.iter().map(|d| json_escape(d)).collect();
            out.push_str(&format!(
                "\n      {{\"id\":{},\"status\":{},\"effect\":{},\"opening\":{},\"review\":{},\"waived\":{},\"details\":[{}]}}",
                json_escape(&p.id),
                json_escape(p.kind.as_str()),
                json_escape(&p.effect),
                p.opening,
                p.review,
                waived,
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

fn change_label_lang(kind: MethodChangeKind, lang: DiffLang) -> &'static str {
    match (lang, kind) {
        (DiffLang::Pt, MethodChangeKind::Added) => "ADICIONADO",
        (DiffLang::Pt, MethodChangeKind::Removed) => "REMOVIDO",
        (DiffLang::Pt, MethodChangeKind::Modified) => "ALTERADO",
        (DiffLang::Pt, MethodChangeKind::PolicyRemoved) => "POLÍTICA REMOVIDA",
        (DiffLang::Pt, MethodChangeKind::PolicyAdded) => "POLÍTICA ADICIONADA",
        (DiffLang::Pt, MethodChangeKind::AddedWithoutPolicy) => "ADICIONADO SEM POLÍTICA",
        (DiffLang::En, MethodChangeKind::Added) => "ADDED",
        (DiffLang::En, MethodChangeKind::Removed) => "REMOVED",
        (DiffLang::En, MethodChangeKind::Modified) => "MODIFIED",
        (DiffLang::En, MethodChangeKind::PolicyRemoved) => "POLICY REMOVED",
        (DiffLang::En, MethodChangeKind::PolicyAdded) => "POLICY ADDED",
        (DiffLang::En, MethodChangeKind::AddedWithoutPolicy) => "ADDED WITHOUT POLICY",
    }
}

struct MdRow<'a> {
    method: &'a str,
    label: &'a str,
    field: &'a str,
    before: &'a str,
    after: &'a str,
    opening: bool,
    review: bool,
    waived: bool,
    lang: DiffLang,
}

fn format_md_row(row: &MdRow<'_>) -> String {
    let sev_col = match (row.lang, row.waived, row.opening, row.review) {
        (_, true, _, _) => "WAIVED",
        (DiffLang::Pt, false, true, _) => "**ABERTURA**",
        (DiffLang::En, false, true, _) => "**OPENING**",
        (DiffLang::Pt, false, false, true) => "REVISAR",
        (DiffLang::En, false, false, true) => "REVIEW",
        (_, false, false, false) => "",
    };
    if sev_col.is_empty() {
        format!(
            "| {} | {} | {} | {} | {} | |\n",
            md_code(row.method),
            row.label,
            md_code(row.field),
            md_code(row.before),
            md_code(row.after),
        )
    } else {
        format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            md_code(row.method),
            row.label,
            md_code(row.field),
            md_code(row.before),
            md_code(row.after),
            sev_col,
        )
    }
}

#[cfg(test)]
pub fn format_diff_markdown(report: &DiffReport) -> String {
    format_diff_markdown_lang(report, DiffLang::Pt)
}

pub fn format_diff_markdown_lang(report: &DiffReport, lang: DiffLang) -> String {
    let mut out = String::from("<!-- vexrs-diff -->\n## vexrs diff\n\n");
    let has_cedar = report.has_cedar_changes();
    if !report.has_any_changes() {
        out.push_str(match lang {
            DiffLang::Pt => "Nenhuma mudança de política.\n",
            DiffLang::En => "No policy changes.\n",
        });
        return out;
    }

    let reviews = report.review_count();
    let waived = report.waived_count();
    match lang {
        DiffLang::Pt => {
            out.push_str(&format!(
                "**Resultado:** {} método(s) alterado(s) · {} abertura(s)",
                report.methods.len(),
                report.opening_count()
            ));
            if reviews > 0 {
                out.push_str(&format!(" · {} revisão(ões)", reviews));
            }
            if waived > 0 {
                out.push_str(&format!(" · {} waived", waived));
            }
            out.push_str("\n\n");
        }
        DiffLang::En => {
            out.push_str(&format!(
                "**Result:** {} method(s) changed · {} opening(s)",
                report.methods.len(),
                report.opening_count()
            ));
            if reviews > 0 {
                out.push_str(&format!(" · {} review(s)", reviews));
            }
            if waived > 0 {
                out.push_str(&format!(" · {} waived", waived));
            }
            out.push_str("\n\n");
        }
    }

    let budget = MARKDOWN_MAX_CHARS.saturating_sub(500);
    let mut omitted = 0usize;

    if !report.services.is_empty() {
        out.push_str(match lang {
            DiffLang::Pt => {
                "| Serviço | Mudança | Detalhes | Abertura / Revisar |\n|---|---|---|---|\n"
            }
            DiffLang::En => {
                "| Service | Change | Details | Opening / Review |\n|---|---|---|---|\n"
            }
        });
        for s in &report.services {
            let sev = match (lang, s.opening, s.review) {
                (DiffLang::Pt, true, _) => "**ABERTURA**",
                (DiffLang::En, true, _) => "**OPENING**",
                (DiffLang::Pt, false, true) => "REVISAR",
                (DiffLang::En, false, true) => "REVIEW",
                (_, false, false) => "",
            };
            let row = format!(
                "| {} | {} | {} | {} |\n",
                md_code(&s.service),
                change_label_lang(s.kind, lang),
                md_code(&s.details.join("; ")),
                sev
            );
            if out.len() + row.len() <= budget {
                out.push_str(&row);
            }
        }
        out.push('\n');
    }

    if !report.methods.is_empty() {
        out.push_str(match lang {
            DiffLang::Pt => {
                "| Método | Mudança | Campo | Antes | Depois | Abertura / Revisar |\n|---|---|---|---|---|---|\n"
            }
            DiffLang::En => {
                "| Method | Change | Field | Before | After | Opening / Review |\n|---|---|---|---|---|---|\n"
            }
        });

        let mut ordered: Vec<&MethodDiff> = report.methods.iter().collect();
        ordered.sort_by(|a, b| {
            let a_open =
                (!a.waived && a.opening) || a.changes.iter().any(|c| c.opening && !c.waived);
            let b_open =
                (!b.waived && b.opening) || b.changes.iter().any(|c| c.opening && !c.waived);
            let a_rev = !a_open
                && ((!a.waived && a.review) || a.changes.iter().any(|c| c.review && !c.waived));
            let b_rev = !b_open
                && ((!b.waived && b.review) || b.changes.iter().any(|c| c.review && !c.waived));
            b_open
                .cmp(&a_open)
                .then_with(|| b_rev.cmp(&a_rev))
                .then_with(|| a.method.cmp(&b.method))
        });

        for (idx, m) in ordered.iter().enumerate() {
            let label = change_label_lang(m.kind, lang);
            let mut block = String::new();
            if m.changes.is_empty() {
                block.push_str(&format_md_row(&MdRow {
                    method: &m.method,
                    label,
                    field: "-",
                    before: "-",
                    after: "-",
                    opening: m.opening,
                    review: m.review,
                    waived: m.waived,
                    lang,
                }));
            } else {
                for c in &m.changes {
                    block.push_str(&format_md_row(&MdRow {
                        method: &m.method,
                        label,
                        field: c.field,
                        before: &c.before,
                        after: &c.after,
                        opening: c.opening,
                        review: c.review,
                        waived: c.waived,
                        lang,
                    }));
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
                let sec_header = match (lang, report.methods.is_empty()) {
                    (DiffLang::Pt, true) => "### Políticas Cedar\n\n| Política | Mudança | Detalhe | Abertura / Revisar |\n|---|---|---|---|\n",
                    (DiffLang::Pt, false) => "\n### Políticas Cedar\n\n| Política | Mudança | Detalhe | Abertura / Revisar |\n|---|---|---|---|\n",
                    (DiffLang::En, true) => "### Cedar Policies\n\n| Policy | Change | Detail | Opening / Review |\n|---|---|---|---|\n",
                    (DiffLang::En, false) => "\n### Cedar Policies\n\n| Policy | Change | Detail | Opening / Review |\n|---|---|---|---|\n",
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
                            let waived_pol = report.waived_cedar.contains_key(&p.id);
                            let label = match (lang, p.kind) {
                                (DiffLang::Pt, PolicyChangeKind::Added) => "ADICIONADA",
                                (DiffLang::Pt, PolicyChangeKind::Removed) => "REMOVIDA",
                                (DiffLang::Pt, PolicyChangeKind::Modified) => "ALTERADA",
                                (DiffLang::Pt, PolicyChangeKind::Renamed) => "RENOMEADA",
                                (DiffLang::En, PolicyChangeKind::Added) => "ADDED",
                                (DiffLang::En, PolicyChangeKind::Removed) => "REMOVED",
                                (DiffLang::En, PolicyChangeKind::Modified) => "MODIFIED",
                                (DiffLang::En, PolicyChangeKind::Renamed) => "RENAMED",
                            };
                            let sev = match (lang, waived_pol, p.opening, p.review) {
                                (_, true, _, _) => "WAIVED",
                                (DiffLang::Pt, false, true, _) => "**ABERTURA**",
                                (DiffLang::En, false, true, _) => "**OPENING**",
                                (DiffLang::Pt, false, false, true) => "REVISAR",
                                (DiffLang::En, false, false, true) => "REVIEW",
                                (_, false, false, false) => "",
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
                waived: false,
                correlation: None,
                changes: vec![FieldChange {
                    field: "engine",
                    before: "GATE (`App::Note`\n|v1)".into(),
                    after: "OFF".into(),
                    opening: true,
                    review: false,
                    waived: false,
                    rule: None,
                }],
            }],
            ..DiffReport::default()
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
                waived: false,
                correlation: None,
                changes: vec![FieldChange {
                    field: "engine",
                    before: "RESOURCE (App::Note)".into(),
                    after: "RESOURCE (App::Doc)".into(),
                    opening: false,
                    review: true,
                    waived: false,
                    rule: None,
                }],
            }],
            ..DiffReport::default()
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

    #[test]
    fn scope_cross_category_is_review_and_none_is_opening() {
        let m_tenant = model(vec![method(
            "Op",
            Some(MethodPolicy {
                scope: Scope::Tenant,
                ..strict()
            }),
        )]);
        let m_user = model(vec![method(
            "Op",
            Some(MethodPolicy {
                scope: Scope::User,
                ..strict()
            }),
        )]);
        let m_none = model(vec![method(
            "Op",
            Some(MethodPolicy {
                scope: Scope::None,
                ..strict()
            }),
        )]);

        let r_swap = diff_models(&m_user, &m_tenant);
        assert!(
            !r_swap.has_openings(),
            "USER->TENANT deve ser review, não opening"
        );
        assert!(r_swap.has_reviews());

        let r_rev = diff_models(&m_tenant, &m_user);
        assert!(
            !r_rev.has_openings(),
            "TENANT->USER deve ser review, não opening"
        );
        assert!(r_rev.has_reviews());

        let r_none = diff_models(&m_tenant, &m_none);
        assert!(r_none.has_openings(), "TENANT->NONE deve ser opening");
    }

    #[test]
    fn surface_api_portal_swap_is_review_and_unspecified_is_opening() {
        let svc_with = |surf: Surface| PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![ServiceInfo {
                package: "app.api.notes.v1".into(),
                name: "NotesService".into(),
                policy: Some(ServicePolicy {
                    surface: surf,
                    default_scope: Scope::Tenant,
                    default_engine_stage: EngineStage::Off,
                }),
                methods: vec![method("Op", Some(strict()))],
            }],
        };
        let r_swap = diff_models(&svc_with(Surface::Api), &svc_with(Surface::Portal));
        assert!(!r_swap.has_openings());
        assert!(r_swap.has_reviews());

        let r_unspec = diff_models(&svc_with(Surface::Admin), &svc_with(Surface::Unspecified));
        assert!(r_unspec.has_openings());
    }

    #[test]
    fn service_without_policy_is_flagged_as_opening() {
        let with_pol = model(vec![method("Op", Some(strict()))]);
        let without_pol = PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![ServiceInfo {
                package: "app.api.notes.v1".into(),
                name: "NotesService".into(),
                policy: None,
                methods: vec![method("Op", Some(strict()))],
            }],
        };
        let r = diff_models(&with_pol, &without_pol);
        assert!(r.has_openings());
        assert!(!r.services.is_empty(), "esperado ServiceDiff para B3");
    }

    #[test]
    fn added_method_alerts_api_key_sensitive_role_and_shows_full_snapshot() {
        let base = PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![ServiceInfo {
                package: "app.admin.notes.v1".into(),
                name: "AdminNotes".into(),
                policy: Some(ServicePolicy {
                    surface: Surface::Admin,
                    default_scope: Scope::Tenant,
                    default_engine_stage: EngineStage::Off,
                }),
                methods: vec![],
            }],
        };
        let target = PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![ServiceInfo {
                package: "app.admin.notes.v1".into(),
                name: "AdminNotes".into(),
                policy: Some(ServicePolicy {
                    surface: Surface::Admin,
                    default_scope: Scope::Tenant,
                    default_engine_stage: EngineStage::Off,
                }),
                methods: vec![method(
                    "Grant",
                    Some(MethodPolicy {
                        auth: Auth::Required,
                        scope: Scope::Tenant,
                        min_role: MinRole::Member,
                        api_key: ApiKeyAccess::Allowed,
                        ..Default::default()
                    }),
                )],
            }],
        };
        let r = diff_models(&base, &target);
        assert!(
            r.has_openings(),
            "MEMBER em ADMIN / api_key ALLOWED deve alertar"
        );
        assert!(
            r.methods[0].changes.len() > 2,
            "deve exibir snapshot completo"
        );
    }

    #[test]
    fn removed_method_shows_lost_policy_fields() {
        let base = model(vec![method("Delete", Some(strict()))]);
        let target = model(vec![]);
        let r = diff_models(&base, &target);
        assert_eq!(r.methods[0].kind, MethodChangeKind::Removed);
        assert!(
            !r.methods[0].changes.is_empty(),
            "REMOVIDO deve mostrar campos perdidos"
        );
    }

    #[test]
    fn renamed_and_version_bumped_methods_are_correlated() {
        let base = PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![ServiceInfo {
                package: "app.admin.notes.v1".into(),
                name: "NotesService".into(),
                policy: Some(ServicePolicy {
                    surface: Surface::Admin,
                    default_scope: Scope::Tenant,
                    default_engine_stage: EngineStage::Off,
                }),
                methods: vec![method(
                    "Delete",
                    Some(MethodPolicy {
                        min_role: MinRole::PlatformAdmin,
                        ..strict()
                    }),
                )],
            }],
        };
        let target = PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![ServiceInfo {
                package: "app.admin.notes.v2".into(),
                name: "NotesService".into(),
                policy: Some(ServicePolicy {
                    surface: Surface::Admin,
                    default_scope: Scope::Tenant,
                    default_engine_stage: EngineStage::Off,
                }),
                methods: vec![method(
                    "Delete",
                    Some(MethodPolicy {
                        min_role: MinRole::Member,
                        ..strict()
                    }),
                )],
            }],
        };
        let r = diff_models(&base, &target);
        let added = r
            .methods
            .iter()
            .find(|m| m.kind == MethodChangeKind::Added)
            .unwrap();
        assert!(added.correlation.is_some(), "esperada correlação v1->v2");
        assert!(r.has_openings());
    }

    #[test]
    fn any_field_to_unspecified_in_target_is_opening() {
        let base = model(vec![method("Op", Some(strict()))]);
        let target = model(vec![method(
            "Op",
            Some(MethodPolicy {
                api_key: ApiKeyAccess::Unspecified,
                ..strict()
            }),
        )]);
        let r = diff_models(&base, &target);
        assert!(r.has_openings());
    }

    #[test]
    fn rate_key_change_is_review_and_zero_per_seconds_is_opening() {
        let r1 = diff_models(
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    rate: Some(RateLimit {
                        requests: 60,
                        per_seconds: 60,
                        key: RateKey::ByIp,
                    }),
                    ..strict()
                }),
            )]),
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    rate: Some(RateLimit {
                        requests: 60,
                        per_seconds: 60,
                        key: RateKey::ByTenant,
                    }),
                    ..strict()
                }),
            )]),
        );
        assert!(!r1.has_openings());
        assert!(r1.has_reviews());

        let r2 = diff_models(
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    rate: Some(RateLimit {
                        requests: 60,
                        per_seconds: 60,
                        key: RateKey::ByIp,
                    }),
                    ..strict()
                }),
            )]),
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    rate: Some(RateLimit {
                        requests: 60,
                        per_seconds: 0,
                        key: RateKey::ByIp,
                    }),
                    ..strict()
                }),
            )]),
        );
        assert!(r2.has_openings());
    }

    #[test]
    fn idempotent_false_to_true_is_review_and_true_to_false_is_info() {
        let r_on = diff_models(
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    idempotent: false,
                    ..strict()
                }),
            )]),
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    idempotent: true,
                    ..strict()
                }),
            )]),
        );
        assert!(r_on.has_reviews());

        let r_off = diff_models(
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    idempotent: true,
                    ..strict()
                }),
            )]),
            &model(vec![method(
                "Op",
                Some(MethodPolicy {
                    idempotent: false,
                    ..strict()
                }),
            )]),
        );
        assert!(!r_off.has_openings());
        assert!(!r_off.has_reviews());
    }

    #[test]
    fn field_policy_target_added_is_opening_and_reason_changed_is_review() {
        let m_no_target = model(vec![MethodInfo {
            name: "AdminGet".into(),
            policy: Some(strict()),
            request_fields: vec![vexrs_policy::FieldInfo {
                name: "tenant_id".into(),
                policy: None,
                nested_fields: vec![],
            }],
            ..Default::default()
        }]);
        let m_target = model(vec![MethodInfo {
            name: "AdminGet".into(),
            policy: Some(strict()),
            request_fields: vec![vexrs_policy::FieldInfo {
                name: "tenant_id".into(),
                policy: Some(vexrs_policy::FieldPolicy {
                    target: true,
                    reason: "consulta suporte".into(),
                }),
                nested_fields: vec![],
            }],
            ..Default::default()
        }]);
        let r_add = diff_models(&m_no_target, &m_target);
        assert!(r_add.has_openings());

        let m_target_2 = model(vec![MethodInfo {
            name: "AdminGet".into(),
            policy: Some(strict()),
            request_fields: vec![vexrs_policy::FieldInfo {
                name: "tenant_id".into(),
                policy: Some(vexrs_policy::FieldPolicy {
                    target: true,
                    reason: "novo motivo".into(),
                }),
                nested_fields: vec![],
            }],
            ..Default::default()
        }]);
        let r_reason = diff_models(&m_target, &m_target_2);
        assert!(!r_reason.has_openings());
        assert!(r_reason.has_reviews());
    }

    #[test]
    fn streaming_enabled_is_review() {
        let m1 = model(vec![method("Stream", Some(strict()))]);
        let m2 = model(vec![MethodInfo {
            name: "Stream".into(),
            policy: Some(strict()),
            client_streaming: true,
            ..Default::default()
        }]);
        let r = diff_models(&m1, &m2);
        assert!(r.has_reviews());
    }

    #[test]
    fn diff_populates_validation_counts_and_schema_version_diff_is_review() {
        let m1 = model(vec![method("Delete", Some(strict()))]);
        let mut m2 = model(vec![method("Delete", None)]);
        m2.schema_version = 1;
        let r = diff_models(&m1, &m2);
        assert_eq!(r.base_schema_version, 2);
        assert_eq!(r.target_schema_version, 1);
        assert!(r.target_violations > 0);
    }

    #[test]
    fn waiver_downgrades_opening_to_waived_and_passes_gate() {
        let base = model(vec![method(
            "Delete",
            Some(MethodPolicy {
                min_role: MinRole::AdminRole,
                ..strict()
            }),
        )]);
        let target = model(vec![method(
            "Delete",
            Some(MethodPolicy {
                min_role: MinRole::Member,
                ..strict()
            }),
        )]);
        let mut r = diff_models(&base, &target);
        assert!(r.has_openings());
        r.apply_waivers(&[crate::waiver::Waiver {
            method: Some("app.api.notes.v1.NotesService/Delete".into()),
            policy_id: None,
            field: Some("min_role".into()),
            reason: "Aprovado por segurança".into(),
            owner: "@sec".into(),
            expires: None,
        }]);
        assert!(!r.has_openings());
        assert_eq!(r.waived_count(), 1);
    }

    #[test]
    fn json_includes_schema_version_gate_validation_and_rules() {
        let base = model(vec![method(
            "Delete",
            Some(MethodPolicy {
                min_role: MinRole::AdminRole,
                ..strict()
            }),
        )]);
        let target = model(vec![method(
            "Delete",
            Some(MethodPolicy {
                min_role: MinRole::Member,
                ..strict()
            }),
        )]);
        let r = diff_models(&base, &target);
        let json = format_diff_json(&r);
        assert!(json.contains("\"schema_version\""), "{}", json);
        assert!(json.contains("\"tool_version\""), "{}", json);
        assert!(json.contains("\"validation\""), "{}", json);
        assert!(json.contains("\"rule\""), "{}", json);
    }

    #[test]
    fn lang_en_translates_text_and_markdown() {
        let base = model(vec![method(
            "Delete",
            Some(MethodPolicy {
                min_role: MinRole::AdminRole,
                ..strict()
            }),
        )]);
        let target = model(vec![method(
            "Delete",
            Some(MethodPolicy {
                min_role: MinRole::Member,
                ..strict()
            }),
        )]);
        let r = diff_models(&base, &target);
        let txt_en = r.format_text(DiffLang::En);
        let md_en = r.format_markdown(DiffLang::En);
        assert!(txt_en.contains("MODIFIED [OPENING]"), "{}", txt_en);
        assert!(md_en.contains("| Method | Change |"), "{}", md_en);
        assert!(md_en.contains("**OPENING**"), "{}", md_en);
    }

    #[test]
    fn property_diff_identity_symmetry_and_mutate_oracle() {
        let base = vexrs_policy::demo::valid_model();
        assert!(diff_models(&base, &base).methods.is_empty());

        for (desc, mutant) in vexrs_testing::mutate(&base) {
            let fwd = diff_models(&base, &mutant);
            assert!(
                !fwd.methods.is_empty() || !fwd.services.is_empty(),
                "mutante não detectado no diff: {}",
                desc
            );
            match desc.kind {
                "min_role" | "api_key" => {
                    assert!(
                        fwd.has_openings(),
                        "mutante enfraquecedor não sinalizado como opening: {}",
                        desc
                    );
                    let rev = diff_models(&mutant, &base);
                    assert!(
                        !rev.has_openings(),
                        "inverso de {} gerou abertura indevida",
                        desc
                    );
                }
                "scope" => {
                    assert!(
                        fwd.has_openings() || fwd.has_reviews(),
                        "mutante de escopo não sinalizado: {}",
                        desc
                    );
                }
                "surface" => {
                    let is_narrowing = desc.detail.ends_with("-> INTERNAL")
                        || desc.detail == "API -> ADMIN"
                        || desc.detail == "PORTAL -> ADMIN";
                    if is_narrowing {
                        assert!(
                            !fwd.has_openings(),
                            "estreitamento de surface {} não deveria abrir",
                            desc
                        );
                    } else {
                        assert!(
                            fwd.has_openings() || fwd.has_reviews(),
                            "mutante de surface não sinalizado: {}",
                            desc
                        );
                    }
                }
                _ => {
                    assert!(
                        fwd.has_openings() || fwd.has_reviews(),
                        "mutante inesperado não sinalizado: {}",
                        desc
                    );
                }
            }
        }
    }
}
