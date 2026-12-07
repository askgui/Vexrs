//! Diff semântico conservador entre snapshots Cedar (`PolicySnapshot`).

use std::collections::{BTreeMap, BTreeSet};

use cedar_policy::{ActionConstraint, Effect, Entities, Policy};

use crate::loader::PolicySnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyChangeKind {
    Added,
    Removed,
    Modified,
    Renamed,
}

impl PolicyChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyChangeKind::Added => "added",
            PolicyChangeKind::Removed => "removed",
            PolicyChangeKind::Modified => "modified",
            PolicyChangeKind::Renamed => "renamed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyChange {
    pub id: String,
    pub kind: PolicyChangeKind,
    pub effect: String,
    pub opening: bool,
    pub review: bool,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CedarDiff {
    pub base_present: bool,
    pub target_present: bool,
    pub policies: Vec<PolicyChange>,
    pub schema_types_added: Vec<String>,
    pub schema_types_removed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActionScope {
    Any,
    Uids(BTreeSet<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormBody {
    effect: String,
    principal_json: String,
    principal_all: bool,
    action_json: String,
    action_scope: ActionScope,
    action_has_group: bool,
    resource_json: String,
    resource_all: bool,
    when_clauses: BTreeSet<String>,
    unless_clauses: BTreeSet<String>,
    conditions_json: String,
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
enum NormalizedPolicy {
    Ok(Box<NormBody>),
    Unnormalizable { effect: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DimCmp {
    Same,
    Wider,
    Narrower,
    Incomparable,
}

fn action_group_uids(snap: &PolicySnapshot) -> BTreeSet<String> {
    let entities = snap
        .schema
        .action_entities()
        .unwrap_or_else(|_| Entities::empty());
    let mut parents = BTreeSet::new();
    for e in entities.iter() {
        let self_uid = e.uid();
        if let Some(ancs) = entities.ancestors(&self_uid) {
            for anc in ancs {
                if *anc != self_uid {
                    parents.insert(anc.to_string());
                }
            }
        }
    }
    parents
}

fn normalize_policy(policy: &Policy, group_uids: &BTreeSet<String>) -> NormalizedPolicy {
    let effect_str = match policy.effect() {
        Effect::Permit => "permit".to_string(),
        Effect::Forbid => "forbid".to_string(),
    };
    let Ok(json) = policy.to_json() else {
        return NormalizedPolicy::Unnormalizable { effect: effect_str };
    };

    let effect = json
        .get("effect")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or(effect_str);

    let principal_val = json.get("principal");
    let principal_json = principal_val.map(|v| v.to_string()).unwrap_or_default();
    let principal_all = principal_val
        .and_then(|v| v.get("op"))
        .and_then(|v| v.as_str())
        == Some("All");

    let action_json = json
        .get("action")
        .map(|v| v.to_string())
        .unwrap_or_default();
    let (action_scope, action_has_group) = match policy.action_constraint() {
        ActionConstraint::Any => (ActionScope::Any, false),
        ActionConstraint::Eq(uid) => {
            let s = uid.to_string();
            let grp = group_uids.contains(&s);
            (ActionScope::Uids(BTreeSet::from([s])), grp)
        }
        ActionConstraint::In(uids) => {
            let set: BTreeSet<String> = uids.iter().map(ToString::to_string).collect();
            let grp = set.iter().any(|u| group_uids.contains(u));
            (ActionScope::Uids(set), grp)
        }
    };

    let resource_val = json.get("resource");
    let resource_json = resource_val.map(|v| v.to_string()).unwrap_or_default();
    let resource_all = resource_val
        .and_then(|v| v.get("op"))
        .and_then(|v| v.as_str())
        == Some("All");

    let mut when_clauses = BTreeSet::new();
    let mut unless_clauses = BTreeSet::new();
    let conditions_val = json.get("conditions");
    let conditions_json = conditions_val.map(|v| v.to_string()).unwrap_or_default();
    if let Some(arr) = conditions_val.and_then(|v| v.as_array()) {
        for item in arr {
            let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let body = item.get("body").map(|v| v.to_string()).unwrap_or_default();
            match kind {
                "when" => {
                    when_clauses.insert(body);
                }
                "unless" => {
                    unless_clauses.insert(body);
                }
                _ => {}
            }
        }
    }

    let mut annotations = BTreeMap::new();
    for (k, v) in policy.annotations() {
        if k != "id" {
            annotations.insert(k.to_string(), v.to_string());
        }
    }

    NormalizedPolicy::Ok(Box::new(NormBody {
        effect,
        principal_json,
        principal_all,
        action_json,
        action_scope,
        action_has_group,
        resource_json,
        resource_all,
        when_clauses,
        unless_clauses,
        conditions_json,
        annotations,
    }))
}

fn compare_entity_scope(
    name: &str,
    b_json: &str,
    b_all: bool,
    t_json: &str,
    t_all: bool,
    details: &mut Vec<String>,
) -> DimCmp {
    if b_json == t_json {
        return DimCmp::Same;
    }
    if b_all && !t_all {
        details.push(format!("{} restringido: All -> específico", name));
        DimCmp::Narrower
    } else if !b_all && t_all {
        details.push(format!("{} ampliado: específico -> All", name));
        DimCmp::Wider
    } else {
        details.push(format!("{} alterado", name));
        DimCmp::Incomparable
    }
}

fn describe_action_scope(scope: &ActionScope) -> String {
    match scope {
        ActionScope::Any => "Any".to_string(),
        ActionScope::Uids(set) if set.len() == 1 => "Eq(1)".to_string(),
        ActionScope::Uids(set) => format!("In({})", set.len()),
    }
}

fn compare_action_scope(b: &NormBody, t: &NormBody, details: &mut Vec<String>) -> DimCmp {
    if b.action_json == t.action_json {
        return DimCmp::Same;
    }
    if b.action_has_group || t.action_has_group {
        details.push("ação alterada (grupo de ações)".to_string());
        return DimCmp::Incomparable;
    }
    let b_desc = describe_action_scope(&b.action_scope);
    let t_desc = describe_action_scope(&t.action_scope);
    match (&b.action_scope, &t.action_scope) {
        (ActionScope::Any, ActionScope::Any) => DimCmp::Same,
        (ActionScope::Any, ActionScope::Uids(_)) => {
            details.push(format!("ação restringida: {} -> {}", b_desc, t_desc));
            DimCmp::Narrower
        }
        (ActionScope::Uids(_), ActionScope::Any) => {
            details.push(format!("ação ampliada: {} -> {}", b_desc, t_desc));
            DimCmp::Wider
        }
        (ActionScope::Uids(bs), ActionScope::Uids(ts)) => {
            if bs == ts {
                DimCmp::Same
            } else if ts.is_superset(bs) {
                details.push(format!("ação ampliada: {} -> {}", b_desc, t_desc));
                DimCmp::Wider
            } else if ts.is_subset(bs) {
                details.push(format!("ação restringida: {} -> {}", b_desc, t_desc));
                DimCmp::Narrower
            } else {
                details.push(format!("ação alterada: {} -> {}", b_desc, t_desc));
                DimCmp::Incomparable
            }
        }
    }
}

fn compare_conditions(b: &NormBody, t: &NormBody, details: &mut Vec<String>) -> DimCmp {
    if b.when_clauses == t.when_clauses && b.unless_clauses == t.unless_clauses {
        if b.conditions_json == t.conditions_json {
            return DimCmp::Same;
        }
        details.push("condições alteradas".to_string());
        return DimCmp::Incomparable;
    }
    let more_when = t.when_clauses.is_superset(&b.when_clauses);
    let more_unless = t.unless_clauses.is_superset(&b.unless_clauses);
    let fewer_when = t.when_clauses.is_subset(&b.when_clauses);
    let fewer_unless = t.unless_clauses.is_subset(&b.unless_clauses);

    if more_when && more_unless {
        details.push("condições adicionadas".to_string());
        DimCmp::Narrower
    } else if fewer_when && fewer_unless {
        details.push("condições removidas".to_string());
        DimCmp::Wider
    } else {
        details.push("condições alteradas".to_string());
        DimCmp::Incomparable
    }
}

fn diff_modified_policy(
    id: &str,
    base: &NormalizedPolicy,
    target: &NormalizedPolicy,
) -> Option<PolicyChange> {
    let (b, t) = match (base, target) {
        (NormalizedPolicy::Ok(b), NormalizedPolicy::Ok(t)) => (b, t),
        (_, NormalizedPolicy::Ok(t)) => {
            return Some(PolicyChange {
                id: id.to_string(),
                kind: PolicyChangeKind::Modified,
                effect: t.effect.clone(),
                opening: false,
                review: true,
                details: vec!["não foi possível normalizar".to_string()],
            });
        }
        (_, NormalizedPolicy::Unnormalizable { effect }) => {
            return Some(PolicyChange {
                id: id.to_string(),
                kind: PolicyChangeKind::Modified,
                effect: effect.clone(),
                opening: false,
                review: true,
                details: vec!["não foi possível normalizar".to_string()],
            });
        }
    };

    if b == t {
        return None;
    }

    if b.effect != t.effect {
        let opening = b.effect == "forbid" && t.effect == "permit";
        return Some(PolicyChange {
            id: id.to_string(),
            kind: PolicyChangeKind::Modified,
            effect: t.effect.clone(),
            opening,
            review: false,
            details: vec![format!("efeito alterado: {} -> {}", b.effect, t.effect)],
        });
    }

    let mut details = Vec::new();
    let d_prin = compare_entity_scope(
        "principal",
        &b.principal_json,
        b.principal_all,
        &t.principal_json,
        t.principal_all,
        &mut details,
    );
    let d_act = compare_action_scope(b, t, &mut details);
    let d_res = compare_entity_scope(
        "resource",
        &b.resource_json,
        b.resource_all,
        &t.resource_json,
        t.resource_all,
        &mut details,
    );
    let d_cond = compare_conditions(b, t, &mut details);

    let dims = [d_prin, d_act, d_res, d_cond];
    let has_incomp = dims.contains(&DimCmp::Incomparable);
    let has_wider = dims.contains(&DimCmp::Wider);
    let has_narrower = dims.contains(&DimCmp::Narrower);

    let (mut opening, mut review) = if has_incomp || (has_wider && has_narrower) {
        (false, true)
    } else if has_wider {
        if t.effect == "permit" {
            (true, false)
        } else {
            (false, false)
        }
    } else if has_narrower {
        if t.effect == "forbid" {
            (true, false)
        } else {
            (false, false)
        }
    } else {
        (false, false)
    };

    match (
        b.annotations.get("vexrs_allow_all"),
        t.annotations.get("vexrs_allow_all"),
    ) {
        (None, Some(reason)) => {
            opening = true;
            review = false;
            details.push(format!("@vexrs_allow_all adicionada: \"{}\"", reason));
        }
        (Some(_), None) => {
            details.push("@vexrs_allow_all removida".to_string());
        }
        (Some(old_r), Some(new_r)) if old_r != new_r => {
            details.push(format!(
                "@vexrs_allow_all alterada: \"{}\" -> \"{}\"",
                old_r, new_r
            ));
        }
        _ => {}
    }

    let all_ann_keys: BTreeSet<&String> =
        b.annotations.keys().chain(t.annotations.keys()).collect();
    for key in all_ann_keys {
        if key == "vexrs_allow_all" {
            continue;
        }
        match (b.annotations.get(key), t.annotations.get(key)) {
            (None, Some(v)) => details.push(format!("@{} adicionada (\"{}\")", key, v)),
            (Some(_), None) => details.push(format!("@{} removida", key)),
            (Some(ov), Some(nv)) if ov != nv => {
                details.push(format!("@{} alterada: \"{}\" -> \"{}\"", key, ov, nv))
            }
            _ => {}
        }
    }

    Some(PolicyChange {
        id: id.to_string(),
        kind: PolicyChangeKind::Modified,
        effect: t.effect.clone(),
        opening,
        review,
        details,
    })
}

fn normalize_map(snap: Option<&PolicySnapshot>) -> BTreeMap<String, NormalizedPolicy> {
    let mut map = BTreeMap::new();
    let Some(snap) = snap else {
        return map;
    };
    let groups = action_group_uids(snap);
    for p in snap.policies.policies() {
        map.insert(p.id().to_string(), normalize_policy(p, &groups));
    }
    map
}

fn policy_effect(norm: &NormalizedPolicy) -> String {
    match norm {
        NormalizedPolicy::Ok(b) => b.effect.clone(),
        NormalizedPolicy::Unnormalizable { effect } => effect.clone(),
    }
}

pub fn diff_snapshots(base: Option<&PolicySnapshot>, target: Option<&PolicySnapshot>) -> CedarDiff {
    let base_present = base.is_some();
    let target_present = target.is_some();

    let base_map = normalize_map(base);
    let target_map = normalize_map(target);

    let mut only_base: Vec<(String, &NormalizedPolicy)> = Vec::new();
    let mut only_target: Vec<(String, &NormalizedPolicy)> = Vec::new();
    let mut policies = Vec::new();

    for (id, b_norm) in &base_map {
        if let Some(t_norm) = target_map.get(id) {
            if let Some(change) = diff_modified_policy(id, b_norm, t_norm) {
                policies.push(change);
            }
        } else {
            only_base.push((id.clone(), b_norm));
        }
    }
    for (id, t_norm) in &target_map {
        if !base_map.contains_key(id) {
            only_target.push((id.clone(), t_norm));
        }
    }

    let mut matched_target = vec![false; only_target.len()];
    for (old_id, b_norm) in only_base {
        let mut renamed_to = None;
        if let NormalizedPolicy::Ok(b_body) = b_norm {
            for (idx, (new_id, t_norm)) in only_target.iter().enumerate() {
                if matched_target[idx] {
                    continue;
                }
                if let NormalizedPolicy::Ok(t_body) = t_norm {
                    if b_body == t_body {
                        matched_target[idx] = true;
                        renamed_to = Some((new_id.clone(), t_body.effect.clone()));
                        break;
                    }
                }
            }
        }

        if let Some((new_id, effect)) = renamed_to {
            policies.push(PolicyChange {
                id: format!("{} -> {}", old_id, new_id),
                kind: PolicyChangeKind::Renamed,
                effect,
                opening: false,
                review: false,
                details: vec!["política renomeada sem alteração semântica".to_string()],
            });
        } else {
            let effect = policy_effect(b_norm);
            let opening = effect == "forbid";
            policies.push(PolicyChange {
                id: old_id,
                kind: PolicyChangeKind::Removed,
                effect,
                opening,
                review: false,
                details: vec!["política removida".to_string()],
            });
        }
    }

    for (idx, (new_id, t_norm)) in only_target.into_iter().enumerate() {
        if matched_target[idx] {
            continue;
        }
        let effect = policy_effect(t_norm);
        let opening = base_present && effect == "permit";
        let mut details = vec!["política adicionada".to_string()];
        if let NormalizedPolicy::Ok(b) = t_norm {
            if let Some(reason) = b.annotations.get("vexrs_allow_all") {
                details.push(format!("@vexrs_allow_all(\"{}\")", reason));
            }
        }
        policies.push(PolicyChange {
            id: new_id,
            kind: PolicyChangeKind::Added,
            effect,
            opening,
            review: false,
            details,
        });
    }

    policies.sort_by(|a, b| {
        b.opening
            .cmp(&a.opening)
            .then_with(|| b.review.cmp(&a.review))
            .then_with(|| a.id.cmp(&b.id))
    });

    let base_types: BTreeSet<String> = base
        .map(|s| s.schema.entity_types().map(ToString::to_string).collect())
        .unwrap_or_default();
    let target_types: BTreeSet<String> = target
        .map(|s| s.schema.entity_types().map(ToString::to_string).collect())
        .unwrap_or_default();

    let schema_types_added: Vec<String> = target_types.difference(&base_types).cloned().collect();
    let schema_types_removed: Vec<String> = base_types.difference(&target_types).cloned().collect();

    CedarDiff {
        base_present,
        target_present,
        policies,
        schema_types_added,
        schema_types_removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::EngineLimits;
    use crate::loader::{load_and_validate_snapshot, PolicySource, SchemaSource};
    use crate::schema_gen::{generate_cedar_schema, CedarSchemaOptions};
    use vexrs_policy::{
        Auth, EnginePolicy, EngineStage, MethodInfo, MethodPolicy, MinRole, PolicyModel, Scope,
        ServiceInfo, ServicePolicy, Surface,
    };

    fn test_model() -> PolicyModel {
        PolicyModel {
            schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
            services: vec![ServiceInfo {
                package: "app.api.notes.v1".into(),
                name: "NotesService".into(),
                policy: Some(ServicePolicy {
                    surface: Surface::Api,
                    default_scope: Scope::Tenant,
                    default_engine_stage: EngineStage::Off,
                }),
                methods: vec![
                    MethodInfo {
                        name: "ListNotes".into(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            scope: Scope::Tenant,
                            min_role: MinRole::Member,
                            engine: Some(EnginePolicy {
                                stage: EngineStage::Gate,
                                resource_type: String::new(),
                            }),
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                    MethodInfo {
                        name: "DeleteNote".into(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            scope: Scope::Tenant,
                            min_role: MinRole::AdminRole,
                            engine: Some(EnginePolicy {
                                stage: EngineStage::Resource,
                                resource_type: "App::Note".into(),
                            }),
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                    MethodInfo {
                        name: "ExportNotes".into(),
                        policy: Some(MethodPolicy {
                            auth: Auth::Required,
                            scope: Scope::Tenant,
                            min_role: MinRole::AdminRole,
                            engine: Some(EnginePolicy {
                                stage: EngineStage::Gate,
                                resource_type: String::new(),
                            }),
                            ..MethodPolicy::default()
                        }),
                        ..MethodInfo::default()
                    },
                ],
            }],
        }
    }

    fn base_schema() -> String {
        let gen_s = generate_cedar_schema(
            &test_model(),
            &CedarSchemaOptions {
                tenant_profile_type: Some("App::TenantProfile".into()),
                user_profile_type: None,
            },
        )
        .unwrap();
        format!(
            "{}\nnamespace App {{\n  entity TenantProfile = {{ plan: String }};\n  entity Note = {{ owner: Vexrs::User, archived: Bool }};\n}}\n",
            gen_s
        )
    }

    fn snap_with_schema(schema: &str, files: &[(&str, &str)]) -> PolicySnapshot {
        load_and_validate_snapshot(
            &SchemaSource::embedded([("schema.cedarschema", schema)]),
            &PolicySource::embedded(files.iter().copied()),
            &EngineLimits::default(),
            false,
        )
        .unwrap()
    }

    fn snap(files: &[(&str, &str)]) -> PolicySnapshot {
        snap_with_schema(&base_schema(), files)
    }

    #[test]
    fn identical_sets_have_no_changes() {
        let s = snap(&[(
            "a.cedar",
            r#"
@id("notes.list")
permit(
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes",
  resource is Vexrs::Tenant
);
"#,
        )]);
        let d = diff_snapshots(Some(&s), Some(&s));
        assert!(d.policies.is_empty());
        assert!(d.schema_types_added.is_empty());
        assert!(d.schema_types_removed.is_empty());
    }

    #[test]
    fn reformatting_and_comments_only_is_no_change() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.list")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "renamed_file.cedar",
            r#"
// Comentário novo
@id("notes.list")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes",
  resource is Vexrs::Tenant
);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert!(d.policies.is_empty(), "{:?}", d.policies);
    }

    #[test]
    fn permit_added_is_opening() {
        let a = snap(&[]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.list")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Added);
        assert!(d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn forbid_added_is_info() {
        let a = snap(&[]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Added);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn forbid_removed_is_opening() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Removed);
        assert!(d.policies[0].opening);
    }

    #[test]
    fn permit_removed_is_info() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.list")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Removed);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn effect_forbid_to_permit_is_opening() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Modified);
        assert!(d.policies[0].opening);
    }

    #[test]
    fn effect_permit_to_forbid_is_info() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Modified);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn permit_action_eq_to_in_two_is_opening() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action in [Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", Vexrs::Action::"app.api.notes.v1.NotesService/ExportNotes"], resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(d.policies[0].opening);
    }

    #[test]
    fn permit_action_in_two_to_eq_is_info() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action in [Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", Vexrs::Action::"app.api.notes.v1.NotesService/ExportNotes"], resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn permit_when_removed_is_opening() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant) when { principal.role == "ADMIN_ROLE" };
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(d.policies[0].opening);
    }

    #[test]
    fn permit_when_added_is_info() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant) when { principal.role == "ADMIN_ROLE" };
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn permit_unless_added_is_info() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/DeleteNote", resource is App::Note);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/DeleteNote", resource is App::Note) unless { resource.archived };
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn forbid_when_added_is_opening() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/DeleteNote", resource is App::Note);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/DeleteNote", resource is App::Note) when { resource.archived };
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(d.policies[0].opening);
    }

    #[test]
    fn forbid_when_removed_is_info() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/DeleteNote", resource is App::Note) when { resource.archived };
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/DeleteNote", resource is App::Note);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn condition_body_changed_is_review() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant) when { principal.role == "ADMIN_ROLE" };
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant) when { principal.role == "MEMBER" };
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(!d.policies[0].opening);
        assert!(d.policies[0].review);
    }

    #[test]
    fn principal_all_to_eq_on_permit_is_info() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal == Vexrs::User::"u1", action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn mixed_dimensions_widen_and_narrow_is_review() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action in [Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", Vexrs::Action::"app.api.notes.v1.NotesService/ExportNotes"], resource is Vexrs::Tenant) when { principal.role == "ADMIN_ROLE" };
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(!d.policies[0].opening);
        assert!(d.policies[0].review);
    }

    #[test]
    fn allow_all_annotation_added_is_opening() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
@vexrs_allow_all("emergencia")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert!(d.policies[0].opening);
        assert!(d.policies[0]
            .details
            .iter()
            .any(|x| x.contains("emergencia")));
    }

    #[test]
    fn reviewed_annotation_only_is_info_not_review() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
@vexrs_reviewed("2026-11-01")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.rule")
@vexrs_reviewed("2026-12-01")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Modified);
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn rename_with_same_body_is_single_info_entry() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.old")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.new")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Renamed);
        assert_eq!(d.policies[0].id, "notes.old -> notes.new");
        assert!(!d.policies[0].opening);
        assert!(!d.policies[0].review);
    }

    #[test]
    fn base_none_makes_target_added_info_and_flags_base_absent() {
        let b = snap(&[(
            "a.cedar",
            r#"
@id("notes.list")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(None, Some(&b));
        assert!(!d.base_present);
        assert!(d.target_present);
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Added);
        assert!(!d.policies[0].opening);
    }

    #[test]
    fn target_none_forbid_removed_is_opening() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("notes.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), None);
        assert!(d.base_present);
        assert!(!d.target_present);
        assert_eq!(d.policies.len(), 1);
        assert_eq!(d.policies[0].kind, PolicyChangeKind::Removed);
        assert!(d.policies[0].opening);
    }

    #[test]
    fn schema_type_diff_is_info() {
        let s1 = snap_with_schema(&base_schema(), &[]);
        let extra_schema = format!("{}\nnamespace Extra {{ entity Folder; }}\n", base_schema());
        let s2 = snap_with_schema(&extra_schema, &[]);
        let d = diff_snapshots(Some(&s1), Some(&s2));
        assert!(d.policies.is_empty());
        assert_eq!(d.schema_types_added, vec!["Extra::Folder".to_string()]);
        assert!(d.schema_types_removed.is_empty());
    }

    #[test]
    fn output_order_is_openings_then_reviews_then_rest() {
        let a = snap(&[(
            "a.cedar",
            r#"
@id("alpha.permit_removed")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant);
@id("beta.review")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant) when { principal.role == "ADMIN_ROLE" };
"#,
        )]);
        let b = snap(&[(
            "a.cedar",
            r#"
@id("beta.review")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes", resource is Vexrs::Tenant) when { principal.role == "MEMBER" };
@id("zeta.opening")
permit(principal is Vexrs::User, action == Vexrs::Action::"app.api.notes.v1.NotesService/ExportNotes", resource is Vexrs::Tenant);
"#,
        )]);
        let d = diff_snapshots(Some(&a), Some(&b));
        let ids: Vec<&str> = d.policies.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["zeta.opening", "beta.review", "alpha.permit_removed"]
        );
    }
}
