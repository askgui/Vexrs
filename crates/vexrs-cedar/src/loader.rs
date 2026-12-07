//! Carga, validação estrita, checagem de anotações/cobertura e snapshot de políticas.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use cedar_policy::{
    ActionConstraint, Effect, Entities, EntityUid, Policy, PolicyId, PolicySet, Schema,
    SchemaFragment, ValidationMode, Validator,
};
use sha2::{Digest, Sha256};
use vexrs_policy::{
    effective_engine_stage, is_valid_cedar_type_name, Auth, EngineStage, Invariant, PolicyModel,
    Violation,
};

use crate::error::CedarBuildError;
use crate::limits::EngineLimits;
use crate::uid::action_uid;

const AST_EXPRESSION_DEPTH_LIMIT: usize = 128;

/// Fonte de fragmentos de schema Cedar (`.cedarschema`).
#[derive(Debug, Clone)]
pub enum SchemaSource {
    Files(Vec<PathBuf>),
    Embedded(Vec<(String, String)>),
}

impl SchemaSource {
    pub fn files<I, P>(paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        Self::Files(
            paths
                .into_iter()
                .map(|p| p.as_ref().to_path_buf())
                .collect(),
        )
    }

    pub fn embedded<I, N, C>(items: I) -> Self
    where
        I: IntoIterator<Item = (N, C)>,
        N: Into<String>,
        C: Into<String>,
    {
        Self::Embedded(
            items
                .into_iter()
                .map(|(n, c)| (n.into(), c.into()))
                .collect(),
        )
    }

    fn load_texts(&self) -> Result<Vec<(String, String)>, CedarBuildError> {
        match self {
            SchemaSource::Files(paths) => {
                if paths.is_empty() {
                    return Err(CedarBuildError::InvalidConfig(
                        "nenhum arquivo de schema informado".to_string(),
                    ));
                }
                let mut out = Vec::with_capacity(paths.len());
                for p in paths {
                    let content = fs::read_to_string(p).map_err(|e| CedarBuildError::Io {
                        path: p.display().to_string(),
                        detail: e.to_string(),
                    })?;
                    out.push((p.display().to_string(), content));
                }
                Ok(out)
            }
            SchemaSource::Embedded(items) => {
                if items.is_empty() {
                    return Err(CedarBuildError::InvalidConfig(
                        "nenhum fragmento de schema informado".to_string(),
                    ));
                }
                Ok(items.clone())
            }
        }
    }
}

/// Provedor customizado de políticas do operador (banco/objeto assinado, nunca de requisição).
pub trait PolicyProvider: Send + Sync {
    fn load_policies(&self) -> Result<Vec<(String, String)>, CedarBuildError>;
}

/// Fonte de políticas Cedar (apenas fontes do operador, nunca da requisição).
#[derive(Clone)]
pub enum PolicySource {
    Embedded(Vec<(String, String)>),
    Dir(PathBuf),
    Custom(Arc<dyn PolicyProvider>),
}

impl std::fmt::Debug for PolicySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicySource::Embedded(items) => {
                write!(f, "PolicySource::Embedded({} files)", items.len())
            }
            PolicySource::Dir(path) => write!(f, "PolicySource::Dir({})", path.display()),
            PolicySource::Custom(_) => write!(f, "PolicySource::Custom(..)"),
        }
    }
}

impl PolicySource {
    pub fn embedded<I, N, C>(items: I) -> Self
    where
        I: IntoIterator<Item = (N, C)>,
        N: AsRef<str>,
        C: AsRef<str>,
    {
        Self::Embedded(
            items
                .into_iter()
                .map(|(n, c)| (n.as_ref().to_string(), c.as_ref().to_string()))
                .collect(),
        )
    }

    pub fn dir(path: impl AsRef<Path>) -> Self {
        Self::Dir(path.as_ref().to_path_buf())
    }

    pub fn custom(provider: Arc<dyn PolicyProvider>) -> Self {
        Self::Custom(provider)
    }

    fn load_texts(&self) -> Result<Vec<(String, String)>, CedarBuildError> {
        let mut items = match self {
            PolicySource::Embedded(items) => items.clone(),
            PolicySource::Dir(dir) => collect_cedar_files(dir)?,
            PolicySource::Custom(provider) => provider.load_policies()?,
        };
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(items)
    }
}

const MAX_POLICY_DIR_DEPTH: usize = 8;

fn collect_cedar_paths_recursive(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), CedarBuildError> {
    if depth > MAX_POLICY_DIR_DEPTH {
        return Err(CedarBuildError::InvalidConfig(format!(
            "profundidade máxima ({}) excedida ao percorrer `{}`",
            MAX_POLICY_DIR_DEPTH,
            root.display()
        )));
    }
    let entries = fs::read_dir(dir).map_err(|e| CedarBuildError::Io {
        path: dir.display().to_string(),
        detail: e.to_string(),
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| CedarBuildError::Io {
            path: dir.display().to_string(),
            detail: e.to_string(),
        })?;
        children.push(entry.path());
    }
    children.sort();
    for path in children {
        let meta = fs::symlink_metadata(&path).map_err(|e| CedarBuildError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        // Ignora symlinks (arquivos ou diretórios) para evitar fuga de diretório e laços.
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_cedar_paths_recursive(root, &path, depth + 1, out)?;
        } else if meta.is_file() && path.extension().and_then(|s| s.to_str()) == Some("cedar") {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_cedar_files(dir: &Path) -> Result<Vec<(String, String)>, CedarBuildError> {
    if !dir.is_dir() {
        return Err(CedarBuildError::Io {
            path: dir.display().to_string(),
            detail: "diretório de políticas não encontrado".to_string(),
        });
    }
    let mut paths = Vec::new();
    collect_cedar_paths_recursive(dir, dir, 0, &mut paths)?;
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let content = fs::read_to_string(&p).map_err(|e| CedarBuildError::Io {
            path: p.display().to_string(),
            detail: e.to_string(),
        })?;
        out.push((p.display().to_string(), content));
    }
    Ok(out)
}

/// Snapshot imutável e validado de schema + políticas ativas.
#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub schema: Schema,
    pub policies: PolicySet,
    pub policy_hash: String,
    pub loaded_at: SystemTime,
    pub warnings: Vec<String>,
    pub reviewed_dates: BTreeMap<String, String>,
}

/// Constrói e valida um [`PolicySnapshot`] completo (parsing, limites, validação e cobertura).
pub fn load_and_validate_snapshot(
    schema_source: &SchemaSource,
    policy_source: &PolicySource,
    limits: &EngineLimits,
    deny_warnings: bool,
) -> Result<PolicySnapshot, CedarBuildError> {
    // 1. Parse de fragmentos de schema
    let schema_texts = schema_source.load_texts()?;
    let mut fragments = Vec::with_capacity(schema_texts.len());
    let mut warnings = Vec::new();

    for (source, content) in &schema_texts {
        let (frag, frag_warnings) = SchemaFragment::from_cedarschema_str(content).map_err(|e| {
            CedarBuildError::SchemaParse {
                source: source.clone(),
                detail: e.to_string(),
            }
        })?;
        for w in frag_warnings {
            warnings.push(format!("{}: {}", source, w));
        }
        fragments.push(frag);
    }

    // 2. Combina fragmentos no Schema completo
    let schema =
        Schema::from_schema_fragments(fragments).map_err(|e| CedarBuildError::SchemaParse {
            source: "schema".to_string(),
            detail: e.to_string(),
        })?;

    // 3. Carrega e checa limites de tamanho
    let policy_texts = policy_source.load_texts()?;
    let total_bytes: usize = policy_texts.iter().map(|(_, c)| c.len()).sum();
    if total_bytes > limits.max_policy_bytes {
        return Err(CedarBuildError::PolicyLimitExceeded(format!(
            "tamanho total das políticas ({} bytes) excede o limite ({} bytes)",
            total_bytes, limits.max_policy_bytes
        )));
    }

    // 4. Parse de políticas + rejeição de templates + checagem de anotações
    let mut combined = PolicySet::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut reviewed_dates: BTreeMap<String, String> = BTreeMap::new();
    let mut hasher = Sha256::new();

    for (source, content) in &policy_texts {
        hasher.update(source.as_bytes());
        hasher.update([0u8]);
        hasher.update(content.as_bytes());
        hasher.update([0u8]);

        let pset = PolicySet::from_str_with_depth_limit(content, AST_EXPRESSION_DEPTH_LIMIT)
            .map_err(|e| CedarBuildError::PolicyParse {
                source: source.clone(),
                detail: e.to_string(),
            })?;

        // Rejeição de templates na v1
        if let Some(tpl) = pset.templates().next() {
            return Err(CedarBuildError::TemplateNotAllowed(tpl.id().to_string()));
        }

        for policy in pset.policies() {
            if !policy.is_static() {
                return Err(CedarBuildError::TemplateNotAllowed(policy.id().to_string()));
            }

            if policy.annotation("vexrs_todo").is_some() {
                return Err(CedarBuildError::PolicyParse {
                    source: source.clone(),
                    detail: format!(
                        "política `{}` contém placeholder `@vexrs_todo`; resolva antes de continuar",
                        policy.id()
                    ),
                });
            }

            let raw_id = policy
                .annotation("id")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CedarBuildError::MissingAnnotation {
                    source: source.clone(),
                    policy_id: policy.id().to_string(),
                    annotation: "@id(\"feature.nome\")",
                })?;

            if !seen_ids.insert(raw_id.to_string()) {
                return Err(CedarBuildError::DuplicatePolicyId(raw_id.to_string()));
            }

            if let Some(allow_all_reason) = policy.annotation("vexrs_allow_all") {
                if allow_all_reason.trim().is_empty() {
                    return Err(CedarBuildError::MissingAnnotation {
                        source: source.clone(),
                        policy_id: raw_id.to_string(),
                        annotation: "@vexrs_allow_all(\"<motivo>\")",
                    });
                }
            }

            if let Some(reviewed) = policy.annotation("vexrs_reviewed") {
                reviewed_dates.insert(raw_id.to_string(), reviewed.trim().to_string());
            }

            let retagged: Policy = policy.new_id(PolicyId::new(raw_id));
            combined
                .add(retagged)
                .map_err(|e| CedarBuildError::PolicyParse {
                    source: source.clone(),
                    detail: e.to_string(),
                })?;
        }
    }

    if combined.num_of_policies() > limits.max_policies {
        return Err(CedarBuildError::PolicyLimitExceeded(format!(
            "número de políticas ({}) excede o limite ({})",
            combined.num_of_policies(),
            limits.max_policies
        )));
    }

    // 5. Validação estrita do Cedar contra o schema
    let validator = Validator::new(schema.clone());
    let validation = validator.validate(&combined, ValidationMode::Strict);
    if !validation.validation_passed() {
        let errs = validation
            .validation_errors()
            .map(|e| format!("{}: {}", e.policy_id(), e))
            .collect();
        return Err(CedarBuildError::ValidationFailed(errs));
    }
    for w in validation.validation_warnings() {
        warnings.push(format!("{}: {}", w.policy_id(), w));
    }

    if deny_warnings && !warnings.is_empty() {
        return Err(CedarBuildError::ValidationFailed(warnings));
    }

    let policy_hash = format!("{:x}", hasher.finalize());

    Ok(PolicySnapshot {
        schema,
        policies: combined,
        policy_hash,
        loaded_at: SystemTime::now(),
        warnings,
        reviewed_dates,
    })
}

/// Verifica invariantes I15 e I17 do [`PolicyModel`] contra o [`PolicySnapshot`] carregado.
pub fn verify_model_against_snapshot(
    snapshot: &PolicySnapshot,
    model: &PolicyModel,
) -> Result<(), Vec<Violation>> {
    let mut violations = Vec::new();
    let action_entities = snapshot
        .schema
        .action_entities()
        .unwrap_or_else(|_| Entities::empty());
    let schema_types: HashSet<String> = snapshot
        .schema
        .entity_types()
        .map(ToString::to_string)
        .collect();

    // Checa se algum `permit` irrestrito na ação não tem @vexrs_allow_all("<motivo>") (I15).
    for policy in snapshot.policies.policies() {
        if policy.effect() == Effect::Permit
            && matches!(policy.action_constraint(), ActionConstraint::Any)
        {
            let has_reason = policy
                .annotation("vexrs_allow_all")
                .is_some_and(|r| !r.trim().is_empty());
            if !has_reason {
                violations.push(Violation {
                    invariant: Invariant::I15,
                    target: policy.id().to_string(),
                    message:
                        "`permit` sem restrição de ação exige `@vexrs_allow_all(\"<motivo>\")`"
                            .to_string(),
                });
            }
        }
    }

    for service in &model.services {
        let Some(svc_policy) = service.policy.as_ref() else {
            continue;
        };
        for method in &service.methods {
            let Some(method_policy) = method.policy.as_ref() else {
                continue;
            };
            if method_policy.auth != Auth::Required {
                continue;
            }
            let stage = effective_engine_stage(method_policy, Some(svc_policy));
            if stage == EngineStage::Off || stage == EngineStage::Unspecified {
                continue;
            }

            let method_name = service.method_full_name(method);
            let act_uid = action_uid(&method_name);

            // I17: ação existe no schema gerado e resource_type existe no schema da aplicação.
            let Some(resources_iter) = snapshot.schema.resources_for_action(&act_uid) else {
                violations.push(Violation {
                    invariant: Invariant::I17,
                    target: method_name,
                    message: "ação do método não existe no schema Cedar carregado (execute `vexrs gen --cedar-schema`)"
                        .to_string(),
                });
                continue;
            };

            if stage.includes_resource() {
                let res_type = method_policy
                    .engine
                    .as_ref()
                    .map(|e| e.resource_type.as_str())
                    .unwrap_or("");
                if !is_valid_cedar_type_name(res_type) || !schema_types.contains(res_type) {
                    violations.push(Violation {
                        invariant: Invariant::I17,
                        target: method_name.clone(),
                        message: format!(
                            "`resource_type` `{}` não está declarado no schema Cedar",
                            res_type
                        ),
                    });
                } else {
                    let allowed_res: HashSet<String> =
                        resources_iter.map(ToString::to_string).collect();
                    if !allowed_res.contains(res_type) {
                        violations.push(Violation {
                            invariant: Invariant::I17,
                            target: method_name.clone(),
                            message: format!(
                                "ação no schema Cedar não declara `{}` em `appliesTo.resource`",
                                res_type
                            ),
                        });
                    }
                }
            }

            // I15: pelo menos um `permit` cobre esta ação (direto, via grupo ancestral ou @vexrs_allow_all).
            let ancestors: HashSet<EntityUid> = action_entities
                .ancestors(&act_uid)
                .map(|it| it.cloned().collect())
                .unwrap_or_default();

            let covered = snapshot.policies.policies().any(|p| {
                if p.effect() != Effect::Permit {
                    return false;
                }
                match p.action_constraint() {
                    ActionConstraint::Any => p
                        .annotation("vexrs_allow_all")
                        .is_some_and(|r| !r.trim().is_empty()),
                    ActionConstraint::Eq(uid) => uid == act_uid,
                    ActionConstraint::In(uids) => {
                        uids.iter().any(|u| *u == act_uid || ancestors.contains(u))
                    }
                }
            });

            if !covered {
                violations.push(Violation {
                    invariant: Invariant::I15,
                    target: method_name,
                    message: "método com motor ativo não possui nenhuma política `permit` cobrindo a ação"
                        .to_string(),
                });
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Conta quantas políticas `permit` e `forbid` cobrem cada ação do snapshot (para `vexrs check --report`).
pub fn count_policies_for_action(snapshot: &PolicySnapshot, action_id: &str) -> (usize, usize) {
    let act_uid = action_uid(action_id);
    let action_entities = snapshot
        .schema
        .action_entities()
        .unwrap_or_else(|_| Entities::empty());
    let ancestors: HashSet<EntityUid> = action_entities
        .ancestors(&act_uid)
        .map(|it| it.cloned().collect())
        .unwrap_or_default();

    let mut permits = 0usize;
    let mut forbids = 0usize;
    for p in snapshot.policies.policies() {
        let matches = match p.action_constraint() {
            ActionConstraint::Any => true,
            ActionConstraint::Eq(uid) => uid == act_uid,
            ActionConstraint::In(uids) => {
                uids.iter().any(|u| *u == act_uid || ancestors.contains(u))
            }
        };
        if matches {
            match p.effect() {
                Effect::Permit => permits += 1,
                Effect::Forbid => forbids += 1,
            }
        }
    }
    (permits, forbids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "vexrs_cedar_loader_{}_{}_{}",
            name,
            std::process::id(),
            nanos
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn dir_source_loads_cedar_in_subdirectories() {
        let dir = temp_dir("subdirs");
        let sub = dir.join("billing/v1");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join("root.cedar"), "// root\n").unwrap();
        fs::write(sub.join("nested.cedar"), "// nested\n").unwrap();
        let items = PolicySource::dir(&dir).load_texts().unwrap();
        assert_eq!(items.len(), 2);
        assert!(items.iter().any(|(p, _)| p.contains("nested.cedar")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dir_source_order_is_deterministic() {
        let dir = temp_dir("order");
        fs::create_dir_all(dir.join("z_dir")).unwrap();
        fs::create_dir_all(dir.join("a_dir")).unwrap();
        fs::write(dir.join("z_dir/b.cedar"), "// z\n").unwrap();
        fs::write(dir.join("a_dir/a.cedar"), "// a\n").unwrap();
        let items = PolicySource::dir(&dir).load_texts().unwrap();
        let names: Vec<&str> = items.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(names.len(), 2);
        assert!(names[0] < names[1], "{:?}", names);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn dir_source_ignores_symlinks() {
        let dir = temp_dir("symlinks");
        let outside = temp_dir("outside");
        fs::write(outside.join("secret.cedar"), "// secret\n").unwrap();
        fs::write(dir.join("ok.cedar"), "// ok\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.cedar"), dir.join("link.cedar")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("link_dir")).unwrap();
        let items = PolicySource::dir(&dir).load_texts().unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].0.contains("ok.cedar"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn dir_source_depth_limit_errors() {
        let dir = temp_dir("depth");
        let mut cur = dir.clone();
        for i in 0..10 {
            cur = cur.join(format!("d{}", i));
        }
        fs::create_dir_all(&cur).unwrap();
        fs::write(cur.join("deep.cedar"), "// deep\n").unwrap();
        let err = PolicySource::dir(&dir).load_texts().unwrap_err();
        assert!(
            matches!(err, CedarBuildError::InvalidConfig(ref m) if m.contains(&dir.display().to_string())),
            "{:?}",
            err
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
