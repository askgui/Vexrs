//! Motor `CedarEngine`, construtor e implementação de [`AuthorizationEngine`].

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityUid, Request, RestrictedExpression,
};
use vexrs_core::AuthorizedState;
use vexrs_policy::{PolicyModel, Scope, Surface, Violation};
use vexrs_server::{
    AuthorizationEngine, BoxFuture, DenyAs, EngineCredential, EngineDecision, EngineEnforcement,
    EngineError, EngineQuery, EngineQueryStage, ResourceAttrs,
};

use crate::error::CedarBuildError;
use crate::limits::EngineLimits;
use crate::loader::{
    load_and_validate_snapshot, verify_model_against_snapshot, PolicySnapshot, PolicySource,
    SchemaSource,
};
use crate::principal::{map_authorized_state, ProfileRefs};
use crate::provider::{
    check_hierarchy_depth, is_reserved_attr_name, AttrValue, EntityCache, EntityProvider,
    ExtraEntity, ProviderContext, DEFAULT_ENTITY_CACHE_MAX_ENTRIES,
};
use crate::uid;

/// Prazo máximo permitido para modo sombra (30 dias).
pub const MAX_SHADOW_WINDOW: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Modo de aplicação das decisões do [`CedarEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Enforcement {
    #[default]
    Enforce,
    /// Avalia e emite `layer: "engine:shadow"` sem bloquear requisições; expira em `until`.
    Shadow { until: SystemTime },
}

fn validate_enforcement(enforcement: Enforcement) -> Result<(), CedarBuildError> {
    if let Enforcement::Shadow { until } = enforcement {
        let now = SystemTime::now();
        if until <= now {
            return Err(CedarBuildError::ShadowExpiredOrInvalid(
                "prazo `until` do modo sombra já expirou; promova para Enforce".to_string(),
            ));
        }
        let delta = until.duration_since(now).unwrap_or(Duration::ZERO);
        if delta > MAX_SHADOW_WINDOW {
            return Err(CedarBuildError::ShadowExpiredOrInvalid(
                "prazo `until` do modo sombra excede o máximo de 30 dias".to_string(),
            ));
        }
    }
    Ok(())
}

/// Construtor para [`CedarEngine`].
#[derive(Default)]
pub struct CedarEngineBuilder {
    schema: Option<SchemaSource>,
    policies: Option<PolicySource>,
    entity_provider: Option<Arc<dyn EntityProvider>>,
    limits: EngineLimits,
    entity_cache_ttl: Duration,
    entity_cache_max_entries: Option<usize>,
    tenant_profile_type: Option<String>,
    user_profile_type: Option<String>,
    default_resource_deny_as: DenyAs,
    resource_deny_as_by_method: HashMap<String, DenyAs>,
    enforcement: Enforcement,
    deny_warnings: bool,
}

impl CedarEngineBuilder {
    pub fn schema(mut self, source: SchemaSource) -> Self {
        self.schema = Some(source);
        self
    }

    pub fn policies(mut self, source: PolicySource) -> Self {
        self.policies = Some(source);
        self
    }

    pub fn entity_provider(mut self, provider: Arc<dyn EntityProvider>) -> Self {
        self.entity_provider = Some(provider);
        self
    }

    pub fn limits(mut self, limits: EngineLimits) -> Self {
        self.limits = limits;
        self
    }

    /// TTL do cache de entidades por processo (padrão `Duration::ZERO` = desligado).
    pub fn entity_cache_ttl(mut self, ttl: Duration) -> Self {
        self.entity_cache_ttl = ttl;
        self
    }

    pub fn entity_cache_max_entries(mut self, max_entries: usize) -> Self {
        self.entity_cache_max_entries = Some(max_entries);
        self
    }

    pub fn tenant_profile_type(mut self, ty: impl Into<String>) -> Self {
        self.tenant_profile_type = Some(ty.into());
        self
    }

    pub fn user_profile_type(mut self, ty: impl Into<String>) -> Self {
        self.user_profile_type = Some(ty.into());
        self
    }

    pub fn resource_deny_as(mut self, deny_as: DenyAs) -> Self {
        self.default_resource_deny_as = deny_as;
        self
    }

    pub fn method_resource_deny_as(mut self, method: impl Into<String>, deny_as: DenyAs) -> Self {
        self.resource_deny_as_by_method
            .insert(method.into(), deny_as);
        self
    }

    pub fn enforcement(mut self, enforcement: Enforcement) -> Self {
        self.enforcement = enforcement;
        self
    }

    pub fn deny_warnings(mut self, deny: bool) -> Self {
        self.deny_warnings = deny;
        self
    }

    pub fn build(self) -> Result<CedarEngine, CedarBuildError> {
        validate_enforcement(self.enforcement)?;

        let schema_source = self.schema.ok_or_else(|| {
            CedarBuildError::InvalidConfig("falta `schema(...)` no CedarEngineBuilder".to_string())
        })?;
        let policy_source = self.policies.ok_or_else(|| {
            CedarBuildError::InvalidConfig(
                "falta `policies(...)` no CedarEngineBuilder".to_string(),
            )
        })?;

        if let Some(ref tp) = self.tenant_profile_type {
            uid::entity_type_name(tp)?;
        }
        if let Some(ref up) = self.user_profile_type {
            uid::entity_type_name(up)?;
        }

        let snapshot = load_and_validate_snapshot(
            &schema_source,
            &policy_source,
            &self.limits,
            self.deny_warnings,
        )?;

        if let Enforcement::Shadow { .. } = self.enforcement {
            tracing::warn!(
                policy_hash = %snapshot.policy_hash,
                "vexrs-cedar iniciado em MODO SOMBRA (Enforcement::Shadow); decisões negativas do motor serão registradas sem bloquear"
            );
        }

        let max_cache = self
            .entity_cache_max_entries
            .unwrap_or(DEFAULT_ENTITY_CACHE_MAX_ENTRIES);

        Ok(CedarEngine {
            schema_source,
            policy_source,
            snapshot: RwLock::new(Arc::new(snapshot)),
            entity_provider: self.entity_provider,
            entity_cache: EntityCache::new(self.entity_cache_ttl, max_cache),
            limits: self.limits,
            tenant_profile_type: self.tenant_profile_type,
            user_profile_type: self.user_profile_type,
            default_resource_deny_as: self.default_resource_deny_as,
            resource_deny_as_by_method: self.resource_deny_as_by_method,
            enforcement: self.enforcement,
            deny_warnings: self.deny_warnings,
        })
    }
}

/// Motor de autorização Cedar em processo.
pub struct CedarEngine {
    schema_source: SchemaSource,
    policy_source: PolicySource,
    snapshot: RwLock<Arc<PolicySnapshot>>,
    entity_provider: Option<Arc<dyn EntityProvider>>,
    entity_cache: EntityCache,
    limits: EngineLimits,
    tenant_profile_type: Option<String>,
    user_profile_type: Option<String>,
    default_resource_deny_as: DenyAs,
    resource_deny_as_by_method: HashMap<String, DenyAs>,
    enforcement: Enforcement,
    deny_warnings: bool,
}

impl CedarEngine {
    pub fn builder() -> CedarEngineBuilder {
        CedarEngineBuilder::default()
    }

    /// Snapshot ativo no momento.
    pub fn snapshot(&self) -> Arc<PolicySnapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Hash SHA-256 (hex) do snapshot ativo.
    pub fn current_policy_hash(&self) -> String {
        self.snapshot().policy_hash.clone()
    }

    /// Invalida entradas do cache de entidades para `(entity_type, id)` neste processo.
    pub fn invalidate_entity(&self, entity_type: &str, id: &str) {
        self.entity_cache.invalidate_entity(entity_type, id);
    }

    /// Recarrega schema e políticas atomicamente; em falha, retém o snapshot anterior.
    pub fn reload(&self) -> Result<String, CedarBuildError> {
        let new_snapshot = match load_and_validate_snapshot(
            &self.schema_source,
            &self.policy_source,
            &self.limits,
            self.deny_warnings,
        ) {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(
                    event = "engine.reload_failed",
                    error = %err,
                    "falha ao recarregar políticas Cedar; snapshot anterior mantido"
                );
                return Err(err);
            }
        };

        let new_hash = new_snapshot.policy_hash.clone();
        let mut guard = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        *guard = Arc::new(new_snapshot);
        tracing::info!(
            event = "engine.reload_succeeded",
            policy_hash = %new_hash,
            "snapshot de políticas Cedar atualizado"
        );
        Ok(new_hash)
    }

    fn resolve_profile_refs(
        &self,
        state: &AuthorizedState,
        extras: &[ExtraEntity],
    ) -> Result<ProfileRefs, EngineError> {
        let mut refs = ProfileRefs::default();

        if let Some(ref tp_type) = self.tenant_profile_type {
            if let Ok(tenant) = state.tenant() {
                if let Some(found) = extras
                    .iter()
                    .find(|e| e.type_name == *tp_type && e.id == tenant.as_str())
                {
                    let euid = uid::make_uid_str(&found.type_name, &found.id)
                        .map_err(|e| EngineError::new(e.to_string()))?;
                    refs.tenant_profile = Some(euid);
                }
            }
        }

        if let Some(ref up_type) = self.user_profile_type {
            let actor_id: Option<&str> = match state {
                AuthorizedState::Tenant { actor, .. } => match actor {
                    vexrs_core::Actor::User(u) => Some(u.as_str()),
                    vexrs_core::Actor::ApiKey { id } => Some(id.as_str()),
                    vexrs_core::Actor::ResourceHolder { .. }
                    | vexrs_core::Actor::Service { .. } => None,
                },
                AuthorizedState::Organization { user, .. } | AuthorizedState::User { user } => {
                    Some(user.as_str())
                }
                AuthorizedState::Resource { .. } | AuthorizedState::Service { .. } => None,
            };
            if let Some(aid) = actor_id {
                if let Some(found) = extras
                    .iter()
                    .find(|e| e.type_name == *up_type && e.id == aid)
                {
                    let euid = uid::make_uid_str(&found.type_name, &found.id)
                        .map_err(|e| EngineError::new(e.to_string()))?;
                    refs.user_profile = Some(euid);
                }
            }
        }

        Ok(refs)
    }

    fn build_target_resource_entity(
        &self,
        resource_type: &str,
        resource_id: &str,
        attrs: &ResourceAttrs,
        scope_uid: &EntityUid,
        snapshot: &PolicySnapshot,
    ) -> Result<(EntityUid, Entity), EngineError> {
        let res_ty =
            uid::entity_type_name(resource_type).map_err(|e| EngineError::new(e.to_string()))?;
        if res_ty.namespace() == "Vexrs" || resource_type.starts_with("Vexrs::") {
            return Err(EngineError::new(
                "recurso de aplicação não pode usar o namespace fechado `Vexrs`",
            ));
        }
        if attrs.len() > self.limits.max_attrs_per_entity {
            return Err(EngineError::new("recurso excede max_attrs_per_entity"));
        }

        let mut cedar_attrs = HashMap::with_capacity(attrs.len());
        for (name, val) in attrs.iter() {
            if is_reserved_attr_name(name) {
                return Err(EngineError::new(format!(
                    "atributo reservado `{}` não permitido em `{}`",
                    name, resource_type
                )));
            }
            let av = AttrValue::from(val);
            cedar_attrs.insert(name.to_string(), av.to_restricted_expr(&self.limits)?);
        }

        let mut parents = HashSet::new();
        let allows_scope_parent = snapshot
            .schema
            .ancestors(&res_ty)
            .map(|mut it| it.any(|anc| anc == scope_uid.type_name()))
            .unwrap_or(false);
        if allows_scope_parent {
            parents.insert(scope_uid.clone());
        }

        let res_uid = uid::make_uid(&res_ty, resource_id);
        let entity = Entity::new(res_uid.clone(), cedar_attrs, parents)
            .map_err(|e| EngineError::new(format!("entidade de recurso inválida: {}", e)))?;
        Ok((res_uid, entity))
    }

    async fn evaluate_inner(&self, query: &EngineQuery) -> Result<EngineDecision, EngineError> {
        let extra_specs = if let Some(ref provider) = self.entity_provider {
            let ctx = ProviderContext::new(
                query.method(),
                query.state(),
                query.surface(),
                query.scope(),
            );
            if let Some(cached) = self.entity_cache.get(&ctx) {
                cached
            } else {
                let fetched = provider
                    .extra_entities(&ctx)
                    .await
                    .map_err(|e| EngineError::new(format!("erro no EntityProvider: {}", e)))?;
                self.entity_cache.insert(&ctx, fetched.clone());
                fetched
            }
        } else {
            Vec::new()
        };

        let resource = query
            .resource()
            .map(|r| (r.resource_type(), r.id(), r.attrs()));
        self.evaluate_sync(
            query.method(),
            query.state(),
            query.surface(),
            query.scope(),
            query.credential(),
            query.read_only(),
            query.request_time_secs(),
            query.stage(),
            resource,
            &extra_specs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_sync(
        &self,
        method: &str,
        state: &AuthorizedState,
        surface: Surface,
        scope: Scope,
        credential: EngineCredential,
        read_only: bool,
        request_time_secs: i64,
        stage: EngineQueryStage,
        resource: Option<(&str, &str, &ResourceAttrs)>,
        extra_specs: &[ExtraEntity],
    ) -> Result<EngineDecision, EngineError> {
        let snapshot = self.snapshot();
        let profile_refs = self.resolve_profile_refs(state, extra_specs)?;
        let mapped = map_authorized_state(state, &profile_refs)?;

        let mut entities_vec = mapped.entities;
        for spec in extra_specs {
            entities_vec.push(spec.to_cedar_entity(&self.limits)?);
        }

        let target_resource_uid = match stage {
            EngineQueryStage::Gate => mapped.scope_uid,
            EngineQueryStage::Resource => {
                let (res_type, res_id, res_attrs) = resource.ok_or_else(|| {
                    EngineError::new("recurso ausente em consulta do estágio RESOURCE")
                })?;
                let (res_uid, res_entity) = self.build_target_resource_entity(
                    res_type,
                    res_id,
                    res_attrs,
                    &mapped.scope_uid,
                    &snapshot,
                )?;
                entities_vec.push(res_entity);
                res_uid
            }
        };

        if entities_vec.len() > self.limits.max_entities {
            return Err(EngineError::new("número de entidades excede max_entities"));
        }

        // Deduplicação defensiva antes da checagem de profundidade/schema.
        let mut seen_uids: HashSet<EntityUid> = HashSet::with_capacity(entities_vec.len());
        for e in &entities_vec {
            if !seen_uids.insert(e.uid()) {
                return Err(EngineError::new(
                    "entidade duplicada no conjunto de decisão",
                ));
            }
        }

        check_hierarchy_depth(&entities_vec, self.limits.max_hierarchy_depth)?;

        let entities = Entities::from_entities(entities_vec, Some(&snapshot.schema))
            .map_err(|e| EngineError::new(format!("entidades inválidas para o schema: {}", e)))?;

        let context = Context::from_pairs([
            (
                "surface".to_string(),
                RestrictedExpression::new_string(surface.as_str().to_string()),
            ),
            (
                "scope".to_string(),
                RestrictedExpression::new_string(scope.as_str().to_string()),
            ),
            (
                "credential".to_string(),
                RestrictedExpression::new_string(credential.as_str().to_string()),
            ),
            (
                "read_only".to_string(),
                RestrictedExpression::new_bool(read_only),
            ),
            (
                "request_time".to_string(),
                RestrictedExpression::new_long(request_time_secs),
            ),
        ])
        .map_err(|e| EngineError::new(format!("contexto inválido: {}", e)))?;

        let action = uid::action_uid(method);
        let request = Request::new(
            mapped.principal_uid,
            action,
            target_resource_uid,
            context,
            Some(&snapshot.schema),
        )
        .map_err(|e| EngineError::new(format!("requisição Cedar inválida: {}", e)))?;

        let authorizer = Authorizer::new();
        let response = authorizer.is_authorized(&request, &snapshot.policies, &entities);

        // Regra de segurança central (§9.2, C-013):
        // Cedar ignora políticas que erram na avaliação; qualquer erro em diagnostics torna a decisão NEGAÇÃO.
        if response.diagnostics().errors().next().is_some() {
            return Err(EngineError::new(
                "erro de avaliação em política Cedar (falha fechada)",
            ));
        }

        let mut determining: Vec<String> = response
            .diagnostics()
            .reason()
            .map(|id| id.to_string())
            .collect();
        determining.sort();

        match response.decision() {
            Decision::Allow => Ok(EngineDecision::Allow { determining }),
            Decision::Deny => Ok(EngineDecision::Deny { determining }),
        }
    }

    /// Avalia uma simulação offline do motor para `vexrs explain --engine cedar`.
    pub fn explain_offline(
        &self,
        query: &OfflineExplainQuery,
    ) -> Result<EngineDecision, EngineError> {
        let now_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let resource = query
            .resource
            .as_ref()
            .map(|(ty, id, attrs)| (ty.as_str(), id.as_str(), attrs));
        self.evaluate_sync(
            &query.method,
            &query.state,
            query.surface,
            query.scope,
            query.credential,
            query.read_only,
            now_secs,
            query.stage,
            resource,
            &[],
        )
    }
}

/// Parâmetros simulados para diagnóstico offline via [`CedarEngine::explain_offline`].
#[derive(Debug, Clone)]
pub struct OfflineExplainQuery {
    pub method: String,
    pub state: AuthorizedState,
    pub surface: Surface,
    pub scope: Scope,
    pub credential: EngineCredential,
    pub read_only: bool,
    pub stage: EngineQueryStage,
    pub resource: Option<(String, String, ResourceAttrs)>,
}

impl AuthorizationEngine for CedarEngine {
    fn decide<'a>(
        &'a self,
        query: &'a EngineQuery,
    ) -> BoxFuture<'a, Result<EngineDecision, EngineError>> {
        Box::pin(async move {
            tokio::time::timeout(self.limits.decide_timeout, self.evaluate_inner(query))
                .await
                .map_err(|_| EngineError::new("timeout na decisão do motor Cedar"))?
        })
    }

    fn verify(&self, model: &PolicyModel) -> Result<(), Vec<Violation>> {
        if let Err(err) = validate_enforcement(self.enforcement) {
            return Err(vec![Violation {
                invariant: vexrs_policy::Invariant::I15,
                target: "vexrs-cedar".to_string(),
                message: err.to_string(),
            }]);
        }
        let snapshot = self.snapshot();
        verify_model_against_snapshot(&snapshot, model)
    }

    fn policy_hash(&self) -> Option<String> {
        Some(self.current_policy_hash())
    }

    fn enforcement(&self) -> EngineEnforcement {
        match self.enforcement {
            Enforcement::Enforce => EngineEnforcement::Enforce,
            Enforcement::Shadow { .. } => EngineEnforcement::Shadow,
        }
    }

    fn resource_deny_as(&self, method: &str) -> DenyAs {
        self.resource_deny_as_by_method
            .get(method)
            .copied()
            .unwrap_or(self.default_resource_deny_as)
    }
}
