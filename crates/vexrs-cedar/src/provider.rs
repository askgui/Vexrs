//! Provedores de entidades (`EntityProvider`), cache com TTL e validação de atributos.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cedar_policy::{Entity, EntityUid, RestrictedExpression};
use vexrs_core::AuthorizedState;
use vexrs_policy::{Scope, Surface};
use vexrs_server::{BoxFuture, EngineError, ResourceAttrValue};

use crate::error::ProviderError;
use crate::limits::EngineLimits;
use crate::uid;

pub const DEFAULT_ENTITY_CACHE_MAX_ENTRIES: usize = 10_000;

/// Valor tipado de atributo para entidades Cedar (sem parsing de expressão livre).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue {
    String(String),
    Long(i64),
    Bool(bool),
    EntityRef { type_name: String, id: String },
    Set(Vec<AttrValue>),
    Record(BTreeMap<String, AttrValue>),
}

impl AttrValue {
    pub fn to_restricted_expr(
        &self,
        limits: &EngineLimits,
    ) -> Result<RestrictedExpression, EngineError> {
        match self {
            AttrValue::String(s) => {
                if s.len() > limits.max_attr_string_bytes {
                    return Err(EngineError::new(
                        "atributo string excede max_attr_string_bytes",
                    ));
                }
                Ok(RestrictedExpression::new_string(s.clone()))
            }
            AttrValue::Long(n) => Ok(RestrictedExpression::new_long(*n)),
            AttrValue::Bool(b) => Ok(RestrictedExpression::new_bool(*b)),
            AttrValue::EntityRef { type_name, id } => {
                let target_uid = uid::make_uid_str(type_name, id)
                    .map_err(|e| EngineError::new(e.to_string()))?;
                Ok(RestrictedExpression::new_entity_uid(target_uid))
            }
            AttrValue::Set(items) => {
                if items.len() > limits.max_set_elements {
                    return Err(EngineError::new("conjunto excede max_set_elements"));
                }
                let mut exprs = Vec::with_capacity(items.len());
                for item in items {
                    exprs.push(item.to_restricted_expr(limits)?);
                }
                Ok(RestrictedExpression::new_set(exprs))
            }
            AttrValue::Record(fields) => {
                if fields.len() > limits.max_attrs_per_entity {
                    return Err(EngineError::new("record excede max_attrs_per_entity"));
                }
                let mut pairs = Vec::with_capacity(fields.len());
                for (k, v) in fields {
                    if is_reserved_attr_name(k) {
                        return Err(EngineError::new(format!(
                            "atributo reservado `{}` não permitido",
                            k
                        )));
                    }
                    pairs.push((k.clone(), v.to_restricted_expr(limits)?));
                }
                RestrictedExpression::new_record(pairs)
                    .map_err(|e| EngineError::new(format!("record inválido: {}", e)))
            }
        }
    }
}

/// Nomes reservados pelo Vexrs que não podem ser usados como atributos de aplicação.
pub fn is_reserved_attr_name(name: &str) -> bool {
    name == "tenant" || name == "organization" || name.starts_with("vexrs_")
}

impl From<&ResourceAttrValue> for AttrValue {
    fn from(v: &ResourceAttrValue) -> Self {
        match v {
            ResourceAttrValue::String(s) => AttrValue::String(s.clone()),
            ResourceAttrValue::Long(n) => AttrValue::Long(*n),
            ResourceAttrValue::Bool(b) => AttrValue::Bool(*b),
            ResourceAttrValue::EntityRef { type_name, id } => AttrValue::EntityRef {
                type_name: type_name.clone(),
                id: id.clone(),
            },
            ResourceAttrValue::Set(items) => {
                AttrValue::Set(items.iter().map(AttrValue::from).collect())
            }
            ResourceAttrValue::Record(fields) => AttrValue::Record(
                fields
                    .iter()
                    .map(|(k, fv)| (k.clone(), AttrValue::from(fv)))
                    .collect(),
            ),
        }
    }
}

/// Entidade adicional fornecida por um [`EntityProvider`] para uma decisão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraEntity {
    pub type_name: String,
    pub id: String,
    pub attrs: BTreeMap<String, AttrValue>,
    pub parents: Vec<(String, String)>,
}

impl ExtraEntity {
    pub fn new(type_name: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            type_name: type_name.into(),
            id: id.into(),
            attrs: BTreeMap::new(),
            parents: Vec::new(),
        }
    }

    pub fn attr(mut self, name: impl Into<String>, value: AttrValue) -> Self {
        self.attrs.insert(name.into(), value);
        self
    }

    pub fn parent(mut self, type_name: impl Into<String>, id: impl Into<String>) -> Self {
        self.parents.push((type_name.into(), id.into()));
        self
    }

    pub fn to_cedar_entity(&self, limits: &EngineLimits) -> Result<Entity, EngineError> {
        let ty =
            uid::entity_type_name(&self.type_name).map_err(|e| EngineError::new(e.to_string()))?;
        if ty.namespace() == "Vexrs" || self.type_name.starts_with("Vexrs::") {
            return Err(EngineError::new(
                "EntityProvider não pode emitir entidades no namespace fechado `Vexrs`",
            ));
        }
        if self.attrs.len() > limits.max_attrs_per_entity {
            return Err(EngineError::new("entidade excede max_attrs_per_entity"));
        }

        let euid = uid::make_uid(&ty, &self.id);
        let mut cedar_attrs = HashMap::with_capacity(self.attrs.len());
        for (k, v) in &self.attrs {
            if is_reserved_attr_name(k) {
                return Err(EngineError::new(format!(
                    "atributo reservado `{}` não permitido em `{}`",
                    k, self.type_name
                )));
            }
            cedar_attrs.insert(k.clone(), v.to_restricted_expr(limits)?);
        }

        let mut parents = HashSet::with_capacity(self.parents.len());
        for (p_ty, p_id) in &self.parents {
            let p_uid =
                uid::make_uid_str(p_ty, p_id).map_err(|e| EngineError::new(e.to_string()))?;
            parents.insert(p_uid);
        }

        Entity::new(euid, cedar_attrs, parents)
            .map_err(|e| EngineError::new(format!("entidade extra inválida: {}", e)))
    }
}

/// Visão somente leitura do principal e escopo entregue ao [`EntityProvider`] (nunca o corpo).
#[derive(Debug, Clone)]
pub struct ProviderContext<'a> {
    method: &'a str,
    state: &'a AuthorizedState,
    surface: Surface,
    scope: Scope,
}

impl<'a> ProviderContext<'a> {
    pub(crate) fn new(
        method: &'a str,
        state: &'a AuthorizedState,
        surface: Surface,
        scope: Scope,
    ) -> Self {
        Self {
            method,
            state,
            surface,
            scope,
        }
    }

    pub fn method(&self) -> &str {
        self.method
    }

    pub fn state(&self) -> &AuthorizedState {
        self.state
    }

    pub fn surface(&self) -> Surface {
        self.surface
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }
}

/// Completa o conjunto de entidades de uma decisão com dados resolvidos no servidor.
pub trait EntityProvider: Send + Sync {
    fn extra_entities<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<ExtraEntity>, ProviderError>>;
}

/// Verifica a profundidade máxima da hierarquia entre todas as entidades de uma decisão.
pub fn check_hierarchy_depth(entities: &[Entity], max_depth: usize) -> Result<(), EngineError> {
    let mut parent_map: HashMap<EntityUid, Vec<EntityUid>> = HashMap::with_capacity(entities.len());
    for e in entities {
        let parents: Vec<EntityUid> = e
            .as_ref()
            .ancestors()
            .map(|u| EntityUid::from(u.clone()))
            .collect();
        parent_map.insert(e.uid(), parents);
    }

    fn dfs(
        uid: &EntityUid,
        parent_map: &HashMap<EntityUid, Vec<EntityUid>>,
        visiting: &mut HashSet<EntityUid>,
        memo: &mut HashMap<EntityUid, usize>,
        max_depth: usize,
    ) -> Result<usize, EngineError> {
        if let Some(&d) = memo.get(uid) {
            return Ok(d);
        }
        if !visiting.insert(uid.clone()) {
            return Err(EngineError::new("ciclo na hierarquia de entidades"));
        }
        let mut best = 0usize;
        if let Some(parents) = parent_map.get(uid) {
            for p in parents {
                if p == uid {
                    continue;
                }
                let pd = 1 + dfs(p, parent_map, visiting, memo, max_depth)?;
                if pd > max_depth {
                    return Err(EngineError::new(
                        "profundidade da hierarquia excede max_hierarchy_depth",
                    ));
                }
                best = best.max(pd);
            }
        }
        visiting.remove(uid);
        memo.insert(uid.clone(), best);
        Ok(best)
    }

    let mut visiting = HashSet::new();
    let mut memo = HashMap::new();
    for e in entities {
        let d = dfs(&e.uid(), &parent_map, &mut visiting, &mut memo, max_depth)?;
        if d > max_depth {
            return Err(EngineError::new(
                "profundidade da hierarquia excede max_hierarchy_depth",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    method: String,
    state_kind: &'static str,
    actor_key: String,
    tenant_key: Option<String>,
    org_key: Option<String>,
}

impl CacheKey {
    fn from_ctx(ctx: &ProviderContext<'_>) -> Self {
        let actor_key = format!("{:?}", ctx.state().actor());
        let tenant_key = ctx.state().tenant().ok().map(|t| t.as_str().to_string());
        let org_key = ctx
            .state()
            .organization()
            .ok()
            .map(|o| o.as_str().to_string());
        Self {
            method: ctx.method().to_string(),
            state_kind: ctx.state().kind(),
            actor_key,
            tenant_key,
            org_key,
        }
    }
}

struct CachedEntry {
    entities: Vec<ExtraEntity>,
    expires_at: Instant,
    seq: u64,
}

/// Cache em memória opcional por processo (TTL padrão = 0, desligado).
pub(crate) struct EntityCache {
    ttl: Duration,
    max_entries: usize,
    state: Mutex<(HashMap<CacheKey, CachedEntry>, u64)>,
}

impl EntityCache {
    pub(crate) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            state: Mutex::new((HashMap::new(), 0)),
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        !self.ttl.is_zero()
    }

    pub(crate) fn get(&self, ctx: &ProviderContext<'_>) -> Option<Vec<ExtraEntity>> {
        if !self.is_enabled() {
            return None;
        }
        let key = CacheKey::from_ctx(ctx);
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|e| {
            let mut inner = e.into_inner();
            inner.0.clear();
            inner
        });
        if let Some(entry) = guard.0.get(&key) {
            if now < entry.expires_at {
                return Some(entry.entities.clone());
            }
        }
        guard.0.remove(&key);
        None
    }

    pub(crate) fn insert(&self, ctx: &ProviderContext<'_>, entities: Vec<ExtraEntity>) {
        if !self.is_enabled() {
            return;
        }
        let key = CacheKey::from_ctx(ctx);
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|e| {
            let mut inner = e.into_inner();
            inner.0.clear();
            inner
        });
        guard.1 = guard.1.wrapping_add(1);
        let seq = guard.1;

        if !guard.0.contains_key(&key) && guard.0.len() >= self.max_entries {
            guard.0.retain(|_, v| now < v.expires_at);
            if guard.0.len() >= self.max_entries {
                if let Some(oldest_key) = guard
                    .0
                    .iter()
                    .min_by_key(|(_, v)| v.seq)
                    .map(|(k, _)| k.clone())
                {
                    guard.0.remove(&oldest_key);
                }
            }
        }

        guard.0.insert(
            key,
            CachedEntry {
                entities,
                expires_at: now + self.ttl,
                seq,
            },
        );
    }

    pub(crate) fn invalidate_entity(&self, entity_type: &str, id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| {
            let mut inner = e.into_inner();
            inner.0.clear();
            inner
        });
        guard.0.retain(|_, entry| {
            !entry
                .entities
                .iter()
                .any(|e| e.type_name == entity_type && e.id == id)
        });
    }
}
