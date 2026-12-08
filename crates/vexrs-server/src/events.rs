//! Structured security decision events (`authorization.decision`).
//!
//! Cada decisão do portão gera um [`SecurityEvent`] com `reason_code` interno estável.
//! Regra: eventos **nunca** contêm tokens, chaves, senhas ou corpo da requisição.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vexrs_core::{Actor, AuthorizedState};
use vexrs_policy::{MinRole, Scope, Surface};

use crate::store_bounds::{evict_to_fit, DEFAULT_MAX_ENTRIES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    Unauthenticated,
    CredentialConflict,
    NotAMember,
    InsufficientRole,
    ApiKeyDenied,
    SurfaceMismatch,
    RateLimited,
    ClientIpUnavailable,
    IdempotencyConflict,
    IdempotencyResponseTooLarge,
    StoreUnavailable,
    PolicyMissing,
    EngineDenied,
    EngineError,
    EngineNotConsulted,
}

impl ReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ReasonCode::Unauthenticated => "UNAUTHENTICATED",
            ReasonCode::CredentialConflict => "CREDENTIAL_CONFLICT",
            ReasonCode::NotAMember => "NOT_A_MEMBER",
            ReasonCode::InsufficientRole => "INSUFFICIENT_ROLE",
            ReasonCode::ApiKeyDenied => "API_KEY_DENIED",
            ReasonCode::SurfaceMismatch => "SURFACE_MISMATCH",
            ReasonCode::RateLimited => "RATE_LIMITED",
            ReasonCode::ClientIpUnavailable => "CLIENT_IP_UNAVAILABLE",
            ReasonCode::IdempotencyConflict => "IDEMPOTENCY_CONFLICT",
            ReasonCode::IdempotencyResponseTooLarge => "IDEMPOTENCY_RESPONSE_TOO_LARGE",
            ReasonCode::StoreUnavailable => "STORE_UNAVAILABLE",
            ReasonCode::PolicyMissing => "POLICY_MISSING",
            ReasonCode::EngineDenied => "ENGINE_DENIED",
            ReasonCode::EngineError => "ENGINE_ERROR",
            ReasonCode::EngineNotConsulted => "ENGINE_NOT_CONSULTED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    pub decision: Decision,
    pub reason_code: Option<ReasonCode>,
    pub layer: &'static str,
    pub method: String,
    pub surface: Option<Surface>,
    pub scope: Option<Scope>,
    pub required_role: Option<MinRole>,
    pub actor_kind: Option<&'static str>,
    pub actor_id: Option<String>,
    pub tenant_id: Option<String>,
    pub trace_id: Option<String>,
    pub engine_policy_hash: Option<String>,
    pub engine_determining_policies: Vec<String>,
}

impl SecurityEvent {
    /// Preenche `actor_kind`, `actor_id` e `tenant_id` a partir do estado autorizado (apenas IDs opacos).
    pub fn with_state(mut self, state: &AuthorizedState) -> Self {
        let actor = state.actor();
        let (kind, id) = match &actor {
            Actor::User(u) => ("User", u.as_str().to_string()),
            Actor::ApiKey { id } => ("ApiKey", id.clone()),
            Actor::ResourceHolder { resource } => ("ResourceHolder", resource.clone()),
            Actor::Service { name } => ("Service", name.clone()),
        };
        self.actor_kind = Some(kind);
        self.actor_id = Some(id);
        self.tenant_id = state.tenant().ok().map(|t| t.as_str().to_string());
        self
    }
}

pub trait SecurityEventSink: Send + Sync {
    fn emit(&self, event: &SecurityEvent);
}

/// Sink padrão: emite eventos estruturados via `tracing`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingSecurityEventSink;

impl SecurityEventSink for TracingSecurityEventSink {
    fn emit(&self, event: &SecurityEvent) {
        match event.decision {
            Decision::Deny => tracing::warn!(
                event = "authorization.decision",
                decision = event.decision.as_str(),
                reason_code = event.reason_code.map(ReasonCode::as_str).unwrap_or(""),
                layer = event.layer,
                method = %event.method,
                surface = event.surface.map(Surface::as_str).unwrap_or(""),
                scope = event.scope.map(Scope::as_str).unwrap_or(""),
                required_role = event.required_role.map(MinRole::as_str).unwrap_or(""),
                actor_kind = event.actor_kind.unwrap_or(""),
                actor_id = event.actor_id.as_deref().unwrap_or(""),
                tenant_id = event.tenant_id.as_deref().unwrap_or(""),
                trace_id = event.trace_id.as_deref().unwrap_or(""),
                engine_policy_hash = event.engine_policy_hash.as_deref().unwrap_or(""),
                engine_determining_policies = ?event.engine_determining_policies,
                "requisição negada pelo portão"
            ),
            Decision::Allow => tracing::info!(
                event = "authorization.decision",
                decision = event.decision.as_str(),
                layer = event.layer,
                method = %event.method,
                surface = event.surface.map(Surface::as_str).unwrap_or(""),
                scope = event.scope.map(Scope::as_str).unwrap_or(""),
                actor_kind = event.actor_kind.unwrap_or(""),
                actor_id = event.actor_id.as_deref().unwrap_or(""),
                tenant_id = event.tenant_id.as_deref().unwrap_or(""),
                trace_id = event.trace_id.as_deref().unwrap_or(""),
                engine_policy_hash = event.engine_policy_hash.as_deref().unwrap_or(""),
                engine_determining_policies = ?event.engine_determining_policies,
                "requisição autorizada pelo portão"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DenyBurstKey {
    method: String,
    reason_code: Option<ReasonCode>,
    actor_id: Option<String>,
}

struct BurstBucket {
    window_start: Instant,
    emitted: usize,
    seq: u64,
}

struct BurstMap {
    map: HashMap<DenyBurstKey, BurstBucket>,
    next_seq: u64,
}

impl BurstMap {
    fn next_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }
}

/// Wrapper that samples identical `Deny` bursts to avoid log flooding under attack.
pub struct SamplingSecurityEventSink {
    inner: Arc<dyn SecurityEventSink>,
    burst_limit: usize,
    window: Duration,
    max_buckets: usize,
    buckets: Mutex<BurstMap>,
}

impl SamplingSecurityEventSink {
    pub fn new(inner: Arc<dyn SecurityEventSink>, burst_limit: usize, window: Duration) -> Self {
        Self {
            inner,
            burst_limit: burst_limit.max(1),
            window,
            max_buckets: DEFAULT_MAX_ENTRIES,
            buckets: Mutex::new(BurstMap {
                map: HashMap::new(),
                next_seq: 0,
            }),
        }
    }

    pub fn should_emit(&self, event: &SecurityEvent, now: Instant) -> bool {
        if event.decision == Decision::Allow {
            return true;
        }
        let key = DenyBurstKey {
            method: event.method.clone(),
            reason_code: event.reason_code,
            actor_id: event.actor_id.clone(),
        };
        let mut state = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let seq = state.next_seq();
        if !state.map.contains_key(&key) {
            evict_to_fit(
                &mut state.map,
                self.max_buckets,
                |b| now.duration_since(b.window_start) < self.window,
                |b| (0, b.seq),
            );
        }
        let entry = state.map.entry(key).or_insert_with(|| BurstBucket {
            window_start: now,
            emitted: 0,
            seq,
        });
        entry.seq = seq;
        if now.duration_since(entry.window_start) >= self.window {
            entry.window_start = now;
            entry.emitted = 0;
        }
        if entry.emitted < self.burst_limit {
            entry.emitted += 1;
            true
        } else {
            false
        }
    }
}

impl SecurityEventSink for SamplingSecurityEventSink {
    fn emit(&self, event: &SecurityEvent) {
        if self.should_emit(event, Instant::now()) {
            self.inner.emit(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CountSink(Mutex<Vec<SecurityEvent>>);
    impl SecurityEventSink for CountSink {
        fn emit(&self, event: &SecurityEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    fn sample_deny(actor: &str) -> SecurityEvent {
        SecurityEvent {
            decision: Decision::Deny,
            reason_code: Some(ReasonCode::InsufficientRole),
            layer: "policy",
            method: "/svc/Delete".to_string(),
            surface: Some(Surface::Api),
            scope: Some(Scope::Tenant),
            required_role: Some(MinRole::AdminRole),
            actor_kind: Some("User"),
            actor_id: Some(actor.to_string()),
            tenant_id: Some("ten_1".to_string()),
            trace_id: None,
            engine_policy_hash: None,
            engine_determining_policies: Vec::new(),
        }
    }

    #[test]
    fn sampling_sink_limits_identical_deny_burst_within_window() {
        let sink = Arc::new(CountSink(Mutex::new(Vec::new())));
        let sampler = SamplingSecurityEventSink::new(sink.clone(), 2, Duration::from_secs(10));
        let t0 = Instant::now();

        let ev = sample_deny("usr_1");
        assert!(sampler.should_emit(&ev, t0));
        assert!(sampler.should_emit(&ev, t0 + Duration::from_secs(1)));
        assert!(!sampler.should_emit(&ev, t0 + Duration::from_secs(2)));

        // Ator diferente não é suprimido pelo balde de usr_1.
        assert!(sampler.should_emit(&sample_deny("usr_2"), t0 + Duration::from_secs(2)));

        // Após a janela expirar, volta a emitir.
        assert!(sampler.should_emit(&ev, t0 + Duration::from_secs(11)));
    }

    #[test]
    fn sampling_sink_recovers_from_poisoned_mutex() {
        let sink = Arc::new(CountSink(Mutex::new(Vec::new())));
        let sampler = Arc::new(SamplingSecurityEventSink::new(
            sink,
            2,
            Duration::from_secs(10),
        ));
        let cloned = sampler.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.buckets.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        assert!(sampler.should_emit(&sample_deny("usr_1"), Instant::now()));
    }
}
