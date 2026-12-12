//! # vexrs-outbox
//!
//! Opt-in transactional outbox for Vexrs (see `CONVENTIONS.md`).
//!
//! A mudança de dados e os eventos a despachar (webhook, e-mail, integração)
//! são gravados de forma atômica na mesma unidade transacional, e um worker
//! assíncrono despacha depois com retentativa, backoff e dead-letter.
//!
//! **Regra de segurança (`CONVENTIONS.md`):** credenciais (tokens Bearer,
//! `x-api-key`, `x-vexrs-token`, senhas, `client_secret`) **nunca** entram na outbox.

pub mod job;

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use vexrs_core::{Actor, AuthorizedState, OrganizationId, TenantId, UserId};
use vexrs_errors::VexrsError;

pub use job::{
    InMemoryReplayGuard, JobContext, JobError, JobKeyRing, JobVerifier, ReplayFailurePolicy,
    ReplayGuard, RevocationChecker, SignedJobContext, VerifiedJob, DEFAULT_JOB_TTL,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

vexrs_core::typed_id!(OutboxId);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxStatus {
    Pending,
    Dispatched,
    DeadLetter,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OutboxScope {
    Tenant {
        organization: OrganizationId,
        tenant: TenantId,
    },
    Organization {
        organization: OrganizationId,
    },
    User {
        user: UserId,
    },
    Resource {
        resource: String,
    },
    Service {
        name: String,
    },
}

impl From<&AuthorizedState> for OutboxScope {
    fn from(state: &AuthorizedState) -> Self {
        match state {
            AuthorizedState::Tenant {
                organization,
                tenant,
                ..
            } => OutboxScope::Tenant {
                organization: organization.clone(),
                tenant: tenant.clone(),
            },
            AuthorizedState::Organization { organization, .. } => OutboxScope::Organization {
                organization: organization.clone(),
            },
            AuthorizedState::User { user } => OutboxScope::User { user: user.clone() },
            AuthorizedState::Resource { resource } => OutboxScope::Resource {
                resource: resource.clone(),
            },
            AuthorizedState::Service { name } => OutboxScope::Service { name: name.clone() },
        }
    }
}

#[derive(Debug, thiserror::Error, VexrsError)]
pub enum OutboxError {
    #[error("payload da outbox rejeitado por conter padrão de credencial ({0})")]
    #[code(InvalidArgument)]
    #[public("evento de outbox rejeitado")]
    CredentialNotAllowed(&'static str),

    #[error("entrada inválida na outbox: {0}")]
    #[code(InvalidArgument)]
    #[public("evento de outbox inválido")]
    InvalidInput(&'static str),

    #[error("evento de outbox {0} não encontrado")]
    #[code(NotFound)]
    #[public("evento de outbox não encontrado")]
    NotFound(OutboxId),

    #[error("falha interna de persistência na outbox: {0}")]
    #[code(Internal)]
    Storage(String),
}

const FORBIDDEN_CREDENTIAL_MARKERS: [(&str, &str); 14] = [
    ("bearer ", "bearer token"),
    ("x-api-key", "x-api-key"),
    ("x-vexrs-token", "x-vexrs-token"),
    ("authorization:", "header authorization"),
    ("\"authorization\"", "campo authorization"),
    ("\"access_token\"", "campo access_token"),
    ("\"accesstoken\"", "campo accessToken"),
    ("\"refresh_token\"", "campo refresh_token"),
    ("\"refreshtoken\"", "campo refreshToken"),
    ("\"client_secret\"", "campo client_secret"),
    ("\"clientsecret\"", "campo clientSecret"),
    ("\"password\"", "campo password"),
    ("\"api_key\"", "campo api_key"),
    ("\"apikey\"", "campo apiKey"),
];

/// Rejeita payloads que aparentem carregar credenciais ou segredos (`CONVENTIONS.md`).
pub fn ensure_no_credentials(payload: &str) -> Result<(), OutboxError> {
    let lower = payload.to_ascii_lowercase();
    for (needle, label) in FORBIDDEN_CREDENTIAL_MARKERS {
        if lower.contains(needle) {
            return Err(OutboxError::CredentialNotAllowed(label));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOutboxEvent {
    scope: OutboxScope,
    on_behalf_of: Actor,
    topic: String,
    idempotency_key: String,
    payload: String,
    max_attempts: u32,
}

impl NewOutboxEvent {
    pub fn scope(&self) -> &OutboxScope {
        &self.scope
    }

    pub fn on_behalf_of(&self) -> &Actor {
        &self.on_behalf_of
    }

    pub fn topic(&self) -> &str {
        &self.topic
    }

    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    pub fn payload(&self) -> &str {
        &self.payload
    }

    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }
    pub fn new(
        scope: OutboxScope,
        on_behalf_of: Actor,
        topic: impl Into<String>,
        idempotency_key: impl Into<String>,
        payload: impl Into<String>,
    ) -> Result<Self, OutboxError> {
        let topic = topic.into();
        if topic.trim().is_empty() {
            return Err(OutboxError::InvalidInput("topic vazio"));
        }
        let idempotency_key = idempotency_key.into();
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(OutboxError::InvalidInput("idempotency_key inválida"));
        }
        let payload = payload.into();
        ensure_no_credentials(&payload)?;

        Ok(Self {
            scope,
            on_behalf_of,
            topic,
            idempotency_key,
            payload,
            max_attempts: 5,
        })
    }

    pub fn with_max_attempts(mut self, max_attempts: u32) -> Result<Self, OutboxError> {
        if max_attempts == 0 {
            return Err(OutboxError::InvalidInput("max_attempts deve ser >= 1"));
        }
        self.max_attempts = max_attempts;
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEvent {
    pub id: OutboxId,
    pub scope: OutboxScope,
    pub on_behalf_of: Actor,
    pub topic: String,
    pub idempotency_key: String,
    pub payload: String,
    pub status: OutboxStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    pub available_at: SystemTime,
    pub last_error: Option<String>,
}

pub trait OutboxStore: Send + Sync {
    fn enqueue<'a>(
        &'a self,
        event: NewOutboxEvent,
    ) -> BoxFuture<'a, Result<OutboxEvent, OutboxError>>;

    fn claim_pending<'a>(
        &'a self,
        now: SystemTime,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<OutboxEvent>, OutboxError>>;

    fn mark_dispatched<'a>(&'a self, id: &'a OutboxId) -> BoxFuture<'a, Result<(), OutboxError>>;

    fn mark_failed<'a>(
        &'a self,
        id: &'a OutboxId,
        reason: &'a str,
        retry_at: SystemTime,
    ) -> BoxFuture<'a, Result<(), OutboxError>>;
}

pub trait OutboxDispatcher: Send + Sync {
    fn dispatch<'a>(&'a self, event: &'a OutboxEvent) -> BoxFuture<'a, Result<(), String>>;
}

#[derive(Debug, Default, Clone)]
pub struct InMemoryOutboxStore {
    seq: Arc<AtomicU64>,
    events: Arc<Mutex<Vec<OutboxEvent>>>,
}

impl InMemoryOutboxStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs the domain operation and, only if it succeeds, records all outbox events
    /// within the same critical section. If the domain operation fails, no event is stored.
    pub fn commit_with<T, E, F>(&self, domain_op: F, events: Vec<NewOutboxEvent>) -> Result<T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let value = domain_op()?;
        for event in events {
            let _ = self.insert_locked(&mut guard, event, SystemTime::UNIX_EPOCH);
        }
        Ok(value)
    }

    fn insert_locked(
        &self,
        guard: &mut Vec<OutboxEvent>,
        event: NewOutboxEvent,
        available_at: SystemTime,
    ) -> OutboxEvent {
        if let Some(existing) = guard.iter().find(|e| {
            e.scope == event.scope
                && e.topic == event.topic
                && e.idempotency_key == event.idempotency_key
        }) {
            return existing.clone();
        }

        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        // Invariant: "outbox_<u64>" is 8..=27 ASCII alphanumeric/underscore characters, so validation cannot fail.
        let id = OutboxId::from_proto(&format!("outbox_{}", n)).expect("valid generated outbox id");
        let rec = OutboxEvent {
            id,
            scope: event.scope,
            on_behalf_of: event.on_behalf_of,
            topic: event.topic,
            idempotency_key: event.idempotency_key,
            payload: event.payload,
            status: OutboxStatus::Pending,
            attempts: 0,
            max_attempts: event.max_attempts,
            available_at,
            last_error: None,
        };
        guard.push(rec.clone());
        rec
    }

    pub fn all_events(&self) -> Vec<OutboxEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl OutboxStore for InMemoryOutboxStore {
    fn enqueue<'a>(
        &'a self,
        event: NewOutboxEvent,
    ) -> BoxFuture<'a, Result<OutboxEvent, OutboxError>> {
        Box::pin(async move {
            ensure_no_credentials(&event.payload)?;
            let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
            Ok(self.insert_locked(&mut guard, event, SystemTime::UNIX_EPOCH))
        })
    }

    fn claim_pending<'a>(
        &'a self,
        now: SystemTime,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<OutboxEvent>, OutboxError>> {
        Box::pin(async move {
            let guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for ev in guard.iter() {
                if out.len() >= limit {
                    break;
                }
                if ev.status == OutboxStatus::Pending && ev.available_at <= now {
                    out.push(ev.clone());
                }
            }
            Ok(out)
        })
    }

    fn mark_dispatched<'a>(&'a self, id: &'a OutboxId) -> BoxFuture<'a, Result<(), OutboxError>> {
        Box::pin(async move {
            let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
            let ev = guard
                .iter_mut()
                .find(|e| &e.id == id)
                .ok_or_else(|| OutboxError::NotFound(id.clone()))?;
            ev.status = OutboxStatus::Dispatched;
            ev.attempts = ev.attempts.saturating_add(1);
            ev.last_error = None;
            Ok(())
        })
    }

    fn mark_failed<'a>(
        &'a self,
        id: &'a OutboxId,
        reason: &'a str,
        retry_at: SystemTime,
    ) -> BoxFuture<'a, Result<(), OutboxError>> {
        Box::pin(async move {
            let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
            let ev = guard
                .iter_mut()
                .find(|e| &e.id == id)
                .ok_or_else(|| OutboxError::NotFound(id.clone()))?;
            ev.attempts = ev.attempts.saturating_add(1);
            ev.last_error = Some(reason.to_string());
            ev.available_at = retry_at;
            if ev.attempts >= ev.max_attempts {
                ev.status = OutboxStatus::DeadLetter;
            }
            Ok(())
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DispatchReport {
    pub claimed: usize,
    pub dispatched: usize,
    pub retried: usize,
    pub dead_lettered: usize,
}

pub struct OutboxWorker<S, D> {
    store: Arc<S>,
    dispatcher: Arc<D>,
    batch_size: usize,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl<S, D> OutboxWorker<S, D>
where
    S: OutboxStore,
    D: OutboxDispatcher,
{
    pub fn new(store: Arc<S>, dispatcher: Arc<D>) -> Self {
        Self {
            store,
            dispatcher,
            batch_size: 50,
            base_backoff: Duration::from_secs(5),
            max_backoff: Duration::from_secs(300),
        }
    }

    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.max(1);
        self
    }

    pub fn with_backoff(mut self, base: Duration, max: Duration) -> Self {
        self.base_backoff = base;
        self.max_backoff = max.max(base);
        self
    }

    fn next_retry_delay(&self, completed_failures: u32) -> Duration {
        let shift = completed_failures.min(16);
        let factor = 1u32 << shift;
        self.base_backoff
            .checked_mul(factor)
            .unwrap_or(self.max_backoff)
            .min(self.max_backoff)
    }

    pub async fn run_once(&self, now: SystemTime) -> Result<DispatchReport, OutboxError> {
        let batch = self.store.claim_pending(now, self.batch_size).await?;
        let mut report = DispatchReport {
            claimed: batch.len(),
            ..DispatchReport::default()
        };
        let mut seen_ids = HashSet::new();

        for ev in batch {
            if !seen_ids.insert(ev.id.clone()) {
                continue;
            }
            match self.dispatcher.dispatch(&ev).await {
                Ok(()) => {
                    self.store.mark_dispatched(&ev.id).await?;
                    report.dispatched += 1;
                }
                Err(err) => {
                    let next_attempts = ev.attempts.saturating_add(1);
                    let delay = self.next_retry_delay(ev.attempts);
                    let retry_at = now + delay;
                    self.store.mark_failed(&ev.id, &err, retry_at).await?;
                    if next_attempts >= ev.max_attempts {
                        report.dead_lettered += 1;
                    } else {
                        report.retried += 1;
                    }
                }
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use vexrs_core::Role;

    fn sample_state() -> AuthorizedState {
        AuthorizedState::Tenant {
            tenant: TenantId::from_proto("prod").unwrap(),
            organization: OrganizationId::from_proto("acme").unwrap(),
            actor: Actor::User(UserId::from_proto("ana").unwrap()),
            role: Role::Member,
        }
    }

    fn sample_event(key: &str, payload: &str) -> Result<NewOutboxEvent, OutboxError> {
        let state = sample_state();
        NewOutboxEvent::new(
            OutboxScope::from(&state),
            state.actor(),
            "widget.created",
            key,
            payload,
        )
    }

    #[test]
    fn atomic_commit_persists_domain_and_outbox_together_and_rolls_back_on_error() {
        let outbox = InMemoryOutboxStore::new();
        let db = Arc::new(Mutex::new(Vec::<String>::new()));

        // Falha no domínio não pode gravar evento na outbox.
        let ev_fail = sample_event("idem_01", r#"{"widget_id":"w1"}"#).unwrap();
        let res: Result<(), &'static str> =
            outbox.commit_with(|| Err("erro de validação"), vec![ev_fail]);
        assert!(res.is_err());
        assert!(outbox.all_events().is_empty());

        // Sucesso grava domínio e outbox juntos.
        let db_ok = db.clone();
        let ev_ok = sample_event("idem_02", r#"{"widget_id":"w2"}"#).unwrap();
        outbox
            .commit_with(
                move || -> Result<(), &'static str> {
                    db_ok.lock().unwrap().push("w2".to_string());
                    Ok(())
                },
                vec![ev_ok],
            )
            .unwrap();

        assert_eq!(db.lock().unwrap().as_slice(), &["w2"]);
        let events = outbox.all_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, OutboxStatus::Pending);
        assert_eq!(events[0].topic, "widget.created");
    }

    #[test]
    fn rejects_credentials_and_secret_patterns_in_payload() {
        let err = sample_event("idem_bad_1", r#"{"auth":"Bearer eyJhbGciOi..."}"#).unwrap_err();
        assert!(matches!(err, OutboxError::CredentialNotAllowed(_)));

        let err = sample_event("idem_bad_2", r#"{"x-api-key":"key_123"}"#).unwrap_err();
        assert!(matches!(err, OutboxError::CredentialNotAllowed(_)));

        let err = sample_event("idem_bad_3", r#"{"clientSecret":"s3cr3t"}"#).unwrap_err();
        assert!(matches!(err, OutboxError::CredentialNotAllowed(_)));

        // Mensagem de domínio legítima sem credencial passa.
        assert!(sample_event("idem_good", r#"{"widget_id":"w1","title":"Aviso"}"#).is_ok());
    }

    #[tokio::test]
    async fn idempotency_key_deduplicates_duplicate_enqueue_within_scope() {
        let store = InMemoryOutboxStore::new();
        let first = store
            .enqueue(sample_event("idem_dup", r#"{"n":1}"#).unwrap())
            .await
            .unwrap();
        let second = store
            .enqueue(sample_event("idem_dup", r#"{"n":1}"#).unwrap())
            .await
            .unwrap();

        assert_eq!(first.id, second.id);
        assert_eq!(store.all_events().len(), 1);
    }

    struct FlakyDispatcher {
        calls: AtomicUsize,
        fail_until: usize,
    }

    impl OutboxDispatcher for FlakyDispatcher {
        fn dispatch<'a>(&'a self, _event: &'a OutboxEvent) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= self.fail_until {
                    Err(format!("falha transitória #{}", n))
                } else {
                    Ok(())
                }
            })
        }
    }

    #[tokio::test]
    async fn worker_handles_retry_backoff_success_and_dead_letter() {
        let store = Arc::new(InMemoryOutboxStore::new());
        let ev = sample_event("idem_retry", r#"{"widget_id":"w9"}"#)
            .unwrap()
            .with_max_attempts(3)
            .unwrap();
        store.enqueue(ev).await.unwrap();

        let dispatcher = Arc::new(FlakyDispatcher {
            calls: AtomicUsize::new(0),
            fail_until: 1,
        });
        let worker = OutboxWorker::new(store.clone(), dispatcher)
            .with_backoff(Duration::from_secs(10), Duration::from_secs(60));

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let r1 = worker.run_once(t0).await.unwrap();
        assert_eq!(r1.retried, 1);
        assert_eq!(r1.dispatched, 0);

        // Antes do backoff vencer, nada é pego.
        let r_early = worker.run_once(t0 + Duration::from_secs(5)).await.unwrap();
        assert_eq!(r_early.claimed, 0);

        // Após o backoff, o despacho sucede.
        let r2 = worker.run_once(t0 + Duration::from_secs(10)).await.unwrap();
        assert_eq!(r2.dispatched, 1);
        assert_eq!(store.all_events()[0].status, OutboxStatus::Dispatched);

        // Evento que estoura max_attempts vai para DeadLetter.
        let store2 = Arc::new(InMemoryOutboxStore::new());
        let ev2 = sample_event("idem_dlq", r#"{"widget_id":"w10"}"#)
            .unwrap()
            .with_max_attempts(2)
            .unwrap();
        store2.enqueue(ev2).await.unwrap();
        let always_fail = Arc::new(FlakyDispatcher {
            calls: AtomicUsize::new(0),
            fail_until: 99,
        });
        let w2 = OutboxWorker::new(store2.clone(), always_fail)
            .with_backoff(Duration::from_secs(1), Duration::from_secs(10));

        let _ = w2.run_once(t0).await.unwrap();
        let final_rep = w2.run_once(t0 + Duration::from_secs(2)).await.unwrap();
        assert_eq!(final_rep.dead_lettered, 1);
        assert_eq!(store2.all_events()[0].status, OutboxStatus::DeadLetter);
    }

    #[tokio::test]
    async fn outbox_store_recovers_from_poisoned_mutex() {
        let store = InMemoryOutboxStore::new();
        let ev = sample_event("idem_poison", r#"{"widget_id":"w11"}"#).unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = store.commit_with::<(), (), _>(|| panic!("boom"), vec![ev.clone()]);
        }));

        assert!(store.all_events().is_empty());
        let saved = store.enqueue(ev).await.unwrap();
        assert_eq!(store.all_events().len(), 1);
        assert_eq!(
            store
                .claim_pending(SystemTime::UNIX_EPOCH, 10)
                .await
                .unwrap()
                .len(),
            1
        );
        store.mark_dispatched(&saved.id).await.unwrap();
    }
}
