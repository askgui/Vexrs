//! Propagação do contexto de segurança para jobs (`JobContext`, spec §7.13, ADR-024).
//!
//! **Experimental:** criptografia própria; não usar em produção até H1.2 (veja `docs/HARDENING.md` H1).
//!
//! Regras implementadas:
//! - Credenciais reais (`Bearer`, `x-api-key`) nunca entram em `JobContext`.
//! - O worker autentica-se como `Actor::Service`, *em nome de* `on_behalf_of`.
//! - Assinatura HMAC-SHA256 canônica com `key_id` rotacionável (`JobKeyRing`).
//! - TTL padrão de 15 minutos (`DEFAULT_JOB_TTL`).
//! - Revogação de usuário opcional via trait `RevocationChecker`.
//! - Delegação encadeada negada por padrão (`max_delegation_depth = 0`).
//! - Apenas `verify*` produz [`VerifiedJob`] e libera [`VerifiedJob::tenant_scope`].

use std::collections::HashMap;
use std::fmt;
use std::fmt::Write as _;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, TenantScope, UserId};
use vexrs_errors::VexrsError;

use crate::{ensure_no_credentials, OutboxScope};

/// TTL padrão de um `JobContext` (ADR-024): 15 minutos.
pub const DEFAULT_JOB_TTL: Duration = Duration::from_secs(15 * 60);
/// Tamanho máximo aceito para o envelope codificado antes de qualquer alocação (H1.5).
pub const MAX_ENVELOPE_LEN: usize = 2048;
/// Tolerância padrão de relógio para `issued_at` no futuro (H1.5): 30 segundos.
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(30);
/// Tamanho mínimo recomendado para chaves HMAC-SHA256 (H1.5): 32 bytes.
pub const MIN_HMAC_KEY_LEN: usize = 32;

#[derive(Debug, thiserror::Error, VexrsError)]
pub enum JobError {
    #[error("job context inválido: {0}")]
    #[code(InvalidArgument)]
    #[public("contexto de job inválido")]
    InvalidInput(&'static str),

    #[error("chave de assinatura `{0}` desconhecida ou rotacionada")]
    #[code(Unauthenticated)]
    #[public("contexto de job inválido")]
    UnknownKey(String),

    #[error("assinatura do JobContext inválida ou adulterada")]
    #[code(Unauthenticated)]
    #[public("contexto de job inválido")]
    InvalidSignature,

    #[error("JobContext expirado")]
    #[code(FailedPrecondition)]
    #[public("contexto de job expirado")]
    Expired,

    #[error("purpose `{actual}` incompatível com esperado `{expected}`")]
    #[code(PermissionDenied)]
    #[public("operação não permitida para este job")]
    PurposeMismatch { expected: String, actual: String },

    #[error("ator original `{0}` revogado após enfileiramento")]
    #[code(PermissionDenied)]
    #[public("autorização do job revogada")]
    ActorRevoked(String),

    #[error("delegação encadeada de job negada (profundidade {depth} >= limite {max_depth})")]
    #[code(PermissionDenied)]
    #[public("delegação de job não permitida")]
    DelegationDenied { depth: u8, max_depth: u8 },

    #[error("escopo de tenant indisponível neste JobContext")]
    #[code(FailedPrecondition)]
    #[public("escopo de tenant indisponível")]
    ScopeUnavailable,

    #[error("JobContext `{0}` já consumido (replay detectado)")]
    #[code(FailedPrecondition)]
    #[public("contexto de job já utilizado")]
    Replayed(String),
}

/// Guarda contra replay de `JobContext` por `job_id` (ADR-025).
pub trait ReplayGuard: Send + Sync {
    /// Retorna `true` na primeira vez em que `job_id` é visto; `false` se já foi consumido.
    fn first_seen(&self, job_id: &str, expires_at_secs: u64) -> bool;
}

/// Implementação em memória de [`ReplayGuard`] para testes e workers de processo único.
#[derive(Debug, Default)]
pub struct InMemoryReplayGuard {
    seen: Mutex<HashMap<String, u64>>,
}

impl InMemoryReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remove entradas já expiradas em relação a `now` e retorna quantas foram descartadas.
    pub fn prune_expired(&self, now: SystemTime) -> usize {
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|_, exp| *exp > now_secs);
        before.saturating_sub(guard.len())
    }
}

impl ReplayGuard for InMemoryReplayGuard {
    fn first_seen(&self, job_id: &str, expires_at_secs: u64) -> bool {
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains_key(job_id) {
            return false;
        }
        guard.insert(job_id.to_string(), expires_at_secs);
        true
    }
}

/// Verificador de revogação de ator após enfileiramento (ADR-024).
pub trait RevocationChecker: Send + Sync {
    fn is_user_revoked(&self, user: &UserId) -> bool;

    /// Verifica revogação para qualquer ator (`User`, `ApiKey`, `ResourceHolder`, `Service`).
    fn is_actor_revoked(&self, actor: &Actor) -> bool {
        match actor {
            Actor::User(uid) => self.is_user_revoked(uid),
            _ => false,
        }
    }
}

/// Contexto mínimo de segurança propagado para workers (spec §7.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobContext {
    job_id: String,
    scope: OutboxScope,
    on_behalf_of: Actor,
    correlation_id: String,
    purpose: String,
    issued_at_secs: u64,
    expires_at_secs: u64,
    depth: u8,
}

impl JobContext {
    /// Constrói um `JobContext` a partir de um [`AuthorizedState`] válido, com [`DEFAULT_JOB_TTL`].
    pub fn from_state(
        state: &AuthorizedState,
        correlation_id: impl Into<String>,
        purpose: impl Into<String>,
        now: SystemTime,
    ) -> Result<Self, JobError> {
        Self::new(
            OutboxScope::from(state),
            state.actor(),
            correlation_id,
            purpose,
            now,
            DEFAULT_JOB_TTL,
        )
    }

    pub fn new(
        scope: OutboxScope,
        on_behalf_of: Actor,
        correlation_id: impl Into<String>,
        purpose: impl Into<String>,
        now: SystemTime,
        ttl: Duration,
    ) -> Result<Self, JobError> {
        let correlation_id = correlation_id.into();
        if correlation_id.trim().is_empty() {
            return Err(JobError::InvalidInput("correlation_id vazio"));
        }
        let purpose = purpose.into();
        if purpose.trim().is_empty() {
            return Err(JobError::InvalidInput("purpose vazio"));
        }
        if ttl.is_zero() {
            return Err(JobError::InvalidInput("ttl deve ser > 0"));
        }
        if ensure_no_credentials(&correlation_id).is_err()
            || ensure_no_credentials(&purpose).is_err()
        {
            return Err(JobError::InvalidInput(
                "credenciais proibidas no JobContext",
            ));
        }

        let issued_at_secs = to_unix_secs(now)?;
        let expires_at_secs = issued_at_secs.saturating_add(ttl.as_secs().max(1));
        let job_id = generate_job_id()?;

        Ok(Self {
            job_id,
            scope,
            on_behalf_of,
            correlation_id,
            purpose,
            issued_at_secs,
            expires_at_secs,
            depth: 0,
        })
    }

    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    pub fn scope(&self) -> &OutboxScope {
        &self.scope
    }

    pub fn on_behalf_of(&self) -> &Actor {
        &self.on_behalf_of
    }

    pub fn correlation_id(&self) -> &str {
        &self.correlation_id
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    pub fn issued_at_secs(&self) -> u64 {
        self.issued_at_secs
    }

    pub fn expires_at_secs(&self) -> u64 {
        self.expires_at_secs
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    pub fn sign(&self, keyring: &JobKeyRing) -> Result<SignedJobContext, JobError> {
        keyring.sign(self)
    }
}

/// Envelope assinado com HMAC-SHA256 e `key_id` rotacionável (ADR-024).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedJobContext {
    pub key_id: String,
    pub context: JobContext,
    pub signature_hex: String,
}

impl SignedJobContext {
    /// Serialização ASCII determinística e livre de credenciais para filas ou payloads de outbox (envelope v2).
    pub fn encode(&self) -> String {
        let mut fields = vec![
            "v2".to_string(),
            self.key_id.clone(),
            self.signature_hex.clone(),
        ];
        fields.extend(canonical_context_fields(&self.context));
        fields
            .into_iter()
            .map(|f| hex_encode(f.as_bytes()))
            .collect::<Vec<_>>()
            .join(".")
    }

    pub fn decode(raw: &str) -> Result<Self, JobError> {
        if raw.len() > MAX_ENVELOPE_LEN {
            return Err(JobError::InvalidInput(
                "envelope JobContext excede o limite de tamanho",
            ));
        }
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() != 14 {
            // Rejeita explicitamente envelopes `v1` (13 partes) sem `job_id` (ADR-025).
            return Err(JobError::InvalidInput("envelope JobContext malformado"));
        }
        let mut decoded = Vec::with_capacity(parts.len());
        for p in parts {
            let bytes = hex_decode(p)?;
            let s = String::from_utf8(bytes)
                .map_err(|_| JobError::InvalidInput("UTF-8 inválido no envelope"))?;
            decoded.push(s);
        }
        if decoded[0] != "v2" {
            return Err(JobError::InvalidInput(
                "versão de envelope inválida ou v1 legado rejeitado",
            ));
        }

        let key_id = decoded[1].clone();
        let signature_hex = decoded[2].clone();
        let job_id = decoded[3].clone();
        if job_id.trim().is_empty() || ensure_no_credentials(&job_id).is_err() {
            return Err(JobError::InvalidInput("job_id inválido"));
        }
        let scope = parse_scope_fields(&decoded[4], &decoded[5], &decoded[6])?;
        let on_behalf_of = parse_actor_fields(&decoded[7], &decoded[8])?;
        let correlation_id = decoded[9].clone();
        let purpose = decoded[10].clone();
        let issued_at_secs: u64 = decoded[11]
            .parse()
            .map_err(|_| JobError::InvalidInput("issued_at inválido"))?;
        let expires_at_secs: u64 = decoded[12]
            .parse()
            .map_err(|_| JobError::InvalidInput("expires_at inválido"))?;
        let depth: u8 = decoded[13]
            .parse()
            .map_err(|_| JobError::InvalidInput("depth inválido"))?;

        Ok(Self {
            key_id,
            context: JobContext {
                job_id,
                scope,
                on_behalf_of,
                correlation_id,
                purpose,
                issued_at_secs,
                expires_at_secs,
                depth,
            },
            signature_hex,
        })
    }
}

/// Material de chave HMAC protegido contra vazamento em logs (`Debug` redigido, sem `Display`).
struct SecretBytes(Vec<u8>);

impl SecretBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Zera o buffer em Rust seguro; será substituído por `zeroize::Zeroizing` em H1.2.
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Anel de chaves HMAC-SHA256 rotacionável para assinatura/verificação de jobs.
pub struct JobKeyRing {
    active_key_id: String,
    keys: HashMap<String, SecretBytes>,
}

impl fmt::Debug for JobKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobKeyRing")
            .field("active_key_id", &self.active_key_id)
            .field("keys", &self.keys)
            .finish()
    }
}

impl JobKeyRing {
    pub fn new(
        active_key_id: impl Into<String>,
        secret: impl AsRef<[u8]>,
    ) -> Result<Self, JobError> {
        let id = active_key_id.into();
        if id.trim().is_empty() {
            return Err(JobError::InvalidInput("key_id vazio"));
        }
        let secret_bytes = secret.as_ref().to_vec();
        if secret_bytes.len() < MIN_HMAC_KEY_LEN {
            return Err(JobError::InvalidInput("chave HMAC deve ter >= 32 bytes"));
        }
        let mut keys = HashMap::new();
        keys.insert(id.clone(), SecretBytes::new(secret_bytes));
        Ok(Self {
            active_key_id: id,
            keys,
        })
    }

    /// Duplicação explícita do anel de chaves (sem `Clone` implícito para evitar cópias acidentais de segredo).
    pub fn duplicate(&self) -> Self {
        let keys = self
            .keys
            .iter()
            .map(|(k, v)| (k.clone(), v.duplicate()))
            .collect();
        Self {
            active_key_id: self.active_key_id.clone(),
            keys,
        }
    }

    /// Adiciona ou promove nova chave ativa mantendo as chaves antigas para verificação durante a janela de rotação.
    pub fn rotate(
        &mut self,
        new_key_id: impl Into<String>,
        secret: impl AsRef<[u8]>,
    ) -> Result<(), JobError> {
        let id = new_key_id.into();
        if id.trim().is_empty() {
            return Err(JobError::InvalidInput("key_id vazio"));
        }
        let secret_bytes = secret.as_ref().to_vec();
        if secret_bytes.len() < MIN_HMAC_KEY_LEN {
            return Err(JobError::InvalidInput("chave HMAC deve ter >= 32 bytes"));
        }
        self.keys.insert(id.clone(), SecretBytes::new(secret_bytes));
        self.active_key_id = id;
        Ok(())
    }

    pub fn retire_key(&mut self, key_id: &str) -> bool {
        if key_id == self.active_key_id {
            return false;
        }
        self.keys.remove(key_id).is_some()
    }

    pub fn sign(&self, ctx: &JobContext) -> Result<SignedJobContext, JobError> {
        let secret = self
            .keys
            .get(&self.active_key_id)
            .ok_or_else(|| JobError::UnknownKey(self.active_key_id.clone()))?;
        let mac_input = canonical_signing_bytes(&self.active_key_id, ctx);
        let tag = hmac_sha256(secret.as_slice(), &mac_input);
        Ok(SignedJobContext {
            key_id: self.active_key_id.clone(),
            context: ctx.clone(),
            signature_hex: hex_encode(&tag),
        })
    }

    fn verify_mac(&self, signed: &SignedJobContext) -> Result<(), JobError> {
        let secret = self
            .keys
            .get(&signed.key_id)
            .ok_or_else(|| JobError::UnknownKey(signed.key_id.clone()))?;
        let provided = hex_decode(&signed.signature_hex).map_err(|_| JobError::InvalidSignature)?;
        if provided.len() != 32 {
            return Err(JobError::InvalidSignature);
        }
        let mac_input = canonical_signing_bytes(&signed.key_id, &signed.context);
        let expected = hmac_sha256(secret.as_slice(), &mac_input);
        if !constant_time_eq(&expected, &provided) {
            return Err(JobError::InvalidSignature);
        }
        Ok(())
    }
}

/// Resultado exclusivo de verificação bem-sucedida. Apenas esta struct produz [`TenantScope`].
#[derive(Debug, Clone)]
pub struct VerifiedJob {
    worker_actor: Actor,
    context: JobContext,
    max_delegation_depth: u8,
}

impl VerifiedJob {
    /// Identidade do worker (sempre `Actor::Service` — nunca a credencial do usuário).
    pub fn worker_actor(&self) -> &Actor {
        &self.worker_actor
    }

    pub fn job_id(&self) -> &str {
        &self.context.job_id
    }

    /// Ator original que originou o job (apenas para auditoria).
    pub fn on_behalf_of(&self) -> &Actor {
        &self.context.on_behalf_of
    }

    pub fn scope(&self) -> &OutboxScope {
        &self.context.scope
    }

    pub fn correlation_id(&self) -> &str {
        &self.context.correlation_id
    }

    pub fn purpose(&self) -> &str {
        &self.context.purpose
    }

    pub fn depth(&self) -> u8 {
        self.context.depth
    }

    /// Única porta de entrada no worker para obter [`TenantScope`] (§7.13 regra 6).
    pub fn tenant_scope(&self) -> Result<TenantScope, JobError> {
        match &self.context.scope {
            OutboxScope::Tenant {
                organization,
                tenant,
            } => AuthorizedState::Tenant {
                organization: organization.clone(),
                tenant: tenant.clone(),
                actor: self.worker_actor.clone(),
                role: Role::Member,
            }
            .tenant_scope()
            .map_err(|_| JobError::ScopeUnavailable),
            _ => Err(JobError::ScopeUnavailable),
        }
    }

    /// Cria um sub-job respeitando a política de delegação encadeada e sem estender o TTL raiz.
    pub fn delegate(
        &self,
        new_purpose: impl Into<String>,
        new_correlation_id: impl Into<String>,
        now: SystemTime,
    ) -> Result<JobContext, JobError> {
        if self.context.depth >= self.max_delegation_depth {
            return Err(JobError::DelegationDenied {
                depth: self.context.depth,
                max_depth: self.max_delegation_depth,
            });
        }
        let now_secs = to_unix_secs(now)?;
        if now_secs >= self.context.expires_at_secs {
            return Err(JobError::Expired);
        }
        let new_purpose = new_purpose.into();
        let new_correlation_id = new_correlation_id.into();
        if new_purpose.trim().is_empty() || new_correlation_id.trim().is_empty() {
            return Err(JobError::InvalidInput("purpose/correlation_id vazio"));
        }
        if ensure_no_credentials(&new_purpose).is_err()
            || ensure_no_credentials(&new_correlation_id).is_err()
        {
            return Err(JobError::InvalidInput("credenciais proibidas na delegação"));
        }

        let child_job_id = generate_job_id()?;
        Ok(JobContext {
            job_id: child_job_id,
            scope: self.context.scope.clone(),
            on_behalf_of: self.context.on_behalf_of.clone(),
            correlation_id: new_correlation_id,
            purpose: new_purpose,
            issued_at_secs: now_secs,
            expires_at_secs: self.context.expires_at_secs,
            depth: self.context.depth.saturating_add(1),
        })
    }
}

pub struct JobVerifier<'a> {
    keyring: &'a JobKeyRing,
    worker_name: String,
    expected_purpose: Option<String>,
    revocation: Option<&'a dyn RevocationChecker>,
    replay_guard: Option<&'a dyn ReplayGuard>,
    max_delegation_depth: u8,
    max_ttl: Duration,
    clock_skew: Duration,
}

impl<'a> JobVerifier<'a> {
    pub fn new(keyring: &'a JobKeyRing, worker_name: impl Into<String>) -> Self {
        Self {
            keyring,
            worker_name: worker_name.into(),
            expected_purpose: None,
            revocation: None,
            replay_guard: None,
            max_delegation_depth: 0,
            max_ttl: DEFAULT_JOB_TTL,
            clock_skew: DEFAULT_CLOCK_SKEW,
        }
    }

    pub fn with_expected_purpose(mut self, purpose: impl Into<String>) -> Self {
        self.expected_purpose = Some(purpose.into());
        self
    }

    pub fn with_revocation_checker(mut self, checker: &'a dyn RevocationChecker) -> Self {
        self.revocation = Some(checker);
        self
    }

    pub fn with_replay_guard(mut self, guard: &'a dyn ReplayGuard) -> Self {
        self.replay_guard = Some(guard);
        self
    }

    pub fn with_max_delegation_depth(mut self, max_depth: u8) -> Self {
        self.max_delegation_depth = max_depth;
        self
    }

    pub fn with_max_ttl(mut self, max_ttl: Duration) -> Self {
        self.max_ttl = max_ttl;
        self
    }

    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    pub fn verify_encoded(&self, raw: &str, now: SystemTime) -> Result<VerifiedJob, JobError> {
        let signed = SignedJobContext::decode(raw)?;
        self.verify_signed(&signed, now)
    }

    pub fn verify_signed(
        &self,
        signed: &SignedJobContext,
        now: SystemTime,
    ) -> Result<VerifiedJob, JobError> {
        self.keyring.verify_mac(signed)?;

        let ctx = &signed.context;
        if ctx.depth > self.max_delegation_depth {
            return Err(JobError::DelegationDenied {
                depth: ctx.depth,
                max_depth: self.max_delegation_depth,
            });
        }

        let now_secs = to_unix_secs(now)?;
        if ctx.expires_at_secs <= ctx.issued_at_secs {
            return Err(JobError::Expired);
        }
        if ctx.expires_at_secs - ctx.issued_at_secs > self.max_ttl.as_secs() {
            return Err(JobError::InvalidInput(
                "TTL do JobContext excede o máximo permitido",
            ));
        }
        if ctx.issued_at_secs > now_secs.saturating_add(self.clock_skew.as_secs()) {
            return Err(JobError::InvalidInput(
                "issued_at no futuro além da tolerância",
            ));
        }
        if now_secs >= ctx.expires_at_secs {
            return Err(JobError::Expired);
        }

        if let Some(ref expected) = self.expected_purpose {
            if &ctx.purpose != expected {
                return Err(JobError::PurposeMismatch {
                    expected: expected.clone(),
                    actual: ctx.purpose.clone(),
                });
            }
        }

        if let Some(checker) = self.revocation {
            if checker.is_actor_revoked(&ctx.on_behalf_of) {
                return Err(JobError::ActorRevoked(actor_label(&ctx.on_behalf_of)));
            }
        }

        if let Some(guard) = self.replay_guard {
            if !guard.first_seen(&ctx.job_id, ctx.expires_at_secs) {
                return Err(JobError::Replayed(ctx.job_id.clone()));
            }
        }

        Ok(VerifiedJob {
            worker_actor: Actor::Service {
                name: self.worker_name.clone(),
            },
            context: ctx.clone(),
            max_delegation_depth: self.max_delegation_depth,
        })
    }
}

fn actor_label(actor: &Actor) -> String {
    match actor {
        Actor::User(u) => u.to_string(),
        Actor::ApiKey { id } => id.clone(),
        Actor::ResourceHolder { resource } => resource.clone(),
        Actor::Service { name } => name.clone(),
    }
}

fn to_unix_secs(t: SystemTime) -> Result<u64, JobError> {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| JobError::InvalidInput("timestamp anterior à UNIX_EPOCH"))
}

fn generate_job_id() -> Result<String, JobError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| JobError::InvalidInput("falha ao gerar job_id aleatório"))?;
    Ok(hex_encode(&bytes))
}

fn canonical_context_fields(ctx: &JobContext) -> [String; 11] {
    let (sk, s1, s2) = match &ctx.scope {
        OutboxScope::Tenant {
            organization,
            tenant,
        } => (
            "tenant".to_string(),
            organization.as_str().to_string(),
            tenant.as_str().to_string(),
        ),
        OutboxScope::Organization { organization } => (
            "organization".to_string(),
            organization.as_str().to_string(),
            String::new(),
        ),
        OutboxScope::User { user } => {
            ("user".to_string(), user.as_str().to_string(), String::new())
        }
        OutboxScope::Resource { resource } => {
            ("resource".to_string(), resource.clone(), String::new())
        }
        OutboxScope::Service { name } => ("service".to_string(), name.clone(), String::new()),
    };

    let (ak, av) = match &ctx.on_behalf_of {
        Actor::User(u) => ("user".to_string(), u.as_str().to_string()),
        Actor::ApiKey { id } => ("api_key".to_string(), id.clone()),
        Actor::ResourceHolder { resource } => ("resource".to_string(), resource.clone()),
        Actor::Service { name } => ("service".to_string(), name.clone()),
    };

    [
        ctx.job_id.clone(),
        sk,
        s1,
        s2,
        ak,
        av,
        ctx.correlation_id.clone(),
        ctx.purpose.clone(),
        ctx.issued_at_secs.to_string(),
        ctx.expires_at_secs.to_string(),
        ctx.depth.to_string(),
    ]
}

fn parse_scope_fields(kind: &str, a: &str, b: &str) -> Result<OutboxScope, JobError> {
    match kind {
        "tenant" => Ok(OutboxScope::Tenant {
            organization: OrganizationId::from_proto(a)
                .map_err(|_| JobError::InvalidInput("organization inválido"))?,
            tenant: TenantId::from_proto(b)
                .map_err(|_| JobError::InvalidInput("tenant inválido"))?,
        }),
        "organization" => Ok(OutboxScope::Organization {
            organization: OrganizationId::from_proto(a)
                .map_err(|_| JobError::InvalidInput("organization inválido"))?,
        }),
        "user" => Ok(OutboxScope::User {
            user: UserId::from_proto(a).map_err(|_| JobError::InvalidInput("user inválido"))?,
        }),
        "resource" => Ok(OutboxScope::Resource {
            resource: a.to_string(),
        }),
        "service" => Ok(OutboxScope::Service {
            name: a.to_string(),
        }),
        _ => Err(JobError::InvalidInput("tipo de escopo desconhecido")),
    }
}

fn parse_actor_fields(kind: &str, val: &str) -> Result<Actor, JobError> {
    match kind {
        "user" => {
            Ok(Actor::User(UserId::from_proto(val).map_err(|_| {
                JobError::InvalidInput("user actor inválido")
            })?))
        }
        "api_key" => Ok(Actor::ApiKey {
            id: val.to_string(),
        }),
        "resource" => Ok(Actor::ResourceHolder {
            resource: val.to_string(),
        }),
        "service" => Ok(Actor::Service {
            name: val.to_string(),
        }),
        _ => Err(JobError::InvalidInput("tipo de ator desconhecido")),
    }
}

fn canonical_signing_bytes(key_id: &str, ctx: &JobContext) -> Vec<u8> {
    let mut buf = Vec::new();
    let push_field = |out: &mut Vec<u8>, s: &str| {
        let len_prefix = format!("{}:", s.len());
        out.extend_from_slice(len_prefix.as_bytes());
        out.extend_from_slice(s.as_bytes());
        out.push(b'\n');
    };
    push_field(&mut buf, "v2");
    push_field(&mut buf, key_id);
    for field in canonical_context_fields(ctx) {
        push_field(&mut buf, &field);
    }
    buf
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{:02x}", b);
    }
    out
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, JobError> {
    if raw.len() % 2 != 0 {
        return Err(JobError::InvalidInput("hex de tamanho ímpar"));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, JobError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(JobError::InvalidInput("caractere hex inválido")),
    }
}

// Implementação SHA-256 (FIPS 180-4) e HMAC-SHA256 (RFC 2104) em Rust puro para operar sem dependências externas.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let vals = [a, b, c, d, e, f, g, hh];
        for (slot, delta) in h.iter_mut().zip(vals.iter()) {
            *slot = slot.wrapping_add(*delta);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use vexrs_core::UserId;

    fn sample_state() -> AuthorizedState {
        AuthorizedState::Tenant {
            tenant: TenantId::from_proto("prod").unwrap(),
            organization: OrganizationId::from_proto("acme").unwrap(),
            actor: Actor::User(UserId::from_proto("ana").unwrap()),
            role: Role::Member,
        }
    }

    #[test]
    fn rfc4231_hmac_sha256_test_vector() {
        // Test Case 2 da RFC 4231 ("Jefe" / "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn verify_produces_tenant_scope_and_service_actor() {
        let t0 = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01-32bytes").unwrap();
        let ctx = JobContext::from_state(&sample_state(), "corr_01", "notes.webhook", t0).unwrap();
        let signed = ctx.sign(&keyring).unwrap();
        let encoded = signed.encode();

        // Envelope assinado não dispara o detector de credenciais proibidas da outbox.
        assert!(ensure_no_credentials(&encoded).is_ok());

        let verified = JobVerifier::new(&keyring, "notes-worker")
            .with_expected_purpose("notes.webhook")
            .verify_encoded(&encoded, t0 + Duration::from_secs(60))
            .unwrap();

        assert_eq!(
            verified.worker_actor(),
            &Actor::Service {
                name: "notes-worker".to_string()
            }
        );
        assert_eq!(
            verified.on_behalf_of(),
            &Actor::User(UserId::from_proto("ana").unwrap())
        );
        let scope = verified.tenant_scope().unwrap();
        assert_eq!(scope.organization().as_str(), "acme");
        assert_eq!(scope.tenant().as_str(), "prod");
    }

    #[test]
    fn rejects_tampered_and_expired_jobs() {
        let t0 = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01-32bytes").unwrap();
        let ctx = JobContext::from_state(&sample_state(), "corr_02", "notes.webhook", t0).unwrap();
        let mut tampered = ctx.sign(&keyring).unwrap();
        tampered.context.scope = OutboxScope::Tenant {
            organization: OrganizationId::from_proto("globex").unwrap(),
            tenant: TenantId::from_proto("prod").unwrap(),
        };

        let verifier = JobVerifier::new(&keyring, "notes-worker");
        assert!(matches!(
            verifier.verify_signed(&tampered, t0 + Duration::from_secs(5)),
            Err(JobError::InvalidSignature)
        ));

        let valid = ctx.sign(&keyring).unwrap();
        // Após 15 min padrão, deve expirar.
        assert!(matches!(
            verifier.verify_signed(&valid, t0 + DEFAULT_JOB_TTL),
            Err(JobError::Expired)
        ));
    }

    struct ToggleRevocation(AtomicBool);
    impl RevocationChecker for ToggleRevocation {
        fn is_user_revoked(&self, user: &UserId) -> bool {
            user.as_str() == "ana" && self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn enforces_purpose_key_rotation_revocation_and_delegation() {
        let t0 = UNIX_EPOCH + Duration::from_secs(2_000_000);
        let mut keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01-32bytes").unwrap();
        let ctx = JobContext::from_state(&sample_state(), "corr_03", "notes.index", t0).unwrap();
        let signed = ctx.sign(&keyring).unwrap();

        // Rotaciona para k2 mantendo k1 válida; verifica ainda aceita k1.
        keyring
            .rotate("k2", b"rotated-hmac-secret-key-02-32byt")
            .unwrap();
        let rev = ToggleRevocation(AtomicBool::new(false));
        let verifier = JobVerifier::new(&keyring, "notes-worker")
            .with_expected_purpose("notes.index")
            .with_revocation_checker(&rev);

        let verified = verifier
            .verify_signed(&signed, t0 + Duration::from_secs(10))
            .unwrap();

        // Delegação negada por padrão (depth límite = 0).
        assert!(matches!(
            verified.delegate("notes.subjob", "corr_sub", t0 + Duration::from_secs(20)),
            Err(JobError::DelegationDenied { .. })
        ));

        // Purpose incompatível rejeitado.
        assert!(matches!(
            JobVerifier::new(&keyring, "notes-worker")
                .with_expected_purpose("billing.charge")
                .verify_signed(&signed, t0 + Duration::from_secs(10)),
            Err(JobError::PurposeMismatch { .. })
        ));

        // Usuário revogado após enfileiramento é rejeitado.
        rev.0.store(true, Ordering::SeqCst);
        assert!(matches!(
            verifier.verify_signed(&signed, t0 + Duration::from_secs(10)),
            Err(JobError::ActorRevoked(_))
        ));

        // Após aposentar k1 do keyring, token k1 falha com UnknownKey.
        assert!(keyring.retire_key("k1"));
        let rotated_verifier = JobVerifier::new(&keyring, "notes-worker");
        assert!(matches!(
            rotated_verifier.verify_signed(&signed, t0 + Duration::from_secs(10)),
            Err(JobError::UnknownKey(_))
        ));
    }

    #[test]
    fn delegation_respects_depth_limit_and_root_expiration() {
        let t0 = UNIX_EPOCH + Duration::from_secs(3_000_000);
        let keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01-32bytes").unwrap();
        let ctx =
            JobContext::from_state(&sample_state(), "corr_root", "notes.pipeline", t0).unwrap();
        let signed_root = ctx.sign(&keyring).unwrap();

        let verifier = JobVerifier::new(&keyring, "notes-worker").with_max_delegation_depth(1);
        let root_verified = verifier
            .verify_signed(&signed_root, t0 + Duration::from_secs(30))
            .unwrap();

        let child = root_verified
            .delegate("notes.child", "corr_child", t0 + Duration::from_secs(35))
            .unwrap();
        assert_eq!(child.depth(), 1);
        assert_eq!(child.expires_at_secs(), ctx.expires_at_secs());
        assert_eq!(child.on_behalf_of(), root_verified.on_behalf_of());

        let signed_child = child.sign(&keyring).unwrap();
        let child_verified = verifier
            .verify_signed(&signed_child, t0 + Duration::from_secs(40))
            .unwrap();

        // 2ª delegação excede max_delegation_depth = 1.
        assert!(matches!(
            child_verified.delegate("notes.grandchild", "corr_gc", t0 + Duration::from_secs(45)),
            Err(JobError::DelegationDenied {
                depth: 1,
                max_depth: 1
            })
        ));
    }

    #[test]
    fn fips_180_4_sha256_test_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let one_million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            hex_encode(&sha256(&one_million_a)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        // Fronteiras de padding do bloco de 64 bytes (55, 56, 57, 63, 64, 65).
        let boundaries = [
            (
                55usize,
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            (
                56,
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            ),
            (
                57,
                "f13b2d724659eb3bf47f2dd6af1accc87b81f09f59f2b75e5c0bed6589dfe8c6",
            ),
            (
                63,
                "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
            ),
            (
                64,
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
            (
                65,
                "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
            ),
        ];
        for (len, expected) in boundaries {
            let input = vec![b'a'; len];
            assert_eq!(
                hex_encode(&sha256(&input)),
                expected,
                "falha na fronteira de padding len={}",
                len
            );
        }
    }

    #[test]
    fn rfc4231_hmac_sha256_all_test_vectors() {
        // Test Case 1
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 3
        assert_eq!(
            hex_encode(&hmac_sha256(&[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Test Case 4
        let key4 = hex_decode("0102030405060708090a0b0c0d0e0f10111213141516171819").unwrap();
        assert_eq!(
            hex_encode(&hmac_sha256(&key4, &[0xcd; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        // Test Case 5 (RFC 4231 §4.6 mostra truncamento para 128 bits = primeiros 32 hex chars)
        let mac5 = hex_encode(&hmac_sha256(&[0x0c; 20], b"Test With Truncation"));
        assert_eq!(
            mac5,
            "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5"
        );
        assert!(mac5.starts_with("a3b6167473100ee06e0c796c2955552b"));
        // Test Case 6 (chave > 64 bytes)
        assert_eq!(
            hex_encode(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Test Case 7 (chave > 64 bytes e dado > 64 bytes)
        assert_eq!(
            hex_encode(&hmac_sha256(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    fn flip_ascii_char_bit(s: &str, idx: usize, bit: u8) -> String {
        let mut bytes = s.as_bytes().to_vec();
        bytes[idx] ^= 1u8 << bit;
        String::from_utf8(bytes).expect("flip em ASCII permanece UTF-8 válido")
    }

    #[test]
    fn property_bit_flip_in_any_field_or_signature_yields_invalid_signature() {
        let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000);
        let keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01-32bytes").unwrap();
        let verifier = JobVerifier::new(&keyring, "notes-worker");

        // Gerador determinístico simples (xorshift64) para variar entradas sem dependência externa.
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for round in 0..32 {
            let corr = format!("corr_{:016x}", next_u64());
            let purpose = format!("notes.op_{}", round % 5);
            let ctx = JobContext::from_state(&sample_state(), corr, purpose, t0).unwrap();
            let signed = ctx.sign(&keyring).unwrap();

            // 1. Flip de 1 bit na assinatura (cada posição hex).
            let sig_bytes = hex_decode(&signed.signature_hex).unwrap();
            for byte_idx in 0..sig_bytes.len() {
                for bit in [0u8, 3, 7] {
                    let mut mutated = sig_bytes.clone();
                    mutated[byte_idx] ^= 1u8 << bit;
                    let mut bad = signed.clone();
                    bad.signature_hex = hex_encode(&mutated);
                    assert!(
                        matches!(
                            verifier.verify_signed(&bad, t0 + Duration::from_secs(5)),
                            Err(JobError::InvalidSignature)
                        ),
                        "flip na assinatura byte={} bit={} deveria falhar",
                        byte_idx,
                        bit
                    );
                }
            }

            // 2. Mutação em cada campo do contexto.
            let mut bad_corr = signed.clone();
            bad_corr.context.correlation_id =
                flip_ascii_char_bit(&signed.context.correlation_id, 0, 0);
            assert!(matches!(
                verifier.verify_signed(&bad_corr, t0 + Duration::from_secs(5)),
                Err(JobError::InvalidSignature)
            ));

            let mut bad_purpose = signed.clone();
            bad_purpose.context.purpose = flip_ascii_char_bit(&signed.context.purpose, 0, 0);
            assert!(matches!(
                verifier.verify_signed(&bad_purpose, t0 + Duration::from_secs(5)),
                Err(JobError::InvalidSignature)
            ));

            let mut bad_iat = signed.clone();
            bad_iat.context.issued_at_secs ^= 1;
            assert!(matches!(
                verifier.verify_signed(&bad_iat, t0 + Duration::from_secs(5)),
                Err(JobError::InvalidSignature)
            ));

            let mut bad_exp = signed.clone();
            bad_exp.context.expires_at_secs ^= 1;
            assert!(matches!(
                verifier.verify_signed(&bad_exp, t0 + Duration::from_secs(5)),
                Err(JobError::InvalidSignature)
            ));

            let mut bad_depth = signed.clone();
            bad_depth.context.depth ^= 1;
            assert!(matches!(
                verifier.verify_signed(&bad_depth, t0 + Duration::from_secs(5)),
                Err(JobError::InvalidSignature)
            ));

            let mut bad_scope = signed.clone();
            bad_scope.context.scope = OutboxScope::Tenant {
                organization: OrganizationId::from_proto("acme").unwrap(),
                tenant: OrganizationId::from_proto("staging")
                    .unwrap()
                    .as_str()
                    .parse::<String>()
                    .map(|s| TenantId::from_proto(&s).unwrap())
                    .unwrap(),
            };
            assert!(matches!(
                verifier.verify_signed(&bad_scope, t0 + Duration::from_secs(5)),
                Err(JobError::InvalidSignature)
            ));

            let mut bad_actor = signed.clone();
            bad_actor.context.on_behalf_of = Actor::User(UserId::from_proto("bob").unwrap());
            assert!(matches!(
                verifier.verify_signed(&bad_actor, t0 + Duration::from_secs(5)),
                Err(JobError::InvalidSignature)
            ));
        }
    }

    #[test]
    fn canonicalization_prevents_delimiter_and_sliding_length_collisions() {
        let t0 = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mk = |corr: &str, purpose: &str| {
            JobContext::from_state(&sample_state(), corr, purpose, t0).unwrap()
        };

        // Comprimentos que "deslizam" entre correlation_id e purpose.
        let a = canonical_signing_bytes("k1", &mk("ab", "c"));
        let b = canonical_signing_bytes("k1", &mk("a", "bc"));
        assert_ne!(a, b);

        // Delimitadores usados no próprio formato canônico (`\n`, `:`, `.`).
        let c = canonical_signing_bytes("k1", &mk("a\n1:b", "c"));
        let d = canonical_signing_bytes("k1", &mk("a", "1:b\nc"));
        assert_ne!(c, d);

        let e = canonical_signing_bytes("k1:v1", &mk("x.y", "z"));
        let f = canonical_signing_bytes("k1", &mk("v1:x.y", "z"));
        assert_ne!(e, f);
    }

    #[test]
    fn key_rotation_accepts_non_retired_old_key_and_rejects_retired_key() {
        let t0 = UNIX_EPOCH + Duration::from_secs(2_500_000);
        let mut ring = JobKeyRing::new("k1", b"first-hmac-secret-key-at-least-32b").unwrap();
        let ctx = JobContext::from_state(&sample_state(), "corr_rot", "notes.sync", t0).unwrap();
        let signed_k1 = ctx.sign(&ring).unwrap();

        ring.rotate("k2", b"second-hmac-secret-key-at-least-32b")
            .unwrap();
        let signed_k2 = ctx.sign(&ring).unwrap();

        let verifier = JobVerifier::new(&ring, "worker");
        assert!(verifier
            .verify_signed(&signed_k1, t0 + Duration::from_secs(1))
            .is_ok());
        assert!(verifier
            .verify_signed(&signed_k2, t0 + Duration::from_secs(1))
            .is_ok());

        // Não pode aposentar a chave ativa.
        assert!(!ring.retire_key("k2"));
        assert!(ring.retire_key("k1"));

        let verifier_after = JobVerifier::new(&ring, "worker");
        assert!(matches!(
            verifier_after.verify_signed(&signed_k1, t0 + Duration::from_secs(1)),
            Err(JobError::UnknownKey(_))
        ));
        assert!(verifier_after
            .verify_signed(&signed_k2, t0 + Duration::from_secs(1))
            .is_ok());
    }

    #[test]
    fn keyring_debug_never_prints_key_material() {
        let ring = JobKeyRing::new("k1", b"super-secret-hmac-key-01-32bytes").unwrap();
        let dump = format!("{:?}", ring);
        assert!(!dump.contains("super-secret"));
        // `Vec<u8>` derivado imprime os bytes em decimal (ex.: [115, 117, ...]): garanta que não há lista de números.
        assert!(!dump.contains("[115"));
    }

    #[test]
    fn enforces_envelope_size_min_key_len_max_ttl_and_clock_skew_boundaries() {
        // Chave mínima de 32 bytes (H1.5): 31 falha, 32 passa.
        assert!(matches!(
            JobKeyRing::new("k1", [0x11u8; 31]),
            Err(JobError::InvalidInput(_))
        ));
        let mut ring = JobKeyRing::new("k1", [0x11u8; 32]).unwrap();
        assert!(matches!(
            ring.rotate("k2", [0x22u8; 31]),
            Err(JobError::InvalidInput(_))
        ));
        ring.rotate("k2", [0x22u8; 32]).unwrap();

        // Envelope acima de MAX_ENVELOPE_LEN (2048 bytes) falha antes de decodificar.
        let over_limit = "a".repeat(MAX_ENVELOPE_LEN + 1);
        assert!(matches!(
            SignedJobContext::decode(&over_limit),
            Err(JobError::InvalidInput(_))
        ));
        // Exatamente MAX_ENVELOPE_LEN ainda passa pela checagem de tamanho (falha por formato, não por limite de tamanho).
        let at_limit = "a".repeat(MAX_ENVELOPE_LEN);
        assert!(matches!(
            SignedJobContext::decode(&at_limit),
            Err(JobError::InvalidInput("envelope JobContext malformado"))
        ));

        let t0 = UNIX_EPOCH + Duration::from_secs(5_000_000);
        // TTL máximo: exatamente DEFAULT_JOB_TTL passa; +1s falha.
        let ctx_exact_ttl = JobContext::new(
            OutboxScope::from(&sample_state()),
            sample_state().actor(),
            "corr_ttl_ok",
            "notes.sync",
            t0,
            DEFAULT_JOB_TTL,
        )
        .unwrap()
        .sign(&ring)
        .unwrap();
        let verifier = JobVerifier::new(&ring, "worker");
        assert!(verifier.verify_signed(&ctx_exact_ttl, t0).is_ok());

        let ctx_over_ttl = JobContext::new(
            OutboxScope::from(&sample_state()),
            sample_state().actor(),
            "corr_ttl_bad",
            "notes.sync",
            t0,
            DEFAULT_JOB_TTL + Duration::from_secs(1),
        )
        .unwrap()
        .sign(&ring)
        .unwrap();
        assert!(matches!(
            verifier.verify_signed(&ctx_over_ttl, t0),
            Err(JobError::InvalidInput(_))
        ));

        // Clock skew: issued_at exatamente now + 30s passa; now + 31s falha.
        let now = t0 - DEFAULT_CLOCK_SKEW;
        assert!(verifier.verify_signed(&ctx_exact_ttl, now).is_ok());
        let too_early = t0 - DEFAULT_CLOCK_SKEW - Duration::from_secs(1);
        assert!(matches!(
            verifier.verify_signed(&ctx_exact_ttl, too_early),
            Err(JobError::InvalidInput(_))
        ));
    }

    struct ApiKeyAndResourceRevocation;
    impl RevocationChecker for ApiKeyAndResourceRevocation {
        fn is_user_revoked(&self, _user: &UserId) -> bool {
            false
        }

        fn is_actor_revoked(&self, actor: &Actor) -> bool {
            matches!(
                actor,
                Actor::ApiKey { id } if id == "key_revoked"
            ) || matches!(
                actor,
                Actor::ResourceHolder { resource } if resource == "doc_revoked"
            )
        }
    }

    #[test]
    fn revokes_api_key_and_resource_holder_actors() {
        let t0 = UNIX_EPOCH + Duration::from_secs(6_000_000);
        let ring = JobKeyRing::new("k1", [0x33u8; 32]).unwrap();
        let rev = ApiKeyAndResourceRevocation;
        let verifier = JobVerifier::new(&ring, "worker").with_revocation_checker(&rev);

        let api_key_ctx = JobContext::new(
            OutboxScope::from(&sample_state()),
            Actor::ApiKey {
                id: "key_revoked".to_string(),
            },
            "corr_key",
            "notes.export",
            t0,
            Duration::from_secs(60),
        )
        .unwrap()
        .sign(&ring)
        .unwrap();
        assert!(matches!(
            verifier.verify_signed(&api_key_ctx, t0 + Duration::from_secs(1)),
            Err(JobError::ActorRevoked(ref id)) if id == "key_revoked"
        ));

        let holder_ctx = JobContext::new(
            OutboxScope::from(&sample_state()),
            Actor::ResourceHolder {
                resource: "doc_revoked".to_string(),
            },
            "corr_res",
            "notes.export",
            t0,
            Duration::from_secs(60),
        )
        .unwrap()
        .sign(&ring)
        .unwrap();
        assert!(matches!(
            verifier.verify_signed(&holder_ctx, t0 + Duration::from_secs(1)),
            Err(JobError::ActorRevoked(ref id)) if id == "doc_revoked"
        ));

        let valid_api_key_ctx = JobContext::new(
            OutboxScope::from(&sample_state()),
            Actor::ApiKey {
                id: "key_active".to_string(),
            },
            "corr_key_ok",
            "notes.export",
            t0,
            Duration::from_secs(60),
        )
        .unwrap()
        .sign(&ring)
        .unwrap();
        assert!(verifier
            .verify_signed(&valid_api_key_ctx, t0 + Duration::from_secs(1))
            .is_ok());
    }

    #[test]
    fn replay_guard_rejects_second_verification_and_v1_envelope_is_rejected() {
        let t0 = UNIX_EPOCH + Duration::from_secs(7_000_000);
        let ring = JobKeyRing::new("k1", [0x44u8; 32]).unwrap();
        let ctx1 = JobContext::from_state(&sample_state(), "corr_r1", "notes.sync", t0).unwrap();
        let ctx2 = JobContext::from_state(&sample_state(), "corr_r1", "notes.sync", t0).unwrap();
        assert_ne!(ctx1.job_id(), ctx2.job_id());
        assert_eq!(ctx1.job_id().len(), 32);

        let encoded = ctx1.sign(&ring).unwrap().encode();
        assert_eq!(encoded.split('.').count(), 14);

        let guard = InMemoryReplayGuard::new();
        let verifier = JobVerifier::new(&ring, "worker").with_replay_guard(&guard);

        // Primeira verificação passa.
        let verified = verifier
            .verify_encoded(&encoded, t0 + Duration::from_secs(1))
            .unwrap();
        assert_eq!(verified.job_id(), ctx1.job_id());

        // Segunda verificação do mesmo envelope falha com JobError::Replayed.
        assert!(matches!(
            verifier.verify_encoded(&encoded, t0 + Duration::from_secs(2)),
            Err(JobError::Replayed(ref id)) if id == ctx1.job_id()
        ));

        // Outro JobContext com mesmo correlation_id/purpose tem job_id distinto e passa.
        let encoded2 = ctx2.sign(&ring).unwrap().encode();
        assert!(verifier
            .verify_encoded(&encoded2, t0 + Duration::from_secs(2))
            .is_ok());

        // Envelope legado v1 (13 campos sem job_id) é rejeitado explicitamente.
        let legacy_v1 = vec!["7631"; 13].join(".");
        assert!(matches!(
            SignedJobContext::decode(&legacy_v1),
            Err(JobError::InvalidInput(_))
        ));
    }
}
