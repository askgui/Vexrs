//! Propagação do contexto de segurança para jobs (`JobContext`, spec §7.13, ADR-024).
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
use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, TenantScope, UserId};
use vexrs_errors::VexrsError;

use crate::{ensure_no_credentials, OutboxScope};

/// TTL padrão de um `JobContext` (ADR-024): 15 minutos.
pub const DEFAULT_JOB_TTL: Duration = Duration::from_secs(15 * 60);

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
}

/// Verificador de revogação de usuário após enfileiramento (ADR-024).
pub trait RevocationChecker: Send + Sync {
    fn is_user_revoked(&self, user: &UserId) -> bool;
}

/// Contexto mínimo de segurança propagado para workers (spec §7.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobContext {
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

        Ok(Self {
            scope,
            on_behalf_of,
            correlation_id,
            purpose,
            issued_at_secs,
            expires_at_secs,
            depth: 0,
        })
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
    /// Serialização ASCII determinística e livre de credenciais para filas ou payloads de outbox.
    pub fn encode(&self) -> String {
        let mut fields = vec![
            "v1".to_string(),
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
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() != 13 {
            return Err(JobError::InvalidInput("envelope JobContext malformado"));
        }
        let mut decoded = Vec::with_capacity(parts.len());
        for p in parts {
            let bytes = hex_decode(p)?;
            let s = String::from_utf8(bytes)
                .map_err(|_| JobError::InvalidInput("UTF-8 inválido no envelope"))?;
            decoded.push(s);
        }
        if decoded[0] != "v1" {
            return Err(JobError::InvalidInput("versão de envelope desconhecida"));
        }

        let key_id = decoded[1].clone();
        let signature_hex = decoded[2].clone();
        let scope = parse_scope_fields(&decoded[3], &decoded[4], &decoded[5])?;
        let on_behalf_of = parse_actor_fields(&decoded[6], &decoded[7])?;
        let correlation_id = decoded[8].clone();
        let purpose = decoded[9].clone();
        let issued_at_secs: u64 = decoded[10]
            .parse()
            .map_err(|_| JobError::InvalidInput("issued_at inválido"))?;
        let expires_at_secs: u64 = decoded[11]
            .parse()
            .map_err(|_| JobError::InvalidInput("expires_at inválido"))?;
        let depth: u8 = decoded[12]
            .parse()
            .map_err(|_| JobError::InvalidInput("depth inválido"))?;

        Ok(Self {
            key_id,
            context: JobContext {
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

/// Anel de chaves HMAC-SHA256 rotacionável para assinatura/verificação de jobs.
#[derive(Debug, Clone)]
pub struct JobKeyRing {
    active_key_id: String,
    keys: HashMap<String, Vec<u8>>,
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
        if secret_bytes.len() < 16 {
            return Err(JobError::InvalidInput("chave HMAC deve ter >= 16 bytes"));
        }
        let mut keys = HashMap::new();
        keys.insert(id.clone(), secret_bytes);
        Ok(Self {
            active_key_id: id,
            keys,
        })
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
        if secret_bytes.len() < 16 {
            return Err(JobError::InvalidInput("chave HMAC deve ter >= 16 bytes"));
        }
        self.keys.insert(id.clone(), secret_bytes);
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
        let tag = hmac_sha256(secret, &mac_input);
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
        let expected = hmac_sha256(secret, &mac_input);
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

        Ok(JobContext {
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
    max_delegation_depth: u8,
}

impl<'a> JobVerifier<'a> {
    pub fn new(keyring: &'a JobKeyRing, worker_name: impl Into<String>) -> Self {
        Self {
            keyring,
            worker_name: worker_name.into(),
            expected_purpose: None,
            revocation: None,
            max_delegation_depth: 0,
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

    pub fn with_max_delegation_depth(mut self, max_depth: u8) -> Self {
        self.max_delegation_depth = max_depth;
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
        if now_secs >= ctx.expires_at_secs || ctx.expires_at_secs <= ctx.issued_at_secs {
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
            if let Actor::User(ref uid) = ctx.on_behalf_of {
                if checker.is_user_revoked(uid) {
                    return Err(JobError::ActorRevoked(uid.to_string()));
                }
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

fn to_unix_secs(t: SystemTime) -> Result<u64, JobError> {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| JobError::InvalidInput("timestamp anterior à UNIX_EPOCH"))
}

fn canonical_context_fields(ctx: &JobContext) -> [String; 10] {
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
    push_field(&mut buf, "v1");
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
        let keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01").unwrap();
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
        let keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01").unwrap();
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
        let mut keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01").unwrap();
        let ctx = JobContext::from_state(&sample_state(), "corr_03", "notes.index", t0).unwrap();
        let signed = ctx.sign(&keyring).unwrap();

        // Rotaciona para k2 mantendo k1 válida; verifica ainda aceita k1.
        keyring.rotate("k2", b"rotated-hmac-secret-key-02").unwrap();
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
        let keyring = JobKeyRing::new("k1", b"super-secret-hmac-key-01").unwrap();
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
}
