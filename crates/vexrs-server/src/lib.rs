//! # vexrs-server
//!
//! Núcleo do servidor Vexrs:
//!
//! - [`auth`]: traits `Authenticator`, `HeaderView` e a escolha de credencial (§7.2, §11.2).
//! - [`context`]: parse do header `x-vexrs-context` (§2.6).
//! - [`builder`]: `Vexrs::builder()...build()` com a verificação no boot (§8).
//! - [`events`]: eventos estruturados de decisão de segurança (§7.12, ADR-022).
//! - [`error_layer`]: camada tower que registra e remove `x-vexrs-source-details-bin` (§7.5).
//! - [`gate`]: camada tower de autorização (`VexrsGateLayer`, §5).
//! - [`idempotency`]: cache e chave de idempotência (§7.7).
//! - [`rate_limit`]: limitador de taxa por método/IP/ator/tenant (§7.8).
//! - [`request`]: `RequestExt` para `tonic::Request<T>` (§7.3).
//! - [`role_cache`]: cache de papéis com TTL e invalidação (§7.2, ADR-017).

pub mod auth;
pub mod builder;
pub mod context;
pub mod error_layer;
pub mod events;
pub mod gate;
pub mod idempotency;
pub mod rate_limit;
pub mod request;
pub mod role_cache;
pub mod telemetry;

#[cfg(test)]
pub(crate) mod testutil;

pub use auth::{
    matching_authenticators, pick_authenticator, ApiKeyAuthenticator, ApiKeyIdentity,
    ApiKeyVerifier, AuthError, Authenticator, BoxFuture, ContextResolver, CredentialKind,
    CredentialMode, HeaderView, JwtBearer, Principal, ScopedTokenAuthenticator, TokenVerifier,
};
pub use builder::{BuildError, Vexrs, VexrsBuilder};
pub use context::{ContextParseError, RequestedContext};
pub use error_layer::{StripSourceDetailsLayer, StripSourceDetailsService};
pub use events::{
    Decision, ReasonCode, SamplingSecurityEventSink, SecurityEvent, SecurityEventSink,
    TracingSecurityEventSink,
};
pub use gate::{authorize_request, VexrsGateLayer, VexrsGateService};
pub use idempotency::{
    validate_idempotency_key, CachedResponse, IdempotencyKey, IdempotencyLookup, IdempotencyStore,
    InMemoryIdempotencyStore,
};
pub use rate_limit::{InMemoryRateLimiter, RateLimitDecision, RateLimiter};
pub use request::RequestExt;
pub use role_cache::{
    CachedContextResolver, InMemoryRoleCache, RoleCache, RoleCacheKey, DEFAULT_ROLE_CACHE_TTL,
};
pub use telemetry::{
    is_health_check_path, InMemoryMetrics, MethodMetricSnapshot, MetricKey, MetricsRecorder,
    TracingMetrics, VexrsTelemetryLayer, VexrsTelemetryService, GRPC_HEALTH_PREFIX,
};
