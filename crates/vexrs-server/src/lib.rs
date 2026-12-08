//! # vexrs-server
//!
//! Vexrs server core:
//!
//! - [`auth`]: `Authenticator`, `HeaderView`, and credential selection.
//! - [`context`]: `x-vexrs-context` header parser.
//! - [`builder`]: `Vexrs::builder()...build()` with boot-time invariant checks.
//! - [`engine`]: engine-neutral [`AuthorizationEngine`] trait and opaque [`EngineQuery`].
//! - [`events`]: structured security decision events.
//! - [`error_layer`]: tower layer that logs and strips `x-vexrs-source-details-bin`.
//! - [`gate`]: tower authorization gate (`VexrsGateLayer`).
//! - [`idempotency`]: idempotency store and composite key.
//! - [`rate_limit`]: per-method/IP/actor/tenant rate limiter.
//! - [`request`]: `RequestExt` for `tonic::Request<T>`.
//! - [`role_cache`]: role cache with TTL and explicit invalidation.

#[cfg(feature = "diagnostics")]
macro_rules! stage {
    ($vexrs:expr, $stage:expr, $outcome:expr) => {
        $vexrs.record_stage($stage, $outcome);
    };
}

#[cfg(not(feature = "diagnostics"))]
macro_rules! stage {
    ($vexrs:expr, $stage:expr, $outcome:expr) => {};
}

pub mod auth;
pub mod builder;
pub mod context;
#[cfg(feature = "diagnostics")]
pub mod diagnostics;
pub mod engine;
pub mod error_layer;
pub mod events;
pub mod gate;
pub mod idempotency;
pub mod rate_limit;
pub mod request;
pub mod role_cache;
pub mod store;
mod store_bounds;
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
#[cfg(feature = "diagnostics")]
pub use diagnostics::{Stage, StageOutcome, StageRecord, StageRecorder};
pub use engine::{
    Allowed, AuthorizationEngine, AuthzError, AuthzHandle, DenyAs, EngineCredential,
    EngineDecision, EngineEnforcement, EngineError, EngineQuery, EngineQueryStage,
    EngineResourceData, PolicyResource, ResourceAttrValue, ResourceAttrs,
};
pub use error_layer::{StripSourceDetailsLayer, StripSourceDetailsService};
pub use events::{
    Decision, ReasonCode, SamplingSecurityEventSink, SecurityEvent, SecurityEventSink,
    TracingSecurityEventSink,
};
pub use gate::{authorize_request, VexrsGateLayer, VexrsGateService};
pub use idempotency::{
    validate_idempotency_key, CachedResponse, IdempotencyKey, IdempotencyLookup, IdempotencyStore,
    InMemoryIdempotencyStore, OwnershipToken, DEFAULT_INFLIGHT_LEASE,
    DEFAULT_MAX_CACHED_RESPONSE_BYTES,
};
pub use rate_limit::{
    InMemoryRateLimiter, IpCidr, PeerAddr, RateLimitDecision, RateLimiter, TrustedProxies,
};
pub use request::RequestExt;
pub use role_cache::{
    CachedContextResolver, InMemoryRoleCache, RoleCache, RoleCacheKey, DEFAULT_ROLE_CACHE_TTL,
};
pub use store::{DeploymentMode, StoreError, StoreFailurePolicy};
pub use telemetry::{
    is_health_check_path, InMemoryMetrics, MethodMetricSnapshot, MetricKey, MetricsRecorder,
    TracingMetrics, VexrsTelemetryLayer, VexrsTelemetryService, GRPC_HEALTH_PREFIX,
};
