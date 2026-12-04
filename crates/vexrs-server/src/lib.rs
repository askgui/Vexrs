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
//! - [`request`]: `RequestExt` para `tonic::Request<T>` (§7.3).
//!
//! Próximos passos (veja `docs/FIRST-TASKS.md`):
//! 1. Camadas: rate limit, idempotência.

pub mod auth;
pub mod builder;
pub mod context;
pub mod error_layer;
pub mod events;
pub mod gate;
pub mod request;

#[cfg(test)]
pub(crate) mod testutil;

pub use auth::{
    matching_authenticators, pick_authenticator, AuthError, Authenticator, BoxFuture,
    ContextResolver, CredentialKind, CredentialMode, HeaderView, Principal,
};
pub use builder::{BuildError, Vexrs, VexrsBuilder};
pub use context::{ContextParseError, RequestedContext};
pub use error_layer::{StripSourceDetailsLayer, StripSourceDetailsService};
pub use events::{
    Decision, ReasonCode, SecurityEvent, SecurityEventSink, TracingSecurityEventSink,
};
pub use gate::{authorize_request, VexrsGateLayer, VexrsGateService};
pub use request::RequestExt;
