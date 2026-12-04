//! # vexrs-server
//!
//! Núcleo do servidor Vexrs:
//!
//! - [`auth`]: traits `Authenticator`, `HeaderView` e a escolha de credencial (§7.2, §11.2).
//! - [`context`]: parse do header `x-vexrs-context` (§2.6).
//! - [`builder`]: `Vexrs::builder()...build()` com a verificação no boot (§8).
//! - [`error_layer`]: camada tower que registra e remove `x-vexrs-source-details-bin` (§7.5).
//! - [`request`]: `RequestExt` para `tonic::Request<T>` (§7.3).
//!
//! Próximos passos (veja `docs/FIRST-TASKS.md`):
//! 1. Camada tower/tonic que usa `HeaderView` sobre `http::HeaderMap`.
//! 2. Camadas: política, rate limit, idempotência, eventos de decisão (§7.12).

pub mod auth;
pub mod builder;
pub mod context;
pub mod error_layer;
pub mod request;

#[cfg(test)]
pub(crate) mod testutil;

pub use auth::{
    pick_authenticator, AuthError, Authenticator, BoxFuture, ContextResolver, CredentialKind,
    CredentialMode, HeaderView, Principal,
};
pub use builder::{BuildError, Vexrs, VexrsBuilder};
pub use context::{ContextParseError, RequestedContext};
pub use error_layer::{StripSourceDetailsLayer, StripSourceDetailsService};
pub use request::RequestExt;
