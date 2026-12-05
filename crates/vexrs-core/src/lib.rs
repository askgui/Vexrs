//! # vexrs-core
//!
//! Core Vexrs domain and boundary types:
//!
//! - [`Role`]: ordered authorization roles.
//! - [`Actor`] and [`AuthorizedState`]: the sole source of caller scope and identity for handlers.
//! - [`typed_id!`]: nominal IDs instead of raw `String` values.
//! - [`SecretString`]: redacted secret wrapper that never leaks in logs.
//! - [`headers`]: wire protocol header names.

pub mod common;
pub mod headers;
pub mod ids;
pub mod role;
pub mod secret;
pub mod state;

pub use common::{CivilDate, CommonTypeError, DecimalText, PageInfo, Pagination};
pub use ids::{IdError, OrganizationId, TenantId, UserId};
pub use role::Role;
pub use secret::SecretString;
pub use state::{Actor, AuthorizedState, ScopeError, TenantScope};
