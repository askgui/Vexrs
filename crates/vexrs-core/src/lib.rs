//! # vexrs-core
//!
//! **Vexrs: Verified EXposure Rules for Services.**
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

/// Official tagline: what the acronym V-EX-R-S stands for.
///
/// "Verified" means checked automatically at build, boot, and test time; it is not a formal proof.
pub const TAGLINE: &str = "Verified EXposure Rules for Services";

pub use common::{CivilDate, CommonTypeError, DecimalText, PageInfo, Pagination};
pub use ids::{IdError, OrganizationId, TenantId, UserId};
pub use role::Role;
pub use secret::SecretString;
pub use state::{Actor, AuthorizedState, ScopeError, TenantScope};

#[cfg(test)]
mod tagline_tests {
    use super::TAGLINE;

    #[test]
    fn tagline_is_the_official_phrase() {
        assert_eq!(TAGLINE, "Verified EXposure Rules for Services");
    }
}
