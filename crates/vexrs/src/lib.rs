//! # vexrs
//!
//! **Vexrs: Verified EXposure Rules for Services.**
//!
//! Umbrella crate re-exporting the foundational Vexrs crates:
//!
//! - [`core`] (`vexrs-core`): roles, actors, [`AuthorizedState`](core::AuthorizedState), [`TenantScope`](core::TenantScope), and typed IDs.
//! - [`policy`] (`vexrs-policy`): `.proto` exposure-rule model and static invariants (`I1`–`I13`).
//! - [`errors`] (`vexrs-errors`): typed gRPC error codes and non-leaking public error mapping.

pub use vexrs_core as core;
pub use vexrs_errors as errors;
pub use vexrs_policy as policy;
