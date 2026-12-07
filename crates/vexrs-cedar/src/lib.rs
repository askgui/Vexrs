//! # vexrs-cedar
//!
//! Opt-in Cedar authorization engine plugin for Vexrs.
//!
//! Implements [`vexrs_server::AuthorizationEngine`] in-process while keeping
//! `vexrs-server` completely independent from `cedar-policy`.

pub mod diff;
pub mod engine;
pub mod error;
pub mod limits;
pub mod loader;
pub mod principal;
pub mod provider;
pub mod schema_gen;
pub mod uid;

pub use diff::{diff_snapshots, CedarDiff, PolicyChange, PolicyChangeKind};
pub use engine::{
    CedarEngine, CedarEngineBuilder, Enforcement, OfflineExplainQuery, MAX_SHADOW_WINDOW,
};
pub use error::{CedarBuildError, ProviderError};
pub use limits::EngineLimits;
pub use loader::{
    count_policies_for_action, load_and_validate_snapshot, verify_model_against_snapshot,
    PolicyProvider, PolicySnapshot, PolicySource, SchemaSource,
};
pub use provider::{
    is_reserved_attr_name, AttrValue, EntityProvider, ExtraEntity, ProviderContext,
    DEFAULT_ENTITY_CACHE_MAX_ENTRIES,
};
pub use schema_gen::{generate_cedar_schema, CedarSchemaOptions};
pub use vexrs_server::{
    Allowed, AuthzError, AuthzHandle, PolicyResource as CedarResource, ResourceAttrValue,
    ResourceAttrs,
};
