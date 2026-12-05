//! # vexrs-policy
//!
//! Neutral policy model and static invariants I1–I13.
//!
//! This crate does **not** parse `.proto` files or descriptors directly: it
//! validates a pre-built [`PolicyModel`] (produced by `vexrs-build`), keeping
//! all policy verification logic testable without a Protobuf toolchain.

pub mod demo;
pub mod explain;
pub mod model;
pub mod report;
pub mod types;
pub mod validate;

pub use explain::{
    explain, format_explain, ExplainRequest, ExplainResult, ExplainStep, SimulatedActor, StepStatus,
};
pub use model::{FieldInfo, MethodInfo, PolicyModel, ServiceInfo};
pub use report::{
    analyze as analyze_report, format_report, MethodReportRow, PolicyReport, ReportFormat,
    ReportWarning, TargetException,
};
pub use types::{
    ApiKeyAccess, Auth, FieldPolicy, MethodPolicy, MinRole, RateKey, RateLimit, Scope,
    ServicePolicy, Surface,
};
pub use validate::{
    effective_scope, format_violations, validate, Invariant, ValidateOptions, Violation,
};
