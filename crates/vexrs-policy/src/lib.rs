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
    analyze as analyze_report, analyze_with_engine as analyze_report_with_engine, format_report,
    json_escape, MethodReportRow, PolicyReport, ReportFormat, ReportWarning, StalePolicyReview,
    TargetException,
};
pub use types::{
    ApiKeyAccess, Auth, EnginePolicy, EngineStage, FieldPolicy, MethodPolicy, MinRole, RateKey,
    RateLimit, Scope, ServicePolicy, Surface,
};
pub use validate::{
    effective_engine_stage, effective_scope, format_violations, is_valid_cedar_type_name, validate,
    Invariant, ValidateOptions, Violation,
};
