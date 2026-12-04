//! # vexrs-policy
//!
//! Modelo neutro de política e as invariantes I1–I12 (spec §6 e §8).
//!
//! Este crate **não** lê `.proto` nem descriptors: ele recebe um [`PolicyModel`]
//! já montado. O `vexrs-build` (protótipo da §8) será quem converte o
//! `DescriptorPool` do `prost-reflect` em [`PolicyModel`]. Assim, toda a lógica
//! de validação é testável sem toolchain de protobuf.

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
