//! Instrumentação por etapa do portão (habilitada apenas com a feature `diagnostics`).
//!
//! Sem a feature `diagnostics`, este módulo e [`Stage`] não existem no crate, garantindo
//! custo zero e nenhuma superfície de diagnóstico em binários de produção.

/// Etapas do pipeline do portão Vexrs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    Version,
    Credential,
    Authenticate,
    Context,
    Membership,
    Role,
    Surface,
    ApiKey,
    RateLimit,
    Idempotency,
    EngineGate,
    Handler,
    EngineResource,
    ErrorLayer,
    Response,
}

/// Desfecho observado em uma etapa do portão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageOutcome {
    Pass,
    Fail,
    Skip,
}

/// Registro de execução de uma etapa do pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageRecord {
    pub stage: Stage,
    pub outcome: StageOutcome,
    pub seq: u64,
}

/// Coletor de etapas para o harness de testes.
pub trait StageRecorder: Send + Sync {
    fn record(&self, rec: StageRecord);
}
