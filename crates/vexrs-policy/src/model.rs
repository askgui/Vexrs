//! Modelo neutro: o que o validador precisa saber do contrato.

use crate::types::{FieldPolicy, MethodPolicy, ServicePolicy};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FieldInfo {
    pub name: String,
    pub policy: Option<FieldPolicy>,
    /// Nested message subfields inspected when `ValidateOptions::scan_depth > 1`.
    pub nested_fields: Vec<FieldInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MethodInfo {
    pub name: String,
    pub policy: Option<MethodPolicy>,
    /// Campos da mensagem de requisição (nível superior; subcampos em `FieldInfo::nested_fields`).
    pub request_fields: Vec<FieldInfo>,
    pub client_streaming: bool,
    pub server_streaming: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceInfo {
    pub package: String,
    pub name: String,
    pub policy: Option<ServicePolicy>,
    pub methods: Vec<MethodInfo>,
}

impl ServiceInfo {
    /// `pacote.Servico` (ou `Servico` se o pacote estiver vazio, sem ponto inicial).
    pub fn full_name(&self) -> String {
        if self.package.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.package, self.name)
        }
    }

    /// `pacote.Servico/Metodo`
    pub fn method_full_name(&self, method: &MethodInfo) -> String {
        format!("{}/{}", self.full_name(), method.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyModel {
    /// Versão do esquema interno do modelo; impede boot com decoder desatualizado (ADR-030).
    pub schema_version: u32,
    pub services: Vec<ServiceInfo>,
}

impl Default for PolicyModel {
    fn default() -> Self {
        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            services: Vec::new(),
        }
    }
}

impl PolicyModel {
    /// Versão atual do modelo produzido por `vexrs-build` (v2 = suporte a `engine`).
    pub const CURRENT_SCHEMA_VERSION: u32 = 2;

    pub fn method_count(&self) -> usize {
        self.services.iter().map(|s| s.methods.len()).sum()
    }
}
