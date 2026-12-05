//! Modelo neutro: o que o validador precisa saber do contrato.

use crate::types::{FieldPolicy, MethodPolicy, ServicePolicy};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FieldInfo {
    pub name: String,
    pub policy: Option<FieldPolicy>,
    /// Subcampos de mensagem aninhada (usados quando `ValidateOptions::scan_depth > 1`, ADR-026).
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyModel {
    pub services: Vec<ServiceInfo>,
}

impl PolicyModel {
    pub fn method_count(&self) -> usize {
        self.services.iter().map(|s| s.methods.len()).sum()
    }
}
