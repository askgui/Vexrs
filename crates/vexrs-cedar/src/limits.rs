//! Limites obrigatórios de segurança e desempenho do motor Cedar.

use std::time::Duration;

/// Limites defensivos aplicados na carga de políticas e em cada decisão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineLimits {
    /// Tamanho máximo somado dos arquivos de política (padrão: 1 MiB).
    pub max_policy_bytes: usize,
    /// Número máximo de políticas estáticas carregadas (padrão: 5.000).
    pub max_policies: usize,
    /// Entidades máximas em uma decisão (padrão: 256).
    pub max_entities: usize,
    /// Atributos máximos por entidade (padrão: 64).
    pub max_attrs_per_entity: usize,
    /// Tamanho máximo em bytes de cada string de atributo (padrão: 4.096).
    pub max_attr_string_bytes: usize,
    /// Elementos máximos em um conjunto (`Set`) (padrão: 1.024).
    pub max_set_elements: usize,
    /// Profundidade máxima da hierarquia de entidades (padrão: 8).
    pub max_hierarchy_depth: usize,
    /// Tempo máximo total do `decide`, incluindo `EntityProvider` (padrão: 50 ms).
    pub decide_timeout: Duration,
}

impl Default for EngineLimits {
    fn default() -> Self {
        Self {
            max_policy_bytes: 1024 * 1024,
            max_policies: 5_000,
            max_entities: 256,
            max_attrs_per_entity: 64,
            max_attr_string_bytes: 4_096,
            max_set_elements: 1_024,
            max_hierarchy_depth: 8,
            decide_timeout: Duration::from_millis(50),
        }
    }
}
