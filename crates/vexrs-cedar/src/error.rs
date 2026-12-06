//! Erros de configuração, carga, validação e provedor de entidades do `vexrs-cedar`.

use std::fmt;

use vexrs_policy::Violation;

/// Erro ao construir ou recarregar o [`crate::CedarEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CedarBuildError {
    InvalidConfig(String),
    SchemaParse {
        source: String,
        detail: String,
    },
    PolicyParse {
        source: String,
        detail: String,
    },
    PolicyLimitExceeded(String),
    TemplateNotAllowed(String),
    MissingAnnotation {
        source: String,
        policy_id: String,
        annotation: &'static str,
    },
    DuplicatePolicyId(String),
    ValidationFailed(Vec<String>),
    PolicyViolations(Vec<Violation>),
    ShadowExpiredOrInvalid(String),
    Io {
        path: String,
        detail: String,
    },
}

impl fmt::Display for CedarBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CedarBuildError::InvalidConfig(msg) => {
                write!(f, "configuração inválida do Cedar: {}", msg)
            }
            CedarBuildError::SchemaParse { source, detail } => {
                write!(f, "erro de schema Cedar em `{}`: {}", source, detail)
            }
            CedarBuildError::PolicyParse { source, detail } => {
                write!(f, "erro de política Cedar em `{}`: {}", source, detail)
            }
            CedarBuildError::PolicyLimitExceeded(msg) => {
                write!(f, "limite de políticas Cedar excedido: {}", msg)
            }
            CedarBuildError::TemplateNotAllowed(id) => {
                write!(
                    f,
                    "template/política linkada `{}` não é permitida na v1",
                    id
                )
            }
            CedarBuildError::MissingAnnotation {
                source,
                policy_id,
                annotation,
            } => write!(
                f,
                "política `{}` em `{}` sem anotação obrigatória `{}`",
                policy_id, source, annotation
            ),
            CedarBuildError::DuplicatePolicyId(id) => {
                write!(f, "anotação `@id(\"{}\")` duplicada entre políticas", id)
            }
            CedarBuildError::ValidationFailed(errs) => {
                write!(
                    f,
                    "validação estrita Cedar falhou:\n  {}",
                    errs.join("\n  ")
                )
            }
            CedarBuildError::PolicyViolations(vs) => {
                write!(f, "{}", vexrs_policy::format_violations(vs))
            }
            CedarBuildError::ShadowExpiredOrInvalid(msg) => {
                write!(f, "modo sombra inválido/expirado: {}", msg)
            }
            CedarBuildError::Io { path, detail } => {
                write!(f, "erro ao ler `{}`: {}", path, detail)
            }
        }
    }
}

impl std::error::Error for CedarBuildError {}

/// Erro retornado por um [`crate::EntityProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub message: String,
}

impl ProviderError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProviderError {}
