//! Header `x-vexrs-context` (spec §2.6): `<org>/<tenant>`; tenant vazio = escopo de organização.
//! O servidor **nunca** confia nele: o `ContextResolver` valida contra a credencial.

use std::fmt;

use vexrs_core::ids::validate_id;
use vexrs_core::IdError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedContext {
    pub organization: String,
    pub tenant: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextParseError {
    Empty,
    InvalidId(IdError),
}

impl fmt::Display for ContextParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContextParseError::Empty => write!(f, "contexto vazio"),
            ContextParseError::InvalidId(e) => write!(f, "contexto inválido: {}", e),
        }
    }
}

impl std::error::Error for ContextParseError {}

impl RequestedContext {
    /// Aceita `acme/prod`, `acme/` e `acme` (os dois últimos = escopo de organização).
    pub fn parse(raw: &str) -> Result<Self, ContextParseError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(ContextParseError::Empty);
        }
        let (org, tenant) = match raw.split_once('/') {
            Some((o, t)) => (o, t),
            None => (raw, ""),
        };
        validate_id(org).map_err(ContextParseError::InvalidId)?;
        let tenant = if tenant.is_empty() {
            None
        } else {
            validate_id(tenant).map_err(ContextParseError::InvalidId)?;
            Some(tenant.to_string())
        };
        Ok(Self {
            organization: org.to_string(),
            tenant,
        })
    }

    /// Valor do header, sempre no formato `<org>/<tenant>`.
    pub fn to_header_value(&self) -> String {
        format!(
            "{}/{}",
            self.organization,
            self.tenant.as_deref().unwrap_or("")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_org_and_tenant() {
        let c = RequestedContext::parse("acme/prod").unwrap();
        assert_eq!(c.organization, "acme");
        assert_eq!(c.tenant.as_deref(), Some("prod"));
        assert_eq!(c.to_header_value(), "acme/prod");
    }

    #[test]
    fn empty_tenant_means_organization_scope() {
        for raw in ["acme/", "acme"] {
            let c = RequestedContext::parse(raw).unwrap();
            assert_eq!(c.organization, "acme");
            assert_eq!(c.tenant, None);
            assert_eq!(c.to_header_value(), "acme/");
        }
    }

    #[test]
    fn rejects_empty_and_invalid() {
        assert_eq!(RequestedContext::parse("  "), Err(ContextParseError::Empty));
        assert!(RequestedContext::parse("/prod").is_err());
        assert!(RequestedContext::parse("ac me/prod").is_err());
        assert!(RequestedContext::parse("acme/prod/extra").is_err());
    }
}
