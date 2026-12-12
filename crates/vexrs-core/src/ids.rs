//! Identificadores tipados (princípio 6 da spec).

use std::fmt;

/// Tamanho máximo aceito para um identificador.
pub const MAX_ID_LEN: usize = 128;

/// Erro de validação de identificador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    Empty,
    TooLong(usize),
    InvalidChar(char),
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdError::Empty => write!(f, "identificador vazio"),
            IdError::TooLong(n) => {
                write!(f, "identificador longo demais ({} > {})", n, MAX_ID_LEN)
            }
            IdError::InvalidChar(c) => write!(f, "caractere inválido em identificador: {:?}", c),
        }
    }
}

impl std::error::Error for IdError {}

/// Aceita `[A-Za-z0-9_-]`, de 1 a [`MAX_ID_LEN`] caracteres.
pub fn validate_id(raw: &str) -> Result<(), IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty);
    }
    if raw.len() > MAX_ID_LEN {
        return Err(IdError::TooLong(raw.len()));
    }
    if let Some(c) = raw
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '-'))
    {
        return Err(IdError::InvalidChar(c));
    }
    Ok(())
}

/// Declara um ou mais IDs nominais.
///
/// ```
/// vexrs_core::typed_id!(WidgetId);
/// let id = WidgetId::from_proto("widget_01").unwrap();
/// assert_eq!(id.as_str(), "widget_01");
/// assert!(WidgetId::from_proto("").is_err());
/// ```
#[macro_export]
macro_rules! typed_id {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
            pub struct $name(String);

            impl $name {
                /// Valida e constrói a partir do valor recebido no contrato (string).
                pub fn from_proto(raw: &str) -> ::std::result::Result<Self, $crate::IdError> {
                    $crate::ids::validate_id(raw)?;
                    Ok(Self(raw.to_owned()))
                }

                pub fn as_str(&self) -> &str {
                    &self.0
                }
            }

            impl ::std::fmt::Display for $name {
                fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                    f.write_str(&self.0)
                }
            }
        )+
    };
}

typed_id!(
    /// Um tenant dentro de uma organização.
    TenantId,
    /// Uma organização.
    OrganizationId,
    /// Um usuário.
    UserId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_ids() {
        assert!(TenantId::from_proto("acme").is_ok());
        assert!(UserId::from_proto("usr_01-AB").is_ok());
    }

    #[test]
    fn rejects_invalid_ids() {
        assert_eq!(TenantId::from_proto(""), Err(IdError::Empty));
        assert_eq!(
            OrganizationId::from_proto("a/b"),
            Err(IdError::InvalidChar('/'))
        );
        let long = "a".repeat(MAX_ID_LEN + 1);
        assert_eq!(
            UserId::from_proto(&long),
            Err(IdError::TooLong(MAX_ID_LEN + 1))
        );
    }

    #[test]
    fn display_shows_inner_value() {
        let id = TenantId::from_proto("acme").unwrap();
        assert_eq!(id.to_string(), "acme");
    }
}
