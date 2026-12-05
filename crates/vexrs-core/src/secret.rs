//! Secret wrappers that never leak sensitive values in logs.

use std::fmt;

/// Guarda um segredo. `Debug` e `Display` mostram sempre `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Acesso explícito ao valor. Use só onde o segredo é realmente necessário.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_leaks_in_formatting() {
        let s = SecretString::new("super-secret");
        assert!(!format!("{:?}", s).contains("super-secret"));
        assert!(!format!("{}", s).contains("super-secret"));
        assert_eq!(s.expose(), "super-secret");
    }
}
