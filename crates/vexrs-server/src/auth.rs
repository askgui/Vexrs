//! Autenticação extensível (spec §7.2) e escolha de credencial (spec §11.2).

use std::future::Future;
use std::pin::Pin;

use vexrs_core::{AuthorizedState, Role};

use crate::context::RequestedContext;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Leitura de headers sem depender de `http`/`tonic`.
pub trait HeaderView {
    fn get(&self, name: &str) -> Option<&str>;
}

impl HeaderView for http::HeaderMap {
    fn get(&self, name: &str) -> Option<&str> {
        http::HeaderMap::get(self, name).and_then(|v| v.to_str().ok())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    Bearer,
    ApiKey,
    ScopedToken,
}

/// Identidade autenticada, antes da resolução de contexto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub kind: CredentialKind,
    pub subject: String,
    /// Papel informado pela credencial (ex.: papel de uma API key, ADR-018).
    pub role: Option<Role>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Vira `Unauthenticated`.
    Unauthenticated(String),
    /// Vira `PermissionDenied`.
    PermissionDenied(String),
}

pub trait Authenticator: Send + Sync {
    fn kind(&self) -> CredentialKind;

    /// A requisição traz o header que este autenticador sabe tratar?
    fn matches(&self, headers: &dyn HeaderView) -> bool;

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>>;
}

/// "Este usuário pertence a esta organização/tenant?" (spec §7.2).
pub trait ContextResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>>;
}

/// ADR-006: o padrão é rejeitar mais de uma credencial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredentialMode {
    #[default]
    Strict,
    FirstWins,
}

/// Ordem do modo `first_wins` (spec §11.2): API key, token de portal, Bearer.
fn rank(kind: CredentialKind) -> u8 {
    match kind {
        CredentialKind::ApiKey => 0,
        CredentialKind::ScopedToken => 1,
        CredentialKind::Bearer => 2,
    }
}

/// Lista todos os autenticadores que reconhecem credencial presente nos headers.
pub fn matching_authenticators<'a>(
    authenticators: &'a [Box<dyn Authenticator>],
    headers: &dyn HeaderView,
) -> Vec<&'a dyn Authenticator> {
    authenticators
        .iter()
        .filter(|a| a.matches(headers))
        .map(AsRef::as_ref)
        .collect()
}

/// Escolhe o autenticador da requisição. `Ok(None)` = nenhuma credencial presente.
pub fn pick_authenticator<'a>(
    authenticators: &'a [Box<dyn Authenticator>],
    headers: &dyn HeaderView,
    mode: CredentialMode,
) -> Result<Option<&'a dyn Authenticator>, AuthError> {
    let mut matched = matching_authenticators(authenticators, headers);

    match matched.len() {
        0 => Ok(None),
        1 => Ok(Some(matched[0])),
        _ => match mode {
            CredentialMode::Strict => Err(AuthError::Unauthenticated(
                "mais de uma credencial na mesma requisição".to_string(),
            )),
            CredentialMode::FirstWins => {
                matched.sort_by_key(|a| rank(a.kind()));
                Ok(Some(matched[0]))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeAuthenticator, MapHeaders};
    use vexrs_core::headers;

    fn auths() -> Vec<Box<dyn Authenticator>> {
        vec![
            Box::new(FakeAuthenticator::new(
                CredentialKind::Bearer,
                "authorization",
            )),
            Box::new(FakeAuthenticator::new(
                CredentialKind::ApiKey,
                headers::API_KEY,
            )),
        ]
    }

    #[test]
    fn no_credential_yields_none() {
        let a = auths();
        let h = MapHeaders::new(&[]);
        let picked = pick_authenticator(&a, &h, CredentialMode::Strict).unwrap();
        assert!(picked.is_none());
    }

    #[test]
    fn single_credential_is_picked() {
        let a = auths();
        let h = MapHeaders::new(&[(headers::API_KEY, "k")]);
        let picked = pick_authenticator(&a, &h, CredentialMode::Strict).unwrap();
        assert_eq!(picked.unwrap().kind(), CredentialKind::ApiKey);
    }

    #[test]
    fn strict_rejects_two_credentials() {
        let a = auths();
        let h = MapHeaders::new(&[(headers::API_KEY, "k"), ("authorization", "Bearer x")]);
        let err = pick_authenticator(&a, &h, CredentialMode::Strict)
            .err()
            .unwrap();
        assert!(matches!(err, AuthError::Unauthenticated(_)));
    }

    #[test]
    fn first_wins_prefers_api_key() {
        let a = auths();
        let h = MapHeaders::new(&[(headers::API_KEY, "k"), ("authorization", "Bearer x")]);
        let picked = pick_authenticator(&a, &h, CredentialMode::FirstWins).unwrap();
        assert_eq!(picked.unwrap().kind(), CredentialKind::ApiKey);
    }
}
