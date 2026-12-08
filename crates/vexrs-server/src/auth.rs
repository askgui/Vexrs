//! Extensible authentication and credential selection.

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
    /// Role reported by the credential (e.g., an API key's role).
    pub role: Option<Role>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Vira `Unauthenticated`.
    Unauthenticated(String),
    /// Vira `PermissionDenied`.
    PermissionDenied(String),
    /// Vira `Unavailable` (ex.: backend de cache de papéis indisponível em `FailClosed`).
    Unavailable(String),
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

/// Resolves whether the authenticated principal belongs to the requested organization/tenant.
pub trait ContextResolver: Send + Sync {
    /// Indica se este resolver mantém um cache local em memória (não compartilhado entre réplicas).
    fn uses_in_memory_cache(&self) -> bool {
        false
    }

    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>>;
}

impl ContextResolver for Box<dyn ContextResolver> {
    fn uses_in_memory_cache(&self) -> bool {
        (**self).uses_in_memory_cache()
    }

    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        (**self).resolve(principal, context)
    }
}

/// Credential selection behavior; defaults to rejecting multiple credentials (`Strict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredentialMode {
    #[default]
    Strict,
    FirstWins,
}

/// Precedence in `FirstWins` mode: API key, portal token, Bearer.
fn rank(kind: CredentialKind) -> u8 {
    match kind {
        CredentialKind::ApiKey => 0,
        CredentialKind::ScopedToken => 1,
        CredentialKind::Bearer => 2,
    }
}

/// Pluggable verifier for opaque tokens or JWTs.
pub trait TokenVerifier: Send + Sync {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Principal, AuthError>>;
}

/// Identity returned by [`ApiKeyVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyIdentity {
    pub id: String,
    /// API key role; defaults to `Role::Member` when `None`.
    pub role: Option<Role>,
}

/// Pluggable verifier for API keys.
pub trait ApiKeyVerifier: Send + Sync {
    fn verify<'a>(&'a self, api_key: &'a str) -> BoxFuture<'a, Result<ApiKeyIdentity, AuthError>>;
}

/// Built-in `Authorization: Bearer <token>` authenticator.
pub struct JwtBearer<V> {
    verifier: V,
}

impl<V> JwtBearer<V> {
    pub fn new(verifier: V) -> Self {
        Self { verifier }
    }
}

impl<V: TokenVerifier> Authenticator for JwtBearer<V> {
    fn kind(&self) -> CredentialKind {
        CredentialKind::Bearer
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get("authorization").is_some()
    }

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let raw = headers.get("authorization").unwrap_or("").to_string();
        Box::pin(async move {
            let token = raw
                .strip_prefix("Bearer ")
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| AuthError::Unauthenticated("cabeçalho Bearer inválido".into()))?;
            let mut principal = self.verifier.verify(token).await?;
            principal.kind = CredentialKind::Bearer;
            Ok(principal)
        })
    }
}

/// Built-in `x-api-key` authenticator defaulting to `Role::Member` when role is omitted.
pub struct ApiKeyAuthenticator<V> {
    verifier: V,
}

impl<V> ApiKeyAuthenticator<V> {
    pub fn new(verifier: V) -> Self {
        Self { verifier }
    }
}

impl<V: ApiKeyVerifier> Authenticator for ApiKeyAuthenticator<V> {
    fn kind(&self) -> CredentialKind {
        CredentialKind::ApiKey
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get(vexrs_core::headers::API_KEY).is_some()
    }

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let raw = headers
            .get(vexrs_core::headers::API_KEY)
            .unwrap_or("")
            .trim()
            .to_string();
        Box::pin(async move {
            if raw.is_empty() {
                return Err(AuthError::Unauthenticated("x-api-key vazio".into()));
            }
            let identity = self.verifier.verify(&raw).await?;
            Ok(Principal {
                kind: CredentialKind::ApiKey,
                subject: identity.id,
                role: Some(identity.role.unwrap_or(Role::Member)),
            })
        })
    }
}

/// Built-in `x-vexrs-token` authenticator for the `PORTAL` surface.
pub struct ScopedTokenAuthenticator<V> {
    verifier: V,
}

impl<V> ScopedTokenAuthenticator<V> {
    pub fn new(verifier: V) -> Self {
        Self { verifier }
    }
}

impl<V: TokenVerifier> Authenticator for ScopedTokenAuthenticator<V> {
    fn kind(&self) -> CredentialKind {
        CredentialKind::ScopedToken
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get(vexrs_core::headers::PORTAL_TOKEN).is_some()
    }

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let raw = headers
            .get(vexrs_core::headers::PORTAL_TOKEN)
            .unwrap_or("")
            .trim()
            .to_string();
        Box::pin(async move {
            if raw.is_empty() {
                return Err(AuthError::Unauthenticated("x-vexrs-token vazio".into()));
            }
            let mut principal = self.verifier.verify(&raw).await?;
            principal.kind = CredentialKind::ScopedToken;
            Ok(principal)
        })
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

    struct StaticTokenVerifier;
    impl TokenVerifier for StaticTokenVerifier {
        fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Principal, AuthError>> {
            let tok = token.to_string();
            Box::pin(async move {
                Ok(Principal {
                    kind: CredentialKind::Bearer,
                    subject: tok,
                    role: None,
                })
            })
        }
    }

    struct DefaultRoleApiKeyVerifier;
    impl ApiKeyVerifier for DefaultRoleApiKeyVerifier {
        fn verify<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<ApiKeyIdentity, AuthError>> {
            let id = format!("id_{}", key);
            Box::pin(async move { Ok(ApiKeyIdentity { id, role: None }) })
        }
    }

    #[tokio::test]
    async fn builtin_authenticators_parse_headers_and_default_api_key_role() {
        let jwt = JwtBearer::new(StaticTokenVerifier);
        let bearer_hdrs = MapHeaders::new(&[("authorization", "Bearer tok_abc")]);
        assert!(jwt.matches(&bearer_hdrs));
        let p = jwt.authenticate(&bearer_hdrs).await.unwrap();
        assert_eq!(p.subject, "tok_abc");

        let api_key = ApiKeyAuthenticator::new(DefaultRoleApiKeyVerifier);
        let key_hdrs = MapHeaders::new(&[(headers::API_KEY, "k_live")]);
        let pk = api_key.authenticate(&key_hdrs).await.unwrap();
        assert_eq!(pk.role, Some(Role::Member));

        let portal = ScopedTokenAuthenticator::new(StaticTokenVerifier);
        let portal_hdrs = MapHeaders::new(&[(headers::PORTAL_TOKEN, "pt_inv_1")]);
        let pp = portal.authenticate(&portal_hdrs).await.unwrap();
        assert_eq!(pp.kind, CredentialKind::ScopedToken);
        assert_eq!(pp.subject, "pt_inv_1");
    }
}
