//! Fakes usados só nos testes do crate.

use vexrs_core::{AuthorizedState, Role};

use crate::auth::{
    AuthError, Authenticator, BoxFuture, ContextResolver, CredentialKind, HeaderView, Principal,
};
use crate::context::RequestedContext;

pub struct MapHeaders(Vec<(String, String)>);

impl MapHeaders {
    pub fn new(pairs: &[(&str, &str)]) -> Self {
        Self(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }
}

impl HeaderView for MapHeaders {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct FakeAuthenticator {
    kind: CredentialKind,
    header: &'static str,
}

impl FakeAuthenticator {
    pub fn new(kind: CredentialKind, header: &'static str) -> Self {
        Self { kind, header }
    }
}

impl Authenticator for FakeAuthenticator {
    fn kind(&self) -> CredentialKind {
        self.kind
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get(self.header).is_some()
    }

    fn authenticate<'a>(
        &'a self,
        _headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let kind = self.kind;
        Box::pin(async move {
            Ok(Principal {
                kind,
                subject: "test".to_string(),
                role: Some(Role::Member),
            })
        })
    }
}

pub struct DenyAllResolver;

impl ContextResolver for DenyAllResolver {
    fn resolve<'a>(
        &'a self,
        _principal: &'a Principal,
        _context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async { Err(AuthError::PermissionDenied("teste".to_string())) })
    }
}
