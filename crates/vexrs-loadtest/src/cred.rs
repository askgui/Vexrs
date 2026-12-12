//! Credenciais das personas: resolvidas do ambiente, nunca impressas.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use http::{HeaderName, HeaderValue};
use sha2::Sha256;

use crate::config::{CredKind, Persona};
use crate::wire::{H_API_KEY, H_CONTEXT, H_TOKEN, H_VERSION};
use crate::Result;

type HmacSha256 = Hmac<Sha256>;

/// Texto sensível: `Debug` e `Display` nunca mostram o conteúdo.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Secret(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Cabeçalhos fixos de uma persona (credencial + contexto + versão do protocolo).
#[derive(Clone)]
pub struct PersonaRt {
    pub name: String,
    pub weight: u32,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl fmt::Debug for PersonaRt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonaRt")
            .field("name", &self.name)
            .field("weight", &self.weight)
            .field("headers", &"[REDACTED]")
            .finish()
    }
}

fn env_secret(var: &str, persona: &str) -> Result<Secret> {
    match std::env::var(var) {
        Ok(v) if !v.trim().is_empty() => Ok(Secret::new(v.trim().to_string())),
        _ => Err(format!(
            "persona `{persona}`: a variável de ambiente `{var}` não está definida ou está vazia"
        )),
    }
}

fn header(
    name: &str,
    value: &str,
    sensitive: bool,
    persona: &str,
) -> Result<(HeaderName, HeaderValue)> {
    let n = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| format!("persona `{persona}`: cabeçalho `{name}` inválido"))?;
    let mut v = HeaderValue::from_str(value).map_err(|_| {
        // Não ecoa o valor: pode ser um segredo.
        format!("persona `{persona}`: valor inválido para o cabeçalho `{name}`")
    })?;
    v.set_sensitive(sensitive);
    Ok((n, v))
}

/// Assina um JWT HS256 de teste (`sub` + `role`), no mesmo formato aceito pelos
/// servidores de teste do Vexrs.
pub fn sign_test_jwt(secret: &Secret, subject: &str, role: &str) -> Result<Secret> {
    let head = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::json!({ "sub": subject, "role": role })
            .to_string()
            .as_bytes(),
    );
    let input = format!("{head}.{payload}");
    let mut mac = HmacSha256::new_from_slice(secret.expose().as_bytes())
        .map_err(|_| "segredo HS256 inválido".to_string())?;
    mac.update(input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(Secret::new(format!("{input}.{sig}")))
}

pub fn resolve_persona(p: &Persona) -> Result<PersonaRt> {
    let mut headers = vec![header(H_VERSION, "1", false, &p.name)?];
    match p.kind {
        CredKind::Anonymous => {}
        CredKind::Bearer => {
            let s = env_secret(p.token_env.as_deref().unwrap_or_default(), &p.name)?;
            headers.push(header(
                "authorization",
                &format!("Bearer {}", s.expose()),
                true,
                &p.name,
            )?);
        }
        CredKind::ApiKey => {
            let s = env_secret(p.token_env.as_deref().unwrap_or_default(), &p.name)?;
            headers.push(header(H_API_KEY, s.expose(), true, &p.name)?);
        }
        CredKind::PortalToken => {
            let s = env_secret(p.token_env.as_deref().unwrap_or_default(), &p.name)?;
            headers.push(header(H_TOKEN, s.expose(), true, &p.name)?);
        }
        CredKind::BearerHs256Test => {
            let secret = env_secret(p.secret_env.as_deref().unwrap_or_default(), &p.name)?;
            let jwt = sign_test_jwt(
                &secret,
                p.subject.as_deref().unwrap_or_default(),
                p.jwt_role.as_deref().unwrap_or("MEMBER"),
            )?;
            headers.push(header(
                "authorization",
                &format!("Bearer {}", jwt.expose()),
                true,
                &p.name,
            )?);
        }
    }
    if let Some(ctx) = &p.context {
        headers.push(header(H_CONTEXT, ctx, false, &p.name)?);
    }
    Ok(PersonaRt {
        name: p.name.clone(),
        weight: p.weight,
        headers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_never_prints() {
        let s = Secret::new("super-secreto".into());
        assert!(!format!("{s:?}").contains("super"));
        assert!(!format!("{s}").contains("super"));
        assert_eq!(s.expose(), "super-secreto");
    }

    #[test]
    fn test_jwt_has_three_parts_and_is_deterministic() {
        let secret = Secret::new("k".into());
        let a = sign_test_jwt(&secret, "alice", "MEMBER").expect("jwt");
        let b = sign_test_jwt(&secret, "alice", "MEMBER").expect("jwt");
        assert_eq!(a.expose(), b.expose());
        assert_eq!(a.expose().split('.').count(), 3);
        let c = sign_test_jwt(&secret, "bob", "MEMBER").expect("jwt");
        assert_ne!(a.expose(), c.expose());
    }

    #[test]
    fn missing_env_error_names_variable_not_value() {
        let p = Persona {
            name: "x".into(),
            kind: CredKind::Bearer,
            token_env: Some("VEXRS_LT_DEFINITELY_UNSET_VAR".into()),
            secret_env: None,
            subject: None,
            jwt_role: None,
            context: None,
            role: crate::config::DeclaredRole::Member,
            weight: 1,
        };
        let err = resolve_persona(&p).unwrap_err();
        assert!(err.contains("VEXRS_LT_DEFINITELY_UNSET_VAR"));
    }

    #[test]
    fn anonymous_persona_only_carries_protocol_version_and_context() {
        let p = Persona {
            name: "anon".into(),
            kind: CredKind::Anonymous,
            token_env: None,
            secret_env: None,
            subject: None,
            jwt_role: None,
            context: Some("org/".into()),
            role: crate::config::DeclaredRole::None,
            weight: 1,
        };
        let rt = resolve_persona(&p).expect("persona");
        let names: Vec<_> = rt
            .headers
            .iter()
            .map(|(n, _)| n.as_str().to_string())
            .collect();
        assert_eq!(names, vec!["x-vexrs-version", "x-vexrs-context"]);
        assert!(format!("{rt:?}").contains("REDACTED"));
    }
}
