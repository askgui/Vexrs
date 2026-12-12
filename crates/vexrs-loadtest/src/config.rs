//! Arquivo de configuração do teste de carga (`loadtest.toml`).
//!
//! Segredos nunca ficam no arquivo: credenciais são lidas de variáveis de ambiente
//! (`token_env`, `secret_env`) e os corpos podem referenciar `${env:NOME}`.

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::code::Code;
use crate::Result;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub target: Target,
    #[serde(default)]
    pub safety: Safety,
    #[serde(default)]
    pub proto: ProtoSource,
    #[serde(default)]
    pub criteria: Criteria,
    pub load: Load,
    #[serde(rename = "persona")]
    pub personas: Vec<Persona>,
    #[serde(rename = "journey")]
    pub journeys: Vec<Journey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    /// gRPC nativo sobre HTTP/2 (h2c).
    Grpc,
    /// gRPC-Web sobre HTTP/1.1.
    GrpcWeb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Local,
    Staging,
    Production,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// `http://host:porta` (TLS não é suportado nesta versão).
    pub url: String,
    #[serde(default = "default_transport")]
    pub transport: Transport,
    #[serde(default = "default_environment")]
    pub environment: Environment,
    #[serde(default = "default_timeout_ms")]
    pub request_timeout_ms: u64,
}

fn default_transport() -> Transport {
    Transport::Grpc
}
fn default_environment() -> Environment {
    Environment::Local
}
fn default_timeout_ms() -> u64 {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Safety {
    /// Passos de escrita (métodos não `read_only`) só rodam com `allow_writes = true`.
    #[serde(default)]
    pub allow_writes: bool,
    #[serde(default = "default_max_users")]
    pub max_users: u32,
    #[serde(default = "default_max_duration")]
    pub max_duration_secs: u64,
}

impl Default for Safety {
    fn default() -> Self {
        Safety {
            allow_writes: false,
            max_users: default_max_users(),
            max_duration_secs: default_max_duration(),
        }
    }
}

fn default_max_users() -> u32 {
    2_000
}
fn default_max_duration() -> u64 {
    3_600
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtoSource {
    /// Diretórios `.proto` (compilados com `protoc`).
    #[serde(default)]
    pub dirs: Vec<String>,
    /// Alternativa: descriptor set já gerado (`vexrs gen --descriptor-only`).
    #[serde(default)]
    pub descriptor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Criteria {
    #[serde(default = "default_p95")]
    pub p95_ms: f64,
    #[serde(default = "default_p99")]
    pub p99_ms: f64,
    /// Fração (0.01 = 1%) de respostas inesperadas, `ResourceExhausted`, `Aborted`,
    /// erros de transporte e timeouts. Violações de segurança têm tolerância zero sempre.
    #[serde(default = "default_error_rate")]
    pub max_error_rate: f64,
    /// Atraso máximo (p99) entre o instante agendado e o real de cada usuário virtual.
    /// Acima disso o gerador é o gargalo e o nível é marcado como inválido.
    #[serde(default = "default_lag_ms")]
    pub max_client_lag_ms: f64,
}

impl Default for Criteria {
    fn default() -> Self {
        Criteria {
            p95_ms: default_p95(),
            p99_ms: default_p99(),
            max_error_rate: default_error_rate(),
            max_client_lag_ms: default_lag_ms(),
        }
    }
}

fn default_p95() -> f64 {
    500.0
}
fn default_p99() -> f64 {
    1_500.0
}
fn default_error_rate() -> f64 {
    0.01
}
fn default_lag_ms() -> f64 {
    100.0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Poucos usuários: valida jornadas e expectativas antes de carregar.
    Smoke,
    /// `users` simultâneos por `duration_secs`.
    Hold,
    /// Degraus crescentes de usuários (`steps`).
    Staircase,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Load {
    #[serde(default = "default_mode")]
    pub mode: Mode,
    #[serde(default)]
    pub users: u32,
    #[serde(default = "default_duration")]
    pub duration_secs: u64,
    /// Subida gradual (não medida) antes de cada nível.
    #[serde(default = "default_ramp")]
    pub ramp_secs: u64,
    #[serde(default)]
    pub steps: Vec<u32>,
    #[serde(default = "default_duration")]
    pub step_duration_secs: u64,
}

fn default_mode() -> Mode {
    Mode::Hold
}
fn default_duration() -> u64 {
    60
}
fn default_ramp() -> u64 {
    10
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredKind {
    Bearer,
    ApiKey,
    PortalToken,
    /// JWT HS256 assinado localmente — **apenas** para servidores de teste/local.
    BearerHs256Test,
    Anonymous,
}

/// Papel declarado da persona (usado só na análise prévia; o servidor decide de verdade).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum DeclaredRole {
    #[serde(rename = "NONE")]
    None,
    #[serde(rename = "MEMBER")]
    Member,
    #[serde(rename = "ADMIN_ROLE")]
    AdminRole,
    #[serde(rename = "PLATFORM_ADMIN")]
    PlatformAdmin,
}

impl DeclaredRole {
    pub fn rank(self) -> u8 {
        match self {
            DeclaredRole::None => 0,
            DeclaredRole::Member => 1,
            DeclaredRole::AdminRole => 2,
            DeclaredRole::PlatformAdmin => 3,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Persona {
    pub name: String,
    pub kind: CredKind,
    /// Variável de ambiente com o token (`bearer`, `api_key`, `portal_token`).
    #[serde(default)]
    pub token_env: Option<String>,
    /// `bearer_hs256_test`: variável com o segredo HS256 do servidor de teste.
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub jwt_role: Option<String>,
    /// Valor de `x-vexrs-context`: `<org>/<tenant>` ou `<org>/`.
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default = "default_role")]
    pub role: DeclaredRole,
    #[serde(default = "one")]
    pub weight: u32,
}

fn default_role() -> DeclaredRole {
    DeclaredRole::Member
}
fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journey {
    pub name: String,
    #[serde(default = "one")]
    pub weight: u32,
    /// Pausa de "pensar" entre passos, uniforme em `[min, max]` ms.
    #[serde(default = "default_think")]
    pub think_ms: [u64; 2],
    /// Restringe a jornada a uma persona (útil para sondas de isolamento).
    #[serde(default)]
    pub persona: Option<String>,
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
}

fn default_think() -> [u64; 2] {
    [200, 1_000]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Idempotency {
    /// Sem `idempotency-key`.
    None,
    /// Chave nova a cada chamada.
    Unique,
    /// Envia a mesma chave duas vezes e exige `x-vexrs-idempotent-replay: true` na segunda.
    Replay,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// `pacote.Servico/Metodo`.
    pub method: String,
    /// Corpo em JSON canônico do protobuf. Aceita `${vu}`, `${seq}`, `${uuid}`, `${env:NOME}`.
    #[serde(default)]
    pub body: serde_json::Value,
    #[serde(default = "default_expect")]
    pub expect: Code,
    #[serde(default = "default_idempotency")]
    pub idempotency: Idempotency,
}

fn default_expect() -> Code {
    Code::Ok
}
fn default_idempotency() -> Idempotency {
    Idempotency::None
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let cfg: Config =
            toml::from_str(text).map_err(|e| format!("configuração inválida: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.personas.is_empty() {
            return Err("configuração inválida: defina ao menos uma `[[persona]]`".into());
        }
        if self.journeys.is_empty() {
            return Err("configuração inválida: defina ao menos uma `[[journey]]`".into());
        }
        let mut names = BTreeSet::new();
        for p in &self.personas {
            if p.name.trim().is_empty() || !names.insert(p.name.as_str()) {
                return Err(format!(
                    "configuração inválida: persona `{}` vazia ou duplicada",
                    p.name
                ));
            }
            if p.weight == 0 {
                return Err(format!("persona `{}`: weight deve ser > 0", p.name));
            }
            match p.kind {
                CredKind::Bearer | CredKind::ApiKey | CredKind::PortalToken => {
                    if p.token_env.is_none() {
                        return Err(format!(
                            "persona `{}`: kind `{:?}` exige `token_env`",
                            p.name, p.kind
                        ));
                    }
                }
                CredKind::BearerHs256Test => {
                    if p.secret_env.is_none() || p.subject.is_none() {
                        return Err(format!(
                            "persona `{}`: `bearer_hs256_test` exige `secret_env` e `subject`",
                            p.name
                        ));
                    }
                }
                CredKind::Anonymous => {}
            }
            if let Some(ctx) = &p.context {
                if !ctx.contains('/') {
                    return Err(format!(
                        "persona `{}`: context deve ser `<org>/<tenant>` ou `<org>/`",
                        p.name
                    ));
                }
            }
        }
        let mut jnames = BTreeSet::new();
        for j in &self.journeys {
            if j.name.trim().is_empty() || !jnames.insert(j.name.as_str()) {
                return Err(format!(
                    "configuração inválida: jornada `{}` vazia ou duplicada",
                    j.name
                ));
            }
            if j.weight == 0 {
                return Err(format!("jornada `{}`: weight deve ser > 0", j.name));
            }
            if j.steps.is_empty() {
                return Err(format!("jornada `{}`: sem passos", j.name));
            }
            if j.think_ms[0] > j.think_ms[1] {
                return Err(format!(
                    "jornada `{}`: think_ms deve ser [min, max]",
                    j.name
                ));
            }
            if let Some(owner) = &j.persona {
                if !self.personas.iter().any(|p| &p.name == owner) {
                    return Err(format!(
                        "jornada `{}`: persona `{owner}` não existe",
                        j.name
                    ));
                }
            }
            for s in &j.steps {
                split_method(&s.method).map_err(|e| format!("jornada `{}`: {e}", j.name))?;
                if s.expect != Code::Ok && !s.expect.is_denial() {
                    return Err(format!(
                        "jornada `{}`: expect `{}` não é suportado (use Ok, NotFound, \
                         PermissionDenied, Unauthenticated, InvalidArgument ou FailedPrecondition)",
                        j.name,
                        s.expect.as_str()
                    ));
                }
            }
        }
        // Toda persona precisa de ao menos uma jornada.
        for p in &self.personas {
            let any = self
                .journeys
                .iter()
                .any(|j| j.persona.as_deref().is_none_or(|o| o == p.name));
            if !any {
                return Err(format!("persona `{}` não tem nenhuma jornada", p.name));
            }
        }
        match self.load.mode {
            Mode::Smoke => {}
            Mode::Hold => {
                if self.load.users == 0 {
                    return Err("`[load] users` deve ser > 0 no modo hold".into());
                }
            }
            Mode::Staircase => {
                if self.load.steps.is_empty() || self.load.steps.contains(&0) {
                    return Err("`[load] steps` deve listar usuários > 0 no modo staircase".into());
                }
                if self.load.steps.windows(2).any(|w| w[0] >= w[1]) {
                    return Err("`[load] steps` deve ser estritamente crescente".into());
                }
            }
        }
        if !(0.0..=1.0).contains(&self.criteria.max_error_rate) {
            return Err("`criteria.max_error_rate` deve estar entre 0 e 1".into());
        }
        Ok(())
    }
}

/// Divide `pacote.Servico/Metodo` em (`pacote.Servico`, `Metodo`).
pub fn split_method(full: &str) -> Result<(&str, &str)> {
    match full.split_once('/') {
        Some((svc, m)) if !svc.is_empty() && !m.is_empty() && !m.contains('/') => Ok((svc, m)),
        _ => Err(format!(
            "método `{full}` inválido (esperado `pacote.Servico/Metodo`)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[target]
url = "http://127.0.0.1:50051"

[load]
mode = "hold"
users = 10

[[persona]]
name = "a"
kind = "anonymous"

[[journey]]
name = "j"
[[journey.step]]
method = "pkg.Svc/Get"
"#;

    #[test]
    fn minimal_config_parses_with_defaults() {
        let cfg = Config::parse(BASE).expect("parse");
        assert_eq!(cfg.target.transport, Transport::Grpc);
        assert_eq!(cfg.target.environment, Environment::Local);
        assert!(!cfg.safety.allow_writes);
        assert_eq!(cfg.journeys[0].steps[0].expect, Code::Ok);
        assert_eq!(cfg.criteria.p95_ms, 500.0);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let bad = BASE.replace("users = 10", "users = 10\nusuarios = 3");
        assert!(Config::parse(&bad).is_err());
    }

    #[test]
    fn hold_requires_users() {
        let bad = BASE.replace("users = 10", "users = 0");
        assert!(Config::parse(&bad).unwrap_err().contains("users"));
    }

    #[test]
    fn staircase_must_be_increasing() {
        let bad = BASE.replace(
            "mode = \"hold\"\nusers = 10",
            "mode = \"staircase\"\nsteps = [20, 10]",
        );
        assert!(Config::parse(&bad).unwrap_err().contains("crescente"));
    }

    #[test]
    fn expect_ok_or_denials_only() {
        let bad = format!("{BASE}expect = \"Internal\"\n");
        assert!(Config::parse(&bad).unwrap_err().contains("não é suportado"));
        let good = format!("{BASE}expect = \"NotFound\"\n");
        assert!(Config::parse(&good).is_ok());
    }

    #[test]
    fn bearer_requires_token_env() {
        let bad = BASE.replace("kind = \"anonymous\"", "kind = \"bearer\"");
        assert!(Config::parse(&bad).unwrap_err().contains("token_env"));
    }

    #[test]
    fn method_name_shape() {
        assert!(split_method("a.b.C/D").is_ok());
        assert!(split_method("semBarra").is_err());
        assert!(split_method("a/b/c").is_err());
    }
}
