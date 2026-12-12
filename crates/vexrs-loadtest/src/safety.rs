//! Guarda de alvo: evita apontar o gerador de carga para o lugar errado.
//!
//! Isto é uma proteção contra **acidentes**, não uma prova de propriedade: quem controla a
//! máquina pode contorná-la. A barreira real contra abuso continua sendo o rate limit do próprio
//! servidor.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::config::{Config, Environment, Load, Mode};
use crate::Result;

/// Alvo `http://host:porta` decomposto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetUrl {
    pub host: String,
    pub port: u16,
}

impl TargetUrl {
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

pub fn parse_target(url: &str) -> Result<TargetUrl> {
    let rest = if let Some(r) = url.strip_prefix("http://") {
        r
    } else if url.starts_with("https://") {
        return Err(
            "https:// não é suportado nesta versão: aponte para `http://host:porta` \
             (ex.: um proxy local que termine o TLS)"
                .into(),
        );
    } else {
        return Err(format!("url `{url}` inválida: use `http://host:porta`"));
    };
    let authority = rest.trim_end_matches('/');
    if authority.contains('/') || authority.contains('@') || authority.contains('?') {
        return Err(format!(
            "url `{url}` inválida: informe somente `http://host:porta`, sem caminho nem credenciais"
        ));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, p) = v6
            .split_once("]:")
            .ok_or_else(|| format!("url `{url}` inválida: IPv6 deve ser `[::1]:porta`"))?;
        (h.to_string(), p)
    } else {
        let (h, p) = authority.rsplit_once(':').ok_or_else(|| {
            format!("url `{url}` inválida: informe a porta (`http://host:porta`)")
        })?;
        (h.to_string(), p)
    };
    if host.is_empty() {
        return Err(format!("url `{url}` inválida: host vazio"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("url `{url}` inválida: porta `{port}`"))?;
    Ok(TargetUrl { host, port })
}

/// O host é loopback ou de rede privada? Nomes (exceto `localhost`) são tratados como
/// não locais, pois não é possível saber para onde apontam.
pub fn is_local_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_local_v4(ip),
        Ok(IpAddr::V6(ip)) => is_local_v6(ip),
        Err(_) => false,
    }
}

fn is_local_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

fn is_local_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        || (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Opções de confirmação passadas pela linha de comando.
#[derive(Debug, Default, Clone)]
pub struct Confirmations {
    /// Deve ser igual ao host do alvo quando ele não é local.
    pub confirm_host: Option<String>,
    pub allow_production: bool,
}

/// Níveis de carga resolvidos a partir de `[load]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Level {
    pub users: u32,
    pub ramp_secs: u64,
    pub measure_secs: u64,
}

pub fn levels_of(load: &Load) -> Vec<Level> {
    match load.mode {
        Mode::Smoke => vec![Level {
            users: if load.users == 0 { 3 } else { load.users },
            ramp_secs: 1,
            measure_secs: if load.duration_secs == 60 {
                15
            } else {
                load.duration_secs
            },
        }],
        Mode::Hold => vec![Level {
            users: load.users,
            ramp_secs: load.ramp_secs,
            measure_secs: load.duration_secs,
        }],
        Mode::Staircase => load
            .steps
            .iter()
            .map(|&users| Level {
                users,
                ramp_secs: load.ramp_secs,
                measure_secs: load.step_duration_secs,
            })
            .collect(),
    }
}

/// Valida alvo, ambiente e limites **antes** de abrir qualquer conexão.
pub fn check_target(cfg: &Config, levels: &[Level], conf: &Confirmations) -> Result<TargetUrl> {
    let target = parse_target(&cfg.target.url)?;
    let local = is_local_host(&target.host);

    match cfg.target.environment {
        Environment::Local if !local => {
            return Err(format!(
                "o alvo `{}` não é local, mas `environment = \"local\"`. \
                 Declare `staging`/`production` e confirme com `--confirm-host {}`",
                target.host, target.host
            ));
        }
        Environment::Production if !conf.allow_production => {
            return Err(
                "`environment = \"production\"` exige `--allow-production` explícito".into(),
            );
        }
        _ => {}
    }
    if !local {
        match conf.confirm_host.as_deref() {
            Some(h) if h.eq_ignore_ascii_case(&target.host) => {}
            Some(h) => {
                return Err(format!(
                    "--confirm-host `{h}` não confere com o host do alvo `{}`",
                    target.host
                ));
            }
            None => {
                return Err(format!(
                    "o alvo `{}` não é loopback nem rede privada. Confirme que você opera esse \
                     sistema repetindo o host: `--confirm-host {}`",
                    target.host, target.host
                ));
            }
        }
    }

    let max_users = levels.iter().map(|l| l.users).max().unwrap_or(0);
    if max_users > cfg.safety.max_users {
        return Err(format!(
            "{max_users} usuários excede `safety.max_users = {}`",
            cfg.safety.max_users
        ));
    }
    let total: u64 = levels.iter().map(|l| l.ramp_secs + l.measure_secs).sum();
    if total > cfg.safety.max_duration_secs {
        return Err(format!(
            "duração total de {total}s excede `safety.max_duration_secs = {}`",
            cfg.safety.max_duration_secs
        ));
    }
    Ok(target)
}

/// Resolve o host para um endereço de socket (uma vez, antes de iniciar).
pub async fn resolve(target: &TargetUrl) -> Result<SocketAddr> {
    let mut addrs = tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .map_err(|e| format!("não foi possível resolver `{}`: {e}", target.host))?;
    addrs
        .next()
        .ok_or_else(|| format!("`{}` não resolveu para nenhum endereço", target.host))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(url: &str, env: &str) -> Config {
        Config::parse(&format!(
            r#"
[target]
url = "{url}"
environment = "{env}"
[load]
users = 10
[[persona]]
name = "a"
kind = "anonymous"
[[journey]]
name = "j"
[[journey.step]]
method = "p.S/M"
"#
        ))
        .expect("cfg")
    }

    #[test]
    fn url_parsing() {
        assert_eq!(
            parse_target("http://127.0.0.1:50051/").expect("ok"),
            TargetUrl {
                host: "127.0.0.1".into(),
                port: 50051
            }
        );
        assert_eq!(parse_target("http://[::1]:8080").expect("ok").host, "::1");
        assert!(parse_target("https://x:1").unwrap_err().contains("TLS"));
        assert!(parse_target("http://x").is_err());
        assert!(parse_target("http://x:1/path").is_err());
        assert!(parse_target("http://user@x:1").is_err());
        assert!(parse_target("x:1").is_err());
    }

    #[test]
    fn local_detection() {
        for h in [
            "127.0.0.1",
            "localhost",
            "10.1.2.3",
            "192.168.0.9",
            "172.16.5.5",
            "::1",
            "fd00::1",
        ] {
            assert!(is_local_host(h), "{h}");
        }
        for h in ["8.8.8.8", "api.exemplo.com", "172.32.0.1", "2001:db8::1"] {
            assert!(!is_local_host(h), "{h}");
        }
    }

    #[test]
    fn local_target_needs_no_confirmation() {
        let c = cfg("http://127.0.0.1:1", "local");
        let levels = levels_of(&c.load);
        assert!(check_target(&c, &levels, &Confirmations::default()).is_ok());
    }

    #[test]
    fn remote_target_requires_matching_host_confirmation() {
        let c = cfg("http://api.exemplo.com:80", "staging");
        let levels = levels_of(&c.load);
        assert!(check_target(&c, &levels, &Confirmations::default()).is_err());
        let wrong = Confirmations {
            confirm_host: Some("outro.com".into()),
            allow_production: false,
        };
        assert!(check_target(&c, &levels, &wrong).is_err());
        let ok = Confirmations {
            confirm_host: Some("API.exemplo.com".into()),
            allow_production: false,
        };
        assert!(check_target(&c, &levels, &ok).is_ok());
    }

    #[test]
    fn local_environment_with_remote_host_is_inconsistent() {
        let c = cfg("http://api.exemplo.com:80", "local");
        let levels = levels_of(&c.load);
        let conf = Confirmations {
            confirm_host: Some("api.exemplo.com".into()),
            allow_production: false,
        };
        assert!(check_target(&c, &levels, &conf)
            .unwrap_err()
            .contains("não é local"));
    }

    #[test]
    fn production_needs_explicit_flag() {
        let c = cfg("http://api.exemplo.com:80", "production");
        let levels = levels_of(&c.load);
        let conf = Confirmations {
            confirm_host: Some("api.exemplo.com".into()),
            allow_production: false,
        };
        assert!(check_target(&c, &levels, &conf)
            .unwrap_err()
            .contains("--allow-production"));
        let conf = Confirmations {
            confirm_host: Some("api.exemplo.com".into()),
            allow_production: true,
        };
        assert!(check_target(&c, &levels, &conf).is_ok());
    }

    #[test]
    fn hard_caps_are_enforced() {
        let mut c = cfg("http://127.0.0.1:1", "local");
        c.safety.max_users = 5;
        let levels = levels_of(&c.load);
        assert!(check_target(&c, &levels, &Confirmations::default())
            .unwrap_err()
            .contains("max_users"));
        let mut c = cfg("http://127.0.0.1:1", "local");
        c.safety.max_duration_secs = 10;
        let levels = levels_of(&c.load);
        assert!(check_target(&c, &levels, &Confirmations::default())
            .unwrap_err()
            .contains("max_duration"));
    }
}
