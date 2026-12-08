//! Method-level rate limiting (`ByIp`, `ByActor`, `ByTenant`) using GCRA
//! and explicit trusted-proxy client IP resolution.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use http::HeaderMap;
use vexrs_core::AuthorizedState;
use vexrs_policy::{RateKey, RateLimit};

use crate::auth::{BoxFuture, HeaderView};
use crate::idempotency::actor_key;
use crate::store::StoreError;
use crate::store_bounds::{evict_to_fit, DEFAULT_MAX_ENTRIES};

/// Endereço real do peer conectado, inserido nas extensões de `http::Request`.
///
/// Quando o servidor usa `tonic::transport::Server`, o gate também lê
/// `tonic::transport::server::TcpConnectInfo` automaticamente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerAddr(pub SocketAddr);

impl PeerAddr {
    pub fn ip(self) -> IpAddr {
        self.0.ip()
    }
}

impl From<SocketAddr> for PeerAddr {
    fn from(addr: SocketAddr) -> Self {
        Self(addr)
    }
}

/// Bloco CIDR IPv4 ou IPv6 para identificação de proxies confiáveis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrParseError(String);

impl fmt::Display for CidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CIDR inválido `{}`", self.0)
    }
}

impl std::error::Error for CidrParseError {}

impl IpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        match (self, ip) {
            (IpCidr::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (IpCidr::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = CidrParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        let (ip_part, prefix_part) = match trimmed.split_once('/') {
            Some((ip, prefix)) => (ip.trim(), Some(prefix.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| CidrParseError(raw.to_string()))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_part {
                    Some(p) => p.parse().map_err(|_| CidrParseError(raw.to_string()))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(CidrParseError(raw.to_string()));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(IpCidr::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_part {
                    Some(p) => p.parse().map_err(|_| CidrParseError(raw.to_string()))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(CidrParseError(raw.to_string()));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(IpCidr::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }
}

/// Política explícita de confiança em proxies reversos para resolução de IP do cliente.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TrustedProxies {
    /// Nenhum proxy confiável (padrão): usa apenas `remote_addr` da conexão e
    /// ignora `x-forwarded-for` e `x-real-ip`.
    #[default]
    None,
    /// Confia nos `n` proxies imediatamente anteriores ao servidor.
    ///
    /// Lê `x-forwarded-for` da direita para a esquerda e seleciona a `n`-ésima
    /// entrada a partir do fim (`Hops(0)` equivale a [`TrustedProxies::None`]).
    Hops(usize),
    /// Confia apenas nos proxies cujos IPs pertençam aos CIDRs configurados.
    ///
    /// Exige `remote_addr` pertencente a um dos CIDRs e percorre `x-forwarded-for`
    /// da direita para a esquerda enquanto os endereços forem proxies confiáveis.
    Cidrs(Vec<IpCidr>),
}

impl TrustedProxies {
    pub fn hops(n: usize) -> Self {
        Self::Hops(n)
    }

    pub fn cidrs(cidrs: impl IntoIterator<Item = IpCidr>) -> Self {
        Self::Cidrs(cidrs.into_iter().collect())
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn parse_header_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(normalize_ip(ip));
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(normalize_ip(sock.ip()));
    }
    None
}

/// Resolve o IP efetivo do cliente sem confiar em headers falsificáveis por padrão.
pub fn resolve_client_ip(
    remote_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: &TrustedProxies,
) -> Option<IpAddr> {
    let remote = remote_ip.map(normalize_ip);
    match trusted {
        TrustedProxies::None | TrustedProxies::Hops(0) => remote,
        TrustedProxies::Hops(hops) => {
            if let Some(xff) = HeaderView::get(headers, "x-forwarded-for") {
                let mut seen = 0usize;
                for part in xff.split(',').rev() {
                    let Some(ip) = parse_header_ip(part) else {
                        return remote;
                    };
                    seen += 1;
                    if seen == *hops {
                        return Some(ip);
                    }
                }
                // Menos entradas que `hops`: cliente não passou pelos proxies esperados.
                return remote;
            }
            if *hops == 1 {
                if let Some(xri) = HeaderView::get(headers, "x-real-ip").and_then(parse_header_ip) {
                    return Some(xri);
                }
            }
            remote
        }
        TrustedProxies::Cidrs(cidrs) => {
            let peer = remote?;
            if !cidrs.iter().any(|c| c.contains(peer)) {
                return Some(peer);
            }
            if let Some(xff) = HeaderView::get(headers, "x-forwarded-for") {
                let mut last_trusted: Option<IpAddr> = None;
                for part in xff.split(',').rev() {
                    let Some(ip) = parse_header_ip(part) else {
                        return last_trusted.or(Some(peer));
                    };
                    if cidrs.iter().any(|c| c.contains(ip)) {
                        last_trusted = Some(ip);
                    } else {
                        return Some(ip);
                    }
                }
                return last_trusted.or(Some(peer));
            }
            if let Some(xri) = HeaderView::get(headers, "x-real-ip").and_then(parse_header_ip) {
                return Some(xri);
            }
            Some(peer)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Exceeded { retry_after_secs: u64 },
}

/// Limitador de taxa por método (`ByIp`, `ByActor`, `ByTenant`).
///
/// Contrato de implementação para backends compartilhados (ex.: Redis):
/// - `check_and_record` deve executar de forma **atômica em uma única ida** ao backend
///   (ex.: script Lua ou GCRA com `SET ... GET`), evitando corridas entre `INCR` e `EXPIRE`.
/// - Implementações compartilhadas entre processos devem sobrescrever [`RateLimiter::is_shared`]
///   para retornar `true`.
/// - Falhas de backend devem retornar `Err(StoreError)` para que o portão aplique a
///   política configurada ([`StoreFailurePolicy`](crate::StoreFailurePolicy)) e emita [`SecurityEvent`](crate::SecurityEvent).
pub trait RateLimiter: Send + Sync {
    /// Indica se o backend é compartilhado entre instâncias (`false` por padrão).
    fn is_shared(&self) -> bool {
        false
    }

    fn check_and_record<'a>(
        &'a self,
        bucket_key: &'a str,
        limit: &'a RateLimit,
    ) -> BoxFuture<'a, Result<RateLimitDecision, StoreError>>;
}

struct GcraBucket {
    /// Theoretical Arrival Time (GCRA). When `tat <= now`, bucket is back at full burst.
    tat: Instant,
    seq: u64,
}

#[derive(Default)]
struct RateLimiterMap {
    map: HashMap<String, GcraBucket>,
    next_seq: u64,
}

impl RateLimiterMap {
    fn next_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }
}

/// Limitador em memória usando GCRA (token bucket contínuo sem rajada dupla na virada de janela).
pub struct InMemoryRateLimiter {
    max_entries: usize,
    buckets: Mutex<RateLimiterMap>,
}

impl Default for InMemoryRateLimiter {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            buckets: Mutex::new(RateLimiterMap::default()),
        }
    }
}

impl InMemoryRateLimiter {
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    pub fn len(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl RateLimiter for InMemoryRateLimiter {
    fn check_and_record<'a>(
        &'a self,
        bucket_key: &'a str,
        limit: &'a RateLimit,
    ) -> BoxFuture<'a, Result<RateLimitDecision, StoreError>> {
        Box::pin(async move {
            let per_secs = u64::from(limit.per_seconds.max(1));
            if limit.requests == 0 {
                return Ok(RateLimitDecision::Exceeded {
                    retry_after_secs: per_secs,
                });
            }

            let window_len = Duration::from_secs(per_secs);
            let tau = (window_len / limit.requests).max(Duration::from_nanos(1));
            let burst_tolerance = tau.saturating_mul(limit.requests.saturating_sub(1));
            let now = Instant::now();

            let mut state = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
            let seq = state.next_seq();

            if !state.map.contains_key(bucket_key) {
                evict_to_fit(
                    &mut state.map,
                    self.max_entries,
                    |b| b.tat > now,
                    |b| (0, b.seq),
                );
            }

            let allow_deadline = now + burst_tolerance;
            let current_tat = state
                .map
                .get(bucket_key)
                .map(|b| b.tat.max(now))
                .unwrap_or(now);

            if current_tat <= allow_deadline {
                let new_tat = current_tat + tau;
                state
                    .map
                    .insert(bucket_key.to_string(), GcraBucket { tat: new_tat, seq });
                return Ok(RateLimitDecision::Allowed);
            }

            if let Some(entry) = state.map.get_mut(bucket_key) {
                entry.seq = seq;
            }
            let wait = current_tat.saturating_duration_since(allow_deadline);
            let retry_after_secs = (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1);
            Ok(RateLimitDecision::Exceeded { retry_after_secs })
        })
    }
}

pub fn rate_bucket_key(
    method: &str,
    key_kind: RateKey,
    remote_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &TrustedProxies,
    state: Option<&AuthorizedState>,
) -> Option<String> {
    let subject = match key_kind {
        RateKey::ByIp | RateKey::Unspecified => {
            let ip = resolve_client_ip(remote_ip, headers, trusted_proxies)?;
            format!("ip:{}", ip)
        }
        RateKey::ByActor => match state {
            Some(s) => actor_key(&s.actor()),
            None => {
                let ip = resolve_client_ip(remote_ip, headers, trusted_proxies)?;
                format!("ip:{}", ip)
            }
        },
        RateKey::ByTenant => match state {
            Some(s) => {
                if let Ok(t) = s.tenant() {
                    format!("tenant:{}", t.as_str())
                } else if let Ok(o) = s.organization() {
                    format!("org:{}", o.as_str())
                } else {
                    actor_key(&s.actor())
                }
            }
            None => {
                let ip = resolve_client_ip(remote_ip, headers, trusted_proxies)?;
                format!("ip:{}", ip)
            }
        },
    };
    Some(format!("{}::{}", method, subject))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn allows_up_to_limit_and_rejects_excess() {
        let limiter = InMemoryRateLimiter::default();
        let limit = RateLimit {
            requests: 2,
            per_seconds: 60,
            key: RateKey::ByIp,
        };

        assert_eq!(
            limiter
                .check_and_record("m::ip:1.2.3.4", &limit)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter
                .check_and_record("m::ip:1.2.3.4", &limit)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
        match limiter
            .check_and_record("m::ip:1.2.3.4", &limit)
            .await
            .unwrap()
        {
            RateLimitDecision::Exceeded { retry_after_secs } => assert!(retry_after_secs >= 1),
            RateLimitDecision::Allowed => panic!("deveria bloquear a 3a requisição"),
        }
        assert_eq!(
            limiter
                .check_and_record("m::ip:5.6.7.8", &limit)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn recovers_from_poisoned_mutex() {
        let limiter = std::sync::Arc::new(InMemoryRateLimiter::default());
        let cloned = limiter.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.buckets.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        let limit = RateLimit {
            requests: 1,
            per_seconds: 60,
            key: RateKey::ByIp,
        };
        assert_eq!(
            limiter
                .check_and_record("m::ip:1.2.3.4", &limit)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn bounds_memory_when_receiving_many_distinct_buckets() {
        let limiter = InMemoryRateLimiter::default();
        let limit = RateLimit {
            requests: 5,
            per_seconds: 60,
            key: RateKey::ByIp,
        };
        for i in 0..10_005u32 {
            let bucket = format!("m::ip:10.0.{}.{}", i / 256, i % 256);
            assert_eq!(
                limiter.check_and_record(&bucket, &limit).await.unwrap(),
                RateLimitDecision::Allowed
            );
        }
        assert!(
            limiter.len() <= DEFAULT_MAX_ENTRIES,
            "expected bounded windows, got {}",
            limiter.len()
        );

        let small = InMemoryRateLimiter::default().with_max_entries(2);
        for i in 0..3u32 {
            assert_eq!(
                small
                    .check_and_record(&format!("m::ip:10.0.0.{i}"), &limit)
                    .await
                    .unwrap(),
                RateLimitDecision::Allowed
            );
        }
        assert_eq!(small.len(), 2);
    }

    #[tokio::test]
    async fn prevents_double_burst_across_window_boundary() {
        let limiter = InMemoryRateLimiter::default();
        let limit = RateLimit {
            requests: 4,
            per_seconds: 1,
            key: RateKey::ByIp,
        };
        let bucket = "m::ip:198.51.100.42";

        // 1ª requisição inicia em t = 0
        assert_eq!(
            limiter.check_and_record(bucket, &limit).await.unwrap(),
            RateLimitDecision::Allowed
        );
        tokio::time::sleep(Duration::from_millis(800)).await;
        // Mais 3 requisições antes do fim do 1º segundo (total = 4 no 1º segundo)
        for _ in 0..3 {
            assert_eq!(
                limiter.check_and_record(bucket, &limit).await.unwrap(),
                RateLimitDecision::Allowed
            );
        }

        // Logo após cruzar 1 segundo (300ms depois), não pode liberar outra rajada completa de 4
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut allowed_after_boundary = 0u32;
        for _ in 0..4 {
            if limiter.check_and_record(bucket, &limit).await.unwrap() == RateLimitDecision::Allowed
            {
                allowed_after_boundary += 1;
            }
        }
        assert!(
            allowed_after_boundary < 4,
            "rajada de {} requisições em 300ms na virada da janela não deveria ser permitida",
            allowed_after_boundary
        );
    }

    #[test]
    fn resolve_client_ip_enforces_trusted_proxies_right_to_left() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "1.1.1.1, 198.51.100.7, 10.0.0.2".parse().unwrap(),
        );
        let peer: IpAddr = "10.0.0.1".parse().unwrap();

        // Sem proxies confiáveis: usa apenas remote_addr e ignora XFF.
        assert_eq!(
            resolve_client_ip(Some(peer), &headers, &TrustedProxies::None),
            Some(peer)
        );
        assert_eq!(
            resolve_client_ip(None, &headers, &TrustedProxies::None),
            None
        );

        // Hops(1): 10.0.0.2 é o último hop antes de peer.
        assert_eq!(
            resolve_client_ip(Some(peer), &headers, &TrustedProxies::hops(1)),
            Some("10.0.0.2".parse().unwrap())
        );
        // Hops(2): pula 10.0.0.2 (proxy) e retorna 198.51.100.7, ignorando 1.1.1.1 falsificado.
        assert_eq!(
            resolve_client_ip(Some(peer), &headers, &TrustedProxies::hops(2)),
            Some("198.51.100.7".parse().unwrap())
        );
        // Hops(4) > entradas em XFF: não confia no cabeçalho e cai para remote_addr.
        assert_eq!(
            resolve_client_ip(Some(peer), &headers, &TrustedProxies::hops(4)),
            Some(peer)
        );

        // CIDRs: peer confiável (10.0.0.0/8), pula 10.0.0.2 e para em 198.51.100.7.
        let trusted = TrustedProxies::cidrs(["10.0.0.0/8".parse().unwrap()]);
        assert_eq!(
            resolve_client_ip(Some(peer), &headers, &trusted),
            Some("198.51.100.7".parse().unwrap())
        );

        // Peer fora do CIDR confiável: ignora XFF e retorna o próprio peer.
        let untrusted_peer: IpAddr = "203.0.113.99".parse().unwrap();
        assert_eq!(
            resolve_client_ip(Some(untrusted_peer), &headers, &trusted),
            Some(untrusted_peer)
        );
        // Sem remote_addr, CIDR nunca confia em XFF.
        assert_eq!(resolve_client_ip(None, &headers, &trusted), None);
    }

    #[test]
    fn cidr_matches_ipv4_ipv6_and_v4_mapped_v6() {
        let v4: IpCidr = "10.20.0.0/16".parse().unwrap();
        assert!(v4.contains("10.20.1.5".parse().unwrap()));
        assert!(v4.contains("::ffff:10.20.1.5".parse().unwrap()));
        assert!(!v4.contains("10.21.1.5".parse().unwrap()));

        let v6: IpCidr = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains("2001:db8:1::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!("10.0.0.1/33".parse::<IpCidr>().is_err());
    }
}
