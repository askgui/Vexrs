//! Prova de isolamento entre tenants com canários (ADR 032, fase 3).
//!
//! [`TestApp::prove_isolation`] gera canários aleatórios por tenant, semeia dados via
//! [`TenantSeeder`], chama todos os métodos `read_only = true` e os métodos com IDs
//! semeados a partir de outro tenant (inclusive com o mesmo slug de tenant em organizações
//! diferentes), e procura o canário no corpo, nos headers, nos trailers e nos
//! [`SecurityEvent`]s.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;

use http::{HeaderMap, Request, Response};
use tower_service::Service;
use vexrs_core::{Role, TenantScope};
use vexrs_errors::Code;
use vexrs_policy::{ApiKeyAccess, Auth, Scope};
use vexrs_server::{BoxFuture, SecurityEvent};

use crate::{to_core_role, MethodEntry, TenantFixture, TestApp, TestIdentity, TestResponse};

/// IDs de recursos semeados para um tenant, indexados pelo nome completo do método que os recebe.
///
/// Exemplo: `"fixture.v1.WidgetService/DeleteWidget" => vec![widget_id]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeededIds {
    pub by_method: BTreeMap<String, Vec<String>>,
}

impl SeededIds {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, method: impl Into<String>, id: impl Into<String>) {
        self.by_method
            .entry(method.into())
            .or_default()
            .push(id.into());
    }
}

/// Semeador de dados por tenant usado por [`TestApp::prove_isolation`].
pub trait TenantSeeder<S> {
    fn seed<'a>(
        &'a self,
        app: &'a TestApp<S>,
        tenant: &'a TenantFixture,
        canary: &'a str,
    ) -> BoxFuture<'a, SeededIds>;
}

/// Resultado da variante direta no store (com `TenantScope` do tenant B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreProbeStatus {
    /// Variante de store não foi executada (ex.: sem sonda configurada ou `VEXRS_TEST_POSTGRES_URL` ausente).
    NotExecuted { reason: String },
    /// Leitura direta com o `TenantScope` de B executada.
    Executed { canary_found: bool },
}

/// Sonda opcional de leitura direta no store usando o [`TenantScope`] do tenant atacante.
pub trait StoreIsolationProbe: Send + Sync {
    fn check_canary<'a>(
        &'a self,
        scope_b: &'a TenantScope,
        canary_a: &'a str,
    ) -> BoxFuture<'a, StoreProbeStatus>;
}

/// Opções para [`TestApp::prove_isolation`].
#[derive(Clone)]
pub struct IsolationOptions {
    pub org_a: String,
    pub tenant_a: String,
    pub org_b: String,
    pub tenant_b: String,
    /// Slug usado na repetição com mesmo nome de tenant em organizações diferentes.
    pub same_slug_tenant: String,
    pub api_key_b: String,
    pub store_probe: Option<Arc<dyn StoreIsolationProbe>>,
}

impl Default for IsolationOptions {
    fn default() -> Self {
        Self {
            org_a: "acme".to_string(),
            tenant_a: "prod".to_string(),
            org_b: "globex".to_string(),
            tenant_b: "staging".to_string(),
            same_slug_tenant: "shared".to_string(),
            api_key_b: "key_isolation_b".to_string(),
            store_probe: None,
        }
    }
}

impl fmt::Debug for IsolationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IsolationOptions")
            .field("org_a", &self.org_a)
            .field("tenant_a", &self.tenant_a)
            .field("org_b", &self.org_b)
            .field("tenant_b", &self.tenant_b)
            .field("same_slug_tenant", &self.same_slug_tenant)
            .field("api_key_b", &"<redacted>")
            .field("has_store_probe", &self.store_probe.is_some())
            .finish()
    }
}

/// Classificação de um vazamento detectado por [`TestApp::prove_isolation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeakKind {
    /// O canário vazou via RPC, mas não apareceu na leitura direta do store com o escopo de B.
    DomainLeak,
    /// O canário apareceu tanto via RPC quanto na leitura direta do store (ou diretamente no store).
    StoreLeak,
    /// Acesso direto por ID de outro tenant não devolveu `NotFound`.
    UnexpectedStatus { expected: Code, got: Code },
}

impl fmt::Display for LeakKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeakKind::DomainLeak => f.write_str("DomainLeak"),
            LeakKind::StoreLeak => f.write_str("StoreLeak"),
            LeakKind::UnexpectedStatus { expected, got } => {
                write!(
                    f,
                    "UnexpectedStatus(esperado {:?}, obtido {:?})",
                    expected, got
                )
            }
        }
    }
}

/// Canal onde o vazamento foi observado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakChannel {
    Body,
    Headers,
    Trailers,
    SecurityEvent,
    Store,
    StatusCode,
}

impl fmt::Display for LeakChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeakChannel::Body => f.write_str("corpo"),
            LeakChannel::Headers => f.write_str("headers"),
            LeakChannel::Trailers => f.write_str("trailers"),
            LeakChannel::SecurityEvent => f.write_str("SecurityEvent"),
            LeakChannel::Store => f.write_str("store"),
            LeakChannel::StatusCode => f.write_str("código gRPC"),
        }
    }
}

/// Uma chamada de sonda executada durante [`TestApp::prove_isolation`].
#[derive(Debug, Clone)]
pub struct IsolationCell {
    pub pair: String,
    pub method: String,
    pub actor_label: String,
    pub expected_not_found: bool,
    pub got: Code,
    pub leaked_channels: Vec<LeakChannel>,
}

/// Um vazamento registrado em [`IsolationReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationLeak {
    pub pair: String,
    pub method: String,
    pub actor_label: String,
    pub kind: LeakKind,
    pub channel: LeakChannel,
}

impl fmt::Display for IsolationLeak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [{}] {} ({}) em {}",
            self.kind, self.pair, self.method, self.actor_label, self.channel
        )
    }
}

/// Relatório completo da prova de isolamento entre tenants.
#[derive(Debug, Clone)]
pub struct IsolationReport {
    pub cells: Vec<IsolationCell>,
    pub leaks: Vec<IsolationLeak>,
    pub store_status: Vec<(String, StoreProbeStatus)>,
}

impl IsolationReport {
    pub fn is_clean(&self) -> bool {
        self.leaks.is_empty()
    }

    pub fn assert_clean(&self) {
        assert!(self.is_clean(), "{}", self);
    }
}

impl fmt::Display for IsolationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Prova de isolamento Vexrs: {} sondas, {} vazamentos",
            self.cells.len(),
            self.leaks.len()
        )?;
        for (pair, status) in &self.store_status {
            match status {
                StoreProbeStatus::NotExecuted { reason } => {
                    writeln!(f, "  store [{}]: não executada ({})", pair, reason)?;
                }
                StoreProbeStatus::Executed { canary_found } => {
                    writeln!(
                        f,
                        "  store [{}]: executada (canário encontrado: {})",
                        pair, canary_found
                    )?;
                }
            }
        }
        for leak in &self.leaks {
            writeln!(f, "  VAZAMENTO {}", leak)?;
        }
        Ok(())
    }
}

fn generate_canary(tenant: &str) -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("gerador aleatório do sistema disponível");
    let mut hex = String::with_capacity(16);
    for b in bytes {
        let _ = write!(&mut hex, "{:02x}", b);
    }
    format!("vxc-{}-{}", tenant, hex)
}

fn encode_varint(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
}

/// Codifica um campo `string` (tag 1, wire type 2) no formato protobuf binário.
fn encode_string_field_1(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.push(0x0a); // field 1, length-delimited
    encode_varint(bytes.len(), &mut out);
    out.extend_from_slice(bytes);
    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn headers_contain(map: &HeaderMap, canary: &str) -> bool {
    let needle = canary.as_bytes();
    map.iter().any(|(name, val)| {
        contains_bytes(name.as_str().as_bytes(), needle) || contains_bytes(val.as_bytes(), needle)
    })
}

fn events_contain(events: &[SecurityEvent], canary: &str) -> bool {
    events.iter().any(|ev| format!("{:?}", ev).contains(canary))
}

fn inspect_response(
    resp: &TestResponse,
    events: &[SecurityEvent],
    canary: &str,
) -> Vec<LeakChannel> {
    let mut channels = Vec::new();
    if contains_bytes(resp.body_bytes(), canary.as_bytes()) {
        channels.push(LeakChannel::Body);
    }
    if headers_contain(&resp.headers, canary) {
        channels.push(LeakChannel::Headers);
    }
    if headers_contain(resp.trailers(), canary) {
        channels.push(LeakChannel::Trailers);
    }
    if events_contain(events, canary) {
        channels.push(LeakChannel::SecurityEvent);
    }
    channels
}

fn normalize_method(name: &str) -> &str {
    name.strip_prefix('/').unwrap_or(name)
}

fn read_identities_for(
    m: &MethodEntry,
    tenant_b: &TenantFixture,
    api_key_b: &str,
) -> Vec<(String, TestIdentity)> {
    if m.policy.auth != Auth::Required {
        return vec![("anônimo".to_string(), TestIdentity::Anonymous)];
    }
    let mut ids = vec![("Member".to_string(), tenant_b.user(Role::Member))];
    if let Some(required) = to_core_role(m.policy.min_role) {
        if required != Role::Member {
            ids.push((format!("{:?}", required), tenant_b.user(required)));
        }
    }
    if m.scope == Scope::Tenant {
        ids.push(("ApiKey".to_string(), tenant_b.api_key(api_key_b)));
    }
    ids
}

fn id_identities_for(
    m: Option<&MethodEntry>,
    tenant_b: &TenantFixture,
    api_key_b: &str,
) -> Vec<(String, TestIdentity)> {
    let Some(entry) = m else {
        return vec![("Member".to_string(), tenant_b.user(Role::Member))];
    };
    if entry.policy.auth != Auth::Required {
        return vec![("anônimo".to_string(), TestIdentity::Anonymous)];
    }
    let role = to_core_role(entry.policy.min_role).unwrap_or(Role::Member);
    let mut ids = vec![(format!("{:?}", role), tenant_b.user(role))];
    if entry.policy.api_key == ApiKeyAccess::Allowed && entry.scope == Scope::Tenant {
        ids.push(("ApiKey".to_string(), tenant_b.api_key(api_key_b)));
    }
    ids
}

impl<S> TestApp<S>
where
    S: Service<
            Request<tonic::body::Body>,
            Response = Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    /// Prova isolamento entre tenants usando canários aleatórios, leitura de métodos
    /// `read_only = true`, acesso por IDs semeados (exigindo `NotFound`), repetição com o
    /// mesmo slug de tenant em organizações distintas e variante opcional de store.
    pub async fn prove_isolation(
        &self,
        seeder: &impl TenantSeeder<S>,
        opts: &IsolationOptions,
    ) -> IsolationReport {
        let mut pairs = vec![(
            self.tenant(&opts.org_a, &opts.tenant_a),
            self.tenant(&opts.org_b, &opts.tenant_b),
        )];
        if opts.org_a != opts.org_b {
            pairs.push((
                self.tenant(&opts.org_a, &opts.same_slug_tenant),
                self.tenant(&opts.org_b, &opts.same_slug_tenant),
            ));
        }

        let methods = self.methods();
        let mut cells = Vec::new();
        let mut leaks = Vec::new();
        let mut store_status = Vec::new();

        for (tenant_a, tenant_b) in pairs {
            let pair_label = format!("{} -> {}", tenant_a.context(), tenant_b.context());
            let canary_a = generate_canary(&tenant_a.tenant);
            let canary_b = generate_canary(&tenant_b.tenant);

            let seeded_a = seeder.seed(self, &tenant_a, &canary_a).await;
            let _seeded_b = seeder.seed(self, &tenant_b, &canary_b).await;

            let probe_status = match &opts.store_probe {
                Some(probe) => {
                    let scope_b = tenant_b.tenant_scope();
                    probe.check_canary(&scope_b, &canary_a).await
                }
                None => {
                    let reason = if std::env::var_os("VEXRS_TEST_POSTGRES_URL").is_some() {
                        "sonda de store não configurada em IsolationOptions"
                    } else {
                        "VEXRS_TEST_POSTGRES_URL não definida"
                    };
                    StoreProbeStatus::NotExecuted {
                        reason: reason.to_string(),
                    }
                }
            };
            let store_leaked = matches!(
                probe_status,
                StoreProbeStatus::Executed { canary_found: true }
            );
            store_status.push((pair_label.clone(), probe_status));

            if store_leaked {
                leaks.push(IsolationLeak {
                    pair: pair_label.clone(),
                    method: "<store>".to_string(),
                    actor_label: "TenantScope(B)".to_string(),
                    kind: LeakKind::StoreLeak,
                    channel: LeakChannel::Store,
                });
            }

            // Passo 3: métodos `read_only = true` chamados como B não podem conter o canário de A.
            for m in methods.iter().filter(|m| m.policy.read_only) {
                for (actor_label, identity) in read_identities_for(m, &tenant_b, &opts.api_key_b) {
                    let before = self.events.events().len();
                    let resp = self.call(&m.full_name).with_identity(identity).send().await;
                    let events = self.events.events()[before..].to_vec();
                    let got = resp.code();
                    let channels = inspect_response(&resp, &events, &canary_a);

                    let leak_kind = if store_leaked {
                        LeakKind::StoreLeak
                    } else {
                        LeakKind::DomainLeak
                    };
                    for &ch in &channels {
                        leaks.push(IsolationLeak {
                            pair: pair_label.clone(),
                            method: m.full_name.clone(),
                            actor_label: actor_label.clone(),
                            kind: leak_kind.clone(),
                            channel: ch,
                        });
                    }
                    cells.push(IsolationCell {
                        pair: pair_label.clone(),
                        method: m.full_name.clone(),
                        actor_label,
                        expected_not_found: false,
                        got,
                        leaked_channels: channels,
                    });
                }
            }

            // Passo 4: métodos que recebem ID devem devolver NotFound ao acessar IDs de A como B.
            for (method_name, ids) in &seeded_a.by_method {
                let norm = normalize_method(method_name);
                let entry = methods
                    .iter()
                    .find(|m| normalize_method(&m.full_name) == norm);
                let identities = id_identities_for(entry, &tenant_b, &opts.api_key_b);

                for id in ids {
                    let payload = encode_string_field_1(id);
                    for (actor_label, identity) in &identities {
                        let before = self.events.events().len();
                        let resp = self
                            .call(method_name)
                            .with_identity(identity.clone())
                            .grpc_frame(&payload)
                            .send()
                            .await;
                        let events = self.events.events()[before..].to_vec();
                        let got = resp.code();
                        let mut channels = inspect_response(&resp, &events, &canary_a);

                        let leak_kind = if store_leaked {
                            LeakKind::StoreLeak
                        } else {
                            LeakKind::DomainLeak
                        };
                        for &ch in &channels {
                            leaks.push(IsolationLeak {
                                pair: pair_label.clone(),
                                method: method_name.clone(),
                                actor_label: actor_label.clone(),
                                kind: leak_kind.clone(),
                                channel: ch,
                            });
                        }

                        if got != Code::NotFound {
                            channels.push(LeakChannel::StatusCode);
                            let status_leak_kind = if store_leaked {
                                LeakKind::StoreLeak
                            } else {
                                LeakKind::UnexpectedStatus {
                                    expected: Code::NotFound,
                                    got,
                                }
                            };
                            leaks.push(IsolationLeak {
                                pair: pair_label.clone(),
                                method: method_name.clone(),
                                actor_label: actor_label.clone(),
                                kind: status_leak_kind,
                                channel: LeakChannel::StatusCode,
                            });
                        }

                        cells.push(IsolationCell {
                            pair: pair_label.clone(),
                            method: method_name.clone(),
                            actor_label: actor_label.clone(),
                            expected_not_found: true,
                            got,
                            leaked_channels: channels,
                        });
                    }
                }
            }
        }

        IsolationReport {
            cells,
            leaks,
            store_status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use vexrs_core::AuthorizedState;
    use vexrs_policy::demo;

    #[derive(Clone, Default)]
    struct LeakyDomainService {
        widgets: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl Service<Request<tonic::body::Body>> for LeakyDomainService {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
            let widgets = self.widgets.clone();
            let path = req.uri().path().to_string();
            let scope_tenant = req
                .extensions()
                .get::<AuthorizedState>()
                .and_then(|s| s.tenant_scope().ok())
                .map(|s| s.tenant().as_str().to_string())
                .unwrap_or_default();
            Box::pin(async move {
                use http_body_util::BodyExt;
                let body_bytes = req
                    .into_body()
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                if path.ends_with("/CreateWidget") {
                    // Corpo de teste enviado pelo seeder contém o canário diretamente em texto.
                    let payload = String::from_utf8_lossy(&body_bytes).into_owned();
                    let id = format!("widget_{}", widgets.lock().unwrap().len() + 1);
                    widgets.lock().unwrap().push((id.clone(), payload));
                    return Ok(Response::builder()
                        .status(http::StatusCode::OK)
                        .header("grpc-status", "0")
                        .body(tonic::body::Body::new(Full::new(Bytes::from(id)).map_err(
                            |never: Infallible| -> tonic::Status { match never {} },
                        )))
                        .unwrap());
                }
                if path.ends_with("/ListWidgets") {
                    // Bug intencional de domínio: ignora `scope_tenant` e devolve todos os widgets.
                    let all: Vec<String> = widgets
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|(id, txt)| format!("{}:{}", id, txt))
                        .collect();
                    let joined = all.join("\n");
                    return Ok(Response::builder()
                        .status(http::StatusCode::OK)
                        .header("grpc-status", "0")
                        .body(tonic::body::Body::new(
                            Full::new(Bytes::from(joined))
                                .map_err(|never: Infallible| -> tonic::Status { match never {} }),
                        ))
                        .unwrap());
                }
                if path.ends_with("/DeleteWidget") {
                    let _ = scope_tenant;
                    return Ok(Response::builder()
                        .status(http::StatusCode::OK)
                        .header("grpc-status", "7")
                        .body(tonic::body::Body::empty())
                        .unwrap());
                }
                Ok(Response::builder()
                    .status(http::StatusCode::OK)
                    .header("grpc-status", "0")
                    .body(tonic::body::Body::empty())
                    .unwrap())
            })
        }
    }

    struct RawBodySeeder;

    impl TenantSeeder<LeakyDomainService> for RawBodySeeder {
        fn seed<'a>(
            &'a self,
            app: &'a TestApp<LeakyDomainService>,
            tenant: &'a TenantFixture,
            canary: &'a str,
        ) -> BoxFuture<'a, SeededIds> {
            Box::pin(async move {
                let resp = app
                    .call("fixture.v1.WidgetService/CreateWidget")
                    .with_identity(tenant.user(Role::Member))
                    .body(canary.as_bytes().to_vec())
                    .send()
                    .await;
                resp.assert_code(Code::Ok);
                let id = String::from_utf8_lossy(resp.body_bytes()).into_owned();
                let mut ids = SeededIds::new();
                ids.push("fixture.v1.WidgetService/DeleteWidget", id);
                ids
            })
        }
    }

    struct FixedStoreProbe(bool);

    impl StoreIsolationProbe for FixedStoreProbe {
        fn check_canary<'a>(
            &'a self,
            _scope_b: &'a TenantScope,
            _canary_a: &'a str,
        ) -> BoxFuture<'a, StoreProbeStatus> {
            let found = self.0;
            Box::pin(async move {
                StoreProbeStatus::Executed {
                    canary_found: found,
                }
            })
        }
    }

    #[test]
    fn canary_format_matches_spec() {
        let c = generate_canary("prod");
        assert!(c.starts_with("vxc-prod-"), "{}", c);
        assert_eq!(c.len(), "vxc-prod-".len() + 16);
        assert!(c["vxc-prod-".len()..]
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
    }

    // D-005: vazamento forçado no domínio gera DomainLeak.
    #[tokio::test]
    async fn domain_leak_is_classified_as_domain_leak() {
        let app =
            TestApp::with_model_and_service(demo::valid_model(), LeakyDomainService::default())
                .unwrap();
        let opts = IsolationOptions {
            store_probe: Some(Arc::new(FixedStoreProbe(false))),
            ..IsolationOptions::default()
        };
        let report = app.prove_isolation(&RawBodySeeder, &opts).await;
        assert!(!report.is_clean(), "esperado vazamento:\n{}", report);
        assert!(
            report
                .leaks
                .iter()
                .any(|l| l.kind == LeakKind::DomainLeak && l.channel == LeakChannel::Body),
            "{}",
            report
        );
    }

    #[tokio::test]
    async fn store_probe_finding_canary_classifies_as_store_leak() {
        let app =
            TestApp::with_model_and_service(demo::valid_model(), LeakyDomainService::default())
                .unwrap();
        let opts = IsolationOptions {
            store_probe: Some(Arc::new(FixedStoreProbe(true))),
            ..IsolationOptions::default()
        };
        let report = app.prove_isolation(&RawBodySeeder, &opts).await;
        assert!(!report.is_clean(), "{}", report);
        assert!(
            report.leaks.iter().any(|l| l.kind == LeakKind::StoreLeak),
            "{}",
            report
        );
    }
}
