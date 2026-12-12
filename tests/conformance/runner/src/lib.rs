//! Black-box protocol conformance runner for Vexrs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};
use hmac::{Hmac, Mac};
use http::{HeaderMap, Method, Request, Version};
use http_body_util::BodyExt;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub mod proto {
    pub mod app_api_conf_v1 {
        include!(concat!(env!("OUT_DIR"), "/app.api.conf.v1.rs"));
    }
    pub mod app_internal_conf_v1 {
        include!(concat!(env!("OUT_DIR"), "/app.internal.conf.v1.rs"));
    }
}

use proto::app_api_conf_v1::{
    AdminOnlyRequest, ApiKeyDeniedActionRequest, CreateIdemRequest, CreateIdemResponse,
    EchoRequest, EchoResponse, FailInternalRequest, ForbidWinsRequest, GatePaidRequest,
    GetWidgetRequest, RuntimeEvalErrorRequest, UpdateWidgetRequest, UpdateWidgetResponse,
    WithRateRequest,
};
use proto::app_internal_conf_v1::SyncRequest;

#[derive(Debug, Clone, Deserialize)]
pub struct ScenarioFile {
    pub schema_version: u32,
    pub suite_version: String,
    pub protocol_version: String,
    pub area: String,
    pub scenarios: Vec<Scenario>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<BTreeMap<String, String>>,
    pub status: String,
    #[serde(default)]
    pub since: Option<String>,
    pub introduced_in: String,
    #[serde(default = "default_subject")]
    pub subject: String,
    pub tier: Vec<String>,
    pub requires: Vec<String>,
    pub profile: String,
    #[serde(default)]
    pub adapters: Option<Vec<String>>,
    #[serde(default)]
    pub given: GivenConfig,
    pub when: WhenConfig,
    pub then: ThenConfig,
}

fn default_subject() -> String {
    "server".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GivenConfig {
    #[serde(default)]
    pub seed_tenant_a_widget: bool,
    #[serde(default)]
    pub engine_stage: Option<String>,
    #[serde(default)]
    pub enforcement: Option<String>,
    #[serde(default)]
    pub credential_mode: Option<String>,
    #[serde(default)]
    pub store_failure_policy: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WhenConfig {
    pub action: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub credentials: Vec<String>,
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub per_call_headers: Vec<BTreeMap<String, String>>,
    #[serde(default)]
    pub body: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub repeat: Option<usize>,
    #[serde(default)]
    pub concurrent_inflight: bool,
    #[serde(default)]
    pub remote_addr: Option<String>,
}

fn default_transport() -> String {
    "grpc".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ThenConfig {
    #[serde(default)]
    pub grpc_status: Option<String>,
    #[serde(default)]
    pub per_call_grpc_status: Option<Vec<String>>,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub event_layer: Option<String>,
    #[serde(default)]
    pub event_decision: Option<String>,
    #[serde(default)]
    pub forbidden_event_layers_prefix: Vec<String>,
    #[serde(default)]
    pub required_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub required_headers_last_call: BTreeMap<String, String>,
    #[serde(default)]
    pub forbidden_headers: Vec<String>,
    #[serde(default)]
    pub grpc_message_not_contains: Vec<String>,
    #[serde(default)]
    pub grpc_message_equals: Option<String>,
    #[serde(default)]
    pub body_assertions: Option<BodyAssertions>,
    #[serde(default)]
    pub boot: Option<BootExpectation>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BodyAssertions {
    #[serde(default)]
    pub effective_actor: Option<String>,
    #[serde(default)]
    pub effective_tenant: Option<String>,
    #[serde(default)]
    pub execution_count: Option<u64>,
    #[serde(default)]
    pub execution_counts_per_call: Option<Vec<u64>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BootExpectation {
    pub expect_failure: bool,
    pub invariant: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PrincipalEntry {
    pub kind: String,
    #[serde(default)]
    pub token: Option<String>,
    pub subject: String,
    pub role: String,
    #[serde(default)]
    pub orgs: Vec<String>,
    #[serde(default)]
    pub tenants: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PrincipalsFile {
    pub schema_version: u32,
    pub test_only_hs256_secret: String,
    pub principals: HashMap<String, PrincipalEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NdjsonEvent {
    pub event: String,
    pub decision: String,
    pub reason_code: Option<String>,
    pub layer: String,
    pub method: String,
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictStatus {
    Pass,
    Fail,
    Skipped,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub id: String,
    pub name: String,
    pub status: VerdictStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub tiers_checked: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub skipped: usize,
    pub not_applicable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub schema_version: u32,
    pub suite_version: String,
    pub protocol_version: String,
    pub adapter: String,
    pub tiers: Vec<String>,
    pub capabilities: Vec<String>,
    pub summary: ReportSummary,
    pub results: Vec<ScenarioResult>,
}

impl ConformanceReport {
    pub fn is_clean(&self) -> bool {
        self.summary.fail == 0 && self.summary.skipped == 0
    }
}

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub scenarios_dir: PathBuf,
    pub principals_path: PathBuf,
    pub tiers: BTreeSet<String>,
    pub capabilities: BTreeSet<String>,
    pub profile_filter: Option<String>,
    pub scenario_filter: Option<String>,
    pub sut_cmd: Option<String>,
    pub endpoint: Option<String>,
    pub events_file: Option<PathBuf>,
    pub work_dir: PathBuf,
}

impl Default for RunConfig {
    fn default() -> Self {
        let base = default_conformance_dir();
        let tiers = ["W", "E", "B"].into_iter().map(str::to_string).collect();
        let capabilities = [
            "core",
            "events",
            "engine",
            "engine:cedar",
            "engine:shadow",
            "cors",
            "grpc-web",
            "store-failure-injection",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        Self {
            scenarios_dir: base.join("scenarios"),
            principals_path: base.join("fixtures").join("principals.json"),
            tiers,
            capabilities,
            profile_filter: None,
            scenario_filter: None,
            sut_cmd: None,
            endpoint: None,
            events_file: None,
            work_dir: std::env::temp_dir().join("vexrs-conformance-runner"),
        }
    }
}

pub fn default_conformance_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

pub fn load_scenarios(dir: &Path) -> Result<(String, Vec<Scenario>), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read scenarios dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|p| p.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    entries.sort();
    if entries.is_empty() {
        return Err(format!("no scenario files in {}", dir.display()));
    }
    let mut suite_version = String::new();
    let mut all = Vec::new();
    let mut seen = BTreeSet::new();
    for path in entries {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let parsed: ScenarioFile = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid scenario JSON {}: {e}", path.display()))?;
        if suite_version.is_empty() {
            suite_version = parsed.suite_version.clone();
        }
        for sc in parsed.scenarios {
            if !seen.insert(sc.id.clone()) {
                return Err(format!("duplicate scenario id {}", sc.id));
            }
            all.push(sc);
        }
    }
    Ok((suite_version, all))
}

pub fn load_principals(path: &Path) -> Result<PrincipalsFile, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read principals {}: {e}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("invalid principals JSON {}: {e}", path.display()))
}

pub fn sign_test_jwt(secret: &str, subject: &str, role: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::json!({ "sub": subject, "role": role }).to_string();
    let payload = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let signing_input = format!("{header}.{payload}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig}")
}

pub fn grpc_code_name(code: i32) -> &'static str {
    match code {
        0 => "Ok",
        1 => "Cancelled",
        2 => "Unknown",
        3 => "InvalidArgument",
        4 => "DeadlineExceeded",
        5 => "NotFound",
        6 => "AlreadyExists",
        7 => "PermissionDenied",
        8 => "ResourceExhausted",
        9 => "FailedPrecondition",
        10 => "Aborted",
        11 => "OutOfRange",
        12 => "Unimplemented",
        13 => "Internal",
        14 => "Unavailable",
        15 => "DataLoss",
        16 => "Unauthenticated",
        _ => "Unknown",
    }
}

struct SimpleBody(Option<Bytes>);

impl http_body::Body for SimpleBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.0.take().map(|b| Ok(http_body::Frame::data(b))))
    }
}

fn frame_bytes(payload: &[u8]) -> SimpleBody {
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(0);
    buf.put_u32(payload.len() as u32);
    buf.extend_from_slice(payload);
    SimpleBody(Some(buf.freeze()))
}

fn encode_request_payload(
    method: &str,
    body: &serde_json::Map<String, serde_json::Value>,
) -> Vec<u8> {
    let get_str = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let get_bool = |k: &str| body.get(k).and_then(|v| v.as_bool()).unwrap_or(false);

    match method {
        "app.api.conf.v1.ConfService/Echo" => EchoRequest {
            spoof_actor: get_str("spoof_actor"),
            spoof_tenant: get_str("spoof_tenant"),
        }
        .encode_to_vec(),
        "app.api.conf.v1.ConfService/GetWidget" => GetWidgetRequest {
            widget_id: get_str("widget_id"),
        }
        .encode_to_vec(),
        "app.api.conf.v1.ConfService/ApiKeyDeniedAction" => {
            ApiKeyDeniedActionRequest {}.encode_to_vec()
        }
        "app.api.conf.v1.ConfService/AdminOnly" => AdminOnlyRequest {}.encode_to_vec(),
        "app.api.conf.v1.ConfService/CreateIdem" => CreateIdemRequest {
            payload: get_str("payload"),
        }
        .encode_to_vec(),
        "app.api.conf.v1.ConfService/WithRate" => WithRateRequest {}.encode_to_vec(),
        "app.api.conf.v1.ConfService/FailInternal" => FailInternalRequest {}.encode_to_vec(),
        "app.api.conf.v1.EngineService/GatePaid" => GatePaidRequest {}.encode_to_vec(),
        "app.api.conf.v1.EngineService/RuntimeEvalError" => {
            RuntimeEvalErrorRequest {}.encode_to_vec()
        }
        "app.api.conf.v1.EngineService/ForbidWins" => ForbidWinsRequest {}.encode_to_vec(),
        "app.api.conf.v1.EngineService/UpdateWidget" => UpdateWidgetRequest {
            widget_id: get_str("widget_id"),
            reserved_attr: get_bool("reserved_attr"),
        }
        .encode_to_vec(),
        "app.internal.conf.v1.InternalService/Sync" => SyncRequest {}.encode_to_vec(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub struct WireResponse {
    pub http_status: u16,
    pub grpc_status: String,
    pub grpc_message: String,
    pub headers: BTreeMap<String, String>,
    pub body_bytes: Vec<u8>,
}

fn decode_grpc_frame<M: prost::Message + Default>(bytes: &[u8]) -> Result<M, String> {
    if bytes.len() < 5 {
        return Err(format!("gRPC frame too short ({} bytes)", bytes.len()));
    }
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    if bytes.len() < 5 + len {
        return Err(format!(
            "truncated gRPC frame (need {}, got {})",
            5 + len,
            bytes.len()
        ));
    }
    M::decode(&bytes[5..5 + len]).map_err(|e| format!("protobuf decode failed: {e}"))
}

fn parse_host_port(endpoint: &str) -> Result<(SocketAddr, String), String> {
    let trimmed = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .unwrap_or(endpoint)
        .trim_end_matches('/');
    let addr: SocketAddr = trimmed
        .parse()
        .map_err(|e| format!("invalid endpoint '{endpoint}' (expected host:port): {e}"))?;
    Ok((addr, format!("http://{addr}")))
}

async fn send_wire_request(
    endpoint: &str,
    scenario: &Scenario,
    call_idx: usize,
    principals: &PrincipalsFile,
) -> Result<(WireResponse, Vec<String>), String> {
    let (addr, base_uri) = parse_host_port(endpoint)?;
    let method_name = scenario
        .when
        .method
        .as_deref()
        .ok_or_else(|| "missing when.method".to_string())?;
    let is_preflight = scenario.when.action == "preflight";
    let is_grpc_web = scenario.when.transport == "grpc-web" || is_preflight;

    let payload = if is_preflight {
        Vec::new()
    } else {
        encode_request_payload(method_name, &scenario.when.body)
    };

    let mut req = if is_preflight {
        Request::new(SimpleBody(None))
    } else {
        Request::new(frame_bytes(&payload))
    };

    *req.method_mut() = if is_preflight {
        Method::OPTIONS
    } else {
        Method::POST
    };
    *req.version_mut() = if is_grpc_web {
        Version::HTTP_11
    } else {
        Version::HTTP_2
    };
    *req.uri_mut() = format!("{base_uri}/{method_name}")
        .parse()
        .map_err(|e| format!("invalid URI: {e}"))?;

    if is_grpc_web {
        req.headers_mut()
            .insert("host", addr.to_string().parse().unwrap());
        if !is_preflight {
            req.headers_mut()
                .insert("content-type", "application/grpc-web".parse().unwrap());
            req.headers_mut().insert("x-grpc-web", "1".parse().unwrap());
        }
    } else {
        req.headers_mut()
            .insert("content-type", "application/grpc".parse().unwrap());
    }

    let mut secrets_used = Vec::new();
    for cred_name in &scenario.when.credentials {
        let entry = principals
            .principals
            .get(cred_name)
            .ok_or_else(|| format!("unknown principal '{cred_name}' in principals.json"))?;
        match entry.kind.as_str() {
            "bearer" => {
                let jwt = sign_test_jwt(
                    &principals.test_only_hs256_secret,
                    &entry.subject,
                    &entry.role,
                );
                secrets_used.push(jwt.clone());
                req.headers_mut()
                    .insert("authorization", format!("Bearer {jwt}").parse().unwrap());
            }
            "api_key" => {
                let tok = entry
                    .token
                    .clone()
                    .ok_or_else(|| format!("api_key '{cred_name}' missing token"))?;
                secrets_used.push(tok.clone());
                req.headers_mut()
                    .insert(vexrs_core::headers::API_KEY, tok.parse().unwrap());
            }
            other => return Err(format!("unsupported principal kind '{other}'")),
        }
    }

    if let Some(ref ctx) = scenario.when.context {
        req.headers_mut()
            .insert(vexrs_core::headers::CONTEXT, ctx.parse().unwrap());
    }

    let mut merged_headers = scenario.when.headers.clone();
    if let Some(per_call) = scenario.when.per_call_headers.get(call_idx) {
        for (k, v) in per_call {
            merged_headers.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in &merged_headers {
        let name: http::HeaderName = k
            .parse()
            .map_err(|e| format!("invalid header name '{k}': {e}"))?;
        let val: http::HeaderValue = v
            .parse()
            .map_err(|e| format!("invalid header value for '{k}': {e}"))?;
        req.headers_mut().insert(name, val);
    }

    let resp = if is_grpc_web {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("HTTP/1.1 handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("HTTP/1.1 request failed: {e}"))?
    } else {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
                .await
                .map_err(|e| format!("HTTP/2 handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("HTTP/2 request failed: {e}"))?
    };

    let http_status = resp.status().as_u16();
    let mut headers_map = collect_headers(resp.headers());
    let collected = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("failed reading response body: {e}"))?;
    if let Some(trailers) = collected.trailers() {
        for (k, v) in collect_headers(trailers) {
            headers_map.entry(k).or_insert(v);
        }
    }
    let body_bytes = collected.to_bytes().to_vec();
    if is_grpc_web && !is_preflight {
        parse_grpc_web_trailers(&body_bytes, &mut headers_map);
    }

    let grpc_status = headers_map
        .get("grpc-status")
        .and_then(|s| s.parse::<i32>().ok())
        .map(|c| grpc_code_name(c).to_string())
        .unwrap_or_else(|| {
            if is_preflight {
                "Ok".to_string()
            } else {
                "Unknown".to_string()
            }
        });
    let grpc_message = headers_map
        .get("grpc-message")
        .map(|s| percent_decode(s))
        .unwrap_or_default();

    Ok((
        WireResponse {
            http_status,
            grpc_status,
            grpc_message,
            headers: headers_map,
            body_bytes,
        },
        secrets_used,
    ))
}

fn collect_headers(hdrs: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in hdrs.iter() {
        if let Ok(s) = v.to_str() {
            out.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    out
}

fn parse_grpc_web_trailers(bytes: &[u8], headers_map: &mut BTreeMap<String, String>) {
    let mut offset = 0;
    while offset + 5 <= bytes.len() {
        let flags = bytes[offset];
        let len = u32::from_be_bytes([
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
        ]) as usize;
        let end = offset + 5 + len;
        if end > bytes.len() {
            break;
        }
        if (flags & 0x80) != 0 {
            if let Ok(text) = std::str::from_utf8(&bytes[offset + 5..end]) {
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        headers_map
                            .entry(k.trim().to_ascii_lowercase())
                            .or_insert_with(|| v.trim().to_string());
                    }
                }
            }
        }
        offset = end;
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct SpawnedSut {
    child: std::process::Child,
    endpoint: String,
}

impl Drop for SpawnedSut {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn format_sut_cmd(template: &str, profile: &str, events_out: &Path, listen: &str) -> String {
    template
        .replace("{profile}", profile)
        .replace("{events_out}", &events_out.display().to_string())
        .replace("{listen}", listen)
}

fn spawn_sut(template: &str, profile: &str, events_path: &Path) -> Result<SpawnedSut, String> {
    let _ = std::fs::remove_file(events_path);
    let cmd_str = format_sut_cmd(template, profile, events_path, "127.0.0.1:0");
    let parts = split_shell_words(&cmd_str)?;
    if parts.is_empty() {
        return Err("empty --sut-cmd".to_string());
    }
    let mut child = Command::new(&parts[0])
        .args(&parts[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn SUT '{}': {e}", parts[0]))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing child stdout".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let read_res = reader.read_line(&mut line);
    if read_res.unwrap_or(0) == 0 {
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        return Err(format!(
            "SUT exited before ready (status {:?}): {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    let trimmed = line.trim();
    let Some(addr) = trimmed.strip_prefix("VEXRS_FIXTURE_READY addr=") else {
        let _ = child.kill();
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        return Err(format!(
            "unexpected SUT readiness line '{trimmed}': {stderr}"
        ));
    };

    Ok(SpawnedSut {
        child,
        endpoint: format!("http://{addr}"),
    })
}

fn run_boot_expectation(
    template: &str,
    profile: &str,
    events_path: &Path,
    boot: &BootExpectation,
) -> Result<(), String> {
    let cmd_str = format_sut_cmd(template, profile, events_path, "127.0.0.1:0");
    let parts = split_shell_words(&cmd_str)?;
    if parts.is_empty() {
        return Err("empty --sut-cmd".to_string());
    }
    let output = Command::new(&parts[0])
        .args(&parts[1..])
        .output()
        .map_err(|e| format!("failed to run boot check '{}': {e}", parts[0]))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if boot.expect_failure {
        if output.status.success() {
            return Err("expected boot failure (exit != 0), but SUT exited 0".to_string());
        }
        let needle = format!("invariant={}", boot.invariant);
        if !combined.contains(&needle) {
            return Err(format!(
                "boot failed as expected, but missing structured '{needle}' in output: {combined}"
            ));
        }
    } else if !output.status.success() {
        return Err(format!(
            "expected boot success, got exit {:?}: {combined}",
            output.status.code()
        ));
    }
    Ok(())
}

fn split_shell_words(input: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match (quote, ch) {
            (Some(q), c) if q == c => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => quote = Some(ch),
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in --sut-cmd".to_string());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn read_events(path: &Path, skip_lines: usize) -> Result<(Vec<NdjsonEvent>, Vec<String>), String> {
    if !path.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read events {}: {e}", path.display()))?;
    let mut events = Vec::new();
    let mut raw_lines = Vec::new();
    for line in raw.lines().skip(skip_lines) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: NdjsonEvent = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid NDJSON event line '{trimmed}': {e}"))?;
        events.push(ev);
        raw_lines.push(trimmed.to_string());
    }
    Ok((events, raw_lines))
}

fn count_lines(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

pub async fn run_suite(cfg: &RunConfig) -> Result<ConformanceReport, String> {
    let (suite_version, scenarios) = load_scenarios(&cfg.scenarios_dir)?;
    let principals = load_principals(&cfg.principals_path)?;
    std::fs::create_dir_all(&cfg.work_dir)
        .map_err(|e| format!("failed to create work_dir {}: {e}", cfg.work_dir.display()))?;

    let mut results = Vec::new();
    let mut summary = ReportSummary::default();

    for sc in &scenarios {
        if let Some(ref pf) = cfg.profile_filter {
            if &sc.profile != pf {
                continue;
            }
        }
        if let Some(ref sf) = cfg.scenario_filter {
            if &sc.id != sf {
                continue;
            }
        }
        summary.total += 1;

        if sc.status == "retired" {
            summary.not_applicable += 1;
            results.push(ScenarioResult {
                id: sc.id.clone(),
                name: sc.name.clone(),
                status: VerdictStatus::NotApplicable,
                reason: Some("retired".to_string()),
                tiers_checked: Vec::new(),
                profile: Some(sc.profile.clone()),
                duration_ms: Some(0),
            });
            continue;
        }

        if let Some(ref adapters) = sc.adapters {
            if !adapters.iter().any(|a| a == "wire") {
                summary.not_applicable += 1;
                results.push(ScenarioResult {
                    id: sc.id.clone(),
                    name: sc.name.clone(),
                    status: VerdictStatus::NotApplicable,
                    reason: Some("adapter 'wire' excluded by scenario".to_string()),
                    tiers_checked: Vec::new(),
                    profile: Some(sc.profile.clone()),
                    duration_ms: Some(0),
                });
                continue;
            }
        }

        let missing_caps: Vec<String> = sc
            .requires
            .iter()
            .filter(|cap| !cfg.capabilities.contains(*cap))
            .cloned()
            .collect();
        if !missing_caps.is_empty() {
            summary.not_applicable += 1;
            results.push(ScenarioResult {
                id: sc.id.clone(),
                name: sc.name.clone(),
                status: VerdictStatus::NotApplicable,
                reason: Some(format!("missing capability: {}", missing_caps.join(", "))),
                tiers_checked: Vec::new(),
                profile: Some(sc.profile.clone()),
                duration_ms: Some(0),
            });
            continue;
        }

        let active_tiers: Vec<String> = sc
            .tier
            .iter()
            .filter(|t| cfg.tiers.contains(*t))
            .cloned()
            .collect();
        if active_tiers.is_empty() {
            summary.not_applicable += 1;
            results.push(ScenarioResult {
                id: sc.id.clone(),
                name: sc.name.clone(),
                status: VerdictStatus::NotApplicable,
                reason: Some("no selected tiers apply".to_string()),
                tiers_checked: Vec::new(),
                profile: Some(sc.profile.clone()),
                duration_ms: Some(0),
            });
            continue;
        }

        let t0 = Instant::now();
        let events_path = cfg
            .events_file
            .clone()
            .unwrap_or_else(|| cfg.work_dir.join(format!("events-{}.ndjson", sc.id)));

        if sc.when.action == "boot" {
            let outcome = match (&cfg.sut_cmd, &sc.then.boot) {
                (Some(tmpl), Some(boot)) => {
                    match run_boot_expectation(tmpl, &sc.profile, &events_path, boot) {
                        Ok(()) => (VerdictStatus::Pass, None),
                        Err(e) => (VerdictStatus::Fail, Some(e)),
                    }
                }
                (None, _) => (
                    VerdictStatus::Skipped,
                    Some("tier B requires --sut-cmd".to_string()),
                ),
                (Some(_), None) => (
                    VerdictStatus::Fail,
                    Some("missing then.boot expectation".to_string()),
                ),
            };
            record_result(
                &mut summary,
                &mut results,
                sc,
                outcome.0,
                outcome.1,
                active_tiers,
                t0.elapsed().as_millis() as u64,
            );
            continue;
        }

        let mut _spawned: Option<SpawnedSut> = None;
        let (endpoint, skip_lines) = if let Some(ref tmpl) = cfg.sut_cmd {
            match spawn_sut(tmpl, &sc.profile, &events_path) {
                Ok(s) => {
                    let ep = s.endpoint.clone();
                    _spawned = Some(s);
                    (ep, 0)
                }
                Err(e) => {
                    record_result(
                        &mut summary,
                        &mut results,
                        sc,
                        VerdictStatus::Fail,
                        Some(e),
                        active_tiers,
                        t0.elapsed().as_millis() as u64,
                    );
                    continue;
                }
            }
        } else if let Some(ref ep) = cfg.endpoint {
            (ep.clone(), count_lines(&events_path))
        } else {
            return Err("either --sut-cmd or --endpoint must be provided".to_string());
        };

        let eval = execute_and_verify_wire_scenario(
            sc,
            &endpoint,
            &events_path,
            skip_lines,
            &active_tiers,
            &principals,
        )
        .await;

        let (status, reason) = match eval {
            Ok(()) => (VerdictStatus::Pass, None),
            Err(e) => (VerdictStatus::Fail, Some(e)),
        };

        record_result(
            &mut summary,
            &mut results,
            sc,
            status,
            reason,
            active_tiers,
            t0.elapsed().as_millis() as u64,
        );
    }

    Ok(ConformanceReport {
        schema_version: 1,
        suite_version,
        protocol_version: "1".to_string(),
        adapter: "wire".to_string(),
        tiers: cfg.tiers.iter().cloned().collect(),
        capabilities: cfg.capabilities.iter().cloned().collect(),
        summary,
        results,
    })
}

fn record_result(
    summary: &mut ReportSummary,
    results: &mut Vec<ScenarioResult>,
    sc: &Scenario,
    status: VerdictStatus,
    reason: Option<String>,
    tiers_checked: Vec<String>,
    duration_ms: u64,
) {
    match status {
        VerdictStatus::Pass => summary.pass += 1,
        VerdictStatus::Fail => summary.fail += 1,
        VerdictStatus::Skipped => summary.skipped += 1,
        VerdictStatus::NotApplicable => summary.not_applicable += 1,
    }
    results.push(ScenarioResult {
        id: sc.id.clone(),
        name: sc.name.clone(),
        status,
        reason,
        tiers_checked,
        profile: Some(sc.profile.clone()),
        duration_ms: Some(duration_ms),
    });
}

async fn execute_and_verify_wire_scenario(
    sc: &Scenario,
    endpoint: &str,
    events_path: &Path,
    skip_lines: usize,
    active_tiers: &[String],
    principals: &PrincipalsFile,
) -> Result<(), String> {
    let repeat = sc.when.repeat.unwrap_or(1);
    let mut responses = Vec::with_capacity(repeat);
    let mut all_secrets = Vec::new();

    if sc.when.concurrent_inflight {
        let f1 = send_wire_request(endpoint, sc, 0, principals);
        let f2 = async {
            tokio::time::sleep(Duration::from_millis(40)).await;
            send_wire_request(endpoint, sc, 1, principals).await
        };
        let (r1, r2) = tokio::join!(f1, f2);
        let (resp1, s1) = r1?;
        let (resp2, s2) = r2?;
        all_secrets.extend(s1);
        all_secrets.extend(s2);
        responses.push(resp1);
        responses.push(resp2);
    } else {
        for idx in 0..repeat {
            let (resp, secrets) = send_wire_request(endpoint, sc, idx, principals).await?;
            all_secrets.extend(secrets);
            responses.push(resp);
        }
    }

    let check_w = active_tiers.iter().any(|t| t == "W");
    let check_e = active_tiers.iter().any(|t| t == "E");

    if check_w {
        verify_wire_assertions(sc, &responses)?;
    }
    if check_e {
        let (events, raw_lines) = read_events(events_path, skip_lines)?;
        verify_event_assertions(sc, &events, &raw_lines, &all_secrets)?;
    }
    Ok(())
}

fn verify_wire_assertions(sc: &Scenario, responses: &[WireResponse]) -> Result<(), String> {
    let last = responses
        .last()
        .ok_or_else(|| "no responses recorded".to_string())?;

    if let Some(ref per_call) = sc.then.per_call_grpc_status {
        if per_call.len() != responses.len() {
            return Err(format!(
                "expected {} calls, got {}",
                per_call.len(),
                responses.len()
            ));
        }
        for (idx, (expected, resp)) in per_call.iter().zip(responses.iter()).enumerate() {
            if &resp.grpc_status != expected {
                return Err(format!(
                    "call #{idx}: expected grpc_status '{expected}', got '{}' (msg: '{}')",
                    resp.grpc_status, resp.grpc_message
                ));
            }
        }
    } else if let Some(ref expected) = sc.then.grpc_status {
        if &last.grpc_status != expected {
            return Err(format!(
                "expected grpc_status '{expected}', got '{}' (msg: '{}')",
                last.grpc_status, last.grpc_message
            ));
        }
    }

    if let Some(expected_http) = sc.then.http_status {
        if last.http_status != expected_http {
            return Err(format!(
                "expected http_status {expected_http}, got {}",
                last.http_status
            ));
        }
    }

    for (hdr, expected_val) in &sc.then.required_headers {
        check_required_header(last, hdr, expected_val)?;
    }
    for (hdr, expected_val) in &sc.then.required_headers_last_call {
        check_required_header(last, hdr, expected_val)?;
    }

    for resp in responses {
        for forbidden in &sc.then.forbidden_headers {
            let key = forbidden.to_ascii_lowercase();
            if resp.headers.contains_key(&key) {
                return Err(format!("forbidden header '{key}' present in response"));
            }
        }
        for needle in &sc.then.grpc_message_not_contains {
            if resp.grpc_message.contains(needle) {
                return Err(format!(
                    "grpc-message leaked forbidden substring '{needle}': '{}'",
                    resp.grpc_message
                ));
            }
        }
    }

    if let Some(ref exact_msg) = sc.then.grpc_message_equals {
        if &last.grpc_message != exact_msg {
            return Err(format!(
                "expected grpc-message '{exact_msg}', got '{}'",
                last.grpc_message
            ));
        }
    }

    if let Some(ref body_assert) = sc.then.body_assertions {
        let method = sc.when.method.as_deref().unwrap_or("");
        if body_assert.effective_actor.is_some() || body_assert.effective_tenant.is_some() {
            let echo: EchoResponse = decode_grpc_frame(&last.body_bytes)?;
            if let Some(ref exp_actor) = body_assert.effective_actor {
                if &echo.effective_actor != exp_actor {
                    return Err(format!(
                        "expected effective_actor '{exp_actor}', got '{}'",
                        echo.effective_actor
                    ));
                }
            }
            if let Some(ref exp_tenant) = body_assert.effective_tenant {
                if &echo.effective_tenant != exp_tenant {
                    return Err(format!(
                        "expected effective_tenant '{exp_tenant}', got '{}'",
                        echo.effective_tenant
                    ));
                }
            }
        }
        if let Some(ref exp_counts) = body_assert.execution_counts_per_call {
            if exp_counts.len() != responses.len() {
                return Err(format!(
                    "execution_counts_per_call length {} != responses {}",
                    exp_counts.len(),
                    responses.len()
                ));
            }
            for (idx, (exp_c, resp)) in exp_counts.iter().zip(responses.iter()).enumerate() {
                let actual = decode_execution_count(method, &resp.body_bytes)?;
                if actual != *exp_c {
                    return Err(format!(
                        "call #{idx}: expected execution_count {exp_c}, got {actual}"
                    ));
                }
            }
        }
        if let Some(exp_c) = body_assert.execution_count {
            let actual = decode_execution_count(method, &last.body_bytes)?;
            if actual != exp_c {
                return Err(format!("expected execution_count {exp_c}, got {actual}"));
            }
        }
    }

    Ok(())
}

fn decode_execution_count(method: &str, bytes: &[u8]) -> Result<u64, String> {
    if method.ends_with("/CreateIdem") {
        let msg: CreateIdemResponse = decode_grpc_frame(bytes)?;
        Ok(msg.execution_count)
    } else {
        let msg: UpdateWidgetResponse = decode_grpc_frame(bytes)?;
        Ok(msg.execution_count)
    }
}

fn check_required_header(resp: &WireResponse, hdr: &str, expected_val: &str) -> Result<(), String> {
    let key = hdr.to_ascii_lowercase();
    let Some(actual) = resp.headers.get(&key) else {
        return Err(format!("missing required header '{key}'"));
    };
    if expected_val != "<present>" && actual != expected_val {
        return Err(format!(
            "header '{key}': expected '{expected_val}', got '{actual}'"
        ));
    }
    Ok(())
}

fn verify_event_assertions(
    sc: &Scenario,
    events: &[NdjsonEvent],
    raw_lines: &[String],
    secrets_used: &[String],
) -> Result<(), String> {
    for line in raw_lines {
        for secret in secrets_used {
            if !secret.is_empty() && line.contains(secret) {
                return Err("security event leaked raw credential secret".to_string());
            }
        }
    }

    for prefix in &sc.then.forbidden_event_layers_prefix {
        if let Some(ev) = events.iter().find(|e| e.layer.starts_with(prefix.as_str())) {
            return Err(format!(
                "forbidden event layer matching '{prefix}' was emitted: '{}' (reason={:?})",
                ev.layer, ev.reason_code
            ));
        }
    }

    if sc.then.reason_code.is_some()
        || sc.then.event_layer.is_some()
        || sc.then.event_decision.is_some()
    {
        let matched = events.iter().any(|ev| {
            let rc_ok = sc
                .then
                .reason_code
                .as_ref()
                .is_none_or(|rc| ev.reason_code.as_deref() == Some(rc.as_str()));
            let layer_ok = sc.then.event_layer.as_ref().is_none_or(|l| &ev.layer == l);
            let dec_ok = sc
                .then
                .event_decision
                .as_ref()
                .is_none_or(|d| &ev.decision == d);
            rc_ok && layer_ok && dec_ok
        });
        if !matched {
            return Err(format!(
                "no NDJSON security event matched (expected reason_code={:?}, layer={:?}, decision={:?}); emitted={:?}",
                sc.then.reason_code, sc.then.event_layer, sc.then.event_decision, events
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vexrs_server::ReasonCode;

    #[derive(Deserialize)]
    struct ReasonCodeRegistry {
        reason_codes: Vec<ReasonCodeEntry>,
    }

    #[derive(Deserialize)]
    struct ReasonCodeEntry {
        code: String,
    }

    #[test]
    fn reason_codes_registry_matches_vexrs_server_exhaustively() {
        let reg_path = default_conformance_dir()
            .join("spec")
            .join("reason-codes.json");
        let raw = std::fs::read_to_string(&reg_path).unwrap();
        let reg: ReasonCodeRegistry = serde_json::from_str(&raw).unwrap();
        let reg_set: BTreeSet<String> = reg.reason_codes.into_iter().map(|r| r.code).collect();

        // Exhaustive list: adding a variant to ReasonCode causes a compile error here until registered.
        let all_variants = [
            ReasonCode::Unauthenticated,
            ReasonCode::CredentialConflict,
            ReasonCode::NotAMember,
            ReasonCode::InsufficientRole,
            ReasonCode::ApiKeyDenied,
            ReasonCode::SurfaceMismatch,
            ReasonCode::RateLimited,
            ReasonCode::ClientIpUnavailable,
            ReasonCode::IdempotencyConflict,
            ReasonCode::IdempotencyResponseTooLarge,
            ReasonCode::StoreUnavailable,
            ReasonCode::PolicyMissing,
            ReasonCode::EngineDenied,
            ReasonCode::EngineError,
            ReasonCode::EngineNotConsulted,
        ];
        for v in all_variants {
            match v {
                ReasonCode::Unauthenticated
                | ReasonCode::CredentialConflict
                | ReasonCode::NotAMember
                | ReasonCode::InsufficientRole
                | ReasonCode::ApiKeyDenied
                | ReasonCode::SurfaceMismatch
                | ReasonCode::RateLimited
                | ReasonCode::ClientIpUnavailable
                | ReasonCode::IdempotencyConflict
                | ReasonCode::IdempotencyResponseTooLarge
                | ReasonCode::StoreUnavailable
                | ReasonCode::PolicyMissing
                | ReasonCode::EngineDenied
                | ReasonCode::EngineError
                | ReasonCode::EngineNotConsulted => {}
            }
        }

        let server_set: BTreeSet<String> = all_variants
            .iter()
            .map(|v| v.as_str().to_string())
            .collect();
        assert_eq!(
            reg_set, server_set,
            "reason-codes.json diverged from vexrs_server::ReasonCode::as_str()"
        );
    }
}
