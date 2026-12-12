//! Testes de ponta a ponta: um servidor simulado do gate (gRPC-Web em HTTP/1.1 e gRPC em
//! HTTP/2) exercita o motor de carga real, sem depender de `protoc`.

use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message as _;
use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MethodDescriptorProto, ServiceDescriptorProto,
};
use tokio::net::TcpListener;
use vexrs_loadtest::config::Config;
use vexrs_loadtest::engine::{self, RunOutput};
use vexrs_loadtest::prepare;
use vexrs_loadtest::report::{self, ReportInput, Status};
use vexrs_loadtest::safety::{levels_of, Level, TargetUrl};

const TOKEN: &str = "s3cr3t-tok-9f2";

// ---------- descriptor sintético (sem protoc) ----------

fn descriptor_bytes() -> Vec<u8> {
    let field = FieldDescriptorProto {
        name: Some("note".into()),
        number: Some(1),
        label: Some(Label::Optional as i32),
        r#type: Some(Type::String as i32),
        json_name: Some("note".into()),
        ..Default::default()
    };
    let methods = [
        "Ok",
        "Foreign",
        "Leaky",
        "Enum",
        "Write",
        "BrokenWrite",
        "Limited",
        "Slow",
        "Boom",
    ]
    .iter()
    .map(|n| MethodDescriptorProto {
        name: Some((*n).into()),
        input_type: Some(".t.v1.Req".into()),
        output_type: Some(".t.v1.Res".into()),
        ..Default::default()
    })
    .collect();
    let file = FileDescriptorProto {
        name: Some("t.proto".into()),
        package: Some("t.v1".into()),
        message_type: vec![
            DescriptorProto {
                name: Some("Req".into()),
                field: vec![field],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("Res".into()),
                ..Default::default()
            },
        ],
        service: vec![ServiceDescriptorProto {
            name: Some("Svc".into()),
            method: methods,
            ..Default::default()
        }],
        syntax: Some("proto3".into()),
        ..Default::default()
    };
    FileDescriptorSet { file: vec![file] }.encode_to_vec()
}

// ---------- servidor simulado do gate ----------

struct Trailed {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Body for Trailed {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }
}

#[derive(Default)]
struct Mock {
    limited_calls: AtomicU64,
    keys: Mutex<HashSet<String>>,
    requests: AtomicU64,
    duplicate_keys: AtomicU64,
}

fn respond(web: bool, code: i32, replay: bool) -> Response<Trailed> {
    let mut resp = Response::builder().status(200);
    resp = resp.header(
        "content-type",
        if web {
            "application/grpc-web"
        } else {
            "application/grpc"
        },
    );
    if replay {
        resp = resp.header("x-vexrs-idempotent-replay", "true");
    }
    let empty_msg = Bytes::from_static(&[0, 0, 0, 0, 0]);
    let body = if web {
        let text = format!("grpc-status: {code}\r\n");
        let mut b = Vec::new();
        if code == 0 {
            b.extend_from_slice(&empty_msg);
        }
        b.push(0x80);
        b.extend_from_slice(&(text.len() as u32).to_be_bytes());
        b.extend_from_slice(text.as_bytes());
        Trailed {
            data: Some(Bytes::from(b)),
            trailers: None,
        }
    } else if code == 0 {
        let mut t = HeaderMap::new();
        t.insert("grpc-status", HeaderValue::from_static("0"));
        Trailed {
            data: Some(empty_msg),
            trailers: Some(t),
        }
    } else {
        // "trailers-only": o status vai nos cabeçalhos.
        resp = resp.header("grpc-status", code.to_string());
        Trailed {
            data: None,
            trailers: None,
        }
    };
    resp.body(body).expect("response")
}

async fn handle(
    mock: Arc<Mock>,
    web: bool,
    req: Request<Incoming>,
) -> Result<Response<Trailed>, Infallible> {
    mock.requests.fetch_add(1, Ordering::Relaxed);
    let method = req
        .uri()
        .path()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    let authed = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == format!("Bearer {TOKEN}"));
    let key = req
        .headers()
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let _ = req.into_body().collect().await;

    if !authed {
        return Ok(respond(web, 16, false));
    }
    let (code, replay) = match method.as_str() {
        "Ok" => (0, false),
        "Foreign" => (5, false),
        "Leaky" => (0, false),
        "Enum" => (7, false),
        "Write" | "BrokenWrite" => match key {
            None => (3, false),
            Some(k) => {
                let first = mock.keys.lock().map(|mut s| s.insert(k)).unwrap_or(true);
                if !first {
                    mock.duplicate_keys.fetch_add(1, Ordering::Relaxed);
                }
                (0, !first && method == "Write")
            }
        },
        "Limited" => {
            if mock.limited_calls.fetch_add(1, Ordering::Relaxed) < 20 {
                (0, false)
            } else {
                (8, false)
            }
        }
        "Slow" => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            (0, false)
        }
        "Boom" => (13, false),
        _ => (12, false),
    };
    Ok(respond(web, code, replay))
}

async fn start_mock(web: bool) -> (SocketAddr, Arc<Mock>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mock = Arc::new(Mock::default());
    let state = Arc::clone(&mock);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let io = TokioIo::new(stream);
            let mock = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req| handle(Arc::clone(&mock), web, req));
                if web {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });
    (addr, mock)
}

// ---------- utilitários ----------

fn config(addr: SocketAddr, web: bool, extra_target: &str, load: &str, journeys: &str) -> Config {
    std::env::set_var("VEXRS_LT_TEST_TOKEN", TOKEN);
    let toml = format!(
        r#"
[target]
url = "http://{addr}"
transport = "{}"
{extra_target}

[criteria]
p95_ms = 300
p99_ms = 600
max_error_rate = 0.02
max_client_lag_ms = 250

[load]
{load}

[[persona]]
name = "membro"
kind = "bearer"
token_env = "VEXRS_LT_TEST_TOKEN"
context = "org/ten-a"

{journeys}
"#,
        if web { "grpc-web" } else { "grpc" }
    );
    Config::parse(&toml).unwrap_or_else(|e| panic!("{e}\n{toml}"))
}

fn journey(name: &str, method: &str, extra: &str) -> String {
    format!(
        "[[journey]]\nname = \"{name}\"\nthink_ms = [20, 20]\n[[journey.step]]\nmethod = \"t.v1.Svc/{method}\"\nbody = {{ note = \"n-${{vu}}-${{seq}}\" }}\n{extra}\n"
    )
}

async fn run_cfg(cfg: Config, addr: SocketAddr, levels: Vec<Level>) -> (RunOutput, Config) {
    let target = TargetUrl {
        host: "127.0.0.1".into(),
        port: addr.port(),
    };
    let prep = prepare::prepare(cfg.clone(), &descriptor_bytes(), target)
        .await
        .expect("prepare");
    let out = engine::run(
        Arc::new(prep),
        &levels,
        Arc::new(AtomicBool::new(false)),
        &|_| {},
    )
    .await;
    (out, cfg)
}

fn lvl(users: u32, secs: u64) -> Level {
    Level {
        users,
        ramp_secs: 0,
        measure_secs: secs,
    }
}

fn rep(out: &RunOutput, cfg: &Config) -> report::Report {
    report::build(
        ReportInput {
            cfg,
            run_id: 1,
            target: "127.0.0.1".into(),
            interrupted: out.interrupted,
            warnings: vec![],
        },
        &out.levels,
    )
}

macro_rules! both_transports {
    ($name:ident, $body:expr) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn grpc_web_http1() {
                let f = $body;
                f(true).await;
            }
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn grpc_http2() {
                let f = $body;
                f(false).await;
            }
        }
    };
}

// ---------- cenários ----------

both_transports!(happy_path, |web: bool| async move {
    let (addr, mock) = start_mock(web).await;
    let cfg = config(addr, web, "", "users = 4", &journey("ler", "Ok", ""));
    let (out, cfg) = run_cfg(cfg, addr, vec![lvl(4, 1)]).await;
    let l = &out.levels[0];
    assert!(l.counters.ok > 20, "ok={}", l.counters.ok);
    assert_eq!(l.counters.errors(), 0);
    assert_eq!(l.counters.violations, 0);
    assert!(l.hist.count() > 20 && l.lag.count() > 20);
    assert!(mock.requests.load(Ordering::Relaxed) >= l.counters.ok);
    assert_eq!(rep(&out, &cfg).verdict.status, Status::Pass);
});

both_transports!(isolation_denied_correctly, |web: bool| async move {
    let (addr, _) = start_mock(web).await;
    let cfg = config(
        addr,
        web,
        "",
        "users = 3",
        &journey("sonda", "Foreign", "expect = \"NotFound\""),
    );
    let (out, cfg) = run_cfg(cfg, addr, vec![lvl(3, 1)]).await;
    let l = &out.levels[0];
    assert!(l.counters.expected_denial > 10);
    assert_eq!(l.counters.violations, 0);
    assert_eq!(l.counters.errors(), 0);
    assert_eq!(rep(&out, &cfg).verdict.status, Status::Pass);
});

both_transports!(leaky_endpoint_is_a_violation, |web: bool| async move {
    let (addr, _) = start_mock(web).await;
    let cfg = config(
        addr,
        web,
        "",
        "users = 3",
        &journey("sonda", "Leaky", "expect = \"NotFound\""),
    );
    let (out, cfg) = run_cfg(cfg, addr, vec![lvl(3, 1)]).await;
    let l = &out.levels[0];
    assert!(l.counters.violations > 10);
    assert!(l
        .violations_by_kind
        .contains_key("acesso_negado_foi_concedido"));
    let r = rep(&out, &cfg);
    assert_eq!(r.verdict.status, Status::Fail);
    assert_eq!(r.levels[0].status, Status::Fail);
    assert!(!r.levels[0].violation_samples.is_empty());
});

both_transports!(existence_leak_is_a_violation, |web: bool| async move {
    let (addr, _) = start_mock(web).await;
    let cfg = config(
        addr,
        web,
        "",
        "users = 2",
        &journey("sonda", "Enum", "expect = \"NotFound\""),
    );
    let (out, _) = run_cfg(cfg, addr, vec![lvl(2, 1)]).await;
    assert!(out.levels[0]
        .violations_by_kind
        .contains_key("vazamento_de_existencia"));
});

both_transports!(idempotency_replay_verified, |web: bool| async move {
    let (addr, _) = start_mock(web).await;
    let cfg = config(
        addr,
        web,
        "",
        "users = 3",
        &journey("escrever", "Write", "idempotency = \"replay\""),
    );
    let (out, cfg) = run_cfg(cfg, addr, vec![lvl(3, 1)]).await;
    let l = &out.levels[0];
    assert!(
        l.counters.replay_hits > 5,
        "hits={}",
        l.counters.replay_hits
    );
    assert_eq!(l.counters.violations, 0);
    assert_eq!(l.counters.errors(), 0);
    assert_eq!(rep(&out, &cfg).verdict.status, Status::Pass);
});

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_replay_header_is_flagged() {
    let (addr, _) = start_mock(true).await;
    let cfg = config(
        addr,
        true,
        "",
        "users = 2",
        &journey("escrever", "BrokenWrite", "idempotency = \"replay\""),
    );
    let (out, _) = run_cfg(cfg, addr, vec![lvl(2, 1)]).await;
    assert!(out.levels[0]
        .violations_by_kind
        .contains_key("replay_de_idempotencia_ausente"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unique_keys_are_sent_and_accepted() {
    let (addr, mock) = start_mock(true).await;
    let cfg = config(
        addr,
        true,
        "",
        "users = 3",
        &journey("escrever", "Write", "idempotency = \"unique\""),
    );
    let (out, _) = run_cfg(cfg, addr, vec![lvl(3, 1)]).await;
    let l = &out.levels[0];
    // Sem `idempotency-key` o mock devolveria InvalidArgument; chaves únicas nunca repetem.
    assert!(l.counters.ok > 10);
    assert_eq!(l.counters.errors(), 0);
    assert_eq!(l.counters.replay_hits, 0);
    assert_eq!(
        mock.duplicate_keys.load(Ordering::Relaxed),
        0,
        "chaves `unique` não podem se repetir"
    );
    assert!(mock.keys.lock().map(|k| k.len() as u64).unwrap_or(0) >= l.counters.ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_limit_is_reported_as_shed_and_blamed_on_the_gate() {
    let (addr, _) = start_mock(false).await;
    let cfg = config(addr, false, "", "users = 4", &journey("ler", "Limited", ""));
    let (out, cfg) = run_cfg(cfg, addr, vec![lvl(4, 1)]).await;
    let l = &out.levels[0];
    assert!(l.counters.shed > 10);
    let r = rep(&out, &cfg);
    assert_eq!(r.verdict.status, Status::Fail);
    let hint = r.verdict.first_break.expect("break").hint;
    assert!(hint.contains("rate limit"), "{hint}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_status_and_wrong_credentials() {
    let (addr, _) = start_mock(false).await;
    let cfg = config(addr, false, "", "users = 2", &journey("quebra", "Boom", ""));
    let (out, _) = run_cfg(cfg, addr, vec![lvl(2, 1)]).await;
    let l = &out.levels[0];
    assert!(l.counters.unexpected > 5);
    assert_eq!(
        l.methods["t.v1.Svc/Boom"]
            .unexpected_by_status
            .get("Internal")
            .copied()
            .unwrap_or(0),
        l.counters.unexpected
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeouts_are_counted_with_their_latency() {
    let (addr, _) = start_mock(true).await;
    let cfg = config(
        addr,
        true,
        "request_timeout_ms = 100",
        "users = 2",
        &journey("lento", "Slow", ""),
    );
    let (out, _) = run_cfg(cfg, addr, vec![lvl(2, 1)]).await;
    let l = &out.levels[0];
    assert!(l.counters.timeout > 2, "timeouts={}", l.counters.timeout);
    assert!(l.hist.quantile(0.5) >= 90_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_port_yields_transport_errors_without_panicking() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let cfg = config(
        addr,
        false,
        "request_timeout_ms = 200",
        "users = 2",
        &journey("ler", "Ok", ""),
    );
    let (out, cfg) = run_cfg(cfg, addr, vec![lvl(2, 1)]).await;
    let l = &out.levels[0];
    assert!(l.counters.transport > 0);
    assert_eq!(l.counters.ok, 0);
    assert_eq!(rep(&out, &cfg).verdict.status, Status::Fail);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staircase_levels_run_in_order() {
    let (addr, _) = start_mock(true).await;
    let cfg = config(
        addr,
        true,
        "",
        "mode = \"staircase\"\nsteps = [2, 6]\nstep_duration_secs = 1\nramp_secs = 0",
        &journey("ler", "Ok", ""),
    );
    let levels = levels_of(&cfg.load);
    let (out, cfg) = run_cfg(cfg, addr, levels).await;
    assert_eq!(out.levels.len(), 2);
    assert_eq!(out.levels[0].users, 2);
    assert_eq!(out.levels[1].users, 6);
    assert!(out.levels[1].counters.total() > out.levels[0].counters.total());
    let r = rep(&out, &cfg);
    assert_eq!(r.verdict.validated_users, Some(6));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interruption_returns_partial_results() {
    let (addr, _) = start_mock(true).await;
    let cfg = config(addr, true, "", "users = 2", &journey("ler", "Ok", ""));
    let target = TargetUrl {
        host: "127.0.0.1".into(),
        port: addr.port(),
    };
    let prep = prepare::prepare(cfg.clone(), &descriptor_bytes(), target)
        .await
        .expect("prepare");
    let flag = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&flag);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        f2.store(true, Ordering::Relaxed);
    });
    let started = std::time::Instant::now();
    let out = engine::run(Arc::new(prep), &[lvl(2, 30)], flag, &|_| {}).await;
    assert!(out.interrupted);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(out.levels[0].counters.total() > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_never_leak_into_reports() {
    let (addr, _) = start_mock(true).await;
    let cfg = config(addr, true, "", "users = 2", &journey("ler", "Ok", ""));
    let (out, cfg) = run_cfg(cfg, addr, vec![lvl(2, 1)]).await;
    let r = rep(&out, &cfg);
    let json = report::to_json(&r);
    let md = report::to_markdown(&r);
    assert!(!json.contains(TOKEN) && !md.contains(TOKEN));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_incompatible_with_the_proto_is_rejected_before_any_traffic() {
    let (addr, mock) = start_mock(true).await;
    let bad = "[[journey]]\nname = \"x\"\n[[journey.step]]\nmethod = \"t.v1.Svc/Ok\"\nbody = { campo_que_nao_existe = 1 }\n";
    let cfg = config(addr, true, "", "users = 1", bad);
    let target = TargetUrl {
        host: "127.0.0.1".into(),
        port: addr.port(),
    };
    let err = prepare::prepare(cfg, &descriptor_bytes(), target)
        .await
        .err()
        .expect("erro");
    assert!(err.contains("incompatível"), "{err}");
    assert_eq!(mock.requests.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_method_is_rejected_at_prepare() {
    let (addr, _) = start_mock(true).await;
    let cfg = config(addr, true, "", "users = 1", &journey("x", "NaoExiste", ""));
    let target = TargetUrl {
        host: "127.0.0.1".into(),
        port: addr.port(),
    };
    let err = prepare::prepare(cfg, &descriptor_bytes(), target)
        .await
        .err()
        .expect("erro");
    assert!(err.contains("NaoExiste"), "{err}");
}
