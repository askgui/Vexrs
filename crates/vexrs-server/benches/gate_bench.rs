//! Benchmarks locais reproduzíveis do pipeline de política e portão do Vexrs.
//!
//! Execute offline em modo release:
//!   cargo bench -p vexrs-server --offline

use std::convert::Infallible;
use std::hint::black_box;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::{HeaderMap, Request, Response, StatusCode};
use tower_layer::Layer;
use tower_service::Service;
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_policy::{
    demo, explain, validate, ExplainRequest, MinRole, PolicyModel, Scope, SimulatedActor,
    ValidateOptions,
};
use vexrs_server::{
    authorize_request, AuthError, Authenticator, BoxFuture, CachedContextResolver, ContextResolver,
    CredentialKind, CredentialMode, HeaderView, Principal, RequestedContext, SecurityEvent,
    SecurityEventSink, Vexrs, VexrsGateLayer,
};

struct NoopSink;

impl SecurityEventSink for NoopSink {
    fn emit(&self, _event: &SecurityEvent) {}
}

struct BenchApiKeyAuth;

impl Authenticator for BenchApiKeyAuth {
    fn kind(&self) -> CredentialKind {
        CredentialKind::ApiKey
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get(headers::API_KEY).is_some()
    }

    fn authenticate<'a>(
        &'a self,
        _headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        Box::pin(async {
            Ok(Principal {
                kind: CredentialKind::ApiKey,
                subject: "key_bench".to_string(),
                role: Some(Role::Member),
            })
        })
    }
}

struct BenchAuth;

impl Authenticator for BenchAuth {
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
        let raw = headers.get("authorization").unwrap_or("");
        let ok = raw == "Bearer tok_member";
        Box::pin(async move {
            if ok {
                Ok(Principal {
                    kind: CredentialKind::Bearer,
                    subject: "usr_member".to_string(),
                    role: None,
                })
            } else {
                Err(AuthError::Unauthenticated("invalid token".to_string()))
            }
        })
    }
}

struct BenchResolver;

impl ContextResolver for BenchResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        let org = context.organization.clone();
        let ten = context
            .tenant
            .clone()
            .unwrap_or_else(|| "ten_1".to_string());
        let subj = principal.subject.clone();
        Box::pin(async move {
            Ok(AuthorizedState::Tenant {
                tenant: TenantId::from_proto(&ten).expect("valid tenant"),
                organization: OrganizationId::from_proto(&org).expect("valid org"),
                actor: Actor::User(UserId::from_proto(&subj).expect("valid user")),
                role: Role::Member,
            })
        })
    }
}

#[derive(Clone, Default)]
struct NoopOkService;

impl Service<Request<tonic::body::Body>> for NoopOkService {
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<tonic::body::Body>) -> Self::Future {
        std::future::ready(Ok(Response::builder()
            .status(StatusCode::OK)
            .header("grpc-status", "0")
            .body(tonic::body::Body::empty())
            .unwrap()))
    }
}

struct BenchStat {
    name: &'static str,
    iters: usize,
    mean_ns: f64,
    p50_ns: u128,
    p99_ns: u128,
    ops_per_sec: f64,
}

fn measure_sync<F: FnMut()>(
    name: &'static str,
    warmup: usize,
    iters: usize,
    mut f: F,
) -> BenchStat {
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_nanos());
    }
    let total = total_start.elapsed();
    summarize(name, iters, total, &mut samples)
}

fn summarize(name: &'static str, iters: usize, total: Duration, samples: &mut [u128]) -> BenchStat {
    samples.sort_unstable();
    let p50_ns = samples[samples.len() / 2];
    let p99_idx = ((samples.len() * 99) / 100).min(samples.len().saturating_sub(1));
    let p99_ns = samples[p99_idx];
    let total_secs = total.as_secs_f64();
    let mean_ns = (total.as_nanos() as f64) / (iters as f64);
    let ops_per_sec = (iters as f64) / total_secs.max(1e-9);
    BenchStat {
        name,
        iters,
        mean_ns,
        p50_ns,
        p99_ns,
        ops_per_sec,
    }
}

fn build_vexrs(model: PolicyModel, cached: bool) -> Arc<Vexrs> {
    let mut builder = Vexrs::builder()
        .policy_model(model)
        .credential_mode(CredentialMode::Strict)
        .authenticator(BenchAuth)
        .authenticator(BenchApiKeyAuth)
        .event_sink(NoopSink)
        .emit_allow_events(false);

    if cached {
        builder = builder.context_resolver(CachedContextResolver::new(BenchResolver));
    } else {
        builder = builder.context_resolver(BenchResolver);
    }

    Arc::new(builder.build().expect("demo model builds"))
}

fn make_request(path: &str, idem: Option<&str>) -> Request<tonic::body::Body> {
    let mut req = Request::new(tonic::body::Body::empty());
    *req.uri_mut() = path.parse().unwrap();
    req.headers_mut()
        .insert("authorization", "Bearer tok_member".parse().unwrap());
    req.headers_mut()
        .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
    req.headers_mut()
        .insert(headers::VERSION, headers::PROTOCOL_VERSION.parse().unwrap());
    if let Some(key) = idem {
        req.headers_mut()
            .insert(headers::IDEMPOTENCY_KEY, key.parse().unwrap());
    }
    req
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let json_mode = args.iter().any(|a| a == "--json");

    let model = demo::valid_model();
    let explain_req = ExplainRequest {
        method: "NotesService/DeleteNote".to_string(),
        actor: SimulatedActor::Bearer {
            role: MinRole::Member,
        },
        scope: Some(Scope::Tenant),
        is_member: true,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current_thread runtime");

    let vexrs_cached = build_vexrs(model.clone(), true);
    let vexrs_uncached = build_vexrs(model.clone(), false);

    let mut headers_allow = HeaderMap::new();
    headers_allow.insert("authorization", "Bearer tok_member".parse().unwrap());
    headers_allow.insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
    let headers_empty = HeaderMap::new();

    // Pre-aquecimento e validação de sanidade dos caminhos allow e replay.
    rt.block_on(async {
        let mut gate = VexrsGateLayer::new(vexrs_cached.clone()).layer(NoopOkService);
        let r_list = gate
            .call(make_request(
                "/app.api.notes.v1.NotesService/ListNotes",
                None,
            ))
            .await
            .unwrap();
        assert_eq!(r_list.status(), StatusCode::OK);

        let r_create = gate
            .call(make_request(
                "/app.api.notes.v1.NotesService/CreateNote",
                Some("bench-idem-key-01"),
            ))
            .await
            .unwrap();
        assert_eq!(r_create.status(), StatusCode::OK);

        let r_replay = gate
            .call(make_request(
                "/app.api.notes.v1.NotesService/CreateNote",
                Some("bench-idem-key-01"),
            ))
            .await
            .unwrap();
        assert_eq!(r_replay.status(), StatusCode::OK);
        assert_eq!(
            r_replay
                .headers()
                .get(headers::IDEMPOTENT_REPLAY)
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
    });

    let mut results = Vec::new();

    results.push(measure_sync("policy_validate_demo", 1_000, 20_000, || {
        let vs = validate(black_box(&model), &ValidateOptions::default());
        black_box(vs);
    }));

    results.push(measure_sync(
        "policy_explain_offline",
        1_000,
        20_000,
        || {
            let res = explain(black_box(&model), black_box(&explain_req));
            black_box(res);
        },
    ));

    results.push(measure_sync("gate_authorize_uncached", 500, 10_000, || {
        rt.block_on(async {
            let res = authorize_request(
                &vexrs_uncached,
                "/app.api.notes.v1.NotesService/ListNotes",
                &headers_allow,
            )
            .await;
            let _ = black_box(res);
        });
    }));

    results.push(measure_sync("gate_layer_allow_cached", 500, 10_000, || {
        let mut gate = VexrsGateLayer::new(vexrs_cached.clone()).layer(NoopOkService);
        rt.block_on(async {
            let resp = gate
                .call(make_request(
                    "/app.api.notes.v1.NotesService/ListNotes",
                    None,
                ))
                .await;
            let _ = black_box(resp);
        });
    }));

    results.push(measure_sync(
        "gate_deny_unauthenticated",
        500,
        10_000,
        || {
            rt.block_on(async {
                let res = authorize_request(
                    &vexrs_cached,
                    "/app.api.notes.v1.NotesService/ListNotes",
                    &headers_empty,
                )
                .await;
                let _ = black_box(res);
            });
        },
    ));

    results.push(measure_sync(
        "gate_layer_idempotency_replay",
        500,
        10_000,
        || {
            let mut gate = VexrsGateLayer::new(vexrs_cached.clone()).layer(NoopOkService);
            rt.block_on(async {
                let resp = gate
                    .call(make_request(
                        "/app.api.notes.v1.NotesService/CreateNote",
                        Some("bench-idem-key-01"),
                    ))
                    .await;
                let _ = black_box(resp);
            });
        },
    ));

    if json_mode {
        println!("[");
        for (idx, r) in results.iter().enumerate() {
            let comma = if idx + 1 < results.len() { "," } else { "" };
            println!(
                "  {{\"name\":\"{}\",\"iters\":{},\"mean_ns\":{:.1},\"p50_ns\":{},\"p99_ns\":{},\"ops_per_sec\":{:.0}}}{}",
                r.name, r.iters, r.mean_ns, r.p50_ns, r.p99_ns, r.ops_per_sec, comma
            );
        }
        println!("]");
    } else {
        println!("| Benchmark | Iters | Média (ns) | p50 (ns) | p99 (ns) | Throughput (ops/s) |");
        println!("| --- | ---: | ---: | ---: | ---: | ---: |");
        for r in &results {
            println!(
                "| `{}` | {} | {:.1} | {} | {} | {:.0} |",
                r.name, r.iters, r.mean_ns, r.p50_ns, r.p99_ns, r.ops_per_sec
            );
        }
    }
}
