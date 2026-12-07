//! Testes ponta a ponta contra o serviço tonic gerado de `notes.proto`.

use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request, Version};
use http_body_util::BodyExt;
use notes_server::proto::{
    notes_service_server::NotesServiceServer, CreateNoteRequest, CreateNoteResponse,
    DeleteNoteRequest, ListNotesRequest, ListNotesResponse, NoteInput,
};
use notes_server::{NotesStore, DESCRIPTOR_BYTES};
use prost::Message as _;
use tonic::server::NamedService;
use tower::Service;
use vexrs_core::{headers, Role};
use vexrs_errors::Code;
use vexrs_server::BoxFuture;
use vexrs_testing::{IsolationOptions, SeededIds, TenantFixture, TenantSeeder, TestApp};

fn grpc_frame<M: prost::Message>(msg: &M) -> tonic::body::Body {
    let payload = msg.encode_to_vec();
    let mut buf = BytesMut::with_capacity(5 + payload.len());
    buf.put_u8(0); // uncompressed
    buf.put_u32(payload.len() as u32);
    buf.extend_from_slice(&payload);
    let bytes = buf.freeze();

    struct SingleFrame(Option<Bytes>);
    impl http_body::Body for SingleFrame {
        type Data = Bytes;
        type Error = tonic::Status;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|b| Ok(http_body::Frame::data(b))))
        }
    }
    tonic::body::Body::new(SingleFrame(Some(bytes)))
}

fn decode_grpc_frame<M: prost::Message + Default>(bytes: &[u8]) -> M {
    assert!(bytes.len() >= 5, "frame gRPC curto demais: {:?}", bytes);
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    M::decode(&bytes[5..5 + len]).unwrap()
}

#[test]
fn tonic_named_service_matches_descriptor_name() {
    assert_eq!(
        NotesServiceServer::<notes_server::NotesRpc>::NAME,
        "app.api.notes.v1.NotesService"
    );
}

#[tokio::test]
async fn sweep_policy_passes_against_real_tonic_notes_service() {
    let model = vexrs_build::policy_model_from_descriptor_bytes(DESCRIPTOR_BYTES).unwrap();
    let svc = notes_server::build_notes_service(NotesStore::default());
    let app = TestApp::with_model_and_service(model, svc).unwrap();
    app.sweep_policy().await;
}

struct NotesIsolationSeeder;

impl<S> TenantSeeder<S> for NotesIsolationSeeder
where
    S: Service<
            Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    fn seed<'a>(
        &'a self,
        app: &'a TestApp<S>,
        tenant: &'a TenantFixture,
        canary: &'a str,
    ) -> BoxFuture<'a, SeededIds> {
        Box::pin(async move {
            let payload = CreateNoteRequest {
                data: Some(NoteInput {
                    title: format!("Nota {}", canary),
                    body: format!("corpo secreto {}", canary),
                }),
            }
            .encode_to_vec();
            let resp = app
                .call("app.api.notes.v1.NotesService/CreateNote")
                .with_identity(tenant.user(Role::Member))
                .idempotency_key(&format!("seed_{}", canary))
                .grpc_frame(&payload)
                .send()
                .await;
            resp.assert_code(Code::Ok);
            let created: CreateNoteResponse = decode_grpc_frame(resp.body_bytes());
            let mut ids = SeededIds::new();
            ids.push(
                "app.api.notes.v1.NotesService/DeleteNote",
                created.note.expect("nota criada").id,
            );
            ids
        })
    }
}

#[tokio::test]
async fn prove_isolation_passes_against_real_tonic_notes_service() {
    let model = vexrs_build::policy_model_from_descriptor_bytes(DESCRIPTOR_BYTES).unwrap();
    let svc = notes_server::build_notes_service(NotesStore::default());
    let app = TestApp::with_model_and_service(model, svc).unwrap();
    let report = app
        .prove_isolation(&NotesIsolationSeeder, &IsolationOptions::default())
        .await;
    report.assert_clean();
    assert!(!report.cells.is_empty());
}

fn post_grpc<M: prost::Message>(
    path: &str,
    token: &str,
    ctx: &str,
    msg: &M,
) -> Request<tonic::body::Body> {
    let mut req = Request::new(grpc_frame(msg));
    *req.method_mut() = Method::POST;
    *req.version_mut() = Version::HTTP_2;
    *req.uri_mut() = path.parse().unwrap();
    req.headers_mut()
        .insert("content-type", "application/grpc".parse().unwrap());
    req.headers_mut()
        .insert("authorization", token.parse().unwrap());
    req.headers_mut()
        .insert(headers::CONTEXT, ctx.parse().unwrap());
    req
}

#[tokio::test]
async fn notes_e2e_crud_and_tenant_isolation_over_real_tonic_service() {
    let store = NotesStore::default();
    let (_, mut svc) = notes_server::build_app(store.clone());

    // 1. Criar nota no tenant acme/prod (como membro ana)
    let mut req_create = post_grpc(
        "/app.api.notes.v1.NotesService/CreateNote",
        "Bearer demo:ana:member",
        "acme/prod",
        &CreateNoteRequest {
            data: Some(NoteInput {
                title: "Segredo Acme".into(),
                body: "conteúdo confidencial".into(),
            }),
        },
    );
    req_create
        .headers_mut()
        .insert(headers::IDEMPOTENCY_KEY, "idem_create_001".parse().unwrap());

    let resp = svc.call(req_create).await.unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    // Outbox transacional recebeu exatamente 1 evento notes.created para acme/prod, sem credenciais.
    let outbox_events = store.outbox_events();
    assert_eq!(outbox_events.len(), 1);
    assert_eq!(outbox_events[0].topic, "notes.created");
    assert!(!outbox_events[0].payload.contains("Bearer"));

    // Tentativa inválida (título vazio) NÃO grava evento na outbox.
    let mut bad_create = post_grpc(
        "/app.api.notes.v1.NotesService/CreateNote",
        "Bearer demo:ana:member",
        "acme/prod",
        &CreateNoteRequest {
            data: Some(NoteInput {
                title: "   ".into(),
                body: "ignorado".into(),
            }),
        },
    );
    bad_create.headers_mut().insert(
        headers::IDEMPOTENCY_KEY,
        "idem_bad_title_1".parse().unwrap(),
    );
    let _ = svc.call(bad_create).await.unwrap();
    assert_eq!(store.outbox_events().len(), 1);

    // 2. Listar em acme/prod mostra 1 nota
    let req_list_acme = post_grpc(
        "/app.api.notes.v1.NotesService/ListNotes",
        "Bearer demo:ana:member",
        "acme/prod",
        &ListNotesRequest {
            page_size: 10,
            page_token: String::new(),
        },
    );

    let resp_list = svc.call(req_list_acme).await.unwrap();
    let list_bytes = resp_list.into_body().collect().await.unwrap().to_bytes();
    let list_msg: ListNotesResponse = decode_grpc_frame(&list_bytes);
    assert_eq!(list_msg.notes.len(), 1);
    assert_eq!(list_msg.notes[0].title, "Segredo Acme");

    // 3. Outro tenant (globex/prod) NÃO vê a nota e recebe NotFound ao tentar deletar
    let req_list_globex = post_grpc(
        "/app.api.notes.v1.NotesService/ListNotes",
        "Bearer demo:bob:admin",
        "globex/prod",
        &ListNotesRequest {
            page_size: 10,
            page_token: String::new(),
        },
    );

    let resp_globex = svc.call(req_list_globex).await.unwrap();
    let globex_bytes = resp_globex.into_body().collect().await.unwrap().to_bytes();
    let globex_msg: ListNotesResponse = decode_grpc_frame(&globex_bytes);
    assert!(globex_msg.notes.is_empty());

    let req_del_globex = post_grpc(
        "/app.api.notes.v1.NotesService/DeleteNote",
        "Bearer demo:bob:admin",
        "globex/prod",
        &DeleteNoteRequest {
            note_id: list_msg.notes[0].id.clone(),
        },
    );

    let resp_del = svc.call(req_del_globex).await.unwrap();
    let header_status = resp_del.headers().get("grpc-status").cloned();
    assert!(!resp_del.headers().contains_key(headers::SOURCE_DETAILS_BIN));
    let collected_del = resp_del.into_body().collect().await.unwrap();
    let status_val = header_status
        .or_else(|| {
            collected_del
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .cloned()
        })
        .and_then(|v| v.to_str().ok().map(str::to_string))
        .and_then(|s| s.parse::<i32>().ok());
    assert_eq!(status_val, Some(Code::NotFound.as_i32()));
}

#[tokio::test]
async fn grpc_web_browser_request_and_cors_headers_work() {
    let store = NotesStore::default();

    // 1. Padrão sem VEXRS_ALLOWED_ORIGINS nega todas as origens (sem access-control-allow-origin).
    let (_, mut default_svc) = notes_server::build_app(store.clone());
    let mut denied_req = Request::new(grpc_frame(&ListNotesRequest {
        page_size: 10,
        page_token: String::new(),
    }));
    *denied_req.method_mut() = Method::POST;
    *denied_req.version_mut() = Version::HTTP_11;
    *denied_req.uri_mut() = "/app.api.notes.v1.NotesService/ListNotes".parse().unwrap();
    denied_req
        .headers_mut()
        .insert("content-type", "application/grpc-web".parse().unwrap());
    denied_req
        .headers_mut()
        .insert("x-grpc-web", "1".parse().unwrap());
    denied_req
        .headers_mut()
        .insert("origin", "http://localhost:5173".parse().unwrap());
    denied_req
        .headers_mut()
        .insert("authorization", "Bearer demo:ana:member".parse().unwrap());
    denied_req
        .headers_mut()
        .insert(headers::CONTEXT, "acme/prod".parse().unwrap());
    let denied_resp = default_svc.call(denied_req).await.unwrap();
    assert!(
        !denied_resp
            .headers()
            .contains_key("access-control-allow-origin"),
        "padrão sem VEXRS_ALLOWED_ORIGINS não deve liberar origem"
    );

    // 2. Com origem permitida configurada, aceita a origem listada e rejeita outras.
    let origins = notes_server::parse_allowed_origins(Some("http://localhost:5173"));
    let (_, mut svc) = notes_server::build_app_with_origins(store, origins);

    let mut req = Request::new(grpc_frame(&ListNotesRequest {
        page_size: 10,
        page_token: String::new(),
    }));
    *req.method_mut() = Method::POST;
    *req.version_mut() = Version::HTTP_11;
    *req.uri_mut() = "/app.api.notes.v1.NotesService/ListNotes".parse().unwrap();
    req.headers_mut()
        .insert("content-type", "application/grpc-web".parse().unwrap());
    req.headers_mut().insert("x-grpc-web", "1".parse().unwrap());
    req.headers_mut()
        .insert("origin", "http://localhost:5173".parse().unwrap());
    req.headers_mut()
        .insert("authorization", "Bearer demo:ana:member".parse().unwrap());
    req.headers_mut()
        .insert(headers::CONTEXT, "acme/prod".parse().unwrap());

    let resp = svc.call(req).await.unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        "http://localhost:5173"
    );
    let exposed = resp
        .headers()
        .get("access-control-expose-headers")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(exposed.contains("grpc-status"));
    assert!(exposed.contains("grpc-message"));
    assert!(exposed.contains(headers::IDEMPOTENT_REPLAY));
    assert!(exposed.contains(headers::RETRY_AFTER));
    assert!(exposed.contains(headers::VERSION));
    assert_eq!(
        resp.headers().get(headers::VERSION).unwrap(),
        headers::PROTOCOL_VERSION
    );

    let mut evil_req = Request::new(grpc_frame(&ListNotesRequest {
        page_size: 10,
        page_token: String::new(),
    }));
    *evil_req.method_mut() = Method::POST;
    *evil_req.version_mut() = Version::HTTP_11;
    *evil_req.uri_mut() = "/app.api.notes.v1.NotesService/ListNotes".parse().unwrap();
    evil_req
        .headers_mut()
        .insert("content-type", "application/grpc-web".parse().unwrap());
    evil_req
        .headers_mut()
        .insert("x-grpc-web", "1".parse().unwrap());
    evil_req
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    evil_req
        .headers_mut()
        .insert("authorization", "Bearer demo:ana:member".parse().unwrap());
    evil_req
        .headers_mut()
        .insert(headers::CONTEXT, "acme/prod".parse().unwrap());
    let evil_resp = svc.call(evil_req).await.unwrap();
    assert!(!evil_resp
        .headers()
        .contains_key("access-control-allow-origin"));
}

async fn spawn_notes_tcp_server(
    store: NotesStore,
    allowed_origins: &str,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

    let vexrs = std::sync::Arc::new(notes_server::vexrs_builder().build().unwrap());
    let origins = notes_server::parse_allowed_origins(Some(allowed_origins));
    let routes = notes_server::build_grpc_routes(store);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .accept_http1(true)
            .layer(notes_server::grpc_web_cors_layer_with_origins(origins))
            .layer(tonic_web::GrpcWebLayer::new())
            .layer(vexrs_server::VexrsTelemetryLayer::new())
            .layer(vexrs_server::StripSourceDetailsLayer::new())
            .layer(vexrs_server::VexrsGateLayer::new(vexrs))
            .add_routes(routes)
            .serve_with_incoming_shutdown(incoming, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    (addr, tx)
}

async fn send_http1_over_tcp(
    addr: std::net::SocketAddr,
    req: Request<tonic::body::Body>,
) -> http::Response<hyper::body::Incoming> {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap()
}

async fn send_http2_over_tcp(
    addr: std::net::SocketAddr,
    req: Request<tonic::body::Body>,
) -> http::Response<hyper::body::Incoming> {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io)
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap()
}

async fn extract_grpc_status(
    resp: http::Response<hyper::body::Incoming>,
) -> (http::HeaderMap, Option<i32>, Bytes) {
    let hdrs = resp.headers().clone();
    let header_status = hdrs.get("grpc-status").cloned();
    let collected = resp.into_body().collect().await.unwrap();
    let trailer_status = collected
        .trailers()
        .and_then(|t| t.get("grpc-status"))
        .cloned();
    let bytes = collected.to_bytes();
    let code = header_status
        .or(trailer_status)
        .and_then(|v| v.to_str().ok().map(str::to_string))
        .and_then(|s| s.parse::<i32>().ok());
    (hdrs, code, bytes)
}

#[tokio::test]
async fn tcp_l1_grpc_http2_grpc_web_http1_cors_and_negative_scenarios() {
    let store = NotesStore::default();
    let (addr, shutdown) = spawn_notes_tcp_server(store, "http://localhost:5173").await;
    let base_uri = format!("http://{}", addr);

    // 1. Pré-voo OPTIONS por TCP (HTTP/1.1): origem permitida vs não permitida.
    let mut preflight_ok = Request::new(tonic::body::Body::empty());
    *preflight_ok.method_mut() = Method::OPTIONS;
    *preflight_ok.uri_mut() = format!("{}/app.api.notes.v1.NotesService/ListNotes", base_uri)
        .parse()
        .unwrap();
    preflight_ok
        .headers_mut()
        .insert("host", addr.to_string().parse().unwrap());
    preflight_ok
        .headers_mut()
        .insert("origin", "http://localhost:5173".parse().unwrap());
    preflight_ok
        .headers_mut()
        .insert("access-control-request-method", "POST".parse().unwrap());
    let pre_ok_resp = send_http1_over_tcp(addr, preflight_ok).await;
    assert_eq!(
        pre_ok_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "http://localhost:5173"
    );

    let mut preflight_bad = Request::new(tonic::body::Body::empty());
    *preflight_bad.method_mut() = Method::OPTIONS;
    *preflight_bad.uri_mut() = format!("{}/app.api.notes.v1.NotesService/ListNotes", base_uri)
        .parse()
        .unwrap();
    preflight_bad
        .headers_mut()
        .insert("host", addr.to_string().parse().unwrap());
    preflight_bad
        .headers_mut()
        .insert("origin", "https://attacker.example".parse().unwrap());
    preflight_bad
        .headers_mut()
        .insert("access-control-request-method", "POST".parse().unwrap());
    let pre_bad_resp = send_http1_over_tcp(addr, preflight_bad).await;
    assert!(!pre_bad_resp
        .headers()
        .contains_key("access-control-allow-origin"));

    // 2. gRPC (HTTP/2) por fio: CreateNote + replay idempotente com x-vexrs-idempotent-replay.
    let make_create_h2 = || {
        let mut req = post_grpc(
            &format!("{}/app.api.notes.v1.NotesService/CreateNote", base_uri),
            "Bearer demo:ana:member",
            "acme/prod",
            &CreateNoteRequest {
                data: Some(NoteInput {
                    title: "TCP Note".into(),
                    body: "via HTTP/2".into(),
                }),
            },
        );
        req.headers_mut()
            .insert(headers::IDEMPOTENCY_KEY, "tcp_idem_001".parse().unwrap());
        req
    };

    let resp1 = send_http2_over_tcp(addr, make_create_h2()).await;
    assert_eq!(resp1.status(), http::StatusCode::OK);
    let (hdrs1, code1, _) = extract_grpc_status(resp1).await;
    assert_eq!(code1, Some(0));
    assert!(!hdrs1.contains_key(headers::SOURCE_DETAILS_BIN));

    let resp2 = send_http2_over_tcp(addr, make_create_h2()).await;
    assert_eq!(resp2.status(), http::StatusCode::OK);
    let (hdrs2, code2, _) = extract_grpc_status(resp2).await;
    assert_eq!(code2, Some(0));
    assert_eq!(hdrs2.get(headers::IDEMPOTENT_REPLAY).unwrap(), "true");

    // 3. gRPC-Web (HTTP/1.1) por fio: ListNotes + headers expostos + content-type grpc-web.
    let mut web_req = Request::new(grpc_frame(&ListNotesRequest {
        page_size: 10,
        page_token: String::new(),
    }));
    *web_req.method_mut() = Method::POST;
    *web_req.version_mut() = Version::HTTP_11;
    *web_req.uri_mut() = format!("{}/app.api.notes.v1.NotesService/ListNotes", base_uri)
        .parse()
        .unwrap();
    web_req
        .headers_mut()
        .insert("host", addr.to_string().parse().unwrap());
    web_req
        .headers_mut()
        .insert("content-type", "application/grpc-web".parse().unwrap());
    web_req
        .headers_mut()
        .insert("x-grpc-web", "1".parse().unwrap());
    web_req
        .headers_mut()
        .insert("origin", "http://localhost:5173".parse().unwrap());
    web_req
        .headers_mut()
        .insert("authorization", "Bearer demo:ana:member".parse().unwrap());
    web_req
        .headers_mut()
        .insert(headers::CONTEXT, "acme/prod".parse().unwrap());

    let web_resp = send_http1_over_tcp(addr, web_req).await;
    assert_eq!(web_resp.status(), http::StatusCode::OK);
    let (web_hdrs, _, web_bytes) = extract_grpc_status(web_resp).await;
    assert!(web_hdrs
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("application/grpc-web"));
    let exposed = web_hdrs
        .get("access-control-expose-headers")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(exposed.contains("grpc-status"));
    assert!(exposed.contains("grpc-message"));
    assert!(!web_hdrs.contains_key(headers::SOURCE_DETAILS_BIN));
    let listed: ListNotesResponse = decode_grpc_frame(&web_bytes);
    assert_eq!(listed.notes.len(), 1);
    assert_eq!(listed.notes[0].title, "TCP Note");

    // 4. Cenários negativos por TCP:
    // 4a. Sem credencial -> Unauthenticated (16)
    let mut no_cred = Request::new(grpc_frame(&ListNotesRequest {
        page_size: 10,
        page_token: String::new(),
    }));
    *no_cred.method_mut() = Method::POST;
    *no_cred.version_mut() = Version::HTTP_2;
    *no_cred.uri_mut() = format!("{}/app.api.notes.v1.NotesService/ListNotes", base_uri)
        .parse()
        .unwrap();
    no_cred
        .headers_mut()
        .insert("content-type", "application/grpc".parse().unwrap());
    no_cred
        .headers_mut()
        .insert(headers::CONTEXT, "acme/prod".parse().unwrap());
    let (h, code, _) = extract_grpc_status(send_http2_over_tcp(addr, no_cred).await).await;
    assert_eq!(code, Some(Code::Unauthenticated.as_i32()));
    assert!(!h.contains_key(headers::SOURCE_DETAILS_BIN));

    // 4b. Duas credenciais (modo strict) -> Unauthenticated (16)
    let mut two_creds = post_grpc(
        &format!("{}/app.api.notes.v1.NotesService/ListNotes", base_uri),
        "Bearer demo:ana:member",
        "acme/prod",
        &ListNotesRequest {
            page_size: 10,
            page_token: String::new(),
        },
    );
    two_creds
        .headers_mut()
        .insert(headers::API_KEY, "key_123456".parse().unwrap());
    let (h, code, _) = extract_grpc_status(send_http2_over_tcp(addr, two_creds).await).await;
    assert_eq!(code, Some(Code::Unauthenticated.as_i32()));
    assert!(!h.contains_key(headers::SOURCE_DETAILS_BIN));

    // 4c. Papel insuficiente (MEMBER em DeleteNote que exige ADMIN_ROLE) -> PermissionDenied (7)
    let low_role = post_grpc(
        &format!("{}/app.api.notes.v1.NotesService/DeleteNote", base_uri),
        "Bearer demo:ana:member",
        "acme/prod",
        &DeleteNoteRequest {
            note_id: listed.notes[0].id.clone(),
        },
    );
    let (h, code, _) = extract_grpc_status(send_http2_over_tcp(addr, low_role).await).await;
    assert_eq!(code, Some(Code::PermissionDenied.as_i32()));
    assert!(!h.contains_key(headers::SOURCE_DETAILS_BIN));

    // 4d. Método inexistente (POLICY_MISSING negado por padrão) -> PermissionDenied (7)
    let missing_method = post_grpc(
        &format!("{}/app.api.notes.v1.NotesService/DoesNotExist", base_uri),
        "Bearer demo:ana:admin",
        "acme/prod",
        &ListNotesRequest {
            page_size: 1,
            page_token: String::new(),
        },
    );
    let (h, code, _) = extract_grpc_status(send_http2_over_tcp(addr, missing_method).await).await;
    assert_eq!(code, Some(Code::PermissionDenied.as_i32()));
    assert!(!h.contains_key(headers::SOURCE_DETAILS_BIN));

    let _ = shutdown.send(());
}

#[tokio::test]
async fn notes_domain_origin_flows_only_internally_and_never_leaks_to_client() {
    let model = vexrs_build::policy_model_from_descriptor_bytes(DESCRIPTOR_BYTES).unwrap();
    let svc = notes_server::build_notes_service(NotesStore::default());
    let app = TestApp::with_model_and_service(model, svc).unwrap();

    let create_payload = CreateNoteRequest {
        data: Some(NoteInput {
            title: "Nota da ana".into(),
            body: "conteúdo privado".into(),
        }),
    }
    .encode_to_vec();

    let created_resp = app
        .call("app.api.notes.v1.NotesService/CreateNote")
        .as_role(Role::Member, "acme", "prod")
        .idempotency_key("idem_origin_create_1")
        .grpc_frame(&create_payload)
        .send()
        .await;
    created_resp.assert_code(Code::Ok);
    let created: CreateNoteResponse = decode_grpc_frame(created_resp.body_bytes());
    let note_id = created.note.expect("nota criada").id;

    // Admin distinto dentro do mesmo tenant acme/prod tenta deletar nota de outro autor.
    let delete_payload = DeleteNoteRequest { note_id }.encode_to_vec();
    let resp = app
        .call("app.api.notes.v1.NotesService/DeleteNote")
        .as_role(Role::Admin, "acme", "prod")
        .grpc_frame(&delete_payload)
        .send()
        .await;
    resp.assert_code(Code::PermissionDenied);
    assert!(!resp.has_source_details());

    // Canal interno capturou a origem tipada; resposta ao cliente não contém em nenhum lugar.
    assert_eq!(resp.domain_origin(), Some("notes.only_author_can_delete"));
    let origin = "notes.only_author_can_delete";
    for (name, val) in resp.headers.iter() {
        assert!(
            !val.as_bytes()
                .windows(origin.len())
                .any(|w| w == origin.as_bytes()),
            "origem vazou no header `{}`",
            name
        );
    }
    for (name, val) in resp.trailers().iter() {
        assert!(
            !val.as_bytes()
                .windows(origin.len())
                .any(|w| w == origin.as_bytes()),
            "origem vazou no trailer `{}`",
            name
        );
    }
    assert!(
        !resp
            .body_bytes()
            .windows(origin.len())
            .any(|w| w == origin.as_bytes()),
        "origem vazou no corpo da resposta"
    );

    // D-010: eventos e relatórios sem credenciais, tokens secretos ou origem interna exposta.
    app.security_events()
        .assert_no_secrets(&["Bearer", "key_", "notes.only_author_can_delete"]);
}
