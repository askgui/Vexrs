//! Testes ponta a ponta contra o serviço tonic gerado de `notes.proto`.

use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use http::{Method, Request, Version};
use http_body_util::BodyExt;
use notes_server::proto::{
    notes_service_server::NotesServiceServer, CreateNoteRequest, DeleteNoteRequest,
    ListNotesRequest, ListNotesResponse, NoteInput,
};
use notes_server::{NotesStore, DESCRIPTOR_BYTES};
use tonic::server::NamedService;
use tower::Service;
use vexrs_core::headers;
use vexrs_errors::Code;
use vexrs_testing::TestApp;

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
    let (_, mut svc) = notes_server::build_app(store.clone());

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
    let exposed = resp
        .headers()
        .get("access-control-expose-headers")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(exposed.contains("grpc-status"));
    assert!(exposed.contains("grpc-message"));
    assert!(exposed.contains(headers::IDEMPOTENT_REPLAY));
    assert!(exposed.contains(headers::VERSION));
    assert_eq!(
        resp.headers().get(headers::VERSION).unwrap(),
        headers::PROTOCOL_VERSION
    );
}
