//! Servidor de prova do Vexrs (`examples/notes/server`).
//!
//! Demonstra:
//! - Verificação estática em `build.rs` + bytes brutos do descriptor embutidos no binário.
//! - `NotesServiceServer::<NotesRpc>::NAME` conferido no `Vexrs::builder()` (I1 no boot).
//! - Handler fino com `RequestExt` (`request.tenant()?`, `request.actor()?`).
//! - Erros com `#[derive(VexrsError)]` e isolamento por tenant.
//! - Camadas tower: `CorsLayer` -> `GrpcWebLayer` -> `StripSourceDetailsLayer` -> `VexrsGateLayer`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderName, Method};
use tonic::server::NamedService;
use tonic::service::Routes;
use tonic::{Request, Response, Status};
use tonic_web::GrpcWebLayer;
use tower::ServiceBuilder;
use tower_http::cors::{Any, CorsLayer};
use vexrs_core::{headers, Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_errors::VexrsError;
use vexrs_outbox::{InMemoryOutboxStore, NewOutboxEvent, OutboxError, OutboxEvent, OutboxScope};
use vexrs_server::{
    AuthError, Authenticator, BoxFuture, ContextResolver, CredentialKind, HeaderView, Principal,
    RequestExt, RequestedContext, StripSourceDetailsLayer, Vexrs, VexrsBuilder, VexrsGateLayer,
};

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/app.api.notes.v1.rs"));
}

pub const DESCRIPTOR_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vexrs_descriptor.bin"));

vexrs_core::typed_id!(NoteId);

#[derive(Debug, thiserror::Error, VexrsError)]
pub enum NotesError {
    #[error("campo obrigatório ausente: {0}")]
    #[code(InvalidArgument)]
    #[public("dados obrigatórios ausentes")]
    MissingArgument(&'static str),

    #[error("id de nota inválido: {0}")]
    #[code(InvalidArgument)]
    #[public("identificador de nota inválido")]
    InvalidNoteId(#[from] vexrs_core::IdError),

    #[error("nota {note_id} não encontrada no tenant {tenant_id}")]
    #[code(NotFound)]
    #[public("nota não encontrada")]
    NotFound {
        note_id: NoteId,
        tenant_id: TenantId,
    },

    #[error("falha ao registrar evento de outbox: {0}")]
    #[code(Internal)]
    Outbox(#[from] OutboxError),
}

#[derive(Debug, Clone)]
pub struct NoteRecord {
    pub id: NoteId,
    pub organization: OrganizationId,
    pub tenant: TenantId,
    pub title: String,
    pub body: String,
}

type NotesRecordMap = HashMap<(OrganizationId, TenantId, NoteId), NoteRecord>;

#[derive(Default, Clone)]
pub struct NotesStore {
    seq: Arc<AtomicU64>,
    records: Arc<Mutex<NotesRecordMap>>,
    outbox: InMemoryOutboxStore,
}

impl NotesStore {
    pub fn outbox_events(&self) -> Vec<OutboxEvent> {
        self.outbox.all_events()
    }

    pub fn list(&self, org: &OrganizationId, tenant: &TenantId) -> Vec<NoteRecord> {
        let map = self.records.lock().unwrap();
        let mut items: Vec<NoteRecord> = map
            .iter()
            .filter(|((o, t, _), _)| o == org && t == tenant)
            .map(|(_, rec)| rec.clone())
            .collect();
        items.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        items
    }

    pub fn create(
        &self,
        organization: OrganizationId,
        tenant: TenantId,
        actor: Actor,
        title: String,
        body: String,
    ) -> Result<NoteRecord, NotesError> {
        if title.trim().is_empty() {
            return Err(NotesError::MissingArgument("title"));
        }
        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let id = NoteId::from_proto(&format!("note_{}", n))?;
        let rec = NoteRecord {
            id: id.clone(),
            organization: organization.clone(),
            tenant: tenant.clone(),
            title: title.clone(),
            body,
        };
        let event = NewOutboxEvent::new(
            OutboxScope::Tenant {
                organization: organization.clone(),
                tenant: tenant.clone(),
            },
            actor,
            "notes.created",
            format!("note_created_{}", id),
            format!(
                r#"{{"note_id":"{}","tenant":"{}","title":"{}"}}"#,
                id, tenant, title
            ),
        )?;

        self.outbox.commit_with(
            || -> Result<(), NotesError> {
                self.records
                    .lock()
                    .unwrap()
                    .insert((organization, tenant, id), rec.clone());
                Ok(())
            },
            vec![event],
        )?;
        Ok(rec)
    }

    pub fn delete(
        &self,
        org: &OrganizationId,
        tenant: &TenantId,
        note_id: NoteId,
    ) -> Result<(), NotesError> {
        let removed =
            self.records
                .lock()
                .unwrap()
                .remove(&(org.clone(), tenant.clone(), note_id.clone()));
        if removed.is_none() {
            return Err(NotesError::NotFound {
                note_id,
                tenant_id: tenant.clone(),
            });
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct NotesRpc {
    store: NotesStore,
}

impl NotesRpc {
    pub fn new(store: NotesStore) -> Self {
        Self { store }
    }
}

#[tonic::async_trait]
impl proto::notes_service_server::NotesService for NotesRpc {
    async fn list_notes(
        &self,
        request: Request<proto::ListNotesRequest>,
    ) -> Result<Response<proto::ListNotesResponse>, Status> {
        let org = request.organization()?;
        let tenant = request.tenant()?;
        let limit = request.into_inner().page_size;
        let mut notes: Vec<proto::Note> = self
            .store
            .list(&org, &tenant)
            .into_iter()
            .map(|r| proto::Note {
                id: r.id.as_str().to_string(),
                title: r.title,
                body: r.body,
            })
            .collect();
        if limit > 0 {
            notes.truncate(limit as usize);
        }
        Ok(Response::new(proto::ListNotesResponse {
            notes,
            next_page_token: String::new(),
        }))
    }

    async fn create_note(
        &self,
        request: Request<proto::CreateNoteRequest>,
    ) -> Result<Response<proto::CreateNoteResponse>, Status> {
        let org = request.organization()?;
        let tenant = request.tenant()?;
        let actor = request.actor()?;
        let input = request
            .into_inner()
            .data
            .ok_or(NotesError::MissingArgument("data"))?;
        let rec = self
            .store
            .create(org, tenant, actor, input.title, input.body)
            .map_err(Status::from)?;
        Ok(Response::new(proto::CreateNoteResponse {
            note: Some(proto::Note {
                id: rec.id.as_str().to_string(),
                title: rec.title,
                body: rec.body,
            }),
        }))
    }

    async fn delete_note(
        &self,
        request: Request<proto::DeleteNoteRequest>,
    ) -> Result<Response<proto::DeleteNoteResponse>, Status> {
        let org = request.organization()?;
        let tenant = request.tenant()?;
        let note_id = NoteId::from_proto(&request.into_inner().note_id)
            .map_err(NotesError::from)
            .map_err(Status::from)?;
        self.store
            .delete(&org, &tenant, note_id)
            .map_err(Status::from)?;
        Ok(Response::new(proto::DeleteNoteResponse {}))
    }
}

/// Autenticador Bearer de exemplo: aceita tokens `demo:<user>:<role>` (ex.: `demo:ana:member`).
pub struct DemoBearerAuth;

impl Authenticator for DemoBearerAuth {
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
        let raw = headers.get("authorization").unwrap_or("").to_string();
        Box::pin(async move {
            let tok = raw
                .strip_prefix("Bearer ")
                .ok_or_else(|| AuthError::Unauthenticated("esperado Bearer".into()))?;
            let parts: Vec<&str> = tok.split(':').collect();
            if parts.len() != 3 || parts[0] != "demo" {
                return Err(AuthError::Unauthenticated("token inválido".into()));
            }
            let role = match parts[2] {
                "admin" => Role::Admin,
                _ => Role::Member,
            };
            Ok(Principal {
                kind: CredentialKind::Bearer,
                subject: parts[1].to_string(),
                role: Some(role),
            })
        })
    }
}

/// Autenticador de API key de exemplo: aceita chaves `key_<id>`.
pub struct DemoApiKeyAuth;

impl Authenticator for DemoApiKeyAuth {
    fn kind(&self) -> CredentialKind {
        CredentialKind::ApiKey
    }

    fn matches(&self, headers: &dyn HeaderView) -> bool {
        headers.get(headers::API_KEY).is_some()
    }

    fn authenticate<'a>(
        &'a self,
        headers: &'a dyn HeaderView,
    ) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let raw = headers.get(headers::API_KEY).unwrap_or("").to_string();
        Box::pin(async move {
            if !raw.starts_with("key_") || raw.len() < 6 {
                return Err(AuthError::Unauthenticated("API key inválida".into()));
            }
            Ok(Principal {
                kind: CredentialKind::ApiKey,
                subject: raw,
                role: Some(Role::Member),
            })
        })
    }
}

/// Resolver de contexto de exemplo: exige org != "forbidden".
pub struct DemoContextResolver;

impl ContextResolver for DemoContextResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            if context.organization == "forbidden" {
                return Err(AuthError::PermissionDenied("fora da organização".into()));
            }
            let org = OrganizationId::from_proto(&context.organization)
                .map_err(|_| AuthError::PermissionDenied("org inválida".into()))?;
            let ten_raw = context
                .tenant
                .as_deref()
                .ok_or_else(|| AuthError::PermissionDenied("tenant obrigatório".into()))?;
            let tenant = TenantId::from_proto(ten_raw)
                .map_err(|_| AuthError::PermissionDenied("tenant inválido".into()))?;

            let actor = match principal.kind {
                CredentialKind::ApiKey => Actor::ApiKey {
                    id: principal.subject.clone(),
                },
                _ => Actor::User(
                    UserId::from_proto(&principal.subject)
                        .map_err(|_| AuthError::PermissionDenied("usuário inválido".into()))?,
                ),
            };

            Ok(AuthorizedState::Tenant {
                tenant,
                organization: org,
                actor,
                role: principal.role.unwrap_or(Role::Member),
            })
        })
    }
}

pub fn vexrs_builder() -> VexrsBuilder {
    let model = vexrs_build::policy_model_from_descriptor_bytes(DESCRIPTOR_BYTES)
        .expect("descriptor embutido válido");

    Vexrs::builder()
        .policy_model(model)
        .service_name(proto::notes_service_server::NotesServiceServer::<NotesRpc>::NAME)
        .authenticator(DemoBearerAuth)
        .authenticator(DemoApiKeyAuth)
        .context_resolver(DemoContextResolver)
}

/// Headers expostos pelo CORS para gRPC-Web no navegador (spec §10.6, ADR-014).
pub fn grpc_web_cors_layer() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::POST, Method::OPTIONS])
        .allow_headers([
            CONTENT_TYPE,
            AUTHORIZATION,
            HeaderName::from_static("x-grpc-web"),
            HeaderName::from_static("x-user-agent"),
            HeaderName::from_static(headers::CONTEXT),
            HeaderName::from_static(headers::API_KEY),
            HeaderName::from_static(headers::IDEMPOTENCY_KEY),
            HeaderName::from_static(headers::VERSION),
        ])
        .expose_headers([
            HeaderName::from_static("grpc-status"),
            HeaderName::from_static("grpc-message"),
            HeaderName::from_static("grpc-status-details-bin"),
            HeaderName::from_static(headers::IDEMPOTENT_REPLAY),
            HeaderName::from_static(headers::RETRY_AFTER),
        ])
}

pub fn build_grpc_routes(store: NotesStore) -> Routes {
    Routes::new(proto::notes_service_server::NotesServiceServer::new(
        NotesRpc::new(store),
    ))
}

pub fn build_notes_service(
    store: NotesStore,
) -> proto::notes_service_server::NotesServiceServer<NotesRpc> {
    proto::notes_service_server::NotesServiceServer::new(NotesRpc::new(store))
}

pub trait NotesHttpService:
    tower::Service<
        http::Request<tonic::body::Body>,
        Response = http::Response<tonic::body::Body>,
        Error = std::convert::Infallible,
    > + Clone
{
}

impl<S> NotesHttpService for S where
    S: tower::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + Clone
{
}

pub fn build_app(store: NotesStore) -> (Arc<Vexrs>, impl NotesHttpService) {
    let vexrs = Arc::new(vexrs_builder().build().expect("política do notes válida"));
    let svc = ServiceBuilder::new()
        .layer(grpc_web_cors_layer())
        .layer(GrpcWebLayer::new())
        .layer(StripSourceDetailsLayer::new())
        .layer(VexrsGateLayer::new(vexrs.clone()))
        .service(build_notes_service(store));
    (vexrs, svc)
}
