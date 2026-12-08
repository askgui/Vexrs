//! Tower/Tonic authorization gate enforcing policy, rate limit, and idempotency.
//!
//! Executa autenticação, validação de API key, resolução de contexto,
//! checagem de superfície/escopo/papel e emissão de [`SecurityEvent`].

use std::convert::Infallible;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use tonic::metadata::{MetadataKey, MetadataValue};
use tonic::Status;
use tower_layer::Layer;
use tower_service::Service;
use vexrs_core::{headers, AuthorizedState, Role};
use vexrs_policy::{
    effective_engine_stage, ApiKeyAccess, Auth, EngineStage, MethodInfo, MethodPolicy, MinRole,
    Scope, ServiceInfo, Surface,
};

use crate::auth::{matching_authenticators, AuthError, CredentialKind, CredentialMode, HeaderView};
use crate::builder::Vexrs;
use crate::context::RequestedContext;
#[cfg(feature = "diagnostics")]
use crate::diagnostics::{Stage, StageOutcome};
use crate::engine::{
    AuthzHandle, AuthzHandleContext, EngineDecision, EngineEnforcement, EngineQuery,
};
use crate::events::{Decision, ReasonCode, SecurityEvent};
use crate::idempotency::{
    validate_idempotency_key, CachedResponse, IdempotencyKey, IdempotencyLookup, OwnershipToken,
};
use crate::rate_limit::{rate_bucket_key, PeerAddr, RateLimitDecision};
use crate::store::StoreFailurePolicy;

#[derive(Clone)]
pub struct VexrsGateLayer {
    vexrs: Arc<Vexrs>,
}

impl VexrsGateLayer {
    pub fn new(vexrs: Arc<Vexrs>) -> Self {
        Self { vexrs }
    }
}

impl<S> Layer<S> for VexrsGateLayer {
    type Service = VexrsGateService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        VexrsGateService {
            inner,
            vexrs: self.vexrs.clone(),
        }
    }
}

#[derive(Clone)]
pub struct VexrsGateService<S> {
    inner: S,
    vexrs: Arc<Vexrs>,
}

impl<S, ReqBody> Service<Request<ReqBody>> for VexrsGateService<S>
where
    S: Service<Request<ReqBody>, Response = Response<tonic::body::Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let mut inner = self.inner.clone();
        // Garante que o clone usado já teve poll_ready; padrão tower Buffer/Service.
        std::mem::swap(&mut self.inner, &mut inner);
        let vexrs = self.vexrs.clone();

        Box::pin(async move {
            if let Err(status) = check_protocol_version(req.headers()) {
                stage!(vexrs, Stage::Version, StageOutcome::Fail);
                stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                stage!(vexrs, Stage::Response, StageOutcome::Fail);
                return Ok(with_protocol_version(
                    status.into_http::<tonic::body::Body>(),
                ));
            }
            stage!(vexrs, Stage::Version, StageOutcome::Pass);

            let path = req.uri().path().to_string();
            let outcome = match authorize_outcome(&vexrs, &path, req.headers()).await {
                Ok(o) => o,
                Err(status) => {
                    stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                    stage!(vexrs, Stage::Response, StageOutcome::Fail);
                    return Ok(with_protocol_version(
                        status.into_http::<tonic::body::Body>(),
                    ));
                }
            };

            if let Some(ref state) = outcome.state {
                req.extensions_mut().insert(state.clone());
            }

            // Stage 7: Rate limit
            if let Some(ref limit) = outcome.policy.rate {
                let peer_ip = extract_peer_ip(&req);
                let Some(bucket) = rate_bucket_key(
                    &outcome.method,
                    limit.key,
                    peer_ip,
                    req.headers(),
                    vexrs.trusted_proxies(),
                    outcome.state.as_ref(),
                ) else {
                    stage!(vexrs, Stage::RateLimit, StageOutcome::Fail);
                    let meta = PolicyMeta {
                        surface: Some(outcome.surface),
                        scope: Some(outcome.scope),
                        required_role: outcome.required_role,
                    };
                    emit_security_event(
                        &vexrs,
                        SecurityEventArgs {
                            decision: Decision::Deny,
                            reason_code: Some(ReasonCode::ClientIpUnavailable),
                            layer: "rate_limit:missing_ip",
                            method: &outcome.method,
                            meta,
                            state: outcome.state.as_ref(),
                            engine: EngineEventMeta::default(),
                        },
                    );
                    stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                    stage!(vexrs, Stage::Response, StageOutcome::Fail);
                    return Ok(with_protocol_version(
                        Status::internal("internal error").into_http::<tonic::body::Body>(),
                    ));
                };
                match vexrs.rate_limiter().check_and_record(&bucket, limit).await {
                    Ok(RateLimitDecision::Allowed) => {
                        stage!(vexrs, Stage::RateLimit, StageOutcome::Pass);
                    }
                    Ok(RateLimitDecision::Exceeded { retry_after_secs }) => {
                        stage!(vexrs, Stage::RateLimit, StageOutcome::Fail);
                        let mut status =
                            Status::resource_exhausted("limite de requisições excedido");
                        if let Ok(val) = MetadataValue::try_from(retry_after_secs.to_string()) {
                            status
                                .metadata_mut()
                                .insert(MetadataKey::from_static(headers::RETRY_AFTER), val);
                        }
                        let meta = PolicyMeta {
                            surface: Some(outcome.surface),
                            scope: Some(outcome.scope),
                            required_role: outcome.required_role,
                        };
                        let err_status = deny(
                            &vexrs,
                            &outcome.method,
                            meta,
                            "rate_limit",
                            ReasonCode::RateLimited,
                            status,
                            outcome.state.as_ref(),
                        );
                        stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                        stage!(vexrs, Stage::Response, StageOutcome::Fail);
                        return Ok(with_protocol_version(
                            err_status.into_http::<tonic::body::Body>(),
                        ));
                    }
                    Err(err) => {
                        let policy = vexrs.rate_limit_failure_policy();
                        tracing::warn!(
                            event = "rate_limit.store_error",
                            method = %outcome.method,
                            error = %err,
                            policy = ?policy,
                            "falha no backend de RateLimiter"
                        );
                        let meta = PolicyMeta {
                            surface: Some(outcome.surface),
                            scope: Some(outcome.scope),
                            required_role: outcome.required_role,
                        };
                        let decision = match policy {
                            StoreFailurePolicy::FailClosed => Decision::Deny,
                            StoreFailurePolicy::FailOpen => Decision::Allow,
                        };
                        emit_security_event(
                            &vexrs,
                            SecurityEventArgs {
                                decision,
                                reason_code: Some(ReasonCode::StoreUnavailable),
                                layer: "rate_limit:store_error",
                                method: &outcome.method,
                                meta,
                                state: outcome.state.as_ref(),
                                engine: EngineEventMeta::default(),
                            },
                        );
                        if policy == StoreFailurePolicy::FailClosed {
                            stage!(vexrs, Stage::RateLimit, StageOutcome::Fail);
                            stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                            stage!(vexrs, Stage::Response, StageOutcome::Fail);
                            return Ok(with_protocol_version(
                                Status::unavailable("serviço temporariamente indisponível")
                                    .into_http::<tonic::body::Body>(),
                            ));
                        }
                        stage!(vexrs, Stage::RateLimit, StageOutcome::Pass);
                    }
                }
            } else {
                stage!(vexrs, Stage::RateLimit, StageOutcome::Skip);
            }

            // Stage 7b: Pluggable authorization engine (GATE)
            if let Err(err_status) = check_engine_gate(&vexrs, &outcome).await {
                stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                stage!(vexrs, Stage::Response, StageOutcome::Fail);
                return Ok(with_protocol_version(
                    err_status.into_http::<tonic::body::Body>(),
                ));
            }

            // Prepare AuthzHandle when stage includes RESOURCE (before Stage 8/handler).
            let resource_guard = if outcome.engine_stage.includes_resource() {
                let Some(state) = outcome.state.as_ref() else {
                    stage!(vexrs, Stage::EngineResource, StageOutcome::Fail);
                    let meta = PolicyMeta {
                        surface: Some(outcome.surface),
                        scope: Some(outcome.scope),
                        required_role: outcome.required_role,
                    };
                    emit_security_event(
                        &vexrs,
                        SecurityEventArgs {
                            decision: Decision::Deny,
                            reason_code: Some(ReasonCode::EngineError),
                            layer: "engine:resource",
                            method: &outcome.method,
                            meta,
                            state: None,
                            engine: EngineEventMeta::default(),
                        },
                    );
                    stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                    stage!(vexrs, Stage::Response, StageOutcome::Fail);
                    return Ok(with_protocol_version(
                        Status::internal("internal error").into_http::<tonic::body::Body>(),
                    ));
                };
                let consulted = Arc::new(AtomicBool::new(false));
                let declared_type = outcome
                    .policy
                    .engine
                    .as_ref()
                    .map(|e| e.resource_type.clone())
                    .unwrap_or_default();
                let Some(handle) = AuthzHandle::from_vexrs(
                    vexrs.clone(),
                    AuthzHandleContext {
                        method: outcome.method.clone(),
                        declared_resource_type: declared_type,
                        state: state.clone(),
                        surface: outcome.surface,
                        scope: outcome.scope,
                        required_role: outcome.required_role,
                        read_only: outcome.policy.read_only,
                    },
                    consulted.clone(),
                ) else {
                    stage!(vexrs, Stage::EngineResource, StageOutcome::Fail);
                    let meta = PolicyMeta {
                        surface: Some(outcome.surface),
                        scope: Some(outcome.scope),
                        required_role: outcome.required_role,
                    };
                    emit_security_event(
                        &vexrs,
                        SecurityEventArgs {
                            decision: Decision::Deny,
                            reason_code: Some(ReasonCode::EngineError),
                            layer: "engine:resource",
                            method: &outcome.method,
                            meta,
                            state: Some(state),
                            engine: EngineEventMeta::default(),
                        },
                    );
                    stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                    stage!(vexrs, Stage::Response, StageOutcome::Fail);
                    return Ok(with_protocol_version(
                        Status::internal("internal error").into_http::<tonic::body::Body>(),
                    ));
                };
                req.extensions_mut().insert(handle);
                Some(consulted)
            } else {
                stage!(vexrs, Stage::EngineResource, StageOutcome::Skip);
                None
            };

            // Stage 8: Idempotency
            let raw_idem =
                HeaderView::get(req.headers(), headers::IDEMPOTENCY_KEY).map(str::to_string);
            let mut idem_guard: Option<IdemGuard> = None;

            if let Some(raw_key) = raw_idem {
                let valid = match validate_idempotency_key(&raw_key) {
                    Ok(k) => k,
                    Err(msg) => {
                        stage!(vexrs, Stage::Idempotency, StageOutcome::Fail);
                        stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                        stage!(vexrs, Stage::Response, StageOutcome::Fail);
                        return Ok(with_protocol_version(
                            Status::invalid_argument(msg).into_http::<tonic::body::Body>(),
                        ));
                    }
                };

                if outcome.policy.idempotent {
                    let key =
                        IdempotencyKey::from_state(&outcome.method, valid, outcome.state.as_ref());
                    match vexrs.idempotency_store().acquire(&key).await {
                        Ok(IdempotencyLookup::Hit(cached)) => {
                            stage!(vexrs, Stage::Idempotency, StageOutcome::Pass);
                            emit_allow(
                                &vexrs,
                                &outcome.method,
                                outcome.surface,
                                outcome.scope,
                                outcome.required_role,
                                outcome.state.as_ref(),
                            );
                            stage!(vexrs, Stage::Handler, StageOutcome::Skip);
                            let resp = build_replayed_response(cached);
                            stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                            stage!(vexrs, Stage::Response, StageOutcome::Pass);
                            return Ok(with_protocol_version(resp));
                        }
                        Ok(IdempotencyLookup::InFlight) => {
                            stage!(vexrs, Stage::Idempotency, StageOutcome::Fail);
                            let mut status = Status::aborted("requisição idêntica em andamento");
                            status.metadata_mut().insert(
                                MetadataKey::from_static(headers::RETRY_AFTER),
                                MetadataValue::from_static("1"),
                            );
                            let meta = PolicyMeta {
                                surface: Some(outcome.surface),
                                scope: Some(outcome.scope),
                                required_role: outcome.required_role,
                            };
                            let err_status = deny(
                                &vexrs,
                                &outcome.method,
                                meta,
                                "idempotency",
                                ReasonCode::IdempotencyConflict,
                                status,
                                outcome.state.as_ref(),
                            );
                            stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                            stage!(vexrs, Stage::Response, StageOutcome::Fail);
                            return Ok(with_protocol_version(
                                err_status.into_http::<tonic::body::Body>(),
                            ));
                        }
                        Ok(IdempotencyLookup::Acquired(token)) => {
                            stage!(vexrs, Stage::Idempotency, StageOutcome::Pass);
                            idem_guard = Some(IdemGuard::new(vexrs.clone(), key, token));
                        }
                        Err(err) => {
                            let policy = vexrs.idempotency_failure_policy();
                            tracing::warn!(
                                event = "idempotency.store_error",
                                op = "acquire",
                                method = %outcome.method,
                                error = %err,
                                policy = ?policy,
                                "falha no backend de IdempotencyStore"
                            );
                            let meta = PolicyMeta {
                                surface: Some(outcome.surface),
                                scope: Some(outcome.scope),
                                required_role: outcome.required_role,
                            };
                            let decision = match policy {
                                StoreFailurePolicy::FailClosed => Decision::Deny,
                                StoreFailurePolicy::FailOpen => Decision::Allow,
                            };
                            emit_security_event(
                                &vexrs,
                                SecurityEventArgs {
                                    decision,
                                    reason_code: Some(ReasonCode::StoreUnavailable),
                                    layer: "idempotency:store_error",
                                    method: &outcome.method,
                                    meta,
                                    state: outcome.state.as_ref(),
                                    engine: EngineEventMeta::default(),
                                },
                            );
                            if policy == StoreFailurePolicy::FailClosed {
                                stage!(vexrs, Stage::Idempotency, StageOutcome::Fail);
                                stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                                stage!(vexrs, Stage::Response, StageOutcome::Fail);
                                return Ok(with_protocol_version(
                                    Status::unavailable("serviço temporariamente indisponível")
                                        .into_http::<tonic::body::Body>(),
                                ));
                            }
                            stage!(vexrs, Stage::Idempotency, StageOutcome::Skip);
                        }
                    }
                } else {
                    stage!(vexrs, Stage::Idempotency, StageOutcome::Skip);
                }
            } else {
                stage!(vexrs, Stage::Idempotency, StageOutcome::Skip);
            }

            emit_allow(
                &vexrs,
                &outcome.method,
                outcome.surface,
                outcome.scope,
                outcome.required_role,
                outcome.state.as_ref(),
            );

            let Some(guard) = idem_guard else {
                let Ok(resp) = inner.call(req).await;
                let ok = is_grpc_header_success(resp.status(), resp.headers());
                stage!(
                    vexrs,
                    Stage::Handler,
                    if ok {
                        StageOutcome::Pass
                    } else {
                        StageOutcome::Fail
                    }
                );
                if let Some(ref consulted) = resource_guard {
                    if ok && !consulted.load(Ordering::SeqCst) {
                        stage!(vexrs, Stage::EngineResource, StageOutcome::Fail);
                        let st = handle_engine_not_consulted(&vexrs, &outcome);
                        stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                        stage!(vexrs, Stage::Response, StageOutcome::Fail);
                        return Ok(with_protocol_version(st.into_http::<tonic::body::Body>()));
                    }
                }
                stage!(
                    vexrs,
                    Stage::ErrorLayer,
                    if resp.headers().contains_key(headers::SOURCE_DETAILS_BIN) {
                        StageOutcome::Fail
                    } else {
                        StageOutcome::Pass
                    }
                );
                stage!(
                    vexrs,
                    Stage::Response,
                    if ok {
                        StageOutcome::Pass
                    } else {
                        StageOutcome::Fail
                    }
                );
                return Ok(with_protocol_version(resp));
            };

            let Ok(resp) = inner.call(req).await;
            let (parts, body) = resp.into_parts();
            let collected = match body.collect().await {
                Ok(c) => c,
                Err(_) => {
                    stage!(vexrs, Stage::Handler, StageOutcome::Fail);
                    guard.release().await;
                    stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                    stage!(vexrs, Stage::Response, StageOutcome::Fail);
                    return Ok(with_protocol_version(
                        Status::internal("internal error").into_http::<tonic::body::Body>(),
                    ));
                }
            };

            let trailers = collected.trailers().cloned();
            let body_bytes = collected.to_bytes();
            let ok = is_cacheable_grpc_success(parts.status, &parts.headers, trailers.as_ref());
            stage!(
                vexrs,
                Stage::Handler,
                if ok {
                    StageOutcome::Pass
                } else {
                    StageOutcome::Fail
                }
            );

            if ok {
                if let Some(ref consulted) = resource_guard {
                    if !consulted.load(Ordering::SeqCst) {
                        stage!(vexrs, Stage::EngineResource, StageOutcome::Fail);
                        guard.release().await;
                        let st = handle_engine_not_consulted(&vexrs, &outcome);
                        stage!(vexrs, Stage::ErrorLayer, StageOutcome::Pass);
                        stage!(vexrs, Stage::Response, StageOutcome::Fail);
                        return Ok(with_protocol_version(st.into_http::<tonic::body::Body>()));
                    }
                }
                let cached = CachedResponse {
                    status: parts.status.as_u16(),
                    headers: headers_to_pairs(&parts.headers),
                    body: body_bytes.clone(),
                    trailers: trailers.as_ref().map(headers_to_pairs).unwrap_or_default(),
                };
                let max_bytes = vexrs.max_idempotency_response_bytes();
                let resp_bytes = cached.approx_size_bytes();
                if resp_bytes > max_bytes {
                    tracing::warn!(
                        event = "idempotency.response_too_large",
                        method = %outcome.method,
                        bytes = resp_bytes,
                        max_bytes = max_bytes,
                        "resposta excede teto de cache de idempotência; ignorando armazenamento"
                    );
                    let meta = PolicyMeta {
                        surface: Some(outcome.surface),
                        scope: Some(outcome.scope),
                        required_role: outcome.required_role,
                    };
                    emit_security_event(
                        &vexrs,
                        SecurityEventArgs {
                            decision: Decision::Allow,
                            reason_code: Some(ReasonCode::IdempotencyResponseTooLarge),
                            layer: "idempotency:oversize",
                            method: &outcome.method,
                            meta,
                            state: outcome.state.as_ref(),
                            engine: EngineEventMeta::default(),
                        },
                    );
                    guard.release().await;
                } else if let Err(err) = guard.complete(cached).await {
                    tracing::warn!(
                        event = "idempotency.store_error",
                        op = "complete",
                        method = %outcome.method,
                        error = %err,
                        "falha ao gravar resposta no IdempotencyStore"
                    );
                    let meta = PolicyMeta {
                        surface: Some(outcome.surface),
                        scope: Some(outcome.scope),
                        required_role: outcome.required_role,
                    };
                    emit_security_event(
                        &vexrs,
                        SecurityEventArgs {
                            decision: Decision::Allow,
                            reason_code: Some(ReasonCode::StoreUnavailable),
                            layer: "idempotency:store_error",
                            method: &outcome.method,
                            meta,
                            state: outcome.state.as_ref(),
                            engine: EngineEventMeta::default(),
                        },
                    );
                }
            } else {
                guard.release().await;
            }

            stage!(
                vexrs,
                Stage::ErrorLayer,
                if parts.headers.contains_key(headers::SOURCE_DETAILS_BIN)
                    || trailers
                        .as_ref()
                        .map(|t| t.contains_key(headers::SOURCE_DETAILS_BIN))
                        .unwrap_or(false)
                {
                    StageOutcome::Fail
                } else {
                    StageOutcome::Pass
                }
            );
            stage!(
                vexrs,
                Stage::Response,
                if ok {
                    StageOutcome::Pass
                } else {
                    StageOutcome::Fail
                }
            );

            let rebuilt_body = tonic::body::Body::new(BufferedGrpcBody {
                data: Some(body_bytes),
                trailers,
            });
            Ok(with_protocol_version(Response::from_parts(
                parts,
                rebuilt_body,
            )))
        })
    }
}

fn check_protocol_version(headers: &HeaderMap) -> Result<(), Status> {
    if let Some(raw) = headers.get(headers::VERSION) {
        let ver = raw
            .to_str()
            .map(str::trim)
            .map_err(|_| Status::failed_precondition("cabeçalho x-vexrs-version inválido"))?;
        if ver != headers::PROTOCOL_VERSION {
            return Err(Status::failed_precondition(format!(
                "versão de protocolo não suportada: `{}` (suportada: `{}`)",
                ver,
                headers::PROTOCOL_VERSION
            )));
        }
    }
    Ok(())
}

fn with_protocol_version(mut resp: Response<tonic::body::Body>) -> Response<tonic::body::Body> {
    resp.headers_mut().insert(
        HeaderName::from_static(headers::VERSION),
        HeaderValue::from_static(headers::PROTOCOL_VERSION),
    );
    resp
}

struct BufferedGrpcBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl HttpBody for BufferedGrpcBody {
    type Data = Bytes;
    type Error = Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(bytes) = self.data.take() {
            if !bytes.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(bytes))));
            }
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

/// Garante liberação da entrada `InFlight` caso o future da requisição seja
/// cancelado ou sofra panic antes de `complete` ou `release`.
struct IdemGuard {
    vexrs: Arc<Vexrs>,
    entry: Option<(IdempotencyKey, OwnershipToken)>,
}

impl IdemGuard {
    fn new(vexrs: Arc<Vexrs>, key: IdempotencyKey, token: OwnershipToken) -> Self {
        Self {
            vexrs,
            entry: Some((key, token)),
        }
    }

    async fn complete(mut self, response: CachedResponse) -> Result<(), crate::store::StoreError> {
        if let Some((key, token)) = self.entry.take() {
            return self
                .vexrs
                .idempotency_store()
                .complete(&key, &token, response)
                .await;
        }
        Ok(())
    }

    async fn release(mut self) {
        if let Some((key, token)) = self.entry.take() {
            if let Err(err) = self.vexrs.idempotency_store().release(&key, &token).await {
                tracing::warn!(
                    event = "idempotency.store_error",
                    op = "release",
                    error = %err,
                    "falha ao liberar chave InFlight no IdempotencyStore"
                );
            }
        }
    }
}

impl Drop for IdemGuard {
    fn drop(&mut self) {
        if let Some((key, token)) = self.entry.take() {
            let vexrs = self.vexrs.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(err) = vexrs.idempotency_store().release(&key, &token).await {
                        tracing::warn!(
                            event = "idempotency.store_error",
                            op = "drop_release",
                            error = %err,
                            "falha ao liberar chave InFlight após cancelamento"
                        );
                    }
                });
            }
        }
    }
}

fn extract_peer_ip<B>(req: &Request<B>) -> Option<IpAddr> {
    req.extensions()
        .get::<PeerAddr>()
        .map(|p| p.ip())
        .or_else(|| {
            req.extensions()
                .get::<tonic::transport::server::TcpConnectInfo>()
                .and_then(|info| info.remote_addr())
                .map(|addr| addr.ip())
        })
}

fn headers_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_string(), val.to_string()))
        })
        .collect()
}

fn is_grpc_header_success(status: StatusCode, headers: &HeaderMap) -> bool {
    if !status.is_success() {
        return false;
    }
    headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "0")
        .unwrap_or(true)
}

fn is_cacheable_grpc_success(
    status: StatusCode,
    headers: &HeaderMap,
    trailers: Option<&HeaderMap>,
) -> bool {
    if !is_grpc_header_success(status, headers) {
        return false;
    }
    trailers
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "0")
        .unwrap_or(true)
}

fn handle_engine_not_consulted(vexrs: &Vexrs, outcome: &AuthOutcome) -> Status {
    tracing::error!(
        event = "engine.not_consulted",
        method = %outcome.method,
        "handler com estágio RESOURCE retornou sucesso sem consultar AuthzHandle"
    );
    let meta = PolicyMeta {
        surface: Some(outcome.surface),
        scope: Some(outcome.scope),
        required_role: outcome.required_role,
    };
    emit_security_event(
        vexrs,
        SecurityEventArgs {
            decision: Decision::Deny,
            reason_code: Some(ReasonCode::EngineNotConsulted),
            layer: "engine:resource",
            method: &outcome.method,
            meta,
            state: outcome.state.as_ref(),
            engine: EngineEventMeta {
                policy_hash: vexrs.engine().and_then(|e| e.policy_hash()),
                determining: Vec::new(),
            },
        },
    );
    Status::internal("internal error")
}

fn build_replayed_response(cached: CachedResponse) -> Response<tonic::body::Body> {
    let mut builder =
        Response::builder().status(StatusCode::from_u16(cached.status).unwrap_or(StatusCode::OK));
    for (k, v) in &cached.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder = builder.header(headers::IDEMPOTENT_REPLAY, "true");

    let trailers = if cached.trailers.is_empty() {
        None
    } else {
        let mut map = HeaderMap::new();
        for (k, v) in &cached.trailers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                map.insert(name, val);
            }
        }
        Some(map)
    };

    let body = tonic::body::Body::new(BufferedGrpcBody {
        data: Some(cached.body),
        trailers,
    });
    builder.body(body).unwrap_or_else(|_| {
        Status::internal("erro interno ao reconstruir resposta idempotente")
            .into_http::<tonic::body::Body>()
    })
}

fn parse_grpc_path(path: &str) -> Option<(&str, &str)> {
    let trimmed = path.strip_prefix('/')?;
    let (service, method) = trimmed.split_once('/')?;
    if service.is_empty() || method.is_empty() || method.contains('/') {
        return None;
    }
    Some((service, method))
}

fn lookup_method<'a>(
    vexrs: &'a Vexrs,
    service_name: &str,
    method_name: &str,
) -> Option<(&'a ServiceInfo, &'a MethodInfo)> {
    let service = vexrs
        .model()
        .services
        .iter()
        .find(|s| s.full_name() == service_name)?;
    let method = service.methods.iter().find(|m| m.name == method_name)?;
    Some((service, method))
}

fn to_core_role(min_role: MinRole) -> Option<Role> {
    match min_role {
        MinRole::Unspecified => None,
        MinRole::Member => Some(Role::Member),
        MinRole::AdminRole => Some(Role::Admin),
        MinRole::PlatformAdmin => Some(Role::PlatformAdmin),
    }
}

#[derive(Clone, Copy, Default)]
struct PolicyMeta {
    surface: Option<Surface>,
    scope: Option<Scope>,
    required_role: Option<MinRole>,
}

#[derive(Default)]
struct EngineEventMeta {
    policy_hash: Option<String>,
    determining: Vec<String>,
}

struct SecurityEventArgs<'a> {
    decision: Decision,
    reason_code: Option<ReasonCode>,
    layer: &'static str,
    method: &'a str,
    meta: PolicyMeta,
    state: Option<&'a AuthorizedState>,
    engine: EngineEventMeta,
}

fn emit_security_event(vexrs: &Vexrs, args: SecurityEventArgs<'_>) {
    let mut event = SecurityEvent {
        decision: args.decision,
        reason_code: args.reason_code,
        layer: args.layer,
        method: args.method.to_string(),
        surface: args.meta.surface,
        scope: args.meta.scope,
        required_role: args.meta.required_role,
        actor_kind: None,
        actor_id: None,
        tenant_id: None,
        trace_id: None,
        engine_policy_hash: args.engine.policy_hash,
        engine_determining_policies: args.engine.determining,
    };
    if let Some(s) = args.state {
        event = event.with_state(s);
    }
    vexrs.event_sink().emit(&event);
}

fn deny(
    vexrs: &Vexrs,
    method: &str,
    meta: PolicyMeta,
    layer: &'static str,
    reason: ReasonCode,
    status: Status,
    state: Option<&AuthorizedState>,
) -> Status {
    emit_security_event(
        vexrs,
        SecurityEventArgs {
            decision: Decision::Deny,
            reason_code: Some(reason),
            layer,
            method,
            meta,
            state,
            engine: EngineEventMeta::default(),
        },
    );
    status
}

fn emit_allow(
    vexrs: &Vexrs,
    method: &str,
    surface: Surface,
    scope: Scope,
    required_role: Option<MinRole>,
    state: Option<&AuthorizedState>,
) {
    if !vexrs.emit_allow_events() {
        return;
    }
    emit_security_event(
        vexrs,
        SecurityEventArgs {
            decision: Decision::Allow,
            reason_code: None,
            layer: "policy",
            method,
            meta: PolicyMeta {
                surface: Some(surface),
                scope: Some(scope),
                required_role,
            },
            state,
            engine: EngineEventMeta::default(),
        },
    );
}

fn pick_from_headers<'a>(
    vexrs: &'a Vexrs,
    headers_map: &HeaderMap,
) -> Result<Option<&'a dyn crate::auth::Authenticator>, (ReasonCode, Status)> {
    let mut matched = matching_authenticators(vexrs.authenticators(), headers_map);
    match matched.len() {
        0 => Ok(None),
        1 => Ok(Some(matched[0])),
        _ => match vexrs.credential_mode() {
            CredentialMode::Strict => Err((
                ReasonCode::CredentialConflict,
                Status::unauthenticated("mais de uma credencial na mesma requisição"),
            )),
            CredentialMode::FirstWins => {
                matched.sort_by_key(|a| match a.kind() {
                    CredentialKind::ApiKey => 0u8,
                    CredentialKind::ScopedToken => 1u8,
                    CredentialKind::Bearer => 2u8,
                });
                Ok(Some(matched[0]))
            }
        },
    }
}

fn parse_requested_context(
    headers_map: &HeaderMap,
    scope: Scope,
) -> Result<RequestedContext, (ReasonCode, Status)> {
    let raw = HeaderView::get(headers_map, headers::CONTEXT);
    match scope {
        Scope::Tenant => {
            let raw = raw.ok_or_else(|| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto obrigatório ausente"),
                )
            })?;
            let ctx = RequestedContext::parse(raw).map_err(|_| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto inválido"),
                )
            })?;
            if ctx.tenant.is_none() {
                return Err((
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("escopo exige tenant"),
                ));
            }
            Ok(ctx)
        }
        Scope::Organization => {
            let raw = raw.ok_or_else(|| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto obrigatório ausente"),
                )
            })?;
            RequestedContext::parse(raw).map_err(|_| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto inválido"),
                )
            })
        }
        Scope::User | Scope::Resource | Scope::None | Scope::Unspecified => match raw {
            Some(r) => RequestedContext::parse(r).map_err(|_| {
                (
                    ReasonCode::SurfaceMismatch,
                    Status::permission_denied("contexto inválido"),
                )
            }),
            None => Ok(RequestedContext {
                organization: String::new(),
                tenant: None,
            }),
        },
    }
}

fn state_matches_scope_and_surface(
    state: &AuthorizedState,
    surface: Surface,
    scope: Scope,
) -> Result<Role, ReasonCode> {
    if surface == Surface::Internal && !matches!(state, AuthorizedState::Service { .. }) {
        return Err(ReasonCode::SurfaceMismatch);
    }

    match scope {
        Scope::Tenant => match state {
            AuthorizedState::Tenant { role, .. } => Ok(*role),
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::Organization => match state {
            AuthorizedState::Organization { role, .. } | AuthorizedState::Tenant { role, .. } => {
                Ok(*role)
            }
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::User => match state {
            AuthorizedState::User { .. } => Ok(Role::Member),
            AuthorizedState::Organization { role, .. } | AuthorizedState::Tenant { role, .. } => {
                Ok(*role)
            }
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::Resource => match state {
            AuthorizedState::Resource { .. } => Ok(Role::Member),
            _ => Err(ReasonCode::SurfaceMismatch),
        },
        Scope::None | Scope::Unspecified => Err(ReasonCode::SurfaceMismatch),
    }
}

struct AuthOutcome {
    state: Option<AuthorizedState>,
    method: String,
    surface: Surface,
    scope: Scope,
    required_role: Option<MinRole>,
    policy: MethodPolicy,
    engine_stage: EngineStage,
}

async fn check_engine_gate(vexrs: &Vexrs, outcome: &AuthOutcome) -> Result<(), Status> {
    if !outcome.engine_stage.includes_gate() {
        stage!(vexrs, Stage::EngineGate, StageOutcome::Skip);
        return Ok(());
    }

    let meta = PolicyMeta {
        surface: Some(outcome.surface),
        scope: Some(outcome.scope),
        required_role: outcome.required_role,
    };

    let Some(engine) = vexrs.engine() else {
        stage!(vexrs, Stage::EngineGate, StageOutcome::Fail);
        emit_security_event(
            vexrs,
            SecurityEventArgs {
                decision: Decision::Deny,
                reason_code: Some(ReasonCode::EngineError),
                layer: "engine:gate",
                method: &outcome.method,
                meta,
                state: outcome.state.as_ref(),
                engine: EngineEventMeta::default(),
            },
        );
        return Err(Status::internal("internal error"));
    };

    let Some(state) = outcome.state.as_ref() else {
        stage!(vexrs, Stage::EngineGate, StageOutcome::Fail);
        emit_security_event(
            vexrs,
            SecurityEventArgs {
                decision: Decision::Deny,
                reason_code: Some(ReasonCode::EngineError),
                layer: "engine:gate",
                method: &outcome.method,
                meta,
                state: None,
                engine: EngineEventMeta {
                    policy_hash: engine.policy_hash(),
                    determining: Vec::new(),
                },
            },
        );
        return Err(Status::internal("internal error"));
    };

    let query = EngineQuery::for_gate(
        &outcome.method,
        state.clone(),
        outcome.surface,
        outcome.scope,
        outcome.policy.read_only,
    );

    let decision = engine.decide(&query).await;
    let policy_hash = engine.policy_hash();
    let shadow = engine.enforcement() == EngineEnforcement::Shadow;
    let layer = if shadow {
        "engine:shadow"
    } else {
        "engine:gate"
    };

    match decision {
        Ok(EngineDecision::Allow { determining }) => {
            stage!(vexrs, Stage::EngineGate, StageOutcome::Pass);
            if vexrs.emit_allow_events() {
                emit_security_event(
                    vexrs,
                    SecurityEventArgs {
                        decision: Decision::Allow,
                        reason_code: None,
                        layer,
                        method: &outcome.method,
                        meta,
                        state: Some(state),
                        engine: EngineEventMeta {
                            policy_hash,
                            determining,
                        },
                    },
                );
            }
            Ok(())
        }
        Ok(EngineDecision::Deny { determining }) => {
            emit_security_event(
                vexrs,
                SecurityEventArgs {
                    decision: Decision::Deny,
                    reason_code: Some(ReasonCode::EngineDenied),
                    layer,
                    method: &outcome.method,
                    meta,
                    state: Some(state),
                    engine: EngineEventMeta {
                        policy_hash,
                        determining,
                    },
                },
            );
            if shadow {
                stage!(vexrs, Stage::EngineGate, StageOutcome::Pass);
                Ok(())
            } else {
                stage!(vexrs, Stage::EngineGate, StageOutcome::Fail);
                Err(Status::permission_denied("operação não permitida"))
            }
        }
        Err(_err) => {
            emit_security_event(
                vexrs,
                SecurityEventArgs {
                    decision: Decision::Deny,
                    reason_code: Some(ReasonCode::EngineError),
                    layer,
                    method: &outcome.method,
                    meta,
                    state: Some(state),
                    engine: EngineEventMeta {
                        policy_hash,
                        determining: Vec::new(),
                    },
                },
            );
            if shadow {
                stage!(vexrs, Stage::EngineGate, StageOutcome::Pass);
                Ok(())
            } else {
                stage!(vexrs, Stage::EngineGate, StageOutcome::Fail);
                Err(Status::internal("internal error"))
            }
        }
    }
}

/// Avalia uma requisição contra o modelo de política e os autenticadores configurados.
pub async fn authorize_request(
    vexrs: &Vexrs,
    path: &str,
    headers_map: &HeaderMap,
) -> Result<Option<AuthorizedState>, Status> {
    let outcome = authorize_outcome(vexrs, path, headers_map).await?;
    check_engine_gate(vexrs, &outcome).await?;
    emit_allow(
        vexrs,
        &outcome.method,
        outcome.surface,
        outcome.scope,
        outcome.required_role,
        outcome.state.as_ref(),
    );
    Ok(outcome.state)
}

async fn authorize_outcome(
    vexrs: &Vexrs,
    path: &str,
    headers_map: &HeaderMap,
) -> Result<AuthOutcome, Status> {
    let Some((service_name, method_name)) = parse_grpc_path(path) else {
        return Err(deny(
            vexrs,
            path,
            PolicyMeta::default(),
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    };

    let full_method = format!("{}/{}", service_name, method_name);
    let Some((service, method)) = lookup_method(vexrs, service_name, method_name) else {
        return Err(deny(
            vexrs,
            &full_method,
            PolicyMeta::default(),
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    };

    let (Some(svc_policy), Some(method_policy)) = (&service.policy, &method.policy) else {
        return Err(deny(
            vexrs,
            &full_method,
            PolicyMeta {
                surface: service.policy.as_ref().map(|p| p.surface),
                ..PolicyMeta::default()
            },
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    };

    let surface = svc_policy.surface;
    let scope = if method_policy.scope != Scope::Unspecified {
        method_policy.scope
    } else {
        svc_policy.default_scope
    };
    let engine_stage = effective_engine_stage(method_policy, Some(svc_policy));
    let anon_meta = PolicyMeta {
        surface: Some(surface),
        scope: Some(scope),
        required_role: None,
    };

    if method_policy.auth == Auth::Anonymous {
        stage!(vexrs, Stage::Credential, StageOutcome::Skip);
        if surface == Surface::Internal {
            stage!(vexrs, Stage::Surface, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                anon_meta,
                "policy",
                ReasonCode::SurfaceMismatch,
                Status::permission_denied("acesso negado"),
                None,
            ));
        }
        stage!(vexrs, Stage::Surface, StageOutcome::Pass);
        return Ok(AuthOutcome {
            state: None,
            method: full_method,
            surface,
            scope,
            required_role: None,
            policy: method_policy.clone(),
            engine_stage,
        });
    }

    if method_policy.auth != Auth::Required {
        stage!(vexrs, Stage::Credential, StageOutcome::Fail);
        return Err(deny(
            vexrs,
            &full_method,
            anon_meta,
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            None,
        ));
    }

    let req_role = Some(method_policy.min_role);
    let meta = PolicyMeta {
        surface: Some(surface),
        scope: Some(scope),
        required_role: req_role,
    };

    let auth = match pick_from_headers(vexrs, headers_map) {
        Ok(Some(a)) => {
            stage!(vexrs, Stage::Credential, StageOutcome::Pass);
            a
        }
        Ok(None) => {
            stage!(vexrs, Stage::Credential, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                ReasonCode::Unauthenticated,
                Status::unauthenticated("credencial ausente"),
                None,
            ));
        }
        Err((reason, status)) => {
            stage!(vexrs, Stage::Credential, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                reason,
                status,
                None,
            ));
        }
    };

    let principal = match auth.authenticate(headers_map).await {
        Ok(p) => {
            stage!(vexrs, Stage::Authenticate, StageOutcome::Pass);
            p
        }
        Err(AuthError::Unauthenticated(_)) => {
            stage!(vexrs, Stage::Authenticate, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                ReasonCode::Unauthenticated,
                Status::unauthenticated("credencial inválida"),
                None,
            ));
        }
        Err(AuthError::PermissionDenied(_)) => {
            stage!(vexrs, Stage::Authenticate, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth",
                ReasonCode::NotAMember,
                Status::permission_denied("acesso negado"),
                None,
            ));
        }
        Err(AuthError::Unavailable(_)) => {
            stage!(vexrs, Stage::Authenticate, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "auth:store_error",
                ReasonCode::StoreUnavailable,
                Status::unavailable("serviço temporariamente indisponível"),
                None,
            ));
        }
    };

    if principal.kind == CredentialKind::ApiKey {
        if method_policy.api_key != ApiKeyAccess::Allowed {
            stage!(vexrs, Stage::ApiKey, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "policy",
                ReasonCode::ApiKeyDenied,
                Status::permission_denied("API key não permitida neste método"),
                None,
            ));
        }
        stage!(vexrs, Stage::ApiKey, StageOutcome::Pass);
    } else {
        stage!(vexrs, Stage::ApiKey, StageOutcome::Skip);
    }

    let requested_ctx = match parse_requested_context(headers_map, scope) {
        Ok(c) => {
            stage!(vexrs, Stage::Context, StageOutcome::Pass);
            c
        }
        Err((reason, status)) => {
            stage!(vexrs, Stage::Context, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "context",
                reason,
                status,
                None,
            ));
        }
    };

    let state = match vexrs.resolver().resolve(&principal, &requested_ctx).await {
        Ok(s) => {
            stage!(vexrs, Stage::Membership, StageOutcome::Pass);
            s
        }
        Err(AuthError::Unauthenticated(_)) => {
            stage!(vexrs, Stage::Membership, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "context",
                ReasonCode::Unauthenticated,
                Status::unauthenticated("credencial inválida"),
                None,
            ));
        }
        Err(AuthError::PermissionDenied(_)) => {
            stage!(vexrs, Stage::Membership, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "context",
                ReasonCode::NotAMember,
                Status::permission_denied("acesso negado"),
                None,
            ));
        }
        Err(AuthError::Unavailable(_)) => {
            stage!(vexrs, Stage::Membership, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "context:role_cache",
                ReasonCode::StoreUnavailable,
                Status::unavailable("serviço temporariamente indisponível"),
                None,
            ));
        }
    };

    let state_role = match state_matches_scope_and_surface(&state, surface, scope) {
        Ok(r) => {
            stage!(vexrs, Stage::Surface, StageOutcome::Pass);
            r
        }
        Err(reason) => {
            stage!(vexrs, Stage::Surface, StageOutcome::Fail);
            return Err(deny(
                vexrs,
                &full_method,
                meta,
                "policy",
                reason,
                Status::permission_denied("escopo ou superfície incompatível"),
                Some(&state),
            ));
        }
    };

    let Some(required_role) = to_core_role(method_policy.min_role) else {
        stage!(vexrs, Stage::Role, StageOutcome::Fail);
        return Err(deny(
            vexrs,
            &full_method,
            meta,
            "policy",
            ReasonCode::PolicyMissing,
            Status::permission_denied("acesso negado"),
            Some(&state),
        ));
    };

    if surface == Surface::Admin && state_role != Role::PlatformAdmin {
        stage!(vexrs, Stage::Role, StageOutcome::Fail);
        return Err(deny(
            vexrs,
            &full_method,
            meta,
            "policy",
            ReasonCode::InsufficientRole,
            Status::permission_denied("papel insuficiente"),
            Some(&state),
        ));
    }

    if !state_role.satisfies(required_role) {
        stage!(vexrs, Stage::Role, StageOutcome::Fail);
        return Err(deny(
            vexrs,
            &full_method,
            meta,
            "policy",
            ReasonCode::InsufficientRole,
            Status::permission_denied("papel insuficiente"),
            Some(&state),
        ));
    }
    stage!(vexrs, Stage::Role, StageOutcome::Pass);

    Ok(AuthOutcome {
        state: Some(state),
        method: full_method,
        surface,
        scope,
        required_role: req_role,
        policy: method_policy.clone(),
        engine_stage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tonic::Code;
    use vexrs_core::{Actor, OrganizationId, TenantId, UserId};
    use vexrs_policy::{demo, MethodPolicy, PolicyModel, ServicePolicy};

    use crate::auth::{Authenticator, BoxFuture, ContextResolver, Principal};
    use crate::events::SecurityEventSink;
    use crate::request::RequestExt;
    use crate::testutil::FakeAuthenticator;

    struct CollectingSink(Arc<Mutex<Vec<SecurityEvent>>>);

    impl SecurityEventSink for CollectingSink {
        fn emit(&self, event: &SecurityEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    struct SecretAwareBearerAuth;

    impl Authenticator for SecretAwareBearerAuth {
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
                match raw.as_str() {
                    "Bearer tok_member" => Ok(Principal {
                        kind: CredentialKind::Bearer,
                        subject: "usr_member".to_string(),
                        role: None,
                    }),
                    "Bearer tok_admin" => Ok(Principal {
                        kind: CredentialKind::Bearer,
                        subject: "usr_admin".to_string(),
                        role: None,
                    }),
                    _ => Err(AuthError::Unauthenticated("token inválido".to_string())),
                }
            })
        }
    }

    struct TestResolver;

    impl ContextResolver for TestResolver {
        fn resolve<'a>(
            &'a self,
            principal: &'a Principal,
            context: &'a RequestedContext,
        ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
            Box::pin(async move {
                if context.organization == "org_other" {
                    return Err(AuthError::PermissionDenied("não pertence".to_string()));
                }
                let role = if principal.subject == "usr_admin" {
                    Role::Admin
                } else {
                    Role::Member
                };
                let actor = match principal.kind {
                    CredentialKind::ApiKey => Actor::ApiKey {
                        id: "key_1".to_string(),
                    },
                    _ => Actor::User(UserId::from_proto(&principal.subject).unwrap()),
                };
                Ok(AuthorizedState::Tenant {
                    tenant: TenantId::from_proto(context.tenant.as_deref().unwrap_or("ten_1"))
                        .unwrap(),
                    organization: OrganizationId::from_proto(&context.organization).unwrap(),
                    actor,
                    role,
                })
            })
        }
    }

    fn model_with_internal() -> PolicyModel {
        let mut model = demo::valid_model();
        model.services.push(ServiceInfo {
            package: "app.internal.jobs.v1".to_string(),
            name: "JobService".to_string(),
            policy: Some(ServicePolicy {
                surface: Surface::Internal,
                default_scope: Scope::Tenant,
                ..ServicePolicy::default()
            }),
            methods: vec![MethodInfo {
                name: "Run".to_string(),
                policy: Some(MethodPolicy {
                    auth: Auth::Required,
                    scope: Scope::Tenant,
                    min_role: MinRole::Member,
                    api_key: ApiKeyAccess::Denied,
                    idempotent: false,
                    rate: None,
                    read_only: false,
                    ..MethodPolicy::default()
                }),
                request_fields: vec![],
                ..MethodInfo::default()
            }],
        });
        model
    }

    fn build_gate(emit_allow: bool) -> (Arc<Vexrs>, Arc<Mutex<Vec<SecurityEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let vexrs = Vexrs::builder()
            .policy_model(model_with_internal())
            .authenticator(SecretAwareBearerAuth)
            .authenticator(FakeAuthenticator::new(
                CredentialKind::ApiKey,
                headers::API_KEY,
            ))
            .context_resolver(TestResolver)
            .event_sink(CollectingSink(events.clone()))
            .emit_allow_events(emit_allow)
            .build()
            .expect("modelo válido deve subir");
        (Arc::new(vexrs), events)
    }

    #[derive(Clone)]
    struct EchoHandler;

    impl Service<Request<tonic::body::Body>> for EchoHandler {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Response<tonic::body::Body>, Infallible>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
            let tonic_req = tonic::Request::from_http(req);
            let tenant = tonic_req.tenant().unwrap();
            assert_eq!(tenant.as_str(), "ten_1");
            std::future::ready(Ok(Response::new(tonic::body::Body::empty())))
        }
    }

    #[tokio::test]
    async fn c001_protected_method_without_credential_is_unauthenticated() {
        let (vexrs, events) = build_gate(false);
        let headers = HeaderMap::new();
        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/ListNotes", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        let ev = events.lock().unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].decision, Decision::Deny);
        assert_eq!(ev[0].reason_code, Some(ReasonCode::Unauthenticated));
    }

    #[tokio::test]
    async fn c003_non_member_context_returns_permission_denied() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_other/ten_1".parse().unwrap());

        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/ListNotes", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::NotAMember));
        assert_ne!(ev[0].actor_id.as_deref(), Some("Bearer tok_member"));
    }

    #[tokio::test]
    async fn c005_api_key_on_denied_method_returns_permission_denied() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert(headers::API_KEY, "secret_key_value".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let err = authorize_request(
            &vexrs,
            "/app.api.notes.v1.NotesService/DeleteNote",
            &headers,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::ApiKeyDenied));
        let serialized = format!("{:?}", ev[0]);
        assert!(!serialized.contains("secret_key_value"));
    }

    #[tokio::test]
    async fn c006_insufficient_role_returns_permission_denied() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let err = authorize_request(
            &vexrs,
            "/app.api.notes.v1.NotesService/DeleteNote",
            &headers,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::InsufficientRole));
        assert_eq!(ev[0].required_role, Some(MinRole::AdminRole));
    }

    #[tokio::test]
    async fn c009_two_credentials_in_strict_mode_is_unauthenticated_with_conflict() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::API_KEY, "k_1".parse().unwrap());

        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/ListNotes", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::CredentialConflict));
    }

    #[tokio::test]
    async fn c010_internal_surface_rejects_user_credential() {
        let (vexrs, events) = build_gate(false);
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer tok_member".parse().unwrap());
        headers.insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let err = authorize_request(&vexrs, "/app.internal.jobs.v1.JobService/Run", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let ev = events.lock().unwrap();
        assert_eq!(ev[0].reason_code, Some(ReasonCode::SurfaceMismatch));
    }

    #[tokio::test]
    async fn unknown_method_is_denied_with_policy_missing() {
        let (vexrs, events) = build_gate(false);
        let headers = HeaderMap::new();
        let err = authorize_request(&vexrs, "/app.api.notes.v1.NotesService/Unknown", &headers)
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        assert_eq!(
            events.lock().unwrap()[0].reason_code,
            Some(ReasonCode::PolicyMissing)
        );
    }

    #[tokio::test]
    async fn anonymous_method_passes_without_credentials() {
        let (vexrs, events) = build_gate(true);
        let headers = HeaderMap::new();
        let res = authorize_request(
            &vexrs,
            "/app.api.status.v1.StatusService/GetStatus",
            &headers,
        )
        .await
        .unwrap();
        assert!(res.is_none());
        assert_eq!(events.lock().unwrap()[0].decision, Decision::Allow);
    }

    #[tokio::test]
    async fn gate_layer_injects_authorized_state_for_handler() {
        let (vexrs, events) = build_gate(true);
        let mut svc = VexrsGateLayer::new(vexrs).layer(EchoHandler);

        let mut req = Request::new(tonic::body::Body::empty());
        *req.uri_mut() = "/app.api.notes.v1.NotesService/DeleteNote".parse().unwrap();
        req.headers_mut()
            .insert("authorization", "Bearer tok_admin".parse().unwrap());
        req.headers_mut()
            .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());

        let resp = svc.call(req).await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);

        let ev = events.lock().unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].decision, Decision::Allow);
        assert_eq!(ev[0].actor_id.as_deref(), Some("usr_admin"));
        assert_eq!(ev[0].tenant_id.as_deref(), Some("ten_1"));
    }

    #[derive(Clone)]
    struct CountingHandler {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Service<Request<tonic::body::Body>> for CountingHandler {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Response<tonic::body::Body>, Infallible>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: Request<tonic::body::Body>) -> Self::Future {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let body = tonic::body::Body::new(BufferedGrpcBody {
                data: Some(Bytes::from(format!("call-{}", n))),
                trailers: None,
            });
            std::future::ready(Ok(Response::builder()
                .status(StatusCode::OK)
                .header("grpc-status", "0")
                .body(body)
                .unwrap()))
        }
    }

    fn make_req(
        path: &str,
        token: &str,
        ctx: &str,
        idem: Option<&str>,
    ) -> Request<tonic::body::Body> {
        let mut req = Request::new(tonic::body::Body::empty());
        *req.uri_mut() = path.parse().unwrap();
        req.headers_mut()
            .insert("authorization", token.parse().unwrap());
        req.headers_mut()
            .insert(headers::CONTEXT, ctx.parse().unwrap());
        if let Some(k) = idem {
            req.headers_mut()
                .insert(headers::IDEMPOTENCY_KEY, k.parse().unwrap());
        }
        req
    }

    #[tokio::test]
    async fn c007_idempotency_replays_once_and_isolates_tenants() {
        let (vexrs, _) = build_gate(false);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: calls.clone(),
        });

        // 1a chamada no tenant ten_1
        let r1 = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("0123456789ab"),
            ))
            .await
            .unwrap();
        assert!(r1.headers().get(headers::IDEMPOTENT_REPLAY).is_none());
        let b1 = r1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b1.as_ref(), b"call-1");

        // 2a chamada idêntica no mesmo tenant: replay sem executar o handler
        let r2 = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("0123456789ab"),
            ))
            .await
            .unwrap();
        assert_eq!(
            r2.headers().get(headers::IDEMPOTENT_REPLAY).unwrap(),
            "true"
        );
        let b2 = r2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b2.as_ref(), b"call-1");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 3a chamada com mesma chave mas outro tenant: executa normalmente
        let r3 = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_2",
                Some("0123456789ab"),
            ))
            .await
            .unwrap();
        assert!(r3.headers().get(headers::IDEMPOTENT_REPLAY).is_none());
        let b3 = r3.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b3.as_ref(), b"call-2");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn c007_inflight_duplicate_returns_aborted_with_retry_after() {
        let (vexrs, events) = build_gate(false);
        let key = IdempotencyKey::from_state(
            "app.api.notes.v1.NotesService/CreateNote",
            "0123456789ab",
            Some(&AuthorizedState::Tenant {
                tenant: TenantId::from_proto("ten_1").unwrap(),
                organization: OrganizationId::from_proto("org_1").unwrap(),
                actor: Actor::User(UserId::from_proto("usr_member").unwrap()),
                role: Role::Member,
            }),
        );
        assert!(matches!(
            vexrs.idempotency_store().acquire(&key).await.unwrap(),
            IdempotencyLookup::Acquired(_)
        ));

        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let resp = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("0123456789ab"),
            ))
            .await
            .unwrap();

        assert_eq!(resp.headers().get("grpc-status").unwrap(), "10"); // Aborted
        assert_eq!(resp.headers().get(headers::RETRY_AFTER).unwrap(), "1");
        assert_eq!(
            events.lock().unwrap().last().unwrap().reason_code,
            Some(ReasonCode::IdempotencyConflict)
        );
    }

    #[tokio::test]
    async fn invalid_idempotency_key_returns_invalid_argument() {
        let (vexrs, _) = build_gate(false);
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let resp = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("short"),
            ))
            .await
            .unwrap();
        assert_eq!(resp.headers().get("grpc-status").unwrap(), "3"); // InvalidArgument
    }

    #[tokio::test]
    async fn c008_rate_limit_exceeded_returns_resource_exhausted_with_retry_after() {
        let mut model = demo::valid_model();
        // StatusService::GetStatus no demo tem 60/60s; reduzimos para 2/60s no teste
        model.services[1].methods[0].policy.as_mut().unwrap().rate =
            Some(vexrs_policy::RateLimit {
                requests: 2,
                per_seconds: 60,
                key: vexrs_policy::RateKey::ByIp,
            });
        let events = Arc::new(Mutex::new(Vec::new()));
        let vexrs = Arc::new(
            Vexrs::builder()
                .policy_model(model)
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .event_sink(CollectingSink(events.clone()))
                .build()
                .unwrap(),
        );
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler { calls });

        for _ in 0..2 {
            let mut req = Request::new(tonic::body::Body::empty());
            *req.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
                .parse()
                .unwrap();
            req.extensions_mut()
                .insert(PeerAddr("203.0.113.10:12345".parse().unwrap()));
            let resp = svc.call(req).await.unwrap();
            assert_eq!(resp.headers().get("grpc-status").unwrap(), "0");
        }

        let mut req3 = Request::new(tonic::body::Body::empty());
        *req3.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
            .parse()
            .unwrap();
        req3.extensions_mut()
            .insert(PeerAddr("203.0.113.10:12345".parse().unwrap()));
        let resp3 = svc.call(req3).await.unwrap();

        assert_eq!(resp3.headers().get("grpc-status").unwrap(), "8"); // ResourceExhausted
        assert!(resp3.headers().get(headers::RETRY_AFTER).is_some());
        assert_eq!(
            events.lock().unwrap().last().unwrap().reason_code,
            Some(ReasonCode::RateLimited)
        );
    }

    #[tokio::test]
    async fn protocol_version_allows_absent_or_v1_and_rejects_incompatible() {
        let vexrs = Arc::new(
            Vexrs::builder()
                .policy_model(demo::valid_model())
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .build()
                .unwrap(),
        );
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler { calls });

        // Sem header x-vexrs-version -> aceito como v1 e resposta devolve x-vexrs-version: 1.
        let mut req_no_ver = Request::new(tonic::body::Body::empty());
        *req_no_ver.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
            .parse()
            .unwrap();
        req_no_ver
            .extensions_mut()
            .insert(PeerAddr("127.0.0.1:12345".parse().unwrap()));
        let resp_ok = svc.call(req_no_ver).await.unwrap();
        assert_eq!(resp_ok.headers().get("grpc-status").unwrap(), "0");
        assert_eq!(resp_ok.headers().get(headers::VERSION).unwrap(), "1");

        // Versão incompatível -> FailedPrecondition (9) e resposta informa versão suportada.
        let mut req_bad = Request::new(tonic::body::Body::empty());
        *req_bad.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
            .parse()
            .unwrap();
        req_bad
            .headers_mut()
            .insert(headers::VERSION, "99".parse().unwrap());
        let resp_bad = svc.call(req_bad).await.unwrap();
        assert_eq!(resp_bad.headers().get("grpc-status").unwrap(), "9");
        assert_eq!(resp_bad.headers().get(headers::VERSION).unwrap(), "1");
    }

    #[derive(Clone)]
    enum MockEngineMode {
        Allow(Vec<String>),
        Deny(Vec<String>),
        Error(String),
    }

    struct MockEngine {
        mode: Arc<Mutex<MockEngineMode>>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        enforcement: EngineEnforcement,
        hash: String,
    }

    impl crate::engine::AuthorizationEngine for MockEngine {
        fn decide<'a>(
            &'a self,
            _query: &'a EngineQuery,
        ) -> BoxFuture<'a, Result<EngineDecision, crate::engine::EngineError>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mode = self.mode.lock().unwrap().clone();
            Box::pin(async move {
                match mode {
                    MockEngineMode::Allow(determining) => Ok(EngineDecision::Allow { determining }),
                    MockEngineMode::Deny(determining) => Ok(EngineDecision::Deny { determining }),
                    MockEngineMode::Error(msg) => Err(crate::engine::EngineError::new(msg)),
                }
            })
        }

        fn verify(&self, _model: &PolicyModel) -> Result<(), Vec<vexrs_policy::Violation>> {
            Ok(())
        }

        fn policy_hash(&self) -> Option<String> {
            Some(self.hash.clone())
        }

        fn enforcement(&self) -> EngineEnforcement {
            self.enforcement
        }
    }

    fn model_with_gate_engine() -> PolicyModel {
        let mut model = demo::valid_model();
        model.services[0]
            .policy
            .as_mut()
            .unwrap()
            .default_engine_stage = EngineStage::Off;
        // NotesService/CreateNote: idempotent = true, api_key = Allowed, min_role = Member, engine = GATE
        model.services[0].methods[1].policy.as_mut().unwrap().engine =
            Some(vexrs_policy::EnginePolicy {
                stage: EngineStage::Gate,
                resource_type: String::new(),
            });
        // NotesService/DeleteNote: api_key = Denied, min_role = AdminRole, engine = GATE
        model.services[0].methods[2].policy.as_mut().unwrap().engine =
            Some(vexrs_policy::EnginePolicy {
                stage: EngineStage::Gate,
                resource_type: String::new(),
            });
        model
    }

    struct TestEngineHarness {
        vexrs: Arc<Vexrs>,
        events: Arc<Mutex<Vec<SecurityEvent>>>,
        mode: Arc<Mutex<MockEngineMode>>,
        engine_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    fn build_gate_with_engine(
        mode: MockEngineMode,
        enforcement: EngineEnforcement,
        emit_allow: bool,
    ) -> TestEngineHarness {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mode_state = Arc::new(Mutex::new(mode));
        let engine_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let engine = MockEngine {
            mode: mode_state.clone(),
            calls: engine_calls.clone(),
            enforcement,
            hash: "deadbeef1234".to_string(),
        };
        let vexrs = Vexrs::builder()
            .policy_model(model_with_gate_engine())
            .authenticator(SecretAwareBearerAuth)
            .authenticator(FakeAuthenticator::new(
                CredentialKind::ApiKey,
                headers::API_KEY,
            ))
            .context_resolver(TestResolver)
            .event_sink(CollectingSink(events.clone()))
            .emit_allow_events(emit_allow)
            .engine(engine)
            .build()
            .unwrap();
        TestEngineHarness {
            vexrs: Arc::new(vexrs),
            events,
            mode: mode_state,
            engine_calls,
        }
    }

    #[tokio::test]
    async fn stage_7b_allows_denies_errors_and_skips_on_static_deny() {
        // 1) Allow: consulta motor e propaga ao handler, registrando hash/políticas determinantes.
        let TestEngineHarness {
            vexrs,
            events,
            mode,
            engine_calls,
        } = build_gate_with_engine(
            MockEngineMode::Allow(vec!["notes.create.plan-ok".to_string()]),
            EngineEnforcement::Enforce,
            true,
        );
        let handler_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: handler_calls.clone(),
        });

        let mut req = Request::new(tonic::body::Body::empty());
        *req.uri_mut() = "/app.api.notes.v1.NotesService/CreateNote".parse().unwrap();
        req.headers_mut()
            .insert("authorization", "Bearer tok_member".parse().unwrap());
        req.headers_mut()
            .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
        let resp = svc.call(req).await.unwrap();
        assert_eq!(resp.headers().get("grpc-status").unwrap(), "0");
        assert_eq!(handler_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let gate_ev = events
            .lock()
            .unwrap()
            .iter()
            .find(|e| e.layer == "engine:gate")
            .cloned()
            .unwrap();
        assert_eq!(gate_ev.decision, Decision::Allow);
        assert_eq!(gate_ev.engine_policy_hash.as_deref(), Some("deadbeef1234"));
        assert_eq!(
            gate_ev.engine_determining_policies,
            vec!["notes.create.plan-ok".to_string()]
        );

        // 2) C-012: gate estático nega (member em DeleteNote) -> motor NÃO é consultado.
        let before_engine = engine_calls.load(std::sync::atomic::Ordering::SeqCst);
        let mut req_static_deny = Request::new(tonic::body::Body::empty());
        *req_static_deny.uri_mut() = "/app.api.notes.v1.NotesService/DeleteNote".parse().unwrap();
        req_static_deny
            .headers_mut()
            .insert("authorization", "Bearer tok_member".parse().unwrap());
        req_static_deny
            .headers_mut()
            .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
        let resp_static = svc.call(req_static_deny).await.unwrap();
        assert_eq!(resp_static.headers().get("grpc-status").unwrap(), "7"); // PermissionDenied
        assert_eq!(
            engine_calls.load(std::sync::atomic::Ordering::SeqCst),
            before_engine
        );

        // 3) C-011 / C-019: motor nega -> PermissionDenied, mensagem literal fixa, sem vazar @id.
        *mode.lock().unwrap() = MockEngineMode::Deny(vec!["secret.policy.id".to_string()]);
        events.lock().unwrap().clear();
        let mut req_deny = Request::new(tonic::body::Body::empty());
        *req_deny.uri_mut() = "/app.api.notes.v1.NotesService/CreateNote".parse().unwrap();
        req_deny
            .headers_mut()
            .insert("authorization", "Bearer tok_member".parse().unwrap());
        req_deny
            .headers_mut()
            .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
        let resp_deny = svc.call(req_deny).await.unwrap();
        assert_eq!(resp_deny.headers().get("grpc-status").unwrap(), "7");
        let msg_deny = resp_deny
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(!msg_deny.contains("secret.policy.id"));
        let deny_ev = events.lock().unwrap().last().cloned().unwrap();
        assert_eq!(deny_ev.reason_code, Some(ReasonCode::EngineDenied));
        assert_eq!(deny_ev.layer, "engine:gate");
        assert_eq!(
            deny_ev.engine_determining_policies,
            vec!["secret.policy.id".to_string()]
        );

        // 4) Erro do motor -> falha fechada (Internal), mensagem fixa sem detalhes internos.
        *mode.lock().unwrap() =
            MockEngineMode::Error("SECRET_INTERNAL_CEDAR_DIAGNOSTIC".to_string());
        events.lock().unwrap().clear();
        let mut req_err = Request::new(tonic::body::Body::empty());
        *req_err.uri_mut() = "/app.api.notes.v1.NotesService/CreateNote".parse().unwrap();
        req_err
            .headers_mut()
            .insert("authorization", "Bearer tok_member".parse().unwrap());
        req_err
            .headers_mut()
            .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
        let resp_err = svc.call(req_err).await.unwrap();
        assert_eq!(resp_err.headers().get("grpc-status").unwrap(), "13"); // Internal
        let msg_err = resp_err
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(msg_err, "internal%20error");
        let err_ev = events.lock().unwrap().last().cloned().unwrap();
        assert_eq!(err_ev.reason_code, Some(ReasonCode::EngineError));
        assert!(err_ev.engine_determining_policies.is_empty());
    }

    #[tokio::test]
    async fn stage_7b_idempotency_replay_reconsults_gate_and_denies_after_policy_change() {
        // C-016: replay idempotente passa de novo pelo estágio 7b.
        let TestEngineHarness {
            vexrs,
            mode,
            engine_calls,
            ..
        } = build_gate_with_engine(
            MockEngineMode::Allow(vec!["notes.create.allow".to_string()]),
            EngineEnforcement::Enforce,
            false,
        );
        let handler_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: handler_calls.clone(),
        });

        let make_idem_req = || {
            let mut req = Request::new(tonic::body::Body::empty());
            *req.uri_mut() = "/app.api.notes.v1.NotesService/CreateNote".parse().unwrap();
            req.headers_mut()
                .insert("authorization", "Bearer tok_member".parse().unwrap());
            req.headers_mut()
                .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
            req.headers_mut()
                .insert(headers::IDEMPOTENCY_KEY, "idem-key-12345".parse().unwrap());
            req
        };

        let first = svc.call(make_idem_req()).await.unwrap();
        assert_eq!(first.headers().get("grpc-status").unwrap(), "0");
        assert_eq!(handler_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Política passa a negar -> replay precisa ser reavaliado no 7b e negado.
        *mode.lock().unwrap() = MockEngineMode::Deny(vec!["notes.create.revoked".to_string()]);
        let replay = svc.call(make_idem_req()).await.unwrap();
        assert_eq!(replay.headers().get("grpc-status").unwrap(), "7"); // PermissionDenied
        assert_eq!(handler_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn stage_7b_shadow_mode_emits_shadow_event_without_blocking() {
        let TestEngineHarness {
            vexrs,
            events,
            engine_calls,
            ..
        } = build_gate_with_engine(
            MockEngineMode::Deny(vec!["notes.create.would-deny".to_string()]),
            EngineEnforcement::Shadow,
            false,
        );
        let handler_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: handler_calls.clone(),
        });

        let mut req = Request::new(tonic::body::Body::empty());
        *req.uri_mut() = "/app.api.notes.v1.NotesService/CreateNote".parse().unwrap();
        req.headers_mut()
            .insert("authorization", "Bearer tok_member".parse().unwrap());
        req.headers_mut()
            .insert(headers::CONTEXT, "org_1/ten_1".parse().unwrap());
        let resp = svc.call(req).await.unwrap();

        assert_eq!(resp.headers().get("grpc-status").unwrap(), "0");
        assert_eq!(handler_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(engine_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let ev = events.lock().unwrap().last().cloned().unwrap();
        assert_eq!(ev.layer, "engine:shadow");
        assert_eq!(ev.decision, Decision::Deny);
        assert_eq!(ev.reason_code, Some(ReasonCode::EngineDenied));
        assert_eq!(
            ev.engine_determining_policies,
            vec!["notes.create.would-deny".to_string()]
        );
    }

    #[tokio::test]
    async fn cancelled_idempotent_request_releases_inflight_key() {
        #[derive(Clone)]
        struct SlowThenFastHandler {
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl Service<Request<tonic::body::Body>> for SlowThenFastHandler {
            type Response = Response<tonic::body::Body>;
            type Error = Infallible;
            type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _req: Request<tonic::body::Body>) -> Self::Future {
                let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async move {
                    if n == 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header("grpc-status", "0")
                        .body(tonic::body::Body::empty())
                        .unwrap())
                })
            }
        }

        let (vexrs, _) = build_gate(false);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(SlowThenFastHandler {
            calls: calls.clone(),
        });

        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            svc.call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("cancel-key-0001"),
            )),
        )
        .await;
        assert!(timed_out.is_err(), "primeira chamada deve expirar no teste");
        tokio::task::yield_now().await;

        let retry = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("cancel-key-0001"),
            ))
            .await
            .unwrap();
        assert_eq!(
            retry.headers().get("grpc-status").unwrap(),
            "0",
            "chave não deve ficar presa em InFlight após cancelamento"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn by_ip_ignores_spoofed_x_forwarded_for_and_fails_closed_without_ip_source() {
        let mut model = demo::valid_model();
        model.services[1].methods[0].policy.as_mut().unwrap().rate =
            Some(vexrs_policy::RateLimit {
                requests: 2,
                per_seconds: 60,
                key: vexrs_policy::RateKey::ByIp,
            });
        let events = Arc::new(Mutex::new(Vec::new()));
        let vexrs = Arc::new(
            Vexrs::builder()
                .policy_model(model)
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .event_sink(CollectingSink(events.clone()))
                .build()
                .unwrap(),
        );
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: calls.clone(),
        });

        let mut req = Request::new(tonic::body::Body::empty());
        *req.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
            .parse()
            .unwrap();
        req.headers_mut()
            .insert("x-forwarded-for", "203.0.113.10".parse().unwrap());
        let resp = svc.call(req).await.unwrap();
        assert_ne!(
            resp.headers().get("grpc-status").unwrap(),
            "0",
            "BY_IP sem remote_addr nem trusted_proxies não pode aceitar x-forwarded-for falsificável"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(
            !events.lock().unwrap().is_empty(),
            "deve emitir SecurityEvent ao falhar fechado por ausência de IP"
        );
        assert_eq!(
            events.lock().unwrap().last().unwrap().reason_code,
            Some(ReasonCode::ClientIpUnavailable)
        );
    }

    #[tokio::test]
    async fn by_ip_ignores_spoofed_xff_with_remote_addr_and_respects_trusted_proxies() {
        use crate::rate_limit::TrustedProxies;

        let mut model = demo::valid_model();
        model.services[1].methods[0].policy.as_mut().unwrap().rate =
            Some(vexrs_policy::RateLimit {
                requests: 1,
                per_seconds: 60,
                key: vexrs_policy::RateKey::ByIp,
            });

        // 1) Sem trusted_proxies: cliente tenta trocar X-Forwarded-For, mas cai no mesmo remote_addr.
        let vexrs_direct = Arc::new(
            Vexrs::builder()
                .policy_model(model.clone())
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .build()
                .unwrap(),
        );
        let mut svc_direct = VexrsGateLayer::new(vexrs_direct).layer(CountingHandler {
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });

        let make_direct = |xff: &str| {
            let mut req = Request::new(tonic::body::Body::empty());
            *req.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
                .parse()
                .unwrap();
            req.extensions_mut()
                .insert(PeerAddr("198.51.100.50:4000".parse().unwrap()));
            req.headers_mut()
                .insert("x-forwarded-for", xff.parse().unwrap());
            req
        };
        assert_eq!(
            svc_direct
                .call(make_direct("1.1.1.1"))
                .await
                .unwrap()
                .headers()
                .get("grpc-status")
                .unwrap(),
            "0"
        );
        assert_eq!(
            svc_direct
                .call(make_direct("2.2.2.2"))
                .await
                .unwrap()
                .headers()
                .get("grpc-status")
                .unwrap(),
            "8",
            "spoof de X-Forwarded-For não pode contornar o limite de remote_addr"
        );

        // 2) Com TrustedProxies::Cidrs: lê da direita para a esquerda pulando proxies confiáveis.
        let vexrs_proxy = Arc::new(
            Vexrs::builder()
                .policy_model(model)
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .trusted_proxies(TrustedProxies::cidrs(["10.0.0.0/8".parse().unwrap()]))
                .build()
                .unwrap(),
        );
        let mut svc_proxy = VexrsGateLayer::new(vexrs_proxy).layer(CountingHandler {
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });

        let make_proxied = |xff: &str| {
            let mut req = Request::new(tonic::body::Body::empty());
            *req.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
                .parse()
                .unwrap();
            req.extensions_mut()
                .insert(PeerAddr("10.0.0.5:4000".parse().unwrap()));
            req.headers_mut()
                .insert("x-forwarded-for", xff.parse().unwrap());
            req
        };
        // Cliente real 203.0.113.8 forjou "9.9.9.9" à esquerda; proxy confiável 10.0.0.9 está à direita.
        assert_eq!(
            svc_proxy
                .call(make_proxied("9.9.9.9, 203.0.113.8, 10.0.0.9"))
                .await
                .unwrap()
                .headers()
                .get("grpc-status")
                .unwrap(),
            "0"
        );
        assert_eq!(
            svc_proxy
                .call(make_proxied("8.8.8.8, 203.0.113.8, 10.0.0.9"))
                .await
                .unwrap()
                .headers()
                .get("grpc-status")
                .unwrap(),
            "8",
            "mesmo cliente real (203.0.113.8) não pode driblar limite alterando o 1º item de XFF"
        );
    }

    #[tokio::test]
    async fn store_errors_respect_fail_closed_and_fail_open_policies() {
        use crate::idempotency::IdempotencyStore;
        use crate::rate_limit::RateLimiter;
        use crate::store::StoreError;

        struct FailingIdem;
        impl IdempotencyStore for FailingIdem {
            fn is_shared(&self) -> bool {
                true
            }
            fn acquire<'a>(
                &'a self,
                _key: &'a IdempotencyKey,
            ) -> BoxFuture<'a, Result<IdempotencyLookup, StoreError>> {
                Box::pin(async { Err(StoreError::new("redis timeout")) })
            }
            fn complete<'a>(
                &'a self,
                _key: &'a IdempotencyKey,
                _token: &'a OwnershipToken,
                _response: CachedResponse,
            ) -> BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Err(StoreError::new("redis timeout")) })
            }
            fn release<'a>(
                &'a self,
                _key: &'a IdempotencyKey,
                _token: &'a OwnershipToken,
            ) -> BoxFuture<'a, Result<(), StoreError>> {
                Box::pin(async { Err(StoreError::new("redis timeout")) })
            }
        }

        struct FailingRate;
        impl RateLimiter for FailingRate {
            fn is_shared(&self) -> bool {
                true
            }
            fn check_and_record<'a>(
                &'a self,
                _bucket_key: &'a str,
                _limit: &'a vexrs_policy::RateLimit,
            ) -> BoxFuture<'a, Result<RateLimitDecision, StoreError>> {
                Box::pin(async { Err(StoreError::new("redis timeout")) })
            }
        }

        let mut model = demo::valid_model();
        model.services[1].methods[0].policy.as_mut().unwrap().rate =
            Some(vexrs_policy::RateLimit {
                requests: 5,
                per_seconds: 60,
                key: vexrs_policy::RateKey::ByIp,
            });

        // 1) FailClosed (padrão): erro no store devolve Unavailable (14) e emite StoreUnavailable.
        let events_closed = Arc::new(Mutex::new(Vec::new()));
        let vexrs_closed = Arc::new(
            Vexrs::builder()
                .policy_model(model.clone())
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .event_sink(CollectingSink(events_closed.clone()))
                .idempotency_store(FailingIdem)
                .rate_limiter(FailingRate)
                .build()
                .unwrap(),
        );
        let calls_closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc_closed = VexrsGateLayer::new(vexrs_closed).layer(CountingHandler {
            calls: calls_closed.clone(),
        });

        let mut rate_req = Request::new(tonic::body::Body::empty());
        *rate_req.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
            .parse()
            .unwrap();
        rate_req
            .extensions_mut()
            .insert(PeerAddr("127.0.0.1:1234".parse().unwrap()));
        let rate_resp = svc_closed.call(rate_req).await.unwrap();
        assert_eq!(rate_resp.headers().get("grpc-status").unwrap(), "14"); // Unavailable
        assert_eq!(
            events_closed.lock().unwrap().last().unwrap().reason_code,
            Some(ReasonCode::StoreUnavailable)
        );

        let idem_resp = svc_closed
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("idem-fail-closed-1"),
            ))
            .await
            .unwrap();
        assert_eq!(idem_resp.headers().get("grpc-status").unwrap(), "14"); // Unavailable
        assert_eq!(calls_closed.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2) FailOpen: erro no store emite evento, mas permite prosseguir.
        let events_open = Arc::new(Mutex::new(Vec::new()));
        let vexrs_open = Arc::new(
            Vexrs::builder()
                .policy_model(model)
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .event_sink(CollectingSink(events_open.clone()))
                .idempotency_store(FailingIdem)
                .rate_limiter(FailingRate)
                .store_failure_policy(StoreFailurePolicy::FailOpen)
                .build()
                .unwrap(),
        );
        let calls_open = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc_open = VexrsGateLayer::new(vexrs_open).layer(CountingHandler {
            calls: calls_open.clone(),
        });

        let mut rate_req2 = Request::new(tonic::body::Body::empty());
        *rate_req2.uri_mut() = "/app.api.status.v1.StatusService/GetStatus"
            .parse()
            .unwrap();
        rate_req2
            .extensions_mut()
            .insert(PeerAddr("127.0.0.1:1234".parse().unwrap()));
        let rate_resp2 = svc_open.call(rate_req2).await.unwrap();
        assert_eq!(rate_resp2.headers().get("grpc-status").unwrap(), "0");

        let idem_resp2 = svc_open
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("idem-fail-open-1"),
            ))
            .await
            .unwrap();
        assert_eq!(idem_resp2.headers().get("grpc-status").unwrap(), "0");
        assert_eq!(calls_open.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(events_open
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.reason_code == Some(ReasonCode::StoreUnavailable)));
    }

    #[tokio::test]
    async fn oversize_idempotency_response_is_not_cached_and_emits_event() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let vexrs = Arc::new(
            Vexrs::builder()
                .policy_model(demo::valid_model())
                .authenticator(SecretAwareBearerAuth)
                .authenticator(FakeAuthenticator::new(
                    CredentialKind::ApiKey,
                    headers::API_KEY,
                ))
                .context_resolver(TestResolver)
                .event_sink(CollectingSink(events.clone()))
                .max_idempotency_response_bytes(4)
                .build()
                .unwrap(),
        );
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut svc = VexrsGateLayer::new(vexrs).layer(CountingHandler {
            calls: calls.clone(),
        });

        // CountingHandler devolve "call-1" (6 bytes > teto de 4 bytes): não deve cachear nem prender InFlight.
        let r1 = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("oversize-key-01"),
            ))
            .await
            .unwrap();
        assert_eq!(r1.headers().get("grpc-status").unwrap(), "0");
        assert!(events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.reason_code == Some(ReasonCode::IdempotencyResponseTooLarge)));

        // 2ª chamada com a mesma chave executa novamente (sem Hit nem Aborted/InFlight).
        let r2 = svc
            .call(make_req(
                "/app.api.notes.v1.NotesService/CreateNote",
                "Bearer tok_member",
                "org_1/ten_1",
                Some("oversize-key-01"),
            ))
            .await
            .unwrap();
        assert_eq!(r2.headers().get("grpc-status").unwrap(), "0");
        assert!(r2.headers().get(headers::IDEMPOTENT_REPLAY).is_none());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
