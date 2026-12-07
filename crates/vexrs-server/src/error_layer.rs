//! Tower layer that logs and strips `x-vexrs-source-details-bin` before responses
//! leave the server.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use http::{HeaderMap, HeaderValue, Request, Response};
use http_body::{Body, Frame};
use pin_project_lite::pin_project;
use tower_layer::Layer;
use tower_service::Service;
use vexrs_core::headers::SOURCE_DETAILS_BIN;
use vexrs_core::DomainOrigin;

pub type DetailSink = Arc<dyn Fn(&str) + Send + Sync>;
pub type OriginSink = Arc<dyn Fn(&'static str) + Send + Sync>;

fn decode_bin_header(value: &HeaderValue) -> String {
    let raw = value.as_bytes();
    let decoded = STANDARD_NO_PAD
        .decode(raw)
        .or_else(|_| STANDARD.decode(raw));
    match decoded {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::from_utf8_lossy(raw).into_owned(),
    }
}

fn strip_and_log(headers: &mut HeaderMap, sink: Option<&DetailSink>) {
    let values: Vec<HeaderValue> = headers
        .get_all(SOURCE_DETAILS_BIN)
        .iter()
        .cloned()
        .collect();
    if values.is_empty() {
        return;
    }
    headers.remove(SOURCE_DETAILS_BIN);
    for val in &values {
        let detail = decode_bin_header(val);
        tracing::error!(source_details = %detail, "erro interno gRPC");
        if let Some(cb) = sink {
            cb(&detail);
        }
    }
}

fn origin_from_status(status: &tonic::Status) -> Option<&'static str> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(status);
    while let Some(err) = current {
        if let Some(origin) = err.downcast_ref::<DomainOrigin>() {
            return Some(origin.0);
        }
        current = err.source();
    }
    None
}

fn strip_domain_origin<ResBody>(response: &mut Response<ResBody>, sink: Option<&OriginSink>) {
    let mut origin = response
        .extensions_mut()
        .remove::<DomainOrigin>()
        .map(|o| o.0);
    let status_origin = response
        .extensions()
        .get::<tonic::Status>()
        .and_then(origin_from_status);
    if status_origin.is_some() {
        response.extensions_mut().remove::<tonic::Status>();
    }
    if origin.is_none() {
        origin = status_origin;
    }
    if let Some(origin) = origin {
        tracing::debug!(domain_origin = origin, "origem interna de erro de domínio");
        if let Some(cb) = sink {
            cb(origin);
        }
    }
}

/// Camada tower que garante remoção de `x-vexrs-source-details-bin` em headers e trailers,
/// e remove o registro interno de [`DomainOrigin`] da extensão da resposta antes do cliente.
#[derive(Clone, Default)]
pub struct StripSourceDetailsLayer {
    sink: Option<DetailSink>,
    origin_sink: Option<OriginSink>,
}

impl StripSourceDetailsLayer {
    pub fn new() -> Self {
        Self {
            sink: None,
            origin_sink: None,
        }
    }

    /// Hook opcional para inspecionar os detalhes internos registrados (útil em testes/auditoria).
    pub fn with_sink(sink: DetailSink) -> Self {
        Self {
            sink: Some(sink),
            origin_sink: None,
        }
    }

    /// Hook opcional para capturar [`DomainOrigin`] removida das extensões da resposta.
    pub fn with_origin_sink(mut self, origin_sink: OriginSink) -> Self {
        self.origin_sink = Some(origin_sink);
        self
    }

    /// Configura ambos os hooks de inspeção de detalhes internos e origem de domínio.
    pub fn with_sinks(sink: Option<DetailSink>, origin_sink: Option<OriginSink>) -> Self {
        Self { sink, origin_sink }
    }
}

impl<S> Layer<S> for StripSourceDetailsLayer {
    type Service = StripSourceDetailsService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        StripSourceDetailsService {
            inner,
            sink: self.sink.clone(),
            origin_sink: self.origin_sink.clone(),
        }
    }
}

#[derive(Clone)]
pub struct StripSourceDetailsService<S> {
    inner: S,
    sink: Option<DetailSink>,
    origin_sink: Option<OriginSink>,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for StripSourceDetailsService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: Body,
{
    type Response = Response<StripSourceDetailsBody<ResBody>>;
    type Error = S::Error;
    type Future = StripSourceDetailsFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        StripSourceDetailsFuture {
            inner: self.inner.call(req),
            sink: self.sink.clone(),
            origin_sink: self.origin_sink.clone(),
        }
    }
}

pin_project! {
    pub struct StripSourceDetailsFuture<F> {
        #[pin]
        inner: F,
        sink: Option<DetailSink>,
        origin_sink: Option<OriginSink>,
    }
}

impl<F, ResBody, E> Future for StripSourceDetailsFuture<F>
where
    F: Future<Output = Result<Response<ResBody>, E>>,
    ResBody: Body,
{
    type Output = Result<Response<StripSourceDetailsBody<ResBody>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(mut response)) => {
                strip_and_log(response.headers_mut(), this.sink.as_ref());
                strip_domain_origin(&mut response, this.origin_sink.as_ref());
                let sink = this.sink.clone();
                Poll::Ready(Ok(
                    response.map(|body| StripSourceDetailsBody { inner: body, sink })
                ))
            }
        }
    }
}

pin_project! {
    pub struct StripSourceDetailsBody<B> {
        #[pin]
        inner: B,
        sink: Option<DetailSink>,
    }
}

impl<B: Body> Body for StripSourceDetailsBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let frame = match frame.into_trailers() {
                    Ok(mut trailers) => {
                        strip_and_log(&mut trailers, this.sink.as_ref());
                        Frame::trailers(trailers)
                    }
                    Err(data_frame) => data_frame,
                };
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty};
    use std::convert::Infallible;
    use std::io;
    use std::sync::Mutex;
    use vexrs_errors::VexrsError;

    #[derive(Debug, thiserror::Error, VexrsError)]
    enum SampleError {
        #[error("sql failure on table secrets")]
        #[code(Internal)]
        Db(#[source] io::Error),

        #[error("domain rule denied")]
        #[code(PermissionDenied)]
        #[public("operação não permitida")]
        #[origin("sample.only_owner")]
        DomainRule,
    }

    struct StaticResponseService {
        make_response: fn() -> Response<tonic::body::Body>,
    }

    impl Service<Request<Empty<Bytes>>> for StaticResponseService {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Response<tonic::body::Body>, Infallible>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: Request<Empty<Bytes>>) -> Self::Future {
            let resp = (self.make_response)();
            std::future::ready(Ok(resp))
        }
    }

    #[tokio::test]
    async fn strips_source_details_from_tonic_error_headers() {
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink_buf = captured.clone();

        let status: tonic::Status = SampleError::Db(io::Error::other("connection refused")).into();
        let raw_http = status.clone().into_http::<tonic::body::Body>();
        assert!(raw_http.headers().contains_key(SOURCE_DETAILS_BIN));

        let layer = StripSourceDetailsLayer::with_sink(Arc::new(move |msg| {
            sink_buf.lock().unwrap().push(msg.to_string());
        }));
        let mut svc = layer.layer(StaticResponseService {
            make_response: || {
                let s: tonic::Status =
                    SampleError::Db(io::Error::other("connection refused")).into();
                s.into_http::<tonic::body::Body>()
            },
        });

        let resp = svc.call(Request::new(Empty::new())).await.unwrap();
        assert!(!resp.headers().contains_key(SOURCE_DETAILS_BIN));
        assert_eq!(
            resp.headers().get("grpc-message").unwrap(),
            "internal%20error"
        );

        let logged = captured.lock().unwrap();
        assert_eq!(logged.len(), 1);
        assert!(logged[0].contains("sql failure on table secrets"));
        assert!(logged[0].contains("connection refused"));
    }

    #[tokio::test]
    async fn strips_source_details_from_streaming_trailers() {
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink_buf = captured.clone();

        struct TrailingBody {
            sent_data: bool,
            sent_trailers: bool,
        }

        impl Body for TrailingBody {
            type Data = Bytes;
            type Error = Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if !self.sent_data {
                    self.sent_data = true;
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"ok")))));
                }
                if !self.sent_trailers {
                    self.sent_trailers = true;
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        SOURCE_DETAILS_BIN,
                        HeaderValue::from_str(&STANDARD_NO_PAD.encode(b"secret stack trace"))
                            .unwrap(),
                    );
                    trailers.insert("grpc-status", HeaderValue::from_static("13"));
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                Poll::Ready(None)
            }
        }

        let body = StripSourceDetailsBody {
            inner: TrailingBody {
                sent_data: false,
                sent_trailers: false,
            },
            sink: Some(Arc::new(move |msg| {
                sink_buf.lock().unwrap().push(msg.to_string());
            })),
        };

        let collected = body.collect().await.unwrap();
        let trailers = collected.trailers().expect("trailers present");
        assert!(!trailers.contains_key(SOURCE_DETAILS_BIN));
        assert_eq!(trailers.get("grpc-status").unwrap(), "13");

        let logged = captured.lock().unwrap();
        assert_eq!(logged.as_slice(), &["secret stack trace"]);
    }

    #[tokio::test]
    async fn strips_domain_origin_from_response_extensions_and_never_leaks() {
        let origins = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let origin_buf = origins.clone();
        let details = Arc::new(Mutex::new(Vec::<String>::new()));
        let details_buf = details.clone();

        let layer = StripSourceDetailsLayer::with_sinks(
            Some(Arc::new(move |msg| {
                details_buf.lock().unwrap().push(msg.to_string());
            })),
            Some(Arc::new(move |orig| {
                origin_buf.lock().unwrap().push(orig);
            })),
        );

        let mut svc = layer.layer(StaticResponseService {
            make_response: || {
                let s: tonic::Status = SampleError::DomainRule.into();
                s.into_http::<tonic::body::Body>()
            },
        });

        let resp = svc.call(Request::new(Empty::new())).await.unwrap();
        assert!(resp.extensions().get::<DomainOrigin>().is_none());
        assert!(resp.extensions().get::<tonic::Status>().is_none());
        assert!(!resp.headers().contains_key(SOURCE_DETAILS_BIN));
        assert_eq!(origins.lock().unwrap().as_slice(), &["sample.only_owner"]);
        {
            let logged_details = details.lock().unwrap();
            assert_eq!(logged_details.len(), 1);
            assert!(!logged_details[0].contains("sample.only_owner"));
        }

        // Verifica também remoção quando o serviço anexa DomainOrigin diretamente na extensão.
        let mut ext_svc = layer.layer(StaticResponseService {
            make_response: || {
                let mut r = Response::new(tonic::body::Body::empty());
                r.extensions_mut().insert(DomainOrigin("direct.extension"));
                r
            },
        });
        let ext_resp = ext_svc.call(Request::new(Empty::new())).await.unwrap();
        assert!(ext_resp.extensions().get::<DomainOrigin>().is_none());
        assert_eq!(
            origins.lock().unwrap().as_slice(),
            &["sample.only_owner", "direct.extension"]
        );
    }
}
