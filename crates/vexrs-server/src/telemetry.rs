//! Observability, per-method/per-code metrics, and health check filtering (`grpc.health.v1`).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::{Request, Response};
use tower_layer::Layer;
use tower_service::Service;

/// Standard gRPC Health Checking Protocol prefix excluded from metrics and tracing.
pub const GRPC_HEALTH_PREFIX: &str = "/grpc.health.v1.";

pub fn is_health_check_path(path: &str) -> bool {
    path.starts_with(GRPC_HEALTH_PREFIX)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MetricKey {
    pub method: String,
    pub grpc_code: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MethodMetricSnapshot {
    pub count: u64,
    pub total_latency: Duration,
}

pub trait MetricsRecorder: Send + Sync {
    fn record_rpc(&self, method: &str, grpc_code: &str, latency: Duration);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TracingMetrics;

impl MetricsRecorder for TracingMetrics {
    fn record_rpc(&self, method: &str, grpc_code: &str, latency: Duration) {
        tracing::info!(
            target: "vexrs.metrics",
            rpc_method = %method,
            rpc_grpc_status_code = %grpc_code,
            latency_ms = latency.as_secs_f64() * 1000.0,
            "chamada rpc concluída"
        );
    }
}

#[derive(Debug, Default, Clone)]
pub struct InMemoryMetrics {
    entries: Arc<Mutex<HashMap<MetricKey, MethodMetricSnapshot>>>,
}

impl InMemoryMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> HashMap<MetricKey, MethodMetricSnapshot> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn count(&self, method: &str, grpc_code: &str) -> u64 {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&MetricKey {
                method: method.to_string(),
                grpc_code: grpc_code.to_string(),
            })
            .map(|s| s.count)
            .unwrap_or(0)
    }

    pub fn total_count(&self) -> u64 {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|s| s.count)
            .sum()
    }
}

impl MetricsRecorder for InMemoryMetrics {
    fn record_rpc(&self, method: &str, grpc_code: &str, latency: Duration) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry(MetricKey {
                method: method.to_string(),
                grpc_code: grpc_code.to_string(),
            })
            .or_default();
        entry.count = entry.count.saturating_add(1);
        entry.total_latency += latency;
    }
}

#[derive(Clone)]
pub struct VexrsTelemetryLayer<R = TracingMetrics> {
    recorder: Arc<R>,
}

impl Default for VexrsTelemetryLayer<TracingMetrics> {
    fn default() -> Self {
        Self {
            recorder: Arc::new(TracingMetrics),
        }
    }
}

impl VexrsTelemetryLayer<TracingMetrics> {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<R> VexrsTelemetryLayer<R> {
    pub fn with_recorder(recorder: Arc<R>) -> Self {
        Self { recorder }
    }
}

impl<S, R> Layer<S> for VexrsTelemetryLayer<R> {
    type Service = VexrsTelemetryService<S, R>;

    fn layer(&self, inner: S) -> Self::Service {
        VexrsTelemetryService {
            inner,
            recorder: self.recorder.clone(),
        }
    }
}

#[derive(Clone)]
pub struct VexrsTelemetryService<S, R> {
    inner: S,
    recorder: Arc<R>,
}

impl<S, R, ReqBody, ResBody> Service<Request<ReqBody>> for VexrsTelemetryService<S, R>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    R: MetricsRecorder + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);
        let recorder = self.recorder.clone();
        let path = req.uri().path().to_string();

        if is_health_check_path(&path) {
            return Box::pin(async move { inner.call(req).await });
        }

        Box::pin(async move {
            let started = Instant::now();
            let span = tracing::info_span!("vexrs.rpc", rpc_method = %path);
            let _entered = span.enter();
            let result = inner.call(req).await;
            let code = match &result {
                Ok(resp) => extract_grpc_code(resp),
                Err(_) => "internal_err".to_string(),
            };
            recorder.record_rpc(&path, &code, started.elapsed());
            result
        })
    }
}

fn extract_grpc_code<B>(resp: &Response<B>) -> String {
    if let Some(raw) = resp
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
    {
        return raw.to_string();
    }
    if resp.status().is_success() {
        "0".to_string()
    } else {
        format!("http_{}", resp.status().as_u16())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use std::future::Ready;

    #[derive(Clone)]
    struct DummySvc;

    impl Service<Request<tonic::body::Body>> for DummySvc {
        type Response = Response<tonic::body::Body>;
        type Error = Infallible;
        type Future = Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<tonic::body::Body>) -> Self::Future {
            let code = if req.uri().path().contains("DeleteNote") {
                "7"
            } else {
                "0"
            };
            std::future::ready(Ok(Response::builder()
                .status(200)
                .header("grpc-status", code)
                .body(tonic::body::Body::empty())
                .unwrap()))
        }
    }

    #[tokio::test]
    async fn records_metrics_by_method_and_code_and_ignores_grpc_health() {
        let metrics = Arc::new(InMemoryMetrics::new());
        let mut svc = VexrsTelemetryLayer::with_recorder(metrics.clone()).layer(DummySvc);

        // Health checks must be ignored by telemetry.
        let health_req = Request::builder()
            .uri("/grpc.health.v1.Health/Check")
            .body(tonic::body::Body::empty())
            .unwrap();
        let _ = svc.call(health_req).await.unwrap();
        assert_eq!(metrics.total_count(), 0);

        let list_req = Request::builder()
            .uri("/app.api.notes.v1.NotesService/ListNotes")
            .body(tonic::body::Body::empty())
            .unwrap();
        let _ = svc.call(list_req).await.unwrap();

        let del_req = Request::builder()
            .uri("/app.api.notes.v1.NotesService/DeleteNote")
            .body(tonic::body::Body::empty())
            .unwrap();
        let _ = svc.call(del_req).await.unwrap();

        assert_eq!(metrics.total_count(), 2);
        assert_eq!(
            metrics.count("/app.api.notes.v1.NotesService/ListNotes", "0"),
            1
        );
        assert_eq!(
            metrics.count("/app.api.notes.v1.NotesService/DeleteNote", "7"),
            1
        );
    }

    #[test]
    fn in_memory_metrics_recovers_from_poisoned_mutex() {
        let metrics = InMemoryMetrics::new();
        let cloned = metrics.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cloned.entries.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        metrics.record_rpc("/svc/Method", "0", Duration::from_millis(5));
        assert_eq!(metrics.total_count(), 1);
        assert_eq!(metrics.count("/svc/Method", "0"), 1);
        assert_eq!(metrics.snapshot().len(), 1);
    }
}
