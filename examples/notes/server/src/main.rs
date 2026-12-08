use std::net::SocketAddr;

use notes_server::{
    allowed_origins_from_env, build_grpc_routes, grpc_web_cors_layer_with_origins,
    parse_allowed_origins, vexrs_builder, NotesStore,
};
use std::sync::Arc;
use tonic::transport::Server;
use tonic_web::GrpcWebLayer;
use vexrs_server::{StripSourceDetailsLayer, VexrsGateLayer, VexrsTelemetryLayer};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let vexrs = Arc::new(vexrs_builder().build()?);
    tracing::info!(
        tagline = vexrs_core::TAGLINE,
        methods = vexrs.model().method_count(),
        "exposure rules verified"
    );
    let addr: SocketAddr = std::env::var("VEXRS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;

    let origins = {
        let env_origins = allowed_origins_from_env();
        if env_origins.is_empty() {
            // Exemplo define explicitamente as origens locais do dev Vite; `grpc_web_cors_layer()` sozinho nega por padrão.
            parse_allowed_origins(Some("http://localhost:5173,http://127.0.0.1:5173"))
        } else {
            env_origins
        }
    };

    let routes = build_grpc_routes(NotesStore::default());
    tracing::info!(%addr, ?origins, "notes-server escutando (gRPC + gRPC-Web)");

    Server::builder()
        .accept_http1(true)
        .layer(grpc_web_cors_layer_with_origins(origins))
        .layer(GrpcWebLayer::new())
        .layer(VexrsTelemetryLayer::new())
        .layer(StripSourceDetailsLayer::new())
        .layer(VexrsGateLayer::new(vexrs))
        .add_routes(routes)
        .serve(addr)
        .await?;

    Ok(())
}
