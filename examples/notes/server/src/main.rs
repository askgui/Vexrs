use std::net::SocketAddr;

use notes_server::{build_grpc_routes, grpc_web_cors_layer, vexrs_builder, NotesStore};
use std::sync::Arc;
use tonic::transport::Server;
use tonic_web::GrpcWebLayer;
use vexrs_server::{StripSourceDetailsLayer, VexrsGateLayer, VexrsTelemetryLayer};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let vexrs = Arc::new(vexrs_builder().build()?);
    let addr: SocketAddr = std::env::var("VEXRS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;

    let routes = build_grpc_routes(NotesStore::default());
    tracing::info!(%addr, "notes-server escutando (gRPC + gRPC-Web)");

    Server::builder()
        .accept_http1(true)
        .layer(grpc_web_cors_layer())
        .layer(GrpcWebLayer::new())
        .layer(VexrsTelemetryLayer::new())
        .layer(StripSourceDetailsLayer::new())
        .layer(VexrsGateLayer::new(vexrs))
        .add_routes(routes)
        .serve(addr)
        .await?;

    Ok(())
}
