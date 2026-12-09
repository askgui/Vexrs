use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let conformance_dir = manifest_dir.parent().unwrap();
    let repo_root = conformance_dir.parent().unwrap().parent().unwrap();
    let vexrs_proto = repo_root.join("proto");
    let fixture_proto_dir = conformance_dir.join("fixtures").join("proto");
    let conf_proto = fixture_proto_dir.join("app/api/conf/v1/conformance.proto");
    let engine_proto = fixture_proto_dir.join("app/api/conf/v1/engine.proto");
    let internal_proto = fixture_proto_dir.join("app/internal/conf/v1/internal.proto");

    println!("cargo:rerun-if-changed={}", fixture_proto_dir.display());

    let mut cfg = prost_build::Config::new();
    cfg.protoc_executable(vexrs_build::resolve_protoc());
    cfg.compile_protos(
        &[conf_proto, engine_proto, internal_proto],
        &[fixture_proto_dir, vexrs_proto],
    )
    .expect("failed to compile conformance protos for runner");
}
