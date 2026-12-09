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
    println!("cargo:rerun-if-changed={}", vexrs_proto.display());

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let descriptor_out = out_dir.join("vexrs_descriptor.bin");

    vexrs_build::write_descriptor_and_check(
        &[vexrs_proto.as_path(), fixture_proto_dir.as_path()],
        &descriptor_out,
    )
    .expect("conformance .proto violated Vexrs static invariants");

    let mut prost_cfg = prost_build::Config::new();
    prost_cfg.protoc_executable(vexrs_build::resolve_protoc());

    tonic_prost_build::configure()
        .build_client(false)
        .compile_with_config(
            prost_cfg,
            &[conf_proto, engine_proto, internal_proto],
            &[fixture_proto_dir, vexrs_proto],
        )
        .expect("failed to generate tonic/prost code for conformance protos");
}
