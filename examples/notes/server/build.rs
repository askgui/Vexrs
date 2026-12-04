use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let vexrs_proto = repo_root.join("proto");
    let notes_proto_dir = manifest_dir.parent().unwrap().join("proto");
    let notes_proto_file = notes_proto_dir.join("app/api/notes/v1/notes.proto");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let descriptor_out = out_dir.join("vexrs_descriptor.bin");

    vexrs_build::write_descriptor_and_check(
        &[vexrs_proto.as_path(), notes_proto_dir.as_path()],
        &descriptor_out,
    )
    .expect("contrato .proto violou invariantes do Vexrs");

    let mut prost_cfg = prost_build::Config::new();
    prost_cfg.protoc_executable(vexrs_build::resolve_protoc());

    tonic_prost_build::configure()
        .build_client(false)
        .compile_with_config(
            prost_cfg,
            &[notes_proto_file],
            &[notes_proto_dir, vexrs_proto],
        )
        .expect("falha ao gerar código tonic/prost de notes.proto");
}
