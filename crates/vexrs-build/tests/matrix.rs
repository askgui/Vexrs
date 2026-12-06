use std::path::PathBuf;

use vexrs_build::{
    check, check_with_options, compile_descriptor_bytes, load_policy_model,
    policy_model_from_descriptor_bytes, BuildCheckError,
};
use vexrs_policy::{
    effective_engine_stage, Auth, EngineStage, Invariant, MinRole, PolicyModel, Surface,
    ValidateOptions,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn check_fixture(name: &str) -> Result<vexrs_policy::PolicyModel, BuildCheckError> {
    let root = repo_root();
    let proto = root.join("proto");
    let fx = fixture_dir(name);
    check(&[proto.as_path(), fx.as_path()])
}

fn load_fixture(name: &str) -> Result<vexrs_policy::PolicyModel, BuildCheckError> {
    let root = repo_root();
    let proto = root.join("proto");
    let fx = fixture_dir(name);
    load_policy_model(&[proto.as_path(), fx.as_path()])
}

#[test]
fn matrix_nested_request_resolves_and_i7_detects_tenant_id() {
    let err = check_fixture("nested_request").unwrap_err();
    let BuildCheckError::Violations(vs) = err else {
        panic!("esperado Violations, obtido: {:?}", err);
    };
    assert!(vs.iter().any(|v| v.invariant == Invariant::I7));
}

#[test]
fn matrix_oneof_tenant_id_triggers_i7() {
    let err = check_fixture("oneof").unwrap_err();
    let BuildCheckError::Violations(vs) = err else {
        panic!("esperado Violations, obtido: {:?}", err);
    };
    assert!(vs.iter().any(|v| v.invariant == Invariant::I7));
}

#[test]
fn matrix_map_field_decodes_without_false_positive() {
    let model = check_fixture("map").expect("map<string, string> deve passar");
    assert_eq!(model.services[0].methods[0].request_fields.len(), 1);
    assert_eq!(
        model.services[0].methods[0].request_fields[0].name,
        "labels"
    );
}

#[test]
fn matrix_optional_proto3_field_is_read() {
    let model = check_fixture("optional").expect("optional proto3 deve passar");
    assert_eq!(model.services[0].methods[0].request_fields.len(), 1);
    assert_eq!(model.services[0].methods[0].request_fields[0].name, "note");
}

#[test]
fn matrix_scalars_repeated_enum_bytes_pass() {
    let model = check_fixture("scalars").expect("repeated/enum/bytes devem passar");
    let names: Vec<&str> = model.services[0].methods[0]
        .request_fields
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(names, vec!["tags", "kind", "payload"]);
}

#[test]
fn matrix_wkt_imported_types_resolve_via_include_imports() {
    let model =
        check_fixture("wkt").expect("tipos well-known devem resolver via --include_imports");
    let svc = &model.services[0];
    assert_eq!(svc.methods[0].name, "Ping");
    assert!(svc.methods[0].request_fields.is_empty());
    assert_eq!(svc.methods[1].name, "Record");
    assert_eq!(svc.methods[1].request_fields.len(), 2);
}

#[test]
fn matrix_duplicate_message_names_in_different_packages_do_not_collide() {
    let err = check_fixture("dup_names").unwrap_err();
    let BuildCheckError::Violations(vs) = err else {
        panic!("esperado Violations, obtido: {:?}", err);
    };
    // AlphaService usa app.api.alpha.v1.ItemRequest (limpo); BetaService usa app.api.beta.v1.ItemRequest (tenant_id -> I7).
    assert!(vs.iter().all(|v| v.target.contains("BetaService")));
    assert!(vs.iter().any(|v| v.invariant == Invariant::I7));
}

#[test]
fn matrix_two_files_in_same_package_expose_both_services() {
    let model = check_fixture("same_pkg").expect("dois arquivos no mesmo pacote devem compilar");
    let names: Vec<String> = model.services.iter().map(|s| s.full_name()).collect();
    assert!(names.contains(&"app.api.shared.v1.FirstService".to_string()));
    assert!(names.contains(&"app.api.shared.v1.SecondService".to_string()));
}

#[test]
fn matrix_service_without_package_is_rejected() {
    let err = check_fixture("no_package").unwrap_err();
    assert!(
        matches!(err, BuildCheckError::MissingPackage { ref service } if service == "NoPackageService"),
        "esperado MissingPackage, obtido: {:?}",
        err
    );
}

#[test]
fn matrix_streaming_methods_decode_and_idempotent_streaming_fails_i13() {
    let mut model = check_fixture("streaming").expect("streaming sem idempotent deve passar");
    let methods = &model.services[0].methods;
    assert_eq!(methods.len(), 3);
    assert!(methods[0].client_streaming && !methods[0].server_streaming);
    assert!(!methods[1].client_streaming && methods[1].server_streaming);
    assert!(methods[2].client_streaming && methods[2].server_streaming);

    // Setting idempotent=true on a streaming RPC triggers invariant I13.
    model.services[0].methods[0]
        .policy
        .as_mut()
        .unwrap()
        .idempotent = true;
    let vs = vexrs_policy::validate(&model, &ValidateOptions::default());
    assert!(vs.iter().any(|v| v.invariant == Invariant::I13));
}

#[test]
fn matrix_nested_submessage_i7_respects_scan_depth() {
    // scan_depth = 1 (padrão): passa; scan_depth = 2: detecta `data.tenant_id` (I7).
    assert!(check_fixture("nested_submsg").is_ok());
    let root = repo_root();
    let proto = root.join("proto");
    let fx = fixture_dir("nested_submsg");
    let opts = ValidateOptions {
        scan_depth: 2,
        ..ValidateOptions::default()
    };
    let err = check_with_options(&[proto.as_path(), fx.as_path()], &opts).unwrap_err();
    let BuildCheckError::Violations(vs) = err else {
        panic!("esperado Violations, obtido: {:?}", err);
    };
    assert!(vs.iter().any(|v| v.invariant == Invariant::I7));
}

#[test]
fn matrix_repeated_merged_options_preserve_all_fields() {
    let model = check_fixture("repeated_option").expect("options mescladas devem passar");
    let mp = model.services[0].methods[0].policy.as_ref().unwrap();
    assert_eq!(mp.auth, Auth::Required);
    assert_eq!(mp.min_role, MinRole::Member);
}

#[test]
fn matrix_proto2_is_rejected() {
    let err = check_fixture("proto2").unwrap_err();
    assert!(
        matches!(err, BuildCheckError::UnsupportedSyntax { ref syntax, .. } if syntax == "proto2"),
        "esperado UnsupportedSyntax(proto2), obtido: {:?}",
        err
    );
}

#[test]
fn matrix_target_without_reason_triggers_i12() {
    let err = check_fixture("target_no_reason").unwrap_err();
    let BuildCheckError::Violations(vs) = err else {
        panic!("esperado Violations, obtido: {:?}", err);
    };
    assert!(vs.iter().any(|v| v.invariant == Invariant::I12));
}

#[test]
fn matrix_method_without_policy_triggers_i1() {
    let err = check_fixture("no_policy").unwrap_err();
    let BuildCheckError::Violations(vs) = err else {
        panic!("esperado Violations, obtido: {:?}", err);
    };
    assert!(vs.iter().any(|v| v.invariant == Invariant::I1));
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn encode_ld(field: u32, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint(((field as u64) << 3) | 2, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn encode_varint_field(field: u32, val: u64, out: &mut Vec<u8>) {
    encode_varint((field as u64) << 3, out);
    encode_varint(val, out);
}

#[test]
fn matrix_unknown_enum_numeric_value_becomes_unspecified_and_fails_closed() {
    // ServicePolicy { surface: 99 (desconhecido), default_scope: 88 (desconhecido) }
    let mut sp = Vec::new();
    encode_varint_field(1, 99, &mut sp);
    encode_varint_field(2, 88, &mut sp);
    let mut svc_opts = Vec::new();
    encode_ld(50100, &sp, &mut svc_opts);

    // MethodPolicy { auth: 77, scope: 66, min_role: 55, api_key: 44 }
    let mut mp = Vec::new();
    encode_varint_field(1, 77, &mut mp);
    encode_varint_field(2, 66, &mut mp);
    encode_varint_field(3, 55, &mut mp);
    encode_varint_field(4, 44, &mut mp);
    let mut m_opts = Vec::new();
    encode_ld(50101, &mp, &mut m_opts);

    let mut req_msg = Vec::new();
    encode_ld(1, b"Req", &mut req_msg);

    let mut method = Vec::new();
    encode_ld(1, b"Call", &mut method);
    encode_ld(2, b".app.api.unk.v1.Req", &mut method);
    encode_ld(4, &m_opts, &mut method);

    let mut service = Vec::new();
    encode_ld(1, b"UnkService", &mut service);
    encode_ld(2, &method, &mut service);
    encode_ld(3, &svc_opts, &mut service);

    let mut file = Vec::new();
    encode_ld(2, b"app.api.unk.v1", &mut file);
    encode_ld(4, &req_msg, &mut file);
    encode_ld(6, &service, &mut file);
    encode_ld(12, b"proto3", &mut file);

    let mut fds = Vec::new();
    encode_ld(1, &file, &mut fds);

    let model = policy_model_from_descriptor_bytes(&fds).unwrap();
    assert_eq!(
        model.services[0].policy.as_ref().unwrap().surface,
        Surface::Unspecified
    );
    let vs = vexrs_policy::validate(&model, &Default::default());
    assert!(vs.iter().any(|v| v.invariant == Invariant::I3));
    assert!(vs.iter().any(|v| v.invariant == Invariant::I2));
}

#[test]
fn hostile_all_prefixes_and_single_byte_mutations_never_panic() {
    let root = repo_root();
    let proto = root.join("proto");
    let notes_proto = root.join("examples/notes/proto");
    let valid_bytes = compile_descriptor_bytes(&[proto.as_path(), notes_proto.as_path()]).unwrap();

    // Todo prefixo valid_bytes[..n] devolve Ok ou Err, nunca pânico.
    for len in 0..=valid_bytes.len() {
        let _ = policy_model_from_descriptor_bytes(&valid_bytes[..len]);
    }

    // Mutações determinísticas de 1 byte ao longo do descriptor válido nunca entram em pânico.
    let step = (valid_bytes.len() / 200).max(1);
    for idx in (0..valid_bytes.len()).step_by(step) {
        for xor in [0x01u8, 0x80, 0xff] {
            let mut mutated = valid_bytes.clone();
            mutated[idx] ^= xor;
            let _ = policy_model_from_descriptor_bytes(&mutated);
        }
    }

    // Sanity check: carregar modelo de fixture também funciona.
    assert!(load_fixture("scalars").is_ok());
}

#[test]
fn hostile_huge_length_delimited_varint_returns_decode_error() {
    // Field 1 (file), wire type 2 (LengthDelimited), length = 0x1_0000_0005 (em alvo 32-bit truncaria para 5 sem o guarda u64).
    let mut bytes = Vec::new();
    encode_varint((1 << 3) | 2, &mut bytes);
    encode_varint(0x1_0000_0005, &mut bytes);
    bytes.extend_from_slice(&[0u8; 8]);

    let err = policy_model_from_descriptor_bytes(&bytes).unwrap_err();
    assert!(matches!(err, BuildCheckError::Decode(_)));
}

#[test]
fn hostile_nested_message_depth_over_limit_returns_decode_error() {
    // Constrói 40 níveis de DescriptorProto.nested_type (tag 3).
    let mut msg = Vec::new();
    encode_ld(1, b"Leaf", &mut msg);
    for i in 0..40 {
        let mut outer = Vec::new();
        encode_ld(1, format!("N{}", i).as_bytes(), &mut outer);
        encode_ld(3, &msg, &mut outer);
        msg = outer;
    }

    let mut file = Vec::new();
    encode_ld(2, b"app.api.deep.v1", &mut file);
    encode_ld(4, &msg, &mut file);

    let mut fds = Vec::new();
    encode_ld(1, &file, &mut fds);

    let err = policy_model_from_descriptor_bytes(&fds).unwrap_err();
    assert!(
        matches!(err, BuildCheckError::Decode(ref m) if m.contains("profundidade")),
        "esperado Decode por profundidade, obtido: {:?}",
        err
    );
}

#[test]
fn matrix_engine_unknown_field_reflects_stages_and_rejects_legacy_decoder() {
    let root = repo_root();
    let proto = root.join("proto");
    let fx = fixture_dir("engine_unknown_field");
    let opts = ValidateOptions {
        engine_required: true,
        ..ValidateOptions::default()
    };

    let model = check_with_options(&[proto.as_path(), fx.as_path()], &opts)
        .expect("fixture engine_unknown_field deve compilar e passar I14–I18");

    assert_eq!(model.schema_version, PolicyModel::CURRENT_SCHEMA_VERSION);
    let svc = &model.services[0];
    let svc_policy = svc.policy.as_ref().unwrap();
    assert_eq!(svc_policy.default_engine_stage, EngineStage::Off);

    let read_default = svc.methods[0].policy.as_ref().unwrap();
    assert!(read_default.engine.is_none());
    assert_eq!(
        effective_engine_stage(read_default, Some(svc_policy)),
        EngineStage::Off
    );

    let export_gate = svc.methods[1].policy.as_ref().unwrap();
    assert_eq!(
        export_gate.engine.as_ref().unwrap().stage,
        EngineStage::Gate
    );

    let update_resource = svc.methods[2].policy.as_ref().unwrap();
    assert_eq!(
        update_resource.engine.as_ref().unwrap().stage,
        EngineStage::Resource
    );
    assert_eq!(
        update_resource.engine.as_ref().unwrap().resource_type,
        "App::Note"
    );

    let both_stages = svc.methods[3].policy.as_ref().unwrap();
    assert_eq!(
        both_stages.engine.as_ref().unwrap().stage,
        EngineStage::GateAndResource
    );
    assert_eq!(
        both_stages.engine.as_ref().unwrap().resource_type,
        "App::Document"
    );

    // Simula um decoder antigo que ignora campo 3 (ServicePolicy) e campo 8 (MethodPolicy):
    // com opt-in de motor, a falta do estágio falha com I14 em vez de virar ENGINE_OFF silenciosamente.
    let mut legacy_model = model.clone();
    legacy_model.schema_version = 1;
    legacy_model.services[0]
        .policy
        .as_mut()
        .unwrap()
        .default_engine_stage = EngineStage::Unspecified;
    for m in &mut legacy_model.services[0].methods {
        m.policy.as_mut().unwrap().engine = None;
    }
    let vs = vexrs_policy::validate(&legacy_model, &opts);
    assert_eq!(vs.len(), 4);
    assert!(vs.iter().all(|v| v.invariant == Invariant::I14));
}

#[test]
fn matrix_unknown_engine_stage_numeric_value_fails_closed() {
    // ServicePolicy { surface: API (1), default_scope: TENANT (1) }
    let mut sp = Vec::new();
    encode_varint_field(1, 1, &mut sp);
    encode_varint_field(2, 1, &mut sp);
    let mut svc_opts = Vec::new();
    encode_ld(50100, &sp, &mut svc_opts);

    // EnginePolicy { stage: 99 (desconhecido) }
    let mut ep = Vec::new();
    encode_varint_field(1, 99, &mut ep);

    // MethodPolicy { auth: REQUIRED (1), min_role: MEMBER (1), api_key: DENIED (2), engine: ep }
    let mut mp = Vec::new();
    encode_varint_field(1, 1, &mut mp);
    encode_varint_field(3, 1, &mut mp);
    encode_varint_field(4, 2, &mut mp);
    encode_ld(8, &ep, &mut mp);
    let mut m_opts = Vec::new();
    encode_ld(50101, &mp, &mut m_opts);

    let mut req_msg = Vec::new();
    encode_ld(1, b"Req", &mut req_msg);

    let mut method = Vec::new();
    encode_ld(1, b"Call", &mut method);
    encode_ld(2, b".app.api.unkeng.v1.Req", &mut method);
    encode_ld(4, &m_opts, &mut method);

    let mut service = Vec::new();
    encode_ld(1, b"UnkEngService", &mut service);
    encode_ld(2, &method, &mut service);
    encode_ld(3, &svc_opts, &mut service);

    let mut file = Vec::new();
    encode_ld(2, b"app.api.unkeng.v1", &mut file);
    encode_ld(4, &req_msg, &mut file);
    encode_ld(6, &service, &mut file);
    encode_ld(12, b"proto3", &mut file);

    let mut fds = Vec::new();
    encode_ld(1, &file, &mut fds);

    let model = policy_model_from_descriptor_bytes(&fds).unwrap();
    assert_eq!(
        model.services[0].methods[0]
            .policy
            .as_ref()
            .unwrap()
            .engine
            .as_ref()
            .unwrap()
            .stage,
        EngineStage::Unspecified
    );
    let opts = ValidateOptions {
        engine_required: true,
        ..ValidateOptions::default()
    };
    let vs = vexrs_policy::validate(&model, &opts);
    assert_eq!(
        vs.iter().map(|v| v.invariant).collect::<Vec<_>>(),
        vec![Invariant::I14]
    );
}
