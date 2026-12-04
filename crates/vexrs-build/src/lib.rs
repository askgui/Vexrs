//! # vexrs-build (protótipo da §8)
//!
//! Compila `.proto` via `protoc` preservando os bytes brutos do `FileDescriptorSet`,
//! lê as extensões `(vexrs.policy.v1.service/method/field)` diretamente dos bytes
//! (sem passar por `prost_types`, que descarta extensões desconhecidas) e valida
//! todas as invariantes estáticas com [`vexrs_policy::validate`].
//!
//! API alvo em `build.rs`:
//! ```ignore
//! fn main() {
//!     let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
//!     vexrs_build::write_descriptor_and_check(
//!         &[std::path::Path::new("proto"), std::path::Path::new("../../proto")],
//!         &out.join("vexrs_descriptor.bin"),
//!     ).expect("política .proto inválida");
//! }
//! ```

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use bytes::Buf;
use prost::encoding::{decode_key, decode_varint, skip_field, DecodeContext, WireType};
use prost::DecodeError;
use vexrs_policy::{
    format_violations, validate, ApiKeyAccess, Auth, FieldInfo, FieldPolicy, MethodInfo,
    MethodPolicy, MinRole, PolicyModel, RateKey, RateLimit, Scope, ServiceInfo, ServicePolicy,
    Surface, ValidateOptions, Violation,
};

const EXT_SERVICE_POLICY: u32 = 50100;
const EXT_METHOD_POLICY: u32 = 50101;
const EXT_FIELD_POLICY: u32 = 50102;

#[derive(Debug)]
pub enum BuildCheckError {
    Io(std::io::Error),
    ProtocMissing(String),
    ProtocFailed(String),
    NoProtoFiles,
    Decode(String),
    /// Nenhuma option `vexrs.policy.v1.*` foi encontrada mesmo havendo serviços no descriptor.
    MissingExtensions,
    Violations(Vec<Violation>),
}

impl fmt::Display for BuildCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildCheckError::Io(e) => write!(f, "erro de I/O no vexrs-build: {}", e),
            BuildCheckError::ProtocMissing(msg) => write!(f, "{}", msg),
            BuildCheckError::ProtocFailed(msg) => write!(f, "protoc falhou:\n{}", msg),
            BuildCheckError::NoProtoFiles => {
                write!(f, "nenhum arquivo .proto encontrado nos diretórios informados")
            }
            BuildCheckError::Decode(e) => write!(f, "descriptor Protobuf inválido: {}", e),
            BuildCheckError::MissingExtensions => write!(
                f,
                "nenhuma option `vexrs.policy` lida: o descriptor pode ter perdido as extensões (nunca reencode o FileDescriptorSet via prost_types)"
            ),
            BuildCheckError::Violations(vs) => write!(f, "{}", format_violations(vs)),
        }
    }
}

impl std::error::Error for BuildCheckError {}

impl From<std::io::Error> for BuildCheckError {
    fn from(err: std::io::Error) -> Self {
        BuildCheckError::Io(err)
    }
}

impl From<DecodeError> for BuildCheckError {
    fn from(err: DecodeError) -> Self {
        BuildCheckError::Decode(err.to_string())
    }
}

fn skip(wire: WireType, tag: u32, buf: &mut &[u8]) -> Result<(), BuildCheckError> {
    skip_field(wire, tag, buf, DecodeContext::default()).map_err(BuildCheckError::from)
}

fn collect_proto_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_proto_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("proto") {
            out.push(path);
        }
    }
    Ok(())
}

pub fn resolve_protoc() -> String {
    if let Ok(p) = std::env::var("PROTOC") {
        let trimmed = p.trim();
        if !trimmed.is_empty() && Path::new(trimmed).exists() {
            return trimmed.to_string();
        }
    }
    "protoc".to_string()
}

/// Compila os `.proto` com `protoc` preservando imports e todas as extensões customizadas.
pub fn compile_descriptor_bytes(proto_dirs: &[&Path]) -> Result<Vec<u8>, BuildCheckError> {
    let mut proto_files = Vec::new();
    for dir in proto_dirs {
        collect_proto_files(dir, &mut proto_files)?;
    }
    if proto_files.is_empty() {
        return Err(BuildCheckError::NoProtoFiles);
    }

    let tmp_dir = std::env::temp_dir();
    let unique = format!(
        "vexrs_desc_{}_{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let out_file = tmp_dir.join(unique);

    let protoc_bin = resolve_protoc();
    let mut cmd = Command::new(&protoc_bin);
    for dir in proto_dirs {
        cmd.arg(format!("--proto_path={}", dir.display()));
    }
    cmd.arg("--include_imports");
    cmd.arg(format!("--descriptor_set_out={}", out_file.display()));
    for file in &proto_files {
        cmd.arg(file);
    }

    let output = cmd.output().map_err(|e| {
        BuildCheckError::ProtocMissing(format!(
            "não foi possível executar `{}` ({}): instale o protoc ou defina PROTOC",
            protoc_bin, e
        ))
    })?;

    if !output.status.success() {
        let _ = fs::remove_file(&out_file);
        return Err(BuildCheckError::ProtocFailed(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }

    let bytes = fs::read(&out_file)?;
    let _ = fs::remove_file(&out_file);
    Ok(bytes)
}

/// Compila os `.proto` e retorna o [`PolicyModel`] extraído dos bytes brutos.
pub fn load_policy_model(proto_dirs: &[&Path]) -> Result<PolicyModel, BuildCheckError> {
    let bytes = compile_descriptor_bytes(proto_dirs)?;
    policy_model_from_descriptor_bytes(&bytes)
}

/// Compila, valida as invariantes estáticas (I1–I9, I11, I12) e falha se houver violações.
pub fn check(proto_dirs: &[&Path]) -> Result<PolicyModel, BuildCheckError> {
    check_with_options(proto_dirs, &ValidateOptions::default())
}

pub fn check_with_options(
    proto_dirs: &[&Path],
    options: &ValidateOptions,
) -> Result<PolicyModel, BuildCheckError> {
    let model = load_policy_model(proto_dirs)?;
    let violations = validate(&model, options);
    if !violations.is_empty() {
        return Err(BuildCheckError::Violations(violations));
    }
    Ok(model)
}

/// Uso recomendado em `build.rs`: valida a política e grava os bytes brutos do descriptor
/// em `descriptor_out` (para embutir no binário via `include_bytes!`).
pub fn write_descriptor_and_check(
    proto_dirs: &[&Path],
    descriptor_out: &Path,
) -> Result<PolicyModel, BuildCheckError> {
    for dir in proto_dirs {
        println!("cargo:rerun-if-changed={}", dir.display());
    }
    let bytes = compile_descriptor_bytes(proto_dirs)?;
    if let Some(parent) = descriptor_out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(descriptor_out, &bytes)?;

    let model = policy_model_from_descriptor_bytes(&bytes)?;
    let violations = validate(&model, &ValidateOptions::default());
    if !violations.is_empty() {
        return Err(BuildCheckError::Violations(violations));
    }
    Ok(model)
}

/// Decodifica um `FileDescriptorSet` binário diretamente via `prost::encoding`,
/// preservando as extensões `50100`, `50101`, `50102` sem passar por `prost_types`.
pub fn policy_model_from_descriptor_bytes(bytes: &[u8]) -> Result<PolicyModel, BuildCheckError> {
    let mut buf = bytes;
    let mut files = Vec::new();
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == 1 && wire == WireType::LengthDelimited {
            let sub = read_len_delimited(&mut buf)?;
            files.push(decode_file_descriptor(sub)?);
        } else {
            skip(wire, tag, &mut buf)?;
        }
    }

    let mut message_fields: HashMap<String, Vec<FieldInfo>> = HashMap::new();
    for file in &files {
        for (full_name, fields) in &file.messages {
            message_fields.insert(full_name.clone(), fields.clone());
        }
    }

    let mut services = Vec::new();
    let mut options_found = 0usize;

    for file in files {
        for svc in file.services {
            if svc.policy.is_some() {
                options_found += 1;
            }
            let mut methods = Vec::with_capacity(svc.methods.len());
            for m in svc.methods {
                if m.policy.is_some() {
                    options_found += 1;
                }
                let lookup_key = m.input_type.trim_start_matches('.');
                let request_fields = message_fields.get(lookup_key).cloned().unwrap_or_default();
                methods.push(MethodInfo {
                    name: m.name,
                    policy: m.policy,
                    request_fields,
                });
            }
            services.push(ServiceInfo {
                package: file.package.clone(),
                name: svc.name,
                policy: svc.policy,
                methods,
            });
        }
    }

    if !services.is_empty() && options_found == 0 {
        return Err(BuildCheckError::MissingExtensions);
    }

    Ok(PolicyModel { services })
}

struct RawFile {
    package: String,
    messages: Vec<(String, Vec<FieldInfo>)>,
    services: Vec<RawService>,
}

struct RawService {
    name: String,
    policy: Option<ServicePolicy>,
    methods: Vec<RawMethod>,
}

struct RawMethod {
    name: String,
    input_type: String,
    policy: Option<MethodPolicy>,
}

fn read_len_delimited<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], BuildCheckError> {
    let len = decode_varint(buf)? as usize;
    if buf.remaining() < len {
        return Err(BuildCheckError::Decode(
            "buffer truncado em campo length-delimited".to_string(),
        ));
    }
    let slice = &buf[..len];
    buf.advance(len);
    Ok(slice)
}

fn read_string(buf: &mut &[u8]) -> Result<String, BuildCheckError> {
    let slice = read_len_delimited(buf)?;
    String::from_utf8(slice.to_vec())
        .map_err(|_| BuildCheckError::Decode("string UTF-8 inválida no descriptor".to_string()))
}

fn decode_file_descriptor(mut buf: &[u8]) -> Result<RawFile, BuildCheckError> {
    let mut package = String::new();
    let mut raw_messages = Vec::new();
    let mut services = Vec::new();

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (2, WireType::LengthDelimited) => package = read_string(&mut buf)?,
            (4, WireType::LengthDelimited) => raw_messages.push(read_len_delimited(&mut buf)?),
            (6, WireType::LengthDelimited) => {
                services.push(decode_service(read_len_delimited(&mut buf)?)?);
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    let mut messages = Vec::new();
    for msg_bytes in raw_messages {
        decode_message(msg_bytes, &package, &mut messages)?;
    }

    Ok(RawFile {
        package,
        messages,
        services,
    })
}

fn decode_message(
    mut buf: &[u8],
    prefix: &str,
    out: &mut Vec<(String, Vec<FieldInfo>)>,
) -> Result<(), BuildCheckError> {
    let mut name = String::new();
    let mut fields = Vec::new();
    let mut nested = Vec::new();

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => name = read_string(&mut buf)?,
            (2, WireType::LengthDelimited) => {
                fields.push(decode_field(read_len_delimited(&mut buf)?)?);
            }
            (3, WireType::LengthDelimited) => nested.push(read_len_delimited(&mut buf)?),
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    let full_name = if prefix.is_empty() {
        name
    } else {
        format!("{}.{}", prefix, name)
    };
    for n in nested {
        decode_message(n, &full_name, out)?;
    }
    out.push((full_name, fields));
    Ok(())
}

fn decode_field(mut buf: &[u8]) -> Result<FieldInfo, BuildCheckError> {
    let mut name = String::new();
    let mut policy = None;

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => name = read_string(&mut buf)?,
            (8, WireType::LengthDelimited) => {
                policy = decode_field_options(read_len_delimited(&mut buf)?)?;
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    Ok(FieldInfo { name, policy })
}

fn decode_field_options(mut buf: &[u8]) -> Result<Option<FieldPolicy>, BuildCheckError> {
    let mut policy = None;
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == EXT_FIELD_POLICY && wire == WireType::LengthDelimited {
            policy = Some(decode_field_policy(read_len_delimited(&mut buf)?)?);
        } else {
            skip(wire, tag, &mut buf)?;
        }
    }
    Ok(policy)
}

fn decode_field_policy(mut buf: &[u8]) -> Result<FieldPolicy, BuildCheckError> {
    let mut fp = FieldPolicy::default();
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::Varint) => fp.target = decode_varint(&mut buf)? != 0,
            (2, WireType::LengthDelimited) => fp.reason = read_string(&mut buf)?,
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(fp)
}

fn decode_service(mut buf: &[u8]) -> Result<RawService, BuildCheckError> {
    let mut name = String::new();
    let mut methods = Vec::new();
    let mut policy = None;

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => name = read_string(&mut buf)?,
            (2, WireType::LengthDelimited) => {
                methods.push(decode_method(read_len_delimited(&mut buf)?)?);
            }
            (3, WireType::LengthDelimited) => {
                policy = decode_service_options(read_len_delimited(&mut buf)?)?;
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    Ok(RawService {
        name,
        policy,
        methods,
    })
}

fn decode_service_options(mut buf: &[u8]) -> Result<Option<ServicePolicy>, BuildCheckError> {
    let mut policy = None;
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == EXT_SERVICE_POLICY && wire == WireType::LengthDelimited {
            policy = Some(decode_service_policy(read_len_delimited(&mut buf)?)?);
        } else {
            skip(wire, tag, &mut buf)?;
        }
    }
    Ok(policy)
}

fn decode_service_policy(mut buf: &[u8]) -> Result<ServicePolicy, BuildCheckError> {
    let mut sp = ServicePolicy::default();
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::Varint) => sp.surface = surface_from_i32(decode_varint(&mut buf)? as i32),
            (2, WireType::Varint) => {
                sp.default_scope = scope_from_i32(decode_varint(&mut buf)? as i32);
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(sp)
}

fn decode_method(mut buf: &[u8]) -> Result<RawMethod, BuildCheckError> {
    let mut name = String::new();
    let mut input_type = String::new();
    let mut policy = None;

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => name = read_string(&mut buf)?,
            (2, WireType::LengthDelimited) => input_type = read_string(&mut buf)?,
            (4, WireType::LengthDelimited) => {
                policy = decode_method_options(read_len_delimited(&mut buf)?)?;
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    Ok(RawMethod {
        name,
        input_type,
        policy,
    })
}

fn decode_method_options(mut buf: &[u8]) -> Result<Option<MethodPolicy>, BuildCheckError> {
    let mut policy = None;
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == EXT_METHOD_POLICY && wire == WireType::LengthDelimited {
            policy = Some(decode_method_policy(read_len_delimited(&mut buf)?)?);
        } else {
            skip(wire, tag, &mut buf)?;
        }
    }
    Ok(policy)
}

fn decode_method_policy(mut buf: &[u8]) -> Result<MethodPolicy, BuildCheckError> {
    let mut mp = MethodPolicy::default();
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::Varint) => mp.auth = auth_from_i32(decode_varint(&mut buf)? as i32),
            (2, WireType::Varint) => mp.scope = scope_from_i32(decode_varint(&mut buf)? as i32),
            (3, WireType::Varint) => mp.min_role = role_from_i32(decode_varint(&mut buf)? as i32),
            (4, WireType::Varint) => {
                mp.api_key = api_key_from_i32(decode_varint(&mut buf)? as i32);
            }
            (5, WireType::Varint) => mp.idempotent = decode_varint(&mut buf)? != 0,
            (6, WireType::LengthDelimited) => {
                mp.rate = Some(decode_rate_limit(read_len_delimited(&mut buf)?)?);
            }
            (7, WireType::Varint) => mp.read_only = decode_varint(&mut buf)? != 0,
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(mp)
}

fn decode_rate_limit(mut buf: &[u8]) -> Result<RateLimit, BuildCheckError> {
    let mut rl = RateLimit::default();
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::Varint) => rl.requests = decode_varint(&mut buf)? as u32,
            (2, WireType::Varint) => rl.per_seconds = decode_varint(&mut buf)? as u32,
            (3, WireType::Varint) => rl.key = rate_key_from_i32(decode_varint(&mut buf)? as i32),
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(rl)
}

fn surface_from_i32(v: i32) -> Surface {
    match v {
        1 => Surface::Api,
        2 => Surface::Portal,
        3 => Surface::Admin,
        4 => Surface::Internal,
        _ => Surface::Unspecified,
    }
}

fn auth_from_i32(v: i32) -> Auth {
    match v {
        1 => Auth::Required,
        2 => Auth::Anonymous,
        _ => Auth::Unspecified,
    }
}

fn scope_from_i32(v: i32) -> Scope {
    match v {
        1 => Scope::Tenant,
        2 => Scope::Organization,
        3 => Scope::User,
        4 => Scope::Resource,
        5 => Scope::None,
        _ => Scope::Unspecified,
    }
}

fn role_from_i32(v: i32) -> MinRole {
    match v {
        1 => MinRole::Member,
        2 => MinRole::AdminRole,
        3 => MinRole::PlatformAdmin,
        _ => MinRole::Unspecified,
    }
}

fn api_key_from_i32(v: i32) -> ApiKeyAccess {
    match v {
        1 => ApiKeyAccess::Allowed,
        2 => ApiKeyAccess::Denied,
        _ => ApiKeyAccess::Unspecified,
    }
}

fn rate_key_from_i32(v: i32) -> RateKey {
    match v {
        1 => RateKey::ByIp,
        2 => RateKey::ByActor,
        3 => RateKey::ByTenant,
        _ => RateKey::Unspecified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;
    use vexrs_policy::Invariant;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn compiles_examples_notes_proto_and_preserves_all_policy_options() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let notes_proto = root.join("examples/notes/proto");

        let model = check(&[vexrs_proto.as_path(), notes_proto.as_path()])
            .expect("examples/notes/proto deve compilar e passar todas as invariantes");

        assert_eq!(model.services.len(), 1);
        let svc = &model.services[0];
        assert_eq!(svc.full_name(), "app.api.notes.v1.NotesService");
        assert_eq!(
            svc.policy,
            Some(ServicePolicy {
                surface: Surface::Api,
                default_scope: Scope::Tenant,
            })
        );
        assert_eq!(svc.methods.len(), 3);
        assert_eq!(svc.methods[0].name, "ListNotes");
        assert!(svc.methods[0].policy.as_ref().unwrap().read_only);
        assert_eq!(svc.methods[1].name, "CreateNote");
        assert!(svc.methods[1].policy.as_ref().unwrap().idempotent);
        assert_eq!(svc.methods[1].request_fields[0].name, "data");
        assert_eq!(svc.methods[2].name, "DeleteNote");
        assert_eq!(
            svc.methods[2].policy.as_ref().unwrap().min_role,
            MinRole::AdminRole
        );
        assert_eq!(
            svc.methods[2].policy.as_ref().unwrap().api_key,
            ApiKeyAccess::Denied
        );
    }

    #[test]
    fn regression_prost_types_roundtrip_drops_policy_options() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let notes_proto = root.join("examples/notes/proto");

        let raw_bytes = compile_descriptor_bytes(&[vexrs_proto.as_path(), notes_proto.as_path()])
            .expect("compilação com protoc");

        // Armadilha da §8: decodificar e reencodar via prost_types descarta extensões customizadas.
        let prost_set = prost_types::FileDescriptorSet::decode(raw_bytes.as_slice()).unwrap();
        let stripped_bytes = prost_set.encode_to_vec();

        let err = policy_model_from_descriptor_bytes(&stripped_bytes).unwrap_err();
        assert!(
            matches!(err, BuildCheckError::MissingExtensions),
            "esperado MissingExtensions após prost_types, obtido: {:?}",
            err
        );
        assert!(err.to_string().contains("perder") || err.to_string().contains("perdido"));
    }

    #[test]
    fn descriptor_bytes_survive_build_to_binary_file_roundtrip() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let notes_proto = root.join("examples/notes/proto");
        let out_file =
            std::env::temp_dir().join(format!("vexrs_roundtrip_{}.bin", std::process::id()));

        let model_build =
            write_descriptor_and_check(&[vexrs_proto.as_path(), notes_proto.as_path()], &out_file)
                .unwrap();
        let embedded_bytes = fs::read(&out_file).unwrap();
        let _ = fs::remove_file(&out_file);

        let model_runtime = policy_model_from_descriptor_bytes(&embedded_bytes).unwrap();
        assert_eq!(model_build, model_runtime);
    }

    #[test]
    fn rejects_broken_proto_and_reads_target_field_policy() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let tmp_dir =
            std::env::temp_dir().join(format!("vexrs_broken_proto_{}", std::process::id()));
        let pkg_dir = tmp_dir.join("app/api/bad/v1");
        fs::create_dir_all(&pkg_dir).unwrap();

        let bad_proto = r#"
syntax = "proto3";
package app.api.bad.v1;
import "vexrs/policy/v1/policy.proto";

service BadService {
  option (vexrs.policy.v1.service) = { surface: API default_scope: TENANT };

  rpc Archive(ArchiveRequest) returns (ArchiveResponse);

  rpc Restore(RestoreRequest) returns (RestoreResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      api_key: DENIED
    };
  }

  rpc FilterByUser(FilterRequest) returns (FilterResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      min_role: ADMIN_ROLE
      api_key: DENIED
    };
  }
}

message ArchiveRequest {}
message ArchiveResponse {}
message RestoreRequest { string tenant_id = 1; }
message RestoreResponse {}
message FilterRequest {
  string user_id = 1 [(vexrs.policy.v1.field) = {
    target: true
    reason: "filtro administrativo"
  }];
}
message FilterResponse {}
"#;
        fs::write(pkg_dir.join("bad.proto"), bad_proto).unwrap();

        let err = check(&[vexrs_proto.as_path(), tmp_dir.as_path()]).unwrap_err();
        let _ = fs::remove_dir_all(&tmp_dir);

        let BuildCheckError::Violations(vs) = err else {
            panic!("esperado Violations, obtido: {:?}", err);
        };
        assert!(vs.iter().any(|v| v.invariant == Invariant::I1));
        assert!(vs.iter().any(|v| v.invariant == Invariant::I7));
        assert!(vs.iter().any(|v| v.invariant == Invariant::I8));
        // FilterByUser tem target=true com reason e min_role=ADMIN_ROLE, logo não viola I7/I12
        assert!(!vs.iter().any(|v| v.target.contains("FilterByUser")));
    }
}
