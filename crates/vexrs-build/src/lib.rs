//! # vexrs-build
//!
//! Compila `.proto` via `protoc` preservando os bytes brutos do `FileDescriptorSet`,
//! lê as extensões `(vexrs.policy.v1.service/method/field)` diretamente dos bytes
//! (sem passar por `prost_types`, que descarta extensões desconhecidas) e valida
//! todas as invariantes estáticas com [`vexrs_policy::validate()`].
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

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Buf;
use prost::encoding::{decode_key, decode_varint, skip_field, DecodeContext, WireType};
use prost::DecodeError;
use vexrs_policy::{
    format_violations, validate, ApiKeyAccess, Auth, EnginePolicy, EngineStage, FieldInfo,
    FieldPolicy, MethodInfo, MethodPolicy, MinRole, PolicyModel, RateKey, RateLimit, Scope,
    ServiceInfo, ServicePolicy, Surface, ValidateOptions, Violation,
};

const EXT_SERVICE_POLICY: u32 = 50100;
const EXT_METHOD_POLICY: u32 = 50101;
const EXT_FIELD_POLICY: u32 = 50102;
const MAX_MESSAGE_NESTING_DEPTH: usize = 32;
/// Versão mínima do `protoc` exigida (`3.15` estabilizou `proto3 optional` sem flag experimental).
pub const MIN_PROTOC_VERSION: (u32, u32) = (3, 15);

#[derive(Debug)]
pub enum BuildCheckError {
    Io(std::io::Error),
    ProtocMissing(String),
    ProtocTooOld {
        found: String,
        minimum: &'static str,
    },
    ProtocFailed(String),
    NoProtoFiles,
    Decode(String),
    /// Nenhuma option `vexrs.policy.v1.*` foi encontrada mesmo havendo serviços no descriptor.
    MissingExtensions,
    /// O `input_type` de um método não foi encontrado no `FileDescriptorSet` (evita falha aberta em I7).
    UnresolvedRequestType {
        method: String,
        type_name: String,
    },
    /// Service declared in a `.proto` file without a `package` directive.
    MissingPackage {
        service: String,
    },
    /// `.proto` file using an unsupported syntax (e.g., `proto2` instead of `proto3`).
    UnsupportedSyntax {
        file: String,
        syntax: String,
    },
    Violations(Vec<Violation>),
}

impl fmt::Display for BuildCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildCheckError::Io(e) => write!(f, "erro de I/O no vexrs-build: {}", e),
            BuildCheckError::ProtocMissing(msg) => write!(f, "{}", msg),
            BuildCheckError::ProtocTooOld { found, minimum } => write!(
                f,
                "protoc `{}` é antigo demais (mínimo exigido: {}); atualize o protoc ou defina PROTOC",
                found, minimum
            ),
            BuildCheckError::ProtocFailed(msg) => write!(f, "protoc falhou:\n{}", msg),
            BuildCheckError::NoProtoFiles => {
                write!(f, "nenhum arquivo .proto encontrado nos diretórios informados")
            }
            BuildCheckError::Decode(e) => write!(f, "descriptor Protobuf inválido: {}", e),
            BuildCheckError::MissingExtensions => write!(
                f,
                "nenhuma option `vexrs.policy` lida: o descriptor pode ter perdido as extensões (nunca reencode o FileDescriptorSet via prost_types)"
            ),
            BuildCheckError::UnresolvedRequestType { method, type_name } => write!(
                f,
                "tipo de requisição `{}` do método `{}` não encontrado no descriptor (compile com --include_imports)",
                type_name, method
            ),
            BuildCheckError::MissingPackage { service } => write!(
                f,
                "serviço `{}` sem diretiva `package` (exige pacote versionado `<app>.<superfície>.<feature>.vN`)",
                service
            ),
            BuildCheckError::UnsupportedSyntax { file, syntax } => write!(
                f,
                "arquivo `{}` usa sintaxe `{}` não suportada; use `syntax = \"proto3\"`",
                file, syntax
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

pub fn protoc_env_ignored() -> Option<String> {
    let p = std::env::var("PROTOC").ok()?;
    let trimmed = p.trim();
    if !trimmed.is_empty() && !Path::new(trimmed).exists() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("{}_{}_{}_{}", prefix, pid, nanos, seq));
            match create_private_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "não foi possível criar diretório temporário exclusivo",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

pub fn parse_protoc_version(output: &str) -> Option<(u32, u32)> {
    let ver_token = output
        .split_whitespace()
        .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = ver_token.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .and_then(|p| p.split('-').next())
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    Some((major, minor))
}

pub fn check_protoc_version(protoc_bin: &str) -> Result<(u32, u32), BuildCheckError> {
    let output = Command::new(protoc_bin)
        .arg("--version")
        .output()
        .map_err(|e| {
            BuildCheckError::ProtocMissing(format!(
                "não foi possível executar `{}` ({}). Instale o protoc (Linux: `apt install protobuf-compiler`, macOS: `brew install protobuf`, Windows: `winget install Google.Protobuf`) ou defina PROTOC=/caminho/para/protoc",
                protoc_bin, e
            ))
        })?;

    if !output.status.success() {
        return Err(BuildCheckError::ProtocFailed(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    let parsed = parse_protoc_version(trimmed).ok_or_else(|| {
        BuildCheckError::ProtocFailed(format!(
            "saída inesperada de `{} --version`: `{}`",
            protoc_bin, trimmed
        ))
    })?;

    if parsed < MIN_PROTOC_VERSION {
        return Err(BuildCheckError::ProtocTooOld {
            found: trimmed.to_string(),
            minimum: "3.15",
        });
    }

    Ok(parsed)
}

/// Compila os `.proto` com `protoc` preservando imports e todas as extensões customizadas.
pub fn compile_descriptor_bytes(proto_dirs: &[&Path]) -> Result<Vec<u8>, BuildCheckError> {
    let protoc_bin = resolve_protoc();
    compile_descriptor_bytes_with_protoc(proto_dirs, &protoc_bin)
}

pub fn compile_descriptor_bytes_with_protoc(
    proto_dirs: &[&Path],
    protoc_bin: &str,
) -> Result<Vec<u8>, BuildCheckError> {
    let mut proto_files = Vec::new();
    for dir in proto_dirs {
        collect_proto_files(dir, &mut proto_files)?;
    }
    if proto_files.is_empty() {
        return Err(BuildCheckError::NoProtoFiles);
    }

    check_protoc_version(protoc_bin)?;

    let temp = PrivateTempDir::new("vexrs_desc")?;
    let out_file = temp.path().join("descriptor.bin");

    let mut cmd = Command::new(protoc_bin);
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
            "não foi possível executar `{}` ({}). Instale o protoc ou defina PROTOC",
            protoc_bin, e
        ))
    })?;

    if !output.status.success() {
        return Err(BuildCheckError::ProtocFailed(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }

    let bytes = fs::read(&out_file)?;
    Ok(bytes)
}

/// Compila os `.proto` usando o binário `protoc` informado e retorna o [`PolicyModel`].
pub fn load_policy_model_with_protoc(
    proto_dirs: &[&Path],
    protoc_bin: &str,
) -> Result<PolicyModel, BuildCheckError> {
    let bytes = compile_descriptor_bytes_with_protoc(proto_dirs, protoc_bin)?;
    policy_model_from_descriptor_bytes(&bytes)
}

/// Compila os `.proto` e retorna o [`PolicyModel`] extraído dos bytes brutos.
pub fn load_policy_model(proto_dirs: &[&Path]) -> Result<PolicyModel, BuildCheckError> {
    let protoc_bin = resolve_protoc();
    load_policy_model_with_protoc(proto_dirs, &protoc_bin)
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

    let mut raw_messages: HashMap<String, Vec<RawField>> = HashMap::new();
    for file in &files {
        if file.package != "google.protobuf" && file.syntax != "proto3" {
            let reported = if file.syntax.is_empty() {
                "proto2".to_string()
            } else {
                file.syntax.clone()
            };
            return Err(BuildCheckError::UnsupportedSyntax {
                file: file.name.clone(),
                syntax: reported,
            });
        }
        if !file.services.is_empty() && file.package.trim().is_empty() {
            return Err(BuildCheckError::MissingPackage {
                service: file.services[0].name.clone(),
            });
        }
        for (full_name, fields) in &file.messages {
            raw_messages.insert(full_name.clone(), fields.clone());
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
                let full_method = if file.package.is_empty() {
                    format!("{}/{}", svc.name, m.name)
                } else {
                    format!("{}.{}/{}", file.package, svc.name, m.name)
                };
                let raw_req_fields = raw_messages.get(lookup_key).ok_or_else(|| {
                    BuildCheckError::UnresolvedRequestType {
                        method: full_method,
                        type_name: m.input_type.clone(),
                    }
                })?;
                let mut visited = HashSet::new();
                visited.insert(lookup_key.to_string());
                let request_fields = resolve_fields(raw_req_fields, &raw_messages, &mut visited, 1);
                methods.push(MethodInfo {
                    name: m.name,
                    policy: m.policy,
                    request_fields,
                    client_streaming: m.client_streaming,
                    server_streaming: m.server_streaming,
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

    Ok(PolicyModel {
        schema_version: PolicyModel::CURRENT_SCHEMA_VERSION,
        services,
    })
}

fn resolve_fields(
    raw_fields: &[RawField],
    raw_messages: &HashMap<String, Vec<RawField>>,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Vec<FieldInfo> {
    raw_fields
        .iter()
        .map(|f| {
            let nested_fields =
                if f.is_message && depth < MAX_MESSAGE_NESTING_DEPTH && !f.type_name.is_empty() {
                    let key = f.type_name.trim_start_matches('.');
                    if visited.insert(key.to_string()) {
                        let sub = raw_messages
                            .get(key)
                            .map(|sub_fields| {
                                resolve_fields(sub_fields, raw_messages, visited, depth + 1)
                            })
                            .unwrap_or_default();
                        visited.remove(key);
                        sub
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
            FieldInfo {
                name: f.name.clone(),
                policy: f.policy.clone(),
                nested_fields,
            }
        })
        .collect()
}

struct RawFile {
    name: String,
    package: String,
    syntax: String,
    messages: Vec<(String, Vec<RawField>)>,
    services: Vec<RawService>,
}

#[derive(Clone)]
struct RawField {
    name: String,
    policy: Option<FieldPolicy>,
    is_message: bool,
    type_name: String,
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
    client_streaming: bool,
    server_streaming: bool,
}

fn read_len_delimited<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], BuildCheckError> {
    let len_u64 = decode_varint(buf)?;
    if len_u64 > buf.remaining() as u64 {
        return Err(BuildCheckError::Decode(
            "buffer truncado em campo length-delimited".to_string(),
        ));
    }
    let len = len_u64 as usize;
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
    let mut file_name = String::new();
    let mut package = String::new();
    let mut syntax = String::new();
    let mut raw_messages = Vec::new();
    let mut services = Vec::new();

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => file_name = read_string(&mut buf)?,
            (2, WireType::LengthDelimited) => package = read_string(&mut buf)?,
            (4, WireType::LengthDelimited) => raw_messages.push(read_len_delimited(&mut buf)?),
            (6, WireType::LengthDelimited) => {
                services.push(decode_service(read_len_delimited(&mut buf)?)?);
            }
            (12, WireType::LengthDelimited) => syntax = read_string(&mut buf)?,
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    let mut messages = Vec::new();
    for msg_bytes in raw_messages {
        decode_message(msg_bytes, &package, 0, &mut messages)?;
    }

    Ok(RawFile {
        name: file_name,
        package,
        syntax,
        messages,
        services,
    })
}

fn decode_message(
    mut buf: &[u8],
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, Vec<RawField>)>,
) -> Result<(), BuildCheckError> {
    if depth > MAX_MESSAGE_NESTING_DEPTH {
        return Err(BuildCheckError::Decode(format!(
            "profundidade de mensagens aninhadas excedeu o limite ({})",
            MAX_MESSAGE_NESTING_DEPTH
        )));
    }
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
        decode_message(n, &full_name, depth + 1, out)?;
    }
    out.push((full_name, fields));
    Ok(())
}

fn decode_field(mut buf: &[u8]) -> Result<RawField, BuildCheckError> {
    const TYPE_MESSAGE: u64 = 11;
    let mut name = String::new();
    let mut policy = None;
    let mut is_message = false;
    let mut type_name = String::new();

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => name = read_string(&mut buf)?,
            (5, WireType::Varint) => is_message = decode_varint(&mut buf)? == TYPE_MESSAGE,
            (6, WireType::LengthDelimited) => type_name = read_string(&mut buf)?,
            (8, WireType::LengthDelimited) => {
                policy = decode_field_options(read_len_delimited(&mut buf)?)?;
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    Ok(RawField {
        name,
        policy,
        is_message,
        type_name,
    })
}

fn decode_field_options(mut buf: &[u8]) -> Result<Option<FieldPolicy>, BuildCheckError> {
    let mut policy: Option<FieldPolicy> = None;
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == EXT_FIELD_POLICY && wire == WireType::LengthDelimited {
            let fp = policy.get_or_insert_with(FieldPolicy::default);
            decode_field_policy_into(read_len_delimited(&mut buf)?, fp)?;
        } else {
            skip(wire, tag, &mut buf)?;
        }
    }
    Ok(policy)
}

fn decode_field_policy_into(mut buf: &[u8], fp: &mut FieldPolicy) -> Result<(), BuildCheckError> {
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::Varint) => fp.target = decode_varint(&mut buf)? != 0,
            (2, WireType::LengthDelimited) => fp.reason = read_string(&mut buf)?,
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(())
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
    let mut policy: Option<ServicePolicy> = None;
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == EXT_SERVICE_POLICY && wire == WireType::LengthDelimited {
            let sp = policy.get_or_insert_with(ServicePolicy::default);
            decode_service_policy_into(read_len_delimited(&mut buf)?, sp)?;
        } else {
            skip(wire, tag, &mut buf)?;
        }
    }
    Ok(policy)
}

fn decode_service_policy_into(
    mut buf: &[u8],
    sp: &mut ServicePolicy,
) -> Result<(), BuildCheckError> {
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::Varint) => sp.surface = surface_from_i32(decode_varint(&mut buf)? as i32),
            (2, WireType::Varint) => {
                sp.default_scope = scope_from_i32(decode_varint(&mut buf)? as i32);
            }
            (3, WireType::Varint) => {
                sp.default_engine_stage = engine_stage_from_i32(decode_varint(&mut buf)? as i32);
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(())
}

fn decode_method(mut buf: &[u8]) -> Result<RawMethod, BuildCheckError> {
    let mut name = String::new();
    let mut input_type = String::new();
    let mut policy = None;
    let mut client_streaming = false;
    let mut server_streaming = false;

    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::LengthDelimited) => name = read_string(&mut buf)?,
            (2, WireType::LengthDelimited) => input_type = read_string(&mut buf)?,
            (4, WireType::LengthDelimited) => {
                policy = decode_method_options(read_len_delimited(&mut buf)?)?;
            }
            (5, WireType::Varint) => client_streaming = decode_varint(&mut buf)? != 0,
            (6, WireType::Varint) => server_streaming = decode_varint(&mut buf)? != 0,
            _ => skip(wire, tag, &mut buf)?,
        }
    }

    Ok(RawMethod {
        name,
        input_type,
        policy,
        client_streaming,
        server_streaming,
    })
}

fn decode_method_options(mut buf: &[u8]) -> Result<Option<MethodPolicy>, BuildCheckError> {
    let mut policy: Option<MethodPolicy> = None;
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        if tag == EXT_METHOD_POLICY && wire == WireType::LengthDelimited {
            let mp = policy.get_or_insert_with(MethodPolicy::default);
            decode_method_policy_into(read_len_delimited(&mut buf)?, mp)?;
        } else {
            skip(wire, tag, &mut buf)?;
        }
    }
    Ok(policy)
}

fn decode_method_policy_into(mut buf: &[u8], mp: &mut MethodPolicy) -> Result<(), BuildCheckError> {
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
            (8, WireType::LengthDelimited) => {
                let ep = mp.engine.get_or_insert_with(EnginePolicy::default);
                decode_engine_policy_into(read_len_delimited(&mut buf)?, ep)?;
            }
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(())
}

fn decode_engine_policy_into(mut buf: &[u8], ep: &mut EnginePolicy) -> Result<(), BuildCheckError> {
    while buf.has_remaining() {
        let (tag, wire) = decode_key(&mut buf)?;
        match (tag, wire) {
            (1, WireType::Varint) => {
                ep.stage = engine_stage_from_i32(decode_varint(&mut buf)? as i32);
            }
            (2, WireType::LengthDelimited) => ep.resource_type = read_string(&mut buf)?,
            _ => skip(wire, tag, &mut buf)?,
        }
    }
    Ok(())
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

fn engine_stage_from_i32(v: i32) -> EngineStage {
    match v {
        1 => EngineStage::Off,
        2 => EngineStage::Gate,
        3 => EngineStage::Resource,
        4 => EngineStage::GateAndResource,
        _ => EngineStage::Unspecified,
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
    fn compiles_widget_fixture_proto_and_preserves_all_policy_options() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let fixture_proto = vexrs_test_fixtures::proto_dir();

        let model = check(&[vexrs_proto.as_path(), fixture_proto])
            .expect("fixture.v1 deve compilar e passar todas as invariantes");

        assert_eq!(model.services.len(), 1);
        let svc = &model.services[0];
        assert_eq!(svc.full_name(), "fixture.v1.WidgetService");
        assert_eq!(
            svc.policy,
            Some(ServicePolicy {
                surface: Surface::Api,
                default_scope: Scope::Tenant,
                ..ServicePolicy::default()
            })
        );
        assert_eq!(svc.methods.len(), 7);
        assert_eq!(svc.methods[0].name, "ListWidgets");
        assert!(svc.methods[0].policy.as_ref().unwrap().read_only);
        assert_eq!(svc.methods[1].name, "CreateWidget");
        assert!(svc.methods[1].policy.as_ref().unwrap().idempotent);
        assert_eq!(svc.methods[1].request_fields[0].name, "data");
        assert_eq!(svc.methods[2].name, "DeleteWidget");
        assert_eq!(
            svc.methods[2].policy.as_ref().unwrap().min_role,
            MinRole::AdminRole
        );
        assert_eq!(
            svc.methods[2].policy.as_ref().unwrap().api_key,
            ApiKeyAccess::Denied
        );
        assert_eq!(svc.methods[3].name, "GetWidgetPrefs");
        assert_eq!(svc.methods[3].policy.as_ref().unwrap().scope, Scope::User);
        assert_eq!(svc.methods[4].name, "InspectWidget");
        assert_eq!(
            svc.methods[4].policy.as_ref().unwrap().scope,
            Scope::Resource
        );
        assert_eq!(svc.methods[5].name, "CheckHealth");
        assert_eq!(svc.methods[5].policy.as_ref().unwrap().scope, Scope::None);
        assert!(svc.methods[5].policy.as_ref().unwrap().rate.is_some());
        assert_eq!(svc.methods[6].name, "WatchWidgets");
        assert!(svc.methods[6].server_streaming);

        let err = check(&[
            vexrs_proto.as_path(),
            vexrs_test_fixtures::invalid_proto_dir(),
        ])
        .unwrap_err();
        let BuildCheckError::Violations(vs) = err else {
            panic!(
                "esperado Violations para invalid_proto_dir, obtido: {:?}",
                err
            );
        };
        assert!(vs.iter().any(|v| v.invariant == Invariant::I1));
        assert!(vs.iter().any(|v| v.invariant == Invariant::I13));
    }

    #[test]
    fn regression_prost_types_roundtrip_drops_policy_options() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let fixture_proto = vexrs_test_fixtures::proto_dir();

        let raw_bytes = compile_descriptor_bytes(&[vexrs_proto.as_path(), fixture_proto])
            .expect("compilação com protoc");

        // Pitfall: decoding and re-encoding via prost_types drops unknown custom extensions.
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
        let fixture_proto = vexrs_test_fixtures::proto_dir();
        let out_file =
            std::env::temp_dir().join(format!("vexrs_roundtrip_{}.bin", std::process::id()));

        let model_build =
            write_descriptor_and_check(&[vexrs_proto.as_path(), fixture_proto], &out_file).unwrap();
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

    /// Constrói um `FileDescriptorSet` binário mínimo com extensão `(vexrs.policy.v1.method)` preservada
    /// cujo `input_type` aponta para um tipo ausente do conjunto, para testar falha fechada.
    fn encode_varint_u64(mut v: u64, out: &mut Vec<u8>) {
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
        encode_varint_u64(((field as u64) << 3) | 2, out);
        encode_varint_u64(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn encode_varint_field(field: u32, val: u64, out: &mut Vec<u8>) {
        encode_varint_u64((field as u64) << 3, out);
        encode_varint_u64(val, out);
    }

    #[test]
    fn unresolved_request_type_is_rejected_instead_of_failing_open() {
        // MethodPolicy { auth: REQUIRED (1), scope: TENANT (1), min_role: MEMBER (1), api_key: DENIED (2) }
        let mut mp = Vec::new();
        encode_varint_field(1, 1, &mut mp);
        encode_varint_field(2, 1, &mut mp);
        encode_varint_field(3, 1, &mut mp);
        encode_varint_field(4, 2, &mut mp);

        // MethodOptions { [50101] = mp }
        let mut m_opts = Vec::new();
        encode_ld(EXT_METHOD_POLICY, &mp, &mut m_opts);

        // MethodDescriptorProto { name = "Ghost", input_type = ".app.api.ghost.v1.MissingRequest", options = m_opts }
        let mut method = Vec::new();
        encode_ld(1, b"Ghost", &mut method);
        encode_ld(2, b".app.api.ghost.v1.MissingRequest", &mut method);
        encode_ld(4, &m_opts, &mut method);

        // ServiceDescriptorProto { name = "GhostService", method = [method] }
        let mut service = Vec::new();
        encode_ld(1, b"GhostService", &mut service);
        encode_ld(2, &method, &mut service);

        // FileDescriptorProto { package = "app.api.ghost.v1", service = [service], syntax = "proto3" }
        let mut file = Vec::new();
        encode_ld(2, b"app.api.ghost.v1", &mut file);
        encode_ld(6, &service, &mut file);
        encode_ld(12, b"proto3", &mut file);

        // FileDescriptorSet { file = [file] }
        let mut fds = Vec::new();
        encode_ld(1, &file, &mut fds);

        let err = policy_model_from_descriptor_bytes(&fds)
            .expect_err("tipo de requisição ausente deve falhar fechado, nunca virar lista vazia");
        assert!(
            matches!(err, BuildCheckError::UnresolvedRequestType { .. }),
            "esperado UnresolvedRequestType, obtido: {:?}",
            err
        );
    }

    #[test]
    fn protoc_missing_and_too_old_return_actionable_errors() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let err = compile_descriptor_bytes_with_protoc(
            &[vexrs_proto.as_path()],
            "/caminho/inexistente/protoc",
        )
        .unwrap_err();
        assert!(
            matches!(err, BuildCheckError::ProtocMissing(ref msg) if msg.contains("PROTOC")),
            "esperado ProtocMissing com instruções, obtido: {:?}",
            err
        );

        assert_eq!(parse_protoc_version("libprotoc 3.15.0"), Some((3, 15)));
        assert_eq!(parse_protoc_version("libprotoc 36.2"), Some((36, 2)));
        assert_eq!(parse_protoc_version("libprotoc 25.1-rc1"), Some((25, 1)));

        let tmp_dir =
            std::env::temp_dir().join(format!("vexrs_fake_protoc_{}", std::process::id()));
        fs::create_dir_all(&tmp_dir).unwrap();
        #[cfg(windows)]
        let fake_protoc = {
            let p = tmp_dir.join("protoc_old.cmd");
            fs::write(&p, "@echo off\r\necho libprotoc 3.11.4\r\n").unwrap();
            p
        };
        #[cfg(not(windows))]
        let fake_protoc = {
            use std::os::unix::fs::PermissionsExt;
            let p = tmp_dir.join("protoc_old.sh");
            fs::write(&p, "#!/bin/sh\necho 'libprotoc 3.11.4'\n").unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
            p
        };

        let old_err = check_protoc_version(fake_protoc.to_str().unwrap()).unwrap_err();
        let _ = fs::remove_dir_all(&tmp_dir);
        assert!(
            matches!(old_err, BuildCheckError::ProtocTooOld { .. }),
            "esperado ProtocTooOld, obtido: {:?}",
            old_err
        );
    }

    #[test]
    fn load_with_protoc_missing_binary_is_actionable() {
        let root = repo_root();
        let vexrs_proto = root.join("proto");
        let err =
            load_policy_model_with_protoc(&[vexrs_proto.as_path()], "/caminho/inexistente/protoc")
                .unwrap_err();
        assert!(
            matches!(err, BuildCheckError::ProtocMissing(ref msg) if msg.contains("PROTOC")),
            "esperado ProtocMissing, obtido: {:?}",
            err
        );
    }

    #[test]
    fn temp_dir_is_removed_on_success_and_on_failure() {
        let dir_ok = {
            let guard = PrivateTempDir::new("vexrs_test_ok").unwrap();
            let p = guard.path().to_path_buf();
            assert!(p.is_dir());
            p
        };
        assert!(
            !dir_ok.exists(),
            "temp dir deveria ser removido no Drop em sucesso: {}",
            dir_ok.display()
        );

        let dir_err = {
            let res: Result<PathBuf, &'static str> = (|| {
                let guard = PrivateTempDir::new("vexrs_test_err").unwrap();
                let p = guard.path().to_path_buf();
                let _ = p;
                if true {
                    return Err("erro simulado");
                }
                Ok(guard.path().to_path_buf())
            })();
            assert!(res.is_err());
            let candidates: Vec<PathBuf> = fs::read_dir(std::env::temp_dir())
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n.starts_with(&format!("vexrs_test_err_{}_", std::process::id()))
                    })
                })
                .collect();
            candidates
        };
        assert!(
            dir_err.is_empty(),
            "temp dir deveria ser removido no Drop em erro: {:?}",
            dir_err
        );
    }

    #[test]
    fn protoc_env_ignored_reports_stale_env() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = ENV_LOCK.lock().unwrap();
        let prev = std::env::var_os("PROTOC");
        std::env::set_var("PROTOC", "/caminho/inexistente/protoc");
        let ignored = protoc_env_ignored();
        match prev {
            Some(v) => std::env::set_var("PROTOC", v),
            None => std::env::remove_var("PROTOC"),
        }
        assert_eq!(ignored.as_deref(), Some("/caminho/inexistente/protoc"));
    }
}
