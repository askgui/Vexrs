//! Resolve a configuração em estruturas prontas para execução: descriptor, corpos
//! codificados, credenciais e alvo.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor};
use serde_json::Value;
use vexrs_policy::PolicyModel;

use crate::code::Code;
use crate::config::{split_method, Config, Idempotency, Transport};
use crate::cred::{resolve_persona, PersonaRt};
use crate::safety::{resolve, TargetUrl};
use crate::template;
use crate::wire;
use crate::Result;

/// Fonte do descriptor, na ordem de precedência: argumentos da CLI, depois `[proto]`.
#[derive(Debug, Clone, Default)]
pub struct ProtoArgs {
    pub dirs: Vec<PathBuf>,
    pub descriptor: Option<PathBuf>,
    pub protoc: Option<String>,
}

/// Carrega os bytes do descriptor set (de arquivo ou compilando os `.proto`).
pub fn load_descriptor_bytes(
    cfg_proto: &crate::config::ProtoSource,
    args: &ProtoArgs,
) -> Result<Vec<u8>> {
    let descriptor = args
        .descriptor
        .clone()
        .or_else(|| cfg_proto.descriptor.as_ref().map(PathBuf::from));
    if let Some(path) = descriptor {
        return std::fs::read(&path).map_err(|e| {
            format!(
                "não foi possível ler o descriptor `{}`: {e}",
                path.display()
            )
        });
    }
    let dirs: Vec<PathBuf> = if !args.dirs.is_empty() {
        args.dirs.clone()
    } else if !cfg_proto.dirs.is_empty() {
        cfg_proto.dirs.iter().map(PathBuf::from).collect()
    } else if Path::new("proto").is_dir() {
        vec![PathBuf::from("proto")]
    } else {
        return Err(
            "informe os `.proto` (--proto <DIR>), um descriptor (--descriptor <ARQ>) ou `[proto]` no arquivo de configuração"
                .into(),
        );
    };
    let refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    let bytes = match &args.protoc {
        Some(p) => vexrs_build::compile_descriptor_bytes_with_protoc(&refs, p),
        None => vexrs_build::compile_descriptor_bytes(&refs),
    };
    bytes.map_err(|e| format!("{e}"))
}

pub fn policy_model(bytes: &[u8]) -> Result<PolicyModel> {
    vexrs_build::policy_model_from_descriptor_bytes(bytes).map_err(|e| format!("{e}"))
}

pub struct StepRt {
    /// `pacote.Servico/Metodo` (rótulo nos relatórios).
    pub method: String,
    pub path: String,
    pub input: MessageDescriptor,
    pub body: Value,
    pub templated: bool,
    /// Quadro já codificado quando o corpo não tem marcadores de execução.
    pub static_frame: Option<Bytes>,
    pub expect: Code,
    pub idempotency: Idempotency,
}

pub struct JourneyRt {
    pub name: String,
    pub weight: u32,
    pub think: (u64, u64),
    /// Índice da persona dona da jornada (ou `None` para qualquer uma).
    pub persona: Option<usize>,
    pub steps: Vec<StepRt>,
}

pub struct Prepared {
    pub cfg: Config,
    pub personas: Vec<PersonaRt>,
    pub journeys: Vec<JourneyRt>,
    pub target: TargetUrl,
    pub addr: SocketAddr,
    pub grpc_web: bool,
    pub run_id: u64,
}

impl Prepared {
    /// Persona atribuída ao usuário virtual `vu`, respeitando os pesos (determinístico).
    pub fn persona_for(&self, vu: u32) -> usize {
        let total: u64 = self.personas.iter().map(|p| p.weight as u64).sum();
        let mut slot = (vu as u64) % total.max(1);
        for (i, p) in self.personas.iter().enumerate() {
            if slot < p.weight as u64 {
                return i;
            }
            slot -= p.weight as u64;
        }
        0
    }

    /// Jornadas que a persona pode executar.
    pub fn journeys_for(&self, persona: usize) -> Vec<usize> {
        self.journeys
            .iter()
            .enumerate()
            .filter(|(_, j)| j.persona.is_none_or(|p| p == persona))
            .map(|(i, _)| i)
            .collect()
    }
}

fn encode_body(input: &MessageDescriptor, body: &Value) -> Result<Vec<u8>> {
    let json = if body.is_null() {
        Value::Object(Default::default())
    } else {
        body.clone()
    };
    let msg = DynamicMessage::deserialize(input.clone(), json)
        .map_err(|e| format!("corpo incompatível com `{}`: {e}", input.full_name()))?;
    Ok(msg.encode_to_vec())
}

/// Codifica um corpo renderizado e o enquadra.
pub fn encode_frame(input: &MessageDescriptor, body: &Value) -> Result<Bytes> {
    Ok(wire::frame(&encode_body(input, body)?))
}

pub async fn prepare(cfg: Config, descriptor: &[u8], target: TargetUrl) -> Result<Prepared> {
    let pool =
        DescriptorPool::decode(descriptor).map_err(|e| format!("descriptor inválido: {e}"))?;

    let personas: Vec<PersonaRt> = cfg
        .personas
        .iter()
        .map(resolve_persona)
        .collect::<Result<_>>()?;

    let mut journeys = Vec::new();
    for j in &cfg.journeys {
        let owner = match &j.persona {
            Some(name) => cfg.personas.iter().position(|p| &p.name == name),
            None => None,
        };
        let mut steps = Vec::new();
        for s in &j.steps {
            let (svc_name, method_name) = split_method(&s.method)?;
            let svc = pool.get_service_by_name(svc_name).ok_or_else(|| {
                format!(
                    "jornada `{}`: serviço `{svc_name}` não existe no descriptor",
                    j.name
                )
            })?;
            let m = svc
                .methods()
                .find(|m| m.name() == method_name)
                .ok_or_else(|| format!("jornada `{}`: método `{}` não existe", j.name, s.method))?;
            if m.is_client_streaming() || m.is_server_streaming() {
                return Err(format!(
                    "jornada `{}`: `{}` usa streaming, que não é suportado pelo teste de carga",
                    j.name, s.method
                ));
            }
            let body = template::resolve_env(&s.body)?;
            let templated = template::contains_runtime_markers(&body);
            let input = m.input();
            let static_frame = if templated {
                // Valida a forma do corpo com marcadores substituídos por valores de exemplo.
                let mut rng = template::Rng::new(1);
                let sample = template::render(&body, 0, 0, &mut rng);
                encode_body(&input, &sample)?;
                None
            } else {
                Some(encode_frame(&input, &body)?)
            };
            steps.push(StepRt {
                method: s.method.clone(),
                path: format!("/{}", s.method),
                input,
                body,
                templated,
                static_frame,
                expect: s.expect,
                idempotency: s.idempotency,
            });
        }
        journeys.push(JourneyRt {
            name: j.name.clone(),
            weight: j.weight,
            think: (j.think_ms[0], j.think_ms[1]),
            persona: owner,
            steps,
        });
    }

    let addr = resolve(&target).await?;
    let run_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let grpc_web = cfg.target.transport == Transport::GrpcWeb;
    Ok(Prepared {
        cfg,
        personas,
        journeys,
        target,
        addr,
        grpc_web,
        run_id,
    })
}
