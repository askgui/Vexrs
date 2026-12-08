//! Project and service scaffold generators (`vexrs new app`, `vexrs new service`, `vexrs gen`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use vexrs_policy::Surface;

const EMBEDDED_POLICY_PROTO: &str = include_str!("../proto/vexrs/policy/v1/policy.proto");
const EMBEDDED_COMMON_PROTO: &str = include_str!("../proto/vexrs/common/v1/common.proto");

fn validate_ident(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{} não pode ser vazio", label));
    }
    let normalized: String = trimmed
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    if !normalized
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        || !normalized
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase())
    {
        return Err(format!(
            "{} `{}` inválido: use letras minúsculas, dígitos ou `_`/`-`, começando por letra",
            label, raw
        ));
    }
    Ok(normalized)
}

fn to_pascal_case(snake: &str) -> String {
    snake
        .split('_')
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

pub fn parse_surface(raw: &str) -> Result<Surface, String> {
    match raw.to_ascii_lowercase().as_str() {
        "api" => Ok(Surface::Api),
        "portal" => Ok(Surface::Portal),
        "admin" => Ok(Surface::Admin),
        "internal" => Ok(Surface::Internal),
        other => Err(format!(
            "superfície inválida `{}` (use api, portal, admin ou internal)",
            other
        )),
    }
}

fn write_new_file(path: &Path, content: &str, force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "arquivo já existe: `{}` (use --force para sobrescrever)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("falha ao criar diretório `{}`: {}", parent.display(), e))?;
    }
    fs::write(path, content).map_err(|e| format!("falha ao gravar `{}`: {}", path.display(), e))
}

#[derive(Debug, Clone)]
pub struct NewAppResult {
    pub root: PathBuf,
    pub created_files: Vec<PathBuf>,
}

pub fn scaffold_new_app(
    name: &str,
    parent_dir: &Path,
    force: bool,
) -> Result<NewAppResult, String> {
    let app_snake = validate_ident(name, "nome do app")?;
    let app_kebab = app_snake.replace('_', "-");
    let root = parent_dir.join(&app_kebab);

    if root.exists() && !force {
        let has_entries = fs::read_dir(&root)
            .map(|mut d| d.next().is_some())
            .unwrap_or(false);
        if has_entries {
            return Err(format!(
                "diretório `{}` já existe e não está vazio (use --force para sobrescrever)",
                root.display()
            ));
        }
    }

    let cargo_toml = "\
[workspace]
resolver = \"2\"
members = [\"server\"]
"
    .to_string();

    let buf_yaml = "\
version: v2
modules:
  - path: proto
lint:
  use:
    - STANDARD
  except:
    - ENUM_VALUE_PREFIX
breaking:
  use:
    - FILE
";

    let buf_gen_yaml = "\
version: v2
plugins:
  - remote: buf.build/bufbuild/es
    out: web/src/gen
    opt: [target=ts]
  - remote: buf.build/connectrpc/query-es
    out: web/src/gen
    opt: [target=ts]
";

    let server_cargo = format!(
        "[package]\n\
         name = \"{}-server\"\n\
         version = \"0.1.0\"\n\
         edition = \"2021\"\n\n\
         [dependencies]\n\
         http = \"1\"\n\
         prost = \"0.14\"\n\
         thiserror = \"2\"\n\
         tokio = {{ version = \"1\", features = [\"macros\", \"rt-multi-thread\"] }}\n\
         tonic = \"0.14\"\n\
         tonic-prost = \"0.14\"\n\
         tonic-web = \"0.14\"\n\
         tower-http = {{ version = \"0.6\", features = [\"cors\"] }}\n\
         vexrs-build = \"0.1.0\"\n\
         vexrs-core = \"0.1.0\"\n\
         vexrs-errors = \"0.1.0\"\n\
         vexrs-server = \"0.1.0\"\n\n\
         [build-dependencies]\n\
         tonic-prost-build = \"0.14\"\n\
         vexrs-build = \"0.1.0\"\n",
        app_kebab
    );

    let server_build = "\
use std::path::{Path, PathBuf};

fn main() {
    let out = PathBuf::from(std::env::var(\"OUT_DIR\").unwrap());
    vexrs_build::write_descriptor_and_check(
        &[Path::new(\"../proto\")],
        &out.join(\"vexrs_descriptor.bin\"),
    )
    .expect(\"política .proto inválida — corrija com `vexrs check`\");
}
";

    let server_lib = "\
pub mod services {}

pub const DESCRIPTOR_BYTES: &[u8] =
    include_bytes!(concat!(env!(\"OUT_DIR\"), \"/vexrs_descriptor.bin\"));
";

    let server_main = format!(
        "fn main() {{\n    println!(\"Servidor {} pronto. Adicione um serviço com `vexrs new service <nome> --surface api`.\");\n}}\n",
        app_kebab
    );

    let web_pkg = format!(
        "{{\n\
         \x20 \"name\": \"{}-web\",\n\
         \x20 \"private\": true,\n\
         \x20 \"type\": \"module\",\n\
         \x20 \"scripts\": {{\n\
         \x20   \"typecheck\": \"tsc --noEmit\"\n\
         \x20 }},\n\
         \x20 \"dependencies\": {{\n\
         \x20   \"@connectrpc/connect\": \"^2.0.0\",\n\
         \x20   \"@connectrpc/connect-web\": \"^2.0.0\",\n\
         \x20   \"@vexrs/client\": \"^0.1.0\",\n\
         \x20   \"@vexrs/react\": \"^0.1.0\",\n\
         \x20   \"react\": \"^19.0.0\"\n\
         \x20 }},\n\
         \x20 \"devDependencies\": {{\n\
         \x20   \"@types/react\": \"^18.3.0\",\n\
         \x20   \"typescript\": \"^5.6.0\"\n\
         \x20 }}\n\
         }}\n",
        app_kebab
    );

    let web_tsconfig = "\
{
  \"compilerOptions\": {
    \"target\": \"ES2022\",
    \"module\": \"ESNext\",
    \"moduleResolution\": \"Bundler\",
    \"strict\": true,
    \"jsx\": \"react-jsx\",
    \"noEmit\": true
  },
  \"include\": [\"src\"]
}
";

    let web_transport = "\
import {
  createVexrsTransport,
  contextInterceptor,
  errorInterceptor,
} from '@vexrs/client';

export const transport = createVexrsTransport({
  baseUrl: 'http://127.0.0.1:8080',
  interceptors: [
    contextInterceptor({
      getToken: () => undefined,
      getContext: () => undefined,
    }),
    errorInterceptor({
      onUnauthenticated: () => {},
    }),
  ],
});
";

    let readme = format!(
        "# {0}\n\n\
         > Built with Vexrs: {1}.\n\n\
         Projeto criado com `vexrs new app {0}`.\n\n\
         ## Próximos passos\n\n\
         ```bash\n\
         vexrs new service notes --surface api\n\
         vexrs check   # vai recusar até preencher os TODOs de política no .proto\n\
         vexrs gen     # compila descriptor + tipos TypeScript via buf\n\
         ```\n",
        app_kebab,
        vexrs_core::TAGLINE
    );

    let files: Vec<(PathBuf, String)> = vec![
        (root.join("Cargo.toml"), cargo_toml),
        (root.join("buf.yaml"), buf_yaml.to_string()),
        (root.join("buf.gen.yaml"), buf_gen_yaml.to_string()),
        (root.join("README.md"), readme),
        (
            root.join("proto/vexrs/policy/v1/policy.proto"),
            EMBEDDED_POLICY_PROTO.to_string(),
        ),
        (
            root.join("proto/vexrs/common/v1/common.proto"),
            EMBEDDED_COMMON_PROTO.to_string(),
        ),
        (root.join("server/Cargo.toml"), server_cargo),
        (root.join("server/build.rs"), server_build.to_string()),
        (root.join("server/src/lib.rs"), server_lib.to_string()),
        (root.join("server/src/main.rs"), server_main),
        (root.join("web/package.json"), web_pkg),
        (root.join("web/tsconfig.json"), web_tsconfig.to_string()),
        (root.join("web/src/transport.ts"), web_transport.to_string()),
    ];

    let mut created_files = Vec::with_capacity(files.len());
    for (path, content) in files {
        write_new_file(&path, &content, force)?;
        created_files.push(path);
    }

    Ok(NewAppResult {
        root,
        created_files,
    })
}

#[derive(Debug, Clone)]
pub struct NewServiceResult {
    pub proto_file: PathBuf,
    pub created_files: Vec<PathBuf>,
}

pub fn scaffold_new_service(
    name: &str,
    surface: Surface,
    app_root: &Path,
    app_package: &str,
    force: bool,
) -> Result<NewServiceResult, String> {
    let feature = validate_ident(name, "nome do serviço")?;
    let pkg_root = validate_ident(app_package, "pacote do app")?;
    let segment = surface
        .package_segment()
        .ok_or("superfície não pode ser UNSPECIFIED")?;
    let pascal = to_pascal_case(&feature);
    let package = format!("{}.{}.{}.v1", pkg_root, segment, feature);

    let proto_rel = format!(
        "proto/{}/{}/{}/v1/{}.proto",
        pkg_root, segment, feature, feature
    );
    let proto_path = app_root.join(&proto_rel);

    // Never generate a permissive-by-default policy; UNSPECIFIED values force explicit choices.
    let proto_content = format!(
        "// Vexrs: {tagline}.\n\
         // Policy intentionally incomplete: replace TODOs before running `vexrs check`.\n\
         syntax = \"proto3\";\n\n\
         package {package};\n\n\
         import \"vexrs/policy/v1/policy.proto\";\n\n\
         service {pascal}Service {{\n\
         \x20 option (vexrs.policy.v1.service) = {{\n\
         \x20   surface: {surface}\n\
         \x20   // TODO(vexrs): defina `default_scope` (TENANT, ORGANIZATION, USER, RESOURCE ou NONE).\n\
         \x20   default_scope: SCOPE_UNSPECIFIED\n\
         \x20 }};\n\n\
         \x20 rpc List{pascal}(List{pascal}Request) returns (List{pascal}Response) {{\n\
         \x20   option (vexrs.policy.v1.method) = {{\n\
         \x20     // TODO(vexrs): decida auth (REQUIRED | ANONYMOUS), min_role e api_key.\n\
         \x20     auth: AUTH_UNSPECIFIED\n\
         \x20     scope: SCOPE_UNSPECIFIED\n\
         \x20     min_role: ROLE_UNSPECIFIED\n\
         \x20     api_key: API_KEY_UNSPECIFIED\n\
         \x20     read_only: true\n\
         \x20   }};\n\
         \x20 }}\n\n\
         \x20 rpc Create{pascal}(Create{pascal}Request) returns (Create{pascal}Response) {{\n\
         \x20   option (vexrs.policy.v1.method) = {{\n\
         \x20     // TODO(vexrs): decida auth (REQUIRED | ANONYMOUS), min_role, api_key e idempotent.\n\
         \x20     auth: AUTH_UNSPECIFIED\n\
         \x20     scope: SCOPE_UNSPECIFIED\n\
         \x20     min_role: ROLE_UNSPECIFIED\n\
         \x20     api_key: API_KEY_UNSPECIFIED\n\
         \x20   }};\n\
         \x20 }}\n\
         }}\n\n\
         message {pascal}Item {{\n\
         \x20 string id = 1;\n\
         \x20 string name = 2;\n\
         }}\n\n\
         message List{pascal}Request {{\n\
         \x20 uint32 page_size = 1;\n\
         \x20 string page_token = 2;\n\
         }}\n\n\
         message List{pascal}Response {{\n\
         \x20 repeated {pascal}Item items = 1;\n\
         \x20 string next_page_token = 2;\n\
         }}\n\n\
         message Create{pascal}Request {{\n\
         \x20 string name = 1;\n\
         }}\n\n\
         message Create{pascal}Response {{\n\
         \x20 {pascal}Item item = 1;\n\
         }}\n",
        tagline = vexrs_core::TAGLINE,
        package = package,
        pascal = pascal,
        surface = surface.as_str(),
    );

    let mod_rs = "pub mod error;\npub mod service;\n";

    let error_rs = format!(
        "use vexrs_core::TenantId;\n\
         use vexrs_errors::VexrsError;\n\n\
         #[derive(Debug, thiserror::Error, VexrsError)]\n\
         pub enum {pascal}Error {{\n\
         \x20   #[error(\"campo obrigatório ausente: {{0}}\")]\n\
         \x20   #[code(InvalidArgument)]\n\
         \x20   #[public(\"dados obrigatórios ausentes\")]\n\
         \x20   MissingArgument(&'static str),\n\n\
         \x20   #[error(\"recurso {{id}} não encontrado no tenant {{tenant}}\")]\n\
         \x20   #[code(NotFound)]\n\
         \x20   #[public(\"recurso não encontrado\")]\n\
         \x20   NotFound {{ id: String, tenant: TenantId }},\n\
         }}\n",
        pascal = pascal
    );

    let service_rs = format!(
        "use tonic::{{Request, Response, Status}};\n\
         use vexrs_server::RequestExt;\n\n\
         use super::error::{pascal}Error;\n\n\
         /// Handler fino para `{package}.{pascal}Service`.\n\
         /// Regra: obtenha escopo e ator apenas via `RequestExt`.\n\
         #[derive(Clone, Default)]\n\
         pub struct {pascal}Rpc;\n\n\
         impl {pascal}Rpc {{\n\
         \x20   pub fn extract_scope<T>(request: &Request<T>) -> Result<(vexrs_core::TenantId, vexrs_core::Actor), Status> {{\n\
         \x20       Ok((request.tenant()?, request.actor()?))\n\
         \x20   }}\n\n\
         \x20   pub fn require_name(raw: &str) -> Result<&str, Status> {{\n\
         \x20       let trimmed = raw.trim();\n\
         \x20       if trimmed.is_empty() {{\n\
         \x20           return Err({pascal}Error::MissingArgument(\"name\").into());\n\
         \x20       }}\n\
         \x20       Ok(trimmed)\n\
         \x20   }}\n\n\
         \x20   pub fn empty_response<T>(body: T) -> Response<T> {{\n\
         \x20       Response::new(body)\n\
         \x20   }}\n\
         }}\n",
        package = package,
        pascal = pascal
    );

    let hook_ts = format!(
        "import {{ useMutation, useQuery }} from '@vexrs/react';\n\
         // TODO: após rodar `vexrs gen`, importe os métodos gerados de '../gen/{pkg_root}/{segment}/{feature}/v1/{feature}_pb':\n\
         // import {{ list{pascal}, create{pascal} }} from '../gen/{pkg_root}/{segment}/{feature}/v1/{feature}_pb';\n\n\
         export {{ useQuery, useMutation }};\n",
        pkg_root = pkg_root,
        segment = segment,
        feature = feature,
        pascal = pascal,
    );

    let mod_path = app_root.join(format!("server/src/services/{}/mod.rs", feature));
    let err_path = app_root.join(format!("server/src/services/{}/error.rs", feature));
    let svc_path = app_root.join(format!("server/src/services/{}/service.rs", feature));
    let hook_path = app_root.join(format!("web/src/hooks/use{}.ts", pascal));
    let policy_path = app_root.join(format!("policies/{}.cedar", feature));

    let cedar_content = format!(
        "// Vexrs: {tagline}.\n\
         // Esqueleto gerado por `vexrs new service`: substitua o TODO antes de usar em produção.\n\
         @id(\"{feature}.todo\")\n\
         @vexrs_todo(\"defina quem pode chamar os métodos de {pascal}Service\")\n\
         permit (\n\
         \x20 principal is Vexrs::User,\n\
         \x20 action == Vexrs::Action::\"{package}.{pascal}Service/List{pascal}\",\n\
         \x20 resource\n\
         )\n\
         when {{ false }};\n",
        tagline = vexrs_core::TAGLINE,
        feature = feature,
        pascal = pascal,
        package = package,
    );

    let files = vec![
        (proto_path.clone(), proto_content),
        (mod_path, mod_rs.to_string()),
        (err_path, error_rs),
        (svc_path, service_rs),
        (hook_path, hook_ts),
        (policy_path, cedar_content),
    ];

    let mut created_files = Vec::with_capacity(files.len());
    for (path, content) in files {
        write_new_file(&path, &content, force)?;
        created_files.push(path);
    }

    Ok(NewServiceResult {
        proto_file: proto_path,
        created_files,
    })
}

pub fn run_gen(
    proto_dirs: &[&Path],
    descriptor_out: &Path,
    descriptor_only: bool,
) -> Result<usize, String> {
    let model = vexrs_build::write_descriptor_and_check(proto_dirs, descriptor_out)
        .map_err(|e| e.to_string())?;

    if !descriptor_only {
        let buf_ok = Command::new("buf").arg("--version").output().is_ok();
        if !buf_ok {
            return Err(
                "descriptor validado e gravado, mas `buf` não foi encontrado no PATH para gerar TypeScript \
                 (rode `vexrs doctor` ou passe `--descriptor-only`)"
                    .to_string(),
            );
        }
        let lint = Command::new("buf")
            .arg("lint")
            .output()
            .map_err(|e| format!("falha ao executar `buf lint`: {}", e))?;
        if !lint.status.success() {
            return Err(format!(
                "`buf lint` falhou:\n{}",
                String::from_utf8_lossy(&lint.stderr)
            ));
        }
        let gen = Command::new("buf")
            .arg("generate")
            .output()
            .map_err(|e| format!("falha ao executar `buf generate`: {}", e))?;
        if !gen.status.success() {
            return Err(format!(
                "`buf generate` falhou:\n{}",
                String::from_utf8_lossy(&gen.stderr)
            ));
        }
    }

    Ok(model.method_count())
}

pub fn run_gen_cedar_schema(
    proto_dirs: &[&Path],
    out_path: &Path,
    check_only: bool,
    opts: &vexrs_cedar::CedarSchemaOptions,
) -> Result<usize, String> {
    let model = vexrs_build::check(proto_dirs).map_err(|e| e.to_string())?;
    let expected = vexrs_cedar::generate_cedar_schema(&model, opts).map_err(|e| e.to_string())?;

    if check_only {
        let actual = fs::read_to_string(out_path).map_err(|e| {
            format!(
                "schema Cedar em `{}` não encontrado ou ilegível ({}); rode `vexrs gen --cedar-schema`",
                out_path.display(),
                e
            )
        })?;
        let norm_actual = actual.replace("\r\n", "\n");
        let norm_expected = expected.replace("\r\n", "\n");
        if norm_actual != norm_expected {
            return Err(format!(
                "schema Cedar em `{}` está desatualizado em relação ao `.proto`; rode `vexrs gen --cedar-schema`",
                out_path.display()
            ));
        }
        return Ok(model.method_count());
    }

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("falha ao criar diretório `{}`: {}", parent.display(), e))?;
    }
    fs::write(out_path, expected.as_bytes()).map_err(|e| {
        format!(
            "falha ao gravar schema Cedar em `{}`: {}",
            out_path.display(),
            e
        )
    })?;
    Ok(model.method_count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_protos_match_workspace_root() {
        let root_proto = Path::new(env!("CARGO_MANIFEST_DIR")).join("../proto");
        if !root_proto.exists() {
            return;
        }
        let root_policy = fs::read_to_string(root_proto.join("vexrs/policy/v1/policy.proto"))
            .expect("read root policy.proto")
            .replace("\r\n", "\n");
        let root_common = fs::read_to_string(root_proto.join("vexrs/common/v1/common.proto"))
            .expect("read root common.proto")
            .replace("\r\n", "\n");
        assert_eq!(EMBEDDED_POLICY_PROTO.replace("\r\n", "\n"), root_policy);
        assert_eq!(EMBEDDED_COMMON_PROTO.replace("\r\n", "\n"), root_common);
    }
}
