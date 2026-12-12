//! Project and service scaffold generators (`vexrs new app`, `vexrs new service`, `vexrs gen`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use vexrs_policy::Surface;

const EMBEDDED_POLICY_PROTO: &str = include_str!("../proto/vexrs/policy/v1/policy.proto");
const EMBEDDED_COMMON_PROTO: &str = include_str!("../proto/vexrs/common/v1/common.proto");

const EMBEDDED_SKILLS: &[(&str, &str)] = &[
    ("README.md", include_str!("../skills/README.md")),
    (
        "vexrs-setup/SKILL.md",
        include_str!("../skills/vexrs-setup/SKILL.md"),
    ),
    (
        "vexrs-add-service/SKILL.md",
        include_str!("../skills/vexrs-add-service/SKILL.md"),
    ),
    (
        "vexrs-write-security-tests/SKILL.md",
        include_str!("../skills/vexrs-write-security-tests/SKILL.md"),
    ),
    (
        "vexrs-security-review/SKILL.md",
        include_str!("../skills/vexrs-security-review/SKILL.md"),
    ),
    (
        "vexrs-cedar-policies/SKILL.md",
        include_str!("../skills/vexrs-cedar-policies/SKILL.md"),
    ),
    (
        "vexrs-persistence-outbox/SKILL.md",
        include_str!("../skills/vexrs-persistence-outbox/SKILL.md"),
    ),
    (
        "vexrs-ci-diff/SKILL.md",
        include_str!("../skills/vexrs-ci-diff/SKILL.md"),
    ),
    (
        "vexrs-load-test/SKILL.md",
        include_str!("../skills/vexrs-load-test/SKILL.md"),
    ),
];

const PROTO_MODULES_MARKER: &str = "// vexrs:proto-modules";
const SERVICE_NAMES_MARKER: &str = "// vexrs:service-names";
const GRPC_ROUTES_MARKER: &str = "// vexrs:grpc-routes";

#[derive(Debug, Clone, Copy, Default)]
pub struct NewAppOptions {
    pub force: bool,
    pub no_web: bool,
    pub no_skills: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NewServiceOptions {
    pub force: bool,
    pub no_web: bool,
}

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

fn is_vexrs_app_root(dir: &Path) -> bool {
    dir.join("proto/vexrs/policy/v1/policy.proto").is_file() && dir.join("Cargo.toml").is_file()
}

fn find_child_app_candidate(dir: &Path) -> Option<String> {
    let entries = fs::read_dir(dir).ok()?;
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && is_vexrs_app_root(&path) {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                candidates.push(name.to_string());
            }
        }
    }
    if candidates.len() == 1 {
        candidates.into_iter().next()
    } else {
        None
    }
}

pub fn validate_app_root(app_root: &Path) -> Result<(), String> {
    if is_vexrs_app_root(app_root) {
        return Ok(());
    }
    let hint = match find_child_app_candidate(app_root) {
        Some(child) => format!(
            "Entre na pasta do app (`cd {child}`) ou informe `--dir {child}` antes de rodar `vexrs new service`."
        ),
        None => "Entre na raiz do app (`cd <app>`) ou informe `--dir <caminho-do-app>`."
            .to_string(),
    };
    Err(format!(
        "diretório `{}` não é a raiz de um app Vexrs válido (ausente `proto/vexrs/policy/v1/policy.proto` ou `Cargo.toml`). {}",
        app_root.display(),
        hint
    ))
}

#[derive(Debug, Clone)]
pub struct NewAppResult {
    pub root: PathBuf,
    pub created_files: Vec<PathBuf>,
}

fn server_cargo_toml(app_kebab: &str, no_web: bool) -> String {
    let web_deps = if no_web {
        ""
    } else {
        "tonic-web = \"0.14\"\ntower-http = { version = \"0.6\", features = [\"cors\"] }\n"
    };
    format!(
        "[package]\n\
         name = \"{app_kebab}-server\"\n\
         version = \"0.1.0\"\n\
         edition = \"2021\"\n\n\
         [dependencies]\n\
         http = \"1\"\n\
         prost = \"0.14\"\n\
         sqlx = {{ version = \"0.8\", default-features = false, features = [\"runtime-tokio-rustls\", \"postgres\"] }}\n\
         thiserror = \"2\"\n\
         tokio = {{ version = \"1\", features = [\"macros\", \"rt-multi-thread\", \"net\"] }}\n\
         tonic = \"0.14\"\n\
         tonic-prost = \"0.14\"\n\
         {web_deps}\
         tracing = \"0.1\"\n\
         tracing-subscriber = \"0.3\"\n\
         vexrs-build = \"0.1.0\"\n\
         vexrs-core = \"0.1.0\"\n\
         vexrs-errors = \"0.1.0\"\n\
         vexrs-server = \"0.1.0\"\n\
         vexrs-store = \"0.1.0\"\n\
         vexrs-store-postgres = \"0.1.0\"\n\
         vexrs-store-redis = \"0.1.0\"\n\n\
         [build-dependencies]\n\
         prost-build = \"0.14\"\n\
         tonic-prost-build = \"0.14\"\n\
         vexrs-build = \"0.1.0\"\n"
    )
}

fn server_build_rs() -> &'static str {
    "\
use std::fs;
use std::path::{Path, PathBuf};

fn collect_app_protos(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            if path.strip_prefix(root).ok() == Some(Path::new(\"vexrs\")) {
                continue;
            }
            collect_app_protos(&path, root, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some(\"proto\") {
            out.push(path);
        }
    }
}

fn main() {
    let proto_root = Path::new(\"../proto\");
    let out = PathBuf::from(std::env::var(\"OUT_DIR\").unwrap());

    vexrs_build::write_descriptor_and_check(&[proto_root], &out.join(\"vexrs_descriptor.bin\"))
        .expect(\"política .proto inválida — corrija com `vexrs check`\");

    let mut app_protos = Vec::new();
    collect_app_protos(proto_root, proto_root, &mut app_protos);
    if !app_protos.is_empty() {
        let mut prost_cfg = prost_build::Config::new();
        prost_cfg.protoc_executable(vexrs_build::resolve_protoc());

        tonic_prost_build::configure()
            .build_client(false)
            .compile_with_config(prost_cfg, &app_protos, &[proto_root.to_path_buf()])
            .expect(\"falha ao gerar código tonic/prost a partir de ../proto\");
    }
}
"
}

fn server_auth_rs() -> &'static str {
    "\
use std::collections::HashMap;

use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_server::{
    ApiKeyIdentity, ApiKeyVerifier, AuthError, BoxFuture, ContextResolver, CredentialKind,
    Principal, RequestedContext, TokenVerifier,
};
use vexrs_store_postgres::PostgresRlsStore;

fn parse_role(raw: &str) -> Role {
    match raw.trim().to_ascii_lowercase().as_str() {
        \"admin\" | \"admin_role\" => Role::Admin,
        \"platform_admin\" => Role::PlatformAdmin,
        _ => Role::Member,
    }
}

/// Verificador de tokens Bearer e scoped (`x-vexrs-token`).
///
/// Em produção (`dev_mode == false`), falha fechado por padrão até você conectar
/// a verificação real (JWKS / JWT / introspecção OAuth).
#[derive(Clone)]
pub struct AppTokenVerifier {
    dev_mode: bool,
}

impl AppTokenVerifier {
    pub fn new(dev_mode: bool) -> Self {
        Self { dev_mode }
    }
}

impl TokenVerifier for AppTokenVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<Principal, AuthError>> {
        let raw = token.trim().to_string();
        let dev_mode = self.dev_mode;
        Box::pin(async move {
            if raw.is_empty() {
                return Err(AuthError::Unauthenticated(\"token ausente\".into()));
            }
            if !dev_mode {
                return Err(AuthError::Unauthenticated(
                    \"verificador de token de produção não configurado em server/src/auth.rs\"
                        .into(),
                ));
            }
            // Modo de desenvolvimento explícito (`VEXRS_AUTH_DEV_MODE=1` em SingleInstance):
            // aceita formato `<user_id>:<role>` (ex.: `ana:member`, `bruno:admin`).
            let (subject, role) = match raw.split_once(':') {
                Some((sub, r)) if !sub.trim().is_empty() => (sub.trim(), Some(parse_role(r))),
                _ => (raw.as_str(), Some(Role::Member)),
            };
            Ok(Principal {
                kind: CredentialKind::Bearer,
                subject: subject.to_string(),
                role,
            })
        })
    }
}

/// Verificador de chaves de API (`x-api-key`).
///
/// Lê chaves opcionais de `VEXRS_API_KEYS` no formato `chave=id:role,outra=id2:role`
/// ou consulta seu banco/repositório quando conectado.
#[derive(Clone)]
pub struct AppApiKeyVerifier {
    static_keys: HashMap<String, ApiKeyIdentity>,
    dev_mode: bool,
}

impl AppApiKeyVerifier {
    pub fn from_env(dev_mode: bool) -> Self {
        let mut static_keys = HashMap::new();
        if let Ok(raw) = std::env::var(\"VEXRS_API_KEYS\") {
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((secret, meta)) = entry.split_once('=') {
                    let (id, role) = match meta.split_once(':') {
                        Some((id, r)) => (id.trim(), Some(parse_role(r))),
                        None => (meta.trim(), Some(Role::Member)),
                    };
                    if !secret.trim().is_empty() && !id.is_empty() {
                        static_keys.insert(
                            secret.trim().to_string(),
                            ApiKeyIdentity {
                                id: id.to_string(),
                                role,
                            },
                        );
                    }
                }
            }
        }
        Self {
            static_keys,
            dev_mode,
        }
    }
}

impl ApiKeyVerifier for AppApiKeyVerifier {
    fn verify<'a>(&'a self, api_key: &'a str) -> BoxFuture<'a, Result<ApiKeyIdentity, AuthError>> {
        let key = api_key.trim().to_string();
        Box::pin(async move {
            if let Some(identity) = self.static_keys.get(&key) {
                return Ok(identity.clone());
            }
            if self.dev_mode && key.starts_with(\"key_\") && key.len() >= 6 {
                return Ok(ApiKeyIdentity {
                    id: key,
                    role: Some(Role::Member),
                });
            }
            Err(AuthError::Unauthenticated(\"API key inválida ou não configurada\".into()))
        })
    }
}

/// Resolvedor de contexto (`x-vexrs-context`) contra o principal autenticado.
///
/// Conecte sua consulta de pertencimento/papel via `db` (`PostgresRlsStore`) antes
/// de ir para produção. Quando `dev_mode == false` e nenhum banco está ligado,
/// recusa o contexto por segurança (fail-closed).
#[derive(Clone)]
pub struct AppContextResolver {
    db: Option<PostgresRlsStore>,
    dev_mode: bool,
}

impl AppContextResolver {
    pub fn new(db: Option<PostgresRlsStore>, dev_mode: bool) -> Self {
        Self { db, dev_mode }
    }
}

impl ContextResolver for AppContextResolver {
    fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        context: &'a RequestedContext,
    ) -> BoxFuture<'a, Result<AuthorizedState, AuthError>> {
        Box::pin(async move {
            if self.db.is_none() && !self.dev_mode {
                return Err(AuthError::PermissionDenied(
                    \"resolvedor de contexto não configurado (configure VEXRS_DATABASE_URL ou seu lookup em server/src/auth.rs)\"
                        .into(),
                ));
            }

            let organization = OrganizationId::from_proto(&context.organization)
                .map_err(|_| AuthError::PermissionDenied(\"organização inválida\".into()))?;

            let actor = match principal.kind {
                CredentialKind::ApiKey => Actor::ApiKey {
                    id: principal.subject.clone(),
                },
                _ => Actor::User(
                    UserId::from_proto(&principal.subject)
                        .map_err(|_| AuthError::PermissionDenied(\"usuário inválido\".into()))?,
                ),
            };
            let role = principal.role.unwrap_or(Role::Member);

            // Substitua por validação real de pertencimento e papel no Postgres/diretório.
            if let Some(ten_raw) = context.tenant.as_deref() {
                let tenant = TenantId::from_proto(ten_raw)
                    .map_err(|_| AuthError::PermissionDenied(\"tenant inválido\".into()))?;
                Ok(AuthorizedState::Tenant {
                    tenant,
                    organization,
                    actor,
                    role,
                })
            } else {
                let Actor::User(user) = actor else {
                    return Err(AuthError::PermissionDenied(
                        \"API key exige escopo de tenant explícito\".into(),
                    ));
                };
                Ok(AuthorizedState::Organization {
                    organization,
                    user,
                    role,
                })
            }
        })
    }
}
"
}

fn server_lib_rs(no_web: bool) -> String {
    let web_imports = if no_web {
        ""
    } else {
        "use http::header::{AUTHORIZATION, CONTENT_TYPE};\n\
         use http::{HeaderName, HeaderValue, Method};\n\
         use tower_http::cors::{AllowOrigin, CorsLayer};\n\
         use vexrs_core::headers;\n"
    };

    let web_config_field = if no_web {
        ""
    } else {
        "    pub allowed_origins: Vec<HeaderValue>,\n"
    };

    let web_config_init = if no_web {
        ""
    } else {
        "            allowed_origins: allowed_origins_from_env(),\n"
    };

    let web_helpers = if no_web {
        ""
    } else {
        "\npub const ENV_ALLOWED_ORIGINS: &str = \"VEXRS_ALLOWED_ORIGINS\";\n\n\
         /// Lê origens CORS permitidas de uma string separada por vírgulas.\n\
         /// Padrão seguro: lista vazia (nega origens cross-site até configuração explícita).\n\
         pub fn parse_allowed_origins(raw: Option<&str>) -> Vec<HeaderValue> {\n\
         \x20   raw.unwrap_or(\"\")\n\
         \x20       .split(',')\n\
         \x20       .map(str::trim)\n\
         \x20       .filter(|s| !s.is_empty())\n\
         \x20       .filter_map(|s| HeaderValue::from_str(s).ok())\n\
         \x20       .collect()\n\
         }\n\n\
         pub fn allowed_origins_from_env() -> Vec<HeaderValue> {\n\
         \x20   parse_allowed_origins(std::env::var(ENV_ALLOWED_ORIGINS).ok().as_deref())\n\
         }\n\n\
         pub fn grpc_web_cors_layer_with_origins(origins: Vec<HeaderValue>) -> CorsLayer {\n\
         \x20   CorsLayer::new()\n\
         \x20       .allow_origin(AllowOrigin::list(origins))\n\
         \x20       .allow_methods([Method::POST, Method::OPTIONS])\n\
         \x20       .allow_headers([\n\
         \x20           CONTENT_TYPE,\n\
         \x20           AUTHORIZATION,\n\
         \x20           HeaderName::from_static(\"x-grpc-web\"),\n\
         \x20           HeaderName::from_static(\"x-user-agent\"),\n\
         \x20           HeaderName::from_static(headers::CONTEXT),\n\
         \x20           HeaderName::from_static(headers::API_KEY),\n\
         \x20           HeaderName::from_static(headers::IDEMPOTENCY_KEY),\n\
         \x20           HeaderName::from_static(headers::VERSION),\n\
         \x20       ])\n\
         \x20       .expose_headers([\n\
         \x20           HeaderName::from_static(\"grpc-status\"),\n\
         \x20           HeaderName::from_static(\"grpc-message\"),\n\
         \x20           HeaderName::from_static(\"grpc-status-details-bin\"),\n\
         \x20           HeaderName::from_static(headers::IDEMPOTENT_REPLAY),\n\
         \x20           HeaderName::from_static(headers::RETRY_AFTER),\n\
         \x20           HeaderName::from_static(headers::VERSION),\n\
         \x20       ])\n\
         }\n\n\
         pub fn grpc_web_cors_layer() -> CorsLayer {\n\
         \x20   grpc_web_cors_layer_with_origins(allowed_origins_from_env())\n\
         }\n"
    };

    format!(
        "pub mod auth;\n\
         pub mod services;\n\n\
         pub mod proto {{\n\
         \x20   {PROTO_MODULES_MARKER}\n\
         }}\n\n\
         pub const DESCRIPTOR_BYTES: &[u8] =\n\
         \x20   include_bytes!(concat!(env!(\"OUT_DIR\"), \"/vexrs_descriptor.bin\"));\n\n\
         {web_imports}\
         use sqlx::postgres::PgPoolOptions;\n\
         use tonic::server::NamedService as _;\n\
         use tonic::service::Routes;\n\
         use vexrs_server::{{\n\
         \x20   ApiKeyAuthenticator, BuildError, DeploymentMode, JwtBearer, ScopedTokenAuthenticator,\n\
         \x20   Vexrs, VexrsBuilder,\n\
         }};\n\
         use vexrs_store_postgres::PostgresRlsStore;\n\
         use vexrs_store_redis::RedisStores;\n\n\
         use auth::{{AppApiKeyVerifier, AppContextResolver, AppTokenVerifier}};\n\n\
         #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
         pub enum AppEnv {{\n\
         \x20   Production,\n\
         \x20   Development,\n\
         }}\n\n\
         #[derive(Debug, Clone)]\n\
         pub struct AppConfig {{\n\
         \x20   pub env: AppEnv,\n\
         \x20   pub deployment: DeploymentMode,\n\
         \x20   pub database_url: Option<String>,\n\
         \x20   pub redis_url: Option<String>,\n\
         \x20   pub dev_auth: bool,\n\
         {web_config_field}\
         }}\n\n\
         impl AppConfig {{\n\
         \x20   pub fn from_env() -> Result<Self, String> {{\n\
         \x20       let env = match std::env::var(\"VEXRS_ENV\")\n\
         \x20           .unwrap_or_else(|_| \"production\".to_string())\n\
         \x20           .trim()\n\
         \x20           .to_ascii_lowercase()\n\
         \x20           .as_str()\n\
         \x20       {{\n\
         \x20           \"development\" | \"dev\" | \"local\" => AppEnv::Development,\n\
         \x20           \"production\" | \"prod\" => AppEnv::Production,\n\
         \x20           other => return Err(format!(\"VEXRS_ENV inválido `{{}}` (use production ou development)\", other)),\n\
         \x20       }};\n\n\
         \x20       let deployment = match std::env::var(\"VEXRS_DEPLOYMENT_MODE\")\n\
         \x20           .ok()\n\
         \x20           .map(|v| v.trim().to_ascii_lowercase())\n\
         \x20           .as_deref()\n\
         \x20       {{\n\
         \x20           Some(\"multi_instance\") | Some(\"multi-instance\") => DeploymentMode::MultiInstance,\n\
         \x20           Some(\"single_instance\") | Some(\"single-instance\") | None => DeploymentMode::SingleInstance,\n\
         \x20           Some(other) => return Err(format!(\"VEXRS_DEPLOYMENT_MODE inválido `{{}}`\", other)),\n\
         \x20       }};\n\n\
         \x20       let dev_auth = matches!(\n\
         \x20           std::env::var(\"VEXRS_AUTH_DEV_MODE\").ok().as_deref(),\n\
         \x20           Some(\"1\" | \"true\" | \"TRUE\")\n\
         \x20       );\n\
         \x20       if dev_auth && (env == AppEnv::Production || deployment == DeploymentMode::MultiInstance) {{\n\
         \x20           return Err(\"VEXRS_AUTH_DEV_MODE=1 não é permitido em produção ou MultiInstance\".to_string());\n\
         \x20       }}\n\n\
         \x20       let database_url = std::env::var(\"VEXRS_DATABASE_URL\")\n\
         \x20           .or_else(|_| std::env::var(\"DATABASE_URL\"))\n\
         \x20           .ok()\n\
         \x20           .map(|s| s.trim().to_string())\n\
         \x20           .filter(|s| !s.is_empty());\n\n\
         \x20       let redis_url = std::env::var(\"VEXRS_REDIS_URL\")\n\
         \x20           .or_else(|_| std::env::var(\"REDIS_URL\"))\n\
         \x20           .ok()\n\
         \x20           .map(|s| s.trim().to_string())\n\
         \x20           .filter(|s| !s.is_empty());\n\n\
         \x20       Ok(Self {{\n\
         \x20           env,\n\
         \x20           deployment,\n\
         \x20           database_url,\n\
         \x20           redis_url,\n\
         \x20           dev_auth,\n\
         {web_config_init}\
         \x20       }})\n\
         \x20   }}\n\
         }}\n\n\
         #[derive(Clone, Default)]\n\
         pub struct AppState {{\n\
         \x20   pub db: Option<PostgresRlsStore>,\n\
         }}\n\n\
         pub async fn init_app_state(\n\
         \x20   cfg: &AppConfig,\n\
         ) -> Result<(AppState, Option<RedisStores>), Box<dyn std::error::Error>> {{\n\
         \x20   let db = match cfg.database_url.as_deref() {{\n\
         \x20       Some(url) => {{\n\
         \x20           let pool = PgPoolOptions::new().max_connections(10).connect(url).await?;\n\
         \x20           let store = PostgresRlsStore::new(pool);\n\
         \x20           store.verify_role_is_safe().await?;\n\
         \x20           Some(store)\n\
         \x20       }}\n\
         \x20       None => None,\n\
         \x20   }};\n\n\
         \x20   let redis = match cfg.redis_url.as_deref() {{\n\
         \x20       Some(url) => Some(RedisStores::connect(url).await?),\n\
         \x20       None => None,\n\
         \x20   }};\n\n\
         \x20   Ok((AppState {{ db }}, redis))\n\
         }}\n\n\
         pub fn vexrs_builder(cfg: &AppConfig, state: &AppState, redis: Option<&RedisStores>) -> VexrsBuilder {{\n\
         \x20   let model = vexrs_build::policy_model_from_descriptor_bytes(DESCRIPTOR_BYTES)\n\
         \x20       .expect(\"descriptor embutido válido\");\n\n\
         \x20   let mut builder = Vexrs::builder()\n\
         \x20       .policy_model(model)\n\
         \x20       .deployment(cfg.deployment)\n\
         \x20       .authenticator(JwtBearer::new(AppTokenVerifier::new(cfg.dev_auth)))\n\
         \x20       .authenticator(ApiKeyAuthenticator::new(AppApiKeyVerifier::from_env(cfg.dev_auth)))\n\
         \x20       .authenticator(ScopedTokenAuthenticator::new(AppTokenVerifier::new(cfg.dev_auth)))\n\
         \x20       .context_resolver(AppContextResolver::new(state.db.clone(), cfg.dev_auth));\n\n\
         \x20   if let Some(stores) = redis {{\n\
         \x20       builder = builder\n\
         \x20           .idempotency_store(stores.idempotency_store())\n\
         \x20           .rate_limiter(stores.rate_limiter())\n\
         \x20           .role_cache(stores.role_cache());\n\
         \x20   }}\n\n\
         \x20   // Registra serviços RPC em `Vexrs::builder()`\n\
         \x20   {SERVICE_NAMES_MARKER}\n\n\
         \x20   builder\n\
         }}\n\n\
         pub fn build_vexrs(\n\
         \x20   cfg: &AppConfig,\n\
         \x20   state: &AppState,\n\
         \x20   redis: Option<&RedisStores>,\n\
         ) -> Result<Vexrs, BuildError> {{\n\
         \x20   vexrs_builder(cfg, state, redis).build()\n\
         }}\n\n\
         pub fn build_grpc_routes(state: &AppState) -> Routes {{\n\
         \x20   let mut routes = Routes::default();\n\
         \x20   let _ = state;\n\
         \x20   {GRPC_ROUTES_MARKER}\n\
         \x20   routes\n\
         }}\n\
         {web_helpers}"
    )
}

fn server_main_rs(app_kebab: &str, app_snake: &str, no_web: bool) -> String {
    let crate_ident = format!("{app_snake}_server");
    if no_web {
        return format!(
            "use std::net::SocketAddr;\n\
             use std::sync::Arc;\n\n\
             use {crate_ident}::{{build_grpc_routes, build_vexrs, init_app_state, AppConfig}};\n\
             use tonic::transport::Server;\n\
             use vexrs_server::{{StripSourceDetailsLayer, VexrsGateLayer, VexrsTelemetryLayer}};\n\n\
             #[tokio::main]\n\
             async fn main() -> Result<(), Box<dyn std::error::Error>> {{\n\
             \x20   tracing_subscriber::fmt::init();\n\n\
             \x20   let cfg = AppConfig::from_env()?;\n\
             \x20   if cfg.dev_auth {{\n\
             \x20       tracing::warn!(\"VEXRS_AUTH_DEV_MODE ativo: use apenas em desenvolvimento local\");\n\
             \x20   }}\n\n\
             \x20   let (state, redis) = init_app_state(&cfg).await?;\n\
             \x20   let vexrs = Arc::new(build_vexrs(&cfg, &state, redis.as_ref())?);\n\n\
             \x20   let addr: SocketAddr = std::env::var(\"VEXRS_ADDR\")\n\
             \x20       .unwrap_or_else(|_| \"127.0.0.1:8080\".to_string())\n\
             \x20       .parse()?;\n\n\
             \x20   let routes = build_grpc_routes(&state);\n\
             \x20   tracing::info!(\n\
             \x20       %addr,\n\
             \x20       app = \"{app_kebab}\",\n\
             \x20       methods = vexrs.model().method_count(),\n\
             \x20       \"servidor Vexrs escutando (gRPC)\"\n\
             \x20   );\n\n\
             \x20   Server::builder()\n\
             \x20       .layer(VexrsTelemetryLayer::new())\n\
             \x20       .layer(StripSourceDetailsLayer::new())\n\
             \x20       .layer(VexrsGateLayer::new(vexrs))\n\
             \x20       .add_routes(routes)\n\
             \x20       .serve(addr)\n\
             \x20       .await?;\n\n\
             \x20   Ok(())\n\
             }}\n"
        );
    }

    format!(
        "use std::net::SocketAddr;\n\
         use std::sync::Arc;\n\n\
         use {crate_ident}::{{{newline}\
         \x20   build_grpc_routes, build_vexrs, grpc_web_cors_layer_with_origins, init_app_state,{newline}\
         \x20   parse_allowed_origins, AppConfig, AppEnv,{newline}\
         }};\n\
         use tonic::transport::Server;\n\
         use tonic_web::GrpcWebLayer;\n\
         use vexrs_server::{{StripSourceDetailsLayer, VexrsGateLayer, VexrsTelemetryLayer}};\n\n\
         #[tokio::main]\n\
         async fn main() -> Result<(), Box<dyn std::error::Error>> {{\n\
         \x20   tracing_subscriber::fmt::init();\n\n\
         \x20   let cfg = AppConfig::from_env()?;\n\
         \x20   if cfg.dev_auth {{\n\
         \x20       tracing::warn!(\"VEXRS_AUTH_DEV_MODE ativo: use apenas em desenvolvimento local\");\n\
         \x20   }}\n\n\
         \x20   let (state, redis) = init_app_state(&cfg).await?;\n\
         \x20   let vexrs = Arc::new(build_vexrs(&cfg, &state, redis.as_ref())?);\n\n\
         \x20   let addr: SocketAddr = std::env::var(\"VEXRS_ADDR\")\n\
         \x20       .unwrap_or_else(|_| \"127.0.0.1:8080\".to_string())\n\
         \x20       .parse()?;\n\n\
         \x20   let origins = if cfg.allowed_origins.is_empty() && cfg.env == AppEnv::Development {{\n\
         \x20       parse_allowed_origins(Some(\"http://localhost:5173,http://127.0.0.1:5173\"))\n\
         \x20   }} else {{\n\
         \x20       cfg.allowed_origins.clone()\n\
         \x20   }};\n\n\
         \x20   let routes = build_grpc_routes(&state);\n\
         \x20   tracing::info!(\n\
         \x20       %addr,\n\
         \x20       app = \"{app_kebab}\",\n\
         \x20       methods = vexrs.model().method_count(),\n\
         \x20       ?origins,\n\
         \x20       \"servidor Vexrs escutando (gRPC + gRPC-Web)\"\n\
         \x20   );\n\n\
         \x20   Server::builder()\n\
         \x20       .accept_http1(true)\n\
         \x20       .layer(grpc_web_cors_layer_with_origins(origins))\n\
         \x20       .layer(GrpcWebLayer::new())\n\
         \x20       .layer(VexrsTelemetryLayer::new())\n\
         \x20       .layer(StripSourceDetailsLayer::new())\n\
         \x20       .layer(VexrsGateLayer::new(vexrs))\n\
         \x20       .add_routes(routes)\n\
         \x20       .serve(addr)\n\
         \x20       .await?;\n\n\
         \x20   Ok(())\n\
         }}\n",
        newline = "\n"
    )
}

fn web_files(app_kebab: &str) -> Vec<(&'static str, String)> {
    let web_pkg = format!(
        "{{\n\
         \x20 \"name\": \"{app_kebab}-web\",\n\
         \x20 \"version\": \"0.1.0\",\n\
         \x20 \"private\": true,\n\
         \x20 \"type\": \"module\",\n\
         \x20 \"scripts\": {{\n\
         \x20   \"gen\": \"node -e \\\"require('node:child_process').execFileSync('buf', ['generate'], {{ cwd: '..', stdio: 'inherit' }})\\\"\",\n\
         \x20   \"dev\": \"vite\",\n\
         \x20   \"build\": \"vite build\",\n\
         \x20   \"typecheck\": \"tsc -p tsconfig.json --noEmit\"\n\
         \x20 }},\n\
         \x20 \"dependencies\": {{\n\
         \x20   \"@bufbuild/protobuf\": \"^2.2.0\",\n\
         \x20   \"@connectrpc/connect\": \"^2.0.0\",\n\
         \x20   \"@connectrpc/connect-query\": \"^2.0.0\",\n\
         \x20   \"@connectrpc/connect-web\": \"^2.0.0\",\n\
         \x20   \"@tanstack/react-query\": \"^5.60.0\",\n\
         \x20   \"@vexrs/client\": \"^0.1.0\",\n\
         \x20   \"@vexrs/react\": \"^0.1.0\",\n\
         \x20   \"react\": \"^19.0.0\",\n\
         \x20   \"react-dom\": \"^19.0.0\"\n\
         \x20 }},\n\
         \x20 \"devDependencies\": {{\n\
         \x20   \"@types/react\": \"^19.0.0\",\n\
         \x20   \"@types/react-dom\": \"^19.0.0\",\n\
         \x20   \"@vitejs/plugin-react\": \"^4.3.4\",\n\
         \x20   \"typescript\": \"^5.6.0\",\n\
         \x20   \"vite\": \"^6.0.0\"\n\
         \x20 }}\n\
         }}\n"
    );

    let web_tsconfig = "\
{
  \"compilerOptions\": {
    \"target\": \"ES2022\",
    \"module\": \"ESNext\",
    \"moduleResolution\": \"Bundler\",
    \"strict\": true,
    \"jsx\": \"react-jsx\",
    \"noEmit\": true,
    \"skipLibCheck\": true
  },
  \"include\": [\"src\"]
}
"
    .to_string();

    let web_index_html = format!(
        "<!doctype html>\n\
         <html lang=\"pt-BR\">\n\
         \x20 <head>\n\
         \x20   <meta charset=\"UTF-8\" />\n\
         \x20   <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n\
         \x20   <title>{app_kebab}</title>\n\
         \x20 </head>\n\
         \x20 <body>\n\
         \x20   <div id=\"root\"></div>\n\
         \x20   <script type=\"module\" src=\"/src/main.tsx\"></script>\n\
         \x20 </body>\n\
         </html>\n"
    );

    let web_vite_config = "\
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
});
"
    .to_string();

    let web_vite_env = "/// <reference types=\"vite/client\" />\n".to_string();

    let web_transport = "\
import type { ConnectError } from '@connectrpc/connect';
import {
  contextInterceptor,
  createVexrsTransport,
  errorInterceptor,
  type VexrsContext,
} from '@vexrs/client';

declare global {
  interface Window {
    __VEXRS_API_URL__?: string;
  }
}

export interface VexrsSessionProvider {
  getToken?: () => string | undefined | Promise<string | undefined>;
  getApiKey?: () => string | undefined | Promise<string | undefined>;
  getPortalToken?: () => string | undefined | Promise<string | undefined>;
  refreshToken?: () => Promise<string | undefined>;
  getContext?: () => VexrsContext | undefined;
  onUnauthenticated?: () => void;
  onError?: (error: ConnectError) => void;
}

const TOKEN_STORAGE_KEY = 'vexrs.token';
const ORG_STORAGE_KEY = 'vexrs.org';
const TENANT_STORAGE_KEY = 'vexrs.tenant';

function readStorage(key: string): string | undefined {
  if (typeof window === 'undefined') {
    return undefined;
  }
  const value = window.sessionStorage.getItem(key) ?? window.localStorage.getItem(key);
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

let sessionProvider: VexrsSessionProvider = {
  getToken: () => readStorage(TOKEN_STORAGE_KEY),
  getContext: () => {
    const org = readStorage(ORG_STORAGE_KEY);
    if (!org) {
      return undefined;
    }
    return { org, tenant: readStorage(TENANT_STORAGE_KEY) };
  },
  onUnauthenticated: () => {
    if (typeof window !== 'undefined') {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      window.dispatchEvent(new CustomEvent('vexrs:unauthenticated'));
    }
  },
};

export function configureVexrsSession(provider: VexrsSessionProvider): void {
  sessionProvider = { ...sessionProvider, ...provider };
}

export function getApiBaseUrl(): string {
  if (typeof window !== 'undefined' && window.__VEXRS_API_URL__) {
    return window.__VEXRS_API_URL__;
  }
  return import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:8080';
}

export const transport = createVexrsTransport({
  baseUrl: getApiBaseUrl(),
  interceptors: [
    contextInterceptor({
      getToken: () => sessionProvider.getToken?.(),
      getApiKey: () => sessionProvider.getApiKey?.(),
      getPortalToken: () => sessionProvider.getPortalToken?.(),
      refreshToken: () => sessionProvider.refreshToken?.(),
      getContext: () => sessionProvider.getContext?.(),
    }),
    errorInterceptor({
      onUnauthenticated: () => sessionProvider.onUnauthenticated?.(),
      onError: (error) => sessionProvider.onError?.(error),
    }),
  ],
});
"
    .to_string();

    let web_main_tsx = "\
import { VexrsProvider } from '@vexrs/react';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { transport } from './transport';

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <VexrsProvider transport={transport}>
        <App />
      </VexrsProvider>
    </StrictMode>,
  );
}
"
    .to_string();

    let web_app_tsx = format!(
        "import {{ useEffect, useState }} from 'react';\n\n\
         export function App() {{\n\
         \x20 const [sessionExpired, setSessionExpired] = useState(false);\n\n\
         \x20 useEffect(() => {{\n\
         \x20   const onUnauthenticated = () => setSessionExpired(true);\n\
         \x20   window.addEventListener('vexrs:unauthenticated', onUnauthenticated);\n\
         \x20   return () => window.removeEventListener('vexrs:unauthenticated', onUnauthenticated);\n\
         \x20 }}, []);\n\n\
         \x20 return (\n\
         \x20   <main style={{{{ fontFamily: 'system-ui, sans-serif', maxWidth: 720, margin: '2rem auto' }}}}>\n\
         \x20     <h1>{app_kebab}</h1>\n\
         \x20     {{sessionExpired && (\n\
         \x20       <p role=\"alert\">Sessão expirada. Autentique-se novamente para continuar.</p>\n\
         \x20     )}}\n\
         \x20     <p>Conecte seus hooks gerados em <code>src/hooks/</code> após rodar <code>vexrs gen</code>.</p>\n\
         \x20   </main>\n\
         \x20 );\n\
         }}\n"
    );

    vec![
        ("web/package.json", web_pkg),
        ("web/tsconfig.json", web_tsconfig),
        ("web/index.html", web_index_html),
        ("web/vite.config.ts", web_vite_config),
        ("web/src/vite-env.d.ts", web_vite_env),
        ("web/src/transport.ts", web_transport),
        ("web/src/main.tsx", web_main_tsx),
        ("web/src/App.tsx", web_app_tsx),
    ]
}

fn readme_md(app_kebab: &str, no_web: bool) -> String {
    let gen_line = if no_web {
        "vexrs gen --descriptor-only   # compila e valida o descriptor Protobuf"
    } else {
        "vexrs gen     # compila descriptor + tipos TypeScript via buf"
    };
    let service_flags = if no_web { " --no-web" } else { "" };

    format!(
        "# {app_kebab}\n\n\
         > Built with Vexrs: {tagline}.\n\n\
         Projeto criado com `vexrs new app {app_kebab}`.\n\n\
         ## Próximos passos\n\n\
         ```bash\n\
         cd {app_kebab}\n\
         vexrs new service <servico> --surface api{service_flags}\n\
         vexrs check   # vai recusar até preencher os TODOs de política no .proto\n\
         {gen_line}\n\
         cargo test --workspace\n\
         ```\n\n\
         ## Variáveis de ambiente do servidor\n\n\
         - `VEXRS_ENV`: `production` (padrão, fail-closed) ou `development`\n\
         - `VEXRS_AUTH_DEV_MODE`: `1` apenas em desenvolvimento local (`SingleInstance`)\n\
         - `VEXRS_DATABASE_URL`: URL PostgreSQL para `PostgresRlsStore`\n\
         - `VEXRS_REDIS_URL`: URL Redis para `RedisStores` (obrigatório em `MultiInstance`)\n\
         - `VEXRS_DEPLOYMENT_MODE`: `single_instance` (padrão) ou `multi_instance`\n\
         - `VEXRS_ALLOWED_ORIGINS`: origens CORS separadas por vírgula (ex.: `https://app.exemplo.com`)\n",
        tagline = vexrs_core::TAGLINE
    )
}

#[cfg(test)]
pub fn scaffold_new_app(
    name: &str,
    parent_dir: &Path,
    force: bool,
) -> Result<NewAppResult, String> {
    scaffold_new_app_with_options(
        name,
        parent_dir,
        NewAppOptions {
            force,
            no_web: false,
            no_skills: false,
        },
    )
}

pub fn scaffold_new_app_with_options(
    name: &str,
    parent_dir: &Path,
    opts: NewAppOptions,
) -> Result<NewAppResult, String> {
    let app_snake = validate_ident(name, "nome do app")?;
    let app_kebab = app_snake.replace('_', "-");
    let root = parent_dir.join(&app_kebab);

    if root.exists() && !opts.force {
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
    opt: [target=ts, import_extension=none]
  - remote: buf.build/connectrpc/query-es
    out: web/src/gen
    opt: [target=ts, import_extension=none]
";

    let mut files: Vec<(PathBuf, String)> = vec![
        (root.join("Cargo.toml"), cargo_toml),
        (root.join("README.md"), readme_md(&app_kebab, opts.no_web)),
        (
            root.join("proto/vexrs/policy/v1/policy.proto"),
            EMBEDDED_POLICY_PROTO.to_string(),
        ),
        (
            root.join("proto/vexrs/common/v1/common.proto"),
            EMBEDDED_COMMON_PROTO.to_string(),
        ),
        (
            root.join("server/Cargo.toml"),
            server_cargo_toml(&app_kebab, opts.no_web),
        ),
        (root.join("server/build.rs"), server_build_rs().to_string()),
        (
            root.join("server/src/auth.rs"),
            server_auth_rs().to_string(),
        ),
        (root.join("server/src/services/mod.rs"), String::new()),
        (root.join("server/src/lib.rs"), server_lib_rs(opts.no_web)),
        (
            root.join("server/src/main.rs"),
            server_main_rs(&app_kebab, &app_snake, opts.no_web),
        ),
    ];

    if !opts.no_web {
        files.push((root.join("buf.yaml"), buf_yaml.to_string()));
        files.push((root.join("buf.gen.yaml"), buf_gen_yaml.to_string()));
        for (rel, content) in web_files(&app_kebab) {
            files.push((root.join(rel), content));
        }
    }

    if !opts.no_skills {
        for (rel, content) in EMBEDDED_SKILLS {
            files.push((
                root.join(".agents/skills").join(rel),
                (*content).to_string(),
            ));
        }
    }

    let mut created_files = Vec::with_capacity(files.len());
    for (path, content) in files {
        write_new_file(&path, &content, opts.force)?;
        created_files.push(path);
    }

    Ok(NewAppResult {
        root,
        created_files,
    })
}

fn insert_line_before_marker(
    content: &str,
    marker: &str,
    line: &str,
    needle: &str,
) -> Option<String> {
    if content.contains(needle) {
        return None;
    }
    let pos = content.find(marker)?;
    let line_start = content[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let indent = &content[line_start..pos];
    let mut updated = String::with_capacity(content.len() + line.len() + indent.len() + 2);
    updated.push_str(&content[..line_start]);
    updated.push_str(indent);
    updated.push_str(line);
    updated.push('\n');
    updated.push_str(&content[line_start..]);
    Some(updated)
}

fn register_service_in_server(
    app_root: &Path,
    feature: &str,
    pascal: &str,
    package: &str,
) -> Result<(), String> {
    let services_mod_path = app_root.join("server/src/services/mod.rs");
    if services_mod_path.is_file() || app_root.join("server/src").is_dir() {
        let existing = fs::read_to_string(&services_mod_path).unwrap_or_default();
        let decl = format!("pub mod {feature};");
        if !existing.lines().any(|l| l.trim() == decl) {
            let mut next = existing;
            if !next.is_empty() && !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(&decl);
            next.push('\n');
            if let Some(parent) = services_mod_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("falha ao criar diretório `{}`: {}", parent.display(), e)
                })?;
            }
            fs::write(&services_mod_path, next).map_err(|e| {
                format!(
                    "falha ao atualizar `{}`: {}",
                    services_mod_path.display(),
                    e
                )
            })?;
        }
    }

    let lib_path = app_root.join("server/src/lib.rs");
    if lib_path.is_file() {
        let mut lib_rs = fs::read_to_string(&lib_path)
            .map_err(|e| format!("falha ao ler `{}`: {}", lib_path.display(), e))?;
        let mut changed = false;

        let proto_mod = format!(
            "pub mod {feature} {{ include!(concat!(env!(\"OUT_DIR\"), \"/{package}.rs\")); }}"
        );
        if let Some(next) = insert_line_before_marker(
            &lib_rs,
            PROTO_MODULES_MARKER,
            &proto_mod,
            &format!("/{package}.rs"),
        ) {
            lib_rs = next;
            changed = true;
        }

        let service_name_stmt = format!(
            "builder = builder.service_name(crate::proto::{feature}::{feature}_service_server::{pascal}ServiceServer::<services::{feature}::service::{pascal}Rpc>::NAME);"
        );
        if let Some(next) = insert_line_before_marker(
            &lib_rs,
            SERVICE_NAMES_MARKER,
            &service_name_stmt,
            &format!("services::{feature}::service::{pascal}Rpc"),
        ) {
            lib_rs = next;
            changed = true;
        }

        let route_stmt = format!(
            "routes = routes.add_service(crate::proto::{feature}::{feature}_service_server::{pascal}ServiceServer::new(services::{feature}::service::{pascal}Rpc::new(state.clone())));",
        );
        if let Some(next) = insert_line_before_marker(
            &lib_rs,
            GRPC_ROUTES_MARKER,
            &route_stmt,
            &format!("services::{feature}::service::{pascal}Rpc::new"),
        ) {
            lib_rs = next;
            changed = true;
        }

        if changed {
            fs::write(&lib_path, lib_rs)
                .map_err(|e| format!("falha ao atualizar `{}`: {}", lib_path.display(), e))?;
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
pub struct NewServiceResult {
    pub proto_file: PathBuf,
    pub created_files: Vec<PathBuf>,
    pub skipped_web: bool,
}

#[cfg(test)]
pub fn scaffold_new_service(
    name: &str,
    surface: Surface,
    app_root: &Path,
    app_package: &str,
    force: bool,
) -> Result<NewServiceResult, String> {
    scaffold_new_service_with_options(
        name,
        surface,
        app_root,
        app_package,
        NewServiceOptions {
            force,
            no_web: false,
        },
    )
}

pub fn scaffold_new_service_with_options(
    name: &str,
    surface: Surface,
    app_root: &Path,
    app_package: &str,
    opts: NewServiceOptions,
) -> Result<NewServiceResult, String> {
    validate_app_root(app_root)?;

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

    let scope_extract = if surface == Surface::Portal {
        "let _state = request.authorized_state()?;"
    } else {
        "let _scope = request.tenant_scope()?;"
    };

    let service_rs = format!(
        "use tonic::{{Request, Response, Status}};\n\
         use vexrs_server::RequestExt;\n\n\
         use crate::proto::{feature}::{feature}_service_server::{pascal}Service;\n\
         use crate::proto::{feature}::{{\n\
         \x20   Create{pascal}Request, Create{pascal}Response, List{pascal}Request, List{pascal}Response,\n\
         \x20   {pascal}Item,\n\
         }};\n\
         use crate::AppState;\n\n\
         use super::error::{pascal}Error;\n\n\
         /// Handler fino para `{package}.{pascal}Service`.\n\
         /// Regra: obtenha escopo e ator apenas via `RequestExt` (use `authorized_state()` para escopos não-tenant).\n\
         #[derive(Clone, Default)]\n\
         pub struct {pascal}Rpc {{\n\
         \x20   state: AppState,\n\
         }}\n\n\
         impl {pascal}Rpc {{\n\
         \x20   pub fn new(state: AppState) -> Self {{\n\
         \x20       Self {{ state }}\n\
         \x20   }}\n\
         }}\n\n\
         #[tonic::async_trait]\n\
         impl {pascal}Service for {pascal}Rpc {{\n\
         \x20   async fn list_{feature}(\n\
         \x20       &self,\n\
         \x20       request: Request<List{pascal}Request>,\n\
         \x20   ) -> Result<Response<List{pascal}Response>, Status> {{\n\
         \x20       {scope_extract}\n\
         \x20       let _ = &self.state;\n\
         \x20       let _req = request.into_inner();\n\
         \x20       Ok(Response::new(List{pascal}Response {{\n\
         \x20           items: Vec::new(),\n\
         \x20           next_page_token: String::new(),\n\
         \x20       }}))\n\
         \x20   }}\n\n\
         \x20   async fn create_{feature}(\n\
         \x20       &self,\n\
         \x20       request: Request<Create{pascal}Request>,\n\
         \x20   ) -> Result<Response<Create{pascal}Response>, Status> {{\n\
         \x20       {scope_extract}\n\
         \x20       let _actor = request.actor()?;\n\
         \x20       let _ = &self.state;\n\
         \x20       let name = request.into_inner().name;\n\
         \x20       let trimmed = name.trim();\n\
         \x20       if trimmed.is_empty() {{\n\
         \x20           return Err({pascal}Error::MissingArgument(\"name\").into());\n\
         \x20       }}\n\
         \x20       Ok(Response::new(Create{pascal}Response {{\n\
         \x20           item: Some({pascal}Item {{\n\
         \x20               id: \"item_1\".to_string(),\n\
         \x20               name: trimmed.to_string(),\n\
         \x20           }}),\n\
         \x20       }}))\n\
         \x20   }}\n\
         }}\n",
        feature = feature,
        pascal = pascal,
        package = package,
        scope_extract = scope_extract,
    );

    let hook_ts = format!(
        "import {{ useMutation, useQuery, type UseMutationOptions, type UseQueryOptions }} from '@vexrs/react';\n\
         import {{\n\
         \x20 create{pascal},\n\
         \x20 list{pascal},\n\
         }} from '../gen/{pkg_root}/{segment}/{feature}/v1/{feature}-{pascal}Service_connectquery';\n\n\
         export function useList{pascal}(\n\
         \x20 input: {{ pageSize?: number; pageToken?: string }} = {{}},\n\
         \x20 options?: UseQueryOptions<(typeof list{pascal})['output']>,\n\
         ) {{\n\
         \x20 return useQuery(\n\
         \x20   list{pascal},\n\
         \x20   {{\n\
         \x20     pageSize: input.pageSize ?? 20,\n\
         \x20     pageToken: input.pageToken ?? '',\n\
         \x20   }},\n\
         \x20   options,\n\
         \x20 );\n\
         }}\n\n\
         export function useCreate{pascal}(\n\
         \x20 options?: UseMutationOptions<(typeof create{pascal})['input'], (typeof create{pascal})['output']>,\n\
         ) {{\n\
         \x20 return useMutation(create{pascal}, options);\n\
         }}\n",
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

    let include_web = !opts.no_web && app_root.join("web").is_dir();
    let mut files = vec![
        (proto_path.clone(), proto_content),
        (mod_path, mod_rs.to_string()),
        (err_path, error_rs),
        (svc_path, service_rs),
        (policy_path, cedar_content),
    ];
    if include_web {
        files.push((hook_path, hook_ts));
    }

    let mut created_files = Vec::with_capacity(files.len());
    for (path, content) in files {
        write_new_file(&path, &content, opts.force)?;
        created_files.push(path);
    }

    register_service_in_server(app_root, &feature, &pascal, &package)?;

    Ok(NewServiceResult {
        proto_file: proto_path,
        created_files,
        skipped_web: !include_web,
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

pub fn scaffold_skills(app_root: &Path, force: bool, update: bool) -> Result<Vec<PathBuf>, String> {
    validate_app_root(app_root)?;
    let overwrite = force || update;
    let skills_root = app_root.join(".agents/skills");
    let mut written = Vec::with_capacity(EMBEDDED_SKILLS.len());
    for (rel, content) in EMBEDDED_SKILLS {
        let path = skills_root.join(rel);
        write_new_file(&path, content, overwrite)?;
        written.push(path);
    }
    Ok(written)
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

    #[test]
    fn embedded_skills_match_workspace_root_and_are_self_contained() {
        let root_skills = Path::new(env!("CARGO_MANIFEST_DIR")).join("../skills");
        for (rel, embedded) in EMBEDDED_SKILLS {
            assert!(
                !embedded.contains("../../CONVENTIONS.md") && !embedded.contains("../../docs/"),
                "skill `{}` contém link relativo quebrado para fora do projeto consumidor",
                rel
            );
            if root_skills.exists() {
                let root_content = fs::read_to_string(root_skills.join(rel))
                    .unwrap_or_else(|e| panic!("read root skill {}: {}", rel, e))
                    .replace("\r\n", "\n");
                assert_eq!(
                    embedded.replace("\r\n", "\n"),
                    root_content,
                    "skill `{}` em cli/skills divergiu de skills/",
                    rel
                );
            }
        }
    }
}
