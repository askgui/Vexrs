//! Tipos da política, espelhando `proto/vexrs/policy/v1/policy.proto`.
//! Todo enum tem `Unspecified` como padrão: "esqueci de preencher" nunca vira permissão.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Surface {
    #[default]
    Unspecified,
    Api,
    Portal,
    Admin,
    Internal,
}

impl Surface {
    pub fn as_str(self) -> &'static str {
        match self {
            Surface::Unspecified => "UNSPECIFIED",
            Surface::Api => "API",
            Surface::Portal => "PORTAL",
            Surface::Admin => "ADMIN",
            Surface::Internal => "INTERNAL",
        }
    }

    /// Expected package segment: `<app>.<segment>.<feature>.vN`.
    pub fn package_segment(self) -> Option<&'static str> {
        match self {
            Surface::Unspecified => None,
            Surface::Api => Some("api"),
            Surface::Portal => Some("portal"),
            Surface::Admin => Some("admin"),
            Surface::Internal => Some("internal"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Auth {
    #[default]
    Unspecified,
    Required,
    Anonymous,
}

impl Auth {
    pub fn as_str(self) -> &'static str {
        match self {
            Auth::Unspecified => "UNSPECIFIED",
            Auth::Required => "REQUIRED",
            Auth::Anonymous => "ANONYMOUS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Scope {
    #[default]
    Unspecified,
    Tenant,
    Organization,
    User,
    Resource,
    None,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Unspecified => "UNSPECIFIED",
            Scope::Tenant => "TENANT",
            Scope::Organization => "ORGANIZATION",
            Scope::User => "USER",
            Scope::Resource => "RESOURCE",
            Scope::None => "NONE",
        }
    }
}

/// Papel mínimo exigido (`Role` no `.proto`). Diferente de `vexrs_core::Role`
/// porque aqui existe o valor `Unspecified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MinRole {
    #[default]
    Unspecified,
    Member,
    AdminRole,
    PlatformAdmin,
}

impl MinRole {
    pub fn as_str(self) -> &'static str {
        match self {
            MinRole::Unspecified => "UNSPECIFIED",
            MinRole::Member => "MEMBER",
            MinRole::AdminRole => "ADMIN_ROLE",
            MinRole::PlatformAdmin => "PLATFORM_ADMIN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ApiKeyAccess {
    #[default]
    Unspecified,
    Allowed,
    Denied,
}

impl ApiKeyAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            ApiKeyAccess::Unspecified => "UNSPECIFIED",
            ApiKeyAccess::Allowed => "ALLOWED",
            ApiKeyAccess::Denied => "DENIED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RateKey {
    #[default]
    Unspecified,
    ByIp,
    ByActor,
    ByTenant,
}

/// Em quais pontos o motor de autorização plugável é consultado (ADR-030).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EngineStage {
    #[default]
    Unspecified,
    Off,
    Gate,
    Resource,
    GateAndResource,
}

impl EngineStage {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineStage::Unspecified => "UNSPECIFIED",
            EngineStage::Off => "OFF",
            EngineStage::Gate => "GATE",
            EngineStage::Resource => "RESOURCE",
            EngineStage::GateAndResource => "GATE_AND_RESOURCE",
        }
    }

    pub fn includes_gate(self) -> bool {
        matches!(self, EngineStage::Gate | EngineStage::GateAndResource)
    }

    pub fn includes_resource(self) -> bool {
        matches!(self, EngineStage::Resource | EngineStage::GateAndResource)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnginePolicy {
    pub stage: EngineStage,
    /// Tipo Cedar do recurso, ex.: `"App::Note"`. Obrigatório quando inclui `RESOURCE` (I14).
    pub resource_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RateLimit {
    pub requests: u32,
    pub per_seconds: u32,
    pub key: RateKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServicePolicy {
    pub surface: Surface,
    /// Inherited by methods that omit `scope`.
    pub default_scope: Scope,
    /// Inherited by methods that omit `engine`.
    pub default_engine_stage: EngineStage,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MethodPolicy {
    pub auth: Auth,
    pub scope: Scope,
    pub min_role: MinRole,
    pub api_key: ApiKeyAccess,
    pub idempotent: bool,
    pub rate: Option<RateLimit>,
    /// Metadado para retry/cache no cliente. NÃO dispensa `min_role`.
    pub read_only: bool,
    pub engine: Option<EnginePolicy>,
}

/// Marks a request field as an operation target rather than caller identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FieldPolicy {
    pub target: bool,
    pub reason: String,
}
