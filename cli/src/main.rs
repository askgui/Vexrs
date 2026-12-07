//! CLI do Vexrs (`check`, `report`, `explain`, `diff`, `doctor`, `new`, `gen`).
//!
//! Lê contratos `.proto` reais via `vexrs-build` (ou modelos `--demo` / `--demo-ok`).

mod diff;
mod scaffold;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use vexrs_cedar::{
    count_policies_for_action, load_and_validate_snapshot, verify_model_against_snapshot,
    CedarEngine, CedarSchemaOptions, EngineLimits, OfflineExplainQuery, PolicySource, SchemaSource,
};
use vexrs_core::{Actor, AuthorizedState, OrganizationId, Role, TenantId, UserId};
use vexrs_policy::{
    analyze_report, analyze_report_with_engine, demo, effective_engine_stage, effective_scope,
    explain, format_explain, format_report, format_violations, report, validate, EngineStage,
    ExplainRequest, ExplainStep, MethodInfo, MinRole, PolicyModel, ReportFormat, Scope,
    ServiceInfo, SimulatedActor, StalePolicyReview, StepStatus, ValidateOptions,
};
use vexrs_server::{
    EngineCredential, EngineDecision, EngineQueryStage, ResourceAttrValue, ResourceAttrs,
};

const HELP: &str = "\
USO:
    vexrs new app <nome> [--dir <DIR>] [--force]
    vexrs new service <nome> --surface <api|portal|admin|internal> [--dir <DIR>] [--package <PKG>] [--force]
    vexrs gen     [--proto <DIR>...] [--out <ARQUIVO>] [--descriptor-only] [--cedar-schema] [--check] [--tenant-profile-type <TIPO>] [--user-profile-type <TIPO>]
    vexrs check   [--proto <DIR>...] [--demo | --demo-ok] [--report] [--format <text|markdown|json>] [--strict-package] [--engine <cedar>] [--policies <DIR>] [--schema <DIR>] [--deny-warnings] [--review-days <N>]
    vexrs report  [--proto <DIR>...] [--demo | --demo-ok] [--format <text|markdown|json>] [--strict-package]
    vexrs explain <Método> [--proto <DIR>...] [--demo | --demo-ok] [--as <ATOR>] [--scope <ESCOPO>] [--outsider] [--engine <cedar>] [--policies <DIR>] [--schema <DIR>] [--resource-type <TIPO>] [--resource-attr <k=v>]...
    vexrs diff    --base <descriptor|proto-dir> --target <descriptor|proto-dir> [--json]
    vexrs doctor  [--strict]
    vexrs help
    vexrs --version

NOTAS:
    Sem --demo/--demo-ok, lê os diretórios informados em --proto (ou detecta `proto` e `examples/notes/proto`).
    --demo     modelo em memória com violações de propósito (I1, I7, I8)
    --demo-ok  modelo válido em memória
    --as       ANONYMOUS | MEMBER | ADMIN_ROLE | PLATFORM_ADMIN | API_KEY | SERVICE | CONFLICT
    --scope    TENANT | ORGANIZATION | USER | RESOURCE | NONE
    --engine   ativa verificação/simulação com motor plugável (`cedar`)
";

fn banner() -> String {
    format!(
        "vexrs {} · {}",
        env!("CARGO_PKG_VERSION"),
        vexrs_core::TAGLINE
    )
}

fn default_proto_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for candidate in ["proto", "examples/notes/proto"] {
        let p = Path::new(candidate);
        if p.exists() {
            dirs.push(p.to_path_buf());
        }
    }
    dirs
}

fn collect_proto_dirs(args: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--proto" {
            i += 1;
            let val = args.get(i).ok_or("falta caminho após --proto")?;
            dirs.push(PathBuf::from(val));
        }
        i += 1;
    }
    if dirs.is_empty() {
        dirs = default_proto_dirs();
    }
    Ok(dirs)
}

fn parse_format_arg(args: &[String]) -> Result<ReportFormat, String> {
    let mut format = ReportFormat::Text;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--format" {
            i += 1;
            let val = args.get(i).ok_or("falta valor após --format")?;
            format = ReportFormat::parse(val)?;
        }
        i += 1;
    }
    Ok(format)
}

fn load_model(args: &[String]) -> Result<PolicyModel, String> {
    if args.iter().any(|a| a == "--demo") {
        return Ok(demo::broken_model());
    }
    if args.iter().any(|a| a == "--demo-ok") {
        return Ok(demo::valid_model());
    }
    let dirs = collect_proto_dirs(args)?;
    if dirs.is_empty() {
        return Err(
            "nenhum diretório .proto encontrado; informe --proto <DIR> ou use --demo/--demo-ok"
                .to_string(),
        );
    }
    let refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    vexrs_build::load_policy_model(&refs).map_err(|e| e.to_string())
}

fn parse_validate_options(args: &[String]) -> Result<ValidateOptions, String> {
    let mut opts = ValidateOptions::default();
    if args.iter().any(|a| a == "--strict-package") {
        opts.check_package_surface = true;
    }
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--scan-depth" {
            i += 1;
            let raw = args.get(i).ok_or("falta número após --scan-depth")?;
            let depth: usize = raw
                .parse()
                .map_err(|_| format!("valor inválido para --scan-depth: `{}`", raw))?;
            if depth == 0 {
                return Err("--scan-depth deve ser >= 1".to_string());
            }
            opts.scan_depth = depth;
        }
        i += 1;
    }
    Ok(opts)
}

#[derive(Debug, Clone)]
struct CheckEngineConfig {
    policies_dir: PathBuf,
    schema_dir: PathBuf,
    deny_warnings: bool,
    review_days: u64,
}

fn collect_schema_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        format!(
            "falha ao ler diretório de schema `{}`: {}",
            dir.display(),
            e
        )
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "falha ao enumerar diretório de schema `{}`: {}",
                dir.display(),
                e
            )
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_schema_files_recursive(&p, out)?;
        } else if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("cedarschema") {
            out.push(p);
        }
    }
    Ok(())
}

fn collect_schema_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Err(format!(
            "diretório de schema `{}` não encontrado",
            dir.display()
        ));
    }
    let mut out = Vec::new();
    collect_schema_files_recursive(dir, &mut out)?;
    if out.is_empty() {
        return Err(format!(
            "nenhum arquivo `.cedarschema` encontrado em `{}`",
            dir.display()
        ));
    }
    Ok(out)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_civil_date_days(raw: &str) -> Option<i64> {
    let mut parts = raw.trim().split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn today_epoch_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    secs / 86_400
}

fn collect_stale_reviews(
    snapshot: &vexrs_cedar::PolicySnapshot,
    review_days: u64,
) -> Vec<StalePolicyReview> {
    let today = today_epoch_days();
    let max_age = i64::try_from(review_days).unwrap_or(i64::MAX);
    let mut ids: Vec<String> = snapshot
        .policies
        .policies()
        .map(|p| p.id().to_string())
        .collect();
    ids.sort();

    let mut out = Vec::new();
    for id in ids {
        match snapshot.reviewed_dates.get(&id) {
            None => out.push(StalePolicyReview {
                policy_id: id,
                reviewed_date: None,
                detail: "sem anotação @vexrs_reviewed(\"YYYY-MM-DD\")".to_string(),
            }),
            Some(date_str) => match parse_civil_date_days(date_str) {
                None => out.push(StalePolicyReview {
                    policy_id: id,
                    reviewed_date: Some(date_str.clone()),
                    detail: "data inválida em @vexrs_reviewed".to_string(),
                }),
                Some(rev_days) => {
                    let age = today - rev_days;
                    if age > max_age {
                        out.push(StalePolicyReview {
                            policy_id: id,
                            reviewed_date: Some(date_str.clone()),
                            detail: format!("revisada há {} dias (limite: {})", age, review_days),
                        });
                    }
                }
            },
        }
    }
    out
}

fn validate_check_args(
    args: &[String],
) -> Result<
    (
        bool,
        ReportFormat,
        ValidateOptions,
        Option<CheckEngineConfig>,
    ),
    String,
> {
    let want_report = args.iter().any(|a| a == "--report");
    let format = parse_format_arg(args)?;
    let mut opts = parse_validate_options(args)?;
    let mut engine_name: Option<String> = None;
    let mut policies_dir = PathBuf::from("policies");
    let mut schema_dir = PathBuf::from("policies");
    let mut deny_warnings = false;
    let mut review_days: u64 = 90;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" | "--demo-ok" | "--report" | "--strict-package" => {}
            "--deny-warnings" => deny_warnings = true,
            "--proto" | "--format" | "--scan-depth" => {
                i += 1;
            }
            "--engine" => {
                i += 1;
                let val = args.get(i).ok_or("falta valor após --engine")?;
                if !val.eq_ignore_ascii_case("cedar") {
                    return Err(format!("motor desconhecido `{}` (suportado: cedar)", val));
                }
                engine_name = Some("cedar".to_string());
            }
            "--policies" => {
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --policies")?;
                policies_dir = PathBuf::from(val);
            }
            "--schema" => {
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --schema")?;
                schema_dir = PathBuf::from(val);
            }
            "--review-days" => {
                i += 1;
                let raw = args.get(i).ok_or("falta número após --review-days")?;
                review_days = raw
                    .parse::<u64>()
                    .map_err(|_| format!("valor inválido para --review-days: `{}`", raw))?;
            }
            other => return Err(format!("flag desconhecida `{}`", other)),
        }
        i += 1;
    }

    let engine_cfg = if engine_name.is_some() {
        opts.engine_required = true;
        Some(CheckEngineConfig {
            policies_dir,
            schema_dir,
            deny_warnings,
            review_days,
        })
    } else {
        None
    };

    Ok((want_report, format, opts, engine_cfg))
}

fn cmd_check(args: &[String]) -> ExitCode {
    let (want_report, format, opts, engine_cfg) = match validate_check_args(args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("vexrs check: {}", msg);
            return ExitCode::from(2);
        }
    };
    let model = match load_model(args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("vexrs check: {}", msg);
            return ExitCode::from(2);
        }
    };

    if let Some(cfg) = engine_cfg {
        let schema_files = match collect_schema_files(&cfg.schema_dir) {
            Ok(f) => f,
            Err(msg) => {
                eprintln!("vexrs check: {}", msg);
                return ExitCode::from(1);
            }
        };
        let snapshot = match load_and_validate_snapshot(
            &SchemaSource::files(schema_files),
            &PolicySource::dir(&cfg.policies_dir),
            &EngineLimits::default(),
            cfg.deny_warnings,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("vexrs check: falha no motor Cedar: {}", e);
                return ExitCode::from(1);
            }
        };

        let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for svc in &model.services {
            for m in &svc.methods {
                let full = svc.method_full_name(m);
                counts.insert(full.clone(), count_policies_for_action(&snapshot, &full));
            }
        }
        let stale_reviews = collect_stale_reviews(&snapshot, cfg.review_days);
        let engine_violations = match verify_model_against_snapshot(&snapshot, &model) {
            Ok(()) => Vec::new(),
            Err(vs) => vs,
        };

        if want_report {
            let mut analyzed = analyze_report_with_engine(&model, &opts, &counts, stale_reviews);
            analyzed.violations.extend(engine_violations);
            print!("{}", format_report(&analyzed, format));
            if analyzed.violations.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        } else {
            let mut violations = validate(&model, &opts);
            violations.extend(engine_violations);
            if violations.is_empty() {
                if !snapshot.warnings.is_empty() {
                    for w in &snapshot.warnings {
                        eprintln!("vexrs check [aviso]: {}", w);
                    }
                }
                for rev in &stale_reviews {
                    eprintln!(
                        "vexrs check [revisão]: `{}` ({})",
                        rev.policy_id, rev.detail
                    );
                }
                println!(
                    "vexrs check: {} métodos verificados (motor Cedar, hash {}), nenhuma violação.",
                    model.method_count(),
                    &snapshot.policy_hash[..12.min(snapshot.policy_hash.len())]
                );
                ExitCode::SUCCESS
            } else {
                eprint!("{}", format_violations(&violations));
                ExitCode::from(1)
            }
        }
    } else if want_report {
        let analyzed = analyze_report(&model, &opts);
        print!("{}", format_report(&analyzed, format));
        if analyzed.violations.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        }
    } else {
        let violations = validate(&model, &opts);
        if violations.is_empty() {
            println!(
                "vexrs check: {} métodos verificados, nenhuma violação.",
                model.method_count()
            );
            ExitCode::SUCCESS
        } else {
            eprint!("{}", format_violations(&violations));
            ExitCode::from(1)
        }
    }
}

fn cmd_report(args: &[String]) -> ExitCode {
    let format = match parse_format_arg(args) {
        Ok(f) => f,
        Err(msg) => {
            eprintln!("vexrs report: {}", msg);
            return ExitCode::from(2);
        }
    };
    let opts = match parse_validate_options(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("vexrs report: {}", msg);
            return ExitCode::from(2);
        }
    };
    let model = match load_model(args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("vexrs report: {}", msg);
            return ExitCode::from(2);
        }
    };
    if format == ReportFormat::Text {
        print!("{}", report::report(&model, &opts));
    } else {
        let analyzed = analyze_report(&model, &opts);
        print!("{}", format_report(&analyzed, format));
    }
    ExitCode::SUCCESS
}

fn parse_actor(raw: &str) -> Result<SimulatedActor, String> {
    match raw.to_ascii_uppercase().as_str() {
        "ANONYMOUS" => Ok(SimulatedActor::Anonymous),
        "MEMBER" => Ok(SimulatedActor::Bearer {
            role: MinRole::Member,
        }),
        "ADMIN" | "ADMIN_ROLE" => Ok(SimulatedActor::Bearer {
            role: MinRole::AdminRole,
        }),
        "PLATFORM_ADMIN" => Ok(SimulatedActor::Bearer {
            role: MinRole::PlatformAdmin,
        }),
        "API_KEY" => Ok(SimulatedActor::ApiKey {
            role: MinRole::Member,
        }),
        "SERVICE" => Ok(SimulatedActor::Service),
        "CONFLICT" => Ok(SimulatedActor::CredentialConflict),
        other => Err(format!("ator inválido `{}` em --as", other)),
    }
}

fn parse_scope(raw: &str) -> Result<Scope, String> {
    match raw.to_ascii_uppercase().as_str() {
        "TENANT" => Ok(Scope::Tenant),
        "ORGANIZATION" | "ORG" => Ok(Scope::Organization),
        "USER" => Ok(Scope::User),
        "RESOURCE" => Ok(Scope::Resource),
        "NONE" => Ok(Scope::None),
        other => Err(format!("escopo inválido `{}` em --scope", other)),
    }
}

#[derive(Debug, Clone)]
struct ExplainEngineConfig {
    policies_dir: PathBuf,
    schema_dir: PathBuf,
    resource_type: Option<String>,
    resource_attrs: Vec<(String, ResourceAttrValue)>,
}

fn parse_resource_attr_arg(raw: &str) -> Result<(String, ResourceAttrValue), String> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| format!("atributo inválido `{}` (esperado chave=valor)", raw))?;
    let key = k.trim();
    if key.is_empty() {
        return Err("nome do atributo não pode ser vazio em --resource-attr".to_string());
    }
    let val = v.trim();
    let parsed = if val == "true" {
        ResourceAttrValue::Bool(true)
    } else if val == "false" {
        ResourceAttrValue::Bool(false)
    } else if let Ok(n) = val.parse::<i64>() {
        ResourceAttrValue::Long(n)
    } else if let Some((ty, id_quoted)) = val.rsplit_once("::") {
        if id_quoted.starts_with('"') && id_quoted.ends_with('"') && id_quoted.len() >= 2 {
            ResourceAttrValue::EntityRef {
                type_name: ty.to_string(),
                id: id_quoted[1..id_quoted.len() - 1].to_string(),
            }
        } else {
            ResourceAttrValue::String(val.to_string())
        }
    } else {
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val);
        ResourceAttrValue::String(unquoted.to_string())
    };
    Ok((key.to_string(), parsed))
}

fn parse_explain_args(
    args: &[String],
) -> Result<(PolicyModel, ExplainRequest, Option<ExplainEngineConfig>), String> {
    let model = load_model(args)?;
    let mut method: Option<String> = None;
    let mut actor = SimulatedActor::Bearer {
        role: MinRole::Member,
    };
    let mut scope: Option<Scope> = None;
    let mut is_member = true;
    let mut engine_enabled = false;
    let mut policies_dir = PathBuf::from("policies");
    let mut schema_dir = PathBuf::from("policies");
    let mut resource_type: Option<String> = None;
    let mut resource_attrs = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" | "--demo-ok" => {}
            "--outsider" => is_member = false,
            "--proto" => {
                i += 1;
            }
            "--as" => {
                i += 1;
                let val = args.get(i).ok_or("falta valor após --as")?;
                actor = parse_actor(val)?;
            }
            "--scope" => {
                i += 1;
                let val = args.get(i).ok_or("falta valor após --scope")?;
                scope = Some(parse_scope(val)?);
            }
            "--engine" => {
                i += 1;
                let val = args.get(i).ok_or("falta valor após --engine")?;
                if !val.eq_ignore_ascii_case("cedar") {
                    return Err(format!("motor desconhecido `{}` (suportado: cedar)", val));
                }
                engine_enabled = true;
            }
            "--policies" => {
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --policies")?;
                policies_dir = PathBuf::from(val);
            }
            "--schema" => {
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --schema")?;
                schema_dir = PathBuf::from(val);
            }
            "--resource-type" => {
                i += 1;
                let val = args.get(i).ok_or("falta tipo após --resource-type")?;
                resource_type = Some(val.clone());
            }
            "--resource-attr" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("falta chave=valor após --resource-attr")?;
                resource_attrs.push(parse_resource_attr_arg(val)?);
            }
            flag if flag.starts_with('-') => {
                return Err(format!("flag desconhecida `{}`", flag));
            }
            pos if method.is_none() => method = Some(pos.to_string()),
            extra => return Err(format!("argumento inesperado `{}`", extra)),
        }
        i += 1;
    }

    let method = method.ok_or("informe o método (ex.: NotesService/DeleteNote)")?;
    let engine_cfg = if engine_enabled {
        Some(ExplainEngineConfig {
            policies_dir,
            schema_dir,
            resource_type,
            resource_attrs,
        })
    } else {
        None
    };

    Ok((
        model,
        ExplainRequest {
            method,
            actor,
            scope,
            is_member,
        },
        engine_cfg,
    ))
}

fn find_model_method<'a>(
    model: &'a PolicyModel,
    target: &str,
) -> Option<(&'a ServiceInfo, &'a MethodInfo)> {
    let target = target.trim_start_matches('/');
    for svc in &model.services {
        let short_prefix = format!("{}/", svc.name);
        let full_prefix = format!("{}/", svc.full_name());
        for m in &svc.methods {
            if target == format!("{}{}", full_prefix, m.name)
                || target == format!("{}{}", short_prefix, m.name)
            {
                return Some((svc, m));
            }
        }
    }
    None
}

fn to_core_role(role: MinRole) -> Result<Role, String> {
    match role {
        MinRole::Member => Ok(Role::Member),
        MinRole::AdminRole => Ok(Role::Admin),
        MinRole::PlatformAdmin => Ok(Role::PlatformAdmin),
        MinRole::Unspecified => Err("min_role UNSPECIFIED não mapeável para simulação".to_string()),
    }
}

fn build_simulated_state(
    actor: &SimulatedActor,
    scope: Scope,
) -> Result<(AuthorizedState, EngineCredential), String> {
    let org = OrganizationId::from_proto("sim-org").map_err(|e| e.to_string())?;
    let tenant = TenantId::from_proto("sim-tenant").map_err(|e| e.to_string())?;
    let user = UserId::from_proto("sim-user").map_err(|e| e.to_string())?;

    let (core_actor, role, cred) = match actor {
        SimulatedActor::Bearer { role } => (
            Actor::User(user.clone()),
            to_core_role(*role)?,
            EngineCredential::Bearer,
        ),
        SimulatedActor::ApiKey { role } => (
            Actor::ApiKey {
                id: "sim-key".to_string(),
            },
            to_core_role(*role)?,
            EngineCredential::ApiKey,
        ),
        SimulatedActor::Service => (
            Actor::Service {
                name: "sim-service".to_string(),
            },
            Role::Member,
            EngineCredential::Service,
        ),
        SimulatedActor::Anonymous => {
            return Err("ator ANONYMOUS não possui principal no motor Cedar (I16)".to_string());
        }
        SimulatedActor::CredentialConflict => {
            return Err("credencial em conflito não chega ao motor Cedar".to_string());
        }
    };

    let state = match scope {
        Scope::Tenant => AuthorizedState::Tenant {
            tenant,
            organization: org,
            actor: core_actor,
            role,
        },
        Scope::Organization => AuthorizedState::Organization {
            organization: org,
            user,
            role,
        },
        Scope::User => AuthorizedState::User { user },
        Scope::Resource => AuthorizedState::Resource {
            resource: "sim-resource".to_string(),
        },
        Scope::None => match actor {
            SimulatedActor::Service => AuthorizedState::Service {
                name: "sim-service".to_string(),
            },
            _ => AuthorizedState::User { user },
        },
        Scope::Unspecified => {
            return Err("escopo UNSPECIFIED não mapeável para o motor".to_string());
        }
    };

    Ok((state, cred))
}

fn build_simulated_attrs(pairs: &[(String, ResourceAttrValue)]) -> ResourceAttrs {
    let mut attrs = ResourceAttrs::new();
    for (k, v) in pairs {
        attrs = match v {
            ResourceAttrValue::String(s) => attrs.string(k, s),
            ResourceAttrValue::Long(n) => attrs.long(k, *n),
            ResourceAttrValue::Bool(b) => attrs.bool(k, *b),
            ResourceAttrValue::EntityRef { type_name, id } => attrs.entity_ref(k, type_name, id),
            ResourceAttrValue::Set(items) => attrs.set(k, items.clone()),
            ResourceAttrValue::Record(fields) => attrs.record(k, fields.clone()),
        };
    }
    attrs
}

fn run_engine_explain(
    model: &PolicyModel,
    req: &ExplainRequest,
    cfg: &ExplainEngineConfig,
    res: &mut vexrs_policy::ExplainResult,
) -> Result<(), String> {
    let schema_files = collect_schema_files(&cfg.schema_dir)?;
    let engine = CedarEngine::builder()
        .schema(SchemaSource::files(schema_files))
        .policies(PolicySource::dir(&cfg.policies_dir))
        .build()
        .map_err(|e| format!("falha ao carregar motor Cedar: {}", e))?;

    let (svc, method) = find_model_method(model, &req.method)
        .ok_or_else(|| format!("método `{}` não encontrado", req.method))?;
    let svc_policy = svc.policy.as_ref().ok_or("serviço sem ServicePolicy")?;
    let method_policy = method.policy.as_ref().ok_or("método sem MethodPolicy")?;
    let full_method = svc.method_full_name(method);
    let stage = effective_engine_stage(method_policy, Some(svc_policy));

    if stage == EngineStage::Off {
        res.steps.push(ExplainStep {
            status: StepStatus::Skip,
            stage: "Motor (GATE)",
            detail: "estágio OFF para este método".to_string(),
        });
        return Ok(());
    }
    if stage == EngineStage::Unspecified {
        res.steps.push(ExplainStep {
            status: StepStatus::Fail,
            stage: "Motor (GATE)",
            detail: "engine stage está ENGINE_STAGE_UNSPECIFIED (I14)".to_string(),
        });
        res.allowed = false;
        res.reason_code = Some("ENGINE_ERROR");
        return Ok(());
    }

    let scope = effective_scope(method_policy, Some(svc_policy));
    let (state, credential) = build_simulated_state(&req.actor, scope)?;

    if res
        .steps
        .last()
        .is_some_and(|s| s.status == StepStatus::Skip && s.stage == "Autorização do recurso")
    {
        res.steps.pop();
    }

    if stage.includes_gate() {
        let gate_query = OfflineExplainQuery {
            method: full_method.clone(),
            state: state.clone(),
            surface: svc_policy.surface,
            scope,
            credential,
            read_only: method_policy.read_only,
            stage: EngineQueryStage::Gate,
            resource: None,
        };

        match engine.explain_offline(&gate_query) {
            Ok(EngineDecision::Allow { determining }) => {
                let det = if determining.is_empty() {
                    "-".to_string()
                } else {
                    determining.join(", ")
                };
                res.steps.push(ExplainStep {
                    status: StepStatus::Pass,
                    stage: "Motor (GATE)",
                    detail: format!("ALLOW (políticas: {})", det),
                });
            }
            Ok(EngineDecision::Deny { determining }) => {
                let det = if determining.is_empty() {
                    "nenhum permit aplicável".to_string()
                } else {
                    determining.join(", ")
                };
                res.steps.push(ExplainStep {
                    status: StepStatus::Fail,
                    stage: "Motor (GATE)",
                    detail: format!("DENY ({})", det),
                });
                res.allowed = false;
                res.reason_code = Some("ENGINE_DENIED");
                return Ok(());
            }
            Err(e) => {
                res.steps.push(ExplainStep {
                    status: StepStatus::Fail,
                    stage: "Motor (GATE)",
                    detail: format!("erro de avaliação: {}", e),
                });
                res.allowed = false;
                res.reason_code = Some("ENGINE_ERROR");
                return Ok(());
            }
        }
    }

    if stage.includes_resource() {
        if let Some(ref res_type) = cfg.resource_type {
            let attrs = build_simulated_attrs(&cfg.resource_attrs);
            let res_query = OfflineExplainQuery {
                method: full_method,
                state,
                surface: svc_policy.surface,
                scope,
                credential,
                read_only: method_policy.read_only,
                stage: EngineQueryStage::Resource,
                resource: Some((res_type.clone(), "sim-resource".to_string(), attrs)),
            };
            match engine.explain_offline(&res_query) {
                Ok(EngineDecision::Allow { determining }) => {
                    let det = if determining.is_empty() {
                        "-".to_string()
                    } else {
                        determining.join(", ")
                    };
                    res.steps.push(ExplainStep {
                        status: StepStatus::Pass,
                        stage: "Motor (RESOURCE)",
                        detail: format!("ALLOW em `{}` (políticas: {})", res_type, det),
                    });
                }
                Ok(EngineDecision::Deny { determining }) => {
                    let det = if determining.is_empty() {
                        "nenhum permit aplicável".to_string()
                    } else {
                        determining.join(", ")
                    };
                    res.steps.push(ExplainStep {
                        status: StepStatus::Fail,
                        stage: "Motor (RESOURCE)",
                        detail: format!("DENY em `{}` ({})", res_type, det),
                    });
                    res.allowed = false;
                    res.reason_code = Some("ENGINE_DENIED");
                }
                Err(e) => {
                    res.steps.push(ExplainStep {
                        status: StepStatus::Fail,
                        stage: "Motor (RESOURCE)",
                        detail: format!("erro de avaliação: {}", e),
                    });
                    res.allowed = false;
                    res.reason_code = Some("ENGINE_ERROR");
                }
            }
        } else {
            res.steps.push(ExplainStep {
                status: StepStatus::Skip,
                stage: "Motor (RESOURCE)",
                detail: "informe --resource-type <TIPO> [--resource-attr k=v...] para avaliar"
                    .to_string(),
            });
        }
    }

    Ok(())
}

fn cmd_explain(args: &[String]) -> ExitCode {
    match parse_explain_args(args) {
        Ok((model, req, engine_cfg)) => {
            let mut res = explain(&model, &req);
            if res.allowed {
                if let Some(ref cfg) = engine_cfg {
                    if let Err(msg) = run_engine_explain(&model, &req, cfg, &mut res) {
                        eprintln!("vexrs explain: {}", msg);
                        return ExitCode::from(2);
                    }
                }
            }
            print!("{}", format_explain(&res));
            if res.allowed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(msg) => {
            eprintln!("vexrs explain: {}", msg);
            ExitCode::from(2)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DoctorStatus {
    Ok,
    Warn,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DoctorCheck {
    tool: &'static str,
    status: DoctorStatus,
    detail: String,
}

fn probe_command(program: &str, args: &[&str]) -> Option<String> {
    let output = match Command::new(program).args(args).output() {
        Ok(out) => out,
        Err(_) if cfg!(windows) => Command::new("cmd")
            .arg("/C")
            .arg(program)
            .args(args)
            .output()
            .ok()?,
        Err(_) => return None,
    };
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let first = stdout
        .lines()
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if first.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        stderr.lines().next().map(|s| s.trim().to_string())
    } else {
        Some(first)
    }
}

fn run_doctor_checks() -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    for (tool, cmd, args, required) in [
        ("rustc", "rustc", &["--version"][..], true),
        ("cargo", "cargo", &["--version"][..], true),
        ("node", "node", &["--version"][..], true),
        ("pnpm", "pnpm", &["--version"][..], true),
        ("buf", "buf", &["--version"][..], false),
    ] {
        match probe_command(cmd, args) {
            Some(ver) => checks.push(DoctorCheck {
                tool,
                status: DoctorStatus::Ok,
                detail: ver,
            }),
            None => checks.push(DoctorCheck {
                tool,
                status: if required {
                    DoctorStatus::Missing
                } else {
                    DoctorStatus::Warn
                },
                detail: if tool == "buf" {
                    "não encontrado no PATH (`buf lint`/`buf generate` indisponíveis)".to_string()
                } else {
                    "não encontrado no PATH".to_string()
                },
            }),
        }
    }

    // Check `protoc` explicitly in case a stale PROTOC env var is set on Windows.
    let env_protoc = std::env::var_os("PROTOC");
    let resolved_protoc = vexrs_build::resolve_protoc();
    let protoc_check = match probe_command(&resolved_protoc, &["--version"]) {
        Some(ver) => {
            let env_stale = env_protoc
                .as_ref()
                .map(|p| !p.is_empty() && !Path::new(p).exists())
                .unwrap_or(false);
            if env_stale {
                DoctorCheck {
                    tool: "protoc",
                    status: DoctorStatus::Warn,
                    detail: format!(
                        "{} (usando `{}`; env PROTOC aponta para caminho inexistente)",
                        ver, resolved_protoc
                    ),
                }
            } else {
                DoctorCheck {
                    tool: "protoc",
                    status: DoctorStatus::Ok,
                    detail: format!("{} ({})", ver, resolved_protoc),
                }
            }
        }
        None => DoctorCheck {
            tool: "protoc",
            status: DoctorStatus::Missing,
            detail: "não encontrado em PROTOC nem no PATH".to_string(),
        },
    };
    checks.push(protoc_check);

    checks
}

fn format_doctor_checks(checks: &[DoctorCheck]) -> String {
    let mut out = format!("{}\n\nvexrs doctor:\n\n", banner());
    for c in checks {
        let tag = match c.status {
            DoctorStatus::Ok => "[OK]   ",
            DoctorStatus::Warn => "[AVISO]",
            DoctorStatus::Missing => "[FALTA]",
        };
        out.push_str(&format!("  {}  {:<8} {}\n", tag, c.tool, c.detail));
    }
    out
}

fn cmd_doctor(args: &[String]) -> ExitCode {
    let strict = args.iter().any(|a| a == "--strict");
    for arg in args {
        if arg != "--strict" {
            eprintln!("vexrs doctor: flag desconhecida `{}`", arg);
            return ExitCode::from(2);
        }
    }
    let checks = run_doctor_checks();
    print!("{}", format_doctor_checks(&checks));

    let has_missing = checks.iter().any(|c| c.status == DoctorStatus::Missing);
    let has_any_issue = checks.iter().any(|c| c.status != DoctorStatus::Ok);
    if has_missing || (strict && has_any_issue) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_new(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("vexrs new: informe `app <nome>` ou `service <nome> --surface <...>`");
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    match sub {
        "app" => {
            let mut name: Option<String> = None;
            let mut dir = PathBuf::from(".");
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--force" => force = true,
                    "--dir" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("vexrs new app: falta caminho após --dir");
                            return ExitCode::from(2);
                        };
                        dir = PathBuf::from(val);
                    }
                    flag if flag.starts_with('-') => {
                        eprintln!("vexrs new app: flag desconhecida `{}`", flag);
                        return ExitCode::from(2);
                    }
                    pos if name.is_none() => name = Some(pos.to_string()),
                    extra => {
                        eprintln!("vexrs new app: argumento inesperado `{}`", extra);
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(app_name) = name else {
                eprintln!("vexrs new app: informe o nome do app");
                return ExitCode::from(2);
            };
            match scaffold::scaffold_new_app(&app_name, &dir, force) {
                Ok(res) => {
                    println!(
                        "vexrs new app: {} arquivos criados em {}",
                        res.created_files.len(),
                        res.root.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(msg) => {
                    eprintln!("vexrs new app: {}", msg);
                    ExitCode::from(1)
                }
            }
        }
        "service" => {
            let mut name: Option<String> = None;
            let mut surface: Option<vexrs_policy::Surface> = None;
            let mut dir = PathBuf::from(".");
            let mut app_package = "app".to_string();
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--force" => force = true,
                    "--dir" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("vexrs new service: falta caminho após --dir");
                            return ExitCode::from(2);
                        };
                        dir = PathBuf::from(val);
                    }
                    "--package" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("vexrs new service: falta valor após --package");
                            return ExitCode::from(2);
                        };
                        app_package = val.clone();
                    }
                    "--surface" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("vexrs new service: falta valor após --surface");
                            return ExitCode::from(2);
                        };
                        match scaffold::parse_surface(val) {
                            Ok(s) => surface = Some(s),
                            Err(msg) => {
                                eprintln!("vexrs new service: {}", msg);
                                return ExitCode::from(2);
                            }
                        }
                    }
                    flag if flag.starts_with('-') => {
                        eprintln!("vexrs new service: flag desconhecida `{}`", flag);
                        return ExitCode::from(2);
                    }
                    pos if name.is_none() => name = Some(pos.to_string()),
                    extra => {
                        eprintln!("vexrs new service: argumento inesperado `{}`", extra);
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(svc_name) = name else {
                eprintln!("vexrs new service: informe o nome do serviço");
                return ExitCode::from(2);
            };
            let Some(surface) = surface else {
                eprintln!(
                    "vexrs new service: --surface é obrigatório (api | portal | admin | internal)"
                );
                return ExitCode::from(2);
            };
            match scaffold::scaffold_new_service(&svc_name, surface, &dir, &app_package, force) {
                Ok(res) => {
                    println!(
                        "vexrs new service: {} arquivos criados; preencha os TODOs em {} antes de rodar `vexrs check`.",
                        res.created_files.len(),
                        res.proto_file.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(msg) => {
                    eprintln!("vexrs new service: {}", msg);
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!(
                "vexrs new: subcomando desconhecido `{}` (use `app` ou `service`)",
                other
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_gen(args: &[String]) -> ExitCode {
    let mut proto_dirs = match collect_proto_dirs(args) {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("vexrs gen: {}", msg);
            return ExitCode::from(2);
        }
    };
    let mut out_path: Option<PathBuf> = None;
    let mut descriptor_only = false;
    let mut cedar_schema = false;
    let mut check_only = false;
    let mut tenant_profile_type: Option<String> = None;
    let mut user_profile_type: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--descriptor-only" => descriptor_only = true,
            "--cedar-schema" => cedar_schema = true,
            "--check" => check_only = true,
            "--proto" => {
                i += 1;
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("vexrs gen: falta caminho após --out");
                    return ExitCode::from(2);
                };
                out_path = Some(PathBuf::from(val));
            }
            "--tenant-profile-type" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("vexrs gen: falta tipo após --tenant-profile-type");
                    return ExitCode::from(2);
                };
                tenant_profile_type = Some(val.clone());
            }
            "--user-profile-type" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("vexrs gen: falta tipo após --user-profile-type");
                    return ExitCode::from(2);
                };
                user_profile_type = Some(val.clone());
            }
            other => {
                eprintln!("vexrs gen: flag desconhecida `{}`", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if proto_dirs.is_empty() {
        let p = PathBuf::from("proto");
        if p.exists() {
            proto_dirs.push(p);
        } else {
            eprintln!("vexrs gen: nenhum diretório .proto encontrado (informe --proto <DIR>)");
            return ExitCode::from(2);
        }
    }

    let refs: Vec<&Path> = proto_dirs.iter().map(PathBuf::as_path).collect();
    if cedar_schema {
        let resolved_out =
            out_path.unwrap_or_else(|| PathBuf::from("policies/generated/vexrs.cedarschema"));
        let schema_opts = CedarSchemaOptions {
            tenant_profile_type,
            user_profile_type,
        };
        match scaffold::run_gen_cedar_schema(&refs, &resolved_out, check_only, &schema_opts) {
            Ok(methods) => {
                if check_only {
                    println!(
                        "vexrs gen: schema Cedar em {} atualizado ({} métodos).",
                        resolved_out.display(),
                        methods
                    );
                } else {
                    println!(
                        "vexrs gen: schema Cedar gerado ({} métodos) em {}",
                        methods,
                        resolved_out.display()
                    );
                }
                return ExitCode::SUCCESS;
            }
            Err(msg) => {
                eprintln!("vexrs gen: {}", msg);
                return ExitCode::from(1);
            }
        }
    }

    let resolved_out =
        out_path.unwrap_or_else(|| PathBuf::from("target/vexrs/vexrs_descriptor.bin"));
    match scaffold::run_gen(&refs, &resolved_out, descriptor_only) {
        Ok(methods) => {
            println!(
                "vexrs gen: descriptor validado ({} métodos) e gravado em {}",
                methods,
                resolved_out.display()
            );
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("vexrs gen: {}", msg);
            ExitCode::from(1)
        }
    }
}

fn parse_diff_args(args: &[String]) -> Result<(PathBuf, PathBuf, bool), String> {
    let mut base: Option<PathBuf> = None;
    let mut target: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --base")?;
                base = Some(PathBuf::from(val));
            }
            "--target" => {
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --target")?;
                target = Some(PathBuf::from(val));
            }
            "--json" => json = true,
            other => return Err(format!("flag desconhecida `{}`", other)),
        }
        i += 1;
    }
    let base = base.ok_or("--base <descriptor|proto-dir> é obrigatório")?;
    let target = target.ok_or("--target <descriptor|proto-dir> é obrigatório")?;
    Ok((base, target, json))
}

fn cmd_diff(args: &[String]) -> ExitCode {
    let (base_path, target_path, json) = match parse_diff_args(args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("vexrs diff: {}", msg);
            return ExitCode::from(2);
        }
    };
    let base_model = match diff::load_model_from_source(&base_path) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("vexrs diff: falha ao carregar --base: {}", msg);
            return ExitCode::from(1);
        }
    };
    let target_model = match diff::load_model_from_source(&target_path) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("vexrs diff: falha ao carregar --target: {}", msg);
            return ExitCode::from(1);
        }
    };
    let report = diff::diff_models(&base_model, &target_model);
    if json {
        print!("{}", diff::format_diff_json(&report));
    } else {
        print!("{}", report);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("new") => cmd_new(&args[1..]),
        Some("gen") => cmd_gen(&args[1..]),
        Some("check") => cmd_check(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
        Some("explain") => cmd_explain(&args[1..]),
        Some("diff") => cmd_diff(&args[1..]),
        Some("doctor") => cmd_doctor(&args[1..]),
        Some("--version") | Some("-V") => {
            println!("{}", banner());
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") | None => {
            print!("{}\n\n{}", banner(), HELP);
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("vexrs: comando desconhecido `{}`\n\n{}", other, HELP);
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_the_official_tagline() {
        assert!(banner().contains("Verified EXposure Rules for Services"));
        assert!(banner().contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn explain_cli_parses_spec_example() {
        let args: Vec<String> = vec![
            "NotesService/DeleteNote".into(),
            "--demo-ok".into(),
            "--as".into(),
            "MEMBER".into(),
            "--scope".into(),
            "TENANT".into(),
        ];
        let (model, req, engine_cfg) = parse_explain_args(&args).unwrap();
        assert!(engine_cfg.is_none());
        let res = explain(&model, &req);
        assert!(!res.allowed);
        assert_eq!(res.reason_code, Some("INSUFFICIENT_ROLE"));
    }

    #[test]
    fn check_with_report_and_format_flags() {
        let args: Vec<String> = vec![
            "--demo".into(),
            "--report".into(),
            "--format".into(),
            "json".into(),
            "--strict-package".into(),
        ];
        let (want_report, format, opts, engine_cfg) = validate_check_args(&args).unwrap();
        assert!(want_report);
        assert_eq!(format, ReportFormat::Json);
        assert!(opts.check_package_surface);
        assert!(engine_cfg.is_none());
        assert_eq!(cmd_check(&args), ExitCode::from(1));

        let ok_args: Vec<String> = vec![
            "--demo-ok".into(),
            "--report".into(),
            "--format".into(),
            "markdown".into(),
        ];
        assert_eq!(cmd_check(&ok_args), ExitCode::SUCCESS);
    }

    #[test]
    fn doctor_finds_rust_and_node_toolchains() {
        let checks = run_doctor_checks();
        assert!(checks
            .iter()
            .any(|c| c.tool == "rustc" && c.status == DoctorStatus::Ok));
        assert!(checks
            .iter()
            .any(|c| c.tool == "cargo" && c.status == DoctorStatus::Ok));
        let formatted = format_doctor_checks(&checks);
        assert!(formatted.contains("vexrs doctor:"));
        assert!(formatted.contains("rustc"));
        assert!(formatted.contains("buf"));
    }

    fn temp_workspace(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vexrs_cli_test_{}_{}", name, nanos));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn new_app_and_new_service_fail_check_until_todos_filled() {
        let tmp = temp_workspace("new_service");
        let app = scaffold::scaffold_new_app("billing-app", &tmp, false).unwrap();
        assert!(app.root.join("buf.gen.yaml").exists());
        assert!(app.root.join("proto/vexrs/policy/v1/policy.proto").exists());
        assert!(app.root.join("server/build.rs").exists());
        assert!(app.root.join("web/src/transport.ts").exists());
        let app_readme = std::fs::read_to_string(app.root.join("README.md")).unwrap();
        assert!(app_readme.contains(vexrs_core::TAGLINE));

        let svc = scaffold::scaffold_new_service(
            "invoices",
            vexrs_policy::Surface::Api,
            &app.root,
            "app",
            false,
        )
        .unwrap();
        assert!(svc.proto_file.exists());
        let svc_proto = std::fs::read_to_string(&svc.proto_file).unwrap();
        assert!(svc_proto.contains(vexrs_core::TAGLINE));
        assert!(app
            .root
            .join("server/src/services/invoices/error.rs")
            .exists());
        assert!(app.root.join("web/src/hooks/useInvoices.ts").exists());

        // By design, generated .proto files contain UNSPECIFIED placeholders and fail check until completed.
        let proto_dir = app.root.join("proto");
        let err = vexrs_build::check(&[proto_dir.as_path()]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("[I2]"), "esperado [I2], veio:\n{}", msg);

        // Preenchendo os TODOs, `vexrs gen --descriptor-only` deve validar e gravar o binário.
        let fixed = std::fs::read_to_string(&svc.proto_file)
            .unwrap()
            .replace("default_scope: SCOPE_UNSPECIFIED", "default_scope: TENANT")
            .replace("auth: AUTH_UNSPECIFIED", "auth: REQUIRED")
            .replace("scope: SCOPE_UNSPECIFIED", "scope: TENANT")
            .replace("min_role: ROLE_UNSPECIFIED", "min_role: MEMBER")
            .replace("api_key: API_KEY_UNSPECIFIED", "api_key: ALLOWED");
        std::fs::write(&svc.proto_file, fixed).unwrap();

        let desc_out = app.root.join("target/vexrs_descriptor.bin");
        let count = scaffold::run_gen(&[proto_dir.as_path()], &desc_out, true).unwrap();
        assert_eq!(count, 2);
        assert!(desc_out.exists());

        let policy_skeleton = app.root.join("policies/invoices.cedar");
        assert!(policy_skeleton.exists());
        let cedar_text = std::fs::read_to_string(&policy_skeleton).unwrap();
        assert!(cedar_text.contains("@id(\"invoices.todo\")"));
        assert!(cedar_text.contains("@vexrs_todo"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cedar_schema_gen_check_and_explain_end_to_end() {
        let tmp = temp_workspace("cedar_cli");
        let app = scaffold::scaffold_new_app("cedar-app", &tmp, false).unwrap();
        let svc = scaffold::scaffold_new_service(
            "notes",
            vexrs_policy::Surface::Api,
            &app.root,
            "app",
            false,
        )
        .unwrap();

        let proto_fixed = r#"syntax = "proto3";
package app.api.notes.v1;
import "vexrs/policy/v1/policy.proto";

service NotesService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
    default_engine_stage: ENGINE_GATE
  };

  rpc ListNotes(ListNotesRequest) returns (ListNotesResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: DENIED
      read_only: true
    };
  }

  rpc CreateNote(CreateNoteRequest) returns (CreateNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: DENIED
    };
  }
}

message ListNotesRequest {}
message ListNotesResponse {}
message CreateNoteRequest {}
message CreateNoteResponse {}
"#;
        std::fs::write(&svc.proto_file, proto_fixed).unwrap();

        let proto_dir = app.root.join("proto");
        let schema_out = app.root.join("policies/generated/vexrs.cedarschema");
        let schema_opts = CedarSchemaOptions::default();

        // --check falha antes de gerar o arquivo.
        assert!(scaffold::run_gen_cedar_schema(
            &[proto_dir.as_path()],
            &schema_out,
            true,
            &schema_opts
        )
        .is_err());

        let count = scaffold::run_gen_cedar_schema(
            &[proto_dir.as_path()],
            &schema_out,
            false,
            &schema_opts,
        )
        .unwrap();
        assert_eq!(count, 2);
        assert!(schema_out.exists());

        // --check passa após gerar.
        scaffold::run_gen_cedar_schema(&[proto_dir.as_path()], &schema_out, true, &schema_opts)
            .unwrap();

        // Políticas cobrindo apenas ListNotes -> CreateNote fica descoberto.
        let policies_dir = app.root.join("policies");
        let _ = std::fs::remove_file(policies_dir.join("notes.cedar"));
        let partial_policy = r#"
@id("notes.list")
@vexrs_reviewed("2026-12-01")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"app.api.notes.v1.NotesService/ListNotes",
  resource
) when {
  principal.role == "ADMIN_ROLE"
};
"#;
        std::fs::write(policies_dir.join("notes.cedar"), partial_policy).unwrap();

        let check_partial_args: Vec<String> = vec![
            "--proto".into(),
            proto_dir.display().to_string(),
            "--engine".into(),
            "cedar".into(),
            "--policies".into(),
            policies_dir.display().to_string(),
            "--schema".into(),
            policies_dir.display().to_string(),
        ];
        assert_eq!(cmd_check(&check_partial_args), ExitCode::from(1));

        // Cobre também CreateNote -> check --engine cedar passa!
        let full_policy = format!(
            "{partial_policy}\n\
             @id(\"notes.create\")\n\
             @vexrs_reviewed(\"2026-12-01\")\n\
             permit (\n\
               principal is Vexrs::User,\n\
               action == Vexrs::Action::\"app.api.notes.v1.NotesService/CreateNote\",\n\
               resource\n\
             );\n"
        );
        std::fs::write(policies_dir.join("notes.cedar"), full_policy).unwrap();
        assert_eq!(cmd_check(&check_partial_args), ExitCode::SUCCESS);

        // explain --engine cedar: MEMBER é negado por Cedar em ListNotes (ENGINE_DENIED); ADMIN_ROLE passa.
        let member_explain: Vec<String> = vec![
            "NotesService/ListNotes".into(),
            "--proto".into(),
            proto_dir.display().to_string(),
            "--as".into(),
            "MEMBER".into(),
            "--engine".into(),
            "cedar".into(),
            "--policies".into(),
            policies_dir.display().to_string(),
            "--schema".into(),
            policies_dir.display().to_string(),
        ];
        let (model, req, cfg) = parse_explain_args(&member_explain).unwrap();
        let mut res_member = explain(&model, &req);
        run_engine_explain(&model, &req, &cfg.unwrap(), &mut res_member).unwrap();
        assert!(!res_member.allowed);
        assert_eq!(res_member.reason_code, Some("ENGINE_DENIED"));
        assert!(format_explain(&res_member).contains("[FAIL] Motor (GATE)"));

        let admin_explain: Vec<String> = vec![
            "NotesService/ListNotes".into(),
            "--proto".into(),
            proto_dir.display().to_string(),
            "--as".into(),
            "ADMIN_ROLE".into(),
            "--engine".into(),
            "cedar".into(),
            "--policies".into(),
            policies_dir.display().to_string(),
            "--schema".into(),
            policies_dir.display().to_string(),
        ];
        let (model, req, cfg) = parse_explain_args(&admin_explain).unwrap();
        let mut res_admin = explain(&model, &req);
        run_engine_explain(&model, &req, &cfg.unwrap(), &mut res_admin).unwrap();
        assert!(res_admin.allowed);
        assert!(format_explain(&res_admin).contains("[PASS] Motor (GATE)"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_detects_policy_changes_and_marks_openings_from_proto_and_descriptors() {
        let tmp = temp_workspace("diff_cli");
        let base_app = scaffold::scaffold_new_app("diff-base", &tmp.join("base"), false).unwrap();
        let target_app =
            scaffold::scaffold_new_app("diff-target", &tmp.join("target"), false).unwrap();

        let base_svc = scaffold::scaffold_new_service(
            "notes",
            vexrs_policy::Surface::Api,
            &base_app.root,
            "app",
            false,
        )
        .unwrap();
        let target_svc = scaffold::scaffold_new_service(
            "notes",
            vexrs_policy::Surface::Api,
            &target_app.root,
            "app",
            false,
        )
        .unwrap();

        let base_proto = r#"syntax = "proto3";
package app.api.notes.v1;
import "vexrs/policy/v1/policy.proto";

service NotesService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
    default_engine_stage: ENGINE_GATE
  };

  rpc DeleteNote(DeleteNoteRequest) returns (DeleteNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: ADMIN_ROLE
      api_key: DENIED
      idempotent: false
    };
  }
}

message DeleteNoteRequest { string note_id = 1; }
message DeleteNoteResponse {}
"#;
        let target_proto = r#"syntax = "proto3";
package app.api.notes.v1;
import "vexrs/policy/v1/policy.proto";

service NotesService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
    default_engine_stage: ENGINE_OFF
  };

  rpc DeleteNote(DeleteNoteRequest) returns (DeleteNoteResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: ALLOWED
      idempotent: true
    };
  }
}

message DeleteNoteRequest { string note_id = 1; }
message DeleteNoteResponse {}
"#;
        std::fs::write(&base_svc.proto_file, base_proto).unwrap();
        std::fs::write(&target_svc.proto_file, target_proto).unwrap();

        let base_proto_dir = base_app.root.join("proto");
        let target_proto_dir = target_app.root.join("proto");

        // 1. CLI args validation + execution against proto dirs
        let err = parse_diff_args(&["--base".into(), "a".into()]).unwrap_err();
        assert!(err.contains("--target"));
        let diff_args: Vec<String> = vec![
            "--base".into(),
            base_proto_dir.display().to_string(),
            "--target".into(),
            target_proto_dir.display().to_string(),
            "--json".into(),
        ];
        let (b, t, is_json) = parse_diff_args(&diff_args).unwrap();
        assert!(is_json);
        assert_eq!(cmd_diff(&diff_args), ExitCode::SUCCESS);

        // 2. Also compiles to descriptor `.bin` and verifies diff output directly
        let base_bin = tmp.join("base.bin");
        let target_bin = tmp.join("target.bin");
        scaffold::run_gen(&[base_proto_dir.as_path()], &base_bin, true).unwrap();
        scaffold::run_gen(&[target_proto_dir.as_path()], &target_bin, true).unwrap();

        let m_base = diff::load_model_from_source(&base_bin).unwrap();
        let m_target = diff::load_model_from_source(&target_bin).unwrap();
        let report = diff::diff_models(&m_base, &m_target);
        assert_eq!(report.methods.len(), 1);
        assert_eq!(report.opening_count(), 3); // min_role, api_key, engine
        let text = report.to_string();
        assert!(
            text.contains("min_role: ADMIN_ROLE -> MEMBER [ABERTURA]"),
            "{}",
            text
        );
        assert!(
            text.contains("api_key: DENIED -> ALLOWED [ABERTURA]"),
            "{}",
            text
        );
        assert!(text.contains("engine: GATE -> OFF [ABERTURA]"), "{}", text);
        assert!(text.contains("idempotent: false -> true\n"), "{}", text);

        let json_out = diff::format_diff_json(&report);
        assert!(json_out.contains("\"changed_methods\": 1"), "{}", json_out);
        assert!(json_out.contains("\"openings\": 3"), "{}", json_out);
        assert!(json_out.contains("\"opening\":true"), "{}", json_out);
        let _ = (b, t);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
