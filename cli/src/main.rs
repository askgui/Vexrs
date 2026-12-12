//! CLI do Vexrs (`check`, `report`, `explain`, `diff`, `loadtest`, `doctor`, `new`, `gen`).
//!
//! Lê contratos `.proto` reais via `vexrs-build` (ou modelos `--demo` / `--demo-ok`).

mod diff;
mod gitref;
mod scaffold;
mod waiver;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use vexrs_cedar::{
    count_policies_for_action, load_and_validate_snapshot, verify_model_against_snapshot,
    CedarEngine, CedarSchemaOptions, EngineLimits, OfflineExplainQuery, PolicySnapshot,
    PolicySource, SchemaSource,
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
    vexrs new app <nome> [--dir <DIR>] [--no-web] [--no-skills] [--force]
    vexrs new service <nome> --surface <api|portal|admin|internal> [--dir <DIR>] [--package <PKG>] [--no-web] [--force]
    vexrs skills <init|update> [--dir <DIR>] [--force]
    vexrs gen     [--proto <DIR>...] [--out <ARQUIVO>] [--descriptor-only] [--cedar-schema] [--check] [--tenant-profile-type <TIPO>] [--user-profile-type <TIPO>]
    vexrs check   [--proto <DIR>...] [--demo | --demo-ok] [--report] [--format <text|markdown|json>] [--strict-package] [--engine <cedar>] [--policies <DIR>] [--schema <DIR>] [--deny-warnings] [--review-days <N>]
    vexrs report  [--proto <DIR>...] [--demo | --demo-ok] [--format <text|markdown|json>] [--strict-package]
    vexrs explain <Método> [--proto <DIR>...] [--demo | --demo-ok] [--as <ATOR>] [--scope <ESCOPO>] [--outsider] [--engine <cedar>] [--policies <DIR>] [--schema <DIR>] [--resource-type <TIPO>] [--resource-attr <k=v>]...
    vexrs diff    (--base <descriptor|proto-dir> --target <descriptor|proto-dir> | --base-ref <REF> [--head-ref <REF>] [--no-merge-base] [--proto-path <DIR>]... [--policies-path <DIR>]) [--engine cedar] [--base-policies <DIR>] [--target-policies <DIR>] [--base-schema <DIR>] [--target-schema <DIR>] [--waivers <ARQ>] [--lang <pt|en>] [--format <text|markdown|json>] [--json] [--fail-on <opening|review|none>] [--protoc <CAMINHO>]
    vexrs loadtest <init|plan|run> [opções]   (teste de carga orientado à política; `vexrs loadtest help`)
    vexrs doctor  [--strict]
    vexrs help
    vexrs --version

NOTAS:
    Sem --demo/--demo-ok, lê os diretórios informados em --proto (ou detecta `proto` no projeto atual).
    --demo     flag opcional de demonstração da CLI (modelo com violações propositais I1, I7, I8)
    --demo-ok  flag opcional de demonstração da CLI (modelo válido em memória)
    --as       ANONYMOUS | MEMBER | ADMIN_ROLE | PLATFORM_ADMIN | API_KEY | SERVICE | CONFLICT
    --scope    TENANT | ORGANIZATION | USER | RESOURCE | NONE
    --engine   ativa verificação/avaliação offline/diff com motor plugável (`cedar`)
    diff       modos: caminhos (--base/--target) ou refs git (--base-ref, merge-base padrão, ou --no-merge-base; --head-ref opcional)
               saída: 0 sem falhas · 1 abertura/revisão conforme --fail-on · 2 erro de uso, git, protoc ou snapshot Cedar
    --fail-on  opening (padrão) falha em aberturas; review falha em abertura ou revisão; none só relata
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
    let p = Path::new("proto");
    if p.exists() {
        dirs.push(p.to_path_buf());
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

    let method = method.ok_or("informe o método (ex.: <Servico>/<Metodo>)")?;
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
        MinRole::Unspecified => {
            Err("min_role UNSPECIFIED não mapeável para avaliação offline".to_string())
        }
    }
}

fn build_eval_state(
    actor: &SimulatedActor,
    scope: Scope,
) -> Result<(AuthorizedState, EngineCredential), String> {
    let org = OrganizationId::from_proto("eval-org").map_err(|e| e.to_string())?;
    let tenant = TenantId::from_proto("eval-tenant").map_err(|e| e.to_string())?;
    let user = UserId::from_proto("eval-user").map_err(|e| e.to_string())?;

    let (core_actor, role, cred) = match actor {
        SimulatedActor::Bearer { role } => (
            Actor::User(user.clone()),
            to_core_role(*role)?,
            EngineCredential::Bearer,
        ),
        SimulatedActor::ApiKey { role } => (
            Actor::ApiKey {
                id: "eval-key".to_string(),
            },
            to_core_role(*role)?,
            EngineCredential::ApiKey,
        ),
        SimulatedActor::Service => (
            Actor::Service {
                name: "eval-service".to_string(),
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
            resource: "eval-resource".to_string(),
        },
        Scope::None => match actor {
            SimulatedActor::Service => AuthorizedState::Service {
                name: "eval-service".to_string(),
            },
            _ => AuthorizedState::User { user },
        },
        Scope::Unspecified => {
            return Err("escopo UNSPECIFIED não mapeável para o motor".to_string());
        }
    };

    Ok((state, cred))
}

fn build_eval_attrs(pairs: &[(String, ResourceAttrValue)]) -> ResourceAttrs {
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
    let (state, credential) = build_eval_state(&req.actor, scope)?;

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
            let attrs = build_eval_attrs(&cfg.resource_attrs);
            let res_query = OfflineExplainQuery {
                method: full_method,
                state,
                surface: svc_policy.surface,
                scope,
                credential,
                read_only: method_policy.read_only,
                stage: EngineQueryStage::Resource,
                resource: Some((res_type.clone(), "eval-resource".to_string(), attrs)),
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
    out.push_str("\n  [AVISO]  stores   em memória por padrão (só instância única)\n");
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
            let mut opts = scaffold::NewAppOptions::default();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--force" => opts.force = true,
                    "--no-web" => opts.no_web = true,
                    "--no-skills" => opts.no_skills = true,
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
            match scaffold::scaffold_new_app_with_options(&app_name, &dir, opts) {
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
            let mut opts = scaffold::NewServiceOptions::default();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--force" => opts.force = true,
                    "--no-web" => opts.no_web = true,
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
            match scaffold::scaffold_new_service_with_options(
                &svc_name,
                surface,
                &dir,
                &app_package,
                opts,
            ) {
                Ok(res) => {
                    println!(
                        "vexrs new service: {} arquivos criados; preencha os TODOs em {} antes de rodar `vexrs check`.",
                        res.created_files.len(),
                        res.proto_file.display()
                    );
                    if res.skipped_web {
                        println!(
                            "vexrs new service: pasta `web/` ausente ou `--no-web` informado; hook TypeScript não gerado."
                        );
                    }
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

fn cmd_skills(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("vexrs skills: informe `init` ou `update`");
        return ExitCode::from(2);
    };
    let update = match sub {
        "init" => false,
        "update" => true,
        other => {
            eprintln!(
                "vexrs skills: subcomando desconhecido `{}` (use `init` ou `update`)",
                other
            );
            return ExitCode::from(2);
        }
    };

    let mut dir = PathBuf::from(".");
    let mut force = false;
    let rest = &args[1..];
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--force" => force = true,
            "--dir" => {
                i += 1;
                let Some(val) = rest.get(i) else {
                    eprintln!("vexrs skills {}: falta caminho após --dir", sub);
                    return ExitCode::from(2);
                };
                dir = PathBuf::from(val);
            }
            flag => {
                eprintln!("vexrs skills {}: flag desconhecida `{}`", sub, flag);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match scaffold::scaffold_skills(&dir, force, update) {
        Ok(written) => {
            println!(
                "vexrs skills {}: {} arquivos gravados em {}",
                sub,
                written.len(),
                dir.join(".agents/skills").display()
            );
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("vexrs skills {}: {}", sub, msg);
            ExitCode::from(1)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailOn {
    Opening,
    Review,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffArgs {
    base: Option<PathBuf>,
    target: Option<PathBuf>,
    base_ref: Option<String>,
    head_ref: Option<String>,
    no_merge_base: bool,
    proto_paths: Vec<PathBuf>,
    policies_path: Option<PathBuf>,
    engine_cedar: bool,
    base_policies: Option<PathBuf>,
    target_policies: Option<PathBuf>,
    base_schema: Option<PathBuf>,
    target_schema: Option<PathBuf>,
    waivers: Option<PathBuf>,
    lang: diff::DiffLang,
    format: ReportFormat,
    fail_on: FailOn,
    protoc: Option<String>,
}

fn parse_diff_args(args: &[String]) -> Result<DiffArgs, String> {
    let mut base: Option<PathBuf> = None;
    let mut target: Option<PathBuf> = None;
    let mut base_ref: Option<String> = None;
    let mut head_ref: Option<String> = None;
    let mut no_merge_base = false;
    let mut proto_paths: Vec<PathBuf> = Vec::new();
    let mut policies_path: Option<PathBuf> = None;
    let mut engine_cedar = false;
    let mut base_policies: Option<PathBuf> = None;
    let mut target_policies: Option<PathBuf> = None;
    let mut base_schema: Option<PathBuf> = None;
    let mut target_schema: Option<PathBuf> = None;
    let mut waivers: Option<PathBuf> = None;
    let mut lang: Option<diff::DiffLang> = None;
    let mut format: Option<ReportFormat> = None;
    let mut json = false;
    let mut fail_on: Option<FailOn> = None;
    let mut protoc: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                if base.is_some() {
                    return Err("flag repetida `--base`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --base")?;
                base = Some(PathBuf::from(val));
            }
            "--target" => {
                if target.is_some() {
                    return Err("flag repetida `--target`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --target")?;
                target = Some(PathBuf::from(val));
            }
            "--base-ref" => {
                if base_ref.is_some() {
                    return Err("flag repetida `--base-ref`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta ref após --base-ref")?;
                base_ref = Some(val.clone());
            }
            "--head-ref" => {
                if head_ref.is_some() {
                    return Err("flag repetida `--head-ref`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta ref após --head-ref")?;
                head_ref = Some(val.clone());
            }
            "--no-merge-base" => {
                if no_merge_base {
                    return Err("flag repetida `--no-merge-base`".to_string());
                }
                no_merge_base = true;
            }
            "--proto-path" => {
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --proto-path")?;
                proto_paths.push(gitref::validate_rel_path(val)?);
            }
            "--policies-path" => {
                if policies_path.is_some() {
                    return Err("flag repetida `--policies-path`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --policies-path")?;
                policies_path = Some(gitref::validate_rel_path(val)?);
            }
            "--engine" => {
                if engine_cedar {
                    return Err("flag repetida `--engine`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta valor após --engine")?;
                if val != "cedar" {
                    return Err(format!(
                        "motor inválido para --engine: `{}` (use cedar)",
                        val
                    ));
                }
                engine_cedar = true;
            }
            "--base-policies" => {
                if base_policies.is_some() {
                    return Err("flag repetida `--base-policies`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --base-policies")?;
                base_policies = Some(PathBuf::from(val));
            }
            "--target-policies" => {
                if target_policies.is_some() {
                    return Err("flag repetida `--target-policies`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --target-policies")?;
                target_policies = Some(PathBuf::from(val));
            }
            "--base-schema" => {
                if base_schema.is_some() {
                    return Err("flag repetida `--base-schema`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --base-schema")?;
                base_schema = Some(PathBuf::from(val));
            }
            "--target-schema" => {
                if target_schema.is_some() {
                    return Err("flag repetida `--target-schema`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --target-schema")?;
                target_schema = Some(PathBuf::from(val));
            }
            "--waivers" => {
                if waivers.is_some() {
                    return Err("flag repetida `--waivers`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --waivers")?;
                waivers = Some(PathBuf::from(val));
            }
            "--lang" => {
                if lang.is_some() {
                    return Err("flag repetida `--lang`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta valor após --lang")?;
                lang = Some(match val.to_ascii_lowercase().as_str() {
                    "pt" | "pt-br" => diff::DiffLang::Pt,
                    "en" => diff::DiffLang::En,
                    other => {
                        return Err(format!(
                            "idioma inválido para --lang: `{}` (use pt ou en)",
                            other
                        ))
                    }
                });
            }
            "--format" => {
                if format.is_some() {
                    return Err("flag repetida `--format`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta valor após --format")?;
                format = Some(ReportFormat::parse(val)?);
            }
            "--json" => {
                if json {
                    return Err("flag repetida `--json`".to_string());
                }
                json = true;
            }
            "--fail-on" => {
                if fail_on.is_some() {
                    return Err("flag repetida `--fail-on`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta valor após --fail-on")?;
                fail_on = Some(match val.to_ascii_lowercase().as_str() {
                    "opening" => FailOn::Opening,
                    "review" => FailOn::Review,
                    "none" => FailOn::None,
                    other => {
                        return Err(format!(
                            "valor inválido para --fail-on: `{}` (use opening, review ou none)",
                            other
                        ))
                    }
                });
            }
            "--protoc" => {
                if protoc.is_some() {
                    return Err("flag repetida `--protoc`".to_string());
                }
                i += 1;
                let val = args.get(i).ok_or("falta caminho após --protoc")?;
                protoc = Some(val.clone());
            }
            other => return Err(format!("flag desconhecida `{}`", other)),
        }
        i += 1;
    }

    match (&base, &base_ref) {
        (Some(_), Some(_)) => return Err("use --base ou --base-ref, não ambos".to_string()),
        (None, None) => {
            return Err(
                "--base <descriptor|proto-dir> ou --base-ref <ref> é obrigatório".to_string(),
            )
        }
        _ => {}
    }
    if target.is_some() && head_ref.is_some() {
        return Err("use --target ou --head-ref, não ambos".to_string());
    }
    if base.is_some() && target.is_none() && head_ref.is_none() {
        return Err("--target <descriptor|proto-dir> é obrigatório".to_string());
    }
    if no_merge_base && base_ref.is_none() {
        return Err("--no-merge-base exige --base-ref".to_string());
    }
    let uses_git_or_worktree = base_ref.is_some() || head_ref.is_some();
    if !uses_git_or_worktree
        && (!proto_paths.is_empty() || policies_path.is_some() || no_merge_base)
    {
        return Err(
            "--proto-path, --policies-path e --no-merge-base só valem com --base-ref/--head-ref"
                .to_string(),
        );
    }

    let has_cedar_flags = policies_path.is_some()
        || base_policies.is_some()
        || target_policies.is_some()
        || base_schema.is_some()
        || target_schema.is_some();
    if !engine_cedar && has_cedar_flags {
        return Err("flags de políticas/schema Cedar exigem `--engine cedar`".to_string());
    }
    if uses_git_or_worktree
        && (base_policies.is_some()
            || target_policies.is_some()
            || base_schema.is_some()
            || target_schema.is_some())
    {
        return Err(
            "use --policies-path (em vez de --base-policies/--target-policies/--*-schema) com refs git"
                .to_string(),
        );
    }

    let resolved_format = match (json, format) {
        (true, Some(f)) if f != ReportFormat::Json => {
            return Err("use --format ou --json, não ambos com valores diferentes".to_string());
        }
        (true, _) => ReportFormat::Json,
        (false, Some(f)) => f,
        (false, None) => ReportFormat::Text,
    };
    Ok(DiffArgs {
        base,
        target,
        base_ref,
        head_ref,
        no_merge_base,
        proto_paths,
        policies_path,
        engine_cedar,
        base_policies,
        target_policies,
        base_schema,
        target_schema,
        waivers,
        lang: lang.unwrap_or(diff::DiffLang::Pt),
        format: resolved_format,
        fail_on: fail_on.unwrap_or(FailOn::Opening),
        protoc,
    })
}

fn resolve_repo_proto_paths(root: &Path, explicit: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    if !explicit.is_empty() {
        return Ok(explicit.to_vec());
    }
    if root.join("proto").is_dir() {
        return Ok(vec![PathBuf::from("proto")]);
    }
    Err(
        "nenhum --proto-path informado e `proto/` não existe na raiz do repositório; informe --proto-path <DIR>"
            .to_string(),
    )
}

fn ensure_policy_proto_present(dirs: &[PathBuf], context: &str) -> Result<(), String> {
    if dirs
        .iter()
        .any(|d| d.join("vexrs/policy/v1/policy.proto").is_file())
    {
        Ok(())
    } else {
        Err(format!("policy.proto não encontrado {}", context))
    }
}

fn materialize_commit_model(
    root: &Path,
    commit: &str,
    proto_paths: &[PathBuf],
    policies_path: Option<&PathBuf>,
    protoc: Option<&str>,
) -> Result<(gitref::Materialized, PolicyModel), String> {
    let mut paths_to_extract = proto_paths.to_vec();
    if let Some(pol) = policies_path {
        if gitref::path_has_files_in_commit(root, commit, pol)? {
            paths_to_extract.push(pol.clone());
        }
    }
    let mat = gitref::materialize(root, commit, &paths_to_extract)?;
    let mat_proto_dirs: Vec<PathBuf> = proto_paths.iter().map(|p| mat.dir().join(p)).collect();
    ensure_policy_proto_present(&mat_proto_dirs, "na ref")?;
    let refs: Vec<&Path> = mat_proto_dirs.iter().map(PathBuf::as_path).collect();
    let model = diff::load_model_from_dirs(&refs, protoc)?;
    Ok((mat, model))
}

fn load_diff_cedar_snapshot(
    side_label: &str,
    policies_dir: Option<&Path>,
    schema_dir: Option<&Path>,
) -> Result<Option<PolicySnapshot>, String> {
    let Some(pol_dir) = policies_dir else {
        return Ok(None);
    };
    if !pol_dir.is_dir() {
        return Ok(None);
    }
    let sch_dir = schema_dir.unwrap_or(pol_dir);
    let schema_files = collect_schema_files(sch_dir)
        .map_err(|e| format!("falha ao carregar schema Cedar de {}: {}", side_label, e))?;
    let snap = load_and_validate_snapshot(
        &SchemaSource::files(schema_files),
        &PolicySource::dir(pol_dir),
        &EngineLimits::default(),
        false,
    )
    .map_err(|e| format!("snapshot Cedar inválido em {}: {}", side_label, e))?;
    Ok(Some(snap))
}

fn warn_uninspected_cedar_dirs(dirs: &[PathBuf]) {
    let mut seen = std::collections::BTreeSet::new();
    for d in dirs {
        if seen.insert(d.clone()) && diff::dir_has_cedar_policies(d) {
            eprintln!(
                "vexrs diff: aviso: encontrei políticas Cedar em {}; use --engine cedar para compará-las",
                d.display()
            );
        }
    }
}

fn cmd_diff(args: &[String]) -> ExitCode {
    cmd_diff_in_opt(args, None)
}

#[cfg_attr(not(test), allow(dead_code))]
fn cmd_diff_in(args: &[String], cwd: &Path) -> ExitCode {
    cmd_diff_in_opt(args, Some(cwd))
}

fn cmd_diff_in_opt(args: &[String], cwd_opt: Option<&Path>) -> ExitCode {
    let parsed = match parse_diff_args(args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("vexrs diff: {}", msg);
            return ExitCode::from(2);
        }
    };
    if let Some(ref p) = parsed.protoc {
        if !Path::new(p).exists() {
            eprintln!("vexrs diff: --protoc `{}` não encontrado", p);
            return ExitCode::from(2);
        }
    } else {
        let needs_protoc = parsed.base_ref.is_some()
            || parsed.head_ref.is_some()
            || parsed.base.as_ref().is_some_and(|p| p.is_dir())
            || parsed.target.as_ref().is_some_and(|p| p.is_dir());
        if needs_protoc {
            if let Some(ignored) = vexrs_build::protoc_env_ignored() {
                eprintln!(
                    "vexrs diff: aviso: PROTOC={} não existe; usando `protoc` do PATH",
                    ignored
                );
            }
        }
    }
    let protoc_ref = parsed.protoc.as_deref();

    let uses_git = parsed.base_ref.is_some() || parsed.head_ref.is_some();
    let mut _mat_guards: Vec<gitref::Materialized> = Vec::new();
    let mut base_pol_dir: Option<PathBuf> = None;
    let mut target_pol_dir: Option<PathBuf> = None;
    let mut base_sch_dir: Option<PathBuf> = None;
    let mut target_sch_dir: Option<PathBuf> = None;

    let (base_model, target_model) = if !uses_git {
        let base_path = parsed.base.as_ref().expect("validado no parser");
        let target_path = parsed.target.as_ref().expect("validado no parser");
        let base_model = match diff::load_model_from_source(base_path, protoc_ref) {
            Ok(m) => m,
            Err(msg) => {
                eprintln!("vexrs diff: falha ao carregar --base: {}", msg);
                return ExitCode::from(2);
            }
        };
        let target_model = match diff::load_model_from_source(target_path, protoc_ref) {
            Ok(m) => m,
            Err(msg) => {
                eprintln!("vexrs diff: falha ao carregar --target: {}", msg);
                return ExitCode::from(2);
            }
        };
        let default_pol = PathBuf::from("policies");
        base_pol_dir = Some(
            parsed
                .base_policies
                .clone()
                .unwrap_or_else(|| default_pol.clone()),
        );
        target_pol_dir = Some(parsed.target_policies.clone().unwrap_or(default_pol));
        base_sch_dir = parsed.base_schema.clone();
        target_sch_dir = parsed.target_schema.clone();
        if !parsed.engine_cedar {
            let mut candidates = Vec::new();
            if let Some(cwd) = cwd_opt {
                candidates.push(cwd.join("policies"));
            } else {
                candidates.push(PathBuf::from("policies"));
            }
            if let Some(p) = base_path.parent() {
                candidates.push(p.join("policies"));
            }
            if let Some(p) = target_path.parent() {
                candidates.push(p.join("policies"));
            }
            warn_uninspected_cedar_dirs(&candidates);
        }
        (base_model, target_model)
    } else {
        let root = match cwd_opt {
            Some(cwd) => gitref::repo_root_from(cwd),
            None => gitref::repo_root(),
        };
        let root = match root {
            Ok(r) => r,
            Err(msg) => {
                eprintln!("vexrs diff: {}", msg);
                return ExitCode::from(2);
            }
        };
        let proto_paths = match resolve_repo_proto_paths(&root, &parsed.proto_paths) {
            Ok(p) => p,
            Err(msg) => {
                eprintln!("vexrs diff: {}", msg);
                return ExitCode::from(2);
            }
        };
        let policies_rel = parsed.policies_path.clone().or_else(|| {
            root.join("policies")
                .is_dir()
                .then(|| PathBuf::from("policies"))
        });

        let head_commit = match parsed.head_ref.as_deref() {
            Some(hr) => match gitref::resolve_commit(&root, hr) {
                Ok(c) => Some(c),
                Err(msg) => {
                    eprintln!("vexrs diff: falha ao resolver --head-ref: {}", msg);
                    return ExitCode::from(2);
                }
            },
            None => None,
        };

        let target_model = if let Some(ref hc) = head_commit {
            match materialize_commit_model(
                &root,
                hc,
                &proto_paths,
                policies_rel.as_ref(),
                protoc_ref,
            ) {
                Ok((mat, m)) => {
                    if let Some(ref pol) = policies_rel {
                        target_pol_dir = Some(mat.dir().join(pol));
                    }
                    _mat_guards.push(mat);
                    m
                }
                Err(msg) => {
                    eprintln!("vexrs diff: falha ao carregar --head-ref: {}", msg);
                    return ExitCode::from(2);
                }
            }
        } else if let Some(ref target_path) = parsed.target {
            target_pol_dir = target_path.parent().map(|p| p.join("policies"));
            match diff::load_model_from_source(target_path, protoc_ref) {
                Ok(m) => m,
                Err(msg) => {
                    eprintln!("vexrs diff: falha ao carregar --target: {}", msg);
                    return ExitCode::from(2);
                }
            }
        } else {
            let wt_dirs: Vec<PathBuf> = proto_paths.iter().map(|p| root.join(p)).collect();
            for d in &wt_dirs {
                if !d.is_dir() {
                    eprintln!(
                        "vexrs diff: diretório `{}` não encontrado na árvore de trabalho",
                        d.display()
                    );
                    return ExitCode::from(2);
                }
            }
            if let Err(msg) = ensure_policy_proto_present(&wt_dirs, "na árvore de trabalho") {
                eprintln!("vexrs diff: {}", msg);
                return ExitCode::from(2);
            }
            if let Some(ref pol) = policies_rel {
                target_pol_dir = Some(root.join(pol));
            }
            let refs: Vec<&Path> = wt_dirs.iter().map(PathBuf::as_path).collect();
            match diff::load_model_from_dirs(&refs, protoc_ref) {
                Ok(m) => m,
                Err(msg) => {
                    eprintln!("vexrs diff: falha ao carregar árvore de trabalho: {}", msg);
                    return ExitCode::from(2);
                }
            }
        };

        let base_model = if let Some(ref br) = parsed.base_ref {
            let base_commit = if parsed.no_merge_base {
                let c = match gitref::resolve_commit(&root, br) {
                    Ok(c) => c,
                    Err(msg) => {
                        eprintln!("vexrs diff: falha ao resolver --base-ref: {}", msg);
                        return ExitCode::from(2);
                    }
                };
                eprintln!(
                    "vexrs diff: base = {} (ponta de {})",
                    &c[..12.min(c.len())],
                    br
                );
                c
            } else {
                let base_tip = match gitref::resolve_commit(&root, br) {
                    Ok(c) => c,
                    Err(msg) => {
                        eprintln!("vexrs diff: falha ao resolver --base-ref: {}", msg);
                        return ExitCode::from(2);
                    }
                };
                let head_for_mb = match head_commit {
                    Some(ref hc) => hc.clone(),
                    None => match gitref::resolve_commit(&root, "HEAD") {
                        Ok(c) => c,
                        Err(msg) => {
                            eprintln!("vexrs diff: falha ao resolver HEAD: {}", msg);
                            return ExitCode::from(2);
                        }
                    },
                };
                let mb = match gitref::merge_base(&root, &base_tip, &head_for_mb) {
                    Ok(c) => c,
                    Err(msg) => {
                        eprintln!("vexrs diff: {}", msg);
                        return ExitCode::from(2);
                    }
                };
                let head_label = parsed.head_ref.as_deref().unwrap_or("HEAD");
                eprintln!(
                    "vexrs diff: base = {} (merge-base de {} e {})",
                    &mb[..12.min(mb.len())],
                    br,
                    head_label
                );
                mb
            };

            match materialize_commit_model(
                &root,
                &base_commit,
                &proto_paths,
                policies_rel.as_ref(),
                protoc_ref,
            ) {
                Ok((mat, m)) => {
                    if let Some(ref pol) = policies_rel {
                        base_pol_dir = Some(mat.dir().join(pol));
                    }
                    _mat_guards.push(mat);
                    m
                }
                Err(msg) => {
                    eprintln!("vexrs diff: falha ao carregar --base-ref: {}", msg);
                    return ExitCode::from(2);
                }
            }
        } else {
            let base_path = parsed.base.as_ref().expect("validado no parser");
            base_pol_dir = base_path.parent().map(|p| p.join("policies"));
            match diff::load_model_from_source(base_path, protoc_ref) {
                Ok(m) => m,
                Err(msg) => {
                    eprintln!("vexrs diff: falha ao carregar --base: {}", msg);
                    return ExitCode::from(2);
                }
            }
        };

        if !parsed.engine_cedar {
            let mut candidates = Vec::new();
            if let Some(ref d) = base_pol_dir {
                candidates.push(d.clone());
            }
            if let Some(ref d) = target_pol_dir {
                candidates.push(d.clone());
            }
            warn_uninspected_cedar_dirs(&candidates);
        }

        (base_model, target_model)
    };

    let mut report = if parsed.engine_cedar {
        let base_snap = match load_diff_cedar_snapshot(
            "--base",
            base_pol_dir.as_deref(),
            base_sch_dir.as_deref(),
        ) {
            Ok(s) => s,
            Err(msg) => {
                eprintln!("vexrs diff: {}", msg);
                return ExitCode::from(2);
            }
        };
        let target_snap = match load_diff_cedar_snapshot(
            "--target",
            target_pol_dir.as_deref(),
            target_sch_dir.as_deref(),
        ) {
            Ok(s) => s,
            Err(msg) => {
                eprintln!("vexrs diff: {}", msg);
                return ExitCode::from(2);
            }
        };
        diff::diff_models_with_cedar(
            &base_model,
            &target_model,
            base_snap.as_ref(),
            target_snap.as_ref(),
        )
    } else {
        diff::diff_models(&base_model, &target_model)
    };

    if report.base_violations > 0 || report.target_violations > 0 {
        eprintln!(
            "vexrs diff: aviso: modelo com violações estáticas (base={}, alvo={})",
            report.base_violations, report.target_violations
        );
    }

    let waiver_file = if let Some(ref w) = parsed.waivers {
        if !w.is_file() {
            eprintln!(
                "vexrs diff: arquivo de waivers `{}` não encontrado",
                w.display()
            );
            return ExitCode::from(2);
        }
        Some(w.clone())
    } else {
        let candidate = cwd_opt
            .map(|c| c.join(".vexrs/waivers.toml"))
            .unwrap_or_else(|| PathBuf::from(".vexrs/waivers.toml"));
        candidate.is_file().then_some(candidate)
    };
    if let Some(ref wf) = waiver_file {
        match waiver::load_waivers(wf) {
            Ok(ws) => report.apply_waivers(&ws),
            Err(msg) => {
                eprintln!("vexrs diff: {}", msg);
                return ExitCode::from(2);
            }
        }
    }

    match parsed.format {
        ReportFormat::Json => print!("{}", diff::format_diff_json(&report)),
        ReportFormat::Markdown => print!("{}", report.format_markdown(parsed.lang)),
        ReportFormat::Text => print!("{}", report.format_text(parsed.lang)),
    }
    let failed = match parsed.fail_on {
        FailOn::Opening => report.has_openings(),
        FailOn::Review => report.has_openings() || report.has_reviews(),
        FailOn::None => false,
    };
    if failed {
        eprintln!(
            "vexrs diff: falha — {} abertura(s), {} revisão(ões) (use --fail-on none para apenas relatar)",
            report.opening_count(),
            report.review_count()
        );
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("new") => cmd_new(&args[1..]),
        Some("skills") => cmd_skills(&args[1..]),
        Some("gen") => cmd_gen(&args[1..]),
        Some("check") => cmd_check(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
        Some("explain") => cmd_explain(&args[1..]),
        Some("diff") => cmd_diff(&args[1..]),
        Some("loadtest") => ExitCode::from(vexrs_loadtest::cli::run(&args[1..])),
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
            "WidgetService/DeleteWidget".into(),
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
        assert!(formatted.contains("stores"));
        assert!(formatted.contains("em memória"));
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
        assert!(app_readme.contains("cd billing-app"));
        assert!(app_readme.contains("vexrs new service"));
        assert!(app
            .root
            .join(".agents/skills/vexrs-setup/SKILL.md")
            .exists());
        assert!(app
            .root
            .join(".agents/skills/vexrs-cedar-policies/SKILL.md")
            .exists());
        assert!(app
            .root
            .join(".agents/skills/vexrs-persistence-outbox/SKILL.md")
            .exists());
        assert!(app
            .root
            .join(".agents/skills/vexrs-ci-diff/SKILL.md")
            .exists());
        assert!(app
            .root
            .join(".agents/skills/vexrs-load-test/SKILL.md")
            .exists());

        let build_rs = std::fs::read_to_string(app.root.join("server/build.rs")).unwrap();
        assert!(build_rs.contains("tonic_prost_build"));
        assert!(build_rs.contains("vexrs_build::resolve_protoc()"));

        let transport_ts = std::fs::read_to_string(app.root.join("web/src/transport.ts")).unwrap();
        assert!(transport_ts.contains("VITE_API_URL"));
        assert!(!transport_ts.contains("() => undefined"));
        assert!(!transport_ts.contains("() => {}"));

        let svc = scaffold::scaffold_new_service(
            "invoices",
            vexrs_policy::Surface::Api,
            &app.root,
            "app",
            false,
        )
        .unwrap();
        assert!(!svc.skipped_web);
        assert!(svc.proto_file.exists());
        let svc_proto = std::fs::read_to_string(&svc.proto_file).unwrap();
        assert!(svc_proto.contains(vexrs_core::TAGLINE));
        assert!(app
            .root
            .join("server/src/services/invoices/error.rs")
            .exists());
        let service_rs =
            std::fs::read_to_string(app.root.join("server/src/services/invoices/service.rs"))
                .unwrap();
        assert!(service_rs.contains("impl InvoicesService for InvoicesRpc"));
        assert!(service_rs.contains("request.tenant_scope()?"));
        let services_mod =
            std::fs::read_to_string(app.root.join("server/src/services/mod.rs")).unwrap();
        assert!(services_mod.contains("pub mod invoices;"));
        let lib_rs = std::fs::read_to_string(app.root.join("server/src/lib.rs")).unwrap();
        assert!(lib_rs.contains("app.api.invoices.v1.rs"));
        assert!(lib_rs
            .contains("InvoicesServiceServer::<services::invoices::service::InvoicesRpc>::NAME"));
        assert!(lib_rs.contains("InvoicesServiceServer::new(services::invoices::service::InvoicesRpc::new(state.clone()))"));

        let hook_ts =
            std::fs::read_to_string(app.root.join("web/src/hooks/useInvoices.ts")).unwrap();
        assert!(hook_ts.contains("useListInvoices"));
        assert!(hook_ts.contains("useCreateInvoices"));
        assert!(hook_ts.contains("invoices-InvoicesService_connectquery"));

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
    fn new_service_rejects_outside_app_root_without_creating_files() {
        let tmp = temp_workspace("outside_root");
        let app = scaffold::scaffold_new_app("meu-app", &tmp, false).unwrap();
        assert!(app.root.exists());

        let err =
            scaffold::scaffold_new_service("notas", vexrs_policy::Surface::Api, &tmp, "app", false)
                .unwrap_err();
        assert!(
            err.contains("cd meu-app") && err.contains("--dir meu-app"),
            "mensagem inesperada: {}",
            err
        );
        assert!(!tmp.join("proto").exists());
        assert!(!tmp.join("server").exists());
        assert!(!tmp.join("policies").exists());
        assert!(!tmp.join("web").exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn no_web_app_and_service_skip_web_files_and_skills_init_update() {
        let tmp = temp_workspace("no_web_and_skills");
        let app = scaffold::scaffold_new_app_with_options(
            "api-only",
            &tmp,
            scaffold::NewAppOptions {
                force: false,
                no_web: true,
                no_skills: true,
            },
        )
        .unwrap();

        assert!(!app.root.join("web").exists());
        assert!(!app.root.join("buf.yaml").exists());
        assert!(!app.root.join("buf.gen.yaml").exists());
        assert!(!app.root.join(".agents").exists());

        let cargo_toml = std::fs::read_to_string(app.root.join("server/Cargo.toml")).unwrap();
        assert!(!cargo_toml.contains("tonic-web"));
        assert!(!cargo_toml.contains("tower-http"));

        let svc = scaffold::scaffold_new_service(
            "orders",
            vexrs_policy::Surface::Api,
            &app.root,
            "app",
            false,
        )
        .unwrap();
        assert!(svc.skipped_web);
        assert!(!app.root.join("web").exists());

        // `vexrs skills init` popula `.agents/skills/` e `update` atualiza.
        let init_files = scaffold::scaffold_skills(&app.root, false, false).unwrap();
        assert_eq!(init_files.len(), 9);
        assert!(app
            .root
            .join(".agents/skills/vexrs-setup/SKILL.md")
            .exists());
        assert!(scaffold::scaffold_skills(&app.root, false, false).is_err());
        scaffold::scaffold_skills(&app.root, false, true).unwrap();

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn policy_proto_and_explain_have_no_internal_jargon() {
        let policy_proto = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("proto/vexrs/policy/v1/policy.proto"),
        )
        .unwrap();
        assert!(!policy_proto.contains("ADR-"));
        assert!(!policy_proto.contains("v1.0"));
        assert!(!policy_proto.contains("invariante I"));

        let model = vexrs_policy::demo::valid_model();
        let res = explain(
            &model,
            &ExplainRequest {
                method: "WidgetService/DeleteWidget".into(),
                actor: SimulatedActor::Bearer {
                    role: MinRole::Member,
                },
                scope: Some(Scope::Tenant),
                is_member: true,
            },
        );
        let rendered = format_explain(&res);
        assert!(!rendered.contains("simulado"));
        assert!(!rendered.contains("simulada"));
    }

    #[test]
    fn cedar_schema_gen_check_and_explain_end_to_end() {
        let tmp = temp_workspace("cedar_cli");
        let app = scaffold::scaffold_new_app("cedar-app", &tmp, false).unwrap();
        let svc = scaffold::scaffold_new_service(
            "widgets",
            vexrs_policy::Surface::Api,
            &app.root,
            "app",
            false,
        )
        .unwrap();

        let proto_fixed = r#"syntax = "proto3";
package fixture.v1;
import "vexrs/policy/v1/policy.proto";

service WidgetService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
    default_engine_stage: ENGINE_GATE
  };

  rpc ListWidgets(ListWidgetsRequest) returns (ListWidgetsResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: DENIED
      read_only: true
    };
  }

  rpc CreateWidget(CreateWidgetRequest) returns (CreateWidgetResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: DENIED
    };
  }
}

message ListWidgetsRequest {}
message ListWidgetsResponse {}
message CreateWidgetRequest {}
message CreateWidgetResponse {}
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

        // Políticas cobrindo apenas ListWidgets -> CreateWidget fica descoberto.
        let policies_dir = app.root.join("policies");
        let _ = std::fs::remove_file(policies_dir.join("widgets.cedar"));
        let partial_policy = r#"
@id("widget.list")
@vexrs_reviewed("2026-12-01")
permit (
  principal is Vexrs::User,
  action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets",
  resource
) when {
  principal.role == "ADMIN_ROLE"
};
"#;
        std::fs::write(policies_dir.join("widgets.cedar"), partial_policy).unwrap();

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

        // Cobre também CreateWidget -> check --engine cedar passa!
        let full_policy = format!(
            "{partial_policy}\n\
             @id(\"widget.create\")\n\
             @vexrs_reviewed(\"2026-12-01\")\n\
             permit (\n\
               principal is Vexrs::User,\n\
               action == Vexrs::Action::\"fixture.v1.WidgetService/CreateWidget\",\n\
               resource\n\
             );\n"
        );
        std::fs::write(policies_dir.join("widgets.cedar"), full_policy).unwrap();
        assert_eq!(cmd_check(&check_partial_args), ExitCode::SUCCESS);

        // explain --engine cedar: MEMBER é negado por Cedar em ListWidgets (ENGINE_DENIED); ADMIN_ROLE passa.
        let member_explain: Vec<String> = vec![
            "WidgetService/ListWidgets".into(),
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
            "WidgetService/ListWidgets".into(),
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
            "widgets",
            vexrs_policy::Surface::Api,
            &base_app.root,
            "app",
            false,
        )
        .unwrap();
        let target_svc = scaffold::scaffold_new_service(
            "widgets",
            vexrs_policy::Surface::Api,
            &target_app.root,
            "app",
            false,
        )
        .unwrap();

        let base_proto = r#"syntax = "proto3";
package fixture.v1;
import "vexrs/policy/v1/policy.proto";

service WidgetService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
    default_engine_stage: ENGINE_GATE
  };

  rpc DeleteWidget(DeleteWidgetRequest) returns (DeleteWidgetResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: ADMIN_ROLE
      api_key: DENIED
      idempotent: false
    };
  }
}

message DeleteWidgetRequest { string widget_id = 1; }
message DeleteWidgetResponse {}
"#;
        let target_proto = r#"syntax = "proto3";
package fixture.v1;
import "vexrs/policy/v1/policy.proto";

service WidgetService {
  option (vexrs.policy.v1.service) = {
    surface: API
    default_scope: TENANT
    default_engine_stage: ENGINE_OFF
  };

  rpc DeleteWidget(DeleteWidgetRequest) returns (DeleteWidgetResponse) {
    option (vexrs.policy.v1.method) = {
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: ALLOWED
      idempotent: true
    };
  }
}

message DeleteWidgetRequest { string widget_id = 1; }
message DeleteWidgetResponse {}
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
        let parsed = parse_diff_args(&diff_args).unwrap();
        assert_eq!(parsed.base.as_ref(), Some(&base_proto_dir));
        assert_eq!(parsed.target.as_ref(), Some(&target_proto_dir));
        assert_eq!(parsed.format, ReportFormat::Json);
        assert_eq!(parsed.fail_on, FailOn::Opening);
        assert_eq!(cmd_diff(&diff_args), ExitCode::from(1));

        let mut fail_none_args = diff_args.clone();
        fail_none_args.extend(["--fail-on".into(), "none".into()]);
        assert_eq!(cmd_diff(&fail_none_args), ExitCode::SUCCESS);

        // 2. Also compiles to descriptor `.bin` and verifies diff output directly
        let base_bin = tmp.join("base.bin");
        let target_bin = tmp.join("target.bin");
        scaffold::run_gen(&[base_proto_dir.as_path()], &base_bin, true).unwrap();
        scaffold::run_gen(&[target_proto_dir.as_path()], &target_bin, true).unwrap();

        let m_base = diff::load_model_from_source(&base_bin, None).unwrap();
        let m_target = diff::load_model_from_source(&target_bin, None).unwrap();
        let report = diff::diff_models(&m_base, &m_target);
        assert_eq!(report.methods.len(), 1);
        assert_eq!(report.services.len(), 1);
        assert_eq!(report.opening_count(), 4); // min_role, api_key, engine, service default_engine_stage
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
        assert!(
            text.contains("idempotent: false -> true [REVISAR]"),
            "{}",
            text
        );

        let json_out = diff::format_diff_json(&report);
        assert!(json_out.contains("\"changed_methods\": 1"), "{}", json_out);
        assert!(json_out.contains("\"openings\": 4"), "{}", json_out);
        assert!(json_out.contains("\"services\":"), "{}", json_out);
        assert!(json_out.contains("\"opening\":true"), "{}", json_out);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_exit_0_when_no_openings() {
        let tmp = temp_workspace("diff_no_openings");
        let app = scaffold::scaffold_new_app("diff-same", &tmp.join("app"), false).unwrap();
        let svc = scaffold::scaffold_new_service(
            "widgets",
            vexrs_policy::Surface::Api,
            &app.root,
            "app",
            false,
        )
        .unwrap();
        let fixed = std::fs::read_to_string(&svc.proto_file)
            .unwrap()
            .replace("default_scope: SCOPE_UNSPECIFIED", "default_scope: TENANT")
            .replace("auth: AUTH_UNSPECIFIED", "auth: REQUIRED")
            .replace("scope: SCOPE_UNSPECIFIED", "scope: TENANT")
            .replace("min_role: ROLE_UNSPECIFIED", "min_role: MEMBER")
            .replace("api_key: API_KEY_UNSPECIFIED", "api_key: DENIED");
        std::fs::write(&svc.proto_file, fixed).unwrap();
        let proto_dir = app.root.join("proto");
        let args: Vec<String> = vec![
            "--base".into(),
            proto_dir.display().to_string(),
            "--target".into(),
            proto_dir.display().to_string(),
        ];
        assert_eq!(cmd_diff(&args), ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_exit_2_on_missing_base() {
        let tmp = temp_workspace("diff_missing_base");
        let missing = tmp.join("does_not_exist");
        let target = tmp.join("also_missing");
        let args: Vec<String> = vec![
            "--base".into(),
            missing.display().to_string(),
            "--target".into(),
            target.display().to_string(),
        ];
        assert_eq!(cmd_diff(&args), ExitCode::from(2));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_exit_2_on_bad_flags() {
        for bad in [
            vec!["--base", "a", "--target", "b", "--fail-on", "xyz"],
            vec!["--base", "a", "--target", "b", "--format", "xml"],
        ] {
            let args: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(
                parse_diff_args(&args).is_err(),
                "expected err for {:?}",
                args
            );
            assert_eq!(cmd_diff(&args), ExitCode::from(2));
        }
    }

    #[test]
    fn diff_cli_rejects_repeated_flag() {
        let args: Vec<String> = vec![
            "--base".into(),
            "a".into(),
            "--base".into(),
            "b".into(),
            "--target".into(),
            "c".into(),
        ];
        assert!(parse_diff_args(&args).is_err());
        assert_eq!(cmd_diff(&args), ExitCode::from(2));
    }

    #[test]
    fn diff_cli_json_alias_and_format_conflict() {
        let ok_json: Vec<String> = vec![
            "--base".into(),
            "a".into(),
            "--target".into(),
            "b".into(),
            "--json".into(),
        ];
        let parsed = parse_diff_args(&ok_json).unwrap();
        assert_eq!(parsed.format, ReportFormat::Json);

        let ok_format_json: Vec<String> = vec![
            "--base".into(),
            "a".into(),
            "--target".into(),
            "b".into(),
            "--format".into(),
            "json".into(),
        ];
        assert_eq!(parse_diff_args(&ok_format_json).unwrap(), parsed);

        let conflict: Vec<String> = vec![
            "--base".into(),
            "a".into(),
            "--target".into(),
            "b".into(),
            "--json".into(),
            "--format".into(),
            "markdown".into(),
        ];
        assert!(parse_diff_args(&conflict).is_err());
        assert_eq!(cmd_diff(&conflict), ExitCode::from(2));
    }

    #[test]
    fn diff_cli_markdown_runs() {
        let tmp = temp_workspace("diff_markdown");
        let base_app = scaffold::scaffold_new_app("md-base", &tmp.join("base"), false).unwrap();
        let target_app =
            scaffold::scaffold_new_app("md-target", &tmp.join("target"), false).unwrap();
        let base_svc = scaffold::scaffold_new_service(
            "widgets",
            vexrs_policy::Surface::Api,
            &base_app.root,
            "app",
            false,
        )
        .unwrap();
        let target_svc = scaffold::scaffold_new_service(
            "widgets",
            vexrs_policy::Surface::Api,
            &target_app.root,
            "app",
            false,
        )
        .unwrap();
        let fix = |s: &str, role: &str| {
            s.replace("default_scope: SCOPE_UNSPECIFIED", "default_scope: TENANT")
                .replace("auth: AUTH_UNSPECIFIED", "auth: REQUIRED")
                .replace("scope: SCOPE_UNSPECIFIED", "scope: TENANT")
                .replace("min_role: ROLE_UNSPECIFIED", role)
                .replace("api_key: API_KEY_UNSPECIFIED", "api_key: DENIED")
        };
        let b_txt = fix(
            &std::fs::read_to_string(&base_svc.proto_file).unwrap(),
            "min_role: ADMIN_ROLE",
        );
        let t_txt = fix(
            &std::fs::read_to_string(&target_svc.proto_file).unwrap(),
            "min_role: MEMBER",
        );
        std::fs::write(&base_svc.proto_file, b_txt).unwrap();
        std::fs::write(&target_svc.proto_file, t_txt).unwrap();

        let base_proto_dir = base_app.root.join("proto");
        let target_proto_dir = target_app.root.join("proto");
        let args: Vec<String> = vec![
            "--base".into(),
            base_proto_dir.display().to_string(),
            "--target".into(),
            target_proto_dir.display().to_string(),
            "--format".into(),
            "markdown".into(),
        ];
        assert_eq!(cmd_diff(&args), ExitCode::from(1));

        let m_base = diff::load_model_from_source(&base_proto_dir, None).unwrap();
        let m_target = diff::load_model_from_source(&target_proto_dir, None).unwrap();
        let md = diff::format_diff_markdown(&diff::diff_models(&m_base, &m_target));
        assert_eq!(md.lines().next(), Some("<!-- vexrs-diff -->"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn write_resource_stage_proto(dir: &Path, resource_type: &str) -> PathBuf {
        let app = scaffold::scaffold_new_app("rev", dir, false).unwrap();
        let svc = scaffold::scaffold_new_service(
            "widgets",
            vexrs_policy::Surface::Api,
            &app.root,
            "app",
            false,
        )
        .unwrap();
        let proto = format!(
            r#"syntax = "proto3";
package fixture.v1;
import "vexrs/policy/v1/policy.proto";

service WidgetService {{
  option (vexrs.policy.v1.service) = {{
    surface: API
    default_scope: TENANT
  }};

  rpc UpdateWidget(UpdateWidgetRequest) returns (UpdateWidgetResponse) {{
    option (vexrs.policy.v1.method) = {{
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: DENIED
      engine: {{ stage: ENGINE_RESOURCE resource_type: "{}" }}
    }};
  }}
}}

message UpdateWidgetRequest {{}}
message UpdateWidgetResponse {{}}
"#,
            resource_type
        );
        std::fs::write(&svc.proto_file, proto).unwrap();
        app.root.join("proto")
    }

    #[test]
    fn fail_on_review_fails_on_review_only_change() {
        let tmp = temp_workspace("diff_fail_on_review");
        let base_proto = write_resource_stage_proto(&tmp.join("base"), "App::Widget");
        let target_proto = write_resource_stage_proto(&tmp.join("target"), "App::Document");
        let args: Vec<String> = vec![
            "--base".into(),
            base_proto.display().to_string(),
            "--target".into(),
            target_proto.display().to_string(),
            "--fail-on".into(),
            "review".into(),
        ];
        assert_eq!(cmd_diff(&args), ExitCode::from(1));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn fail_on_opening_ignores_review_only_change() {
        let tmp = temp_workspace("diff_fail_on_opening_ignores_review");
        let base_proto = write_resource_stage_proto(&tmp.join("base"), "App::Widget");
        let target_proto = write_resource_stage_proto(&tmp.join("target"), "App::Document");
        let args: Vec<String> = vec![
            "--base".into(),
            base_proto.display().to_string(),
            "--target".into(),
            target_proto.display().to_string(),
            "--fail-on".into(),
            "opening".into(),
        ];
        assert_eq!(cmd_diff(&args), ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_protoc_flag_missing_file_exit_2() {
        let tmp = temp_workspace("diff_protoc_missing");
        let base_proto = write_resource_stage_proto(&tmp.join("base"), "App::Widget");
        let base_bin = tmp.join("base.bin");
        scaffold::run_gen(&[base_proto.as_path()], &base_bin, true).unwrap();
        let args: Vec<String> = vec![
            "--base".into(),
            base_bin.display().to_string(),
            "--target".into(),
            base_bin.display().to_string(),
            "--protoc".into(),
            "/caminho/inexistente/protoc".into(),
        ];
        assert_eq!(cmd_diff(&args), ExitCode::from(2));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_bin_inputs_do_not_need_protoc() {
        let tmp = temp_workspace("diff_bin_no_protoc");
        let base_proto = write_resource_stage_proto(&tmp.join("base"), "App::Widget");
        let base_bin = tmp.join("base.bin");
        scaffold::run_gen(&[base_proto.as_path()], &base_bin, true).unwrap();
        // Comportamento adotado: `--protoc` inválido sempre falha, mesmo com `.bin`;
        // omitindo `--protoc`, arquivos `.bin` não dependem de `protoc` nem de `PROTOC`.
        let args: Vec<String> = vec![
            "--base".into(),
            base_bin.display().to_string(),
            "--target".into(),
            base_bin.display().to_string(),
        ];
        assert_eq!(cmd_diff(&args), ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_fallback_warns_on_stderr() {
        let tmp = temp_workspace("diff_fallback_warn");
        let isolated = tmp.join("proto_without_policy_proto");
        let fallback = tmp.join("proto");
        std::fs::create_dir_all(&isolated).unwrap();
        std::fs::create_dir_all(fallback.join("vexrs/policy/v1")).unwrap();
        std::fs::write(
            fallback.join("vexrs/policy/v1/policy.proto"),
            "syntax = \"proto3\";\n",
        )
        .unwrap();
        let (dirs, used_fallback) = diff::resolve_proto_dirs_with_fallback_at(&isolated, &fallback);
        assert!(used_fallback, "esperado aviso de fallback para {:?}", dirs);
        let (_, not_used) = diff::resolve_proto_dirs_with_fallback_at(&fallback, &fallback);
        assert!(!not_used);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn run_git_test(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("LC_ALL", "C")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} falhou: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn git_exists() -> bool {
        Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn write_widget_git_proto(root: &Path, min_role: &str, surface: &str) {
        let pkg_dir = root.join("proto/fixture/v1");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::create_dir_all(root.join("proto/vexrs/policy/v1")).unwrap();
        let policy_proto_src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("proto/vexrs/policy/v1/policy.proto");
        std::fs::copy(
            policy_proto_src,
            root.join("proto/vexrs/policy/v1/policy.proto"),
        )
        .unwrap();
        let content = format!(
            r#"syntax = "proto3";
package fixture.v1;
import "vexrs/policy/v1/policy.proto";

service WidgetService {{
  option (vexrs.policy.v1.service) = {{
    surface: {}
    default_scope: TENANT
  }};

  rpc DeleteWidget(DeleteWidgetRequest) returns (DeleteWidgetResponse) {{
    option (vexrs.policy.v1.method) = {{
      auth: REQUIRED
      scope: TENANT
      min_role: {}
      api_key: DENIED
    }};
  }}
}}

message DeleteWidgetRequest {{ string widget_id = 1; }}
message DeleteWidgetResponse {{}}
"#,
            surface, min_role
        );
        std::fs::write(pkg_dir.join("widget.proto"), content).unwrap();
    }

    #[test]
    fn diff_cli_base_ref_detects_opening_on_feature_branch() {
        if !git_exists() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let tmp = temp_workspace("diff_base_ref");
        run_git_test(&tmp, &["init"]);
        write_widget_git_proto(&tmp, "ADMIN_ROLE", "API");
        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "main"]);

        run_git_test(&tmp, &["checkout", "-b", "feature"]);
        write_widget_git_proto(&tmp, "MEMBER", "API");
        let subdir = tmp.join("sub/nested");
        std::fs::create_dir_all(&subdir).unwrap();

        let args: Vec<String> = vec![
            "--base-ref".into(),
            "main".into(),
            "--proto-path".into(),
            "proto".into(),
        ];
        assert_eq!(cmd_diff_in(&args, &subdir), ExitCode::from(1));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_merge_base_avoids_false_opening() {
        if !git_exists() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let tmp = temp_workspace("diff_merge_base");
        run_git_test(&tmp, &["init"]);
        write_widget_git_proto(&tmp, "MEMBER", "API");
        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "base"]);

        run_git_test(&tmp, &["checkout", "-b", "feature"]);
        std::fs::write(tmp.join("README.md"), "feature work\n").unwrap();
        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "feature"]);

        run_git_test(&tmp, &["checkout", "main"]);
        // A main restringe ADMIN_ROLE -> mais restrito que MEMBER.
        write_widget_git_proto(&tmp, "ADMIN_ROLE", "API");
        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "tighten-main"]);

        run_git_test(&tmp, &["checkout", "feature"]);

        // Com merge-base: base (MEMBER) == feature (MEMBER) -> 0
        let args_mb: Vec<String> = vec!["--base-ref".into(), "main".into()];
        assert_eq!(cmd_diff_in(&args_mb, &tmp), ExitCode::SUCCESS);

        // Sem merge-base: compara ponta da main (ADMIN_ROLE) com feature (MEMBER) -> falso positivo [ABERTURA], exit 1!
        let args_no_mb: Vec<String> =
            vec!["--base-ref".into(), "main".into(), "--no-merge-base".into()];
        assert_eq!(cmd_diff_in(&args_no_mb, &tmp), ExitCode::from(1));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_head_ref_vs_base_ref() {
        if !git_exists() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let tmp = temp_workspace("diff_head_vs_base_ref");
        run_git_test(&tmp, &["init"]);
        write_widget_git_proto(&tmp, "ADMIN_ROLE", "API");
        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "c1"]);
        let c1 = run_git_test(&tmp, &["rev-parse", "HEAD"]);

        write_widget_git_proto(&tmp, "MEMBER", "API");
        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "c2"]);
        let c2 = run_git_test(&tmp, &["rev-parse", "HEAD"]);

        let args: Vec<String> = vec![
            "--base-ref".into(),
            c1,
            "--head-ref".into(),
            c2,
            "--no-merge-base".into(),
        ];
        assert_eq!(cmd_diff_in(&args, &tmp), ExitCode::from(1));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_rejects_mixed_modes() {
        let tmp = temp_workspace("diff_mixed");
        for args in [
            vec!["--base", "a", "--base-ref", "main"],
            vec!["--base", "a", "--target", "b", "--proto-path", "proto"],
            vec!["--base", "a", "--target", "b", "--no-merge-base"],
        ] {
            let owned: Vec<String> = args.into_iter().map(String::from).collect();
            assert_eq!(cmd_diff_in(&owned, &tmp), ExitCode::from(2));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_missing_proto_path_in_ref_exit_2() {
        if !git_exists() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let tmp = temp_workspace("diff_missing_proto_ref");
        run_git_test(&tmp, &["init"]);
        std::fs::write(tmp.join("README.md"), "no proto").unwrap();
        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "init"]);

        let args: Vec<String> = vec![
            "--base-ref".into(),
            "main".into(),
            "--proto-path".into(),
            "proto".into(),
        ];
        assert_eq!(cmd_diff_in(&args, &tmp), ExitCode::from(2));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn setup_cedar_dir_pair(
        tmp: &Path,
        stage: &str,
        base_cedar: &str,
        target_cedar: &str,
    ) -> (PathBuf, PathBuf) {
        let base_dir = tmp.join("base");
        let target_dir = tmp.join("target");
        for (dir, cedar_txt) in [(&base_dir, base_cedar), (&target_dir, target_cedar)] {
            let pkg_dir = dir.join("proto/fixture/v1");
            std::fs::create_dir_all(&pkg_dir).unwrap();
            std::fs::create_dir_all(dir.join("proto/vexrs/policy/v1")).unwrap();
            let policy_proto_src = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("proto/vexrs/policy/v1/policy.proto");
            std::fs::copy(
                policy_proto_src,
                dir.join("proto/vexrs/policy/v1/policy.proto"),
            )
            .unwrap();
            let proto_txt = format!(
                r#"syntax = "proto3";
package fixture.v1;
import "vexrs/policy/v1/policy.proto";

service WidgetService {{
  option (vexrs.policy.v1.service) = {{
    surface: API
    default_scope: TENANT
  }};

  rpc ListWidgets(ListWidgetsRequest) returns (ListWidgetsResponse) {{
    option (vexrs.policy.v1.method) = {{
      auth: REQUIRED
      scope: TENANT
      min_role: MEMBER
      api_key: DENIED
      engine: {{ stage: {} }}
    }};
  }}
}}

message ListWidgetsRequest {{}}
message ListWidgetsResponse {{}}
"#,
                stage
            );
            std::fs::write(pkg_dir.join("widget.proto"), proto_txt).unwrap();
            let pol_dir = dir.join("policies");
            std::fs::create_dir_all(&pol_dir).unwrap();
            let proto_dir = dir.join("proto");
            let schema_out = pol_dir.join("generated/vexrs.cedarschema");
            scaffold::run_gen_cedar_schema(
                &[proto_dir.as_path()],
                &schema_out,
                false,
                &CedarSchemaOptions::default(),
            )
            .unwrap();
            std::fs::write(pol_dir.join("widget.cedar"), cedar_txt).unwrap();
        }
        (base_dir, target_dir)
    }

    #[test]
    fn diff_cli_engine_cedar_detects_permit_added_exit_1() {
        let tmp = temp_workspace("diff_cedar_permit_added");
        let base_c = r#"
@id("widget.base")
permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets", resource is Vexrs::Tenant);
"#;
        let target_c = format!(
            "{}\n@id(\"widget.extra\")\npermit(principal is Vexrs::User, action == Vexrs::Action::\"fixture.v1.WidgetService/ListWidgets\", resource is Vexrs::Tenant);\n",
            base_c
        );
        let (base_dir, target_dir) = setup_cedar_dir_pair(&tmp, "ENGINE_GATE", base_c, &target_c);
        let args: Vec<String> = vec![
            "--base".into(),
            base_dir.join("proto").display().to_string(),
            "--target".into(),
            target_dir.join("proto").display().to_string(),
            "--engine".into(),
            "cedar".into(),
            "--base-policies".into(),
            base_dir.join("policies").display().to_string(),
            "--target-policies".into(),
            target_dir.join("policies").display().to_string(),
        ];
        assert_eq!(cmd_diff_in(&args, &tmp), ExitCode::from(1));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_without_engine_flag_warns_about_policies() {
        let tmp = temp_workspace("diff_cedar_warn");
        let pol = tmp.join("policies/sub");
        std::fs::create_dir_all(&pol).unwrap();
        std::fs::write(pol.join("widget.cedar"), "// cedar\n").unwrap();
        assert!(diff::dir_has_cedar_policies(&tmp.join("policies")));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_engine_flags_without_engine_cedar_exit_2() {
        let tmp = temp_workspace("diff_cedar_flags_no_engine");
        for flag in [
            "--base-policies",
            "--target-policies",
            "--base-schema",
            "--target-schema",
        ] {
            let args: Vec<String> = vec![
                "--base".into(),
                "a".into(),
                "--target".into(),
                "b".into(),
                flag.into(),
                "policies".into(),
            ];
            assert_eq!(cmd_diff_in(&args, &tmp), ExitCode::from(2));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_invalid_cedar_snapshot_exit_2() {
        let tmp = temp_workspace("diff_cedar_invalid");
        let ok_c = r#"
@id("widget.base")
permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets", resource is Vexrs::Tenant);
"#;
        let bad_c = "permit( invalid cedar syntax ;;;";
        let (base_dir, target_dir) = setup_cedar_dir_pair(&tmp, "ENGINE_GATE", ok_c, bad_c);
        let args: Vec<String> = vec![
            "--base".into(),
            base_dir.join("proto").display().to_string(),
            "--target".into(),
            target_dir.join("proto").display().to_string(),
            "--engine".into(),
            "cedar".into(),
            "--base-policies".into(),
            base_dir.join("policies").display().to_string(),
            "--target-policies".into(),
            target_dir.join("policies").display().to_string(),
        ];
        assert_eq!(cmd_diff_in(&args, &tmp), ExitCode::from(2));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_engine_stage_to_off_with_forbid_flags_cedar_forbids_inactive() {
        let tmp = temp_workspace("diff_cedar_forbids_inactive");
        let base_c = r#"
@id("widget.allow")
permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets", resource is Vexrs::Tenant);
@id("widget.deny")
forbid(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets", resource is Vexrs::Tenant);
"#;
        let (base_dir, target_dir) = setup_cedar_dir_pair(&tmp, "ENGINE_GATE", base_c, base_c);
        // Troca target para ENGINE_OFF
        let target_proto =
            std::fs::read_to_string(target_dir.join("proto/fixture/v1/widget.proto"))
                .unwrap()
                .replace("ENGINE_GATE", "ENGINE_OFF");
        std::fs::write(
            target_dir.join("proto/fixture/v1/widget.proto"),
            target_proto,
        )
        .unwrap();

        let m_base = diff::load_model_from_source(&base_dir.join("proto"), None).unwrap();
        let m_target = diff::load_model_from_source(&target_dir.join("proto"), None).unwrap();
        let s_base = load_and_validate_snapshot(
            &SchemaSource::files(collect_schema_files(&base_dir.join("policies")).unwrap()),
            &PolicySource::dir(base_dir.join("policies")),
            &EngineLimits::default(),
            false,
        )
        .unwrap();
        let s_target = load_and_validate_snapshot(
            &SchemaSource::files(collect_schema_files(&target_dir.join("policies")).unwrap()),
            &PolicySource::dir(target_dir.join("policies")),
            &EngineLimits::default(),
            false,
        )
        .unwrap();

        let report =
            diff::diff_models_with_cedar(&m_base, &m_target, Some(&s_base), Some(&s_target));
        let text = report.to_string();
        assert!(
            text.contains("cedar_forbids_inativos: 1 -> 0 aplicados [ABERTURA]"),
            "{}",
            text
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_json_has_cedar_key_only_with_engine() {
        let tmp = temp_workspace("diff_cedar_json_key");
        let base_c = r#"
@id("widget.base")
permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets", resource is Vexrs::Tenant);
"#;
        let (base_dir, target_dir) = setup_cedar_dir_pair(&tmp, "ENGINE_GATE", base_c, base_c);
        let m_base = diff::load_model_from_source(&base_dir.join("proto"), None).unwrap();
        let m_target = diff::load_model_from_source(&target_dir.join("proto"), None).unwrap();
        let plain_json = diff::format_diff_json(&diff::diff_models(&m_base, &m_target));
        assert!(!plain_json.contains("\"cedar\""), "{}", plain_json);

        let snap = load_and_validate_snapshot(
            &SchemaSource::files(collect_schema_files(&base_dir.join("policies")).unwrap()),
            &PolicySource::dir(base_dir.join("policies")),
            &EngineLimits::default(),
            false,
        )
        .unwrap();
        let engine_json = diff::format_diff_json(&diff::diff_models_with_cedar(
            &m_base,
            &m_target,
            Some(&snap),
            Some(&snap),
        ));
        assert!(engine_json.contains("\"cedar\""), "{}", engine_json);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_markdown_has_cedar_section_only_with_engine() {
        let tmp = temp_workspace("diff_cedar_md_sec");
        let base_c = r#"
@id("widget.base")
permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets", resource is Vexrs::Tenant);
"#;
        let target_c = format!(
            "{}\n@id(\"widget.extra\")\npermit(principal is Vexrs::User, action == Vexrs::Action::\"fixture.v1.WidgetService/ListWidgets\", resource is Vexrs::Tenant);\n",
            base_c
        );
        let (base_dir, target_dir) = setup_cedar_dir_pair(&tmp, "ENGINE_GATE", base_c, &target_c);
        let m_base = diff::load_model_from_source(&base_dir.join("proto"), None).unwrap();
        let m_target = diff::load_model_from_source(&target_dir.join("proto"), None).unwrap();
        let plain_md = diff::format_diff_markdown(&diff::diff_models(&m_base, &m_target));
        assert!(!plain_md.contains("### Políticas Cedar"), "{}", plain_md);

        let s_base = load_and_validate_snapshot(
            &SchemaSource::files(collect_schema_files(&base_dir.join("policies")).unwrap()),
            &PolicySource::dir(base_dir.join("policies")),
            &EngineLimits::default(),
            false,
        )
        .unwrap();
        let s_target = load_and_validate_snapshot(
            &SchemaSource::files(collect_schema_files(&target_dir.join("policies")).unwrap()),
            &PolicySource::dir(target_dir.join("policies")),
            &EngineLimits::default(),
            false,
        )
        .unwrap();
        let engine_md = diff::format_diff_markdown(&diff::diff_models_with_cedar(
            &m_base,
            &m_target,
            Some(&s_base),
            Some(&s_target),
        ));
        assert!(engine_md.contains("### Políticas Cedar"), "{}", engine_md);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_base_ref_includes_cedar_from_ref() {
        if !git_exists() {
            eprintln!("ignorado: git ausente");
            return;
        }
        let tmp = temp_workspace("diff_cedar_base_ref");
        run_git_test(&tmp, &["init"]);
        let base_c = r#"
@id("widget.base")
permit(principal is Vexrs::User, action == Vexrs::Action::"fixture.v1.WidgetService/ListWidgets", resource is Vexrs::Tenant);
"#;
        let (base_dir, _) = setup_cedar_dir_pair(&tmp.join("_seed"), "ENGINE_GATE", base_c, base_c);
        // Copia proto/ e policies/ para a raiz do repo git
        scaffold::run_gen_cedar_schema(
            &[base_dir.join("proto").as_path()],
            &tmp.join("policies/generated/vexrs.cedarschema"),
            false,
            &CedarSchemaOptions::default(),
        )
        .unwrap();
        std::fs::create_dir_all(tmp.join("proto/fixture/v1")).unwrap();
        std::fs::create_dir_all(tmp.join("proto/vexrs/policy/v1")).unwrap();
        std::fs::copy(
            base_dir.join("proto/fixture/v1/widget.proto"),
            tmp.join("proto/fixture/v1/widget.proto"),
        )
        .unwrap();
        std::fs::copy(
            base_dir.join("proto/vexrs/policy/v1/policy.proto"),
            tmp.join("proto/vexrs/policy/v1/policy.proto"),
        )
        .unwrap();
        std::fs::write(tmp.join("policies/widget.cedar"), base_c).unwrap();
        let _ = std::fs::remove_dir_all(tmp.join("_seed"));

        run_git_test(&tmp, &["add", "."]);
        run_git_test(&tmp, &["commit", "-m", "main-cedar"]);

        // Na feature branch, sem alterar .proto, adiciona novo permit na árvore de trabalho
        run_git_test(&tmp, &["checkout", "-b", "feat"]);
        let new_c = format!(
            "{}\n@id(\"widget.extra\")\npermit(principal is Vexrs::User, action == Vexrs::Action::\"fixture.v1.WidgetService/ListWidgets\", resource is Vexrs::Tenant);\n",
            base_c
        );
        std::fs::write(tmp.join("policies/widget.cedar"), new_c).unwrap();

        let args: Vec<String> = vec![
            "--base-ref".into(),
            "main".into(),
            "--engine".into(),
            "cedar".into(),
            "--policies-path".into(),
            "policies".into(),
        ];
        assert_eq!(cmd_diff_in(&args, &tmp), ExitCode::from(1));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_cli_waiver_flag_and_lang_en() {
        let tmp = temp_workspace("diff_waiver_lang");
        let base_proto = write_resource_stage_proto(&tmp.join("base"), "App::Widget");
        let target_proto = write_resource_stage_proto(&tmp.join("target"), "App::Document");
        let waiver_file = tmp.join("waivers.toml");
        std::fs::write(
            &waiver_file,
            r#"
[[waiver]]
method = "fixture.v1.WidgetService/UpdateWidget"
field = "engine"
reason = "Aceito"
owner = "@sec"
"#,
        )
        .unwrap();
        let args: Vec<String> = vec![
            "--base".into(),
            base_proto.display().to_string(),
            "--target".into(),
            target_proto.display().to_string(),
            "--fail-on".into(),
            "review".into(),
            "--waivers".into(),
            waiver_file.display().to_string(),
            "--lang".into(),
            "en".into(),
        ];
        assert_eq!(cmd_diff_in(&args, &tmp), ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
