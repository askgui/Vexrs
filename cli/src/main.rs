//! CLI do Vexrs (`check`, `report`, `explain`, `doctor`, `new`, `gen`).
//!
//! Lê contratos `.proto` reais via `vexrs-build` (ou modelos `--demo` / `--demo-ok`).

mod scaffold;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use vexrs_policy::{
    analyze_report, demo, explain, format_explain, format_report, format_violations, report,
    validate, ExplainRequest, MinRole, PolicyModel, ReportFormat, Scope, SimulatedActor,
    ValidateOptions,
};

const HELP: &str = "\
USO:
    vexrs new app <nome> [--dir <DIR>] [--force]
    vexrs new service <nome> --surface <api|portal|admin|internal> [--dir <DIR>] [--package <PKG>] [--force]
    vexrs gen     [--proto <DIR>...] [--out <ARQUIVO>] [--descriptor-only]
    vexrs check   [--proto <DIR>...] [--demo | --demo-ok] [--report] [--format <text|markdown|json>] [--strict-package]
    vexrs report  [--proto <DIR>...] [--demo | --demo-ok] [--format <text|markdown|json>] [--strict-package]
    vexrs explain <Método> [--proto <DIR>...] [--demo | --demo-ok] [--as <ATOR>] [--scope <ESCOPO>] [--outsider]
    vexrs doctor  [--strict]
    vexrs help
    vexrs --version

NOTAS:
    Sem --demo/--demo-ok, lê os diretórios informados em --proto (ou detecta `proto` e `examples/notes/proto`).
    --demo     modelo em memória com violações de propósito (I1, I7, I8)
    --demo-ok  modelo válido em memória
    --as       ANONYMOUS | MEMBER | ADMIN_ROLE | PLATFORM_ADMIN | API_KEY | SERVICE | CONFLICT
    --scope    TENANT | ORGANIZATION | USER | RESOURCE | NONE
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

fn validate_check_args(args: &[String]) -> Result<(bool, ReportFormat, ValidateOptions), String> {
    let want_report = args.iter().any(|a| a == "--report");
    let format = parse_format_arg(args)?;
    let opts = parse_validate_options(args)?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" | "--demo-ok" | "--report" | "--strict-package" => {}
            "--proto" | "--format" | "--scan-depth" => {
                i += 1;
            }
            other => return Err(format!("flag desconhecida `{}`", other)),
        }
        i += 1;
    }
    Ok((want_report, format, opts))
}

fn cmd_check(args: &[String]) -> ExitCode {
    let (want_report, format, opts) = match validate_check_args(args) {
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

    if want_report {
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

fn parse_explain_args(args: &[String]) -> Result<(PolicyModel, ExplainRequest), String> {
    let model = load_model(args)?;
    let mut method: Option<String> = None;
    let mut actor = SimulatedActor::Bearer {
        role: MinRole::Member,
    };
    let mut scope: Option<Scope> = None;
    let mut is_member = true;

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
            flag if flag.starts_with('-') => {
                return Err(format!("flag desconhecida `{}`", flag));
            }
            pos if method.is_none() => method = Some(pos.to_string()),
            extra => return Err(format!("argumento inesperado `{}`", extra)),
        }
        i += 1;
    }

    let method = method.ok_or("informe o método (ex.: NotesService/DeleteNote)")?;
    Ok((
        model,
        ExplainRequest {
            method,
            actor,
            scope,
            is_member,
        },
    ))
}

fn cmd_explain(args: &[String]) -> ExitCode {
    match parse_explain_args(args) {
        Ok((model, req)) => {
            let res = explain(&model, &req);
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
    let mut out_path = PathBuf::from("target/vexrs/vexrs_descriptor.bin");
    let mut descriptor_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--descriptor-only" => descriptor_only = true,
            "--proto" => {
                i += 1;
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("vexrs gen: falta caminho após --out");
                    return ExitCode::from(2);
                };
                out_path = PathBuf::from(val);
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
    match scaffold::run_gen(&refs, &out_path, descriptor_only) {
        Ok(methods) => {
            println!(
                "vexrs gen: descriptor validado ({} métodos) e gravado em {}",
                methods,
                out_path.display()
            );
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("vexrs gen: {}", msg);
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("new") => cmd_new(&args[1..]),
        Some("gen") => cmd_gen(&args[1..]),
        Some("check") => cmd_check(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
        Some("explain") => cmd_explain(&args[1..]),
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
        let (model, req) = parse_explain_args(&args).unwrap();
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
        let (want_report, format, opts) = validate_check_args(&args).unwrap();
        assert!(want_report);
        assert_eq!(format, ReportFormat::Json);
        assert!(opts.check_package_surface);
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

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
