//! CLI do Vexrs (`check`, `report`, `explain`, `doctor`).
//!
//! Lê contratos `.proto` reais via `vexrs-build` (ou modelos `--demo` / `--demo-ok`).

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use vexrs_policy::{
    analyze_report, demo, explain, format_explain, format_report, format_violations, report,
    validate, ExplainRequest, MinRole, PolicyModel, ReportFormat, Scope, SimulatedActor,
    ValidateOptions,
};

const HELP: &str = "\
vexrs (v0.0.1)

USO:
    vexrs check   [--proto <DIR>...] [--demo | --demo-ok] [--report] [--format <text|markdown|json>]
    vexrs report  [--proto <DIR>...] [--demo | --demo-ok] [--format <text|markdown|json>]
    vexrs explain <Método> [--proto <DIR>...] [--demo | --demo-ok] [--as <ATOR>] [--scope <ESCOPO>] [--outsider]
    vexrs doctor  [--strict]
    vexrs help

NOTAS:
    Sem --demo/--demo-ok, lê os diretórios informados em --proto (ou detecta `proto` e `examples/notes/proto`).
    --demo     modelo em memória com violações de propósito (I1, I7, I8)
    --demo-ok  modelo válido em memória
    --as       ANONYMOUS | MEMBER | ADMIN_ROLE | PLATFORM_ADMIN | API_KEY | SERVICE | CONFLICT
    --scope    TENANT | ORGANIZATION | USER | RESOURCE | NONE
";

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

fn validate_check_args(args: &[String]) -> Result<(bool, ReportFormat), String> {
    let want_report = args.iter().any(|a| a == "--report");
    let format = parse_format_arg(args)?;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" | "--demo-ok" | "--report" => {}
            "--proto" | "--format" => {
                i += 1;
            }
            other => return Err(format!("flag desconhecida `{}`", other)),
        }
        i += 1;
    }
    Ok((want_report, format))
}

fn cmd_check(args: &[String]) -> ExitCode {
    let (want_report, format) = match validate_check_args(args) {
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
        let analyzed = analyze_report(&model, &ValidateOptions::default());
        print!("{}", format_report(&analyzed, format));
        if analyzed.violations.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        }
    } else {
        let violations = validate(&model, &ValidateOptions::default());
        if violations.is_empty() {
            println!(
                "vexrs check: {} métodos, nenhuma violação.",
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
    let model = match load_model(args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("vexrs report: {}", msg);
            return ExitCode::from(2);
        }
    };
    if format == ReportFormat::Text {
        print!("{}", report::report(&model, &ValidateOptions::default()));
    } else {
        let analyzed = analyze_report(&model, &ValidateOptions::default());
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

    // `protoc` merece checagem especial por causa de PROTOC stale (ADR-002 / Windows).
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
    let mut out = String::from("vexrs doctor:\n\n");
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => cmd_check(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
        Some("explain") => cmd_explain(&args[1..]),
        Some("doctor") => cmd_doctor(&args[1..]),
        Some("help") | Some("--help") | Some("-h") | None => {
            print!("{}", HELP);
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
        ];
        let (want_report, format) = validate_check_args(&args).unwrap();
        assert!(want_report);
        assert_eq!(format, ReportFormat::Json);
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
}
