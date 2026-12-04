//! CLI do Vexrs (`check`, `report`, `explain`).
//!
//! Lê contratos `.proto` reais via `vexrs-build` (ou modelos `--demo` / `--demo-ok`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use vexrs_policy::{
    demo, explain, format_explain, format_violations, report, validate, ExplainRequest, MinRole,
    PolicyModel, Scope, SimulatedActor, ValidateOptions,
};

const HELP: &str = "\
vexrs (v0.0.1)

USO:
    vexrs check   [--proto <DIR>...] [--demo | --demo-ok]
    vexrs report  [--proto <DIR>...] [--demo | --demo-ok]
    vexrs explain <Método> [--proto <DIR>...] [--demo | --demo-ok] [--as <ATOR>] [--scope <ESCOPO>] [--outsider]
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

fn cmd_check(args: &[String]) -> ExitCode {
    let model = match load_model(args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("vexrs check: {}", msg);
            return ExitCode::from(2);
        }
    };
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

fn cmd_report(args: &[String]) -> ExitCode {
    let model = match load_model(args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("vexrs report: {}", msg);
            return ExitCode::from(2);
        }
    };
    print!("{}", report::report(&model, &ValidateOptions::default()));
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => cmd_check(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
        Some("explain") => cmd_explain(&args[1..]),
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
}
