//! CLI do Vexrs (esqueleto).
//!
//! Hoje: `check` e `report` rodam sobre modelos de demonstração (`--demo`, `--demo-ok`).
//! Quando o `vexrs-build` existir (protótipo da §8), `check` e `report` passam a ler
//! os `.proto` do projeto. Veja `docs/FIRST-TASKS.md`, Dia 4.

use std::process::ExitCode;

use vexrs_policy::{demo, format_violations, report, validate, PolicyModel, ValidateOptions};

const HELP: &str = "\
vexrs (v0.0.1, esqueleto)

USO:
    vexrs check  [--demo | --demo-ok]    Roda as invariantes e sai com 1 se houver violação
    vexrs report [--demo | --demo-ok]    Matriz de política + violações
    vexrs help

NOTAS:
    --demo     modelo com violações de propósito (I1, I7, I8)
    --demo-ok  modelo válido
    Sem flag, a leitura dos .proto ainda não está implementada (protótipo da §8).
";

fn model_from(args: &[String]) -> Option<PolicyModel> {
    if args.iter().any(|a| a == "--demo") {
        Some(demo::broken_model())
    } else if args.iter().any(|a| a == "--demo-ok") {
        Some(demo::valid_model())
    } else {
        None
    }
}

fn not_implemented() -> ExitCode {
    eprintln!(
        "vexrs: a leitura dos .proto ainda não está implementada (protótipo da §8, vexrs-build).\n\
         Use --demo ou --demo-ok para ver a saída."
    );
    ExitCode::from(2)
}

fn cmd_check(args: &[String]) -> ExitCode {
    let Some(model) = model_from(args) else {
        return not_implemented();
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
    let Some(model) = model_from(args) else {
        return not_implemented();
    };
    print!("{}", report::report(&model, &ValidateOptions::default()));
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => cmd_check(&args[1..]),
        Some("report") => cmd_report(&args[1..]),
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
