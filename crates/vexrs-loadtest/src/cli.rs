//! Subcomando `vexrs loadtest`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::config::{Config, Mode};
use crate::prepare::{self, ProtoArgs};
use crate::report::{self, ReportInput, Status};
use crate::safety::{self, Confirmations};
use crate::{engine, init, plan, Result};

pub const USAGE: &str = "\
USO:
    vexrs loadtest init [--proto <DIR>...] [--out <ARQ>] [--force]
    vexrs loadtest plan --config <ARQ> [--proto <DIR>...] [--descriptor <ARQ>] [--protoc <CAMINHO>] [--users <N>]
    vexrs loadtest run  --config <ARQ> [--proto <DIR>...] [--descriptor <ARQ>] [--protoc <CAMINHO>]
                        [--out <DIR>] [--smoke] [--users <N>] [--duration <SEG>]
                        [--confirm-host <HOST>] [--allow-production]

NOTAS:
    init    gera um loadtest.toml a partir da política (métodos, papéis, escopos, idempotência)
    plan    analisa a configuração contra a política e prevê onde o rate limit mascara a medição
    run     executa e grava report.json e report.md em --out (padrão: loadtest-report)
    --smoke        3 usuários por 15 s: valida jornadas e expectativas antes de carregar
    --users N      força o modo hold com N usuários
    --duration S   duração (hold) ou de cada degrau (staircase), em segundos
    saída de `run`: 0 aprovado · 1 reprovado/violação · 2 erro de uso ou de configuração · 3 resultado inválido
";

#[derive(Debug, Default)]
struct Args {
    config: Option<PathBuf>,
    proto: ProtoArgs,
    out: Option<PathBuf>,
    force: bool,
    smoke: bool,
    users: Option<u32>,
    duration: Option<u64>,
    confirm_host: Option<String>,
    allow_production: bool,
}

fn parse_args(args: &[String]) -> Result<Args> {
    let mut a = Args::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut value = |name: &str| -> Result<String> {
            it.next()
                .cloned()
                .ok_or_else(|| format!("`{name}` exige um valor"))
        };
        match flag.as_str() {
            "--config" => a.config = Some(PathBuf::from(value("--config")?)),
            "--proto" => a.proto.dirs.push(PathBuf::from(value("--proto")?)),
            "--descriptor" => a.proto.descriptor = Some(PathBuf::from(value("--descriptor")?)),
            "--protoc" => a.proto.protoc = Some(value("--protoc")?),
            "--out" => a.out = Some(PathBuf::from(value("--out")?)),
            "--force" => a.force = true,
            "--smoke" => a.smoke = true,
            "--users" => {
                let v = value("--users")?;
                a.users = Some(
                    v.parse()
                        .map_err(|_| format!("--users `{v}` não é um número"))?,
                );
            }
            "--duration" => {
                let v = value("--duration")?;
                a.duration = Some(
                    v.parse()
                        .map_err(|_| format!("--duration `{v}` não é um número"))?,
                );
            }
            "--confirm-host" => a.confirm_host = Some(value("--confirm-host")?),
            "--allow-production" => a.allow_production = true,
            other => return Err(format!("opção desconhecida `{other}`")),
        }
    }
    Ok(a)
}

fn load_config(a: &Args) -> Result<Config> {
    let path = a
        .config
        .as_ref()
        .ok_or_else(|| "informe o arquivo com `--config <ARQ>`".to_string())?;
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("não foi possível ler `{}`: {e}", path.display()))?;
    let mut cfg = Config::parse(&text)?;
    if a.smoke {
        cfg.load.mode = Mode::Smoke;
        cfg.load.users = 3;
        cfg.load.duration_secs = 15;
    }
    if let Some(u) = a.users {
        if !a.smoke {
            cfg.load.mode = Mode::Hold;
        }
        cfg.load.users = u;
        if u == 0 {
            return Err("--users deve ser > 0".into());
        }
    }
    if let Some(d) = a.duration {
        cfg.load.duration_secs = d;
        cfg.load.step_duration_secs = d;
    }
    Ok(cfg)
}

fn print_plan(report: &plan::PlanReport, users: u32) {
    for n in &report.notes {
        println!("• {n}");
    }
    if !report.rates.is_empty() {
        println!("\nTaxa prevista por método (mistura configurada; {users} usuários):");
        for r in &report.rates {
            println!(
                "  {:<48} {:>8.3} req/s por usuário · {:>9.1} req/s no total{}",
                r.method,
                r.per_user_rps,
                r.at_users_rps,
                r.limit
                    .as_ref()
                    .map(|l| format!(" · limite da política: {l}"))
                    .unwrap_or_default()
            );
        }
    }
    for w in &report.warnings {
        println!("\navisos:\n  - {w}");
    }
    if !report.errors.is_empty() {
        println!("\nerros:");
        for e in &report.errors {
            println!("  - {e}");
        }
    }
}

fn cmd_init(a: &Args) -> u8 {
    let out = a
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from("loadtest.toml"));
    if out.exists() && !a.force {
        eprintln!(
            "vexrs loadtest init: `{}` já existe (use --force para sobrescrever)",
            out.display()
        );
        return 2;
    }
    let dirs: Vec<PathBuf> = if a.proto.dirs.is_empty() {
        let d = PathBuf::from("proto");
        if d.is_dir() {
            vec![d]
        } else {
            vec![]
        }
    } else {
        a.proto.dirs.clone()
    };
    let args = ProtoArgs {
        dirs: dirs.clone(),
        descriptor: a.proto.descriptor.clone(),
        protoc: a.proto.protoc.clone(),
    };
    let result = prepare::load_descriptor_bytes(&Default::default(), &args)
        .and_then(|bytes| prepare::policy_model(&bytes))
        .and_then(|model| {
            let names: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
            init::generate(&model, &names)
        });
    match result {
        Ok(text) => match std::fs::write(&out, text) {
            Ok(()) => {
                println!("vexrs loadtest: escrito `{}`", out.display());
                println!(
                    "próximo passo: revise os TODO e rode `vexrs loadtest plan --config {}`",
                    out.display()
                );
                0
            }
            Err(e) => {
                eprintln!(
                    "vexrs loadtest init: não foi possível escrever `{}`: {e}",
                    out.display()
                );
                2
            }
        },
        Err(e) => {
            eprintln!("vexrs loadtest init: {e}");
            2
        }
    }
}

fn max_users(cfg: &Config) -> u32 {
    safety::levels_of(&cfg.load)
        .iter()
        .map(|l| l.users)
        .max()
        .unwrap_or(0)
}

fn cmd_plan(a: &Args) -> u8 {
    let result = (|| -> Result<(plan::PlanReport, u32)> {
        let cfg = load_config(a)?;
        let bytes = prepare::load_descriptor_bytes(&cfg.proto, &a.proto)?;
        let model = prepare::policy_model(&bytes)?;
        let users = a.users.unwrap_or_else(|| max_users(&cfg));
        Ok((plan::analyze(&cfg, &model, users), users))
    })();
    match result {
        Ok((report, users)) => {
            print_plan(&report, users);
            if report.is_ok() {
                println!("\nplano válido.");
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("vexrs loadtest plan: {e}");
            2
        }
    }
}

fn cmd_run(a: &Args) -> u8 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("vexrs loadtest run: não foi possível iniciar o runtime: {e}");
            return 2;
        }
    };
    runtime.block_on(run_async(a))
}

async fn run_async(a: &Args) -> u8 {
    macro_rules! bail {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("vexrs loadtest run: {e}");
                    return 2;
                }
            }
        };
    }
    let cfg = bail!(load_config(a));
    let levels = safety::levels_of(&cfg.load);
    let conf = Confirmations {
        confirm_host: a.confirm_host.clone(),
        allow_production: a.allow_production,
    };
    let target = bail!(safety::check_target(&cfg, &levels, &conf));

    let bytes = bail!(prepare::load_descriptor_bytes(&cfg.proto, &a.proto));
    let model = bail!(prepare::policy_model(&bytes));
    let users = levels.iter().map(|l| l.users).max().unwrap_or(0);
    let preflight = plan::analyze(&cfg, &model, users);
    print_plan(&preflight, users);
    if !preflight.is_ok() {
        eprintln!("\nvexrs loadtest run: corrija os erros da análise prévia antes de gerar carga.");
        return 2;
    }

    let warnings = preflight.warnings.clone();
    let prep = bail!(prepare::prepare(cfg.clone(), &bytes, target.clone()).await);
    let run_id = prep.run_id;
    let prep = Arc::new(prep);

    let interrupt = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&interrupt);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                flag.store(true, Ordering::Relaxed);
            }
        });
    }
    println!(
        "\niniciando: alvo {} ({}), {} nível(is), execução {:x}",
        target.authority(),
        if prep.grpc_web { "grpc-web" } else { "grpc" },
        levels.len(),
        run_id
    );
    let out = engine::run(Arc::clone(&prep), &levels, interrupt, &|msg| {
        eprintln!("  {msg}")
    })
    .await;

    let rep = report::build(
        ReportInput {
            cfg: &cfg,
            run_id,
            target: target.authority(),
            interrupted: out.interrupted,
            warnings,
        },
        &out.levels,
    );
    let dir = a
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from("loadtest-report"));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!(
            "vexrs loadtest run: não foi possível criar `{}`: {e}",
            dir.display()
        );
        return 2;
    }
    let md = report::to_markdown(&rep);
    let json_path = dir.join("report.json");
    let md_path = dir.join("report.md");
    if let Err(e) = std::fs::write(&json_path, report::to_json(&rep))
        .and_then(|()| std::fs::write(&md_path, &md))
    {
        eprintln!("vexrs loadtest run: falha ao gravar o relatório: {e}");
        return 2;
    }

    println!("\n{md}");
    println!("relatório: {} e {}", json_path.display(), md_path.display());
    match rep.verdict.status {
        Status::Pass => 0,
        Status::Fail => 1,
        Status::Invalid => 3,
    }
}

/// Ponto de entrada de `vexrs loadtest ...`. Devolve o código de saída do processo.
pub fn run(args: &[String]) -> u8 {
    let Some(sub) = args.first().map(String::as_str) else {
        print!("{USAGE}");
        return 2;
    };
    if matches!(sub, "help" | "--help" | "-h") {
        print!("{USAGE}");
        return 0;
    }
    match sub {
        "init" | "plan" | "run" => {}
        other => {
            eprintln!("vexrs loadtest: subcomando desconhecido `{other}`\n\n{USAGE}");
            return 2;
        }
    }
    if args[1..]
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h"))
    {
        print!("{USAGE}");
        return 0;
    }
    let parsed = match parse_args(&args[1..]) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("vexrs loadtest: {e}\n\n{USAGE}");
            return 2;
        }
    };
    match sub {
        "init" => cmd_init(&parsed),
        "plan" => cmd_plan(&parsed),
        "run" => cmd_run(&parsed),
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_flags() {
        let a = parse_args(&s(&[
            "--config",
            "c.toml",
            "--proto",
            "p1",
            "--proto",
            "p2",
            "--users",
            "50",
            "--smoke",
            "--confirm-host",
            "h",
            "--allow-production",
        ]))
        .expect("parse");
        assert_eq!(a.proto.dirs.len(), 2);
        assert_eq!(a.users, Some(50));
        assert!(a.smoke && a.allow_production);
        assert_eq!(a.confirm_host.as_deref(), Some("h"));
    }

    #[test]
    fn rejects_unknown_and_incomplete_flags() {
        assert!(parse_args(&s(&["--nope"])).is_err());
        assert!(parse_args(&s(&["--config"])).is_err());
        assert!(parse_args(&s(&["--users", "x"])).is_err());
    }

    #[test]
    fn unknown_subcommand_and_missing_config_exit_2() {
        assert_eq!(run(&s(&["zzz"])), 2);
        assert_eq!(run(&s(&["plan"])), 2);
        assert_eq!(run(&s(&["help"])), 0);
        assert_eq!(run(&s(&["run", "--help"])), 0);
        assert_eq!(run(&[]), 2);
    }
}
