use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use vexrs_conformance_runner::{run_suite, RunConfig};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = RunConfig::default();
    let mut report_out: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scenarios" if i + 1 < args.len() => {
                cfg.scenarios_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--principals" if i + 1 < args.len() => {
                cfg.principals_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--tier" if i + 1 < args.len() => {
                cfg.tiers = args[i + 1]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect::<BTreeSet<_>>();
                i += 2;
            }
            "--capability" if i + 1 < args.len() => {
                cfg.capabilities = args[i + 1]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect::<BTreeSet<_>>();
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                cfg.profile_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--scenario" if i + 1 < args.len() => {
                cfg.scenario_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--sut-cmd" if i + 1 < args.len() => {
                cfg.sut_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--endpoint" if i + 1 < args.len() => {
                cfg.endpoint = Some(args[i + 1].clone());
                i += 2;
            }
            "--events-file" if i + 1 < args.len() => {
                cfg.events_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--report" if i + 1 < args.len() => {
                report_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    match run_suite(&cfg).await {
        Ok(report) => {
            if let Some(ref path) = report_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                let json = serde_json::to_string_pretty(&report).expect("serialize report");
                if let Err(e) = std::fs::write(path, json) {
                    eprintln!("failed to write report {}: {e}", path.display());
                    return ExitCode::from(2);
                }
            }
            println!(
                "conformance ({}) total={} pass={} fail={} skipped={} not_applicable={}",
                report.adapter,
                report.summary.total,
                report.summary.pass,
                report.summary.fail,
                report.summary.skipped,
                report.summary.not_applicable
            );
            for r in &report.results {
                if matches!(
                    r.status,
                    vexrs_conformance_runner::VerdictStatus::Fail
                        | vexrs_conformance_runner::VerdictStatus::Skipped
                ) {
                    eprintln!(
                        "  [{}] {}: {}",
                        serde_json::to_string(&r.status).unwrap_or_default(),
                        r.id,
                        r.reason.as_deref().unwrap_or("")
                    );
                }
            }
            if report.is_clean() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("runner error: {e}");
            ExitCode::from(2)
        }
    }
}
