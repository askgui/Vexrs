use std::path::PathBuf;
use std::process::ExitCode;

use vexrs_conformance_fixture::{
    default_fixtures_dir, load_principals, load_profile, spawn_fixture_server, BreakMode,
};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let fixtures = default_fixtures_dir();
    let mut profile_name = "default".to_string();
    let mut listen_addr = "127.0.0.1:0".to_string();
    let mut events_out: Option<PathBuf> = None;
    let mut break_mode = BreakMode::None;
    let mut principals_path = fixtures.join("principals.json");
    let mut policies_dir = fixtures.join("policies");
    let mut profiles_dir = fixtures.join("profiles");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" if i + 1 < args.len() => {
                profile_name = args[i + 1].clone();
                i += 2;
            }
            "--listen" if i + 1 < args.len() => {
                listen_addr = args[i + 1].clone();
                i += 2;
            }
            "--events-out" if i + 1 < args.len() => {
                events_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--break" if i + 1 < args.len() => {
                match BreakMode::parse(&args[i + 1]) {
                    Ok(m) => break_mode = m,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--principals" if i + 1 < args.len() => {
                principals_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--policies-dir" if i + 1 < args.len() => {
                policies_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--profiles-dir" if i + 1 < args.len() => {
                profiles_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let profile_path = profiles_dir.join(format!("{profile_name}.json"));
    let profile = match load_profile(&profile_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let principals = match load_principals(&principals_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    match spawn_fixture_server(
        &listen_addr,
        profile,
        principals,
        &policies_dir,
        events_out.as_deref(),
        break_mode,
    )
    .await
    {
        Ok((addr, _shutdown)) => {
            println!("VEXRS_FIXTURE_READY addr={addr}");
            std::future::pending::<()>().await;
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(2)
        }
    }
}
