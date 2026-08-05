//! Entry point: env loading, logging, lock, startup checks, run loop, exit codes.

mod config;
mod defender;
mod defectdojo;
mod domain;
mod error;
mod http;
mod lock;
mod state;
mod sync;

use std::io::IsTerminal;
use std::time::Duration;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

fn main() {
    let code = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt.block_on(async_main()),
        Err(e) => {
            eprintln!("failed to start runtime: {e}");
            2
        }
    };
    std::process::exit(code);
}

/// §9.3 .env loader: respects existing env vars, strips one matching quote pair,
/// no shell expansion.
fn load_dotenv() {
    let Ok(content) = std::fs::read_to_string(".env") else {
        return;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if k.is_empty() || k.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_')) {
            continue;
        }
        let mut v = v.trim().to_string();
        let b = v.as_bytes();
        if v.len() >= 2 {
            let last = b.len() - 1;
            if (b[0] == b'"' && b[last] == b'"') || (b[0] == b'\'' && b[last] == b'\'') {
                v = v[1..last].to_string();
            }
        }
        if std::env::var_os(k).is_none() {
            std::env::set_var(k, v);
        }
    }
}

fn init_logging(level: &str) -> Result<(), String> {
    let filter = EnvFilter::try_new(level).map_err(|e| e.to_string())?;
    let use_json = !std::io::stderr().is_terminal();
    if use_json {
        tracing_subscriber::fmt().with_env_filter(filter).json().init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async { if let Some(mut t) = term { t.recv().await; } } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn async_main() -> i32 {
    load_dotenv();
    let cfg = match config::Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error:\n{e}");
            return 2;
        }
    };
    if let Err(e) = init_logging(&cfg.log_level) {
        eprintln!("invalid LOG_LEVEL: {e}");
        return 2;
    }
    if cfg.dd_url.scheme() == "http" && cfg.dd_allow_insecure_http {
        warn!("DD_ALLOW_INSECURE_HTTP=true: plain HTTP in use; DefectDojo credentials are not protected in transit");
    }

    let _lock = match lock::acquire(&cfg.state_db_path) {
        Ok(l) => l,
        Err(e) => {
            error!(error = %e, "could not acquire process lock");
            return 2;
        }
    };
    let state = match state::State::open(&cfg.state_db_path) {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "could not open state database");
            return 2;
        }
    };
    let http = match sync::build_http_client(&cfg) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "could not build HTTP client");
            return 2;
        }
    };
    let app = match sync::App::start(cfg, state, http).await {
        Ok(a) => a,
        Err(e) => {
            error!(error = %e, "startup checks failed");
            return 2;
        }
    };

    if app.cfg.interval_seconds == 0 {
        // oracle 54: one-shot success exits 0, run failure exits 1.
        return match app.run_once("oneshot").await {
            Ok(()) => 0,
            Err(e) => {
                error!(error = %e, "run failed");
                1
            }
        };
    }

    info!(interval = app.cfg.interval_seconds, "entering loop mode");
    loop {
        tokio::select! {
            r = app.run_once("loop") => {
                if let Err(e) = r {
                    error!(error = %e, "run failed");
                }
            }
            _ = shutdown() => {
                info!("shutdown signal received; exiting");
                return 0; // oracle 58: never advance cursor mid-phase
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(app.cfg.interval_seconds)) => {}
            _ = shutdown() => {
                info!("shutdown signal received during sleep; exiting");
                return 0;
            }
        }
    }
}