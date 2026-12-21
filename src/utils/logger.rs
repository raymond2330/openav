//! Logging setup. `RUST_LOG` always overrides the defaults chosen here.

use anyhow::{Context, Result};
use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Mutex;
use tracing_subscriber::EnvFilter;

fn filter_for(verbosity: u8) -> EnvFilter {
    let level = match verbosity {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("warn,openav={level},openav_gui={level}")))
}

/// Logs to stderr (CLI). `verbosity`: 0 = warnings, 1 = info, 2 = debug, 3+ = trace.
pub fn init_console(verbosity: u8) {
    // try_init fails only if a logger is already installed, which is harmless.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter_for(verbosity))
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

/// Logs to `<log_dir>/openav.log` (desktop app, which has no console).
pub fn init_file(log_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(log_dir)?;
    let path = log_dir.join("openav.log");
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("failed to open log file {}", path.display()))?;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter_for(1))
        .with_ansi(false)
        .with_writer(Mutex::new(file))
        .try_init();
    Ok(())
}
