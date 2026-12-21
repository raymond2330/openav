//! Where OpenAV keeps user data (database, quarantine, updates) and where it finds
//! bundled resources (rules, signatures, models).
//!
//! Data directory, first match wins:
//! 1. `OPENAV_DATA_DIR` environment variable
//! 2. Portable mode: a `portable.txt` file next to the executable => `<exe dir>/data`
//! 3. The OS local data dir + `OpenAV` (e.g. `%LOCALAPPDATA%\OpenAV`, `~/.local/share/OpenAV`)
//!
//! Resource directory (must contain a `rules/` folder), first match wins:
//! 1. `OPENAV_RESOURCE_DIR` environment variable
//! 2. A hint from the caller (the desktop app passes its bundle resource folder)
//! 3. The executable's folder (release archives), then `../share/openav`, `../lib/openav`
//! 4. The source checkout this binary was built from (`cargo run` during development)
//! 5. The current working directory

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

const APP_DIR_NAME: &str = "OpenAV";
const PORTABLE_MARKER: &str = "portable.txt";

#[derive(Debug, Clone, Serialize)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub resource_dir: PathBuf,
}

impl AppPaths {
    /// Resolves both directories using the rules in the module docs and creates the data layout.
    pub fn resolve(resource_hint: Option<PathBuf>) -> Result<Self> {
        Self::new(resolve_data_dir(), resolve_resource_dir(resource_hint))
    }

    /// Uses explicit directories (tests, custom setups) and creates the data layout.
    pub fn new(data_dir: PathBuf, resource_dir: PathBuf) -> Result<Self> {
        let paths = Self {
            data_dir,
            resource_dir,
        };
        paths.ensure_dirs()?;
        Ok(paths)
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        let dirs = [
            self.data_dir.clone(),
            self.quarantine_dir(),
            self.user_rules_dir(),
            self.user_signatures_dir(),
            self.user_models_dir(),
            self.logs_dir(),
            self.repair_backups_dir(),
        ];
        for dir in dirs {
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("failed to create directory {}", dir.display()))?;
        }
        Ok(())
    }

    pub fn settings_file(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    pub fn database_file(&self) -> PathBuf {
        self.data_dir.join("openav.db")
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.data_dir.join("quarantine")
    }

    /// Community signature updates downloaded by `openav update` (same layout as the repo).
    pub fn updates_dir(&self) -> PathBuf {
        self.data_dir.join("updates")
    }

    pub fn user_rules_dir(&self) -> PathBuf {
        self.data_dir.join("user").join("rules")
    }

    pub fn user_signatures_dir(&self) -> PathBuf {
        self.data_dir.join("user").join("signatures")
    }

    pub fn user_models_dir(&self) -> PathBuf {
        self.data_dir.join("user").join("models")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    pub fn repair_backups_dir(&self) -> PathBuf {
        self.data_dir.join("repair-backups")
    }

    pub fn bundled_models_dir(&self) -> PathBuf {
        self.resource_dir.join("models")
    }

    pub fn training_script(&self) -> PathBuf {
        self.resource_dir.join("training").join("train.py")
    }
}

fn executable_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(Path::to_path_buf)
}

fn resolve_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("OPENAV_DATA_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(exe_dir) = executable_dir() {
        if exe_dir.join(PORTABLE_MARKER).is_file() {
            return exe_dir.join("data");
        }
    }
    if let Some(base) = dirs::data_local_dir() {
        return base.join(APP_DIR_NAME);
    }
    PathBuf::from(".openav-data")
}

fn looks_like_resource_dir(dir: &Path) -> bool {
    dir.join("rules").is_dir()
}

fn resolve_resource_dir(hint: Option<PathBuf>) -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = std::env::var_os("OPENAV_RESOURCE_DIR") {
        candidates.push(PathBuf::from(dir));
    }
    if let Some(hint) = hint {
        candidates.push(hint);
    }
    if let Some(exe_dir) = executable_dir() {
        candidates.push(exe_dir.join("share").join("openav"));
        candidates.push(exe_dir.join("..").join("share").join("openav"));
        candidates.push(exe_dir.join("..").join("lib").join("openav"));
        candidates.push(exe_dir);
    }
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }

    candidates
        .into_iter()
        .find(|dir| looks_like_resource_dir(dir))
        .unwrap_or_else(|| PathBuf::from("."))
}
