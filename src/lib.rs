//! OpenAV core library.
//!
//! Detection layers (see `docs/architecture.md`):
//! 1. Hash signatures (`scanner::hash_scanner`)
//! 2. YARA rules (`scanner::signature_scanner`)
//! 3. Static heuristics (`scanner::heuristic_scanner`)
//! 4. Machine learning on ONNX models (`scanner::ml_scanner`)
//! 5. Behavioral monitoring of processes and file activity (`behavior`)
//!
//! Response: quarantine (`core::quarantiner`) and repair of persistence / hosts
//! tampering (`core::repair`). Community threat intelligence is exchanged through
//! GitHub (`cloud`). Both the CLI (`src/main.rs`) and the desktop app (`src-tauri/`)
//! are thin front-ends over [`AppContext`].

pub mod behavior;
pub mod cloud;
pub mod core;
pub mod scanner;
pub mod selftest;
pub mod utils;

use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;

use crate::core::database::Database;
use crate::core::quarantiner::QuarantineVault;
use crate::scanner::engine::{EngineOptions, ScanEngine, SignatureSources};
use crate::scanner::scan_job::ThreatResponder;
use crate::utils::config::Settings;
use crate::utils::paths::AppPaths;

/// Version of this build, e.g. "0.1.0".
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Shared services used by every front-end: paths, database and quarantine vault.
pub struct AppContext {
    pub paths: AppPaths,
    pub db: Arc<Database>,
    pub vault: Arc<QuarantineVault>,
}

impl AppContext {
    /// Opens (creating if needed) the data directory, database and quarantine vault.
    ///
    /// `resource_hint` lets the desktop app point at its bundled resources folder.
    pub fn open(resource_hint: Option<PathBuf>) -> Result<Self> {
        Self::from_paths(AppPaths::resolve(resource_hint)?)
    }

    pub fn from_paths(paths: AppPaths) -> Result<Self> {
        let db = Arc::new(Database::open(&paths.database_file())?);
        let vault = Arc::new(QuarantineVault::new(paths.quarantine_dir(), db.clone())?);
        Ok(Self { paths, db, vault })
    }

    pub fn load_settings(&self) -> Settings {
        Settings::load_or_default(&self.paths.settings_file())
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        settings.save(&self.paths.settings_file())
    }

    /// Builds a scan engine from the active signature set, user rules and settings.
    pub fn load_engine(&self, settings: &Settings) -> Result<ScanEngine> {
        let sources = SignatureSources::discover(&self.paths);
        let allowlist = self.db.allowlist().unwrap_or_default();
        ScanEngine::load(&sources, EngineOptions::from_settings(settings), allowlist)
    }

    /// Creates the component that records detections and applies the configured action.
    pub fn responder(&self, settings: &Settings) -> ThreatResponder {
        ThreatResponder::new(
            self.db.clone(),
            self.vault.clone(),
            settings.action_on_malicious,
            settings.action_on_suspicious,
        )
    }

    /// User exclusions plus OpenAV's own files: the data directory (vault, database,
    /// downloaded updates) and the bundled rule/signature folders. Rule files contain
    /// the very patterns they detect, so scanning them would always "detect" them.
    pub fn exclusions(&self, settings: &Settings) -> Vec<PathBuf> {
        let mut exclusions = settings.exclusions.clone();
        exclusions.push(self.paths.data_dir.clone());
        exclusions.push(self.paths.resource_dir.join("rules"));
        exclusions.push(self.paths.resource_dir.join("signatures"));
        exclusions
    }
}
