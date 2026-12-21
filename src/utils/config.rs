//! User settings, stored as JSON in the data directory (`settings.json`).
//!
//! Every field has a default, so older or partial settings files keep working.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// GitHub repository that hosts community signatures, issue forms and releases.
/// Change this in one place if you fork the project.
pub const DEFAULT_COMMUNITY_REPO: &str = "raymond2330/openav";
pub const DEFAULT_COMMUNITY_BRANCH: &str = "main";

/// What to do automatically when a threat is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatAction {
    /// Record and show the detection; the user decides.
    Report,
    /// Move the file into the quarantine vault.
    Quarantine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub heuristics_enabled: bool,
    pub ml_enabled: bool,
    /// Use this ONNX model instead of auto-discovering one.
    pub ml_model_path: Option<PathBuf>,
    /// Override the probability threshold from the model's manifest.
    pub ml_threshold: Option<f32>,
    /// Files larger than this are skipped.
    pub max_file_size_mb: u64,
    /// Worker threads for on-demand scans (0 = one per CPU core).
    pub scan_threads: usize,
    /// Boost mode for on-demand scans: skip files unchanged since a clean scan, use every
    /// CPU core and raise scan-thread priority.
    pub boost_mode: bool,
    pub action_on_malicious: ThreatAction,
    pub action_on_suspicious: ThreatAction,
    /// Files and folders that are never scanned.
    pub exclusions: Vec<PathBuf>,
    /// Full scans include network drives (mapped shares, NFS/SMB mounts). Off by default:
    /// they can be very large, are shared with other computers and hang when disconnected.
    pub full_scan_network_drives: bool,
    /// Full scans include CD/DVD/Blu-ray discs.
    pub full_scan_optical_drives: bool,
    /// USB protection: scan USB drives and other newly connected drives as soon as they
    /// appear (part of real-time protection).
    pub usb_scan_on_connect: bool,
    /// Folders watched by real-time protection (empty = sensible defaults).
    pub realtime_paths: Vec<PathBuf>,
    /// Desktop app: start real-time protection as soon as OpenAV starts.
    pub realtime_on_startup: bool,
    /// Desktop app: start OpenAV (hidden in the system tray) when the user signs in to the
    /// computer, so protection is active without opening the window.
    pub start_with_system: bool,
    /// Desktop app: closing the window keeps OpenAV and its protection running in the
    /// system tray. When off, closing the window quits OpenAV.
    pub run_in_background: bool,
    pub behavior_monitoring: bool,
    /// Terminate processes that trigger high/critical behavior rules.
    pub behavior_block: bool,
    pub ransomware_guard: bool,
    pub community_repo: String,
    pub community_branch: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            heuristics_enabled: true,
            ml_enabled: true,
            ml_model_path: None,
            ml_threshold: None,
            max_file_size_mb: 100,
            scan_threads: 0,
            boost_mode: false,
            action_on_malicious: ThreatAction::Quarantine,
            action_on_suspicious: ThreatAction::Report,
            exclusions: Vec::new(),
            full_scan_network_drives: false,
            full_scan_optical_drives: false,
            usb_scan_on_connect: true,
            realtime_paths: Vec::new(),
            realtime_on_startup: true,
            start_with_system: true,
            run_in_background: true,
            behavior_monitoring: true,
            behavior_block: false,
            ransomware_guard: true,
            community_repo: DEFAULT_COMMUNITY_REPO.to_string(),
            community_branch: DEFAULT_COMMUNITY_BRANCH.to_string(),
        }
    }
}

impl Settings {
    /// Loads settings; a missing file gives defaults, a corrupt file is reported and replaced by defaults.
    pub fn load_or_default(path: &Path) -> Self {
        match Self::load(path) {
            Ok(settings) => settings,
            Err(err) => {
                tracing::warn!("{err:#}; using default settings");
                Self::default()
            }
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read settings file {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("settings file {} is not valid", path.display()))
    }

    /// Writes atomically (temp file + rename) so a crash never leaves a half-written file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, text)
            .with_context(|| format!("failed to write {}", temp.display()))?;
        std::fs::rename(&temp, path)
            .with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(())
    }

    pub fn max_file_size_bytes(&self) -> u64 {
        self.max_file_size_mb.max(1) * 1024 * 1024
    }

    /// Which optional drive types a full scan includes.
    pub fn drive_options(&self) -> crate::utils::drives::DriveOptions {
        crate::utils::drives::DriveOptions {
            network: self.full_scan_network_drives,
            optical: self.full_scan_optical_drives,
        }
    }

    pub fn effective_realtime_paths(&self) -> Vec<PathBuf> {
        if self.realtime_paths.is_empty() {
            default_realtime_paths()
        } else {
            self.realtime_paths.clone()
        }
    }
}

/// Where downloads and droppers usually land: Downloads, Desktop, Documents and (on Windows) Startup.
pub fn default_realtime_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = [
        dirs::download_dir(),
        dirs::desktop_dir(),
        dirs::document_dir(),
    ]
    .into_iter()
    .flatten()
    .collect();
    paths.extend(windows_startup_folder());
    dedupe_existing_dirs(paths)
}

/// Folders where ransomware does the most damage.
pub fn default_protected_folders() -> Vec<PathBuf> {
    let paths = [
        dirs::document_dir(),
        dirs::desktop_dir(),
        dirs::picture_dir(),
    ]
    .into_iter()
    .flatten()
    .collect();
    dedupe_existing_dirs(paths)
}

/// The per-user Startup folder on Windows (None elsewhere).
pub fn windows_startup_folder() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let path = dirs::config_dir()?
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup");
    Some(path)
}

pub fn dedupe_existing_dirs(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut result: Vec<PathBuf> = Vec::new();
    for path in paths {
        if path.is_dir() && !result.contains(&path) {
            result.push(path);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_from_older_versions_get_background_defaults() {
        // A settings file written before `start_with_system` / `run_in_background` existed.
        let old = r#"{ "realtime_on_startup": false, "boost_mode": true }"#;
        let settings: Settings = serde_json::from_str(old).unwrap();
        assert!(!settings.realtime_on_startup);
        assert!(settings.boost_mode);
        assert!(settings.start_with_system);
        assert!(settings.run_in_background);
    }

    #[test]
    fn background_settings_round_trip() {
        let settings = Settings {
            start_with_system: false,
            run_in_background: false,
            ..Settings::default()
        };
        let text = serde_json::to_string(&settings).unwrap();
        let loaded: Settings = serde_json::from_str(&text).unwrap();
        assert!(!loaded.start_with_system);
        assert!(!loaded.run_in_background);
    }
}
