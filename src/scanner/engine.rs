//! The scan engine: loads every detector once and scans files through them.
//!
//! Per file, in order:
//! 1. SHA-256 → allowlist (stop: clean) → hash signatures (stop: known malware)
//! 2. YARA rules
//! 3. Static analysis → heuristics
//! 4. ML model (if one is installed and applies to the file type)
//! 5. Correlation: heuristic + ML agreement escalates to malicious
//!
//! The engine is immutable and `Sync`; each thread creates a cheap [`ScanWorker`].

use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cloud::threat_intelligence;
use crate::core::file_analyzer;
use crate::scanner::hash_scanner::{load_allowlist, HashSignatureDb};
use crate::scanner::heuristic_scanner;
use crate::scanner::ml_scanner::{self, MlScanner};
use crate::scanner::signature_scanner::{self, YaraScanner};
use crate::scanner::verdict::{Detection, DetectionEngine, FileReport, Severity, Verdict};
use crate::utils::config::Settings;
use crate::utils::hashing::sha256_hex;
use crate::utils::native;
use crate::utils::paths::AppPaths;

/// Where signatures, rules and models are loaded from.
#[derive(Debug, Clone)]
pub struct SignatureSources {
    pub rule_dirs: Vec<PathBuf>,
    pub hash_dirs: Vec<PathBuf>,
    pub allowlist_files: Vec<PathBuf>,
    pub model_dirs: Vec<PathBuf>,
    pub version: u64,
    pub origin: String,
}

impl SignatureSources {
    /// Active signature set (bundled or newer community update) plus the user's own additions.
    pub fn discover(paths: &AppPaths) -> Self {
        let active = threat_intelligence::active_signature_set(paths);
        let mut sources = Self::from_root(&active.root);
        sources.rule_dirs.push(paths.user_rules_dir());
        sources.hash_dirs.push(paths.user_signatures_dir());
        sources.model_dirs.insert(0, paths.user_models_dir());
        if active.root != paths.resource_dir {
            sources.model_dirs.push(paths.bundled_models_dir());
        }
        sources.version = active.version;
        sources.origin = active.origin;
        sources
    }

    /// A single signature tree with the repository layout (`rules/`, `signatures/`, `models/`).
    pub fn from_root(root: &Path) -> Self {
        Self {
            rule_dirs: vec![root.join("rules")],
            hash_dirs: vec![root.join("signatures").join("hashes")],
            allowlist_files: vec![root.join("signatures").join("allowlist.csv")],
            model_dirs: vec![root.join("models")],
            version: threat_intelligence::read_manifest(root).map_or(0, |m| m.version),
            origin: root.display().to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub use_heuristics: bool,
    pub use_ml: bool,
    pub ml_model_path: Option<PathBuf>,
    pub ml_threshold: Option<f32>,
    pub max_file_size: u64,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self::from_settings(&Settings::default())
    }
}

impl EngineOptions {
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            use_heuristics: settings.heuristics_enabled,
            use_ml: settings.ml_enabled,
            ml_model_path: settings.ml_model_path.clone(),
            ml_threshold: settings.ml_threshold,
            max_file_size: settings.max_file_size_bytes(),
        }
    }
}

/// Summary of what the engine loaded (shown by `openav info` and the dashboard).
#[derive(Debug, Clone, Serialize)]
pub struct EngineInfo {
    pub hash_signatures: usize,
    pub allowlisted_hashes: usize,
    pub yara_rules: usize,
    pub rejected_rule_files: Vec<String>,
    pub heuristics_enabled: bool,
    pub ml_model: Option<String>,
    pub ml_status: String,
    pub signature_version: u64,
    pub signature_origin: String,
    pub native_acceleration: bool,
    /// Identifies everything that can change a verdict (see [`engine_fingerprint`]).
    /// Boost mode only trusts cached results made with the same fingerprint.
    pub fingerprint: String,
}

pub struct ScanEngine {
    hashes: HashSignatureDb,
    allowlist: HashSet<String>,
    yara: Option<YaraScanner>,
    ml: Option<MlScanner>,
    options: EngineOptions,
    info: EngineInfo,
}

impl ScanEngine {
    pub fn load(
        sources: &SignatureSources,
        options: EngineOptions,
        extra_allowlist: impl IntoIterator<Item = String>,
    ) -> Result<Self> {
        let mut hashes = HashSignatureDb::new();
        for dir in &sources.hash_dirs {
            hashes.load_dir(dir)?;
        }

        let mut allowlist: HashSet<String> = extra_allowlist
            .into_iter()
            .map(|sha| sha.to_ascii_lowercase())
            .collect();
        for file in &sources.allowlist_files {
            allowlist.extend(load_allowlist(file)?);
        }

        let yara = YaraScanner::load(&sources.rule_dirs)?;
        let rejected_rule_files = yara
            .rejected_files()
            .iter()
            .map(|r| format!("{}: {}", r.path.display(), r.error))
            .collect();
        let yara_rules = yara.rule_count();
        let yara = (yara_rules > 0).then_some(yara);

        let (ml, ml_status) = load_ml(&options, &sources.model_dirs);
        let fingerprint = engine_fingerprint(
            sources,
            &options,
            &allowlist,
            ml.as_ref().map(MlScanner::model_path),
        );

        let info = EngineInfo {
            hash_signatures: hashes.len(),
            allowlisted_hashes: allowlist.len(),
            yara_rules,
            rejected_rule_files,
            heuristics_enabled: options.use_heuristics,
            ml_model: ml.as_ref().map(MlScanner::display_name),
            ml_status,
            signature_version: sources.version,
            signature_origin: sources.origin.clone(),
            native_acceleration: native::is_native_enabled(),
            fingerprint,
        };
        tracing::info!(
            "engine loaded: {} hashes, {} YARA rules, ML: {}",
            info.hash_signatures,
            info.yara_rules,
            info.ml_status
        );

        Ok(Self {
            hashes,
            allowlist,
            yara,
            ml,
            options,
            info,
        })
    }

    pub fn info(&self) -> &EngineInfo {
        &self.info
    }

    pub fn options(&self) -> &EngineOptions {
        &self.options
    }

    pub fn ml_model(&self) -> Option<&MlScanner> {
        self.ml.as_ref()
    }

    /// Creates a per-thread worker.
    pub fn worker(&self) -> ScanWorker<'_> {
        ScanWorker {
            engine: self,
            yara: self.yara.as_ref().map(YaraScanner::new_scanner),
        }
    }

    pub fn scan_file(&self, path: &Path) -> FileReport {
        self.worker().scan_file(path)
    }

    pub fn scan_bytes(&self, display_name: &str, data: &[u8]) -> FileReport {
        self.worker().scan_bytes(display_name, data)
    }
}

/// SHA-256 over everything that can change a verdict: the OpenAV version, detection
/// settings, the contents of every rule and hash-signature file, the allowlist and the
/// ML model. Any change produces a new fingerprint, which invalidates the scan cache.
fn engine_fingerprint(
    sources: &SignatureSources,
    options: &EngineOptions,
    allowlist: &HashSet<String>,
    ml_model: Option<&Path>,
) -> String {
    let mut hasher = Sha256::new();
    let mut add_field = |label: &str, value: &[u8]| {
        // Length-prefixed so different field boundaries can never collide.
        hasher.update(label.as_bytes());
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    };

    add_field("version", crate::VERSION.as_bytes());
    let settings = format!(
        "heuristics={} ml={} threshold={:?} max_size={}",
        options.use_heuristics, options.use_ml, options.ml_threshold, options.max_file_size
    );
    add_field("settings", settings.as_bytes());

    let mut files = signature_scanner::rule_files(&sources.rule_dirs);
    for dir in &sources.hash_dirs {
        files.extend(files_with_extension(dir, "csv"));
    }
    files.extend(sources.allowlist_files.iter().cloned());
    if let Some(model) = ml_model {
        files.push(model.to_path_buf());
        files.push(model.with_extension("json"));
    }
    for file in files {
        // Missing files (e.g. no allowlist) are part of the state too.
        let content = fs::read(&file).unwrap_or_default();
        add_field(&file.display().to_string(), &content);
    }

    let mut allowed: Vec<&String> = allowlist.iter().collect();
    allowed.sort();
    for sha in allowed {
        add_field("allow", sha.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn files_with_extension(dir: &Path, extension: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .max_depth(3)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| {
            p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case(extension))
        })
        .collect();
    files.sort();
    files
}

fn load_ml(options: &EngineOptions, model_dirs: &[PathBuf]) -> (Option<MlScanner>, String) {
    if !options.use_ml {
        return (None, "disabled in settings".to_string());
    }
    let model_path = options
        .ml_model_path
        .clone()
        .or_else(|| ml_scanner::discover_model(model_dirs));
    let Some(model_path) = model_path else {
        return (
            None,
            "no model installed (see docs/ml-training.md)".to_string(),
        );
    };
    match MlScanner::load(&model_path, options.ml_threshold) {
        Ok(model) => {
            let status = format!(
                "{} (threshold {:.2})",
                model.display_name(),
                model.threshold()
            );
            (Some(model), status)
        }
        Err(err) => {
            tracing::warn!("ML model not loaded: {err:#}");
            (None, format!("failed to load: {err:#}"))
        }
    }
}

pub struct ScanWorker<'e> {
    engine: &'e ScanEngine,
    yara: Option<yara_x::Scanner<'e>>,
}

impl ScanWorker<'_> {
    pub fn scan_file(&mut self, path: &Path) -> FileReport {
        let mut report = FileReport::new(path.to_path_buf());
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(err) => {
                report.error = Some(err.to_string());
                return report;
            }
        };
        if !metadata.is_file() {
            report.skipped = Some("not a regular file".to_string());
            return report;
        }
        report.size = metadata.len();
        if metadata.len() == 0 {
            report.skipped = Some("empty file".to_string());
            return report;
        }
        if metadata.len() > self.engine.options.max_file_size {
            report.too_large = true;
            report.skipped = Some(format!(
                "larger than the {} MiB scan limit",
                self.engine.options.max_file_size / (1024 * 1024)
            ));
            return report;
        }

        let data = match fs::read(path) {
            Ok(data) => data,
            Err(err) => {
                report.error = Some(err.to_string());
                return report;
            }
        };
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.scan_buffer(report, &file_name, &data)
    }

    /// Scans in-memory content (`display_name` is used for name-based heuristics).
    pub fn scan_bytes(&mut self, display_name: &str, data: &[u8]) -> FileReport {
        let mut report = FileReport::new(PathBuf::from(display_name));
        report.size = data.len() as u64;
        self.scan_buffer(report, display_name, data)
    }

    fn scan_buffer(&mut self, mut report: FileReport, file_name: &str, data: &[u8]) -> FileReport {
        let engine = self.engine;
        let sha256 = sha256_hex(data);
        report.sha256 = Some(sha256.clone());

        if engine.allowlist.contains(&sha256) {
            return report;
        }
        if let Some(entry) = engine.hashes.lookup(&sha256) {
            report.detections.push(Detection {
                engine: DetectionEngine::Hash,
                name: entry.name.clone(),
                severity: entry.severity,
                details: format!("SHA-256 matches a known threat (source: {})", entry.source),
            });
            report.verdict = Verdict::from_detections(&report.detections);
            return report;
        }

        if let Some(scanner) = self.yara.as_mut() {
            match signature_scanner::scan_bytes(scanner, data) {
                Ok(detections) => report.detections.extend(detections),
                Err(err) => report.error = Some(format!("{err:#}")),
            }
        }

        let analysis = file_analyzer::analyze(file_name, data);

        if engine.options.use_heuristics {
            if let Some(detection) = heuristic_scanner::evaluate(&analysis, data) {
                report.detections.push(detection);
            }
        }

        if let Some(model) = &engine.ml {
            match model.predict(&analysis, data) {
                Ok(Some(probability)) if probability >= model.threshold() => {
                    report.detections.push(Detection {
                        engine: DetectionEngine::Ml,
                        name: "ML.Malware.Generic".to_string(),
                        severity: Severity::Medium,
                        details: format!(
                            "{} scored {:.3} (threshold {:.2})",
                            model.display_name(),
                            probability,
                            model.threshold()
                        ),
                    });
                }
                Ok(_) => {}
                Err(err) => tracing::debug!("ML prediction failed for {file_name}: {err:#}"),
            }
        }

        correlate(&mut report.detections);
        report.verdict = Verdict::from_detections(&report.detections);
        report
    }
}

/// Two independent engines agreeing is much stronger evidence than either alone.
fn correlate(detections: &mut Vec<Detection>) {
    let heuristic = detections
        .iter()
        .any(|d| d.engine == DetectionEngine::Heuristic && d.severity >= Severity::Medium);
    let ml = detections.iter().any(|d| d.engine == DetectionEngine::Ml);
    if heuristic && ml {
        detections.push(Detection {
            engine: DetectionEngine::Heuristic,
            name: "Correlated.Heuristic+ML".to_string(),
            severity: Severity::High,
            details: "heuristic analysis and the ML model independently flagged this file"
                .to_string(),
        });
    }
}
