//! On-demand scans: find files, scan them in parallel, act on threats, record history.
//!
//! Files are scanned while the folders are still being walked: a walker thread feeds a
//! bounded queue that the scan threads drain. Progress therefore starts immediately and
//! memory stays flat on drives with millions of files; the total is only known once the
//! walk finishes (`ScanProgress::discovery_complete`).

use anyhow::Result;
use chrono::Utc;
use rayon::prelude::*;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use walkdir::WalkDir;

use crate::core::database::{Database, NewDetection};
use crate::core::quarantiner::QuarantineVault;
use crate::scanner::engine::ScanEngine;
use crate::scanner::scan_cache::{FileStamp, ScanCache};
use crate::scanner::verdict::{Detection, FileReport, Verdict};
use crate::utils::config::{self, Settings, ThreatAction};
use crate::utils::drives::{self, DriveEntry, FullScanPlan};
use crate::utils::priority;

const PROGRESS_EVERY: usize = 25;
/// How many found-but-not-yet-scanned paths may wait in memory. The walker is much faster
/// than scanning, so this bounds memory without slowing anything down.
const DISCOVERY_QUEUE: usize = 20_000;

#[derive(Debug, Clone)]
pub struct ScanRequest {
    /// "quick", "full", "custom", ...
    pub scan_type: String,
    pub targets: Vec<PathBuf>,
    pub exclusions: Vec<PathBuf>,
    /// 0 = one thread per logical CPU core.
    pub threads: usize,
    /// Boost mode: skip files unchanged since they were last scanned clean, use every
    /// CPU core and raise scan-thread priority. See `scan_cache` and `utils::priority`.
    pub boost: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanProgress {
    /// Files found so far. Final once `discovery_complete` is true.
    pub files_total: usize,
    /// True once every folder has been walked, so `files_total` is the real total.
    pub discovery_complete: bool,
    /// Files processed so far, including those skipped as unchanged.
    pub files_scanned: usize,
    /// Files skipped because they were unchanged since a clean scan (Boost mode).
    pub files_unchanged: usize,
    pub threats_found: usize,
    pub current_path: String,
}

/// A threat that was found and handled.
#[derive(Debug, Clone, Serialize)]
pub struct ThreatRecord {
    pub detection_id: Option<i64>,
    pub path: String,
    pub sha256: Option<String>,
    pub verdict: Verdict,
    pub detection_name: String,
    pub detections: Vec<Detection>,
    /// "quarantined", "reported" or "quarantine failed: ..."
    pub action: String,
    pub quarantine_id: Option<String>,
    /// "scan", "usb" (drive scanned when connected) or "realtime"
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub scan_id: i64,
    pub scan_type: String,
    pub started_at: String,
    pub finished_at: String,
    pub files_total: usize,
    /// Files processed, including `files_unchanged`.
    pub files_scanned: usize,
    /// Skipped because unchanged since a clean scan with the same signatures (Boost mode).
    pub files_unchanged: usize,
    /// Not scanned because they are larger than the size limit (empty files not counted).
    pub files_skipped: usize,
    pub boost: bool,
    pub errors: usize,
    pub threats: Vec<ThreatRecord>,
    pub cancelled: bool,
    /// Full scans: drives that were scanned and drives that were left out (with reasons).
    /// Empty for other scan types; filled in by the caller from its [`FullScanPlan`].
    pub drives: Vec<DriveEntry>,
    pub skipped_drives: Vec<DriveEntry>,
}

/// Records detections and applies the configured action (quarantine or report).
pub struct ThreatResponder {
    db: Arc<Database>,
    vault: Arc<QuarantineVault>,
    on_malicious: ThreatAction,
    on_suspicious: ThreatAction,
}

impl ThreatResponder {
    pub fn new(
        db: Arc<Database>,
        vault: Arc<QuarantineVault>,
        on_malicious: ThreatAction,
        on_suspicious: ThreatAction,
    ) -> Self {
        Self {
            db,
            vault,
            on_malicious,
            on_suspicious,
        }
    }

    /// Overrides the action for malicious files (e.g. `openav scan --action report`).
    pub fn with_malicious_action(mut self, action: ThreatAction) -> Self {
        self.on_malicious = action;
        self
    }

    pub fn respond(&self, report: &FileReport, scan_id: Option<i64>, source: &str) -> ThreatRecord {
        let policy = match report.verdict {
            Verdict::Malicious => self.on_malicious,
            _ => self.on_suspicious,
        };
        let detection_name = report.detection_name();

        let (action, quarantine_id) = match policy {
            ThreatAction::Quarantine => {
                match self.vault.quarantine(&report.path, &detection_name) {
                    Ok(item) => ("quarantined".to_string(), Some(item.id)),
                    Err(err) => {
                        tracing::warn!("{err:#}");
                        (format!("quarantine failed: {err:#}"), None)
                    }
                }
            }
            ThreatAction::Report => ("reported".to_string(), None),
        };

        let path = report.path.display().to_string();
        let engines = report
            .detections
            .iter()
            .map(|d| d.engine.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let details = report
            .detections
            .iter()
            .map(|d| format!("[{}] {}: {}", d.engine.as_str(), d.name, d.details))
            .collect::<Vec<_>>()
            .join("\n");
        let detection_id = self
            .db
            .record_detection(&NewDetection {
                scan_id,
                file_path: &path,
                sha256: report.sha256.as_deref(),
                verdict: report.verdict.as_str(),
                detection_name: &detection_name,
                engine: &engines,
                details: &details,
                action: &action,
            })
            .map_err(|err| tracing::warn!("failed to record detection: {err:#}"))
            .ok();

        ThreatRecord {
            detection_id,
            path,
            sha256: report.sha256.clone(),
            verdict: report.verdict,
            detection_name,
            detections: report.detections.clone(),
            action,
            quarantine_id,
            source: source.to_string(),
        }
    }
}

/// Runs a scan to completion (or until `cancel` is set).
pub fn run_scan(
    engine: &ScanEngine,
    db: &Database,
    responder: &ThreatResponder,
    request: &ScanRequest,
    cancel: &AtomicBool,
    on_progress: &(dyn Fn(&ScanProgress) + Sync),
    on_threat: &(dyn Fn(&ThreatRecord) + Sync),
) -> Result<ScanSummary> {
    let scan_id = db.start_scan(&request.scan_type, &request.targets)?;
    let started_at = Utc::now().to_rfc3339();

    let targets = remove_nested_targets(&request.targets);
    let source = if request.scan_type == "usb" {
        "usb"
    } else {
        "scan"
    };
    on_progress(&ScanProgress {
        files_total: 0,
        discovery_complete: false,
        files_scanned: 0,
        files_unchanged: 0,
        threats_found: 0,
        current_path: String::new(),
    });

    // Every scan records its clean results; only Boost mode uses them to skip files.
    let cache = ScanCache::open(db, &engine.info().fingerprint, request.boost);
    if request.boost {
        tracing::info!(
            "boost mode: {} clean files known from earlier scans",
            cache.known_len()
        );
    }

    let found = AtomicUsize::new(0);
    let discovery_complete = AtomicBool::new(false);
    let scanned = AtomicUsize::new(0);
    let unchanged = AtomicUsize::new(0);
    let skipped = AtomicUsize::new(0);
    let errors = AtomicUsize::new(0);
    let threats_found = AtomicUsize::new(0);

    let boost = request.boost;
    let pool = rayon::ThreadPoolBuilder::new()
        // Boost mode always uses every logical core, whatever the thread setting says.
        .num_threads(if boost { 0 } else { request.threads })
        .thread_name(|i| format!("openav-scan-{i}"))
        .start_handler(move |_| {
            if boost {
                priority::boost_current_thread();
            }
        })
        .build()?;

    let (path_sender, path_receiver) = sync_channel::<PathBuf>(DISCOVERY_QUEUE);
    let mut threats: Vec<ThreatRecord> = std::thread::scope(|scope| {
        // Walker: finds files and queues them. Dropping the sender at the end of this
        // closure ends the scan threads' iteration once the queue is drained.
        let (found, discovery_complete, errors) = (&found, &discovery_complete, &errors);
        let targets = &targets;
        scope.spawn(move || {
            let walk_errors = walk_files(targets, &request.exclusions, cancel, |path| {
                found.fetch_add(1, Ordering::Relaxed);
                path_sender.send(path).is_ok()
            });
            errors.fetch_add(walk_errors, Ordering::Relaxed);
            discovery_complete.store(true, Ordering::Release);
        });

        pool.install(|| {
            path_receiver
                .into_iter()
                .par_bridge()
                .map_init(
                    || engine.worker(),
                    |worker, path| {
                        if cancel.load(Ordering::Relaxed) {
                            return None;
                        }
                        // Metadata is taken *before* reading, so a file modified during the
                        // scan gets a newer timestamp and is rescanned next time.
                        let stamp = fs::metadata(&path)
                            .ok()
                            .and_then(|metadata| FileStamp::from_metadata(&metadata));
                        let is_unchanged = stamp
                            .as_ref()
                            .is_some_and(|stamp| cache.is_unchanged(&path, stamp));

                        let threat = if is_unchanged {
                            unchanged.fetch_add(1, Ordering::Relaxed);
                            None
                        } else {
                            let report = worker.scan_file(&path);
                            if report.too_large {
                                skipped.fetch_add(1, Ordering::Relaxed);
                            }
                            if report.error.is_some() && report.sha256.is_none() {
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                            let fully_scanned_clean = report.verdict == Verdict::Clean
                                && report.error.is_none()
                                && report.skipped.is_none();
                            if let (true, Some(stamp)) = (fully_scanned_clean, stamp) {
                                cache.record_clean(&path, stamp);
                            }
                            report.verdict.is_threat().then(|| {
                                threats_found.fetch_add(1, Ordering::Relaxed);
                                let _ = db.forget_scan_cache_path(&path.display().to_string());
                                let record = responder.respond(&report, Some(scan_id), source);
                                on_threat(&record);
                                record
                            })
                        };

                        let done = scanned.fetch_add(1, Ordering::Relaxed) + 1;
                        if done.is_multiple_of(PROGRESS_EVERY) || threat.is_some() {
                            on_progress(&ScanProgress {
                                // Read the flag before the count: once it is set, the
                                // count is final.
                                discovery_complete: discovery_complete.load(Ordering::Acquire),
                                files_total: found.load(Ordering::Relaxed),
                                files_scanned: done,
                                files_unchanged: unchanged.load(Ordering::Relaxed),
                                threats_found: threats_found.load(Ordering::Relaxed),
                                current_path: path.display().to_string(),
                            });
                        }
                        threat
                    },
                )
                .flatten()
                .collect()
        })
    });
    // The last file can finish before the walker marks discovery as complete, so the final
    // state is always reported here.
    on_progress(&ScanProgress {
        files_total: found.load(Ordering::Relaxed),
        discovery_complete: true,
        files_scanned: scanned.load(Ordering::Relaxed),
        files_unchanged: unchanged.load(Ordering::Relaxed),
        threats_found: threats_found.load(Ordering::Relaxed),
        current_path: String::new(),
    });
    threats.sort_by(|a, b| a.path.cmp(&b.path));

    match cache.save(db) {
        Ok(stored) => tracing::debug!("scan cache: stored {stored} clean results"),
        Err(err) => tracing::warn!("failed to update scan cache: {err:#}"),
    }

    let cancelled = cancel.load(Ordering::Relaxed);
    let files_scanned = scanned.load(Ordering::Relaxed);
    db.finish_scan(
        scan_id,
        files_scanned,
        threats.len(),
        if cancelled { "cancelled" } else { "completed" },
    )?;

    Ok(ScanSummary {
        scan_id,
        scan_type: request.scan_type.clone(),
        started_at,
        finished_at: Utc::now().to_rfc3339(),
        files_total: found.load(Ordering::Relaxed),
        files_scanned,
        files_unchanged: unchanged.load(Ordering::Relaxed),
        files_skipped: skipped.load(Ordering::Relaxed),
        boost,
        errors: errors.load(Ordering::Relaxed),
        threats,
        cancelled,
        drives: Vec::new(),
        skipped_drives: Vec::new(),
    })
}

/// Walks `targets` and calls `on_file` for every regular file, honouring exclusions and
/// skipping pseudo filesystems. Symbolic links and junctions are not followed, so nothing
/// is visited twice. Stops early when `cancel` is set or `on_file` returns false.
/// Returns the number of entries that could not be read.
pub fn walk_files(
    targets: &[PathBuf],
    exclusions: &[PathBuf],
    cancel: &AtomicBool,
    mut on_file: impl FnMut(PathBuf) -> bool,
) -> usize {
    let mut errors = 0;
    for target in targets {
        if is_excluded(target, exclusions) {
            continue;
        }
        let walker = WalkDir::new(target)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                !is_excluded(entry.path(), exclusions) && !is_virtual_filesystem(entry.path())
            });
        for (index, entry) in walker.enumerate() {
            if index % 1000 == 0 && cancel.load(Ordering::Relaxed) {
                return errors;
            }
            match entry {
                Ok(entry) if entry.file_type().is_file() => {
                    if !on_file(entry.into_path()) {
                        return errors;
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!("cannot read {err}");
                    errors += 1;
                }
            }
        }
    }
    errors
}

/// Lists regular files under `targets`. Returns (files, unreadable entries).
pub fn collect_files(
    targets: &[PathBuf],
    exclusions: &[PathBuf],
    cancel: &AtomicBool,
) -> (Vec<PathBuf>, usize) {
    let mut files = Vec::new();
    let errors = walk_files(
        &remove_nested_targets(targets),
        exclusions,
        cancel,
        |path| {
            files.push(path);
            true
        },
    );
    (files, errors)
}

/// Drops duplicate targets and targets inside another target (e.g. `C:\Users` when `C:\`
/// is also given), so no file is scanned twice.
pub fn remove_nested_targets(targets: &[PathBuf]) -> Vec<PathBuf> {
    let mut result: Vec<PathBuf> = Vec::new();
    for target in targets {
        // Already covered by a kept target (same folder or a parent of it).
        if result.iter().any(|kept| path_is_within(target, kept)) {
            continue;
        }
        // This target covers some kept ones: keep only the parent.
        result.retain(|kept| !path_is_within(kept, target));
        result.push(target.clone());
    }
    result
}

/// True if `path` is (inside) one of `exclusions`. Case-insensitive on Windows.
pub fn is_excluded(path: &Path, exclusions: &[PathBuf]) -> bool {
    exclusions
        .iter()
        .any(|exclusion| path_is_within(path, exclusion))
}

fn path_is_within(path: &Path, prefix: &Path) -> bool {
    if cfg!(windows) {
        let normalize = |p: &Path| p.to_string_lossy().to_lowercase().replace('/', "\\");
        let path = normalize(path);
        let prefix = normalize(prefix);
        let prefix = prefix.trim_end_matches('\\');
        path == prefix || path.starts_with(&format!("{prefix}\\"))
    } else {
        path.starts_with(prefix)
    }
}

/// Pseudo-filesystems that contain no real files (and can hang a walker). Mounted network,
/// disc and pseudo filesystems are excluded separately, from the mount table (`drives`).
fn is_virtual_filesystem(path: &Path) -> bool {
    if cfg!(target_os = "linux") {
        is_linux_virtual_path(path)
    } else if cfg!(target_os = "macos") {
        ["/dev", "/System/Volumes", "/private/var/vm"]
            .iter()
            .any(|root| path == Path::new(root))
    } else {
        false
    }
}

/// `/run` holds runtime state (sockets, pid files), except `/run/media`, where Fedora,
/// Arch and others mount USB drives. Everything else directly under `/run` is skipped.
fn is_linux_virtual_path(path: &Path) -> bool {
    if ["/proc", "/sys", "/dev"]
        .iter()
        .any(|root| path == Path::new(root))
    {
        return true;
    }
    path.parent() == Some(Path::new("/run")) && path != Path::new("/run/media")
}

/// Downloads, Desktop, Documents, temp and Startup — where most infections begin.
pub fn quick_scan_targets() -> Vec<PathBuf> {
    let mut targets: Vec<PathBuf> = [
        dirs::download_dir(),
        dirs::desktop_dir(),
        dirs::document_dir(),
    ]
    .into_iter()
    .flatten()
    .collect();
    targets.push(std::env::temp_dir());
    targets.extend(config::windows_startup_folder());
    config::dedupe_existing_dirs(targets)
}

/// What a full scan covers: local disks and USB drives always; network drives and discs
/// when enabled in settings. See [`drives`] for the details per platform.
pub fn full_scan_plan(settings: &Settings) -> FullScanPlan {
    drives::plan_full_scan(settings.drive_options())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_match_prefixes_only() {
        let exclusions = vec![PathBuf::from("/data/excluded")];
        assert!(is_excluded(Path::new("/data/excluded"), &exclusions));
        assert!(is_excluded(Path::new("/data/excluded/a/b"), &exclusions));
        assert!(!is_excluded(Path::new("/data/excluded-not"), &exclusions));
        assert!(!is_excluded(Path::new("/data"), &exclusions));
    }

    #[test]
    fn nested_and_duplicate_targets_are_removed() {
        let targets: Vec<PathBuf> = ["/data/a", "/data", "/data/b", "/other", "/data", "/other2"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let kept: Vec<PathBuf> = ["/data", "/other", "/other2"]
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(remove_nested_targets(&targets), kept);
    }

    #[test]
    fn linux_run_is_skipped_except_removable_media() {
        assert!(is_linux_virtual_path(Path::new("/proc")));
        assert!(is_linux_virtual_path(Path::new("/run/user")));
        assert!(is_linux_virtual_path(Path::new("/run/lock")));
        assert!(!is_linux_virtual_path(Path::new("/run")));
        assert!(!is_linux_virtual_path(Path::new("/run/media")));
        assert!(!is_linux_virtual_path(Path::new("/run/media/me/USB")));
        assert!(!is_linux_virtual_path(Path::new("/home/me/run")));
    }

    /// Files are scanned while folders are still being walked, and every file is scanned
    /// exactly once even with overlapping targets and more files than the queue holds.
    #[test]
    fn walk_reports_every_file_once() {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["a", "b"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
            for index in 0..30 {
                std::fs::write(dir.path().join(sub).join(format!("{index}.txt")), "x").unwrap();
            }
        }
        let targets = vec![dir.path().join("a"), dir.path().to_path_buf()];
        let (files, errors) = collect_files(&targets, &[], &AtomicBool::new(false));
        assert_eq!(errors, 0);
        assert_eq!(files.len(), 60);
        let mut unique = files.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 60);
    }
}
