//! Ransomware guard: watches protected folders for the signature of mass encryption.
//!
//! Ransomware rewrites many files quickly, and encrypted output looks random (high
//! entropy) and often gets a new, unusual extension. When more than
//! `file_threshold` distinct files change within `window`, recently changed files
//! are sampled; an alert is raised if most samples are high-entropy or if many files
//! share a single unusual new extension.
//!
//! The file-system API does not say which process made a change, so the alert
//! cannot name the culprit (the process monitor's alerts around the same time
//! usually can). Kernel telemetry would allow attributing and stopping the process.

use anyhow::{bail, Result};
use chrono::Utc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{AlertCallback, BehaviorAlert};
use crate::core::database::Database;
use crate::scanner::verdict::Severity;
use crate::utils::native;

/// Formats that are legitimately high-entropy (already compressed or encrypted).
const COMPRESSED_EXTENSIONS: &[&str] = &[
    "zip",
    "7z",
    "rar",
    "gz",
    "xz",
    "bz2",
    "zst",
    "jpg",
    "jpeg",
    "png",
    "gif",
    "webp",
    "heic",
    "mp3",
    "mp4",
    "m4a",
    "mkv",
    "avi",
    "mov",
    "webm",
    "docx",
    "xlsx",
    "pptx",
    "odt",
    "pdf",
    "jar",
    "apk",
    "msi",
    "cab",
    "iso",
    "dmg",
    "pak",
    "crdownload",
    "part",
    "tmp",
];

/// Extensions that are common enough that a burst of them is not evidence of encryption.
const COMMON_EXTENSIONS: &[&str] = &[
    "txt", "log", "md", "csv", "json", "xml", "html", "htm", "css", "js", "ts", "rs", "c", "h",
    "cpp", "py", "java", "go", "doc", "xls", "ppt", "rtf", "ini", "cfg", "yaml", "yml", "toml",
    "bmp", "svg", "wav", "flac", "db", "sqlite", "lock", "o", "obj", "class", "dll", "exe",
];

#[derive(Debug, Clone)]
pub struct RansomwareGuardConfig {
    pub paths: Vec<PathBuf>,
    pub window: Duration,
    pub file_threshold: usize,
    pub entropy_threshold: f64,
    pub cooldown: Duration,
}

impl Default for RansomwareGuardConfig {
    fn default() -> Self {
        Self {
            paths: crate::utils::config::default_protected_folders(),
            window: Duration::from_secs(10),
            file_threshold: 40,
            entropy_threshold: 7.5,
            cooldown: Duration::from_secs(60),
        }
    }
}

pub struct RansomwareGuard {
    _watcher: RecommendedWatcher,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RansomwareGuard {
    pub fn start(
        config: RansomwareGuardConfig,
        db: Option<Arc<Database>>,
        on_alert: AlertCallback,
    ) -> Result<Self> {
        let (sender, receiver) = mpsc::channel::<PathBuf>();
        let mut watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
            let Ok(event) = result else { return };
            let relevant = matches!(event.kind, EventKind::Create(_))
                || matches!(event.kind, EventKind::Modify(kind) if !matches!(kind, notify::event::ModifyKind::Metadata(_)));
            if relevant {
                for path in event.paths {
                    let _ = sender.send(path);
                }
            }
        })?;

        let mut watching = 0;
        for path in &config.paths {
            match watcher.watch(path, RecursiveMode::Recursive) {
                Ok(()) => watching += 1,
                Err(err) => {
                    tracing::warn!("ransomware guard cannot watch {}: {err}", path.display())
                }
            }
        }
        if watching == 0 {
            bail!("ransomware guard has no folders to protect");
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handle = thread::Builder::new()
            .name("openav-ransomware-guard".to_string())
            .spawn(move || {
                let mut window = ActivityWindow::default();
                let mut last_alert: Option<Instant> = None;
                while !stop_flag.load(Ordering::Relaxed) {
                    match receiver.recv_timeout(Duration::from_millis(250)) {
                        Ok(path) => window.record(Instant::now(), path),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                    let now = Instant::now();
                    window.expire(now, config.window);
                    let cooling_down =
                        last_alert.is_some_and(|t| now.duration_since(t) < config.cooldown);
                    if cooling_down || window.distinct_files() < config.file_threshold {
                        continue;
                    }
                    if let Some(reason) = assess_burst(&window, &config) {
                        last_alert = Some(now);
                        raise_alert(&reason, window.distinct_files(), db.as_deref(), &on_alert);
                    }
                }
            })?;

        Ok(Self {
            _watcher: watcher,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for RansomwareGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Default)]
struct ActivityWindow {
    events: VecDeque<(Instant, PathBuf)>,
}

impl ActivityWindow {
    fn record(&mut self, at: Instant, path: PathBuf) {
        self.events.push_back((at, path));
    }

    fn expire(&mut self, now: Instant, window: Duration) {
        while let Some((at, _)) = self.events.front() {
            if now.duration_since(*at) > window {
                self.events.pop_front();
            } else {
                break;
            }
        }
    }

    fn distinct_paths(&self) -> HashSet<&PathBuf> {
        self.events.iter().map(|(_, path)| path).collect()
    }

    fn distinct_files(&self) -> usize {
        self.distinct_paths().len()
    }
}

/// Decides whether the current burst looks like encryption. Returns the reason if so.
fn assess_burst(window: &ActivityWindow, config: &RansomwareGuardConfig) -> Option<String> {
    let paths = window.distinct_paths();

    // Signal 1: many files share one unusual extension (e.g. ".locked", ".encrypted").
    let mut extension_counts: HashMap<String, usize> = HashMap::new();
    for path in &paths {
        if let Some(ext) = path.extension().map(|e| e.to_string_lossy().to_lowercase()) {
            *extension_counts.entry(ext).or_default() += 1;
        }
    }
    if let Some((ext, count)) = extension_counts.iter().max_by_key(|(_, count)| **count) {
        let unusual = !COMMON_EXTENSIONS.contains(&ext.as_str())
            && !COMPRESSED_EXTENSIONS.contains(&ext.as_str());
        if unusual && *count * 2 >= config.file_threshold {
            return Some(format!(
                "{count} files were rewritten with the unusual extension .{ext}"
            ));
        }
    }

    // Signal 2: most recently written files look random.
    let samples: Vec<f64> = paths
        .iter()
        .filter(|path| !has_compressed_extension(path))
        .filter_map(|path| sample_entropy(path))
        .take(10)
        .collect();
    let high = samples
        .iter()
        .filter(|&&e| e >= config.entropy_threshold)
        .count();
    if samples.len() >= 3 && high * 2 > samples.len() {
        return Some(format!(
            "{high} of {} sampled files now contain random-looking (encrypted) data",
            samples.len()
        ));
    }
    None
}

fn has_compressed_extension(path: &Path) -> bool {
    path.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .is_some_and(|ext| COMPRESSED_EXTENSIONS.contains(&ext.as_str()))
}

/// Entropy of the first 64 KiB of a file (None if unreadable or tiny).
fn sample_entropy(path: &Path) -> Option<f64> {
    let mut buffer = Vec::with_capacity(64 * 1024);
    File::open(path)
        .ok()?
        .take(64 * 1024)
        .read_to_end(&mut buffer)
        .ok()?;
    (buffer.len() >= 512).then(|| native::shannon_entropy(&buffer))
}

fn raise_alert(reason: &str, files: usize, db: Option<&Database>, on_alert: &AlertCallback) {
    let alert = BehaviorAlert {
        pid: None,
        process_name: "unknown".to_string(),
        exe: None,
        command_line: String::new(),
        rule: "ransomware-file-activity".to_string(),
        severity: Severity::Critical,
        description: format!(
            "possible ransomware: {files} files changed within seconds; {reason}. \
             Check recent behavior alerts for the responsible process and disconnect from the network."
        ),
        action: "alerted".to_string(),
        detected_at: Utc::now().to_rfc3339(),
    };
    tracing::error!("{}", alert.description);
    if let Some(db) = db {
        if let Err(err) = db.record_behavior_alert(&alert) {
            tracing::warn!("failed to record ransomware alert: {err:#}");
        }
    }
    on_alert(&alert);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unusual_extension_burst_is_flagged() {
        let mut window = ActivityWindow::default();
        let now = Instant::now();
        for i in 0..30 {
            window.record(now, PathBuf::from(format!("/home/u/doc{i}.txt.locked")));
        }
        let config = RansomwareGuardConfig {
            paths: vec![],
            file_threshold: 40,
            ..RansomwareGuardConfig::default()
        };
        let reason = assess_burst(&window, &config).expect("should flag");
        assert!(reason.contains(".locked"));
    }

    #[test]
    fn common_extension_burst_is_not_flagged_without_entropy() {
        let mut window = ActivityWindow::default();
        let now = Instant::now();
        for i in 0..60 {
            window.record(now, PathBuf::from(format!("/nonexistent/build/file{i}.o")));
        }
        let config = RansomwareGuardConfig {
            paths: vec![],
            ..RansomwareGuardConfig::default()
        };
        assert!(assess_burst(&window, &config).is_none());
    }

    #[test]
    fn window_expires_old_events() {
        let mut window = ActivityWindow::default();
        let start = Instant::now();
        window.record(start, PathBuf::from("a"));
        window.expire(start + Duration::from_secs(20), Duration::from_secs(10));
        assert_eq!(window.distinct_files(), 0);
    }
}
