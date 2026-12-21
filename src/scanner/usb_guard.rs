//! USB protection: notices drives being connected and scans them right away.
//!
//! The drive list is polled every [`POLL_INTERVAL`] (cheap: drive letters or the mount
//! table). A drive that appears after protection started is scanned in its own thread, and
//! removing the drive cancels its scan. After the scan, the drive's top folder is checked
//! for the "shortcut worm" trick: the real folders are hidden and replaced by shortcuts or
//! programs with the same names, so the user runs the malware while trying to open a folder.
//!
//! On Linux and macOS the drive is also watched for new and changed files while it is
//! connected. On Windows it is not: an open folder watch makes Windows refuse to safely
//! eject the drive ("this device is currently in use"). Files copied from the drive into
//! watched folders are still scanned by real-time protection, and programs or scripts
//! started from it by the behavior monitor.
//!
//! Limitation: this runs in user mode, so the operating system mounts the drive before
//! OpenAV sees it. Keeping a drive locked until its scan finishes needs a kernel driver
//! (see the roadmap). On Windows, the optional policy in [`crate::utils::usb_policy`] makes
//! Windows itself refuse to run programs from removable drives.

use anyhow::Result;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::core::database::Database;
use crate::scanner::engine::ScanEngine;
use crate::scanner::realtime_monitor::{RealtimeMonitor, ThreatCallback};
use crate::scanner::scan_job::{self, ScanProgress, ScanRequest, ThreatRecord, ThreatResponder};
use crate::utils::drives;

pub const POLL_INTERVAL: Duration = Duration::from_millis(1000);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbStage {
    Connected,
    Scanning,
    Finished,
    Cancelled,
    Failed,
    Removed,
}

/// What happened to a connected drive, for the user interface.
#[derive(Debug, Clone, Serialize)]
pub struct UsbEvent {
    pub drive: String,
    pub stage: UsbStage,
    pub files_scanned: usize,
    pub threats_found: usize,
    /// Signs of a USB worm that are not a single bad file (see [`find_decoys`]).
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

impl UsbEvent {
    fn new(drive: &Path, stage: UsbStage) -> Self {
        Self {
            drive: drive.display().to_string(),
            stage,
            files_scanned: 0,
            threats_found: 0,
            warnings: Vec::new(),
            error: None,
        }
    }
}

pub type UsbEventCallback = Arc<dyn Fn(&UsbEvent) + Send + Sync>;

/// Everything a drive scan needs, shared by the guard thread and the scan threads.
struct Shared {
    engine: Arc<ScanEngine>,
    db: Arc<Database>,
    responder: Arc<ThreatResponder>,
    exclusions: Vec<PathBuf>,
    threads: usize,
    on_event: UsbEventCallback,
    on_threat: ThreatCallback,
}

/// A drive that is connected right now.
struct ConnectedDrive {
    cancel: Arc<AtomicBool>,
    scan: Option<JoinHandle<()>>,
    /// Linux/macOS: watches the drive while it is connected.
    _watch: Option<RealtimeMonitor>,
}

pub struct UsbGuard {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UsbGuard {
    /// Starts watching for newly connected drives. Drives already connected now are not
    /// scanned (a full or custom scan covers them).
    pub fn start(
        engine: Arc<ScanEngine>,
        db: Arc<Database>,
        responder: Arc<ThreatResponder>,
        exclusions: Vec<PathBuf>,
        threads: usize,
        on_event: UsbEventCallback,
        on_threat: ThreatCallback,
    ) -> Result<Self> {
        let shared = Arc::new(Shared {
            engine,
            db,
            responder,
            exclusions,
            threads,
            on_event,
            on_threat,
        });
        let baseline = drive_paths(&drives::connectable_drives());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handle = thread::Builder::new()
            .name("openav-usb".to_string())
            .spawn(move || run(&shared, baseline, &stop_flag))?;
        tracing::info!("USB protection: scanning drives when they are connected");
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for UsbGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn drive_paths(list: &[drives::DetectedDrive]) -> Vec<PathBuf> {
    list.iter().map(|drive| drive.path.clone()).collect()
}

/// Drives in `current` but not `known` (connected), and in `known` but not `current` (removed).
pub fn diff_drives(known: &[PathBuf], current: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let added = current
        .iter()
        .filter(|path| !known.contains(path))
        .cloned()
        .collect();
    let removed = known
        .iter()
        .filter(|path| !current.contains(path))
        .cloned()
        .collect();
    (added, removed)
}

fn run(shared: &Arc<Shared>, baseline: Vec<PathBuf>, stop: &AtomicBool) {
    let mut known = baseline;
    let mut connected: HashMap<PathBuf, ConnectedDrive> = HashMap::new();
    let mut fingerprint = drives::drive_list_fingerprint();

    while !stop.load(Ordering::Relaxed) {
        sleep_unless_stopped(POLL_INTERVAL, stop);
        reap_finished_scans(&mut connected);

        let new_fingerprint = drives::drive_list_fingerprint();
        if new_fingerprint.is_some() && new_fingerprint == fingerprint {
            continue;
        }
        fingerprint = new_fingerprint;

        let current = drive_paths(&drives::connectable_drives());
        let (added, removed) = diff_drives(&known, &current);
        for path in removed {
            if let Some(drive) = connected.remove(&path) {
                drive.cancel.store(true, Ordering::SeqCst);
                if let Some(scan) = drive.scan {
                    // The scan stops at its next file; reading a removed drive fails fast.
                    let _ = scan.join();
                }
            }
            tracing::info!("drive removed: {}", path.display());
            (shared.on_event)(&UsbEvent::new(&path, UsbStage::Removed));
        }
        for path in added {
            tracing::info!("drive connected: {}", path.display());
            (shared.on_event)(&UsbEvent::new(&path, UsbStage::Connected));
            connected.insert(path.clone(), connect_drive(shared, path));
        }
        known = current;
    }

    for drive in connected.values() {
        drive.cancel.store(true, Ordering::SeqCst);
    }
    for (_, drive) in connected {
        if let Some(scan) = drive.scan {
            let _ = scan.join();
        }
    }
}

fn reap_finished_scans(connected: &mut HashMap<PathBuf, ConnectedDrive>) {
    for drive in connected.values_mut() {
        if drive.scan.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(scan) = drive.scan.take() {
                let _ = scan.join();
            }
        }
    }
}

fn connect_drive(shared: &Arc<Shared>, root: PathBuf) -> ConnectedDrive {
    let cancel = Arc::new(AtomicBool::new(false));
    let watch = if cfg!(windows) {
        None
    } else {
        RealtimeMonitor::start(
            std::slice::from_ref(&root),
            shared.exclusions.clone(),
            shared.engine.clone(),
            shared.responder.clone(),
            shared.on_threat.clone(),
        )
        .map_err(|err| tracing::warn!("cannot watch {}: {err:#}", root.display()))
        .ok()
    };

    let scan_shared = shared.clone();
    let scan_cancel = cancel.clone();
    let scan = thread::Builder::new()
        .name("openav-usb-scan".to_string())
        .spawn(move || {
            let event = scan_drive(&scan_shared, &root, &scan_cancel);
            (scan_shared.on_event)(&event);
        })
        .map_err(|err| tracing::warn!("cannot start the drive scan: {err}"))
        .ok();

    ConnectedDrive {
        cancel,
        scan,
        _watch: watch,
    }
}

/// Scans a whole drive, then checks its top folder for decoys.
fn scan_drive(shared: &Shared, root: &Path, cancel: &AtomicBool) -> UsbEvent {
    let request = ScanRequest {
        scan_type: "usb".to_string(),
        targets: vec![root.to_path_buf()],
        exclusions: shared.exclusions.clone(),
        threads: shared.threads,
        boost: false,
    };
    let on_progress = |progress: &ScanProgress| {
        let mut event = UsbEvent::new(root, UsbStage::Scanning);
        event.files_scanned = progress.files_scanned;
        event.threats_found = progress.threats_found;
        (shared.on_event)(&event);
    };
    let on_threat = |threat: &ThreatRecord| (shared.on_threat)(threat);

    let result = scan_job::run_scan(
        &shared.engine,
        &shared.db,
        &shared.responder,
        &request,
        cancel,
        &on_progress,
        &on_threat,
    );
    match result {
        Ok(summary) => {
            let stage = if summary.cancelled {
                UsbStage::Cancelled
            } else {
                UsbStage::Finished
            };
            let mut event = UsbEvent::new(root, stage);
            event.files_scanned = summary.files_scanned;
            event.threats_found = summary.threats.len();
            if !summary.cancelled {
                event.warnings = find_decoys(root);
            }
            for warning in &event.warnings {
                tracing::warn!("{}: {warning}", root.display());
            }
            event
        }
        Err(err) => {
            let mut event = UsbEvent::new(root, UsbStage::Failed);
            event.error = Some(format!("{err:#}"));
            event
        }
    }
}

/// File extensions a USB worm uses for the decoy next to a hidden folder.
const DECOY_EXTENSIONS: &[&str] = &[
    "lnk", "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf",
];

/// Looks for the "shortcut worm" trick in the top folder of a drive:
///
/// * a hidden folder with a shortcut or program of the same name next to it
///   (`Photos` hidden, `Photos.lnk` visible), or
/// * the drive's files moved into a folder with a blank name, with a shortcut left behind.
///
/// Returns one human-readable warning per finding. The decoy itself is also scanned like
/// any other file; this catches the pattern even when the decoy is not yet known.
pub fn find_decoys(root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut folders: Vec<(String, bool)> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if metadata.is_dir() {
            folders.push((name, is_hidden(&metadata)));
        } else {
            files.push(name);
        }
    }

    let mut warnings = Vec::new();
    for (folder, hidden) in &folders {
        if !hidden {
            continue;
        }
        for file in &files {
            let decoy = file
                .rsplit_once('.')
                .filter(|(stem, ext)| {
                    stem.eq_ignore_ascii_case(folder)
                        && DECOY_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
                })
                .is_some();
            if decoy {
                warnings.push(format!(
                    "folder \"{folder}\" is hidden and \"{file}\" pretends to be it - typical USB \
                     shortcut worm. Do not open \"{file}\"; the real folder and its files are \
                     still on the drive."
                ));
            }
        }
    }
    let blank_folder = folders.iter().any(|(name, _)| is_blank_name(name));
    let shortcut_left = files
        .iter()
        .any(|name| name.to_ascii_lowercase().ends_with(".lnk"));
    if blank_folder && shortcut_left {
        warnings.push(
            "the drive's files were moved into a folder with a blank name and a shortcut was left \
             in their place - typical USB worm. Do not open the shortcut."
                .to_string(),
        );
    }
    warnings
}

/// Blank names (spaces, non-breaking spaces, ...) look like nothing in Explorer.
fn is_blank_name(name: &str) -> bool {
    name.chars()
        .all(|c| c.is_whitespace() || c == '\u{a0}' || c == '\u{3000}')
}

#[cfg(windows)]
fn is_hidden(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    metadata.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0
}

/// The hidden attribute of FAT/exFAT drives is not exposed by Linux and macOS mounts, so
/// only the blank-folder pattern is detected there.
#[cfg(not(windows))]
fn is_hidden(_metadata: &std::fs::Metadata) -> bool {
    false
}

fn sleep_unless_stopped(duration: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(100);
    let mut slept = Duration::ZERO;
    while slept < duration && !stop.load(Ordering::Relaxed) {
        thread::sleep(step);
        slept += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(list: &[&str]) -> Vec<PathBuf> {
        list.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn diff_reports_connected_and_removed_drives() {
        let (added, removed) = diff_drives(&paths(&["C:\\", "E:\\"]), &paths(&["C:\\", "F:\\"]));
        assert_eq!(added, paths(&["F:\\"]));
        assert_eq!(removed, paths(&["E:\\"]));
        let (added, removed) = diff_drives(&paths(&["C:\\"]), &paths(&["C:\\"]));
        assert!(added.is_empty() && removed.is_empty());
    }

    #[test]
    fn blank_folder_with_shortcut_is_a_decoy() {
        let drive = tempfile::tempdir().unwrap();
        std::fs::create_dir(drive.path().join("\u{a0}")).unwrap();
        std::fs::write(drive.path().join("USB DRIVE.lnk"), b"L").unwrap();
        let warnings = find_decoys(drive.path());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("blank name"));
    }

    #[test]
    fn ordinary_drive_has_no_decoys() {
        let drive = tempfile::tempdir().unwrap();
        std::fs::create_dir(drive.path().join("Photos")).unwrap();
        std::fs::write(drive.path().join("Photos.lnk"), b"L").unwrap();
        std::fs::write(drive.path().join("notes.txt"), b"hi").unwrap();
        // "Photos" is not hidden, so a shortcut with the same name is fine.
        assert!(find_decoys(drive.path()).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn hidden_folder_with_same_name_shortcut_is_a_decoy() {
        let drive = tempfile::tempdir().unwrap();
        let folder = drive.path().join("Photos");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(drive.path().join("Photos.lnk"), b"L").unwrap();
        std::fs::write(drive.path().join("Music.exe"), b"MZ").unwrap();
        let status = std::process::Command::new("attrib")
            .arg("+h")
            .arg(&folder)
            .status()
            .unwrap();
        assert!(status.success());
        let warnings = find_decoys(drive.path());
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("\"Photos.lnk\""));
    }
}
