//! Real-time protection: scans files shortly after they are created or modified.
//!
//! File-system events are debounced: a file is scanned once it has been quiet for
//! [`SETTLE_TIME`], so downloads are scanned when complete, not on every write.
//!
//! This is user-mode, post-write scanning (the file can exist briefly before it is
//! quarantined). Blocking files *before* they are opened requires a kernel
//! minifilter driver; see the roadmap in README.md.

use anyhow::{bail, Result};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::scanner::engine::ScanEngine;
use crate::scanner::scan_job::{is_excluded, ThreatRecord, ThreatResponder};

pub const SETTLE_TIME: Duration = Duration::from_millis(750);
const POLL_INTERVAL: Duration = Duration::from_millis(200);

pub type ThreatCallback = Arc<dyn Fn(&ThreatRecord) + Send + Sync>;

pub struct RealtimeMonitor {
    // Kept alive for as long as monitoring runs; dropping it stops the OS watch.
    _watcher: RecommendedWatcher,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    watched: Vec<PathBuf>,
}

impl RealtimeMonitor {
    pub fn start(
        paths: &[PathBuf],
        exclusions: Vec<PathBuf>,
        engine: Arc<ScanEngine>,
        responder: Arc<ThreatResponder>,
        on_threat: ThreatCallback,
    ) -> Result<Self> {
        let (sender, receiver) = mpsc::channel::<PathBuf>();
        let mut watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
            let Ok(event) = result else { return };
            if is_content_change(&event.kind) {
                for path in event.paths {
                    let _ = sender.send(path);
                }
            }
        })?;

        let mut watched = Vec::new();
        for path in paths {
            match watcher.watch(path, RecursiveMode::Recursive) {
                Ok(()) => watched.push(path.clone()),
                Err(err) => tracing::warn!("cannot watch {}: {err}", path.display()),
            }
        }
        if watched.is_empty() {
            bail!("none of the real-time protection folders could be watched");
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let worker = thread::Builder::new()
            .name("openav-realtime".to_string())
            .spawn(move || {
                run_worker(
                    receiver,
                    &stop_flag,
                    &exclusions,
                    &engine,
                    &responder,
                    &on_threat,
                )
            })?;

        tracing::info!("real-time protection watching {} folders", watched.len());
        Ok(Self {
            _watcher: watcher,
            stop,
            worker: Some(worker),
            watched,
        })
    }

    pub fn watched_paths(&self) -> &[PathBuf] {
        &self.watched
    }
}

impl Drop for RealtimeMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn is_content_change(kind: &EventKind) -> bool {
    match kind {
        EventKind::Create(_) => true,
        EventKind::Modify(notify::event::ModifyKind::Metadata(_)) => false,
        EventKind::Modify(_) => true,
        _ => false,
    }
}

fn run_worker(
    receiver: Receiver<PathBuf>,
    stop: &AtomicBool,
    exclusions: &[PathBuf],
    engine: &ScanEngine,
    responder: &ThreatResponder,
    on_threat: &ThreatCallback,
) {
    let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
    let mut worker = engine.worker();

    while !stop.load(Ordering::Relaxed) {
        match receiver.recv_timeout(POLL_INTERVAL) {
            Ok(path) => {
                pending.insert(path, Instant::now());
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        let now = Instant::now();
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, last_event)| now.duration_since(**last_event) >= SETTLE_TIME)
            .map(|(path, _)| path.clone())
            .collect();

        for path in ready {
            pending.remove(&path);
            if !path.is_file() || is_excluded(&path, exclusions) {
                continue;
            }
            let report = worker.scan_file(&path);
            if report.verdict.is_threat() {
                let record = responder.respond(&report, None, "realtime");
                on_threat(&record);
            }
        }
    }
}
