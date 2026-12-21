//! Commands callable from the frontend via `window.__TAURI__.core.invoke`.
//!
//! Anything that touches the disk or network runs on a blocking thread so the
//! window never freezes. Errors are returned to JavaScript as strings.
//! Note: Tauri converts argument names to camelCase on the JS side
//! (`detection_id` is passed as `detectionId`).

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, Emitter, Manager, State};

use openav::behavior::BehaviorAlert;
use openav::cloud::github_api::{self, ReleaseInfo, ReportDetails};
use openav::cloud::threat_intelligence::{self, UpdateOutcome};
use openav::core::database::{DetectionRecord, ScanRecord};
use openav::core::quarantiner::QuarantineItem;
use openav::core::repair::{self, HostsFinding, PersistenceFinding, RepairBackup};
use openav::scanner::engine::EngineInfo;
use openav::scanner::scan_job::{self, ScanProgress, ScanRequest, ScanSummary, ThreatRecord};
use openav::selftest::{self, CheckResult};
use openav::utils::config::Settings;
use openav::utils::usb_policy;

use crate::state::{AppState, ProtectionStatus};

type CommandResult<T> = Result<T, String>;

/// Runs `task` on a blocking thread with access to the app state.
async fn blocking<T, F>(app: AppHandle, task: F) -> CommandResult<T>
where
    T: Send + 'static,
    F: FnOnce(&AppHandle, &AppState) -> Result<T> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        task(&app, state.inner())
    })
    .await
    .map_err(|err| err.to_string())?
    .map_err(|err| format!("{err:#}"))
}

#[derive(Serialize)]
pub struct Dashboard {
    version: String,
    engine: Option<EngineInfo>,
    protection: ProtectionStatus,
    last_scan: Option<ScanRecord>,
    quarantine_count: usize,
    detections_total: i64,
    scanning: bool,
    data_dir: String,
    community_repo: String,
}

#[tauri::command]
pub async fn get_dashboard(app: AppHandle) -> CommandResult<Dashboard> {
    blocking(app, |_, state| {
        Ok(Dashboard {
            version: openav::VERSION.to_string(),
            engine: state.cached_engine().map(|engine| engine.info().clone()),
            protection: state.protection_status(),
            last_scan: state.ctx.db.recent_scans(1)?.into_iter().next(),
            quarantine_count: state.ctx.vault.list()?.len(),
            detections_total: state.ctx.db.count_detections()?,
            scanning: state.scanning.load(Ordering::SeqCst),
            data_dir: state.ctx.paths.data_dir.display().to_string(),
            community_repo: state.settings().community_repo,
        })
    })
    .await
}

/// `kind`: "quick", "full" or "custom" (with `paths`).
#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    kind: String,
    paths: Option<Vec<String>>,
) -> CommandResult<ScanSummary> {
    blocking(app, move |app, state| {
        if state.scanning.swap(true, Ordering::SeqCst) {
            bail!("a scan is already running");
        }
        let result = run_gui_scan(app, state, &kind, paths.unwrap_or_default());
        state.scanning.store(false, Ordering::SeqCst);
        result
    })
    .await
}

fn run_gui_scan(
    app: &AppHandle,
    state: &AppState,
    kind: &str,
    paths: Vec<String>,
) -> Result<ScanSummary> {
    let settings = state.settings();
    let engine = state.engine()?;
    let mut exclusions = state.ctx.exclusions(&settings);
    let mut full_plan = None;
    let targets: Vec<PathBuf> = match kind {
        "quick" => scan_job::quick_scan_targets(),
        "full" => {
            let plan = scan_job::full_scan_plan(&settings);
            exclusions.extend(plan.excluded.iter().cloned());
            let targets = plan.targets.clone();
            full_plan = Some(plan);
            targets
        }
        _ => paths.into_iter().map(PathBuf::from).collect(),
    };
    if targets.is_empty() {
        bail!("nothing to scan");
    }
    let request = ScanRequest {
        scan_type: kind.to_string(),
        targets,
        exclusions,
        threads: settings.scan_threads,
        boost: settings.boost_mode,
    };
    state.scan_cancel.store(false, Ordering::SeqCst);

    let progress_app = app.clone();
    let on_progress = move |progress: &ScanProgress| {
        let _ = progress_app.emit("scan-progress", progress);
    };
    let threat_app = app.clone();
    let on_threat = move |threat: &ThreatRecord| {
        let _ = threat_app.emit("threat-detected", threat);
    };
    let mut summary = scan_job::run_scan(
        &engine,
        &state.ctx.db,
        &state.ctx.responder(&settings),
        &request,
        &state.scan_cancel,
        &on_progress,
        &on_threat,
    )?;
    if let Some(plan) = full_plan {
        summary.drives = plan.included;
        summary.skipped_drives = plan.skipped;
    }
    Ok(summary)
}

#[tauri::command]
pub fn cancel_scan(state: State<'_, AppState>) {
    state.scan_cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
pub async fn list_quarantine(app: AppHandle) -> CommandResult<Vec<QuarantineItem>> {
    blocking(app, |_, state| state.ctx.vault.list()).await
}

#[tauri::command]
pub async fn quarantine_file(app: AppHandle, path: String) -> CommandResult<QuarantineItem> {
    blocking(app, move |_, state| {
        state
            .ctx
            .vault
            .quarantine(&PathBuf::from(path), "Manual quarantine")
    })
    .await
}

/// Restores an item; `allow` also allowlists it so it is not detected again.
#[tauri::command]
pub async fn restore_quarantine(app: AppHandle, id: String, allow: bool) -> CommandResult<String> {
    blocking(app, move |_, state| {
        let item = state.ctx.vault.get(&id)?;
        let restored = state.ctx.vault.restore(&id, None, false)?;
        if allow {
            state.ctx.db.add_allowlist(
                &item.sha256,
                &format!("restored from quarantine ({})", item.detection),
            )?;
            state.reload_engine()?;
        }
        Ok(restored.display().to_string())
    })
    .await
}

#[tauri::command]
pub async fn delete_quarantine(app: AppHandle, id: String) -> CommandResult<()> {
    blocking(app, move |_, state| state.ctx.vault.delete(&id)).await
}

#[tauri::command]
pub async fn get_history(app: AppHandle, limit: Option<usize>) -> CommandResult<Vec<ScanRecord>> {
    blocking(app, move |_, state| {
        state.ctx.db.recent_scans(limit.unwrap_or(50))
    })
    .await
}

#[tauri::command]
pub async fn get_detections(
    app: AppHandle,
    limit: Option<usize>,
) -> CommandResult<Vec<DetectionRecord>> {
    blocking(app, move |_, state| {
        state.ctx.db.recent_detections(limit.unwrap_or(100))
    })
    .await
}

#[tauri::command]
pub async fn get_alerts(app: AppHandle, limit: Option<usize>) -> CommandResult<Vec<BehaviorAlert>> {
    blocking(app, move |_, state| {
        state.ctx.db.recent_behavior_alerts(limit.unwrap_or(100))
    })
    .await
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Settings {
    state.settings()
}

#[tauri::command]
pub async fn save_settings(app: AppHandle, settings: Settings) -> CommandResult<ProtectionStatus> {
    blocking(app, move |app, state| {
        let was_running = state.protection_status().enabled;
        let start_with_system = settings.start_with_system;
        state.save_settings(settings)?;
        if was_running {
            // Restart so the new folders/options take effect.
            state.stop_protection();
            let restarted = state.start_protection(app);
            crate::background::protection_changed(app, &state.protection_status());
            restarted?;
        }
        crate::background::apply_start_with_system(app, start_with_system)
            .context("settings were saved")?;
        Ok(state.protection_status())
    })
    .await
}

/// Turns Boost mode on or off (saved immediately; applies to the next scan).
#[tauri::command]
pub async fn set_boost_mode(app: AppHandle, enabled: bool) -> CommandResult<bool> {
    blocking(app, move |_, state| {
        state.set_boost_mode(enabled)?;
        Ok(enabled)
    })
    .await
}

#[tauri::command]
pub async fn set_protection(app: AppHandle, enabled: bool) -> CommandResult<ProtectionStatus> {
    blocking(app, move |app, state| {
        if enabled {
            state.start_protection(app)?;
        } else {
            state.stop_protection();
        }
        let status = state.protection_status();
        crate::background::protection_changed(app, &status);
        Ok(status)
    })
    .await
}

/// Windows: whether Windows blocks running programs from USB drives (see `usb_policy`).
#[tauri::command]
pub async fn get_usb_block(app: AppHandle) -> CommandResult<UsbBlockStatus> {
    blocking(app, |_, _| usb_block_status()).await
}

/// Turns the Windows block on or off. Windows asks the user for administrator approval.
#[tauri::command]
pub async fn set_usb_block(app: AppHandle, enabled: bool) -> CommandResult<UsbBlockStatus> {
    blocking(app, move |_, _| {
        usb_policy::set_execute_block(enabled)?;
        usb_block_status()
    })
    .await
}

#[derive(Debug, Serialize)]
pub struct UsbBlockStatus {
    pub supported: bool,
    pub enabled: bool,
}

fn usb_block_status() -> Result<UsbBlockStatus> {
    Ok(UsbBlockStatus {
        supported: cfg!(windows),
        enabled: usb_policy::execute_block_enabled()?,
    })
}

#[tauri::command]
pub async fn update_signatures(app: AppHandle) -> CommandResult<UpdateOutcome> {
    blocking(app, |app, state| {
        let settings = state.settings();
        let outcome = threat_intelligence::update_signatures(
            &state.ctx.paths,
            &settings.community_repo,
            &settings.community_branch,
        )?;
        if outcome.updated {
            let engine = state.reload_engine()?;
            let _ = app.emit("engine-ready", engine.info());
            if state.protection_status().enabled {
                state.stop_protection();
                state.start_protection(app)?;
            }
        }
        Ok(outcome)
    })
    .await
}

#[tauri::command]
pub async fn check_app_update(app: AppHandle) -> CommandResult<ReleaseInfo> {
    blocking(app, |_, state| {
        github_api::latest_release(&state.settings().community_repo)
    })
    .await
}

/// Opens a pre-filled GitHub issue for a stored detection. Returns the URL.
#[tauri::command]
pub async fn report_detection(
    app: AppHandle,
    detection_id: i64,
    false_positive: bool,
) -> CommandResult<String> {
    blocking(app, move |_, state| {
        let record = state
            .ctx
            .db
            .get_detection(detection_id)?
            .with_context(|| format!("detection {detection_id} not found"))?;
        let details = ReportDetails {
            sha256: record
                .sha256
                .clone()
                .context("this detection has no SHA-256")?,
            file_name: record
                .file_path
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_string(),
            file_size: None,
            detection: record.detection_name.clone(),
            notes: String::new(),
        };
        let repo = state.settings().community_repo;
        let url = if false_positive {
            github_api::false_positive_url(&repo, &details)
        } else {
            github_api::malware_report_url(&repo, &details)
        };
        github_api::open_in_browser(&url)?;
        Ok(url)
    })
    .await
}

#[tauri::command]
pub async fn allow_hash(app: AppHandle, sha256: String) -> CommandResult<()> {
    blocking(app, move |_, state| {
        if !openav::utils::hashing::is_sha256_hex(&sha256) {
            bail!("invalid SHA-256");
        }
        state
            .ctx
            .db
            .add_allowlist(&sha256, "allowed from the desktop app")?;
        state.reload_engine()?;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn scan_persistence(app: AppHandle) -> CommandResult<Vec<PersistenceFinding>> {
    blocking(app, |_, state| {
        let engine = state.engine()?;
        Ok(repair::assess(repair::enumerate_persistence(), &engine))
    })
    .await
}

#[tauri::command]
pub async fn remove_persistence(app: AppHandle, id: String) -> CommandResult<RepairBackup> {
    blocking(app, move |_, state| {
        let entry = repair::enumerate_persistence()
            .into_iter()
            .find(|entry| entry.id == id)
            .context("this autostart entry no longer exists")?;
        repair::remove_entry(
            &entry,
            &state.ctx.paths.repair_backups_dir(),
            &state.ctx.vault,
        )
    })
    .await
}

#[tauri::command]
pub async fn check_hosts(app: AppHandle) -> CommandResult<Vec<HostsFinding>> {
    blocking(app, |_, _| repair::check_hosts_file()).await
}

#[tauri::command]
pub async fn repair_hosts(app: AppHandle) -> CommandResult<usize> {
    blocking(app, |_, state| {
        repair::repair_hosts_file(&state.ctx.paths.repair_backups_dir())
    })
    .await
}

#[tauri::command]
pub async fn run_self_test(app: AppHandle) -> CommandResult<Vec<CheckResult>> {
    blocking(app, |_, state| {
        let engine = state.engine()?;
        Ok(selftest::run(&state.ctx, &engine))
    })
    .await
}

/// Opens a page of the project repository (only that repository, never arbitrary URLs).
#[tauri::command]
pub async fn open_project_page(app: AppHandle, page: String) -> CommandResult<()> {
    blocking(app, move |_, state| {
        let repo = state.settings().community_repo;
        let url = match page.as_str() {
            "repository" => github_api::repository_url(&repo),
            "discussions" => github_api::discussions_url(&repo),
            "releases" => format!("{}/releases", github_api::repository_url(&repo)),
            other => bail!("unknown page {other}"),
        };
        github_api::open_in_browser(&url)
    })
    .await
}
