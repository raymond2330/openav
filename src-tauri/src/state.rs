//! Shared application state: settings, the (lazily loaded) scan engine and the
//! real-time protection services.

use anyhow::{bail, Result};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tauri::{AppHandle, Emitter, Manager};

use openav::behavior::process_monitor::{BlockPolicy, ProcessMonitor};
use openav::behavior::ransomware_guard::{RansomwareGuard, RansomwareGuardConfig};
use openav::behavior::{AlertCallback, BehaviorAlert};
use openav::scanner::engine::ScanEngine;
use openav::scanner::realtime_monitor::{RealtimeMonitor, ThreatCallback};
use openav::scanner::scan_job::ThreatRecord;
use openav::scanner::usb_guard::{UsbEvent, UsbEventCallback, UsbGuard};
use openav::utils::config::{Settings, ThreatAction};
use openav::AppContext;

/// Running protection services; dropping this stops them.
struct Protection {
    realtime: Option<RealtimeMonitor>,
    process_monitor: Option<ProcessMonitor>,
    ransomware_guard: Option<RansomwareGuard>,
    usb_guard: Option<UsbGuard>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProtectionStatus {
    pub enabled: bool,
    pub realtime: bool,
    pub behavior: bool,
    pub ransomware_guard: bool,
    pub usb: bool,
    pub watched_paths: Vec<String>,
}

pub struct AppState {
    pub ctx: AppContext,
    settings: Mutex<Settings>,
    engine: Mutex<Option<Arc<ScanEngine>>>,
    pub scan_cancel: AtomicBool,
    pub scanning: AtomicBool,
    protection: Mutex<Option<Protection>>,
    /// False if the system tray icon could not be created (then the window cannot be hidden).
    tray_available: AtomicBool,
}

/// A panic in another thread must not make the whole app unusable.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl AppState {
    pub fn new(ctx: AppContext) -> Self {
        let settings = ctx.load_settings();
        Self {
            ctx,
            settings: Mutex::new(settings),
            engine: Mutex::new(None),
            scan_cancel: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
            protection: Mutex::new(None),
            tray_available: AtomicBool::new(true),
        }
    }

    pub fn mark_tray_unavailable(&self) {
        self.tray_available.store(false, Ordering::Relaxed);
    }

    /// Whether closing the window should hide it to the tray instead of quitting.
    pub fn hide_on_close(&self) -> bool {
        self.tray_available.load(Ordering::Relaxed) && self.settings().run_in_background
    }

    pub fn settings(&self) -> Settings {
        lock(&self.settings).clone()
    }

    /// Saves settings; the engine is reloaded on next use so changes take effect.
    pub fn save_settings(&self, settings: Settings) -> Result<()> {
        self.ctx.save_settings(&settings)?;
        *lock(&self.settings) = settings;
        *lock(&self.engine) = None;
        Ok(())
    }

    /// The engine if it has already been loaded (never blocks on loading).
    /// Changes only the Boost setting. Unlike [`AppState::save_settings`] this keeps the
    /// loaded engine, because Boost mode does not affect detection.
    pub fn set_boost_mode(&self, enabled: bool) -> Result<()> {
        let mut settings = lock(&self.settings);
        let mut updated = settings.clone();
        updated.boost_mode = enabled;
        self.ctx.save_settings(&updated)?;
        *settings = updated;
        Ok(())
    }

    pub fn cached_engine(&self) -> Option<Arc<ScanEngine>> {
        lock(&self.engine).clone()
    }

    /// Returns the engine, loading it first if needed (takes a few seconds: rules are compiled).
    pub fn engine(&self) -> Result<Arc<ScanEngine>> {
        if let Some(engine) = self.cached_engine() {
            return Ok(engine);
        }
        // Load without holding any lock so the UI stays responsive.
        let engine = Arc::new(self.ctx.load_engine(&self.settings())?);
        *lock(&self.engine) = Some(engine.clone());
        Ok(engine)
    }

    pub fn reload_engine(&self) -> Result<Arc<ScanEngine>> {
        *lock(&self.engine) = None;
        self.engine()
    }

    pub fn protection_status(&self) -> ProtectionStatus {
        let guard = lock(&self.protection);
        match guard.as_ref() {
            None => ProtectionStatus::default(),
            Some(protection) => ProtectionStatus {
                enabled: true,
                realtime: protection.realtime.is_some(),
                behavior: protection.process_monitor.is_some(),
                ransomware_guard: protection.ransomware_guard.is_some(),
                usb: protection.usb_guard.is_some(),
                watched_paths: protection
                    .realtime
                    .as_ref()
                    .map(|r| {
                        r.watched_paths()
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect()
                    })
                    .unwrap_or_default(),
            },
        }
    }

    pub fn start_protection(&self, app: &AppHandle) -> Result<ProtectionStatus> {
        if lock(&self.protection).is_some() {
            return Ok(self.protection_status());
        }
        let settings = self.settings();
        let engine = self.engine()?;

        let threat_app = app.clone();
        let on_threat: ThreatCallback = Arc::new(move |threat: &ThreatRecord| {
            let _ = threat_app.emit("threat-detected", threat);
        });
        let responder = Arc::new(self.ctx.responder(&settings));
        let realtime = RealtimeMonitor::start(
            &settings.effective_realtime_paths(),
            self.ctx.exclusions(&settings),
            engine.clone(),
            responder.clone(),
            on_threat.clone(),
        )
        .map_err(|err| tracing::warn!("real-time protection unavailable: {err:#}"))
        .ok();

        let alert_app = app.clone();
        let on_alert: AlertCallback = Arc::new(move |alert: &BehaviorAlert| {
            let _ = alert_app.emit("behavior-alert", alert);
        });
        let process_monitor = if settings.behavior_monitoring {
            ProcessMonitor::start(
                Some(engine.clone()),
                Some(self.ctx.db.clone()),
                BlockPolicy {
                    known_threats: settings.action_on_malicious == ThreatAction::Quarantine,
                    behavior: settings.behavior_block,
                },
                on_alert.clone(),
            )
            .map_err(|err| tracing::warn!("behavior monitoring unavailable: {err:#}"))
            .ok()
        } else {
            None
        };
        let ransomware_guard = if settings.ransomware_guard {
            RansomwareGuard::start(
                RansomwareGuardConfig::default(),
                Some(self.ctx.db.clone()),
                on_alert,
            )
            .map_err(|err| tracing::warn!("ransomware guard unavailable: {err:#}"))
            .ok()
        } else {
            None
        };

        let usb_guard = if settings.usb_scan_on_connect {
            let usb_app = app.clone();
            let on_usb: UsbEventCallback = Arc::new(move |event: &UsbEvent| {
                crate::background::usb_event(&usb_app, event);
            });
            UsbGuard::start(
                engine.clone(),
                self.ctx.db.clone(),
                responder,
                self.ctx.exclusions(&settings),
                settings.scan_threads,
                on_usb,
                on_threat,
            )
            .map_err(|err| tracing::warn!("USB protection unavailable: {err:#}"))
            .ok()
        } else {
            None
        };

        if realtime.is_none()
            && process_monitor.is_none()
            && ransomware_guard.is_none()
            && usb_guard.is_none()
        {
            bail!("no protection service could be started (see the log for details)");
        }
        *lock(&self.protection) = Some(Protection {
            realtime,
            process_monitor,
            ransomware_guard,
            usb_guard,
        });
        Ok(self.protection_status())
    }

    pub fn stop_protection(&self) {
        // Take the services out first so they are dropped (joined) without holding the lock.
        let protection = lock(&self.protection).take();
        drop(protection);
    }
}

/// Runs once at startup on a background thread.
pub fn warm_up(app: &AppHandle) {
    let state = app.state::<AppState>();
    match state.engine() {
        Ok(engine) => {
            let _ = app.emit("engine-ready", engine.info());
            if state.settings().realtime_on_startup {
                if let Err(err) = state.start_protection(app) {
                    tracing::warn!("{err:#}");
                }
                crate::background::protection_changed(app, &state.protection_status());
            }
        }
        Err(err) => {
            tracing::error!("failed to load scan engine: {err:#}");
            let _ = app.emit("engine-error", format!("{err:#}"));
        }
    }
}
