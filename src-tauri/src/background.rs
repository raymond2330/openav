//! Running in the background, the way antivirus software is expected to behave:
//!
//! * **Start with the computer** — OpenAV registers itself to start (hidden, with the
//!   [`BACKGROUND_ARG`] argument) when the user signs in to their computer: a `Run`
//!   registry value on Windows, an XDG autostart entry on Linux and a LaunchAgent on macOS.
//!   This is per user and needs no administrator rights. The NSIS uninstaller removes the
//!   Windows entry.
//! * **System tray** — an icon shows whether protection is on and lets the user open or quit
//!   OpenAV.
//! * **Close to tray** — closing the window hides it; protection keeps running until the
//!   user picks *Quit* in the tray menu (unless `run_in_background` is turned off).
//!
//! Limitation: this starts OpenAV when a user signs in, not before. Protection that runs
//! before anyone signs in needs a system service; see docs/architecture.md.

use anyhow::{Context, Result};
use openav::scanner::usb_guard::{UsbEvent, UsbStage};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Window, WindowEvent};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_notification::NotificationExt;

use crate::state::{AppState, ProtectionStatus};

/// Command-line argument used by the autostart entry: start hidden in the tray.
pub const BACKGROUND_ARG: &str = "--background";

const MAIN_WINDOW: &str = "main";
const TRAY_ID: &str = "openav-tray";
const MENU_OPEN: &str = "open";
const MENU_QUIT: &str = "quit";

/// True when OpenAV was launched by the autostart entry.
pub fn launched_in_background(args: &[String]) -> bool {
    args.iter().any(|arg| arg == BACKGROUND_ARG)
}

/// Shows, restores and focuses the main window.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Called when OpenAV is launched while it is already running.
pub fn on_second_launch(app: &AppHandle, args: &[String]) {
    // A second autostart launch (for example a duplicate entry) should stay silent;
    // the user opening OpenAV from the Start menu or desktop should see the window.
    if !launched_in_background(args) {
        show_main_window(app);
    }
}

/// Creates the system tray icon and its menu.
pub fn create_tray(app: &AppHandle) -> Result<()> {
    let open_item = MenuItem::with_id(app, MENU_OPEN, "Open OpenAV", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT, "Quit OpenAV", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &separator, &quit_item])?;

    let mut tray = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(tray_tooltip(false))
        .menu(&menu)
        // Left click opens the window; the menu is on right click.
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            MENU_OPEN => show_main_window(app),
            MENU_QUIT => quit(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            // Click events are not delivered on Linux; the menu's "Open OpenAV" covers it.
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)
        .context("failed to create the system tray icon")?;
    Ok(())
}

fn tray_tooltip(protection_enabled: bool) -> &'static str {
    if protection_enabled {
        "OpenAV - protection is on"
    } else {
        "OpenAV - protection is off"
    }
}

/// Tells the window and the tray icon that protection was turned on or off.
pub fn protection_changed(app: &AppHandle, status: &ProtectionStatus) {
    let _ = app.emit("protection-changed", status);
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(tray_tooltip(status.enabled)));
    }
}

/// Shows a desktop notification (OpenAV usually runs hidden in the tray).
pub fn notify(app: &AppHandle, title: &str, body: &str) {
    if let Err(err) = app.notification().builder().title(title).body(body).show() {
        tracing::warn!("cannot show a notification: {err}");
    }
}

/// USB protection progress: forwarded to the window, and announced with notifications
/// when a drive is connected and when its scan ends.
pub fn usb_event(app: &AppHandle, event: &UsbEvent) {
    let _ = app.emit("usb-event", event);
    let drive = &event.drive;
    match event.stage {
        UsbStage::Connected => notify(
            app,
            "Scanning USB drive",
            &format!("OpenAV is checking {drive}. Wait for the result before opening files on it."),
        ),
        UsbStage::Finished => {
            let (title, body) = usb_result_message(event);
            notify(app, &title, &body);
        }
        UsbStage::Failed => notify(
            app,
            "USB drive scan failed",
            &format!(
                "{drive} could not be scanned: {}",
                event.error.as_deref().unwrap_or("unknown error")
            ),
        ),
        UsbStage::Scanning | UsbStage::Cancelled | UsbStage::Removed => {}
    }
}

fn usb_result_message(event: &UsbEvent) -> (String, String) {
    let drive = &event.drive;
    if event.threats_found > 0 {
        (
            format!("Threats found on {drive}"),
            format!(
                "{} threat(s) found in {} files. Open OpenAV for details.",
                event.threats_found, event.files_scanned
            ),
        )
    } else if !event.warnings.is_empty() {
        (
            format!("Warning: {drive} looks infected"),
            event.warnings.join(" "),
        )
    } else {
        (
            format!("{drive} is clean"),
            format!("No threats found in {} files.", event.files_scanned),
        )
    }
}

/// Window close: hide to the tray when running in the background, otherwise quit.
pub fn on_window_event(window: &Window, event: &WindowEvent) {
    let WindowEvent::CloseRequested { api, .. } = event else {
        return;
    };
    if window.label() != MAIN_WINDOW {
        return;
    }
    let app = window.app_handle();
    if app.state::<AppState>().hide_on_close() {
        api.prevent_close();
        let _ = window.hide();
    } else {
        quit(app);
    }
}

/// Stops protection cleanly and exits the app.
fn quit(app: &AppHandle) {
    app.state::<AppState>().stop_protection();
    app.exit(0);
}

/// Makes the operating system's autostart entry match the `start_with_system` setting.
///
/// Called at every start (which also repairs the entry if OpenAV was moved or updated to a
/// new folder) and whenever settings are saved. If the user disabled OpenAV in Task
/// Manager's *Startup apps*, Windows keeps honoring that choice even though the entry exists.
pub fn apply_start_with_system(app: &AppHandle, enabled: bool) -> Result<()> {
    if cfg!(debug_assertions) {
        // Development builds run from target/debug; registering that path would make a
        // developer's machine start a stale debug build at every sign-in.
        tracing::info!("debug build: not changing the start-with-computer registration");
        return Ok(());
    }
    let autostart = app.autolaunch();
    let result = if enabled {
        autostart.enable()
    } else {
        autostart.disable()
    };
    result.map_err(|err| anyhow::anyhow!("could not update the start-with-computer entry: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn detects_background_launch() {
        assert!(launched_in_background(&args(&[
            "openav-gui.exe",
            "--background"
        ])));
        assert!(!launched_in_background(&args(&["openav-gui.exe"])));
        assert!(!launched_in_background(&args(&[
            "openav-gui.exe",
            "--backgroundx"
        ])));
    }
}
