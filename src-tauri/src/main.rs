//! OpenAV desktop application (Tauri). All logic lives in the `openav` library;
//! this crate only exposes it to the web frontend in `../frontend`.

// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod background;
mod commands;
mod state;

use tauri::Manager;

fn main() {
    let app = tauri::Builder::default()
        // Must be registered first: a second launch hands over to the running copy and exits
        // before anything else starts, so protection services never run twice.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            background::on_second_launch(app, &args);
        }))
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .app_name("OpenAV")
                .args([background::BACKGROUND_ARG])
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let resource_hint = app.path().resource_dir().ok();
            let ctx = openav::AppContext::open(resource_hint)?;
            if let Err(err) = openav::utils::logger::init_file(&ctx.paths.logs_dir()) {
                eprintln!("logging disabled: {err:#}");
            }
            let state = state::AppState::new(ctx);
            let settings = state.settings();
            app.manage(state);

            let handle = app.handle().clone();
            if let Err(err) = background::create_tray(&handle) {
                // Without a tray icon a hidden window could not be reopened, so closing the
                // window must quit instead of hiding.
                tracing::warn!("{err:#}; closing the window will quit OpenAV");
                app.state::<state::AppState>().mark_tray_unavailable();
            }
            if let Err(err) =
                background::apply_start_with_system(&handle, settings.start_with_system)
            {
                tracing::warn!("{err:#}");
            }

            // The window starts hidden (see tauri.conf.json) so an autostart launch stays in
            // the tray; every other launch shows it.
            let args: Vec<String> = std::env::args().collect();
            if !background::launched_in_background(&args) {
                background::show_main_window(&handle);
            }

            // Compile signatures and start protection without blocking the window.
            tauri::async_runtime::spawn_blocking(move || state::warm_up(&handle));
            Ok(())
        })
        .on_window_event(background::on_window_event)
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard,
            commands::start_scan,
            commands::cancel_scan,
            commands::list_quarantine,
            commands::quarantine_file,
            commands::restore_quarantine,
            commands::delete_quarantine,
            commands::get_history,
            commands::get_detections,
            commands::get_alerts,
            commands::get_settings,
            commands::save_settings,
            commands::set_boost_mode,
            commands::set_protection,
            commands::update_signatures,
            commands::check_app_update,
            commands::report_detection,
            commands::allow_hash,
            commands::scan_persistence,
            commands::remove_persistence,
            commands::check_hosts,
            commands::repair_hosts,
            commands::run_self_test,
            commands::get_usb_block,
            commands::set_usb_block,
            commands::open_project_page,
        ])
        .build(tauri::generate_context!())
        .expect("error while starting OpenAV");

    app.run(|_app, _event| {
        // macOS: clicking the Dock icon while the window is hidden shows it again.
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _event {
            background::show_main_window(_app);
        }
    });
}
