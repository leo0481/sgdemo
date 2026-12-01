//! Thin desktop shell: one window that shows the monitor daemon's UI (`sgdemo web` serves it).
//!
//! The daemon owns everything (hooks, sessions, SSE, the built React app); this crate only gives it a
//! native window, dock icon and menu bar. The daemon URL is set in `tauri.conf.json` and can be
//! overridden at build time with `TAURI_CONFIG` (see README).

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running sgdemo");
}
