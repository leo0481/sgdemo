mod service;

use service::{Service, ORIGIN};
use std::{sync::Arc, thread};
use tauri::{webview::PageLoadEvent, Manager, RunEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(Arc::new(Service::default()))
        .on_page_load(|view, page| {
            // A retry reloads the bundled page. Never run the launcher on daemon navigation.
            let url = page.url();
            let local = url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost");
            if view.label() != "main" || !local || !matches!(page.event(), PageLoadEvent::Finished) {
                return;
            }
            let service = view.state::<Arc<Service>>().inner().clone();
            let resources = view.path().resource_dir().ok();
            let view = view.clone();
            thread::spawn(move || {
                let result = service.ensure_ready(resources.as_deref()).and_then(|()| {
                    view.navigate(ORIGIN.parse().expect("valid loopback URL"))
                        .map_err(|_| "服务已启动，但无法打开保护总览。")
                });
                if let Err(message) = result {
                    let _ = view.eval(format!("window.showProblem({})", serde_json::json!(message)));
                }
            });
        })
        .build(tauri::generate_context!())
        .expect("无法启动 SpecGraph 安全守护")
        .run(|app, event| {
            if matches!(event, RunEvent::Exit) {
                app.state::<Arc<Service>>().shutdown();
            }
        });
}
