use super::trim_idle_process_memory;

#[test]
fn trim_idle_process_memory_does_not_panic() {
    trim_idle_process_memory();
}

// The dispatcher lock belongs to Wry. A mock Rust event listener cannot
// reproduce the synchronous script evaluation that caused the tray freeze.
#[cfg(windows)]
#[test]
#[ignore = "opens an isolated WebView2 window on an interactive Windows desktop"]
fn webview_listener_receives_hide_and_restore_without_deadlock() {
    use std::{sync::mpsc, time::Duration};
    use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

    let (tx, rx) = mpsc::channel();
    let ui = std::thread::spawn(move || {
        let data = tempfile::tempdir().unwrap();
        let webview_dir = data.path().join("webview");
        let mut context = crate::create_app_context();
        context.config_mut().app.windows.clear();
        context.config_mut().build.dev_url = None;
        let app = tauri::Builder::default()
            .any_thread()
            .setup(move |app| {
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .data_directory(webview_dir)
                    .inner_size(320., 160.)
                    .on_web_resource_request(|_, response| {
                        *response.status_mut() = tauri::http::StatusCode::OK;
                        response.headers_mut().insert("content-type", "text/html".parse().unwrap());
                        *response.body_mut() = std::borrow::Cow::Borrowed(b"<!doctype html><title>Visibility test</title>");
                    })
                    .initialization_script(r#"
                      window.addEventListener('DOMContentLoaded', async () => {
                        const api = window.__TAURI_INTERNALS__;
                        await api.invoke('plugin:event|listen', {
                          event: 'main-window-content-visibility',
                          target: {kind: 'WebviewWindow', label: 'main'},
                          handler: api.transformCallback(e => api.invoke(e.payload ? 'shown' : 'hidden'))
                        });
                        await api.invoke('begin');
                      }, {once: true});
                    "#)
                    .build()?;
                Ok(())
            })
            .invoke_handler(crate::ipc_guard::guard(move |invoke| {
                let window = invoke.message.webview();
                let app = window.app_handle();
                match invoke.message.command() {
                    "begin" => {
                        let main = app.get_webview_window("main").unwrap();
                        app.run_on_main_thread(move || {
                            main.hide().unwrap();
                            super::sync_main_webview_memory_target(main.app_handle());
                            main.show().unwrap();
                            super::sync_main_webview_memory_target(main.app_handle());
                        }).unwrap();
                    }
                    "hidden" => tx.send(false).unwrap(),
                    "shown" => {
                        tx.send(true).unwrap();
                        app.exit(0);
                    }
                    _ => return false,
                }
                invoke.resolver.resolve(());
                true
            }))
            .build(context)
            .unwrap();
        app.run_return(|_, _| {})
    });
    for expected in [false, true] {
        assert_eq!(rx.recv_timeout(Duration::from_secs(15)), Ok(expected));
    }
    assert_eq!(ui.join().unwrap(), 0);
}

#[cfg(target_os = "windows")]
#[test]
fn commit_pressure_pauses_and_requires_headroom_to_resume() {
    use super::pause_for_commit;

    let mib = 1024 * 1024;
    assert!(pause_for_commit(0, false));
    assert!(pause_for_commit(255 * mib, false));
    assert!(!pause_for_commit(256 * mib, false));
    assert!(pause_for_commit(300 * mib, true));
    assert!(!pause_for_commit(512 * mib, true));
}
