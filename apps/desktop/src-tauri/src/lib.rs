//! API Wall shell.
//!
//! The interface is the least trusted component in the system. Every command here is a thin
//! wrapper over `apiwall_app`, which owns the security policy: what may be revealed, when
//! reauthentication is required, and how a validation result maps to a status. No command
//! returns credential material; the only two paths by which a secret leaves Rust are the
//! clipboard and a push to the isolated secure surface.
//!
//! One source tree serves Linux, Windows and Android. The differences are confined to three
//! places, each behind a `desktop`/`mobile` gate so that the security-relevant code is shared:
//! how the main window is created, where the "secure surface" lives, and which clipboard and
//! process-hardening facilities exist.

pub mod clipboard;
pub mod commands;
pub mod dialog;
pub mod scheduler;
pub mod secure;
pub mod vault_lock;

use apiwall_app::App;
use std::sync::{Arc, RwLock};

/// Managed state. The application handle is swapped when a vault is opened or created, so it
/// lives behind an `RwLock<Option<Arc<App>>>` rather than being baked into the state type.
pub struct AppState {
    inner: RwLock<Option<Arc<App>>>,
}

impl AppState {
    pub fn empty() -> Self {
        AppState {
            inner: RwLock::new(None),
        }
    }

    pub fn set(&self, app: App) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(Arc::new(app));
    }

    pub fn get(&self) -> Result<Arc<App>, String> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| "no vault is open".to_string())
    }

    pub fn clear(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    pub fn is_open(&self) -> bool {
        self.inner.read().map(|g| g.is_some()).unwrap_or(false)
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "apiwall=info,tao=warn,wry=warn".into()),
        )
        .with_target(false)
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::empty())
        .manage(clipboard::ClipboardGuard::default())
        .manage(secure::SecureState::new())
        .manage(scheduler::Scheduler::new())
        .invoke_handler(tauri::generate_handler![
            commands::vault_open_path,
            commands::default_vault_path,
            commands::vault_info,
            commands::vault_lock,
            commands::vault_lock_info,
            commands::vault_close_blocking_process,
            commands::vault_change_password,
            commands::workspace_list,
            commands::workspace_create,
            commands::credential_list,
            commands::credential_get,
            commands::credential_create,
            commands::credential_update,
            commands::credential_delete,
            commands::credential_validate,
            commands::credential_history,
            commands::credential_usage,
            commands::secret_copy,
            commands::secret_reveal_begin,
            commands::provider_list,
            commands::provider_detect,
            commands::custom_profile_list,
            commands::custom_profile_create,
            commands::custom_profile_update,
            commands::custom_profile_delete,
            commands::audit_list,
            commands::audit_verify,
            commands::audit_checkpoint,
            commands::settings_get,
            commands::settings_set,
            commands::backup_create,
            commands::backup_restore,
            commands::import_preview,
            commands::import_apply,
            commands::password_strength,
            commands::app_environment,
            commands::secure_begin,
            commands::secure_current_mode,
            commands::secure_submit,
            commands::secure_change_password,
            commands::secure_close,
            dialog::pick_open_path,
            dialog::pick_save_path,
        ])
        .setup(|app| {
            #[cfg(desktop)]
            {
                // The main window is built in code rather than declared in configuration so
                // that the navigation allowlist and page-load diagnostics can be attached: a
                // WebView that silently fails to navigate is otherwise indistinguishable from
                // one that renders nothing.
                let window = tauri::WebviewWindowBuilder::new(
                    app,
                    "main",
                    tauri::WebviewUrl::default(),
                )
                .title("API Wall")
                .inner_size(1280.0, 820.0)
                .min_inner_size(960.0, 620.0)
                .center()
                .on_page_load(|webview, payload| {
                    let _ = webview;
                    tracing::info!(
                        url = %payload.url(),
                        event = ?payload.event(),
                        "webview page load"
                    );
                })
                .on_document_title_changed(|_window, title| {
                    // Observable proof that scripts are executing inside the WebView, which is
                    // the only way to tell from an environment without a console.
                    tracing::info!(title = %title, "the document set its title");
                })
                .on_navigation(|url| {
                    // The interface never navigates anywhere. Anything other than the
                    // application origin is refused rather than followed.
                    let allowed = url.scheme() == "tauri"
                        || url.host_str() == Some("tauri.localhost")
                        || url.host_str() == Some("localhost")
                        || url.scheme() == "http" && url.port() == Some(1420);
                    if !allowed {
                        tracing::warn!(url = %url, "refused an out-of-application navigation");
                    }
                    allowed
                })
                .build()?;
                tracing::info!(
                    url = %window.url().map(|u| u.to_string()).unwrap_or_default(),
                    "main window created"
                );
            }
            #[cfg(mobile)]
            {
                // On mobile the platform owns the single webview; it is declared in
                // `tauri.android.conf.json` and created before `setup` runs.
                let _ = app;
            }
            let scheduler_handle = app.handle().clone();
            tauri::async_runtime::spawn(scheduler::run(scheduler_handle));
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("API Wall failed to start");
}
