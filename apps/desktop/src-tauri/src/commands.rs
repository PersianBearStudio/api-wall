//! Tauri command surface.
//!
//! Every command returns either a view type that contains no credential material or a
//! redacted error string. The two secrets-bearing paths are `secret_copy` (clipboard, TTL
//! cleared) and `secret_reveal_begin` (pushed to the isolated window, never returned here).

use crate::clipboard::ClipboardGuard;
use crate::secure::{self, PendingReveal, SecureMode, SecureState};
use crate::AppState;
use apiwall_app::{
    backup_ops, import, App, CredentialInput, CredentialUpdate, Settings, ValidationOutcomeView,
    VaultInfo, WorkspaceView,
};
use apiwall_core::ApiWallError;
use apiwall_providers::NetworkPolicy;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

type CmdResult<T> = Result<T, String>;

fn err(e: ApiWallError) -> String {
    // `Display` is redacted by construction: no variant can carry a credential.
    e.to_string()
}

fn app(state: &State<'_, AppState>) -> CmdResult<std::sync::Arc<App>> {
    state.get()
}

#[derive(Serialize)]
pub struct Environment {
    pub version: String,
    pub platform: String,
    /// Mobile platforms have a single webview and no file browser, so the interface hides the
    /// path field and always uses the value below.
    pub mobile: bool,
    pub default_vault_path: String,
}

/// Where a new vault is created by default.
///
/// Desktop keeps it in the user's documents so it is easy to find and copy; mobile uses the
/// application's private data directory, which is the only location a sandboxed app may write
/// to without asking for a storage permission. On Windows the documents folder is a default
/// Controlled Folder Access protected location, where an unsigned build cannot create the
/// vault, so the default lives in the app's local data directory instead.
pub fn default_vault_file<R: Runtime>(app: &AppHandle<R>) -> String {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        if let Ok(dir) = app.path().app_data_dir() {
            return dir.join("apiwall.vault.db").to_string_lossy().to_string();
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(dir) = app.path().app_local_data_dir() {
            return dir.join("apiwall.vault.db").to_string_lossy().to_string();
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    let documents = std::path::Path::new(&home).join("Documents");
    let base = if documents.is_dir() {
        documents
    } else {
        std::path::PathBuf::from(&home)
    };
    base.join("apiwall.vault.db").to_string_lossy().to_string()
}

#[tauri::command]
pub fn app_environment(app_handle: AppHandle) -> Environment {
    // Logged so that a headless environment can prove the renderer mounted and the IPC bridge
    // is alive, which is otherwise impossible to observe without a display.
    tracing::info!("the interface requested the environment; the IPC bridge is live");
    Environment {
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
        mobile: cfg!(any(target_os = "android", target_os = "ios")),
        default_vault_path: default_vault_file(&app_handle),
    }
}

#[tauri::command]
pub fn default_vault_path(app_handle: AppHandle) -> String {
    default_vault_file(&app_handle)
}

// -- vault -----------------------------------------------------------------
#[tauri::command]
pub fn vault_open_path(state: State<'_, AppState>, path: String) -> CmdResult<VaultInfo> {
    let app = App::open(&path).map_err(err)?;
    let info = app.info().map_err(err)?;
    state.set(app);
    Ok(info)
}

#[tauri::command]
pub fn vault_info(state: State<'_, AppState>) -> CmdResult<VaultInfo> {
    app(&state)?.info().map_err(err)
}

/// Find the process holding a vault's advisory lock, if one exists. Used only to explain a
/// `vault_in_use` error and to offer closing another API Wall process; never mutates anything.
#[tauri::command]
pub fn vault_lock_info(path: String) -> Option<crate::vault_lock::LockHolder> {
    if path.trim().is_empty() {
        return None;
    }
    crate::vault_lock::find_holder(std::path::Path::new(&path))
}

/// Ask another API Wall process holding the vault lock to exit, then wait briefly for the lock
/// to be released. Any non-API-Wall holder is refused by the helper.
#[tauri::command]
pub async fn vault_close_blocking_process(path: String, pid: i64) -> CmdResult<()> {
    let vault = std::path::PathBuf::from(path);
    crate::vault_lock::close_holder(&vault, pid)?;
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if crate::vault_lock::find_holder(&vault).is_none() {
            return Ok(());
        }
    }
    Err("the blocking API Wall process did not exit".into())
}

#[tauri::command]
pub fn vault_lock(state: State<'_, AppState>, app_handle: AppHandle) -> CmdResult<()> {
    if let Ok(app) = state.get() {
        app.lock();
    }
    secure::hide(&app_handle);
    crate::scheduler::wake(&app_handle);
    Ok(())
}

#[tauri::command]
pub fn vault_change_password(
    state: State<'_, AppState>,
    current: String,
    next: String,
) -> CmdResult<()> {
    app(&state)?.change_password(&current, &next).map_err(err)
}

// -- workspaces ------------------------------------------------------------
#[tauri::command]
pub fn workspace_list(state: State<'_, AppState>) -> CmdResult<Vec<WorkspaceView>> {
    app(&state)?.list_workspaces().map_err(err)
}

#[tauri::command]
pub fn workspace_create(
    state: State<'_, AppState>,
    name: String,
    description: Option<String>,
) -> CmdResult<String> {
    app(&state)?
        .create_workspace(&name, description.as_deref())
        .map_err(err)
}

// -- credentials -----------------------------------------------------------
#[tauri::command]
pub fn credential_list(
    state: State<'_, AppState>,
    workspace_id: Option<String>,
    query: Option<String>,
) -> CmdResult<Vec<apiwall_app::CredentialView>> {
    app(&state)?
        .list_credentials(workspace_id.as_deref(), query.as_deref())
        .map_err(err)
}

#[tauri::command]
pub fn credential_get(
    state: State<'_, AppState>,
    id: String,
) -> CmdResult<apiwall_app::CredentialView> {
    app(&state)?.get_credential(&id).map_err(err)
}

#[tauri::command]
pub fn credential_create(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    input: CredentialInput,
) -> CmdResult<String> {
    let id = app(&state)?.create_credential(input).map_err(err)?;
    crate::scheduler::wake(&app_handle);
    Ok(id)
}

#[tauri::command]
pub fn credential_update(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    id: String,
    update: CredentialUpdate,
) -> CmdResult<()> {
    app(&state)?.update_credential(&id, update).map_err(err)?;
    crate::scheduler::wake(&app_handle);
    Ok(())
}

#[tauri::command]
pub fn credential_delete(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    id: String,
    purge: bool,
) -> CmdResult<()> {
    app(&state)?.delete_credential(&id, purge).map_err(err)?;
    crate::scheduler::wake(&app_handle);
    Ok(())
}

#[tauri::command]
pub async fn credential_validate(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    id: String,
) -> CmdResult<ValidationOutcomeView> {
    let app = app(&state)?;
    // Custom profiles carry their own stored network opt-in; the interface cannot widen the
    // policy of a built-in adapter.
    let policy = NetworkPolicy::default();
    // `Arc<App>` keeps the vault alive across the await without holding a lock.
    let result = app.validate_credential(&id, policy).await.map_err(err);
    crate::scheduler::wake(&app_handle);
    result
}

#[tauri::command]
pub fn credential_history(
    state: State<'_, AppState>,
    id: String,
) -> CmdResult<Vec<apiwall_storage::repo::monitoring::ValidationRun>> {
    app(&state)?.validation_history(&id, 25).map_err(err)
}

#[tauri::command]
pub fn credential_usage(
    state: State<'_, AppState>,
    id: String,
    limit: Option<i64>,
) -> CmdResult<Vec<apiwall_storage::repo::monitoring::UsagePoint>> {
    app(&state)?
        .credential_usage(&id, limit.unwrap_or(25))
        .map_err(err)
}

#[tauri::command]
pub fn provider_list(state: State<'_, AppState>) -> CmdResult<Vec<apiwall_app::ProviderView>> {
    app(&state)?.list_providers().map_err(err)
}

/// Offline service identification from a secret prefix, a base URL, or a label. Nothing leaves
/// the machine and only metadata is returned.
#[tauri::command]
pub fn provider_detect(
    secret: Option<String>,
    base_url: Option<String>,
    label: Option<String>,
) -> CmdResult<apiwall_providers::detect::Identification> {
    Ok(apiwall_providers::detect::identify(
        base_url.as_deref().unwrap_or(""),
        secret.as_deref(),
        label.as_deref(),
    ))
}

#[tauri::command]
pub fn custom_profile_list(
    state: State<'_, AppState>,
) -> CmdResult<Vec<apiwall_app::CustomProfileView>> {
    app(&state)?.list_custom_profiles().map_err(err)
}

#[tauri::command]
pub fn custom_profile_create(
    state: State<'_, AppState>,
    input: apiwall_app::CustomProfileInput,
) -> CmdResult<apiwall_app::CustomProfileView> {
    app(&state)?.create_custom_profile(input).map_err(err)
}

#[tauri::command]
pub fn custom_profile_update(
    state: State<'_, AppState>,
    input: apiwall_app::CustomProfileInput,
) -> CmdResult<apiwall_app::CustomProfileView> {
    app(&state)?.update_custom_profile(input).map_err(err)
}

#[tauri::command]
pub fn custom_profile_delete(
    state: State<'_, AppState>,
    workspace_id: String,
    id: String,
) -> CmdResult<()> {
    app(&state)?
        .delete_custom_profile(&workspace_id, &id)
        .map_err(err)
}

// -- secrets ---------------------------------------------------------------
#[derive(Serialize)]
pub struct CopyResult {
    pub copied: bool,
    pub clears_at: i64,
}

#[tauri::command]
pub fn secret_copy(
    state: State<'_, AppState>,
    guard: State<'_, ClipboardGuard>,
    app_handle: AppHandle,
    id: String,
    field: String,
    ttl_seconds: Option<u64>,
) -> CmdResult<CopyResult> {
    let app = app(&state)?;
    let ttl = ttl_seconds.unwrap_or(30).clamp(5, 300);
    let value = app
        .with_secret(&id, &field, |bytes| bytes.to_vec())
        .map_err(err)?;
    let zeroizing = zeroize::Zeroizing::new(value);
    let clears_at = guard.copy(&app_handle, &zeroizing, ttl)?;
    Ok(CopyResult {
        copied: true,
        clears_at,
    })
}

#[derive(Serialize)]
pub struct RevealBegin {
    pub needs_auth: bool,
    pub mode: String,
}

#[tauri::command]
pub async fn secret_reveal_begin(
    state: State<'_, AppState>,
    secure_state: State<'_, SecureState>,
    app_handle: AppHandle,
    id: String,
    field: String,
) -> CmdResult<RevealBegin> {
    if !secure::reveal_supported() {
        return Err("reveal is not available on this platform".into());
    }
    let app = app(&state)?;
    let settings = app.settings();
    if !settings.reveal_enabled {
        return Err("reveal is disabled in settings".into());
    }
    let label = app
        .get_credential(&id)
        .map(|v| format!("{} · {}", v.label, field))
        .unwrap_or_else(|_| field.clone());

    let authorized = app
        .reveal_window_until()
        .map(|until| until > apiwall_core::now_millis())
        .unwrap_or(false);

    if authorized {
        let secret = app.reveal(&id, &field).map_err(err)?;
        let expires = app
            .reveal_window_until()
            .unwrap_or(apiwall_core::now_millis());
        let text = secret
            .expose_str(|s| s.to_string())
            .ok_or_else(|| "the value is not text".to_string())?;
        secure::show(&app_handle, SecureMode::StepUp, Some(label))?;
        secure::emit_reveal(&app_handle, &text, expires)?;
        return Ok(RevealBegin {
            needs_auth: false,
            mode: "reveal".into(),
        });
    }

    // Remember what the user asked for, then collect the password in the secure window.
    *secure_state
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(PendingReveal {
        credential_id: id,
        field,
        label: label.clone(),
    });
    secure::show(&app_handle, SecureMode::StepUp, Some(label))?;
    Ok(RevealBegin {
        needs_auth: true,
        mode: "stepup".into(),
    })
}

// -- audit -----------------------------------------------------------------
#[tauri::command]
pub fn audit_list(
    state: State<'_, AppState>,
    limit: Option<i64>,
) -> CmdResult<Vec<apiwall_app::AuditView>> {
    app(&state)?.audit_log(limit.unwrap_or(100)).map_err(err)
}

#[tauri::command]
pub fn audit_verify(state: State<'_, AppState>) -> CmdResult<apiwall_app::AuditVerifyView> {
    app(&state)?.verify_audit().map_err(err)
}

#[tauri::command]
pub fn audit_checkpoint(state: State<'_, AppState>) -> CmdResult<String> {
    app(&state)?.export_audit_checkpoint().map_err(err)
}

// -- settings --------------------------------------------------------------
#[tauri::command]
pub fn settings_get(state: State<'_, AppState>) -> CmdResult<Settings> {
    Ok(app(&state)?.settings())
}

#[tauri::command]
pub fn settings_set(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    settings: Settings,
) -> CmdResult<Settings> {
    let saved = app(&state)?.update_settings(settings).map_err(err)?;
    crate::scheduler::wake(&app_handle);
    Ok(saved)
}

// -- backup and import -----------------------------------------------------
#[tauri::command]
pub fn backup_create(
    state: State<'_, AppState>,
    path: String,
    passphrase: String,
) -> CmdResult<apiwall_app::BackupSummary> {
    let app = app(&state)?;
    backup_ops::create(&app, std::path::Path::new(&path), &passphrase).map_err(err)
}

#[tauri::command]
pub fn backup_restore(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    backup_path: String,
    target_path: String,
    backup_passphrase: String,
    new_password: String,
) -> CmdResult<VaultInfo> {
    let app = backup_ops::restore(
        std::path::Path::new(&backup_path),
        std::path::Path::new(&target_path),
        &backup_passphrase,
        &new_password,
    )
    .map_err(err)?;
    let info = app.info().map_err(err)?;
    state.set(app);
    crate::scheduler::wake(&app_handle);
    Ok(info)
}

#[tauri::command]
pub fn import_preview(path: String) -> CmdResult<apiwall_app::ImportPreview> {
    let items = import::parse(std::path::Path::new(&path)).map_err(err)?;
    let detected = items.first().and_then(|i| i.provider_hint.clone());
    Ok(apiwall_app::ImportPreview {
        items: import::mask(&items),
        detected_provider: detected,
    })
}

#[derive(Serialize)]
pub struct ImportApplied {
    pub imported: usize,
    pub skipped: usize,
}

#[tauri::command]
pub fn import_apply(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    path: String,
    workspace_id: String,
) -> CmdResult<ImportApplied> {
    let app = app(&state)?;
    let items = import::parse(std::path::Path::new(&path)).map_err(err)?;
    let mut imported = 0;
    let mut skipped = 0;
    for item in items {
        let provider = import::resolve_provider(&item).unwrap_or_default();
        if provider.is_empty() {
            tracing::info!(
                item = %item.label,
                hint = item.provider_hint.as_deref().unwrap_or("none"),
                "import: no provider detected; storing the key without one"
            );
        }
        let input = CredentialInput {
            workspace_id: workspace_id.clone(),
            provider_id: provider,
            kind: "api_key".into(),
            label: item.label.clone(),
            description: None,
            environment: Some("imported".into()),
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: item
                .fields
                .into_iter()
                .map(|(name, value)| apiwall_app::FieldInput { name, value })
                .collect(),
            tags: vec![],
        };
        match app.create_credential(input) {
            Ok(_) => imported += 1,
            Err(e) => {
                tracing::warn!("import skipped an item: {e}");
                skipped += 1;
            }
        }
    }
    if imported > 0 {
        crate::scheduler::wake(&app_handle);
    }
    Ok(ImportApplied { imported, skipped })
}

#[tauri::command]
pub fn password_strength(candidate: String) -> CmdResult<apiwall_app::password::Strength> {
    Ok(App::password_strength(&candidate))
}

// -- secure window ---------------------------------------------------------
#[derive(Serialize)]
pub struct SecureOutcome {
    pub mode: String,
    pub unlocked: bool,
    pub revealed: bool,
    pub message: String,
}

// Async so the secure window is built from the Tauri runtime, not from inside the WebView2
// IPC callback. A synchronous command runs on the UI thread, and wry's WebView2 controller
// creation pumps a nested message loop; doing that inside a WebView2 callback deadlocks on
// Windows and leaves the native window blank.
#[tauri::command]
pub async fn secure_begin(
    secure_state: State<'_, SecureState>,
    app_handle: AppHandle,
    mode: String,
    path: Option<String>,
) -> CmdResult<()> {
    let parsed = SecureMode::parse(&mode).ok_or_else(|| "unknown secure mode".to_string())?;
    if parsed == SecureMode::StepUp && !secure::reveal_supported() {
        return Err("reveal is not available on this platform".into());
    }
    *secure_state.mode.lock().unwrap_or_else(|e| e.into_inner()) = parsed.clone();
    *secure_state
        .context
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = path.clone();
    let label = path;
    secure::show(&app_handle, parsed, label)
}

#[tauri::command]
pub async fn secure_submit(
    state: State<'_, AppState>,
    secure_state: State<'_, SecureState>,
    app_handle: AppHandle,
    mode: String,
    password: String,
    path: Option<String>,
) -> CmdResult<SecureOutcome> {
    let parsed = SecureMode::parse(&mode).ok_or_else(|| "unknown secure mode".to_string())?;
    match parsed {
        SecureMode::Create => {
            let target = path.ok_or_else(|| "a vault path is required".to_string())?;
            let app = App::create(&target, &password).map_err(err)?;
            let info = app.info().map_err(err)?;
            state.set(app);
            secure::hide(&app_handle);
            crate::scheduler::wake(&app_handle);
            let _ = app_handle.emit("apiwall:unlocked", info);
            Ok(SecureOutcome {
                mode: "create".into(),
                unlocked: true,
                revealed: false,
                message: "vault created".into(),
            })
        }
        SecureMode::Unlock => {
            let app = state.get().map_err(|_| "no vault is open".to_string())?;
            let info = app.unlock(&password).map_err(err)?;
            secure::hide(&app_handle);
            crate::scheduler::wake(&app_handle);
            let _ = app_handle.emit("apiwall:unlocked", info);
            Ok(SecureOutcome {
                mode: "unlock".into(),
                unlocked: true,
                revealed: false,
                message: "unlocked".into(),
            })
        }
        // Changing the password is handled by `secure_change_password`, which needs two
        // fields; reaching this arm would mean an interface bug.
        SecureMode::ChangePassword => Err("use the change password form".into()),
        SecureMode::StepUp => {
            if !secure::reveal_supported() {
                return Err("reveal is not available on this platform".into());
            }
            let app = state.get().map_err(|_| "no vault is open".to_string())?;
            let until = app.authenticate_step_up(&password).map_err(err)?;
            let pending = secure_state
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            let mut revealed = false;
            if let Some(request) = pending {
                let secret = app
                    .reveal(&request.credential_id, &request.field)
                    .map_err(err)?;
                let text = secret
                    .expose_str(|s| s.to_string())
                    .ok_or_else(|| "the value is not text".to_string())?;
                secure::emit_reveal(&app_handle, &text, until)?;
                revealed = true;
            }
            let _ = app_handle.emit("apiwall:auth-changed", until);
            Ok(SecureOutcome {
                mode: "stepup".into(),
                unlocked: true,
                revealed,
                message: if revealed {
                    "authorised; the value is shown for a limited time".into()
                } else {
                    "authorised".into()
                },
            })
        }
    }
}

/// Changing the master password also goes through the isolated window, so the password is
/// never typed into the main renderer.
#[tauri::command]
pub fn secure_change_password(
    state: State<'_, AppState>,
    app_handle: AppHandle,
    current: String,
    next: String,
) -> CmdResult<SecureOutcome> {
    let app = state.get().map_err(|_| "no vault is open".to_string())?;
    app.change_password(&current, &next).map_err(err)?;
    secure::hide(&app_handle);
    Ok(SecureOutcome {
        mode: "change_password".into(),
        unlocked: true,
        revealed: false,
        message: "master password changed".into(),
    })
}

/// The secure window asks for its mode instead of relying on a pushed event.
///
/// The push raced the window's own script load: the event was emitted immediately after the
/// webview was created, so it could arrive before the listener existed and the form would render
/// in the wrong mode. Pulling on startup removes the race entirely.
#[tauri::command]
pub fn secure_current_mode(secure_state: State<'_, SecureState>) -> CmdResult<SecureModePayload> {
    let mode = secure_state
        .mode
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let pending_label = secure_state
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|p| p.label.clone());
    let context = secure_state
        .context
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Ok(SecureModePayload {
        mode: mode.as_str().to_string(),
        label: pending_label.or(context),
    })
}

#[derive(Serialize)]
pub struct SecureModePayload {
    pub mode: String,
    pub label: Option<String>,
}

#[tauri::command]
pub fn secure_close(app_handle: AppHandle, secure_state: State<'_, SecureState>) -> CmdResult<()> {
    *secure_state
        .pending
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    secure::hide(&app_handle);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_detect_command_is_offline_and_ranked() {
        let found = provider_detect(None, Some("https://api.deepseek.com".into()), None).unwrap();
        assert_eq!(found.best().unwrap().service_id, "deepseek");
        let found = provider_detect(Some("sk-ant-api03-xyz".into()), None, None).unwrap();
        assert_eq!(found.best().unwrap().service_id, "anthropic");
        assert!(provider_detect(None, None, Some("my key".into()))
            .unwrap()
            .is_unknown());
    }

    #[test]
    fn vault_lock_info_without_a_path_reports_nothing() {
        assert!(vault_lock_info(String::new()).is_none());
    }
}
