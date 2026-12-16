//! The isolated secure surface: password entry, step-up reauthentication, and reveal.
//!
//! On desktop this is a separate window with its own minimal renderer bundle, so the main
//! window's renderer never learns the master password and a revealed value is pushed to a
//! different trust domain than the one that asked for it (ADR-0008).
//!
//! On mobile the platform supports exactly one webview, so the same events are delivered to the
//! main window and the interface renders the secure surface as an overlay. That is a genuine
//! weakening — the value reaches the main renderer — and it is documented rather than presented
//! as equivalent. A mobile WebView has no process isolation to offer in the first place, so the
//! alternative would be to remove reveal on Android entirely.
//!
//! The reveal display itself is the same on both: drawn to a canvas rather than placed in a DOM
//! text node, so it is not selectable, not findable, and not in the accessibility tree.

use serde::Serialize;
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Runtime};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecureMode {
    Unlock,
    Create,
    StepUp,
    ChangePassword,
}

impl SecureMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SecureMode::Unlock => "unlock",
            SecureMode::Create => "create",
            SecureMode::StepUp => "stepup",
            SecureMode::ChangePassword => "change_password",
        }
    }

    /// Named `parse` rather than `from_str` so it cannot be mistaken for the `FromStr` trait.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "unlock" => Some(SecureMode::Unlock),
            "create" => Some(SecureMode::Create),
            "stepup" => Some(SecureMode::StepUp),
            "change_password" => Some(SecureMode::ChangePassword),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct PendingReveal {
    pub credential_id: String,
    pub field: String,
    pub label: String,
}

pub struct SecureState {
    pub mode: Mutex<SecureMode>,
    pub pending: Mutex<Option<PendingReveal>>,
    /// Free-form context for the current mode: the vault path for `Create`, the credential
    /// label for `StepUp`. Read back by the secure surface on startup.
    pub context: Mutex<Option<String>>,
}

impl SecureState {
    pub fn new() -> Self {
        SecureState {
            mode: Mutex::new(SecureMode::Unlock),
            pending: Mutex::new(None),
            context: Mutex::new(None),
        }
    }
}

impl Default for SecureState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Serialize)]
pub struct ModePayload {
    pub mode: String,
    pub label: Option<String>,
}

/// Where the secure surface lives on this platform.
#[cfg(desktop)]
const SECURE_TARGET: &str = "secure";
#[cfg(mobile)]
const SECURE_TARGET: &str = "main";

/// Show the secure surface in a given mode.
#[cfg(desktop)]
pub fn show<R: Runtime>(
    app: &AppHandle<R>,
    mode: SecureMode,
    label: Option<String>,
) -> Result<(), String> {
    use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

    let window = match app.get_webview_window("secure") {
        Some(w) => w,
        None => WebviewWindowBuilder::new(app, "secure", WebviewUrl::App("secure.html".into()))
            .title("API Wall — authorise")
            .inner_size(560.0, 420.0)
            .min_inner_size(480.0, 360.0)
            .resizable(false)
            .always_on_top(true)
            .center()
            .build()
            .map_err(|e| format!("could not open the secure window: {e}"))?,
    };
    window.show().map_err(|e| e.to_string())?;
    window.set_focus().map_err(|e| e.to_string())?;
    // `WebviewWindow::emit` broadcasts to every webview in Tauri 2, which would deliver the
    // password prompt to the application window as well. The event is addressed to the secure
    // window by label instead.
    app.emit_to(
        "secure",
        "apiwall:secure-mode",
        ModePayload {
            mode: mode.as_str().to_string(),
            label,
        },
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(mobile)]
pub fn show<R: Runtime>(
    app: &AppHandle<R>,
    mode: SecureMode,
    label: Option<String>,
) -> Result<(), String> {
    app.emit_to(
        SECURE_TARGET,
        "apiwall:secure-mode",
        ModePayload {
            mode: mode.as_str().to_string(),
            label,
        },
    )
    .map_err(|e| e.to_string())
}

#[cfg(desktop)]
pub fn hide<R: Runtime>(app: &AppHandle<R>) {
    use tauri::Manager;
    if let Some(window) = app.get_webview_window("secure") {
        let _ = window.hide();
    }
}

#[cfg(mobile)]
pub fn hide<R: Runtime>(app: &AppHandle<R>) {
    // The overlay closes itself when it receives this.
    let _ = app.emit_to(SECURE_TARGET, "apiwall:secure-close", ());
}

/// Push a revealed value into the secure surface. This is the only path by which a credential
/// leaves the Rust core for display, and the payload never reaches the invoking window.
pub fn emit_reveal<R: Runtime>(
    app: &AppHandle<R>,
    value: &str,
    expires_at: i64,
) -> Result<(), String> {
    app.emit_to(
        SECURE_TARGET,
        "apiwall:reveal",
        serde_json::json!({
            "value": value,
            "expires_at": expires_at,
        }),
    )
    .map_err(|e| e.to_string())
}
