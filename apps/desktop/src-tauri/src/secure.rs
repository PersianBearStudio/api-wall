//! The isolated secure window.
//!
//! One window with its own minimal renderer bundle serves three jobs: collecting the master
//! password, reauthenticating before a reveal, and displaying a revealed value. Keeping it
//! separate from the main window is the point: the main renderer never learns the master
//! password, and a revealed value is pushed to a different trust domain than the one that
//! asked for it (ADR-0008).
//!
//! The reveal display is deliberately limited: the value goes to a canvas, not to a DOM text
//! node, so it is not selectable, not findable, and not in the accessibility tree. That reduces
//! egress; it does not remove the value from that renderer's memory, which is why the window is
//! TTL-bound and hidden on blur.

use serde::Serialize;
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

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
    pub last_reveal_at: Mutex<Option<i64>>,
    /// Free-form context for the current mode: the vault path for `Create`, the credential
    /// label for `StepUp`. Read back by the window on startup.
    pub context: Mutex<Option<String>>,
}

impl SecureState {
    pub fn new() -> Self {
        SecureState {
            mode: Mutex::new(SecureMode::Unlock),
            pending: Mutex::new(None),
            last_reveal_at: Mutex::new(None),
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

/// Show the secure window in a given mode.
pub fn show(app: &AppHandle, mode: SecureMode, label: Option<String>) -> Result<(), String> {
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
    window
        .emit(
            "apiwall:secure-mode",
            ModePayload {
                mode: mode.as_str().to_string(),
                label,
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn hide(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("secure") {
        let _ = window.hide();
    }
}

/// Push a revealed value into the secure window. This is the only path by which a credential
/// leaves the Rust core for display, and the payload never reaches the invoking window.
pub fn emit_reveal(app: &AppHandle, value: &str, expires_at: i64) -> Result<(), String> {
    let window = app
        .get_webview_window("secure")
        .ok_or_else(|| "the secure window is not open".to_string())?;
    window
        .emit(
            "apiwall:reveal",
            serde_json::json!({
                "value": value,
                "expires_at": expires_at,
            }),
        )
        .map_err(|e| e.to_string())
}
