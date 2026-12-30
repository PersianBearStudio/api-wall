//! The isolated secure surface: password entry, step-up reauthentication, and reveal.
//!
//! On desktop this is a separate window with its own minimal renderer bundle, so the main
//! window's renderer never learns the master password and a revealed value is pushed to a
//! different trust domain than the one that asked for it (ADR-0008).
//!
//! On mobile the platform supports exactly one webview, so the secure surface is delivered to the
//! main window and the interface renders it as an overlay for password entry and password
//! changes only. Revealing a secret is disabled on mobile: there is no second trust domain to
//! hold a revealed value, and keeping it in the main renderer would undo the isolation that is
//! the point of reveal. The desktop window remains the only place a revealed value is shown.
//!
//! The reveal display itself is drawn to a canvas rather than placed in a DOM text node, so it
//! is not selectable, not findable, and not in the accessibility tree.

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
    use tauri::webview::PageLoadEvent;
    use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

    let existing = app.get_webview_window("secure");
    let created = existing.is_none();
    let window = match existing {
        Some(w) => w,
        None => WebviewWindowBuilder::new(app, "secure", WebviewUrl::App("secure.html".into()))
            .title("API Wall — authorise")
            .inner_size(560.0, 420.0)
            .min_inner_size(480.0, 360.0)
            .resizable(false)
            .always_on_top(true)
            .center()
            // Stay hidden until the secure page has painted, so a slow or failed load never
            // shows an empty white window.
            .visible(false)
            .on_page_load(|window, payload| {
                tracing::info!(
                    url = %payload.url(),
                    event = ?payload.event(),
                    "secure webview page load"
                );
                if matches!(payload.event(), PageLoadEvent::Finished) {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            })
            .build()
            .map_err(|e| format!("could not open the secure window: {e}"))?,
    };
    if !created {
        let _ = window.unminimize();
        window.show().map_err(|e| e.to_string())?;
        window.set_focus().map_err(|e| e.to_string())?;
    }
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

/// Whether this build has a second trust domain that can display a revealed value. Desktop
/// opens a separate secure window; mobile has a single webview, so reveal is unavailable there.
pub fn reveal_supported() -> bool {
    cfg!(desktop)
}

/// Push a revealed value into the desktop secure window. This is the only path by which a
/// credential leaves the Rust core for display, and the payload never reaches the invoking
/// window. On mobile this is refused rather than delivered to the main renderer.
#[cfg(desktop)]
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

#[cfg(mobile)]
pub fn emit_reveal<R: Runtime>(
    _app: &AppHandle<R>,
    _value: &str,
    _expires_at: i64,
) -> Result<(), String> {
    Err("reveal is not available on this platform".to_string())
}
