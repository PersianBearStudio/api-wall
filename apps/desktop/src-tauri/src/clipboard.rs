//! Clipboard handling.
//!
//! Copying is the one deliberate egress for a credential, so it is bounded: the value is cleared
//! after a TTL, but only if the clipboard still holds exactly what we put there.
//!
//! The backend is Tauri's clipboard plugin rather than a platform-specific crate, so the same
//! Rust-side code path serves Linux, Windows and Android. The value therefore never has to pass
//! through the interface. Writing through `write_secret` asks the platform to keep the value out
//! of clipboard history: on Windows it sets the clipboard-exclusion formats (history and cloud
//! sync), on Linux/macOS it sets the clipboard-manager history hint, and on Android the clip is
//! marked sensitive.
//!
//! Limits, stated rather than hidden: any process that can read the clipboard can read it while
//! it is populated, and Android refuses clipboard writes from a background app. A TTL bounds the
//! window; it does not close it.

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, Runtime};
use tauri_plugin_clipboard_manager::ClipboardExt;
use zeroize::Zeroizing;

/// What we last placed on the clipboard, as a digest, so the TTL clear can verify before
/// overwriting somebody else's content.
#[derive(Clone, Default)]
pub struct ClipboardGuard {
    last: Arc<Mutex<Option<[u8; 32]>>>,
}

fn digest(text: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    h.finalize().into()
}

impl ClipboardGuard {
    /// Copy a secret and schedule its removal. Returns the moment it will be cleared.
    pub fn copy<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        value: &[u8],
        ttl_seconds: u64,
    ) -> Result<i64, String> {
        let text = Zeroizing::new(
            String::from_utf8(value.to_vec()).map_err(|_| "the value is not text".to_string())?,
        );
        app.clipboard()
            .write_secret(text.to_string())
            .map_err(|e| format!("could not write to the clipboard: {}", redact(&e)))?;

        let cleared_at = apiwall_core::now_millis() + (ttl_seconds as i64 * 1000);
        let marker = digest(&text);
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(marker);

        let guard = self.clone();
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl_seconds)).await;
            guard.clear_if_unchanged(&handle, marker);
        });
        Ok(cleared_at)
    }

    fn clear_if_unchanged<R: Runtime>(&self, app: &AppHandle<R>, marker: [u8; 32]) {
        {
            let current = self.last.lock().unwrap_or_else(|e| e.into_inner());
            if *current != Some(marker) {
                // Something else replaced our value; leave it alone.
                return;
            }
        }
        // Reading can fail on a platform that restricts background clipboard access; in that
        // case we clear the marker and stop, rather than looping or overwriting blind.
        let existing = match app.clipboard().read_text() {
            Ok(text) => text,
            Err(_) => {
                *self.last.lock().unwrap_or_else(|e| e.into_inner()) = None;
                return;
            }
        };
        if digest(&existing) == marker {
            let _ = app.clipboard().clear();
        }
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Clipboard errors are platform text; they never contain the value, but the type is kept
/// explicit so a future change cannot start forwarding the payload.
fn redact(error: &impl std::fmt::Display) -> String {
    let text = error.to_string();
    if text.len() > 200 {
        format!("{}…", &text[..200])
    } else {
        text
    }
}
