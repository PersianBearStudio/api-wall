//! Clipboard handling.
//!
//! Copying is the one deliberate egress for a credential, so it is bounded: the value is
//! cleared after a TTL, but only if the clipboard still holds exactly what we put there.
//!
//! Limits, stated rather than hidden: any process in the session can read the clipboard while
//! it is populated; X11 and Wayland both allow it. A TTL bounds the window, it does not close
//! it. Windows clipboard history and cloud sync are excluded by setting the OS exclusion
//! formats in a later milestone; that path cannot be tested on Linux and is not claimed here.

use std::sync::{Arc, Mutex};
use std::time::Duration;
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
    /// Copy a secret and schedule its removal. Returns when the value will be cleared.
    pub fn copy(&self, value: &[u8], ttl_seconds: u64) -> Result<i64, String> {
        let text = Zeroizing::new(
            String::from_utf8(value.to_vec()).map_err(|_| "the value is not text".to_string())?,
        );
        let mut clipboard =
            arboard::Clipboard::new().map_err(|e| format!("clipboard unavailable: {e}"))?;
        clipboard
            .set_text(text.to_string())
            .map_err(|e| format!("could not write to the clipboard: {e}"))?;

        let cleared_at = apiwall_core::now_millis() + (ttl_seconds as i64 * 1000);
        let marker = digest(&text);
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(marker);

        let guard = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(ttl_seconds)).await;
            guard.clear_if_unchanged(marker);
        });
        Ok(cleared_at)
    }

    fn clear_if_unchanged(&self, marker: [u8; 32]) {
        let current = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if *current != Some(marker) {
            // Something else replaced our value; leave it alone.
            return;
        }
        drop(current);
        if let Ok(mut clipboard) = arboard::Clipboard::new() {
            if let Ok(existing) = clipboard.get_text() {
                if digest(&existing) == marker {
                    let _ = clipboard.set_text(String::new());
                }
            }
        }
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}
