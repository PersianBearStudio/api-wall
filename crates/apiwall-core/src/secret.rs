//! Secret types.
//!
//! `SecretBytes` deliberately implements neither `Debug`, `Display`, `Serialize`, `Deserialize`,
//! nor `Clone`. That makes "return this secret to the frontend" a compile error rather than a
//! code-review question. It is one layer of the secret boundary (see ADR-0007), not the boundary
//! itself: it does nothing about a plain `String` that happens to hold a secret, which is why the
//! IPC layer also has a runtime marker test.

use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// An owned secret byte buffer that is zeroized on drop.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Build from a string that will be zeroized on drop.
    pub fn from_string(s: String) -> Self {
        Self(Zeroizing::new(s.into_bytes()))
    }

    /// The only way to read the bytes. The borrow cannot outlive the closure, which prevents
    /// accidental retention in a caller's long-lived state.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.0)
    }

    /// Read as UTF-8. Returns `None` for non-UTF-8 content (e.g. a binary secret field).
    pub fn expose_str<R>(&self, f: impl FnOnce(&str) -> R) -> Option<R> {
        std::str::from_utf8(&self.0).ok().map(f)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Trim ASCII whitespace, which is almost always a paste artefact for key-shaped fields.
    /// Callers decide whether to use this; the stored value is otherwise byte-exact.
    pub fn trimmed(bytes: &[u8]) -> Vec<u8> {
        let start = bytes
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(bytes.len());
        let end = bytes
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map(|i| i + 1)
            .unwrap_or(start);
        bytes[start..end].to_vec()
    }
}

impl From<&str> for SecretBytes {
    fn from(s: &str) -> Self {
        Self::new(s.as_bytes().to_vec())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // `Zeroizing` already zeroizes; this explicit call keeps the intent visible at the
        // definition site and documents that we do not rely on field-drop order.
        self.0.zeroize();
    }
}

/// A string that is safe to show to a user or write to a log.
///
/// Error variants take `Redacted` rather than `String` so that carrying a raw value into a
/// user-visible message requires a deliberate act. In debug builds, constructing a `Redacted`
/// from something that looks like a credential panics, which turns the mistake into a failing
/// test instead of a leak.
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted(String);

impl Redacted {
    pub fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        debug_assert!(
            !looks_like_secret(&message),
            "Redacted::new called with what appears to be credential material: {message}"
        );
        Self(message)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Redacted({})", self.0)
    }
}

impl From<&str> for Redacted {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl From<String> for Redacted {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

/// Cheap, deliberately conservative heuristic for "this looks like a credential".
///
/// Used only as a development-time tripwire. It is not a security control; the IPC boundary
/// test in `apiwall-app` is the actual enforcement.
pub fn looks_like_secret(s: &str) -> bool {
    const PREFIXES: [&str; 8] = [
        "sk-",
        "sk-proj-",
        "ghp_",
        "gho_",
        "github_pat_",
        "AKIA",
        "xoxb-",
        "eyJ",
    ];
    if PREFIXES.iter().any(|p| s.contains(p)) {
        return true;
    }
    // A long unbroken run of high-entropy alphabet characters.
    let mut run = 0usize;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
            run += 1;
            if run >= 32 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expose_is_scoped() {
        let s = SecretBytes::from("hunter2");
        assert_eq!(s.expose(|b| b.to_vec()), b"hunter2".to_vec());
        assert_eq!(s.expose_str(|t| t.len()), Some(7));
    }

    #[test]
    fn trimming_handles_paste_artefacts() {
        assert_eq!(SecretBytes::trimmed(b"  sk-abc\n"), b"sk-abc".to_vec());
        assert_eq!(SecretBytes::trimmed(b"sk-abc"), b"sk-abc".to_vec());
        assert_eq!(SecretBytes::trimmed(b"   "), Vec::<u8>::new());
    }

    #[test]
    fn redacted_shows_content_but_detects_credentials() {
        let r = Redacted::new("provider returned 401");
        assert_eq!(r.to_string(), "provider returned 401");
        assert_eq!(format!("{r:?}"), "Redacted(provider returned 401)");
    }

    #[test]
    #[should_panic(expected = "appears to be credential material")]
    fn redacted_rejects_obvious_secrets_in_debug() {
        let _ = Redacted::new(format!("key was {}", "sk-abcdefghijklmnopqrstuvwxyz012345"));
    }

    #[test]
    fn heuristic_catches_common_shapes() {
        assert!(looks_like_secret("ghp_abcdefghijklmnopqrstuvwxyz0123"));
        assert!(looks_like_secret(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!looks_like_secret("OpenAI account"));
        assert!(!looks_like_secret("insufficient permissions"));
    }
}
