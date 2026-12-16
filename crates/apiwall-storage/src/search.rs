//! Blind token index over encrypted metadata.
//!
//! Exact-token search without decrypting anything: each token is normalised, keyed-Mac'd under
//! a per-workspace key, and looked up by MAC. An adversary holding only the database file
//! cannot mount a dictionary attack, because the MAC key descends from the workspace key.
//! What the index does leak is *equality and frequency*: identical tokens share a MAC, so an
//! unlocked session can see that two entries share a label. That trade-off is documented in
//! ADR-0006 and the threat model rather than hidden.

use apiwall_crypto::{Key, Keyring, Purpose};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of tokens indexed per value. Bounds both storage and the work an adversary
/// can force a search to perform.
pub const MAX_TOKENS: usize = 48;

/// Normalise a string for indexing: lowercase and trim. Deliberately conservative: it does not
/// strip zero-width characters, because doing so would silently merge distinct labels.
pub fn normalize(text: &str) -> String {
    text.trim().to_lowercase()
}

/// Split into searchable word tokens.
///
/// Deliberately does not emit a whole-string token: a query for one word would then require a
/// whole-string match that the index never contains, which is exactly the bug this comment
/// replaces. Prefix, substring, and phrase search are intentionally *not* indexed and run in
/// memory over decrypted metadata instead (see ADR-0006).
pub fn tokenize(text: &str) -> Vec<String> {
    let normalized = normalize(text);
    let mut out = Vec::new();
    if normalized.is_empty() {
        return out;
    }
    let mut current = String::new();
    for c in normalized.chars() {
        if c.is_alphanumeric() {
            current.push(c);
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out.sort();
    out.dedup();
    out.truncate(MAX_TOKENS);
    out
}

/// The per-workspace key used for token MACs and for secret fingerprints.
///
/// Derived through the same canonical-context machinery as data keys, with a deterministic
/// salt, so it is stable across restarts while still occupying a disjoint key space
/// (`Purpose::SearchToken` / `Purpose::Fingerprint`).
pub fn purpose_key(keyring: &Keyring, workspace_id: Uuid, purpose: Purpose) -> Option<Key> {
    keyring
        .derive_purpose_key(workspace_id, purpose, purpose.label())
        .ok()
}

/// `HMAC-SHA256(key, "tok:" || token)` truncated to 16 bytes.
pub fn token_mac(key: &Key, token: &str) -> [u8; 16] {
    key.expose(|kb| {
        let mut mac = HmacSha256::new_from_slice(&kb[..]).expect("HMAC accepts any key length");
        mac.update(b"tok:");
        mac.update(token.as_bytes());
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&out[..16]);
        arr
    })
}

/// `HMAC-SHA256(key, "fp:" || secret)` truncated to 16 bytes. Used for duplicate detection
/// without decrypting anything.
pub fn fingerprint_mac(key: &Key, secret: &[u8]) -> [u8; 16] {
    key.expose(|kb| {
        let mut mac = HmacSha256::new_from_slice(&kb[..]).expect("HMAC accepts any key length");
        mac.update(b"fp:");
        mac.update(secret);
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&out[..16]);
        arr
    })
}

/// Tokens for a value, ready to index.
pub fn index_tokens(keyring: &Keyring, workspace_id: Uuid, text: &str) -> Vec<[u8; 16]> {
    match purpose_key(keyring, workspace_id, Purpose::SearchToken) {
        Some(k) => tokenize(text).iter().map(|t| token_mac(&k, t)).collect(),
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenization_is_sane() {
        assert_eq!(normalize("  OpenAI  "), "openai");
        let t = tokenize("OpenAI Production Key");
        assert!(t.contains(&"openai".to_string()));
        assert!(t.contains(&"production".to_string()));
        assert!(t.contains(&"key".to_string()));
        assert!(!t.iter().any(|x| x.contains('\u{1}')));
    }

    #[test]
    fn tokenization_handles_persian_and_punctuation() {
        let t = tokenize("کلید \u{0645}\u{062d}\u{0635}\u{0648}\u{0644},prod");
        assert!(t.iter().any(|x| x.contains("prod")));
        assert!(t.iter().any(|x| x.contains('\u{06a9}')));
    }

    #[test]
    fn empty_input_yields_no_tokens() {
        assert!(tokenize("").is_empty());
        assert!(tokenize("   ").is_empty());
    }

    #[test]
    fn token_count_is_bounded() {
        let many = (0..500)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(tokenize(&many).len() <= MAX_TOKENS);
    }

    #[test]
    fn macs_are_keyed_and_stable() {
        let k1 = Key::from_bytes([1u8; 32]);
        let k2 = Key::from_bytes([2u8; 32]);
        assert_eq!(token_mac(&k1, "prod"), token_mac(&k1, "prod"));
        assert_ne!(token_mac(&k1, "prod"), token_mac(&k2, "prod"));
        assert_ne!(token_mac(&k1, "prod"), token_mac(&k1, "pro"));
        // The fingerprint and token domains must not collide.
        assert_ne!(token_mac(&k1, "prod"), fingerprint_mac(&k1, b"prod"));
    }
}
