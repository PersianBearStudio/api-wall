//! Cryptographic core for API Wall.
//!
//! Design rules enforced in this crate:
//!
//! * Every data key is derived from a workspace key with HKDF-Expand over a canonical,
//!   tagged, length-prefixed context that binds purpose, vault, workspace, owner, field,
//!   key generation, record version, encryption version, and a fresh per-encryption salt.
//!   See ADR-0005.
//! * Every ciphertext uses a fresh 12-byte nonce and a fresh 32-byte key, so a key is used
//!   for exactly one message and GCM's multi-message bounds never apply.
//! * AES-256-GCM is used from exactly one call site in this file set. A test asserts that.
//!
//! What this crate does not claim: it cannot protect a key after it leaves a `Key` value,
//! it cannot scrub buffers owned by other crates or the kernel, and best-effort memory
//! locking can fail (see ADR-0012).

pub mod aead;
pub mod context;
pub mod error;
pub mod hierarchy;
pub mod kdf;
pub mod keyring;
pub mod keys;
pub mod memlock;
pub mod random;

pub use aead::Sealed;
pub use context::{Context, Purpose, ENC_VERSION, SCHEME_VERSION};
pub use error::CryptoError;
pub use hierarchy::{
    check_verifier, derive_kek, derive_recovery_kek, derive_verifier_key, make_verifier,
    seed_wrap_aad, unwrap_key, workspace_wrap_aad, wrap_key,
};
pub use kdf::KdfParams;
pub use keyring::Keyring;
pub use keys::Key;

pub type Result<T> = std::result::Result<T, CryptoError>;
