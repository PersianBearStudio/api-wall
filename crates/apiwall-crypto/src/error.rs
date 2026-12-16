//! Cryptography errors.
//!
//! Deliberately coarse. A distinct error for every failure mode would tell an attacker which
//! component failed, and none of these messages may contain key material or plaintext.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("key derivation failed")]
    Kdf,

    /// Authentication failure. One variant for "wrong key", "modified ciphertext", and
    /// "wrong context", because distinguishing them is an oracle.
    #[error("authentication failed: the data was modified, or the key or context is wrong")]
    Integrity,

    #[error("invalid cryptographic parameters: {0}")]
    Params(&'static str),

    #[error("the system random number generator failed")]
    Random,

    #[error("ciphertext is too short to be valid")]
    Truncated,
}

/// Bridge into the domain error type.
///
/// Implemented here rather than in `apiwall-app` because the orphan rule requires a local
/// type, and this is the crate that knows the mapping. Note that no variant carries key
/// material or plaintext.
impl From<CryptoError> for apiwall_core::ApiWallError {
    fn from(_: CryptoError) -> Self {
        apiwall_core::ApiWallError::IntegrityFailure
    }
}
