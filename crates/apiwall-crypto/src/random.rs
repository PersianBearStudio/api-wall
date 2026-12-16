//! CSPRNG access.
//!
//! Every salt and nonce in the system comes from here. There is no user-space PRNG state to
//! leak and no reseeding logic to get wrong.

use crate::error::CryptoError;
use rand::RngCore;

pub fn fill(buf: &mut [u8]) -> Result<(), CryptoError> {
    rand::rngs::OsRng
        .try_fill_bytes(buf)
        .map_err(|_| CryptoError::Random)
}

pub fn bytes32() -> Result<[u8; 32], CryptoError> {
    let mut b = [0u8; 32];
    fill(&mut b)?;
    Ok(b)
}

pub fn bytes16() -> Result<[u8; 16], CryptoError> {
    let mut b = [0u8; 16];
    fill(&mut b)?;
    Ok(b)
}

/// Nonce length for AES-256-GCM.
pub const NONCE_LEN: usize = 12;

pub fn nonce() -> Result<[u8; NONCE_LEN], CryptoError> {
    let mut b = [0u8; NONCE_LEN];
    fill(&mut b)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn random_bytes_do_not_repeat() {
        let mut seen = HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(bytes16().unwrap()));
        }
    }

    #[test]
    fn random_bytes_are_not_constant() {
        let a = bytes32().unwrap();
        let b = bytes32().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
