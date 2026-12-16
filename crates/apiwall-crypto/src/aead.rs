//! Authenticated encryption.
//!
//! This is the single call site for AES-256-GCM in the project; a test asserts the algorithm
//! name appears in no other source file. Keeping the radius small is what makes the
//! "one key, one nonce, one message" invariant reviewable.

use crate::context::Context;
use crate::error::CryptoError;
use crate::keys::Key;
use crate::random::{self, NONCE_LEN};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use apiwall_core::SecretBytes;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The only AEAD this project uses. Changing it requires an ADR and an `enc_version` bump.
pub const AEAD_NAME: &str = "AES-256-GCM";

/// A sealed value plus the metadata needed to open it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub aad_digest: [u8; 32],
}

impl Sealed {
    pub fn nonce_bytes(&self) -> &[u8] {
        &self.nonce
    }
}

pub(crate) fn aad_digest(aad: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"APIWALL-AAD");
    h.update(aad);
    h.finalize().into()
}

fn cipher(key: &Key) -> Result<Aes256Gcm, CryptoError> {
    Aes256Gcm::new_from_slice(key.slice()).map_err(|_| CryptoError::Params("bad key length"))
}

/// Encrypt with an explicit key and associated data. Used for key wrapping and for the vault
/// verifier blob, which have no `Context` of their own.
pub fn seal_raw(
    key: &Key,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let nonce = random::nonce()?;
    let ct = cipher(key)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Integrity)?;
    Ok((nonce.to_vec(), ct))
}

/// Decrypt with an explicit key and associated data.
pub fn open_raw(
    key: &Key,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::Params("nonce must be 12 bytes"));
    }
    if ciphertext.len() < 16 {
        return Err(CryptoError::Truncated);
    }
    let pt = cipher(key)?
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Integrity)?;
    Ok(Zeroizing::new(pt))
}

/// Seal a value under the key this context derives.
pub fn seal(ctx: &Context, workspace_key: &Key, plaintext: &[u8]) -> Result<Sealed, CryptoError> {
    let aad = ctx.encode()?;
    let key = ctx.derive_key(workspace_key)?;
    let (nonce, ciphertext) = seal_raw(&key, &aad, plaintext)?;
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(&nonce);
    Ok(Sealed {
        nonce: nonce_arr,
        ciphertext,
        aad_digest: aad_digest(&aad),
    })
}

/// Open a value previously sealed under the same context.
pub fn open(
    ctx: &Context,
    workspace_key: &Key,
    nonce: &[u8],
    ciphertext: &[u8],
    expected_aad_digest: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let aad = ctx.encode()?;
    let actual = aad_digest(&aad);
    if actual.as_slice() != expected_aad_digest {
        // The stored digest does not match the context we would recompute. That means either
        // the encoder changed under us (a refactor bug) or the row was tampered with. Fail
        // closed and say so distinctly, because the two have very different remedies.
        return Err(CryptoError::Params(
            "associated data digest mismatch: the row does not match its context",
        ));
    }
    let key = ctx.derive_key(workspace_key)?;
    let pt = open_raw(&key, nonce, &aad, ciphertext)?;
    Ok(SecretBytes::new(pt.to_vec()))
}

/// Seal with a caller-supplied context that already exists (decryption path) or is freshly
/// built (encryption path). Convenience for storage.
pub fn seal_with_ctx(
    ctx: &Context,
    workspace_key: &Key,
    plaintext: &[u8],
) -> Result<Sealed, CryptoError> {
    seal(ctx, workspace_key, plaintext)
}

/// Seal with a caller-supplied nonce. Only for formats that bind the nonce into their own
/// associated data (the backup container does), where the nonce is generated once and covered
/// by the header. Not for general use.
pub fn seal_raw_with_nonce(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cipher(key)?
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Integrity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Purpose;
    use apiwall_core::ids::{new_id, OwnerKind};

    fn ctx() -> Context {
        Context::new(
            Purpose::FieldKey,
            new_id(),
            Some(new_id()),
            OwnerKind::Credential,
            "cred-1",
            "api_key",
            1,
            1,
        )
        .unwrap()
    }

    #[test]
    fn round_trip() {
        let wk = Key::random().unwrap();
        let c = ctx();
        let sealed = seal(&c, &wk, b"sk-secret-value").unwrap();
        let opened = open(
            &c,
            &wk,
            &sealed.nonce,
            &sealed.ciphertext,
            &sealed.aad_digest,
        )
        .unwrap();
        assert_eq!(opened.expose(|b| b.to_vec()), b"sk-secret-value".to_vec());
    }

    #[test]
    fn tampering_any_ciphertext_byte_fails() {
        let wk = Key::random().unwrap();
        let c = ctx();
        let sealed = seal(&c, &wk, b"sk-secret-value").unwrap();
        for i in 0..sealed.ciphertext.len() {
            let mut bad = sealed.ciphertext.clone();
            bad[i] ^= 0x01;
            assert!(
                open(&c, &wk, &sealed.nonce, &bad, &sealed.aad_digest).is_err(),
                "byte {i} was not covered by the tag"
            );
        }
    }

    #[test]
    fn tampering_the_nonce_fails() {
        let wk = Key::random().unwrap();
        let c = ctx();
        let sealed = seal(&c, &wk, b"sk-secret-value").unwrap();
        let mut nonce = sealed.nonce;
        nonce[0] ^= 0x01;
        assert!(open(&c, &wk, &nonce, &sealed.ciphertext, &sealed.aad_digest).is_err());
    }

    #[test]
    fn tampering_the_aad_digest_fails_closed() {
        let wk = Key::random().unwrap();
        let c = ctx();
        let sealed = seal(&c, &wk, b"sk-secret-value").unwrap();
        let mut digest = sealed.aad_digest;
        digest[0] ^= 0x01;
        assert!(open(&c, &wk, &sealed.nonce, &sealed.ciphertext, &digest).is_err());
    }

    #[test]
    fn wrong_workspace_key_fails() {
        let wk = Key::random().unwrap();
        let other = Key::random().unwrap();
        let c = ctx();
        let sealed = seal(&c, &wk, b"sk-secret-value").unwrap();
        assert!(open(
            &c,
            &other,
            &sealed.nonce,
            &sealed.ciphertext,
            &sealed.aad_digest
        )
        .is_err());
    }

    #[test]
    fn truncated_ciphertext_is_rejected() {
        let wk = Key::random().unwrap();
        let c = ctx();
        assert!(open(&c, &wk, &[0u8; 12], &[0u8; 8], &[0u8; 32]).is_err());
        assert!(open(&c, &wk, &[0u8; 5], &[0u8; 64], &[0u8; 32]).is_err());
    }

    #[test]
    fn two_seals_of_the_same_value_differ() {
        let wk = Key::random().unwrap();
        let c = ctx();
        let a = seal(&c, &wk, b"same").unwrap();
        let b = seal(&c, &wk, b"same").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn raw_round_trip_and_aad_binding() {
        let k = Key::random().unwrap();
        let (nonce, ct) = seal_raw(&k, b"ctx-a", b"payload").unwrap();
        assert_eq!(
            open_raw(&k, &nonce, b"ctx-a", &ct).unwrap().to_vec(),
            b"payload".to_vec()
        );
        assert!(open_raw(&k, &nonce, b"ctx-b", &ct).is_err());
    }
}
