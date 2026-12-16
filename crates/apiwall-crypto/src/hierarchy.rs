//! The vault key hierarchy.
//!
//! `master password -> Argon2id -> MK -> KEK -> workspace keys -> per-value data keys`
//!
//! Only the KEK and the workspace keys are persisted, and only wrapped. The MK never leaves
//! memory and never touches disk.

use crate::aead::{self, Sealed};
use crate::error::CryptoError;
use crate::keys::Key;
use hkdf::Hkdf;
use sha2::Sha256;
use uuid::Uuid;

/// Domain labels for keys derived directly from the master key.
pub const KEK_LABEL: &[u8] = b"apiwall/v1/kek";
pub const VERIFIER_LABEL: &[u8] = b"apiwall/v1/verifier";

/// Plaintext that the verifier blob encrypts. Its only purpose is to make "the password opens
/// this vault" a single AEAD success.
pub const VERIFIER_PLAINTEXT: &[u8] = b"APIWALL-VERIFIER-v1";

/// Label for the key that wraps workspace keys belonging to a specific epoch.
pub const fn workspace_wrap_label(_epoch: u32) -> &'static [u8] {
    // The epoch is bound by the associated data of the wrap, not by a separate label, so that
    // the label set stays small and reviewable.
    b"apiwall/v1/wrap/workspace"
}

fn expand(ikm: &Key, salt: &[u8], info: &[u8]) -> Result<Key, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm.slice());
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).map_err(|_| CryptoError::Kdf)?;
    Ok(Key::from_bytes(okm))
}

/// `KEK = HKDF(MK, salt = vault_id, info = "apiwall/v1/kek")`.
pub fn derive_kek(master_key: &Key, vault_id: Uuid) -> Result<Key, CryptoError> {
    expand(master_key, vault_id.as_bytes(), KEK_LABEL)
}

/// Separate key for the verifier blob, so that wrapping and password verification never share
/// a key stream even though both descend from the master key.
pub fn derive_verifier_key(master_key: &Key, vault_id: Uuid) -> Result<Key, CryptoError> {
    expand(master_key, vault_id.as_bytes(), VERIFIER_LABEL)
}

/// Associated data for a workspace key wrap. Binds the vault, workspace, epoch, and kind, so a
/// wrapped key cannot be moved between workspaces or replayed from another epoch.
pub fn workspace_wrap_aad(vault_id: Uuid, workspace_id: Uuid, epoch: u32, kind: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(b"APIWALL-WRAP");
    out.push(1);
    out.extend_from_slice(vault_id.as_bytes());
    out.extend_from_slice(workspace_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&(kind.len() as u16).to_be_bytes());
    out.extend_from_slice(kind.as_bytes());
    out
}

pub fn wrap_key(wrapping: &Key, target: &Key, aad: &[u8]) -> Result<Sealed, CryptoError> {
    let (nonce, ciphertext) = aead::seal_raw(wrapping, aad, target.slice())?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce);
    Ok(Sealed {
        nonce: nonce_arr,
        ciphertext,
        aad_digest: aead::aad_digest(aad),
    })
}

pub fn unwrap_key(wrapping: &Key, sealed: &Sealed, aad: &[u8]) -> Result<Key, CryptoError> {
    if aead::aad_digest(aad) != sealed.aad_digest {
        return Err(CryptoError::Integrity);
    }
    let pt = aead::open_raw(wrapping, &sealed.nonce, aad, &sealed.ciphertext)?;
    let arr: [u8; 32] = pt
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Params("wrapped key is not 32 bytes"))?;
    Ok(Key::from_bytes(arr))
}

/// Build the verifier blob for a newly created vault.
pub fn make_verifier(verifier_key: &Key, vault_id: Uuid) -> Result<Sealed, CryptoError> {
    let aad = verifier_aad(vault_id);
    let (nonce, ciphertext) = aead::seal_raw(verifier_key, &aad, VERIFIER_PLAINTEXT)?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce);
    Ok(Sealed {
        nonce: nonce_arr,
        ciphertext,
        aad_digest: aead::aad_digest(&aad),
    })
}

/// Verify a candidate master key against the stored verifier blob.
pub fn check_verifier(
    verifier_key: &Key,
    vault_id: Uuid,
    sealed: &Sealed,
) -> Result<(), CryptoError> {
    let aad = verifier_aad(vault_id);
    if aead::aad_digest(&aad) != sealed.aad_digest {
        return Err(CryptoError::Params(
            "verifier row does not match this vault",
        ));
    }
    let pt = aead::open_raw(verifier_key, &sealed.nonce, &aad, &sealed.ciphertext)?;
    if pt.as_slice() != VERIFIER_PLAINTEXT {
        return Err(CryptoError::Integrity);
    }
    Ok(())
}

fn verifier_aad(vault_id: Uuid) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(b"APIWALL-VERIFIER-AAD");
    out.push(1);
    out.extend_from_slice(vault_id.as_bytes());
    out
}

/// Stable associated data for wraps of the vault seed.
pub fn seed_wrap_aad(vault_id: Uuid, method: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    out.extend_from_slice(b"APIWALL-SEED-WRAP");
    out.push(1);
    out.extend_from_slice(vault_id.as_bytes());
    out.extend_from_slice(&(method.len() as u16).to_be_bytes());
    out.extend_from_slice(method.as_bytes());
    out
}

/// Key that wraps the vault seed when unlocking with a recovery key.
///
/// A recovery key is high-entropy random data, so it is used as HKDF input material rather
/// than as a password: no Argon2id is needed or wanted here.
pub fn derive_recovery_kek(recovery_key: &Key, vault_id: Uuid) -> Result<Key, CryptoError> {
    expand(
        recovery_key,
        vault_id.as_bytes(),
        b"apiwall/v1/kek/recovery",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kek_is_stable_and_vault_scoped() {
        let mk = Key::random().unwrap();
        let a = derive_kek(&mk, Uuid::from_u128(1)).unwrap();
        let b = derive_kek(&mk, Uuid::from_u128(1)).unwrap();
        let c = derive_kek(&mk, Uuid::from_u128(2)).unwrap();
        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
    }

    #[test]
    fn verifier_key_is_disjoint_from_kek() {
        let mk = Key::random().unwrap();
        let id = Uuid::from_u128(7);
        assert!(!derive_kek(&mk, id)
            .unwrap()
            .ct_eq(&derive_verifier_key(&mk, id).unwrap()));
    }

    #[test]
    fn wrap_unwrap_round_trip() {
        let kek = Key::random().unwrap();
        let wk = Key::random().unwrap();
        let aad = workspace_wrap_aad(Uuid::from_u128(1), Uuid::from_u128(2), 1, "workspace");
        let sealed = wrap_key(&kek, &wk, &aad).unwrap();
        let out = unwrap_key(&kek, &sealed, &aad).unwrap();
        assert!(wk.ct_eq(&out));
    }

    #[test]
    fn wrapped_key_cannot_move_between_workspaces() {
        let kek = Key::random().unwrap();
        let wk = Key::random().unwrap();
        let aad_a = workspace_wrap_aad(Uuid::from_u128(1), Uuid::from_u128(2), 1, "workspace");
        let aad_b = workspace_wrap_aad(Uuid::from_u128(1), Uuid::from_u128(3), 1, "workspace");
        let sealed = wrap_key(&kek, &wk, &aad_a).unwrap();
        assert!(unwrap_key(&kek, &sealed, &aad_b).is_err());
    }

    #[test]
    fn wrapped_key_cannot_be_replayed_from_another_epoch() {
        let kek = Key::random().unwrap();
        let wk = Key::random().unwrap();
        let aad_1 = workspace_wrap_aad(Uuid::from_u128(1), Uuid::from_u128(2), 1, "workspace");
        let aad_2 = workspace_wrap_aad(Uuid::from_u128(1), Uuid::from_u128(2), 2, "workspace");
        let sealed = wrap_key(&kek, &wk, &aad_1).unwrap();
        assert!(unwrap_key(&kek, &sealed, &aad_2).is_err());
    }

    #[test]
    fn verifier_accepts_only_the_right_master_key() {
        let mk = Key::random().unwrap();
        let id = Uuid::from_u128(42);
        let vk = derive_verifier_key(&mk, id).unwrap();
        let sealed = make_verifier(&vk, id).unwrap();
        assert!(check_verifier(&vk, id, &sealed).is_ok());

        let other = derive_verifier_key(&Key::random().unwrap(), id).unwrap();
        assert!(check_verifier(&other, id, &sealed).is_err());

        // A different vault id must not validate against this blob.
        assert!(check_verifier(&vk, Uuid::from_u128(43), &sealed).is_err());
    }
}
