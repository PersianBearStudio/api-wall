//! The in-memory unlocked key set.
//!
//! This is the only structure that holds live key material. It exists for as long as the vault
//! is unlocked, is never serialised, and is dropped (zeroizing its contents) on lock.

use crate::aead::Sealed;
use crate::context::{Context, Purpose};
use crate::error::CryptoError;
use crate::hierarchy::unwrap_key;
use crate::hierarchy::{workspace_wrap_aad, wrap_key};
use crate::keys::Key;
use apiwall_core::ids::OwnerKind;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

/// Unlocked key material for one vault.
pub struct Keyring {
    vault_id: Uuid,
    /// Root secret. Wraps every workspace key. Never persisted unwrapped.
    seed: Key,
    /// workspace id -> (epoch, workspace key)
    workspaces: HashMap<Uuid, (u32, Key)>,
}

impl Keyring {
    pub fn new(vault_id: Uuid, seed: Key) -> Self {
        Keyring {
            vault_id,
            seed,
            workspaces: HashMap::new(),
        }
    }

    pub fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    /// The seed as a wrapping key, used to persist new workspace keys.
    pub fn seed(&self) -> &Key {
        &self.seed
    }

    pub fn insert_workspace(&mut self, workspace_id: Uuid, epoch: u32, key: Key) {
        self.workspaces.insert(workspace_id, (epoch, key));
    }

    pub fn workspace_key(&self, workspace_id: Uuid) -> Option<&Key> {
        self.workspaces.get(&workspace_id).map(|(_, k)| k)
    }

    pub fn workspace_epoch(&self, workspace_id: Uuid) -> Option<u32> {
        self.workspaces.get(&workspace_id).map(|(e, _)| *e)
    }

    pub fn workspace_ids(&self) -> Vec<Uuid> {
        self.workspaces.keys().copied().collect()
    }

    pub fn has_workspace(&self, workspace_id: Uuid) -> bool {
        self.workspaces.contains_key(&workspace_id)
    }

    /// Derive a stable subkey for a purpose that applies to a whole workspace rather than to
    /// one record: the search-token key, the secret-fingerprint key, the audit MAC key.
    ///
    /// The salt is deterministic (a hash of the workspace id and the label) so the key survives
    /// a restart, while the purpose still occupies a disjoint key space from every data key.
    pub fn derive_purpose_key(
        &self,
        workspace_id: Uuid,
        purpose: Purpose,
        label: &[u8],
    ) -> Result<Key, CryptoError> {
        let wk = self
            .workspace_key(workspace_id)
            .ok_or(CryptoError::Params("workspace is not unlocked"))?;
        let epoch = self.workspace_epoch(workspace_id).unwrap_or(1);
        let mut h = Sha256::new();
        h.update(b"APIWALL-PURPOSE-SALT");
        h.update(workspace_id.as_bytes());
        h.update(label);
        let digest = h.finalize();
        let mut salt = [0u8; crate::context::SALT_LEN];
        salt.copy_from_slice(&digest[..crate::context::SALT_LEN]);
        let ctx = Context::with_salt(
            purpose,
            self.vault_id,
            Some(workspace_id),
            OwnerKind::Workspace,
            workspace_id.to_string(),
            String::from_utf8_lossy(label).into_owned(),
            epoch,
            1,
            crate::context::ENC_VERSION,
            salt,
        );
        ctx.derive_key(wk)
    }

    /// Derive a key for a vault-level purpose (the audit MAC), from the vault seed rather than
    /// from any workspace key, because audit events span workspaces.
    pub fn derive_vault_key(&self, purpose: Purpose) -> Result<Key, CryptoError> {
        let hk = hkdf::Hkdf::<Sha256>::new(Some(self.vault_id.as_bytes()), self.seed.slice());
        let mut okm = [0u8; 32];
        hk.expand(purpose.label(), &mut okm)
            .map_err(|_| CryptoError::Kdf)?;
        Ok(Key::from_bytes(okm))
    }

    /// Wrap a workspace key for storage under this vault's seed.
    pub fn wrap_workspace_key(
        &self,
        workspace_id: Uuid,
        epoch: u32,
        key: &Key,
    ) -> Result<Sealed, CryptoError> {
        let aad = workspace_wrap_aad(self.vault_id, workspace_id, epoch, "workspace");
        wrap_key(&self.seed, key, &aad)
    }

    /// Unwrap a workspace key read from storage.
    pub fn unwrap_workspace_key(
        &self,
        workspace_id: Uuid,
        epoch: u32,
        sealed: &Sealed,
    ) -> Result<Key, CryptoError> {
        let aad = workspace_wrap_aad(self.vault_id, workspace_id, epoch, "workspace");
        unwrap_key(&self.seed, sealed, &aad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_keys_round_trip_through_the_seed() {
        let vault = Uuid::from_u128(9);
        let kr = Keyring::new(vault, Key::random().unwrap());
        let ws = Uuid::from_u128(10);
        let wk = Key::random().unwrap();
        let sealed = kr.wrap_workspace_key(ws, 1, &wk).unwrap();
        let out = kr.unwrap_workspace_key(ws, 1, &sealed).unwrap();
        assert!(wk.ct_eq(&out));
    }

    #[test]
    fn a_different_seed_cannot_unwrap() {
        let vault = Uuid::from_u128(9);
        let a = Keyring::new(vault, Key::random().unwrap());
        let b = Keyring::new(vault, Key::random().unwrap());
        let ws = Uuid::from_u128(10);
        let sealed = a
            .wrap_workspace_key(ws, 1, &Key::random().unwrap())
            .unwrap();
        assert!(b.unwrap_workspace_key(ws, 1, &sealed).is_err());
    }
}
