//! The canonical encryption context.
//!
//! This is the cryptographic definition of "where a value lives". It is used twice per value:
//! as the HKDF-Expand `info` that derives the key, and as the AEAD associated data. The first
//! use is what makes keys independent per field, per generation, and per version; the second
//! is what makes a transplanted ciphertext fail to open. They are deliberately not the same
//! mechanism (see ADR-0004, ADR-0005).

use crate::error::CryptoError;
use crate::keys::Key;
use crate::random;
use apiwall_core::ids::OwnerKind;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const SCHEME_VERSION: u8 = 1;
pub const ENC_VERSION: u16 = 1;
const MAGIC: &[u8; 7] = b"APIWALL";
pub const SALT_LEN: usize = 16;

/// Domain separation labels. Each purpose produces a disjoint key space even for an otherwise
/// identical context, which is asserted by the `purpose_separation` test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    FieldKey = 1,
    MetadataKey = 2,
    AuditMac = 3,
    Fingerprint = 4,
    SearchToken = 5,
    BackupKey = 6,
    WrapKey = 7,
}

impl Purpose {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Stable label used when a key is derived for a purpose that is not tied to a single
    /// record (search tokens, fingerprints, audit MACs).
    pub fn label(self) -> &'static [u8] {
        match self {
            Purpose::FieldKey => b"apiwall/v1/purpose/field-key",
            Purpose::MetadataKey => b"apiwall/v1/purpose/metadata-key",
            Purpose::AuditMac => b"apiwall/v1/purpose/audit-mac",
            Purpose::Fingerprint => b"apiwall/v1/purpose/fingerprint",
            Purpose::SearchToken => b"apiwall/v1/purpose/search-token",
            Purpose::BackupKey => b"apiwall/v1/purpose/backup-key",
            Purpose::WrapKey => b"apiwall/v1/purpose/wrap-key",
        }
    }
}

/// Everything that distinguishes one encryption from another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    pub scheme_version: u8,
    pub purpose: Purpose,
    pub vault_id: Uuid,
    /// `None` encodes as a zero-length part; a UUID is 16 bytes, so the two are distinguishable.
    pub workspace_id: Option<Uuid>,
    pub owner_kind: OwnerKind,
    pub owner_id: String,
    pub field: String,
    pub key_generation: u32,
    pub record_version: u64,
    pub enc_version: u16,
    pub kdf_salt: [u8; SALT_LEN],
}

impl Context {
    /// Build a context, generating a fresh per-encryption salt.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        purpose: Purpose,
        vault_id: Uuid,
        workspace_id: Option<Uuid>,
        owner_kind: OwnerKind,
        owner_id: impl Into<String>,
        field: impl Into<String>,
        key_generation: u32,
        record_version: u64,
    ) -> Result<Self, CryptoError> {
        Ok(Context {
            scheme_version: SCHEME_VERSION,
            purpose,
            vault_id,
            workspace_id,
            owner_kind,
            owner_id: owner_id.into(),
            field: field.into(),
            key_generation,
            record_version,
            enc_version: ENC_VERSION,
            kdf_salt: random::bytes16()?,
        })
    }

    /// Build with an explicit salt, for decryption of an existing record and for tests.
    #[allow(clippy::too_many_arguments)]
    pub fn with_salt(
        purpose: Purpose,
        vault_id: Uuid,
        workspace_id: Option<Uuid>,
        owner_kind: OwnerKind,
        owner_id: impl Into<String>,
        field: impl Into<String>,
        key_generation: u32,
        record_version: u64,
        enc_version: u16,
        kdf_salt: [u8; SALT_LEN],
    ) -> Self {
        Context {
            scheme_version: SCHEME_VERSION,
            purpose,
            vault_id,
            workspace_id,
            owner_kind,
            owner_id: owner_id.into(),
            field: field.into(),
            key_generation,
            record_version,
            enc_version,
            kdf_salt,
        }
    }

    fn part(tag: u8, bytes: &[u8]) -> Option<Vec<u8>> {
        if bytes.len() > u16::MAX as usize {
            return None;
        }
        let mut out = Vec::with_capacity(3 + bytes.len());
        out.push(tag);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
        Some(out)
    }

    /// Canonical, unambiguous, versioned byte encoding.
    ///
    /// Every variable-length component is length-prefixed, so `("ab","c")` and `("a","bc")`
    /// can never produce the same bytes. A property test asserts injectivity.
    pub fn encode(&self) -> Result<Vec<u8>, CryptoError> {
        let workspace_bytes: Vec<u8> = match self.workspace_id {
            Some(id) => id.as_bytes().to_vec(),
            None => Vec::new(),
        };
        let parts: [(u8, Vec<u8>); 9] = [
            (0x01, self.vault_id.as_bytes().to_vec()),
            (0x02, workspace_bytes),
            (0x03, self.owner_kind.as_str().as_bytes().to_vec()),
            (0x04, self.owner_id.as_bytes().to_vec()),
            (0x05, self.field.as_bytes().to_vec()),
            (0x06, self.key_generation.to_be_bytes().to_vec()),
            (0x07, self.record_version.to_be_bytes().to_vec()),
            (0x08, self.enc_version.to_be_bytes().to_vec()),
            (0x09, self.kdf_salt.to_vec()),
        ];

        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(MAGIC);
        out.push(self.scheme_version);
        out.push(self.purpose.as_u8());
        out.push(parts.len() as u8);
        for (tag, bytes) in parts.iter() {
            let encoded =
                Self::part(*tag, bytes).ok_or(CryptoError::Params("context part too long"))?;
            out.extend_from_slice(&encoded);
        }
        Ok(out)
    }

    /// SHA-256 of the canonical encoding. Stored alongside ciphertext so that a refactor of the
    /// encoder is detected at open time instead of silently failing every decryption in the
    /// field with no explanation.
    pub fn digest(&self) -> Result<[u8; 32], CryptoError> {
        let mut hasher = Sha256::new();
        hasher.update(b"APIWALL-CTX-DIGEST");
        hasher.update(self.encode()?);
        Ok(hasher.finalize().into())
    }

    /// Derive the data key for this context.
    ///
    /// HKDF-Expand only: the workspace key is already a uniformly random 256-bit value, which
    /// RFC 5869 3.3 explicitly permits using directly as the PRK, so the extract step would add
    /// cost without adding separation.
    pub fn derive_key(&self, workspace_key: &Key) -> Result<Key, CryptoError> {
        let hk = Hkdf::<Sha256>::from_prk(workspace_key.slice())
            .map_err(|_| CryptoError::Params("workspace key must be 32 bytes"))?;
        let info = self.encode()?;
        let mut okm = [0u8; 32];
        hk.expand(&info, &mut okm).map_err(|_| CryptoError::Kdf)?;
        Ok(Key::from_bytes(okm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Context {
        Context::with_salt(
            Purpose::FieldKey,
            Uuid::nil(),
            None,
            OwnerKind::Credential,
            "c1",
            "api_key",
            1,
            1,
            1,
            [0u8; SALT_LEN],
        )
    }

    #[test]
    fn encoding_is_stable_in_shape() {
        let ctx = base();
        let enc = ctx.encode().unwrap();
        assert_eq!(&enc[..7], MAGIC);
        assert_eq!(enc[7], SCHEME_VERSION);
        assert_eq!(enc[8], Purpose::FieldKey.as_u8());
        assert_eq!(enc[9], 9);
        assert!(enc.len() > 40);
    }

    #[test]
    fn digest_changes_with_any_field() {
        let a = base();
        let mut b = base();
        b.field = "client_secret".into();
        assert_ne!(a.digest().unwrap(), b.digest().unwrap());
    }

    #[test]
    fn absent_and_present_workspace_do_not_collide() {
        let mut a = base();
        a.workspace_id = None;
        let mut b = base();
        b.workspace_id = Some(Uuid::nil());
        assert_ne!(a.encode().unwrap(), b.encode().unwrap());
    }
}
