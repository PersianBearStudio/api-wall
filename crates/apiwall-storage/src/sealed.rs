//! Reading and writing sealed values.
//!
//! One helper, used by every repository, so there is exactly one place that decides how a
//! context is rebuilt from stored columns. Rebuilding the context from the row (rather than
//! storing it) is what makes a modified row fail to open instead of silently decrypting.

use apiwall_core::{ApiWallError, OwnerKind, Result, SecretBytes};
use apiwall_crypto::aead::{open, seal};
use apiwall_crypto::context::SALT_LEN;
use apiwall_crypto::{Context, Keyring, Purpose, Sealed};
use rusqlite::Row;

/// A sealed value as it exists in a row.
#[derive(Debug, Clone)]
pub struct StoredSealed {
    pub enc_version: u16,
    pub key_generation: u32,
    pub kdf_salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub aad_digest: Vec<u8>,
}

impl StoredSealed {
    pub fn new(enc_version: u16, key_generation: u32, kdf_salt: Vec<u8>, sealed: Sealed) -> Self {
        StoredSealed {
            enc_version,
            key_generation,
            kdf_salt,
            nonce: sealed.nonce.to_vec(),
            ciphertext: sealed.ciphertext,
            aad_digest: sealed.aad_digest.to_vec(),
        }
    }

    /// Read the standard column set: enc_version, key_generation, kdf_salt, nonce, ciphertext,
    /// aad_digest, starting at `offset`.
    pub fn from_row(row: &Row<'_>, offset: usize) -> Result<Self> {
        let get = |i: usize| -> Result<Vec<u8>> {
            row.get::<_, Vec<u8>>(offset + i)
                .map_err(|e| ApiWallError::storage(format!("read sealed column: {e}")))
        };
        Ok(StoredSealed {
            enc_version: row
                .get::<_, i64>(offset)
                .map_err(|e| ApiWallError::storage(format!("read enc_version: {e}")))?
                as u16,
            key_generation: row
                .get::<_, i64>(offset + 1)
                .map_err(|e| ApiWallError::storage(format!("read key_generation: {e}")))?
                as u32,
            kdf_salt: get(2)?,
            nonce: get(3)?,
            ciphertext: get(4)?,
            aad_digest: get(5)?,
        })
    }
}

/// Which value is being sealed or opened. Together with the workspace and the vault, this is
/// the complete definition of the encryption context.
#[derive(Debug, Clone)]
pub struct SealTarget {
    pub purpose: Purpose,
    pub owner_kind: OwnerKind,
    pub owner_id: String,
    pub field: String,
    pub key_generation: u32,
    pub record_version: u64,
}

impl SealTarget {
    pub fn new(
        purpose: Purpose,
        owner_kind: OwnerKind,
        owner_id: impl Into<String>,
        field: impl Into<String>,
        key_generation: u32,
        record_version: u64,
    ) -> Self {
        SealTarget {
            purpose,
            owner_kind,
            owner_id: owner_id.into(),
            field: field.into(),
            key_generation,
            record_version,
        }
    }

    fn context(
        &self,
        vault_id: uuid::Uuid,
        workspace_id: Option<uuid::Uuid>,
        enc_version: u16,
        salt: [u8; SALT_LEN],
    ) -> Context {
        Context::with_salt(
            self.purpose,
            vault_id,
            workspace_id,
            self.owner_kind,
            self.owner_id.clone(),
            self.field.clone(),
            self.key_generation,
            self.record_version,
            enc_version,
            salt,
        )
    }
}

/// Seals and opens values for one unlocked keyring.
pub struct Sealer<'a> {
    keyring: &'a Keyring,
}

impl<'a> Sealer<'a> {
    pub fn new(keyring: &'a Keyring) -> Self {
        Sealer { keyring }
    }

    pub fn keyring(&self) -> &Keyring {
        self.keyring
    }

    /// Seal a value. A fresh salt is generated, so the derived key is fresh even if every
    /// other component of the context repeats.
    pub fn seal(
        &self,
        workspace_id: uuid::Uuid,
        target: &SealTarget,
        plaintext: &[u8],
    ) -> Result<StoredSealed> {
        let wk = self.workspace_key(workspace_id)?;
        let ctx = Context::new(
            target.purpose,
            self.keyring.vault_id(),
            Some(workspace_id),
            target.owner_kind,
            target.owner_id.clone(),
            target.field.clone(),
            target.key_generation,
            target.record_version,
        )
        .map_err(crypto_err)?;
        let sealed = seal(&ctx, wk, plaintext).map_err(crypto_err)?;
        let salt = ctx.kdf_salt.to_vec();
        Ok(StoredSealed::new(
            apiwall_crypto::ENC_VERSION,
            target.key_generation,
            salt,
            sealed,
        ))
    }

    /// Open a value, rebuilding the context from the stored row.
    pub fn open(
        &self,
        workspace_id: uuid::Uuid,
        target: &SealTarget,
        stored: &StoredSealed,
    ) -> Result<SecretBytes> {
        let wk = self.workspace_key(workspace_id)?;
        let salt: [u8; SALT_LEN] = stored
            .kdf_salt
            .as_slice()
            .try_into()
            .map_err(|_| ApiWallError::IntegrityFailure)?;
        let ctx = target.context(
            self.keyring.vault_id(),
            Some(workspace_id),
            stored.enc_version,
            salt,
        );
        open(
            &ctx,
            wk,
            &stored.nonce,
            &stored.ciphertext,
            &stored.aad_digest,
        )
        .map_err(crypto_err)
    }

    /// Seal a value that belongs to a workspace itself rather than to an item inside it.
    pub fn seal_workspace_scoped(
        &self,
        workspace_id: uuid::Uuid,
        purpose: Purpose,
        field: &str,
        key_generation: u32,
        record_version: u64,
        plaintext: &[u8],
    ) -> Result<StoredSealed> {
        self.seal(
            workspace_id,
            &SealTarget::new(
                purpose,
                OwnerKind::Workspace,
                workspace_id.to_string(),
                field,
                key_generation,
                record_version,
            ),
            plaintext,
        )
    }

    fn workspace_key(&self, workspace_id: uuid::Uuid) -> Result<&apiwall_crypto::Key> {
        self.keyring
            .workspace_key(workspace_id)
            .ok_or(ApiWallError::VaultLocked)
    }
}

pub fn crypto_err(e: apiwall_crypto::CryptoError) -> ApiWallError {
    use apiwall_crypto::CryptoError as C;
    match e {
        C::Integrity | C::Truncated => ApiWallError::IntegrityFailure,
        C::Kdf => ApiWallError::Kdf(apiwall_core::Redacted::new("key derivation failed")),
        C::Params(m) => ApiWallError::internal(m),
        C::Random => ApiWallError::internal("the system random number generator failed"),
    }
}
