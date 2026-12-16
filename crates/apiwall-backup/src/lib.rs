//! The encrypted backup container.
//!
//! A backup is portable: it is protected by its own passphrase, not by the vault master
//! password, so it can be restored onto a machine that has never seen this vault.
//!
//! Format (version 1), little detail deliberately kept small enough to audit by eye:
//!
//! ```text
//! magic        "APIWALLBK"        9 bytes
//! u16          format_version
//! u16          flags
//! u32          argon2 memory (KiB)
//! u32          argon2 iterations
//! u32          argon2 parallelism
//! u8[32]       argon2 salt
//! u8[16]       stream id
//! u8[12]       nonce
//! u64          ciphertext length
//! u8[n]        ciphertext  (AEAD over the JSON payload)
//! ```
//!
//! The whole payload is one AEAD message whose associated data binds the header, so truncating
//! the file, reordering anything, or swapping in another vault's header all fail authentication.
//! A chunked format would allow streaming for very large vaults; at these sizes it would add a
//! reordering surface for no benefit.

use apiwall_core::{ApiWallError, Result};
use apiwall_crypto::aead::open_raw;
use apiwall_crypto::kdf::{derive_master_key, KdfParams};
use apiwall_crypto::Key;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAGIC: &[u8; 9] = b"APIWALLBK";
pub const FORMAT_VERSION: u16 = 1;
const HEADER_LEN: usize = 9 + 2 + 2 + 4 + 4 + 4 + 32 + 16 + 12 + 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPayload {
    pub format: u16,
    pub created_at: i64,
    pub app_version: String,
    pub vault_id: String,
    pub workspaces: Vec<BackupWorkspace>,
    /// Custom provider profiles, so a restored vault keeps its endpoints.
    #[serde(default)]
    pub custom_profiles: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupWorkspace {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub position: i64,
    #[serde(default)]
    pub credentials: Vec<BackupCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupCredential {
    pub id: String,
    pub kind: String,
    pub provider_id: String,
    pub label: String,
    pub description: Option<String>,
    pub environment: Option<String>,
    pub status: String,
    pub expires_at: Option<i64>,
    pub rotate_after_days: Option<i64>,
    pub requires_reauth: String,
    pub tags: Vec<String>,
    /// Decrypted field values. The whole payload is inside the AEAD envelope, so this is only
    /// ever in memory and never on disk in the clear.
    pub fields: Vec<BackupField>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupField {
    pub name: String,
    pub value: String,
}

fn header_bytes(params: &KdfParams, stream_id: &[u8; 16], nonce: &[u8; 12], len: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // flags
    out.extend_from_slice(&params.m_cost.to_be_bytes());
    out.extend_from_slice(&params.t_cost.to_be_bytes());
    out.extend_from_slice(&params.p_cost.to_be_bytes());
    out.extend_from_slice(&params.salt);
    out.extend_from_slice(stream_id);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&len.to_be_bytes());
    out
}

fn derive_backup_key(passphrase: &[u8], params: &KdfParams, stream_id: &[u8; 16]) -> Result<Key> {
    let mk = derive_master_key(passphrase, params)
        .map_err(|_| ApiWallError::Backup("backup key derivation failed".into()))?;
    let hk = hkdf::Hkdf::<Sha256>::new(Some(stream_id), &{
        let mut b = [0u8; 32];
        mk.expose(|bytes| b.copy_from_slice(bytes));
        b
    });
    let mut okm = [0u8; 32];
    hk.expand(b"apiwall/v1/backup", &mut okm)
        .map_err(|_| ApiWallError::Backup("backup key derivation failed".into()))?;
    Ok(Key::from_bytes(okm))
}

/// Seal a payload into a portable container.
pub fn seal_container(
    payload: &BackupPayload,
    passphrase: &[u8],
    params: &KdfParams,
) -> Result<Vec<u8>> {
    if passphrase.len() < 8 {
        return Err(ApiWallError::InvalidInput(
            "the backup passphrase must be at least 8 characters".into(),
        ));
    }
    let body = serde_json::to_vec(payload)
        .map_err(|_| ApiWallError::Backup("payload could not be serialised".into()))?;
    let mut stream_id = [0u8; 16];
    apiwall_crypto::random::fill(&mut stream_id)
        .map_err(|_| ApiWallError::Backup("random number generator failed".into()))?;
    let key = derive_backup_key(passphrase, params, &stream_id)?;

    let mut nonce = [0u8; 12];
    apiwall_crypto::random::fill(&mut nonce)
        .map_err(|_| ApiWallError::Backup("random number generator failed".into()))?;
    // The stored length covers ciphertext including the 16-byte tag, so the reader can verify
    // the file was not truncated before it even attempts decryption.
    let len = (body.len() + 16) as u64;
    let aad = header_bytes(params, &stream_id, &nonce, len);
    let ciphertext = apiwall_crypto::aead::seal_raw_with_nonce(&key, &nonce, &aad, &body)
        .map_err(|_| ApiWallError::Backup("encryption failed".into()))?;

    let mut out = header_bytes(params, &stream_id, &nonce, len);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a container. The passphrase is the only input; nothing about the vault is required.
pub fn open_container(bytes: &[u8], passphrase: &[u8]) -> Result<BackupPayload> {
    if bytes.len() < HEADER_LEN + 16 {
        return Err(ApiWallError::Backup(
            "the backup file is truncated or not a backup".into(),
        ));
    }
    if &bytes[..9] != MAGIC {
        return Err(ApiWallError::Backup(
            "the file is not an API Wall backup".into(),
        ));
    }
    let format = u16::from_be_bytes([bytes[9], bytes[10]]);
    if format != FORMAT_VERSION {
        return Err(ApiWallError::Backup(
            format!("unsupported backup format {format}").into(),
        ));
    }
    let read_u32 =
        |o: usize| u32::from_be_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
    let params = KdfParams {
        algorithm: "argon2id".into(),
        m_cost: read_u32(13),
        t_cost: read_u32(17),
        p_cost: read_u32(21),
        salt: bytes[25..57].try_into().unwrap(),
    };
    let stream_id: [u8; 16] = bytes[57..73].try_into().unwrap();
    let nonce: [u8; 12] = bytes[73..85].try_into().unwrap();
    let len = u64::from_be_bytes(bytes[85..93].try_into().unwrap());
    let ciphertext = &bytes[HEADER_LEN..];
    if ciphertext.len() as u64 != len {
        return Err(ApiWallError::Backup(
            "the backup length does not match its header: the file was altered or truncated".into(),
        ));
    }
    let key = derive_backup_key(passphrase, &params, &stream_id)?;
    let aad = &bytes[..HEADER_LEN];
    let plain = open_raw(&key, &nonce, aad, ciphertext).map_err(|_| {
        ApiWallError::Backup("the passphrase is wrong, or the backup was altered".into())
    })?;
    serde_json::from_slice(&plain)
        .map_err(|_| ApiWallError::Backup("the backup payload is not readable".into()))
}

/// SHA-256 of a file, used for integrity display and audit records.
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> KdfParams {
        KdfParams::fast_for_tests()
    }

    fn payload() -> BackupPayload {
        BackupPayload {
            format: FORMAT_VERSION,
            created_at: 1_700_000_000_000,
            app_version: "0.1.0".into(),
            vault_id: "vault-1".into(),
            workspaces: vec![BackupWorkspace {
                id: "ws-1".into(),
                name: "Production".into(),
                description: None,
                position: 0,
                credentials: vec![BackupCredential {
                    id: "c-1".into(),
                    kind: "api_key".into(),
                    provider_id: "openai".into(),
                    label: "Main key".into(),
                    description: Some("used by the ingest job".into()),
                    environment: Some("prod".into()),
                    status: "valid".into(),
                    expires_at: None,
                    rotate_after_days: Some(90),
                    requires_reauth: "inherit".into(),
                    tags: vec!["prod".into()],
                    fields: vec![BackupField {
                        name: "api_key".into(),
                        value: "sk-marker-value".into(),
                    }],
                    created_at: 1,
                    updated_at: 2,
                }],
            }],
            custom_profiles: vec![],
        }
    }

    #[test]
    fn round_trip() {
        let container =
            seal_container(&payload(), b"a strong backup passphrase", &params()).unwrap();
        assert_eq!(&container[..9], MAGIC);
        let reopened = open_container(&container, b"a strong backup passphrase").unwrap();
        assert_eq!(reopened.vault_id, "vault-1");
        assert_eq!(
            reopened.workspaces[0].credentials[0].fields[0].value,
            "sk-marker-value"
        );
    }

    #[test]
    fn the_wrong_passphrase_fails_cleanly() {
        let container =
            seal_container(&payload(), b"a strong backup passphrase", &params()).unwrap();
        let err = open_container(&container, b"the wrong passphrase").unwrap_err();
        assert!(matches!(err, ApiWallError::Backup(_)));
    }

    #[test]
    fn any_flipped_byte_is_detected() {
        let container =
            seal_container(&payload(), b"a strong backup passphrase", &params()).unwrap();
        for offset in [0, 10, 30, 60, 90, container.len() - 1] {
            let mut bad = container.clone();
            bad[offset] ^= 0x01;
            assert!(
                open_container(&bad, b"a strong backup passphrase").is_err(),
                "modification at byte {offset} was not detected"
            );
        }
    }

    #[test]
    fn truncation_is_detected() {
        let container =
            seal_container(&payload(), b"a strong backup passphrase", &params()).unwrap();
        for cut in [0, 5, HEADER_LEN, HEADER_LEN + 4, container.len() - 1] {
            assert!(
                open_container(&container[..cut], b"a strong backup passphrase").is_err(),
                "truncation to {cut} bytes was not detected"
            );
        }
    }

    #[test]
    fn a_foreign_file_is_rejected() {
        assert!(open_container(b"not a backup at all, really not", b"whatever").is_err());
    }

    #[test]
    fn short_passphrases_are_refused() {
        assert!(seal_container(&payload(), b"short", &params()).is_err());
    }

    #[test]
    fn two_backups_of_the_same_data_differ() {
        let a = seal_container(&payload(), b"a strong backup passphrase", &params()).unwrap();
        let b = seal_container(&payload(), b"a strong backup passphrase", &params()).unwrap();
        assert_ne!(a, b);
    }
}
