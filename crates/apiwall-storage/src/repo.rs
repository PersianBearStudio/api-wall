//! Repositories.
//!
//! Every read or write of a secret or a metadata string goes through `Sealer`, which derives a
//! per-value key from the canonical context. There is no plaintext column anywhere, and no
//! code path in this file can write one by accident because the only string columns written
//! directly are opaque ids, enum values, and short structural labels.

use crate::db::Db;
use crate::sealed::{SealTarget, Sealer, StoredSealed};

use apiwall_core::{ApiWallError, CredentialStatus, OwnerKind, Redacted, Result};
use apiwall_crypto::{Key, Keyring, Purpose};
use rusqlite::{params, OptionalExtension, Transaction};
use uuid::Uuid;

pub fn parse_uuid(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s).map_err(|_| ApiWallError::internal("stored identifier is malformed"))
}

fn sql<T>(r: rusqlite::Result<T>, ctx: &'static str) -> Result<T> {
    r.map_err(|e| ApiWallError::storage(format!("{ctx}: {e}")))
}

fn stored(
    enc_version: i64,
    key_generation: i64,
    kdf_salt: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    aad_digest: Vec<u8>,
) -> StoredSealed {
    StoredSealed {
        enc_version: enc_version as u16,
        key_generation: key_generation as u32,
        kdf_salt,
        nonce,
        ciphertext,
        aad_digest,
    }
}

// ---------------------------------------------------------------------------
// Key material and KDF profiles
// ---------------------------------------------------------------------------
pub mod keymaterial {
    use super::*;

    #[derive(Debug, Clone)]
    pub struct KeyMaterial {
        pub id: Uuid,
        pub kind: String,
        pub workspace_id: Option<Uuid>,
        pub epoch: u32,
        pub nonce: Vec<u8>,
        pub wrapped: Vec<u8>,
        pub aad_digest: Vec<u8>,
    }

    pub fn insert_kdf_profile(
        tx: &Transaction<'_>,
        id: Uuid,
        params_json: &str,
        salt: &[u8],
        now: i64,
    ) -> Result<()> {
        sql(
            tx.execute(
                "INSERT INTO kdf_profile(id, algorithm, params_json, salt, created_at)
                 VALUES(?1, 'argon2id', ?2, ?3, ?4)",
                params![id.to_string(), params_json, salt, now],
            ),
            "insert kdf profile",
        )?;
        Ok(())
    }

    pub fn kdf_profile(db: &Db) -> Result<(Uuid, String)> {
        let id = db
            .meta_get("kdf_profile_id")?
            .ok_or_else(|| ApiWallError::storage("vault has no KDF profile"))?;
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT params_json FROM kdf_profile WHERE id = ?1 AND retired_at IS NULL",
            ),
            "prepare kdf lookup",
        )?;
        let params: String = sql(stmt.query_row([&id], |r| r.get(0)), "read kdf profile")?;
        Ok((parse_uuid(&id)?, params))
    }

    pub fn insert(
        tx: &Transaction<'_>,
        kind: &str,
        workspace_id: Option<Uuid>,
        epoch: u32,
        kdf_profile_id: Option<Uuid>,
        sealed: &apiwall_crypto::Sealed,
        now: i64,
    ) -> Result<Uuid> {
        let id = apiwall_core::new_id();
        sql(
            tx.execute(
                "INSERT INTO key_material(id, kind, workspace_id, epoch, kdf_profile_id,
                     wrap_algo, nonce, wrapped_key, aad_digest, created_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, 'aes-256-gcm', ?6, ?7, ?8, ?9)",
                params![
                    id.to_string(),
                    kind,
                    workspace_id.map(|w| w.to_string()),
                    epoch as i64,
                    kdf_profile_id.map(|p| p.to_string()),
                    sealed.nonce.to_vec(),
                    sealed.ciphertext,
                    sealed.aad_digest.to_vec(),
                    now
                ],
            ),
            "insert key material",
        )?;
        Ok(id)
    }

    pub fn get(db: &Db, kind: &str) -> Result<Option<KeyMaterial>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT id, kind, workspace_id, epoch, nonce, wrapped_key, aad_digest
                 FROM key_material WHERE kind = ?1 AND retired_at IS NULL LIMIT 1",
            ),
            "prepare key lookup",
        )?;
        let row = sql(
            stmt.query_row([kind], |r| {
                Ok(KeyMaterial {
                    id: Uuid::parse_str(&r.get::<_, String>(0)?).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
                    kind: r.get(1)?,
                    workspace_id: r
                        .get::<_, Option<String>>(2)?
                        .and_then(|s| Uuid::parse_str(&s).ok()),
                    epoch: r.get::<_, i64>(3)? as u32,
                    nonce: r.get(4)?,
                    wrapped: r.get(5)?,
                    aad_digest: r.get(6)?,
                })
            })
            .optional(),
            "read key material",
        )?;
        Ok(row)
    }

    pub fn get_for(
        db: &Db,
        kind: &str,
        workspace_id: Uuid,
        epoch: u32,
    ) -> Result<Option<KeyMaterial>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT id, kind, workspace_id, epoch, nonce, wrapped_key, aad_digest
                 FROM key_material WHERE kind = ?1 AND workspace_id = ?2 AND epoch = ?3
                   AND retired_at IS NULL LIMIT 1",
            ),
            "prepare key lookup",
        )?;
        let row = sql(
            stmt.query_row(params![kind, workspace_id.to_string(), epoch as i64], |r| {
                Ok(KeyMaterial {
                    id: Uuid::parse_str(&r.get::<_, String>(0)?).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
                    kind: r.get(1)?,
                    workspace_id: Some(workspace_id),
                    epoch: r.get::<_, i64>(3)? as u32,
                    nonce: r.get(4)?,
                    wrapped: r.get(5)?,
                    aad_digest: r.get(6)?,
                })
            })
            .optional(),
            "read workspace key",
        )?;
        Ok(row)
    }

    pub fn retire(
        tx: &Transaction<'_>,
        kind: &str,
        workspace_id: Option<Uuid>,
        now: i64,
    ) -> Result<()> {
        match workspace_id {
            Some(w) => sql(
                tx.execute(
                    "UPDATE key_material SET retired_at = ?1 WHERE kind = ?2 AND workspace_id = ?3 AND retired_at IS NULL",
                    params![now, kind, w.to_string()],
                ),
                "retire key",
            )?,
            None => sql(
                tx.execute(
                    "UPDATE key_material SET retired_at = ?1 WHERE kind = ?2 AND retired_at IS NULL",
                    params![now, kind],
                ),
                "retire key",
            )?,
        };
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Workspaces
// ---------------------------------------------------------------------------
pub mod workspace {
    use super::*;

    #[derive(Debug, Clone)]
    pub struct Workspace {
        pub id: Uuid,
        pub position: i64,
        pub created_at: i64,
        pub updated_at: i64,
        pub archived_at: Option<i64>,
    }

    pub fn insert(db: &Db, id: Uuid, position: i64, now: i64) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "INSERT INTO workspace(id, position, created_at, updated_at) VALUES(?1, ?2, ?3, ?3)",
                params![id.to_string(), position, now],
            ),
            "insert workspace",
        )?;
        Ok(())
    }

    pub fn list(db: &Db) -> Result<Vec<Workspace>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT id, position, created_at, updated_at, archived_at
                 FROM workspace WHERE archived_at IS NULL ORDER BY position, created_at",
            ),
            "prepare workspace list",
        )?;
        let rows = sql(
            stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            }),
            "query workspaces",
        )?;
        let mut out = Vec::new();
        for row in rows {
            let (id, position, created_at, updated_at, archived_at) = sql(row, "workspace row")?;
            out.push(Workspace {
                id: parse_uuid(&id)?,
                position,
                created_at,
                updated_at,
                archived_at,
            });
        }
        Ok(out)
    }

    pub fn exists(db: &Db, id: Uuid) -> Result<bool> {
        let guard = db.conn();
        let n: i64 = sql(
            guard.query_row(
                "SELECT COUNT(*) FROM workspace WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            ),
            "count workspace",
        )?;
        Ok(n > 0)
    }

    pub fn count_credentials(db: &Db, id: Uuid) -> Result<i64> {
        let guard = db.conn();
        sql(
            guard.query_row(
                "SELECT COUNT(*) FROM credential WHERE workspace_id = ?1 AND deleted_at IS NULL",
                [id.to_string()],
                |r| r.get(0),
            ),
            "count credentials",
        )
    }

    pub fn touch(db: &Db, id: Uuid, now: i64) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "UPDATE workspace SET updated_at = ?1 WHERE id = ?2",
                params![now, id.to_string()],
            ),
            "touch workspace",
        )?;
        Ok(())
    }

    pub fn archive(db: &Db, id: Uuid, now: i64) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "UPDATE workspace SET archived_at = ?1 WHERE id = ?2",
                params![now, id.to_string()],
            ),
            "archive workspace",
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Encrypted metadata and the blind index
// ---------------------------------------------------------------------------
pub mod meta {
    use super::*;
    use crate::search;

    /// Write a metadata string. The value is sealed with a fresh salt and indexed for search.
    // The sealing helpers take each component of the encryption context as its own argument on
    // purpose: bundling them into a struct would make it easy to pass the wrong owner id, and a
    // wrong context silently fails to open rather than reporting a mistake.
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        db: &Db,
        sealer: &Sealer<'_>,
        workspace_id: Uuid,
        owner_kind: OwnerKind,
        owner_id: &str,
        field: &str,
        value: &str,
        now: i64,
    ) -> Result<()> {
        let target = SealTarget::new(Purpose::MetadataKey, owner_kind, owner_id, field, 1, 1);
        let sealed = sealer.seal(workspace_id, &target, value.as_bytes())?;
        db.in_tx(|tx| {
            sql(
                tx.execute(
                    "INSERT INTO secure_meta(workspace_id, owner_kind, owner_id, field, version,
                        enc_version, key_generation, kdf_salt, nonce, ciphertext, aad_digest, updated_at)
                     VALUES(?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(workspace_id, owner_kind, owner_id, field, version) DO UPDATE SET
                        enc_version = excluded.enc_version,
                        key_generation = excluded.key_generation,
                        kdf_salt = excluded.kdf_salt,
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext,
                        aad_digest = excluded.aad_digest,
                        updated_at = excluded.updated_at",
                    params![
                        workspace_id.to_string(),
                        owner_kind.as_str(),
                        owner_id,
                        field,
                        sealed.enc_version as i64,
                        sealed.key_generation as i64,
                        sealed.kdf_salt,
                        sealed.nonce,
                        sealed.ciphertext,
                        sealed.aad_digest,
                        now
                    ],
                ),
                "upsert metadata",
            )?;

            // Rebuild the blind index for this value.
            sql(
                tx.execute(
                    "DELETE FROM search_token WHERE workspace_id = ?1 AND owner_kind = ?2
                       AND owner_id = ?3 AND field = ?4",
                    params![workspace_id.to_string(), owner_kind.as_str(), owner_id, field],
                ),
                "clear tokens",
            )?;
            for mac in search::index_tokens(sealer.keyring(), workspace_id, value) {
                sql(
                    tx.execute(
                        "INSERT OR IGNORE INTO search_token(workspace_id, token_mac, owner_kind, owner_id, field)
                         VALUES(?1, ?2, ?3, ?4, ?5)",
                        params![
                            workspace_id.to_string(),
                            mac.to_vec(),
                            owner_kind.as_str(),
                            owner_id,
                            field
                        ],
                    ),
                    "index token",
                )?;
            }
            Ok(())
        })
    }

    pub fn get(
        db: &Db,
        sealer: &Sealer<'_>,
        workspace_id: Uuid,
        owner_kind: OwnerKind,
        owner_id: &str,
        field: &str,
    ) -> Result<Option<String>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT version, enc_version, key_generation, kdf_salt, nonce, ciphertext, aad_digest
                 FROM secure_meta WHERE workspace_id = ?1 AND owner_kind = ?2 AND owner_id = ?3
                   AND field = ?4 ORDER BY version DESC LIMIT 1",
            ),
            "prepare metadata read",
        )?;
        let row = sql(
            stmt.query_row(
                params![
                    workspace_id.to_string(),
                    owner_kind.as_str(),
                    owner_id,
                    field
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                    ))
                },
            )
            .optional(),
            "read metadata",
        )?;
        let Some((version, enc_version, gen, salt, nonce, ct, digest)) = row else {
            return Ok(None);
        };
        let target = SealTarget::new(
            Purpose::MetadataKey,
            owner_kind,
            owner_id,
            field,
            1,
            version as u64,
        );
        let stored = stored(enc_version, gen, salt, nonce, ct, digest);
        let bytes = sealer.open(workspace_id, &target, &stored)?;
        match bytes.expose_str(|s| s.to_string()) {
            Some(v) => Ok(Some(v)),
            None => Err(ApiWallError::internal("metadata value is not valid UTF-8")),
        }
    }

    /// Read one field for every owner of a kind in a workspace. Used for list views.
    pub fn get_all(
        db: &Db,
        sealer: &Sealer<'_>,
        workspace_id: Uuid,
        owner_kind: OwnerKind,
        field: &str,
    ) -> Result<Vec<(String, String)>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT owner_id, version, enc_version, key_generation, kdf_salt, nonce, ciphertext, aad_digest
                 FROM secure_meta WHERE workspace_id = ?1 AND owner_kind = ?2 AND field = ?3",
            ),
            "prepare metadata scan",
        )?;
        let rows = sql(
            stmt.query_map(
                params![workspace_id.to_string(), owner_kind.as_str(), field],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                    ))
                },
            ),
            "scan metadata",
        )?;

        let mut collected = Vec::new();
        for row in rows {
            collected.push(sql(row, "metadata row")?);
        }
        drop(stmt);
        drop(guard);

        let mut out = Vec::with_capacity(collected.len());
        for (owner_id, version, enc_version, gen, salt, nonce, ct, digest) in collected {
            let target = SealTarget::new(
                Purpose::MetadataKey,
                owner_kind,
                owner_id.clone(),
                field,
                1,
                version as u64,
            );
            let stored = stored(enc_version, gen, salt, nonce, ct, digest);
            let bytes = sealer.open(workspace_id, &target, &stored)?;
            if let Some(s) = bytes.expose_str(|s| s.to_string()) {
                out.push((owner_id, s));
            }
        }
        Ok(out)
    }

    pub fn delete(
        db: &Db,
        workspace_id: Uuid,
        owner_kind: OwnerKind,
        owner_id: &str,
    ) -> Result<()> {
        db.in_tx(|tx| {
            sql(
                tx.execute(
                    "DELETE FROM secure_meta WHERE workspace_id = ?1 AND owner_kind = ?2 AND owner_id = ?3",
                    params![workspace_id.to_string(), owner_kind.as_str(), owner_id],
                ),
                "delete metadata",
            )?;
            sql(
                tx.execute(
                    "DELETE FROM search_token WHERE workspace_id = ?1 AND owner_kind = ?2 AND owner_id = ?3",
                    params![workspace_id.to_string(), owner_kind.as_str(), owner_id],
                ),
                "delete tokens",
            )?;
            Ok(())
        })
    }

    /// Search owner ids for a query. All query tokens must match (AND), by intersecting the
    /// token sets. Returns ids only; the caller decrypts the display values.
    pub fn search(
        db: &Db,
        keyring: &Keyring,
        workspace_id: Uuid,
        query: &str,
        owner_kind: OwnerKind,
    ) -> Result<Vec<String>> {
        let tokens = search::tokenize(query);
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let Some(key) = search::purpose_key(keyring, workspace_id, Purpose::SearchToken) else {
            return Err(ApiWallError::VaultLocked);
        };
        let macs: Vec<Vec<u8>> = tokens
            .iter()
            .map(|t| search::token_mac(&key, t).to_vec())
            .collect();

        let guard = db.conn();
        let mut per_token: Vec<std::collections::HashSet<String>> = Vec::new();
        for mac in macs {
            let mut stmt = sql(
                guard.prepare(
                    "SELECT owner_id FROM search_token
                     WHERE workspace_id = ?1 AND token_mac = ?2 AND owner_kind = ?3",
                ),
                "prepare token search",
            )?;
            let rows = sql(
                stmt.query_map(
                    params![workspace_id.to_string(), mac, owner_kind.as_str()],
                    |r| r.get::<_, String>(0),
                ),
                "token search",
            )?;
            let mut set = std::collections::HashSet::new();
            for r in rows {
                set.insert(sql(r, "token row")?);
            }
            per_token.push(set);
        }
        let mut iter = per_token.into_iter();
        let mut acc = iter.next().unwrap_or_default();
        for next in iter {
            acc = acc.intersection(&next).cloned().collect();
        }
        let mut out: Vec<String> = acc.into_iter().collect();
        out.sort();
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------
pub mod setting {
    use super::*;

    pub fn get(db: &Db, scope: &str, key: &str) -> Result<Option<serde_json::Value>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare("SELECT value_json FROM setting WHERE scope = ?1 AND key = ?2"),
            "prepare setting read",
        )?;
        let raw = sql(
            stmt.query_row(params![scope, key], |r| r.get::<_, String>(0))
                .optional(),
            "read setting",
        )?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s).ok()),
            None => Ok(None),
        }
    }

    pub fn set(db: &Db, scope: &str, key: &str, value: &serde_json::Value) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "INSERT INTO setting(scope, key, value_json, updated_at) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(scope, key) DO UPDATE SET value_json = excluded.value_json,
                    updated_at = excluded.updated_at",
                params![scope, key, value.to_string(), apiwall_core::now_millis()],
            ),
            "write setting",
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Provider catalog
// ---------------------------------------------------------------------------
pub mod provider {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ProviderRecord {
        pub id: String,
        pub display_name: String,
        pub adapter_key: String,
        pub default_base_url: Option<String>,
        pub docs_url: Option<String>,
        pub capabilities_json: String,
        pub is_builtin: bool,
    }

    pub fn upsert(db: &Db, p: &ProviderRecord) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "INSERT INTO provider(id, display_name, adapter_key, default_base_url, docs_url,
                     capabilities_json, is_builtin)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                    display_name = excluded.display_name,
                    adapter_key = excluded.adapter_key,
                    default_base_url = excluded.default_base_url,
                    docs_url = excluded.docs_url,
                    capabilities_json = excluded.capabilities_json,
                    is_builtin = excluded.is_builtin",
                params![
                    p.id,
                    p.display_name,
                    p.adapter_key,
                    p.default_base_url,
                    p.docs_url,
                    p.capabilities_json,
                    p.is_builtin as i64
                ],
            ),
            "upsert provider",
        )?;
        Ok(())
    }

    pub fn list(db: &Db) -> Result<Vec<ProviderRecord>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT id, display_name, adapter_key, default_base_url, docs_url,
                        capabilities_json, is_builtin
                 FROM provider ORDER BY is_builtin DESC, id",
            ),
            "prepare provider list",
        )?;
        let rows = sql(
            stmt.query_map([], |r| {
                Ok(ProviderRecord {
                    id: r.get(0)?,
                    display_name: r.get(1)?,
                    adapter_key: r.get(2)?,
                    default_base_url: r.get(3)?,
                    docs_url: r.get(4)?,
                    capabilities_json: r.get(5)?,
                    is_builtin: r.get::<_, i64>(6)? != 0,
                })
            }),
            "query providers",
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(sql(row, "provider row")?);
        }
        Ok(out)
    }

    pub fn get(db: &Db, id: &str) -> Result<Option<ProviderRecord>> {
        Ok(list(db)?.into_iter().find(|p| p.id == id))
    }
}

// ---------------------------------------------------------------------------
// Credentials and their secret fields
// ---------------------------------------------------------------------------
pub mod credential {
    use super::*;

    #[derive(Debug, Clone)]
    pub struct Credential {
        pub id: Uuid,
        pub workspace_id: Uuid,
        pub kind: String,
        pub fingerprint: Option<Vec<u8>>,
        pub provider_ref_mac: Vec<u8>,
        pub requires_reauth: String,
        pub key_generation: u32,
        pub status: String,
        pub expires_at: Option<i64>,
        pub rotate_after_days: Option<i64>,
        pub last_validated_at: Option<i64>,
        pub last_used_at: Option<i64>,
        pub usage_count: i64,
        pub created_at: i64,
        pub updated_at: i64,
        pub deleted_at: Option<i64>,
    }

    /// A credential row plus its decrypted display metadata.
    #[derive(Debug, Clone)]
    pub struct CredentialView {
        pub row: Credential,
        pub label: String,
        pub provider_id: String,
        pub description: Option<String>,
        pub environment: Option<String>,
    }

    pub struct NewCredential<'a> {
        pub id: Uuid,
        pub workspace_id: Uuid,
        pub kind: &'a str,
        pub fingerprint: Option<Vec<u8>>,
        pub provider_ref_mac: Vec<u8>,
        pub expires_at: Option<i64>,
        pub rotate_after_days: Option<i64>,
        pub requires_reauth: &'a str,
        pub now: i64,
    }

    pub fn insert(db: &Db, c: &NewCredential<'_>) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "INSERT INTO credential(id, workspace_id, kind, fingerprint, provider_ref_mac,
                     expires_at, rotate_after_days, requires_reauth, created_at, updated_at, status)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10)",
                params![
                    c.id.to_string(),
                    c.workspace_id.to_string(),
                    c.kind,
                    c.fingerprint,
                    c.provider_ref_mac,
                    c.expires_at,
                    c.rotate_after_days,
                    c.requires_reauth,
                    c.now,
                    CredentialStatus::Unvalidated.as_str()
                ],
            ),
            "insert credential",
        )?;
        Ok(())
    }

    fn map_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Credential> {
        Ok(Credential {
            id: Uuid::parse_str(&r.get::<_, String>(0)?).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
            workspace_id: Uuid::parse_str(&r.get::<_, String>(1)?).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
            kind: r.get(2)?,
            fingerprint: r.get(3)?,
            provider_ref_mac: r.get(4)?,
            requires_reauth: r.get(5)?,
            key_generation: r.get::<_, i64>(6)? as u32,
            status: r.get(7)?,
            expires_at: r.get(8)?,
            rotate_after_days: r.get(9)?,
            last_validated_at: r.get(10)?,
            last_used_at: r.get(11)?,
            usage_count: r.get(12)?,
            created_at: r.get(13)?,
            updated_at: r.get(14)?,
            deleted_at: r.get(15)?,
        })
    }

    const COLUMNS: &str = "id, workspace_id, kind, fingerprint, provider_ref_mac,
        requires_reauth, key_generation, status, expires_at, rotate_after_days,
        last_validated_at, last_used_at, usage_count, created_at, updated_at, deleted_at";

    pub fn get(db: &Db, id: Uuid) -> Result<Option<Credential>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(&format!("SELECT {COLUMNS} FROM credential WHERE id = ?1")),
            "prepare credential read",
        )?;
        sql(
            stmt.query_row([id.to_string()], map_row).optional(),
            "read credential",
        )
    }

    pub fn list(db: &Db, workspace_id: Uuid) -> Result<Vec<Credential>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(&format!(
                "SELECT {COLUMNS} FROM credential
                 WHERE workspace_id = ?1 AND deleted_at IS NULL ORDER BY created_at DESC"
            )),
            "prepare credential list",
        )?;
        let rows = sql(
            stmt.query_map([workspace_id.to_string()], map_row),
            "query credentials",
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(sql(r, "credential row")?);
        }
        Ok(out)
    }

    pub fn all_in_vault(db: &Db) -> Result<Vec<Credential>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(&format!(
                "SELECT {COLUMNS} FROM credential WHERE deleted_at IS NULL ORDER BY created_at DESC"
            )),
            "prepare credential list",
        )?;
        let rows = sql(stmt.query_map([], map_row), "query credentials")?;
        let mut out = Vec::new();
        for r in rows {
            out.push(sql(r, "credential row")?);
        }
        Ok(out)
    }

    pub fn set_status(db: &Db, id: Uuid, status: CredentialStatus, now: i64) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "UPDATE credential SET status = ?1, last_validated_at = ?2, updated_at = ?2 WHERE id = ?3",
                params![status.as_str(), now, id.to_string()],
            ),
            "update credential status",
        )?;
        Ok(())
    }

    pub fn touch_used(db: &Db, id: Uuid, now: i64) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "UPDATE credential SET last_used_at = ?1, usage_count = usage_count + 1 WHERE id = ?2",
                params![now, id.to_string()],
            ),
            "record credential use",
        )?;
        Ok(())
    }

    pub fn soft_delete(db: &Db, id: Uuid, now: i64) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "UPDATE credential SET deleted_at = ?1 WHERE id = ?2",
                params![now, id.to_string()],
            ),
            "delete credential",
        )?;
        Ok(())
    }

    /// Hard delete. Field rows and versions cascade.
    pub fn purge(db: &Db, id: Uuid) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute("DELETE FROM credential WHERE id = ?1", [id.to_string()]),
            "purge credential",
        )?;
        Ok(())
    }

    pub fn find_by_fingerprint(db: &Db, fp: &[u8]) -> Result<Option<Uuid>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard
                .prepare("SELECT id FROM credential WHERE fingerprint = ?1 AND deleted_at IS NULL"),
            "prepare fingerprint lookup",
        )?;
        let found = sql(
            stmt.query_row([fp], |r| r.get::<_, String>(0)).optional(),
            "fingerprint lookup",
        )?;
        match found {
            Some(s) => Ok(Some(parse_uuid(&s)?)),
            None => Ok(None),
        }
    }

    pub fn field_count(db: &Db, id: Uuid) -> Result<i64> {
        let guard = db.conn();
        sql(
            guard.query_row(
                "SELECT COUNT(*) FROM credential_field WHERE credential_id = ?1",
                [id.to_string()],
                |r| r.get(0),
            ),
            "count fields",
        )
    }

    /// Write a secret field. Every write supersedes the previous ciphertext, which is retained
    /// in `secret_version` under its original key generation.
    // The sealing helpers take each component of the encryption context as its own argument on
    // purpose: bundling them into a struct would make it easy to pass the wrong owner id, and a
    // wrong context silently fails to open rather than reporting a mistake.
    #[allow(clippy::too_many_arguments)]
    pub fn put_field(
        db: &Db,
        sealer: &Sealer<'_>,
        workspace_id: Uuid,
        credential_id: Uuid,
        field: &str,
        plaintext: &[u8],
        reason: &str,
        now: i64,
    ) -> Result<()> {
        let current: Option<i64> = {
            let guard = db.conn();
            let mut stmt = sql(
                guard.prepare(
                    "SELECT version FROM credential_field WHERE credential_id = ?1 AND field = ?2",
                ),
                "prepare field version",
            )?;
            sql(
                stmt.query_row(params![credential_id.to_string(), field], |r| r.get(0))
                    .optional(),
                "read field version",
            )?
        };

        let target = SealTarget::new(
            Purpose::FieldKey,
            OwnerKind::Credential,
            credential_id.to_string(),
            field,
            1,
            current.map(|v| v as u64 + 1).unwrap_or(1),
        );
        let sealed = sealer.seal(workspace_id, &target, plaintext)?;

        db.in_tx(|tx| {
            if let Some(v) = current {
                sql(
                    tx.execute(
                        "INSERT OR REPLACE INTO secret_version(credential_id, field, version,
                            enc_version, key_generation, kdf_salt, nonce, ciphertext, aad_digest,
                            reason, created_at)
                         SELECT credential_id, field, version, enc_version, key_generation,
                            kdf_salt, nonce, ciphertext, aad_digest, ?3, updated_at
                         FROM credential_field WHERE credential_id = ?1 AND field = ?2",
                        params![credential_id.to_string(), field, reason],
                    ),
                    "archive previous secret",
                )?;
                let _ = v;
            }
            sql(
                tx.execute(
                    "INSERT INTO credential_field(credential_id, field, version, enc_version,
                        key_generation, kdf_salt, nonce, ciphertext, aad_digest, created_at, updated_at)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
                     ON CONFLICT(credential_id, field) DO UPDATE SET
                        version = excluded.version,
                        enc_version = excluded.enc_version,
                        key_generation = excluded.key_generation,
                        kdf_salt = excluded.kdf_salt,
                        nonce = excluded.nonce,
                        ciphertext = excluded.ciphertext,
                        aad_digest = excluded.aad_digest,
                        updated_at = excluded.updated_at",
                    params![
                        credential_id.to_string(),
                        field,
                        (current.unwrap_or(0) + 1),
                        sealed.enc_version as i64,
                        sealed.key_generation as i64,
                        sealed.kdf_salt,
                        sealed.nonce,
                        sealed.ciphertext,
                        sealed.aad_digest,
                        now
                    ],
                ),
                "write secret field",
            )?;
            Ok(())
        })
    }

    pub fn get_field(
        db: &Db,
        sealer: &Sealer<'_>,
        workspace_id: Uuid,
        credential_id: Uuid,
        field: &str,
    ) -> Result<apiwall_core::SecretBytes> {
        let row = {
            let guard = db.conn();
            let mut stmt = sql(
                guard.prepare(
                    "SELECT version, enc_version, key_generation, kdf_salt, nonce, ciphertext, aad_digest
                     FROM credential_field WHERE credential_id = ?1 AND field = ?2",
                ),
                "prepare field read",
            )?;
            sql(
                stmt.query_row(params![credential_id.to_string(), field], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                    ))
                })
                .optional(),
                "read secret field",
            )?
        };
        let Some((version, enc_version, gen, salt, nonce, ct, digest)) = row else {
            return Err(ApiWallError::NotFound);
        };
        let target = SealTarget::new(
            Purpose::FieldKey,
            OwnerKind::Credential,
            credential_id.to_string(),
            field,
            1,
            version as u64,
        );
        let s = stored(enc_version, gen, salt, nonce, ct, digest);
        sealer.open(workspace_id, &target, &s)
    }

    pub fn field_names(db: &Db, credential_id: Uuid) -> Result<Vec<String>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT field FROM credential_field WHERE credential_id = ?1 ORDER BY field",
            ),
            "prepare field names",
        )?;
        let rows = sql(
            stmt.query_map([credential_id.to_string()], |r| r.get::<_, String>(0)),
            "fields",
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(sql(r, "field name")?);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Validation history and usage
// ---------------------------------------------------------------------------
pub mod monitoring {
    use super::*;

    #[derive(Debug, Clone, serde::Serialize)]
    pub struct ValidationRun {
        pub started_at: i64,
        pub finished_at: i64,
        pub connectivity: String,
        pub auth: String,
        pub outcome: String,
        pub http_status: Option<i64>,
        pub latency_ms: Option<i64>,
        pub adapter_version: String,
        pub error_class: Option<String>,
        pub scope_hint: Option<String>,
    }

    pub fn record_validation(db: &Db, credential_id: Uuid, run: &ValidationRun) -> Result<()> {
        let guard = db.conn();
        sql(
            guard.execute(
                "INSERT INTO validation_run(id, credential_id, started_at, finished_at,
                    connectivity, auth, outcome, http_status, latency_ms, adapter_version,
                    error_class, scope_hint)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    apiwall_core::new_id().to_string(),
                    credential_id.to_string(),
                    run.started_at,
                    run.finished_at,
                    run.connectivity,
                    run.auth,
                    run.outcome,
                    run.http_status,
                    run.latency_ms,
                    run.adapter_version,
                    run.error_class,
                    run.scope_hint
                ],
            ),
            "record validation",
        )?;
        Ok(())
    }

    pub fn history(db: &Db, credential_id: Uuid, limit: i64) -> Result<Vec<ValidationRun>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT started_at, finished_at, connectivity, auth, outcome, http_status,
                        latency_ms, adapter_version, error_class, scope_hint
                 FROM validation_run WHERE credential_id = ?1
                 ORDER BY started_at DESC LIMIT ?2",
            ),
            "prepare validation history",
        )?;
        let rows = sql(
            stmt.query_map(params![credential_id.to_string(), limit], |r| {
                Ok(ValidationRun {
                    started_at: r.get(0)?,
                    finished_at: r.get(1)?,
                    connectivity: r.get(2)?,
                    auth: r.get(3)?,
                    outcome: r.get(4)?,
                    http_status: r.get(5)?,
                    latency_ms: r.get(6)?,
                    adapter_version: r.get(7)?,
                    error_class: r.get(8)?,
                    scope_hint: r.get(9)?,
                })
            }),
            "query validation history",
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(sql(r, "validation row")?);
        }
        Ok(out)
    }

    #[derive(Debug, Clone)]
    pub struct UsagePoint {
        pub metric: String,
        pub value: i64,
        pub unit: Option<String>,
        pub window_start: i64,
        pub window_end: i64,
        pub granularity: String,
        pub source: String,
    }

    pub fn record_usage(
        db: &Db,
        credential_id: Uuid,
        points: &[UsagePoint],
        now: i64,
    ) -> Result<()> {
        let guard = db.conn();
        for p in points {
            sql(
                guard.execute(
                    "INSERT INTO usage_snapshot(id, credential_id, metric, window_start,
                        window_end, value_num, unit, granularity, source, captured_at)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(credential_id, metric, window_start, window_end, granularity)
                     DO UPDATE SET value_num = excluded.value_num, captured_at = excluded.captured_at",
                    params![
                        apiwall_core::new_id().to_string(),
                        credential_id.to_string(),
                        p.metric,
                        p.window_start,
                        p.window_end,
                        p.value,
                        p.unit,
                        p.granularity,
                        p.source,
                        now
                    ],
                ),
                "record usage",
            )?;
        }
        Ok(())
    }

    pub fn usage(db: &Db, credential_id: Uuid, limit: i64) -> Result<Vec<UsagePoint>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT metric, value_num, unit, window_start, window_end, granularity, source
                 FROM usage_snapshot WHERE credential_id = ?1
                 ORDER BY captured_at DESC LIMIT ?2",
            ),
            "prepare usage query",
        )?;
        let rows = sql(
            stmt.query_map(params![credential_id.to_string(), limit], |r| {
                Ok(UsagePoint {
                    metric: r.get(0)?,
                    value: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                    unit: r.get(2)?,
                    window_start: r.get(3)?,
                    window_end: r.get(4)?,
                    granularity: r.get(5)?,
                    source: r.get(6)?,
                })
            }),
            "query usage",
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(sql(r, "usage row")?);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Audit log: keyed MAC chain
// ---------------------------------------------------------------------------
pub mod audit {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;

    #[derive(Debug, Clone)]
    pub struct AuditEvent {
        pub seq: i64,
        pub ts: i64,
        pub actor: String,
        pub action: String,
        pub target_kind: Option<String>,
        pub target_id: Option<String>,
        pub result: String,
        pub key_generation: i64,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Verification {
        /// Internally consistent up to the recorded head.
        Verified {
            events: i64,
        },
        /// The first record whose MAC or link does not check out.
        Tampered {
            seq: i64,
        },
        /// The head is inconsistent with the chain, or the chain is shorter than the head.
        /// Without an external checkpoint this is a hint, not proof.
        TruncationSuspected {
            head_seq: i64,
            chain_len: i64,
        },
        Empty,
    }

    const GENESIS_LABEL: &[u8] = b"APIWALL-AUDIT-GENESIS";

    #[allow(clippy::too_many_arguments)]
    fn canon(
        seq: i64,
        ts: i64,
        actor: &str,
        action: &str,
        target_kind: Option<&str>,
        target_id: Option<&str>,
        result: &str,
        key_generation: i64,
        detail_digest: &[u8],
        prev: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"APIWALL-AUDIT");
        out.push(1);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&ts.to_be_bytes());
        for part in [actor.as_bytes(), action.as_bytes()] {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        for part in [
            target_kind.unwrap_or("").as_bytes(),
            target_id.unwrap_or("").as_bytes(),
        ] {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        out.extend_from_slice(&(result.len() as u16).to_be_bytes());
        out.extend_from_slice(result.as_bytes());
        out.extend_from_slice(&key_generation.to_be_bytes());
        out.extend_from_slice(&(detail_digest.len() as u16).to_be_bytes());
        out.extend_from_slice(detail_digest);
        out.extend_from_slice(prev);
        out
    }

    fn mac(key: &Key, data: &[u8]) -> Vec<u8> {
        key.expose(|kb| {
            let mut m = HmacSha256::new_from_slice(&kb[..]).expect("HMAC accepts any key length");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        })
    }

    fn digest(bytes: &[u8]) -> [u8; 32] {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(b"APIWALL-AUDIT-DETAIL");
        h.update(bytes);
        h.finalize().into()
    }

    struct Head {
        seq: i64,
        mac: Vec<u8>,
    }

    fn read_head(tx: &Transaction<'_>, key: &Key, vault_id: Uuid) -> Result<Head> {
        let existing: Option<(i64, Vec<u8>)> = sql(
            tx.query_row("SELECT seq, mac FROM audit_head WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional(),
            "read audit head",
        )?;
        match existing {
            Some((seq, mac)) => Ok(Head { seq, mac }),
            None => {
                let mut genesis = GENESIS_LABEL.to_vec();
                genesis.extend_from_slice(vault_id.as_bytes());
                Ok(Head {
                    seq: 0,
                    mac: mac(key, &genesis),
                })
            }
        }
    }

    /// Append an event. `detail`, when present, is encrypted under the audit key and covered by
    /// the chain, so audit details are as confidential as the rest of the vault and cannot be
    /// altered without breaking the chain.
    // The sealing helpers take each component of the encryption context as its own argument on
    // purpose: bundling them into a struct would make it easy to pass the wrong owner id, and a
    // wrong context silently fails to open rather than reporting a mistake.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        db: &Db,
        keyring: &Keyring,
        actor: &str,
        action: &str,
        target_kind: Option<&str>,
        target_id: Option<&str>,
        result: &str,
        detail: Option<&str>,
    ) -> Result<i64> {
        let key = keyring
            .derive_vault_key(Purpose::AuditMac)
            .map_err(crate::sealed::crypto_err)?;
        let vault_id = keyring.vault_id();
        let now = apiwall_core::now_millis();

        db.in_tx(|tx| {
            let head = read_head(tx, &key, vault_id)?;
            let seq = head.seq + 1;

            let (detail_nonce, detail_enc, detail_digest) = match detail {
                Some(text) => {
                    let aad = {
                        let mut a = b"APIWALL-AUDIT-DETAIL-AAD".to_vec();
                        a.extend_from_slice(&seq.to_be_bytes());
                        a
                    };
                    let (nonce, ct) = apiwall_crypto::aead::seal_raw(&key, &aad, text.as_bytes())
                        .map_err(crate::sealed::crypto_err)?;
                    let d = digest(&ct);
                    (Some(nonce), Some(ct), d.to_vec())
                }
                None => (None, None, Vec::new()),
            };

            let payload = canon(
                seq,
                now,
                actor,
                action,
                target_kind,
                target_id,
                result,
                1,
                &detail_digest,
                &head.mac,
            );
            let this_mac = mac(&key, &payload);

            sql(
                tx.execute(
                    "INSERT INTO audit_event(seq, ts, actor, action, target_kind, target_id,
                        result, key_generation, detail_aad_digest, detail_nonce, detail_enc,
                        prev_mac, mac)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, ?10, ?11, ?12)",
                    params![
                        seq,
                        now,
                        actor,
                        action,
                        target_kind,
                        target_id,
                        result,
                        if detail_digest.is_empty() {
                            None
                        } else {
                            Some(detail_digest.to_vec())
                        },
                        detail_nonce,
                        detail_enc,
                        head.mac,
                        this_mac
                    ],
                ),
                "append audit event",
            )?;
            sql(
                tx.execute(
                    "INSERT INTO audit_head(id, seq, mac, key_generation) VALUES(1, ?1, ?2, 1)
                     ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, mac = excluded.mac,
                        key_generation = excluded.key_generation",
                    params![seq, this_mac],
                ),
                "update audit head",
            )?;
            Ok(seq)
        })
    }

    pub fn verify(db: &Db, keyring: &Keyring) -> Result<Verification> {
        let key = keyring
            .derive_vault_key(Purpose::AuditMac)
            .map_err(crate::sealed::crypto_err)?;
        let vault_id = keyring.vault_id();
        let guard = db.conn();

        let mut stmt = sql(
            guard.prepare(
                "SELECT seq, ts, actor, action, target_kind, target_id, result, key_generation,
                        detail_aad_digest, prev_mac, mac
                 FROM audit_event ORDER BY seq ASC",
            ),
            "prepare audit verify",
        )?;
        let rows = sql(
            stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Option<Vec<u8>>>(8)?,
                    r.get::<_, Vec<u8>>(9)?,
                    r.get::<_, Vec<u8>>(10)?,
                ))
            }),
            "query audit events",
        )?;

        let mut collected = Vec::new();
        for r in rows {
            collected.push(sql(r, "audit row")?);
        }
        drop(stmt);

        let head: Option<(i64, Vec<u8>)> = sql(
            guard
                .query_row("SELECT seq, mac FROM audit_head WHERE id = 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional(),
            "read audit head",
        )?;
        drop(guard);

        if collected.is_empty() {
            return Ok(Verification::Empty);
        }

        let mut genesis = GENESIS_LABEL.to_vec();
        genesis.extend_from_slice(vault_id.as_bytes());
        let mut prev = mac(&key, &genesis);
        let mut count = 0i64;

        for (
            seq,
            ts,
            actor,
            action,
            target_kind,
            target_id,
            result,
            gen,
            detail_digest,
            prev_mac,
            this_mac,
        ) in collected
        {
            let detail_bytes = detail_digest.unwrap_or_default();
            let payload = canon(
                seq,
                ts,
                &actor,
                &action,
                target_kind.as_deref(),
                target_id.as_deref(),
                &result,
                gen,
                &detail_bytes,
                &prev_mac,
            );
            let expected = mac(&key, &payload);
            if prev_mac != prev || expected != this_mac {
                return Ok(Verification::Tampered { seq });
            }
            prev = this_mac;
            count += 1;
        }

        match head {
            Some((head_seq, head_mac)) if head_seq == count && head_mac == prev => {
                Ok(Verification::Verified { events: count })
            }
            Some((head_seq, _)) => Ok(Verification::TruncationSuspected {
                head_seq,
                chain_len: count,
            }),
            None => Ok(Verification::TruncationSuspected {
                head_seq: 0,
                chain_len: count,
            }),
        }
    }

    pub fn list(db: &Db, limit: i64) -> Result<Vec<AuditEvent>> {
        let guard = db.conn();
        let mut stmt = sql(
            guard.prepare(
                "SELECT seq, ts, actor, action, target_kind, target_id, result, key_generation
                 FROM audit_event ORDER BY seq DESC LIMIT ?1",
            ),
            "prepare audit list",
        )?;
        let rows = sql(
            stmt.query_map([limit], |r| {
                Ok(AuditEvent {
                    seq: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target_kind: r.get(4)?,
                    target_id: r.get(5)?,
                    result: r.get(6)?,
                    key_generation: r.get(7)?,
                })
            }),
            "query audit list",
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(sql(r, "audit event")?);
        }
        Ok(out)
    }

    /// Record an external anchor. Deliberately manual: the only real protection against
    /// truncation is a copy of the head outside this database.
    pub fn checkpoint(db: &Db, external_ref: &str) -> Result<(i64, Vec<u8>)> {
        let guard = db.conn();
        let head: (i64, Vec<u8>) = sql(
            guard.query_row("SELECT seq, mac FROM audit_head WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            }),
            "read audit head",
        )?;
        sql(
            guard.execute(
                "INSERT OR REPLACE INTO audit_checkpoint(seq, mac, created_at, external_ref)
                 VALUES(?1, ?2, ?3, ?4)",
                params![head.0, head.1, apiwall_core::now_millis(), external_ref],
            ),
            "write checkpoint",
        )?;
        Ok(head)
    }

    pub fn export_checkpoint_json(db: &Db, vault_id: Uuid) -> Result<String> {
        let guard = db.conn();
        let head: Option<(i64, Vec<u8>)> = sql(
            guard
                .query_row("SELECT seq, mac FROM audit_head WHERE id = 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional(),
            "read audit head",
        )?;
        drop(guard);
        let (seq, mac) = head.unwrap_or((0, Vec::new()));
        Ok(serde_json::json!({
            "vault_id": vault_id.to_string(),
            "seq": seq,
            "mac": hex::encode(&mac),
            "exported_at": apiwall_core::now_millis(),
            "note": "Without this external copy, truncation of the audit log cannot be ruled out."
        })
        .to_string())
    }
}

// ---------------------------------------------------------------------------
// Re-exports used by the application layer
// ---------------------------------------------------------------------------
pub use credential::{Credential, CredentialView, NewCredential};
pub use keymaterial::KeyMaterial;
pub use monitoring::{UsagePoint, ValidationRun};
pub use provider::ProviderRecord;
pub use workspace::Workspace;

/// Marker type so callers can name the sealed representation without importing the module.
pub type SealedValue = StoredSealed;

/// Redaction helper for placeholders that must never carry a value.
pub fn redacted_label() -> Redacted {
    Redacted::new("unavailable")
}
