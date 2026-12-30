//! Database handle: pragmas, migrations, and single-instance locking.

use crate::schema::{DDL_V1, DDL_V2, FORMAT_VERSION, SCHEMA_VERSION};
use apiwall_core::{ApiWallError, Result};
use rusqlite::{Connection, OptionalExtension, Transaction};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// SQLite error messages never contain bound parameter values for the statements this crate
/// issues (constraint violations name columns, not rows), and secrets are never bound as
/// plaintext anyway. Forwarding the message is therefore worth the large debugging benefit.
fn sql<T>(r: rusqlite::Result<T>, context: &'static str) -> Result<T> {
    r.map_err(|e| ApiWallError::storage(format!("{context}: {e}")))
}

pub struct Db {
    conn: Mutex<Connection>,
    path: PathBuf,
    _lock: Option<FileLock>,
}

impl Db {
    /// Open (creating if absent) and migrate.
    pub fn open(path: impl AsRef<Path>) -> Result<Db> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    ApiWallError::Io(format!("cannot create vault directory: {e}").into())
                })?;
            }
        }
        let existed = path.exists();
        let lock = FileLock::acquire(&path)?;
        let conn = sql(Connection::open(&path), "open vault")?;
        apply_pragmas(&conn)?;
        if existed {
            // A migration that fails halfway can leave the vault unusable, so the file is copied
            // before any schema change. Identical vaults are not migrated twice, so an existing
            // backup is only ever written once per version.
            let version: i64 = sql(
                conn.query_row("PRAGMA user_version", [], |r| r.get(0)),
                "read schema version",
            )?;
            if version > 0 && version < SCHEMA_VERSION {
                snapshot_before_migration(&conn, &path, version)?;
            }
        }
        let db = Db {
            conn: Mutex::new(conn),
            path,
            _lock: Some(lock),
        };
        db.migrate()?;
        if !existed {
            db.meta_set("created_at", &apiwall_core::time::now_millis().to_string())?;
        }
        Ok(db)
    }

    /// Open a path only when it exists, so "create vault" and "unlock vault" stay distinct.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Db> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(ApiWallError::VaultNotFound);
        }
        Db::open(path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run a closure inside a transaction.
    pub fn in_tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut guard = self.conn();
        let tx = sql(guard.transaction(), "begin transaction")?;
        let out = f(&tx)?;
        sql(tx.commit(), "commit transaction")?;
        Ok(out)
    }

    fn migrate(&self) -> Result<()> {
        let mut guard = self.conn();
        let current: i64 = sql(
            guard.query_row("PRAGMA user_version", [], |r| r.get(0)),
            "read schema version",
        )?;
        if current > SCHEMA_VERSION {
            return Err(ApiWallError::UnsupportedVaultFormat {
                found: current as u16,
                supported: SCHEMA_VERSION as u16,
            });
        }
        if current == SCHEMA_VERSION {
            return Ok(());
        }
        if current < 1 {
            let tx = sql(guard.transaction(), "begin migration v1")?;
            sql(tx.execute_batch(DDL_V1), "apply schema")?;
            sql(
                tx.execute_batch("PRAGMA user_version = 1"),
                "set schema version",
            )?;
            sql(tx.commit(), "commit migration v1")?;
        }
        if current < 2 {
            // v2 rebuilds `credential`. SQLite ignores `foreign_keys` inside a transaction, so it
            // has to be switched off here, checked afterwards, and switched back on even when the
            // migration fails.
            sql(
                guard.execute_batch("PRAGMA foreign_keys = OFF"),
                "disable foreign keys for migration",
            )?;
            let applied = (|| {
                let tx = sql(guard.transaction(), "begin migration v2")?;
                sql(tx.execute_batch(DDL_V2), "apply schema v2")?;
                sql(tx.commit(), "commit migration v2")?;
                let violations: i64 = sql(
                    guard.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                        r.get(0)
                    }),
                    "check foreign keys",
                )?;
                if violations != 0 {
                    return Err(ApiWallError::storage(format!(
                        "migration v2 left {violations} dangling references"
                    )));
                }
                let tx = sql(guard.transaction(), "begin schema version update")?;
                sql(
                    tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}")),
                    "set schema version",
                )?;
                sql(tx.commit(), "commit schema version")?;
                Ok(())
            })();
            sql(
                guard.execute_batch("PRAGMA foreign_keys = ON"),
                "re-enable foreign keys",
            )?;
            applied?;
        }
        Ok(())
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<String>> {
        let guard = self.conn();
        let mut stmt = sql(
            guard.prepare("SELECT value FROM meta WHERE key = ?1"),
            "prepare",
        )?;
        sql(
            stmt.query_row([key], |r| r.get::<_, String>(0)).optional(),
            "read meta",
        )
    }

    pub fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.in_tx(|tx| {
            sql(
                tx.execute(
                    "INSERT INTO meta(key, value) VALUES(?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    rusqlite::params![key, value],
                ),
                "write meta",
            )?;
            Ok(())
        })
    }

    /// Transactional variant for callers already inside a transaction.
    pub fn meta_set_tx(tx: &Transaction<'_>, key: &str, value: &str) -> Result<()> {
        sql(
            tx.execute(
                "INSERT INTO meta(key, value) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rusqlite::params![key, value],
            ),
            "write meta",
        )?;
        Ok(())
    }

    pub fn vault_id(&self) -> Result<uuid::Uuid> {
        let raw = self
            .meta_get("vault_id")?
            .ok_or_else(|| ApiWallError::storage("vault is missing its identifier"))?;
        uuid::Uuid::parse_str(&raw)
            .map_err(|_| ApiWallError::storage("vault identifier is malformed"))
    }

    /// The declared vault file format version, checked before anything is decrypted.
    pub fn format_version(&self) -> Result<u16> {
        Ok(self
            .meta_get("format_version")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(FORMAT_VERSION))
    }

    /// Flush the write-ahead log into the main database file.
    pub fn checkpoint(&self) -> Result<()> {
        let guard = self.conn();
        sql(
            guard.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)"),
            "checkpoint",
        )?;
        Ok(())
    }
}

/// Copy a vault before it is migrated, so a half-finished upgrade can always be undone.
///
/// The file is copied with `VACUUM INTO`, not with a byte copy: in WAL mode the main file alone
/// is missing the committed pages still sitting in the write-ahead log, so a plain `fs::copy`
/// would produce a snapshot that is silently older than the data.
fn snapshot_before_migration(conn: &Connection, path: &Path, from_version: i64) -> Result<()> {
    let mut target = path.as_os_str().to_os_string();
    target.push(format!(".pre-v{from_version}-to-v{SCHEMA_VERSION}.bak"));
    let target = PathBuf::from(target);
    if target.exists() {
        return Ok(());
    }
    let literal = target
        .to_str()
        .ok_or_else(|| ApiWallError::storage("vault path is not valid UTF-8"))?
        .replace('\'', "''");
    sql(
        conn.execute_batch(&format!("VACUUM INTO '{literal}'")),
        "snapshot vault before migration",
    )?;
    Ok(())
}

fn apply_pragmas(conn: &Connection) -> Result<()> {
    // `journal_mode` returns a row, so it cannot go through `pragma_update`.
    let mode: String = sql(
        conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0)),
        "enable WAL",
    )?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(ApiWallError::storage(
            "WAL mode could not be enabled on this file system",
        ));
    }
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = NORMAL;
         PRAGMA auto_vacuum = INCREMENTAL;",
    )
    .map_err(|e| ApiWallError::storage(format!("configure vault: {e}")))?;
    Ok(())
}

/// Advisory lock so two processes cannot open the same vault.
///
/// SQLite's own locking protects the file, but not against a second process holding a stale
/// in-memory key set, so the application takes an explicit lock for the whole session.
struct FileLock {
    /// Held for the lifetime of the lock. On Unix this is the `flock` holder; on Windows the
    /// exclusive open is itself the lock.
    #[allow(dead_code)]
    file: std::fs::File,
    path: PathBuf,
}

impl FileLock {
    #[cfg(unix)]
    fn acquire(vault: &Path) -> Result<Self> {
        use std::os::unix::io::AsRawFd;
        let path = lock_path(vault);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| ApiWallError::Io(format!("cannot create the lock file: {e}").into()))?;
        // SAFETY: a valid descriptor borrowed from `file`, which outlives the lock.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(ApiWallError::VaultInUse);
        }
        Ok(FileLock { file, path })
    }

    /// On Windows, `share_mode(0)` denies every other opener, which is the whole guarantee
    /// needed. An explicit `LockFileEx` call would add handle juggling for no benefit.
    #[cfg(windows)]
    fn acquire(vault: &Path) -> Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let path = lock_path(vault);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .map_err(|e| match e.raw_os_error() {
                // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION: another process holds the
                // lock. Other failures (for example access denied because the folder is
                // protected by Windows Defender Controlled Folder Access) must surface as a
                // real filesystem error instead of a misleading "vault in use".
                Some(32) | Some(33) => ApiWallError::VaultInUse,
                _ => ApiWallError::Io(
                    format!(
                        "cannot create the vault lock file next to {}: {e}",
                        vault.display()
                    )
                    .into(),
                ),
            })?;
        Ok(FileLock { file, path })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Best effort. On Windows the file cannot be removed while it is still open, so a
        // zero-byte lock file can remain; exclusivity comes from the open mode, not from the
        // file existing.
        let _ = fs::remove_file(&self.path);
    }
}

fn lock_path(vault: &Path) -> PathBuf {
    let mut s = vault.as_os_str().to_os_string();
    s.push(".lock");
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn db() -> (TempDir, Db) {
        let dir = TempDir::new().unwrap();
        let db = Db::open(dir.path().join("vault.db")).unwrap();
        (dir, db)
    }

    #[test]
    fn pragmas_are_applied() {
        let (_d, db) = db();
        let guard = db.conn();
        let journal: String = guard
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal.to_lowercase(), "wal");
        let fk: i64 = guard
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);
        let secure: i64 = guard
            .query_row("PRAGMA secure_delete", [], |r| r.get(0))
            .unwrap();
        assert_eq!(secure, 1);
        let temp: i64 = guard
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            temp, 2,
            "temp_store must be MEMORY so plaintext never spills to a temp file"
        );
    }

    #[test]
    fn schema_version_is_recorded() {
        let (_d, db) = db();
        let guard = db.conn();
        let v: i64 = guard
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
    }

    #[test]
    fn meta_round_trips() {
        let (_d, db) = db();
        db.meta_set("format_version", "1").unwrap();
        assert_eq!(db.meta_get("format_version").unwrap().as_deref(), Some("1"));
        assert_eq!(db.meta_get("absent").unwrap(), None);
    }

    #[test]
    fn a_newer_schema_is_refused_rather_than_misread() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        {
            let db = Db::open(&path).unwrap();
            db.conn().execute_batch("PRAGMA user_version = 99").unwrap();
        }
        // The advisory lock is released when the first handle drops.
        let err = Db::open(&path).err().unwrap();
        assert!(matches!(err, ApiWallError::UnsupportedVaultFormat { .. }));
    }

    #[test]
    fn a_second_open_of_the_same_vault_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        let _first = Db::open(&path).unwrap();
        let err = Db::open(&path).err().unwrap();
        assert!(matches!(err, ApiWallError::VaultInUse));
    }

    #[test]
    fn open_existing_rejects_a_missing_vault() {
        let dir = TempDir::new().unwrap();
        let err = Db::open_existing(dir.path().join("nope.db")).err().unwrap();
        assert!(matches!(err, ApiWallError::VaultNotFound));
    }

    /// Build a real v1 vault by hand, then let `Db::open` upgrade it. This is the only test that
    /// exercises `DDL_V2` against rows that already exist, including the foreign keys from
    /// `credential_field` into the table that gets rebuilt.
    #[test]
    fn a_v1_vault_upgrades_to_v2_without_losing_credentials() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        let ws = "11111111-1111-1111-1111-111111111111";
        let cred = "22222222-2222-2222-2222-222222222222";
        {
            let conn = Connection::open(&path).unwrap();
            apply_pragmas(&conn).unwrap();
            conn.execute_batch(DDL_V1).unwrap();
            conn.execute_batch(
                "INSERT INTO workspace(id, position, created_at, updated_at)
                   VALUES('11111111-1111-1111-1111-111111111111', 0, 1, 1);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO credential(id, workspace_id, kind, fingerprint, provider_ref_mac,
                     requires_reauth, key_generation, status, created_at, updated_at)
                 VALUES(?1, ?2, 'api_key', X'00ff', X'0102', 'inherit', 1, 'valid', 5, 6)",
                rusqlite::params![cred, ws],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO credential_field(credential_id, field, version, enc_version,
                     key_generation, kdf_salt, nonce, ciphertext, aad_digest, created_at, updated_at)
                 VALUES(?1, 'token', 1, 1, 1, X'00', X'01', X'02', X'03', 5, 6)",
                [cred],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO provider(id, display_name, adapter_key, capabilities_json, is_builtin)
                 VALUES('openai', 'OpenAI', 'openai', '{}', 1)",
                [],
            )
            .unwrap();
            conn.execute_batch("PRAGMA user_version = 1").unwrap();
        }

        let db = Db::open(&path).unwrap();
        let guard = db.conn();

        let version: i64 = guard
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        let (kind, created): (String, i64) = guard
            .query_row(
                "SELECT kind, created_at FROM credential WHERE id = ?1",
                [cred],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((kind.as_str(), created), ("api_key", 5));

        let fields: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM credential_field WHERE credential_id = ?1",
                [cred],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(fields, 1, "secret fields must survive the table rebuild");

        let has_mac: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('credential')
                 WHERE name = 'provider_ref_mac'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_mac, 0, "v2 must not keep the provider MAC column");

        let provider_table: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'provider'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(provider_table, 0, "v2 must drop the provider table");

        let dangling: i64 = guard
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(dangling, 0);
    }

    #[test]
    fn a_v1_vault_is_snapshotted_before_migrating() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        {
            let conn = Connection::open(&path).unwrap();
            apply_pragmas(&conn).unwrap();
            conn.execute_batch(DDL_V1).unwrap();
            conn.execute_batch("PRAGMA user_version = 1").unwrap();
        }
        let _db = Db::open(&path).unwrap();
        let snapshot = dir
            .path()
            .join(format!("vault.db.pre-v1-to-v{SCHEMA_VERSION}.bak"));
        assert!(snapshot.exists(), "a pre-migration snapshot must exist");
        let backup = Connection::open(&snapshot).unwrap();
        let provider_table: i64 = backup
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'provider'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            provider_table, 1,
            "the snapshot must still be the old schema"
        );
    }
}
