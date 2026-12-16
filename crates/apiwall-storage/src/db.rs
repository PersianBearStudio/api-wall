//! Database handle: pragmas, migrations, and single-instance locking.

use crate::schema::{DDL_V1, FORMAT_VERSION, SCHEMA_VERSION};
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
        let tx = sql(guard.transaction(), "begin migration")?;
        sql(tx.execute_batch(DDL_V1), "apply schema")?;
        sql(
            tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}")),
            "set schema version",
        )?;
        sql(tx.commit(), "commit migration")?;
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

/// Advisory lock so two processes cannot open the same vault. SQLite's own locking protects the
/// file, but not against a second process holding a stale in-memory key set.
struct FileLock {
    #[cfg(unix)]
    #[allow(dead_code)] // held so the advisory lock stays held; dropping it releases the lock
    file: std::fs::File,
    #[cfg(windows)]
    handle: std::os::windows::io::OwnedHandle,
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
            .map_err(|e| ApiWallError::Io(format!("cannot create lock file: {e}").into()))?;
        // SAFETY: valid fd borrowed from `file`, which outlives the lock.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(ApiWallError::conflict(
                "this vault is already open in another API Wall process",
            ));
        }
        Ok(FileLock { file, path })
    }

    #[cfg(windows)]
    fn acquire(vault: &Path) -> Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
        };
        let path = lock_path(vault);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .map_err(|e| ApiWallError::Io(format!("cannot create lock file: {e}").into()))?;
        let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED =
            unsafe { std::mem::zeroed() };
        // SAFETY: valid handle, overlapped outlives the call.
        let rc = unsafe {
            LockFileEx(
                file.as_raw_handle() as _,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
        if rc == 0 {
            return Err(ApiWallError::conflict(
                "this vault is already open in another API Wall process",
            ));
        }
        let handle: OwnedHandle = unsafe { OwnedHandle::from_raw_handle(file.into_raw_handle()) };
        Ok(FileLock { handle, path })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Best effort: the operating system releases the lock when the handle closes anyway.
        let _ = fs::remove_file(&self.path);
        #[cfg(windows)]
        {
            let _ = &self.handle;
        }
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
        assert!(matches!(err, ApiWallError::Conflict(_)));
    }

    #[test]
    fn open_existing_rejects_a_missing_vault() {
        let dir = TempDir::new().unwrap();
        let err = Db::open_existing(dir.path().join("nope.db")).err().unwrap();
        assert!(matches!(err, ApiWallError::VaultNotFound));
    }
}
