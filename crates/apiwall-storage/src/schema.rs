//! Schema definition and migrations.
//!
//! Migrations are numbered, forward-only, and applied inside a transaction. A migration that
//! re-encrypts is the riskiest kind, so the current schema is expressed as a single idempotent
//! script and the version is tracked in `meta` as well as in `PRAGMA user_version`.

pub const SCHEMA_VERSION: i64 = 2;
pub const FORMAT_VERSION: u16 = 1;

pub const DDL_V1: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kdf_profile (
  id          TEXT PRIMARY KEY,
  algorithm   TEXT NOT NULL,
  params_json TEXT NOT NULL,
  salt        BLOB NOT NULL,
  created_at  INTEGER NOT NULL,
  retired_at  INTEGER
);

-- Every wrapped key: the password verifier, the vault seed, recovery wraps, workspace keys.
CREATE TABLE IF NOT EXISTS key_material (
  id             TEXT PRIMARY KEY,
  kind           TEXT NOT NULL,
  workspace_id   TEXT,
  epoch          INTEGER NOT NULL DEFAULT 1,
  kdf_profile_id TEXT,
  wrap_algo      TEXT NOT NULL,
  nonce          BLOB NOT NULL,
  wrapped_key    BLOB NOT NULL,
  aad_digest     BLOB NOT NULL,
  created_at     INTEGER NOT NULL,
  retired_at     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_keymat_kind ON key_material(kind, retired_at);

-- Structural only. Names and descriptions live in secure_meta.
CREATE TABLE IF NOT EXISTS workspace (
  id          TEXT PRIMARY KEY,
  position    INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  archived_at INTEGER
);

-- Every human-readable string, encrypted.
CREATE TABLE IF NOT EXISTS secure_meta (
  workspace_id   TEXT NOT NULL,
  owner_kind     TEXT NOT NULL,
  owner_id       TEXT NOT NULL,
  field          TEXT NOT NULL,
  version        INTEGER NOT NULL,
  enc_version    INTEGER NOT NULL,
  key_generation INTEGER NOT NULL,
  kdf_salt       BLOB NOT NULL,
  nonce          BLOB NOT NULL,
  ciphertext     BLOB NOT NULL,
  aad_digest     BLOB NOT NULL,
  updated_at     INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, owner_kind, owner_id, field, version)
);
CREATE INDEX IF NOT EXISTS idx_smeta_scope ON secure_meta(workspace_id, owner_kind, field);

-- Blind index over metadata tokens. Keyed per workspace.
CREATE TABLE IF NOT EXISTS search_token (
  workspace_id TEXT NOT NULL,
  token_mac  BLOB NOT NULL,
  owner_kind TEXT NOT NULL,
  owner_id   TEXT NOT NULL,
  field      TEXT NOT NULL,
  PRIMARY KEY (workspace_id, token_mac, owner_kind, owner_id, field)
);
CREATE INDEX IF NOT EXISTS idx_token_mac ON search_token(workspace_id, token_mac);

CREATE TABLE IF NOT EXISTS provider (
  id                TEXT PRIMARY KEY,
  display_name      TEXT NOT NULL,
  adapter_key       TEXT NOT NULL,
  default_base_url  TEXT,
  docs_url          TEXT,
  capabilities_json TEXT NOT NULL,
  is_builtin        INTEGER NOT NULL DEFAULT 0,
  config_json       TEXT
);


CREATE TABLE IF NOT EXISTS credential (
  id                 TEXT PRIMARY KEY,
  workspace_id       TEXT NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  kind               TEXT NOT NULL,
  fingerprint        BLOB,
  provider_ref_mac   BLOB NOT NULL,
  requires_reauth    TEXT NOT NULL DEFAULT 'inherit',
  key_generation     INTEGER NOT NULL DEFAULT 1,
  status             TEXT NOT NULL DEFAULT 'unvalidated',
  expires_at         INTEGER,
  rotate_after_days  INTEGER,
  last_validated_at  INTEGER,
  last_used_at       INTEGER,
  usage_count        INTEGER NOT NULL DEFAULT 0,
  created_at         INTEGER NOT NULL,
  updated_at         INTEGER NOT NULL,
  deleted_at         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cred_ws ON credential(workspace_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_cred_status ON credential(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_cred_fp ON credential(fingerprint);
CREATE INDEX IF NOT EXISTS idx_cred_provider ON credential(provider_ref_mac);

-- The only table holding credential material.
CREATE TABLE IF NOT EXISTS credential_field (
  credential_id  TEXT NOT NULL REFERENCES credential(id) ON DELETE CASCADE,
  field          TEXT NOT NULL,
  version        INTEGER NOT NULL,
  enc_version    INTEGER NOT NULL,
  key_generation INTEGER NOT NULL,
  kdf_salt       BLOB NOT NULL,
  nonce          BLOB NOT NULL,
  ciphertext     BLOB NOT NULL,
  aad_digest     BLOB NOT NULL,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  PRIMARY KEY (credential_id, field)
);

CREATE TABLE IF NOT EXISTS secret_version (
  credential_id  TEXT NOT NULL REFERENCES credential(id) ON DELETE CASCADE,
  field          TEXT NOT NULL,
  version        INTEGER NOT NULL,
  enc_version    INTEGER NOT NULL,
  key_generation INTEGER NOT NULL,
  kdf_salt       BLOB NOT NULL,
  nonce          BLOB NOT NULL,
  ciphertext     BLOB NOT NULL,
  aad_digest     BLOB NOT NULL,
  reason         TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  PRIMARY KEY (credential_id, field, version)
);



CREATE TABLE IF NOT EXISTS validation_run (
  id                   TEXT PRIMARY KEY,
  credential_id        TEXT NOT NULL REFERENCES credential(id) ON DELETE CASCADE,
  started_at           INTEGER NOT NULL,
  finished_at          INTEGER NOT NULL,
  connectivity         TEXT NOT NULL,
  auth                 TEXT NOT NULL,
  outcome              TEXT NOT NULL,
  http_status          INTEGER,
  latency_ms           INTEGER,
  adapter_version      TEXT NOT NULL,
  error_class          TEXT,
  scope_hint           TEXT
);
CREATE INDEX IF NOT EXISTS idx_vrun ON validation_run(credential_id, started_at DESC);

CREATE TABLE IF NOT EXISTS usage_snapshot (
  id           TEXT PRIMARY KEY,
  credential_id TEXT REFERENCES credential(id) ON DELETE CASCADE,
  metric       TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  window_end   INTEGER NOT NULL,
  value_num    INTEGER,
  unit         TEXT,
  granularity  TEXT NOT NULL,
  source       TEXT NOT NULL,
  captured_at  INTEGER NOT NULL,
  UNIQUE(credential_id, metric, window_start, window_end, granularity)
);



-- Append-only keyed MAC chain.
CREATE TABLE IF NOT EXISTS audit_event (
  seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
  ts                   INTEGER NOT NULL,
  actor                TEXT NOT NULL,
  action               TEXT NOT NULL,
  target_kind          TEXT,
  target_id            TEXT,
  result               TEXT NOT NULL,
  key_generation       INTEGER NOT NULL,
  detail_aad_digest    BLOB,
  detail_nonce         BLOB,
  detail_enc           BLOB,
  prev_mac             BLOB NOT NULL,
  mac                  BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_head (
  id             INTEGER PRIMARY KEY CHECK (id = 1),
  seq            INTEGER NOT NULL,
  mac            BLOB NOT NULL,
  key_generation INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_checkpoint (
  seq          INTEGER PRIMARY KEY,
  mac          BLOB NOT NULL,
  created_at   INTEGER NOT NULL,
  external_ref TEXT
);

CREATE TABLE IF NOT EXISTS import_job (
  id               TEXT PRIMARY KEY,
  source_kind      TEXT NOT NULL,
  source_path_hash BLOB NOT NULL,
  started_at       INTEGER NOT NULL,
  finished_at      INTEGER,
  items_seen       INTEGER NOT NULL DEFAULT 0,
  items_imported   INTEGER NOT NULL DEFAULT 0,
  items_skipped    INTEGER NOT NULL DEFAULT 0,
  warnings_count   INTEGER NOT NULL DEFAULT 0,
  status           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS setting (
  scope      TEXT NOT NULL,
  key        TEXT NOT NULL,
  value_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (scope, key)
);
"#;

/// v2 removes the denormalised `provider` table and the blind index over credential service ids.
///
/// The service a credential belongs to is already kept as the encrypted `provider_ref` metadata
/// field, and the service catalogue is code (`registry`/`services`), so the table was a second
/// copy that could drift. The MAC column goes with it because nothing filters by it.
///
/// SQLite cannot drop a column that an index covers in one statement, so `credential` is
/// rebuilt. The caller must run this with `foreign_keys` off, outside the transaction, and run
/// `PRAGMA foreign_key_check` afterwards; `defer_foreign_keys` alone is not enough when a
/// referenced table is replaced.
pub const DDL_V2: &str = r#"
CREATE TABLE credential_v2 (
  id                 TEXT PRIMARY KEY,
  workspace_id       TEXT NOT NULL REFERENCES workspace(id) ON DELETE CASCADE,
  kind               TEXT NOT NULL,
  fingerprint        BLOB,
  requires_reauth    TEXT NOT NULL DEFAULT 'inherit',
  key_generation     INTEGER NOT NULL DEFAULT 1,
  status             TEXT NOT NULL DEFAULT 'unvalidated',
  expires_at         INTEGER,
  rotate_after_days  INTEGER,
  last_validated_at  INTEGER,
  last_used_at       INTEGER,
  usage_count        INTEGER NOT NULL DEFAULT 0,
  created_at         INTEGER NOT NULL,
  updated_at         INTEGER NOT NULL,
  deleted_at         INTEGER
);

INSERT INTO credential_v2 (
  id, workspace_id, kind, fingerprint, requires_reauth, key_generation, status,
  expires_at, rotate_after_days, last_validated_at, last_used_at, usage_count,
  created_at, updated_at, deleted_at)
SELECT
  id, workspace_id, kind, fingerprint, requires_reauth, key_generation, status,
  expires_at, rotate_after_days, last_validated_at, last_used_at, usage_count,
  created_at, updated_at, deleted_at
FROM credential;

DROP INDEX IF EXISTS idx_cred_provider;
DROP INDEX IF EXISTS idx_cred_ws;
DROP INDEX IF EXISTS idx_cred_status;
DROP INDEX IF EXISTS idx_cred_fp;
DROP TABLE credential;
ALTER TABLE credential_v2 RENAME TO credential;
CREATE INDEX IF NOT EXISTS idx_cred_ws ON credential(workspace_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_cred_status ON credential(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_cred_fp ON credential(fingerprint);
DROP TABLE IF EXISTS provider;
"#;
