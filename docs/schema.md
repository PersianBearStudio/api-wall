# API Wall — Database Schema

Storage is a single SQLite file with WAL enabled, foreign keys on, `secure_delete` on, and
`temp_store=MEMORY` so no plaintext spills to a temporary file.

## Version axes

Three independent numbers, because they change at very different rates:
`meta.format_version` (vault file format, a bump makes older readers incompatible),
`PRAGMA user_version` (SQL schema version, forward-only migrations), and per-record
`enc_version` and `key_generation`.

## Tables

**meta** (key, value) — format version, vault id, creation time, minimum reader version.

**kdf_profile** (id, algorithm, params_json, salt, created_at, retired_at) — Argon2id parameters
stored alongside the vault so they can be raised later without breaking existing vaults.

**key_material** (id, kind, workspace_id, epoch, kdf_profile_id, wrap_algo, nonce, wrapped_key,
aad_digest, created_at, retired_at) — every wrapped key: the unlock verifier, workspace keys per
epoch, recovery keys, quick-unlock tokens. Retired rows are never deleted.

**workspace** (id, position, created_at, updated_at, archived_at) — opaque identity and ordering
only. Names live in `secure_meta`.

**secure_meta** (workspace_id, owner_kind, owner_id, field, version, enc_version, key_generation,
kdf_salt, nonce, ciphertext, aad_digest, updated_at) — every human-readable string: workspace name, credential label
and description, tag names, provider linkage, account identifiers.

**search_token** (workspace_id, token_mac, owner_kind, owner_id, field) — blind index. `token_mac` is
`HMAC(search_key_ws, tag || normalised_token)` truncated to 16 bytes, keyed per workspace so
identical tokens in different workspaces do not correlate.

**provider** (id, display_name, adapter_key, default_base_url, docs_url, capabilities_json,
is_builtin, config_json) — app-shipped public catalog, identical in every install, intentionally
plaintext.

There is no separate provider-account table in this release: the account identity reported by a
provider is stored as an encrypted metadata field on the credential (`account_identity`), which
keeps one row per credential and avoids a second encrypted relation to maintain.

**credential** (id, workspace_id, account_id, kind, fingerprint, provider_ref_mac, requires_reauth,
key_generation, status, expires_at, rotate_after_days, last_validated_at, last_used_at, usage_count,
created_at, updated_at, deleted_at) — structural fields and small enums are plaintext by design
(see the metadata leakage section of the threat model). `fingerprint` is
`HMAC(fingerprint_key_ws, secret)` truncated, enabling duplicate detection without decryption.

**credential_field** (credential_id, field, version, enc_version, key_generation, kdf_salt, nonce,
ciphertext, aad_digest, created_at, updated_at) — the only table holding credential material. Every
write inserts a new `version`; the previous row is copied to `secret_version`.

**secret_version** — the same shape, retaining superseded ciphertext under its original key
generation so a bad rotation can be rolled back while the vault is unlocked.

Tags are an encrypted metadata field (`secure_meta` with `field = 'tags'`, holding a JSON array),
which keeps them searchable through the same blind index and avoids a second table whose contents
would need the same protection.

**validation_run** (id, credential_id, started_at, finished_at, connectivity, auth, outcome,
http_status, latency_ms, adapter_version, error_class, scope_hint) — append-only history. Raw
provider payloads are deliberately not persisted: normalized outcomes are enough for the
interface and keep the amount of stored provider data minimal.

**usage_snapshot** (id, account_id, credential_id, metric, window_start, window_end, value_num,
unit, granularity, source, captured_at, raw_enc, raw_nonce, raw_kdf_salt) — integer micro-units for
costs; never floating point money.


**audit_event** (seq, ts, actor, action, target_kind, target_id, result, key_generation,
detail_aad_digest, detail_nonce, detail_enc, prev_mac, mac) — append-only keyed MAC chain. The
detail is encrypted under the vault's audit key and covered by the chain MAC.

**audit_head** (id, seq, mac, key_generation) — single row, the current chain head.
**audit_checkpoint** (seq, mac, created_at, external_ref) — opt-in external anchors.

**import_job** (id, source_kind, source_path_hash, started_at, finished_at, items_seen,
items_imported, items_skipped, warnings_count, status) — the path is hashed, never stored.

**setting** (scope, key, value_json, updated_at) — application settings; sensitive values are sealed
into `secure_meta` instead.

## Migrations

Numbered, forward-only, each wrapped in a transaction and preceded by an automatic backup. The
highest-risk migration in the project's life is `0002_encrypt_metadata`, which reads plaintext
metadata, seals it, rebuilds the blind index, and only then drops the plaintext columns. It is
covered by the no-plaintext scanner run against both the pre- and post-migration files, and must
leave the vault openable by the previous release if it fails.
