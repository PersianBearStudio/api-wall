//! NFR-01: no plaintext credential or metadata value may exist in any file the application
//! writes.
//!
//! This is the most valuable test in the repository. It does not inspect intent, types, or
//! code paths; it writes to a real SQLite database and then searches the resulting bytes,
//! including the write-ahead log and the shared-memory file, for a marker string.

use apiwall_core::ids::{new_id, OwnerKind};
use apiwall_core::CredentialStatus;
use apiwall_crypto::{Key, Keyring};
use apiwall_storage::repo::{audit, credential, meta, monitoring, workspace};
use apiwall_storage::{Db, Sealer};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const SECRET_MARKER: &str = "MAGIC_SECRET_MARKER_9f3a4c1b";
const META_MARKER: &str = "MAGIC_LABEL_MARKER_7d21e8";

fn haystack(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_file() {
            out.push((
                path.file_name().unwrap().to_string_lossy().to_string(),
                fs::read(&path).unwrap(),
            ));
        }
    }
    assert!(!out.is_empty(), "no files were written at all");
    out
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn no_marker_appears_in_any_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");

    let vault_id = new_id();
    let ws_id = new_id();
    let keyring = {
        let mut kr = Keyring::new(vault_id, Key::random().unwrap());
        kr.insert_workspace(ws_id, 1, Key::random().unwrap());
        kr
    };
    let cred_id = new_id();
    let now = apiwall_core::now_millis();

    {
        let db = Db::open(&path).unwrap();
        db.meta_set("vault_id", &vault_id.to_string()).unwrap();
        db.meta_set("format_version", "1").unwrap();
        workspace::insert(&db, ws_id, 0, now).unwrap();

        let sealer = Sealer::new(&keyring);

        meta::put(
            &db,
            &sealer,
            ws_id,
            OwnerKind::Workspace,
            &ws_id.to_string(),
            "name",
            "Production",
            now,
        )
        .unwrap();
        meta::put(
            &db,
            &sealer,
            ws_id,
            OwnerKind::Credential,
            &cred_id.to_string(),
            "label",
            META_MARKER,
            now,
        )
        .unwrap();
        meta::put(
            &db,
            &sealer,
            ws_id,
            OwnerKind::Credential,
            &cred_id.to_string(),
            "provider_ref",
            "openai",
            now,
        )
        .unwrap();

        credential::insert(
            &db,
            &credential::NewCredential {
                id: cred_id,
                workspace_id: ws_id,
                kind: "api_key",
                fingerprint: None,
                provider_ref_mac: vec![1, 2, 3],
                expires_at: None,
                rotate_after_days: None,
                requires_reauth: "inherit",
                now,
            },
        )
        .unwrap();

        credential::put_field(
            &db,
            &sealer,
            ws_id,
            cred_id,
            "api_key",
            SECRET_MARKER.as_bytes(),
            "create",
            now,
        )
        .unwrap();

        monitoring::record_validation(
            &db,
            cred_id,
            &monitoring::ValidationRun {
                started_at: now,
                finished_at: now,
                connectivity: "ok".into(),
                auth: "ok".into(),
                outcome: "valid".into(),
                http_status: Some(200),
                latency_ms: Some(31),
                adapter_version: "1".into(),
                error_class: None,
                scope_hint: None,
            },
        )
        .unwrap();
        credential::set_status(&db, cred_id, CredentialStatus::Valid, now).unwrap();
        audit::append(
            &db,
            &keyring,
            "local",
            "credential.create",
            Some("credential"),
            Some(&cred_id.to_string()),
            "ok",
            Some(SECRET_MARKER),
        )
        .unwrap();

        // Force the write-ahead log into the main file, then keep going so a fresh WAL exists.
        db.checkpoint().unwrap();

        // Scan while the database is still open, so WAL and SHM are present.
        for (name, bytes) in haystack(dir.path()) {
            assert!(
                !contains(&bytes, SECRET_MARKER),
                "credential plaintext found in {name}"
            );
            assert!(
                !contains(&bytes, META_MARKER),
                "metadata plaintext found in {name}"
            );
        }

        // A VACUUM rewrites the file. Still nothing.
        db.conn().execute_batch("VACUUM").unwrap();
        db.checkpoint().unwrap();
        for (name, bytes) in haystack(dir.path()) {
            assert!(
                !contains(&bytes, SECRET_MARKER),
                "plaintext survived VACUUM in {name}"
            );
            assert!(
                !contains(&bytes, META_MARKER),
                "metadata survived VACUUM in {name}"
            );
        }
    }

    // And after a clean close, when SQLite has folded the WAL back in.
    for (name, bytes) in haystack(dir.path()) {
        assert!(
            !contains(&bytes, SECRET_MARKER),
            "plaintext found after close in {name}"
        );
        assert!(
            !contains(&bytes, META_MARKER),
            "metadata found after close in {name}"
        );
    }
}

#[test]
fn values_round_trip_through_the_sealer() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let vault_id = new_id();
    let ws_id = new_id();
    let mut kr = Keyring::new(vault_id, Key::random().unwrap());
    kr.insert_workspace(ws_id, 1, Key::random().unwrap());

    let db = Db::open(&path).unwrap();
    db.meta_set("vault_id", &vault_id.to_string()).unwrap();
    workspace::insert(&db, ws_id, 0, apiwall_core::now_millis()).unwrap();
    let sealer = Sealer::new(&kr);
    let now = apiwall_core::now_millis();
    let cred = new_id();

    meta::put(
        &db,
        &sealer,
        ws_id,
        OwnerKind::Credential,
        &cred.to_string(),
        "label",
        "My key",
        now,
    )
    .unwrap();
    assert_eq!(
        meta::get(
            &db,
            &sealer,
            ws_id,
            OwnerKind::Credential,
            &cred.to_string(),
            "label"
        )
        .unwrap()
        .as_deref(),
        Some("My key")
    );

    credential::insert(
        &db,
        &credential::NewCredential {
            id: cred,
            workspace_id: ws_id,
            kind: "api_key",
            fingerprint: None,
            provider_ref_mac: vec![0],
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: "inherit",
            now,
        },
    )
    .unwrap();
    credential::put_field(
        &db,
        &sealer,
        ws_id,
        cred,
        "api_key",
        b"sk-first",
        "create",
        now,
    )
    .unwrap();
    assert_eq!(
        credential::get_field(&db, &sealer, ws_id, cred, "api_key")
            .unwrap()
            .expose(|b| b.to_vec()),
        b"sk-first".to_vec()
    );

    // A second write must supersede the first and archive it.
    credential::put_field(
        &db,
        &sealer,
        ws_id,
        cred,
        "api_key",
        b"sk-second",
        "rotate",
        now,
    )
    .unwrap();
    assert_eq!(
        credential::get_field(&db, &sealer, ws_id, cred, "api_key")
            .unwrap()
            .expose(|b| b.to_vec()),
        b"sk-second".to_vec()
    );
    let versions: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM secret_version WHERE credential_id = ?1",
            [cred.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(versions, 1, "the superseded ciphertext must be retained");
}

#[test]
fn a_different_workspace_key_cannot_read_the_field() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let vault_id = new_id();
    let ws_id = new_id();
    let mut kr = Keyring::new(vault_id, Key::random().unwrap());
    kr.insert_workspace(ws_id, 1, Key::random().unwrap());
    let db = Db::open(&path).unwrap();
    db.meta_set("vault_id", &vault_id.to_string()).unwrap();
    workspace::insert(&db, ws_id, 0, apiwall_core::now_millis()).unwrap();
    let now = apiwall_core::now_millis();
    let cred = new_id();
    let sealer = Sealer::new(&kr);
    credential::insert(
        &db,
        &credential::NewCredential {
            id: cred,
            workspace_id: ws_id,
            kind: "api_key",
            fingerprint: None,
            provider_ref_mac: vec![0],
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: "inherit",
            now,
        },
    )
    .unwrap();
    credential::put_field(
        &db,
        &sealer,
        ws_id,
        cred,
        "api_key",
        b"sk-value",
        "create",
        now,
    )
    .unwrap();

    // An attacker who swaps the workspace key must not be able to read the field.
    let mut other = Keyring::new(vault_id, Key::random().unwrap());
    other.insert_workspace(ws_id, 1, Key::random().unwrap());
    let other_sealer = Sealer::new(&other);
    assert!(credential::get_field(&db, &other_sealer, ws_id, cred, "api_key").is_err());
}

#[test]
fn search_finds_encrypted_labels_without_decrypting_them() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let vault_id = new_id();
    let ws_id = new_id();
    let mut kr = Keyring::new(vault_id, Key::random().unwrap());
    kr.insert_workspace(ws_id, 1, Key::random().unwrap());
    let db = Db::open(&path).unwrap();
    db.meta_set("vault_id", &vault_id.to_string()).unwrap();
    workspace::insert(&db, ws_id, 0, apiwall_core::now_millis()).unwrap();
    let sealer = Sealer::new(&kr);
    let now = apiwall_core::now_millis();

    let a = new_id();
    let b = new_id();
    meta::put(
        &db,
        &sealer,
        ws_id,
        OwnerKind::Credential,
        &a.to_string(),
        "label",
        "OpenAI Production Key",
        now,
    )
    .unwrap();
    meta::put(
        &db,
        &sealer,
        ws_id,
        OwnerKind::Credential,
        &b.to_string(),
        "label",
        "GitHub Personal Token",
        now,
    )
    .unwrap();

    let hits = meta::search(&db, &kr, ws_id, "openai", OwnerKind::Credential).unwrap();
    assert_eq!(hits, vec![a.to_string()]);
    let hits = meta::search(&db, &kr, ws_id, "production key", OwnerKind::Credential).unwrap();
    assert_eq!(hits, vec![a.to_string()]);
    let hits = meta::search(&db, &kr, ws_id, "token", OwnerKind::Credential).unwrap();
    assert_eq!(hits, vec![b.to_string()]);
    let hits = meta::search(&db, &kr, ws_id, "nothing-matches", OwnerKind::Credential).unwrap();
    assert!(hits.is_empty());

    // A different workspace must not see these tokens.
    let other_ws = new_id();
    let mut other = Keyring::new(vault_id, Key::random().unwrap());
    other.insert_workspace(other_ws, 1, Key::random().unwrap());
    let hits = meta::search(&db, &other, other_ws, "openai", OwnerKind::Credential).unwrap();
    assert!(hits.is_empty());
}

#[test]
fn audit_chain_detects_tampering_and_reports_truthfully() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let vault_id = new_id();
    let ws_id = new_id();
    let mut kr = Keyring::new(vault_id, Key::random().unwrap());
    kr.insert_workspace(ws_id, 1, Key::random().unwrap());
    let db = Db::open(&path).unwrap();
    db.meta_set("vault_id", &vault_id.to_string()).unwrap();
    workspace::insert(&db, ws_id, 0, apiwall_core::now_millis()).unwrap();

    assert_eq!(audit::verify(&db, &kr).unwrap(), audit::Verification::Empty);
    for i in 0..5 {
        audit::append(
            &db,
            &kr,
            "local",
            "test.action",
            Some("credential"),
            Some(&i.to_string()),
            "ok",
            None,
        )
        .unwrap();
    }
    assert_eq!(
        audit::verify(&db, &kr).unwrap(),
        audit::Verification::Verified { events: 5 }
    );

    // Modify a record's action: the MAC no longer matches.
    db.conn()
        .execute(
            "UPDATE audit_event SET action = 'forged.action' WHERE seq = 3",
            [],
        )
        .unwrap();
    assert_eq!(
        audit::verify(&db, &kr).unwrap(),
        audit::Verification::Tampered { seq: 3 }
    );

    // Restore it: a file-only attacker cannot do this without the key, which is the point.
    db.conn()
        .execute(
            "UPDATE audit_event SET action = 'test.action' WHERE seq = 3",
            [],
        )
        .unwrap();
    assert_eq!(
        audit::verify(&db, &kr).unwrap(),
        audit::Verification::Verified { events: 5 }
    );

    // Truncate the tail. This is *not* detectable from the chain alone; the head row reveals
    // the inconsistency, which is exactly the honest limitation documented in ADR-0011.
    db.conn()
        .execute("DELETE FROM audit_event WHERE seq = 5", [])
        .unwrap();
    match audit::verify(&db, &kr).unwrap() {
        audit::Verification::TruncationSuspected {
            head_seq,
            chain_len,
        } => {
            assert_eq!(head_seq, 5);
            assert_eq!(chain_len, 4);
        }
        other => panic!("expected truncation to be suspected, got {other:?}"),
    }

    let checkpoint = audit::export_checkpoint_json(&db, vault_id).unwrap();
    assert!(checkpoint.contains("cannot be ruled out"));
}

#[test]
fn expired_credentials_report_as_expired() {
    use apiwall_core::status::status_from_expiry;
    let now = apiwall_core::now_millis();
    assert_eq!(
        status_from_expiry(Some(now - 1000), now, 14),
        CredentialStatus::Expired
    );
}
