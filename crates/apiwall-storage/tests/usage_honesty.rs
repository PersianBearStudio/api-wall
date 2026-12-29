//! Honesty of the usage surface, at the storage layer.
//!
//! The interface must never invent a number. These tests write through the same
//! `record_usage` the validator uses and read back through the same `usage` the detail
//! panel uses, so a dishonest mapping anywhere in between fails here.

use apiwall_core::ids::new_id;
use apiwall_crypto::{Key, Keyring};
use apiwall_storage::repo::{credential, monitoring, workspace};
use apiwall_storage::{Db, Sealer};
use tempfile::TempDir;

/// Builds a real vault with one workspace and one credential.
///
/// `credential_usage` resolves the credential before it reads usage, so the row has to be
/// genuine, not a bare id in the usage table.
fn seed() -> (TempDir, Db, uuid::Uuid) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");

    let vault_id = new_id();
    let ws_id = new_id();
    let keyring = {
        let mut kr = Keyring::new(vault_id, Key::random().unwrap());
        kr.insert_workspace(ws_id, 1, Key::random().unwrap());
        kr
    };
    let _sealer = Sealer::new(&keyring);

    let now = apiwall_core::now_millis();
    let db = Db::open(&path).unwrap();
    db.meta_set("vault_id", &vault_id.to_string()).unwrap();
    db.meta_set("format_version", "1").unwrap();
    workspace::insert(&db, ws_id, 0, now).unwrap();

    let cred_id = new_id();
    credential::insert(
        &db,
        &credential::NewCredential {
            id: cred_id,
            workspace_id: ws_id,
            kind: "api_key",
            fingerprint: None,
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: "inherit",
            now,
        },
    )
    .unwrap();

    // The temp dir must outlive the database handle, so it travels with it.
    (dir, db, cred_id)
}

#[test]
fn a_recorded_number_is_read_back_unchanged() {
    let (_dir, db, cred_id) = seed();
    let now = apiwall_core::now_millis();

    monitoring::record_usage(
        &db,
        cred_id,
        &[monitoring::UsagePoint {
            metric: "tokens".into(),
            value: Some(1_234),
            unit: Some("tokens".into()),
            window_start: now,
            window_end: now + 86_400_000,
            granularity: "point".into(),
            source: "deepseek".into(),
        }],
        now,
    )
    .unwrap();

    let rows = monitoring::usage(&db, cred_id, 10).unwrap();
    assert_eq!(rows.len(), 1, "one written row must produce one read row");
    assert_eq!(rows[0].metric, "tokens");
    assert_eq!(
        rows[0].value,
        Some(1_234),
        "the recorded number must come back exactly, not rounded or zeroed"
    );
    assert_eq!(rows[0].source, "deepseek");
}

#[test]
fn a_missing_number_is_not_turned_into_zero() {
    let (_dir, db, cred_id) = seed();
    let now = apiwall_core::now_millis();

    // A provider that reports only a ceiling: no consumption row, only a limit row.
    monitoring::record_usage(
        &db,
        cred_id,
        &[monitoring::UsagePoint {
            metric: "quota_limit".into(),
            value: Some(500_000),
            unit: Some("tokens".into()),
            window_start: now,
            window_end: now + 86_400_000,
            granularity: "point".into(),
            source: "some-provider".into(),
        }],
        now,
    )
    .unwrap();

    let rows = monitoring::usage(&db, cred_id, 10).unwrap();
    assert_eq!(rows.len(), 1);

    let usage_rows: Vec<_> = rows
        .iter()
        .filter(|r| !r.metric.ends_with("_limit"))
        .collect();
    assert!(
        usage_rows.is_empty(),
        "no consumption row was written, so none may be reported; a fabricated row would let the \
         interface claim a number the provider never gave"
    );

    let limit_rows: Vec<_> = rows
        .iter()
        .filter(|r| r.metric.ends_with("_limit"))
        .collect();
    assert_eq!(limit_rows.len(), 1);
    assert_eq!(
        limit_rows[0].value,
        Some(500_000),
        "the ceiling stays a ceiling"
    );
}

#[test]
fn a_usage_row_written_with_no_value_stays_empty() {
    let (_dir, db, cred_id) = seed();
    let now = apiwall_core::now_millis();

    monitoring::record_usage(
        &db,
        cred_id,
        &[monitoring::UsagePoint {
            metric: "tokens".into(),
            value: None,
            unit: Some("tokens".into()),
            window_start: now,
            window_end: now + 86_400_000,
            granularity: "point".into(),
            source: "some-provider".into(),
        }],
        now,
    )
    .unwrap();

    let rows = monitoring::usage(&db, cred_id, 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].value, None,
        "a NULL reading must stay NULL; unwrap_or(0) here would be a silent lie"
    );
}
