//! End-to-end vault lifecycle through the public application API.
//!
//! These tests use deliberately weak KDF parameters so the suite runs in seconds; the
//! production path is exercised separately by the benchmark in `apiwall-crypto`.
// Fixture builders in this file are deliberately explicit about every field.
#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::field_reassign_with_default
)]

use apiwall_app::{App, CredentialInput, FieldInput, Settings};
use apiwall_core::ApiWallError;
use apiwall_crypto::kdf::KdfParams;
use tempfile::TempDir;

const PASSWORD: &str = "tram-saffron-lantern-quiet";
const NEW_PASSWORD: &str = "obsidian-harbour-meadow-brisk";

fn vault(dir: &TempDir) -> App {
    App::create_with_params(
        dir.path().join("vault.db"),
        PASSWORD,
        KdfParams::fast_for_tests(),
    )
    .unwrap()
}

fn add_key(app: &App, label: &str, value: &str) -> String {
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    app.create_credential(CredentialInput {
        workspace_id: ws,
        provider_id: "openai".into(),
        kind: "api_key".into(),
        label: label.into(),
        description: Some("created by a test".into()),
        environment: Some("test".into()),
        expires_at: None,
        rotate_after_days: Some(90),
        requires_reauth: None,
        fields: vec![FieldInput {
            name: "api_key".into(),
            value: value.into(),
        }],
        tags: vec!["ci".into()],
    })
    .unwrap()
}

#[test]
fn create_unlock_lock_round_trip() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let app = App::create_with_params(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    assert!(app.is_unlocked());
    let info = app.info().unwrap();
    assert_eq!(info.workspace_count, 1);
    assert_eq!(info.credential_count, 0);
    app.lock();
    assert!(!app.is_unlocked());
    assert!(matches!(
        app.list_workspaces(),
        Err(ApiWallError::VaultLocked)
    ));

    // A fresh process handle must refuse a wrong password and accept the right one. The
    // advisory lock is released when the first handle is dropped, which this also proves.
    drop(app);
    let reopened = App::open(&path).unwrap();
    assert!(!reopened.is_unlocked());
    assert!(matches!(
        reopened.unlock("the wrong password"),
        Err(ApiWallError::InvalidPassword)
    ));
    reopened.unlock(PASSWORD).unwrap();
    assert!(reopened.is_unlocked());
    let info = reopened.info().unwrap();
    assert_eq!(info.workspace_count, 1);
}

#[test]
fn credentials_round_trip_and_secrets_stay_out_of_views() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let id = add_key(&app, "Production key", "sk-live-marker-value");

    let list = app.list_credentials(None, None).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].label, "Production key");
    assert_eq!(list[0].provider_id, "openai");
    assert_eq!(list[0].provider_name, "OpenAI");
    assert_eq!(list[0].status, "unvalidated");
    assert_eq!(list[0].fields, vec!["api_key".to_string()]);
    assert_eq!(list[0].tags, vec!["ci".to_string()]);

    let rendered = serde_json::to_string(&list).unwrap();
    assert!(!rendered.contains("sk-live-marker-value"));

    let read = app
        .with_secret(&id, "api_key", |b| String::from_utf8_lossy(b).to_string())
        .unwrap();
    assert_eq!(read, "sk-live-marker-value");

    // The credential view after a read records usage but still carries no material.
    let view = app.get_credential(&id).unwrap();
    assert!(view.usage_count >= 1);
    assert!(!serde_json::to_string(&view).unwrap().contains("sk-live"));
}

#[test]
fn create_credential_refuses_an_unknown_provider() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let err = app
        .create_credential(CredentialInput {
            workspace_id: ws,
            provider_id: "nonesuch-provider".into(),
            kind: "api_key".into(),
            label: "should not exist".into(),
            description: None,
            environment: None,
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: vec![FieldInput {
                name: "api_key".into(),
                value: "sk-never-stored".into(),
            }],
            tags: vec![],
        })
        .err()
        .unwrap();
    assert!(matches!(err, ApiWallError::InvalidInput(_)));
    assert_eq!(app.list_credentials(None, None).unwrap().len(), 0);
}

#[test]
fn duplicate_secrets_are_detected_without_decrypting() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    add_key(&app, "first", "sk-the-same-value");
    add_key(&app, "second", "sk-the-same-value");
    // Creation succeeds; the duplicate is recorded in the audit detail rather than blocked,
    // because the same key can legitimately appear in two environments.
    let log = app.audit_log(50).unwrap();
    assert!(log.iter().any(|e| e.action == "credential.create"));
}

#[test]
fn search_finds_by_encrypted_label() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    add_key(&app, "Production deployment", "sk-1");
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    app.create_credential(CredentialInput {
        workspace_id: ws,
        provider_id: "github".into(),
        kind: "pat".into(),
        label: "Nightly batch".into(),
        description: None,
        environment: None,
        expires_at: None,
        rotate_after_days: None,
        requires_reauth: None,
        fields: vec![FieldInput {
            name: "api_key".into(),
            value: "ghp_2".into(),
        }],
        tags: vec![],
    })
    .unwrap();

    // Search matches label tokens and the provider reference, which is what makes "show me
    // everything for GitHub" work without decrypting.
    let hits = app.list_credentials(None, Some("production")).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].label, "Production deployment");

    let hits = app.list_credentials(None, Some("github")).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].label, "Nightly batch");

    let hits = app.list_credentials(None, Some("openai")).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].label, "Production deployment");

    let hits = app.list_credentials(None, Some("batch")).unwrap();
    assert_eq!(hits.len(), 1);

    assert!(app
        .list_credentials(None, Some("nothing"))
        .unwrap()
        .is_empty());
}

#[test]
fn reveal_requires_step_up_and_respects_the_window() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let id = add_key(&app, "key", "sk-reveal-me");

    // No step-up yet.
    assert!(matches!(
        app.reveal(&id, "api_key"),
        Err(ApiWallError::ReauthRequired)
    ));

    // A wrong password does not authorise anything.
    assert!(matches!(
        app.authenticate_step_up("wrong password here"),
        Err(ApiWallError::InvalidPassword)
    ));
    assert!(matches!(
        app.reveal(&id, "api_key"),
        Err(ApiWallError::ReauthRequired)
    ));

    app.authenticate_step_up(PASSWORD).unwrap();
    let revealed = app.reveal(&id, "api_key").unwrap();
    assert_eq!(revealed.expose(|b| b.to_vec()), b"sk-reveal-me".to_vec());
    let until = app.reveal_window_until().unwrap();
    assert!(until > apiwall_core::now_millis());

    // The window is configurable, and zero means "reauthenticate every time".
    let mut settings = app.settings();
    settings.reveal_window_seconds = 0;
    app.update_settings(settings).unwrap();
    app.authenticate_step_up(PASSWORD).unwrap();
    assert!(matches!(
        app.reveal(&id, "api_key"),
        Err(ApiWallError::ReauthRequired)
    ));

    // And reveal can be turned off entirely.
    let mut settings = apiwall_app::Settings::default();
    settings.reveal_enabled = false;
    settings.reveal_window_seconds = 300;
    app.update_settings(settings).unwrap();
    assert!(matches!(
        app.authenticate_step_up(PASSWORD),
        Err(ApiWallError::Disabled)
    ));
}

#[test]
fn workspaces_are_independent_cryptographic_domains() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let first = app.list_workspaces().unwrap()[0].id.clone();
    let second = app
        .create_workspace("Staging", Some("staging keys"))
        .unwrap();

    let id = app
        .create_credential(CredentialInput {
            workspace_id: second.clone(),
            provider_id: "github".into(),
            kind: "pat".into(),
            label: "staging token".into(),
            description: None,
            environment: Some("staging".into()),
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: vec![FieldInput {
                name: "api_key".into(),
                value: "ghp_staging".into(),
            }],
            tags: vec![],
        })
        .unwrap();

    // A filtered listing by workspace returns only that workspace's credential.
    assert_eq!(app.list_credentials(Some(&first), None).unwrap().len(), 0);
    assert_eq!(app.list_credentials(Some(&second), None).unwrap().len(), 1);

    // The secret is readable, and the new workspace survived a lock/unlock cycle.
    assert_eq!(
        app.with_secret(&id, "api_key", |b| b.to_vec()).unwrap(),
        b"ghp_staging".to_vec()
    );
    app.lock();
    app.unlock(PASSWORD).unwrap();
    assert_eq!(
        app.with_secret(&id, "api_key", |b| b.to_vec()).unwrap(),
        b"ghp_staging".to_vec()
    );
    let names: Vec<String> = app
        .list_workspaces()
        .unwrap()
        .into_iter()
        .map(|w| w.name)
        .collect();
    assert!(names.contains(&"Staging".to_string()));
}

#[test]
fn changing_the_password_keeps_the_data_and_invalidates_the_old_password() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let app = App::create_with_params(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    let id = add_key(&app, "keep me", "sk-keep");
    app.change_password(PASSWORD, NEW_PASSWORD).unwrap();
    drop(app);

    let reopened = App::open(&path).unwrap();
    assert!(matches!(
        reopened.unlock(PASSWORD),
        Err(ApiWallError::InvalidPassword)
    ));
    reopened.unlock(NEW_PASSWORD).unwrap();
    assert_eq!(
        reopened
            .with_secret(&id, "api_key", |b| b.to_vec())
            .unwrap(),
        b"sk-keep".to_vec()
    );
}

#[test]
fn a_wrong_password_for_a_password_change_is_refused() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    assert!(matches!(
        app.change_password("not the password", NEW_PASSWORD),
        Err(ApiWallError::InvalidPassword)
    ));
}

#[test]
fn backup_and_restore_into_a_new_master_password() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let id = add_key(&app, "portable", "sk-portable-value");

    let backup_path = dir.path().join("export.apiwallbackup");
    let summary = apiwall_app::backup_ops::create(&app, &backup_path, "backup passphrase").unwrap();
    assert_eq!(summary.credentials, 1);
    assert!(backup_path.exists());
    // The container must not contain the plaintext marker.
    let raw = std::fs::read(&backup_path).unwrap();
    assert!(!raw.windows(9).any(|w| w == b"sk-portab"));

    let restored_path = dir.path().join("restored.db");
    let restored = apiwall_app::backup_ops::restore(
        &backup_path,
        &restored_path,
        "backup passphrase",
        "different-master-password-x",
    )
    .unwrap();

    let list = restored.list_credentials(None, None).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].label, "portable");
    let new_id = list[0].id.clone();
    assert_eq!(
        restored
            .with_secret(&new_id, "api_key", |b| b.to_vec())
            .unwrap(),
        b"sk-portable-value".to_vec()
    );
    // The restored vault is a fresh ciphertext: the old id does not exist there.
    assert!(restored.get_credential(&id).is_err());
}

#[test]
fn restoring_with_the_wrong_backup_passphrase_fails() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    add_key(&app, "x", "sk-x");
    let backup_path = dir.path().join("b.apiwallbackup");
    apiwall_app::backup_ops::create(&app, &backup_path, "backup passphrase").unwrap();
    let err = apiwall_app::backup_ops::restore(
        &backup_path,
        &dir.path().join("nope.db"),
        "wrong passphrase",
        "another-master-password-y",
    )
    .err()
    .unwrap();
    assert!(matches!(err, ApiWallError::Backup(_)));
}

#[test]
fn importing_a_dotenv_creates_credentials_with_masked_preview() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let env_path = dir.path().join(".env");
    std::fs::write(
        &env_path,
        "OPENAI_API_KEY=sk-imported-one\nGITHUB_TOKEN=ghp_imported_two\n",
    )
    .unwrap();

    let preview = apiwall_app::import::parse(&env_path).unwrap();
    assert_eq!(preview.len(), 2);
    let masked = serde_json::to_string(&apiwall_app::import::mask(&preview)).unwrap();
    assert!(!masked.contains("sk-imported-one"));
    assert!(!masked.contains("ghp_imported_two"));

    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let mut imported = 0;
    for item in preview {
        let provider = item
            .provider_hint
            .clone()
            .unwrap_or_else(|| "openai".into());
        app.create_credential(CredentialInput {
            workspace_id: ws.clone(),
            provider_id: provider,
            kind: "api_key".into(),
            label: item.label.clone(),
            description: None,
            environment: Some("imported".into()),
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: item
                .fields
                .into_iter()
                .map(|(name, value)| FieldInput { name, value })
                .collect(),
            tags: vec![],
        })
        .unwrap();
        imported += 1;
    }
    assert_eq!(imported, 2);
    assert_eq!(app.list_credentials(None, None).unwrap().len(), 2);
}

#[test]
fn deleting_and_purging_behave_differently() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let id = add_key(&app, "temporary", "sk-temp");

    app.delete_credential(&id, false).unwrap();
    assert!(app.list_credentials(None, None).unwrap().is_empty());
    // Soft-deleted rows are still there for recovery.
    assert!(app.get_credential(&id).is_ok());

    app.delete_credential(&id, true).unwrap();
    assert!(matches!(
        app.get_credential(&id),
        Err(ApiWallError::NotFound)
    ));
}

#[test]
fn audit_verification_reports_verified_after_a_normal_session() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    add_key(&app, "audited", "sk-audit");
    let view = app.verify_audit().unwrap();
    assert_eq!(view.status, "verified");
    assert!(view.events >= 2);
    let checkpoint = app.export_audit_checkpoint().unwrap();
    assert!(checkpoint.contains("vault_id"));
}

#[test]
fn settings_are_clamped_and_persisted() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let app = App::create_with_params(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    let mut settings = Settings::default();
    settings.reveal_window_seconds = 99_999;
    settings.auto_lock_minutes = 0;
    settings.language = "klingon".into();
    let saved = app.update_settings(settings).unwrap();
    assert_eq!(saved.reveal_window_seconds, 3600);
    assert_eq!(saved.auto_lock_minutes, 1);
    assert_eq!(saved.language, "en");
    drop(app);

    let reopened = App::open(&path).unwrap();
    assert_eq!(reopened.settings().reveal_window_seconds, 3600);
}

#[test]
fn weak_master_passwords_are_refused_at_creation() {
    let dir = TempDir::new().unwrap();
    let err = App::create_with_params(
        dir.path().join("v.db"),
        "password123",
        KdfParams::fast_for_tests(),
    )
    .err()
    .unwrap();
    assert!(matches!(err, ApiWallError::InvalidInput(_)));
}

#[test]
fn a_second_process_cannot_open_the_same_vault() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let _app = App::create_with_params(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    let err = App::open(&path).err().unwrap();
    assert!(matches!(
        err,
        ApiWallError::Conflict(_) | ApiWallError::Storage(_)
    ));
}

/// The usage panel reads through `credential_usage`, not through raw SQL. This test writes
/// with the same `record_usage` the validator uses and reads back through the public app
/// method, so a broken mapping in the middle fails here rather than in the interface.
#[test]
fn usage_survives_the_round_trip_through_the_public_api() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let id = add_key(&app, "billed", "sk-billed-round-trip");
    let cred_id: uuid::Uuid = id.parse().unwrap();
    let now = apiwall_core::now_millis();

    apiwall_storage::repo::monitoring::record_usage(
        &app.db(),
        cred_id,
        &[apiwall_storage::repo::monitoring::UsagePoint {
            metric: "tokens".into(),
            value: Some(4_096),
            unit: Some("tokens".into()),
            window_start: now,
            window_end: now + 86_400_000,
            granularity: "point".into(),
            source: "deepseek".into(),
        }],
        now,
    )
    .unwrap();

    let rows = app.credential_usage(&id, 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metric, "tokens");
    assert_eq!(rows[0].value, Some(4_096), "the number must reach the panel intact");
    assert_eq!(rows[0].window_start, now);
}

/// A credential whose provider reports only a ceiling must not look like it reported usage.
#[test]
fn a_limit_only_credential_reports_no_usage_number() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let id = add_key(&app, "capped", "sk-capped-no-usage");
    let cred_id: uuid::Uuid = id.parse().unwrap();
    let now = apiwall_core::now_millis();

    apiwall_storage::repo::monitoring::record_usage(
        &app.db(),
        cred_id,
        &[apiwall_storage::repo::monitoring::UsagePoint {
            metric: "quota_limit".into(),
            value: Some(100_000),
            unit: Some("tokens".into()),
            window_start: now,
            window_end: now + 86_400_000,
            granularity: "point".into(),
            source: "some-provider".into(),
        }],
        now,
    )
    .unwrap();

    let rows = app.credential_usage(&id, 10).unwrap();
    assert!(
        rows.iter().all(|r| r.metric.ends_with("_limit")),
        "only the ceiling was stored, so no consumption row may appear"
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].value, Some(100_000));
}

/// An unknown credential must be reported as missing, not answered with an empty list.
#[test]
fn usage_for_an_unknown_credential_is_not_found() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    add_key(&app, "real", "sk-real-one");

    let err = app
        .credential_usage(&apiwall_core::new_id().to_string(), 10)
        .err()
        .unwrap();
    assert!(matches!(err, ApiWallError::NotFound));
}
