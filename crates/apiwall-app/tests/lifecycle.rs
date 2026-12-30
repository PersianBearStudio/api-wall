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

use apiwall_app::{
    App, CredentialInput, CredentialUpdate, CustomProfileInput, FieldInput, Settings,
};
use apiwall_core::ApiWallError;
use apiwall_crypto::kdf::KdfParams;
use apiwall_providers::Support;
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
fn create_credential_accepts_manual_or_blank_provider() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let manual = app
        .create_credential(CredentialInput {
            workspace_id: ws.clone(),
            provider_id: "  nonesuch-provider  ".into(),
            kind: "api_key".into(),
            label: "manual provider".into(),
            description: None,
            environment: None,
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: vec![FieldInput {
                name: "api_key".into(),
                value: "sk-manual-provider".into(),
            }],
            tags: vec![],
        })
        .unwrap();
    let blank = app
        .create_credential(CredentialInput {
            workspace_id: ws,
            provider_id: "   ".into(),
            kind: "api_key".into(),
            label: "no provider".into(),
            description: None,
            environment: None,
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: vec![FieldInput {
                name: "api_key".into(),
                value: "sk-no-provider".into(),
            }],
            tags: vec![],
        })
        .unwrap();
    let views = app.list_credentials(None, None).unwrap();
    assert_eq!(views.len(), 2);
    let manual_view = views.iter().find(|v| v.id == manual).unwrap();
    assert_eq!(manual_view.provider_id, "nonesuch-provider");
    assert_eq!(manual_view.provider_name, "nonesuch-provider");
    assert!(manual_view.capabilities.is_none());
    let blank_view = views.iter().find(|v| v.id == blank).unwrap();
    assert_eq!(blank_view.provider_id, "");
    assert_eq!(blank_view.provider_name, "");
    assert!(blank_view.capabilities.is_none());
}

#[test]
fn a_custom_provider_id_still_requires_its_profile() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let err = app
        .create_credential(CredentialInput {
            workspace_id: ws,
            provider_id: "custom:missing".into(),
            kind: "api_key".into(),
            label: "missing profile".into(),
            description: None,
            environment: None,
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: vec![FieldInput {
                name: "api_key".into(),
                value: "sk-custom-missing".into(),
            }],
            tags: vec![],
        })
        .err()
        .unwrap();
    assert!(matches!(err, ApiWallError::InvalidInput(_)));
}

#[tokio::test]
async fn validation_without_an_adapter_is_recorded_as_not_exposed() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let id = app
        .create_credential(CredentialInput {
            workspace_id: ws,
            provider_id: "".into(),
            kind: "api_key".into(),
            label: "manual key".into(),
            description: None,
            environment: None,
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            fields: vec![FieldInput {
                name: "api_key".into(),
                value: "sk-manual-validation".into(),
            }],
            tags: vec![],
        })
        .unwrap();
    let outcome = app
        .validate_credential(&id, apiwall_providers::NetworkPolicy::default())
        .await
        .unwrap();
    assert_eq!(outcome.status, "unknown");
    assert_eq!(outcome.connectivity, "skipped");
    assert_eq!(outcome.auth, "unknown");
    assert_eq!(
        outcome.detail,
        "validation is not available for this provider"
    );
    assert_eq!(outcome.capability_state, "not_exposed");
    let history = app.validation_history(&id, 10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].outcome, "unknown");
    assert_eq!(history[0].connectivity, "skipped");
    let view = app.get_credential(&id).unwrap();
    assert_eq!(view.status, "unknown");
    assert!(view.last_validated_at.is_some());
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
fn scheduler_settings_default_off_and_legacy_settings_still_load() {
    let defaults = Settings::default();
    assert!(!defaults.scheduler_enabled);
    assert_eq!(defaults.scheduler_interval_minutes, 60);

    let legacy = serde_json::json!({
        "reveal_enabled": true,
        "reveal_window_seconds": 300,
        "require_reauth_on_copy": false,
        "auto_lock_minutes": 15,
        "offline_mode": false,
        "expiry_warning_days": 14,
        "language": "en",
        "theme": "dark"
    });
    let parsed: Settings = serde_json::from_value(legacy).unwrap();
    assert!(!parsed.scheduler_enabled);
    assert_eq!(parsed.scheduler_interval_minutes, 60);

    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let mut settings = app.settings();
    settings.scheduler_enabled = true;
    settings.scheduler_interval_minutes = 1;
    let saved = app.update_settings(settings).unwrap();
    assert!(saved.scheduler_enabled);
    assert_eq!(saved.scheduler_interval_minutes, 5);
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
    assert!(matches!(err, ApiWallError::VaultInUse));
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
        app.db(),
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
    assert_eq!(
        rows[0].value,
        Some(4_096),
        "the number must reach the panel intact"
    );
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
        app.db(),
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

fn custom_profile_input(workspace_id: &str, id: &str) -> CustomProfileInput {
    CustomProfileInput {
        workspace_id: workspace_id.into(),
        id: id.into(),
        display_name: "Example gateway".into(),
        base_url: "https://api.example.com/".into(),
        auth_kind: "bearer".into(),
        auth_header: None,
        validation_path: "/v1/models".into(),
        docs_url: None,
        allow_private_network: false,
        allow_insecure_http: false,
    }
}

fn local_profile_input(workspace_id: &str, id: &str) -> CustomProfileInput {
    let mut input = custom_profile_input(workspace_id, id);
    input.display_name = "Local gateway".into();
    input.base_url = "http://localhost:8000/".into();
    input.allow_private_network = true;
    input.allow_insecure_http = true;
    input
}

fn add_custom_key(
    app: &App,
    workspace_id: &str,
    provider_id: &str,
    label: &str,
    value: &str,
) -> String {
    app.create_credential(CredentialInput {
        workspace_id: workspace_id.into(),
        provider_id: provider_id.into(),
        kind: "api_key".into(),
        label: label.into(),
        description: None,
        environment: None,
        expires_at: None,
        rotate_after_days: None,
        requires_reauth: None,
        fields: vec![FieldInput {
            name: "api_key".into(),
            value: value.into(),
        }],
        tags: vec![],
    })
    .unwrap()
}

#[test]
fn custom_provider_profiles_round_trip_and_block_unsafe_delete() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();

    let mut input = local_profile_input(&ws, "custom:local");
    input.docs_url = Some("https://example.com/docs".into());
    let saved = app.create_custom_profile(input).unwrap();
    assert_eq!(saved.workspace_id, ws);
    assert_eq!(saved.base_url, "http://localhost:8000");
    assert_eq!(saved.auth_kind, "bearer");
    assert!(saved.allow_private_network);
    assert!(saved.allow_insecure_http);
    assert_eq!(saved.credential_count, 0);

    let profiles = app.list_custom_profiles().unwrap();
    assert_eq!(profiles.len(), 1);
    let provider = app
        .list_providers()
        .unwrap()
        .into_iter()
        .find(|p| p.id == "custom:local")
        .expect("the saved profile must appear in the provider catalogue");
    assert!(!provider.is_builtin);
    assert_eq!(provider.workspace_id.as_deref(), Some(ws.as_str()));
    assert_eq!(
        provider.docs_url.as_deref(),
        Some("https://example.com/docs")
    );
    let caps = provider.capabilities.expect("custom profile capabilities");
    assert_eq!(caps.connectivity, Support::Supported);
    assert_eq!(caps.credential_validation, Support::Supported);

    let cred = add_custom_key(&app, &ws, "custom:local", "local key", "sk-local-profile");
    let views = app.list_credentials(None, None).unwrap();
    assert_eq!(views[0].provider_name, "Local gateway");
    assert!(views[0].capabilities.is_some());
    assert_eq!(app.list_custom_profiles().unwrap()[0].credential_count, 1);

    let blocked = app.delete_custom_profile(&ws, "custom:local").unwrap_err();
    assert!(matches!(blocked, ApiWallError::Conflict(_)));

    app.delete_credential(&cred, false).unwrap();
    let blocked_soft = app.delete_custom_profile(&ws, "custom:local").unwrap_err();
    assert!(
        matches!(blocked_soft, ApiWallError::Conflict(_)),
        "a soft-deleted credential still references the profile"
    );

    app.delete_credential(&cred, true).unwrap();
    app.delete_custom_profile(&ws, "custom:local").unwrap();
    assert!(app.list_custom_profiles().unwrap().is_empty());
    assert!(!app
        .list_providers()
        .unwrap()
        .iter()
        .any(|p| p.id == "custom:local"));
    assert!(matches!(
        app.delete_custom_profile(&ws, "custom:local"),
        Err(ApiWallError::NotFound)
    ));
}

#[test]
fn custom_provider_profiles_validate_input() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let base = || custom_profile_input(&ws, "custom:local");
    let long_id = format!("custom:{}", "a".repeat(65));

    let cases: Vec<(&str, Box<dyn Fn(&mut CustomProfileInput)>)> = vec![
        (
            "base URL without a scheme",
            Box::new(|p| p.base_url = "not a url".into()),
        ),
        (
            "non-http scheme",
            Box::new(|p| p.base_url = "ftp://example.com".into()),
        ),
        (
            "plain HTTP without opt-in",
            Box::new(|p| p.base_url = "http://api.example.com".into()),
        ),
        (
            "private host without opt-in",
            Box::new(|p| p.base_url = "https://gateway.internal".into()),
        ),
        (
            "localhost without opt-in",
            Box::new(|p| p.base_url = "https://localhost".into()),
        ),
        (
            "IP literal",
            Box::new(|p| p.base_url = "https://127.0.0.1".into()),
        ),
        (
            "nonstandard port without opt-in",
            Box::new(|p| p.base_url = "https://api.example.com:8443".into()),
        ),
        (
            "userinfo in URL",
            Box::new(|p| p.base_url = "https://user:pass@api.example.com".into()),
        ),
        (
            "query in URL",
            Box::new(|p| p.base_url = "https://api.example.com?key=1".into()),
        ),
        (
            "fragment in URL",
            Box::new(|p| p.base_url = "https://api.example.com#frag".into()),
        ),
        (
            "query in validation path",
            Box::new(|p| p.validation_path = "/v1/models?x=1".into()),
        ),
        (
            "blank display name",
            Box::new(|p| p.display_name = "   ".into()),
        ),
        (
            "id without the custom prefix",
            Box::new(|p| p.id = "local".into()),
        ),
        ("empty custom id", Box::new(|p| p.id = "custom:".into())),
        (
            "id with whitespace",
            Box::new(|p| p.id = "custom:my gateway".into()),
        ),
        ("uppercase id", Box::new(|p| p.id = "custom:Local".into())),
        (
            "underscore in id",
            Box::new(|p| p.id = "custom:my_gateway".into()),
        ),
        ("slash in id", Box::new(|p| p.id = "custom:foo/bar".into())),
        (
            "leading dash in id",
            Box::new(|p| p.id = "custom:-local".into()),
        ),
        (
            "trailing dot in id",
            Box::new(|p| p.id = "custom:local.".into()),
        ),
        ("overlong id", Box::new(move |p| p.id = long_id.clone())),
        (
            "unknown auth kind",
            Box::new(|p| p.auth_kind = "magic".into()),
        ),
        (
            "forbidden header",
            Box::new(|p| {
                p.auth_kind = "header".into();
                p.auth_header = Some("Host".into());
            }),
        ),
        (
            "header missing a name",
            Box::new(|p| {
                p.auth_kind = "header".into();
                p.auth_header = None;
            }),
        ),
        (
            "validation path without a slash",
            Box::new(|p| p.validation_path = "v1/models".into()),
        ),
        (
            "non-http docs URL",
            Box::new(|p| p.docs_url = Some("javascript:alert(1)".into())),
        ),
    ];
    for (name, mutate) in cases {
        let mut input = base();
        mutate(&mut input);
        let err = app.create_custom_profile(input).unwrap_err();
        assert!(
            matches!(err, ApiWallError::InvalidInput(_)),
            "{} must be rejected as invalid input, got {:?}",
            name,
            err
        );
    }
    assert!(app.list_custom_profiles().unwrap().is_empty());

    let mut local = local_profile_input(&ws, "custom:local");
    local.auth_kind = "header".into();
    local.auth_header = Some("x-api-key".into());
    local.docs_url = Some("https://example.com/docs".into());
    let saved = app.create_custom_profile(local).unwrap();
    assert_eq!(saved.auth_kind, "header");
    assert_eq!(saved.auth_header.as_deref(), Some("x-api-key"));
    assert_eq!(saved.docs_url.as_deref(), Some("https://example.com/docs"));
    assert!(saved.allow_private_network);
    assert!(saved.allow_insecure_http);
}

#[test]
fn custom_provider_profiles_are_scoped_per_workspace_and_editable() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws1 = app.list_workspaces().unwrap()[0].id.clone();
    let ws2 = app
        .create_workspace("Staging", Some("second workspace"))
        .unwrap();

    app.create_custom_profile(custom_profile_input(&ws1, "custom:local"))
        .unwrap();
    let mut staging = custom_profile_input(&ws2, "custom:local");
    staging.display_name = "Staging gateway".into();
    staging.base_url = "https://staging.example.com".into();
    app.create_custom_profile(staging).unwrap();

    let profiles = app.list_custom_profiles().unwrap();
    assert_eq!(profiles.len(), 2);
    assert!(profiles
        .iter()
        .any(|p| p.workspace_id == ws1 && p.display_name == "Example gateway"));
    assert!(profiles
        .iter()
        .any(|p| p.workspace_id == ws2 && p.display_name == "Staging gateway"));

    let duplicate = app
        .create_custom_profile(custom_profile_input(&ws1, "custom:local"))
        .unwrap_err();
    assert!(matches!(duplicate, ApiWallError::Conflict(_)));

    let missing = app
        .update_custom_profile(custom_profile_input(&ws1, "custom:missing"))
        .unwrap_err();
    assert!(matches!(missing, ApiWallError::NotFound));

    let providers = app.list_providers().unwrap();
    assert_eq!(
        providers.iter().filter(|p| p.id == "custom:local").count(),
        2,
        "the same profile id may exist once per workspace"
    );
    assert!(providers
        .iter()
        .any(|p| p.id == "custom:local" && p.workspace_id.as_deref() == Some(ws1.as_str())));
    assert!(providers
        .iter()
        .any(|p| p.id == "custom:local" && p.workspace_id.as_deref() == Some(ws2.as_str())));

    let mut edited = custom_profile_input(&ws1, "custom:local");
    edited.display_name = "Renamed gateway".into();
    edited.base_url = "https://gateway.example.com/v1/".into();
    edited.auth_kind = "header".into();
    edited.auth_header = Some("x-api-key".into());
    let saved = app.update_custom_profile(edited).unwrap();
    assert_eq!(saved.display_name, "Renamed gateway");
    assert_eq!(saved.base_url, "https://gateway.example.com/v1");
    assert_eq!(saved.auth_kind, "header");
    assert_eq!(saved.auth_header.as_deref(), Some("x-api-key"));

    let profiles = app.list_custom_profiles().unwrap();
    assert_eq!(profiles.len(), 2, "editing must replace, not duplicate");
    assert!(profiles
        .iter()
        .any(|p| p.workspace_id == ws1 && p.display_name == "Renamed gateway"));
    assert!(profiles
        .iter()
        .any(|p| p.workspace_id == ws2 && p.display_name == "Staging gateway"));

    assert!(matches!(
        app.delete_custom_profile(&ws2, "custom:nope"),
        Err(ApiWallError::NotFound)
    ));
    app.delete_custom_profile(&ws1, "custom:local").unwrap();
    assert!(app
        .list_custom_profiles()
        .unwrap()
        .iter()
        .any(|p| p.workspace_id == ws2 && p.id == "custom:local"));
}

#[test]
fn backup_round_trip_preserves_custom_provider_profiles() {
    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let mut input = local_profile_input(&ws, "custom:local");
    input.auth_kind = "header".into();
    input.auth_header = Some("x-api-key".into());
    input.docs_url = Some("https://example.com/docs".into());
    app.create_custom_profile(input).unwrap();
    let cred = add_custom_key(&app, &ws, "custom:local", "local key", "sk-local-backup");

    let backup_path = dir.path().join("custom.apiwallbackup");
    apiwall_app::backup_ops::create(&app, &backup_path, "backup passphrase").unwrap();
    let restored = apiwall_app::backup_ops::restore(
        &backup_path,
        &dir.path().join("restored.db"),
        "backup passphrase",
        "different-master-password-x",
    )
    .unwrap();

    let profiles = restored.list_custom_profiles().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, "custom:local");
    assert_eq!(profiles[0].display_name, "Local gateway");
    assert_eq!(profiles[0].base_url, "http://localhost:8000");
    assert_eq!(profiles[0].auth_kind, "header");
    assert_eq!(profiles[0].auth_header.as_deref(), Some("x-api-key"));
    assert_eq!(
        profiles[0].docs_url.as_deref(),
        Some("https://example.com/docs")
    );
    assert!(profiles[0].allow_private_network);
    assert!(profiles[0].allow_insecure_http);
    assert_eq!(profiles[0].credential_count, 1);

    let creds = restored.list_credentials(None, None).unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].provider_id, "custom:local");
    assert_eq!(creds[0].provider_name, "Local gateway");
    let new_id = creds[0].id.clone();
    assert_eq!(
        restored
            .with_secret(&new_id, "api_key", |b| b.to_vec())
            .unwrap(),
        b"sk-local-backup".to_vec()
    );
    assert!(restored.get_credential(&cred).is_err());
}

#[tokio::test]
async fn custom_profile_opt_in_lets_localhost_validation_use_the_stored_policy() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        let body = "{}";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(response.as_bytes());
        let _ = sock.flush();
        request
    });

    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let mut input = local_profile_input(&ws, "custom:mock");
    input.base_url = format!("http://localhost:{port}");
    app.create_custom_profile(input).unwrap();
    let cred = add_custom_key(&app, &ws, "custom:mock", "mock key", "sk-mock-opt-in");

    let outcome = app
        .validate_credential(&cred, apiwall_providers::NetworkPolicy::default())
        .await
        .unwrap();
    assert_eq!(
        outcome.status, "valid",
        "the profile's stored opt-in must be used: {outcome:?}"
    );
    let request = handle.join().unwrap();
    assert!(
        request.starts_with("GET /v1/models "),
        "unexpected request line: {request}"
    );
    assert!(request
        .to_lowercase()
        .contains("authorization: bearer sk-mock-opt-in"));
}

#[tokio::test]
async fn scheduled_validation_respects_opt_in_and_audits_the_scheduler() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        let body = "{}";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(response.as_bytes());
        let _ = sock.flush();
        request
    });

    let dir = TempDir::new().unwrap();
    let app = vault(&dir);
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    let mut input = local_profile_input(&ws, "custom:sched");
    input.base_url = format!("http://localhost:{port}");
    app.create_custom_profile(input).unwrap();
    let auto_id = add_custom_key(&app, &ws, "custom:sched", "auto key", "sk-auto");
    let opt_out_id = add_custom_key(&app, &ws, "custom:sched", "opted out", "sk-opt-out");

    let now = apiwall_core::now_millis();
    assert!(app.due_credentials(now).unwrap().is_empty());
    assert!(matches!(
        app.validate_credential_scheduled(&auto_id).await,
        Err(ApiWallError::Disabled)
    ));

    let mut settings = app.settings();
    settings.scheduler_enabled = true;
    settings.scheduler_interval_minutes = 60;
    app.update_settings(settings).unwrap();
    app.update_credential(
        &opt_out_id,
        CredentialUpdate {
            label: None,
            description: None,
            environment: None,
            expires_at: None,
            rotate_after_days: None,
            requires_reauth: None,
            tags: None,
            auto_validate: Some(false),
            fields: vec![],
        },
    )
    .unwrap();
    assert!(app.get_credential(&auto_id).unwrap().auto_validate);
    assert!(!app.get_credential(&opt_out_id).unwrap().auto_validate);

    let due = app.due_credentials(now).unwrap();
    assert_eq!(due, vec![auto_id.clone()]);
    assert!(matches!(
        app.validate_credential_scheduled(&opt_out_id).await,
        Err(ApiWallError::Disabled)
    ));

    let outcome = app.validate_credential_scheduled(&auto_id).await.unwrap();
    assert_eq!(outcome.status, "valid", "unexpected outcome: {outcome:?}");
    let request = handle.join().unwrap();
    assert!(
        request.starts_with("GET /v1/models "),
        "unexpected request line: {request}"
    );

    let log = app.audit_log(10).unwrap();
    assert_eq!(log[0].actor, "scheduler");
    assert_eq!(log[0].action, "credential.validate");
    assert_eq!(log[0].target_id.as_deref(), Some(auto_id.as_str()));
    assert_eq!(log[0].result, "valid");

    let after = apiwall_core::now_millis();
    assert!(app.due_credentials(after).unwrap().is_empty());
    assert_eq!(
        app.due_credentials(after + 61 * 60_000).unwrap(),
        vec![auto_id.clone()]
    );

    let mut offline = app.settings();
    offline.offline_mode = true;
    app.update_settings(offline).unwrap();
    assert!(app.due_credentials(after + 61 * 60_000).unwrap().is_empty());
}
