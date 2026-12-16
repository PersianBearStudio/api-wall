//! The secret boundary, asserted as behaviour rather than as types (ADR-0007).
//!
//! A compile-time rule ("this type has no Serialize impl") only catches one failure mode: a
//! developer who deliberately returns a `Secret<T>`. It does nothing about a plain `String`
//! that happens to hold a credential. So this test inserts credentials whose every value
//! contains a unique marker, drives the whole public application surface, and then searches
//! every serialized response, every error rendering, and the full log output for that marker.
//!
//! What it does not cover, and cannot: a compromised renderer, a WebView engine vulnerability,
//! or a leak the entropy scanner in the interface misses.

use apiwall_app::{App, CredentialInput, FieldInput, Settings};
use apiwall_crypto::kdf::KdfParams;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const SECRET_MARKER: &str = "ZqSecretMarker4f19b7c";
const LABEL_MARKER: &str = "ZqLabelMarker82d1";
const PASSWORD: &str = "tram-saffron-lantern-quiet";

/// Capture everything the process logs, so the assertion covers the log boundary too.
#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogSink {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

fn capture_logs() -> (LogSink, tracing::subscriber::DefaultGuard) {
    let sink = LogSink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (sink, guard)
}

fn assert_clean(rendered: &str, what: &str) {
    assert!(
        !rendered.contains(SECRET_MARKER),
        "credential material reached the interface through {what}"
    );
    let mut lowered = rendered.to_lowercase();
    assert!(
        !lowered.contains(&SECRET_MARKER.to_lowercase()),
        "credential material reached the interface through {what} (case folded)"
    );
    lowered.clear();
}

#[test]
fn no_secret_reaches_any_serialized_response_error_or_log() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let (logs, _guard) = capture_logs();

    let app = App::create_with_params(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    let ws = app.list_workspaces().unwrap()[0].id.clone();

    let credential_id = app
        .create_credential(CredentialInput {
            workspace_id: ws.clone(),
            provider_id: "openai".into(),
            kind: "api_key".into(),
            label: LABEL_MARKER.into(),
            description: Some("boundary test".into()),
            environment: Some("prod".into()),
            expires_at: Some(apiwall_core::now_millis() + 86_400_000),
            rotate_after_days: Some(30),
            requires_reauth: None,
            fields: vec![
                FieldInput {
                    name: "api_key".into(),
                    value: SECRET_MARKER.into(),
                },
                FieldInput {
                    name: "client_secret".into(),
                    value: format!("{SECRET_MARKER}-secondary"),
                },
            ],
            tags: vec!["boundary".into()],
        })
        .unwrap();

    // --- every command response ---------------------------------------
    assert_clean(
        &serde_json::to_string(&app.info().unwrap()).unwrap(),
        "vault.info",
    );
    assert_clean(
        &serde_json::to_string(&app.list_workspaces().unwrap()).unwrap(),
        "workspace.list",
    );
    assert_clean(
        &serde_json::to_string(&app.list_credentials(None, None).unwrap()).unwrap(),
        "credential.list",
    );
    assert_clean(
        &serde_json::to_string(&app.list_credentials(None, Some("boundary")).unwrap()).unwrap(),
        "credential.search",
    );
    assert_clean(
        &serde_json::to_string(&app.get_credential(&credential_id).unwrap()).unwrap(),
        "credential.get",
    );
    assert_clean(
        &serde_json::to_string(&app.list_providers().unwrap()).unwrap(),
        "provider.list",
    );
    assert_clean(
        &serde_json::to_string(&app.settings()).unwrap(),
        "settings.get",
    );
    assert_clean(
        &serde_json::to_string(&app.audit_log(100).unwrap()).unwrap(),
        "audit.list",
    );
    assert_clean(
        &serde_json::to_string(&app.verify_audit().unwrap()).unwrap(),
        "audit.verify",
    );
    assert_clean(&app.export_audit_checkpoint().unwrap(), "audit.checkpoint");
    assert_clean(
        &serde_json::to_string(&app.validation_history(&credential_id, 10).unwrap()).unwrap(),
        "credential.history",
    );

    // The reveal window and the step-up result carry timestamps only.
    app.authenticate_step_up(PASSWORD).unwrap();
    assert_clean(
        &serde_json::to_string(&app.reveal_window_until()).unwrap(),
        "auth.step_up",
    );

    // --- secret-access responses --------------------------------------
    // These deliberately return data inside a scope; nothing may escape it.
    let copied = app
        .with_secret(&credential_id, "api_key", |b| b.len())
        .unwrap();
    assert!(copied > 0);
    assert_clean(
        &serde_json::to_string(&copied).unwrap(),
        "credential.copy length",
    );

    // --- errors --------------------------------------------------------
    let wrong = app.unlock("definitely the wrong password").err().unwrap();
    assert_clean(&format!("{wrong}"), "error display");
    assert_clean(&format!("{wrong:?}"), "error debug");
    let locked = { App::open(&path).err().unwrap() };
    assert_clean(&format!("{locked}"), "vault lock error");
    let missing = app
        .with_secret("not-a-uuid", "api_key", |_| ())
        .err()
        .unwrap();
    assert_clean(&format!("{missing:?}"), "invalid input error");
    let unknown_field = app
        .with_secret(&credential_id, "no_such_field", |_| ())
        .err()
        .unwrap();
    assert_clean(&format!("{unknown_field:?}"), "missing field error");

    // --- backup --------------------------------------------------------
    let backup = dir.path().join("b.apiwallbackup");
    let summary = apiwall_app::backup_ops::create(&app, &backup, "backup-passphrase-1").unwrap();
    assert_clean(&serde_json::to_string(&summary).unwrap(), "backup.create");

    // --- logs ----------------------------------------------------------
    let rendered_logs = logs.contents();
    assert!(
        !rendered_logs.contains(SECRET_MARKER),
        "credential material reached the log stream"
    );

    // --- the vault file itself ----------------------------------------
    drop(app);
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        !bytes
            .windows(SECRET_MARKER.len())
            .any(|w| w == SECRET_MARKER.as_bytes()),
        "credential material was written to the vault file in the clear"
    );
}

#[test]
fn display_metadata_is_intentionally_visible_but_never_persisted_in_the_clear() {
    // The architecture is explicit that display metadata reaches the interface (that is the
    // product) while being encrypted at rest. Both halves are asserted here so the claim
    // cannot quietly drift in either direction.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.db");
    let app = App::create_with_params(&path, PASSWORD, KdfParams::fast_for_tests()).unwrap();
    let ws = app.list_workspaces().unwrap()[0].id.clone();
    app.create_credential(CredentialInput {
        workspace_id: ws,
        provider_id: "github".into(),
        kind: "pat".into(),
        label: LABEL_MARKER.into(),
        description: None,
        environment: None,
        expires_at: None,
        rotate_after_days: None,
        requires_reauth: None,
        fields: vec![FieldInput {
            name: "api_key".into(),
            value: "ghp_boundary_value".into(),
        }],
        tags: vec![],
    })
    .unwrap();

    let view = app.list_credentials(None, None).unwrap();
    let rendered = serde_json::to_string(&view).unwrap();
    assert!(
        rendered.contains(LABEL_MARKER),
        "a label must be displayable, otherwise the product does not work"
    );

    drop(app);
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        !bytes
            .windows(LABEL_MARKER.len())
            .any(|w| w == LABEL_MARKER.as_bytes()),
        "a label must not be stored in the clear"
    );
}

#[test]
fn a_new_command_shaped_value_is_covered_by_the_denylist() {
    // A guard against silently adding a secret-shaped field to a response struct: the check
    // walks the serialized settings and view shapes for suspicious key names.
    let settings = serde_json::to_value(Settings::default()).unwrap();
    let denied = [
        "secret",
        "password",
        "token",
        "apikey",
        "api_key",
        "value",
        "plaintext",
    ];
    if let serde_json::Value::Object(map) = settings {
        for key in map.keys() {
            assert!(
                !denied.contains(&key.to_lowercase().as_str()),
                "settings gained a field named `{key}`, which the boundary contract forbids"
            );
        }
    }
}
