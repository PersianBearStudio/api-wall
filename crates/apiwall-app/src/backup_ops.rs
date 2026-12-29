//! Building and restoring backups from the live vault.
//!
//! Restoration deliberately re-inserts through the normal write path, so a restored vault gets
//! fresh workspace keys, fresh salts, and fresh per-value keys. It never copies ciphertext.

use crate::App;
use apiwall_backup::{
    digest, open_container, seal_container, BackupCredential, BackupField, BackupPayload,
    BackupWorkspace, FORMAT_VERSION,
};
use apiwall_core::ids::OwnerKind;
use apiwall_core::{ApiWallError, Result};
use apiwall_crypto::kdf::KdfParams;
use apiwall_providers::adapters::generic::{CustomProfile, ProfileAuth};
use apiwall_storage::repo::{credential as cred_repo, meta};
use std::collections::HashMap;
use std::path::Path;

/// Build a payload from the unlocked vault.
pub fn build_payload(app: &App) -> Result<BackupPayload> {
    let vault_id = app.db().vault_id()?;
    app.with_sealer(|sealer| {
        let mut workspaces = Vec::new();
        let mut custom_profiles = Vec::new();
        for ws in apiwall_storage::repo::workspace::list(app.db())? {
            let ws_key = ws.id.to_string();
            let name = meta::get(
                app.db(),
                sealer,
                ws.id,
                OwnerKind::Workspace,
                &ws_key,
                "name",
            )?
            .unwrap_or_else(|| "Untitled".into());
            let description = meta::get(
                app.db(),
                sealer,
                ws.id,
                OwnerKind::Workspace,
                &ws_key,
                "description",
            )?;

            for (_id, json) in
                meta::get_all(app.db(), sealer, ws.id, OwnerKind::Setting, "profile")?
            {
                let Ok(profile) = serde_json::from_str::<serde_json::Value>(&json) else {
                    continue;
                };
                custom_profiles.push(serde_json::json!({
                    "workspace_id": ws_key,
                    "profile": profile,
                }));
            }

            let mut credentials = Vec::new();
            for row in cred_repo::list(app.db(), ws.id)? {
                let key = row.id.to_string();
                let get = |field: &str| {
                    meta::get(app.db(), sealer, ws.id, OwnerKind::Credential, &key, field)
                        .ok()
                        .flatten()
                };
                let mut fields = Vec::new();
                for field in cred_repo::field_names(app.db(), row.id)? {
                    let secret = cred_repo::get_field(app.db(), sealer, ws.id, row.id, &field)?;
                    if let Some(value) = secret.expose_str(|s| s.to_string()) {
                        fields.push(BackupField { name: field, value });
                    }
                }
                credentials.push(BackupCredential {
                    id: key.clone(),
                    kind: row.kind.clone(),
                    provider_id: get("provider_ref").unwrap_or_else(|| "unknown".into()),
                    label: get("label").unwrap_or_else(|| "Untitled".into()),
                    description: get("description"),
                    environment: get("environment"),
                    status: row.status.clone(),
                    expires_at: row.expires_at,
                    rotate_after_days: row.rotate_after_days,
                    requires_reauth: row.requires_reauth.clone(),
                    tags: get("tags")
                        .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
                        .unwrap_or_default(),
                    fields,
                    created_at: row.created_at,
                    updated_at: row.updated_at,
                });
            }
            workspaces.push(BackupWorkspace {
                id: ws_key,
                name,
                description,
                position: ws.position,
                credentials,
            });
        }

        Ok(BackupPayload {
            format: FORMAT_VERSION,
            created_at: apiwall_core::now_millis(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            vault_id: vault_id.to_string(),
            workspaces,
            custom_profiles,
        })
    })
}

/// Write an encrypted backup to `path`.
pub fn create(app: &App, path: &Path, passphrase: &str) -> Result<crate::BackupSummary> {
    if passphrase.chars().count() < 8 {
        return Err(ApiWallError::InvalidInput(
            "the backup passphrase must be at least 8 characters".into(),
        ));
    }
    let payload = build_payload(app)?;
    let params = KdfParams::strong()?;
    let container = seal_container(&payload, passphrase.as_bytes(), &params)?;
    write_private(path, &container)?;
    let (workspaces, credentials) = (
        payload.workspaces.len(),
        payload.workspaces.iter().map(|w| w.credentials.len()).sum(),
    );
    Ok(crate::BackupSummary {
        path: path.to_string_lossy().to_string(),
        bytes: container.len() as u64,
        digest_hex: hex::encode(digest(&container)),
        workspaces,
        credentials,
    })
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    // 0600 from the moment the file exists, so there is no window where another user can read it.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| ApiWallError::Io(format!("cannot create the backup file: {e}").into()))?;
    file.write_all(bytes)
        .map_err(|e| ApiWallError::Io(format!("cannot write the backup: {e}").into()))?;
    file.sync_all()
        .map_err(|e| ApiWallError::Io(format!("cannot flush the backup: {e}").into()))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)
        .map_err(|e| ApiWallError::Io(format!("cannot write the backup: {e}").into()))
}

/// Restore a backup into a brand-new vault with a brand-new master password.
pub fn restore(
    backup_path: &Path,
    new_vault_path: &Path,
    backup_passphrase: &str,
    new_master_password: &str,
) -> Result<App> {
    let bytes = std::fs::read(backup_path)
        .map_err(|e| ApiWallError::Io(format!("cannot read the backup: {e}").into()))?;
    let payload = open_container(&bytes, backup_passphrase.as_bytes())?;
    if payload.format != FORMAT_VERSION {
        return Err(ApiWallError::Backup("unsupported backup payload".into()));
    }

    let app = App::create_with_params(new_vault_path, new_master_password, KdfParams::strong()?)?;

    // Replace the automatically created workspace with the ones from the backup. Profiles are
    // restored before credentials because a credential for a custom provider needs its profile.
    let mut workspace_map: HashMap<String, String> = HashMap::new();
    for ws in &payload.workspaces {
        let ws_id = app.create_workspace(&ws.name, ws.description.as_deref())?;
        workspace_map.insert(ws.id.clone(), ws_id);
    }

    for entry in &payload.custom_profiles {
        let Some(old_ws) = entry.get("workspace_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(new_ws) = workspace_map.get(old_ws) else {
            continue;
        };
        let Some(profile_value) = entry.get("profile") else {
            continue;
        };
        let Ok(profile) = serde_json::from_value::<CustomProfile>(profile_value.clone()) else {
            tracing::warn!(workspace = %old_ws, "skipping a malformed custom provider profile");
            continue;
        };
        let (auth_kind, auth_header) = match profile.auth {
            ProfileAuth::Bearer => ("bearer".to_string(), None),
            ProfileAuth::Header(name) => ("header".to_string(), Some(name)),
        };
        let input = crate::CustomProfileInput {
            workspace_id: new_ws.clone(),
            id: profile.id,
            display_name: profile.display_name,
            base_url: profile.base_url,
            auth_kind,
            auth_header,
            validation_path: profile.validation_path,
            docs_url: profile.docs_url,
            allow_private_network: profile.allow_private_network,
            allow_insecure_http: profile.allow_insecure_http,
        };
        if let Err(e) = app.create_custom_profile(input) {
            tracing::warn!(workspace = %old_ws, "skipping a restored custom provider profile: {e}");
        }
    }

    for ws in &payload.workspaces {
        let Some(ws_id) = workspace_map.get(&ws.id) else {
            continue;
        };
        let ws_uuid = uuid::Uuid::parse_str(ws_id)
            .map_err(|_| ApiWallError::Backup("malformed workspace id".into()))?;
        for cred in &ws.credentials {
            let input = crate::CredentialInput {
                workspace_id: ws_id.clone(),
                provider_id: cred.provider_id.clone(),
                kind: cred.kind.clone(),
                label: cred.label.clone(),
                description: cred.description.clone(),
                environment: cred.environment.clone(),
                expires_at: cred.expires_at,
                rotate_after_days: cred.rotate_after_days,
                requires_reauth: Some(cred.requires_reauth.clone()),
                fields: cred
                    .fields
                    .iter()
                    .map(|f| crate::FieldInput {
                        name: f.name.clone(),
                        value: f.value.clone(),
                    })
                    .collect(),
                tags: cred.tags.clone(),
            };
            if let Err(e) = app.create_credential(input) {
                tracing::warn!(workspace = %ws_uuid, "skipping a restored credential: {e}");
            }
        }
    }

    // Remove the placeholder workspace only if the backup brought its own.
    if !payload.workspaces.is_empty() {
        if let Ok(list) = app.list_workspaces() {
            if let Some(first) = list
                .iter()
                .find(|w| w.name == "Default" && w.credential_count == 0)
            {
                if let Ok(id) = uuid::Uuid::parse_str(&first.id) {
                    let _ = apiwall_storage::repo::workspace::archive(
                        app.db(),
                        id,
                        apiwall_core::now_millis(),
                    );
                }
            }
        }
    }
    Ok(app)
}
