//! Application service layer: vault lifecycle and the use cases the interface calls.
//!
//! This is the only crate that composes storage, crypto, providers, and backup. Every
//! security decision — what may be revealed, when reauthentication is required, which status a
//! validation result maps to — lives here rather than in the interface, because the interface is
//! the least trusted component (ADR-0007, ADR-0009).

pub mod backup_ops;
pub mod import;
pub mod password;

use apiwall_core::ids::OwnerKind;
use apiwall_core::status::{status_from_expiry, AuthOutcome, ConnectivityOutcome};
use apiwall_core::{ApiWallError, CredentialStatus, Result, SecretBytes};
use apiwall_crypto::aead::Sealed;
use apiwall_crypto::kdf::{derive_master_key, KdfParams};
use apiwall_crypto::{
    check_verifier, derive_kek, derive_verifier_key, make_verifier, seed_wrap_aad, unwrap_key,
    wrap_key, Key, Keyring, Purpose,
};
use apiwall_providers::adapters::generic::{CustomProfile, ProfileAuth};
use apiwall_providers::registry;
use apiwall_providers::{
    AdapterConfig, AdapterCtx, Capabilities, CapabilityResult, CredentialMaterial, NetworkPolicy,
    Support,
};
use apiwall_storage::repo::{
    audit, credential as cred_repo, keymaterial, meta, monitoring, setting, workspace,
};
use apiwall_storage::{Db, Sealer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, RwLock};
use uuid::Uuid;

pub const DEFAULT_REVEAL_WINDOW_SECONDS: i64 = 300;
pub const AUDIT_ACTOR: &str = "local";
pub const SCHEDULER_ACTOR: &str = "scheduler";
pub const DEFAULT_SCHEDULER_INTERVAL_MINUTES: i64 = 60;

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Allow the reveal action at all. When false the interface must not offer it.
    pub reveal_enabled: bool,
    /// How long a successful step-up authentication authorises further reveals.
    pub reveal_window_seconds: i64,
    pub require_reauth_on_copy: bool,
    pub auto_lock_minutes: i64,
    /// Disables every outbound provider request.
    pub offline_mode: bool,
    pub expiry_warning_days: i64,
    pub language: String,
    pub theme: String,
    /// Opt-in background validation while the vault is unlocked. Off by default.
    pub scheduler_enabled: bool,
    pub scheduler_interval_minutes: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            reveal_enabled: true,
            reveal_window_seconds: DEFAULT_REVEAL_WINDOW_SECONDS,
            require_reauth_on_copy: false,
            auto_lock_minutes: 15,
            offline_mode: false,
            expiry_warning_days: 14,
            language: "en".into(),
            theme: "dark".into(),
            scheduler_enabled: false,
            scheduler_interval_minutes: DEFAULT_SCHEDULER_INTERVAL_MINUTES,
        }
    }
}

impl Settings {
    fn normalized(mut self) -> Self {
        // Clamp to a sane band: zero would silently disable the control, and hours would make
        // "I reauthenticated" meaningless.
        self.reveal_window_seconds = self.reveal_window_seconds.clamp(0, 3600);
        self.auto_lock_minutes = self.auto_lock_minutes.clamp(1, 240);
        self.expiry_warning_days = self.expiry_warning_days.clamp(0, 365);
        self.scheduler_interval_minutes = self.scheduler_interval_minutes.clamp(5, 1440);
        if self.language != "fa" {
            self.language = "en".into();
        }
        if self.theme != "light" {
            self.theme = "dark".into();
        }
        self
    }
}

// ---------------------------------------------------------------------------
// Views returned to the interface. None of these may carry credential material.
// ---------------------------------------------------------------------------
#[derive(Debug, Clone, Serialize)]
pub struct VaultInfo {
    pub path: String,
    pub locked: bool,
    pub format_version: u16,
    pub workspace_count: i64,
    pub credential_count: i64,
    pub reveal_window_until: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceView {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub position: i64,
    pub credential_count: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CredentialView {
    pub id: String,
    pub workspace_id: String,
    pub provider_id: String,
    pub provider_name: String,
    pub label: String,
    pub description: Option<String>,
    pub environment: Option<String>,
    pub status: String,
    pub expires_at: Option<i64>,
    pub rotate_after_days: Option<i64>,
    pub requires_reauth: String,
    pub fields: Vec<String>,
    pub tags: Vec<String>,
    pub account_identity: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_validated_at: Option<i64>,
    pub usage_count: i64,
    pub capabilities: Option<Capabilities>,
    /// Whether scheduled validation includes this credential. Absent metadata means yes.
    pub auto_validate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialInput {
    pub workspace_id: String,
    pub provider_id: String,
    pub kind: String,
    pub label: String,
    pub description: Option<String>,
    pub environment: Option<String>,
    pub expires_at: Option<i64>,
    pub rotate_after_days: Option<i64>,
    pub requires_reauth: Option<String>,
    pub fields: Vec<FieldInput>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldInput {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialUpdate {
    pub label: Option<String>,
    pub description: Option<String>,
    pub environment: Option<String>,
    pub expires_at: Option<Option<i64>>,
    pub rotate_after_days: Option<Option<i64>>,
    pub requires_reauth: Option<String>,
    pub tags: Option<Vec<String>>,
    /// Whether scheduled validation should include this credential.
    #[serde(default)]
    pub auto_validate: Option<bool>,
    /// Fields to add or replace. An empty value means "leave unchanged".
    pub fields: Vec<FieldInput>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidationOutcomeView {
    pub status: String,
    pub connectivity: String,
    pub auth: String,
    pub detail: String,
    pub http_status: Option<u16>,
    pub latency_ms: Option<i64>,
    pub account_identity: Option<String>,
    pub scope_hint: Option<String>,
    pub capability_state: String,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditView {
    pub seq: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target_kind: Option<String>,
    pub target_id: Option<String>,
    pub result: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditVerifyView {
    pub status: String,
    pub events: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderView {
    pub id: String,
    pub display_name: String,
    pub is_builtin: bool,
    pub docs_url: Option<String>,
    /// Absent when API Wall knows the name but cannot say what its API supports.
    pub capabilities: Option<Capabilities>,
    /// Set for user-defined profiles, which live inside one workspace.
    pub workspace_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomProfileInput {
    pub workspace_id: String,
    pub id: String,
    pub display_name: String,
    pub base_url: String,
    pub auth_kind: String,
    pub auth_header: Option<String>,
    pub validation_path: String,
    pub docs_url: Option<String>,
    #[serde(default)]
    pub allow_private_network: bool,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CustomProfileView {
    pub workspace_id: String,
    pub id: String,
    pub display_name: String,
    pub base_url: String,
    pub auth_kind: String,
    pub auth_header: Option<String>,
    pub validation_path: String,
    pub docs_url: Option<String>,
    pub allow_private_network: bool,
    pub allow_insecure_http: bool,
    pub credential_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupSummary {
    pub path: String,
    pub bytes: u64,
    pub digest_hex: String,
    pub workspaces: usize,
    pub credentials: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub imported: usize,
    pub skipped: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportPreview {
    pub items: Vec<import::MaskedItem>,
    pub detected_provider: Option<String>,
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------
struct Session {
    keyring: Keyring,
    unlocked_at: i64,
    /// Set by a successful step-up authentication.
    reveal_until: Option<i64>,
}

pub struct App {
    db: Db,
    session: RwLock<Option<Session>>,
    settings: Mutex<Settings>,
}

impl App {
    // -- lifecycle --------------------------------------------------------
    pub fn create(path: impl AsRef<Path>, master_password: &str) -> Result<App> {
        App::create_with_params(path, master_password, KdfParams::strong()?)
    }

    /// Test seam: production always uses `create`.
    pub fn create_with_params(
        path: impl AsRef<Path>,
        master_password: &str,
        params: KdfParams,
    ) -> Result<App> {
        password::check(master_password)?;
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(ApiWallError::VaultExists);
        }
        let db = Db::open(&path)?;
        let vault_id = apiwall_core::new_id();
        let now = apiwall_core::now_millis();

        db.meta_set("vault_id", &vault_id.to_string())?;
        db.meta_set("format_version", "1")?;
        db.meta_set("app_min_version", env!("CARGO_PKG_VERSION"))?;

        let master_key = derive_master_key(master_password.as_bytes(), &params)
            .map_err(|_| ApiWallError::Kdf(apiwall_core::Redacted::new("key derivation failed")))?;
        let kek = derive_kek(&master_key, vault_id)?;
        let verifier_key = derive_verifier_key(&master_key, vault_id)?;
        let verifier = make_verifier(&verifier_key, vault_id)?;
        let seed = Key::random()?;
        let seed_sealed = wrap_key(&kek, &seed, &seed_wrap_aad(vault_id, "password"))?;

        let profile_id = apiwall_core::new_id();
        let salt = params.salt.to_vec();
        db.in_tx(|tx| {
            keymaterial::insert_kdf_profile(tx, profile_id, &params.to_json(), &salt, now)?;
            keymaterial::insert(tx, "verifier", None, 1, Some(profile_id), &verifier, now)?;
            keymaterial::insert(tx, "seed", None, 1, Some(profile_id), &seed_sealed, now)?;
            Ok(())
        })?;
        db.meta_set("kdf_profile_id", &profile_id.to_string())?;

        // A vault with no workspace has nowhere to put anything, so one is created eagerly.
        let ws_id = apiwall_core::new_id();
        workspace::insert(&db, ws_id, 0, now)?;
        let mut keyring = Keyring::new(vault_id, seed);
        let workspace_key = Key::random()?;
        let wrapped = keyring.wrap_workspace_key(ws_id, 1, &workspace_key)?;
        db.in_tx(|tx| {
            keymaterial::insert(
                tx,
                "workspace",
                Some(ws_id),
                1,
                Some(profile_id),
                &wrapped,
                now,
            )?;
            Ok(())
        })?;
        keyring.insert_workspace(ws_id, 1, workspace_key);

        let sealer = Sealer::new(&keyring);
        meta::put(
            &db,
            &sealer,
            ws_id,
            OwnerKind::Workspace,
            &ws_id.to_string(),
            "name",
            "Default",
            now,
        )?;

        let settings = Settings::default();
        let settings_value = serde_json::to_value(&settings)
            .map_err(|_| ApiWallError::storage("default settings could not be serialised"))?;
        setting::set(&db, "app", "settings", &settings_value)?;
        audit::append(
            &db,
            &keyring,
            AUDIT_ACTOR,
            "vault.create",
            Some("vault"),
            None,
            "ok",
            None,
        )?;

        Ok(App {
            db,
            session: RwLock::new(Some(Session {
                keyring,
                unlocked_at: now,
                reveal_until: None,
            })),
            settings: Mutex::new(settings),
        })
    }

    /// Open an existing vault without unlocking it.
    pub fn open(path: impl AsRef<Path>) -> Result<App> {
        let db = Db::open_existing(path)?;
        let fmt = db.format_version()?;
        if fmt > 1 {
            return Err(ApiWallError::UnsupportedVaultFormat {
                found: fmt,
                supported: 1,
            });
        }
        let settings = match setting::get(&db, "app", "settings")? {
            Some(v) => serde_json::from_value::<Settings>(v)
                .unwrap_or_default()
                .normalized(),
            None => Settings::default(),
        };
        Ok(App {
            db,
            session: RwLock::new(None),
            settings: Mutex::new(settings),
        })
    }

    pub fn unlock(&self, master_password: &str) -> Result<VaultInfo> {
        let vault_id = self.db.vault_id()?;
        let (_, params_json) = keymaterial::kdf_profile(&self.db)?;
        let params = KdfParams::from_json(&params_json)?;
        let master_key = derive_master_key(master_password.as_bytes(), &params)
            .map_err(|_| ApiWallError::Kdf(apiwall_core::Redacted::new("key derivation failed")))?;

        // Reading the verifier is the password check; a wrong password is an AEAD failure.
        let verifier_row = keymaterial::get(&self.db, "verifier")?
            .ok_or_else(|| ApiWallError::storage("vault is missing its password verifier"))?;
        let verifier_key = derive_verifier_key(&master_key, vault_id)?;
        check_verifier(&verifier_key, vault_id, &to_sealed(&verifier_row)?)
            .map_err(|_| ApiWallError::InvalidPassword)?;

        let kek = derive_kek(&master_key, vault_id)?;
        let seed_row = keymaterial::get(&self.db, "seed")?.ok_or_else(|| {
            ApiWallError::KeyMaterial(apiwall_core::Redacted::new("vault seed is missing"))
        })?;
        let seed = unwrap_key(
            &kek,
            &to_sealed(&seed_row)?,
            &seed_wrap_aad(vault_id, "password"),
        )
        .map_err(|_| ApiWallError::InvalidPassword)?;

        let mut keyring = Keyring::new(vault_id, seed);
        for ws in workspace::list(&self.db)? {
            let row = keymaterial::get_for(&self.db, "workspace", ws.id, 1)?.ok_or_else(|| {
                ApiWallError::KeyMaterial(apiwall_core::Redacted::new("workspace key is missing"))
            })?;
            let key = keyring.unwrap_workspace_key(ws.id, row.epoch, &to_sealed(&row)?)?;
            keyring.insert_workspace(ws.id, row.epoch, key);
        }

        let now = apiwall_core::now_millis();
        audit::append(
            &self.db,
            &keyring,
            AUDIT_ACTOR,
            "vault.unlock",
            Some("vault"),
            None,
            "ok",
            None,
        )?;
        {
            let mut guard = self.session.write().unwrap_or_else(|e| e.into_inner());
            *guard = Some(Session {
                keyring,
                unlocked_at: now,
                reveal_until: None,
            });
        }
        self.info()
    }

    pub fn lock(&self) {
        let mut guard = self.session.write().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = guard.take() {
            let _ = audit::append(
                &self.db,
                &session.keyring,
                AUDIT_ACTOR,
                "vault.lock",
                Some("vault"),
                None,
                "ok",
                None,
            );
            // Dropping the session zeroizes the seed and every workspace key.
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.read().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn info(&self) -> Result<VaultInfo> {
        let workspaces = workspace::list(&self.db)?;
        let credentials = cred_repo::all_in_vault(&self.db)?;
        let reveal_until = self
            .session
            .read()
            .map(|g| g.as_ref().and_then(|s| s.reveal_until))
            .unwrap_or(None);
        Ok(VaultInfo {
            path: self.db.path().to_string_lossy().to_string(),
            locked: !self.is_unlocked(),
            format_version: self.db.format_version()?,
            workspace_count: workspaces.len() as i64,
            credential_count: credentials.len() as i64,
            reveal_window_until: reveal_until,
        })
    }

    pub fn change_password(&self, current: &str, next: &str) -> Result<()> {
        password::check(next)?;
        // Verify the current password through the same path as unlock, rather than trusting a
        // caller-supplied flag.
        let vault_id = self.db.vault_id()?;
        let (profile_id, params_json) = keymaterial::kdf_profile(&self.db)?;
        let params = KdfParams::from_json(&params_json)?;
        let current_key = derive_master_key(current.as_bytes(), &params)
            .map_err(|_| ApiWallError::InvalidPassword)?;
        let verifier_row = keymaterial::get(&self.db, "verifier")?
            .ok_or_else(|| ApiWallError::storage("vault is missing its password verifier"))?;
        check_verifier(
            &derive_verifier_key(&current_key, vault_id)?,
            vault_id,
            &to_sealed(&verifier_row)?,
        )
        .map_err(|_| ApiWallError::InvalidPassword)?;

        let session = self.session_read()?;
        let seed = session.keyring.seed().duplicate();
        drop(session);

        let new_params = KdfParams::strong()?;
        let new_salt = new_params.salt.to_vec();
        let new_master = derive_master_key(next.as_bytes(), &new_params)
            .map_err(|_| ApiWallError::Kdf(apiwall_core::Redacted::new("key derivation failed")))?;
        let new_kek = derive_kek(&new_master, vault_id)?;
        let new_verifier = make_verifier(&derive_verifier_key(&new_master, vault_id)?, vault_id)?;
        let new_seed = wrap_key(&new_kek, &seed, &seed_wrap_aad(vault_id, "password"))?;
        let new_profile = apiwall_core::new_id();
        let now = apiwall_core::now_millis();

        self.db.in_tx(|tx| {
            keymaterial::retire(tx, "verifier", None, now)?;
            keymaterial::retire(tx, "seed", None, now)?;
            tx.execute(
                "UPDATE kdf_profile SET retired_at = ?1 WHERE id = ?2",
                rusqlite::params![now, profile_id.to_string()],
            )
            .map_err(|e| ApiWallError::storage(format!("retire kdf profile: {e}")))?;
            keymaterial::insert_kdf_profile(
                tx,
                new_profile,
                &new_params.to_json(),
                &new_salt,
                now,
            )?;
            keymaterial::insert(
                tx,
                "verifier",
                None,
                1,
                Some(new_profile),
                &new_verifier,
                now,
            )?;
            keymaterial::insert(tx, "seed", None, 1, Some(new_profile), &new_seed, now)?;
            Db::meta_set_tx(tx, "kdf_profile_id", &new_profile.to_string())?;
            Ok(())
        })?;

        let session = self.session_read()?;
        audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            "vault.change_password",
            Some("vault"),
            None,
            "ok",
            None,
        )?;
        Ok(())
    }

    // -- workspaces -------------------------------------------------------
    pub fn create_workspace(&self, name: &str, description: Option<&str>) -> Result<String> {
        if name.trim().is_empty() {
            return Err(ApiWallError::invalid_input("a workspace needs a name"));
        }
        let session = self.session_read()?;
        let now = apiwall_core::now_millis();
        let id = apiwall_core::new_id();
        let position = workspace::list(&self.db)?.len() as i64;
        workspace::insert(&self.db, id, position, now)?;

        // A new workspace is a new cryptographic domain: fresh key, fresh epoch.
        let key = Key::random()?;
        let wrapped = session.keyring.wrap_workspace_key(id, 1, &key)?;
        let profile_id = self
            .db
            .meta_get("kdf_profile_id")?
            .ok_or_else(|| ApiWallError::storage("vault has no KDF profile"))?;
        self.db.in_tx(|tx| {
            keymaterial::insert(
                tx,
                "workspace",
                Some(id),
                1,
                Uuid::parse_str(&profile_id).ok(),
                &wrapped,
                now,
            )?;
            Ok(())
        })?;

        // The keyring is behind a read lock, so the new key is registered by replacing the
        // session's keyring under a write lock.
        drop(session);
        {
            let mut guard = self.session.write().unwrap_or_else(|e| e.into_inner());
            if let Some(s) = guard.as_mut() {
                s.keyring.insert_workspace(id, 1, key);
            }
        }
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        meta::put(
            &self.db,
            &sealer,
            id,
            OwnerKind::Workspace,
            &id.to_string(),
            "name",
            name.trim(),
            now,
        )?;
        if let Some(d) = description {
            meta::put(
                &self.db,
                &sealer,
                id,
                OwnerKind::Workspace,
                &id.to_string(),
                "description",
                d,
                now,
            )?;
        }
        audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            "workspace.create",
            Some("workspace"),
            Some(&id.to_string()),
            "ok",
            None,
        )?;
        Ok(id.to_string())
    }

    pub fn list_workspaces(&self) -> Result<Vec<WorkspaceView>> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let names: HashMap<String, String> =
            meta::get_all(&self.db, &sealer, Uuid::nil(), OwnerKind::Workspace, "name")
                .unwrap_or_default()
                .into_iter()
                .collect();
        // `get_all` is scoped per workspace, so read each workspace's own metadata.
        let mut out = Vec::new();
        for ws in workspace::list(&self.db)? {
            let id = ws.id.to_string();
            let name = meta::get(&self.db, &sealer, ws.id, OwnerKind::Workspace, &id, "name")?
                .unwrap_or_else(|| "Untitled".to_string());
            let description = meta::get(
                &self.db,
                &sealer,
                ws.id,
                OwnerKind::Workspace,
                &id,
                "description",
            )?;
            out.push(WorkspaceView {
                id,
                name,
                description,
                position: ws.position,
                credential_count: workspace::count_credentials(&self.db, ws.id)?,
                created_at: ws.created_at,
            });
        }
        let _ = names;
        Ok(out)
    }

    // -- credentials ------------------------------------------------------
    pub fn create_credential(&self, input: CredentialInput) -> Result<String> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let ws_id = parse_id(&input.workspace_id)?;
        if !workspace::exists(&self.db, ws_id)? {
            return Err(ApiWallError::NotFound);
        }
        let provider_id = input.provider_id.trim().to_string();
        if provider_id.len() > 128 || provider_id.chars().any(|c| c.is_control()) {
            return Err(ApiWallError::invalid_input("invalid provider name"));
        }
        if provider_id.starts_with("custom:") {
            custom_profile(&self.db, &sealer, ws_id, &provider_id)?;
        }

        let now = apiwall_core::now_millis();
        let id = apiwall_core::new_id();

        if input.fields.is_empty() {
            return Err(ApiWallError::invalid_input(
                "a credential needs at least one field",
            ));
        }
        // The fingerprint of the primary field drives duplicate detection.
        let primary = &input.fields[0].value;
        let fp_key = session
            .keyring
            .derive_purpose_key(ws_id, Purpose::Fingerprint, b"fingerprint")
            .map_err(apiwall_storage::sealed::crypto_err)?;
        let fingerprint =
            apiwall_storage::search::fingerprint_mac(&fp_key, primary.as_bytes()).to_vec();
        let duplicate = cred_repo::find_by_fingerprint(&self.db, &fingerprint)?;

        cred_repo::insert(
            &self.db,
            &cred_repo::NewCredential {
                id,
                workspace_id: ws_id,
                kind: &input.kind,
                fingerprint: Some(fingerprint),
                expires_at: input.expires_at,
                rotate_after_days: input.rotate_after_days,
                requires_reauth: input.requires_reauth.as_deref().unwrap_or("inherit"),
                now,
            },
        )?;

        let write_meta = |field: &str, value: &str| -> Result<()> {
            meta::put(
                &self.db,
                &sealer,
                ws_id,
                OwnerKind::Credential,
                &id.to_string(),
                field,
                value,
                now,
            )
        };
        write_meta("label", input.label.trim())?;
        write_meta("provider_ref", &provider_id)?;
        if let Some(d) = input.description.as_deref() {
            write_meta("description", d)?;
        }
        if let Some(e) = input.environment.as_deref() {
            write_meta("environment", e)?;
        }
        if !input.tags.is_empty() {
            write_meta(
                "tags",
                &serde_json::to_string(&input.tags).unwrap_or_else(|_| "[]".into()),
            )?;
        }

        for field in &input.fields {
            if field.name.trim().is_empty() {
                continue;
            }
            let trimmed = SecretBytes::trimmed(field.value.as_bytes());
            cred_repo::put_field(
                &self.db,
                &sealer,
                ws_id,
                id,
                field.name.trim(),
                &trimmed,
                "create",
                now,
            )?;
        }

        workspace::touch(&self.db, ws_id, now)?;
        let detail = duplicate.map(|d| format!("duplicate of {d}"));
        audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            "credential.create",
            Some("credential"),
            Some(&id.to_string()),
            "ok",
            detail.as_deref(),
        )?;
        Ok(id.to_string())
    }

    pub fn update_credential(&self, id: &str, update: CredentialUpdate) -> Result<()> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let cred_id = parse_id(id)?;
        let row = cred_repo::get(&self.db, cred_id)?.ok_or(ApiWallError::NotFound)?;
        let ws = row.workspace_id;
        let now = apiwall_core::now_millis();
        let key = cred_id.to_string();

        if let Some(label) = update.label.as_deref() {
            meta::put(
                &self.db,
                &sealer,
                ws,
                OwnerKind::Credential,
                &key,
                "label",
                label.trim(),
                now,
            )?;
        }
        if let Some(d) = update.description.as_deref() {
            meta::put(
                &self.db,
                &sealer,
                ws,
                OwnerKind::Credential,
                &key,
                "description",
                d,
                now,
            )?;
        }
        if let Some(e) = update.environment.as_deref() {
            meta::put(
                &self.db,
                &sealer,
                ws,
                OwnerKind::Credential,
                &key,
                "environment",
                e,
                now,
            )?;
        }
        if let Some(tags) = update.tags.as_ref() {
            meta::put(
                &self.db,
                &sealer,
                ws,
                OwnerKind::Credential,
                &key,
                "tags",
                &serde_json::to_string(tags).unwrap_or_else(|_| "[]".into()),
                now,
            )?;
        }
        if let Some(auto) = update.auto_validate {
            meta::put(
                &self.db,
                &sealer,
                ws,
                OwnerKind::Credential,
                &key,
                "auto_validate",
                if auto { "true" } else { "false" },
                now,
            )?;
        }
        if let Some(exp) = update.expires_at {
            set_expiry(&self.db, cred_id, exp)?;
        }
        if let Some(days) = update.rotate_after_days {
            let guard = self.db.conn();
            guard
                .execute(
                    "UPDATE credential SET rotate_after_days = ?1 WHERE id = ?2",
                    rusqlite::params![days, key],
                )
                .map_err(|e| ApiWallError::storage(format!("update rotation window: {e}")))?;
        }
        for field in &update.fields {
            if field.value.is_empty() || field.name.trim().is_empty() {
                continue;
            }
            let trimmed = SecretBytes::trimmed(field.value.as_bytes());
            cred_repo::put_field(
                &self.db,
                &sealer,
                ws,
                cred_id,
                field.name.trim(),
                &trimmed,
                "user_edit",
                now,
            )?;
        }
        workspace::touch(&self.db, ws, now)?;
        audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            "credential.update",
            Some("credential"),
            Some(&key),
            "ok",
            None,
        )?;
        Ok(())
    }

    pub fn list_credentials(
        &self,
        workspace_id: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<CredentialView>> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let rows = match workspace_id {
            Some(id) => cred_repo::list(&self.db, parse_id(id)?)?,
            None => cred_repo::all_in_vault(&self.db)?,
        };

        let mut allowed: Option<std::collections::HashSet<String>> = None;
        if let Some(q) = query.filter(|q| !q.trim().is_empty()) {
            let mut set = std::collections::HashSet::new();
            let scope = workspace_id
                .map(parse_id)
                .transpose()?
                .map(|id| vec![id])
                .unwrap_or_else(|| {
                    workspace::list(&self.db)
                        .unwrap_or_default()
                        .into_iter()
                        .map(|w| w.id)
                        .collect()
                });
            for ws in scope {
                for hit in meta::search(
                    &self.db,
                    &session.keyring,
                    ws,
                    q.trim(),
                    OwnerKind::Credential,
                )? {
                    set.insert(hit);
                }
            }
            allowed = Some(set);
        }

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(ref set) = allowed {
                if !set.contains(&row.id.to_string()) {
                    continue;
                }
            }
            out.push(self.view_of(&sealer, &row)?);
        }
        Ok(out)
    }

    pub fn get_credential(&self, id: &str) -> Result<CredentialView> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let row = cred_repo::get(&self.db, parse_id(id)?)?.ok_or(ApiWallError::NotFound)?;
        self.view_of(&sealer, &row)
    }

    fn view_of(&self, sealer: &Sealer<'_>, row: &cred_repo::Credential) -> Result<CredentialView> {
        let ws = row.workspace_id;
        let key = row.id.to_string();
        let get = |field: &str| {
            meta::get(
                &self.db,
                sealer,
                ws,
                OwnerKind::Credential,
                key.as_str(),
                field,
            )
            .ok()
            .flatten()
        };
        let provider_id = get("provider_ref").unwrap_or_default();
        let custom = if provider_id.starts_with("custom:") {
            custom_profile(&self.db, sealer, ws, &provider_id).ok()
        } else {
            None
        };
        let provider_name = if provider_id.trim().is_empty() {
            String::new()
        } else {
            custom
                .as_ref()
                .map(|profile| profile.display_name.clone())
                .or_else(|| registry::service_display_name(&provider_id))
                .unwrap_or_else(|| provider_id.clone())
        };
        let capabilities = match &custom {
            Some(profile) => registry::adapter_for(&provider_id, Some(profile.clone()))
                .map(|adapter| adapter.capabilities()),
            None => registry::capabilities_for(&provider_id),
        };
        let tags: Vec<String> = get("tags")
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let expiry_warning_days = self
            .settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .expiry_warning_days;
        let status = effective_status(row, expiry_warning_days);
        Ok(CredentialView {
            id: key.clone(),
            workspace_id: ws.to_string(),
            capabilities,
            provider_id,
            provider_name,
            label: get("label").unwrap_or_else(|| "Untitled".into()),
            description: get("description"),
            environment: get("environment"),
            status: status.as_str().to_string(),
            expires_at: row.expires_at,
            rotate_after_days: row.rotate_after_days,
            requires_reauth: row.requires_reauth.clone(),
            fields: cred_repo::field_names(&self.db, row.id).unwrap_or_default(),
            tags,
            account_identity: get("account_identity"),
            created_at: row.created_at,
            updated_at: row.updated_at,
            last_validated_at: row.last_validated_at,
            usage_count: row.usage_count,
            auto_validate: get("auto_validate").map(|v| v != "false").unwrap_or(true),
        })
    }

    pub fn delete_credential(&self, id: &str, purge: bool) -> Result<()> {
        let session = self.session_read()?;
        let cred_id = parse_id(id)?;
        let row = cred_repo::get(&self.db, cred_id)?.ok_or(ApiWallError::NotFound)?;
        let now = apiwall_core::now_millis();
        if purge {
            cred_repo::purge(&self.db, cred_id)?;
            meta::delete(
                &self.db,
                row.workspace_id,
                OwnerKind::Credential,
                &cred_id.to_string(),
            )?;
        } else {
            cred_repo::soft_delete(&self.db, cred_id, now)?;
        }
        audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            if purge {
                "credential.purge"
            } else {
                "credential.delete"
            },
            Some("credential"),
            Some(&cred_id.to_string()),
            "ok",
            None,
        )?;
        Ok(())
    }

    // -- secret access ----------------------------------------------------
    /// Scoped access to a secret. The caller never receives an owned buffer, so a value cannot
    /// be stashed in long-lived state by accident.
    pub fn with_secret<R>(&self, id: &str, field: &str, f: impl FnOnce(&[u8]) -> R) -> Result<R> {
        if self.settings().require_reauth_on_copy
            && self
                .reveal_window_until()
                .is_none_or(|t| t <= apiwall_core::now_millis())
        {
            return Err(ApiWallError::ReauthRequired);
        }
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let cred_id = parse_id(id)?;
        let row = cred_repo::get(&self.db, cred_id)?.ok_or(ApiWallError::NotFound)?;
        let secret = cred_repo::get_field(&self.db, &sealer, row.workspace_id, cred_id, field)?;
        let now = apiwall_core::now_millis();
        let _ = cred_repo::touch_used(&self.db, cred_id, now);
        let out = secret.expose(f);
        let _ = audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            "credential.copy",
            Some("credential"),
            Some(&cred_id.to_string()),
            "ok",
            None,
        );
        Ok(out)
    }

    /// Step-up authentication for reveal. Runs a full Argon2id derivation: reusing the in-memory
    /// key would prove only that a renderer can send a message, not that a person is present.
    pub fn authenticate_step_up(&self, master_password: &str) -> Result<i64> {
        let settings = self.settings();
        if !settings.reveal_enabled {
            return Err(ApiWallError::Disabled);
        }
        let vault_id = self.db.vault_id()?;
        let (_, params_json) = keymaterial::kdf_profile(&self.db)?;
        let params = KdfParams::from_json(&params_json)?;
        let master_key = derive_master_key(master_password.as_bytes(), &params)
            .map_err(|_| ApiWallError::InvalidPassword)?;
        let verifier_row = keymaterial::get(&self.db, "verifier")?
            .ok_or_else(|| ApiWallError::storage("vault is missing its password verifier"))?;
        check_verifier(
            &derive_verifier_key(&master_key, vault_id)?,
            vault_id,
            &to_sealed(&verifier_row)?,
        )
        .map_err(|_| ApiWallError::InvalidPassword)?;

        let until = apiwall_core::now_millis() + settings.reveal_window_seconds * 1000;
        let mut guard = self.session.write().unwrap_or_else(|e| e.into_inner());
        let session = guard.as_mut().ok_or(ApiWallError::VaultLocked)?;
        session.reveal_until = Some(until);
        let keyring = &session.keyring;
        audit::append(
            &self.db,
            keyring,
            AUDIT_ACTOR,
            "auth.step_up",
            Some("vault"),
            None,
            "ok",
            None,
        )?;
        Ok(until)
    }

    /// When the vault was unlocked, for the idle auto-lock in the interface.
    pub fn unlocked_at(&self) -> Option<i64> {
        self.session
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.unlocked_at))
    }

    pub fn reveal_window_until(&self) -> Option<i64> {
        self.session
            .read()
            .ok()
            .and_then(|g| g.as_ref().and_then(|s| s.reveal_until))
    }

    /// Read a secret for display in the isolated reveal window. Requires a live step-up window.
    pub fn reveal(&self, id: &str, field: &str) -> Result<SecretBytes> {
        let settings = self.settings();
        if !settings.reveal_enabled {
            return Err(ApiWallError::Disabled);
        }
        match self.reveal_window_until() {
            Some(until) if until > apiwall_core::now_millis() => {}
            _ => return Err(ApiWallError::ReauthRequired),
        }
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let cred_id = parse_id(id)?;
        let row = cred_repo::get(&self.db, cred_id)?.ok_or(ApiWallError::NotFound)?;
        let secret = cred_repo::get_field(&self.db, &sealer, row.workspace_id, cred_id, field)?;
        audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            "credential.reveal",
            Some("credential"),
            Some(&cred_id.to_string()),
            "ok",
            None,
        )?;
        Ok(secret)
    }

    // -- validation -------------------------------------------------------
    pub async fn validate_credential(
        &self,
        id: &str,
        network: NetworkPolicy,
    ) -> Result<ValidationOutcomeView> {
        self.validate_credential_as(id, network, AUDIT_ACTOR).await
    }

    /// Validate one credential on behalf of the background scheduler. The audit trail records
    /// the scheduler as the actor, so a periodic check is distinguishable from a manual one.
    pub async fn validate_credential_scheduled(&self, id: &str) -> Result<ValidationOutcomeView> {
        let settings = self.settings();
        if !settings.scheduler_enabled {
            return Err(ApiWallError::Disabled);
        }
        if !self.get_credential(id)?.auto_validate {
            return Err(ApiWallError::Disabled);
        }
        self.validate_credential_as(id, NetworkPolicy::default(), SCHEDULER_ACTOR)
            .await
    }

    /// Credentials whose last validation is missing or older than the configured interval.
    /// Soft-deleted rows are already excluded by `list_credentials`.
    pub fn due_credentials(&self, now: i64) -> Result<Vec<String>> {
        let settings = self.settings();
        if !settings.scheduler_enabled || settings.offline_mode {
            return Ok(Vec::new());
        }
        let interval_ms = settings.scheduler_interval_minutes.saturating_mul(60_000);
        let mut due = Vec::new();
        for cred in self.list_credentials(None, None)? {
            if !cred.auto_validate {
                continue;
            }
            let is_due = match cred.last_validated_at {
                None => true,
                Some(at) => now.saturating_sub(at) >= interval_ms,
            };
            if is_due {
                due.push(cred.id);
            }
        }
        Ok(due)
    }

    async fn validate_credential_as(
        &self,
        id: &str,
        network: NetworkPolicy,
        actor: &str,
    ) -> Result<ValidationOutcomeView> {
        if self.settings().offline_mode {
            return Err(ApiWallError::Disabled);
        }
        let cred_id = parse_id(id)?;
        // Take everything needed out of the session before awaiting, so no lock is held across
        // an await point.
        let (workspace_id, provider_id, base_url, secret) = {
            let session = self.session_read()?;
            let sealer = Sealer::new(&session.keyring);
            let row = cred_repo::get(&self.db, cred_id)?.ok_or(ApiWallError::NotFound)?;
            let provider_id = meta::get(
                &self.db,
                &sealer,
                row.workspace_id,
                OwnerKind::Credential,
                &row.id.to_string(),
                "provider_ref",
            )?
            .unwrap_or_default();
            let base_url = meta::get(
                &self.db,
                &sealer,
                row.workspace_id,
                OwnerKind::Credential,
                &row.id.to_string(),
                "base_url",
            )?;
            let field = cred_repo::field_names(&self.db, cred_id)?
                .into_iter()
                .next()
                .ok_or_else(|| ApiWallError::storage("credential has no secret field"))?;
            let secret =
                cred_repo::get_field(&self.db, &sealer, row.workspace_id, cred_id, &field)?;
            (row.workspace_id, provider_id, base_url, secret)
        };

        let profile = if provider_id.starts_with("custom:") {
            let session = self.session_read()?;
            let sealer = Sealer::new(&session.keyring);
            Some(custom_profile(
                &self.db,
                &sealer,
                workspace_id,
                &provider_id,
            )?)
        } else {
            None
        };
        let network = match &profile {
            Some(profile) => profile.network_policy(),
            None => network,
        };
        let adapter = registry::adapter_for(&provider_id, profile);
        let started = apiwall_core::now_millis();
        let mut finished = started;
        let mut usage_now = started;
        let mut usage_points: Vec<monitoring::UsagePoint> = Vec::new();
        let outcome_tuple = if let Some(adapter) = adapter.as_ref() {
            let cfg = AdapterConfig {
                base_url,
                policy: network,
                ..AdapterConfig::default()
            };
            let ctx = AdapterCtx::new(&cfg, apiwall_core::now_millis(), false)
                .map_err(|_| ApiWallError::internal("could not build the HTTP client"))?;
            let material = CredentialMaterial::new(&secret, adapter.auth_scheme(), adapter.key());

            let outcome = adapter.validate_credential(&ctx, &material, &cfg).await;
            finished = apiwall_core::now_millis();

            // Usage/balance snapshot. This is deliberately best-effort: a provider that cannot
            // answer, or a snapshot that cannot be written, must never turn a successful
            // validation into a failure. A missing number is honest; a broken validate is not.
            let usage_outcome = adapter.quota(&ctx, &material, &cfg).await;
            if let CapabilityResult::Value(quota) = &usage_outcome {
                let now = apiwall_core::now_millis();
                usage_now = now;
                let window_end = quota.resets_at.unwrap_or(now);
                let source = adapter.key().to_string();
                // The main row is the number the user actually wants. When an adapter reports
                // only a ceiling and no consumption, the main row is omitted instead of being
                // filled with a zero that would look like "nothing used".
                if let Some(used) = quota.used {
                    usage_points.push(monitoring::UsagePoint {
                        metric: quota.metric.clone(),
                        value: Some(used),
                        unit: quota.unit.clone(),
                        window_start: now,
                        window_end,
                        granularity: "point".to_string(),
                        source: source.clone(),
                    });
                }
                // The ceiling travels as its own metric so neither number overwrites the other.
                if let Some(limit) = quota.limit {
                    usage_points.push(monitoring::UsagePoint {
                        metric: format!("{}_limit", quota.metric),
                        value: Some(limit),
                        unit: quota.unit.clone(),
                        window_start: now,
                        window_end,
                        granularity: "point".to_string(),
                        source,
                    });
                }
            }

            match outcome {
                CapabilityResult::Value(info) => (
                    CredentialStatus::Valid,
                    ConnectivityOutcome::Ok,
                    AuthOutcome::Ok,
                    info.detail,
                    Some(200u16),
                    info.account_identity,
                    None,
                    "value",
                ),
                CapabilityResult::NeedsPermission { scope_hint } => (
                    CredentialStatus::InsufficientPermission,
                    ConnectivityOutcome::Ok,
                    AuthOutcome::InsufficientScope,
                    "the credential is accepted but cannot read this".to_string(),
                    Some(403),
                    None,
                    scope_hint,
                    "needs_permission",
                ),
                CapabilityResult::NotExposed => (
                    CredentialStatus::Unknown,
                    ConnectivityOutcome::Skipped,
                    AuthOutcome::Unknown,
                    "this provider does not expose validation".to_string(),
                    None,
                    None,
                    None,
                    "not_exposed",
                ),
                CapabilityResult::Failed {
                    class, http_status, ..
                } => {
                    let (status, conn, auth) = match class {
                        apiwall_core::ErrorClass::Unauthorized => (
                            CredentialStatus::Invalid,
                            ConnectivityOutcome::Ok,
                            AuthOutcome::Invalid,
                        ),
                        apiwall_core::ErrorClass::Forbidden => (
                            CredentialStatus::InsufficientPermission,
                            ConnectivityOutcome::Ok,
                            AuthOutcome::InsufficientScope,
                        ),
                        apiwall_core::ErrorClass::RateLimited => (
                            CredentialStatus::RateLimited,
                            ConnectivityOutcome::Ok,
                            AuthOutcome::Unknown,
                        ),
                        apiwall_core::ErrorClass::Timeout => (
                            CredentialStatus::Unreachable,
                            ConnectivityOutcome::Timeout,
                            AuthOutcome::Unknown,
                        ),
                        apiwall_core::ErrorClass::Tls => (
                            CredentialStatus::Unreachable,
                            ConnectivityOutcome::TlsError,
                            AuthOutcome::Unknown,
                        ),
                        apiwall_core::ErrorClass::Dns | apiwall_core::ErrorClass::Connection => (
                            CredentialStatus::Unreachable,
                            ConnectivityOutcome::Unreachable,
                            AuthOutcome::Unknown,
                        ),
                        apiwall_core::ErrorClass::PolicyBlocked => (
                            CredentialStatus::Unreachable,
                            ConnectivityOutcome::Unreachable,
                            AuthOutcome::Unknown,
                        ),
                        _ => (
                            CredentialStatus::ProviderError,
                            ConnectivityOutcome::Ok,
                            AuthOutcome::Unknown,
                        ),
                    };
                    (
                        status,
                        conn,
                        auth,
                        format!("request failed: {}", class.as_str()),
                        http_status,
                        None,
                        None,
                        "failed",
                    )
                }
            }
        } else {
            (
                CredentialStatus::Unknown,
                ConnectivityOutcome::Skipped,
                AuthOutcome::Unknown,
                "validation is not available for this provider".to_string(),
                None,
                None,
                None,
                "not_exposed",
            )
        };
        let (status, connectivity, auth_outcome, detail, http_status, identity, scope_hint, state) =
            outcome_tuple;

        // An expired credential is reported as expired regardless of what the provider said.
        let settings = self.settings();
        let status = if status == CredentialStatus::Valid {
            status_from_expiry_override(status, settings.expiry_warning_days)
        } else {
            status
        };

        monitoring::record_validation(
            &self.db,
            cred_id,
            &monitoring::ValidationRun {
                started_at: started,
                finished_at: finished,
                connectivity: conn_str(connectivity).into(),
                auth: auth_str(auth_outcome).into(),
                outcome: status.as_str().into(),
                http_status: http_status.map(|s| s as i64),
                latency_ms: Some(finished - started),
                adapter_version: env!("CARGO_PKG_VERSION").into(),
                error_class: None,
                scope_hint: scope_hint.clone(),
            },
        )?;

        if !usage_points.is_empty() {
            if let Err(e) = monitoring::record_usage(&self.db, cred_id, &usage_points, usage_now) {
                tracing::warn!(credential = %cred_id, "usage snapshot was not stored: {e}");
            }
        }

        let session = self.session_read()?;
        cred_repo::set_status(&self.db, cred_id, status, finished)?;
        if let Some(identity) = identity.as_deref() {
            let sealer = Sealer::new(&session.keyring);
            meta::put(
                &self.db,
                &sealer,
                workspace_id,
                OwnerKind::Credential,
                &cred_id.to_string(),
                "account_identity",
                identity,
                finished,
            )?;
        }
        audit::append(
            &self.db,
            &session.keyring,
            actor,
            "credential.validate",
            Some("credential"),
            Some(&cred_id.to_string()),
            status.as_str(),
            None,
        )?;

        Ok(ValidationOutcomeView {
            status: status.as_str().into(),
            connectivity: conn_str(connectivity).into(),
            auth: auth_str(auth_outcome).into(),
            detail,
            http_status,
            latency_ms: Some(finished - started),
            account_identity: identity,
            scope_hint,
            capability_state: state.into(),
            checked_at: finished,
        })
    }

    pub fn validation_history(
        &self,
        id: &str,
        limit: i64,
    ) -> Result<Vec<monitoring::ValidationRun>> {
        monitoring::history(&self.db, parse_id(id)?, limit.clamp(1, 200))
    }

    /// Stored usage/balance points for one credential, newest first.
    ///
    /// An empty vector is a meaningful answer: it means no adapter has ever reported a
    /// number for this credential. The interface distinguishes that from "never checked".
    pub fn credential_usage(&self, id: &str, limit: i64) -> Result<Vec<monitoring::UsagePoint>> {
        self.session_read()?;
        let cred_id = parse_id(id)?;
        cred_repo::get(&self.db, cred_id)?.ok_or(ApiWallError::NotFound)?;
        monitoring::usage(&self.db, cred_id, limit.clamp(1, 200))
    }

    // -- audit ------------------------------------------------------------
    pub fn audit_log(&self, limit: i64) -> Result<Vec<AuditView>> {
        Ok(audit::list(&self.db, limit.clamp(1, 1000))?
            .into_iter()
            .map(|e| AuditView {
                seq: e.seq,
                ts: e.ts,
                actor: e.actor,
                action: e.action,
                target_kind: e.target_kind,
                target_id: e.target_id,
                result: e.result,
            })
            .collect())
    }

    pub fn verify_audit(&self) -> Result<AuditVerifyView> {
        let session = self.session_read()?;
        let result = audit::verify(&self.db, &session.keyring)?;
        Ok(match result {
            audit::Verification::Verified { events } => AuditVerifyView {
                status: "verified".into(),
                events,
                detail: "the chain is internally consistent and matches the recorded head".into(),
            },
            audit::Verification::Tampered { seq } => AuditVerifyView {
                status: "tampered".into(),
                events: 0,
                detail: format!("record {seq} does not match its authentication code"),
            },
            audit::Verification::TruncationSuspected { head_seq, chain_len } => AuditVerifyView {
                status: "truncation_suspected".into(),
                events: chain_len,
                detail: format!(
                    "the head records {head_seq} events but {chain_len} are present. Without an external checkpoint, truncation cannot be ruled out"
                ),
            },
            audit::Verification::Empty => AuditVerifyView {
                status: "empty".into(),
                events: 0,
                detail: "no audit records".into(),
            },
        })
    }

    pub fn export_audit_checkpoint(&self) -> Result<String> {
        let session = self.session_read()?;
        audit::export_checkpoint_json(&self.db, session.keyring.vault_id())
    }

    // -- providers and settings -------------------------------------------
    /// The catalogue the interface offers: adapters with code, then recognised services without
    /// one. User-defined profiles live in encrypted settings, so they need a session; without
    /// one the list is still useful, just builtin-only.
    pub fn list_providers(&self) -> Result<Vec<ProviderView>> {
        let mut out: Vec<ProviderView> = registry::catalog()
            .into_iter()
            .map(|entry| ProviderView {
                id: entry.id.to_string(),
                display_name: entry.display_name.to_string(),
                capabilities: Some(entry.capabilities),
                is_builtin: true,
                docs_url: Some(entry.docs_url.to_string()),
                workspace_id: None,
            })
            .collect();
        for service in apiwall_providers::services::recognized() {
            if out.iter().any(|p| p.id == service.id) {
                continue;
            }
            out.push(ProviderView {
                id: service.id.to_string(),
                display_name: service.display_name.to_string(),
                capabilities: registry::capabilities_for(service.id),
                is_builtin: true,
                docs_url: Some(service.docs_url.to_string()),
                workspace_id: None,
            });
        }
        if let Ok(session) = self.session_read() {
            let sealer = Sealer::new(&session.keyring);
            for workspace in workspace::list(&self.db)? {
                let profiles = meta::get_all(
                    &self.db,
                    &sealer,
                    workspace.id,
                    OwnerKind::Setting,
                    "profile",
                )?;
                for (id, json) in profiles {
                    let Ok(profile) = serde_json::from_str::<CustomProfile>(&json) else {
                        continue;
                    };
                    let capabilities = registry::adapter_for(&id, Some(profile.clone()))
                        .map(|adapter| adapter.capabilities());
                    let docs_url = profile.docs_url.clone();
                    out.push(ProviderView {
                        id,
                        display_name: profile.display_name,
                        capabilities,
                        is_builtin: false,
                        docs_url,
                        workspace_id: Some(workspace.id.to_string()),
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            b.is_builtin
                .cmp(&a.is_builtin)
                .then_with(|| a.display_name.cmp(&b.display_name))
        });
        Ok(out)
    }

    /// User-defined OpenAI-compatible profiles, with the workspace each belongs to.
    pub fn list_custom_profiles(&self) -> Result<Vec<CustomProfileView>> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let mut out = Vec::new();
        for workspace in workspace::list(&self.db)? {
            let profiles = meta::get_all(
                &self.db,
                &sealer,
                workspace.id,
                OwnerKind::Setting,
                "profile",
            )?;
            for (_id, json) in profiles {
                let Ok(profile) = serde_json::from_str::<CustomProfile>(&json) else {
                    continue;
                };
                out.push(self.custom_profile_view(&sealer, workspace.id, profile)?);
            }
        }
        out.sort_by(|a, b| {
            a.display_name
                .cmp(&b.display_name)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Create a custom provider profile inside one workspace. A profile with the same id in the
    /// same workspace is refused; use update to change an existing one.
    pub fn create_custom_profile(&self, input: CustomProfileInput) -> Result<CustomProfileView> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let ws_id = parse_id(&input.workspace_id)?;
        if !workspace::exists(&self.db, ws_id)? {
            return Err(ApiWallError::NotFound);
        }
        let profile = custom_profile_from_input(&input)?;
        if meta::get(
            &self.db,
            &sealer,
            ws_id,
            OwnerKind::Setting,
            &profile.id,
            "profile",
        )?
        .is_some()
        {
            return Err(ApiWallError::conflict(
                "a custom provider with this id already exists in this workspace",
            ));
        }
        self.store_custom_profile(&session.keyring, &sealer, ws_id, profile)
    }

    /// Replace an existing custom provider profile in its workspace.
    pub fn update_custom_profile(&self, input: CustomProfileInput) -> Result<CustomProfileView> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let ws_id = parse_id(&input.workspace_id)?;
        if !workspace::exists(&self.db, ws_id)? {
            return Err(ApiWallError::NotFound);
        }
        let profile = custom_profile_from_input(&input)?;
        if meta::get(
            &self.db,
            &sealer,
            ws_id,
            OwnerKind::Setting,
            &profile.id,
            "profile",
        )?
        .is_none()
        {
            return Err(ApiWallError::NotFound);
        }
        self.store_custom_profile(&session.keyring, &sealer, ws_id, profile)
    }

    fn store_custom_profile(
        &self,
        keyring: &Keyring,
        sealer: &Sealer<'_>,
        ws_id: Uuid,
        profile: CustomProfile,
    ) -> Result<CustomProfileView> {
        let json = serde_json::to_string(&profile).map_err(|_| {
            ApiWallError::internal("could not serialise the custom provider profile")
        })?;
        meta::put(
            &self.db,
            sealer,
            ws_id,
            OwnerKind::Setting,
            &profile.id,
            "profile",
            &json,
            apiwall_core::now_millis(),
        )?;
        let detail = format!(
            "workspace={} base_url={} private_network={} insecure_http={}",
            ws_id, profile.base_url, profile.allow_private_network, profile.allow_insecure_http
        );
        audit::append(
            &self.db,
            keyring,
            AUDIT_ACTOR,
            "provider.custom.save",
            Some("provider"),
            Some(&profile.id),
            "ok",
            Some(&detail),
        )?;
        self.custom_profile_view(sealer, ws_id, profile)
    }

    /// Remove a custom provider profile from one workspace. Credentials that still reference it
    /// (even soft-deleted ones) block the removal, because without the profile they could no
    /// longer be validated.
    pub fn delete_custom_profile(&self, workspace_id: &str, id: &str) -> Result<()> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        let ws_id = parse_id(workspace_id)?;
        if !workspace::exists(&self.db, ws_id)? {
            return Err(ApiWallError::NotFound);
        }
        let id = id.trim();
        if !id.starts_with("custom:") {
            return Err(ApiWallError::invalid_input(
                "a custom profile id must begin with 'custom:'",
            ));
        }
        if meta::get(&self.db, &sealer, ws_id, OwnerKind::Setting, id, "profile")?.is_none() {
            return Err(ApiWallError::NotFound);
        }
        if self.profile_credential_count(&sealer, ws_id, id)? > 0 {
            return Err(ApiWallError::conflict(
                "this custom provider is still used by credentials; delete them first",
            ));
        }
        meta::delete(&self.db, ws_id, OwnerKind::Setting, id)?;
        audit::append(
            &self.db,
            &session.keyring,
            AUDIT_ACTOR,
            "provider.custom.delete",
            Some("provider"),
            Some(id),
            "ok",
            Some(&format!("workspace={ws_id}")),
        )?;
        Ok(())
    }

    fn profile_credential_count(
        &self,
        sealer: &Sealer<'_>,
        workspace_id: Uuid,
        profile_id: &str,
    ) -> Result<i64> {
        let mut count = 0i64;
        for row in cred_repo::all_rows_in_vault(&self.db)? {
            if row.workspace_id != workspace_id {
                continue;
            }
            let provider = meta::get(
                &self.db,
                sealer,
                workspace_id,
                OwnerKind::Credential,
                &row.id.to_string(),
                "provider_ref",
            )?;
            if provider.as_deref() == Some(profile_id) {
                count += 1;
            }
        }
        Ok(count)
    }

    fn custom_profile_view(
        &self,
        sealer: &Sealer<'_>,
        workspace_id: Uuid,
        profile: CustomProfile,
    ) -> Result<CustomProfileView> {
        let credential_count = self.profile_credential_count(sealer, workspace_id, &profile.id)?;
        let (auth_kind, auth_header) = match profile.auth {
            ProfileAuth::Bearer => ("bearer".to_string(), None),
            ProfileAuth::Header(name) => ("header".to_string(), Some(name)),
        };
        Ok(CustomProfileView {
            workspace_id: workspace_id.to_string(),
            id: profile.id,
            display_name: profile.display_name,
            base_url: profile.base_url,
            auth_kind,
            auth_header,
            validation_path: profile.validation_path,
            docs_url: profile.docs_url,
            allow_private_network: profile.allow_private_network,
            allow_insecure_http: profile.allow_insecure_http,
            credential_count,
        })
    }

    pub fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn update_settings(&self, next: Settings) -> Result<Settings> {
        let normalized = next.normalized();
        let value = serde_json::to_value(&normalized)
            .map_err(|_| ApiWallError::storage("settings could not be serialised"))?;
        setting::set(&self.db, "app", "settings", &value)?;
        *self.settings.lock().unwrap_or_else(|e| e.into_inner()) = normalized.clone();
        Ok(normalized)
    }

    pub fn password_strength(candidate: &str) -> password::Strength {
        password::score(candidate)
    }

    /// Exposed for the interface's status dots without decrypting anything.
    pub fn credential_status(&self, id: &str) -> Result<String> {
        let row = cred_repo::get(&self.db, parse_id(id)?)?.ok_or(ApiWallError::NotFound)?;
        let warn = self.settings().expiry_warning_days;
        Ok(effective_status(&row, warn).as_str().to_string())
    }

    // -- internals --------------------------------------------------------
    fn session_read(&self) -> Result<SessionGuard<'_>> {
        let guard = self.session.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            return Err(ApiWallError::VaultLocked);
        }
        Ok(SessionGuard(guard))
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Scoped access to the sealer, for backup export. The closure cannot outlive the borrow.
    pub(crate) fn with_sealer<R>(&self, f: impl FnOnce(&Sealer<'_>) -> Result<R>) -> Result<R> {
        let session = self.session_read()?;
        let sealer = Sealer::new(&session.keyring);
        f(&sealer)
    }
}

/// A read guard that dereferences straight to the session.
struct SessionGuard<'a>(std::sync::RwLockReadGuard<'a, Option<Session>>);

impl std::ops::Deref for SessionGuard<'_> {
    type Target = Session;
    fn deref(&self) -> &Session {
        self.0.as_ref().expect("session_read checks for None")
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
fn parse_id(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s).map_err(|_| ApiWallError::invalid_input("malformed identifier"))
}

fn to_sealed(row: &keymaterial::KeyMaterial) -> Result<Sealed> {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&row.nonce);
    Ok(Sealed {
        nonce,
        ciphertext: row.wrapped.clone(),
        aad_digest: row
            .aad_digest
            .as_slice()
            .try_into()
            .map_err(|_| ApiWallError::IntegrityFailure)?,
    })
}

fn effective_status(row: &cred_repo::Credential, warn_days: i64) -> CredentialStatus {
    let stored = CredentialStatus::parse(&row.status);
    let now = apiwall_core::now_millis();
    if row.expires_at.is_some() {
        let by_expiry = status_from_expiry(row.expires_at, now, warn_days);
        if by_expiry == CredentialStatus::Expired {
            return CredentialStatus::Expired;
        }
        if stored == CredentialStatus::Unvalidated {
            return by_expiry;
        }
    }
    stored
}

fn status_from_expiry_override(base: CredentialStatus, warn_days: i64) -> CredentialStatus {
    let _ = (base, warn_days);
    base
}

fn conn_str(c: ConnectivityOutcome) -> &'static str {
    match c {
        ConnectivityOutcome::Ok => "ok",
        ConnectivityOutcome::Unreachable => "unreachable",
        ConnectivityOutcome::TlsError => "tls_error",
        ConnectivityOutcome::Timeout => "timeout",
        ConnectivityOutcome::Skipped => "skipped",
    }
}

fn auth_str(a: AuthOutcome) -> &'static str {
    match a {
        AuthOutcome::Ok => "ok",
        AuthOutcome::Invalid => "invalid",
        AuthOutcome::InsufficientScope => "insufficient_scope",
        AuthOutcome::Revoked => "revoked",
        AuthOutcome::Unknown => "unknown",
    }
}

fn set_expiry(db: &Db, id: Uuid, expires_at: Option<i64>) -> Result<()> {
    let guard = db.conn();
    guard
        .execute(
            "UPDATE credential SET expires_at = ?1 WHERE id = ?2",
            rusqlite::params![expires_at, id.to_string()],
        )
        .map_err(|e| ApiWallError::storage(format!("update expiry: {e}")))?;
    Ok(())
}

fn custom_profile_from_input(input: &CustomProfileInput) -> Result<CustomProfile> {
    let id = input.id.trim();
    let suffix = id.strip_prefix("custom:").unwrap_or("");
    let valid_suffix = !suffix.is_empty()
        && suffix.len() <= 64
        && suffix
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        && suffix
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && suffix
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric());
    if !valid_suffix {
        return Err(ApiWallError::invalid_input(
            "a custom provider id must look like custom:<lowercase letters, digits, dots and dashes>",
        ));
    }
    let display_name = input.display_name.trim();
    if display_name.is_empty() {
        return Err(ApiWallError::invalid_input(
            "a custom provider needs a display name",
        ));
    }
    let auth = match input.auth_kind.trim() {
        "bearer" => ProfileAuth::Bearer,
        "header" => ProfileAuth::Header(
            input
                .auth_header
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string(),
        ),
        _ => {
            return Err(ApiWallError::invalid_input(
                "the auth kind must be bearer or header",
            ))
        }
    };
    let profile = CustomProfile {
        id: id.to_string(),
        display_name: display_name.to_string(),
        base_url: input.base_url.trim().trim_end_matches('/').to_string(),
        auth,
        validation_path: input.validation_path.trim().to_string(),
        docs_url: input
            .docs_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        allow_private_network: input.allow_private_network,
        allow_insecure_http: input.allow_insecure_http,
    };
    profile.validate().map_err(ApiWallError::invalid_input)?;
    let policy = profile.network_policy();
    apiwall_providers::ssrf::validate_url(&profile.base_url, policy)
        .map_err(|e| ApiWallError::invalid_input(format!("the base URL is not permitted: {e}")))?;
    let joined = format!("{}{}", profile.base_url, profile.validation_path);
    apiwall_providers::ssrf::validate_url(&joined, policy).map_err(|e| {
        ApiWallError::invalid_input(format!("the validation URL is not permitted: {e}"))
    })?;
    if let Some(docs) = &profile.docs_url {
        let parsed = url::Url::parse(docs)
            .map_err(|_| ApiWallError::invalid_input("the documentation URL is not a valid URL"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(ApiWallError::invalid_input(
                "the documentation URL must use http or https",
            ));
        }
    }
    Ok(profile)
}

fn custom_profile(
    db: &Db,
    sealer: &Sealer<'_>,
    workspace_id: Uuid,
    provider_id: &str,
) -> Result<apiwall_providers::adapters::generic::CustomProfile> {
    let json = meta::get(
        db,
        sealer,
        workspace_id,
        OwnerKind::Setting,
        provider_id,
        "profile",
    )?
    .ok_or_else(|| ApiWallError::invalid_input("custom provider profile is missing"))?;
    serde_json::from_str(&json)
        .map_err(|_| ApiWallError::invalid_input("custom provider profile is malformed"))
}

/// A credential's capability summary, for the interface's "what can I see" affordance.
pub fn support_summary(caps: &Capabilities) -> Vec<(&'static str, Support)> {
    vec![
        ("connectivity", caps.connectivity),
        ("validation", caps.credential_validation),
        ("identity", caps.account_identity),
        ("usage", caps.usage),
        ("quota", caps.quota),
        ("rate_limits", caps.rate_limits),
        ("billing", caps.billing),
    ]
}
