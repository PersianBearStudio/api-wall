// Typed wrapper over the Tauri command surface.
//
// Argument names are camelCase because that is what Tauri expects for command parameters;
// payload structs keep the Rust field names. Responses are the view types from `apiwall_app`,
// none of which can contain credential material.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Support =
  | "supported"
  | "requires_elevated_permission"
  | "not_exposed"
  | "unknown";

export interface Capabilities {
  connectivity: Support;
  credential_validation: Support;
  account_identity: Support;
  usage: Support;
  quota: Support;
  rate_limits: Support;
  billing: Support;
  models_catalog: Support;
}

export interface VaultInfo {
  path: string;
  locked: boolean;
  format_version: number;
  workspace_count: number;
  credential_count: number;
  reveal_window_until: number | null;
}

export interface WorkspaceView {
  id: string;
  name: string;
  description: string | null;
  position: number;
  credential_count: number;
  created_at: number;
}

export interface CredentialView {
  id: string;
  workspace_id: string;
  provider_id: string;
  provider_name: string;
  label: string;
  description: string | null;
  environment: string | null;
  status: string;
  expires_at: number | null;
  rotate_after_days: number | null;
  requires_reauth: string;
  fields: string[];
  tags: string[];
  account_identity: string | null;
  created_at: number;
  updated_at: number;
  last_validated_at: number | null;
  usage_count: number;
  capabilities: Capabilities | null;
  auto_validate: boolean;
}

export interface FieldInput {
  name: string;
  value: string;
}

export interface CredentialInput {
  workspace_id: string;
  provider_id: string;
  kind: string;
  label: string;
  description?: string | null;
  environment?: string | null;
  expires_at?: number | null;
  rotate_after_days?: number | null;
  requires_reauth?: string | null;
  fields: FieldInput[];
  tags: string[];
}

export interface CredentialUpdate {
  label?: string | null;
  description?: string | null;
  environment?: string | null;
  expires_at?: number | null;
  rotate_after_days?: number | null;
  requires_reauth?: string | null;
  tags?: string[] | null;
  auto_validate?: boolean | null;
  fields: FieldInput[];
}

export interface Settings {
  reveal_enabled: boolean;
  reveal_window_seconds: number;
  require_reauth_on_copy: boolean;
  auto_lock_minutes: number;
  offline_mode: boolean;
  expiry_warning_days: number;
  language: string;
  theme: string;
  scheduler_enabled: boolean;
  scheduler_interval_minutes: number;
}

export interface ProviderView {
  id: string;
  display_name: string;
  is_builtin: boolean;
  docs_url: string | null;
  capabilities: Capabilities | null;
  workspace_id: string | null;
}

export interface ProviderCandidate {
  service_id: string;
  display_name: string;
  confidence: "confirmed" | "probable";
  evidence: "host" | "key_prefix" | "name";
}

export interface ProviderIdentification {
  candidates: ProviderCandidate[];
}

export interface LockHolder {
  pid: number;
  name: string;
  is_api_wall: boolean;
}

export interface CustomProfileInput {
  workspace_id: string;
  id: string;
  display_name: string;
  base_url: string;
  auth_kind: "bearer" | "header";
  auth_header: string | null;
  validation_path: string;
  docs_url: string | null;
  allow_private_network: boolean;
  allow_insecure_http: boolean;
}

export interface CustomProfileView {
  workspace_id: string;
  id: string;
  display_name: string;
  base_url: string;
  auth_kind: "bearer" | "header";
  auth_header: string | null;
  validation_path: string;
  docs_url: string | null;
  allow_private_network: boolean;
  allow_insecure_http: boolean;
  credential_count: number;
}

export type FilePickerPurpose = "vault" | "backup" | "import";

export interface ValidationOutcomeView {
  status: string;
  connectivity: string;
  auth: string;
  detail: string;
  http_status: number | null;
  latency_ms: number | null;
  account_identity: string | null;
  scope_hint: string | null;
  capability_state: string;
  checked_at: number;
}

export interface ValidationRun {
  started_at: number;
  finished_at: number;
  connectivity: string;
  auth: string;
  outcome: string;
  http_status: number | null;
  latency_ms: number | null;
  adapter_version: string;
  error_class: string | null;
  scope_hint: string | null;
}

/** One stored usage or balance reading. `metric` ending in `_limit` is a ceiling, not a usage number. */
export interface UsagePoint {
  metric: string;
  value: number | null;
  unit: string | null;
  window_start: number;
  window_end: number;
  granularity: string;
  source: string;
}

export interface AuditView {
  seq: number;
  ts: number;
  actor: string;
  action: string;
  target_kind: string | null;
  target_id: string | null;
  result: string;
}

export interface AuditVerifyView {
  status: string;
  events: number;
  detail: string;
}

export interface BackupSummary {
  path: string;
  bytes: number;
  digest_hex: string;
  workspaces: number;
  credentials: number;
}

export interface MaskedField {
  name: string;
  masked: string;
  length: number;
}

export interface MaskedItem {
  label: string;
  provider_hint: string | null;
  fields: MaskedField[];
  duplicate_of: string | null;
}

export interface ImportPreview {
  items: MaskedItem[];
  detected_provider: string | null;
}

export interface Environment {
  version: string;
  platform: string;
  /** Mobile platforms have one webview and no file browser, so the interface hides the path
   *  field and renders the secure surface as an overlay. Reveal is desktop-only. */
  mobile: boolean;
  default_vault_path: string;
}

export interface CopyResult {
  copied: boolean;
  clears_at: number;
}

export interface RevealBeginResult {
  needs_auth: boolean;
  mode: string;
}

export interface SecureOutcome {
  mode: string;
  unlocked: boolean;
  revealed: boolean;
  message: string;
}

export interface ImportApplied {
  imported: number;
  skipped: number;
}

export const api = {
  environment: () => invoke<Environment>("app_environment"),
  defaultVaultPath: () => invoke<string>("default_vault_path"),

  vaultOpenPath: (path: string) => invoke<VaultInfo>("vault_open_path", { path }),
  vaultInfo: () => invoke<VaultInfo>("vault_info"),
  vaultLock: () => invoke<void>("vault_lock"),
  vaultLockInfo: (path: string) => invoke<LockHolder | null>("vault_lock_info", { path }),
  vaultCloseBlockingProcess: (path: string, pid: number) =>
    invoke<void>("vault_close_blocking_process", { path, pid }),
  changePassword: (current: string, next: string) =>
    invoke<void>("vault_change_password", { current, next }),

  workspaceList: () => invoke<WorkspaceView[]>("workspace_list"),
  workspaceCreate: (name: string, description?: string) =>
    invoke<string>("workspace_create", { name, description: description ?? null }),

  credentialList: (workspaceId?: string, query?: string) =>
    invoke<CredentialView[]>("credential_list", {
      workspaceId: workspaceId ?? null,
      query: query ?? null,
    }),
  credentialGet: (id: string) => invoke<CredentialView>("credential_get", { id }),
  credentialCreate: (input: CredentialInput) => invoke<string>("credential_create", { input }),
  credentialUpdate: (id: string, update: CredentialUpdate) =>
    invoke<void>("credential_update", { id, update }),
  credentialDelete: (id: string, purge: boolean) =>
    invoke<void>("credential_delete", { id, purge }),
  credentialValidate: (id: string) => invoke<ValidationOutcomeView>("credential_validate", { id }),
  credentialHistory: (id: string) => invoke<ValidationRun[]>("credential_history", { id }),
  credentialUsage: (id: string, limit?: number) =>
    invoke<UsagePoint[]>("credential_usage", { id, limit: limit ?? null }),

  secretCopy: (id: string, field: string, ttlSeconds = 30) =>
    invoke<CopyResult>("secret_copy", { id, field, ttlSeconds }),
  secretRevealBegin: (id: string, field: string) =>
    invoke<RevealBeginResult>("secret_reveal_begin", { id, field }),

  providerList: () => invoke<ProviderView[]>("provider_list"),
  providerDetect: (input: { secret?: string; baseUrl?: string; label?: string }) =>
    invoke<ProviderIdentification>("provider_detect", {
      secret: input.secret ?? null,
      baseUrl: input.baseUrl ?? null,
      label: input.label ?? null,
    }),
  pickOpenPath: (purpose: FilePickerPurpose) =>
    invoke<string | null>("pick_open_path", { purpose }),
  pickSavePath: (purpose: Exclude<FilePickerPurpose, "import">, suggestedName?: string) =>
    invoke<string | null>("pick_save_path", { purpose, suggestedName: suggestedName ?? null }),
  customProfileList: () => invoke<CustomProfileView[]>("custom_profile_list"),
  customProfileCreate: (input: CustomProfileInput) =>
    invoke<CustomProfileView>("custom_profile_create", { input }),
  customProfileUpdate: (input: CustomProfileInput) =>
    invoke<CustomProfileView>("custom_profile_update", { input }),
  customProfileDelete: (workspaceId: string, id: string) =>
    invoke<void>("custom_profile_delete", { workspaceId, id }),

  auditList: (limit = 100) => invoke<AuditView[]>("audit_list", { limit }),
  auditVerify: () => invoke<AuditVerifyView>("audit_verify"),
  auditCheckpoint: () => invoke<string>("audit_checkpoint"),

  settingsGet: () => invoke<Settings>("settings_get"),
  settingsSet: (settings: Settings) => invoke<Settings>("settings_set", { settings }),

  backupCreate: (path: string, passphrase: string) =>
    invoke<BackupSummary>("backup_create", { path, passphrase }),
  backupRestore: (
    backupPath: string,
    targetPath: string,
    backupPassphrase: string,
    newPassword: string,
  ) =>
    invoke<VaultInfo>("backup_restore", {
      backupPath,
      targetPath,
      backupPassphrase,
      newPassword,
    }),

  importPreview: (path: string) => invoke<ImportPreview>("import_preview", { path }),
  importApply: (path: string, workspaceId: string) =>
    invoke<ImportApplied>("import_apply", { path, workspaceId }),

  passwordStrength: (candidate: string) =>
    invoke<string>("password_strength", { candidate }),

  secureBegin: (mode: "unlock" | "create" | "stepup" | "change_password", path?: string) =>
    invoke<void>("secure_begin", { mode, path: path ?? null }),
  secureSubmit: (mode: string, password: string, path?: string | null) =>
    invoke<SecureOutcome>("secure_submit", { mode, password, path: path ?? null }),
  secureChangePassword: (current: string, next: string) =>
    invoke<void>("secure_change_password", { current, next }),
  secureCurrentMode: () => invoke<{ mode: string; label: string | null }>("secure_current_mode"),
  secureClose: () => invoke<void>("secure_close"),
};

export interface ValidationUpdatedPayload {
  id: string;
  status: string;
}

export function onUnlocked(handler: (info: VaultInfo) => void): Promise<UnlistenFn> {
  return listen<VaultInfo>("apiwall:unlocked", (event) => handler(event.payload));
}

export interface SecureModePayload {
  mode: "unlock" | "create" | "stepup" | "change_password";
  label: string | null;
}

/** Only delivered on platforms where the secure surface is an overlay in this window. */
export function onSecureMode(handler: (payload: SecureModePayload) => void): Promise<UnlistenFn> {
  return listen<SecureModePayload>("apiwall:secure-mode", (event) => handler(event.payload));
}

export function onSecureClose(handler: () => void): Promise<UnlistenFn> {
  return listen<null>("apiwall:secure-close", () => handler());
}

/** Fired by the background scheduler after it finishes validating one credential. */
export function onValidationUpdated(
  handler: (payload: ValidationUpdatedPayload) => void,
): Promise<UnlistenFn> {
  return listen<ValidationUpdatedPayload>("apiwall:validation-updated", (event) =>
    handler(event.payload),
  );
}
