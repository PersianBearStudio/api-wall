import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, onSecureClose, onSecureMode, onUnlocked, onValidationUpdated } from "./api";
import PasswordInput from "./PasswordInput";
import SecureOverlay from "./SecureOverlay";
import UsageCard from "./UsageCard";
import type {
  AuditVerifyView,
  AuditView,
  CredentialView,
  CustomProfileView,
  Environment,
  ImportPreview,
  LockHolder,
  ProviderCandidate,
  ProviderView,
  Settings,
  ValidationRun,
  VaultInfo,
  WorkspaceView,
} from "./api";
import {
  direction,
  formatDate,
  formatTimestamp,
  translate,
  type Lang,
  type StringKey,
} from "./i18n";

type View = "vault" | "providers" | "audit" | "settings";
type ModalKind = "add" | "edit" | "backup" | "import" | "workspace" | "restore" | "profile" | null;

interface Toast {
  id: number;
  text: string;
  error?: boolean;
}

const STATUS_KEYS: Record<string, StringKey> = {
  unvalidated: "status_unvalidated",
  valid: "status_valid",
  expiring_soon: "status_expiring_soon",
  expired: "status_expired",
  invalid: "status_invalid",
  revoked: "status_revoked",
  insufficient_permission: "status_insufficient_permission",
  rate_limited: "status_rate_limited",
  unreachable: "status_unreachable",
  provider_error: "status_provider_error",
  unknown: "status_unknown",
};

function statusBadgeClass(status: string): string {
  switch (status) {
    case "valid":
      return "badge badge-ok";
    case "expiring_soon":
    case "rate_limited":
      return "badge badge-warn";
    case "expired":
    case "invalid":
    case "revoked":
      return "badge badge-danger";
    case "insufficient_permission":
      return "badge badge-purple";
    case "unreachable":
    case "provider_error":
      return "badge badge-info";
    default:
      return "badge";
  }
}

function msToDateInput(ms: number | null): string {
  if (!ms) return "";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function dateInputToMs(value: string): number | null {
  if (!value) return null;
  const parsed = Date.parse(`${value}T00:00:00`);
  return Number.isNaN(parsed) ? null : parsed;
}

function defaultBackupPath(defaultVaultPath: string): string {
  return `${defaultVaultPath.replace(/\.db$/i, "")}.apiwallbackup`;
}

function fileNameOf(path: string): string {
  return path.split(/[\\/]/).pop() ?? "";
}

function errorText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
}

interface LockConflict {
  path: string;
  holder: LockHolder | null;
  closing: boolean;
  error: boolean;
}

export default function App() {
  const [env, setEnv] = useState<Environment | null>(null);
  const [info, setInfo] = useState<VaultInfo | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceView[]>([]);
  const [credentials, setCredentials] = useState<CredentialView[]>([]);
  const [providers, setProviders] = useState<ProviderView[]>([]);
  const [customProfiles, setCustomProfiles] = useState<CustomProfileView[]>([]);
  const [profileEditing, setProfileEditing] = useState<CustomProfileView | null>(null);
  const [profilesRev, setProfilesRev] = useState(0);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [wsFilter, setWsFilter] = useState<string | null>(null);
  const [view, setView] = useState<View>("vault");
  const [modal, setModal] = useState<ModalKind>(null);
  const [vaultPath, setVaultPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [validating, setValidating] = useState<string | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  /** The secure surface, when this platform renders it as an overlay rather than a window. */
  const [secureOverlay, setSecureOverlay] = useState<{ mode: string; label: string | null } | null>(null);
  const [lockConflict, setLockConflict] = useState<LockConflict | null>(null);
  const toastSeq = useRef(1);
  /** The secure overlay is a mobile-only affordance; see the listener effect below. */
  const isMobileRef = useRef(false);

  isMobileRef.current = env?.mobile ?? false;

  const lang: Lang = (settings?.language === "fa" ? "fa" : "en") as Lang;
  const t = useCallback((key: StringKey) => translate(lang, key), [lang]);
  const dir = direction(lang);

  const notify = useCallback((text: string, error = false) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev, { id, text, error }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, error ? 7000 : 4000);
  }, []);

  const fail = useCallback(
    (e: unknown) => {
      notify(errorText(e), true);
    },
    [notify],
  );

  const refresh = useCallback(async () => {
    const [ws, creds, cfg] = await Promise.all([
      api.workspaceList(),
      api.credentialList(wsFilter ?? undefined, query || undefined),
      api.settingsGet(),
    ]);
    setWorkspaces(ws);
    setCredentials(creds);
    setSettings(cfg);
  }, [wsFilter, query]);

  const refreshInfo = useCallback(async () => {
    const next = await api.vaultInfo();
    setInfo(next);
    return next;
  }, []);

  useEffect(() => {
    api
      .environment()
      .then((e) => {
        setEnv(e);
        setVaultPath((current) => current || e.default_vault_path);
      })
      .catch(fail);
  }, [fail]);

  useEffect(() => {
    let unlistenUnlocked: (() => void) | undefined;
    onUnlocked(async (next) => {
        setInfo(next);
        await refresh();
        const cfg = await api.settingsGet();
        setSettings(cfg);
      })
      .then((fn) => {
        unlistenUnlocked = fn;
      })
      .catch(fail);
    return () => {
      unlistenUnlocked?.();
    };
    // Subscribed once: the handler refreshes with the filter state current at unlock time,
    // which is what the user expects immediately after unlocking.
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    onValidationUpdated(() => {
      void refresh().catch(() => undefined);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => undefined);
    return () => {
      unlisten?.();
    };
  }, [refresh]);

  // The secure surface pushes its state here on platforms with a single webview. On desktop
  // these events are addressed to the separate window and never reach this listener.
  useEffect(() => {
    let unlistenMode: (() => void) | undefined;
    let unlistenClose: (() => void) | undefined;
    onSecureMode((payload) => {
      // Belt and braces: on desktop the secure surface is a separate window, and this renderer
      // must never show a password prompt even if an event were delivered here by mistake.
      if (!isMobileRef.current) return;
      setSecureOverlay({ mode: payload.mode, label: payload.label });
    })
      .then((fn) => {
        unlistenMode = fn;
      })
      .catch(() => undefined);
    onSecureClose(() => {
      if (!isMobileRef.current) return;
      setSecureOverlay(null);
    })
      .then((fn) => {
        unlistenClose = fn;
      })
      .catch(() => undefined);
    return () => {
      unlistenMode?.();
      unlistenClose?.();
    };
  }, []);

  useEffect(() => {
    if (settings) {
      document.documentElement.lang = lang;
      document.documentElement.dir = dir;
      document.documentElement.dataset.theme = settings.theme === "light" ? "light" : "dark";
    }
  }, [settings, lang, dir]);

  useEffect(() => {
    if (!info || info.locked) return;
    let cancelled = false;
    Promise.all([api.providerList(), api.customProfileList()])
      .then(([p, cp]) => {
        if (cancelled) return;
        setProviders(p);
        setCustomProfiles(cp);
      })
      .catch(fail);
    return () => {
      cancelled = true;
    };
  }, [info, fail, profilesRev]);

  const closeSecure = useCallback(() => {
    setSecureOverlay(null);
    api.secureClose().catch(() => undefined);
  }, []);

  const secureLayer = secureOverlay && (
    <SecureOverlay
      mode={secureOverlay.mode as "unlock" | "create" | "stepup" | "change_password"}
      label={secureOverlay.label}
      lang={lang}
      vaultPath={vaultPath}
      onClose={closeSecure}
      onStateChanged={() => {
        void refresh().catch(() => undefined);
        void refreshInfo().catch(() => undefined);
      }}
    />
  );

  const selected = useMemo(
    () => credentials.find((c) => c.id === selectedId) ?? null,
    [credentials, selectedId],
  );

  const openVault = async () => {
    setBusy(true);
    try {
      const next = await api.vaultOpenPath(vaultPath);
      setLockConflict(null);
      setInfo(next);
      const cfg = await api.settingsGet();
      setSettings(cfg);
      if (next.locked) {
        await api.secureBegin("unlock");
      } else {
        await refresh();
      }
    } catch (e) {
      const message = errorText(e);
      if (message.includes("vault_in_use")) {
        const path = vaultPath;
        setLockConflict({ path, holder: null, closing: false, error: false });
        api
          .vaultLockInfo(path)
          .then((holder) => {
            setLockConflict((current) =>
              current && current.path === path ? { ...current, holder: holder ?? null } : current,
            );
          })
          .catch(() => undefined);
      } else {
        fail(e);
      }
    } finally {
      setBusy(false);
    }
  };

  const lockLayer = lockConflict && (
    <VaultInUseModal
      t={t}
      holder={lockConflict.holder}
      closing={lockConflict.closing}
      error={lockConflict.error}
      onClose={() => setLockConflict(null)}
      onRetry={() => {
        setLockConflict(null);
        void openVault();
      }}
      onCloseProcess={async () => {
        if (!lockConflict.holder) return;
        const { path, holder } = lockConflict;
        setLockConflict((current) =>
          current ? { ...current, closing: true, error: false } : current,
        );
        try {
          await api.vaultCloseBlockingProcess(path, holder.pid);
          setLockConflict(null);
          await openVault();
        } catch {
          setLockConflict((current) =>
            current ? { ...current, closing: false, error: true } : current,
          );
        }
      }}
    />
  );

  const createVault = async () => {
    setBusy(true);
    try {
      await api.secureBegin("create", vaultPath);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const lock = async () => {
    try {
      await api.vaultLock();
      setCredentials([]);
      setWorkspaces([]);
      setSelectedId(null);
      setView("vault");
      await refreshInfo();
    } catch (e) {
      fail(e);
    }
  };

  // The idle timer needs the current lock() without re-registering listeners every render.
  const lockRef = useRef<() => Promise<void>>(async () => {});
  lockRef.current = lock;

  useEffect(() => {
    if (!info || info.locked || !settings) return;
    const minutes = Math.max(1, settings.auto_lock_minutes);
    let timer = window.setTimeout(() => void lockRef.current(), minutes * 60_000);
    const reset = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => void lockRef.current(), minutes * 60_000);
    };
    const events: (keyof WindowEventMap)[] = ["mousemove", "keydown", "mousedown", "wheel", "touchstart"];
    for (const event of events) window.addEventListener(event, reset, { passive: true });
    return () => {
      window.clearTimeout(timer);
      for (const event of events) window.removeEventListener(event, reset);
    };
  }, [info, settings]);

  const unlockAgain = async () => {
    try {
      await api.secureBegin("unlock");
    } catch (e) {
      fail(e);
    }
  };

  const copySecret = async (id: string, field: string) => {
    try {
      const result = await api.secretCopy(id, field, 30);
      const at = new Date(result.clears_at).toLocaleTimeString();
      notify(`${t("copied")} (${at})`);
      await refreshInfo();
    } catch (e) {
      fail(e);
    }
  };

  const revealSecret = async (id: string, field: string) => {
    try {
      await api.secretRevealBegin(id, field);
    } catch (e) {
      fail(e);
    }
  };

  const validate = async (id: string) => {
    setValidating(id);
    try {
      const outcome = await api.credentialValidate(id);
      const detail =
        outcome.capability_state === "not_exposed"
          ? t("validation_not_available")
          : outcome.detail;
      notify(
        `${t((STATUS_KEYS[outcome.status] ?? "status_unknown") as StringKey)} — ${detail}`,
      );
      await refresh();
    } catch (e) {
      fail(e);
    } finally {
      setValidating(null);
    }
  };

  const setAutoValidate = async (id: string, next: boolean) => {
    try {
      await api.credentialUpdate(id, { auto_validate: next, fields: [] });
      await refresh();
    } catch (e) {
      fail(e);
    }
  };

  const remove = async (id: string) => {
    if (!window.confirm(t("confirm_purge"))) return;
    try {
      await api.credentialDelete(id, true);
      setSelectedId(null);
      await refresh();
      await refreshInfo();
      setProfilesRev((n) => n + 1);
      notify(t("delete"));
    } catch (e) {
      fail(e);
    }
  };

  const removeProfile = async (profile: CustomProfileView) => {
    if (!window.confirm(t("delete_custom_provider_confirm"))) return;
    try {
      await api.customProfileDelete(profile.workspace_id, profile.id);
      setProfilesRev((n) => n + 1);
      notify(t("delete"));
    } catch (e) {
      fail(e);
    }
  };

  // -------- gate screens -------------------------------------------------
  if (!info) {
    return (
      <div className="shell">
        <div className="gate">
          <div className="card">
            <h1>{t("app_name")}</h1>
            <p className="card-sub">{t("tagline")}</p>

            {env?.mobile ? (
              <p className="note mono">{vaultPath}</p>
            ) : (
              <div className="field">
                <label htmlFor="vault-path">{t("vault_path")}</label>
                <div className="field-row">
                  <input
                    id="vault-path"
                    className="input mono"
                    value={vaultPath}
                    onChange={(e) => setVaultPath(e.target.value)}
                    spellCheck={false}
                    autoComplete="off"
                  />
                  <button
                    className="btn"
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      try {
                        const picked = await api.pickOpenPath("vault");
                        if (picked) setVaultPath(picked);
                      } catch (e) {
                        fail(e);
                      }
                    }}
                  >
                    {t("browse")}
                  </button>
                </div>
                <span className="field-help">{t("vault_path_hint")}</span>
              </div>
            )}

            <div className="field-row">
              <button className="btn btn-primary" onClick={openVault} disabled={busy || !vaultPath}>
                {t("open_vault")}
              </button>
              <button className="btn" onClick={createVault} disabled={busy || !vaultPath}>
                {t("create_vault")}
              </button>
            </div>
            <div className="field-row" style={{ marginTop: 10 }}>
              <button
                className="btn btn-ghost btn-sm"
                onClick={() => setModal("restore")}
                disabled={busy}
              >
                {t("restore_from_backup")}
              </button>
            </div>

            {env && <p className="note mono">{env.platform} · v{env.version}</p>}
          </div>
        </div>
        {modal === "restore" && (
          <RestoreModal
            t={t}
            suggestedTarget={`${vaultPath}.restored`}
            canBrowse={Boolean(env && !env.mobile)}
            onClose={() => setModal(null)}
            onRestored={async (next) => {
              setModal(null);
              setInfo(next);
              const cfg = await api.settingsGet();
              setSettings(cfg);
              await refresh();
              await refreshInfo();
            }}
            fail={fail}
          />
        )}
        {secureLayer}
        {lockLayer}
        <Toasts items={toasts} />
      </div>
    );
  }

  if (info.locked) {
    return (
      <div className="shell">
        <div className="gate">
          <div className="card">
            <h1>{t("locked")}</h1>
            <p className="card-sub">{t("unlock_prompt")}</p>
            <p className="note mono">{info.path}</p>
            <div className="field-row" style={{ marginTop: 18 }}>
              <button className="btn btn-primary" onClick={unlockAgain}>
                {t("unlock")}
              </button>
            </div>
          </div>
        </div>
        {secureLayer}
        {lockLayer}
        <Toasts items={toasts} />
      </div>
    );
  }

  // -------- main interface ----------------------------------------------
  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true" />
          <span>{t("app_name")}</span>
        </div>
        <span className="brand-sub">{t("tagline")}</span>
        <div className="topbar-spacer" />
        {settings?.offline_mode && <span className="badge badge-warn">{t("offline_badge")}</span>}
        <button className="btn btn-ghost btn-sm" onClick={lock}>
          {t("lock")}
        </button>
      </header>

      <div className="body">
        <aside className="sidebar">
          <div className="sidebar-head">
            <input
              className="search"
              placeholder={t("search_placeholder")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="sidebar-title">{t("workspaces")}</div>
          <nav className="nav">
            <button
              className="nav-item"
              aria-current={wsFilter === null ? "true" : "false"}
              onClick={() => {
                setWsFilter(null);
                setView("vault");
              }}
            >
              <span className="nav-label">{t("all_workspaces")}</span>
              <span className="count">{info.credential_count}</span>
            </button>
            {workspaces.map((ws) => (
              <button
                key={ws.id}
                className="nav-item"
                aria-current={wsFilter === ws.id ? "true" : "false"}
                onClick={() => {
                  setWsFilter(ws.id);
                  setView("vault");
                }}
              >
                <span className="nav-label">{ws.name}</span>
                <span className="count">{ws.credential_count}</span>
              </button>
            ))}
            <button className="nav-item" onClick={() => setModal("workspace")}>
              <span className="nav-label">+ {t("new_workspace")}</span>
            </button>
          </nav>
          <div className="sidebar-title">{t("settings")}</div>
          <nav className="nav">
            <button className="nav-item" aria-current={view === "providers" ? "true" : "false"} onClick={() => setView("providers")}>
              <span className="nav-label">{t("providers")}</span>
            </button>
            <button className="nav-item" aria-current={view === "audit" ? "true" : "false"} onClick={() => setView("audit")}>
              <span className="nav-label">{t("audit")}</span>
            </button>
            <button className="nav-item" aria-current={view === "settings" ? "true" : "false"} onClick={() => setView("settings")}>
              <span className="nav-label">{t("settings")}</span>
            </button>
          </nav>
          <p className="note" style={{ padding: "0 14px 14px" }}>
            {/* A bare "3 · 12" is reordered by the bidi algorithm in RTL, so the pair is
                isolated as left-to-right content. */}
            <bdi dir="ltr">
              {info.workspace_count} · {info.credential_count}
            </bdi>
          </p>
        </aside>

        <main className="main">
          {view === "vault" && (
            <>
              <div className="list-head">
                <strong>{t("credentials")}</strong>
                <span className="count">{credentials.length}</span>
                <div className="topbar-spacer" />
                <button className="btn btn-primary btn-sm" onClick={() => setModal("add")}>
                  + {t("add_credential")}
                </button>
                <button className="btn btn-sm" onClick={() => setModal("import")}>
                  {t("import_title")}
                </button>
              </div>
              <div className="list">
                {credentials.length === 0 ? (
                  <div className="empty">
                    <h3>{t("no_credentials")}</h3>
                    <p>{t("no_credentials_hint")}</p>
                  </div>
                ) : (
                  credentials.map((c) => (
                    <button
                      key={c.id}
                      className="row"
                      aria-current={selectedId === c.id ? "true" : "false"}
                      onClick={() => setSelectedId(c.id)}
                    >
                      <span className={`dot s-${c.status}`} aria-hidden="true" />
                      <span className="row-main">
                        <span className="row-title">{c.label}</span>
                        <span className="row-sub">
                          <span>{c.provider_name || t("no_provider")}</span>
                          {c.environment && <span>· {c.environment}</span>}
                          {c.expires_at && <span>· {t("expires")}: {formatDate(lang, c.expires_at)}</span>}
                          {c.tags.map((tag) => (
                            <span key={tag} className="badge">
                              {tag}
                            </span>
                          ))}
                        </span>
                      </span>
                      <span className={statusBadgeClass(c.status)}>
                        {t((STATUS_KEYS[c.status] ?? "status_unknown") as StringKey)}
                      </span>
                    </button>
                  ))
                )}
              </div>
            </>
          )}

          {view === "providers" && (
            <div className="list">
              <h2 style={{ fontSize: 17, marginTop: 8 }}>{t("providers")}</h2>
              <p className="note" style={{ marginBottom: 16 }}>{t("capabilities_note")}</p>
              <table className="table">
                <thead>
                  <tr>
                    <th>{t("provider")}</th>
                    <th>{t("capability")}</th>
                  </tr>
                </thead>
                <tbody>
                  {providers.filter((p) => p.is_builtin).map((p) => (
                    <tr key={p.id}>
                      <td>
                        <strong>{p.display_name}</strong>
                        <div className="mono note">{p.id}</div>
                      </td>
                      <td>
                        {p.capabilities ? (
                          <div className="pill-row">
                            {Object.entries(p.capabilities).map(([key, value]) => {
                              if (value === "not_exposed") return null;
                              const label =
                                value === "supported"
                                  ? t("capability_supported")
                                  : value === "requires_elevated_permission"
                                    ? t("capability_elevated")
                                    : t("capability_unknown");
                              return (
                                <span
                                  key={key}
                                  className={`badge ${value === "supported" ? "badge-ok" : "badge-warn"}`}
                                  title={label}
                                >
                                  {key.replace(/_/g, " ")}
                                </span>
                              );
                            })}
                          </div>
                        ) : (
                          <span className="note">{t("capability_unknown")}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>

              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginTop: 28 }}>
                <h2 style={{ fontSize: 17 }}>{t("custom_providers")}</h2>
                <button
                  className="btn btn-sm"
                  onClick={() => {
                    setProfileEditing(null);
                    setModal("profile");
                  }}
                >
                  {t("add_custom_provider")}
                </button>
              </div>
              <p className="note" style={{ marginBottom: 12 }}>{t("custom_providers_note")}</p>
              {customProfiles.length === 0 ? (
                <p className="note">{t("no_custom_providers")}</p>
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t("provider")}</th>
                      <th>{t("custom_provider_workspace")}</th>
                      <th>{t("base_url")}</th>
                      <th>{t("credentials")}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {customProfiles.map((p) => (
                      <tr key={`${p.workspace_id}:${p.id}`}>
                        <td>
                          <strong>{p.display_name}</strong>
                          {p.allow_private_network && (
                            <span className="badge badge-warn" style={{ marginInlineStart: 8 }}>
                              {t("private_network_badge")}
                            </span>
                          )}
                          {p.allow_insecure_http && (
                            <span className="badge badge-warn" style={{ marginInlineStart: 8 }}>
                              {t("insecure_http_badge")}
                            </span>
                          )}
                          <div className="mono note">{p.id}</div>
                        </td>
                        <td>{workspaces.find((w) => w.id === p.workspace_id)?.name ?? p.workspace_id}</td>
                        <td className="mono note">{p.base_url}</td>
                        <td>{p.credential_count}</td>
                        <td>
                          <div className="field-row">
                            <button
                              className="btn btn-ghost btn-sm"
                              onClick={() => {
                                setProfileEditing(p);
                                setModal("profile");
                              }}
                            >
                              {t("edit")}
                            </button>
                            <button className="btn btn-ghost btn-sm" onClick={() => removeProfile(p)}>
                              {t("delete")}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {view === "audit" && <AuditPanel t={t} lang={lang} notify={notify} fail={fail} />}

          {view === "settings" && settings && env && (
            <SettingsPanel
              t={t}
              settings={settings}
              workspaces={workspaces}
              env={env}
              notify={notify}
              fail={fail}
              onSaved={(next) => setSettings(next)}
              onBackup={() => setModal("backup")}
              onChangePassword={() => api.secureBegin("change_password").catch(fail)}
            />
          )}
        </main>

        {view === "vault" && (
          <aside className="detail">
            {selected ? (
              <CredentialDetail
                t={t}
                lang={lang}
                credential={selected}
                validating={validating === selected.id}
                revealEnabled={(settings?.reveal_enabled ?? false) && !(env?.mobile ?? false)}
                onCopy={() => copySecret(selected.id, selected.fields[0] ?? "api_key")}
                onReveal={() => revealSecret(selected.id, selected.fields[0] ?? "api_key")}
                onValidate={() => validate(selected.id)}
                onToggleAutoValidate={(next) => setAutoValidate(selected.id, next)}
                onEdit={() => setModal("edit")}
                onDelete={() => remove(selected.id)}
              />
            ) : (
              <div className="empty">
                <h3>{t("credentials")}</h3>
                <p>{t("no_credentials_hint")}</p>
              </div>
            )}
          </aside>
        )}
      </div>

      {modal === "add" && (
        <CredentialModal
          t={t}
          lang={lang}
          providers={providers}
          workspaces={workspaces}
          initialWorkspace={wsFilter}
          onClose={() => setModal(null)}
          onSaved={async () => {
            setModal(null);
            await refresh();
            await refreshInfo();
            setProfilesRev((n) => n + 1);
            notify(t("save"));
          }}
          fail={fail}
        />
      )}

      {modal === "edit" && selected && (
        <CredentialModal
          t={t}
          lang={lang}
          providers={providers}
          workspaces={workspaces}
          existing={selected}
          onClose={() => setModal(null)}
          onSaved={async () => {
            setModal(null);
            await refresh();
            setProfilesRev((n) => n + 1);
            notify(t("save"));
          }}
          fail={fail}
        />
      )}

      {modal === "workspace" && (
        <WorkspaceModal
          t={t}
          onClose={() => setModal(null)}
          onSaved={async () => {
            setModal(null);
            await refresh();
            await refreshInfo();
          }}
          fail={fail}
        />
      )}

      {modal === "profile" && (
        <CustomProfileModal
          t={t}
          workspaces={workspaces}
          initialWorkspace={wsFilter}
          existing={profileEditing}
          onClose={() => {
            setModal(null);
            setProfileEditing(null);
          }}
          onSaved={async () => {
            setModal(null);
            setProfileEditing(null);
            setProfilesRev((n) => n + 1);
            notify(t("save"));
          }}
          fail={fail}
        />
      )}

      {modal === "backup" && env && (
        <BackupModal
          t={t}
          env={env}
          onClose={() => setModal(null)}
          notify={notify}
          fail={fail}
        />
      )}

      {modal === "import" && (
        <ImportModal
          t={t}
          workspaces={workspaces}
          defaultWorkspace={wsFilter}
          canBrowse={Boolean(env && !env.mobile)}
          onClose={() => setModal(null)}
          onImported={async () => {
            setModal(null);
            await refresh();
            await refreshInfo();
            setProfilesRev((n) => n + 1);
          }}
          notify={notify}
          fail={fail}
        />
      )}

      {secureLayer}
      {lockLayer}
      <Toasts items={toasts} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Components
// ---------------------------------------------------------------------------
function Toasts({ items }: { items: Toast[] }) {
  return (
    <div className="toasts" role="status" aria-live="polite">
      {items.map((x) => (
        <div key={x.id} className={`toast ${x.error ? "toast-error" : ""}`}>
          {x.text}
        </div>
      ))}
    </div>
  );
}

function VaultInUseModal(props: {
  t: (key: StringKey) => string;
  holder: LockHolder | null;
  closing: boolean;
  error: boolean;
  onClose: () => void;
  onCloseProcess: () => void;
  onRetry: () => void;
}) {
  const { t, holder } = props;
  const canCloseProcess = Boolean(holder?.is_api_wall);
  return (
    <div className="backdrop" role="dialog" aria-modal="true">
      <div className="modal secure-card">
        <div className="modal-head">
          <h2 className="secure-title">{t("vault_in_use_title")}</h2>
        </div>
        <p className="secure-sub">{t("vault_in_use_message")}</p>
        {holder && (
          <p className="note">
            {t("vault_in_use_holder")}:{" "}
            <bdi dir="ltr" className="mono">
              {holder.name} (PID {holder.pid})
            </bdi>
          </p>
        )}
        <p className="note">
          {holder && !holder.is_api_wall
            ? t("vault_in_use_other_process")
            : t("vault_in_use_guidance")}
        </p>
        {props.error && <p className="secure-error">{t("vault_close_failed")}</p>}
        <div className="modal-actions">
          <button className="btn" onClick={props.onClose} disabled={props.closing}>
            {t("close")}
          </button>
          {canCloseProcess ? (
            <button className="btn btn-primary" onClick={props.onCloseProcess} disabled={props.closing}>
              {props.closing ? t("vault_close_process_wait") : t("vault_close_process")}
            </button>
          ) : (
            <button className="btn btn-primary" onClick={props.onRetry} disabled={props.closing}>
              {t("try_again")}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

function CredentialDetail(props: {
  t: (key: StringKey) => string;
  lang: Lang;
  credential: CredentialView;
  validating: boolean;
  revealEnabled: boolean;
  onCopy: () => void;
  onReveal: () => void;
  onValidate: () => void;
  onToggleAutoValidate: (next: boolean) => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const { t, lang, credential, validating, revealEnabled } = props;
  return (
    <>
      <h2>{credential.label}</h2>
      <div className="detail-sub">
        {credential.provider_name || t("no_provider")}
        {credential.environment ? ` · ${credential.environment}` : ""}
      </div>

      <div className="detail-actions">
        <button className="btn btn-primary btn-sm" onClick={props.onCopy}>
          {t("copy")}
        </button>
        {revealEnabled && (
          <button className="btn btn-sm" onClick={props.onReveal}>
            {t("reveal")}
          </button>
        )}
        <button className="btn btn-sm" onClick={props.onValidate} disabled={validating}>
          {validating ? t("validating") : t("validate")}
        </button>
        <button className="btn btn-sm" onClick={props.onEdit}>
          {t("edit_credential")}
        </button>
      </div>

      <dl className="kv">
        <dt>{t("status")}</dt>
        <dd>
          <span className={statusBadgeClass(credential.status)}>
            {t((STATUS_KEYS[credential.status] ?? "status_unknown") as StringKey)}
          </span>
        </dd>
        <dt>{t("fields")}</dt>
        <dd className="mono">{credential.fields.join(", ")}</dd>
        {credential.description && (
          <>
            <dt>{t("description")}</dt>
            <dd>{credential.description}</dd>
          </>
        )}
        {credential.account_identity && (
          <>
            <dt>{t("account_identity")}</dt>
            <dd className="mono">{credential.account_identity}</dd>
          </>
        )}
        <dt>{t("expires")}</dt>
        <dd>{formatDate(lang, credential.expires_at)}</dd>
        <dt>{t("last_checked")}</dt>
        <dd>{formatTimestamp(lang, credential.last_validated_at)}</dd>
        <dt>{t("usage_count")}</dt>
        <dd>{credential.usage_count}</dd>
        <dt>{t("tags")}</dt>
        <dd>
          <span className="pill-row">
            {credential.tags.length === 0 ? "—" : credential.tags.map((x) => <span key={x} className="badge">{x}</span>)}
          </span>
        </dd>
        <dt>{t("auto_validate")}</dt>
        <dd>
          <select
            className="select"
            aria-label={t("auto_validate")}
            value={credential.auto_validate ? "on" : "off"}
            onChange={(e) => props.onToggleAutoValidate(e.target.value === "on")}
          >
            <option value="on">on</option>
            <option value="off">off</option>
          </select>
        </dd>
      </dl>
      <p className="note">{t("auto_validate_help")}</p>

      <UsageCard t={t} lang={lang} id={credential.id} lastValidatedAt={credential.last_validated_at} />

      <div className="section-title">{t("validation_history")}</div>
      <ValidationHistory t={t} lang={lang} id={credential.id} />

      <div className="section-title" style={{ color: "var(--danger)" }}>
        {t("danger")}
      </div>
      <button className="btn btn-danger btn-sm" onClick={props.onDelete}>
        {t("purge")}
      </button>
      <p className="note" style={{ marginTop: 16 }}>{t("metadata_note")}</p>
    </>
  );
}

function ValidationHistory(props: { t: (k: StringKey) => string; lang: Lang; id: string }) {
  const [runs, setRuns] = useState<ValidationRun[]>([]);
  useEffect(() => {
    api
      .credentialHistory(props.id)
      .then(setRuns)
      .catch(() => setRuns([]));
  }, [props.id]);
  if (runs.length === 0) return <p className="note">{props.t("never")}</p>;
  return (
    <table className="table">
      <tbody>
        {runs.slice(0, 6).map((r, i) => (
          <tr key={i}>
            <td className="note">{formatTimestamp(props.lang, r.started_at)}</td>
            <td>
              <span className={statusBadgeClass(r.outcome)}>
                {props.t((STATUS_KEYS[r.outcome] ?? "status_unknown") as StringKey)}
              </span>
            </td>
            <td className="note mono">{r.http_status ?? "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function CredentialModal(props: {
  t: (k: StringKey) => string;
  lang: Lang;
  providers: ProviderView[];
  workspaces: WorkspaceView[];
  initialWorkspace?: string | null;
  existing?: CredentialView;
  onClose: () => void;
  onSaved: () => Promise<void>;
  fail: (e: unknown) => void;
}) {
  const { t, providers, workspaces, existing } = props;
  const [workspaceId, setWorkspaceId] = useState(
    existing?.workspace_id ?? props.initialWorkspace ?? workspaces[0]?.id ?? "",
  );
  const [providerId, setProviderId] = useState(existing?.provider_id ?? "");
  const [providerMode, setProviderMode] = useState<"auto" | "list" | "manual" | "none">("auto");
  const [manualProvider, setManualProvider] = useState("");
  const [detected, setDetected] = useState<ProviderCandidate | null>(null);
  const [detecting, setDetecting] = useState(false);
  const [detectTried, setDetectTried] = useState(false);
  const [label, setLabel] = useState(existing?.label ?? "");
  const [description, setDescription] = useState(existing?.description ?? "");
  const [environment, setEnvironment] = useState(existing?.environment ?? "");
  const [tags, setTags] = useState((existing?.tags ?? []).join(", "));
  const [expires, setExpires] = useState(msToDateInput(existing?.expires_at ?? null));
  const [rotate, setRotate] = useState(String(existing?.rotate_after_days ?? ""));
  const [fieldName, setFieldName] = useState(existing?.fields[0] ?? "api_key");
  const [fieldValue, setFieldValue] = useState("");
  const [saving, setSaving] = useState(false);

  const availableProviders = useMemo(() => {
    const inWorkspace = providers.filter((p) => p.is_builtin || p.workspace_id === workspaceId);
    if (existing && !inWorkspace.some((p) => p.id === existing.provider_id)) {
      const current = providers.find((p) => p.id === existing.provider_id);
      if (current) return [current, ...inWorkspace];
    }
    return inWorkspace;
  }, [providers, workspaceId, existing]);

  useEffect(() => {
    if (existing || providerMode !== "auto") return;
    const secret = fieldValue.trim();
    if (secret.length < 6) {
      setDetected(null);
      setDetectTried(false);
      setDetecting(false);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      setDetecting(true);
      setDetectTried(true);
      api
        .providerDetect({ secret, label: label.trim() || undefined })
        .then((result) => {
          if (cancelled) return;
          const best = result.candidates[0] ?? null;
          setDetected(best);
          setDetecting(false);
        })
        .catch(() => {
          if (!cancelled) setDetecting(false);
        });
    }, 400);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      setDetecting(false);
    };
  }, [fieldValue, label, providerMode, existing]);

  const detectNow = async () => {
    const secret = fieldValue.trim();
    if (!secret) return;
    setDetecting(true);
    setDetectTried(true);
    try {
      const result = await api.providerDetect({ secret, label: label.trim() || undefined });
      const best = result.candidates[0] ?? null;
      setDetected(best);
    } catch (e) {
      props.fail(e);
    } finally {
      setDetecting(false);
    }
  };

  const submit = async () => {
    if (!label.trim()) return;
    setSaving(true);
    try {
      const tagList = tags
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      if (existing) {
        await api.credentialUpdate(existing.id, {
          label,
          description,
          environment,
          expires_at: expires ? dateInputToMs(expires) : null,
          rotate_after_days: rotate ? Number(rotate) : null,
          tags: tagList,
          fields: fieldValue ? [{ name: fieldName, value: fieldValue }] : [],
        });
      } else {
        let effectiveProvider = "";
        if (providerMode === "list") {
          effectiveProvider = providerId;
        } else if (providerMode === "manual") {
          effectiveProvider = manualProvider.trim();
        } else if (providerMode === "auto" && fieldValue.trim()) {
          try {
            const result = await api.providerDetect({
              secret: fieldValue.trim(),
              label: label.trim() || undefined,
            });
            effectiveProvider = result.candidates[0]?.service_id ?? "";
          } catch {
            effectiveProvider = "";
          }
        }
        await api.credentialCreate({
          workspace_id: workspaceId,
          provider_id: effectiveProvider,
          kind: "api_key",
          label,
          description,
          environment,
          expires_at: dateInputToMs(expires),
          rotate_after_days: rotate ? Number(rotate) : null,
          tags: tagList,
          fields: [{ name: fieldName, value: fieldValue }],
        });
      }
      await props.onSaved();
    } catch (e) {
      props.fail(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{existing ? t("edit_credential") : t("add_credential")}</h2>
          <button className="btn btn-ghost btn-sm" onClick={props.onClose}>
            {t("close")}
          </button>
        </div>

        <div className="field">
          <label htmlFor="cm-label">{t("label")}</label>
          <input id="cm-label" className="input" value={label} onChange={(e) => setLabel(e.target.value)} autoFocus />
        </div>

        <div className="field-row">
          <div className="field">
            <label htmlFor="cm-provider">{t("provider")}</label>
            {existing ? (
              <input
                id="cm-provider"
                className="input"
                value={existing.provider_name || existing.provider_id || t("no_provider")}
                disabled
              />
            ) : (
              <>
                <select
                  id="cm-provider"
                  className="select"
                  value={providerMode === "list" ? providerId : `__${providerMode}__`}
                  onChange={(e) => {
                    const value = e.target.value;
                    setDetectTried(false);
                    setDetected(null);
                    if (value === "__auto__") {
                      setProviderMode("auto");
                      setProviderId("");
                    } else if (value === "__none__") {
                      setProviderMode("none");
                      setProviderId("");
                    } else if (value === "__manual__") {
                      setProviderMode("manual");
                      setProviderId("");
                    } else {
                      setProviderMode("list");
                      setProviderId(value);
                    }
                  }}
                >
                  <option value="__auto__">{detecting ? t("detecting") : t("provider_auto")}</option>
                  <option value="__none__">{t("no_provider")}</option>
                  <option value="__manual__">{t("provider_manual")}</option>
                  {availableProviders.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.display_name}
                    </option>
                  ))}
                </select>
                {providerMode === "manual" && (
                  <input
                    className="input"
                    aria-label={t("provider_manual")}
                    value={manualProvider}
                    onChange={(e) => setManualProvider(e.target.value)}
                    placeholder={t("provider_manual_placeholder")}
                    spellCheck={false}
                    autoComplete="off"
                  />
                )}
                {providerMode === "auto" && (
                  <div className="field-row" style={{ alignItems: "center", marginTop: 2 }}>
                    <span className="field-help" style={{ flex: 1 }}>
                      {detecting
                        ? t("detecting")
                        : detected
                          ? `${t("provider_detected")}: ${detected.display_name} (${detected.service_id})`
                          : detectTried
                            ? t("provider_not_detected")
                            : t("provider_auto_help")}
                    </span>
                    <button
                      className="btn btn-sm"
                      type="button"
                      style={{ flex: "0 0 auto" }}
                      onClick={detectNow}
                      disabled={detecting || fieldValue.trim().length < 6}
                    >
                      {t("detect_provider")}
                    </button>
                  </div>
                )}
                {providerMode !== "auto" && (
                  <span className="field-help">{t("provider_optional_help")}</span>
                )}
              </>
            )}
          </div>
          <div className="field">
            <label htmlFor="cm-ws">{t("workspaces")}</label>
            <select
              id="cm-ws"
              className="select"
              value={workspaceId}
              onChange={(e) => {
                const next = e.target.value;
                setWorkspaceId(next);
                if (providerMode === "list") {
                  const options = providers.filter((p) => p.is_builtin || p.workspace_id === next);
                  if (!options.some((p) => p.id === providerId)) {
                    setProviderMode("auto");
                    setProviderId("");
                  }
                }
              }}
              disabled={Boolean(existing)}
            >
              {workspaces.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="field">
          <label htmlFor="cm-field">{t("field_name")}</label>
          <div className="field-row">
            <input
              id="cm-field"
              className="input mono"
              value={fieldName}
              onChange={(e) => setFieldName(e.target.value)}
              spellCheck={false}
              autoComplete="off"
            />
            <PasswordInput
              className="input mono"
              showLabel={t("show_password")}
              hideLabel={t("hide_password")}
              placeholder={existing ? t("leave_blank") : t("field_value")}
              value={fieldValue}
              onChange={(e) => setFieldValue(e.target.value)}
              spellCheck={false}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
            />
          </div>
        </div>

        <div className="field">
          <label htmlFor="cm-desc">{t("description")}</label>
          <textarea id="cm-desc" className="textarea" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>

        <div className="field-row">
          <div className="field">
            <label htmlFor="cm-env">{t("environment")}</label>
            <input id="cm-env" className="input" value={environment} onChange={(e) => setEnvironment(e.target.value)} placeholder="prod" />
          </div>
          <div className="field">
            <label htmlFor="cm-tags">{t("tags")}</label>
            <input id="cm-tags" className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="prod, ci" />
          </div>
        </div>

        <div className="field-row">
          <div className="field">
            <label htmlFor="cm-exp">{t("expires")}</label>
            <input id="cm-exp" className="input" type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="cm-rot">{t("rotate_after")}</label>
            <input id="cm-rot" className="input" type="number" min={0} value={rotate} onChange={(e) => setRotate(e.target.value)} />
          </div>
        </div>

        <div className="modal-actions">
          <button className="btn" onClick={props.onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" onClick={submit} disabled={saving || !label.trim()}>
            {t("save")}
          </button>
        </div>
      </div>
    </div>
  );
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "");
}

function CustomProfileModal(props: {
  t: (k: StringKey) => string;
  workspaces: WorkspaceView[];
  initialWorkspace?: string | null;
  existing: CustomProfileView | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
  fail: (e: unknown) => void;
}) {
  const { t, existing } = props;
  const [workspaceId, setWorkspaceId] = useState(
    existing?.workspace_id ?? props.initialWorkspace ?? props.workspaces[0]?.id ?? "",
  );
  const [displayName, setDisplayName] = useState(existing?.display_name ?? "");
  const [slug, setSlug] = useState(existing ? existing.id.replace(/^custom:/, "") : "");
  const [baseUrl, setBaseUrl] = useState(existing?.base_url ?? "");
  const [authKind, setAuthKind] = useState<"bearer" | "header">(existing?.auth_kind ?? "bearer");
  const [authHeader, setAuthHeader] = useState(existing?.auth_header ?? "");
  const [validationPath, setValidationPath] = useState(existing?.validation_path ?? "/v1/models");
  const [docsUrl, setDocsUrl] = useState(existing?.docs_url ?? "");
  const [allowPrivate, setAllowPrivate] = useState(existing?.allow_private_network ?? false);
  const [allowInsecureHttp, setAllowInsecureHttp] = useState(existing?.allow_insecure_http ?? false);
  const [saving, setSaving] = useState(false);

  const cleanSlug = existing ? slug.trim() : slugify(slug || displayName);
  const canSave = Boolean(displayName.trim() && cleanSlug && baseUrl.trim());

  const submit = async () => {
    if (!canSave) return;
    if (existing && existing.credential_count > 0 && !window.confirm(t("edit_custom_provider_confirm"))) {
      return;
    }
    setSaving(true);
    try {
      const input = {
        workspace_id: workspaceId,
        id: `custom:${cleanSlug}`,
        display_name: displayName.trim(),
        base_url: baseUrl.trim(),
        auth_kind: authKind,
        auth_header: authKind === "header" ? authHeader.trim() : null,
        validation_path: validationPath.trim(),
        docs_url: docsUrl.trim() || null,
        allow_private_network: allowPrivate,
        allow_insecure_http: allowInsecureHttp,
      };
      if (existing) {
        await api.customProfileUpdate(input);
      } else {
        await api.customProfileCreate(input);
      }
      await props.onSaved();
    } catch (e) {
      props.fail(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{existing ? t("edit_custom_provider") : t("add_custom_provider")}</h2>
          <button className="btn btn-ghost btn-sm" onClick={props.onClose}>
            {t("close")}
          </button>
        </div>

        <div className="field-row">
          <div className="field">
            <label htmlFor="cp-name">{t("custom_provider_name")}</label>
            <input
              id="cp-name"
              className="input"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              autoFocus
            />
          </div>
          <div className="field">
            <label htmlFor="cp-ws">{t("custom_provider_workspace")}</label>
            <select
              id="cp-ws"
              className="select"
              value={workspaceId}
              onChange={(e) => setWorkspaceId(e.target.value)}
              disabled={Boolean(existing)}
            >
              {props.workspaces.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="field">
          <label htmlFor="cp-id">{t("custom_provider_id")}</label>
          <input
            id="cp-id"
            className="input mono"
            value={slug}
            onChange={(e) => setSlug(existing ? e.target.value : slugify(e.target.value))}
            placeholder="my-gateway"
            disabled={Boolean(existing)}
            spellCheck={false}
            autoComplete="off"
          />
          <span className="field-help">
            custom:{cleanSlug || "…"} — {t("custom_provider_id_help")}
          </span>
          {displayName.trim() && !cleanSlug && (
            <p className="secure-error">{t("custom_provider_id_required")}</p>
          )}
        </div>

        <div className="field">
          <label htmlFor="cp-url">{t("base_url")}</label>
          <input
            id="cp-url"
            className="input mono"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="https://api.example.com"
            spellCheck={false}
            autoComplete="off"
          />
        </div>

        <div className="field-row">
          <div className="field">
            <label htmlFor="cp-auth">{t("auth_scheme")}</label>
            <select
              id="cp-auth"
              className="select"
              value={authKind}
              onChange={(e) => setAuthKind(e.target.value === "header" ? "header" : "bearer")}
            >
              <option value="bearer">{t("auth_bearer")}</option>
              <option value="header">{t("auth_header")}</option>
            </select>
          </div>
          {authKind === "header" && (
            <div className="field">
              <label htmlFor="cp-header">{t("auth_header_name")}</label>
              <input
                id="cp-header"
                className="input mono"
                value={authHeader}
                onChange={(e) => setAuthHeader(e.target.value)}
                placeholder="x-api-key"
                spellCheck={false}
                autoComplete="off"
              />
            </div>
          )}
        </div>

        <div className="field-row">
          <div className="field">
            <label htmlFor="cp-path">{t("validation_path")}</label>
            <input
              id="cp-path"
              className="input mono"
              value={validationPath}
              onChange={(e) => setValidationPath(e.target.value)}
              placeholder="/v1/models"
              spellCheck={false}
              autoComplete="off"
            />
          </div>
          <div className="field">
            <label htmlFor="cp-docs">{t("docs_url")}</label>
            <input
              id="cp-docs"
              className="input mono"
              value={docsUrl}
              onChange={(e) => setDocsUrl(e.target.value)}
              spellCheck={false}
              autoComplete="off"
            />
          </div>
        </div>

        <div className="field">
          <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <input
              type="checkbox"
              checked={allowPrivate}
              onChange={(e) => setAllowPrivate(e.target.checked)}
            />
            {t("allow_private_network")}
          </label>
          <span className="field-help">{t("allow_private_network_help")}</span>
        </div>

        <div className="field">
          <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <input
              type="checkbox"
              checked={allowInsecureHttp}
              onChange={(e) => setAllowInsecureHttp(e.target.checked)}
            />
            {t("allow_insecure_http")}
          </label>
          <span className="field-help">{t("allow_insecure_http_help")}</span>
        </div>

        <div className="modal-actions">
          <button className="btn" onClick={props.onClose}>
            {t("cancel")}
          </button>
          <button className="btn btn-primary" onClick={submit} disabled={saving || !canSave}>
            {t("save")}
          </button>
        </div>
      </div>
    </div>
  );
}

function RestoreModal(props: {
  t: (k: StringKey) => string;
  suggestedTarget: string;
  canBrowse: boolean;
  onClose: () => void;
  onRestored: (info: VaultInfo) => Promise<void>;
  fail: (e: unknown) => void;
}) {
  const [backupPath, setBackupPath] = useState("");
  const [target, setTarget] = useState(props.suggestedTarget);
  const [passphrase, setPassphrase] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setError(null);
    if (password !== confirm) {
      setError(props.t("mismatch"));
      return;
    }
    setBusy(true);
    try {
      const info = await api.backupRestore(backupPath, target, passphrase, password);
      props.onRestored(info);
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setBusy(false);
      setPassphrase("");
      setPassword("");
      setConfirm("");
    }
  };

  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{props.t("restore_from_backup")}</h2>
          <button className="btn btn-ghost btn-sm" onClick={props.onClose}>
            {props.t("close")}
          </button>
        </div>
        <p className="note">{props.t("restore_warning")}</p>

        <div className="field">
          <label htmlFor="rs-backup">{props.t("backup_file")}</label>
          <div className="field-row">
            <input
              id="rs-backup"
              className="input mono"
              value={backupPath}
              onChange={(e) => setBackupPath(e.target.value)}
              placeholder="/path/to/apiwall-backup.apiwallbackup"
              spellCheck={false}
              autoComplete="off"
            />
            {props.canBrowse && (
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const picked = await api.pickOpenPath("backup");
                    if (picked) setBackupPath(picked);
                  } catch (e) {
                    props.fail(e);
                  }
                }}
              >
                {props.t("browse")}
              </button>
            )}
          </div>
        </div>
        <div className="field">
          <label htmlFor="rs-target">{props.t("new_vault_location")}</label>
          <div className="field-row">
            <input
              id="rs-target"
              className="input mono"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              spellCheck={false}
              autoComplete="off"
            />
            {props.canBrowse && (
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const picked = await api.pickSavePath("vault", "restored.apiwall.vault.db");
                    if (picked) setTarget(picked);
                  } catch (e) {
                    props.fail(e);
                  }
                }}
              >
                {props.t("choose_location")}
              </button>
            )}
          </div>
        </div>
        <div className="field">
          <label htmlFor="rs-pass">{props.t("restore_passphrase")}</label>
          <PasswordInput
            id="rs-pass"
            className="input"
            showLabel={props.t("show_password")}
            hideLabel={props.t("hide_password")}
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <div className="field-row">
          <div className="field">
            <label htmlFor="rs-new">{props.t("new_password")}</label>
            <PasswordInput
              id="rs-new"
              className="input"
              showLabel={props.t("show_password")}
              hideLabel={props.t("hide_password")}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="new-password"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="rs-confirm">{props.t("confirm_password")}</label>
            <PasswordInput
              id="rs-confirm"
              className="input"
              showLabel={props.t("show_password")}
              hideLabel={props.t("hide_password")}
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
              spellCheck={false}
            />
          </div>
        </div>

        {error && <p className="secure-error">{error}</p>}

        <div className="modal-actions">
          <button className="btn" onClick={props.onClose}>
            {props.t("cancel")}
          </button>
          <button
            className="btn btn-primary"
            onClick={run}
            disabled={busy || !backupPath || !target || !passphrase || !password}
          >
            {props.t("restore")}
          </button>
        </div>
      </div>
    </div>
  );
}

function WorkspaceModal(props: {
  t: (k: StringKey) => string;
  onClose: () => void;
  onSaved: () => Promise<void>;
  fail: (e: unknown) => void;
}) {
  const [name, setName] = useState("");
  const submit = async () => {
    if (!name.trim()) return;
    try {
      await api.workspaceCreate(name);
      await props.onSaved();
    } catch (e) {
      props.fail(e);
    }
  };
  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{props.t("new_workspace")}</h2>
          <button className="btn btn-ghost btn-sm" onClick={props.onClose}>
            {props.t("close")}
          </button>
        </div>
        <div className="field">
          <label htmlFor="wm-name">{props.t("workspace_name")}</label>
          <input id="wm-name" className="input" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
        </div>
        <div className="modal-actions">
          <button className="btn" onClick={props.onClose}>
            {props.t("cancel")}
          </button>
          <button className="btn btn-primary" onClick={submit} disabled={!name.trim()}>
            {props.t("save")}
          </button>
        </div>
      </div>
    </div>
  );
}

function BackupModal(props: {
  t: (k: StringKey) => string;
  env: Environment;
  onClose: () => void;
  notify: (text: string) => void;
  fail: (e: unknown) => void;
}) {
  const [path, setPath] = useState(defaultBackupPath(props.env.default_vault_path));
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async () => {
    setBusy(true);
    try {
      const summary = await api.backupCreate(path, passphrase);
      props.notify(`${summary.credentials} → ${summary.path} (${summary.bytes} B)`);
      props.onClose();
    } catch (e) {
      props.fail(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{props.t("backup_create")}</h2>
          <button className="btn btn-ghost btn-sm" onClick={props.onClose}>
            {props.t("close")}
          </button>
        </div>
        <div className="field">
          <label htmlFor="bm-path">{props.t("backup_path")}</label>
          <div className="field-row">
            <input id="bm-path" className="input mono" value={path} onChange={(e) => setPath(e.target.value)} />
            {!props.env.mobile && (
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const picked = await api.pickSavePath(
                      "backup",
                      fileNameOf(path) || "apiwall-backup.apiwallbackup",
                    );
                    if (picked) setPath(picked);
                  } catch (e) {
                    props.fail(e);
                  }
                }}
              >
                {props.t("choose_location")}
              </button>
            )}
          </div>
        </div>
        <div className="field">
          <label htmlFor="bm-pass">{props.t("backup_passphrase")}</label>
          <PasswordInput
            id="bm-pass"
            className="input"
            showLabel={props.t("show_password")}
            hideLabel={props.t("hide_password")}
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            autoComplete="new-password"
            spellCheck={false}
          />
          <span className="field-help">{props.t("backup_passphrase_help")}</span>
        </div>
        <div className="modal-actions">
          <button className="btn" onClick={props.onClose}>
            {props.t("cancel")}
          </button>
          <button className="btn btn-primary" onClick={run} disabled={busy || passphrase.length < 8}>
            {props.t("backup_create")}
          </button>
        </div>
      </div>
    </div>
  );
}

function ImportModal(props: {
  t: (k: StringKey) => string;
  workspaces: WorkspaceView[];
  defaultWorkspace: string | null;
  canBrowse: boolean;
  onClose: () => void;
  onImported: () => Promise<void>;
  notify: (text: string) => void;
  fail: (e: unknown) => void;
}) {
  const [path, setPath] = useState("");
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [workspaceId, setWorkspaceId] = useState(props.defaultWorkspace ?? props.workspaces[0]?.id ?? "");
  const [busy, setBusy] = useState(false);

  const doPreview = async () => {
    setBusy(true);
    try {
      setPreview(await api.importPreview(path));
    } catch (e) {
      props.fail(e);
    } finally {
      setBusy(false);
    }
  };

  const doImport = async () => {
    setBusy(true);
    try {
      const applied = await api.importApply(path, workspaceId);
      props.notify(`${props.t("imported")}: ${applied.imported} · ${props.t("skipped")}: ${applied.skipped}`);
      await props.onImported();
    } catch (e) {
      props.fail(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className="modal" role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{props.t("import_title")}</h2>
          <button className="btn btn-ghost btn-sm" onClick={props.onClose}>
            {props.t("close")}
          </button>
        </div>
        <div className="field">
          <label htmlFor="im-path">{props.t("import_file")}</label>
          <div className="field-row">
            <input id="im-path" className="input mono" value={path} onChange={(e) => setPath(e.target.value)} placeholder="/path/to/.env" />
            {props.canBrowse && (
              <button
                className="btn"
                type="button"
                onClick={async () => {
                  try {
                    const picked = await api.pickOpenPath("import");
                    if (picked) setPath(picked);
                  } catch (e) {
                    props.fail(e);
                  }
                }}
              >
                {props.t("browse")}
              </button>
            )}
            <button className="btn" onClick={doPreview} disabled={busy || !path}>
              {props.t("import_preview")}
            </button>
          </div>
          <span className="field-help">.env, .csv, .json</span>
        </div>

        {preview && (
          <>
            <p className="note">{props.t("import_preview_note")}</p>
            <table className="table">
              <thead>
                <tr>
                  <th>{props.t("label")}</th>
                  <th>{props.t("provider")}</th>
                  <th>{props.t("fields")}</th>
                </tr>
              </thead>
              <tbody>
                {preview.items.map((item, i) => (
                  <tr key={i}>
                    <td>{item.label}</td>
                    <td>{item.provider_hint ?? "—"}</td>
                    <td className="mono note">
                      {item.fields.map((f) => `${f.name}: ${f.masked} (${f.length})`).join(", ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="field" style={{ marginTop: 14 }}>
              <label htmlFor="im-ws">{props.t("workspaces")}</label>
              <select id="im-ws" className="select" value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)}>
                {props.workspaces.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.name}
                  </option>
                ))}
              </select>
            </div>
          </>
        )}

        <div className="modal-actions">
          <button className="btn" onClick={props.onClose}>
            {props.t("cancel")}
          </button>
          <button className="btn btn-primary" onClick={doImport} disabled={busy || !preview || preview.items.length === 0}>
            {props.t("import_apply")}
          </button>
        </div>
      </div>
    </div>
  );
}

function AuditPanel(props: {
  t: (k: StringKey) => string;
  lang: Lang;
  notify: (text: string) => void;
  fail: (e: unknown) => void;
}) {
  const [events, setEvents] = useState<AuditView[]>([]);
  const [verification, setVerification] = useState<AuditVerifyView | null>(null);

  const [tick, setTick] = useState(0);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [list, verify] = await Promise.all([api.auditList(200), api.auditVerify()]);
        if (!cancelled) {
          setEvents(list);
          setVerification(verify);
        }
      } catch (e) {
        if (!cancelled) props.fail(e);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [tick]);

  const load = () => setTick((n) => n + 1);

  const exportCheckpoint = async () => {
    try {
      const json = await api.auditCheckpoint();
      await navigator.clipboard.writeText(json);
      props.notify("checkpoint copied to the clipboard");
    } catch (e) {
      props.fail(e);
    }
  };

  return (
    <div className="list">
      <h2 style={{ fontSize: 17, marginTop: 8 }}>{props.t("audit")}</h2>
      {verification && (
        <p
          className={`badge ${
            verification.status === "verified"
              ? "badge-ok"
              : verification.status === "tampered"
                ? "badge-danger"
                : "badge-warn"
          }`}
          style={{ marginBottom: 14 }}
        >
          {verification.status === "verified"
            ? props.t("audit_verified")
            : verification.status === "tampered"
              ? props.t("audit_tampered")
              : props.t("audit_truncated")}
          {" — "}
          {verification.detail}
        </p>
      )}
      <div className="detail-actions">
        <button className="btn btn-sm" onClick={load}>
          {props.t("audit_verify")}
        </button>
        <button className="btn btn-sm" onClick={exportCheckpoint}>
          {props.t("audit_checkpoint")}
        </button>
      </div>
      {events.length === 0 ? (
        <p className="note">{props.t("audit_empty")}</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>#</th>
              <th>{props.t("audit")}</th>
              <th>{props.t("status")}</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.seq}>
                <td className="mono note">{e.seq}</td>
                <td>
                  <div className="mono">{e.action}</div>
                  <div className="note">{formatTimestamp(props.lang, e.ts)}</div>
                </td>
                <td>
                  <span className={e.result === "ok" ? "badge badge-ok" : statusBadgeClass(e.result)}>
                    {e.result}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function SettingsPanel(props: {
  t: (k: StringKey) => string;
  settings: Settings;
  workspaces: WorkspaceView[];
  env: Environment;
  notify: (text: string) => void;
  fail: (e: unknown) => void;
  onSaved: (next: Settings) => void;
  onBackup: () => void;
  onChangePassword: () => void;
}) {
  const [draft, setDraft] = useState<Settings>(props.settings);
  const [saving, setSaving] = useState(false);

  const save = async () => {
    setSaving(true);
    try {
      const next = await api.settingsSet(draft);
      props.onSaved(next);
      props.notify(props.t("save"));
    } catch (e) {
      props.fail(e);
    } finally {
      setSaving(false);
    }
  };

  const set = <K extends keyof Settings>(key: K, value: Settings[K]) =>
    setDraft((prev) => ({ ...prev, [key]: value }));

  return (
    <div className="list">
      <div className="settings-bar">
        <h2 style={{ fontSize: 17, margin: 0 }}>{props.t("settings")}</h2>
        <button className="btn btn-primary btn-sm" onClick={save} disabled={saving}>
          {props.t("save")}
        </button>
      </div>

      <div className="field-row">
        <div className="field">
          <label htmlFor="st-lang">{props.t("language")}</label>
          <select id="st-lang" className="select" value={draft.language} onChange={(e) => set("language", e.target.value)}>
            <option value="en">English</option>
            <option value="fa">فارسی</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="st-theme">{props.t("theme")}</label>
          <select id="st-theme" className="select" value={draft.theme} onChange={(e) => set("theme", e.target.value)}>
            <option value="dark">{props.t("theme_dark")}</option>
            <option value="light">{props.t("theme_light")}</option>
          </select>
        </div>
      </div>

      <div className="field">
        <label htmlFor="st-reveal">{props.t("reveal_enabled")}</label>
        <select
          id="st-reveal"
          className="select"
          value={draft.reveal_enabled ? "on" : "off"}
          onChange={(e) => set("reveal_enabled", e.target.value === "on")}
        >
          <option value="on">on</option>
          <option value="off">off</option>
        </select>
        <span className="field-help">{props.t("reveal_enabled_help")}</span>
      </div>

      <div className="field">
        <label htmlFor="st-window">{props.t("reveal_window")}</label>
        <input
          id="st-window"
          className="input"
          type="number"
          min={0}
          max={3600}
          value={draft.reveal_window_seconds}
          onChange={(e) => set("reveal_window_seconds", Number(e.target.value))}
        />
        <span className="field-help">{props.t("reveal_window_help")}</span>
      </div>

      <div className="field">
        <label htmlFor="st-copy">{props.t("reauth_on_copy")}</label>
        <select
          id="st-copy"
          className="select"
          value={draft.require_reauth_on_copy ? "on" : "off"}
          onChange={(e) => set("require_reauth_on_copy", e.target.value === "on")}
        >
          <option value="off">off</option>
          <option value="on">on</option>
        </select>
      </div>

      <div className="field-row">
        <div className="field">
          <label htmlFor="st-lock">{props.t("auto_lock")}</label>
          <input
            id="st-lock"
            className="input"
            type="number"
            min={1}
            max={240}
            value={draft.auto_lock_minutes}
            onChange={(e) => set("auto_lock_minutes", Number(e.target.value))}
          />
        </div>
        <div className="field">
          <label htmlFor="st-exp">{props.t("expiry_warning")}</label>
          <input
            id="st-exp"
            className="input"
            type="number"
            min={0}
            max={365}
            value={draft.expiry_warning_days}
            onChange={(e) => set("expiry_warning_days", Number(e.target.value))}
          />
        </div>
      </div>

      <div className="field">
        <label htmlFor="st-offline">{props.t("offline_mode")}</label>
        <select
          id="st-offline"
          className="select"
          value={draft.offline_mode ? "on" : "off"}
          onChange={(e) => set("offline_mode", e.target.value === "on")}
        >
          <option value="off">off</option>
          <option value="on">on</option>
        </select>
        <span className="field-help">{props.t("offline_mode_help")}</span>
      </div>

      <div className="field">
        <label htmlFor="st-scheduler">{props.t("scheduler_enabled")}</label>
        <select
          id="st-scheduler"
          className="select"
          value={draft.scheduler_enabled ? "on" : "off"}
          onChange={(e) => set("scheduler_enabled", e.target.value === "on")}
        >
          <option value="off">off</option>
          <option value="on">on</option>
        </select>
        <span className="field-help">{props.t("scheduler_help")}</span>
      </div>

      {draft.scheduler_enabled && (
        <div className="field">
          <label htmlFor="st-scheduler-interval">{props.t("scheduler_interval")}</label>
          <input
            id="st-scheduler-interval"
            className="input"
            type="number"
            min={5}
            max={1440}
            value={draft.scheduler_interval_minutes}
            onChange={(e) => set("scheduler_interval_minutes", Number(e.target.value))}
          />
        </div>
      )}

      <div className="detail-actions">
        <button className="btn btn-sm" onClick={props.onBackup}>
          {props.t("backup")}
        </button>
        <button className="btn btn-sm" onClick={props.onChangePassword}>
          {props.t("change_password")}
        </button>
      </div>

      <p className="note" style={{ marginTop: 18 }}>
        {props.env.platform} · v{props.env.version} · {props.t("licence")}: GPL-3.0-or-later
      </p>
      <p className="note">
        Free software under the GNU General Public Licence, version 3 or later. See the
        LICENSE file in the project repository.
      </p>
    </div>
  );
}
