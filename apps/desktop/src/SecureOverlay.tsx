// The secure surface for platforms with a single webview.
//
// On desktop the same password flows happen in a separate window whose renderer never shares a
// context with the application. Mobile platforms support only one webview, so password entry is
// rendered here instead. Reveal is disabled on mobile: there is no second trust domain for a
// revealed value, so the main renderer never receives one.

import { useEffect, useRef, useState } from "react";
import { api } from "./api";
import PasswordInput from "./PasswordInput";
import { translate, type Lang, type StringKey } from "./i18n";

type Mode = "unlock" | "create" | "stepup" | "change_password";

interface Props {
  mode: Mode;
  label: string | null;
  lang: Lang;
  /** Needed by the create flow, which cannot open a file browser on a single-webview platform. */
  vaultPath: string;
  onClose: () => void;
  onStateChanged: () => void;
}

export default function SecureOverlay({
  mode,
  label,
  lang,
  vaultPath,
  onClose,
  onStateChanged,
}: Props) {
  const t = (key: StringKey) => translate(lang, key);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [strength, setStrength] = useState<string | null>(null);
  const currentRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    currentRef.current?.focus();
  }, [mode]);

  useEffect(() => {
    if (mode !== "create" && mode !== "change_password") return;
    if (!next) {
      setStrength(null);
      return;
    }
    let cancelled = false;
    api
      .passwordStrength(next)
      .then((s) => {
        if (!cancelled) setStrength(s);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [next, mode]);

  const titles: Record<Mode, string> = {
    unlock: t("unlock"),
    create: t("create_vault"),
    stepup: t("auth_required"),
    change_password: t("change_password"),
  };

  const strengthClass =
    strength === "strong" ? 4 : strength === "acceptable" ? 3 : strength === "weak" ? 2 : 1;

  const submit = async () => {
    setError(null);
    setBusy(true);
    try {
      // Creating a vault has no "current" password, so only the new password pair is used and
      // the confirmation is actually compared.
      if (mode === "create") {
        if (!next || next !== confirm) {
          throw new Error(t("mismatch"));
        }
        const outcome = await api.secureSubmit("create", next, vaultPath);
        onStateChanged();
        if (!outcome.revealed) {
          onClose();
        }
        return;
      }
      if (mode === "change_password") {
        if (!next || next !== confirm) {
          throw new Error(t("mismatch"));
        }
        await api.secureChangePassword(current, next);
        onStateChanged();
        onClose();
        return;
      }
      const outcome = await api.secureSubmit(mode, current, null);
      onStateChanged();
      if (!outcome.revealed) {
        onClose();
      }
    } catch (e) {
      setError(typeof e === "string" ? e : String(e));
    } finally {
      setCurrent("");
      setNext("");
      setConfirm("");
      setBusy(false);
    }
  };

  return (
    <div className="backdrop" role="dialog" aria-modal="true">
      <div className="modal secure-card">
        <div className="modal-head">
          <h2 className="secure-title">{titles[mode]}</h2>
        </div>
        <p className="secure-sub">
          {mode === "stepup" && label
            ? `${t("reveal")}: ${label}`
            : mode === "create"
              ? t("password_hint")
              : t("unlock_prompt")}
        </p>

        {mode !== "create" && (
          <div className="field">
            <label htmlFor="ov-current">
              {mode === "change_password" ? t("current_password") : t("master_password")}
            </label>
            <PasswordInput
              id="ov-current"
              inputRef={currentRef}
              className="input"
              showLabel={t("show_password")}
              hideLabel={t("hide_password")}
              value={current}
              onChange={(e) => setCurrent(e.target.value)}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
        )}

        {(mode === "create" || mode === "change_password") && (
          <>
            <div className="field">
              <label htmlFor="ov-next">
                {mode === "create" ? t("master_password") : t("new_password")}
              </label>
              <PasswordInput
                id="ov-next"
                className="input"
                showLabel={t("show_password")}
                hideLabel={t("hide_password")}
                value={next}
                onChange={(e) => setNext(e.target.value)}
                autoComplete="new-password"
                spellCheck={false}
              />
              {strength && (
                <>
                  <div className={`strength-bar strength-${strengthClass}`}>
                    <span />
                    <span />
                    <span />
                    <span />
                  </div>
                  <span className="field-help">
                    {t("strength")}: {strength}
                  </span>
                </>
              )}
            </div>
            <div className="field">
              <label htmlFor="ov-confirm">{t("confirm_password")}</label>
              <PasswordInput
                id="ov-confirm"
                className="input"
                showLabel={t("show_password")}
                hideLabel={t("hide_password")}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                autoComplete="new-password"
                spellCheck={false}
              />
            </div>
          </>
        )}

        {error && <p className="secure-error">{error}</p>}

        <div className="modal-actions">
          <button className="btn" onClick={onClose} disabled={busy}>
            {t("cancel")}
          </button>
          <button
            className="btn btn-primary"
            onClick={submit}
            disabled={busy || (mode === "create" ? !next : !current)}
          >
            {t("continue")}
          </button>
        </div>
      </div>
    </div>
  );
}
