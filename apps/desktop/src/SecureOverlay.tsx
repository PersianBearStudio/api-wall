// The secure surface for platforms with a single webview.
//
// On desktop the same flows happen in a separate window whose renderer never shares a context
// with the application. Mobile platforms support only one webview, so the surface is rendered
// here instead, and a revealed value does reach this renderer. That is a real weakening, stated
// in the documentation, and it is why the value is still drawn to a canvas rather than placed in
// a DOM text node, still TTL-bound, and still hidden when the window or app loses focus.

import { useEffect, useRef, useState } from "react";
import { api } from "./api";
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
            <input
              id="ov-current"
              ref={currentRef}
              className="input"
              type="password"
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
              <input
                id="ov-next"
                className="input"
                type="password"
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
              <input
                id="ov-confirm"
                className="input"
                type="password"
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

/** The revealed value, drawn to a canvas for the same reason as on desktop. */
export function RevealOverlay({
  value,
  expiresAt,
  lang,
  onClose,
}: {
  value: string;
  expiresAt: number;
  lang: Lang;
  onClose: () => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const t = (key: StringKey) => translate(lang, key);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(1, Math.floor(rect.width * dpr));
    canvas.height = Math.max(1, Math.floor(rect.height * dpr));
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, rect.width, rect.height);
    ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue("--text").trim();
    ctx.font = '13px ui-monospace, "JetBrains Mono", monospace';
    ctx.textBaseline = "middle";
    ctx.fillText(value, 14, rect.height / 2, rect.width - 28);
  }, [value]);

  useEffect(() => {
    const remaining = Math.max(1000, expiresAt - Date.now());
    const timer = window.setTimeout(onClose, Math.min(remaining, 120_000));
    const hide = () => onClose();
    window.addEventListener("blur", hide);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("blur", hide);
    };
  }, [expiresAt, onClose]);

  return (
    <div className="backdrop" role="dialog" aria-modal="true">
      <div className="modal secure-card">
        <div className="modal-head">
          <h2 className="secure-title">{t("reveal")}</h2>
        </div>
        <p className="secure-sub">{t("reveal_warning")}</p>
        <canvas ref={canvasRef} className="secure-canvas" aria-hidden="true" />
        <div className="modal-actions">
          <button className="btn" onClick={onClose}>
            {t("close")}
          </button>
        </div>
      </div>
    </div>
  );
}
