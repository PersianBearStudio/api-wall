// The isolated secure window.
//
// Deliberately not React, and it imports nothing beyond the Tauri API: the smaller this
// renderer is, the smaller the surface that ever touches a master password or a revealed
// value. The revealed value is painted onto a canvas rather than placed in a DOM text node, so
// it is not selectable, not findable, and not exposed to the accessibility tree.
//
// What this does not do: it does not remove the value from this renderer's memory. That is why
// the window is hidden on blur, the value is dropped after a short TTL, and the whole approach
// is documented as containment rather than as a guarantee (ADR-0008).

import "../styles.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Mode = "unlock" | "create" | "stepup" | "change_password";

interface ModePayload {
  mode: Mode;
  label: string | null;
}

interface RevealPayload {
  value: string;
  expires_at: number;
}

const root = document.getElementById("secure-root") as HTMLElement;
let currentMode: Mode = "unlock";
let revealTimer: number | undefined;
let secretOnScreen: string | null = null;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> = {},
  children: (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  Object.assign(node, props);
  for (const child of children) {
    node.append(child);
  }
  return node;
}

function clearSecret(): void {
  secretOnScreen = null;
  const canvas = document.getElementById("reveal-canvas") as HTMLCanvasElement | null;
  if (canvas) {
    const ctx = canvas.getContext("2d");
    ctx?.clearRect(0, 0, canvas.width, canvas.height);
  }
  if (revealTimer) {
    window.clearTimeout(revealTimer);
    revealTimer = undefined;
  }
}

function passwordField(id: string, label: string, autofocus = false): HTMLElement {
  const input = el("input", {
    id,
    type: "password",
    className: "input",
    autocomplete: "off",
    spellcheck: false,
  });
  input.setAttribute("autocapitalize", "off");
  input.setAttribute("autocorrect", "off");
  input.setAttribute("data-1p-ignore", "true");
  if (autofocus) {
    window.setTimeout(() => input.focus(), 30);
  }
  const toggle = el("button", {
    type: "button",
    className: "password-toggle",
    textContent: "Show",
  });
  toggle.setAttribute("aria-label", "Show password");
  toggle.addEventListener("click", () => {
    const visible = input.type === "password";
    input.type = visible ? "text" : "password";
    toggle.textContent = visible ? "Hide" : "Show";
    toggle.setAttribute("aria-label", visible ? "Hide password" : "Show password");
    input.focus();
  });
  return el("div", { className: "field" }, [
    el("label", { htmlFor: id, textContent: label }),
    el("div", { className: "password-field" }, [input, toggle]),
  ]);
}

function renderForm(label: string | null): void {
  root.replaceChildren();
  const card = el("div", { className: "card secure-card" });
  const titles: Record<Mode, string> = {
    unlock: "Unlock the vault",
    create: "Create the vault",
    stepup: "Confirm it is you",
    change_password: "Change the master password",
  };
  card.append(el("h1", { className: "secure-title", textContent: titles[currentMode] }));

  const isCreate = currentMode === "create";
  const isChange = currentMode === "change_password";

  if (currentMode === "stepup") {
    card.append(
      el("p", {
        className: "secure-sub",
        textContent: label
          ? `Re-authenticate to reveal ${label}. The value appears here, in this window only.`
          : "Re-authenticate to continue.",
      }),
    );
  } else if (isCreate) {
    card.append(
      el("p", {
        className: "secure-sub",
        textContent:
          "Choose a master password. It is never stored and never leaves this machine, and there is no recovery if it is lost.",
      }),
    );
  } else if (isChange) {
    card.append(
      el("p", { className: "secure-sub", textContent: "Enter the current password, then the new one." }),
    );
  } else {
    card.append(el("p", { className: "secure-sub", textContent: "Your master password unlocks the vault." }));
  }

  // Which fields exist depends on the mode. Creating a vault has no "current" password, so
  // showing one would be a lie, and the confirmation must actually be compared.
  if (!isCreate) {
    card.append(
      passwordField(
        "pw-current",
        isChange ? "Current master password" : "Master password",
        true,
      ),
    );
  } else {
    card.append(passwordField("pw-next", "Master password", true));
  }

  if (isCreate || isChange) {
    if (isChange) card.append(passwordField("pw-next", "New master password"));
    card.append(passwordField("pw-confirm", isCreate ? "Confirm master password" : "Confirm new master password"));

    const bar = el("div", { className: "strength-bar" }, [
      el("span"),
      el("span"),
      el("span"),
      el("span"),
    ]);
    const hint = el("div", { className: "field-help", textContent: "" });
    card.append(bar, hint);
    const nextInput = card.querySelector<HTMLInputElement>("#pw-next");
    nextInput?.addEventListener("input", async () => {
      const value = nextInput.value;
      bar.className = "strength-bar";
      hint.textContent = "";
      if (!value) return;
      try {
        const strength = await invoke<string>("password_strength", { candidate: value });
        const level =
          strength === "strong" ? 4 : strength === "acceptable" ? 3 : strength === "weak" ? 2 : 1;
        bar.className = `strength-bar strength-${level}`;
        hint.textContent = `Strength: ${strength}`;
      } catch {
        /* scoring is advisory */
      }
    });
  }

  const error = el("p", { className: "secure-error", hidden: true, textContent: "" });
  const submit = el("button", { className: "btn btn-primary", textContent: "Continue" });
  const cancel = el("button", { className: "btn", textContent: "Cancel" });

  const read = (id: string): string =>
    (document.getElementById(id) as HTMLInputElement | null)?.value ?? "";

  const wipe = () => {
    for (const id of ["pw-current", "pw-next", "pw-confirm"]) {
      const field = document.getElementById(id) as HTMLInputElement | null;
      if (field) field.value = "";
    }
  };

  const doSubmit = async () => {
    error.hidden = true;
    submit.disabled = true;
    try {
      if (isCreate) {
        const next = read("pw-next");
        if (!next || next !== read("pw-confirm")) {
          throw new Error("The passwords do not match");
        }
        await invoke("secure_submit", { mode: "create", password: next, path: pendingPath });
        wipe();
        await invoke("secure_close");
        return;
      }

      if (isChange) {
        const next = read("pw-next");
        if (!next || next !== read("pw-confirm")) {
          throw new Error("The passwords do not match");
        }
        await invoke("secure_change_password", { current: read("pw-current"), next });
        wipe();
        await invoke("secure_close");
        return;
      }

      const outcome = await invoke<{ revealed: boolean; message: string }>("secure_submit", {
        mode: currentMode,
        password: read("pw-current"),
        path: null,
      });
      wipe();

      if (outcome.revealed) {
        // The reveal payload arrives over its own event; keep this window open to display it.
        return;
      }
      if (currentMode !== "stepup") {
        await invoke("secure_close");
      } else {
        error.hidden = false;
        error.className = "secure-error";
        error.textContent = outcome.message;
      }
    } catch (e) {
      error.hidden = false;
      error.className = "secure-error";
      error.textContent = typeof e === "string" ? e : String(e);
      submit.disabled = false;
    }
  };

  submit.addEventListener("click", doSubmit);
  cancel.addEventListener("click", () => {
    void invoke("secure_close");
  });
  card.addEventListener("keydown", (event) => {
    if ((event as KeyboardEvent).key === "Enter") {
      event.preventDefault();
      void doSubmit();
    }
  });

  card.append(el("div", { className: "modal-actions" }, [cancel, submit]));
  card.append(error);
  root.append(card);
}

/** The create flow needs a path; the main window passes it in the mode payload. */
let pendingPath: string | null = null;

function renderReveal(payload: RevealPayload): void {
  root.replaceChildren();
  secretOnScreen = payload.value;

  const card = el("div", { className: "card secure-card" });
  card.append(el("h1", { className: "secure-title", textContent: "Revealed value" }));
  card.append(
    el("p", {
      className: "secure-sub",
      textContent: "This value is shown only in this window, and only briefly.",
    }),
  );

  const canvas = el("canvas", { className: "secure-canvas", id: "reveal-canvas" });
  card.append(canvas);
  card.append(
    el("p", {
      className: "secure-warning",
      textContent:
        "Hidden when this window loses focus. It is drawn to a canvas rather than as text so it cannot be selected or found.",
    }),
  );
  card.append(
    el("p", {
      className: "field-help",
      textContent: `Hidden at ${new Date(payload.expires_at).toLocaleTimeString()}.`,
    }),
  );

  const close = el("button", { className: "btn", textContent: "Close" });
  close.addEventListener("click", () => {
    clearSecret();
    void invoke("secure_close");
  });
  card.append(el("div", { className: "modal-actions" }, [close]));
  root.append(card);

  // Paint after layout so the canvas has its real size.
  window.setTimeout(() => {
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(1, Math.floor(rect.width * dpr));
    canvas.height = Math.max(1, Math.floor(rect.height * dpr));
    ctx.scale(dpr, dpr);
    const style = getComputedStyle(document.documentElement);
    ctx.fillStyle = style.getPropertyValue("--text").trim() || "#e7ebf2";
    ctx.font = '13px ui-monospace, "JetBrains Mono", monospace';
    ctx.textBaseline = "middle";
    // Clip rather than wrap: a long value must not overflow the surface.
    ctx.fillText(payload.value, 14, rect.height / 2, rect.width - 28);
    if (ctx.measureText(payload.value).width > rect.width - 28) {
      ctx.fillText("…", rect.width - 22, rect.height / 2);
    }
  }, 0);

  const remaining = Math.max(1000, payload.expires_at - Date.now());
  revealTimer = window.setTimeout(() => {
    clearSecret();
    void invoke("secure_close");
  }, Math.min(remaining, 120_000));
}

window.addEventListener("blur", () => {
  if (secretOnScreen) {
    clearSecret();
    void invoke("secure_close");
  }
});

document.addEventListener("visibilitychange", () => {
  if (document.hidden && secretOnScreen) {
    clearSecret();
  }
});

void listen<ModePayload>("apiwall:secure-mode", (event) => {
  currentMode = event.payload.mode;
  // For the create flow the "label" field carries the vault path; for step-up it carries the
  // credential label that the prompt mentions. They are never needed at the same time.
  pendingPath = event.payload.mode === "create" ? event.payload.label : null;
  clearSecret();
  renderForm(event.payload.label);
});

void listen<RevealPayload>("apiwall:reveal", (event) => {
  renderReveal(event.payload);
});

// Pull the mode rather than waiting for a pushed event: the window can be created before its
// listener is registered, and a lost event leaves the wrong form on screen.
void (async () => {
  try {
    const payload = await invoke<ModePayload>("secure_current_mode");
    currentMode = payload.mode;
    pendingPath = payload.mode === "create" ? payload.label : null;
    renderForm(payload.label);
  } catch {
    renderForm(null);
  }
})();
