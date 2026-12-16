// Diagnostic aid that survives in release: if the bundle fails before React mounts, the error
// is surfaced in the window title (which is visible even when the page is blank) and in the
// console. Keeping it costs nothing and makes a blank window diagnosable in the field.

export function installBootGuard(): void {
  window.addEventListener("error", (event) => {
    const message = event.message || "unknown error";
    document.title = `API Wall — render error: ${message}`;
    console.error("render error", event.error ?? message);
  });
  window.addEventListener("unhandledrejection", (event) => {
    document.title = `API Wall — rejected: ${String(event.reason)}`;
    console.error("unhandled rejection", event.reason);
  });
}
