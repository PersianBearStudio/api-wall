import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// WebKitGTK does not execute ES module scripts served from the custom `tauri://` scheme: the
// page loads, classic scripts run, and `type="module"` is silently ignored. The symptom is a
// blank window, which is easy to misdiagnose as a React problem. So both entries are built as
// single classic-script bundles (IIFE), and the HTML is rewritten to match.
//
// `apply: "build"` keeps the rewrite out of the dev server, where Vite's own module pipeline
// must stay intact — rewriting there produces classic scripts that cannot load ES modules.
const asClassicScript: Plugin = {
  name: "apiwall-classic-script",
  enforce: "post",
  apply: "build",
  transformIndexHtml(html) {
    return html
      .replace(/<script type="module"([^>]*)><\/script>/g, "<script defer$1></script>")
      .replace(/<link rel="modulepreload"[^>]*>/g, "")
      .replace(/ crossorigin/g, "");
  },
};

// Two entries cannot share one IIFE bundle, so the build runs twice and the target is selected
// with Vite's own `--mode` flag. That keeps the script identical on cmd.exe, PowerShell and a
// POSIX shell, which `FOO=bar vite build` would not.
export default defineConfig(({ mode }) => {
  const target = mode === "secure" ? "secure" : "main";
  return {
    plugins: [react(), asClassicScript],
    clearScreen: false,
    server: { port: 1420, strictPort: true },
    build: {
      target: "es2020",
      sourcemap: false,
      // The second pass must not delete the first pass's output.
      emptyOutDir: target !== "secure",
      modulePreload: false,
      cssCodeSplit: false,
      rollupOptions: {
        input: target === "secure" ? "secure.html" : "index.html",
        output: {
          format: "iife",
          inlineDynamicImports: true,
          entryFileNames: target === "secure" ? "assets/secure.js" : "assets/main.js",
          assetFileNames: target === "secure" ? "assets/secure[extname]" : "assets/main[extname]",
        },
      },
    },
  };
});
