import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// WebKitGTK does not execute ES module scripts served from the custom `tauri://` scheme: the
// page loads, classic scripts run, and `type="module"` is silently ignored. The symptom is a
// blank window, which is easy to misdiagnose as a React problem. So both entries are built as
// single classic-script bundles (IIFE), and the HTML is rewritten to match.
const asClassicScript: Plugin = {
  name: "apiwall-classic-script",
  enforce: "post",
  transformIndexHtml(html) {
    return html
      .replace(/<script type="module"([^>]*)><\/script>/g, "<script defer$1></script>")
      .replace(/<link rel="modulepreload"[^>]*>/g, "")
      .replace(/ crossorigin/g, "");
  },
};

const target = process.env.APIWALL_BUILD_TARGET ?? "main";
const entry = target === "secure" ? "secure.html" : "index.html";

export default defineConfig({
  plugins: [react(), asClassicScript],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: {
    target: "es2020",
    sourcemap: false,
    // A second pass must not delete the first pass's output.
    emptyOutDir: target !== "secure",
    modulePreload: false,
    cssCodeSplit: false,
    rollupOptions: {
      input: entry,
      output: {
        format: "iife",
        inlineDynamicImports: true,
        entryFileNames: target === "secure" ? "assets/secure.js" : "assets/main.js",
        assetFileNames: target === "secure" ? "assets/secure[extname]" : "assets/main[extname]",
      },
    },
  },
});
