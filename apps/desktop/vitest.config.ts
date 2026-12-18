import { defineConfig } from "vitest/config";

// Separate from the production Vite config: tests run in a plain node environment against the
// pure logic modules, with no Tauri runtime involved.
export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
  },
});
