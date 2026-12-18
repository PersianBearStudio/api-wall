import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { installBootGuard } from "./boot-guard";
import { maybeInstallDemo } from "./demo";
import "./styles.css";

installBootGuard();
// Dev-server-only demo backend for documentation screenshots; a no-op in release builds.
maybeInstallDemo();

createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
