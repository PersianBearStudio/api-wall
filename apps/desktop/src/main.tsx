import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { installBootGuard } from "./boot-guard";
import "./styles.css";

installBootGuard();

createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
