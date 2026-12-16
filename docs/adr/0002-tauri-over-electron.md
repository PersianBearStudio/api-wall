**Status:** Accepted

# ADR-0002: Tauri 2 over Electron, WebView divergence accepted

## Context
We need a Rust core with real OS integration and a modern UI. Tauri 2 inherits the platform WebView
(WebKitGTK on Linux, WebView2 on Windows), so rendering and CSS differ between targets. Electron
would provide one engine at the cost of a Node runtime inside the trusted path and a much larger
attack surface.

## Decision
Use Tauri 2. Accept WebView divergence as a first-class engineering cost: CI runs the frontend tests
on both platforms from the first milestone, and all styling uses CSS logical properties so RTL and
layout mirroring are a stylesheet concern rather than a component rewrite.

## Consequences
Forces us to test on both platforms early rather than late. Tauri's capability ACL gives
default-deny command exposure, which is a genuine security feature we rely on. We cannot assume
pixel-identical rendering.

## Alternatives
Electron (one engine, huge footprint, Node in the trusted path). Native GTK or Qt (strongest
security posture, multiplies UI work and makes RTL and i18n far harder).
