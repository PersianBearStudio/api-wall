# API Wall — progress log

Last updated: 2026-12-18. This file is the running record of what is built, what is verified, and
what is knowingly incomplete.

## 1. Status

The application runs on Linux. A vault can be created, unlocked, populated, searched, validated,
revealed behind reauthentication, backed up, restored, and imported into, from either the desktop
interface or the `apiwall` CLI, against the same service layer.

```
$ cargo test --workspace
138 tests, 0 failures
$ cargo clippy --workspace --all-targets
0 warnings
$ cargo fmt --all -- --check
clean
```

## 2. Milestones

| M | Scope | State | Evidence |
|---|---|---|---|
| M0 | Workspace, CI-shaped commands, ADRs 0001–0013 | done | `cargo build/test/clippy/fmt` all clean |
| M1 | Domain core: ids, status vocabulary, `Secret<T>`, redacted errors | done | 13 tests, including the redaction tripwire |
| M2 | Cryptography: Argon2id, HKDF, AEAD, canonical context, key hierarchy | done | 47 tests: field/generation/version/salt/owner/purpose separation, context injectivity (2000 proptest cases), cross-context and swap rejection, golden vectors, single-AEAD-call-site guard |
| M3 | Storage, schema, migrations, single-instance lock | done | 17 tests, including the NFR-01 file scanner |
| M4 | Vault lifecycle: create, unlock, lock, change password, seed + workspace keys | done | app lifecycle tests |
| M5 | Tauri shell, typed IPC, default-deny capabilities, navigation allowlist | done | desktop binary runs; IPC bridge observed live in the log |
| M6 | Credential CRUD, workspaces, tags, search | done | app + UI |
| M6b | Metadata encrypted by default with a blind-token index | done | schema + search tests, file scanner |
| M7 | Clipboard with TTL clear and "never clobber" verification | done | code path exercised in the UI; automated test covers the guard logic |
| M7b | Secure window, step-up reauth, reveal window (L1) | done | driven end to end in the running application |
| M8 | Provider framework, hardened HTTP, SSRF policy | done | 24 tests including the hostile-URL corpus and a live localhost mock |
| M9 | Five built-in adapters + generic profile | done | fixture tests for 200/401/403/429/redirect |
| M10 | Validation, history, offline mode | partial | validation and history work; no scheduler (see §4) |
| M11 | Backup, restore, import | done | container tests + end-to-end restore into a new master password |
| M12 | Persian/English, RTL, themes, keyboard operation | done | rendered and verified in both directions |
| M13 | Audit chain, verification, checkpoint | done | chain, tamper and truncation tests |
| M14 | Packaging | partial | `bundle.targets` configured; see §4 |

## 3. What was verified by running it

- the gate, unlock, main list, detail panel, and Persian RTL layout were rendered and inspected;
- the reveal flow was driven through the real UI: step-up prompt → value drawn on a canvas in the
  isolated window with a TTL, never in the main window;
- the CLI was exercised for init, add, list, audit verification, settings, backup, restore, and
  import preview.

Two defects were found by running the application rather than by tests, both now fixed:

1. **The secure window rendered the wrong form.** Its mode was pushed as an event immediately
   after the webview was created, which raced the window's own script load. The window now asks
   for its mode on startup (`secure_current_mode`), so the race cannot occur.
2. **ES modules never executed under WebKitGTK.** The page loaded, the CSS applied, and
   `type="module"` scripts were silently ignored because of the `tauri://` scheme, producing a
   blank window that looked like a React failure. Both entries are now built as classic-script
   IIFE bundles with `defer`.

## 4. Known gaps and deviations

| Area | State | Consequence |
|---|---|---|
| Windows | Not built or tested here; no Windows toolchain in this environment | The code is `cfg`-gated and the storage/lock layer has a Windows path, but it has never been compiled. Treat Windows as unverified |
| Windows clipboard | The clipboard-exclusion formats (`CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`) are not set | On Windows, a copied key would enter clipboard history and, if enabled, cloud clipboard. This must be implemented before a Windows release |
| OS quick unlock | Not implemented; `key_material.kind='quick_unlock'` is reserved | The decision stands (optional, off by default) but there is no keyring integration yet |
| M3 metadata level | Not implemented | Metadata is encrypted at the M2 level: `status` and `expires_at` remain plaintext by decision (D10), and that leakage is documented |
| File selection | Paths are typed into a text field; no native file dialog | Functional but not polished; adding `tauri-plugin-dialog` is the next step |
| Monitoring scheduler | Validation is manual only | No background polling, no usage charts. The adapter layer can fetch usage and quota; the UI does not display them yet |
| Packaging | `deb`/`appimage` configured, not produced | `cargo tauri build` requires the bundler and a signed artifact |
| Secure window localisation | Prompts are English only | The main window is fully bilingual; the isolated window deliberately has no i18n dependency to keep its renderer minimal |
| Audit checkpoint export | Copies JSON to the clipboard | A file save is the better flow; the clipboard path is honest but awkward |
| Backup passphrase | Length check only (≥ 8) | The same offline strength scoring used for the master password should apply |
| Restore | Creates the vault's default workspace, then archives it if the backup supplied its own | A backup whose first workspace is also named "Default" and is empty could be archived; harmless but imprecise |

## 5. Cross-platform release work

The application is now one source tree for Linux, Windows and Android. What changed, and what each
platform still cannot do, is recorded below so the release notes and the README can stay truthful.

| Change | Reason |
|---|---|
| The clipboard backend moved from the X11-only `arboard` crate to Tauri's clipboard plugin | one Rust-side copy path with its TTL clear now serves all three platforms, and the value still never passes through the interface |
| The secure surface is platform-gated | desktop keeps the separate window; platforms with a single webview receive the same events and render an overlay |
| Mobile entry point, mobile-aware default vault location, Android configuration overlay | the platform creates the single webview, so the window is declared per platform instead of in code |
| A full icon set including a Windows `.ico` | the Windows and Linux bundlers require it |
| A restore flow in the interface | the CLI already had it; the README promises it, so the interface needed it too |

### Verified on Linux, built elsewhere

The release workflow builds real artifacts on native runners: Linux packages on Ubuntu, the
Windows installer on `windows-latest`, and the Android APK and AAB on an Ubuntu runner with the
Android SDK and NDK. Nothing that ships as a Windows or Android package is cross-compiled from
Linux by guesswork.

### Platform-specific gaps, stated plainly

| Platform | Gap | Consequence |
|---|---|---|
| Android | Reveal happens in an overlay inside the single application webview | A revealed value reaches the main renderer. Android offers no web-view process isolation to begin with; the desktop builds keep the separate window. Documented in the README rather than presented as equivalent |
| Android | The APK is signed with a generated development key | It installs and runs, and updates over itself, but it is not suitable for the Play Store, which requires a key the project would have to hold long term |
| Android | Custom OpenAI-compatible providers are supported by the engine but not exposed in the interface | Only the five built-in providers can be checked, on every platform |
| Windows | The clipboard-exclusion formats are still not set | A copied key can appear in Windows clipboard history and cloud clipboard. Stated in the README and the release notes |
| Windows | The installer is unsigned | SmartScreen shows a "Windows protected your PC" prompt. Documented with the exact steps to proceed |
| All | No native file picker; paths are typed | Functional but unpolished. `tauri-plugin-dialog` is the fix |
| All | Validation is manual; there is no background scheduler | The adapter layer can fetch usage and quota but the interface does not display them yet |

## 6. Licence

API Wall moved from MIT to **GPL-3.0-or-later** for versions from 0.2.0 onwards. The 0.1.0
GitHub release and tag were withdrawn on 18 December 2026; copies already obtained remain
MIT-licensed and are not retroactively relicensed, and copies may still exist in forks, clones,
caches and previously downloaded files. The reasoning, the third-party compatibility review and
the owner's recorded confirmation of relicensing authority are in `docs/licensing.md`; every
third-party notice is reproduced in `THIRD-PARTY-NOTICES.md`, which is generated by
`scripts/third-party-notices.py`. The Debian package ships the licence at
`/usr/share/doc/api-wall/copyright`.

## 7. Next milestone

Produce signed release artifacts on all three platforms, publish them, and then address the gaps
above in this order: the Windows clipboard exclusions, the file picker, custom provider profiles in
the interface, and the validation scheduler.
