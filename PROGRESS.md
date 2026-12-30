# API Wall — progress log

Last updated: 2026-12-30. This file is the running record of what is built, what is verified, and
what is knowingly incomplete.

## 1. Status

The application runs on Linux. A vault can be created, unlocked, populated, searched, validated,
revealed behind reauthentication, backed up, restored, and imported into, from either the desktop
interface or the `apiwall` CLI, against the same service layer.

```
$ cargo test --workspace
190 tests, 0 failures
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
| M10 | Validation, history, offline mode | done | manual and opt-in scheduled validation, history, offline mode; lifecycle tests cover due selection, opt-out and the scheduler audit actor |
| M11 | Backup, restore, import | done | container tests + end-to-end restore into a new master password |
| M12 | Persian/English, RTL, themes, keyboard operation | done | rendered and verified in both directions |
| M13 | Audit chain, verification, checkpoint | done | chain, tamper and truncation tests |
| M14 | Packaging | partial | `bundle.targets` configured; see §4 |
| M15 | User-defined OpenAI-compatible provider profiles in the interface: create/edit/delete per workspace, Bearer or custom header, stored private-network/HTTP opt-ins (badged and audited), backup/restore round trip | done | lifecycle tests cover CRUD, validation policy, workspace scoping, backup, and localhost validation |
| M16 | Native file picker for vault, backup/restore and import on desktop | done | Rust-side open/save commands with purpose filters and default extensions; unit tests cover filters and extensions; dialog not clicked through in a desktop session here |
| M17 | Opt-in background validation scheduler with per-credential opt-out and scheduler audit actor | done | lifecycle tests cover due selection, opt-out, offline skip and audit actor; the shell loop compiles and was not observed running in a desktop session here |
| M18 | UX fixes: sticky Settings save button, password visibility toggle on every password field, optional provider with offline auto-detection/manual entry/blank, dark-mode select styling, localized vault-lock dialog | done | frontend build, Rust tests; not clicked through in a desktop session here |
| M19 | Security fixes: mobile reveal removed (desktop-only); vault-lock errors name the holder and offer closing only another API Wall process, then still ask for the master password | done | unit and lifecycle tests; mobile/Windows builds verified only through the release workflow |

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
| Windows clipboard | Copied keys use the clipboard plugin's secret mode (`write_secret`), which sets `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` on Windows and the history hint on Linux/macOS | Verified to compile and by the plugin's platform implementation; a manual Windows desktop check of Win+V/cloud exclusion is still required before release |
| OS quick unlock | Not implemented; `key_material.kind='quick_unlock'` is reserved | The decision stands (optional, off by default) but there is no keyring integration yet |
| M3 metadata level | Not implemented | Metadata is encrypted at the M2 level: `status` and `expires_at` remain plaintext by decision (D10), and that leakage is documented |
| File selection | Desktop vault, backup/restore and import fields have native **Browse…**/**Choose…** buttons backed by Rust commands (`pick_open_path`, `pick_save_path`) with purpose filters and default extensions; mobile keeps the typed path | Verified by compilation and unit tests; the dialog was not clicked through in a desktop session here |
| Monitoring scheduler | Opt-in background validation runs while the vault is unlocked and the app is open, with a 5–1440 minute interval (default 60), off by default, skipped in offline mode, and per-credential opt-out | No OS-level daemon and no usage charts. The adapter layer can fetch usage and quota; the UI does not chart them yet |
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
| The secure surface is platform-gated | desktop keeps the separate window for passwords and reveal; platforms with a single webview receive password-entry events and render an overlay, while reveal is refused |
| Mobile entry point, mobile-aware default vault location, Android configuration overlay | the platform creates the single webview, so the window is declared per platform instead of in code |
| A full icon set including a Windows `.ico` | the Windows and Linux bundlers require it |
| A restore flow in the interface | the CLI already had it; the README promises it, so the interface needed it too |
| Rust-side native file dialogs for vault, backup/restore and import | removes path typing on desktop without widening the interface's default-deny capability surface |
| An opt-in background validation loop with per-credential opt-out | periodic checks are useful but must not run unasked, while locked, or in offline mode |

### Verified on Linux, built elsewhere

The release workflow builds real artifacts on native runners: Linux packages on Ubuntu, the
Windows installer on `windows-latest`, and the Android APK and AAB on an Ubuntu runner with the
Android SDK and NDK. Nothing that ships as a Windows or Android package is cross-compiled from
Linux by guesswork.

### Platform-specific gaps, stated plainly

| Platform | Gap | Consequence |
|---|---|---|
| Android | Reveal is disabled; password entry and password changes use the overlay inside the single application webview | No revealed value ever reaches the main renderer. Android offers no web-view process isolation to begin with; the desktop builds keep the separate window. Documented in the README rather than presented as equivalent |
| Android | The APK is signed with a generated development key | It installs and runs, and updates over itself, but it is not suitable for the Play Store, which requires a key the project would have to hold long term |
| Android | Custom OpenAI-compatible providers are exposed in the shared interface but have not been exercised on Android | Desktop is verified; Android packaging keeps the same UI but is unverified for this feature |
| Windows | Clipboard exclusions are set through the clipboard plugin's secret mode; not manually checked on a Windows desktop here | A copied key should stay out of Windows clipboard history and cloud sync; the exclusion behaviour is stated in the README as unverified on a Windows desktop |
| Windows | The installer is unsigned | SmartScreen shows a "Windows protected your PC" prompt. Documented with the exact steps to proceed |
| All | Native file picker is desktop-only; mobile paths are typed | The Rust commands return no path on Android/iOS so the typed field remains there; the desktop dialog was compiled and unit-tested, not clicked through in a desktop session here |
| All | Background validation is opt-in and runs only while the app is open and the vault is unlocked; mobile background behaviour is unverified | The adapter layer can fetch usage and quota but the interface does not chart them yet |
| All | The 0.3.1 interface changes (sticky Save, password eye, optional provider/auto-detect, dark selects, vault-lock dialog) compile and are covered by Rust tests where applicable | They were not clicked through in a desktop session in this environment; Windows and Android builds are checked by the release workflow |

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

Produce signed release artifacts on all three platforms, including a manual desktop check of the
Windows clipboard exclusions, the native file dialogs and the background scheduler, then publish
them. The remaining smaller gaps are the audit checkpoint save dialog and the backup passphrase
strength check listed in §4.
