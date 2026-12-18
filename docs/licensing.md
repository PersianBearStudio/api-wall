# Licensing

## Current licence

**API Wall is distributed under the GNU General Public License, version 3 or (at your option)
any later version.**

| | |
|---|---|
| SPDX identifier | `GPL-3.0-or-later` |
| Licence text | [`LICENSE`](../LICENSE) — the project's "or later" notice, followed by the complete GNU GPL version 3 text reproduced verbatim |
| Copyright | API Wall contributors, 2026 |

`GPL-3.0-or-later` grants the "or any later version" option. A recipient may comply with GPL
version 3, **or** with any later version published by the Free Software Foundation. The project
is offered under that SPDX identifier; it does not select a particular later version on the
recipient's behalf.

In practical terms, under this licence you may run API Wall for any purpose, study and modify it,
and redistribute it — provided that if you distribute it (or a modified version), you do so under
the same licence and make the corresponding source available. There is no warranty.

## Licence history

| Versions | Licence | SPDX | Status |
|---|---|---|---|
| 0.1.0 — released 16 December 2026; withdrawn from GitHub 18 December 2026 | MIT | `MIT` | Copies already obtained remain MIT. See below. |
| 0.2.0 and later | GNU GPL v3 or later | `GPL-3.0-or-later` | Current release |

### The 0.1.0 withdrawal is not retroactive relicensing

Version 0.1.0 (commit `07a0b14`) was published on 16 December 2026 under the MIT licence. On
18 December 2026 the repository owner withdrew the `v0.1.0` GitHub Release and its assets and
deleted the `v0.1.0` tag from GitHub. Relicensing is not retroactive, and withdrawing the release
does not revoke the MIT permission attached to copies that were already obtained:

- Anyone who obtained 0.1.0 holds it under the MIT licence, and may continue to use, modify and
  distribute **that copy** under MIT terms.
- API Wall does not claim that previously distributed MIT-licensed copies have become
  GPL-licensed.
- The withdrawal removes the GitHub Release and tag from public access through this repository.
  It does not establish that all copies have disappeared: forks, clones, caches and previously
  downloaded files may still exist, and those copies remain MIT-licensed.
- Code introduced from 0.2.0 onwards is **not** offered under MIT. It is GPL-3.0-or-later, and
  the MIT permission applies only to the 0.1.0 snapshot (and to any code that is unchanged from
  it, in the form it appears in that snapshot).

Where the two overlap, a recipient of 0.1.0 keeps the licence they were given. A recipient of
0.2.0 gets `GPL-3.0-or-later`.

## Relicensing authority

Changing a licence requires the permission of everyone who holds copyright in the work. The
project was audited for that.

**What the history shows:**

- 17 commits, all reachable from `master`.
- One author identity in the entire history: `API Wall <dev@apiwall.local>`.
- No commits from any other person or organisation.
- The repository was created fresh for this project; there is no imported or vendored third-party
  source, and no pre-existing history to reconcile.

**On the single author identity.** `API Wall <dev@apiwall.local>` is a synthetic git identity used
while building the project, not a natural person holding copyright. All of the work it is
attributed to was produced on behalf of, and at the direction of, the repository owner
(`PersianBearStudio`). On that basis the owner is the rights holder for the whole of the history
and is able to relicense it.

**There is no CLA and no copyright assignment.** `git shortlog -sne --all` returns exactly one
entry, so no third-party permission is outstanding today and no relicensing consent is blocked.

**Owner confirmation.** The conclusion above was an inference from git metadata, so the owner
was asked to confirm it explicitly before the change was made. On 2026-12-17 the repository owner
confirmed that:

- `PersianBearStudio` belongs to them, and it is their personal GitHub account;
- they directed the development of API Wall and the work represented by all 17 commits;
- the synthetic identity `API Wall <dev@apiwall.local>` was used for the commits created during
  this project;
- they are not aware of any independent human contributor whose permission is missing;
- no third-party developer contributed code that they knowingly incorporated.

That statement, recorded here and relied upon for this licence change, **is the written
confirmation** on which this relicensing rests.

**Note on authorship and AI assistance.** The commits were produced with AI assistance at the
owner's direction, and the owner has confirmed that they hold the rights to that work and that no
other party has a claim on it. This document records that confirmation; it does not re-open it.

For future contributions, the project should adopt either a Developer Certificate of Origin
(`Signed-off-by`, no paperwork) or a short CLA. Without one, a single external pull request makes
the next licence change materially harder, because that contributor's permission would then be
required. This is a recommendation, not a blocker for the change described here.

## Third-party compatibility review

API Wall is a combined work: a Rust binary that statically links third-party crates, an interface
bundle that includes JavaScript packages, and — in the AppImage only — redistributed system
libraries. GPL-3.0-or-later is compatible with those only if every component's licence is compatible.

The licence and notice files shipped with those dependencies are preserved verbatim in
[`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md), generated by
[`scripts/third-party-notices.py`](../scripts/third-party-notices.py). Nothing in that file is
relicensed, and no third-party notice was modified or removed.

### Result: compatible

**Rust — 516 crates, all with a declared licence:**

| Licence | Crates | GPL-3.0-compatible | Why |
|---|---|---|---|
| MIT OR Apache-2.0 | 234 | yes | permissive |
| MIT | 119 | yes | permissive |
| Apache-2.0 OR MIT | 44 | yes | permissive |
| MIT/Apache-2.0 | 20 | yes | permissive |
| Unicode-3.0 | 18 | yes | permissive |
| Zlib OR Apache-2.0 OR MIT | 17 | yes | permissive |
| Unlicense OR MIT | 5 | yes | permissive |
| **MPL-2.0** | **5** | **yes** | see below |
| Apache-2.0 WITH LLVM-exception | 5+ | yes | permissive |
| BSD-3-Clause, BSD-2-Clause, ISC, Zlib, 0BSD, BSL-1.0, CC0-1.0, MIT-0, CDLA-Permissive-2.0 | 20 | yes | permissive |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later | 2 | yes | Licensee selects MIT or Apache-2.0, so no LGPL obligation attaches |

No crate in the graph is under a licence that is incompatible with GPL-3.0-or-later. There are no
non-commercial, no-derivatives or proprietary components.

**The five MPL-2.0 crates, examined rather than assumed.**
`cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext` and `selectors` are licensed under
Mozilla Public License 2.0, and four of them are linked into the shipped binary (through
`dom_query` and `dirs-sys`). MPL-2.0 is GPL-compatible **through its §3.3 secondary-licence
provision**, which does not apply if the copyright holder has attached the "Incompatible With
Secondary Licenses" notice (MPL-2.0 §1.5 and Exhibit B).

A first automated check flagged that phrase in all four crates. That was a false positive:
the string appears only inside the standard MPL-2.0 licence text itself, where the document
*defines* the term at §1.5 and prints the Exhibit B template at the end. The check was repeated
against the source files:

```
grep -rl "Incompatible With Secondary Licenses" <crate>/        -> matches: LICENSE only
grep -rl "Incompatible With Secondary Licenses" <crate>/ --include="*.rs"  -> 0 files
```

No source file carries the opt-out notice, so the secondary-licence provision stands and these
crates may form part of a GPL-3.0-or-later work. Their notices are reproduced in full in
`THIRD-PARTY-NOTICES.md`.

**Node — 69 packages installed, 5 bundled into the shipped interface** (`react`, `react-dom`,
`@tauri-apps/api` and their transitive dependencies): MIT, ISC, Apache-2.0 and BSD-3-Clause.
All compatible. The remainder are build-time only and are not redistributed. One build-time
package, `caniuse-lite`, is CC-BY-4.0 (a data licence); it is not bundled into any artifact, but
its notice is included in `THIRD-PARTY-NOTICES.md` for completeness.

### Bundled assets

| Asset | Origin | Licence concern |
|---|---|---|
| Application icons (`32x32.png` … `icon.ico`) | Generated for this project during development; no third-party artwork | none |
| Documentation screenshots (`docs/screenshots/`) | Screenshots of API Wall itself | none |
| Fonts | **None bundled.** `styles.css` names `Vazirmatn` in a CSS `font-family` stack, so a system-installed font may be used, but no font file is redistributed | none |

There are no third-party themes, icon sets, illustrations or sample data in the repository or in
any released artifact.

### Bundled system libraries (AppImage only)

The Linux AppImage redistributes the GTK 3 and WebKitGTK stack so that it runs on distributions
that do not ship a compatible WebKitGTK. Those libraries are under LGPL-2.1-or-later and other
compatible licences, which combine with GPL-3.0 without conflict (LGPL-2.1 §3 permits it
explicitly).

Verification performed on the published `api-wall-0.2.0-linux-x86_64.AppImage`:

- it bundles `libgtk-3`, `libwebkit2gtk-4.1`, `libjavascriptcoregtk-4.1`, `libglib-2.0`,
  `libpango`, `libcairo`, `libatk` and supporting X11 libraries;
- it **does not** bundle `libc.so.6`, `libpthread` or the dynamic loader, so no glibc
  redistribution obligation arises;
- it ships **98** Debian `copyright` files under `usr/share/doc/<package>/copyright`, including
  the 38 KB GTK 3 notice and the 273 KB WebKitGTK notice, which reproduces the full licence texts.

The Debian package (`api-wall-<version>-linux-amd64.deb`) does **not** redistribute those
libraries; it declares a dependency on the distribution's `libwebkit2gtk-4.1-0` and `libgtk-3-0`
instead. Windows and Android artifacts bundle no LGPL system libraries.

## Where the licence is declared

| Location | Declaration |
|---|---|
| `LICENSE` | project notice granting "GPL-3.0-or-later", then the complete GPL-3.0 text verbatim |
| `Cargo.toml` (`[workspace.package]`) | `license = "GPL-3.0-or-later"` |
| every member `Cargo.toml` | `license.workspace = true` (8 crates) |
| `apps/desktop/package.json` | `"license": "GPL-3.0-or-later"` |
| `apps/desktop/src-tauri/tauri.conf.json` | `bundle.license`, `bundle.licenseFile`, `bundle.resources`, `bundle.linux.deb.files` |
| `README.md` | licence section, history table, third-party summary |
| Settings screen in the application | name, version and `GPL-3.0-or-later` |
| Debian package | `usr/share/doc/api-wall/copyright` and `THIRD-PARTY-NOTICES.md` (via `bundle.linux.deb.files`), plus `usr/lib/API Wall/LICENSE` (via `bundle.resources`). **`bundle.licenseFile` is ignored by the Debian bundler** — it is only honoured by NSIS, MSI, DMG and pacman |
| Windows installer (NSIS) | a licence page configured from `bundle.licenseFile` (not built locally) |

Not applicable, and deliberately left alone:

- **Android.** `AndroidManifest.xml` has no standard licence field, and the generated project is
  not committed (it is produced by `tauri android init`). The licence is declared in the
  repository; no Android artifact was rebuilt for this change, so licence delivery inside the APK
  is not verified.
- **NSIS installer configuration.** Tauri 2 has no licence *field* in the NSIS section, but the
  NSIS bundler reads `bundle.licenseFile` and turns it into the installer's licence page, so the
  Windows installer is configured to display the GPL text. It was not built locally, so that
  behaviour was not verified here. (An earlier draft of this document said the opposite; that was
  wrong.)
- **CI workflows.** They contain no project licence declaration; the only match for "licenses" in
  the workflows is `sdkmanager --licenses`, which concerns Android SDK terms, not this project.

## Regenerating the notices

`THIRD-PARTY-NOTICES.md` is generated, not hand-maintained. After changing dependencies:

```bash
cargo metadata --format-version 1 --all-features > /tmp/metadata.json
python3 scripts/third-party-notices.py
```

The script re-reads the dependency graph, harvests every licence and notice file that ships with
each dependency, deduplicates them by content, and writes one document containing the component
inventory and the verbatim texts. It must be re-run, and its output committed, whenever
`Cargo.lock` or `apps/desktop/package-lock.json` changes.

## Status and outstanding items

1. **Owner confirmation of relicensing authority — done.** Recorded in this document under
   *Relicensing authority*.
2. **Adopt a DCO or CLA** for future contributions, so a later licence change is not blocked by a
   single external commit. Not done; recommended before the first external pull request.
3. **Ship the notice in the release assets.** The Debian package contains the licence and
   `THIRD-PARTY-NOTICES.md` (verified byte-identical to the repository files). The v0.2.0 release
   attaches `THIRD-PARTY-NOTICES.md` to the GitHub release assets (done manually; the release
   workflow still only uploads workflow artifacts). The AppImage could not be rebuilt locally
   because of a `linuxdeploy` GTK plugin failure against the local sysroot; the published v0.2.0
   AppImage from CI was extracted and found to contain both files under `/usr/lib/API Wall/`,
   byte-identical to the repository copies. The Windows bundle is configured to receive both
   through `bundle.resources`, but no Windows toolchain is available here and the installer's
   embedded files were not verified. Android has no equivalent licence field, and licence
   delivery inside the APK was not verified.
4. **Git identity.** The repository had no configured `user.name` / `user.email`; commits were
   made with an explicit per-command identity. A repository-local identity for the confirmed
   GitHub account is now configured so future commits are attributable.
5. **No legal review.** This document records a technical audit of licences and compatibility. It
   is not legal advice, and no lawyer has reviewed it.
