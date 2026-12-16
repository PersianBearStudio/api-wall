# API Wall

A local-first API credential vault for the desktop. Stores, organises, validates, and monitors API
credentials with encryption at rest, encrypted portable backups, and no cloud account.

Rust core, Tauri 2 shell, React + TypeScript interface. Persian and English, RTL and LTR.

## Layout

```
crates/apiwall-core        domain types, Secret<T>, status vocabulary, redacted errors (no I/O)
crates/apiwall-crypto      Argon2id, HKDF, AES-256-GCM, canonical context, key hierarchy
crates/apiwall-storage     SQLite schema, migrations, repositories (the only crate that runs SQL)
crates/apiwall-providers   adapter trait, hardened HTTP client, SSRF policy, five adapters
crates/apiwall-backup      the encrypted backup container
crates/apiwall-app         use cases and policy; the only crate that composes the others
apps/cli                   `apiwall`, a command-line interface over the same service layer
apps/desktop               Tauri shell and the React interface
docs/                      product, architecture, threat model, schema, formats, ADRs
```

## Build and run

Prerequisites: a Rust toolchain, Node 20+, and the Tauri 2 Linux dependencies (GTK 3, WebKitGTK
4.1, libsoup 3 development packages).

```bash
npm --prefix apps/desktop install
npm --prefix apps/desktop run build      # type-check + two IIFE bundles
cargo build -p apiwall-desktop
./target/debug/apiwall-desktop
```

The command-line interface needs no display:

```bash
cargo build -p apiwall-cli
APIWALL_PASSWORD='a long passphrase of several words' ./target/debug/apiwall ./my.vault.db init
APIWALL_PASSWORD='...' ./target/debug/apiwall ./my.vault.db list
```

Passwords are read from environment variables, never from a bare argument, so they do not appear in
the process list.

## Tests

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
```

The most valuable test is `crates/apiwall-storage/tests/no_plaintext.rs`: it writes a real vault,
then searches the database file, its write-ahead log, and its shared-memory file for marker strings
that only exist as credential and metadata values. Zero occurrences is the release criterion for
NFR-01.

`crates/apiwall-app/tests/ipc_boundary.rs` does the same for the interface boundary: it drives every
public operation over a fixture vault whose secrets contain a marker, then asserts the marker never
appears in a serialized response, an error rendering, or the log stream.

## Security notes

- No credential material ever crosses the IPC boundary in the read direction. Copying writes to the
  clipboard; revealing pushes to an isolated window after a full Argon2id reauthentication.
- Every stored value is encrypted under a key derived from a canonical context that binds the
  vault, workspace, owner, field, key generation, record version, and a fresh per-encryption salt.
  See `docs/adr/0005-canonical-context.md`.
- The threat model states plainly what is *not* defended: a compromised OS, root, memory
  inspection of an unlocked session, hibernation images, and screen capture.

Start with `docs/threat-model.md` and `docs/adr/`.
