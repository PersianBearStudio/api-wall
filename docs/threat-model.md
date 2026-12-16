# API Wall — Security Threat Model

## 1. Assets

Master password; MK/KEK/WK/DEK key material; plaintext credential values; the vault database file;
backup files; metadata (labels, provider linkage, tags); clipboard contents; audit log; provider
responses; the application binary and update channel.

## 2. Adversary capability ladder

| ID | Adversary | In scope | Outcome |
|---|---|---|---|
| A1 | Remote attacker holding a copy of the vault or a backup | defended | Ciphertext plus structural metadata. Offline guessing against Argon2id is the only path |
| A2 | Local unprivileged process, vault locked | partial | Same as A1 |
| A3 | Local unprivileged process, vault unlocked | **not defended** | Same-user process memory access |
| A4 | Local admin or root | **not defended** | Full control |
| A5 | Physical access to an unlocked running machine | **not defended** | Cold boot, DMA, screen capture |
| A6 | Physical access to a powered-off machine | defended | Same as A1 |
| A7 | Malicious or compromised provider | inherent | The credential must be sent to its provider. Scope: never send credential X to host Y |
| A8 | Network observer | mostly defended | TLS. Learns which provider and when |
| A9 | Supply chain (dependency or update channel) | partial | Signed updates, pinned deps, `cargo-deny` |

**Headline:** API Wall protects data at rest and in backups against an adversary who obtains a copy
of the vault file. It does not protect against an adversary who can execute code as the OS user
while the vault is unlocked, against root or administrator, or against physical access to an
unlocked session.

## 3. Register

| ID | Threat | Mitigation | Residual |
|---|---|---|---|
| T-01 | Offline dictionary attack on a stolen vault | Argon2id 64 MiB / t=3 / p=4, 32-byte salt, versioned parameters, offline strength check at creation | Weak master passwords remain guessable |
| T-02 | Database theft | Per-field AES-256-GCM under a per-encryption key; secrets never written plaintext, so WAL, `-shm`, temp, and freelist pages hold ciphertext | Structural metadata (see T-10) |
| T-03 | Ciphertext tampering, record swapping | Two-layer binding: the derivation binds owner, field, generation, and version; the AAD binds the same context | Rollback to an older valid ciphertext (T-12) |
| T-04 | Secret leakage via logs, panics, errors | `Secret<T>` has no `Serialize`, `Debug`, or `Display`; redacting log layer; automated marker tests over responses, errors, logs, panics, diagnostics | Third-party crates logging their own buffers |
| T-05 | Secret in process memory or swap | `zeroize` on drop, `mlock`/`VirtualLock` for key material only, no core dumps, `PR_SET_DUMPABLE=0` on Linux | Best-effort only. Hibernation images include locked pages (T-28) |
| T-06 | Malicious provider endpoint | Destination derived from the adapter allowlist; redirects disabled; custom private targets require explicit opt-in and are audited | The provider is trusted to receive its own key |
| T-07 | SSD or CoW artifacts defeating deletion | Deletion is not a security control; secrets are encrypted before write so remnants are ciphertext | Metadata remnants |
| T-08 | Online unlock brute force | Attempt backoff and audit | Cosmetic against A1, documented as such |
| T-09 | Clipboard eavesdropping | TTL auto-clear verified by fingerprint, Windows clipboard exclusion formats, per-copy audit | Same-session clipboard readers; Wayland and X11 are inherently readable |
| T-10 | Metadata disclosure | Encrypted-by-default labels, descriptions, tag names, and provider linkage; blind index instead of plaintext | **`status` and `expires_at` remain plaintext in the default M2 level**: they reveal timing and health, not identity (see ADR-0006) |
| T-11 | Network behaviour disclosure | All outbound calls off until a provider is configured; per-credential opt-in; global offline mode | Unavoidable when validating against a provider |
| T-12 | Rollback of the whole vault | Per-encryption salt means rollback does not cause key reuse; `key_generation` recorded per record | Full-file rollback is undetectable without an external anchor |
| T-13 | Backup theft | Independent backup passphrase with its own Argon2id parameters; workspace keys re-wrapped, never stored plainly; per-chunk AEAD with an authenticated end marker | Backup passphrase strength is the whole defence |
| T-14 | Backup and import parser exploitation | Chunked reader, strict size and count limits, no `unsafe` in parsing crates | Novel logic bugs |
| T-15 | Import leaks plaintext | Path-only file read in Rust, pre-sized zeroizing buffer, zero-copy parse, masking done in Rust | The source file on disk remains |
| T-16 | XSS via provider-supplied strings | Strict CSP, no remote origins, provider strings rendered as text only | WebView engine CVE |
| T-17 | Renderer compromise triggers a secret read | Secrets never cross IPC in the read direction; copy and reveal are actions; reveal requires step-up authentication | A compromised renderer can trigger a copy. Bounded, audited, TTL'd |
| T-18 | Unauthenticated or tampered updates | Signed updater artifacts with a pinned key | Signing key compromise |
| T-19 | Blind-index frequency analysis | Per-workspace keyed MAC; no dictionary attack without the workspace key | Correlation between entries is visible to an unlocked session |
| T-20 | Metadata in diagnostics or migrations | All metadata goes through the same seal path; the no-plaintext scanner covers it | Ciphertext snapshots |
| T-21 | Reveal exposes the secret to a renderer | Isolated minimal window, canvas rather than DOM, single-use delivery ticket, TTL | That window's own memory; see ADR-0008 |
| T-22 | Screen reader announces a revealed secret | Reveal canvas is `aria-hidden` by default behind an explicit opt-in setting | A user who enables it |
| T-23 | Reauthentication dialog harvests the password | Password typed only in the isolated secure window; full Argon2id step-up | A compromised secure window |
| T-24 | HTTP/2 HPACK retains the authorization header | HTTP/1.1 forced for authenticated requests; per-account connection pool | Plaintext in TLS and kernel socket buffers for the request duration |
| T-25 | Hibernation image captures key material | Documented; warning when hibernation is detected on Windows | Not mitigable at application level |
| T-26 | Import source file recoverable after deletion | Documented as best-effort with a user-facing warning | Inherent |
| T-27 | Spellcheck or autofill exfiltrates typed secrets | `spellcheck=false`, `autocomplete=off`, uncontrolled secret inputs, no browser file API path | OS input monitoring |
| T-28 | DNS rebinding against a custom provider URL | Single resolution, every address validated, connection pinned to the validated address | A subverted system resolver |
| T-29 | Private-range SSRF including cloud metadata | Deny-list covering loopback, RFC1918, CGNAT, link-local, multicast, IPv6 ULA, and IPv4-mapped, 6to4, and NAT64 forms, applied after unmapping | Explicit private-network opt-in by design |
| T-30 | Audit log tampering | Keyed MAC chain detects modification by a file-only adversary | An adversary holding the workspace key can recompute it (T-12, ADR-0011) |

## 4. Explicit non-defences

Keyloggers; screen capture; a compromised operating system or kernel; hardware implants; DMA;
cold-boot attacks; memory forensics on a suspended machine; hibernation images; a user who shares
the master password; a malicious provider; coercion; an unreviewed build of API Wall.

## 5. Metadata leakage, stated plainly

In the default M2 configuration the database file reveals, to anyone who holds it: how many
workspaces and credentials exist, their creation and update times, credential status, expiry
timestamps, tag and provider *groupings* (as opaque MAC values, not names), and usage counters.
It does not reveal workspace names, credential labels, descriptions, tag names, provider identities,
account identifiers, or any credential material, all of which are encrypted. A future M3 level
encrypts status and timestamps as well, at the cost of all filtering moving in-memory.
