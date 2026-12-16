# API Wall — Product Requirements Document

Status: approved (revision 2). Owner: architecture. Implemented in this repository.

## 1. Problem

API keys accumulate across providers and live in `.env` files, shell history, chat, and
spreadsheets. Generic password managers cannot validate a key, cannot say when a GitHub PAT
expires, cannot distinguish a quota problem from a billing problem, and cannot tell you that
three tokens exist for the same account. The result is blind key sprawl with no revocation
discipline.

## 2. Personas

| Persona | Need |
|---|---|
| P1 Solo developer | One place for ~20 keys, quick copy, know which are dead |
| P2 Small team lead | Separate prod/staging/personal workspaces, expiries visible |
| P3 Security-conscious user | Understands the threat model, refuses cloud sync, wants encrypted backup |
| P4 Integrator | Imports from `.env`/CSV, wants a documented on-disk format |

## 3. Goals

Secure local storage; multi-workspace organisation; modular provider adapters; usage/quota/limit
visibility where providers expose it; expiry and status monitoring; encrypted backup and restore;
honest security documentation.

## 4. Non-goals (v1)

Cloud sync or any hosted component; team sharing; browser extension or autofill; acting as a
general-purpose API proxy; mobile; third-party native executable plugins; generating provider
accounts.

## 5. Scope boundary (confirmed decision D3)

API Wall **does** use credentials internally for a fixed, adapter-defined set of requests:
connectivity probing, credential validation, account identity, usage, quota, rate limits, billing,
and model catalog. API Wall **does not** accept, forward, relay, or template arbitrary user
requests, does not listen on any socket, and does not act as a sidecar or proxy for other
applications. This invariant is enforced by a test asserting that no module other than
`apiwall-providers` constructs an authenticated HTTP request.

## 6. Functional requirements

Vault and access: FR-01 create vault with master password, no network required · FR-02 unlock and
lock, configurable auto-lock · FR-03 optional OS quick unlock, off by default · FR-04 change master
password · FR-05 rotate workspace keys without plaintext touching disk · FR-06 unlock attempt
backoff and audit.

Workspaces and credentials: FR-07 multiple workspaces, each an independent cryptographic domain ·
FR-08 CRUD with metadata (label, description, provider, environment, tags, notes) · FR-09
multi-field credentials · FR-10 expiry date and rotate-after, with computed status · FR-11 duplicate
detection by keyed fingerprint, no decryption · FR-12 search over encrypted metadata via a blind
token index.

Secret use: FR-13 copy to clipboard with TTL auto-clear · FR-14 controlled reveal behind step-up
authentication, with a configurable authorization window (default 5 minutes) · FR-15 secrets never
persisted in plaintext, never logged, never returned by an IPC response.

Providers: FR-16 adapter registry · FR-17 built-in adapters: OpenAI, DeepSeek, NVIDIA NIM, GitHub,
Cloudflare · FR-18 declarative OpenAI-compatible custom profiles, no user code · FR-19 independent
reporting of connectivity, validation, identity, usage, quota, rate limits, billing · FR-20 the
three-state distinction between "provider does not expose this", "this credential lacks
permission", and "the call failed" · FR-21 capability matrix verified against official
documentation, per adapter.

Monitoring: FR-22 manual and scheduled health checks with per-credential opt-out · FR-23 global
offline mode · FR-24 validation history and usage snapshots.

Backup and portability: FR-25 encrypted single-file backup with an independent backup passphrase ·
FR-26 restore into a different master password · FR-27 sanitised metadata export · FR-28 import from
`.env`, CSV, JSON with a masked dry-run preview.

UX: FR-29 Persian and English, RTL and LTR, dark and light, keyboard-complete · FR-30 status
indicators covering unknown, unvalidated, valid, expiring, expired, invalid,
insufficient-permission, rate-limited, unreachable, revoked · FR-31 primary actions reachable in
two interactions.

## 7. Non-functional requirements

NFR-01 no plaintext credential or key material in any file the application writes (asserted by an
automated file scanner) · NFR-02 any modification to stored ciphertext is detected, never silently
accepted · NFR-03 key material zeroized on drop, best-effort locked, never logged · NFR-04 full
offline functionality, zero network access until the user configures a provider · NFR-05 cold start
to unlock screen under 1.5 s · NFR-06 5000 credentials without UI degradation · NFR-07 WCAG 2.1 AA ·
NFR-08 vault file format documented and versioned · NFR-09 privileged actions audited · NFR-10
dependency count defended, `cargo-deny` and `cargo-audit` in CI.

## 8. Release criteria for 1.0

FR-01..FR-31 implemented; NFR-01/02/03 met by automated tests; threat model published; vault and
backup formats documented; Linux packages and a Windows installer produced from signed artifacts.
