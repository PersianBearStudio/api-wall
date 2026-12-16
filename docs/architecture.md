# API Wall — System Architecture

## 1. Layering

```
UI (React + TS, WebView)          untrusted; no credential material; no crypto
   |  Tauri IPC: typed commands; secrets flow in as input, never out as output
apiwall-app                       use cases and policy; the only composing layer
   +-- apiwall-storage            rusqlite, migrations, repositories
   +-- apiwall-crypto             KDF, AEAD, key hierarchy, canonical context
   +-- apiwall-providers          adapter trait, hardened HTTP, SSRF policy
   +-- apiwall-backup             backup container, restore, import
apiwall-core                      domain types, Secret<T>, errors, status enums; no I/O
platform                          SQLite, OS clipboard, process hardening
```

Dependency direction is enforced by review and by `cargo tree`: `apiwall-core` has no I/O and no
knowledge of crypto, storage, or providers.

## 2. Key hierarchy

```
master password
  Argon2id(salt_vault, m=64 MiB, t=3, p=4)            -> MK   (memory only)
  HKDF(MK, salt=vault_id, info="apiwall/v1/kek")      -> KEK
  HKDF(MK, salt=vault_id, info="apiwall/v1/auth")     -> AuthKey
  KEK unwraps  WK_e  (workspace key, epoch e, random 32 B)

DEK = HKDF-Expand-SHA256(PRK = WK_e, info = CanonicalContext, L = 32)
nonce = 12 random bytes per encryption;  AAD = CanonicalContext
```

`CanonicalContext` binds scheme version, purpose, vault, workspace, owner kind and id, field name,
key generation, record version, encryption version, and a fresh 16-byte per-encryption salt, with
every variable-length part length-prefixed. See ADR-0005. The per-encryption salt guarantees a
fresh key per ciphertext independently of any counter, so the one-key-one-nonce invariant does not
depend on version monotonicity.

## 3. Concurrency

One Tauri process, one rusqlite connection behind a mutex, WAL enabled. Unlocked key material lives
in `Session` behind a `RwLock` in managed state and is zeroized on lock. Argon2id and all HTTP run
off the main thread. A single-instance guard prevents two processes sharing a vault file.

## 4. Store

`apiwall-core` defines the domain. `apiwall-storage` owns the schema and is the only crate that
executes SQL. Every secret or metadata value is written through `apiwall-crypto::seal`; there is no
code path that writes a plaintext credential.

Search over encrypted metadata uses a blind token index: each token is normalised, Mac'd under a
per-workspace key, and indexed. Exact-token search is served from SQLite; sorting, prefixes, and
fuzzy matching run against an in-memory index built from decrypted metadata.

## 5. Secret boundaries

Seven layers, in order of strength: compile-time `Secret<T>` (no `Serialize`/`Debug`); generated-DTO
schema checks in CI; a runtime entropy scanner in debug builds; a redacting `tracing` layer;
redacted error types; the audited clipboard egress; and the isolated reveal window. No credential
material ever crosses IPC in the read direction: reveal and copy are actions whose responses contain
status only. See ADR-0007 and ADR-0008.

## 6. Network

All outbound authenticated requests are built by `apiwall-providers` using a client with redirects
disabled, HTTP/1.1 only (no HPACK dynamic table), TLS via rustls with platform root verification,
and a DNS resolver that validates every resolved address against a deny-list and pins the connection
to the validated address, closing the DNS-rebinding window. Custom provider base URLs are subject to
the same policy; private-network targets require an explicit per-profile opt-in that is badged and
audited. See ADR-0010.

## 7. Audit

`audit_event` is a keyed MAC chain (`HMAC(audit_key, canonical(record) || prev_mac)`) with an
`audit_head` row. The chain detects tampering by an adversary who holds only the database file. It
does **not** prevent tampering by an adversary who holds the workspace key, and it does **not**
detect truncation without an external checkpoint. See ADR-0011.
