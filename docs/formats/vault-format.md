# Vault File Format

A vault is one SQLite file. Format identity lives in `meta.format_version`; the current value is
`1`, and a reader refuses a higher value than it knows.

## Key hierarchy as implemented

```
master password
  -> Argon2id(salt, m=64 MiB, t=3, p=4)                  MK      (never persisted)
  -> HKDF(MK, salt = vault_id, info = "apiwall/v1/kek")   KEK
  -> HKDF(MK, salt = vault_id, info = "apiwall/v1/verifier")
        verifier blob          AEAD("APIWALL-VERIFIER-v1")   proves the password
  KEK unwraps
        vault seed (32 random bytes)   a stable root secret, re-wrapped on password change
  seed  unwraps
        workspace key, per workspace and epoch
```

## Unlock

1. Read `kdf_profile` (algorithm, memory, iterations, parallelism, 32-byte salt).
2. Derive `MK`, then the verifier key, and open the `key_material` row of kind `verifier`.
   Success is the password check; there is no stored password hash, so an attacker holding the
   file has nothing cheaper to attack than Argon2id itself.
3. Derive the `KEK` and unwrap the row of kind `seed`.
4. Unwrap each `workspace` row, bound by associated data covering the vault id, workspace id,
   epoch, and kind, so a wrapped key cannot be moved between workspaces or replayed from another
   epoch.

## Per-value encryption

Every secret and every metadata string is sealed with AES-256-GCM under a key derived by
`HKDF-Expand-SHA256(PRK = workspace_key, info = CanonicalContext, L = 32)`, with a fresh 12-byte
nonce and a fresh 16-byte `kdf_salt`. `CanonicalContext` is the associated data and is recomputed
at open time; its SHA-256 digest is stored and compared first, so a refactor of the encoder is
detected rather than silently corrupting data.

`CanonicalContext` binds the scheme version, purpose, vault id, workspace id, owner kind and id,
field name, key generation, record version, encryption version, and the per-encryption salt, with
every variable-length part length-prefixed. See ADR-0005.

## Password change

Only the seed is re-wrapped: a new Argon2id profile and a new verifier are written, the previous
rows are marked retired (never deleted), and the workspace keys are untouched. No credential
ciphertext is rewritten.

## What is not encrypted

Opaque identifiers, structural foreign keys, `status`, `expires_at`, `created_at`, `updated_at`,
ordering fields, and counters. See the metadata leakage section of the threat model.
