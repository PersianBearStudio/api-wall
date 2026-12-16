**Status:** Superseded by ADR-0005 — retained for the historical record. Do not edit.

# ADR-0004: Per-record key derivation

## Context
AES-256-GCM with a single vault-wide key would rely on a persisted monotonic nonce counter across
crashes. A counter replay is catastrophic, so per-record keys were chosen instead.

## Decision (as originally taken, and as later found to be incomplete)
```
DEK = HKDF(salt = record_id, info = "apiwall/v1/record")
nonce = random 96 bits
AAD = (vault, workspace, record, field, generation, enc_version)
```

## Consequences
One Argon2id invocation unlocks everything; a random nonce is used once per derivation. **However,
this derivation omitted the field name and the key generation.** Every field of a credential
therefore derived the same key, so the invariant one
