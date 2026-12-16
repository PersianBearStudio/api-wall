**Status:** Accepted. Supersedes ADR-0004.

# ADR-0005: Canonical tagged context and per-encryption salt

## Context
ADR-0004's derivation bound only the record id, so multiple fields shared a key and the
single-message-per-key invariant depended on an unenforced convention. Confidentiality binding and
integrity binding had been conflated.

## Decision
Derive every data key from the workspace key with HKDF-Expand over a canonical, tagged,
length-prefixed context, and include a fresh 16-byte per-encryption salt:

```
DEK = HKDF-Expand-SHA256(PRK = WK_epoch, info = CanonicalContext, L = 32)
CanonicalContext := "APIWALL" || u8 scheme_version || u8 purpose || u8 part_count
                    || (u8 tag || u16be len || bytes)*
tags: vault_id, workspace_id, owner_kind, owner_id, field_name,
      u32be key_generation, u64be record_version, u16be enc_version, 16-byte kdf_salt
```

Properties this establishes, each with a test:
- field separation, generation separation, version separation, owner separation, purpose separation
- injectivity of the encoder over adversarial contexts, including `("ab","c")` versus `("a","bc")`,
  empty strings, embedded NULs, and 256-byte names
- a fresh key per ciphertext with probability `1 - 2^-128`, independent of any counter

## Consequences
The one-key-one-nonce invariant becomes a property of the derivation itself rather than of
`record_version` monotonicity, so a database rollback cannot cause key reuse. A hand-rolled
encoding is a new risk, mitigated by a frozen golden vector: an encoder refactor that would silently
change every derived key fails loudly instead of destroying data invisibly.

Measured cost: 16 bytes of salt, 12 bytes of nonce, 16 bytes of tag per value, and one extra
HMAC-SHA256 block per seal.

## Alternatives
Extract-then-Expand per record (one more HMAC, no benefit, since the workspace key is already uniform
so RFC 5869 permits skipping extract). Counter-based keys with no salt (reintroduces the monotonicity
dependency).
