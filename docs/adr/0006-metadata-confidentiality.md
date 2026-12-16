**Status:** Accepted

# ADR-0006: Encrypted-by-default metadata with a blind token index

## Context
The product needs search, sort, and grouping over labels, but those labels are sensitive. Plaintext
labels leak the credential inventory to anyone holding the file; encrypting them removes the ability
to run SQL `WHERE` and `ORDER BY`.

## Decision
Metadata — workspace names, credential labels and descriptions, tag names, provider linkage, and
account identifiers — is encrypted by default using the same construction as secrets, under
`purpose = 2`. Search is served by a **blind token index**: tokens are normalised, keyed-Mac'd under
a per-workspace key, and stored as `search_token`. Sorting, prefix, and fuzzy matching run against
an in-memory index built from decrypted metadata on unlock.

Three levels are defined. **M2** (default, and the level implemented here) encrypts all human-readable
text and provider linkage while leaving `status`, `expires_at`, and timestamps plaintext, so
filtering and monitoring stay cheap. **M3** (a future optional setting) also encrypts status and
timestamps and drops the blind index, at the cost of all filtering moving in-memory. **M1** (plaintext
metadata) is rejected.

## Consequences
A file-only adversary learns counts, timings, credential status, and tag and provider *groupings*
(as opaque MACs) but not a single name, label, or provider identity. The blind index is deterministic,
so an unlocked session can observe which entries share a token; it is not a dictionary attack vector
because the MAC key comes from the workspace key. This leakage is documented in the threat model
rather than hidden.

Rejected alternatives: order-preserving encryption leaks order and approximate values;
searchable symmetric encryption is the correct answer at much higher complexity with no mature
audited Rust implementation; deterministic sort keys produce a random order and are useless for
sorting.
