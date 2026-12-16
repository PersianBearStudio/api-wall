**Status:** Accepted

# ADR-0011: Keyed audit chain, and what it does not do

## Context
An earlier draft described a hash-chained audit log alongside integrity protections, implying it
prevents tampering. A plain hash chain with no key and no anchor prevents nothing: an adversary with
write access recomputes it.

## Decision
The chain is keyed: `mac = HMAC(audit_key_epoch, canonical(record) || prev_mac)`, with an
`audit_head` row and opt-in external checkpoints. Verification reports three distinct outcomes:
internally consistent, tampered at sequence N, or truncation not ruled out.

The distinction is documented rather than blurred:
- tamper detection against a **file-only** adversary: yes, because they lack the key
- tamper detection against an adversary holding the **workspace key**: no
- **rollback or truncation** detection: only with an external anchor

## Consequences
The audit log's real purpose is accountability to the user, not defence against a local attacker, and
the UI must not display a green verified badge that implies more than it proves. Encrypt-then-MAC
keeps audit details confidential under the same model as metadata.
