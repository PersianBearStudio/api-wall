**Status:** Accepted

# ADR-0001: Record architectural decisions

## Context
Security-critical choices in this project (key derivation, metadata confidentiality, the IPC secret
boundary, SSRF policy, audit integrity) are exactly the choices most likely to be silently eroded
by later convenience changes.

## Decision
Any change to the canonical context encoding, the key derivation, the metadata confidentiality
level, the audit chain, the SSRF policy, the backup format, or the IPC contract requires an ADR in
the same pull request, plus its tests. ADRs are never edited to hide a past decision: a superseded
ADR keeps its content and gains a `Superseded by` line.

## Consequences
Reviewers can see the reasoning, not just the diff. Superseded decisions remain legible as history.
The cost is writing an ADR per security-relevant change, which is small compared to the cost of an
undetected regression.

## Alternatives
Conventional commit messages and code comments only; a design wiki separate from the code. Both
lose the link between decision and implementation.
