**Status:** Accepted

# ADR-0009: API Wall is not a general-purpose API proxy

## Context
The product must use credentials to validate them, probe connectivity, and retrieve usage, quota,
and rate limits. That is close enough to proxying that the boundary needs to be a rule rather than a
habit.

## Decision
The only outbound authenticated requests in the codebase originate from `apiwall-providers` adapter
methods, each of which receives a `CredentialMaterial` guard bound to that adapter instance. API
Wall does not accept, forward, relay, or template arbitrary requests, does not listen on any socket,
and does not act as a sidecar for other applications. A test asserts that no other module constructs
an authenticated request.

## Consequences
A tight, auditable network surface. Expanding the scope later requires a new ADR, a new threat-model
section, and an expanded SSRF policy — deliberately expensive, because it would be a different product
with a different risk profile.
