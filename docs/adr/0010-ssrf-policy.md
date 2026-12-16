**Status:** Accepted

# ADR-0010: Network policy for provider and custom-profile traffic

## Context
A user-supplied base URL turns the credential into an exfiltration primitive and turns API Wall into
an SSRF client against the local machine and the LAN, including cloud metadata endpoints.

## Decision
HTTPS only, IP literals rejected, userinfo rejected, port restricted, and every resolved address
classified against a deny-list covering loopback, RFC1918, CGNAT, link-local, multicast, reserved,
IPv6 ULA and link-local, and the IPv4-embedded forms (IPv4-mapped, 6to4, NAT64) which must be
unmapped and re-classified or they bypass a naive filter. Resolution happens once, every address is
validated, and the connection is pinned to the validated address to close the DNS-rebinding window.
Redirects are disabled; on any redirect the credential is stripped. TLS verification is mandatory by
construction and asserted by a CI grep for the disable flag. HTTP/1.1 is forced for authenticated
requests so no HPACK dynamic table retains the authorization header.

Private-network targets (self-hosted gateways) require an explicit per-profile opt-in that is
permanently badged and audited, and can never be enabled for a built-in adapter.

## Consequences
Legitimate self-hosted use cases remain possible but visibly risky. A CI corpus of hostile URLs,
including rebinding and redirect probes, is the regression test.
