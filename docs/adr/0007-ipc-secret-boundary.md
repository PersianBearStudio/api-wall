**Status:** Accepted

# ADR-0007: The IPC secret boundary and its test harness

## Context
An earlier draft claimed that the `Secret<T>` type alone guarantees no secret reaches the frontend.
It prevents one failure mode out of at least seven, and presenting it as a guarantee was misleading.

## Decision
The boundary is specified as seven layers — compile-time types, generated-DTO schema checks, a
runtime entropy scanner, a redacting log layer, redacted error types, the audited clipboard egress,
and the isolated reveal window — and, more importantly, as **behaviour**:

A test harness drives every registered IPC command against a fixture vault in which every secret
contains a unique marker, then asserts the marker is absent from serialized responses, from every
error variant's `Display` and `Debug`, from the full `tracing` output including `RUST_LOG=trace`,
from panic payloads, and from the diagnostic export. The harness enumerates the command registry, so
adding a command without a fixture fails the build.

Scope is stated precisely: **credential material** never crosses IPC in the read direction; **display
metadata** does, because displaying it is the product. Metadata is encrypted at rest, which is a
storage property, not an IPC property. Conflating the two would be the easiest way to write a
dishonest security section.

## Consequences
The claim becomes falsifiable. The cost is that every new command needs a fixture. The harness
explicitly does not cover a compromised renderer, a WebView engine CVE, or heuristics missed by the
entropy scanner.
