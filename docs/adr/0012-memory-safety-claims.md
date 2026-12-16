**Status:** Accepted

# ADR-0012: Policy on memory-safety claims

## Context
Security documentation drifts towards promises that no userspace program can keep. `zeroize` cannot
clear copies it never saw; `mlock` is capped and can fail; hibernation images include locked pages;
and an HTTP client leaves the credential in buffers we do not own.

## Decision
The project may assert only what is testable or structural. Specifically we may say that secrets are
never written plaintext to disk (tested by a file scanner), that key material is zeroized on drop
(best effort, via `zeroize`), and that HTTP/1.1 is forced so no HPACK header table retains an
authorization header (falsifiable by inspecting the client configuration). We may **not** claim that
secrets never touch swap, that a memory dump cannot recover a key, or that a request buffer is
scrubbed.

Every memory-safety statement in the docs names its limitation. Where a limitation cannot be
mitigated (hibernation, kernel socket buffers, page cache for imports), it is documented as a
limitation rather than omitted.

## Consequences
Lower marketing ceiling, higher trustworthiness, and a review checklist that catches the specific
failure mode of a well-meaning contributor writing an over-claim into a doc comment.
