**Status:** Accepted

# ADR-0003: Application-layer field encryption as the primary at-rest defence

## Context
We could encrypt the whole SQLite file with SQLCipher, or encrypt field values in Rust before they
reach SQLite.

## Decision
Field-level application encryption is mandatory and primary. SQLCipher-style whole-file encryption
is deferred as an optional later hardening mode for metadata confidentiality only.

## Consequences
Secrets are never plaintext in any artefact SQLite creates: the main file, the write-ahead log, the
shared-memory file, temporary files, freelist pages, and `VACUUM` copies. This eliminates the entire
class of the
