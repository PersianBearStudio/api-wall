**Status:** Accepted

# ADR-0013: What API Wall is not

## Context
Scope creep into a proxy, a browser extension, or a hosted sync service would each be a different
product with a different threat model.

## Decision
Version 1 stores, organises, monitors, and validates credentials, and produces encrypted backups. It
is not a proxy, not a sync service, not a browser extension, not a password manager for non-API
secrets, and it loads no third-party executable code.

## Consequences
Clear review criteria. Each expansion is a new ADR with its own threat-model section.
