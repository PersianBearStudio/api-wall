# Backup File Format

A backup is a single file, version 1, protected by an **independent** backup passphrase. The
vault master password is not required to restore, which is what makes a backup portable to a
machine that has never seen the vault.

## Container

```
magic          "APIWALLBK"       9 bytes
u16            format_version    1
u16            flags             0
u32            argon2 m_cost     KiB
u32            argon2 t_cost
u32            argon2 p_cost
u8[32]         argon2 salt
u8[16]         stream_id
u8[12]         nonce
u64            ciphertext length   (includes the 16-byte tag)
u8[len]        ciphertext
```

The whole payload is one AEAD message whose associated data is the header itself, so the header
cannot be altered, and the payload cannot be truncated, extended, or reordered. A chunked format
would allow streaming for very large vaults; at these sizes it would only add a reordering
surface, so it is deliberately not used.

## Key derivation

`backup_key = HKDF-SHA256(Argon2id(passphrase, salt, params), salt = stream_id,
info = "apiwall/v1/backup")`.

## Payload

A JSON document: the vault id, the app version, one entry per workspace (name, description,
position), and per credential the metadata plus **decrypted** field values. The values are
protected by the container's AEAD, not by the vault keys, so a restore does not need the old
master password.

## Restore

Restore writes a brand-new vault with a brand-new master password, then re-inserts every
workspace and credential through the normal write path. The result uses fresh workspace keys,
fresh per-value salts, and fresh per-value keys: no ciphertext is copied from the backup.

## Known limitation

The payload is held in memory in the clear while a backup is created or restored. `zeroize`
clears the buffers this crate owns; it does not clear the allocator's freed pages, the page
cache, or a swap file (ADR-0012).
