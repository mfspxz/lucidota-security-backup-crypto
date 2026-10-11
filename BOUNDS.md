# BOUNDS — backup-crypto (sec-012)

**Date:** 2026-10-10 (brutal-audit R-2). Directory → single ChaCha20-Poly1305
blob (via cute-e2ee secretbox); restore verifies per-file BLAKE3 hashes from
the manifest BEFORE writing anything.

## What this crate catches

- Blob tampering: AEAD rejects, zero partial output (attack A11).
- Per-file corruption: manifest hashes verified before any write lands.
- Wrong key: fails closed (indistinguishable from corruption, by design).

## What it does NOT catch (documented residuals)

- **Key management:** generation, storage, escrow, and rotation of the
  256-bit backup key are the caller's job. Lose the key, lose the backup —
  the crate cannot help.
- **Backup freshness / rollback:** an old (valid) backup restores cleanly.
  There is no versioning or rollback protection; a stale restore is a caller
  problem.
- **Metadata:** file names, sizes, and structure are inside the sealed blob
  (not leaked), but the blob's existence, size, and mtime are visible to
  whoever holds the storage.

## UNKNOWN (R-11)

- Restore behavior on adversarial filesystems (symlink races, full disk):
  untested.
