# backup-crypto (sec-012) — organelle mapping decisions

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 225 lines)

| Unit | Source | Organelle op(s) | Decision |
|---|---|---|---|
| Seal a directory into one encrypted blob (`[manifest_len:u32 BE][manifest JSON][file bytes...]`, ChaCha20-Poly1305 secretbox via cute-e2ee) | `backup` | `backup` | **Bespoke** (`bu`). Justification: the capability is encrypted ARCHIVING with a per-file BLAKE3 manifest — not content-addressed storage (`ref-file-cas` stores blobs by content hash; this produces an opaque sealed blob). The manifest+blob wire format is this crate's domain. ReadOnly: reads the caller fs, returns a blob, mutates nothing. |
| Restore a sealed blob to a directory — decrypts, then verifies EVERY file's BLAKE3 hash from the manifest BEFORE writing anything; path-escape check; a tampered archive yields ZERO partial output | `restore` | `restore` | **Bespoke** (`bu`). Justification: the verify-before-write ordering with path-escape rejection is the security capability. It genuinely mutates the caller filesystem → Write mutation class + `backup.restore` capability (fail-closed: denied at the host boundary without it). No ref organelle does hash-verified extraction. |

## Why one organelle, not two

`backup` and `restore` are two directions of one archive format
(`FileEntry` manifest + sealed blob). They share the wire format, the
cute-e2ee secretbox layer, and the BLAKE3 manifest schema. One organelle
(`bu`), two ops split on mutation class.

## Codon note

Codon is `bu`, not the mnemonic `bc`: `bc` was already taken by
`bin-checkpoint-compute` (another wave-2 worker, created 2026-10-10
~11:40 PDT, before this repo's migration commit), and `bk` by
`bin-backup`. Codon uniqueness is workspace-global; first claim wins.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-file-cas`: content-addressed file storage; this is encrypted
  archiving with hash-verified restore. Different computation.
- `ref-hash-seal`: standalone seal/verify; here hashing is embedded in the
  archive manifest and the verify-before-write ordering. Different computation.
- `ref-json-validate`, `ref-kv-store`, `ref-text-transform`,
  `ref-ledger-append`, `ref-notify`, `ref-time-oracle`, `ref-geo-point`,
  `ref-http-fetch`, `ref-scrape-extract`, `ref-model-call`: no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.
  (The crypto itself is cute-e2ee's, called natively — no reimplementation.)

## Security notes (capability names only — no key material, no KDF details)

- The 256-bit key arrives per-call as base64, is zeroized after use, is
  never persisted, never read from env, never in the manifest. Receipts
  carry input/output hashes only.
- `restore`'s fail-closed ordering (verify ALL hashes before ANY write)
  is load-bearing: a killed restore leaves no partial files, because no
  file is written until verification completes. The kill semantic rides on
  the computation's own ordering, not on host machinery.

## Execution facts

- `backup`: ReadOnly. `restore`: Write, requires capability `backup.restore`.
- Valence Candidate: touches caller filesystems (standard maps
  filesystem-mutating → Candidate; the computation itself is deterministic).
- fs: caller-supplied src/dest dirs only. No network.
- Envelope: 2 cpu / 512 MB / 300 s wall-time (directory walks are slow).
- Kill semantics: suspend = no-op (no durable organelle state); kill = drop
  in-flight; a killed restore leaves no partial files per the
  verify-before-write ordering; host emits final receipt.
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
- Red-team coverage: A11 (backup blob corruption) pins the AEAD-reject +
  zero-partial-output behavior — see `redteam` (sec-014).
