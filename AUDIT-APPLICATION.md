# AUDIT-APPLICATION — backup-crypto (sec-012)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches blob tampering (AEAD, zero partial
output) and per-file corruption (hashes verified before any write); does NOT
catch key-management failures, stale-backup rollback, or storage metadata.

## R-3 (out-of-band head)
N/A — no hash-chained log. Marker in `oob-heads/backup-crypto.json`.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Backlog empty.

## R-5 (signature games best-effort)
N/A — AEAD verification is cryptography, not a denylist game.

## R-6 (detector + consumer + gate)
**Applied (verified, not changed).** AEAD open failure and per-file hash
mismatch are gates: `restore` returns `Err` and writes nothing. No
advisory-only checks.

## R-7 (property vs change-detection tests)
**Partially applied.** Policy in `TEST-POLICY.md`. This repo's 7 tests are
property tests over `backup`/`restore` (round-trip, tamper rejection, zero
partial output). Individual `// PROPERTY:` annotation is a LOW backlog item;
no expectation rewritten.

## R-8 (honest signing / unsigned provenance)
N/A — no provenance claims. (Encryption provides confidentiality+integrity;
not claimed as authenticity of origin.)

## R-9 (frozen schemas)
N/A — `BackupError` is a closed enum; the manifest is a data format, not a
claim log.

## R-10 (record in the same motion)
N/A — pure computation; restore failures are returned, not logged.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: adversarial-filesystem restore behavior untested.

## R-12 (no unsourced footnotes)
**Applied.** No oral claims found.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p backup-crypto`: 10 passed, 0 failed (7 lib + 3 organelle)

## Wont-fix list (R-4)
None. No standing findings.

## Re-attack wave, lane 2 (2026-10-10)
Mutated re-attack (redteam/tests/reattack_wave2.rs): A11 corruption HELD — 5/5 variants rejected (first/last byte, half-truncate, empty blob, wrong key); AEAD fail-closed.

## BRUTAL-AUDIT ROLLOUT ROUND 2 — LANE 1 (2026-10-10)

**Scope:** resolve organelle-host/hmac build collision + CallOk API fallout.
**Pin strategy:** hmac 0.12.1 estate-wide — see `~/workspace/dogfood/audit/rollout/HMAC-PIN-STRATEGY.md`.

**This repo:**
- Commit(s): 9acf2f3
- Tests: 10/10
- Change: CallOk API: X[".."] => X.output[".."].
- Method: mechanical, test-only, zero behavior change. Selective staging; lane WIP (if any) left untouched.
