# ADR 0006: Generation directories with an atomic CURRENT pointer

## Context

Applying an update must not leave a half-written image if it is interrupted.
Rollback protection must also not be undermined by the update mechanism itself.
The framework must be testable with disposable images.

## Decision

- Updates install into `generations/<sequence>-<package-id>/`.
- The authoritative generation is named by a `CURRENT` pointer file replaced
  with `atomic_write` (temp file, fsync, rename, directory fsync).
- All generation content is durably written before the pointer switch.
- `before_commit`/`after_commit` hooks allow deterministic interruption tests.
- A missing/corrupt pointer target is an error, never a silent fallback.
- Orphan generations are reported, not automatically deleted.
- Version and sequence are rechecked against on-disk state immediately before
  staging.

## Consequences

Positive: the commit point is a single atomic rename; interruption leaves the
old generation authoritative; tests can inject failure at the exact boundary.

Negative: `CURRENT` and state are not themselves signed, so an attacker who can
write the image directory can select/forge a generation; orphan cleanup is
manual; the approach is not A/B boot slot management with firmware integration.

## Alternatives

- In-place file overwrite: rejected (torn updates).
- Two-slot A/B with bootloader integration: stronger in a real system but out of
  scope without firmware/emulator integration.
- Directory rename swap: not atomic on Linux when the destination exists
  non-empty; the pointer approach is simpler and testable.
