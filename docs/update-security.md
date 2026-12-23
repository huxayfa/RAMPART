# Update Security and Rollback Protection

Status: implemented in `src/updates/mod.rs`.

## 1. Package format

A package is a directory:

```
package/
├── package.json          signed manifest
└── payloads/
    ├── kernel            component payload
    └── bootloader
```

Manifest (`rampart.update-package.v1`):

| Field | Purpose |
|---|---|
| `package_id` | human/audit identity |
| `target` | platform the package is for |
| `version` | offered semantic version |
| `min_accepted_version` | floor declared by the publisher |
| `update_sequence` | monotonically increasing sequence for replay defense |
| `components[]` | `{id, SHA-256 digest, size}` |
| `signer_subject` | claimed signer identity |
| `issued_at_ms` | issue time (future-dated packages rejected beyond 5 min skew) |

The signature is Ed25519 over the domain-separated canonical manifest
(`RAMPART/update-package/v1`). The manifest is JSON for inspection, but the
signed bytes are re-derived from validated fields, not from the JSON text.

## 2. Loading rules

`PackageImage::load` enforces:

- manifest shape: format label, non-empty IDs/target/subject, at least one
  component;
- component IDs are unique and restricted to `[A-Za-z0-9._-]`, at most 128
  characters, and never `.` or `..` (they become filenames; this blocks path
  traversal);
- the payload directory contains **exactly** the manifest's component set:
  missing files and unexpected extra files are both errors;
- only regular files are accepted; per-component and total payload sizes are
  bounded (64 MiB / 256 MiB).

## 3. Verification

`verify_package(image, context)`:

1. manifest shape and installed-state format;
2. signature block shape;
3. trust-store lookup of the signing key, validity/revocation, and
   `update-signer` authorization **for the signed target**;
4. signer subject equals the trusted key's subject;
5. Ed25519 signature verification;
6. signed target equals the system target;
7. issue time is not too far in the future;
8. every payload size and SHA-256 digest matches the manifest;
9. `min_accepted_version <= version`;
10. `version > installed.version`;
11. `update_sequence > installed.update_sequence`.

Step 3 uses the manifest's target, then step 6 binds it to the caller's target,
so a key authorized for another platform cannot be smuggled in by passing a
different expected target.

`VerifiedPackage` has private fields and is only produced by this function.

## 4. Rollback protection: what is real

| Mechanism | Implemented | Strength |
|---|---|---|
| Reject `version <= installed` | yes | software policy |
| Reject `sequence <= installed` | yes | software replay defense |
| Publisher-declared `min_accepted_version` | yes | policy consistency only; local state is the real floor |
| Re-check on-disk state immediately before apply | yes | closes a verify→apply race inside one process |
| Hardware monotonic counter / TPM NV | **no** | not available in this host harness |
| Signed installed state with anti-replay | **no** | state is a plain file |

`InstalledState` is an ordinary JSON file. An attacker who can write it can set
the floor back to genesis and install an older package. RAMPART therefore claims
**software-enforced rollback policy**, not rollback resistance. Real protection
requires protected monotonic state (TPM NV counter, secure element, or
equivalent), and even then the update verifier must be part of a trusted boot
chain.

## 5. Applying an update

`ApplyLayout` uses:

```
image/
├── CURRENT                    pointer file (atomic rename target)
└── generations/
    ├── 10-fw-1.1.0/
    │   ├── package.json       original signed manifest
    │   ├── state.json         installed state for this generation
    │   └── payloads/...
    └── 11-fw-1.2.0/
```

`apply_verified`:

1. reads `CURRENT` (if any) and re-checks version/sequence against the
   on-disk committed state;
2. creates a new generation directory (refuses to reuse an existing one);
3. writes payloads, the signed manifest, and `state.json` durably;
4. calls the `before_commit` fault-injection hook;
5. atomically writes `CURRENT` with the new generation name
   (`atomic_write`: temp file, fsync, rename, directory fsync);
6. calls `after_commit`, then reads back the committed state.

Crash behavior:

- **Before the `CURRENT` rename**: the old generation remains authoritative;
  the new generation is an orphan. No automatic promotion or deletion occurs.
- **After the rename**: the new generation is complete (all content was
  fsynced before the pointer), so `CURRENT` never points at a partial install.
- **Corrupt/missing pointer target**: `read_current` returns an error rather
  than silently falling back to an older generation.

Interrupted-update tests:
`interrupted_apply_leaves_old_generation_authoritative` (unit) and
`interrupted_update_preserves_previous_generation_and_reports_orphan`
(integration) require the old `CURRENT` to remain unchanged and the staged
generation to remain as an orphan.

## 6. Performance

Single-host measurement for 64 KiB components:

| Components | Verify time |
|---:|---:|
| 1 | 0.570 ms |
| 10 | 4.545 ms |
| 50 | 24.731 ms |

Cost is dominated by SHA-256 over the payloads plus one Ed25519 verification.

## 7. Limitations

- No hardware-backed rollback protection; state is writable by the same user.
- The `CURRENT` pointer and generations are not signed as a whole; an attacker
  can point at any complete generation they can write. Version policy is
  checked against `state.json` in that generation, which the attacker can also
  forge.
- No delta updates, compression, or transport security; packages are local
  directories.
- No revocation/freshness check for the update signer beyond the trust store's
  offline data.
- A valid signature does not mean the update is safe: it means it came from an
  authorized key and matches the manifest.
- Payloads are loaded into memory with a 256 MiB cap; very large packages are
  out of scope.
- Cleanup of orphan generations is an operator action; the framework does not
  delete evidence automatically.

Related: [`trust-model.md`](trust-model.md), [`audit-model.md`](audit-model.md),
[`limitations.md`](limitations.md).
