# Integrity Monitor

Status: implemented in `src/integrity/mod.rs`; signed baselines, rescanning,
race detection, and benchmarking are exercised.

## 1. Model

The monitor observes a bounded file corpus rooted at a directory. A scan
compares the corpus against a baseline of relative paths:

```rust
pub struct BaselineEntry {
    pub kind: EntryKind,   // file | directory | symlink
    pub digest: Digest32,  // file content, symlink target, or zero for dirs
    pub size: u64,
    pub mode: u32,         // permission bits
}
```

Directories are recorded (so a replaced directory is visible), but only files
and symlink targets are hashed. Ownership, extended attributes, ACLs, and
timestamps are not part of the baseline. Timestamps are used for race detection
only.

## 2. Signed baseline

A `Baseline` carries `format`, `scope_label`, `created_ms`, `signer_subject`,
and the sorted entry map. Its canonical encoding covers all of those fields and
each entry. `SignedBaseline::verify(trust, now, expected_scope)` requires:

- a well-formed baseline (`rampart.integrity-baseline.v1`);
- normalized relative paths (no absolute paths, `.` or `..` components);
- a signature block with a supported algorithm and valid shape;
- a key authorized by the trust store as `integrity-signer` for the baseline's
  scope, unrevoked and within its validity window;
- signer subject matching the baseline's declared subject;
- a valid Ed25519 signature over the canonical encoding;
- if the caller supplies an expected scope, exact equality with the baseline's
  scope label.

The test corpus and the baseline are separate: the baseline can be stored
outside the scanned tree and passed in at scan time.

## 3. Scan algorithm

`scan(root, baseline, options, observer)`:

1. Walk the tree recursively, sorted for determinism, without following
   symlinks.
2. For each regular file:
   - open with `O_NOFOLLOW | O_NONBLOCK` (never follow a swapped symlink, never
     block on a FIFO swapped in after inspection);
   - `fstat` before reading;
   - stream SHA-256 in 64 KiB chunks through the open descriptor;
   - call the observer hook (a fault-injection seam used by tests);
   - `fstat` after reading;
   - compare device, inode, size, mtime, and ctime; any difference is a
     `RaceSuspected` anomaly and the scan is incomplete.
3. For symlinks, hash the link target; for directories, record mode; for special
   files (FIFO, socket, device), record `UnsupportedFileType` without opening.
4. Compare the observed map with the baseline:
   - baseline path absent → `Missing`;
   - kind differs → `KindChanged`;
   - content digest differs → `Modified`;
   - mode differs → `MetadataChanged`;
   - observed path absent from baseline → `Unexpected`.
5. Sort and de-duplicate anomalies. `completed` is false if any observation was
   unreliable.

Exclusions are normalized relative paths and their descendants (for example,
the baseline file itself if it lives inside the corpus).

## 4. What counts as a violation

- any `Modified`, `KindChanged`, `Missing`, `Unexpected`, `MetadataChanged`,
  `RaceSuspected`, `ReadError`, `UnsupportedFileType`, or
  `UnsupportedPathEncoding` anomaly;
- an incomplete scan (`completed == false`) is not clean even if no named
  anomaly remains.

`ScanReport::is_clean()` requires both an empty anomaly list and a completed
scan. Baseline creation fails outright if any observation is unreliable: a
baseline of an unknown corpus is worse than no baseline.

## 5. TOCTOU and race conditions

The scanner narrows but cannot eliminate time-of-check/time-of-use windows:

- between the directory listing and `open`, a path can be replaced; `O_NOFOLLOW`
  and post-open `fstat` comparisons catch the common cases;
- after the scan completes, the file can change; detection is periodic, not
  preventive;
- the scanner process itself can be compromised;
- an attacker who can change the baseline and the trust anchor can redefine
  "correct".

The `concurrent_modification_during_read_is_flagged` test uses an observer that
rewrites the file after hashing but before the post-read `fstat`, and requires a
`RaceSuspected` anomaly.

## 6. Tests

- `unchanged_corpus_is_clean`
- `modified_file_is_detected`
- `missing_file_is_detected`
- `unexpected_file_is_detected`
- `mode_change_is_detected`
- `symlink_retarget_is_detected`
- `exclusions_are_honored`
- `concurrent_modification_during_read_is_flagged`
- `special_files_are_reported_without_blocking`
- `signed_baseline_round_trip`
- `signed_baseline_tamper_is_rejected`
- `signed_baseline_wrong_scope_is_rejected`
- `baseline_rejects_path_traversal_entries`
- integration: `integrity_drift_is_detected_audited_and_checkpointed`,
  `tampered_signed_baseline_is_rejected`

## 7. Performance

Single-host measurement for 4 KiB files:

| Files | Scan time |
|---:|---:|
| 10 | 0.461 ms |
| 100 | 4.261 ms |
| 1,000 | 42.954 ms |

Cost is dominated by hashing and per-file syscalls; at the measured SHA-256
throughput (~137 MiB/s for large inputs on this CPU), 1,000 × 4 KiB is roughly
4 MiB of hashing plus 1,000 open/read/stat sequences.

## 8. Limitations

- Detects only changes to the recorded properties of files under the scanned
  root.
- Does not detect in-memory compromise, rootkits that hide files from the
  scanner, or changes after the scan.
- No fanotify/inotify continuous monitoring, no kernel-level integrity (IMA),
  no TPM attestation.
- Baselines must be protected; a signed baseline is only as strong as the
  trust store and the key.
- A malicious or compromised scanner can lie.

Related: [`audit-model.md`](audit-model.md),
[`trust-model.md`](trust-model.md).
