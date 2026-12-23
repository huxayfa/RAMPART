# Audit Model

Status: implemented in `src/audit/mod.rs`.

## 1. Record model

```rust
pub struct AuditRecord {
    pub seq: u64,             // contiguous from 0
    pub event_id: String,     // unique within the log
    pub timestamp_ms: u64,
    pub kind: AuditKind,
    pub subject: String,
    pub outcome: AuditOutcome,
    pub detail: String,       // bounded structured detail (JSON recommended)
    pub prev: Digest32,       // previous record digest
    pub record: Digest32,     // seal over all fields above
}
```

Kinds: `component-verification`, `boot-measurement`, `policy-decision`,
`integrity-change`, `update-validation`, `update-rejection`,
`rollback-rejection`, `monitor-error`, `audit-storage-error`,
`trust-configuration`, `checkpoint`.

Outcomes: `success`, `failure`, `denied`, `error`, `recorded`.

The seal is
`SHA-256("RAMPART/audit-record/v1" || canonical(seq, event_id, timestamp, kind,
subject, outcome, detail, prev))`, with length-prefixed framing.

## 2. Storage protocol

`AuditLog::open(path, max_bytes)`:

1. opens the file read+append (creating it if needed);
2. takes a non-blocking exclusive `flock` for the lifetime of the log
   (cooperative single-writer enforcement; a second open fails with `Locked`);
3. reads and parses all records;
4. verifies the whole chain and unique event IDs;
5. refuses to open a corrupt chain.

`append`:

1. refuses if the log is degraded;
2. validates fields (event id, subject, detail length);
3. rejects duplicate event IDs;
4. constructs the record with assigned sequence and previous head;
5. enforces an optional byte capacity **before** writing;
6. writes the full JSON line and `fsync`s;
7. on write failure, attempts to truncate back to the previous length, marks
   the log degraded, and returns the storage error;
8. only after a successful durable write updates in-memory state.

No event is silently dropped: failures are returned to the caller, and a
degraded log refuses further appends rather than pretending to record them.

## 3. Verification

`verify()` checks sequence continuity, previous-link equality, seals, and
unique event IDs. `verify_file(path)` performs the same checks on a copy
without taking the writer lock.

## 4. Checkpoints and export

A `SignedCheckpoint` contains `record_count`, `head`, `timestamp_ms`,
`signer_subject`, and an Ed25519 signature by a trust-store `audit-anchor` key
over a domain-separated canonical encoding.

- `checkpoint(anchor, trust, now)` refuses to sign if the anchor is not
  authorized/valid.
- `verify_checkpoint(checkpoint, trust, now)` verifies the signer, subject,
  signature, and then:
  - rejects a checkpoint whose `record_count` exceeds the log length
    (`CheckpointAhead` → evidence of truncation);
  - requires the record at that position to have the checkpoint's head digest
    (`CheckpointMismatch`).
- `export_to(destination)` verifies the log and atomically writes a copy to a
  separately controlled destination.

## 5. What hash chaining does and does not prove

Under the assumption that a checkpoint or head digest survives outside the
attacker's control:

- modifying, deleting, reordering, or splicing records is detectable;
- truncating below a checkpoint's record count is detectable;
- replacing the whole log with a different self-consistent chain is detectable
  by comparing the checkpoint.

Without such an anchor:

- an attacker with full write access can rebuild the entire chain;
- hash chaining provides no confidentiality;
- a compromised audit-anchor key defeats checkpoint verification;
- records after the last checkpoint are not protected against truncation.

The audit log is evidence, not prevention. It also cannot make a compromised
verifier honest about what it chose to record.

## 6. Failure behavior

| Condition | Behavior |
|---|---|
| Another writer holds the lock | `Locked` error; no append |
| Capacity exhausted | `CapacityExceeded`; event not written; caller must handle |
| Write/sync I/O error | `Storage` error; log degraded; later appends `Degraded` |
| Partial write | best-effort truncate to previous length, then degraded |
| Corrupt existing log | open fails; never extended |
| Anchor key unauthorized/expired | checkpoint fails |
| Checkpoint ahead of log | `CheckpointAhead` |

The security choice is to prefer losing availability (the event is not stored)
over silently losing a record or storing a torn one. Operators must monitor
the returned errors and the `degraded` flag.

## 7. Tests

Storage and chain: `append_and_verify_round_trip`,
`reopen_verifies_existing_chain`, `modified_record_is_detected`,
`deleted_record_is_detected`, `reordered_records_are_detected`,
`duplicate_event_id_is_rejected`, `corrupt_file_is_not_extended`,
`capacity_exhaustion_is_explicit`, `second_writer_is_locked_out`,
`write_failure_is_surfaced_and_degrades_the_log`,
`opening_a_directory_as_audit_log_is_an_error`,
`checkpoint_round_trip_and_tamper_detection`,
`checkpoint_ahead_of_log_is_rejected_as_truncation`,
`export_produces_verifiable_copy`.

Negative/integration: `reordered_audit_records_are_rejected_on_open`,
`truncated_audit_record_is_rejected`,
`verified_boot_is_measured_audited_and_checkpointed`,
`integrity_drift_is_detected_audited_and_checkpointed`.

## 8. Performance

Single-host measurement:

| Operation | Result |
|---|---|
| append with `fsync` | 6.316 µs/op |
| verify 204 records | 483.296 µs |

`fsync` latency depends heavily on the filesystem and storage device; the
development host uses a fast local filesystem. These numbers are not guarantees
for other systems.

## 9. Limitations

- No protection against a privileged attacker who can rewrite the log **and**
  every checkpoint.
- No automatic remote shipping or WORM storage; export is a local file copy.
- `flock` is advisory: an uncooperative writer can ignore it.
- Detail fields are free-form text; consumers must not treat them as a
  trustworthy structured schema without validation.
- Timestamps come from the host clock and are not trustworthy for ordering;
  sequence numbers are the ordering mechanism.
- Retention, rotation, and key management are operational concerns left to a
  deployment.

Related: [`measured-boot.md`](measured-boot.md),
[`trust-model.md`](trust-model.md), [`invariants.md`](invariants.md).
