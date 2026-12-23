# Measured-Boot Event Log

Status: implemented software-only event log and PCR accumulator.

## 1. Measurement vs enforcement

- **Enforcement** decides whether a component may run (see
  [`secure-boot.md`](secure-boot.md)).
- **Measurement** records what happened so that a later verifier can inspect or
  attest to it.

A measurement log does not by itself stop anything. In RAMPART the boot driver
records both accepted and rejected components; the rejection is an enforcement
decision, and the record is evidence. A log can be complete and honest-looking
while the code that produced it is compromised. This is why the log is
hash-chained and why its head can be anchored in the audit log.

## 2. Event model

`src/measured_boot/mod.rs`:

```rust
pub struct MeasuredEvent {
    pub seq: u64,
    pub event_id: String,
    pub kind: EventKind,
    pub subject: String,
    pub digest: Digest32,        // measurement of the subject
    pub outcome: EventOutcome,   // verified / rejected / recorded / error
    pub key_id: Option<KeyId>,
    pub prev: Digest32,          // previous record digest
    pub record: Digest32,        // seal over all fields above
}
```

Event kinds: `boot-started`, `component-verified`, `component-rejected`,
`policy-decision`, `integrity-change`, `update-validated`, `update-rejected`,
`monitor-error`, `boot-completed`.

The record seal is:

```
record = SHA-256( "RAMPART/measured-event/v1" || canonical(seq, event_id, kind,
                    subject, digest, outcome, key_id, prev) )
```

The domain label and every field are length-prefixed or fixed-width, so the
input is unambiguous. `seq` is assigned by the log, not the caller, and must be
contiguous from zero. `event_id` must be unique within a log.

## 3. Hash chain and PCR

For events `e0..en-1`:

```
prev(e0) = 0^32
prev(ei) = record(ei-1)
record(ei) = H(domain || fields(ei) || prev(ei))
```

The rolling PCR is a replayable extend accumulator:

```
pcr0 = 0^32
pcri = SHA-256( "RAMPART/measured-pcr/v1" || pcr(i-1) || record(ei) )
```

`EventLog::pcr()` recomputes it from the log. It is **not** a TPM PCR: there is
no hardware register the attacker cannot rewrite. It demonstrates the extend
operation and gives a compact comparison value if the final value is recorded
elsewhere.

## 4. Validation

`EventLog::verify()` checks, for every record:

1. `seq == index` (detects deletion and reordering by sequence);
2. `prev == previous record` (detects reordering/splicing even with rewritten
   sequence numbers);
3. unique `event_id`;
4. `record == recomputed seal` (detects field modification).

`EventLog::from_jsonl` parses line-delimited JSON and then verifies the whole
chain before returning a log. A malformed line, duplicate ID, broken link, or
modified record is rejected.

## 5. What the log can and cannot prove

Can, under assumptions:

- a log that verifies is internally consistent and unmodified relative to its
  own chain;
- comparing its head or PCR with an externally recorded value detects a
  wholesale replacement (the CLI exposes `--expect-head`).

Cannot:

- prove the measurement source was trustworthy or that the log contains every
  event;
- resist an attacker who rewrites the whole log **and** any external anchor;
- provide confidentiality: records are plaintext;
- provide hardware-backed attestation.

The integration test
`whole_measured_log_replacement_is_only_detectable_via_external_anchor`
constructs a different self-consistent log and shows that only the externally
recorded head distinguishes it.

## 6. Persistence and concurrency

- JSONL, one record per line, exported/imported as text.
- `save` writes the whole log with `sync_data`.
- The log is an in-memory structure with no file lock; concurrent writers to
  the same file are not supported. The audit log is the durable, locked record
  store; measured logs are typically short-lived boot evidence.
- Duplicate event IDs are rejected on append and on import.

## 7. Comparison with hardware measured boot

| Property | RAMPART software log | TPM measured boot |
|---|---|---|
| Extend operation | implemented in software | PCRs in tamper-resistant hardware |
| Rewrite resistance | only via external anchor | PCR values cannot be forged without TPM compromise |
| Event log trust | same as log source | log is untrusted; PCR is the root of comparison |
| Attestation | none | TPM quote can sign PCR values |
| Platform dependency | none | TPM/firmware support |

RAMPART does not claim TPM-equivalent properties. The software log is useful for
development, verification testing, and as an event model that a hardware-backed
implementation could later feed.

## 8. Tests and benchmarks

Tests: `valid_log_verifies`, `modified_event_is_detected`,
`removed_event_is_detected`, `reordered_events_are_detected`,
`duplicate_event_id_is_rejected_on_append`, `jsonl_round_trip_verifies`,
`jsonl_with_tampered_line_is_rejected`, `malformed_jsonl_is_rejected`,
`pcr_changes_when_chain_changes`, plus the property test
`any_tampered_measured_event_is_rejected`.

Measured performance (see [`benchmark-methodology.md`](benchmark-methodology.md)
for environment and caveats):

| Events | Verify time |
|---:|---:|
| 100 | 0.489 ms |
| 1,000 | 4.116 ms |
| 10,000 | 40.923 ms |

Append cost stays roughly constant (~3.5–4.2 µs) as the log grows.
