//! Tamper-evident audit log.
//!
//! Records are append-only, sequenced, hash-chained, and durably written. The
//! log refuses to append to a chain that does not verify, and a storage failure
//! is surfaced to the caller and marks the log degraded: events are never
//! silently dropped.
//!
//! Hash chaining detects modification *relative to a trusted head digest*.
//! A privileged attacker who can rewrite the entire log can produce another
//! self-consistent history. Signed checkpoints ([`SignedCheckpoint`]) exported
//! to a separately controlled destination are what raise the cost of that
//! attack. If the attacker also controls the checkpoint or its verification
//! key, the guarantee collapses; see `docs/audit-model.md`.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canonical::{domain_separated, domain_separated_raw, push_str, push_u64, Canonical};
use crate::crypto::{sha256, Digest32, KeyId, SignatureBlock};
use crate::domains;
use crate::trust::{SigningIdentity, TrustError, TrustStore};

pub const AUDIT_LOG_FORMAT: &str = "rampart.audit-log.v1";
pub const CHECKPOINT_FORMAT: &str = "rampart.audit-checkpoint.v1";
const MAX_DETAIL_BYTES: usize = 64 * 1024;
const MAX_SUBJECT_CHARS: usize = 512;
const MAX_EVENT_ID_CHARS: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit storage is unavailable: {0}")]
    Storage(#[from] std::io::Error),
    #[error("audit log is locked by another writer")]
    Locked,
    #[error("audit log capacity exceeded (max {max} bytes); event not recorded")]
    CapacityExceeded { max: u64 },
    #[error("audit log is degraded after a previous storage failure")]
    Degraded,
    #[error("malformed audit record on line {line}: {error}")]
    MalformedLine { line: usize, error: String },
    #[error("audit sequence gap at index {index}: expected {expected}, found {actual}")]
    SequenceGap {
        index: usize,
        expected: u64,
        actual: u64,
    },
    #[error("audit hash link broken at index {index} (seq {seq})")]
    BrokenLink { index: usize, seq: u64 },
    #[error("audit record modified at index {index} (seq {seq})")]
    BadRecordDigest { index: usize, seq: u64 },
    #[error("duplicate audit event id {id:?} at index {index}")]
    DuplicateEventId { index: usize, id: String },
    #[error("invalid audit field: {0}")]
    InvalidField(String),
    #[error("checkpoint does not match the audit log (checkpoint {checkpoint_count} records, head {checkpoint_head}; log {log_count} records)")]
    CheckpointMismatch {
        checkpoint_count: u64,
        checkpoint_head: Digest32,
        log_count: u64,
    },
    #[error("checkpoint is ahead of the audit log; records may have been truncated")]
    CheckpointAhead,
    #[error("checkpoint signer subject mismatch")]
    CheckpointSubjectMismatch,
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Structured categories for security-relevant audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditKind {
    ComponentVerification,
    BootMeasurement,
    PolicyDecision,
    IntegrityChange,
    UpdateValidation,
    UpdateRejection,
    RollbackRejection,
    MonitorError,
    AuditStorageError,
    TrustConfiguration,
    Checkpoint,
}

impl AuditKind {
    pub fn label(self) -> &'static str {
        match self {
            AuditKind::ComponentVerification => "component-verification",
            AuditKind::BootMeasurement => "boot-measurement",
            AuditKind::PolicyDecision => "policy-decision",
            AuditKind::IntegrityChange => "integrity-change",
            AuditKind::UpdateValidation => "update-validation",
            AuditKind::UpdateRejection => "update-rejection",
            AuditKind::RollbackRejection => "rollback-rejection",
            AuditKind::MonitorError => "monitor-error",
            AuditKind::AuditStorageError => "audit-storage-error",
            AuditKind::TrustConfiguration => "trust-configuration",
            AuditKind::Checkpoint => "checkpoint",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
    Error,
    Recorded,
}

impl AuditOutcome {
    pub fn label(self) -> &'static str {
        match self {
            AuditOutcome::Success => "success",
            AuditOutcome::Failure => "failure",
            AuditOutcome::Denied => "denied",
            AuditOutcome::Error => "error",
            AuditOutcome::Recorded => "recorded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub seq: u64,
    pub event_id: String,
    pub timestamp_ms: u64,
    pub kind: AuditKind,
    pub subject: String,
    pub outcome: AuditOutcome,
    /// Free-form structured detail (JSON text is recommended). Length-bounded.
    pub detail: String,
    pub prev: Digest32,
    pub record: Digest32,
}

impl AuditRecord {
    fn digest_input(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        push_u64(&mut payload, self.seq);
        push_str(&mut payload, &self.event_id);
        push_u64(&mut payload, self.timestamp_ms);
        push_str(&mut payload, self.kind.label());
        push_str(&mut payload, &self.subject);
        push_str(&mut payload, self.outcome.label());
        push_str(&mut payload, &self.detail);
        self.prev.encode(&mut payload);
        domain_separated_raw(domains::AUDIT_RECORD, &payload)
    }

    pub fn compute_record_digest(&self) -> Digest32 {
        sha256(&self.digest_input())
    }

    pub fn is_sealed(&self) -> bool {
        self.record == self.compute_record_digest()
    }

    fn validate_fields(&self) -> Result<(), AuditError> {
        if self.event_id.is_empty() || self.event_id.len() > MAX_EVENT_ID_CHARS {
            return Err(AuditError::InvalidField(
                "event_id must be non-empty and bounded".into(),
            ));
        }
        if self.subject.len() > MAX_SUBJECT_CHARS {
            return Err(AuditError::InvalidField("subject is too long".into()));
        }
        if self.detail.len() > MAX_DETAIL_BYTES {
            return Err(AuditError::InvalidField("detail is too long".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSummary {
    pub records: usize,
    pub head: Digest32,
    pub last_seq: Option<u64>,
}

/// A signed statement about the log's state at a point in time. Exporting this
/// outside the log's storage domain is what makes whole-log replacement
/// detectable later.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    pub format: String,
    pub record_count: u64,
    pub head: Digest32,
    pub timestamp_ms: u64,
    pub signer_subject: String,
    pub signature: SignatureBlock,
}

impl SignedCheckpoint {
    fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_str(&mut out, &self.format);
        push_u64(&mut out, self.record_count);
        self.head.encode(&mut out);
        push_u64(&mut out, self.timestamp_ms);
        push_str(&mut out, &self.signer_subject);
        domain_separated(domains::AUDIT_CHECKPOINT, &CheckpointBody(&out))
    }
}

struct CheckpointBody<'a>(&'a [u8]);

impl Canonical for CheckpointBody<'_> {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0);
    }
}

/// An open audit log holding an exclusive advisory lock for its lifetime.
#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    file: File,
    records: Vec<AuditRecord>,
    ids: BTreeSet<String>,
    head: Digest32,
    bytes: u64,
    max_bytes: Option<u64>,
    degraded: bool,
}

impl AuditLog {
    /// Open (creating if needed), lock, parse, and fully verify an audit log.
    /// A corrupt log is never extended.
    pub fn open(path: &Path, max_bytes: Option<u64>) -> Result<Self, AuditError> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        crate::platform::fs::lock_exclusive(&file).map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                AuditError::Locked
            } else {
                AuditError::Storage(error)
            }
        })?;
        let mut contents = String::new();
        (&file).read_to_string(&mut contents)?;
        let mut records = Vec::new();
        let mut ids = BTreeSet::new();
        for (index, line) in contents.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditRecord =
                serde_json::from_str(line).map_err(|error| AuditError::MalformedLine {
                    line: index + 1,
                    error: error.to_string(),
                })?;
            if !ids.insert(record.event_id.clone()) {
                return Err(AuditError::DuplicateEventId {
                    index: records.len(),
                    id: record.event_id,
                });
            }
            records.push(record);
        }
        let mut log = Self {
            path: path.to_path_buf(),
            file,
            records,
            ids,
            head: Digest32::ZERO,
            bytes: contents.len() as u64,
            max_bytes,
            degraded: false,
        };
        let summary = log.verify()?;
        log.head = summary.head;
        Ok(log)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn head(&self) -> Digest32 {
        self.head
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn max_bytes(&self) -> Option<u64> {
        self.max_bytes
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Append with a generated event id and the current wall-clock time.
    pub fn append(
        &mut self,
        kind: AuditKind,
        subject: impl Into<String>,
        outcome: AuditOutcome,
        detail: impl Into<String>,
    ) -> Result<&AuditRecord, AuditError> {
        let id = format!("aud-{:08}", self.records.len());
        self.append_with_id(id, Self::now_ms(), kind, subject, outcome, detail)
    }

    /// Append with caller-controlled identity and time (tests, imports,
    /// deterministic reports). Duplicate event IDs are rejected.
    pub fn append_with_id(
        &mut self,
        event_id: impl Into<String>,
        timestamp_ms: u64,
        kind: AuditKind,
        subject: impl Into<String>,
        outcome: AuditOutcome,
        detail: impl Into<String>,
    ) -> Result<&AuditRecord, AuditError> {
        if self.degraded {
            return Err(AuditError::Degraded);
        }
        let event_id = event_id.into();
        if self.ids.contains(&event_id) {
            return Err(AuditError::DuplicateEventId {
                index: self.records.len(),
                id: event_id,
            });
        }
        let mut record = AuditRecord {
            seq: self.records.len() as u64,
            event_id: event_id.clone(),
            timestamp_ms,
            kind,
            subject: subject.into(),
            outcome,
            detail: detail.into(),
            prev: self.head,
            record: Digest32::ZERO,
        };
        record.validate_fields()?;
        record.record = record.compute_record_digest();

        let mut line = serde_json::to_string(&record)?;
        line.push('\n');
        if let Some(max) = self.max_bytes {
            if self.bytes + line.len() as u64 > max {
                return Err(AuditError::CapacityExceeded { max });
            }
        }
        let previous_len = self.bytes;
        if let Err(error) = self.file.write_all(line.as_bytes()) {
            // Best-effort rollback of a partial append so the on-disk chain is
            // not left with a torn tail.
            let _ = self.file.set_len(previous_len);
            let _ = self.file.sync_data();
            self.degraded = true;
            return Err(AuditError::Storage(error));
        }
        if let Err(error) = self.file.sync_data() {
            self.degraded = true;
            return Err(AuditError::Storage(error));
        }
        self.bytes += line.len() as u64;
        self.head = record.record;
        self.ids.insert(event_id);
        self.records.push(record);
        Ok(self.records.last().expect("just pushed"))
    }

    /// Verify sequence continuity, links, seals, and unique event IDs.
    pub fn verify(&self) -> Result<AuditSummary, AuditError> {
        let mut previous = Digest32::ZERO;
        let mut ids = BTreeSet::new();
        for (index, record) in self.records.iter().enumerate() {
            if record.seq != index as u64 {
                return Err(AuditError::SequenceGap {
                    index,
                    expected: index as u64,
                    actual: record.seq,
                });
            }
            if record.prev != previous {
                return Err(AuditError::BrokenLink {
                    index,
                    seq: record.seq,
                });
            }
            if !ids.insert(record.event_id.clone()) {
                return Err(AuditError::DuplicateEventId {
                    index,
                    id: record.event_id.clone(),
                });
            }
            if !record.is_sealed() {
                return Err(AuditError::BadRecordDigest {
                    index,
                    seq: record.seq,
                });
            }
            previous = record.record;
        }
        Ok(AuditSummary {
            records: self.records.len(),
            head: previous,
            last_seq: self.records.last().map(|record| record.seq),
        })
    }

    /// Verify a log file without keeping it open or appending to it.
    pub fn verify_file(path: &Path) -> Result<AuditSummary, AuditError> {
        let text = std::fs::read_to_string(path)?;
        let mut records = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let record: AuditRecord =
                serde_json::from_str(line).map_err(|error| AuditError::MalformedLine {
                    line: index + 1,
                    error: error.to_string(),
                })?;
            records.push(record);
        }
        let log = AuditLogView { records };
        log.verify()
    }

    /// Sign a checkpoint of the current head with an authorized audit anchor.
    pub fn checkpoint(
        &self,
        anchor: &SigningIdentity,
        trust: &TrustStore,
        now_ms: u64,
    ) -> Result<SignedCheckpoint, AuditError> {
        trust.authorize_audit_anchor(&anchor.key_id(), now_ms)?;
        let mut checkpoint = SignedCheckpoint {
            format: CHECKPOINT_FORMAT.to_string(),
            record_count: self.records.len() as u64,
            head: self.head,
            timestamp_ms: now_ms,
            signer_subject: anchor.subject.clone(),
            signature: SignatureBlock {
                algorithm: crate::crypto::ED25519.to_string(),
                key_id: anchor.key_id(),
                signature: String::new(),
            },
        };
        checkpoint.signature = SignatureBlock::sign(
            &anchor.key_id(),
            &anchor.signing_key,
            &checkpoint.canonical(),
        );
        Ok(checkpoint)
    }

    /// Verify a checkpoint against this log. A checkpoint ahead of the log
    /// indicates truncation and is rejected.
    pub fn verify_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
        trust: &TrustStore,
        now_ms: u64,
    ) -> Result<(), AuditError> {
        if checkpoint.format != CHECKPOINT_FORMAT {
            return Err(AuditError::InvalidField(format!(
                "unsupported checkpoint format {:?}",
                checkpoint.format
            )));
        }
        let key = trust.authorize_audit_anchor(&checkpoint.signature.key_id, now_ms)?;
        if key.subject != checkpoint.signer_subject {
            return Err(AuditError::CheckpointSubjectMismatch);
        }
        checkpoint
            .signature
            .verify(&key.verifying_key()?, &checkpoint.canonical())?;
        if checkpoint.record_count as usize > self.records.len() {
            return Err(AuditError::CheckpointAhead);
        }
        let head = if checkpoint.record_count == 0 {
            Digest32::ZERO
        } else {
            self.records[checkpoint.record_count as usize - 1].record
        };
        if head != checkpoint.head {
            return Err(AuditError::CheckpointMismatch {
                checkpoint_count: checkpoint.record_count,
                checkpoint_head: checkpoint.head,
                log_count: self.records.len() as u64,
            });
        }
        Ok(())
    }

    /// Copy the verified log to a separately controlled destination.
    pub fn export_to(&self, destination: &Path) -> Result<AuditSummary, AuditError> {
        let summary = self.verify()?;
        let mut text = String::new();
        for record in &self.records {
            text.push_str(&serde_json::to_string(record)?);
            text.push('\n');
        }
        crate::platform::fs::atomic_write(destination, text.as_bytes())?;
        Ok(summary)
    }
}

/// Internal helper so file verification shares chain logic without an open
/// file handle.
struct AuditLogView {
    records: Vec<AuditRecord>,
}

impl AuditLogView {
    fn verify(&self) -> Result<AuditSummary, AuditError> {
        let mut previous = Digest32::ZERO;
        let mut ids = BTreeSet::new();
        for (index, record) in self.records.iter().enumerate() {
            if record.seq != index as u64 {
                return Err(AuditError::SequenceGap {
                    index,
                    expected: index as u64,
                    actual: record.seq,
                });
            }
            if record.prev != previous {
                return Err(AuditError::BrokenLink {
                    index,
                    seq: record.seq,
                });
            }
            if !ids.insert(record.event_id.clone()) {
                return Err(AuditError::DuplicateEventId {
                    index,
                    id: record.event_id.clone(),
                });
            }
            if !record.is_sealed() {
                return Err(AuditError::BadRecordDigest {
                    index,
                    seq: record.seq,
                });
            }
            previous = record.record;
        }
        Ok(AuditSummary {
            records: self.records.len(),
            head: previous,
            last_seq: self.records.last().map(|record| record.seq),
        })
    }
}

/// Serialize structured detail for an audit record.
pub fn detail_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"serialization-error\"".to_string())
}

/// Short display form of a key id for audit subjects.
pub fn key_subject(key_id: &KeyId) -> String {
    format!("key:{key_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::KeyRole;

    fn temp_log() -> (tempfile::TempDir, AuditLog) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = AuditLog::open(&path, None).unwrap();
        (dir, log)
    }

    fn append_sample(log: &mut AuditLog) {
        log.append_with_id(
            "evt-0",
            1_000,
            AuditKind::ComponentVerification,
            "bootloader",
            AuditOutcome::Success,
            "{\"result\":\"verified\"}",
        )
        .unwrap();
        log.append_with_id(
            "evt-1",
            1_001,
            AuditKind::PolicyDecision,
            "worker",
            AuditOutcome::Denied,
            "{\"resource\":\"file:/secret\"}",
        )
        .unwrap();
    }

    #[test]
    fn append_and_verify_round_trip() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        let summary = log.verify().unwrap();
        assert_eq!(summary.records, 2);
        assert_eq!(summary.head, log.head());
    }

    #[test]
    fn reopen_verifies_existing_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let mut log = AuditLog::open(&path, None).unwrap();
            append_sample(&mut log);
        }
        let log = AuditLog::open(&path, None).unwrap();
        assert_eq!(log.len(), 2);
        log.verify().unwrap();
    }

    #[test]
    fn modified_record_is_detected() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        log.records[0].detail = "{\"result\":\"tampered\"}".into();
        assert!(matches!(
            log.verify(),
            Err(AuditError::BadRecordDigest { index: 0, .. })
        ));
    }

    #[test]
    fn deleted_record_is_detected() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        log.records.remove(0);
        assert!(matches!(log.verify(), Err(AuditError::SequenceGap { .. })));
    }

    #[test]
    fn reordered_records_are_detected() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        log.records.swap(0, 1);
        assert!(matches!(log.verify(), Err(AuditError::SequenceGap { .. })));
    }

    #[test]
    fn duplicate_event_id_is_rejected() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        assert!(matches!(
            log.append_with_id(
                "evt-0",
                2_000,
                AuditKind::Checkpoint,
                "x",
                AuditOutcome::Recorded,
                "{}"
            ),
            Err(AuditError::DuplicateEventId { .. })
        ));
    }

    #[test]
    fn corrupt_file_is_not_extended() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        {
            let mut log = AuditLog::open(&path, None).unwrap();
            append_sample(&mut log);
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let tampered = text.replacen("verified", "evil", 1);
        std::fs::write(&path, tampered).unwrap();
        assert!(matches!(
            AuditLog::open(&path, None),
            Err(AuditError::BadRecordDigest { .. })
        ));
    }

    #[test]
    fn capacity_exhaustion_is_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut log = AuditLog::open(&path, Some(10)).unwrap();
        assert!(matches!(
            log.append(AuditKind::Checkpoint, "x", AuditOutcome::Recorded, "{}"),
            Err(AuditError::CapacityExceeded { .. })
        ));
        assert_eq!(log.len(), 0);
        assert_eq!(std::fs::read(&path).unwrap().len(), 0);
    }

    #[test]
    fn opening_a_directory_as_audit_log_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::create_dir(&path).unwrap();
        assert!(AuditLog::open(&path, None).is_err());
    }

    #[test]
    fn second_writer_is_locked_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let first = AuditLog::open(&path, None).unwrap();
        assert!(matches!(
            AuditLog::open(&path, None),
            Err(AuditError::Locked)
        ));
        drop(first);
        AuditLog::open(&path, None).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_failure_is_surfaced_and_degrades_the_log() {
        use std::os::fd::AsRawFd;
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        // Controlled fault injection: replace the log's descriptor with a
        // read-only /dev/null descriptor. Subsequent writes fail; nothing may
        // be silently dropped or added to the in-memory chain.
        let null = File::open("/dev/null").unwrap();
        // SAFETY: both descriptors are valid; dup2 atomically replaces the
        // target and closes the previous descriptor.
        assert!(unsafe { libc::dup2(null.as_raw_fd(), log.file.as_raw_fd()) } >= 0);
        let before = log.len();
        assert!(matches!(
            log.append(AuditKind::Checkpoint, "x", AuditOutcome::Recorded, "{}"),
            Err(AuditError::Storage(_))
        ));
        assert_eq!(log.len(), before);
        assert!(log.is_degraded());
        assert!(matches!(
            log.append(AuditKind::Checkpoint, "y", AuditOutcome::Recorded, "{}"),
            Err(AuditError::Degraded)
        ));
    }

    #[test]
    fn checkpoint_round_trip_and_tamper_detection() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        let anchor = SigningIdentity::generate("audit-anchor");
        let trust = TrustStore::new(
            1,
            vec![anchor.trusted_key(vec![KeyRole::AuditAnchor], None, None, false)],
        );
        let checkpoint = log.checkpoint(&anchor, &trust, 5_000).unwrap();
        log.verify_checkpoint(&checkpoint, &trust, 5_000).unwrap();

        let mut tampered = checkpoint.clone();
        tampered.head = Digest32::ZERO;
        assert!(log.verify_checkpoint(&tampered, &trust, 5_000).is_err());
    }

    #[test]
    fn checkpoint_ahead_of_log_is_rejected_as_truncation() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        let anchor = SigningIdentity::generate("audit-anchor");
        let trust = TrustStore::new(
            1,
            vec![anchor.trusted_key(vec![KeyRole::AuditAnchor], None, None, false)],
        );
        let checkpoint = log.checkpoint(&anchor, &trust, 5_000).unwrap();
        log.records.pop();
        assert!(matches!(
            log.verify_checkpoint(&checkpoint, &trust, 5_000),
            Err(AuditError::CheckpointAhead)
        ));
    }

    #[test]
    fn export_produces_verifiable_copy() {
        let (_dir, mut log) = temp_log();
        append_sample(&mut log);
        let destination_dir = tempfile::tempdir().unwrap();
        let destination = destination_dir.path().join("export.jsonl");
        log.export_to(&destination).unwrap();
        AuditLog::verify_file(&destination).unwrap();
    }
}
