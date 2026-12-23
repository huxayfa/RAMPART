//! Append-only, hash-chained measured-boot event log.
//!
//! Each event commits to the previous event's digest, so deletion, reordering,
//! or modification of an interior record breaks the chain. A software log is
//! not a hardware root of trust: an attacker who can rewrite the whole log can
//! produce a different self-consistent history. Anchoring the head digest
//! elsewhere (for example in a signed audit checkpoint) is what makes wholesale
//! replacement detectable, and even that only protects the anchor.
//!
//! The rolling PCR value is a *replayable accumulator*, not a TPM register. It
//! demonstrates the extend operation and lets a verifier compare an expected
//! final value; it does not provide hardware isolation.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canonical::{domain_separated, push_opt_str, push_str, push_u64, Canonical};
use crate::crypto::{sha256, Digest32, KeyId};
use crate::domains;

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error("event sequence gap at index {index}: expected {expected}, found {actual}")]
    SequenceGap {
        index: usize,
        expected: u64,
        actual: u64,
    },
    #[error("broken hash link at index {index} (seq {seq})")]
    BrokenLink { index: usize, seq: u64 },
    #[error("record digest mismatch at index {index} (seq {seq}): record was modified")]
    BadRecordDigest { index: usize, seq: u64 },
    #[error("duplicate event id {id:?} at index {index}")]
    DuplicateEventId { index: usize, id: String },
    #[error("malformed log line {line}: {error}")]
    MalformedLine { line: usize, error: String },
    #[error("event id must be non-empty and at most 256 characters")]
    InvalidEventId,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Event classes worth distinguishing in a boot measurement log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    BootStarted,
    ComponentVerified,
    ComponentRejected,
    PolicyDecision,
    IntegrityChange,
    UpdateValidated,
    UpdateRejected,
    MonitorError,
    BootCompleted,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            EventKind::BootStarted => "boot-started",
            EventKind::ComponentVerified => "component-verified",
            EventKind::ComponentRejected => "component-rejected",
            EventKind::PolicyDecision => "policy-decision",
            EventKind::IntegrityChange => "integrity-change",
            EventKind::UpdateValidated => "update-validated",
            EventKind::UpdateRejected => "update-rejected",
            EventKind::MonitorError => "monitor-error",
            EventKind::BootCompleted => "boot-completed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventOutcome {
    Verified,
    Rejected,
    Recorded,
    Error,
}

impl EventOutcome {
    pub fn label(self) -> &'static str {
        match self {
            EventOutcome::Verified => "verified",
            EventOutcome::Rejected => "rejected",
            EventOutcome::Recorded => "recorded",
            EventOutcome::Error => "error",
        }
    }
}

/// One hash-chained measurement record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredEvent {
    pub seq: u64,
    pub event_id: String,
    pub kind: EventKind,
    pub subject: String,
    pub digest: Digest32,
    pub outcome: EventOutcome,
    pub key_id: Option<KeyId>,
    pub prev: Digest32,
    pub record: Digest32,
}

impl MeasuredEvent {
    fn digest_input(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_u64(&mut out, self.seq);
        push_str(&mut out, &self.event_id);
        push_str(&mut out, self.kind.label());
        push_str(&mut out, &self.subject);
        self.digest.encode(&mut out);
        push_str(&mut out, self.outcome.label());
        push_opt_str(&mut out, self.key_id.as_ref().map(|id| id.as_str()));
        self.prev.encode(&mut out);
        domain_separated(domains::MEASURED_EVENT, &Bytes(&out))
    }

    pub fn compute_record_digest(&self) -> Digest32 {
        sha256(&self.digest_input())
    }

    pub fn is_sealed(&self) -> bool {
        self.record == self.compute_record_digest()
    }
}

struct Bytes<'a>(&'a [u8]);

impl Canonical for Bytes<'_> {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0);
    }
}

/// Summary returned by a successful log verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSummary {
    pub events: usize,
    pub head: Digest32,
    pub pcr: Digest32,
    pub last_seq: Option<u64>,
}

/// In-memory log with duplicate-ID tracking. Persistence is line-delimited
/// JSON; each line is independently parseable and the chain is verified on
/// load before the log is trusted.
#[derive(Debug, Clone, Default)]
pub struct EventLog {
    events: Vec<MeasuredEvent>,
    ids: BTreeSet<String>,
}

impl EventLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> &[MeasuredEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn head(&self) -> Digest32 {
        self.events
            .last()
            .map(|event| event.record)
            .unwrap_or(Digest32::ZERO)
    }

    /// Extend the rolling PCR with every record. SHA-256(domain || pcr || record).
    pub fn pcr(&self) -> Digest32 {
        let mut pcr = Digest32::ZERO;
        for event in &self.events {
            let mut out = Vec::new();
            pcr.encode(&mut out);
            event.record.encode(&mut out);
            pcr = sha256(&domain_separated(domains::MEASURED_PCR, &Bytes(&out)));
        }
        pcr
    }

    /// Append an event. Sequence and previous digest are assigned here; the
    /// caller cannot forge the chain position.
    pub fn append(
        &mut self,
        event_id: impl Into<String>,
        kind: EventKind,
        subject: impl Into<String>,
        digest: Digest32,
        outcome: EventOutcome,
        key_id: Option<KeyId>,
    ) -> Result<&MeasuredEvent, LogError> {
        let event_id = event_id.into();
        if event_id.is_empty() || event_id.len() > 256 {
            return Err(LogError::InvalidEventId);
        }
        if self.ids.contains(&event_id) {
            return Err(LogError::DuplicateEventId {
                index: self.events.len(),
                id: event_id,
            });
        }
        let mut event = MeasuredEvent {
            seq: self.events.len() as u64,
            event_id: event_id.clone(),
            kind,
            subject: subject.into(),
            digest,
            outcome,
            key_id,
            prev: self.head(),
            record: Digest32::ZERO,
        };
        event.record = event.compute_record_digest();
        self.ids.insert(event_id);
        self.events.push(event);
        Ok(self.events.last().expect("just pushed"))
    }

    /// Verify sequence continuity, hash links, record seals, and unique IDs.
    pub fn verify(&self) -> Result<LogSummary, LogError> {
        let mut ids = BTreeSet::new();
        let mut previous = Digest32::ZERO;
        for (index, event) in self.events.iter().enumerate() {
            let expected = index as u64;
            if event.seq != expected {
                return Err(LogError::SequenceGap {
                    index,
                    expected,
                    actual: event.seq,
                });
            }
            if event.prev != previous {
                return Err(LogError::BrokenLink {
                    index,
                    seq: event.seq,
                });
            }
            if !ids.insert(event.event_id.clone()) {
                return Err(LogError::DuplicateEventId {
                    index,
                    id: event.event_id.clone(),
                });
            }
            if !event.is_sealed() {
                return Err(LogError::BadRecordDigest {
                    index,
                    seq: event.seq,
                });
            }
            previous = event.record;
        }
        Ok(LogSummary {
            events: self.events.len(),
            head: previous,
            pcr: self.pcr(),
            last_seq: self.events.last().map(|event| event.seq),
        })
    }

    pub fn to_jsonl(&self) -> Result<String, LogError> {
        let mut out = String::new();
        for event in &self.events {
            out.push_str(&serde_json::to_string(event).map_err(|error| {
                LogError::MalformedLine {
                    line: 0,
                    error: error.to_string(),
                }
            })?);
            out.push('\n');
        }
        Ok(out)
    }

    /// Parse and fully verify a JSONL log. A parsed-but-invalid log is rejected.
    pub fn from_jsonl(text: &str) -> Result<Self, LogError> {
        let mut log = Self::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let event: MeasuredEvent =
                serde_json::from_str(line).map_err(|error| LogError::MalformedLine {
                    line: index + 1,
                    error: error.to_string(),
                })?;
            if !log.ids.insert(event.event_id.clone()) {
                return Err(LogError::DuplicateEventId {
                    index: log.events.len(),
                    id: event.event_id,
                });
            }
            log.events.push(event);
        }
        log.verify()?;
        Ok(log)
    }

    pub fn save(&self, path: &Path) -> Result<(), LogError> {
        use std::io::Write;
        let text = self.to_jsonl()?;
        let mut file = std::fs::File::create(path)?;
        file.write_all(text.as_bytes())?;
        file.sync_data()?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, LogError> {
        Self::from_jsonl(&std::fs::read_to_string(path)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_log() -> EventLog {
        let mut log = EventLog::new();
        log.append(
            "evt-0",
            EventKind::BootStarted,
            "test-platform",
            sha256(b"boot"),
            EventOutcome::Recorded,
            None,
        )
        .unwrap();
        log.append(
            "evt-1",
            EventKind::ComponentVerified,
            "bootloader",
            sha256(b"bootloader"),
            EventOutcome::Verified,
            None,
        )
        .unwrap();
        log.append(
            "evt-2",
            EventKind::ComponentVerified,
            "kernel",
            sha256(b"kernel"),
            EventOutcome::Verified,
            None,
        )
        .unwrap();
        log
    }

    #[test]
    fn valid_log_verifies() {
        let log = sample_log();
        let summary = log.verify().unwrap();
        assert_eq!(summary.events, 3);
        assert_eq!(summary.head, log.head());
        assert_eq!(summary.pcr, log.pcr());
    }

    #[test]
    fn modified_event_is_detected() {
        let mut log = sample_log();
        log.events[1].subject = "kernel".into();
        assert!(matches!(
            log.verify(),
            Err(LogError::BadRecordDigest { index: 1, .. })
        ));
    }

    #[test]
    fn removed_event_is_detected() {
        let mut log = sample_log();
        log.events.remove(1);
        assert!(matches!(log.verify(), Err(LogError::SequenceGap { .. })));
    }

    #[test]
    fn reordered_events_are_detected() {
        let mut log = sample_log();
        log.events.swap(1, 2);
        assert!(matches!(log.verify(), Err(LogError::SequenceGap { .. })));
    }

    #[test]
    fn duplicate_event_id_is_rejected_on_append() {
        let mut log = sample_log();
        assert!(matches!(
            log.append(
                "evt-1",
                EventKind::ComponentVerified,
                "kernel",
                sha256(b"kernel"),
                EventOutcome::Verified,
                None
            ),
            Err(LogError::DuplicateEventId { .. })
        ));
    }

    #[test]
    fn jsonl_round_trip_verifies() {
        let log = sample_log();
        let text = log.to_jsonl().unwrap();
        let loaded = EventLog::from_jsonl(&text).unwrap();
        assert_eq!(loaded.len(), log.len());
        assert_eq!(loaded.head(), log.head());
    }

    #[test]
    fn jsonl_with_tampered_line_is_rejected() {
        let log = sample_log();
        let mut text = log.to_jsonl().unwrap();
        text = text.replacen("bootloader", "evil", 1);
        assert!(matches!(
            EventLog::from_jsonl(&text),
            Err(LogError::BadRecordDigest { .. })
        ));
    }

    #[test]
    fn malformed_jsonl_is_rejected() {
        assert!(matches!(
            EventLog::from_jsonl("{not json}\n"),
            Err(LogError::MalformedLine { .. })
        ));
    }

    #[test]
    fn pcr_changes_when_chain_changes() {
        let log = sample_log();
        let mut other = sample_log();
        other
            .append(
                "evt-3",
                EventKind::BootCompleted,
                "test-platform",
                sha256(b"done"),
                EventOutcome::Recorded,
                None,
            )
            .unwrap();
        assert_ne!(log.pcr(), other.pcr());
    }
}
