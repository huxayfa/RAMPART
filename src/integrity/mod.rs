//! Integrity baseline creation and bounded-corpus rescanning.
//!
//! Detection is not prevention. A scan compares the current state of a corpus
//! against a signed baseline and reports modified, missing, and unexpected
//! entries. Files are opened with `O_NOFOLLOW` and hashed through the open
//! descriptor; metadata is compared before and after the read to detect
//! concurrent replacement or modification. That narrows but does not remove
//! time-of-check/time-of-use risk: an attacker who can change files after the
//! scan (or who controls the scanner process) is outside what this detects.
//!
//! Baselines record relative paths, content digests, sizes, kinds, and modes.
//! They do not record ownership, extended attributes, or timestamps; mtimes are
//! used only for race detection, not drift comparison.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::Metadata;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canonical::{domain_separated, push_str, push_u64, Canonical};
use crate::crypto::{sha256, Digest32, SignatureBlock};
use crate::domains;
use crate::trust::{SigningIdentity, TrustError, TrustStore};

pub const BASELINE_FORMAT: &str = "rampart.integrity-baseline.v1";

#[derive(Debug, thiserror::Error)]
pub enum IntegrityError {
    #[error("malformed baseline: {0}")]
    Malformed(String),
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("baseline signer subject does not match the trusted key subject")]
    SignerIdentityMismatch,
    #[error("baseline scope mismatch: expected {expected:?}, found {actual:?}")]
    ScopeMismatch { expected: String, actual: String },
    #[error("baseline scan was incomplete: {0}")]
    IncompleteScan(String),
    #[error("root path is not a directory: {0}")]
    NotADirectory(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

impl EntryKind {
    pub fn label(self) -> &'static str {
        match self {
            EntryKind::File => "file",
            EntryKind::Directory => "directory",
            EntryKind::Symlink => "symlink",
        }
    }
}

/// One recorded corpus entry. `digest` is the content hash for files, the hash
/// of the link target for symlinks, and all-zero for directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineEntry {
    pub kind: EntryKind,
    pub digest: Digest32,
    pub size: u64,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub format: String,
    pub scope_label: String,
    pub created_ms: u64,
    pub signer_subject: String,
    pub entries: BTreeMap<String, BaselineEntry>,
}

impl Baseline {
    pub fn validate(&self) -> Result<(), IntegrityError> {
        if self.format != BASELINE_FORMAT {
            return Err(IntegrityError::Malformed(format!(
                "unsupported format {:?}",
                self.format
            )));
        }
        if self.scope_label.trim().is_empty() || self.scope_label.len() > 256 {
            return Err(IntegrityError::Malformed("invalid scope label".into()));
        }
        if self.signer_subject.trim().is_empty() {
            return Err(IntegrityError::Malformed("empty signer subject".into()));
        }
        for (path, entry) in &self.entries {
            validate_relative_path(path)?;
            if entry.mode > 0o7777 {
                return Err(IntegrityError::Malformed(format!(
                    "invalid mode for {path:?}"
                )));
            }
            if entry.kind == EntryKind::Directory && entry.size != 0 {
                return Err(IntegrityError::Malformed(format!(
                    "directory {path:?} has a non-zero size"
                )));
            }
        }
        Ok(())
    }
}

fn validate_relative_path(path: &str) -> Result<(), IntegrityError> {
    if path.is_empty() || path.starts_with('/') {
        return Err(IntegrityError::Malformed(format!(
            "baseline path {path:?} is empty or absolute"
        )));
    }
    if path
        .split('/')
        .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(IntegrityError::Malformed(format!(
            "baseline path {path:?} is not normalized and relative"
        )));
    }
    Ok(())
}

impl Canonical for Baseline {
    fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, &self.format);
        push_str(out, &self.scope_label);
        push_u64(out, self.created_ms);
        push_str(out, &self.signer_subject);
        push_u64(out, self.entries.len() as u64);
        for (path, entry) in &self.entries {
            push_str(out, path);
            push_str(out, entry.kind.label());
            entry.digest.encode(out);
            push_u64(out, entry.size);
            push_u64(out, entry.mode as u64);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBaseline {
    pub baseline: Baseline,
    pub signature: SignatureBlock,
}

impl SignedBaseline {
    pub fn signing_message(&self) -> Vec<u8> {
        domain_separated(domains::INTEGRITY_BASELINE, &self.baseline)
    }

    pub fn sign(baseline: Baseline, identity: &SigningIdentity) -> Self {
        let key_id = identity.key_id();
        let mut signed = Self {
            baseline,
            signature: SignatureBlock {
                algorithm: crate::crypto::ED25519.to_string(),
                key_id: key_id.clone(),
                signature: String::new(),
            },
        };
        signed.signature =
            SignatureBlock::sign(&key_id, &identity.signing_key, &signed.signing_message());
        signed
    }

    pub fn to_json_pretty(&self) -> Result<String, IntegrityError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(value: &str) -> Result<Self, IntegrityError> {
        Ok(serde_json::from_str(value)?)
    }

    /// Verify the signer is trusted and authorized for this scope, then the
    /// signature, then the optional expected scope binding.
    pub fn verify(
        &self,
        trust: &TrustStore,
        now_ms: u64,
        expected_scope: Option<&str>,
    ) -> Result<Baseline, IntegrityError> {
        self.baseline.validate()?;
        self.signature.validate_shape()?;
        let key = trust.authorize_integrity(
            &self.signature.key_id,
            &self.baseline.scope_label,
            now_ms,
        )?;
        if key.subject != self.baseline.signer_subject {
            return Err(IntegrityError::SignerIdentityMismatch);
        }
        self.signature
            .verify(&key.verifying_key()?, &self.signing_message())?;
        if let Some(expected) = expected_scope {
            if expected != self.baseline.scope_label {
                return Err(IntegrityError::ScopeMismatch {
                    expected: expected.to_string(),
                    actual: self.baseline.scope_label.clone(),
                });
            }
        }
        Ok(self.baseline.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AnomalyKind {
    Modified {
        expected: Digest32,
        actual: Digest32,
    },
    KindChanged {
        expected: EntryKind,
        actual: EntryKind,
    },
    MetadataChanged {
        expected_mode: u32,
        actual_mode: u32,
    },
    Missing,
    Unexpected,
    RaceSuspected {
        reason: String,
    },
    UnsupportedFileType {
        description: String,
    },
    ReadError {
        message: String,
    },
    UnsupportedPathEncoding,
}

impl AnomalyKind {
    pub fn label(&self) -> &'static str {
        match self {
            AnomalyKind::Modified { .. } => "modified",
            AnomalyKind::KindChanged { .. } => "kind-changed",
            AnomalyKind::MetadataChanged { .. } => "metadata-changed",
            AnomalyKind::Missing => "missing",
            AnomalyKind::Unexpected => "unexpected",
            AnomalyKind::RaceSuspected { .. } => "race-suspected",
            AnomalyKind::UnsupportedFileType { .. } => "unsupported-file-type",
            AnomalyKind::ReadError { .. } => "read-error",
            AnomalyKind::UnsupportedPathEncoding => "unsupported-path-encoding",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Anomaly {
    pub path: String,
    pub kind: AnomalyKind,
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Normalized relative paths to skip, including descendants.
    pub exclusions: BTreeSet<String>,
}

impl ScanOptions {
    fn is_excluded(&self, path: &str) -> bool {
        self.exclusions
            .iter()
            .any(|excluded| path == excluded || path.starts_with(&format!("{excluded}/")))
    }
}

/// Fault-injection and instrumentation seam. Production callers use
/// [`NoopObserver`]; tests can act on a file after it has been read but before
/// its post-read metadata check.
pub trait ScanObserver {
    fn after_read(&mut self, _path: &Path) {}
}

pub struct NoopObserver;

impl ScanObserver for NoopObserver {}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub root: String,
    pub scanned: usize,
    pub unchanged: usize,
    pub anomalies: Vec<Anomaly>,
    pub completed: bool,
}

impl ScanReport {
    pub fn is_clean(&self) -> bool {
        self.completed && self.anomalies.is_empty()
    }

    pub fn summary_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "\"report-error\"".to_string())
    }
}

struct Collected {
    entries: BTreeMap<String, BaselineEntry>,
    anomalies: Vec<Anomaly>,
    complete: bool,
}

/// Scan a corpus against a baseline. The baseline's scope is not inferred from
/// the filesystem; callers that verified a signed baseline should also pass the
/// expected scope to that verification.
pub fn scan(
    root: &Path,
    baseline: &Baseline,
    options: &ScanOptions,
    observer: &mut dyn ScanObserver,
) -> Result<ScanReport, IntegrityError> {
    let collected = collect(root, options, observer)?;
    let mut anomalies = collected.anomalies;
    for (path, expected) in &baseline.entries {
        match collected.entries.get(path) {
            None => anomalies.push(Anomaly {
                path: path.clone(),
                kind: AnomalyKind::Missing,
            }),
            Some(actual) => {
                if actual.kind != expected.kind {
                    anomalies.push(Anomaly {
                        path: path.clone(),
                        kind: AnomalyKind::KindChanged {
                            expected: expected.kind,
                            actual: actual.kind,
                        },
                    });
                } else {
                    if actual.digest != expected.digest {
                        anomalies.push(Anomaly {
                            path: path.clone(),
                            kind: AnomalyKind::Modified {
                                expected: expected.digest,
                                actual: actual.digest,
                            },
                        });
                    }
                    if actual.mode != expected.mode {
                        anomalies.push(Anomaly {
                            path: path.clone(),
                            kind: AnomalyKind::MetadataChanged {
                                expected_mode: expected.mode,
                                actual_mode: actual.mode,
                            },
                        });
                    }
                    if actual.size != expected.size && actual.digest == expected.digest {
                        // Same content but different size is contradictory; it
                        // means the recorded size was wrong or the entry changed
                        // in a way the digest did not capture.
                        anomalies.push(Anomaly {
                            path: path.clone(),
                            kind: AnomalyKind::MetadataChanged {
                                expected_mode: expected.mode,
                                actual_mode: actual.mode,
                            },
                        });
                    }
                }
            }
        }
    }
    for path in collected.entries.keys() {
        if !baseline.entries.contains_key(path) {
            anomalies.push(Anomaly {
                path: path.clone(),
                kind: AnomalyKind::Unexpected,
            });
        }
    }
    anomalies.sort_by(|a, b| a.path.cmp(&b.path).then(a.kind.label().cmp(b.kind.label())));
    anomalies.dedup();
    let unchanged = baseline
        .entries
        .iter()
        .filter(|(path, expected)| {
            collected.entries.get(*path) == Some(expected)
                && !anomalies.iter().any(|anomaly| &anomaly.path == *path)
        })
        .count();
    Ok(ScanReport {
        root: root.display().to_string(),
        scanned: collected.entries.len(),
        unchanged,
        anomalies,
        completed: collected.complete,
    })
}

/// Build a baseline. Fails if any entry produced an incomplete observation
/// (read error, race, unsupported type); a baseline of an unknown corpus is
/// worse than no baseline.
pub fn create_baseline(
    root: &Path,
    scope_label: &str,
    signer_subject: &str,
    created_ms: u64,
    options: &ScanOptions,
    observer: &mut dyn ScanObserver,
) -> Result<Baseline, IntegrityError> {
    let collected = collect(root, options, observer)?;
    if !collected.anomalies.is_empty() || !collected.complete {
        return Err(IntegrityError::IncompleteScan(serde_json::to_string(
            &collected.anomalies,
        )?));
    }
    let baseline = Baseline {
        format: BASELINE_FORMAT.to_string(),
        scope_label: scope_label.to_string(),
        created_ms,
        signer_subject: signer_subject.to_string(),
        entries: collected.entries,
    };
    baseline.validate()?;
    Ok(baseline)
}

fn collect(
    root: &Path,
    options: &ScanOptions,
    observer: &mut dyn ScanObserver,
) -> Result<Collected, IntegrityError> {
    let metadata = std::fs::symlink_metadata(root)?;
    if !metadata.is_dir() {
        return Err(IntegrityError::NotADirectory(root.display().to_string()));
    }
    let mut collected = Collected {
        entries: BTreeMap::new(),
        anomalies: Vec::new(),
        complete: true,
    };
    walk(root, Path::new(""), options, observer, &mut collected);
    Ok(collected)
}

fn walk(
    root: &Path,
    relative: &Path,
    options: &ScanOptions,
    observer: &mut dyn ScanObserver,
    collected: &mut Collected,
) {
    let absolute = root.join(relative);
    let read_dir = match std::fs::read_dir(&absolute) {
        Ok(read_dir) => read_dir,
        Err(error) => {
            collected.anomalies.push(Anomaly {
                path: relative.display().to_string(),
                kind: AnomalyKind::ReadError {
                    message: error.to_string(),
                },
            });
            collected.complete = false;
            return;
        }
    };
    let mut children: Vec<PathBuf> = read_dir
        .filter_map(|entry| entry.ok().map(|entry| PathBuf::from(entry.file_name())))
        .collect();
    children.sort();
    for name in children {
        let child_relative = relative.join(&name);
        let Some(child_str) = child_relative.to_str().map(str::to_string) else {
            collected.anomalies.push(Anomaly {
                path: child_relative.display().to_string(),
                kind: AnomalyKind::UnsupportedPathEncoding,
            });
            collected.complete = false;
            continue;
        };
        if options.is_excluded(&child_str) {
            continue;
        }
        let child_absolute = root.join(&child_relative);
        let metadata = match std::fs::symlink_metadata(&child_absolute) {
            Ok(metadata) => metadata,
            Err(error) => {
                collected.anomalies.push(Anomaly {
                    path: child_str,
                    kind: AnomalyKind::ReadError {
                        message: error.to_string(),
                    },
                });
                collected.complete = false;
                continue;
            }
        };
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            match std::fs::read_link(&child_absolute) {
                Ok(target) => {
                    let bytes = os_str_bytes(target.as_os_str());
                    collected.entries.insert(
                        child_str,
                        BaselineEntry {
                            kind: EntryKind::Symlink,
                            digest: sha256(&bytes),
                            size: bytes.len() as u64,
                            mode: mode_of(&metadata),
                        },
                    );
                }
                Err(error) => {
                    collected.anomalies.push(Anomaly {
                        path: child_str,
                        kind: AnomalyKind::ReadError {
                            message: error.to_string(),
                        },
                    });
                    collected.complete = false;
                }
            }
        } else if file_type.is_dir() {
            collected.entries.insert(
                child_str,
                BaselineEntry {
                    kind: EntryKind::Directory,
                    digest: Digest32::ZERO,
                    size: 0,
                    mode: mode_of(&metadata),
                },
            );
            walk(root, &child_relative, options, observer, collected);
        } else if file_type.is_file() {
            match read_regular_file(&child_absolute, observer) {
                Ok((entry, race)) => {
                    if let Some(reason) = race {
                        collected.anomalies.push(Anomaly {
                            path: child_str.clone(),
                            kind: AnomalyKind::RaceSuspected { reason },
                        });
                        collected.complete = false;
                    }
                    collected.entries.insert(child_str, entry);
                }
                Err(error) => {
                    collected.anomalies.push(Anomaly {
                        path: child_str,
                        kind: AnomalyKind::ReadError {
                            message: error.to_string(),
                        },
                    });
                    collected.complete = false;
                }
            }
        } else {
            collected.anomalies.push(Anomaly {
                path: child_str,
                kind: AnomalyKind::UnsupportedFileType {
                    description: format!("{:?}", metadata.file_type()),
                },
            });
            collected.complete = false;
        }
    }
}

fn read_regular_file(
    path: &Path,
    observer: &mut dyn ScanObserver,
) -> std::io::Result<(BaselineEntry, Option<String>)> {
    use std::fs::OpenOptions;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Never follow a symlink, and never block on a FIFO swapped in after
        // the directory entry was inspected.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let before = file.metadata()?;
    if !before.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    observer.after_read(path);
    let after = file.metadata()?;
    let race = metadata_race(&before, &after);
    let digest = Digest32::of(hasher.finalize().into());
    Ok((
        BaselineEntry {
            kind: EntryKind::File,
            digest,
            size,
            mode: mode_of(&before),
        },
        race,
    ))
}

#[cfg(unix)]
fn mode_of(metadata: &Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(metadata: &Metadata) -> u32 {
    if metadata.permissions().readonly() {
        0o444
    } else {
        0o644
    }
}

#[cfg(unix)]
fn metadata_race(before: &Metadata, after: &Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    if before.dev() != after.dev() || before.ino() != after.ino() {
        return Some("file identity changed during read".into());
    }
    if before.len() != after.len() {
        return Some("file size changed during read".into());
    }
    if before.mtime() != after.mtime() || before.mtime_nsec() != after.mtime_nsec() {
        return Some("file mtime changed during read".into());
    }
    if before.ctime() != after.ctime() || before.ctime_nsec() != after.ctime_nsec() {
        return Some("file ctime changed during read".into());
    }
    None
}

#[cfg(not(unix))]
fn metadata_race(before: &Metadata, after: &Metadata) -> Option<String> {
    if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
        return Some("file metadata changed during read".into());
    }
    None
}

#[cfg(unix)]
fn os_str_bytes(value: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn os_str_bytes(value: &OsStr) -> Vec<u8> {
    value.to_string_lossy().as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::KeyRole;

    const NOW: u64 = 1_700_000_000_000;
    const SCOPE: &str = "test-corpus";

    fn corpus() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a.txt"), b"alpha").unwrap();
        std::fs::write(dir.path().join("sub/b.txt"), b"beta").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("a.txt", dir.path().join("link")).unwrap();
        dir
    }

    fn baseline_for(dir: &tempfile::TempDir, signer: &str) -> Baseline {
        create_baseline(
            dir.path(),
            SCOPE,
            signer,
            NOW,
            &ScanOptions::default(),
            &mut NoopObserver,
        )
        .unwrap()
    }

    fn clean_scan(dir: &tempfile::TempDir, baseline: &Baseline) -> ScanReport {
        scan(
            dir.path(),
            baseline,
            &ScanOptions::default(),
            &mut NoopObserver,
        )
        .unwrap()
    }

    #[test]
    fn unchanged_corpus_is_clean() {
        let dir = corpus();
        let baseline = baseline_for(&dir, "integrity-signer");
        let report = clean_scan(&dir, &baseline);
        assert!(report.is_clean(), "{:?}", report);
        assert_eq!(report.unchanged, baseline.entries.len());
    }

    #[test]
    fn modified_file_is_detected() {
        let dir = corpus();
        let baseline = baseline_for(&dir, "integrity-signer");
        std::fs::write(dir.path().join("a.txt"), b"tampered").unwrap();
        let report = clean_scan(&dir, &baseline);
        assert!(!report.is_clean());
        assert!(report
            .anomalies
            .iter()
            .any(|anomaly| anomaly.path == "a.txt"
                && matches!(anomaly.kind, AnomalyKind::Modified { .. })));
    }

    #[test]
    fn missing_file_is_detected() {
        let dir = corpus();
        let baseline = baseline_for(&dir, "integrity-signer");
        std::fs::remove_file(dir.path().join("a.txt")).unwrap();
        let report = clean_scan(&dir, &baseline);
        assert!(report
            .anomalies
            .iter()
            .any(|anomaly| anomaly.path == "a.txt" && anomaly.kind == AnomalyKind::Missing));
    }

    #[test]
    fn unexpected_file_is_detected() {
        let dir = corpus();
        let baseline = baseline_for(&dir, "integrity-signer");
        std::fs::write(dir.path().join("sub/new.txt"), b"new").unwrap();
        let report = clean_scan(&dir, &baseline);
        assert!(report.anomalies.iter().any(
            |anomaly| anomaly.path == "sub/new.txt" && anomaly.kind == AnomalyKind::Unexpected
        ));
    }

    #[cfg(unix)]
    #[test]
    fn mode_change_is_detected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = corpus();
        let baseline = baseline_for(&dir, "integrity-signer");
        std::fs::set_permissions(
            dir.path().join("a.txt"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let report = clean_scan(&dir, &baseline);
        assert!(report
            .anomalies
            .iter()
            .any(|anomaly| anomaly.path == "a.txt"
                && matches!(anomaly.kind, AnomalyKind::MetadataChanged { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_retarget_is_detected() {
        let dir = corpus();
        let baseline = baseline_for(&dir, "integrity-signer");
        std::fs::remove_file(dir.path().join("link")).unwrap();
        std::os::unix::fs::symlink("sub/b.txt", dir.path().join("link")).unwrap();
        let report = clean_scan(&dir, &baseline);
        assert!(report.anomalies.iter().any(|anomaly| anomaly.path == "link"
            && matches!(anomaly.kind, AnomalyKind::Modified { .. })));
    }

    #[test]
    fn exclusions_are_honored() {
        let dir = corpus();
        let mut options = ScanOptions::default();
        options.exclusions.insert("sub".into());
        let baseline = create_baseline(
            dir.path(),
            SCOPE,
            "integrity-signer",
            NOW,
            &options,
            &mut NoopObserver,
        )
        .unwrap();
        assert!(!baseline.entries.contains_key("sub/b.txt"));
        let report = scan(dir.path(), &baseline, &options, &mut NoopObserver).unwrap();
        assert!(report.is_clean(), "{report:?}");
    }

    struct MutatingObserver {
        target: PathBuf,
    }

    impl ScanObserver for MutatingObserver {
        fn after_read(&mut self, path: &Path) {
            if path == self.target {
                std::fs::write(path, b"changed after read but before fstat").unwrap();
            }
        }
    }

    #[test]
    fn concurrent_modification_during_read_is_flagged() {
        let dir = corpus();
        let baseline = baseline_for(&dir, "integrity-signer");
        let mut observer = MutatingObserver {
            target: dir.path().join("a.txt"),
        };
        let report = scan(
            dir.path(),
            &baseline,
            &ScanOptions::default(),
            &mut observer,
        )
        .unwrap();
        assert!(!report.completed);
        assert!(report
            .anomalies
            .iter()
            .any(|anomaly| anomaly.path == "a.txt"
                && matches!(anomaly.kind, AnomalyKind::RaceSuspected { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn special_files_are_reported_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        let c_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path, owned temp directory.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let baseline = Baseline {
            format: BASELINE_FORMAT.into(),
            scope_label: SCOPE.into(),
            created_ms: NOW,
            signer_subject: "signer".into(),
            entries: BTreeMap::new(),
        };
        let report = scan(
            dir.path(),
            &baseline,
            &ScanOptions::default(),
            &mut NoopObserver,
        )
        .unwrap();
        assert!(!report.completed);
        assert!(report
            .anomalies
            .iter()
            .any(|anomaly| matches!(anomaly.kind, AnomalyKind::UnsupportedFileType { .. })));
    }

    #[test]
    fn signed_baseline_round_trip() {
        let dir = corpus();
        let signer = SigningIdentity::generate("integrity-signer");
        let baseline = baseline_for(&dir, &signer.subject);
        let signed = SignedBaseline::sign(baseline.clone(), &signer);
        let trust = TrustStore::new(
            1,
            vec![signer.trusted_key(
                vec![KeyRole::IntegritySigner {
                    scopes: vec![SCOPE.into()],
                }],
                None,
                None,
                false,
            )],
        );
        let verified = signed.verify(&trust, NOW, Some(SCOPE)).unwrap();
        assert_eq!(verified, baseline);
    }

    #[test]
    fn signed_baseline_tamper_is_rejected() {
        let dir = corpus();
        let signer = SigningIdentity::generate("integrity-signer");
        let baseline = baseline_for(&dir, &signer.subject);
        let mut signed = SignedBaseline::sign(baseline, &signer);
        signed.baseline.created_ms += 1;
        let trust = TrustStore::new(
            1,
            vec![signer.trusted_key(
                vec![KeyRole::IntegritySigner {
                    scopes: vec![SCOPE.into()],
                }],
                None,
                None,
                false,
            )],
        );
        assert!(signed.verify(&trust, NOW, Some(SCOPE)).is_err());
    }

    #[test]
    fn signed_baseline_wrong_scope_is_rejected() {
        let dir = corpus();
        let signer = SigningIdentity::generate("integrity-signer");
        let baseline = baseline_for(&dir, &signer.subject);
        let signed = SignedBaseline::sign(baseline, &signer);
        let trust = TrustStore::new(
            1,
            vec![signer.trusted_key(
                vec![KeyRole::IntegritySigner {
                    scopes: vec![SCOPE.into()],
                }],
                None,
                None,
                false,
            )],
        );
        assert!(matches!(
            signed.verify(&trust, NOW, Some("other-scope")),
            Err(IntegrityError::ScopeMismatch { .. })
        ));
    }

    #[test]
    fn baseline_rejects_path_traversal_entries() {
        let mut baseline = Baseline {
            format: BASELINE_FORMAT.into(),
            scope_label: SCOPE.into(),
            created_ms: NOW,
            signer_subject: "signer".into(),
            entries: BTreeMap::new(),
        };
        baseline.entries.insert(
            "../escape".into(),
            BaselineEntry {
                kind: EntryKind::File,
                digest: Digest32::ZERO,
                size: 0,
                mode: 0o644,
            },
        );
        assert!(baseline.validate().is_err());
    }
}
