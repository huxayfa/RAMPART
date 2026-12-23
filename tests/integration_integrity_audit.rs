//! End-to-end integrity baseline, scan, audit, checkpoint, and export flow.

use rampart::audit::{detail_json, AuditKind, AuditLog, AuditOutcome};
use rampart::integrity::{
    create_baseline, scan, NoopObserver, ScanOptions, SignedBaseline, BASELINE_FORMAT,
};
use rampart::trust::{KeyRole, SigningIdentity, TrustStore};

const NOW: u64 = 1_700_000_000_000;
const SCOPE: &str = "demo-corpus";

fn corpus() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), b"setting = true\n").unwrap();
    std::fs::write(dir.path().join("service.bin"), b"\x7fELF pretend binary").unwrap();
    dir
}

#[test]
fn integrity_drift_is_detected_audited_and_checkpointed() {
    let dir = corpus();
    let signer = SigningIdentity::generate("integrity-signer");
    let anchor = SigningIdentity::generate("audit-anchor");
    let trust = TrustStore::new(
        1,
        vec![
            signer.trusted_key(
                vec![KeyRole::IntegritySigner {
                    scopes: vec![SCOPE.into()],
                }],
                None,
                None,
                false,
            ),
            anchor.trusted_key(vec![KeyRole::AuditAnchor], None, None, false),
        ],
    );

    let baseline = create_baseline(
        dir.path(),
        SCOPE,
        &signer.subject,
        NOW,
        &ScanOptions::default(),
        &mut NoopObserver,
    )
    .unwrap();
    let signed = SignedBaseline::sign(baseline, &signer);
    let verified = signed.verify(&trust, NOW, Some(SCOPE)).unwrap();
    let clean = scan(
        dir.path(),
        &verified,
        &ScanOptions::default(),
        &mut NoopObserver,
    )
    .unwrap();
    assert!(clean.is_clean(), "{clean:?}");

    std::fs::write(dir.path().join("config.toml"), b"setting = false\n").unwrap();
    std::fs::write(dir.path().join("new-service.bin"), b"unexpected").unwrap();
    std::fs::remove_file(dir.path().join("service.bin")).unwrap();
    let drift = scan(
        dir.path(),
        &verified,
        &ScanOptions::default(),
        &mut NoopObserver,
    )
    .unwrap();
    assert!(!drift.is_clean());
    assert!(drift.anomalies.iter().any(|a| a.path == "config.toml"));
    assert!(drift.anomalies.iter().any(|a| a.path == "new-service.bin"));
    assert!(drift.anomalies.iter().any(|a| a.path == "service.bin"));

    let work = tempfile::tempdir().unwrap();
    let mut audit = AuditLog::open(&work.path().join("audit.jsonl"), None).unwrap();
    for anomaly in &drift.anomalies {
        audit
            .append(
                AuditKind::IntegrityChange,
                anomaly.path.clone(),
                AuditOutcome::Failure,
                detail_json(anomaly),
            )
            .unwrap();
    }
    audit.verify().unwrap();
    let checkpoint = audit.checkpoint(&anchor, &trust, NOW).unwrap();
    audit.verify_checkpoint(&checkpoint, &trust, NOW).unwrap();

    let exported = work.path().join("exported-audit.jsonl");
    audit.export_to(&exported).unwrap();
    AuditLog::verify_file(&exported).unwrap();
    assert!(AuditLog::verify_file(&exported).unwrap().records >= drift.anomalies.len());
}

#[test]
fn tampered_signed_baseline_is_rejected() {
    let dir = corpus();
    let signer = SigningIdentity::generate("integrity-signer");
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
    let baseline = create_baseline(
        dir.path(),
        SCOPE,
        &signer.subject,
        NOW,
        &ScanOptions::default(),
        &mut NoopObserver,
    )
    .unwrap();
    let mut signed = SignedBaseline::sign(baseline, &signer);
    signed.baseline.entries.clear();
    assert!(signed.verify(&trust, NOW, Some(SCOPE)).is_err());
    assert_eq!(signed.baseline.format, BASELINE_FORMAT);
}
