//! End-to-end boot verification, measurement, audit, and checkpoint flow.

use rampart::audit::{AuditKind, AuditLog, AuditOutcome};
use rampart::measured_boot::{EventKind, EventLog, EventOutcome};
use rampart::trust::{KeyRole, SigningIdentity, TrustStore};
use rampart::verification::boot::{
    verify_boot, BootComponent, BootManifest, BootPolicy, BootPolicyEntry, BOOT_MANIFEST_FORMAT,
    BOOT_POLICY_FORMAT,
};

const NOW: u64 = 1_700_000_000_000;
const TARGET: &str = "x86_64-test";

struct Setup {
    audit_anchor: SigningIdentity,
    trust: TrustStore,
    manifest: BootManifest,
}

fn setup() -> Setup {
    let policy_signer = SigningIdentity::generate("policy-signer");
    let bootloader = SigningIdentity::generate("bootloader-signer");
    let kernel = SigningIdentity::generate("kernel-signer");
    let audit_anchor = SigningIdentity::generate("audit-anchor");
    let trust = TrustStore::new(
        1,
        vec![
            policy_signer.trusted_key(
                vec![KeyRole::ComponentSigner {
                    components: vec!["boot-policy".into()],
                }],
                None,
                None,
                false,
            ),
            audit_anchor.trusted_key(vec![KeyRole::AuditAnchor], None, None, false),
        ],
    );
    let policy = BootPolicy {
        format: BOOT_POLICY_FORMAT.into(),
        target: TARGET.into(),
        entries: vec![
            BootPolicyEntry {
                component_id: "bootloader".into(),
                component_type: "bootloader".into(),
                subject: bootloader.subject.clone(),
                public_key: bootloader.public_key_hex(),
            },
            BootPolicyEntry {
                component_id: "kernel".into(),
                component_type: "kernel".into(),
                subject: kernel.subject.clone(),
                public_key: kernel.public_key_hex(),
            },
        ],
        not_after_ms: Some(NOW + 3_600_000),
    };
    let policy_component = BootComponent::policy(&policy, &policy_signer, NOW).unwrap();
    let bootloader_component = BootComponent::sign(
        "bootloader",
        "bootloader",
        "1.0.0",
        TARGET,
        b"bootloader image".to_vec(),
        &bootloader,
        NOW,
    )
    .unwrap();
    let kernel_component = BootComponent::sign(
        "kernel",
        "kernel",
        "1.0.0",
        TARGET,
        b"kernel image".to_vec(),
        &kernel,
        NOW,
    )
    .unwrap();
    Setup {
        audit_anchor,
        trust,
        manifest: BootManifest {
            format: BOOT_MANIFEST_FORMAT.into(),
            target: TARGET.into(),
            policy: policy_component,
            components: vec![bootloader_component, kernel_component],
        },
    }
}

fn audit_outcome(outcome: EventOutcome) -> AuditOutcome {
    match outcome {
        EventOutcome::Verified => AuditOutcome::Success,
        EventOutcome::Rejected => AuditOutcome::Denied,
        EventOutcome::Recorded => AuditOutcome::Recorded,
        EventOutcome::Error => AuditOutcome::Error,
    }
}

#[test]
fn verified_boot_is_measured_audited_and_checkpointed() {
    let s = setup();
    let mut measured = EventLog::new();
    let outcome = verify_boot(&s.manifest, &s.trust, NOW, &mut measured).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut audit = AuditLog::open(&dir.path().join("audit.jsonl"), None).unwrap();
    for event in measured.events() {
        audit
            .append_with_id(
                format!("aud-{}", event.event_id),
                NOW,
                AuditKind::BootMeasurement,
                event.subject.clone(),
                audit_outcome(event.outcome),
                serde_json::json!({
                    "seq": event.seq,
                    "kind": event.kind.label(),
                    "record": event.record.to_string(),
                })
                .to_string(),
            )
            .unwrap();
    }
    assert_eq!(audit.len(), measured.len());
    audit.verify().unwrap();

    let checkpoint = audit.checkpoint(&s.audit_anchor, &s.trust, NOW).unwrap();
    audit.verify_checkpoint(&checkpoint, &s.trust, NOW).unwrap();

    // The checkpoint commits to the audit head, and the audit records commit
    // to every measured-event record digest.
    assert_eq!(checkpoint.head, audit.head());
    assert_eq!(checkpoint.record_count as usize, measured.len());
    assert_eq!(outcome.log_head, measured.head());
}

#[test]
fn whole_measured_log_replacement_is_only_detectable_via_external_anchor() {
    let s = setup();
    let mut measured = EventLog::new();
    let outcome = verify_boot(&s.manifest, &s.trust, NOW, &mut measured).unwrap();

    // An attacker with full log control can build a different self-consistent
    // history. The hash chain alone does not stop that.
    let mut forged = EventLog::new();
    for (index, event) in measured.events().iter().enumerate() {
        forged
            .append(
                event.event_id.clone(),
                event.kind,
                format!("forged-{index}"),
                event.digest,
                event.outcome,
                event.key_id.clone(),
            )
            .unwrap();
    }
    forged.verify().unwrap();
    assert_ne!(forged.head(), outcome.log_head);

    // The externally recorded head is what distinguishes the histories. Here
    // it is held in memory; in the audit flow it is committed in an audit
    // record and optionally a signed checkpoint.
    assert_eq!(outcome.log_head, measured.head());
}

#[test]
fn rejected_boot_is_measured_and_does_not_produce_an_outcome() {
    let mut s = setup();
    s.manifest.components[1].payload[0] ^= 0xff;
    let mut measured = EventLog::new();
    assert!(verify_boot(&s.manifest, &s.trust, NOW, &mut measured).is_err());
    let last = measured.events().last().unwrap();
    assert_eq!(last.kind, EventKind::ComponentRejected);
    assert_eq!(last.outcome, EventOutcome::Rejected);
    measured.verify().unwrap();
}
