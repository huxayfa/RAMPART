//! End-to-end signed update verification, application, rollback rejection,
//! and interrupted-update recovery on disposable test images.

use std::collections::BTreeMap;

use rampart::audit::{AuditKind, AuditLog, AuditOutcome};
use rampart::crypto::sha256;
use rampart::trust::{KeyRole, SigningIdentity, TrustStore};
use rampart::updates::{
    apply_verified, read_current, verify_package, ApplyHooks, ApplyLayout, InstalledState,
    NoopHooks, PackageComponent, PackageImage, PackageManifest, SignedPackage, UpdateContext,
    UpdateError, Version, PACKAGE_FORMAT, STATE_FORMAT,
};

const NOW: u64 = 1_700_000_000_000;
const TARGET: &str = "x86_64-test";

fn package(
    signer: &SigningIdentity,
    version: Version,
    sequence: u64,
    payloads: &[(&str, &[u8])],
) -> PackageImage {
    let components: Vec<PackageComponent> = payloads
        .iter()
        .map(|(id, bytes)| PackageComponent {
            id: (*id).to_string(),
            digest: sha256(bytes),
            size: bytes.len() as u64,
        })
        .collect();
    let manifest = PackageManifest {
        format: PACKAGE_FORMAT.into(),
        package_id: format!("fw-{version}"),
        target: TARGET.into(),
        version,
        min_accepted_version: Version::new(1, 0, 0),
        update_sequence: sequence,
        components,
        signer_subject: signer.subject.clone(),
        issued_at_ms: NOW - 1_000,
    };
    let signed = SignedPackage::sign(manifest, signer).unwrap();
    PackageImage {
        signed,
        payloads: payloads
            .iter()
            .map(|(id, bytes)| (id.to_string(), bytes.to_vec()))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn trust_for(signer: &SigningIdentity) -> TrustStore {
    TrustStore::new(
        1,
        vec![signer.trusted_key(
            vec![KeyRole::UpdateSigner {
                targets: vec![TARGET.into()],
            }],
            None,
            None,
            false,
        )],
    )
}

fn installed(version: Version, sequence: u64) -> InstalledState {
    InstalledState {
        format: STATE_FORMAT.into(),
        package_id: format!("fw-{version}"),
        version,
        update_sequence: sequence,
        installed_at_ms: NOW - 10_000,
    }
}

struct InterruptingHook;

impl ApplyHooks for InterruptingHook {
    fn before_commit(&mut self) -> Result<(), String> {
        Err("simulated power loss before commit".into())
    }
}

#[test]
fn update_verifies_applies_and_is_audited() {
    let signer = SigningIdentity::generate("update-signer");
    let trust = trust_for(&signer);
    let state = installed(Version::new(1, 0, 0), 5);
    let image = package(
        &signer,
        Version::new(1, 1, 0),
        10,
        &[("bootloader", b"bootloader 1.1"), ("kernel", b"kernel 1.1")],
    );

    let work = tempfile::tempdir().unwrap();
    image.to_directory(&work.path().join("package")).unwrap();
    let loaded = PackageImage::load(&work.path().join("package")).unwrap();
    let context = UpdateContext {
        trust: &trust,
        now_ms: NOW,
        target: TARGET,
        state: &state,
    };
    let verified = verify_package(&loaded, &context).unwrap();

    let mut audit = AuditLog::open(&work.path().join("audit.jsonl"), None).unwrap();
    audit
        .append(
            AuditKind::UpdateValidation,
            &verified.manifest().package_id,
            AuditOutcome::Success,
            serde_json::json!({
                "version": verified.manifest().version.to_string(),
                "sequence": verified.manifest().update_sequence,
                "signer": verified.signer_key_id().to_string(),
            })
            .to_string(),
        )
        .unwrap();

    let layout = ApplyLayout::new(work.path().join("image"));
    let outcome = apply_verified(&verified, &layout, &mut NoopHooks, NOW).unwrap();
    audit
        .append(
            AuditKind::UpdateValidation,
            &outcome.generation,
            AuditOutcome::Success,
            serde_json::json!({"committed": outcome.state.version.to_string()}).to_string(),
        )
        .unwrap();
    let current = read_current(&layout).unwrap().unwrap();
    assert_eq!(current.version, Version::new(1, 1, 0));
    assert_eq!(current.update_sequence, 10);
    audit.verify().unwrap();
}

#[test]
fn downgrade_is_rejected_and_audited() {
    let signer = SigningIdentity::generate("update-signer");
    let trust = trust_for(&signer);
    let state = installed(Version::new(2, 0, 0), 20);
    let image = package(
        &signer,
        Version::new(1, 5, 0),
        30,
        &[("kernel", b"old kernel")],
    );
    let context = UpdateContext {
        trust: &trust,
        now_ms: NOW,
        target: TARGET,
        state: &state,
    };
    let error = verify_package(&image, &context).unwrap_err();
    assert!(matches!(error, UpdateError::DowngradeRejected { .. }));

    let work = tempfile::tempdir().unwrap();
    let mut audit = AuditLog::open(&work.path().join("audit.jsonl"), None).unwrap();
    audit
        .append(
            AuditKind::RollbackRejection,
            "fw-1.5.0",
            AuditOutcome::Denied,
            serde_json::json!({"reason": error.to_string()}).to_string(),
        )
        .unwrap();
    let last = audit.records().last().unwrap();
    assert_eq!(last.kind, AuditKind::RollbackRejection);
    assert_eq!(last.outcome, AuditOutcome::Denied);
}

#[test]
fn interrupted_update_preserves_previous_generation_and_reports_orphan() {
    let signer = SigningIdentity::generate("update-signer");
    let trust = trust_for(&signer);
    let work = tempfile::tempdir().unwrap();
    let layout = ApplyLayout::new(work.path().join("image"));

    let first_state = installed(Version::new(1, 0, 0), 5);
    let first = package(
        &signer,
        Version::new(1, 1, 0),
        10,
        &[("kernel", b"kernel 1.1")],
    );
    let verified_first = verify_package(
        &first,
        &UpdateContext {
            trust: &trust,
            now_ms: NOW,
            target: TARGET,
            state: &first_state,
        },
    )
    .unwrap();
    apply_verified(&verified_first, &layout, &mut NoopHooks, NOW).unwrap();
    let committed = read_current(&layout).unwrap().unwrap();

    let second = package(
        &signer,
        Version::new(1, 2, 0),
        11,
        &[("kernel", b"kernel 1.2")],
    );
    let verified_second = verify_package(
        &second,
        &UpdateContext {
            trust: &trust,
            now_ms: NOW,
            target: TARGET,
            state: &committed,
        },
    )
    .unwrap();
    assert!(matches!(
        apply_verified(&verified_second, &layout, &mut InterruptingHook, NOW),
        Err(UpdateError::ApplyInterrupted(_))
    ));
    assert_eq!(read_current(&layout).unwrap().unwrap(), committed);
    let generations: Vec<_> = std::fs::read_dir(layout.generations())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(
        generations.len(),
        2,
        "staged generation should remain as an orphan"
    );
}
