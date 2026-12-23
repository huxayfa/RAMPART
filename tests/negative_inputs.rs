//! Negative tests at the public API boundary: malformed, unauthorized, and
//! replayed inputs must be rejected with the documented error class.

use rampart::audit::{AuditKind, AuditLog, AuditOutcome};
use rampart::capabilities::Policy;
use rampart::crypto::{sha256, SignatureBlock};
use rampart::measured_boot::{EventKind, EventLog, EventOutcome};
use rampart::trust::{KeyRole, SigningIdentity, TrustError, TrustStore};
use rampart::updates::{
    verify_package, InstalledState, PackageComponent, PackageImage, PackageManifest, SignedPackage,
    UpdateContext, UpdateError, Version, PACKAGE_FORMAT, STATE_FORMAT,
};
use rampart::verification::{
    manifest_for_payload, verify_component, ComponentError, SignedComponent, VerifyContext,
};

const NOW: u64 = 1_700_000_000_000;
const TARGET: &str = "x86_64-test";

fn component(identity: &SigningIdentity, payload: &[u8]) -> SignedComponent {
    let manifest = manifest_for_payload(
        "kernel",
        "kernel",
        "1.0.0",
        TARGET,
        payload,
        &identity.subject,
        NOW,
    );
    SignedComponent::sign(manifest, identity).unwrap()
}

fn trust_for(identity: &SigningIdentity) -> TrustStore {
    TrustStore::new(
        1,
        vec![identity.trusted_key(
            vec![
                KeyRole::ComponentSigner {
                    components: vec!["kernel".into()],
                },
                KeyRole::UpdateSigner {
                    targets: vec![TARGET.into()],
                },
            ],
            None,
            None,
            false,
        )],
    )
}

#[test]
fn trust_store_key_id_must_match_public_key() {
    let identity = SigningIdentity::generate("signer");
    let other = SigningIdentity::generate("other");
    let mut key = identity.trusted_key(vec![KeyRole::Root], None, None, false);
    key.key_id = other.key_id();
    let store = TrustStore::new(1, vec![key]);
    assert!(matches!(
        store.validate(),
        Err(TrustError::KeyIdMismatch { .. })
    ));
}

#[test]
fn trust_store_generation_rollback_is_rejected_when_pinned() {
    let identity = SigningIdentity::generate("signer");
    let store = TrustStore::new(
        3,
        vec![identity.trusted_key(vec![KeyRole::Root], None, None, false)],
    );
    store.ensure_generation(3).unwrap();
    assert!(matches!(
        store.ensure_generation(4),
        Err(TrustError::StaleGeneration { .. })
    ));
}

#[test]
fn unsupported_signature_algorithm_is_rejected() {
    let identity = SigningIdentity::generate("signer");
    let trust = trust_for(&identity);
    let payload = b"kernel";
    let mut signed = component(&identity, payload);
    signed.signature.algorithm = "rsa-pkcs1v15".into();
    let context = VerifyContext::new(&trust, NOW);
    assert!(matches!(
        verify_component(&signed, payload, &context),
        Err(ComponentError::Crypto(
            rampart::crypto::CryptoError::UnsupportedAlgorithm(_)
        ))
    ));
}

#[test]
fn signature_block_claiming_another_key_id_is_rejected() {
    let identity = SigningIdentity::generate("signer");
    let other = SigningIdentity::generate("other");
    let trust = trust_for(&identity);
    let payload = b"kernel";
    let mut signed = component(&identity, payload);
    signed.signature.key_id = other.key_id();
    let context = VerifyContext::new(&trust, NOW);
    assert!(matches!(
        verify_component(&signed, payload, &context),
        Err(ComponentError::Trust(TrustError::UnknownKey(_)))
    ));
}

#[test]
fn duplicate_measured_event_ids_are_rejected() {
    let mut log = EventLog::new();
    log.append(
        "same-id",
        EventKind::BootStarted,
        "platform",
        sha256(b"a"),
        EventOutcome::Recorded,
        None,
    )
    .unwrap();
    assert!(log
        .append(
            "same-id",
            EventKind::BootCompleted,
            "platform",
            sha256(b"b"),
            EventOutcome::Recorded,
            None,
        )
        .is_err());
}

#[test]
fn reordered_audit_records_are_rejected_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    {
        let mut audit = AuditLog::open(&path, None).unwrap();
        audit
            .append(
                AuditKind::BootMeasurement,
                "one",
                AuditOutcome::Recorded,
                "{}",
            )
            .unwrap();
        audit
            .append(
                AuditKind::BootMeasurement,
                "two",
                AuditOutcome::Recorded,
                "{}",
            )
            .unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.swap(0, 1);
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    assert!(AuditLog::open(&path, None).is_err());
}

#[test]
fn truncated_audit_record_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, "{\"seq\":0,\"event_id\":\"x\"}\n").unwrap();
    assert!(AuditLog::open(&path, None).is_err());
}

#[test]
fn capability_delegation_cycle_is_rejected() {
    let json = serde_json::json!({
        "format": "rampart.capability-policy.v1",
        "capabilities": [
            {
                "id": "a", "subject": "worker", "resource": "file:/data", "recursive": true,
                "operations": ["read"], "not_after_ms": 5000, "delegable": true, "parent": "b"
            },
            {
                "id": "b", "subject": "worker", "resource": "file:/data", "recursive": true,
                "operations": ["read"], "not_after_ms": 5000, "delegable": true, "parent": "a"
            }
        ],
        "revoked": []
    })
    .to_string();
    let error = Policy::from_json(&json).unwrap_err();
    assert!(error.contains("DelegationCycle"), "{error}");
}

#[test]
fn update_signature_is_domain_separated_from_component_signature() {
    let identity = SigningIdentity::generate("signer");
    let trust = trust_for(&identity);
    let payload = b"kernel";
    let component = component(&identity, payload);
    let package_payload = b"update";
    let manifest = PackageManifest {
        format: PACKAGE_FORMAT.into(),
        package_id: "fw-1.0.1".into(),
        target: TARGET.into(),
        version: Version::new(1, 0, 1),
        min_accepted_version: Version::new(1, 0, 0),
        update_sequence: 2,
        components: vec![PackageComponent {
            id: "kernel".into(),
            digest: sha256(package_payload),
            size: package_payload.len() as u64,
        }],
        signer_subject: identity.subject.clone(),
        issued_at_ms: NOW - 1,
    };
    // Reuse the component signature block in the update domain.
    let image = PackageImage {
        signed: SignedPackage {
            manifest,
            signature: component.signature,
        },
        payloads: [("kernel".to_string(), package_payload.to_vec())]
            .into_iter()
            .collect(),
    };
    let state = InstalledState {
        format: STATE_FORMAT.into(),
        package_id: "genesis".into(),
        version: Version::ZERO,
        update_sequence: 0,
        installed_at_ms: 0,
    };
    let context = UpdateContext {
        trust: &trust,
        now_ms: NOW,
        target: TARGET,
        state: &state,
    };
    assert!(matches!(
        verify_package(&image, &context),
        Err(UpdateError::Crypto(
            rampart::crypto::CryptoError::InvalidSignature
        ))
    ));
}

#[test]
fn update_signer_not_authorized_for_target_is_rejected() {
    let signer = SigningIdentity::generate("update-signer");
    let trust = TrustStore::new(
        1,
        vec![signer.trusted_key(
            vec![KeyRole::UpdateSigner {
                targets: vec!["other-target".into()],
            }],
            None,
            None,
            false,
        )],
    );
    let payload = b"kernel";
    let manifest = PackageManifest {
        format: PACKAGE_FORMAT.into(),
        package_id: "fw-1.0.1".into(),
        target: TARGET.into(),
        version: Version::new(1, 0, 1),
        min_accepted_version: Version::new(1, 0, 0),
        update_sequence: 2,
        components: vec![PackageComponent {
            id: "kernel".into(),
            digest: sha256(payload),
            size: payload.len() as u64,
        }],
        signer_subject: signer.subject.clone(),
        issued_at_ms: NOW - 1,
    };
    let signed = SignedPackage::sign(manifest, &signer).unwrap();
    let image = PackageImage {
        signed,
        payloads: [("kernel".to_string(), payload.to_vec())]
            .into_iter()
            .collect(),
    };
    let state = InstalledState::initial();
    let context = UpdateContext {
        trust: &trust,
        now_ms: NOW,
        target: TARGET,
        state: &state,
    };
    assert!(matches!(
        verify_package(&image, &context),
        Err(UpdateError::Trust(TrustError::NotAuthorized { .. }))
    ));
}

#[test]
fn integrity_baseline_signer_without_scope_role_is_rejected() {
    let signer = SigningIdentity::generate("signer");
    let trust = TrustStore::new(
        1,
        vec![signer.trusted_key(vec![KeyRole::Root], None, None, false)],
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a"), b"a").unwrap();
    let baseline = rampart::integrity::create_baseline(
        dir.path(),
        "scope",
        &signer.subject,
        NOW,
        &rampart::integrity::ScanOptions::default(),
        &mut rampart::integrity::NoopObserver,
    )
    .unwrap();
    let signed = rampart::integrity::SignedBaseline::sign(baseline, &signer);
    assert!(matches!(
        signed.verify(&trust, NOW, Some("scope")),
        Err(rampart::integrity::IntegrityError::Trust(
            TrustError::NotAuthorized { .. }
        ))
    ));
}

#[test]
fn reused_signature_block_across_domains_fails_even_with_valid_hex() {
    let identity = SigningIdentity::generate("signer");
    let message = b"domain A message";
    let key_id = identity.key_id();
    let signature: SignatureBlock = SignatureBlock::sign(&key_id, &identity.signing_key, message);
    signature.validate_shape().unwrap();
    assert!(signature.verify(&identity.verifying_key(), message).is_ok());
    assert!(signature
        .verify(&identity.verifying_key(), b"domain B message")
        .is_err());
}
