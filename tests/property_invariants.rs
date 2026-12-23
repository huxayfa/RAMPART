//! Property-based checks of RAMPART's stated invariants.
//!
//! Each property either holds for the tested input domain or fails the test;
//! passing is evidence for those domains, not a proof for all inputs.

use proptest::prelude::*;

use rampart::canonical::domain_separated;
use rampart::capabilities::{
    CapId, Capability, Decision, Operation, Policy, Request, ResourceId, SubjectId,
};
use rampart::crypto::sha256;
use rampart::measured_boot::{EventKind, EventLog, EventOutcome};
use rampart::trust::{KeyRole, SigningIdentity, TrustStore};
use rampart::updates::{
    verify_package, InstalledState, PackageComponent, PackageImage, PackageManifest, SignedPackage,
    UpdateContext, UpdateError, Version, PACKAGE_FORMAT, STATE_FORMAT,
};

const NOW: u64 = 1_700_000_000_000;
const TARGET: &str = "x86_64-test";

proptest! {
    /// The canonical encoding used for signing is injective over generated
    /// sequences: distinct values never share an encoding.
    #[test]
    fn canonical_encoding_distinguishes_generated_sequences(
        a in prop::collection::vec("[a-z]{0,6}", 0..6),
        b in prop::collection::vec("[a-z]{0,6}", 0..6),
    ) {
        if a != b {
            prop_assert_ne!(
                domain_separated("RAMPART/property-test", &a),
                domain_separated("RAMPART/property-test", &b)
            );
        }
    }

    /// Any modification to a serialized measured event must be rejected on
    /// import, for arbitrary log contents and mutation positions.
    #[test]
    fn any_tampered_measured_event_is_rejected(
        subjects in prop::collection::vec("[a-z]{1,8}", 1..8),
        target_index in 0usize..8,
        suffix in "[a-z]{1,4}",
    ) {
        let mut log = EventLog::new();
        for (index, subject) in subjects.iter().enumerate() {
            log.append(
                format!("evt-{index}"),
                EventKind::ComponentVerified,
                subject.clone(),
                sha256(subject.as_bytes()),
                EventOutcome::Verified,
                None,
            ).unwrap();
        }
        log.verify().unwrap();
        let index = target_index % subjects.len();
        let text = log.to_jsonl().unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut value: serde_json::Value = serde_json::from_str(&lines[index]).unwrap();
        value["subject"] = serde_json::Value::String(format!("{}{}", subjects[index], suffix));
        lines[index] = serde_json::to_string(&value).unwrap();
        let tampered = lines.join("\n") + "\n";
        prop_assert!(EventLog::from_jsonl(&tampered).is_err());
    }

    /// A capability request is allowed exactly when at least one matching,
    /// effective capability exists. This is the deny-by-default invariant.
    #[test]
    fn capability_allow_iff_an_effective_matching_capability_exists(
        caps in prop::collection::vec(
            (0u8..3, 0u8..3, prop::collection::btree_set(0u8..3, 0..3), any::<Option<u64>>(), any::<bool>()),
            0..8,
        ),
        revoked_indices in prop::collection::btree_set(0usize..8, 0..3),
        request_subject in 0u8..3,
        request_resource in 0u8..3,
        request_op in 0u8..3,
    ) {
        fn operation(index: u8) -> Operation {
            match index % 4 {
                0 => Operation::Read,
                1 => Operation::Write,
                2 => Operation::Execute,
                _ => Operation::Admin,
            }
        }
        let mut policy = Policy::empty();
        for (index, (subject, resource, ops, expiry, recursive)) in caps.iter().enumerate() {
            policy.capabilities.push(Capability {
                id: CapId::new(format!("cap-{index}")),
                subject: SubjectId::new(format!("s{subject}")),
                resource: ResourceId::new(format!("file:/r{resource}")),
                recursive: *recursive,
                operations: ops.iter().map(|op| operation(*op)).collect(),
                not_after_ms: *expiry,
                delegable: false,
                parent: None,
            });
        }
        for index in revoked_indices {
            if index < policy.capabilities.len() {
                policy.revoke(CapId::new(format!("cap-{index}")));
            }
        }
        // Deliberately not validated: `authorize` must stay deny-by-default even
        // for degenerate capability sets (for example, an empty operation set).
        let request = Request {
            subject: SubjectId::new(format!("s{request_subject}")),
            resource: ResourceId::new(format!("file:/r{request_resource}")),
            operation: operation(request_op),
        };
        let decision = policy.authorize(&request, NOW);
        let matching_effective = policy.capabilities.iter().any(|capability| {
            capability.subject == request.subject
                && capability.operations.contains(&request.operation)
                && (capability.resource == request.resource
                    || (capability.recursive
                        && request
                            .resource
                            .as_str()
                            .starts_with(&format!("{}/", capability.resource.as_str()))))
                && policy.is_effective(capability, NOW)
        });
        prop_assert_eq!(decision.is_allowed(), matching_effective);
        if let Decision::Allow { capability } = decision {
            let capability = policy.capabilities.iter().find(|c| c.id == capability).unwrap();
            prop_assert!(policy.is_effective(capability, NOW));
            prop_assert!(capability.operations.contains(&request.operation));
        }
    }

    /// An accepted update always advances both version and sequence, and
    /// downgrade/replay inputs are rejected for the documented reason.
    #[test]
    fn accepted_updates_advance_version_and_sequence(
        offered_major in 0u64..4,
        floor_major in 0u64..4,
        offered_seq in 0u64..8,
        installed_major in 0u64..4,
        installed_seq in 0u64..8,
    ) {
        let signer = SigningIdentity::generate("update-signer");
        let trust = TrustStore::new(
            1,
            vec![signer.trusted_key(
                vec![KeyRole::UpdateSigner { targets: vec![TARGET.into()] }],
                None,
                None,
                false,
            )],
        );
        let payload = b"update payload".to_vec();
        let min_accepted = Version::new(floor_major % (offered_major + 1), 0, 0);
        let manifest = PackageManifest {
            format: PACKAGE_FORMAT.to_string(),
            package_id: "property-package".into(),
            target: TARGET.into(),
            version: Version::new(offered_major, 0, 0),
            min_accepted_version: min_accepted,
            update_sequence: offered_seq,
            components: vec![PackageComponent {
                id: "kernel".into(),
                digest: sha256(&payload),
                size: payload.len() as u64,
            }],
            signer_subject: signer.subject.clone(),
            issued_at_ms: NOW - 1,
        };
        let signed = SignedPackage::sign(manifest, &signer).unwrap();
        let image = PackageImage {
            signed,
            payloads: [("kernel".to_string(), payload)].into_iter().collect(),
        };
        let state = InstalledState {
            format: STATE_FORMAT.to_string(),
            package_id: "installed".into(),
            version: Version::new(installed_major, 0, 0),
            update_sequence: installed_seq,
            installed_at_ms: 0,
        };
        let context = UpdateContext {
            trust: &trust,
            now_ms: NOW,
            target: TARGET,
            state: &state,
        };
        let result = verify_package(&image, &context);
        if let Ok(verified) = &result {
            prop_assert!(verified.manifest().version > state.version);
            prop_assert!(verified.manifest().update_sequence > state.update_sequence);
            prop_assert!(verified.manifest().min_accepted_version <= verified.manifest().version);
        }
        if Version::new(offered_major, 0, 0) <= state.version {
            let rejected_as_downgrade =
                matches!(&result, Err(UpdateError::DowngradeRejected { .. }));
            prop_assert!(rejected_as_downgrade);
        } else if offered_seq <= state.update_sequence {
            let rejected_as_replay = matches!(&result, Err(UpdateError::ReplayRejected { .. }));
            prop_assert!(rejected_as_replay);
        }
    }
}
