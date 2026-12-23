//! Delegated boot chain: a signed boot policy authorizes component keys.
//!
//! This demonstrates a chain of trust rather than a set of independent
//! signatures:
//!
//! 1. The local [`TrustStore`](crate::trust::TrustStore) anchors one or more
//!    keys authorized to sign the `boot-policy` component.
//! 2. The policy payload is integrity-protected by that component signature
//!    and lists the component identifiers, types, subjects, and public keys
//!    for this target.
//! 3. Each boot component must be signed by the exact key the policy names for
//!    its identifier; component keys do not need to appear in the trust store.
//! 4. The policy and manifest must describe exactly the same component set.
//! 5. Every step is measured into a hash-chained event log, including failures.
//!
//! This is software verification of data, not an unforgeable boot chain. The
//! trust store is an ordinary file here, and no firmware enforces the result.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{push_opt_u64, push_str, Canonical};
use crate::crypto::{parse_public_key, sha256, Digest32, KeyId};
use crate::measured_boot::{EventKind, EventLog, EventOutcome, LogError};
use crate::trust::TrustStore;

use super::{
    manifest_for_payload, verify_component, verify_with_key, ComponentError, SignedComponent,
    VerifiedComponent, VerifyContext,
};

pub const BOOT_POLICY_FORMAT: &str = "rampart.boot-policy.v1";
pub const BOOT_MANIFEST_FORMAT: &str = "rampart.boot-manifest.v1";
pub const POLICY_COMPONENT_ID: &str = "boot-policy";
pub const POLICY_COMPONENT_TYPE: &str = "policy";

#[derive(Debug, thiserror::Error)]
pub enum BootError {
    #[error("malformed boot manifest: {0}")]
    MalformedManifest(String),
    #[error("malformed boot policy: {0}")]
    MalformedPolicy(String),
    #[error("boot policy target {policy:?} does not match manifest target {manifest:?}")]
    PolicyTargetMismatch { policy: String, manifest: String },
    #[error("boot policy has expired (not_after {not_after}, now {now})")]
    PolicyExpired { not_after: u64, now: u64 },
    #[error("component {0:?} is not authorized by the boot policy")]
    UnauthorizedComponent(String),
    #[error("component {0:?} is declared by the boot policy but missing from the manifest")]
    MissingComponent(String),
    #[error("duplicate boot component: {0:?}")]
    DuplicateComponent(String),
    #[error(
        "component type mismatch for {id:?}: policy says {expected:?}, manifest says {actual:?}"
    )]
    TypeMismatch {
        id: String,
        expected: String,
        actual: String,
    },
    #[error("boot policy component failed verification: {0}")]
    PolicyComponent(ComponentError),
    #[error("boot component {index} ({id:?}) failed verification: {source}")]
    Component {
        index: usize,
        id: String,
        #[source]
        source: ComponentError,
    },
    #[error(transparent)]
    Log(#[from] LogError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootPolicyEntry {
    pub component_id: String,
    pub component_type: String,
    pub subject: String,
    /// 64 hex characters, Ed25519 public key.
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootPolicy {
    pub format: String,
    pub target: String,
    pub entries: Vec<BootPolicyEntry>,
    pub not_after_ms: Option<u64>,
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

impl BootPolicy {
    pub fn validate(&self) -> Result<(), BootError> {
        if self.format != BOOT_POLICY_FORMAT {
            return Err(BootError::MalformedPolicy(format!(
                "unsupported format {:?}",
                self.format
            )));
        }
        if !valid_name(&self.target) {
            return Err(BootError::MalformedPolicy("invalid target".into()));
        }
        if self.entries.is_empty() {
            return Err(BootError::MalformedPolicy("policy has no entries".into()));
        }
        let mut ids = BTreeSet::new();
        for entry in &self.entries {
            for (field, value) in [
                ("component_id", entry.component_id.as_str()),
                ("component_type", entry.component_type.as_str()),
                ("subject", entry.subject.as_str()),
            ] {
                if !valid_name(value) {
                    return Err(BootError::MalformedPolicy(format!(
                        "invalid {field} {value:?}"
                    )));
                }
            }
            if entry.component_id == POLICY_COMPONENT_ID {
                return Err(BootError::MalformedPolicy(
                    "policy cannot authorize itself".into(),
                ));
            }
            if !ids.insert(entry.component_id.clone()) {
                return Err(BootError::MalformedPolicy(format!(
                    "duplicate policy entry {:?}",
                    entry.component_id
                )));
            }
            parse_public_key(&entry.public_key).map_err(|error| {
                BootError::MalformedPolicy(format!(
                    "invalid public key for {:?}: {error}",
                    entry.component_id
                ))
            })?;
        }
        Ok(())
    }

    pub fn entry(&self, component_id: &str) -> Option<&BootPolicyEntry> {
        self.entries
            .iter()
            .find(|entry| entry.component_id == component_id)
    }

    pub fn to_json_pretty(&self) -> Result<String, BootError> {
        serde_json::to_string_pretty(self)
            .map_err(|error| BootError::MalformedPolicy(error.to_string()))
    }

    pub fn from_json(value: &str) -> Result<Self, BootError> {
        let policy: Self = serde_json::from_str(value)
            .map_err(|error| BootError::MalformedPolicy(error.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }
}

impl Canonical for BootPolicy {
    fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, &self.format);
        push_str(out, &self.target);
        crate::canonical::push_u64(out, self.entries.len() as u64);
        for entry in &self.entries {
            push_str(out, &entry.component_id);
            push_str(out, &entry.component_type);
            push_str(out, &entry.subject);
            push_str(out, &entry.public_key);
        }
        push_opt_u64(out, self.not_after_ms);
    }
}

/// A signed component plus the payload bytes it describes.
#[derive(Debug, Clone)]
pub struct BootComponent {
    pub signed: SignedComponent,
    pub payload: Vec<u8>,
}

impl BootComponent {
    pub fn new(signed: SignedComponent, payload: Vec<u8>) -> Self {
        Self { signed, payload }
    }

    /// Build and sign a component manifest for `payload`.
    pub fn sign(
        component_id: &str,
        component_type: &str,
        version: &str,
        target: &str,
        payload: Vec<u8>,
        identity: &crate::trust::SigningIdentity,
        now_ms: u64,
    ) -> Result<Self, ComponentError> {
        let manifest = manifest_for_payload(
            component_id,
            component_type,
            version,
            target,
            &payload,
            &identity.subject,
            now_ms,
        );
        let signed = SignedComponent::sign(manifest, identity)?;
        Ok(Self { signed, payload })
    }

    /// Build the policy component from a [`BootPolicy`].
    pub fn policy(
        policy: &BootPolicy,
        identity: &crate::trust::SigningIdentity,
        now_ms: u64,
    ) -> Result<Self, BootError> {
        let payload = serde_json::to_vec(policy)
            .map_err(|error| BootError::MalformedPolicy(error.to_string()))?;
        Self::sign(
            POLICY_COMPONENT_ID,
            POLICY_COMPONENT_TYPE,
            "1",
            &policy.target,
            payload,
            identity,
            now_ms,
        )
        .map_err(BootError::PolicyComponent)
    }
}

#[derive(Debug, Clone)]
pub struct BootManifest {
    pub format: String,
    pub target: String,
    pub policy: BootComponent,
    pub components: Vec<BootComponent>,
}

impl BootManifest {
    pub fn validate_shape(&self) -> Result<(), BootError> {
        if self.format != BOOT_MANIFEST_FORMAT {
            return Err(BootError::MalformedManifest(format!(
                "unsupported format {:?}",
                self.format
            )));
        }
        if !valid_name(&self.target) {
            return Err(BootError::MalformedManifest("invalid target".into()));
        }
        if self.policy.signed.manifest.component_id != POLICY_COMPONENT_ID
            || self.policy.signed.manifest.component_type != POLICY_COMPONENT_TYPE
        {
            return Err(BootError::MalformedManifest(
                "policy slot must contain the boot-policy/policy component".into(),
            ));
        }
        if self.components.is_empty() {
            return Err(BootError::MalformedManifest(
                "boot manifest has no components".into(),
            ));
        }
        let mut ids = BTreeSet::new();
        for component in &self.components {
            let id = &component.signed.manifest.component_id;
            if id == POLICY_COMPONENT_ID {
                return Err(BootError::MalformedManifest(
                    "boot-policy may only appear in the policy slot".into(),
                ));
            }
            if !ids.insert(id.clone()) {
                return Err(BootError::DuplicateComponent(id.clone()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct BootOutcome {
    pub target: String,
    pub policy: BootPolicy,
    pub verified: Vec<VerifiedComponent>,
    pub log_events: usize,
    pub log_head: Digest32,
    pub log_pcr: Digest32,
}

fn record_verified(log: &mut EventLog, component: &VerifiedComponent) -> Result<(), LogError> {
    let id = component.manifest().component_id.clone();
    let event_id = format!("boot-{}-{id}", log.len());
    log.append(
        event_id,
        EventKind::ComponentVerified,
        id,
        component.payload_digest(),
        EventOutcome::Verified,
        Some(component.signer_key_id().clone()),
    )?;
    Ok(())
}

fn record_rejected(
    log: &mut EventLog,
    subject: &str,
    payload: &[u8],
    key_id: Option<KeyId>,
) -> Result<(), LogError> {
    let event_id = format!("boot-{}-{subject}-rejected", log.len());
    log.append(
        event_id,
        EventKind::ComponentRejected,
        subject,
        sha256(payload),
        EventOutcome::Rejected,
        key_id,
    )?;
    Ok(())
}

/// Verify a complete boot manifest, measuring every attempt.
///
/// Fails closed: any policy, delegation, signature, validity, payload, or log
/// error returns `Err` and no [`BootOutcome`]. The event log remains available
/// to the caller as evidence and is not rolled back.
pub fn verify_boot(
    manifest: &BootManifest,
    trust: &TrustStore,
    now_ms: u64,
    log: &mut EventLog,
) -> Result<BootOutcome, BootError> {
    manifest.validate_shape()?;

    let policy_context = VerifyContext {
        trust,
        now_ms,
        expected_id: Some(POLICY_COMPONENT_ID),
        expected_type: Some(POLICY_COMPONENT_TYPE),
        expected_target: Some(&manifest.target),
    };
    let policy_verified = match verify_component(
        &manifest.policy.signed,
        &manifest.policy.payload,
        &policy_context,
    ) {
        Ok(verified) => verified,
        Err(error) => {
            record_rejected(
                log,
                POLICY_COMPONENT_ID,
                &manifest.policy.payload,
                Some(manifest.policy.signed.signature.key_id.clone()),
            )?;
            return Err(BootError::PolicyComponent(error));
        }
    };
    record_verified(log, &policy_verified)?;

    let policy: BootPolicy = serde_json::from_slice(&manifest.policy.payload)
        .map_err(|error| BootError::MalformedPolicy(error.to_string()))?;
    policy.validate()?;
    if policy.target != manifest.target {
        record_rejected(
            log,
            POLICY_COMPONENT_ID,
            &manifest.policy.payload,
            Some(policy_verified.signer_key_id().clone()),
        )?;
        return Err(BootError::PolicyTargetMismatch {
            policy: policy.target.clone(),
            manifest: manifest.target.clone(),
        });
    }
    if let Some(not_after) = policy.not_after_ms {
        if now_ms >= not_after {
            record_rejected(
                log,
                POLICY_COMPONENT_ID,
                &manifest.policy.payload,
                Some(policy_verified.signer_key_id().clone()),
            )?;
            return Err(BootError::PolicyExpired {
                not_after,
                now: now_ms,
            });
        }
    }

    let entries: BTreeMap<&str, &BootPolicyEntry> = policy
        .entries
        .iter()
        .map(|entry| (entry.component_id.as_str(), entry))
        .collect();
    for component in &manifest.components {
        if !entries.contains_key(component.signed.manifest.component_id.as_str()) {
            return Err(BootError::UnauthorizedComponent(
                component.signed.manifest.component_id.clone(),
            ));
        }
    }
    for entry in &policy.entries {
        if !manifest
            .components
            .iter()
            .any(|component| component.signed.manifest.component_id == entry.component_id)
        {
            return Err(BootError::MissingComponent(entry.component_id.clone()));
        }
    }

    let mut verified_components = Vec::new();
    for (index, component) in manifest.components.iter().enumerate() {
        let manifest_id = component.signed.manifest.component_id.clone();
        let entry = entries
            .get(manifest_id.as_str())
            .expect("authorization set checked above");
        if entry.component_type != component.signed.manifest.component_type {
            record_rejected(
                log,
                &manifest_id,
                &component.payload,
                Some(component.signed.signature.key_id.clone()),
            )?;
            return Err(BootError::TypeMismatch {
                id: manifest_id,
                expected: entry.component_type.clone(),
                actual: component.signed.manifest.component_type.clone(),
            });
        }
        let verifying_key = parse_public_key(&entry.public_key).map_err(|error| {
            BootError::MalformedPolicy(format!("invalid policy key for {manifest_id:?}: {error}"))
        })?;
        let result = verify_with_key(
            &component.signed,
            &component.payload,
            &verifying_key,
            &entry.subject,
            now_ms,
            Some(&manifest_id),
            Some(&entry.component_type),
            Some(&manifest.target),
        );
        match result {
            Ok(verified) => {
                record_verified(log, &verified)?;
                verified_components.push(verified);
            }
            Err(error) => {
                record_rejected(
                    log,
                    &manifest_id,
                    &component.payload,
                    Some(component.signed.signature.key_id.clone()),
                )?;
                return Err(BootError::Component {
                    index,
                    id: manifest_id,
                    source: error,
                });
            }
        }
    }

    // Bind the completed transcript into the log.
    let mut transcript = Vec::new();
    policy_verified.payload_digest().encode(&mut transcript);
    for component in &verified_components {
        component.payload_digest().encode(&mut transcript);
    }
    let transcript_digest = sha256(&transcript);
    let event_id = format!("boot-{}-complete", log.len());
    log.append(
        event_id,
        EventKind::BootCompleted,
        &manifest.target,
        transcript_digest,
        EventOutcome::Recorded,
        None,
    )?;
    let summary = log.verify()?;

    Ok(BootOutcome {
        target: manifest.target.clone(),
        policy,
        verified: verified_components,
        log_events: summary.events,
        log_head: summary.head,
        log_pcr: summary.pcr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measured_boot::EventKind;
    use crate::trust::{KeyRole, SigningIdentity};

    const NOW: u64 = 1_700_000_000_000;
    const TARGET: &str = "x86_64-test";

    struct Fixture {
        policy_signer: SigningIdentity,
        bootloader: SigningIdentity,
        kernel: SigningIdentity,
        trust: TrustStore,
        manifest: BootManifest,
    }

    fn policy_for() -> BootPolicy {
        BootPolicy {
            format: BOOT_POLICY_FORMAT.to_string(),
            target: TARGET.to_string(),
            entries: vec![
                BootPolicyEntry {
                    component_id: "bootloader".into(),
                    component_type: "bootloader".into(),
                    subject: "test-bootloader".into(),
                    public_key: String::new(), // filled by fixture
                },
                BootPolicyEntry {
                    component_id: "kernel".into(),
                    component_type: "kernel".into(),
                    subject: "test-kernel".into(),
                    public_key: String::new(),
                },
            ],
            not_after_ms: Some(NOW + 60_000),
        }
    }

    fn fixture() -> Fixture {
        let policy_signer = SigningIdentity::generate("test-policy-signer");
        let bootloader = SigningIdentity::generate("test-bootloader");
        let kernel = SigningIdentity::generate("test-kernel");
        let mut policy = policy_for();
        policy.entries[0].public_key = bootloader.public_key_hex();
        policy.entries[1].public_key = kernel.public_key_hex();
        let policy_component = BootComponent::policy(&policy, &policy_signer, NOW).unwrap();
        let bootloader_component = BootComponent::sign(
            "bootloader",
            "bootloader",
            "1.0.0",
            TARGET,
            b"bootloader bytes".to_vec(),
            &bootloader,
            NOW,
        )
        .unwrap();
        let kernel_component = BootComponent::sign(
            "kernel",
            "kernel",
            "1.0.0",
            TARGET,
            b"kernel bytes".to_vec(),
            &kernel,
            NOW,
        )
        .unwrap();
        let trust = TrustStore::new(
            1,
            vec![policy_signer.trusted_key(
                vec![KeyRole::ComponentSigner {
                    components: vec![POLICY_COMPONENT_ID.into()],
                }],
                None,
                None,
                false,
            )],
        );
        Fixture {
            policy_signer,
            bootloader,
            kernel,
            trust,
            manifest: BootManifest {
                format: BOOT_MANIFEST_FORMAT.to_string(),
                target: TARGET.to_string(),
                policy: policy_component,
                components: vec![bootloader_component, kernel_component],
            },
        }
    }

    fn fresh_log() -> EventLog {
        EventLog::new()
    }

    #[test]
    fn delegated_chain_verifies_without_component_keys_in_trust_store() {
        let f = fixture();
        assert!(f.trust.find(&f.bootloader.key_id()).is_none());
        assert!(f.trust.find(&f.kernel.key_id()).is_none());
        let mut log = fresh_log();
        let outcome = verify_boot(&f.manifest, &f.trust, NOW, &mut log).unwrap();
        assert_eq!(outcome.verified.len(), 2);
        assert_eq!(outcome.target, TARGET);
        assert_eq!(outcome.log_events, 4); // policy + 2 components + completion
        assert_eq!(outcome.log_head, log.head());
        assert_eq!(outcome.log_pcr, log.pcr());
        log.verify().unwrap();
    }

    #[test]
    fn untrusted_policy_signer_is_rejected_and_measured() {
        let mut f = fixture();
        let stranger = SigningIdentity::generate("stranger");
        f.manifest.policy = BootComponent::policy(
            &BootPolicy::from_json(
                &serde_json::to_string(&{
                    let mut policy = policy_for();
                    policy.entries[0].public_key = f.bootloader.public_key_hex();
                    policy.entries[1].public_key = f.kernel.public_key_hex();
                    policy
                })
                .unwrap(),
            )
            .unwrap(),
            &stranger,
            NOW,
        )
        .unwrap();
        let mut log = fresh_log();
        assert!(matches!(
            verify_boot(&f.manifest, &f.trust, NOW, &mut log),
            Err(BootError::PolicyComponent(ComponentError::Trust(
                crate::trust::TrustError::UnknownKey(_)
            )))
        ));
        assert_eq!(
            log.events().last().unwrap().kind,
            EventKind::ComponentRejected
        );
        log.verify().unwrap();
    }

    #[test]
    fn component_signed_by_unlisted_key_is_rejected() {
        let mut f = fixture();
        let stranger = SigningIdentity::generate("stranger");
        let manifest = manifest_for_payload(
            "kernel",
            "kernel",
            "1.0.0",
            TARGET,
            b"kernel bytes",
            &stranger.subject,
            NOW,
        );
        let signed = SignedComponent::sign(manifest, &stranger).unwrap();
        f.manifest.components[1] = BootComponent::new(signed, b"kernel bytes".to_vec());
        let mut log = fresh_log();
        assert!(matches!(
            verify_boot(&f.manifest, &f.trust, NOW, &mut log),
            Err(BootError::Component {
                source: ComponentError::SignerKeyMismatch { .. },
                ..
            })
        ));
        log.verify().unwrap();
    }

    #[test]
    fn missing_component_declared_by_policy_is_rejected() {
        let mut f = fixture();
        f.manifest.components.pop();
        assert!(matches!(
            verify_boot(&f.manifest, &f.trust, NOW, &mut fresh_log()),
            Err(BootError::MissingComponent(id)) if id == "kernel"
        ));
    }

    #[test]
    fn extra_component_not_in_policy_is_rejected() {
        let mut f = fixture();
        let extra = BootComponent::sign(
            "extra-service",
            "service",
            "1.0.0",
            TARGET,
            b"extra".to_vec(),
            &f.kernel,
            NOW,
        )
        .unwrap();
        f.manifest.components.push(extra);
        assert!(matches!(
            verify_boot(&f.manifest, &f.trust, NOW, &mut fresh_log()),
            Err(BootError::UnauthorizedComponent(id)) if id == "extra-service"
        ));
    }

    #[test]
    fn tampered_policy_payload_is_rejected() {
        let mut f = fixture();
        f.manifest.policy.payload[0] ^= 0xff;
        assert!(matches!(
            verify_boot(&f.manifest, &f.trust, NOW, &mut fresh_log()),
            Err(BootError::PolicyComponent(
                ComponentError::PayloadDigestMismatch { .. }
            ))
        ));
    }

    #[test]
    fn policy_target_mismatch_is_rejected() {
        let f = fixture();
        let mut policy: BootPolicy = serde_json::from_slice(&f.manifest.policy.payload).unwrap();
        policy.target = "other-target".into();
        let mut manifest = f.manifest.clone();
        // The signed component is for TARGET, but the policy payload inside it
        // names a different target. This must be caught by the policy binding.
        manifest.policy = BootComponent::sign(
            POLICY_COMPONENT_ID,
            POLICY_COMPONENT_TYPE,
            "1",
            TARGET,
            serde_json::to_vec(&policy).unwrap(),
            &f.policy_signer,
            NOW,
        )
        .unwrap();
        assert!(matches!(
            verify_boot(&manifest, &f.trust, NOW, &mut fresh_log()),
            Err(BootError::PolicyTargetMismatch { .. })
        ));
    }

    #[test]
    fn expired_policy_is_rejected() {
        let f = fixture();
        assert!(matches!(
            verify_boot(&f.manifest, &f.trust, NOW + 61_000, &mut fresh_log()),
            Err(BootError::PolicyExpired { .. })
        ));
    }

    #[test]
    fn component_type_mismatch_is_rejected() {
        let mut f = fixture();
        f.manifest.components[1].signed.manifest.component_type = "service".into();
        let key_id = f.kernel.key_id();
        f.manifest.components[1].signed.signature = crate::crypto::SignatureBlock::sign(
            &key_id,
            &f.kernel.signing_key,
            &f.manifest.components[1].signed.signing_message(),
        );
        assert!(matches!(
            verify_boot(&f.manifest, &f.trust, NOW, &mut fresh_log()),
            Err(BootError::TypeMismatch { id, .. }) if id == "kernel"
        ));
    }

    #[test]
    fn policy_rejects_self_authorization_and_duplicate_entries() {
        let identity = SigningIdentity::generate("signer");
        let mut policy = BootPolicy {
            format: BOOT_POLICY_FORMAT.into(),
            target: TARGET.into(),
            entries: vec![BootPolicyEntry {
                component_id: POLICY_COMPONENT_ID.into(),
                component_type: "policy".into(),
                subject: identity.subject.clone(),
                public_key: identity.public_key_hex(),
            }],
            not_after_ms: None,
        };
        assert!(policy.validate().is_err());
        policy.entries[0].component_id = "kernel".into();
        policy.entries.push(policy.entries[0].clone());
        assert!(policy.validate().is_err());
    }
}
