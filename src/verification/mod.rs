//! Signed component verification.
//!
//! A component is a payload (opaque bytes) plus a signed JSON manifest. The
//! manifest binds the payload digest, size, component identity, version,
//! target, and signer subject. Verification is fail-closed: every check must
//! succeed before a [`VerifiedComponent`] exists, and that type can only be
//! produced by [`verify_component`].

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_separated, push_opt_u64, push_str, push_u64, Canonical};
use crate::crypto::{sha256, Digest32, KeyId, SignatureBlock};
use crate::domains;
use crate::trust::{SigningIdentity, TrustError, TrustStore};

pub mod boot;

pub const COMPONENT_FORMAT: &str = "rampart.component.v1";

#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    #[error("malformed component manifest: {0}")]
    Malformed(String),
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("manifest signer subject {manifest:?} does not match the trusted key subject {key:?}")]
    SignerIdentityMismatch { manifest: String, key: String },
    #[error("signature claims key {claimed} but was checked against key {derived}")]
    SignerKeyMismatch { claimed: KeyId, derived: KeyId },
    #[error("payload size mismatch: manifest says {expected}, actual {actual}")]
    PayloadSizeMismatch { expected: u64, actual: u64 },
    #[error("payload digest mismatch: manifest says {expected}, actual {actual}")]
    PayloadDigestMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("component is not valid yet (not_before {not_before}, now {now})")]
    NotYetValid { not_before: u64, now: u64 },
    #[error("component has expired (not_after {not_after}, now {now})")]
    Expired { not_after: u64, now: u64 },
    #[error("unexpected component identity: expected {expected:?}, got {actual:?}")]
    UnexpectedIdentity { expected: String, actual: String },
    #[error("unexpected component type: expected {expected:?}, got {actual:?}")]
    UnexpectedType { expected: String, actual: String },
    #[error("unexpected target: expected {expected:?}, got {actual:?}")]
    UnexpectedTarget { expected: String, actual: String },
}

/// The signed portion of a component envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentManifest {
    pub format: String,
    pub component_id: String,
    pub component_type: String,
    pub version: String,
    pub target: String,
    pub payload_digest: Digest32,
    pub payload_size: u64,
    pub signer_subject: String,
    pub not_before_ms: Option<u64>,
    pub not_after_ms: Option<u64>,
}

impl ComponentManifest {
    pub fn validate_shape(&self) -> Result<(), ComponentError> {
        if self.format != COMPONENT_FORMAT {
            return Err(ComponentError::Malformed(format!(
                "unsupported format {:?}",
                self.format
            )));
        }
        for (name, value) in [
            ("component_id", &self.component_id),
            ("component_type", &self.component_type),
            ("version", &self.version),
            ("target", &self.target),
            ("signer_subject", &self.signer_subject),
        ] {
            if value.trim().is_empty() {
                return Err(ComponentError::Malformed(format!("empty {name}")));
            }
            if value.len() > 256 {
                return Err(ComponentError::Malformed(format!("{name} is too long")));
            }
        }
        if let (Some(before), Some(after)) = (self.not_before_ms, self.not_after_ms) {
            if before >= after {
                return Err(ComponentError::Malformed(
                    "empty component validity window".into(),
                ));
            }
        }
        Ok(())
    }

    fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_str(&mut out, &self.format);
        push_str(&mut out, &self.component_id);
        push_str(&mut out, &self.component_type);
        push_str(&mut out, &self.version);
        push_str(&mut out, &self.target);
        self.payload_digest.encode(&mut out);
        push_u64(&mut out, self.payload_size);
        push_str(&mut out, &self.signer_subject);
        push_opt_u64(&mut out, self.not_before_ms);
        push_opt_u64(&mut out, self.not_after_ms);
        out
    }
}

impl Canonical for ComponentManifest {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.canonical());
    }
}

/// Manifest plus detached signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedComponent {
    pub manifest: ComponentManifest,
    pub signature: SignatureBlock,
}

impl SignedComponent {
    pub fn signing_message(&self) -> Vec<u8> {
        domain_separated(domains::COMPONENT, &self.manifest)
    }

    pub fn from_json(value: &str) -> Result<Self, ComponentError> {
        let signed: Self = serde_json::from_str(value)
            .map_err(|error| ComponentError::Malformed(error.to_string()))?;
        Ok(signed)
    }

    pub fn to_json_pretty(&self) -> Result<String, ComponentError> {
        serde_json::to_string_pretty(self)
            .map_err(|error| ComponentError::Malformed(error.to_string()))
    }

    /// Sign a manifest with a local test identity.
    pub fn sign(
        manifest: ComponentManifest,
        identity: &SigningIdentity,
    ) -> Result<Self, ComponentError> {
        let key_id = identity.key_id();
        let mut signed = Self {
            manifest,
            signature: SignatureBlock {
                algorithm: crate::crypto::ED25519.to_string(),
                key_id: key_id.clone(),
                signature: String::new(),
            },
        };
        signed.signature =
            SignatureBlock::sign(&key_id, &identity.signing_key, &signed.signing_message());
        Ok(signed)
    }
}

/// Everything the verifier decides with. `now_ms` is explicit so tests are
/// deterministic and so callers cannot accidentally bypass validity windows.
pub struct VerifyContext<'a> {
    pub trust: &'a TrustStore,
    pub now_ms: u64,
    pub expected_id: Option<&'a str>,
    pub expected_type: Option<&'a str>,
    pub expected_target: Option<&'a str>,
}

impl<'a> VerifyContext<'a> {
    pub fn new(trust: &'a TrustStore, now_ms: u64) -> Self {
        Self {
            trust,
            now_ms,
            expected_id: None,
            expected_type: None,
            expected_target: None,
        }
    }
}

/// Evidence that every verification step succeeded.
///
/// The fields are private so callers cannot construct this type without
/// running [`verify_component`].
#[derive(Debug, Clone)]
pub struct VerifiedComponent {
    manifest: ComponentManifest,
    payload_digest: Digest32,
    signer_key_id: KeyId,
    signer_subject: String,
}

impl VerifiedComponent {
    pub fn manifest(&self) -> &ComponentManifest {
        &self.manifest
    }

    pub fn payload_digest(&self) -> Digest32 {
        self.payload_digest
    }

    pub fn signer_key_id(&self) -> &KeyId {
        &self.signer_key_id
    }

    pub fn signer_subject(&self) -> &str {
        &self.signer_subject
    }
}

/// Verify a signed component and its payload.
///
/// Order: shape, algorithm, trust/authorization, signer identity, signature,
/// component validity, payload size/digest, expected identity. Any failure
/// returns `Err`; there is no partially trusted result.
pub fn verify_component(
    signed: &SignedComponent,
    payload: &[u8],
    context: &VerifyContext<'_>,
) -> Result<VerifiedComponent, ComponentError> {
    let manifest = &signed.manifest;
    manifest.validate_shape()?;
    signed.signature.validate_shape()?;

    let key = context.trust.authorize_component(
        &signed.signature.key_id,
        &manifest.component_id,
        context.now_ms,
    )?;

    verify_with_key(
        signed,
        payload,
        &key.verifying_key()?,
        &key.subject,
        context.now_ms,
        context.expected_id,
        context.expected_type,
        context.expected_target,
    )
}

/// Shared integrity checks used by anchor-based verification and by
/// policy-delegated boot verification. The caller must have established trust
/// in `verifying_key` and `trusted_subject`; this function re-checks shape,
/// key-id consistency, signer identity, signature, validity window, payload
/// size/digest, and expected identity. Every check is mandatory.
// Eight explicit arguments keep every check visible at the call site; a struct
// would hide which expected-value fields are set.
#[allow(clippy::too_many_arguments)]
fn verify_with_key(
    signed: &SignedComponent,
    payload: &[u8],
    verifying_key: &VerifyingKey,
    trusted_subject: &str,
    now_ms: u64,
    expected_id: Option<&str>,
    expected_type: Option<&str>,
    expected_target: Option<&str>,
) -> Result<VerifiedComponent, ComponentError> {
    let manifest = &signed.manifest;
    manifest.validate_shape()?;
    signed.signature.validate_shape()?;

    let derived_key_id = KeyId::from_public_key(verifying_key);
    if derived_key_id != signed.signature.key_id {
        return Err(ComponentError::SignerKeyMismatch {
            claimed: signed.signature.key_id.clone(),
            derived: derived_key_id,
        });
    }
    if manifest.signer_subject != trusted_subject {
        return Err(ComponentError::SignerIdentityMismatch {
            manifest: manifest.signer_subject.clone(),
            key: trusted_subject.to_string(),
        });
    }

    signed
        .signature
        .verify(verifying_key, &signed.signing_message())?;

    if let Some(not_before) = manifest.not_before_ms {
        if now_ms < not_before {
            return Err(ComponentError::NotYetValid {
                not_before,
                now: now_ms,
            });
        }
    }
    if let Some(not_after) = manifest.not_after_ms {
        if now_ms >= not_after {
            return Err(ComponentError::Expired {
                not_after,
                now: now_ms,
            });
        }
    }

    if manifest.payload_size != payload.len() as u64 {
        return Err(ComponentError::PayloadSizeMismatch {
            expected: manifest.payload_size,
            actual: payload.len() as u64,
        });
    }
    let actual_digest = sha256(payload);
    if manifest.payload_digest != actual_digest {
        return Err(ComponentError::PayloadDigestMismatch {
            expected: manifest.payload_digest,
            actual: actual_digest,
        });
    }

    if let Some(expected) = expected_id {
        if expected != manifest.component_id {
            return Err(ComponentError::UnexpectedIdentity {
                expected: expected.to_string(),
                actual: manifest.component_id.clone(),
            });
        }
    }
    if let Some(expected) = expected_type {
        if expected != manifest.component_type {
            return Err(ComponentError::UnexpectedType {
                expected: expected.to_string(),
                actual: manifest.component_type.clone(),
            });
        }
    }
    if let Some(expected) = expected_target {
        if expected != manifest.target {
            return Err(ComponentError::UnexpectedTarget {
                expected: expected.to_string(),
                actual: manifest.target.clone(),
            });
        }
    }

    Ok(VerifiedComponent {
        manifest: manifest.clone(),
        payload_digest: actual_digest,
        signer_key_id: derived_key_id,
        signer_subject: trusted_subject.to_string(),
    })
}

/// Hash a payload as the first step of building a manifest.
pub fn payload_digest(payload: &[u8]) -> Digest32 {
    sha256(payload)
}

/// Helper to build the unsigned manifest for a payload. The caller still has
/// to sign it with an authorized identity.
pub fn manifest_for_payload(
    component_id: &str,
    component_type: &str,
    version: &str,
    target: &str,
    payload: &[u8],
    signer_subject: &str,
    now_ms: u64,
) -> ComponentManifest {
    ComponentManifest {
        format: COMPONENT_FORMAT.to_string(),
        component_id: component_id.to_string(),
        component_type: component_type.to_string(),
        version: version.to_string(),
        target: target.to_string(),
        payload_digest: payload_digest(payload),
        payload_size: payload.len() as u64,
        signer_subject: signer_subject.to_string(),
        not_before_ms: None,
        not_after_ms: Some(now_ms + 365 * 24 * 60 * 60 * 1000),
    }
}

/// Convenience for tests/examples: canonical bytes of an arbitrary manifest.
pub fn manifest_signing_bytes(manifest: &ComponentManifest) -> Vec<u8> {
    domain_separated(domains::COMPONENT, manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{KeyRole, SigningIdentity, TrustStore};

    const NOW: u64 = 1_700_000_000_000;

    struct Fixture {
        signer: SigningIdentity,
        trust: TrustStore,
        payload: Vec<u8>,
        signed: SignedComponent,
    }

    fn fixture() -> Fixture {
        let signer = SigningIdentity::generate("test-component-signer");
        let trust = TrustStore::new(
            1,
            vec![signer.trusted_key(
                vec![KeyRole::ComponentSigner {
                    components: vec!["bootloader".into()],
                }],
                None,
                None,
                false,
            )],
        );
        let payload = b"rampart test component payload".to_vec();
        let manifest = manifest_for_payload(
            "bootloader",
            "bootloader",
            "1.0.0",
            "x86_64-test",
            &payload,
            &signer.subject,
            NOW,
        );
        let signature = SignatureBlock::sign(
            &signer.key_id(),
            &signer.signing_key,
            &manifest_signing_bytes(&manifest),
        );
        Fixture {
            signed: SignedComponent {
                manifest,
                signature,
            },
            signer,
            trust,
            payload,
        }
    }

    fn context(trust: &TrustStore) -> VerifyContext<'_> {
        VerifyContext::new(trust, NOW)
    }

    #[test]
    fn valid_component_verifies() {
        let f = fixture();
        let verified = verify_component(&f.signed, &f.payload, &context(&f.trust)).unwrap();
        assert_eq!(verified.manifest().component_id, "bootloader");
        assert_eq!(verified.signer_subject(), f.signer.subject);
    }

    #[test]
    fn modified_payload_is_rejected() {
        let f = fixture();
        let mut payload = f.payload.clone();
        payload[0] ^= 0xff;
        assert!(matches!(
            verify_component(&f.signed, &payload, &context(&f.trust)),
            Err(ComponentError::PayloadDigestMismatch { .. })
        ));
    }

    #[test]
    fn modified_manifest_is_rejected() {
        let f = fixture();
        let mut signed = f.signed.clone();
        signed.manifest.version = "9.9.9".into();
        assert!(matches!(
            verify_component(&signed, &f.payload, &context(&f.trust)),
            Err(ComponentError::Crypto(
                crate::crypto::CryptoError::InvalidSignature
            ))
        ));
    }

    #[test]
    fn untrusted_signer_is_rejected() {
        let f = fixture();
        let stranger = SigningIdentity::generate("stranger");
        let mut signed = f.signed.clone();
        signed.signature = SignatureBlock::sign(
            &stranger.key_id(),
            &stranger.signing_key,
            &signed.signing_message(),
        );
        assert!(matches!(
            verify_component(&signed, &f.payload, &context(&f.trust)),
            Err(ComponentError::Trust(TrustError::UnknownKey(_)))
        ));
    }

    #[test]
    fn revoked_signer_is_rejected() {
        let mut f = fixture();
        f.trust.keys[0].revoked = true;
        assert!(matches!(
            verify_component(&f.signed, &f.payload, &context(&f.trust)),
            Err(ComponentError::Trust(TrustError::Revoked(_)))
        ));
    }

    #[test]
    fn signer_not_authorized_for_other_component_is_rejected() {
        let mut f = fixture();
        f.signed.manifest.component_id = "kernel".into();
        let signature = SignatureBlock::sign(
            &f.signer.key_id(),
            &f.signer.signing_key,
            &f.signed.signing_message(),
        );
        f.signed.signature = signature;
        assert!(matches!(
            verify_component(&f.signed, &f.payload, &context(&f.trust)),
            Err(ComponentError::Trust(TrustError::NotAuthorized { .. }))
        ));
    }

    #[test]
    fn identity_mismatch_is_rejected() {
        let f = fixture();
        let mut signed = f.signed.clone();
        signed.manifest.signer_subject = "someone-else".into();
        let signature = SignatureBlock::sign(
            &f.signer.key_id(),
            &f.signer.signing_key,
            &signed.signing_message(),
        );
        signed.signature = signature;
        assert!(matches!(
            verify_component(&signed, &f.payload, &context(&f.trust)),
            Err(ComponentError::SignerIdentityMismatch { .. })
        ));
    }

    #[test]
    fn expected_identity_is_enforced() {
        let f = fixture();
        let mut ctx = context(&f.trust);
        ctx.expected_id = Some("kernel");
        assert!(matches!(
            verify_component(&f.signed, &f.payload, &ctx),
            Err(ComponentError::UnexpectedIdentity { .. })
        ));
    }

    #[test]
    fn expired_component_is_rejected() {
        let f = fixture();
        let ctx = VerifyContext::new(&f.trust, NOW + 400 * 24 * 60 * 60 * 1000);
        assert!(matches!(
            verify_component(&f.signed, &f.payload, &ctx),
            Err(ComponentError::Expired { .. })
        ));
    }
}
