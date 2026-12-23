//! Trust anchors, signing identities, roles, validity windows, and revocation.
//!
//! A [`TrustStore`] is the local anchor configuration for the test framework.
//! It is deliberately boring JSON so that every authorization decision can be
//! inspected. In a deployed system this data would live in firmware or another
//! protected location; here it is a test configuration file and inherits the
//! security of its storage.
//!
//! Identity, integrity, and authority are separate checks:
//!
//! * a signature can be mathematically valid but made by an unknown key;
//! * a known key can be valid but not authorized for a particular component;
//! * an authorized signer can still sign a payload whose digest does not match.

use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    generate_signing_key, parse_public_key, parse_signing_key, CryptoError, KeyId,
};

pub const TRUST_STORE_FORMAT: &str = "rampart.trust-store.v1";
pub const PRIVATE_KEY_FORMAT: &str = "rampart.test-private-key.v1";

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("malformed trust store: {0}")]
    MalformedStore(String),
    #[error("malformed private key file: {0}")]
    MalformedKeyFile(String),
    #[error("duplicate key id in trust store: {0}")]
    DuplicateKeyId(KeyId),
    #[error("trusted key {declared} does not match its public key (derived {derived})")]
    KeyIdMismatch { declared: KeyId, derived: KeyId },
    #[error("unknown key: {0}")]
    UnknownKey(KeyId),
    #[error("key has been revoked: {0}")]
    Revoked(KeyId),
    #[error("key is not valid yet: {0}")]
    NotYetValid(KeyId),
    #[error("key has expired: {0}")]
    Expired(KeyId),
    #[error("key {key_id} is not authorized for {purpose}")]
    NotAuthorized { key_id: KeyId, purpose: String },
    #[error("trust store generation {actual} is older than the required minimum {minimum}")]
    StaleGeneration { actual: u64, minimum: u64 },
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// What a trusted key is allowed to do. Roles are explicit; being a root key
/// does not implicitly authorize component or update signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "kebab-case")]
pub enum KeyRole {
    /// May anchor the trust configuration itself.
    Root,
    /// May sign boot components with the listed component identifiers.
    ComponentSigner { components: Vec<String> },
    /// May sign update packages for the listed target identifiers.
    UpdateSigner { targets: Vec<String> },
    /// May sign integrity baselines for the listed scope labels.
    IntegritySigner { scopes: Vec<String> },
    /// May sign audit checkpoints exported from the audit log.
    AuditAnchor,
}

impl KeyRole {
    pub fn label(&self) -> &'static str {
        match self {
            KeyRole::Root => "root",
            KeyRole::ComponentSigner { .. } => "component-signer",
            KeyRole::UpdateSigner { .. } => "update-signer",
            KeyRole::IntegritySigner { .. } => "integrity-signer",
            KeyRole::AuditAnchor => "audit-anchor",
        }
    }

    fn validate(&self) -> Result<(), TrustError> {
        match self {
            KeyRole::Root | KeyRole::AuditAnchor => Ok(()),
            KeyRole::ComponentSigner { components } => {
                if components.is_empty() || components.iter().any(|c| c.trim().is_empty()) {
                    return Err(TrustError::MalformedStore(
                        "component-signer role needs non-empty component identifiers".into(),
                    ));
                }
                Ok(())
            }
            KeyRole::UpdateSigner { targets } => {
                if targets.is_empty() || targets.iter().any(|t| t.trim().is_empty()) {
                    return Err(TrustError::MalformedStore(
                        "update-signer role needs non-empty target identifiers".into(),
                    ));
                }
                Ok(())
            }
            KeyRole::IntegritySigner { scopes } => {
                if scopes.is_empty() || scopes.iter().any(|s| s.trim().is_empty()) {
                    return Err(TrustError::MalformedStore(
                        "integrity-signer role needs non-empty scope labels".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// A public key plus the metadata that constrains its authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub key_id: KeyId,
    pub subject: String,
    pub public_key: String,
    pub roles: Vec<KeyRole>,
    /// Inclusive lower bound, Unix milliseconds. `None` means no bound.
    pub not_before_ms: Option<u64>,
    /// Exclusive upper bound, Unix milliseconds. `None` means no bound.
    pub not_after_ms: Option<u64>,
    pub revoked: bool,
}

impl TrustedKey {
    pub fn verifying_key(&self) -> Result<VerifyingKey, TrustError> {
        parse_public_key(&self.public_key).map_err(TrustError::Crypto)
    }

    fn validate(&self) -> Result<(), TrustError> {
        if self.subject.trim().is_empty() {
            return Err(TrustError::MalformedStore("empty key subject".into()));
        }
        if self.roles.is_empty() {
            return Err(TrustError::MalformedStore(format!(
                "key {} has no roles",
                self.key_id
            )));
        }
        for role in &self.roles {
            role.validate()?;
        }
        let verifying = self.verifying_key()?;
        let derived = KeyId::from_public_key(&verifying);
        if derived != self.key_id {
            return Err(TrustError::KeyIdMismatch {
                declared: self.key_id.clone(),
                derived,
            });
        }
        if let (Some(before), Some(after)) = (self.not_before_ms, self.not_after_ms) {
            if before >= after {
                return Err(TrustError::MalformedStore(format!(
                    "key {} has an empty validity window",
                    self.key_id
                )));
            }
        }
        Ok(())
    }

    fn check_validity(&self, now_ms: u64) -> Result<(), TrustError> {
        if self.revoked {
            return Err(TrustError::Revoked(self.key_id.clone()));
        }
        if let Some(not_before) = self.not_before_ms {
            if now_ms < not_before {
                return Err(TrustError::NotYetValid(self.key_id.clone()));
            }
        }
        if let Some(not_after) = self.not_after_ms {
            if now_ms >= not_after {
                return Err(TrustError::Expired(self.key_id.clone()));
            }
        }
        Ok(())
    }
}

/// The local trust anchor set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustStore {
    pub format: String,
    /// Monotonic configuration generation. Callers that pin a minimum can
    /// reject replayed older trust configuration.
    pub generation: u64,
    pub keys: Vec<TrustedKey>,
}

impl TrustStore {
    pub fn new(generation: u64, keys: Vec<TrustedKey>) -> Self {
        Self {
            format: TRUST_STORE_FORMAT.to_string(),
            generation,
            keys,
        }
    }

    pub fn validate(&self) -> Result<(), TrustError> {
        if self.format != TRUST_STORE_FORMAT {
            return Err(TrustError::MalformedStore(format!(
                "unsupported format {:?}",
                self.format
            )));
        }
        if self.generation == 0 {
            return Err(TrustError::MalformedStore(
                "generation must be at least 1".into(),
            ));
        }
        if self.keys.is_empty() {
            return Err(TrustError::MalformedStore("trust store has no keys".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        for key in &self.keys {
            if !seen.insert(key.key_id.clone()) {
                return Err(TrustError::DuplicateKeyId(key.key_id.clone()));
            }
            key.validate()?;
        }
        Ok(())
    }

    pub fn ensure_generation(&self, minimum: u64) -> Result<(), TrustError> {
        if self.generation < minimum {
            return Err(TrustError::StaleGeneration {
                actual: self.generation,
                minimum,
            });
        }
        Ok(())
    }

    pub fn find(&self, key_id: &KeyId) -> Option<&TrustedKey> {
        self.keys.iter().find(|key| &key.key_id == key_id)
    }

    fn authorized_key(
        &self,
        key_id: &KeyId,
        now_ms: u64,
        purpose: &str,
        predicate: impl Fn(&KeyRole) -> bool,
    ) -> Result<&TrustedKey, TrustError> {
        let key = self
            .find(key_id)
            .ok_or_else(|| TrustError::UnknownKey(key_id.clone()))?;
        key.check_validity(now_ms)?;
        if !key.roles.iter().any(predicate) {
            return Err(TrustError::NotAuthorized {
                key_id: key_id.clone(),
                purpose: purpose.to_string(),
            });
        }
        Ok(key)
    }

    /// Authorize a component signer for a specific component identifier.
    pub fn authorize_component(
        &self,
        key_id: &KeyId,
        component_id: &str,
        now_ms: u64,
    ) -> Result<&TrustedKey, TrustError> {
        self.authorized_key(
            key_id,
            now_ms,
            &format!("component {component_id:?}"),
            |role| match role {
                KeyRole::ComponentSigner { components } => {
                    components.iter().any(|c| c == component_id)
                }
                _ => false,
            },
        )
    }

    /// Authorize an update signer for a specific target identifier.
    pub fn authorize_update(
        &self,
        key_id: &KeyId,
        target: &str,
        now_ms: u64,
    ) -> Result<&TrustedKey, TrustError> {
        self.authorized_key(
            key_id,
            now_ms,
            &format!("update target {target:?}"),
            |role| match role {
                KeyRole::UpdateSigner { targets } => targets.iter().any(|t| t == target),
                _ => false,
            },
        )
    }

    /// Authorize a key to sign audit checkpoints.
    pub fn authorize_audit_anchor(
        &self,
        key_id: &KeyId,
        now_ms: u64,
    ) -> Result<&TrustedKey, TrustError> {
        self.authorized_key(key_id, now_ms, "audit checkpoint", |role| {
            matches!(role, KeyRole::AuditAnchor)
        })
    }

    /// Authorize a key to sign an integrity baseline for a scope label.
    pub fn authorize_integrity(
        &self,
        key_id: &KeyId,
        scope: &str,
        now_ms: u64,
    ) -> Result<&TrustedKey, TrustError> {
        self.authorized_key(
            key_id,
            now_ms,
            &format!("integrity scope {scope:?}"),
            |role| match role {
                KeyRole::IntegritySigner { scopes } => scopes.iter().any(|s| s == scope),
                _ => false,
            },
        )
    }

    pub fn from_json(value: &str) -> Result<Self, TrustError> {
        let store: Self = serde_json::from_str(value)?;
        store.validate()?;
        Ok(store)
    }

    pub fn to_json_pretty(&self) -> Result<String, TrustError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn load(path: &Path) -> Result<Self, TrustError> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), TrustError> {
        std::fs::write(path, self.to_json_pretty()?)?;
        Ok(())
    }
}

/// A private signing identity used by tests and the CLI.
///
/// Key material is generated locally. Private keys are never committed and the
/// on-disk format is explicitly marked as a disposable test format.
pub struct SigningIdentity {
    pub subject: String,
    pub signing_key: SigningKey,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateKeyFile {
    pub format: String,
    pub algorithm: String,
    pub key_id: KeyId,
    pub subject: String,
    pub public_key: String,
    /// 32-byte Ed25519 seed, hex. TEST KEY ONLY.
    pub private_key: String,
    pub warning: String,
}

impl SigningIdentity {
    pub fn generate(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            signing_key: generate_signing_key(),
        }
    }

    pub fn from_seed(subject: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            subject: subject.into(),
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn key_id(&self) -> KeyId {
        KeyId::from_public_key(&self.verifying_key())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key().as_bytes())
    }

    pub fn to_private_file(&self) -> PrivateKeyFile {
        PrivateKeyFile {
            format: PRIVATE_KEY_FORMAT.to_string(),
            algorithm: crate::crypto::ED25519.to_string(),
            key_id: self.key_id(),
            subject: self.subject.clone(),
            public_key: self.public_key_hex(),
            private_key: hex::encode(self.signing_key.to_bytes()),
            warning: "DISPOSABLE TEST KEY. Never use for production signing.".to_string(),
        }
    }

    /// Save a private key with owner-only permissions, refusing to overwrite.
    pub fn save_private(&self, path: &Path) -> Result<(), TrustError> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let contents = serde_json::to_string_pretty(&self.to_private_file())?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(path)?;
        file.write_all(contents.as_bytes())?;
        file.sync_data()?;
        Ok(())
    }

    pub fn load_private(path: &Path) -> Result<Self, TrustError> {
        let file: PrivateKeyFile = serde_json::from_str(&std::fs::read_to_string(path)?)?;
        if file.format != PRIVATE_KEY_FORMAT {
            return Err(TrustError::MalformedKeyFile(format!(
                "unsupported format {:?}",
                file.format
            )));
        }
        if file.algorithm != crate::crypto::ED25519 {
            return Err(TrustError::MalformedKeyFile(format!(
                "unsupported algorithm {:?}",
                file.algorithm
            )));
        }
        let signing_key = parse_signing_key(&file.private_key)?;
        let identity = Self {
            subject: file.subject,
            signing_key,
        };
        if identity.key_id() != file.key_id {
            return Err(TrustError::MalformedKeyFile(
                "key id does not match private key material".into(),
            ));
        }
        Ok(identity)
    }

    /// Build a trusted-key entry for this identity.
    pub fn trusted_key(
        &self,
        roles: Vec<KeyRole>,
        not_before_ms: Option<u64>,
        not_after_ms: Option<u64>,
        revoked: bool,
    ) -> TrustedKey {
        TrustedKey {
            key_id: self.key_id(),
            subject: self.subject.clone(),
            public_key: self.public_key_hex(),
            roles,
            not_before_ms,
            not_after_ms,
            revoked,
        }
    }
}
