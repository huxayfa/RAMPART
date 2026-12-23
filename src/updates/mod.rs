//! Signed update packages and version-policy enforcement.
//!
//! A package is a signed manifest plus component payloads. Verification checks
//! the signer's authorization for the *signed* target, the signature, every
//! payload digest/size, and the version policy against local installed state.
//!
//! Rollback protection here is software-enforced. [`InstalledState`] is an
//! ordinary local file: an attacker who can write it can lower the floor. Real
//! rollback resistance needs protected monotonic state (TPM NV counter, secure
//! element, or equivalent), which this project does not implement. See
//! `docs/update-security.md`.
//!
//! Applying an update uses generation directories and an atomically replaced
//! `CURRENT` pointer, so a crash before the rename leaves the old generation
//! authoritative and at worst an orphaned staging generation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canonical::{domain_separated, push_str, push_u64, Canonical};
use crate::crypto::{sha256, Digest32, KeyId, SignatureBlock};
use crate::domains;
use crate::trust::{SigningIdentity, TrustError, TrustStore};

pub const PACKAGE_FORMAT: &str = "rampart.update-package.v1";
pub const STATE_FORMAT: &str = "rampart.update-state.v1";
pub const PACKAGE_MANIFEST_FILE: &str = "package.json";
pub const PAYLOAD_DIR: &str = "payloads";
pub const GENERATIONS_DIR: &str = "generations";
pub const CURRENT_POINTER: &str = "CURRENT";
pub const STATE_FILE: &str = "state.json";

/// Clock skew tolerated for `issued_at_ms`.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
pub const MAX_COMPONENT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("malformed package: {0}")]
    MalformedPackage(String),
    #[error("unsupported package format: {0}")]
    UnsupportedFormat(String),
    #[error("unsafe component identifier: {0:?}")]
    UnsafeComponentId(String),
    #[error("duplicate component identifier: {0}")]
    DuplicateComponent(String),
    #[error("payload missing for component {0:?}")]
    MissingPayload(String),
    #[error("unexpected payload file {0:?}")]
    UnexpectedPayload(String),
    #[error("payload for component {0:?} exceeds the size limit")]
    PayloadTooLarge(String),
    #[error("package signer subject does not match the trusted key subject")]
    SignerIdentityMismatch,
    #[error("target mismatch: expected {expected:?}, signed for {actual:?}")]
    TargetMismatch { expected: String, actual: String },
    #[error("payload size mismatch for {component:?}: expected {expected}, actual {actual}")]
    PayloadSizeMismatch {
        component: String,
        expected: u64,
        actual: u64,
    },
    #[error("payload digest mismatch for {component:?}: expected {expected}, actual {actual}")]
    PayloadDigestMismatch {
        component: String,
        expected: Digest32,
        actual: Digest32,
    },
    #[error("invalid version metadata: {0}")]
    InvalidVersionMetadata(String),
    #[error("downgrade rejected: installed {installed}, offered {offered}")]
    DowngradeRejected {
        installed: Version,
        offered: Version,
    },
    #[error("update replay rejected: installed sequence {installed}, offered {offered}")]
    ReplayRejected { installed: u64, offered: u64 },
    #[error("package was issued in the future (issued {issued}, now {now})")]
    IssuedInFuture { issued: u64, now: u64 },
    #[error("installed state is corrupt: {0}")]
    StateCorrupt(String),
    #[error("update interrupted before commit: {0}")]
    ApplyInterrupted(String),
    #[error("generation already exists: {0}")]
    GenerationExists(String),
    #[error("current pointer is invalid: {0}")]
    InvalidCurrent(String),
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub const ZERO: Self = Self {
        major: 0,
        minor: 0,
        patch: 0,
    };

    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl Canonical for Version {
    fn encode(&self, out: &mut Vec<u8>) {
        push_u64(out, self.major);
        push_u64(out, self.minor);
        push_u64(out, self.patch);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageComponent {
    pub id: String,
    pub digest: Digest32,
    pub size: u64,
}

impl Canonical for PackageComponent {
    fn encode(&self, out: &mut Vec<u8>) {
        push_str(out, &self.id);
        self.digest.encode(out);
        push_u64(out, self.size);
    }
}

/// Component identifiers become filenames inside a package and a generation
/// directory, so they are restricted to a conservative character set.
pub fn is_safe_component_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManifest {
    pub format: String,
    pub package_id: String,
    pub target: String,
    pub version: Version,
    pub min_accepted_version: Version,
    pub update_sequence: u64,
    pub components: Vec<PackageComponent>,
    pub signer_subject: String,
    pub issued_at_ms: u64,
}

impl PackageManifest {
    pub fn validate_shape(&self) -> Result<(), UpdateError> {
        if self.format != PACKAGE_FORMAT {
            return Err(UpdateError::UnsupportedFormat(self.format.clone()));
        }
        if self.package_id.trim().is_empty() || self.package_id.len() > 256 {
            return Err(UpdateError::MalformedPackage(
                "invalid package id".to_string(),
            ));
        }
        if self.target.trim().is_empty() || self.target.len() > 256 {
            return Err(UpdateError::MalformedPackage("invalid target".to_string()));
        }
        if self.signer_subject.trim().is_empty() {
            return Err(UpdateError::MalformedPackage(
                "empty signer subject".to_string(),
            ));
        }
        if self.components.is_empty() {
            return Err(UpdateError::MalformedPackage(
                "package has no components".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for component in &self.components {
            if !is_safe_component_id(&component.id) {
                return Err(UpdateError::UnsafeComponentId(component.id.clone()));
            }
            if !seen.insert(component.id.clone()) {
                return Err(UpdateError::DuplicateComponent(component.id.clone()));
            }
        }
        Ok(())
    }

    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_str(&mut out, &self.format);
        push_str(&mut out, &self.package_id);
        push_str(&mut out, &self.target);
        self.version.encode(&mut out);
        self.min_accepted_version.encode(&mut out);
        push_u64(&mut out, self.update_sequence);
        push_u64(&mut out, self.components.len() as u64);
        for component in &self.components {
            component.encode(&mut out);
        }
        push_str(&mut out, &self.signer_subject);
        push_u64(&mut out, self.issued_at_ms);
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPackage {
    pub manifest: PackageManifest,
    pub signature: SignatureBlock,
}

impl SignedPackage {
    pub fn signing_message(&self) -> Vec<u8> {
        domain_separated(
            domains::UPDATE_PACKAGE,
            &ManifestBody(self.manifest.canonical()),
        )
    }

    /// Sign a manifest with a local test identity.
    pub fn sign(
        manifest: PackageManifest,
        identity: &SigningIdentity,
    ) -> Result<Self, UpdateError> {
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

    pub fn to_json_pretty(&self) -> Result<String, UpdateError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(value: &str) -> Result<Self, UpdateError> {
        Ok(serde_json::from_str(value)?)
    }
}

struct ManifestBody(Vec<u8>);

impl Canonical for ManifestBody {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

/// A package as loaded from disk: signed manifest plus verified-shape payloads.
#[derive(Debug, Clone)]
pub struct PackageImage {
    pub signed: SignedPackage,
    pub payloads: BTreeMap<String, Vec<u8>>,
}

impl PackageImage {
    /// Load `package.json` and `payloads/<component-id>`. The payload set must
    /// exactly match the manifest: missing and extra files are both errors.
    pub fn load(directory: &Path) -> Result<Self, UpdateError> {
        let signed: SignedPackage = serde_json::from_str(&std::fs::read_to_string(
            directory.join(PACKAGE_MANIFEST_FILE),
        )?)?;
        signed.manifest.validate_shape()?;
        let payload_dir = directory.join(PAYLOAD_DIR);
        let expected: BTreeSet<&str> = signed
            .manifest
            .components
            .iter()
            .map(|component| component.id.as_str())
            .collect();
        let mut payloads = BTreeMap::new();
        let mut total = 0u64;
        for component in &signed.manifest.components {
            let path = payload_dir.join(&component.id);
            let metadata = match std::fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(UpdateError::MissingPayload(component.id.clone()))
                }
                Err(error) => return Err(UpdateError::Io(error)),
            };
            if !metadata.is_file() {
                return Err(UpdateError::MissingPayload(component.id.clone()));
            }
            if metadata.len() > MAX_COMPONENT_BYTES {
                return Err(UpdateError::PayloadTooLarge(component.id.clone()));
            }
            total = total.saturating_add(metadata.len());
            if total > MAX_TOTAL_PAYLOAD_BYTES {
                return Err(UpdateError::PayloadTooLarge(
                    "total package payload".to_string(),
                ));
            }
            payloads.insert(component.id.clone(), std::fs::read(&path)?);
        }
        if payload_dir.is_dir() {
            for entry in std::fs::read_dir(&payload_dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if !expected.contains(name.as_str()) {
                    return Err(UpdateError::UnexpectedPayload(name));
                }
                if !entry.file_type()?.is_file() {
                    return Err(UpdateError::UnexpectedPayload(name));
                }
            }
        }
        Ok(Self { signed, payloads })
    }

    /// Materialize the package as a directory of files (used by tests and the
    /// CLI to create disposable fixtures).
    pub fn to_directory(&self, directory: &Path) -> Result<(), UpdateError> {
        self.signed.manifest.validate_shape()?;
        std::fs::create_dir_all(directory.join(PAYLOAD_DIR))?;
        crate::platform::fs::atomic_write(
            &directory.join(PACKAGE_MANIFEST_FILE),
            self.signed.to_json_pretty()?.as_bytes(),
        )?;
        for (id, bytes) in &self.payloads {
            if !is_safe_component_id(id) {
                return Err(UpdateError::UnsafeComponentId(id.clone()));
            }
            crate::platform::fs::atomic_write(&directory.join(PAYLOAD_DIR).join(id), bytes)?;
        }
        Ok(())
    }
}

/// The local rollback floor and last accepted package. This is trusted state
/// only to the extent its storage is trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledState {
    pub format: String,
    pub package_id: String,
    pub version: Version,
    pub update_sequence: u64,
    pub installed_at_ms: u64,
}

impl InstalledState {
    pub fn initial() -> Self {
        Self {
            format: STATE_FORMAT.to_string(),
            package_id: "genesis".to_string(),
            version: Version::ZERO,
            update_sequence: 0,
            installed_at_ms: 0,
        }
    }

    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.format != STATE_FORMAT {
            return Err(UpdateError::StateCorrupt(format!(
                "unsupported format {:?}",
                self.format
            )));
        }
        if self.package_id.trim().is_empty() {
            return Err(UpdateError::StateCorrupt("empty package id".into()));
        }
        Ok(())
    }

    pub fn to_json_pretty(&self) -> Result<String, UpdateError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(value: &str) -> Result<Self, UpdateError> {
        let state: Self = serde_json::from_str(value)?;
        state.validate()?;
        Ok(state)
    }

    pub fn load(path: &Path) -> Result<Self, UpdateError> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), UpdateError> {
        crate::platform::fs::atomic_write(path, self.to_json_pretty()?.as_bytes())?;
        Ok(())
    }
}

pub struct UpdateContext<'a> {
    pub trust: &'a TrustStore,
    pub now_ms: u64,
    pub target: &'a str,
    pub state: &'a InstalledState,
}

/// Evidence that a package passed signature, payload, and version checks.
#[derive(Debug, Clone)]
pub struct VerifiedPackage {
    signed: SignedPackage,
    payloads: BTreeMap<String, Vec<u8>>,
}

impl VerifiedPackage {
    pub fn manifest(&self) -> &PackageManifest {
        &self.signed.manifest
    }

    pub fn signer_key_id(&self) -> &KeyId {
        &self.signed.signature.key_id
    }

    pub fn signed_package(&self) -> &SignedPackage {
        &self.signed
    }

    pub fn payload(&self, component: &str) -> Option<&[u8]> {
        self.payloads.get(component).map(Vec::as_slice)
    }
}

/// Verify a loaded package against trust, target, and installed state.
pub fn verify_package(
    image: &PackageImage,
    context: &UpdateContext<'_>,
) -> Result<VerifiedPackage, UpdateError> {
    let manifest = &image.signed.manifest;
    manifest.validate_shape()?;
    context.state.validate()?;
    image.signed.signature.validate_shape()?;

    // Authorize against the signed target, then require it to be the target
    // this system actually is.
    let key = context.trust.authorize_update(
        &image.signed.signature.key_id,
        &manifest.target,
        context.now_ms,
    )?;
    if key.subject != manifest.signer_subject {
        return Err(UpdateError::SignerIdentityMismatch);
    }
    image
        .signed
        .signature
        .verify(&key.verifying_key()?, &image.signed.signing_message())?;

    if manifest.target != context.target {
        return Err(UpdateError::TargetMismatch {
            expected: context.target.to_string(),
            actual: manifest.target.clone(),
        });
    }
    if manifest.issued_at_ms > context.now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(UpdateError::IssuedInFuture {
            issued: manifest.issued_at_ms,
            now: context.now_ms,
        });
    }

    for component in &manifest.components {
        let payload = image
            .payloads
            .get(&component.id)
            .ok_or_else(|| UpdateError::MissingPayload(component.id.clone()))?;
        if payload.len() as u64 != component.size {
            return Err(UpdateError::PayloadSizeMismatch {
                component: component.id.clone(),
                expected: component.size,
                actual: payload.len() as u64,
            });
        }
        let actual = sha256(payload);
        if actual != component.digest {
            return Err(UpdateError::PayloadDigestMismatch {
                component: component.id.clone(),
                expected: component.digest,
                actual,
            });
        }
    }

    if manifest.min_accepted_version > manifest.version {
        return Err(UpdateError::InvalidVersionMetadata(format!(
            "min_accepted_version {} exceeds package version {}",
            manifest.min_accepted_version, manifest.version
        )));
    }
    if manifest.version <= context.state.version {
        return Err(UpdateError::DowngradeRejected {
            installed: context.state.version,
            offered: manifest.version,
        });
    }
    if manifest.update_sequence <= context.state.update_sequence {
        return Err(UpdateError::ReplayRejected {
            installed: context.state.update_sequence,
            offered: manifest.update_sequence,
        });
    }

    Ok(VerifiedPackage {
        signed: image.signed.clone(),
        payloads: image.payloads.clone(),
    })
}

/// Directory layout for applying updates to a disposable test image.
#[derive(Debug, Clone)]
pub struct ApplyLayout {
    pub root: PathBuf,
    pub current: PathBuf,
}

impl ApplyLayout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            current: root.join(CURRENT_POINTER),
            root,
        }
    }

    pub fn generations(&self) -> PathBuf {
        self.root.join(GENERATIONS_DIR)
    }
}

/// Fault-injection seam around the commit point.
pub trait ApplyHooks {
    /// Called after the generation is fully staged and before `CURRENT` is
    /// replaced. Returning `Err` simulates an interruption.
    fn before_commit(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// Called after `CURRENT` has been durably replaced.
    fn after_commit(&mut self) {}
}

pub struct NoopHooks;

impl ApplyHooks for NoopHooks {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub generation: String,
    pub state: InstalledState,
    pub orphaned_generations: Vec<String>,
}

/// Read the committed generation. A missing pointer means nothing has been
/// installed. A pointer to a missing or corrupt generation is an error, not a
/// silent fallback.
pub fn read_current(layout: &ApplyLayout) -> Result<Option<InstalledState>, UpdateError> {
    let name = match std::fs::read_to_string(&layout.current) {
        Ok(name) => name.trim().to_string(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(UpdateError::Io(error)),
    };
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(UpdateError::InvalidCurrent(name));
    }
    let generation = layout.generations().join(&name);
    if !generation.is_dir() {
        return Err(UpdateError::InvalidCurrent(format!(
            "generation {name:?} does not exist"
        )));
    }
    InstalledState::load(&generation.join(STATE_FILE)).map(Some)
}

fn list_generations(layout: &ApplyLayout) -> Result<Vec<String>, UpdateError> {
    let mut names = Vec::new();
    if layout.generations().is_dir() {
        for entry in std::fs::read_dir(layout.generations())? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                names.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Stage a verified package into a new generation and atomically switch
/// `CURRENT`. The on-disk current state is re-checked immediately before
/// staging so a concurrent newer installation cannot be silently downgraded.
pub fn apply_verified(
    package: &VerifiedPackage,
    layout: &ApplyLayout,
    hooks: &mut dyn ApplyHooks,
    now_ms: u64,
) -> Result<ApplyOutcome, UpdateError> {
    let manifest = package.manifest();
    if let Some(current) = read_current(layout)? {
        if manifest.version <= current.version {
            return Err(UpdateError::DowngradeRejected {
                installed: current.version,
                offered: manifest.version,
            });
        }
        if manifest.update_sequence <= current.update_sequence {
            return Err(UpdateError::ReplayRejected {
                installed: current.update_sequence,
                offered: manifest.update_sequence,
            });
        }
    }
    let generation_name = format!("{}-{}", manifest.update_sequence, manifest.package_id);
    if !is_safe_component_id(&generation_name) {
        return Err(UpdateError::UnsafeComponentId(generation_name));
    }
    std::fs::create_dir_all(layout.generations())?;
    let generation = layout.generations().join(&generation_name);
    match std::fs::create_dir(&generation) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(UpdateError::GenerationExists(generation_name));
        }
        Err(error) => return Err(UpdateError::Io(error)),
    }
    let payload_dir = generation.join(PAYLOAD_DIR);
    std::fs::create_dir(&payload_dir)?;
    for component in &manifest.components {
        let payload = package
            .payload(component.id.as_str())
            .ok_or_else(|| UpdateError::MissingPayload(component.id.clone()))?;
        crate::platform::fs::atomic_write(&payload_dir.join(&component.id), payload)?;
    }
    let signed_text = package.signed_package().to_json_pretty()?;
    crate::platform::fs::atomic_write(
        &generation.join(PACKAGE_MANIFEST_FILE),
        signed_text.as_bytes(),
    )?;
    let state = InstalledState {
        format: STATE_FORMAT.to_string(),
        package_id: manifest.package_id.clone(),
        version: manifest.version,
        update_sequence: manifest.update_sequence,
        installed_at_ms: now_ms,
    };
    crate::platform::fs::atomic_write(
        &generation.join(STATE_FILE),
        state.to_json_pretty()?.as_bytes(),
    )?;
    crate::platform::fs::fsync_dir(&generation)?;
    crate::platform::fs::fsync_dir(&layout.generations())?;

    if let Err(reason) = hooks.before_commit() {
        return Err(UpdateError::ApplyInterrupted(reason));
    }
    crate::platform::fs::atomic_write(&layout.current, generation_name.as_bytes())?;
    hooks.after_commit();

    let current = read_current(layout)?
        .ok_or_else(|| UpdateError::InvalidCurrent("pointer missing after commit".to_string()))?;
    let orphaned = list_generations(layout)?
        .into_iter()
        .filter(|name| name != &generation_name)
        .collect();
    Ok(ApplyOutcome {
        generation: generation_name,
        state: current,
        orphaned_generations: orphaned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{KeyRole, SigningIdentity};

    const NOW: u64 = 1_700_000_000_000;
    const TARGET: &str = "x86_64-test";

    struct Fixture {
        signer: SigningIdentity,
        trust: TrustStore,
        image: PackageImage,
        state: InstalledState,
    }

    fn version(major: u64, minor: u64) -> Version {
        Version::new(major, minor, 0)
    }

    fn build_image(
        signer: &SigningIdentity,
        package_id: &str,
        version: Version,
        min_accepted: Version,
        sequence: u64,
        target: &str,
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
            format: PACKAGE_FORMAT.to_string(),
            package_id: package_id.to_string(),
            target: target.to_string(),
            version,
            min_accepted_version: min_accepted,
            update_sequence: sequence,
            components,
            signer_subject: signer.subject.clone(),
            issued_at_ms: NOW - 1_000,
        };
        let key_id = signer.key_id();
        let mut signed = SignedPackage {
            manifest,
            signature: SignatureBlock {
                algorithm: crate::crypto::ED25519.to_string(),
                key_id: key_id.clone(),
                signature: String::new(),
            },
        };
        signed.signature =
            SignatureBlock::sign(&key_id, &signer.signing_key, &signed.signing_message());
        PackageImage {
            signed,
            payloads: payloads
                .iter()
                .map(|(id, bytes)| (id.to_string(), bytes.to_vec()))
                .collect(),
        }
    }

    fn fixture() -> Fixture {
        let signer = SigningIdentity::generate("update-signer");
        let trust = TrustStore::new(
            1,
            vec![signer.trusted_key(
                vec![KeyRole::UpdateSigner {
                    targets: vec![TARGET.into()],
                }],
                None,
                None,
                false,
            )],
        );
        let image = build_image(
            &signer,
            "fw-1.1.0",
            version(1, 1),
            version(1, 0),
            10,
            TARGET,
            &[
                ("bootloader", b"bootloader v1.1"),
                ("kernel", b"kernel v1.1"),
            ],
        );
        let state = InstalledState {
            format: STATE_FORMAT.to_string(),
            package_id: "fw-1.0.0".to_string(),
            version: version(1, 0),
            update_sequence: 5,
            installed_at_ms: NOW - 10_000,
        };
        Fixture {
            signer,
            trust,
            image,
            state,
        }
    }

    fn context<'a>(f: &'a Fixture) -> UpdateContext<'a> {
        UpdateContext {
            trust: &f.trust,
            now_ms: NOW,
            target: TARGET,
            state: &f.state,
        }
    }

    #[test]
    fn valid_package_verifies() {
        let f = fixture();
        let verified = verify_package(&f.image, &context(&f)).unwrap();
        assert_eq!(verified.manifest().version, version(1, 1));
    }

    #[test]
    fn modified_manifest_is_rejected() {
        let mut f = fixture();
        f.image.signed.manifest.version = version(9, 9);
        assert!(matches!(
            verify_package(&f.image, &context(&f)),
            Err(UpdateError::Crypto(_))
        ));
    }

    #[test]
    fn modified_payload_is_rejected() {
        let mut f = fixture();
        f.image
            .payloads
            .insert("kernel".into(), b"evil kernel".to_vec());
        assert!(matches!(
            verify_package(&f.image, &context(&f)),
            Err(UpdateError::PayloadDigestMismatch { .. })
        ));
    }

    #[test]
    fn untrusted_signer_is_rejected() {
        let mut f = fixture();
        let stranger = SigningIdentity::generate("stranger");
        f.image.signed.signature = SignatureBlock::sign(
            &stranger.key_id(),
            &stranger.signing_key,
            &f.image.signed.signing_message(),
        );
        assert!(matches!(
            verify_package(&f.image, &context(&f)),
            Err(UpdateError::Trust(TrustError::UnknownKey(_)))
        ));
    }

    #[test]
    fn target_mismatch_is_rejected() {
        let f = fixture();
        let ctx = UpdateContext {
            target: "aarch64-other",
            ..context(&f)
        };
        assert!(matches!(
            verify_package(&f.image, &ctx),
            Err(UpdateError::TargetMismatch { .. })
        ));
    }

    #[test]
    fn downgrade_is_rejected() {
        let mut f = fixture();
        f.state.version = version(2, 0);
        f.state.update_sequence = 4;
        assert!(matches!(
            verify_package(&f.image, &context(&f)),
            Err(UpdateError::DowngradeRejected { .. })
        ));
    }

    #[test]
    fn replay_with_higher_version_but_old_sequence_is_rejected() {
        let mut f = fixture();
        f.state.version = version(1, 0);
        f.state.update_sequence = 20;
        assert!(matches!(
            verify_package(&f.image, &context(&f)),
            Err(UpdateError::ReplayRejected { .. })
        ));
    }

    #[test]
    fn min_accepted_version_above_package_version_is_rejected() {
        let mut f = fixture();
        f.image.signed.manifest.min_accepted_version = version(3, 0);
        let key_id = f.signer.key_id();
        f.image.signed.signature = SignatureBlock::sign(
            &key_id,
            &f.signer.signing_key,
            &f.image.signed.signing_message(),
        );
        assert!(matches!(
            verify_package(&f.image, &context(&f)),
            Err(UpdateError::InvalidVersionMetadata(_))
        ));
    }

    #[test]
    fn unsafe_component_id_is_rejected() {
        let mut f = fixture();
        f.image.signed.manifest.components[0].id = "../escape".into();
        assert!(matches!(
            verify_package(&f.image, &context(&f)),
            Err(UpdateError::UnsafeComponentId(_))
        ));
    }

    #[test]
    fn package_directory_round_trip_and_missing_payload() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        f.image.to_directory(dir.path()).unwrap();
        let loaded = PackageImage::load(dir.path()).unwrap();
        assert_eq!(loaded.signed.manifest, f.image.signed.manifest);
        std::fs::remove_file(dir.path().join(PAYLOAD_DIR).join("kernel")).unwrap();
        assert!(matches!(
            PackageImage::load(dir.path()),
            Err(UpdateError::MissingPayload(id)) if id == "kernel"
        ));
    }

    #[test]
    fn unexpected_payload_file_is_rejected() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        f.image.to_directory(dir.path()).unwrap();
        std::fs::write(dir.path().join(PAYLOAD_DIR).join("extra"), b"x").unwrap();
        assert!(matches!(
            PackageImage::load(dir.path()),
            Err(UpdateError::UnexpectedPayload(_))
        ));
    }

    #[test]
    fn truncated_package_json_is_rejected() {
        let f = fixture();
        let dir = tempfile::tempdir().unwrap();
        f.image.to_directory(dir.path()).unwrap();
        let text = std::fs::read_to_string(dir.path().join(PACKAGE_MANIFEST_FILE)).unwrap();
        std::fs::write(
            dir.path().join(PACKAGE_MANIFEST_FILE),
            &text[..text.len() / 2],
        )
        .unwrap();
        assert!(matches!(
            PackageImage::load(dir.path()),
            Err(UpdateError::Json(_))
        ));
    }

    fn apply_layout() -> (tempfile::TempDir, ApplyLayout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = ApplyLayout::new(dir.path().join("image"));
        std::fs::create_dir_all(layout.generations()).unwrap();
        (dir, layout)
    }

    struct FailingHook;

    impl ApplyHooks for FailingHook {
        fn before_commit(&mut self) -> Result<(), String> {
            Err("injected interruption".into())
        }
    }

    #[test]
    fn apply_commits_generation() {
        let f = fixture();
        let verified = verify_package(&f.image, &context(&f)).unwrap();
        let (_dir, layout) = apply_layout();
        let outcome = apply_verified(&verified, &layout, &mut NoopHooks, NOW).unwrap();
        let current = read_current(&layout).unwrap().unwrap();
        assert_eq!(current.version, version(1, 1));
        assert_eq!(outcome.state, current);
        assert!(layout.generations().join(&outcome.generation).is_dir());
    }

    #[test]
    fn interrupted_apply_leaves_old_generation_authoritative() {
        let f = fixture();
        let first = verify_package(&f.image, &context(&f)).unwrap();
        let (_dir, layout) = apply_layout();
        apply_verified(&first, &layout, &mut NoopHooks, NOW).unwrap();
        let before = read_current(&layout).unwrap().unwrap();

        let second_image = build_image(
            &f.signer,
            "fw-1.2.0",
            version(1, 2),
            version(1, 0),
            11,
            TARGET,
            &[("bootloader", b"bootloader v1.2")],
        );
        let second = verify_package(
            &second_image,
            &UpdateContext {
                trust: &f.trust,
                now_ms: NOW,
                target: TARGET,
                state: &before,
            },
        )
        .unwrap();
        assert!(matches!(
            apply_verified(&second, &layout, &mut FailingHook, NOW),
            Err(UpdateError::ApplyInterrupted(_))
        ));
        assert_eq!(read_current(&layout).unwrap().unwrap(), before);
        let generations = list_generations(&layout).unwrap();
        assert_eq!(generations.len(), 2); // orphan retained, not silently promoted
    }

    #[test]
    fn apply_rechecks_on_disk_state_for_downgrade() {
        let f = fixture();
        let first = verify_package(&f.image, &context(&f)).unwrap();
        let (_dir, layout) = apply_layout();
        apply_verified(&first, &layout, &mut NoopHooks, NOW).unwrap();

        let mut older = fixture();
        older.state = InstalledState::initial();
        older.image = build_image(
            &older.signer,
            "fw-1.0.5",
            version(1, 0),
            version(1, 0),
            6,
            TARGET,
            &[("kernel", b"old kernel")],
        );
        // Verification against genesis state succeeds, but apply must see the
        // already-installed newer generation and refuse.
        let verified = verify_package(
            &older.image,
            &UpdateContext {
                trust: &older.trust,
                now_ms: NOW,
                target: TARGET,
                state: &older.state,
            },
        )
        .unwrap();
        assert!(matches!(
            apply_verified(&verified, &layout, &mut NoopHooks, NOW),
            Err(UpdateError::DowngradeRejected { .. })
        ));
    }

    #[test]
    fn corrupt_current_pointer_is_an_error_not_a_fallback() {
        let (_dir, layout) = apply_layout();
        std::fs::write(&layout.current, "../escape").unwrap();
        assert!(matches!(
            read_current(&layout),
            Err(UpdateError::InvalidCurrent(_))
        ));
    }

    #[test]
    fn state_round_trip_and_format_validation() {
        let state = InstalledState::initial();
        let text = state.to_json_pretty().unwrap();
        assert_eq!(InstalledState::from_json(&text).unwrap(), state);
        let mut bad = state.clone();
        bad.format = "other".into();
        assert!(bad.validate().is_err());
    }
}
