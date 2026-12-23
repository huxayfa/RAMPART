//! RAMPART: a defensive platform-security framework.
//!
//! The crate is organized around separable trust decisions:
//!
//! * [`trust`] owns keys, roles, validity windows, and revocation.
//! * [`verification`] verifies signed component manifests and payloads.
//! * [`measured_boot`] records an append-only, hash-chained measurement log.
//! * [`capabilities`] evaluates deny-by-default capability policy.
//! * [`isolation`] maps policy to operating-system sandbox primitives.
//! * [`integrity`] baselines and rescans a bounded file corpus.
//! * [`audit`] stores tamper-evident security events and signed checkpoints.
//! * [`updates`] verifies signed update packages and version policy.
//! * [`platform`] contains the narrow host/OS integration layer.
//!
//! RAMPART is a research and verification framework. It is not a hardware root
//! of trust, and the documentation states which guarantees are software-only.

pub mod audit;
pub mod canonical;
pub mod capabilities;
pub mod crypto;
pub mod integrity;
pub mod isolation;
pub mod measured_boot;
pub mod platform;
pub mod trust;
pub mod updates;
pub mod verification;

/// Domain-separation labels used by signed and hash-chained structures.
///
/// Every label is bound into the bytes that are signed or hashed, so a
/// signature produced for one structure type cannot be replayed as another.
pub mod domains {
    pub const COMPONENT: &str = "RAMPART/component-manifest/v1";
    pub const MEASURED_EVENT: &str = "RAMPART/measured-event/v1";
    pub const MEASURED_PCR: &str = "RAMPART/measured-pcr/v1";
    pub const AUDIT_RECORD: &str = "RAMPART/audit-record/v1";
    pub const AUDIT_CHECKPOINT: &str = "RAMPART/audit-checkpoint/v1";
    pub const UPDATE_PACKAGE: &str = "RAMPART/update-package/v1";
    pub const UPDATE_STATE: &str = "RAMPART/update-state/v1";
    pub const INTEGRITY_BASELINE: &str = "RAMPART/integrity-baseline/v1";
    pub const TRUST_POLICY: &str = "RAMPART/trust-policy/v1";
    pub const CAPABILITY: &str = "RAMPART/capability/v1";
}
