//! Capability-oriented, deny-by-default authorization.
//!
//! Authority is represented explicitly as capabilities rather than inferred
//! from a subject's name or role. A request is allowed only if a matching
//! capability exists, is unexpired, is unrevoked (including every ancestor),
//! covers the operation, and covers the resource scope.
//!
//! This is an authorization model for controlled test resources. It does not
//! grant operating-system privileges by itself; the isolation layer decides how
//! an allow decision is enforced.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub const POLICY_FORMAT: &str = "rampart.capability-policy.v1";
/// Bound on delegation ancestry, both to keep evaluation predictable and to
/// make cycles impossible to miss.
pub const MAX_DELEGATION_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SubjectId(String);

impl SubjectId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SubjectId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ResourceId(String);

impl ResourceId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ResourceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapId(String);

impl CapId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CapId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Read,
    Write,
    Execute,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub id: CapId,
    pub subject: SubjectId,
    pub resource: ResourceId,
    /// When true, authority covers the resource itself and descendants whose
    /// identifier begins with `resource + "/"`. Exact matching otherwise.
    pub recursive: bool,
    pub operations: BTreeSet<Operation>,
    /// Exclusive expiry, Unix milliseconds.
    pub not_after_ms: Option<u64>,
    pub delegable: bool,
    pub parent: Option<CapId>,
}

impl Capability {
    fn covers_resource(&self, requested: &ResourceId) -> bool {
        if &self.resource == requested {
            return true;
        }
        self.recursive
            && requested.as_str().starts_with(self.resource.as_str())
            && requested
                .as_str()
                .as_bytes()
                .get(self.resource.as_str().len())
                == Some(&b'/')
    }

    fn expired(&self, now_ms: u64) -> bool {
        self.not_after_ms.is_some_and(|expiry| now_ms >= expiry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub subject: SubjectId,
    pub resource: ResourceId,
    pub operation: Operation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    NoMatchingCapability,
    Expired { capability: CapId },
    Revoked { capability: CapId },
    AncestorRevoked { capability: CapId, ancestor: CapId },
    BrokenDelegation { capability: CapId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { capability: CapId },
    Deny(DenyReason),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyError {
    #[error("unsupported policy format: {0}")]
    UnsupportedFormat(String),
    #[error("duplicate capability id: {0}")]
    DuplicateCapability(CapId),
    #[error("capability {0} has no operations")]
    EmptyOperations(CapId),
    #[error("capability {id} has an empty {field}")]
    EmptyField { id: CapId, field: &'static str },
    #[error("capability {0} references a missing parent")]
    UnknownParent(CapId),
    #[error("capability {child} exceeds its parent {parent}")]
    DelegationExceedsParent { child: CapId, parent: CapId },
    #[error("capability {child} outlives its parent {parent}")]
    DelegationOutlivesParent { child: CapId, parent: CapId },
    #[error("delegation cycle involving capability {0}")]
    DelegationCycle(CapId),
    #[error("delegation chain for {0} exceeds the maximum depth")]
    DelegationTooDeep(CapId),
    #[error("revocation references unknown capability {0}")]
    RevocationUnknown(CapId),
    #[error("parent capability {0} is not delegable")]
    NotDelegable(CapId),
    #[error("parent capability {0} is expired or revoked")]
    ParentInvalid(CapId),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub format: String,
    pub capabilities: Vec<Capability>,
    pub revoked: BTreeSet<CapId>,
}

impl Policy {
    pub fn new(capabilities: Vec<Capability>) -> Self {
        Self {
            format: POLICY_FORMAT.to_string(),
            capabilities,
            revoked: BTreeSet::new(),
        }
    }

    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    fn index(&self) -> BTreeMap<&CapId, &Capability> {
        self.capabilities
            .iter()
            .map(|capability| (&capability.id, capability))
            .collect()
    }

    /// Structural validation: unique IDs, non-empty fields, parent existence,
    /// acyclic delegation, subset-of-parent and expiry-of-parent rules.
    pub fn validate(&self) -> Result<(), Vec<PolicyError>> {
        let mut errors = Vec::new();
        if self.format != POLICY_FORMAT {
            errors.push(PolicyError::UnsupportedFormat(self.format.clone()));
        }
        let mut index: BTreeMap<&CapId, &Capability> = BTreeMap::new();
        for capability in &self.capabilities {
            if index.insert(&capability.id, capability).is_some() {
                errors.push(PolicyError::DuplicateCapability(capability.id.clone()));
                continue;
            }
            if capability.operations.is_empty() {
                errors.push(PolicyError::EmptyOperations(capability.id.clone()));
            }
            for (field, value) in [
                ("id", capability.id.as_str()),
                ("subject", capability.subject.as_str()),
                ("resource", capability.resource.as_str()),
            ] {
                if value.trim().is_empty() {
                    errors.push(PolicyError::EmptyField {
                        id: capability.id.clone(),
                        field,
                    });
                }
            }
        }
        for capability in &self.capabilities {
            if let Some(parent_id) = &capability.parent {
                match index.get(parent_id) {
                    None => errors.push(PolicyError::UnknownParent(capability.id.clone())),
                    Some(parent) => {
                        if !parent.delegable {
                            errors.push(PolicyError::NotDelegable(parent.id.clone()));
                        }
                        let parent_covers = parent.subject == capability.subject
                            && parent.resource == capability.resource
                            || (parent.recursive
                                && capability
                                    .resource
                                    .as_str()
                                    .starts_with(parent.resource.as_str()));
                        if !parent_covers {
                            errors.push(PolicyError::DelegationExceedsParent {
                                child: capability.id.clone(),
                                parent: parent.id.clone(),
                            });
                        }
                        if !capability.operations.is_subset(&parent.operations) {
                            errors.push(PolicyError::DelegationExceedsParent {
                                child: capability.id.clone(),
                                parent: parent.id.clone(),
                            });
                        }
                        if let Some(parent_expiry) = parent.not_after_ms {
                            match capability.not_after_ms {
                                None => errors.push(PolicyError::DelegationOutlivesParent {
                                    child: capability.id.clone(),
                                    parent: parent.id.clone(),
                                }),
                                Some(child_expiry) if child_expiry > parent_expiry => {
                                    errors.push(PolicyError::DelegationOutlivesParent {
                                        child: capability.id.clone(),
                                        parent: parent.id.clone(),
                                    })
                                }
                                Some(_) => {}
                            }
                        }
                    }
                }
            }
        }
        for capability in &self.capabilities {
            let mut seen = BTreeSet::new();
            let mut current = Some(&capability.id);
            let mut depth = 0usize;
            while let Some(id) = current {
                if !seen.insert(id.clone()) {
                    errors.push(PolicyError::DelegationCycle(id.clone()));
                    break;
                }
                depth += 1;
                if depth > MAX_DELEGATION_DEPTH {
                    errors.push(PolicyError::DelegationTooDeep(capability.id.clone()));
                    break;
                }
                current = index.get(id).and_then(|cap| cap.parent.as_ref());
            }
        }
        for revoked in &self.revoked {
            if !index.contains_key(revoked) {
                errors.push(PolicyError::RevocationUnknown(revoked.clone()));
            }
        }
        errors.sort();
        errors.dedup();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    pub fn revoke(&mut self, id: CapId) {
        self.revoked.insert(id);
    }

    /// True if the capability or any ancestor is revoked.
    fn revoked_ancestor(&self, capability: &Capability) -> Option<CapId> {
        if self.revoked.contains(&capability.id) {
            return Some(capability.id.clone());
        }
        let index = self.index();
        let mut current = capability.parent.as_ref();
        let mut depth = 0;
        while let Some(id) = current {
            if self.revoked.contains(id) {
                return Some(id.clone());
            }
            depth += 1;
            if depth > MAX_DELEGATION_DEPTH {
                return Some(id.clone());
            }
            current = index.get(id).and_then(|cap| cap.parent.as_ref());
        }
        None
    }

    /// True if a capability is currently usable: unexpired, unrevoked
    /// (including ancestors), and on a valid delegation chain.
    pub fn is_effective(&self, capability: &Capability, now_ms: u64) -> bool {
        !capability.expired(now_ms)
            && self.revoked_ancestor(capability).is_none()
            && self.delegation_chain_valid(capability, now_ms)
    }

    /// Evaluate a request. Deny is the absence of an unexpired, unrevoked,
    /// in-scope, operation-covering capability.
    pub fn authorize(&self, request: &Request, now_ms: u64) -> Decision {
        let mut candidates: Vec<&Capability> = self
            .capabilities
            .iter()
            .filter(|cap| {
                cap.subject == request.subject
                    && cap.operations.contains(&request.operation)
                    && cap.covers_resource(&request.resource)
            })
            .collect();
        // Deterministic preference: exact scope first, then narrower resource,
        // then capability id. Any valid candidate is sufficient.
        candidates.sort_by(|a, b| {
            (a.recursive, b.resource.as_str(), a.id.as_str()).cmp(&(
                b.recursive,
                a.resource.as_str(),
                b.id.as_str(),
            ))
        });
        if candidates.is_empty() {
            return Decision::Deny(DenyReason::NoMatchingCapability);
        }
        let mut first_reason: Option<DenyReason> = None;
        for capability in candidates {
            if capability.expired(now_ms) {
                first_reason.get_or_insert(DenyReason::Expired {
                    capability: capability.id.clone(),
                });
                continue;
            }
            match self.revoked_ancestor(capability) {
                Some(ancestor) if ancestor == capability.id => {
                    first_reason.get_or_insert(DenyReason::Revoked {
                        capability: capability.id.clone(),
                    });
                }
                Some(ancestor) => {
                    first_reason.get_or_insert(DenyReason::AncestorRevoked {
                        capability: capability.id.clone(),
                        ancestor,
                    });
                }
                None => {
                    if !self.delegation_chain_valid(capability, now_ms) {
                        first_reason.get_or_insert(DenyReason::BrokenDelegation {
                            capability: capability.id.clone(),
                        });
                        continue;
                    }
                    return Decision::Allow {
                        capability: capability.id.clone(),
                    };
                }
            }
        }
        Decision::Deny(first_reason.unwrap_or(DenyReason::NoMatchingCapability))
    }

    fn delegation_chain_valid(&self, capability: &Capability, now_ms: u64) -> bool {
        let index = self.index();
        let mut current = capability.parent.as_ref();
        let mut depth = 0;
        let mut child_expiry = capability.not_after_ms;
        while let Some(id) = current {
            depth += 1;
            if depth > MAX_DELEGATION_DEPTH {
                return false;
            }
            let Some(parent) = index.get(id) else {
                return false;
            };
            if !parent.delegable || parent.expired(now_ms) {
                return false;
            }
            if let Some(parent_expiry) = parent.not_after_ms {
                if child_expiry.is_none_or(|child| child > parent_expiry) {
                    return false;
                }
            }
            child_expiry = parent.not_after_ms;
            current = parent.parent.as_ref();
        }
        true
    }

    /// Create a delegated child capability from a delegable parent.
    // Each parameter is an explicit part of the delegated authority; grouping
    // them into a struct would make accidental field omission easier.
    #[allow(clippy::too_many_arguments)]
    pub fn delegate(
        &self,
        parent_id: &CapId,
        child_id: CapId,
        subject: SubjectId,
        resource: ResourceId,
        operations: BTreeSet<Operation>,
        recursive: bool,
        not_after_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<Capability, PolicyError> {
        let parent = self
            .capabilities
            .iter()
            .find(|capability| &capability.id == parent_id)
            .ok_or_else(|| PolicyError::UnknownParent(child_id.clone()))?;
        if !parent.delegable {
            return Err(PolicyError::NotDelegable(parent.id.clone()));
        }
        if parent.expired(now_ms) || self.revoked_ancestor(parent).is_some() {
            return Err(PolicyError::ParentInvalid(parent.id.clone()));
        }
        let child = Capability {
            id: child_id.clone(),
            subject,
            resource,
            recursive,
            operations,
            not_after_ms,
            delegable: false,
            parent: Some(parent.id.clone()),
        };
        let parent_covers = parent.recursive
            && child
                .resource
                .as_str()
                .starts_with(parent.resource.as_str());
        if !parent_covers || !child.operations.is_subset(&parent.operations) {
            return Err(PolicyError::DelegationExceedsParent {
                child: child_id,
                parent: parent.id.clone(),
            });
        }
        if let Some(parent_expiry) = parent.not_after_ms {
            if child
                .not_after_ms
                .is_none_or(|expiry| expiry > parent_expiry)
            {
                return Err(PolicyError::DelegationOutlivesParent {
                    child: child.id.clone(),
                    parent: parent.id.clone(),
                });
            }
        }
        Ok(child)
    }

    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("policy serializes")
    }

    pub fn from_json(value: &str) -> Result<Self, String> {
        let policy: Self = serde_json::from_str(value).map_err(|error| error.to_string())?;
        policy.validate().map_err(|errors| format!("{errors:?}"))?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn cap(
        id: &str,
        subject: &str,
        resource: &str,
        ops: &[Operation],
        recursive: bool,
        not_after_ms: Option<u64>,
        delegable: bool,
        parent: Option<&str>,
    ) -> Capability {
        Capability {
            id: CapId::new(id),
            subject: SubjectId::new(subject),
            resource: ResourceId::new(resource),
            recursive,
            operations: ops.iter().copied().collect(),
            not_after_ms,
            delegable,
            parent: parent.map(CapId::new),
        }
    }

    fn request(subject: &str, resource: &str, operation: Operation) -> Request {
        Request {
            subject: SubjectId::new(subject),
            resource: ResourceId::new(resource),
            operation,
        }
    }

    fn policy() -> Policy {
        Policy::new(vec![
            cap(
                "cap-read",
                "worker",
                "file:/data",
                &[Operation::Read],
                true,
                Some(10_000),
                true,
                None,
            ),
            cap(
                "cap-write-exact",
                "worker",
                "file:/data/output",
                &[Operation::Write],
                false,
                None,
                false,
                None,
            ),
            cap(
                "cap-admin",
                "admin",
                "file:/data",
                &[Operation::Admin, Operation::Read],
                true,
                None,
                false,
                None,
            ),
        ])
    }

    const NOW: u64 = 1_000;

    #[test]
    fn valid_policy_validates() {
        policy().validate().unwrap();
    }

    #[test]
    fn authorized_access_is_allowed() {
        let decision =
            policy().authorize(&request("worker", "file:/data/input", Operation::Read), NOW);
        assert!(decision.is_allowed());
    }

    #[test]
    fn unauthorized_subject_is_denied() {
        let decision = policy().authorize(
            &request("stranger", "file:/data/input", Operation::Read),
            NOW,
        );
        assert_eq!(decision, Decision::Deny(DenyReason::NoMatchingCapability));
    }

    #[test]
    fn out_of_scope_access_is_denied() {
        // Non-recursive write capability only covers the exact resource.
        let policy = policy();
        assert!(policy
            .authorize(
                &request("worker", "file:/data/output", Operation::Write),
                NOW
            )
            .is_allowed());
        assert_eq!(
            policy.authorize(
                &request("worker", "file:/data/output/child", Operation::Write),
                NOW
            ),
            Decision::Deny(DenyReason::NoMatchingCapability)
        );
        // Prefix must be a path boundary, not a raw string prefix.
        assert_eq!(
            policy.authorize(&request("worker", "file:/database", Operation::Read), NOW),
            Decision::Deny(DenyReason::NoMatchingCapability)
        );
    }

    #[test]
    fn expired_capability_is_denied() {
        let decision = policy().authorize(
            &request("worker", "file:/data/input", Operation::Read),
            10_000,
        );
        assert!(matches!(
            decision,
            Decision::Deny(DenyReason::Expired { .. })
        ));
    }

    #[test]
    fn revoked_capability_is_denied() {
        let mut policy = policy();
        policy.revoke(CapId::new("cap-write-exact"));
        let decision = policy.authorize(
            &request("worker", "file:/data/output", Operation::Write),
            NOW,
        );
        assert!(matches!(
            decision,
            Decision::Deny(DenyReason::Revoked { .. })
        ));
    }

    #[test]
    fn revoking_parent_revokes_delegated_child() {
        let mut policy = policy();
        let child = policy
            .delegate(
                &CapId::new("cap-read"),
                CapId::new("cap-read-child"),
                SubjectId::new("worker"),
                ResourceId::new("file:/data/sub"),
                [Operation::Read].into_iter().collect(),
                true,
                Some(5_000),
                NOW,
            )
            .unwrap();
        policy.capabilities.push(child);
        policy.validate().unwrap();
        assert!(policy
            .authorize(
                &request("worker", "file:/data/sub/file", Operation::Read),
                NOW
            )
            .is_allowed());
        policy.revoke(CapId::new("cap-read"));
        assert!(matches!(
            policy.authorize(
                &request("worker", "file:/data/sub/file", Operation::Read),
                NOW
            ),
            Decision::Deny(DenyReason::AncestorRevoked { .. })
        ));
    }

    #[test]
    fn invalid_capability_metadata_is_rejected() {
        let mut policy = policy();
        policy.capabilities.push(cap(
            "cap-bad",
            "worker",
            "file:/data",
            &[],
            true,
            None,
            false,
            None,
        ));
        let errors = policy.validate().unwrap_err();
        assert!(errors.contains(&PolicyError::EmptyOperations(CapId::new("cap-bad"))));
    }

    #[test]
    fn duplicate_capability_ids_are_rejected() {
        let mut policy = policy();
        policy.capabilities.push(cap(
            "cap-read",
            "worker",
            "file:/data/other",
            &[Operation::Read],
            true,
            None,
            false,
            None,
        ));
        let errors = policy.validate().unwrap_err();
        assert!(errors.contains(&PolicyError::DuplicateCapability(CapId::new("cap-read"))));
    }

    #[test]
    fn delegation_cannot_exceed_parent() {
        let policy = policy();
        let result = policy.delegate(
            &CapId::new("cap-read"),
            CapId::new("cap-child"),
            SubjectId::new("worker"),
            ResourceId::new("file:/data/sub"),
            [Operation::Read, Operation::Write].into_iter().collect(),
            true,
            Some(5_000),
            NOW,
        );
        assert!(matches!(
            result,
            Err(PolicyError::DelegationExceedsParent { .. })
        ));
    }

    #[test]
    fn delegation_cannot_outlive_parent() {
        let policy = policy();
        let result = policy.delegate(
            &CapId::new("cap-read"),
            CapId::new("cap-child"),
            SubjectId::new("worker"),
            ResourceId::new("file:/data/sub"),
            [Operation::Read].into_iter().collect(),
            true,
            None,
            NOW,
        );
        assert!(matches!(
            result,
            Err(PolicyError::DelegationOutlivesParent { .. })
        ));
    }

    #[test]
    fn non_recursive_capability_cannot_be_delegated_from() {
        let policy = policy();
        let result = policy.delegate(
            &CapId::new("cap-write-exact"),
            CapId::new("cap-child"),
            SubjectId::new("worker"),
            ResourceId::new("file:/data/output"),
            [Operation::Write].into_iter().collect(),
            false,
            None,
            NOW,
        );
        assert!(matches!(result, Err(PolicyError::NotDelegable(_))));
    }

    #[test]
    fn deny_by_default_on_empty_policy() {
        let policy = Policy::empty();
        assert_eq!(
            policy.authorize(&request("worker", "file:/anything", Operation::Read), NOW),
            Decision::Deny(DenyReason::NoMatchingCapability)
        );
    }
}
