# Security Invariants

Status: invariants are stated explicitly and each is tied to an enforcement
point and test evidence. "Verified" here means tested for the listed cases, not
formally proven.

## 1. Classification

- **Security invariant**: must never be violated; a failure is a security bug.
- **Availability goal**: should hold operationally, but may be sacrificed to
  preserve a security invariant (for example, refusing an update).

Fail-closed means that when a required check cannot be completed, the operation
is refused rather than treated as trusted.

## 2. Invariants

| ID | Class | Invariant | Enforcement point | Evidence | Assumption |
|---|---|---|---|---|---|
| I1 | security | An untrusted signing key cannot authorize a component | `TrustStore::authorize_component` in `verify_component` | `untrusted_signer_is_rejected`, `untrusted_policy_signer_is_rejected_and_measured` | trust store is the intended anchor |
| I2 | security | A component with an invalid signature is rejected | `verify_with_key` | `modified_manifest_is_rejected`, `identity_mismatch_is_rejected` | Ed25519 correct |
| I3 | security | A digest/size mismatch is reported as an integrity failure | `verify_with_key` | `modified_payload_is_rejected` | SHA-256 collision resistance |
| I4 | security | A denied capability never authorizes an operation | `Policy::authorize` | property `capability_allow_iff_an_effective_matching_capability_exists`, `unauthorized_subject_is_denied`, `out_of_scope_access_is_denied` | policy file trusted |
| I5 | security | Expired or revoked authority is not valid, including via ancestors | `Policy::authorize`, `revoked_ancestor` | `expired_capability_is_denied`, `revoked_capability_is_denied`, `revoking_parent_revokes_delegated_child` | caller supplies honest time |
| I6 | security | A delegated capability cannot exceed its parent | `Policy::validate`, `Policy::delegate` | `delegation_cannot_exceed_parent`, `delegation_cannot_outlive_parent` | parent chain present |
| I7 | security | Audit sequence ordering is verifiable | `AuditLog::verify` | `reordered_records_are_detected`, `deleted_record_is_detected`, `reordered_audit_records_are_rejected_on_open` | records not rewritten consistently |
| I8 | security | Altered audit records are detectable under the hash-chain assumptions | `AuditRecord::is_sealed`, `verify` | `modified_record_is_detected`, `corrupt_file_is_not_extended` | trusted head/checkpoint for whole-log replacement |
| I9 | security | An unauthorized update is not accepted | `verify_package` | `untrusted_signer_is_rejected`, `update_signer_not_authorized_for_target_is_rejected`, `target_mismatch_is_rejected` | trust store correct |
| I10 | security | A prohibited downgrade is rejected | `verify_package` version policy | `downgrade_is_rejected`, `replay_with_higher_version_but_old_sequence_is_rejected`, property `accepted_updates_advance_version_and_sequence`, `downgrade_is_rejected_and_audited` | installed state is trusted |
| I11 | security | A verification failure never silently becomes success | `Result`-returning APIs; `VerifiedComponent`/`VerifiedPackage` private fields | all negative tests; `rejected_boot_is_measured_and_does_not_produce_an_outcome` | no callers use `unwrap_or` to trust |
| I12 | security | A boot policy cannot authorize itself | `BootPolicy::validate` | `policy_rejects_self_authorization_and_duplicate_entries` | policy signer anchored |
| I13 | security | A boot policy and manifest must describe the same component set | `verify_boot` exact-set checks | `missing_component_declared_by_policy_is_rejected`, `extra_component_not_in_policy_is_rejected` | policy parsed from signed payload |
| I14 | security | Modified, missing, or reordered measured records are detected | `EventLog::verify` | `modified_event_is_detected`, `removed_event_is_detected`, `reordered_events_are_detected`, property `any_tampered_measured_event_is_rejected` | external anchor for whole-log replacement |
| I15 | security | A sandbox mount comes only from a currently effective capability | `SandboxPolicy::from_capabilities` + `Policy::is_effective` | `expired_capabilities_do_not_become_mounts`, `revoked_capabilities_do_not_become_mounts`, `capability_policy_is_enforced_by_os_namespaces` | bwrap/kernel enforce mounts |
| I16 | security | An interrupted update does not change the authoritative generation | `apply_verified` staging + atomic `CURRENT`; `read_current` | `interrupted_apply_leaves_old_generation_authoritative`, `interrupted_update_preserves_previous_generation_and_reports_orphan` | filesystem rename semantics |
| I17 | security | Audit events are not silently discarded on failure | `AuditLog::append` error paths | `capacity_exhaustion_is_explicit`, `write_failure_is_surfaced_and_degrades_the_log` | caller honors returned errors |
| I18 | security | A baseline is never created from an incomplete scan | `create_baseline` | `special_files_are_reported_without_blocking`, `concurrent_modification_during_read_is_flagged` | observer reports races |
| I19 | security | A replayed older trust configuration can be rejected | `TrustStore::ensure_generation` | `trust_store_generation_rollback_is_rejected_when_pinned` | caller pins the minimum |
| I20 | security | A checkpoint ahead of the audit log is treated as truncation | `AuditLog::verify_checkpoint` | `checkpoint_ahead_of_log_is_rejected_as_truncation` | checkpoint is authentic |
| A1 | availability | A valid component should be accepted | `verify_component` | `valid_component_verifies` | correct inputs |
| A2 | availability | A valid update should be applied | `apply_verified` | `update_verifies_applies_and_is_audited` | no concurrent newer install |
| A3 | availability | An audit event should be stored if storage is healthy | `AuditLog::append` | `append_and_verify_round_trip` | disk space and lock available |
| A4 | availability | A sandboxed workload should run if its policy is sufficient | `BwrapLauncher` | `capability_policy_is_enforced_by_os_namespaces` | bwrap/user namespaces available |

## 3. Fail-closed behavior

The framework chooses refusal over trust when:

- a key is unknown, revoked, expired, or lacks a role;
- a signature, digest, size, identity, type, or target does not match;
- a policy is expired, for another target, or inconsistent with the manifest;
- a measured or audit chain does not verify;
- an update would not strictly advance version and sequence;
- an audit append cannot be durably completed;
- an integrity observation is unreliable (race/read error/unsupported type);
- an isolation backend is unavailable **and the caller requires isolation**.

Availability consequences are explicit: a boot is rejected, an update is not
applied, an event is not stored, or an isolation experiment is skipped. The
framework reports these outcomes instead of hiding them.

## 4. What is not claimed

- That every failing case is covered: tests are evidence for tested inputs.
- That hash chains prevent modification (they detect it relative to an anchor).
- That software rollback state resists an attacker who controls it.
- That the sandbox is a complete confinement boundary.
- That the boot chain is enforced by firmware or anchored in hardware.
- That a valid signature means a component is safe.
- That the benchmark numbers generalize to other hardware.
