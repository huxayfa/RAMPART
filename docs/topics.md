# Topic Map

Every technical topic the project touches, where it is explained, where it is
implemented, and what evidence supports it. This is a map, not a claim that a
topic is solved: [`limitations.md`](limitations.md) bounds each one.

Paths are relative to the repository root.

## 1. Foundations

| Topic | Explanation | Implementation | Evidence |
|---|---|---|---|
| Cryptographic hashing | SHA-256 for payload digests, record seals, baselines, key IDs | `src/crypto.rs` | `digest_hex_round_trip`, `digest_rejects_wrong_length` |
| Digital signatures | Ed25519 detached signatures with strict verification | `src/crypto.rs` | `sign_and_verify_round_trip`, `signature_rejects_unsupported_algorithm` |
| Canonical encoding | Deterministic length-prefixed encoding so JSON formatting cannot change signed meaning | `src/canonical.rs` | `length_prefixing_prevents_concatenation_ambiguity`, property `canonical_encoding_distinguishes_generated_sequences` |
| Domain separation | Each structure type has a distinct label bound into signed/hashed bytes | `src/lib.rs` (`domains`) | `update_signature_is_domain_separated_from_component_signature`, `reused_signature_block_across_domains_fails_even_with_valid_hex` |
| Trust anchors | Local anchor configuration authorizes keys by role | `src/trust/mod.rs` | `trust_store_key_id_must_match_public_key`, `untrusted_signer_is_rejected` |
| Identity vs authorization vs integrity | Separate checks: who signed, were they allowed, do bytes match | `docs/trust-model.md`, `src/verification/mod.rs` | `identity_mismatch_is_rejected`, `signer_not_authorized_for_other_component_is_rejected`, `modified_payload_is_rejected` |
| Key identifiers | `key_id = SHA-256(public key)` | `src/crypto.rs` | `trust_store_key_id_must_match_public_key` |
| Key rotation and revocation | Overlapping keys, offline revocation, generation pinning | `docs/trust-model.md`, `src/trust/mod.rs` | `revoked_signer_is_rejected`, `trust_store_generation_rollback_is_rejected_when_pinned` |
| Test-key handling | Ephemeral keys, mode 0600, never committed | `src/trust/mod.rs` (`SigningIdentity`), `.gitignore` | repository audit; keys are generated in temp dirs |

## 2. Boot and trust

| Topic | Explanation | Implementation | Evidence |
|---|---|---|---|
| Chain of trust | Root anchor → signed policy → component keys | `src/verification/boot.rs` | `delegated_chain_verifies_without_component_keys_in_trust_store` |
| Secure boot | Verify before trusting; fail closed | `src/verification/mod.rs`, `src/verification/boot.rs` | `valid_component_verifies`, `modified_manifest_is_rejected`, `untrusted_policy_signer_is_rejected_and_measured` |
| Boot policy | Signed data binding component ID/type/subject/key | `src/verification/boot.rs` | `policy_target_mismatch_is_rejected`, `missing_component_declared_by_policy_is_rejected`, `extra_component_not_in_policy_is_rejected` |
| Fail-closed design | No partial trust; private-field evidence types | `src/verification/mod.rs`, `src/updates/mod.rs` | `rejected_boot_is_measured_and_does_not_produce_an_outcome` |
| Measured boot | Record events in a hash chain with a replayable PCR | `src/measured_boot/mod.rs` | `valid_log_verifies`, `pcr_changes_when_chain_changes` |
| Measurement vs enforcement | Logging proves what was recorded, not what was allowed | `docs/measured-boot.md` | `whole_measured_log_replacement_is_only_detectable_via_external_anchor` |
| Firmware/platform enforcement | **Not implemented**; host-side only | `src/platform/mod.rs` | `docs/secure-boot.md` §6 |

## 3. Authorization and isolation

| Topic | Explanation | Implementation | Evidence |
|---|---|---|---|
| Capability-based security | Authority as explicit subject/resource/operation tokens | `src/capabilities/mod.rs` | `authorized_access_is_allowed`, `deny_by_default_on_empty_policy` |
| Least privilege | Capabilities are narrow; sandbox exposes only granted paths | `src/isolation/mod.rs` | `effective_capabilities_become_mounts` |
| Scope matching | Exact or recursive with a path boundary | `src/capabilities/mod.rs` | `out_of_scope_access_is_denied` |
| Expiry | Exclusive `not_after` checked per request | `src/capabilities/mod.rs` | `expired_capability_is_denied`, `expired_capabilities_do_not_become_mounts` |
| Revocation | Explicit IDs, ancestor revocation | `src/capabilities/mod.rs` | `revoked_capability_is_denied`, `revoking_parent_revokes_delegated_child` |
| Delegation | Subset of resource, operations, and expiry; bounded depth | `src/capabilities/mod.rs` | `delegation_cannot_exceed_parent`, `delegation_cannot_outlive_parent`, `capability_delegation_cycle_is_rejected` |
| Process/service isolation | Linux namespaces via bubblewrap | `src/isolation/mod.rs` | `capability_policy_is_enforced_by_os_namespaces` |
| OS enforcement boundary | RAMPART decides; kernel enforces | `docs/isolation-model.md` | isolation integration test observations |
| Controlled IPC/network | Network namespace unshared unless allowed; positive control | `src/isolation/mod.rs` | `capability_policy_is_enforced_by_os_namespaces` |
| Resource limits | **Not implemented** (no cgroups/seccomp) | — | `docs/isolation-model.md` §6 |

## 4. Integrity, logs, and audit

| Topic | Explanation | Implementation | Evidence |
|---|---|---|---|
| Integrity baselines | Signed map of relative path → kind/digest/size/mode | `src/integrity/mod.rs` | `signed_baseline_round_trip`, `unchanged_corpus_is_clean` |
| Change detection | Modified, missing, unexpected, metadata change | `src/integrity/mod.rs` | `modified_file_is_detected`, `missing_file_is_detected`, `unexpected_file_is_detected`, `mode_change_is_detected` |
| TOCTOU | Narrow the window with `O_NOFOLLOW`, post-read fstat; cannot eliminate it | `src/integrity/mod.rs` | `concurrent_modification_during_read_is_flagged` |
| Append-only logs | Sequence + link + seal; log refuses to extend a corrupt chain | `src/audit/mod.rs` | `corrupt_file_is_not_extended`, `reopen_verifies_existing_chain` |
| Hash chaining | Detect modification relative to a trusted head | `src/audit/mod.rs`, `src/measured_boot/mod.rs` | `modified_record_is_detected`, `modified_event_is_detected`, `deleted_record_is_detected`, `reordered_records_are_detected` |
| External anchoring | Signed checkpoints and expected-head comparison | `src/audit/mod.rs` | `checkpoint_round_trip_and_tamper_detection`, `checkpoint_ahead_of_log_is_rejected_as_truncation` |
| Durable writes | `fsync` of records and directories; atomic rename | `src/platform/mod.rs`, `src/audit/mod.rs` | `atomic_write_replaces_content`, `append_and_verify_round_trip` |
| Audit failure behavior | Capacity, lock, and I/O failures are explicit; degraded state blocks appends | `src/audit/mod.rs` | `capacity_exhaustion_is_explicit`, `second_writer_is_locked_out`, `write_failure_is_surfaced_and_degrades_the_log` |

## 5. Updates and rollback

| Topic | Explanation | Implementation | Evidence |
|---|---|---|---|
| Signed update packages | Signed manifest + exact payload set | `src/updates/mod.rs` | `valid_package_verifies`, `package_directory_round_trip_and_missing_payload` |
| Package validation | Format, target, digests, sizes, safe component IDs | `src/updates/mod.rs` | `modified_payload_is_rejected`, `unsafe_component_id_is_rejected`, `unexpected_payload_file_is_rejected`, `truncated_package_json_is_rejected` |
| Rollback protection | Strict version and sequence advancement against installed state | `src/updates/mod.rs` | `downgrade_is_rejected`, `replay_with_higher_version_but_old_sequence_is_rejected`, property `accepted_updates_advance_version_and_sequence` |
| Software vs hardware counters | State is a file here; hardware monotonic counters absent | `docs/update-security.md` | `docs/limitations.md` |
| Atomic apply | Generation directory + atomic `CURRENT` pointer | `src/updates/mod.rs` | `apply_commits_generation`, `corrupt_current_pointer_is_an_error_not_a_fallback` |
| Interrupted updates | Fault-injection hook before commit; previous generation stays authoritative | `src/updates/mod.rs` | `interrupted_apply_leaves_old_generation_authoritative`, `interrupted_update_preserves_previous_generation_and_reports_orphan` |

## 6. Engineering and assurance

| Topic | Explanation | Implementation | Evidence |
|---|---|---|---|
| Threat modeling | Assets, adversaries, assumptions, mitigations, residual risk | `docs/threat-model.md` | this documentation set |
| Invariants | Explicit statements with enforcement point and evidence | `docs/invariants.md` | 20 security invariants mapped to tests |
| Negative security testing | Invalid, unauthorized, replayed, malformed inputs must be rejected | `tests/negative_inputs.rs`, unit test modules | 12 negative tests + per-module negative tests |
| Property-based testing | Generate inputs and check invariants | `tests/property_invariants.rs` | 4 properties |
| Fault injection | Observers/hooks for races, interrupted updates, audit write failure | `src/integrity`, `src/updates`, `src/audit` | `concurrent_modification_during_read_is_flagged`, `interrupted_apply_leaves_old_generation_authoritative`, `write_failure_is_surfaced_and_degrades_the_log` |
| Measurement methodology | Calibrated iterations, raw JSON, documented validity threats | `benches/rampart.rs`, `experiments/analyze.py` | `docs/benchmark-methodology.md`, `experiments/results/` |
| Reproducibility | Lockfile, recorded environment, scripts, raw results | `Cargo.lock`, `scripts/`, `experiments/results/raw.jsonl` | CI + clean-clone test |
| Supply-chain assumptions | Crates/toolchain/GitHub trusted, not verified | `docs/trust-model.md` | `docs/limitations.md` |

## 7. Deliberately out of scope

These are documented boundaries, not hidden gaps:

| Topic | Why not implemented | Where documented |
|---|---|---|
| UEFI Secure Boot / firmware chain | No firmware/emulator integration in this environment; host-side harness | `docs/secure-boot.md` §6 |
| TPM measured boot and attestation | No TPM in the harness; software PCR only | `docs/measured-boot.md` §7 |
| Hardware rollback counter | Requires protected monotonic state | `docs/update-security.md` §4 |
| Complete sandbox (seccomp, cgroups) | Scope: namespace/mount demonstration | `docs/isolation-model.md` §6 |
| Hardware root of trust | Out of scope for a host-side framework | `docs/limitations.md` |
| Remote/WORM audit shipping | Local export only | `docs/audit-model.md` §9 |
| Merkle inclusion proofs | Hash chain chosen; documented as an alternative | `docs/decisions/0004-hash-chain-and-anchoring.md` |
| Physical, firmware, side-channel attacks | Outside the threat boundary | `docs/threat-model.md` §6 |
