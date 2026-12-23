# RAMPART Threat Model

Status: implemented host-side research framework. This model describes what the
current code can and cannot defend, not what a production secure-boot system
would defend.

## 1. Assets

| ID | Asset | Where it lives |
|---|---|---|
| A1 | Boot component payloads and their identity/version metadata | test images, `src/verification/` |
| A2 | Boot policy (which keys may sign which components) | policy component payload, `src/verification/boot.rs` |
| A3 | Trust anchor configuration and key validity/revocation data | `TrustStore` JSON (`src/trust/mod.rs`) |
| A4 | Measured-boot event log (evidence of what was verified) | `EventLog` / JSONL (`src/measured_boot/`) |
| A5 | Audit log and signed checkpoints | `AuditLog`, `SignedCheckpoint` (`src/audit/`) |
| A6 | Capability policy and its decisions | `Policy` (`src/capabilities/`) |
| A7 | Resources inside the isolation boundary (secret/config files) | host paths exposed to a sandbox |
| A8 | Integrity baseline and the corpus it describes | `SignedBaseline`, corpus (`src/integrity/`) |
| A9 | Installed update state / rollback floor and generation pointer | `InstalledState`, `CURRENT` (`src/updates/`) |
| A10 | Update package payloads and version metadata | package directories |
| A11 | Signing keys | ephemeral test identities; never committed |

## 2. Adversary classes

| ID | Capability | In scope? |
|---|---|---|
| AD1 | Benign or malicious *sandboxed workload* trying to read/write outside its capability grants | **Yes** (isolation experiment) |
| AD2 | Attacker who can modify files in the user's writable workspace: components, packages, baselines, logs, pointer files | **Partially**: tampering is detected only if an anchor outside their control survives |
| AD3 | Network/package attacker supplying untrusted keys, malformed manifests, replayed or downgraded updates | **Yes** for verification logic |
| AD4 | Malicious or compromised privileged OS process / administrator (root) | **No**: can replace anchors, logs, policy, and state |
| AD5 | Compromised firmware, hardware, or physical attacker | **No** |
| AD6 | Compromised build toolchain or dependency | **No** (supply-chain trust is assumed, not verified) |
| AD7 | Signer/key holder who is authorized but malicious or careless | **Partially**: authorization limits what a key can sign; it cannot judge intent |

## 3. Trust assumptions

The guarantees below hold only under these assumptions:

1. The `TrustStore` used by a verifier is the intended current anchor set, and
   an attacker cannot modify it without detection. In this repository it is a
   plain JSON file; in a deployment it would live in firmware or equivalent.
2. Signing keys are generated and kept outside the repository. Test keys are
   disposable. A leaked private key invalidates every claim that depends on it.
3. The Ed25519 and SHA-256 implementations (`ed25519-dalek`, `sha2`) are correct
   and the Rust toolchain is trusted.
4. The verifier process itself and the operating system kernel are not
   compromised (AD4/AD5 are out of scope).
5. For audit tamper evidence, at least one checkpoint (or head digest) survives
   in storage the attacker cannot rewrite. Without that, a whole-log
   replacement is undetectable.
6. For rollback protection, `InstalledState` is trusted. It is an ordinary file
   here, so an attacker with write access can lower the floor.
7. The host administrator remains outside the isolation boundary.

## 4. Threats and mitigations

| # | Threat | Affected assets | Mitigation implemented | Residual risk |
|---|---|---|---|---|
| T1 | Component payload modified after signing | A1 | manifest binds SHA-256 size+digest; `verify_component` recomputes digest | collision/preimage resistance of SHA-256 assumed |
| T2 | Component metadata modified after signing | A1,A2 | signature covers canonical manifest fields; any change fails Ed25519 verification | none within signature model |
| T3 | Untrusted signing key authorizes a component | A1,A2,A3 | trust-store lookup by key id, role authorization, revocation/validity window | trust store compromise (AD2/AD4) |
| T4 | Valid signature from an authorized key for the *wrong* component/type/target | A1,A2 | expected identity/type/target checks; policy entries bind component id to key | policy authoring mistakes |
| T5 | Signer identity spoofing (manifest claims another subject) | A1,A3 | manifest subject must equal trusted key subject | none if trust store correct |
| T6 | Delegated boot policy replaced or self-authorized | A2 | policy is itself a signed component; policy cannot list `boot-policy`; exact component-set match | anchor compromise |
| T7 | Boot policy from another target replayed | A2 | policy target must equal manifest target and signed component target | none |
| T8 | Expired/revoked capability still authorizes an operation | A6,A7 | expiry at evaluation time, revocation including ancestors, delegation-chain validation | clock trust; policy file compromise |
| T9 | Delegated capability exceeds parent authority | A6 | subset-of-operations, resource-scope, expiry≤parent; validated and rechecked at evaluation | implementation bugs (tested) |
| T10 | Sandboxed workload reads an ungranted file | A7 | only capability-derived paths are bind-mounted; host tree absent from namespace | kernel/bwrap bugs; host admin (AD4) |
| T11 | Sandboxed workload reaches the network | A7 | `--unshare-all` without `--share-net`; positive control test proves the check |
| T12 | Monitored file modified/deleted/added | A8 | signed baseline; rescan; anomaly classification | attacker who can change baseline+anchor; post-scan changes |
| T13 | File replaced during hashing (TOCTOU) | A8 | `O_NOFOLLOW`, `O_NONBLOCK`, fstat before/after read, race anomaly, incomplete scan | window after scan; scanner process compromise |
| T14 | Audit record modified/deleted/reordered | A5 | sequence+link+seal verification; refuses to open corrupt log; checkpoint anchoring | whole-log rewrite without external anchor |
| T15 | Audit events silently dropped on storage failure | A5 | write errors are returned and mark log degraded; capacity errors are explicit; partial write rolled back | availability loss (events not persisted) |
| T16 | Unauthorized or malformed update package accepted | A9,A10 | signer authorization for signed target, signature, digest/size, target, exact payload set, safe component IDs | signer compromise |
| T17 | Downgrade/replay of a signed update | A9 | strict `version > installed` and `sequence > installed sequence`, plus `min_accepted_version` consistency; on-disk state rechecked at apply | attacker who can write state; no hardware counter |
| T18 | Interrupted update leaves a half-installed system | A9 | staging generation + atomic `CURRENT` rename; interruption tests; pointer corruption is an error, not a fallback | disk corruption; operator cleanup of orphans |
| T21 | Measured log replaced wholesale | A4,A5 | head can be recorded in signed audit checkpoint; CLI `--expect-head` | if anchor not separately protected |
| T19 | Path traversal via package component IDs | A10 | conservative filename character set; exact payload-set match | none known |
| T20 | Malformed metadata causes panic or default-allow | all | typed parsing, `deny_unknown_fields`, validation, negative and property tests | unknown parser bugs |

## 5. Security boundaries

- **Verification boundary**: parsing/validation/signature/digest checks happen
  in RAMPART. A successful return type is the evidence boundary.
- **Enforcement boundary**: the OS (and bubblewrap configuration) enforces the
  isolation experiment. RAMPART only computes the policy.
- **Logging boundary**: hash chains detect modification relative to a trusted
  head; they do not prevent it. Checkpoints extend trust outside the log.
- **Physical/firmware boundary**: outside the project. No claim is made that a
  component is safe merely because its signature is valid.

## 6. Out-of-scope threats

- Root/admin compromise, kernel compromise, or malicious firmware.
- Physical attacks, DMA attacks, cold-boot attacks.
- Side channels (timing, cache, power).
- Supply-chain compromise of crates, rustc, or GitHub.
- Denial of service against the host.
- Stealth, persistence, credential theft, or offensive tooling of any kind.
- Protecting a user's real boot configuration or operating system: RAMPART
  never writes to them.

## 7. Failure assumptions

- Verification failure is a security error, not an availability retry: callers
  may choose to retry with a correct artifact, but the framework never treats a
  failed check as success.
- Audit storage failure is visible. The framework prefers losing availability
  to silently losing records.
- Isolation backend absence is reported/skipped; it is never reported as a
  passed isolation test. `RAMPART_REQUIRE_ISOLATION=1` turns skip into failure.
- A corrupt update pointer is an error. The system does not silently roll back
  to an older generation.

## 8. Residual risks

Even with everything implemented correctly:

- A compromised trust anchor defeats all downstream verification.
- A compromised signing key produces valid signatures for malicious content.
- A software audit log without an externally protected checkpoint can be
  rewritten consistently.
- Software rollback state can be edited by the attacker who controls it.
- Periodic integrity scans miss changes made after the scan and cannot attest
  to in-memory state.
- The sandbox demonstrates namespace isolation, not complete confinement; no
  cgroup or seccomp limits are applied, and the harness itself is trusted.

These are acceptable only because the project is a research framework. A
production system would need hardware-backed roots, protected counters, a
real secure boot chain, and a much broader assurance argument.
