# Limitations

RAMPART is a defensive research framework. This document deliberately lists
what it does not do. Claims elsewhere in the repository are bounded by this
list.

## Platform and assurance

- **Host-side only.** Verification runs as an ordinary user-space process. It
  is not firmware-enforced secure boot and provides no hardware root of trust.
- **No emulator integration.** QEMU/OVMF was not available in the development
  environment; the platform layer and integration requirements are documented,
  but no emulated firmware boot was performed.
- **No TPM or hardware measured boot.** The event log and PCR accumulator are
  software structures. A TPM would provide tamper-resistant registers and
  attestation that RAMPART does not.
- **No hardware rollback counter.** Installed update state is an ordinary file.
- **Trust anchors are files.** The trust store, baselines, checkpoints, and
  state are protected only by the host filesystem and the operator. A
  privileged attacker defeats the model.
- **Linux-focused experiments.** Isolation uses Linux namespaces and
  bubblewrap. The core Rust logic is portable, but only Linux was tested.

## Cryptographic and trust assumptions

- Ed25519 and SHA-256 are assumed correct and not implemented here. A flaw in
  `ed25519-dalek`, `sha2`, or the toolchain defeats the guarantees.
- Signing keys are assumed secret. Test keys are disposable and are never
  committed; a leaked key invalidates everything signed with it.
- Revocation is offline. An old trust store will not know about a new
  revocation.
- A valid signature proves origin and integrity of the signed bytes, not that
  the component is free of vulnerabilities or malicious behavior.
- Supply-chain trust in crates, `rustc`, and GitHub is assumed, not verified.

## Isolation

- The bubblewrap sandbox demonstrates mount and namespace isolation for a
  benign workload. It is **not** a complete sandbox: no seccomp filter, no
  cgroup CPU/memory limits, no process-count limit.
- Kernel or bubblewrap vulnerabilities are out of scope.
- The host administrator, ptrace-capable processes, and hardware attacks are
  outside the boundary.
- The runtime directories (`/usr`, libs) are visible read-only inside the
  sandbox; data isolation covers only the explicitly granted paths.
- Capability subjects are strings chosen by the harness; there is no
  authenticated binding to a process identity.

## Integrity monitoring

- Periodic scans detect changes only at scan time and only for recorded
  properties (kind, content digest, size, mode).
- In-memory compromise, rootkits that hide files, extended attributes,
  ownership changes, and post-scan modification are not detected.
- The scanner itself could be compromised.
- Race detection narrows TOCTOU but does not eliminate it.
- The scanned corpus is bounded in the experiments (hundreds to thousands of
  small files), not a whole system image.

## Audit

- Hash chaining detects modification only relative to a trusted head. An
  attacker who can rewrite the entire log can produce a different valid chain.
  Signed checkpoints help only if a checkpoint survives outside their control.
- A compromised audit-anchor key defeats checkpoint verification.
- Records after the last checkpoint are not protected against truncation.
- `flock` is advisory.
- Timestamps are not trustworthy; sequence numbers are the ordering mechanism.
- No remote/WORM shipping, retention, or rotation is implemented.

## Updates

- Rollback protection is software policy. An attacker who can write the state
  file can bypass it.
- The generation pointer and state are not signed as a whole; a complete
  attacker-controlled generation can be selected if the attacker can write the
  image directory.
- No transport security, delta updates, or package revocation/freshness.
- Interrupted-update recovery leaves orphans for an operator; there is no
  automatic garbage collection.

## Testing and evidence

- 125 automated tests and 4 property tests passed on the recorded host. This is
  evidence for tested cases, not a proof of correctness or security.
- Property tests cover generated domains with a fixed number of cases; they can
  miss inputs outside those domains.
- Benchmarks are single-host, single-process observations without CPU pinning.
  They show cost on this machine, not on all hardware, and performance is not a
  security claim.
- The isolation test skips when bubblewrap or user namespaces are unavailable;
  CI runners may therefore not exercise it. `RAMPART_REQUIRE_ISOLATION=1`
  forces failure instead of a skip.

## Scope

- Defensive only. No offensive tooling, persistence, stealth, exploitation, or
  credential theft is implemented or intended.
- RAMPART never modifies the host's bootloader, boot configuration, or
  production keys. All experiments use disposable directories and test keys.
