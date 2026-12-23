# RAMPART Architecture

Status: implemented host-side research framework, version 0.1.0.

RAMPART is a defensive platform-security framework for making system state
verifiable and reducing the impact of compromised or misconfigured components.
This document describes what is built, how the pieces fit, where trust enters,
and what is explicitly *not* provided.

## 1. Scope and non-goals

RAMPART implements, in Rust, with real tests and measurements:

- signed component verification and a delegated boot-policy chain;
- an append-only, hash-chained measured-boot event log with a rolling PCR;
- a deny-by-default capability authorization model;
- an OS-enforced isolation experiment using Linux namespaces via bubblewrap;
- a signed-baseline integrity monitor with race detection;
- signed update packages, version/rollback policy, and atomic generation
  switching with interrupted-update tests;
- a locked, hash-chained, durably appended audit log with signed checkpoints.

It does **not** provide a hardware root of trust, firmware-enforced secure boot,
TPM-backed measured boot, hardware monotonic counters, a complete sandbox, or
protection against a privileged attacker. Those boundaries are stated in each
subsystem document and in [`limitations.md`](limitations.md).

Everything runs against disposable files and ephemeral test keys. No component
of RAMPART modifies the host's bootloader, boot configuration, or production
credentials.

## 2. Layered decomposition

The architecture separates security logic from platform mechanics so that each
layer can be tested and reasoned about independently.

| Layer | Responsibility | Code |
|---|---|---|
| 1. Platform-independent logic | canonical encoding, digests, chain/hash rules, policy evaluation | `src/canonical.rs`, `src/crypto.rs`, `src/capabilities/`, `src/measured_boot/`, `src/audit/` |
| 2. Boot-image verification | component manifests, signature checks, delegated boot policy | `src/verification/`, `src/verification/boot.rs` |
| 3. Platform-specific boot integration | host demonstration only; no firmware integration | `src/platform/`, `docs/secure-boot.md` |
| 4. Runtime policy enforcement | capability decisions mapped to namespace/mount policy | `src/capabilities/`, `src/isolation/` |
| 5. Integrity-event collection | baseline creation, rescanning, anomaly classification | `src/integrity/` |
| 6. Audit storage and reporting | append-only records, checkpoints, export | `src/audit/` |
| 7. Test and experiment tooling | unit/integration/negative/property tests, benchmarks, Python analysis | `tests/`, `benches/`, `experiments/`, `scripts/` |

Platform-specific code is confined to `src/platform/` and the bubblewrap
launcher in `src/isolation/`. All other modules are operating-system agnostic
Rust (with Unix file-mode details used only where documented).

## 3. Component map

```
                         ┌──────────────────────────────┐
                         │ TrustStore (trust anchor)    │
                         │ keys · roles · validity      │
                         └──────────────┬───────────────┘
                                        │ authorizes
             ┌──────────────────────────┼───────────────────────────┐
             ▼                          ▼                           ▼
   ┌──────────────────┐      ┌───────────────────┐       ┌──────────────────┐
   │ boot-policy      │      │ update signer     │       │ integrity signer│
   │ component signer │      │                   │       │ audit anchor     │
   └────────┬─────────┘      └─────────┬─────────┘       └────────┬─────────┘
            │ signed policy            │ signed package           │ signed baseline
            ▼                          ▼                          │ signed checkpoint
   ┌──────────────────┐      ┌───────────────────┐                │
   │ BootPolicy       │      │ UpdateManifest    │                │
   │ component keys   │      │ versions, digests │                │
   └────────┬─────────┘      └─────────┬─────────┘                │
            │ delegated                │ verified + applied        │
            ▼                          ▼                          ▼
   ┌──────────────────┐      ┌───────────────────┐       ┌──────────────────┐
   │ boot components  │─────▶│ measured EventLog │──────▶│ AuditLog         │
   │ signed manifests │      │ hash chain + PCR  │       │ hash chain       │
   └──────────────────┘      └───────────────────┘       └────────┬─────────┘
                                                                  │ checkpoint
   ┌──────────────────┐      ┌───────────────────┐                ▼
   │ CapabilityPolicy │─────▶│ SandboxPolicy     │       ┌──────────────────┐
   │ deny-by-default  │      │ bwrap namespaces  │       │ SignedCheckpoint │
   └──────────────────┘      └───────────────────┘       │ external anchor  │
   ┌──────────────────┐      ┌───────────────────┐       └──────────────────┘
   │ IntegrityBaseline│─────▶│ ScanReport        │────────────────────┘
   │ signed entries   │      │ anomalies         │
   └──────────────────┘      └───────────────────┘
```

Every arrow into the audit log carries an explicit outcome. The audit log is the
only place where subsystem results become a durable, ordered record.

## 4. Trust boundaries

```
  ┌─────────────── host user's writable workspace ───────────────┐
  │  source tree · test images · package dirs · corpus files     │
  │                                                              │
  │   ┌────────────── RAMPART process ──────────────┐            │
  │   │  verifying code, policy engine, audit writer│            │
  │   │                                              │            │
  │   │    reads anchors ────────────────────────────┼──┐         │
  │   └──────────────┬───────────────────────────────┘  │        │
  │                  │ decisions                        │        │
  │                  ▼                                  │        │
  │   ┌────────────────────────────┐                    │        │
  │   │ OS enforcement (bwrap)     │                    │        │
  │   └────────────────────────────┘                    │        │
  └──────────────────────────────────────────────────────┼────────┘
                                                         ▼
                        ┌──────────────────────────────────────────┐
                        │ Anchors outside the writable workspace:  │
                        │  · trust store (in deployment: firmware)  │
                        │  · audit checkpoint destination          │
                        │  · pinned minimum trust generation       │
                        └──────────────────────────────────────────┘
```

In this repository every anchor is an ordinary file created by tests or the
CLI. The security discussion is about the *shape* of the trust relationships;
the test harness does not claim that its anchors are protected from the local
user. A deployment must move them to firmware, a TPM, a secure element, or an
administratively controlled location.

## 5. Event flow

1. A signer produces a manifest (JSON) and a detached Ed25519 signature over a
   domain-separated canonical encoding.
2. The verifier parses and validates shape, looks up the key in the
   `TrustStore`, checks revocation/validity/authorization, checks signer
   identity, verifies the signature, checks the component validity window and
   payload size/digest, and finally checks the expected identity. Any failure
   returns `Err`; no partially verified object exists.
3. The boot path repeats this for a root-authorized `boot-policy` component,
   then uses the policy's keys to verify the remaining components.
4. Every boot attempt is appended to the measured `EventLog`, including
   rejections. The log is a hash chain with a replayable PCR accumulator.
5. The audit log records boot measurements, policy decisions, integrity
   changes, update outcomes, and monitor/storage errors. It is locked, fsynced,
   and refuses to append to a corrupt chain.
6. An authorized anchor signs a checkpoint over the audit head. The checkpoint
   can be exported to a separate destination. Without an external anchor, a
   privileged attacker can replace the entire log with a different valid chain.

## 6. Interfaces

| Interface | Entry point | Guarantee |
|---|---|---|
| Component verification | `verification::verify_component` | returns `VerifiedComponent` only after every check passes |
| Delegated boot | `verification::boot::verify_boot` | returns `BootOutcome` only if the whole manifest verifies; measures successes and failures |
| Measured log | `measured_boot::EventLog` | append assigns sequence/link; `verify` checks sequence, links, seals, unique IDs |
| Capabilities | `capabilities::Policy::{validate, authorize, delegate}` | deny by default; explicit expiry/revocation/ancestry/subset rules |
| Isolation | `isolation::{SandboxPolicy, BwrapLauncher}` | policy-derived mounts and namespaces enforced by the kernel via bwrap |
| Integrity | `integrity::{create_baseline, scan}` | signed baseline; anomalies for modified/missing/unexpected/raced entries |
| Updates | `updates::{verify_package, apply_verified}` | signature, digest, target, version and sequence policy; atomic CURRENT switch |
| Audit | `audit::AuditLog` | locked append, fsync, no silent drop, chain verification, signed checkpoints |

## 7. Failure behavior

RAMPART distinguishes **security invariants** from **availability goals**
(see [`invariants.md`](invariants.md)):

- Verification fails closed: an error never degrades into "trusted".
- Audit append fails loudly. On a write error the log is marked degraded and
  further appends are refused; on capacity exhaustion the event is refused with
  an explicit error. Events are not silently discarded.
- Update application commits by replacing a `CURRENT` pointer atomically. An
  interruption before the rename leaves the previous generation authoritative
  and at most an orphan staging generation.
- Integrity scanning marks a scan incomplete when it cannot observe an entry
  reliably (read error, concurrent modification, unsupported file type).
- Isolation experiments skip only when the backend is unavailable, and can be
  forced to fail with `RAMPART_REQUIRE_ISOLATION=1`.

## 8. Implemented, platform-provided, simulated

| Property | Classification |
|---|---|
| Ed25519 signatures, SHA-256 | implemented by established libraries (`ed25519-dalek`, `sha2`), used by RAMPART |
| Component/policy/update/baseline verification | implemented in RAMPART |
| Hash-chained logs, PCR accumulator | implemented in RAMPART; **software-only** |
| Namespace and mount isolation | provided by the Linux kernel, configured through bubblewrap |
| Audit checkpoint signing | implemented in RAMPART; anchor protection is deployment-specific |
| TPM/measured boot, UEFI Secure Boot, hardware rollback counter | **not implemented**; documented as out of scope |
| QEMU/OVMF boot integration | **not implemented**; no emulator is installed in the development environment |

## 9. Dependencies

Selected for established implementations, not novelty:

| Crate | Purpose | License |
|---|---|---|
| `ed25519-dalek` 2 | Ed25519 signatures | BSD-3-Clause |
| `sha2` 0.10 | SHA-256 | MIT OR Apache-2.0 |
| `serde`, `serde_json` | JSON manifest/record formats | MIT OR Apache-2.0 |
| `clap` 4 | CLI parsing | MIT OR Apache-2.0 |
| `hex` | hex encoding | MIT OR Apache-2.0 |
| `thiserror` | typed errors | MIT OR Apache-2.0 |
| `rand` 0.8 | OS CSPRNG for test keys | MIT OR Apache-2.0 |
| `libc` | narrow Unix primitives (flock, O_NOFOLLOW, mkfifo in tests) | MIT OR Apache-2.0 |
| `tempfile` | disposable test directories | MIT OR Apache-2.0 |
| `proptest` (dev) | property-based tests | MIT OR Apache-2.0 |

RAMPART implements no cryptographic primitive itself.

## 10. Repository layout

```
RAMPART/
├── Cargo.toml / Cargo.lock
├── src/
│   ├── lib.rs                  module root and domain labels
│   ├── canonical.rs            deterministic encoding
│   ├── crypto.rs               digest/key/signature glue
│   ├── trust/mod.rs            anchors, roles, validity, keys
│   ├── verification/           component verification
│   │   └── boot.rs             delegated boot chain
│   ├── measured_boot/mod.rs    hash-chained event log
│   ├── capabilities/mod.rs     capability policy engine
│   ├── isolation/mod.rs        policy → bwrap sandbox
│   ├── integrity/mod.rs        signed baselines and scans
│   ├── updates/mod.rs          signed packages and rollback policy
│   ├── audit/mod.rs            tamper-evident audit log
│   ├── platform/mod.rs         OS integration layer
│   ├── bin/rampart-probe.rs     benign isolation workload
│   ├── cli/                    command implementations
│   └── main.rs                 CLI entry point
├── tests/                      integration, negative, property, isolation
├── benches/rampart.rs          benchmark harness
├── experiments/analyze.py      benchmark analysis and plots
├── scripts/                    reproducible workflows
├── docs/                       this documentation set
└── .github/workflows/ci.yml     formatting, clippy, build, tests
```

## 11. Milestone status

| Milestone | State |
|---|---|
| 0 architecture/threat model | complete (this document set) |
| 1 verification core | complete |
| 2 measured-boot event model | complete |
| 3 capability policy engine | complete |
| 4 isolation demonstration | complete with bwrap + user namespaces |
| 5 integrity monitor | complete |
| 6 signed updates | complete |
| 7 audit and observability | complete |
| 8 emulator/platform integration | host-side platform layer complete; emulator integration not feasible here (no QEMU/OVMF), documented |
| 9 verification and experiments | complete; 125 tests pass and benchmarks were measured |
| 10 documentation and public release | documentation complete; public release pending |

Related documents: [`threat-model.md`](threat-model.md),
[`trust-model.md`](trust-model.md), [`invariants.md`](invariants.md),
[`limitations.md`](limitations.md).
