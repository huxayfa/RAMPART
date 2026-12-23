# RAMPART

[![CI](https://github.com/huxayfa/RAMPART/actions/workflows/ci.yml/badge.svg)](https://github.com/huxayfa/RAMPART/actions/workflows/ci.yml)

> A defensive platform-security framework for verifying boot state, constraining
> component authority, isolating workloads, and recording system-integrity
> events.

RAMPART studies the trusted boundary of a computer system. It implements a
verification pipeline for signed boot components, a hash-chained measured-boot
event log, a capability policy engine, an OS-enforced isolation experiment, a
signed-baseline integrity monitor, signed update packages with rollback policy,
and a tamper-evident audit log with signed checkpoints.

**RAMPART is a research and verification framework, not a hardware root of
trust and not a production secure-boot implementation.** Its documentation
states exactly which properties are implemented, which are platform-provided,
which are software-only, and which are out of scope.

- Language: Rust (core), Python (benchmark analysis), shell (workflows)
- License: Apache-2.0
- Status: 0.1.0, host-side research framework
- Tests: 125 automated tests passing (100 unit, 9 integration, 12 negative, 4
  property; the isolation integration test runs when bubblewrap and user
  namespaces are available)

---

## Contents

- [What is implemented](#what-is-implemented)
- [Architecture](#architecture)
- [Trust boundaries](#trust-boundaries)
- [Threat model summary](#threat-model-summary)
- [Quick start](#quick-start)
- [Build and test](#build-and-test)
- [Subsystems](#subsystems)
- [Benchmarks](#benchmarks)
- [Technical topics](#technical-topics)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Repository layout](#repository-layout)
- [License](#license)

## What is implemented

| Capability | Implementation | Evidence |
|---|---|---|
| Signed component verification | `src/verification/` | unit + integration tests |
| Delegated boot-policy chain | `src/verification/boot.rs` | 10 boot tests incl. negative cases |
| Measured-boot event log + PCR | `src/measured_boot/` | chain/tamper tests, property test |
| Capability authorization | `src/capabilities/` | policy tests, property test |
| OS isolation experiment | `src/isolation/` + `tests/integration_isolation.rs` | real bwrap namespaces |
| Integrity baseline/scan | `src/integrity/` | drift, race, signed-baseline tests |
| Signed updates + rollback policy | `src/updates/` | accept/reject/interruption tests |
| Tamper-evident audit + checkpoints | `src/audit/` | chain, lock, failure-injection tests |
| Benchmarks + analysis | `benches/`, `experiments/` | measured, stored results |
| Documentation set | `docs/` | architecture, threat/trust model, 13 topic docs, ADRs |

Not implemented: hardware root of trust, firmware-enforced secure boot, TPM
measured boot, hardware rollback counters, complete process confinement,
emulator/OVMF boot integration. See [Limitations](#limitations).

## Architecture

```
 TrustStore (anchor: keys, roles, validity, revocation)
      │ authorizes
      ├──────────────► boot-policy signer ──► BootPolicy ──► boot component keys
      ├──────────────► update signer ──────► signed update package ──► version policy
      ├──────────────► integrity signer ───► signed integrity baseline
      └──────────────► audit anchor ───────► signed audit checkpoint

 verified boot components ──► measured EventLog (hash chain + PCR)
 capability policy ────────► SandboxPolicy ──► bwrap ──► Linux namespaces
 integrity scan ───────────► anomalies ─────────┐
 update accept/reject ──────────────────────────┤
 measured boot events ──────────────────────────┤
                                                ▼
                                   AuditLog (hash chain, locked, fsynced)
                                                │
                                                ▼
                                   SignedCheckpoint ──► separate destination
```

Full diagram and layer mapping: [`docs/architecture.md`](docs/architecture.md).

## Trust boundaries

```
 writable workspace (attacker may modify files)
 ┌──────────────────────────────────────────────────────────────┐
 │  components · packages · baselines · logs · CURRENT pointer  │
 │                                                              │
 │   RAMPART verifier ──► decisions                              │
 │        │                                                     │
 │        └──► OS enforcement (bwrap)                            │
 └──────────────────────────────────────────────────────────────┘
                          ▲
                          │ anchors read from outside the writable set
 ┌────────────────────────┴─────────────────────────────────────┐
 │ trust store · pinned trust generation · audit checkpoint      │
 │ (in this harness: ordinary files; in deployment: firmware,    │
 │  TPM, secure element, or administrative storage)              │
 └──────────────────────────────────────────────────────────────┘
```

The trust store is the anchor for verification; it is *not* protected by
RAMPART in this harness. The audit checkpoint is what makes whole-log
replacement detectable, and only if it survives outside the attacker's control.
Details: [`docs/trust-model.md`](docs/trust-model.md).

## Threat model summary

In scope: sandboxed workloads exceeding their grants; attackers who can modify
workspace files; untrusted signers; malformed, replayed, or downgraded update
packages; audit-log modification; file replacement during integrity scans.

Out of scope: root/admin compromise, kernel or firmware compromise, physical
attacks, key theft, supply-chain compromise of crates or toolchains, hardware
roots of trust.

Mitigations are fail-closed verification, purpose-specific key authorization,
domain-separated canonical signatures, hash-chained logs with external
anchoring, deny-by-default capabilities, OS-enforced namespaces, and atomic
update commits. Residual risks are listed explicitly in
[`docs/threat-model.md`](docs/threat-model.md) and
[`docs/limitations.md`](docs/limitations.md).

## Quick start

Prerequisites: Rust 1.82+ and Cargo. For the isolation experiment on Linux:
`bwrap` and unprivileged user namespaces (`unshare -Ur true`).

```sh
cargo build --release
./target/release/rampart demo
```

`rampart demo` runs the full pipeline in a temporary directory with ephemeral
keys: delegated boot verification, measured logging, capability checks,
namespace isolation (when available), signed-baseline drift detection, signed
update apply, downgrade rejection, interrupted-update safety, and audit
checkpointing. Add `--keep` to retain the artifacts.

A minimal, commented example using only the public API:

```sh
cargo run --example secure_boot_pipeline
```

Other commands:

```sh
rampart platform                       # host capabilities relevant to experiments
rampart keygen --out /tmp/rampart-test.key --subject test-signer
rampart verify-component --envelope boot.json --payload boot.bin --trust trust.json
rampart log-verify --file measured.jsonl --expect-head <hex>
rampart audit-verify --file audit.jsonl --checkpoint checkpoint.json --trust trust.json
rampart policy-check --policy policy.json --subject worker \
    --resource file:/sandbox/data --operation read
rampart integrity-baseline --root corpus --scope demo --key /tmp/k.key \
    --trust trust.json --out baseline.json
rampart integrity-scan --root corpus --baseline baseline.json --trust trust.json --scope demo
rampart update-verify --package pkg --trust trust.json --state state.json --target x86_64-test
```

Every command exits non-zero on a failed check. `keygen` writes a disposable
test key with mode 0600 and refuses to overwrite; keep keys outside the
repository.

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
RAMPART_REQUIRE_ISOLATION=1 cargo test --test integration_isolation   # Linux + bwrap
```

Or `scripts/test.sh`. The isolation test verifies that an ungranted secret path
is invisible and that a host loopback listener is unreachable from the sandbox,
with a positive control showing the same probe connects when the network
namespace is shared.

## Subsystems

### Secure-boot demonstration
A component is a payload plus a signed manifest binding identity, type,
version, target, size, and SHA-256 digest. Verification checks manifest shape,
signature shape, trust-store authorization (role, validity, revocation), signer
identity, Ed25519 signature over canonical bytes, validity window, payload
digest, and expected identity. The delegated boot path verifies a signed
`boot-policy` component and then uses the policy's keys for the remaining
components; policy and manifest must describe exactly the same set. Failures are
measured and abort the boot. Read: [`docs/secure-boot.md`](docs/secure-boot.md).

### Measured-boot event model
Each event records sequence, type, subject, digest, outcome, optional key id,
previous record digest, and its own seal. The log is append-only JSONL with a
replayable PCR extend. Verification detects modification, deletion, reordering,
and duplicate IDs. A software log is not a TPM: whole-log replacement is only
detectable through an external anchor. Read:
[`docs/measured-boot.md`](docs/measured-boot.md).

### Capability policy
Explicit capabilities bind subject, resource, operations, scope, expiry,
delegation, and revocation. Evaluation is deny-by-default; expiry and
revocation (including ancestor revocation) are checked per request. Delegation
cannot exceed its parent. The isolation layer mounts only currently effective
capabilities. Read: [`docs/capability-model.md`](docs/capability-model.md).

### Isolation
RAMPART computes a `SandboxPolicy`; bubblewrap configures Linux namespaces and
mounts; the kernel enforces. The experiment proves the ungranted secret path is
absent and the network is separated, with a positive control. It is not a
complete sandbox (no seccomp/cgroups) and the host administrator remains outside
the boundary. Read: [`docs/isolation-model.md`](docs/isolation-model.md).

### Integrity monitor
Signed baselines record relative paths, kinds, content digests, sizes, and
modes. Scans use `O_NOFOLLOW`, stream hashing through the descriptor, and
before/after metadata comparison to flag races. Modified, missing, unexpected,
and raced entries are anomalies; an incomplete scan is never "clean". Read:
[`docs/integrity-monitor.md`](docs/integrity-monitor.md).

### Signed updates and rollback policy
Packages carry a signed manifest with version, sequence, target, and component
digests. Verification enforces signer authorization, signature, exact payload
set, digests, target, and strict version/sequence advancement. Applying stages a
generation and atomically switches `CURRENT`; interruption leaves the previous
generation authoritative. Rollback protection is software-only because
installed state is an ordinary file. Read:
[`docs/update-security.md`](docs/update-security.md).

### Audit
A locked, append-only, hash-chained JSONL log with explicit event kinds,
sequence numbers, fsync, no silent drops, and signed checkpoints. Storage
failure marks the log degraded and is returned to the caller. Hash chaining is
not immunity to a privileged attacker: checkpoints must be protected
separately. Read: [`docs/audit-model.md`](docs/audit-model.md).

## Benchmarks

Reproduce with `scripts/bench.sh` (release profile). Full methodology and
validity threats: [`docs/benchmark-methodology.md`](docs/benchmark-methodology.md).
All numbers below are actual measurements on the recorded host (Intel i5-8350U,
Fedora 45, rustc 1.100.1) and are performance observations, not security
claims.

| Benchmark | Parameter | Result |
|---|---|---|
| SHA-256 | 4 KiB / 1 MiB / 32 MiB | 103.2 / 137.7 / 136.3 MiB/s |
| Ed25519 | sign / verify | 32.36 µs / 69.66 µs |
| Component verify | 1 KiB / 64 KiB / 1 MiB payload | 109.9 µs / 726.4 µs / 11.04 ms |
| Boot verify | 2 / 8 / 16 components | 0.712 / 1.144 / 1.885 ms |
| Measured log verify | 100 / 1,000 / 10,000 events | 0.489 / 4.116 / 40.923 ms |
| Measured log append | log of 10,000 | 3.525 µs |
| Audit append (fsync) | incremental | 6.316 µs |
| Audit verify | 204 records | 483.3 µs |
| Capability authorize | 10 / 100 / 1,000 caps | 0.711 / 14.857 / 137.089 µs |
| Integrity scan | 10 / 100 / 1,000 files × 4 KiB | 0.461 / 4.261 / 42.954 ms |
| Update verify | 1 / 10 / 50 components × 64 KiB | 0.570 / 4.545 / 24.731 ms |

Raw measurements: `experiments/results/raw.jsonl`; generated summary:
`experiments/results/summary.md`; plots: `experiments/results/plots/`.

## Technical topics

Chain of trust · secure boot · measured boot · SHA-256 · Ed25519 · trust
anchors · key rotation and revocation · capability-based security · least
privilege · process isolation · Linux namespaces · OS enforcement boundaries ·
integrity monitoring · TOCTOU · append-only logs · hash chaining · signed
updates · rollback protection · threat modeling · negative security testing ·
security measurement methodology.

Each topic is connected to code, tests, or experiments in the `docs/` set.
Suggested paths:

- [Documentation index](docs/README.md) — every document and reading path.
- [Topic map](docs/topics.md) — each concept mapped to explanation, source, and evidence.
- [Glossary](docs/glossary.md) — precise definitions of the terms used here.
- [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) ·
  [Trust model](docs/trust-model.md) · [Invariants](docs/invariants.md) ·
  [Limitations](docs/limitations.md).
- Subsystem models: [secure boot](docs/secure-boot.md),
  [measured boot](docs/measured-boot.md),
  [capabilities](docs/capability-model.md), [isolation](docs/isolation-model.md),
  [integrity](docs/integrity-monitor.md), [updates](docs/update-security.md),
  [audit](docs/audit-model.md).
- [Benchmark methodology](docs/benchmark-methodology.md) and
  [decisions](docs/decisions/).

## Limitations

RAMPART is host-side software. It has no hardware root of trust, no
firmware-enforced boot, no TPM-backed measurement, no hardware rollback counter,
and no complete sandbox. Trust anchors and rollback state are ordinary files in
this harness. A privileged attacker, compromised firmware/hardware, or a stolen
signing key defeats the stated guarantees. Periodic integrity scans cannot see
post-scan or in-memory changes. Hash chains detect tampering only relative to a
trusted head. A valid signature does not mean a component is safe.

The full, itemized list: [`docs/limitations.md`](docs/limitations.md).

## Roadmap

- UEFI/OVMF emulator integration with a real EFI verification payload.
- TPM-backed measured boot and attestation (PCR quote).
- Hardware-backed rollback state (TPM NV counter) where available.
- seccomp filter and cgroup resource limits in the isolation experiment.
- Merkle-tree audit log with inclusion proofs and remote anchoring.
- Signed trust-policy updates with threshold root signatures.
- Cross-platform file metadata backends.

## Repository layout

```
src/            Rust implementation and CLI
examples/       runnable public-API example
tests/          integration, negative, property, and isolation tests
benches/        reproducible benchmark harness
experiments/    analysis script and measured results
scripts/        build, test, benchmark, demo workflows
docs/           architecture, models, topic map, glossary, invariants, ADRs
.github/        CI, issue templates, pull-request template
```

Project history and governance files: [`CHANGELOG.md`](CHANGELOG.md),
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`NOTICE`](NOTICE).

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md). This
project is defensive-only: contributions that add offensive capability, weaken
a security test, or overstate a guarantee are not accepted.

## License

Apache-2.0. See [`LICENSE`](LICENSE).

Copyright 2026 RAMPART contributors.
