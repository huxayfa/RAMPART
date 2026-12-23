# Changelog

All notable changes to RAMPART are recorded here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
semantic versioning for its public Rust API and CLI.

## [0.1.0] - 2026-12-23

First public research release.

### Added

- Signed component verification with fail-closed error handling and a
  delegated boot-policy chain (`src/verification/`).
- Hash-chained measured-boot event log with a replayable software PCR
  accumulator (`src/measured_boot/`).
- Deny-by-default capability policy engine with expiry, revocation including
  ancestors, bounded delegation, and structural validation
  (`src/capabilities/`).
- OS-enforced isolation experiment via bubblewrap/Linux namespaces, a benign
  probe workload, and a network-isolation positive control (`src/isolation/`,
  `tests/integration_isolation.rs`).
- Signed integrity baselines and race-aware rescanning with `O_NOFOLLOW`,
  before/after metadata comparison, and explicit incomplete-scan semantics
  (`src/integrity/`).
- Signed update packages with strict version/sequence policy, exact payload
  sets, atomic generation switching, and interrupted-update recovery tests
  (`src/updates/`).
- Locked, durably appended, hash-chained audit log with signed checkpoints and
  export (`src/audit/`).
- CLI (`rampart`) with an end-to-end `demo` plus verification and inspection
  subcommands.
- 125 automated tests: 100 unit, 9 integration, 12 negative, 4 property.
- Reproducible benchmark harness, raw measurements, Python analysis, and plots
  (`benches/`, `experiments/`).
- Documentation set: architecture, threat model, trust model, subsystem
  models, invariants, benchmark methodology, limitations, topic map, glossary,
  and architecture decision records (`docs/`).
- CI workflow for formatting, clippy with warnings denied, tests, and a release
  build.

### Security notes

- Host-side research framework only: no hardware root of trust, firmware
  enforcement, TPM-backed measurement, hardware rollback counter, or complete
  sandbox. See `docs/limitations.md`.
- Rollback protection is software-enforced; the installed state is an ordinary
  file.
- Audit hash chaining does not protect against an attacker who can rewrite the
  whole log and every external checkpoint.
