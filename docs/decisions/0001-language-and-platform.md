# ADR 0001: Rust for the core, Python for analysis, shell for workflows

## Context

RAMPART needs memory-safe parsing of untrusted manifests and logs, a testable
policy engine, and reproducible experiments. The brief allows Rust, C, Python,
and shell, and asks for platform-specific code behind narrow interfaces.

## Decision

- **Rust** for all verification, policy, integrity, audit, and update logic.
- **C only if required** for a low-level platform interface. None was required:
  the needed Unix primitives (`flock`, `O_NOFOLLOW`, `mkfifo` in a test) are
  reachable through the `libc` crate from Rust, and namespace setup is delegated
  to bubblewrap.
- **Python** for benchmark analysis and plotting (`experiments/analyze.py`).
- **Shell** for reproducible build/test/benchmark workflows (`scripts/`).

## Consequences

Positive: memory safety for parsers, one testable library, no unsafe arithmetic
in security logic, easy property testing with proptest.

Negative: Rust dependency surface and compile times; no Rust-native TPM/firmware
APIs in this iteration; the isolation experiment depends on an external
bubblewrap binary.

## Alternatives considered

- C for everything: rejected; parser and policy code handling untrusted input
  benefits substantially from memory safety, and no primitive needed C.
- Go/Python for the core: rejected; Rust gives stronger types and no runtime,
  and the brief prefers Rust for the core.
