# Contributing to RAMPART

RAMPART is a defensive-only security research project. Contributions that add
offensive capability, weaken a security test, or overstate a guarantee are not
accepted.

## Before you start

- Read `docs/architecture.md`, `docs/threat-model.md`, `docs/invariants.md`, and
  `docs/limitations.md`.
- For a security-relevant change, describe the asset, threat, trust assumption,
  enforcement point, verification evidence, and remaining limitation.

## Development

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

The isolation test requires Linux, `bwrap`, and unprivileged user namespaces:

```sh
RAMPART_REQUIRE_ISOLATION=1 cargo test --test integration_isolation
```

Benchmarks (release profile, takes a few minutes):

```sh
scripts/bench.sh
```

## Rules for changes

1. **Fail closed.** A verification error must never become "trusted". If a
   check cannot run, refuse.
2. **No silent drops.** Audit or measurement failures must be returned and
   visible.
3. **Tests with every change.** Positive and negative cases. For invariants,
   add a property test when the domain is generatable.
4. **Never weaken a test to make it pass.** Fix the code or document a real
   limitation and its reason.
5. **Claims require evidence.** Update README/docs to say what is implemented,
   measured, simulated, or out of scope. Do not describe a host-side harness as
   hardware-rooted secure boot.
6. **No secrets.** Never commit private keys, tokens, machine-specific data, or
   generated artifacts. Test keys are generated at runtime in temporary
   directories (mode 0600) and are disposable.
7. **No destructive experiments.** Do not touch the host bootloader, boot
   configuration, production keys, or important files. Use disposable images.
8. **Dependency discipline.** Cryptographic primitives come from established
   libraries; do not implement them from scratch. Justify new dependencies and
   check their licenses.

## Style

- Rust 2021, `rustfmt`, clippy with `-D warnings`.
- Small modules with narrow interfaces; platform code stays in
  `src/platform/` or the isolation launcher.
- Errors are typed enums with actionable messages; avoid `unwrap` in library
  code (tests may use it).
- Document security-relevant order of checks, and why a check exists.

## Submitting

- One logical change per pull request.
- Include the test command(s) you ran and their results.
- Update affected docs in the same change.
- By contributing you agree your work is licensed under Apache-2.0.

## Reporting security issues

See `SECURITY.md`. Do not open a public issue for a suspected vulnerability.
