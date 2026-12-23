# ADR 0002: Established cryptographic libraries only

## Context

The framework needs hashing and digital signatures. The brief forbids
implementing primitives from scratch. The choices affect key formats, canonical
messages, dependency risk, and portability.

## Decision

- **Ed25519** via `ed25519-dalek` 2, using `verify_strict` to reject
  non-canonical/weak-key edge cases.
- **SHA-256** via `sha2` 0.10 for digests, record seals, and the PCR extend.
- **OS CSPRNG** via `rand`/`getrandom` for test key generation.
- No custom primitive, no custom padding scheme, no custom KDF.

Keys are represented as raw 32-byte public keys / 32-byte seeds, with a key
identifier equal to SHA-256 of the public key. Test private keys use an explicit
JSON format (`rampart.test-private-key.v1`), not a production format.

## Consequences

Positive: well-reviewed implementations, simple dependency set, deterministic
signatures (Ed25519), no RNG needed at signing time.

Negative: Ed25519 is not a hardware-backed key store; key files are only as
protected as the filesystem; no post-quantum story; SHA-256 throughput is
software-bound on this host (~137 MiB/s).

## Alternatives

- `ring`: strong but more platform/build complexity; not needed.
- RSA/ECDSA: larger keys and more parameter pitfalls; Ed25519 fits the
  fixed-size canonical record design.
- TPM-backed keys: unavailable in the host environment; documented as future
  platform work.
