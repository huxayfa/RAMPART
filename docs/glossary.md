# Glossary

Terms are defined as RAMPART uses them, which is sometimes narrower than their
general security meaning.

**Anchor (trust anchor)** — A key or configuration value trusted out of band. In
RAMPART the `TrustStore` is the local anchor for verification, and an audit
checkpoint can anchor the audit head. Anchors are ordinary files in this
harness; a deployment must protect them elsewhere.

**Anomaly** — A scan result that differs from the baseline or could not be
observed reliably: modified, missing, unexpected, kind/metadata changed, race
suspected, read error, unsupported type, unsupported path encoding.

**Append-only** — Records are only added, never rewritten by the implementation.
This is a policy enforced by the API, not a property of the storage device; hash
chaining makes later edits detectable.

**Attestation** — Evidence about a system's state, typically signed by hardware.
RAMPART does **not** implement hardware attestation; its checkpoints attest only
to a log head under a test key.

**Audit log** — The durable, locked, hash-chained record of security events in
`src/audit/`.

**Authorization** — A decision that a specific key or capability may perform an
action on a specific resource. Distinct from authentication (who) and from a
valid signature (that bytes were signed).

**Baseline** — A recorded set of file properties (kind, content digest, size,
mode) signed by an integrity signer and later used for comparison.

**Boot policy** — A signed data structure in `src/verification/boot.rs` that
binds component IDs and types to subjects and Ed25519 public keys for one
target. It cannot list `boot-policy` itself.

**Bubblewrap (`bwrap`)** — An unprivileged sandbox tool that configures Linux
namespaces and mount views. RAMPART uses it as the OS enforcement backend for
the isolation experiment.

**Capability** — In RAMPART: an explicit authorization token with subject,
resource, operation set, scope, expiry, delegation flag, and optional parent.
Not to be confused with Linux capabilities (a different, kernel-specific
mechanism).

**Canonical encoding** — RAMPART's deterministic, length-prefixed byte encoding of
signed structures (`src/canonical.rs`). JSON is only the transport format.

**Chain of trust** — A sequence where each stage's authority derives from a
previous, trusted stage. RAMPART's boot chain is anchor → signed policy →
component keys. It is data-level, not firmware-enforced.

**Checkpoint** — A signed statement of `(record_count, head)` for an audit log,
allowing later detection of whole-log replacement or truncation.

**Component** — A payload plus a signed manifest binding its identity, type,
version, target, size, and digest (`src/verification/`).

**CURRENT pointer** — The file naming the authoritative update generation.
Replaced atomically; it is the commit point of an update.

**Degraded (audit log)** — State after a write failure: further appends are
refused so the log cannot silently lose events.

**Delegation** — Creating a narrower capability from a delegable parent. The
child must be a subset in resource, operations, and expiry, and the chain is
bounded in depth.

**Deny by default** — No authority exists unless a matching effective capability
(or key role) is present.

**Domain separation** — Binding a distinct label into each signed/hashed
structure so a signature for one purpose cannot be replayed as another.

**Ed25519** — The signature scheme used, via `ed25519-dalek` with strict
verification.

**Event (measured boot)** — A record with sequence, ID, kind, subject,
measurement digest, outcome, optional key ID, previous record digest, and seal.

**Extend (PCR)** — `pcr' = SHA-256(domain || pcr || record_digest)`. RAMPART's
PCR is a software accumulator, not a TPM register.

**Fail closed** — When a required check cannot be completed, refuse the
operation rather than treating it as trusted.

**Generation** — A directory containing one complete installed update
(payloads, signed manifest, state). Named by sequence and package ID.

**Hash chain** — Each record commits to the previous record's digest. Detects
interior modification relative to a trusted head; does not prevent an attacker
from rebuilding the entire chain.

**Integrity** — In RAMPART: that bytes match what was signed (size and digest).
Not a claim that the content is safe.

**Key ID** — SHA-256 of the 32-byte Ed25519 public key, hex. Used to look up keys
and to bind signature metadata to key material.

**Least privilege** — Granting only the authority needed. Reflected in narrow
capabilities and in mounting only granted sandbox paths.

**Manifest** — The signed metadata portion of a component, update package, or
baseline.

**Measured boot** — Recording information about executed components into a
tamper-evident structure. RAMPART implements the event log and PCR extend in
software only.

**Milestone** — A staged unit of project work from the roadmap, each ending in
working code, tests, and documentation.

**Negative test** — A test that supplies an invalid, unauthorized, replayed, or
malformed input and requires rejection.

**O_NOFOLLOW / O_NONBLOCK** — Open flags used by the integrity scanner so it
never follows a swapped symlink and never blocks on a swapped FIFO.

**Orphan generation** — A fully staged update generation that was never
committed because `CURRENT` was not switched. Reported, not deleted.

**Outcome (event)** — `verified`, `rejected`, `recorded`, or `error`.

**PCR** — Platform Configuration Register. In RAMPART, a replayable software
accumulator; in a TPM, a tamper-resistant hardware register.

**Peer identity** — The subject associated with a trusted key. A manifest's
claimed subject must equal it.

**Policy** — Either the capability policy (`src/capabilities/`) or the signed
boot policy (`src/verification/boot.rs`); context disambiguates.

**Property test** — A test that generates many inputs and checks an invariant
(`proptest`), rather than listing examples.

**Provenance** — The origin of an artifact. RAMPART records signer key IDs and
subjects, but does not attest build provenance.

**Race (TOCTOU)** — Time-of-check/time-of-use: state can change between checking
and acting. The scanner compares file metadata before and after hashing and
flags suspected races; it cannot eliminate the window.

**Record seal** — The digest of a record's own fields, used to detect
modification.

**Revocation** — Explicit invalidation of a key or capability. Offline in RAMPART:
a verifier with stale data will not know.

**Rollback protection** — Preventing installation of older software. RAMPART
enforces version/sequence policy in software; hardware monotonic counters are
not implemented.

**Root of trust** — The minimal component whose compromise breaks all guarantees.
In RAMPART this is the trust store plus the verifier itself; in a production
system it would be hardware/firmware.

**Sandbox policy** — RAMPART's derived description of filesystem grants,
workdir, and network permission, handed to the isolation backend.

**Scope (capability)** — The resource extent: exact, or recursive under a path
boundary.

**Secure boot** — In general, verifying components before execution with
enforcement by the platform. RAMPART demonstrates verification and fail-closed
driving, not firmware enforcement.

**Sequence number** — Monotonic ordering for measured/audit records and update
replay defense. Trusted only within its storage assumptions.

**Subject** — A named principal in capability or key metadata.

**Tamper-evident** — Changes are detectable after the fact under stated
assumptions. Not tamper-proof.

**Trust store** — JSON anchor configuration of keys, roles, validity windows, and
revocation flags (`src/trust/mod.rs`).

**Update sequence** — Package counter compared against installed state to reject
replays even when versions differ.

**Verification evidence** — The test, measurement, or reproducible command that
supports a claim.

**Verified component/package** — A type with private fields produced only after
all checks succeed; possession is the API-level evidence of verification.

**Workload** — A benign program run inside the sandbox (`rampart-probe` or
`/bin/sh` in the experiments).

**Zeroization** — Wiping secrets from memory. `ed25519-dalek` zeroizes signing keys;
RAMPART does not claim comprehensive memory zeroization of all buffers.
