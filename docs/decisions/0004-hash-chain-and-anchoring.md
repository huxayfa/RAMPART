# ADR 0004: Hash chains plus externally anchored checkpoints

## Context

Measured-boot events and audit records need tamper evidence. A hash chain makes
interior modification detectable, but an attacker who can rewrite the whole
file can recompute an entirely new chain. Claiming "append-only, therefore
tamper-proof" would be false.

## Decision

- Each record commits to the previous record digest with domain separation.
- Logs are verified as a whole on load; a corrupt log is never extended.
- The audit log supports **signed checkpoints** over `(record_count, head)`,
  verifiable against an `audit-anchor` key in the trust store, and export to a
  separately controlled destination.
- The measured log exposes its head/PCR; the CLI accepts `--expect-head` so a
  caller can compare against a value recorded elsewhere.
- Documentation states the residual risk whenever no external anchor exists.

## Consequences

Positive: modification, deletion, reordering, and truncation below a checkpoint
are detectable; the trust boundary is explicit.

Negative: checkpoints must actually be protected elsewhere; an attacker who can
rewrite both log and checkpoints, or who holds the anchor key, defeats the
scheme. Records after the last checkpoint are not protected against truncation.

## Alternatives

- Merkle tree with inclusion proofs: better for selective audit and third-party
  verification; more implementation.
- Remote/WORM shipping: operationally stronger but out of scope for a local
  research framework.
- Blockchain/distributed ledger: rejected as unnecessary and misleading for
  this threat model.
