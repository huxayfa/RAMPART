# ADR 0003: Explicit canonical encoding for signed structures

## Context

Signatures must cover structured manifests (components, updates, baselines,
checkpoints). JSON is readable but has many equivalent representations (key
order, whitespace, escapes, number formatting), so signing raw JSON is fragile.
General canonicalization schemes exist (JCS, CBOR canonical form) but add
dependency and specification surface.

## Decision

Each signed structure implements a small `Canonical` trait explicitly:

- fixed-width big-endian integers;
- length-prefixed byte strings and text;
- length-prefixed sequences;
- explicit presence tags for options;
- a length-prefixed domain label at the top level.

JSON is the transport and inspection format. On verification, the canonical
bytes are recomputed from parsed, validated fields.

## Consequences

Positive: deterministic by construction, no map ordering ambiguity, domain
separation is built in, easy to test for injectivity.

Negative: every structure needs hand-written encoding code; adding a field
requires updating the encoding deliberately (which is also a safety property);
no generic decoder (the encoding is only for signing/hashing).

## Alternatives

- Sign raw JSON bytes: rejected (representation ambiguity).
- JCS: rejected for this scope; still needs domain separation and map
  determinism, and adds a spec dependency.
- CBOR/COSE: reasonable but more machinery than needed; could be adopted later
  with a format-version bump.
