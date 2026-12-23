# RAMPART Trust Model

Status: implemented host-side research framework.

This document separates five questions that are often conflated:

1. Is the signature mathematically **valid**?
2. **Who** made it (signer identity)?
3. Was that signer **authorized** for this purpose?
4. Does the signed content match the bytes we have (**integrity**)?
5. Is the anchor and policy state trustworthy **at boot time** (boot-time
   trust)?

A valid signature is evidence for (1) only. RAMPART's verification pipeline
requires (1)–(4), and (5) is explicitly outside what a host-side harness can
prove.

## 1. Trust hierarchy

```
        out-of-band trust (in deployment: firmware / TPM / admin)
                              │
                              ▼
                   ┌────────────────────┐
                   │ TrustStore         │  anchor set, generation g
                   │ key_id → pubkey    │  validity · revocation · roles
                   └─────────┬──────────┘
          ┌──────────────────┼───────────────────────┐
          ▼                  ▼                       ▼
  component-signer       update-signer          audit-anchor / integrity-signer
  for "boot-policy"      for target             for checkpoint / scope
          │                  │                       │
          ▼                  ▼                       ▼
  ┌───────────────┐   ┌──────────────┐        ┌──────────────────┐
  │ BootPolicy    │   │ Update       │        │ SignedCheckpoint │
  │ component     │   │ manifest     │        │ SignedBaseline   │
  │ keys per id   │   │ versions     │        └──────────────────┘
  └───────┬───────┘   └──────┬───────┘
          ▼                  ▼
  boot components      update payloads
  (kernel, bootloader) (kernel, bootloader)
```

The `TrustStore` is the single local anchor for the host-side demonstration. It
is deliberately plain JSON so every decision is inspectable. In a real system it
would be provisioned out of band and protected from the OS.

### Delegated boot policy

`src/verification/boot.rs` adds one delegated level: the trust store authorizes
only the key that may sign the `boot-policy` component. That policy payload lists
the component IDs, types, subjects, and Ed25519 public keys for the boot
manifest. The kernel/bootloader keys need not appear in the trust store at all
(verified by the test `delegated_chain_verifies_without_component_keys_in_trust_store`).

This is a chain of trust over *data*, not an unforgeable firmware chain. The
policy is protected by its component signature and digest; the trust store is
protected by its storage.

## 2. Key material and formats

| Property | Value |
|---|---|
| Signature algorithm | Ed25519 (`ed25519-dalek` 2, `verify_strict`) |
| Hash algorithm | SHA-256 (`sha2` 0.10) |
| Public key encoding | 64 lowercase hex characters (32 raw bytes) |
| Key identifier | SHA-256 of the 32 raw public-key bytes, hex (64 chars) |
| Private key file | JSON, owner-only mode `0600`, `create_new` (never overwrites) |
| Private key format label | `rampart.test-private-key.v1` |
| Trust store format | `rampart.trust-store.v1` |
| Domain separation | length-prefixed labels in `src/lib.rs::domains` |

The private-key format is explicitly a disposable test format, not PKCS#8. It
exists so experiments can create keys outside the repository and load them back.
Every generated file carries a warning field. Keys are never embedded in the
repository and `.gitignore` excludes common key filenames.

## 3. Identity vs authorization vs integrity

| Check | Question | Implemented in | Failure example |
|---|---|---|---|
| Signature validity | do signature bytes verify over the canonical message? | `crypto::SignatureBlock::verify` | modified manifest → `InvalidSignature` |
| Signer identity | is the claimed subject the key's subject? | `verification::verify_with_key` | manifest says "root", key says "kernel" → `SignerIdentityMismatch` |
| Signer authorization | is this key allowed to sign this component/target/scope? | `TrustStore::authorize_*` | valid kernel key signing `bootloader` → `NotAuthorized` |
| Component integrity | do payload size and digest match the signed manifest? | `verification::verify_with_key` | one byte changed → `PayloadDigestMismatch` |
| Policy applicability | does the signed policy target match this system? | `verification::boot::verify_boot` | policy for `aarch64` on `x86_64` → `PolicyTargetMismatch` |
| Boot-time trust | is the verifier itself the real one on the real hardware? | **not provided** | compromised verifier/firmware is out of scope |

## 4. Trust store semantics

A `TrustedKey` contains `key_id`, `subject`, `public_key`, `roles`,
`not_before_ms`, `not_after_ms`, and `revoked`. Validation enforces:

- the declared `key_id` equals the derived id of `public_key` (prevents typos
  and mismatched identity metadata);
- the public key parses as a valid Ed25519 point;
- at least one role, and every role's scope list is non-empty;
- a non-empty validity window if both bounds are present.

Authorization is purpose-specific: `Root` does not implicitly authorize
component signatures; `ComponentSigner` does not authorize updates; and so on.

Validity uses `[not_before, not_after)` in Unix milliseconds against an
explicitly supplied `now_ms`. Revocation is an offline boolean in the store, so
there is no freshness guarantee: a verifier using an old store will not know a
key was revoked. `TrustStore::generation` allows a caller to pin a minimum
generation and reject a replayed older configuration (`ensure_generation`).

### Rotation model

1. Publish a new trust store generation containing both old and new keys.
2. Re-sign components/packages with the new key during the overlap.
3. Mark the old key `revoked` or expired in a later generation.
4. Pin a minimum generation at verifiers.

This is a documented offline procedure, not an automated protocol. It inherits
the integrity of trust-store storage.

## 5. What trust anchors are trusted for

| Anchor | Trusted for | Not trusted for |
|---|---|---|
| Trust store key with `component-signer` | signing listed components | updates, audit checkpoints |
| Trust store key with `update-signer` | signing updates for listed targets | boot components |
| Trust store key with `integrity-signer` | signing baselines for listed scopes | updates |
| Trust store key with `audit-anchor` | signing audit checkpoints | components |
| Boot policy (signed) | authorizing the listed component IDs to the listed keys | anchoring itself; policy cannot list `boot-policy` |
| Audit checkpoint | committing to an audit head at a record count | protecting records after that point |
| Installed state | the local rollback floor | resisting an attacker who can write it |

## 6. Assumptions and failure modes

Assumed:

- Ed25519 and SHA-256 behave as specified;
- the trust store is the intended, current anchor set;
- private keys are secret;
- the verifier binary and OS are trusted;
- for audit anchoring, a checkpoint copy survives outside the attacker's reach.

Fails closed:

- unknown key, revoked key, expired/not-yet-valid key;
- missing role or scope;
- subject mismatch, key-id mismatch, signature failure;
- payload size/digest mismatch;
- expected identity/type/target mismatch;
- policy target mismatch or expiry;
- trust store generation below a pinned minimum.

Fails open by construction (documented, not hidden):

- a compromised anchor or signing key can authorize anything that key/role
  covers;
- an attacker who can rewrite both the audit log and every checkpoint can hide
  history;
- an attacker who can rewrite installed state can bypass software rollback
  protection.

## 7. Domain separation

Every signed or chained structure is bound to a distinct label:

| Label | Structure |
|---|---|
| `RAMPART/component-manifest/v1` | component manifest signature |
| `RAMPART/measured-event/v1` | measured event record digest |
| `RAMPART/measured-pcr/v1` | PCR extend |
| `RAMPART/audit-record/v1` | audit record digest |
| `RAMPART/audit-checkpoint/v1` | audit checkpoint signature |
| `RAMPART/update-package/v1` | update manifest signature |
| `RAMPART/integrity-baseline/v1` | integrity baseline signature |

The negative test
`update_signature_is_domain_separated_from_component_signature` reuses a
component signature block in the update domain and requires rejection, and
`reused_signature_block_across_domains_fails_even_with_valid_hex` checks the
primitive directly.

Related: [`secure-boot.md`](secure-boot.md), [`threat-model.md`](threat-model.md),
[`invariants.md`](invariants.md).
