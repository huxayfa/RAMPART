# Secure-Boot Demonstration

Status: host-side verification pipeline implemented; firmware/emulator
integration not implemented.

## 1. What secure boot means here

Secure boot is a chain of trust from an anchor to every component that runs.
The essential distinction is:

- **verification**: deciding whether a component is authentic, authorized, and
  intact;
- **enforcement**: refusing to execute a component that failed verification.

RAMPART implements verification and a fail-closed boot-manifest driver. The
enforcement point is the driver returning `Err` and producing no
`BootOutcome`; it is not firmware refusing to hand control to an image. This is
a demonstration of the verification logic, not a platform secure-boot chain.

## 2. Component format

A component is a payload (opaque bytes) plus a JSON envelope
(`src/verification/mod.rs`):

```json
{
  "manifest": {
    "format": "rampart.component.v1",
    "component_id": "kernel",
    "component_type": "kernel",
    "version": "1.0.0",
    "target": "x86_64-test",
    "payload_digest": "64 hex chars",
    "payload_size": 1234,
    "signer_subject": "test-kernel-signer",
    "not_before_ms": null,
    "not_after_ms": 1700086400000
  },
  "signature": {
    "algorithm": "ed25519",
    "key_id": "64 hex chars",
    "signature": "128 hex chars"
  }
}
```

The signature covers a domain-separated canonical encoding of the manifest
fields, not the JSON text. Field order, whitespace, or JSON escaping therefore
cannot change the signed meaning. The payload digest binds the actual bytes.

## 3. Verification order

`verify_component` (`src/verification/mod.rs`):

1. manifest shape (format label, non-empty bounded identity fields, sanity of
   the validity window);
2. signature block shape (supported algorithm, key-id syntax, signature hex);
3. trust-store lookup by key id, validity window, revocation, and
   component-signer authorization for the manifest's component id;
4. signer identity: manifest `signer_subject` must equal the trusted key's
   subject;
5. Ed25519 verification with `verify_strict`;
6. component validity window;
7. payload size and SHA-256 digest;
8. expected component id/type/target, when the caller supplies them.

The trusted verification path and the delegated boot path share step 5 onward
through `verify_with_key`, so there is one implementation of the integrity
checks. The delegated path additionally requires that the signature's claimed
key id equals the id derived from the policy key.

Any error returns `Err`. `VerifiedComponent` has private fields and can only be
constructed inside the verification module by a successful check.

## 4. Delegated boot policy

`src/verification/boot.rs` implements a two-level chain:

1. The trust store authorizes the `boot-policy` component signer.
2. The signed policy payload declares, per component:
   `component_id`, `component_type`, `subject`, `public_key`.
3. Each boot component must be signed by exactly that key and subject and match
   that type.
4. The policy and manifest must describe exactly the same set: an extra
   component or a missing one fails the boot.
5. Policy target and expiry are checked against the boot manifest and `now_ms`.
6. Every success and failure is appended to the measured log, and a completion
   event commits a transcript digest.

The policy cannot authorize itself (`boot-policy` is rejected as a policy
entry). Component keys do not need to be in the trust store, which is what makes
this a delegation chain rather than a flat allow-list.

## 5. Fail-closed behavior

Evidence from the test suite:

| Scenario | Test | Result |
|---|---|---|
| valid delegated chain | `delegated_chain_verifies_without_component_keys_in_trust_store` | accepted |
| untrusted policy signer | `untrusted_policy_signer_is_rejected_and_measured` | rejected, rejection measured |
| component signed by a key the policy does not name | `component_signed_by_unlisted_key_is_rejected` | rejected |
| policy declares a component that is absent | `missing_component_declared_by_policy_is_rejected` | rejected |
| extra component not in policy | `extra_component_not_in_policy_is_rejected` | rejected |
| tampered policy payload | `tampered_policy_payload_is_rejected` | rejected |
| policy for another target | `policy_target_mismatch_is_rejected` | rejected |
| expired policy | `expired_policy_is_rejected` | rejected |
| wrong component type | `component_type_mismatch_is_rejected` | rejected |
| modified payload | `modified_payload_is_rejected` | rejected |
| untrusted signer | `untrusted_signer_is_rejected` | rejected |
| revoked signer | `revoked_signer_is_rejected` | rejected |

Integration evidence:
`verified_boot_is_measured_audited_and_checkpointed` and
`rejected_boot_is_measured_and_does_not_produce_an_outcome`.

## 6. Platform integration

`src/platform/` is the narrow integration layer. The host demonstration is the
only boot platform currently implemented. A firmware-backed integration would
require, at minimum:

- a UEFI application or firmware module that performs the same verification
  before loading the next image;
- a root key provisioned in firmware (PK/KEK/db or a custom anchor);
- an emulator such as QEMU with OVMF/EDK2 for experiments;
- (for measured boot) a vTPM and an event log the OS can read.

The development environment has no QEMU/OVMF installation, so that integration
was **not** attempted. If it were, RAMPART's verifier could be compiled into a
small EFI payload and tested against controlled OVMF key enrollment, while
keeping all keys disposable and outside the repository. That work would still be
emulator-based, not hardware-rooted.

## 7. Limitations

- No hardware root of trust and no firmware enforcement.
- The trust store is an ordinary file in this harness.
- Ed25519 verification assumes the key and signature implementations are
  correct; RAMPART does not audit them.
- A valid signature proves integrity and authorization, not that the component
  is free of vulnerabilities or malicious behavior.
- The boot manifest is a host-side data structure; there is no measured boot
  register in hardware.
- Anti-rollback of boot components is not implemented beyond validity windows
  and policy expiry.

See [`trust-model.md`](trust-model.md), [`measured-boot.md`](measured-boot.md),
and [`limitations.md`](limitations.md).
