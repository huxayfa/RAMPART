# Capability Model

Status: implemented in `src/capabilities/mod.rs`, tested directly and in
property tests.

## 1. Why capabilities

A capability is an explicit, unforgeable-in-policy token of authority: a
statement that a subject may perform specific operations on a specific
resource, under a scope and time limit. Decisions are made by matching
capabilities, not by role names or ambient user identity. The model is
deny-by-default: no matching effective capability means no authority.

This is a policy model for controlled test resources. It is not a kernel
capability system and it does not itself grant OS privileges; the isolation
layer decides how an allow decision is enforced.

## 2. Data model

```rust
pub struct Capability {
    pub id: CapId,
    pub subject: SubjectId,
    pub resource: ResourceId,
    pub recursive: bool,
    pub operations: BTreeSet<Operation>, // read, write, execute, admin
    pub not_after_ms: Option<u64>,       // exclusive expiry
    pub delegable: bool,
    pub parent: Option<CapId>,
}
```

| Field | Meaning | Validation |
|---|---|---|
| `id` | unique, auditable capability identity | non-empty; duplicates rejected |
| `subject` | principal receiving authority | non-empty |
| `resource` | resource identifier, e.g. `file:/sandbox/data` | non-empty |
| `recursive` | covers resource and descendants under a `/` boundary | explicit boolean |
| `operations` | allowed operations | at least one |
| `not_after_ms` | exclusive expiry | if parent has expiry, child must not outlive it |
| `delegable` | whether this capability may be a delegation parent | explicit boolean |
| `parent` | delegation ancestry | must exist; chain acyclic; depth ≤ 8 |

Resource matching is exact, or for `recursive` capabilities a path-boundary
prefix: `file:/data` covers `file:/data/x` but **not** `file:/database`.
Revoking a parent invalidates descendants.

## 3. Policy validation

`Policy::validate()` returns all structural errors it finds:

- format must be `rampart.capability-policy.v1`;
- unique capability IDs, non-empty IDs/subjects/resources, non-empty operation
  sets;
- every parent exists and is `delegable`;
- a child's resource is covered by its parent and its operations are a subset;
- a child does not outlive its parent's expiry;
- no delegation cycles and no chain deeper than `MAX_DELEGATION_DEPTH` (8);
- every revoked ID refers to an existing capability.

Validation is necessary but not sufficient: `authorize` rechecks effective
state (expiry, revocation, chain validity) on every request, so a policy that was
valid when written cannot authorize a capability that has since expired.

## 4. Evaluation

`Policy::authorize(request, now_ms)`:

1. Collect capabilities whose subject matches, whose operation set contains the
   requested operation, and whose resource scope covers the request.
2. If none, deny with `NoMatchingCapability`.
3. Order candidates deterministically (exact before recursive, narrower
   resource, capability ID).
4. For each candidate:
   - reject if expired at `now_ms`;
   - reject if the capability or any ancestor is revoked;
   - reject if the delegation chain is broken (missing parent, non-delegable
     parent, parent expired, child expiry beyond parent, chain too deep);
   - otherwise allow with that capability's ID.
5. If all candidates are invalid, deny with the first specific reason.

`Policy::is_effective(cap, now)` exposes the same validity predicate used by
the isolation bridge, so "denied" and "not mounted" cannot disagree for the
tested cases.

## 5. Delegation

`Policy::delegate(...)` creates a child only when the parent is currently
effective, delegable, and the child is a strict subset (resource, operations,
expiry). The child is not automatically inserted into the policy; callers add
it and revalidate. `delegable` is intentionally not inherited: delegation
requires an explicit decision at each level.

## 6. Invariants and evidence

| Invariant | Evidence |
|---|---|
| A request is allowed only if a matching effective capability exists | property test `capability_allow_iff_an_effective_matching_capability_exists` |
| Deny is the default for an empty policy | `deny_by_default_on_empty_policy` |
| Expired capabilities do not authorize | `expired_capability_is_denied` |
| Revoked capabilities do not authorize | `revoked_capability_is_denied` |
| Revoking an ancestor revokes descendants | `revoking_parent_revokes_delegated_child` |
| Delegation cannot exceed operations/scope/expiry | `delegation_cannot_exceed_parent`, `delegation_cannot_outlive_parent` |
| Non-delegable capabilities cannot be parents | `non_recursive_capability_cannot_be_delegated_from` |
| Duplicate IDs and empty operation sets are rejected | `duplicate_capability_ids_are_rejected`, `invalid_capability_metadata_is_rejected` |
| Cycles are rejected | `capability_delegation_cycle_is_rejected` |
| Expired/revoked capabilities do not become sandbox mounts | `expired_capabilities_do_not_become_mounts`, `revoked_capabilities_do_not_become_mounts` |

## 7. Performance

Single-host measurement from `benches/rampart.rs` (see
[`benchmark-methodology.md`](benchmark-methodology.md)):

| Capabilities in policy | Authorize time |
|---:|---:|
| 10 | 0.711 µs |
| 100 | 14.857 µs |
| 1,000 | 137.089 µs |

Evaluation scans the policy linearly, so cost grows with policy size. This is
acceptable for the small policies in the isolation experiment; a larger system
would index capabilities by subject/resource.

## 8. Limitations

- The policy is data in a file; whoever can write it controls authority.
- There is no unforgeable capability token, no cryptographic macaroon, and no
  in-kernel enforcement. The isolation layer is the enforcement point for the
  experiment.
- Time is supplied by the caller (`now_ms`); a bad clock can defeat expiry.
- Revocation lists are explicit and offline; there is no freshness protocol.
- `admin` is just another operation in this model; the model does not define
  what an administrator can do outside RAMPART.
- Confused-deputy problems inside a sandboxed service are not modeled.
- Subjects are strings, not authenticated process identities. The isolation
  experiment runs one workload under a subject chosen by the harness.

Related: [`isolation-model.md`](isolation-model.md),
[`invariants.md`](invariants.md).
