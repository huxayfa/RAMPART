# ADR 0005: Bubblewrap for the isolation experiment

## Context

The isolation milestone needs OS-enforced confinement of a benign workload on
Linux without root, with a demonstrable filesystem and network boundary. Writing
namespace/chroot setup by hand in unsafe Rust would add significant
security-critical code; the environment already has bubblewrap installed and
unprivileged user namespaces working.

## Decision

Use bubblewrap (`bwrap`) as the enforcement backend behind a narrow
`SandboxLauncher` trait. RAMPART computes `SandboxPolicy` from effective
capabilities; bwrap configures Linux namespaces and bind mounts; the kernel
enforces them. Availability is probed, tests skip when absent (unless
`RAMPART_REQUIRE_ISOLATION=1`), and documentation states exactly what the
sandbox does and does not guarantee.

## Consequences

Positive: real kernel-enforced isolation with little unsafe code; reproducible
on any Linux host with bwrap and user namespaces; the policy/enforcement split
is explicit.

Negative: external dependency and kernel configuration requirement; no seccomp
or cgroup limits; CI may not exercise it; bwrap/kernel vulnerabilities are out
of scope; the runtime base (`/usr`, libs) is visible read-only.

## Alternatives

- Raw `unshare`/`pivot_root`/`mount` in Rust: much more unsafe, security-critical
  code for the same demonstration, and still needs root or user namespaces.
- `chroot` + UID drop: requires root and a provisioned user; weaker.
- `firejail`: not installed, setuid surface, heavier.
- seccomp-only sandbox: filters syscalls but does not provide filesystem
  visibility control; could be added later.
