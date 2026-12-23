# Isolation Model

Status: implemented and exercised with real Linux namespaces via bubblewrap on
the development host.

## 1. Division of responsibility

| Decision | Made by | Enforced by |
|---|---|---|
| Which data resources a subject may access | RAMPART capability policy | — |
| Which capabilities are currently effective | RAMPART (`is_effective`) | — |
| Filesystem visibility, PID/IPC/UTS/cgroup/user/network namespaces | bubblewrap configuration requested by RAMPART | Linux kernel |
| Host administrator privileges | outside the model | host OS |

RAMPART does not implement namespaces. `src/isolation/mod.rs` builds a
`SandboxCommand` from a `SandboxPolicy` and invokes `bwrap`; the kernel enforces
the result. This is a genuine OS-level boundary for the workload, but it is not
a complete confinement system.

## 2. From capabilities to sandbox policy

`SandboxPolicy::from_capabilities(policy, subject, now_ms, workdir)`:

- iterates capabilities of the subject;
- discards any capability for which `Policy::is_effective` is false (expired,
  revoked, or on a broken delegation chain);
- parses resources of the form `file:/absolute/path`; other schemes and
  relative paths are errors;
- `read`/`execute` operations become read-only mounts;
- `write`/`admin` operations become read-write mounts;
- de-duplicates and sorts grants;
- validates that all mount paths are absolute and normalized.

The test `capability_policy_is_enforced_by_os_namespaces` grants the allowed
subtree, includes an **expired** capability for a secret subtree, and asserts
that the secret subtree is not mounted. The sandbox then tries to read it and
fails with `entity not found`.

## 3. Bubblewrap invocation

For each run, `BwrapLauncher::build_args` requests:

- `--die-with-parent` and `--new-session`;
- `--unshare-all` (user, mount setup, PID, IPC, UTS, cgroup, network);
- `--share-net` only when the policy explicitly allows networking (used for
  the positive control, not the isolation assertion);
- `/proc`, `/dev`, a private `/tmp`, and a `/work` directory;
- read-only runtime mounts for `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin` (and
  `/etc/ld.so.cache` when present) so dynamically linked benign workloads can
  execute. This is infrastructure visibility, not data authorization;
- one `--ro-bind` or `--bind` per policy grant, at the same absolute path;
- a cleared environment plus explicit variables;
- the program and arguments after `--`.

Because the sandbox has its own `/tmp`, a host path under `/tmp` is invisible
unless explicitly bound. That is how the secret directory is hidden even though
it lives on the same host filesystem.

## 4. Experimental evidence

`tests/integration_isolation.rs` runs the `rampart-probe` workload, which
performs a permitted read, a forbidden read, and a loopback TCP connection. A
listener is bound on the host before launching:

| Observation | Result |
|---|---|
| read of the granted file | `ok:11` (11 bytes) |
| read of the ungranted secret | `error:entity not found` |
| connect to host listener in unshared netns | not connected (`connection refused` / unreachable) |
| positive control with `--share-net` | `connected` |

The positive control matters: it shows that the network assertion would fail if
the network namespace were not actually isolated. The test skips only when
`bwrap` or unprivileged user namespaces are unavailable; setting
`RAMPART_REQUIRE_ISOLATION=1` turns a skip into a failure.

`rampart demo` performs the filesystem-visibility variant with `/bin/sh` and
prints `[PASS] isolation: ...` only when both the allowed read and the absence of
the secret are observed.

## 5. Platform requirements

Probed by `platform::report()` and reported by `rampart platform`:

- Linux;
- `bwrap` in `PATH`;
- unprivileged user namespaces (`unshare -Ur true` succeeds), or a setuid
  bubblewrap installation.

The development host reports Fedora 45, kernel 7.3.8, x86_64, bubblewrap
available, and user namespaces working. GitHub-hosted CI runners may lack
bubblewrap; CI therefore runs the rest of the suite and this test reports a
skip. The skip is visible in the test output.

## 6. Limitations

- **Not a complete sandbox**: no seccomp syscall filter, no cgroup CPU/memory
  limits, no process-count limit, no output-size limit. A malicious workload
  could still consume resources or exploit kernel bugs.
- The workload is benign and the harness is trusted; the experiment tests data
  visibility and network namespace separation, not containment of hostile code.
- The host administrator and anyone who can ptrace the launcher remain outside
  the boundary.
- bwrap and the kernel are trusted; a vulnerability in either defeats the
  isolation.
- Mounted runtime paths (`/usr` etc.) are visible read-only to the workload.
- Capability subjects are strings chosen by the harness; there is no
  authenticated process identity binding.
- Network isolation is namespace-level, not a firewall policy. With
  `network: true` the workload shares the host network namespace.

Related: [`capability-model.md`](capability-model.md),
[`threat-model.md`](threat-model.md), [`limitations.md`](limitations.md).
