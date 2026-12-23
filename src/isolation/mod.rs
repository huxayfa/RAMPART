//! Workload isolation using operating-system primitives.
//!
//! RAMPART decides *what* a workload may access from its capability policy; the
//! Linux kernel, configured through bubblewrap (`bwrap`), enforces namespaces
//! and mount visibility. This module keeps that boundary explicit:
//!
//! * RAMPART: parses capability resources, discards expired/revoked/delegation-
//!   broken capabilities, merges read-only and read-write grants, and builds a
//!   sandbox specification.
//! * bwrap/kernel: creates user, mount, PID, IPC, UTS, cgroup, and (unless
//!   allowed) network namespaces; exposes only the granted paths; drops the
//!   rest of the host filesystem from the mount view.
//!
//! bwrap and unprivileged user namespaces are not available everywhere. When
//! unavailable, [`BwrapLauncher::available`] is false and experiments are
//! skipped rather than pretending to isolate.
//!
//! Limits: no CPU/memory cgroup limits are applied by this layer, and the
//! launcher is a trusted harness running benign workloads. A privileged host
//! administrator remains outside the boundary.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::capabilities::{Operation, Policy, SubjectId};
use crate::platform;

#[derive(Debug, thiserror::Error)]
pub enum IsolationError {
    #[error("isolation backend is unavailable: {0}")]
    Unavailable(String),
    #[error("invalid sandbox policy: {0}")]
    InvalidPolicy(String),
    #[error("unsupported capability resource {0:?} (expected file:/absolute/path)")]
    UnsupportedResource(String),
    #[error("failed to launch sandbox: {0}")]
    Launch(#[from] std::io::Error),
    #[error("sandboxed workload produced non-UTF-8 output")]
    OutputEncoding,
}

/// What the sandbox should expose. Host paths are mounted at the same absolute
/// path inside the sandbox, which keeps policy and enforcement directly
/// comparable. `workdir` is a path *inside* the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub read_only: Vec<PathBuf>,
    pub read_write: Vec<PathBuf>,
    pub workdir: PathBuf,
    pub network: bool,
}

impl SandboxPolicy {
    pub fn new(workdir: impl Into<PathBuf>) -> Self {
        Self {
            read_only: Vec::new(),
            read_write: Vec::new(),
            workdir: workdir.into(),
            network: false,
        }
    }

    /// Derive filesystem grants from currently effective capabilities of one
    /// subject. Expired, revoked, or broken-delegation capabilities contribute
    /// nothing. `Read`/`Execute` become read-only mounts; `Write`/`Admin`
    /// become read-write mounts.
    pub fn from_capabilities(
        policy: &Policy,
        subject: &SubjectId,
        now_ms: u64,
        workdir: impl Into<PathBuf>,
    ) -> Result<Self, IsolationError> {
        let mut sandbox = Self::new(workdir);
        for capability in &policy.capabilities {
            if &capability.subject != subject || !policy.is_effective(capability, now_ms) {
                continue;
            }
            let path = parse_file_resource(capability.resource.as_str())?;
            if capability
                .operations
                .iter()
                .any(|op| matches!(op, Operation::Write | Operation::Admin))
            {
                sandbox.read_write.push(path);
            } else if capability
                .operations
                .iter()
                .any(|op| matches!(op, Operation::Read | Operation::Execute))
            {
                sandbox.read_only.push(path);
            }
        }
        sandbox.read_only.sort();
        sandbox.read_only.dedup();
        sandbox.read_write.sort();
        sandbox.read_write.dedup();
        sandbox.validate()?;
        Ok(sandbox)
    }

    pub fn validate(&self) -> Result<(), IsolationError> {
        if !self.workdir.is_absolute() {
            return Err(IsolationError::InvalidPolicy(
                "workdir must be absolute inside the sandbox".into(),
            ));
        }
        for path in self.read_only.iter().chain(self.read_write.iter()) {
            if !path.is_absolute() {
                return Err(IsolationError::InvalidPolicy(format!(
                    "mount path {} is not absolute",
                    path.display()
                )));
            }
            if path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                return Err(IsolationError::InvalidPolicy(format!(
                    "mount path {} is not normalized",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

fn parse_file_resource(resource: &str) -> Result<PathBuf, IsolationError> {
    let Some(rest) = resource.strip_prefix("file:") else {
        return Err(IsolationError::UnsupportedResource(resource.to_string()));
    };
    let path = PathBuf::from(rest);
    if !path.is_absolute() {
        return Err(IsolationError::UnsupportedResource(resource.to_string()));
    }
    Ok(path)
}

#[derive(Debug, Clone)]
pub struct SandboxCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub policy: SandboxPolicy,
}

#[derive(Debug)]
pub struct SandboxOutput {
    pub status: std::process::ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

pub trait SandboxLauncher {
    fn name(&self) -> &'static str;
    fn available(&self) -> bool;
    fn run(&self, command: &SandboxCommand) -> Result<SandboxOutput, IsolationError>;
}

/// Bubblewrap-backed launcher. It requires unprivileged user namespaces (or a
/// setuid installation); availability is probed rather than assumed.
#[derive(Debug, Clone)]
pub struct BwrapLauncher {
    binary: PathBuf,
}

impl BwrapLauncher {
    pub fn detect() -> Option<Self> {
        platform::fs::find_in_path("bwrap").map(|binary| Self { binary })
    }

    pub fn binary(&self) -> &Path {
        &self.binary
    }

    fn build_args(&self, command: &SandboxCommand) -> Result<Vec<String>, IsolationError> {
        command.policy.validate()?;
        let mut args: Vec<String> = vec![
            "--die-with-parent".into(),
            "--new-session".into(),
            "--unshare-all".into(),
        ];
        if command.policy.network {
            // Undo the network namespace from --unshare-all.
            args.push("--share-net".into());
        }
        args.extend([
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
            "--tmpfs".into(),
            "/tmp".into(),
            "--dir".into(),
            "/work".into(),
        ]);
        // Minimal runtime so dynamically linked programs can execute. This is
        // infrastructure visibility, not data authorization.
        for base in ["/usr", "/lib", "/lib64", "/bin", "/sbin"] {
            let path = Path::new(base);
            if path.exists() {
                args.push("--ro-bind-try".into());
                args.push(base.into());
                args.push(base.into());
            }
        }
        if Path::new("/etc/ld.so.cache").exists() {
            args.push("--ro-bind-try".into());
            args.push("/etc/ld.so.cache".into());
            args.push("/etc/ld.so.cache".into());
        }
        for path in &command.policy.read_only {
            args.push("--ro-bind".into());
            args.push(path.display().to_string());
            args.push(path.display().to_string());
        }
        for path in &command.policy.read_write {
            args.push("--bind".into());
            args.push(path.display().to_string());
            args.push(path.display().to_string());
        }
        args.push("--chdir".into());
        args.push(command.policy.workdir.display().to_string());
        args.push("--clearenv".into());
        if !command.env.contains_key("PATH") {
            args.push("--setenv".into());
            args.push("PATH".into());
            args.push("/usr/bin:/bin".into());
        }
        for (key, value) in &command.env {
            if key.contains('=') || key.is_empty() {
                return Err(IsolationError::InvalidPolicy(format!(
                    "invalid environment name {key:?}"
                )));
            }
            args.push("--setenv".into());
            args.push(key.clone());
            args.push(value.clone());
        }
        args.push("--".into());
        args.push(command.program.display().to_string());
        args.extend(command.args.iter().cloned());
        Ok(args)
    }
}

impl SandboxLauncher for BwrapLauncher {
    fn name(&self) -> &'static str {
        "bubblewrap"
    }

    fn available(&self) -> bool {
        self.binary.is_file()
    }

    fn run(&self, command: &SandboxCommand) -> Result<SandboxOutput, IsolationError> {
        if !self.available() {
            return Err(IsolationError::Unavailable(
                "bwrap executable not found".into(),
            ));
        }
        let args = self.build_args(command)?;
        let output = Command::new(&self.binary)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .output()?;
        Ok(SandboxOutput {
            status: output.status,
            stdout: String::from_utf8(output.stdout).map_err(|_| IsolationError::OutputEncoding)?,
            stderr: String::from_utf8(output.stderr).map_err(|_| IsolationError::OutputEncoding)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::{CapId, Capability, ResourceId};
    use std::collections::BTreeSet;

    fn cap(
        id: &str,
        subject: &str,
        resource: &str,
        ops: &[Operation],
        not_after: Option<u64>,
    ) -> Capability {
        Capability {
            id: CapId::new(id),
            subject: SubjectId::new(subject),
            resource: ResourceId::new(resource),
            recursive: true,
            operations: ops.iter().copied().collect::<BTreeSet<_>>(),
            not_after_ms: not_after,
            delegable: false,
            parent: None,
        }
    }

    #[test]
    fn effective_capabilities_become_mounts() {
        let policy = Policy::new(vec![
            cap(
                "read",
                "worker",
                "file:/data/input",
                &[Operation::Read],
                None,
            ),
            cap(
                "write",
                "worker",
                "file:/data/output",
                &[Operation::Write],
                None,
            ),
            cap(
                "other",
                "stranger",
                "file:/data/secret",
                &[Operation::Read],
                None,
            ),
        ]);
        let sandbox =
            SandboxPolicy::from_capabilities(&policy, &SubjectId::new("worker"), 1_000, "/work")
                .unwrap();
        assert_eq!(sandbox.read_only, vec![PathBuf::from("/data/input")]);
        assert_eq!(sandbox.read_write, vec![PathBuf::from("/data/output")]);
        assert!(!sandbox.read_only.contains(&PathBuf::from("/data/secret")));
    }

    #[test]
    fn expired_capabilities_do_not_become_mounts() {
        let policy = Policy::new(vec![cap(
            "read",
            "worker",
            "file:/data/input",
            &[Operation::Read],
            Some(1_000),
        )]);
        let sandbox =
            SandboxPolicy::from_capabilities(&policy, &SubjectId::new("worker"), 1_000, "/work")
                .unwrap();
        assert!(sandbox.read_only.is_empty());
    }

    #[test]
    fn revoked_capabilities_do_not_become_mounts() {
        let mut policy = Policy::new(vec![cap(
            "read",
            "worker",
            "file:/data/input",
            &[Operation::Read],
            None,
        )]);
        policy.revoke(CapId::new("read"));
        let sandbox =
            SandboxPolicy::from_capabilities(&policy, &SubjectId::new("worker"), 1_000, "/work")
                .unwrap();
        assert!(sandbox.read_only.is_empty());
    }

    #[test]
    fn unsupported_resource_scheme_is_rejected() {
        let policy = Policy::new(vec![cap(
            "net",
            "worker",
            "network:example.com",
            &[Operation::Read],
            None,
        )]);
        assert!(matches!(
            SandboxPolicy::from_capabilities(&policy, &SubjectId::new("worker"), 1_000, "/work"),
            Err(IsolationError::UnsupportedResource(_))
        ));
    }

    #[test]
    fn relative_mount_paths_are_rejected() {
        let policy = Policy::new(vec![cap(
            "read",
            "worker",
            "file:relative/path",
            &[Operation::Read],
            None,
        )]);
        assert!(matches!(
            SandboxPolicy::from_capabilities(&policy, &SubjectId::new("worker"), 1_000, "/work"),
            Err(IsolationError::UnsupportedResource(_))
        ));
    }
}
