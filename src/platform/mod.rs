//! Narrow platform integration layer.
//!
//! Everything operating-system specific that the rest of the framework needs
//! is exposed here: durable file operations, advisory locking, executable
//! discovery, and a capability report used to decide which experiments can run.
//! The security logic in other modules stays platform-independent.

#[derive(Debug, Clone, serde::Serialize)]
pub struct PlatformReport {
    pub os: String,
    pub kernel: String,
    pub architecture: String,
    pub user_namespaces: bool,
    pub bubblewrap: Option<String>,
    pub unshare: Option<String>,
    pub qemu_x86_64: Option<String>,
}

/// Inspect the host without changing it. Probes are bounded and non-destructive.
pub fn report() -> PlatformReport {
    let os = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("PRETTY_NAME=").map(str::to_string))
        })
        .map(|value| value.trim_matches('"').to_string())
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let unshare = fs::find_in_path("unshare");
    let user_namespaces = unshare
        .as_ref()
        .map(|path| {
            std::process::Command::new(path)
                .args(["-Ur", "true"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        })
        .unwrap_or(false);
    PlatformReport {
        os,
        kernel,
        architecture: std::env::consts::ARCH.to_string(),
        user_namespaces,
        bubblewrap: fs::find_in_path("bwrap").map(|p| p.display().to_string()),
        unshare: unshare.map(|p| p.display().to_string()),
        qemu_x86_64: fs::find_in_path("qemu-system-x86_64").map(|p| p.display().to_string()),
    }
}

/// Filesystem primitives with explicit durability behavior.
pub mod fs {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};

    /// Find an executable by name in `PATH`.
    pub fn find_in_path(name: &str) -> Option<PathBuf> {
        let paths = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(metadata) = candidate.metadata() {
                        if metadata.permissions().mode() & 0o111 != 0 {
                            return Some(candidate);
                        }
                    }
                }
                #[cfg(not(unix))]
                return Some(candidate);
            }
        }
        None
    }

    /// Flush a directory entry (rename/create/unlink durability).
    pub fn fsync_dir(path: &Path) -> io::Result<()> {
        let dir = File::open(path)?;
        dir.sync_all()
    }

    /// Write a file durably: temp file in the same directory, fsync, rename,
    /// fsync the directory. Readers see either the old or the new content.
    pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("rampart-atomic");
        let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
        let result = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)?;
            fsync_dir(parent)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// Take an exclusive, non-blocking advisory lock. Held until the file is
    /// closed. Only cooperative writers are excluded; this is not a mandatory
    /// lock and does not constrain an administrator.
    #[cfg(unix)]
    pub fn lock_exclusive(file: &File) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        // SAFETY: flock is a simple syscall on a valid open file descriptor.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(not(unix))]
    pub fn lock_exclusive(_file: &File) -> io::Result<()> {
        Ok(())
    }

    #[cfg(unix)]
    pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        fs::atomic_write(&path, b"one").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        fs::atomic_write(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
    }

    #[test]
    fn lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let first = std::fs::File::create(&path).unwrap();
        fs::lock_exclusive(&first).unwrap();
        let second = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert!(fs::lock_exclusive(&second).is_err());
    }

    #[test]
    fn report_is_non_destructive() {
        let report = super::report();
        assert!(!report.architecture.is_empty());
    }
}
