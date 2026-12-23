//! Integration test for OS-enforced isolation.
//!
//! Requires Linux, bubblewrap, and unprivileged user namespaces. When the
//! backend is unavailable the test skips, unless RAMPART_REQUIRE_ISOLATION=1 is
//! set, in which case it fails loudly. In this development environment the
//! backend is available and the test runs for real.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use rampart::capabilities::{CapId, Capability, Operation, Policy, ResourceId, SubjectId};
use rampart::isolation::{BwrapLauncher, SandboxCommand, SandboxLauncher, SandboxPolicy};
use rampart::platform;

fn probe_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rampart-probe"))
}

fn require_backend(launcher: &BwrapLauncher) -> bool {
    if launcher.available() && platform::report().user_namespaces {
        return true;
    }
    if std::env::var("RAMPART_REQUIRE_ISOLATION").as_deref() == Ok("1") {
        panic!("isolation backend unavailable but RAMPART_REQUIRE_ISOLATION=1");
    }
    eprintln!("skipping isolation test: bwrap or user namespaces unavailable");
    false
}

fn read_cap(id: &str, subject: &str, path: &Path) -> Capability {
    Capability {
        id: CapId::new(id),
        subject: SubjectId::new(subject),
        resource: ResourceId::new(format!("file:{}", path.display())),
        recursive: true,
        operations: [Operation::Read].into_iter().collect(),
        not_after_ms: None,
        delegable: false,
        parent: None,
    }
}

fn run_probe(
    launcher: &BwrapLauncher,
    policy: SandboxPolicy,
    allowed: &Path,
    denied: &Path,
    connect: Option<std::net::SocketAddr>,
) -> serde_json::Value {
    let mut policy = policy;
    policy.read_only.push(probe_binary());
    let mut args = vec![
        "--allow-read".to_string(),
        allowed.display().to_string(),
        "--deny-read".to_string(),
        denied.display().to_string(),
    ];
    if let Some(address) = connect {
        args.push("--connect".to_string());
        args.push(address.to_string());
    }
    let command = SandboxCommand {
        program: probe_binary(),
        args,
        env: BTreeMap::new(),
        policy,
    };
    let output = launcher.run(&command).expect("sandbox launches");
    assert!(
        output.status.success(),
        "sandbox failed: status={:?} stderr={}",
        output.status,
        output.stderr
    );
    serde_json::from_str(output.stdout.trim()).expect("probe emits JSON")
}

#[test]
fn capability_policy_is_enforced_by_os_namespaces() {
    let Some(launcher) = BwrapLauncher::detect() else {
        if std::env::var("RAMPART_REQUIRE_ISOLATION").as_deref() == Ok("1") {
            panic!("bwrap unavailable");
        }
        eprintln!("skipping isolation test: bwrap unavailable");
        return;
    };
    if !require_backend(&launcher) {
        return;
    }

    let host = tempfile::tempdir().unwrap();
    let allowed_dir = host.path().join("allowed");
    let secret_dir = host.path().join("secret");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&secret_dir).unwrap();
    let allowed_file = allowed_dir.join("readable.txt");
    let secret_file = secret_dir.join("secret.txt");
    std::fs::write(&allowed_file, b"public data").unwrap();
    std::fs::write(&secret_file, b"restricted data").unwrap();

    let subject = SubjectId::new("worker");
    // Only the allowed subtree is granted. The secret capability is expired,
    // so policy evaluation must discard it before enforcement.
    let policy = Policy::new(vec![
        read_cap("allowed", "worker", &allowed_dir),
        Capability {
            not_after_ms: Some(1_000),
            ..read_cap("secret-expired", "worker", &secret_dir)
        },
    ]);
    policy.validate().unwrap();

    let sandbox = SandboxPolicy::from_capabilities(&policy, &subject, 5_000, "/work").unwrap();
    assert_eq!(sandbox.read_only, vec![allowed_dir.clone()]);

    // Network isolation: a listener on the host loopback must be unreachable
    // from an unshared network namespace.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();

    let result = run_probe(
        &launcher,
        sandbox.clone(),
        &allowed_file,
        &secret_file,
        Some(address),
    );
    assert!(
        result["allowed_read"].as_str().unwrap().starts_with("ok:"),
        "{result}"
    );
    assert!(
        result["denied_read"]
            .as_str()
            .unwrap()
            .starts_with("error:"),
        "secret must not be readable: {result}"
    );
    assert_ne!(
        result["network"], "connected",
        "network must be isolated: {result}"
    );

    // Positive control: with the network namespace shared, the same probe can
    // reach the listener. This shows the network assertion above is meaningful.
    let mut shared = sandbox;
    shared.network = true;
    let result = run_probe(
        &launcher,
        shared,
        &allowed_file,
        &secret_file,
        Some(address),
    );
    assert_eq!(
        result["network"], "connected",
        "control should reach host listener: {result}"
    );
    drop(listener);
}
