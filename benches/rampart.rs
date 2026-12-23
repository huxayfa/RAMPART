//! Reproducible microbenchmark harness.
//!
//! Run with `cargo bench --bench rampart -- --out experiments/results/raw.jsonl`.
//! Emits newline-delimited JSON: one environment record followed by one record
//! per measurement. No numbers are synthesized; `scripts/bench.sh` reruns this
//! and `experiments/analyze.py` summarizes whatever was actually measured.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use rampart::audit::{AuditKind, AuditLog, AuditOutcome};
use rampart::capabilities::{CapId, Capability, Operation, Policy, Request, ResourceId, SubjectId};
use rampart::crypto::{generate_signing_key, sha256, KeyId, SignatureBlock};
use rampart::integrity::{create_baseline, scan, NoopObserver, ScanOptions};
use rampart::measured_boot::{EventKind, EventLog, EventOutcome};
use rampart::trust::{KeyRole, SigningIdentity, TrustStore};
use rampart::updates::{
    verify_package, InstalledState, PackageComponent, PackageImage, PackageManifest, SignedPackage,
    UpdateContext, Version, PACKAGE_FORMAT, STATE_FORMAT,
};
use rampart::verification::boot::{
    verify_boot, BootComponent, BootManifest, BootPolicy, BootPolicyEntry, BOOT_MANIFEST_FORMAT,
    BOOT_POLICY_FORMAT,
};
use rampart::verification::{verify_component, VerifyContext};

const NOW: u64 = 1_700_000_000_000;
const TARGET: &str = "x86_64-test";
const TARGET_NS: u64 = 200_000_000;

struct Recorder {
    rows: Vec<serde_json::Value>,
}

impl Recorder {
    fn new() -> Self {
        Self { rows: Vec::new() }
    }

    fn environment(&mut self) {
        let cpu = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find(|line| line.starts_with("model name"))
                    .and_then(|line| line.split(':').nth(1))
                    .map(|value| value.trim().to_string())
            })
            .unwrap_or_else(|| "unknown".into());
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        let rustc = std::process::Command::new("rustc")
            .arg("--version")
            .output()
            .ok()
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|| "unknown".into());
        let git_revision = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map(|value| value.trim().to_string());
        self.rows.push(serde_json::json!({
            "type": "environment",
            "timestamp_unix_ms": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
            "os": std::env::consts::OS,
            "kernel": kernel,
            "architecture": std::env::consts::ARCH,
            "cpu": cpu,
            "logical_cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
            "rustc": rustc,
            "rampart_version": env!("CARGO_PKG_VERSION"),
            "git_revision": git_revision,
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        }));
    }

    fn record(&mut self, benchmark: &str, parameter: &str, iterations: u64, total_ns: u128) {
        let ns_per_op = total_ns as f64 / iterations as f64;
        self.rows.push(serde_json::json!({
            "type": "measurement",
            "benchmark": benchmark,
            "parameter": parameter,
            "iterations": iterations,
            "total_ns": total_ns as u64,
            "ns_per_op": ns_per_op,
        }));
    }

    fn record_throughput(
        &mut self,
        benchmark: &str,
        parameter: &str,
        bytes: u64,
        iterations: u64,
        total_ns: u128,
    ) {
        let ns_per_op = total_ns as f64 / iterations as f64;
        let mib_per_second = if ns_per_op > 0.0 {
            (bytes as f64 / (1024.0 * 1024.0)) / (ns_per_op / 1e9)
        } else {
            0.0
        };
        self.rows.push(serde_json::json!({
            "type": "measurement",
            "benchmark": benchmark,
            "parameter": parameter,
            "iterations": iterations,
            "total_ns": total_ns as u64,
            "ns_per_op": ns_per_op,
            "mib_per_second": mib_per_second,
        }));
    }

    fn write(&self, out: Option<&PathBuf>) -> std::io::Result<()> {
        let text = self
            .rows
            .iter()
            .map(|row| row.to_string())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        match out {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, text)
            }
            None => {
                print!("{text}");
                Ok(())
            }
        }
    }
}

fn measure(mut f: impl FnMut(), target_ns: u64, max_iterations: u64) -> (u64, u128) {
    for _ in 0..3 {
        f();
    }
    let start = Instant::now();
    f();
    let single = start.elapsed().as_nanos().max(1) as u64;
    let iterations = (target_ns / single).clamp(1, max_iterations);
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    (iterations, start.elapsed().as_nanos())
}

fn component_signer() -> (SigningIdentity, TrustStore) {
    let signer = SigningIdentity::generate("bench-component-signer");
    let trust = TrustStore::new(
        1,
        vec![signer.trusted_key(
            vec![KeyRole::ComponentSigner {
                components: vec!["kernel".into(), "boot-policy".into()],
            }],
            None,
            None,
            false,
        )],
    );
    (signer, trust)
}

fn main() {
    let mut out: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--out" {
            out = args.next().map(PathBuf::from);
        }
    }
    let mut recorder = Recorder::new();
    recorder.environment();

    // ---------------------------------------------------------- SHA-256
    for size in [
        4 * 1024usize,
        64 * 1024,
        1024 * 1024,
        8 * 1024 * 1024,
        32 * 1024 * 1024,
    ] {
        let data = vec![0xA5u8; size];
        let (iterations, total_ns) = measure(
            || {
                black_box(sha256(black_box(&data)));
            },
            TARGET_NS,
            1_000_000,
        );
        recorder.record_throughput(
            "sha256",
            &format!("size_bytes={size}"),
            size as u64,
            iterations,
            total_ns,
        );
    }

    // ------------------------------------------------------ Ed25519
    {
        let key = generate_signing_key();
        let key_id = KeyId::from_public_key(&key.verifying_key());
        let message = [0x42u8; 128];
        let (iterations, total_ns) = measure(
            || {
                black_box(SignatureBlock::sign(&key_id, &key, black_box(&message)));
            },
            TARGET_NS,
            1_000_000,
        );
        recorder.record("ed25519-sign", "message_bytes=128", iterations, total_ns);

        let signature = SignatureBlock::sign(&key_id, &key, &message);
        let verifying = key.verifying_key();
        let (iterations, total_ns) = measure(
            || {
                signature.verify(&verifying, black_box(&message)).unwrap();
            },
            TARGET_NS,
            1_000_000,
        );
        recorder.record("ed25519-verify", "message_bytes=128", iterations, total_ns);
    }

    // ---------------------------------------------- component verification
    {
        let (signer, trust) = component_signer();
        for size in [1024usize, 64 * 1024, 1024 * 1024] {
            let payload = vec![0x5Au8; size];
            let manifest = rampart::verification::manifest_for_payload(
                "kernel",
                "kernel",
                "1.0.0",
                TARGET,
                &payload,
                &signer.subject,
                NOW,
            );
            let signed = rampart::verification::SignedComponent::sign(manifest, &signer).unwrap();
            let context = VerifyContext::new(&trust, NOW);
            let (iterations, total_ns) = measure(
                || {
                    black_box(verify_component(&signed, black_box(&payload), &context).unwrap());
                },
                TARGET_NS,
                1_000_000,
            );
            recorder.record(
                "component-verify",
                &format!("payload_bytes={size}"),
                iterations,
                total_ns,
            );
        }
    }

    // ---------------------------------------------------- boot verification
    {
        let (policy_signer, trust) = component_signer();
        for count in [2usize, 8usize, 16] {
            let component_keys: Vec<SigningIdentity> = (0..count)
                .map(|index| SigningIdentity::generate(format!("bench-component-{index}")))
                .collect();
            let policy = BootPolicy {
                format: BOOT_POLICY_FORMAT.into(),
                target: TARGET.into(),
                entries: component_keys
                    .iter()
                    .enumerate()
                    .map(|(index, key)| BootPolicyEntry {
                        component_id: format!("component-{index}"),
                        component_type: "service".into(),
                        subject: key.subject.clone(),
                        public_key: key.public_key_hex(),
                    })
                    .collect(),
                not_after_ms: Some(NOW + 3_600_000),
            };
            let manifest = BootManifest {
                format: BOOT_MANIFEST_FORMAT.into(),
                target: TARGET.into(),
                policy: BootComponent::policy(&policy, &policy_signer, NOW).unwrap(),
                components: component_keys
                    .iter()
                    .enumerate()
                    .map(|(index, key)| {
                        BootComponent::sign(
                            &format!("component-{index}"),
                            "service",
                            "1.0.0",
                            TARGET,
                            format!("payload-{index}").into_bytes(),
                            key,
                            NOW,
                        )
                        .unwrap()
                    })
                    .collect(),
            };
            let (iterations, total_ns) = measure(
                || {
                    let mut log = EventLog::new();
                    black_box(verify_boot(&manifest, &trust, NOW, &mut log).unwrap());
                },
                TARGET_NS,
                100_000,
            );
            recorder.record(
                "boot-verify",
                &format!("components={count}"),
                iterations,
                total_ns,
            );
        }
    }

    // -------------------------------------------- measured log append/verify
    for count in [100usize, 1_000, 10_000] {
        let mut log = EventLog::new();
        for index in 0..count {
            log.append(
                format!("evt-{index}"),
                EventKind::ComponentVerified,
                format!("subject-{index}"),
                sha256(format!("payload-{index}").as_bytes()),
                EventOutcome::Verified,
                None,
            )
            .unwrap();
        }
        let (iterations, total_ns) = measure(
            || {
                black_box(log.verify().unwrap());
            },
            TARGET_NS,
            100_000,
        );
        recorder.record(
            "measured-log-verify",
            &format!("events={count}"),
            iterations,
            total_ns,
        );

        let mut counter = 0u64;
        let (iterations, total_ns) = measure(
            || {
                log.append(
                    format!("append-{counter}"),
                    EventKind::PolicyDecision,
                    "worker",
                    sha256(b"decision"),
                    EventOutcome::Recorded,
                    None,
                )
                .unwrap();
                counter += 1;
                black_box(&log);
            },
            TARGET_NS,
            1_000_000,
        );
        recorder.record(
            "measured-log-append",
            &format!("initial_events={count}"),
            iterations,
            total_ns,
        );
    }

    // ------------------------------------------------- audit append/verify
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut audit = AuditLog::open(&path, None).unwrap();
        let mut counter = 0u64;
        let (iterations, total_ns) = measure(
            || {
                audit
                    .append(
                        AuditKind::Checkpoint,
                        format!("subject-{counter}"),
                        AuditOutcome::Recorded,
                        "{}",
                    )
                    .unwrap();
                counter += 1;
            },
            TARGET_NS.min(100_000_000),
            200,
        );
        recorder.record(
            "audit-append-fsync",
            "records=incremental",
            iterations,
            total_ns,
        );
        let (iterations, total_ns) = measure(
            || {
                black_box(audit.verify().unwrap());
            },
            TARGET_NS,
            100_000,
        );
        recorder.record(
            "audit-verify",
            &format!("records={}", audit.len()),
            iterations,
            total_ns,
        );
    }

    // -------------------------------------------------- capability evaluation
    for count in [10usize, 100, 1_000] {
        let capabilities: Vec<Capability> = (0..count)
            .map(|index| Capability {
                id: CapId::new(format!("cap-{index}")),
                subject: SubjectId::new("worker"),
                resource: ResourceId::new(format!("file:/data/{index}")),
                recursive: true,
                operations: [Operation::Read].into_iter().collect(),
                not_after_ms: Some(NOW + 60_000),
                delegable: false,
                parent: None,
            })
            .collect();
        let policy = Policy::new(capabilities);
        let request = Request {
            subject: SubjectId::new("worker"),
            resource: ResourceId::new(format!("file:/data/{}/target", count - 1)),
            operation: Operation::Read,
        };
        let (iterations, total_ns) = measure(
            || {
                black_box(policy.authorize(black_box(&request), NOW));
            },
            TARGET_NS,
            1_000_000,
        );
        recorder.record(
            "capability-authorize",
            &format!("capabilities={count}"),
            iterations,
            total_ns,
        );
    }

    // ------------------------------------------------------ integrity scan
    for count in [10usize, 100, 1_000] {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..count {
            std::fs::write(
                dir.path().join(format!("file-{index}.bin")),
                vec![0x11u8; 4096],
            )
            .unwrap();
        }
        let baseline = create_baseline(
            dir.path(),
            "bench-scope",
            "bench-signer",
            NOW,
            &ScanOptions::default(),
            &mut NoopObserver,
        )
        .unwrap();
        let (iterations, total_ns) = measure(
            || {
                black_box(
                    scan(
                        dir.path(),
                        black_box(&baseline),
                        &ScanOptions::default(),
                        &mut NoopObserver,
                    )
                    .unwrap(),
                );
            },
            TARGET_NS,
            100_000,
        );
        recorder.record(
            "integrity-scan",
            &format!("files={count},file_bytes=4096"),
            iterations,
            total_ns,
        );
    }

    // --------------------------------------------------- update validation
    {
        let signer = SigningIdentity::generate("bench-update-signer");
        let trust = TrustStore::new(
            1,
            vec![signer.trusted_key(
                vec![KeyRole::UpdateSigner {
                    targets: vec![TARGET.into()],
                }],
                None,
                None,
                false,
            )],
        );
        let state = InstalledState {
            format: STATE_FORMAT.into(),
            package_id: "bench-installed".into(),
            version: Version::new(1, 0, 0),
            update_sequence: 1,
            installed_at_ms: NOW - 10_000,
        };
        for count in [1usize, 10, 50] {
            let payload = vec![0x77u8; 64 * 1024];
            let components: Vec<PackageComponent> = (0..count)
                .map(|index| PackageComponent {
                    id: format!("component-{index}"),
                    digest: sha256(&payload),
                    size: payload.len() as u64,
                })
                .collect();
            let manifest = PackageManifest {
                format: PACKAGE_FORMAT.into(),
                package_id: "bench-package".into(),
                target: TARGET.into(),
                version: Version::new(1, 1, 0),
                min_accepted_version: Version::new(1, 0, 0),
                update_sequence: 2,
                components,
                signer_subject: signer.subject.clone(),
                issued_at_ms: NOW - 1_000,
            };
            let signed = SignedPackage::sign(manifest, &signer).unwrap();
            let image = PackageImage {
                signed,
                payloads: (0..count)
                    .map(|index| (format!("component-{index}"), payload.clone()))
                    .collect::<BTreeMap<_, _>>(),
            };
            let context = UpdateContext {
                trust: &trust,
                now_ms: NOW,
                target: TARGET,
                state: &state,
            };
            let (iterations, total_ns) = measure(
                || {
                    black_box(verify_package(&image, &context).unwrap());
                },
                TARGET_NS,
                100_000,
            );
            recorder.record(
                "update-verify",
                &format!("components={count},component_bytes={}", 64 * 1024),
                iterations,
                total_ns,
            );
        }
    }

    // A final self-check: the harness must not silently emit an empty corpus.
    assert!(recorder.rows.len() > 20);
    recorder.write(out.as_ref()).expect("write results");
}
