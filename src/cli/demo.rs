//! End-to-end demonstration used by `rampart demo`.
//!
//! Everything runs against disposable files in a temporary directory with
//! ephemeral test keys. The demo exercises the real library entry points, not a
//! mock: each step fails the command if its check does not hold.

use std::collections::BTreeMap;

use rampart::audit::{detail_json, AuditKind, AuditLog, AuditOutcome};
use rampart::capabilities::{
    CapId, Capability, Decision, Operation, Policy, Request, ResourceId, SubjectId,
};
use rampart::crypto::sha256;
use rampart::integrity::{create_baseline, scan, NoopObserver, ScanOptions, SignedBaseline};
use rampart::isolation::{BwrapLauncher, SandboxCommand, SandboxLauncher, SandboxPolicy};
use rampart::measured_boot::EventLog;
use rampart::platform;
use rampart::trust::{KeyRole, SigningIdentity, TrustStore};
use rampart::updates::{
    apply_verified, read_current, verify_package, ApplyHooks, ApplyLayout, InstalledState,
    NoopHooks, PackageComponent, PackageImage, PackageManifest, SignedPackage, UpdateContext,
    UpdateError, Version, PACKAGE_FORMAT, STATE_FORMAT,
};
use rampart::verification::boot::{
    verify_boot, BootComponent, BootManifest, BootPolicy, BootPolicyEntry, BOOT_MANIFEST_FORMAT,
    BOOT_POLICY_FORMAT,
};

const NOW: u64 = 1_700_000_000_000;
const TARGET: &str = "x86_64-test";

fn pass(message: impl std::fmt::Display) {
    println!("[PASS] {message}");
}

fn skip(message: impl std::fmt::Display) {
    println!("[SKIP] {message}");
}

fn step<T, E: std::fmt::Display>(label: &str, result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{label}: {error}"))
}

fn demo_package(
    signer: &SigningIdentity,
    version: Version,
    sequence: u64,
    payloads: &[(&str, &[u8])],
) -> Result<PackageImage, String> {
    let components: Vec<PackageComponent> = payloads
        .iter()
        .map(|(id, bytes)| PackageComponent {
            id: (*id).to_string(),
            digest: sha256(bytes),
            size: bytes.len() as u64,
        })
        .collect();
    let manifest = PackageManifest {
        format: PACKAGE_FORMAT.into(),
        package_id: format!("demo-{version}"),
        target: TARGET.into(),
        version,
        min_accepted_version: Version::ZERO,
        update_sequence: sequence,
        components,
        signer_subject: signer.subject.clone(),
        issued_at_ms: NOW - 1_000,
    };
    let signed = step("package signing", SignedPackage::sign(manifest, signer))?;
    Ok(PackageImage {
        signed,
        payloads: payloads
            .iter()
            .map(|(id, bytes)| ((*id).to_string(), bytes.to_vec()))
            .collect(),
    })
}

struct InterruptingApply;

impl ApplyHooks for InterruptingApply {
    fn before_commit(&mut self) -> Result<(), String> {
        Err("simulated interruption before commit".into())
    }
}

pub fn run(keep: bool) -> Result<(), String> {
    let dir = step("temporary directory", tempfile::tempdir())?;
    let base = dir.path();
    println!("RAMPART end-to-end demonstration");
    println!("Workspace: {}", base.display());
    println!("Fixed evaluation time: {NOW} ms since the Unix epoch\n");

    // ---------------------------------------------------------------- trust
    let policy_signer = SigningIdentity::generate("demo-policy-signer");
    let bootloader_signer = SigningIdentity::generate("demo-bootloader-signer");
    let kernel_signer = SigningIdentity::generate("demo-kernel-signer");
    let update_signer = SigningIdentity::generate("demo-update-signer");
    let integrity_signer = SigningIdentity::generate("demo-integrity-signer");
    let audit_anchor = SigningIdentity::generate("demo-audit-anchor");
    let trust = TrustStore::new(
        1,
        vec![
            policy_signer.trusted_key(
                vec![KeyRole::ComponentSigner {
                    components: vec!["boot-policy".into()],
                }],
                None,
                None,
                false,
            ),
            update_signer.trusted_key(
                vec![KeyRole::UpdateSigner {
                    targets: vec![TARGET.into()],
                }],
                None,
                None,
                false,
            ),
            integrity_signer.trusted_key(
                vec![KeyRole::IntegritySigner {
                    scopes: vec!["demo-corpus".into()],
                }],
                None,
                None,
                false,
            ),
            audit_anchor.trusted_key(vec![KeyRole::AuditAnchor], None, None, false),
        ],
    );
    step("trust store validation", trust.validate())?;
    step("trust store write", trust.save(&base.join("trust.json")))?;
    pass(format!(
        "trust: {} keys, generation {} (test keys are ephemeral)",
        trust.keys.len(),
        trust.generation
    ));

    // ----------------------------------------------------------------- boot
    let boot_policy = BootPolicy {
        format: BOOT_POLICY_FORMAT.into(),
        target: TARGET.into(),
        entries: vec![
            BootPolicyEntry {
                component_id: "bootloader".into(),
                component_type: "bootloader".into(),
                subject: bootloader_signer.subject.clone(),
                public_key: bootloader_signer.public_key_hex(),
            },
            BootPolicyEntry {
                component_id: "kernel".into(),
                component_type: "kernel".into(),
                subject: kernel_signer.subject.clone(),
                public_key: kernel_signer.public_key_hex(),
            },
        ],
        not_after_ms: Some(NOW + 3_600_000),
    };
    let boot_manifest = BootManifest {
        format: BOOT_MANIFEST_FORMAT.into(),
        target: TARGET.into(),
        policy: step(
            "boot policy component",
            BootComponent::policy(&boot_policy, &policy_signer, NOW),
        )?,
        components: vec![
            step(
                "bootloader component",
                BootComponent::sign(
                    "bootloader",
                    "bootloader",
                    "1.0.0",
                    TARGET,
                    b"demo bootloader image".to_vec(),
                    &bootloader_signer,
                    NOW,
                ),
            )?,
            step(
                "kernel component",
                BootComponent::sign(
                    "kernel",
                    "kernel",
                    "1.0.0",
                    TARGET,
                    b"demo kernel image".to_vec(),
                    &kernel_signer,
                    NOW,
                ),
            )?,
        ],
    };
    let mut measured = EventLog::new();
    let boot = step(
        "boot verification",
        verify_boot(&boot_manifest, &trust, NOW, &mut measured),
    )?;
    pass(format!(
        "boot: {} components verified through a delegated policy, {} measured events, pcr={}",
        boot.verified.len(),
        boot.log_events,
        boot.log_pcr
    ));

    // ------------------------------------------------------- measured log
    let measured_path = base.join("measured.jsonl");
    step("measured log save", measured.save(&measured_path))?;
    let reloaded = step("measured log reload", EventLog::load(&measured_path))?;
    let text = step("measured log export", reloaded.to_jsonl())?;
    let mut lines: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("own log is valid JSON"))
        .collect();
    lines[2]["subject"] = serde_json::Value::String("tampered-kernel".into());
    let tampered = lines
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    if EventLog::from_jsonl(&tampered).is_ok() {
        return Err("tampered measured log was accepted".into());
    }
    pass("measured log: exported chain verifies; a modified event is rejected on import");

    // ---------------------------------------------------------------- audit
    let audit_path = base.join("audit.jsonl");
    let mut audit = step("audit open", AuditLog::open(&audit_path, None))?;
    for event in measured.events() {
        let outcome = match event.outcome {
            rampart::measured_boot::EventOutcome::Verified => AuditOutcome::Success,
            rampart::measured_boot::EventOutcome::Rejected => AuditOutcome::Denied,
            rampart::measured_boot::EventOutcome::Recorded => AuditOutcome::Recorded,
            rampart::measured_boot::EventOutcome::Error => AuditOutcome::Error,
        };
        step(
            "audit append",
            audit.append_with_id(
                format!("aud-{}", event.event_id),
                NOW,
                AuditKind::BootMeasurement,
                event.subject.clone(),
                outcome,
                serde_json::json!({"seq": event.seq, "record": event.record.to_string()})
                    .to_string(),
            ),
        )?;
    }
    pass(format!(
        "audit: {} boot records appended to a locked, hash-chained log",
        measured.len()
    ));

    // ------------------------------------------------- capabilities/sandbox
    let sandbox_host = base.join("sandbox-host");
    let allowed_dir = sandbox_host.join("allowed");
    let secret_dir = sandbox_host.join("secret");
    step("sandbox dirs", std::fs::create_dir_all(&allowed_dir))?;
    step("sandbox dirs", std::fs::create_dir_all(&secret_dir))?;
    let allowed_file = allowed_dir.join("readable.txt");
    let secret_file = secret_dir.join("secret.txt");
    step("allowed file", std::fs::write(&allowed_file, b"public"))?;
    step("secret file", std::fs::write(&secret_file, b"restricted"))?;

    let capability_policy = Policy::new(vec![
        Capability {
            id: CapId::new("sandbox-read"),
            subject: SubjectId::new("demo-worker"),
            resource: ResourceId::new(format!("file:{}", allowed_dir.display())),
            recursive: true,
            operations: [Operation::Read].into_iter().collect(),
            not_after_ms: Some(NOW + 60_000),
            delegable: true,
            parent: None,
        },
        Capability {
            id: CapId::new("secret-read-expired"),
            subject: SubjectId::new("demo-worker"),
            resource: ResourceId::new(format!("file:{}", secret_dir.display())),
            recursive: true,
            operations: [Operation::Read].into_iter().collect(),
            not_after_ms: Some(NOW - 1),
            delegable: false,
            parent: None,
        },
    ]);
    step(
        "capability policy validation",
        capability_policy
            .validate()
            .map_err(|errors| format!("{errors:?}")),
    )?;
    let allowed_decision = capability_policy.authorize(
        &Request {
            subject: SubjectId::new("demo-worker"),
            resource: ResourceId::new(format!("file:{}", allowed_file.display())),
            operation: Operation::Read,
        },
        NOW,
    );
    let secret_decision = capability_policy.authorize(
        &Request {
            subject: SubjectId::new("demo-worker"),
            resource: ResourceId::new(format!("file:{}", secret_file.display())),
            operation: Operation::Read,
        },
        NOW,
    );
    if !allowed_decision.is_allowed() {
        return Err("allowed capability was denied".into());
    }
    if !matches!(secret_decision, Decision::Deny(_)) {
        return Err("expired capability authorized an operation".into());
    }
    pass("capabilities: in-scope read allowed; expired secret read denied (deny-by-default)");

    // ------------------------------------------------------------ isolation
    match BwrapLauncher::detect() {
        Some(launcher) if platform::report().user_namespaces => {
            let sandbox_policy = SandboxPolicy {
                read_only: vec![allowed_dir.clone()],
                read_write: Vec::new(),
                workdir: "/work".into(),
                network: false,
            };
            let script = format!(
                "set -e; cat '{}' >/dev/null; if [ -e '{}' ]; then echo SECRET_VISIBLE; exit 3; fi; echo ISOLATED_OK",
                allowed_file.display(),
                secret_file.display()
            );
            let command = SandboxCommand {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), script],
                env: BTreeMap::new(),
                policy: sandbox_policy,
            };
            let output = step("isolation launch", launcher.run(&command))?;
            if !output.status.success() || !output.stdout.contains("ISOLATED_OK") {
                return Err(format!(
                    "isolation check failed: status={:?} stdout={} stderr={}",
                    output.status, output.stdout, output.stderr
                ));
            }
            pass("isolation: bubblewrap namespace hides the ungranted secret path");
        }
        _ => skip("isolation backend (bubblewrap + user namespaces) unavailable"),
    }

    // ------------------------------------------------------------ integrity
    let corpus = base.join("corpus");
    step("corpus", std::fs::create_dir_all(&corpus))?;
    step(
        "corpus file",
        std::fs::write(corpus.join("config.toml"), b"setting = true\n"),
    )?;
    step(
        "corpus file",
        std::fs::write(corpus.join("service.bin"), b"service image"),
    )?;
    let baseline = step(
        "integrity baseline",
        create_baseline(
            &corpus,
            "demo-corpus",
            &integrity_signer.subject,
            NOW,
            &ScanOptions::default(),
            &mut NoopObserver,
        ),
    )?;
    let entries = baseline.entries.len();
    let signed_baseline = SignedBaseline::sign(baseline, &integrity_signer);
    step(
        "baseline write",
        platform::fs::atomic_write(
            &base.join("baseline.json"),
            signed_baseline
                .to_json_pretty()
                .map_err(|error| error.to_string())?
                .as_bytes(),
        ),
    )?;
    let verified_baseline = step(
        "baseline verification",
        signed_baseline.verify(&trust, NOW, Some("demo-corpus")),
    )?;
    let clean = step(
        "clean scan",
        scan(
            &corpus,
            &verified_baseline,
            &ScanOptions::default(),
            &mut NoopObserver,
        ),
    )?;
    if !clean.is_clean() {
        return Err(format!("clean corpus produced anomalies: {clean:?}"));
    }
    step(
        "drift write",
        std::fs::write(corpus.join("config.toml"), b"setting = false\n"),
    )?;
    step(
        "drift add",
        std::fs::write(corpus.join("unexpected.bin"), b"new file"),
    )?;
    let drift = step(
        "drift scan",
        scan(
            &corpus,
            &verified_baseline,
            &ScanOptions::default(),
            &mut NoopObserver,
        ),
    )?;
    if drift.is_clean() {
        return Err("integrity drift was not detected".into());
    }
    for anomaly in &drift.anomalies {
        step(
            "audit integrity event",
            audit.append(
                AuditKind::IntegrityChange,
                anomaly.path.clone(),
                AuditOutcome::Failure,
                detail_json(anomaly),
            ),
        )?;
    }
    pass(format!(
        "integrity: signed baseline ({entries} entries) verifies; {} drift anomalies detected and audited",
        drift.anomalies.len()
    ));

    // -------------------------------------------------------------- updates
    let package_image = demo_package(
        &update_signer,
        Version::new(1, 1, 0),
        10,
        &[
            ("bootloader", b"bootloader v1.1"),
            ("kernel", b"kernel v1.1"),
        ],
    )?;
    let package_dir = base.join("package");
    step(
        "package materialization",
        package_image.to_directory(&package_dir),
    )?;
    let loaded = step("package load", PackageImage::load(&package_dir))?;
    let state = InstalledState {
        format: STATE_FORMAT.into(),
        package_id: "demo-1.0.0".into(),
        version: Version::new(1, 0, 0),
        update_sequence: 5,
        installed_at_ms: NOW - 10_000,
    };
    let verified_update = step(
        "update verification",
        verify_package(
            &loaded,
            &UpdateContext {
                trust: &trust,
                now_ms: NOW,
                target: TARGET,
                state: &state,
            },
        ),
    )?;
    step(
        "audit update validation",
        audit.append(
            AuditKind::UpdateValidation,
            &verified_update.manifest().package_id,
            AuditOutcome::Success,
            serde_json::json!({
                "version": verified_update.manifest().version.to_string(),
                "sequence": verified_update.manifest().update_sequence,
            })
            .to_string(),
        ),
    )?;
    let layout = ApplyLayout::new(base.join("image"));
    step(
        "update apply",
        apply_verified(&verified_update, &layout, &mut NoopHooks, NOW),
    )?;
    let current = step("current generation", read_current(&layout))?
        .ok_or_else(|| "CURRENT pointer missing after apply".to_string())?;
    if current.version != Version::new(1, 1, 0) {
        return Err("committed generation has the wrong version".into());
    }
    pass(format!(
        "updates: signed package applied; CURRENT generation is {} (sequence {})",
        current.version, current.update_sequence
    ));

    let downgrade = demo_package(
        &update_signer,
        Version::new(0, 9, 0),
        20,
        &[("kernel", b"old kernel")],
    )?;
    let downgrade_error = verify_package(
        &downgrade,
        &UpdateContext {
            trust: &trust,
            now_ms: NOW,
            target: TARGET,
            state: &current,
        },
    )
    .expect_err("downgrade must be rejected");
    if !matches!(downgrade_error, UpdateError::DowngradeRejected { .. }) {
        return Err(format!(
            "downgrade failed with the wrong error: {downgrade_error}"
        ));
    }
    step(
        "audit rollback rejection",
        audit.append(
            AuditKind::RollbackRejection,
            "demo-downgrade",
            AuditOutcome::Denied,
            serde_json::json!({"reason": downgrade_error.to_string()}).to_string(),
        ),
    )?;
    pass("updates: downgrade rejected by version policy and recorded in audit");

    let next = demo_package(
        &update_signer,
        Version::new(1, 2, 0),
        11,
        &[("kernel", b"kernel v1.2")],
    )?;
    let verified_next = step(
        "next update verification",
        verify_package(
            &next,
            &UpdateContext {
                trust: &trust,
                now_ms: NOW,
                target: TARGET,
                state: &current,
            },
        ),
    )?;
    if !matches!(
        apply_verified(&verified_next, &layout, &mut InterruptingApply, NOW),
        Err(UpdateError::ApplyInterrupted(_))
    ) {
        return Err("interrupted apply did not report an interruption".into());
    }
    let after_interrupt = step("current generation", read_current(&layout))?
        .ok_or_else(|| "CURRENT pointer disappeared".to_string())?;
    if after_interrupt != current {
        return Err("interrupted update changed the authoritative generation".into());
    }
    step(
        "audit update rejection",
        audit.append(
            AuditKind::UpdateRejection,
            "demo-1.2.0",
            AuditOutcome::Error,
            serde_json::json!({"reason": "simulated interruption before commit"}).to_string(),
        ),
    )?;
    pass("updates: interrupted commit leaves the previous generation authoritative");

    // ------------------------------------------------------- audit sealing
    let summary = step("audit verification", audit.verify())?;
    let checkpoint = step(
        "audit checkpoint",
        audit.checkpoint(&audit_anchor, &trust, NOW),
    )?;
    step(
        "checkpoint verification",
        audit.verify_checkpoint(&checkpoint, &trust, NOW),
    )?;
    step(
        "checkpoint write",
        platform::fs::atomic_write(
            &base.join("audit-checkpoint.json"),
            serde_json::to_string_pretty(&checkpoint)
                .map_err(|error| error.to_string())?
                .as_bytes(),
        ),
    )?;
    let export = base.join("audit-export.jsonl");
    step("audit export", audit.export_to(&export))?;
    step("audit export verification", AuditLog::verify_file(&export))?;
    pass(format!(
        "audit: {} records verify, signed checkpoint re-verifies, exported copy verifies",
        summary.records
    ));

    println!("\nRAMPART demo: all checks passed.");
    println!("Artifacts: trust.json, measured.jsonl, audit.jsonl, baseline.json, package/, image/, audit-checkpoint.json, audit-export.jsonl");
    if keep {
        let path = base.to_path_buf();
        std::mem::forget(dir);
        println!("Kept artifacts at: {}", path.display());
    } else {
        println!("Temporary artifacts are removed when this process exits.");
    }
    Ok(())
}
