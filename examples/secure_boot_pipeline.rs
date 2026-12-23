//! Runnable example: a delegated boot-policy chain with measured events.
//!
//! `cargo run --example secure_boot_pipeline`
//!
//! This uses only the public library API. Test keys are generated in memory.

use rampart::measured_boot::EventLog;
use rampart::trust::{KeyRole, SigningIdentity, TrustStore};
use rampart::verification::boot::{
    verify_boot, BootComponent, BootManifest, BootPolicy, BootPolicyEntry, BOOT_MANIFEST_FORMAT,
    BOOT_POLICY_FORMAT,
};

const NOW: u64 = 1_700_000_000_000;
const TARGET: &str = "x86_64-example";

fn short(id: &str) -> &str {
    &id[..16]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Keys. The trust store anchors only the policy signer.
    let policy_signer = SigningIdentity::generate("example-policy-signer");
    let bootloader_signer = SigningIdentity::generate("example-bootloader-signer");
    let kernel_signer = SigningIdentity::generate("example-kernel-signer");
    let trust = TrustStore::new(
        1,
        vec![policy_signer.trusted_key(
            vec![KeyRole::ComponentSigner {
                components: vec!["boot-policy".into()],
            }],
            None,
            None,
            false,
        )],
    );
    trust.validate()?;
    println!(
        "trust anchor: policy signer {} authorized only for boot-policy",
        short(policy_signer.key_id().as_str())
    );

    // 2. The signed policy delegates authority to the component keys.
    let policy = BootPolicy {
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
    println!(
        "boot policy: bootloader -> {}, kernel -> {}",
        short(bootloader_signer.key_id().as_str()),
        short(kernel_signer.key_id().as_str())
    );

    // 3. The boot manifest: policy component plus the components it governs.
    let manifest = BootManifest {
        format: BOOT_MANIFEST_FORMAT.into(),
        target: TARGET.into(),
        policy: BootComponent::policy(&policy, &policy_signer, NOW)?,
        components: vec![
            BootComponent::sign(
                "bootloader",
                "bootloader",
                "1.0.0",
                TARGET,
                b"example bootloader image".to_vec(),
                &bootloader_signer,
                NOW,
            )?,
            BootComponent::sign(
                "kernel",
                "kernel",
                "1.0.0",
                TARGET,
                b"example kernel image".to_vec(),
                &kernel_signer,
                NOW,
            )?,
        ],
    };

    // 4. Verify and measure. Every accepted and rejected attempt is recorded.
    let mut log = EventLog::new();
    let outcome = verify_boot(&manifest, &trust, NOW, &mut log)?;
    println!(
        "verified {} components; {} measured events; pcr {}",
        outcome.verified.len(),
        outcome.log_events,
        outcome.log_pcr
    );
    for event in log.events() {
        println!(
            "  seq={} kind={} subject={} outcome={}",
            event.seq,
            event.kind.label(),
            event.subject,
            event.outcome.label()
        );
    }

    // 5. Tampering with a payload after signing must fail closed.
    let mut tampered = manifest.clone();
    tampered.components[1].payload.push(0xFF);
    let mut rejected_log = EventLog::new();
    match verify_boot(&tampered, &trust, NOW, &mut rejected_log) {
        Ok(_) => return Err("tampered component was accepted".into()),
        Err(error) => println!("tampered kernel rejected: {error}"),
    }
    println!(
        "rejection measured as: {}",
        rejected_log
            .events()
            .last()
            .expect("rejection is measured")
            .kind
            .label()
    );
    Ok(())
}
