//! RAMPART command-line interface.
//!
//! The CLI is a thin, explicit wrapper around the library. It never hides a
//! failed verification: commands exit non-zero and print the reason.

mod demo;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use rampart::audit::AuditLog;
use rampart::capabilities::{Operation, Policy, Request, ResourceId, SubjectId};
use rampart::integrity::{create_baseline, scan, NoopObserver, ScanOptions, SignedBaseline};
use rampart::measured_boot::EventLog;
use rampart::platform;
use rampart::trust::{SigningIdentity, TrustStore};
use rampart::updates::{verify_package, InstalledState, PackageImage, UpdateContext};
use rampart::verification::{verify_component, SignedComponent, VerifyContext};

#[derive(Parser)]
#[command(
    name = "rampart",
    version,
    about = "Defensive platform-security framework: verification, measurement, policy, isolation, integrity, updates, audit"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the end-to-end demonstration (keys are ephemeral and local).
    Demo(DemoArgs),
    /// Report host platform capabilities relevant to the experiments.
    Platform,
    /// Generate a disposable Ed25519 test key.
    Keygen(KeygenArgs),
    /// Verify a signed component manifest against a trust store.
    VerifyComponent(VerifyComponentArgs),
    /// Verify a measured-boot event log.
    LogVerify(LogVerifyArgs),
    /// Verify an audit log (optionally against a signed checkpoint).
    AuditVerify(AuditVerifyArgs),
    /// Evaluate one capability-policy request.
    PolicyCheck(PolicyCheckArgs),
    /// Create and sign an integrity baseline.
    IntegrityBaseline(IntegrityBaselineArgs),
    /// Rescan a corpus against a signed baseline.
    IntegrityScan(IntegrityScanArgs),
    /// Verify a signed update package against installed state.
    UpdateVerify(UpdateVerifyArgs),
}

#[derive(Args)]
pub struct DemoArgs {
    /// Keep the demonstration artifacts and print their location.
    #[arg(long)]
    pub keep: bool,
}

#[derive(Args)]
pub struct KeygenArgs {
    /// Output file for the private key. Must not be inside the repository.
    #[arg(long)]
    pub out: PathBuf,
    /// Human-readable subject name.
    #[arg(long, default_value = "test-signer")]
    pub subject: String,
}

#[derive(Args)]
pub struct VerifyComponentArgs {
    #[arg(long)]
    pub envelope: PathBuf,
    #[arg(long)]
    pub payload: PathBuf,
    #[arg(long)]
    pub trust: PathBuf,
    #[arg(long)]
    pub expect_id: Option<String>,
    #[arg(long)]
    pub expect_type: Option<String>,
    #[arg(long)]
    pub expect_target: Option<String>,
    #[arg(long)]
    pub now_ms: Option<u64>,
}

#[derive(Args)]
pub struct LogVerifyArgs {
    #[arg(long)]
    pub file: PathBuf,
    /// Externally known head digest; detects wholesale log replacement.
    #[arg(long)]
    pub expect_head: Option<String>,
}

#[derive(Args)]
pub struct AuditVerifyArgs {
    #[arg(long)]
    pub file: PathBuf,
    /// Signed checkpoint to verify against the log.
    #[arg(long)]
    pub checkpoint: Option<PathBuf>,
    /// Trust store needed to verify the checkpoint signer.
    #[arg(long)]
    pub trust: Option<PathBuf>,
    #[arg(long)]
    pub now_ms: Option<u64>,
}

#[derive(Args)]
pub struct PolicyCheckArgs {
    #[arg(long)]
    pub policy: PathBuf,
    #[arg(long)]
    pub subject: String,
    #[arg(long)]
    pub resource: String,
    #[arg(long, value_parser = ["read", "write", "execute", "admin"])]
    pub operation: String,
    #[arg(long)]
    pub now_ms: Option<u64>,
}

#[derive(Args)]
pub struct IntegrityBaselineArgs {
    #[arg(long)]
    pub root: PathBuf,
    #[arg(long)]
    pub scope: String,
    #[arg(long)]
    pub key: PathBuf,
    #[arg(long)]
    pub trust: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long)]
    pub now_ms: Option<u64>,
}

#[derive(Args)]
pub struct IntegrityScanArgs {
    #[arg(long)]
    pub root: PathBuf,
    #[arg(long)]
    pub baseline: PathBuf,
    #[arg(long)]
    pub trust: PathBuf,
    #[arg(long)]
    pub scope: String,
    #[arg(long)]
    pub now_ms: Option<u64>,
    /// Additional normalized relative paths to exclude (repeatable).
    #[arg(long)]
    pub exclude: Vec<String>,
}

#[derive(Args)]
pub struct UpdateVerifyArgs {
    #[arg(long)]
    pub package: PathBuf,
    #[arg(long)]
    pub trust: PathBuf,
    #[arg(long)]
    pub state: PathBuf,
    #[arg(long)]
    pub target: String,
    #[arg(long)]
    pub now_ms: Option<u64>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<T, String> {
    serde_json::from_str(
        &std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?,
    )
    .map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

pub fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Demo(args) => demo::run(args.keep),
        Command::Platform => {
            let report = platform::report();
            println!("OS:               {}", report.os);
            println!("Kernel:           {}", report.kernel);
            println!("Architecture:     {}", report.architecture);
            println!("User namespaces:  {}", report.user_namespaces);
            println!("Bubblewrap:       {:?}", report.bubblewrap);
            println!("Unshare:          {:?}", report.unshare);
            println!("QEMU x86_64:      {:?}", report.qemu_x86_64);
            Ok(())
        }
        Command::Keygen(args) => {
            let identity = SigningIdentity::generate(args.subject.clone());
            identity
                .save_private(&args.out)
                .map_err(|error| format!("cannot save key: {error}"))?;
            eprintln!(
                "WARNING: disposable test key written to {}. Keep it out of the repository.",
                args.out.display()
            );
            let template = serde_json::json!({
                "key_id": identity.key_id().to_string(),
                "subject": identity.subject,
                "public_key": identity.public_key_hex(),
                "roles": [{"role": "component-signer", "components": ["<component-id>"]}],
                "not_before_ms": null,
                "not_after_ms": null,
                "revoked": false,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&template).map_err(|error| error.to_string())?
            );
            Ok(())
        }
        Command::VerifyComponent(args) => {
            let signed: SignedComponent = read_json(&args.envelope)?;
            let payload = std::fs::read(&args.payload)
                .map_err(|error| format!("cannot read payload: {error}"))?;
            let trust = TrustStore::load(&args.trust)
                .map_err(|error| format!("cannot load trust store: {error}"))?;
            let mut context = VerifyContext::new(&trust, args.now_ms.unwrap_or_else(now_ms));
            context.expected_id = args.expect_id.as_deref();
            context.expected_type = args.expect_type.as_deref();
            context.expected_target = args.expect_target.as_deref();
            let verified = verify_component(&signed, &payload, &context)
                .map_err(|error| format!("verification FAILED: {error}"))?;
            println!(
                "{}",
                serde_json::json!({
                    "verified": true,
                    "component_id": verified.manifest().component_id,
                    "component_type": verified.manifest().component_type,
                    "version": verified.manifest().version,
                    "target": verified.manifest().target,
                    "payload_digest": verified.payload_digest().to_string(),
                    "signer_subject": verified.signer_subject(),
                    "signer_key_id": verified.signer_key_id().to_string(),
                })
            );
            Ok(())
        }
        Command::LogVerify(args) => {
            let log = EventLog::load(&args.file)
                .map_err(|error| format!("measured log invalid: {error}"))?;
            let summary = log
                .verify()
                .map_err(|error| format!("measured log invalid: {error}"))?;
            if let Some(expected) = &args.expect_head {
                if expected.to_lowercase() != summary.head.to_string() {
                    return Err(format!(
                        "head mismatch: expected {expected}, computed {}",
                        summary.head
                    ));
                }
            }
            println!(
                "{}",
                serde_json::json!({
                    "verified": true,
                    "events": summary.events,
                    "head": summary.head.to_string(),
                    "pcr": summary.pcr.to_string(),
                })
            );
            Ok(())
        }
        Command::AuditVerify(args) => {
            let summary = AuditLog::verify_file(&args.file)
                .map_err(|error| format!("audit log invalid: {error}"))?;
            if let Some(checkpoint_path) = &args.checkpoint {
                let trust_path = args
                    .trust
                    .as_ref()
                    .ok_or("--trust is required with --checkpoint")?;
                let trust = TrustStore::load(trust_path)
                    .map_err(|error| format!("cannot load trust store: {error}"))?;
                let checkpoint: rampart::audit::SignedCheckpoint = read_json(checkpoint_path)?;
                let log = AuditLog::open(&args.file, None)
                    .map_err(|error| format!("cannot open audit log: {error}"))?;
                log.verify_checkpoint(&checkpoint, &trust, args.now_ms.unwrap_or_else(now_ms))
                    .map_err(|error| format!("checkpoint verification FAILED: {error}"))?;
            }
            println!(
                "{}",
                serde_json::json!({
                    "verified": true,
                    "records": summary.records,
                    "head": summary.head.to_string(),
                })
            );
            Ok(())
        }
        Command::PolicyCheck(args) => {
            let policy = Policy::from_json(
                &std::fs::read_to_string(&args.policy)
                    .map_err(|error| format!("cannot read policy: {error}"))?,
            )
            .map_err(|error| format!("invalid policy: {error}"))?;
            let operation = match args.operation.as_str() {
                "read" => Operation::Read,
                "write" => Operation::Write,
                "execute" => Operation::Execute,
                "admin" => Operation::Admin,
                other => return Err(format!("unknown operation {other:?}")),
            };
            let request = Request {
                subject: SubjectId::new(args.subject),
                resource: ResourceId::new(args.resource),
                operation,
            };
            match policy.authorize(&request, args.now_ms.unwrap_or_else(now_ms)) {
                rampart::capabilities::Decision::Allow { capability } => {
                    println!("ALLOW capability={capability}");
                    Ok(())
                }
                rampart::capabilities::Decision::Deny(reason) => {
                    Err(format!("DENY reason={reason:?}"))
                }
            }
        }
        Command::IntegrityBaseline(args) => {
            let now = args.now_ms.unwrap_or_else(now_ms);
            let signer = SigningIdentity::load_private(&args.key)
                .map_err(|error| format!("cannot load key: {error}"))?;
            let trust = TrustStore::load(&args.trust)
                .map_err(|error| format!("cannot load trust store: {error}"))?;
            trust
                .authorize_integrity(&signer.key_id(), &args.scope, now)
                .map_err(|error| format!("signer not authorized: {error}"))?;
            let baseline = create_baseline(
                &args.root,
                &args.scope,
                &signer.subject,
                now,
                &ScanOptions::default(),
                &mut NoopObserver,
            )
            .map_err(|error| format!("cannot create baseline: {error}"))?;
            let entries = baseline.entries.len();
            let signed = SignedBaseline::sign(baseline, &signer);
            platform::fs::atomic_write(
                &args.out,
                signed
                    .to_json_pretty()
                    .map_err(|error| error.to_string())?
                    .as_bytes(),
            )
            .map_err(|error| format!("cannot write baseline: {error}"))?;
            println!(
                "{}",
                serde_json::json!({
                    "baseline": args.out.display().to_string(),
                    "scope": args.scope,
                    "entries": entries,
                    "signer": signer.key_id().to_string(),
                })
            );
            Ok(())
        }
        Command::IntegrityScan(args) => {
            let now = args.now_ms.unwrap_or_else(now_ms);
            let trust = TrustStore::load(&args.trust)
                .map_err(|error| format!("cannot load trust store: {error}"))?;
            let signed: SignedBaseline = read_json(&args.baseline)?;
            let baseline = signed
                .verify(&trust, now, Some(&args.scope))
                .map_err(|error| format!("baseline verification FAILED: {error}"))?;
            let options = ScanOptions {
                exclusions: args.exclude.into_iter().collect(),
            };
            let report = scan(&args.root, &baseline, &options, &mut NoopObserver)
                .map_err(|error| format!("scan failed: {error}"))?;
            println!("{}", report.summary_json());
            if !report.is_clean() {
                return Err("integrity drift or incomplete scan detected".into());
            }
            Ok(())
        }
        Command::UpdateVerify(args) => {
            let image = PackageImage::load(&args.package)
                .map_err(|error| format!("cannot load package: {error}"))?;
            let trust = TrustStore::load(&args.trust)
                .map_err(|error| format!("cannot load trust store: {error}"))?;
            let state = InstalledState::load(&args.state)
                .map_err(|error| format!("cannot load installed state: {error}"))?;
            let context = UpdateContext {
                trust: &trust,
                now_ms: args.now_ms.unwrap_or_else(now_ms),
                target: &args.target,
                state: &state,
            };
            let verified = verify_package(&image, &context)
                .map_err(|error| format!("update verification FAILED: {error}"))?;
            println!(
                "{}",
                serde_json::json!({
                    "verified": true,
                    "package_id": verified.manifest().package_id,
                    "version": verified.manifest().version.to_string(),
                    "update_sequence": verified.manifest().update_sequence,
                    "target": verified.manifest().target,
                    "signer": verified.signer_key_id().to_string(),
                    "components": verified.manifest().components.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
                })
            );
            Ok(())
        }
    }
}
