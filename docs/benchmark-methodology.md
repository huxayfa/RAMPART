# Benchmark Methodology

Status: measurements were taken on the development host and stored under
`experiments/results/`.

## 1. Question

How does RAMPART's cost behave as inputs grow: component count and payload
size, measured-log length, audit-log length, capability policy size, monitored
corpus size, and update package size? These are engineering measurements, not
security evidence: a faster implementation is not a more secure one.

## 2. Environment

Captured automatically in the environment record of
`experiments/results/raw.jsonl`:

| Field | Value |
|---|---|
| OS | Linux (Fedora 45) |
| Kernel | 7.3.8-300.fc45.x86_64 |
| Architecture | x86_64 |
| CPU | Intel Core i5-8350U @ 1.70 GHz |
| Logical CPUs | 8 |
| Rust | rustc 1.100.1 |
| RAMPART | 0.1.0 |
| Profile | release (`lto = "thin"`, `codegen-units = 1`) |

## 3. Harness

`benches/rampart.rs` is a standalone binary (`harness = false`) using
`std::time::Instant`. For each case it:

1. runs three warm-up iterations;
2. times one iteration to estimate cost;
3. chooses an iteration count targeting ~200 ms (clamped per case; fsync cases
   target ≤100 ms with at most 200 iterations);
4. runs the batch once and records total time, iterations, and ns/op.

The output is newline-delimited JSON: one environment record and one record per
measurement. No measurement is edited or synthesized by hand. `sha256` cases
also record MiB/s.

Reproduce:

```sh
scripts/bench.sh
# equivalently:
cargo bench --bench rampart -- --out experiments/results/raw.jsonl
python3 experiments/analyze.py
```

The analysis writes `experiments/results/summary.md`,
`experiments/results/summary.csv`, and one plot per benchmark family in
`experiments/results/plots/`.

## 4. Cases

| Benchmark | Parameter | What is timed |
|---|---|---|
| `sha256` | payload 4 KiB – 32 MiB | one SHA-256 of a buffer |
| `ed25519-sign` / `ed25519-verify` | 128-byte message | `SignatureBlock` sign/verify (includes hex handling) |
| `component-verify` | payload 1 KiB / 64 KiB / 1 MiB | full `verify_component` (signature + digest + checks) |
| `boot-verify` | 2 / 8 / 16 components | delegated boot verification plus measured-log appends |
| `measured-log-verify` | 100 / 1,000 / 10,000 events | full chain verification |
| `measured-log-append` | log preloaded with 100 / 1,000 / 10,000 | one append (seal + chain bookkeeping) |
| `audit-append-fsync` | incremental | one durable audit append |
| `audit-verify` | 204 records | full audit chain verification |
| `capability-authorize` | 10 / 100 / 1,000 capabilities | one request evaluation |
| `integrity-scan` | 10 / 100 / 1,000 files × 4 KiB | full rescan against a baseline |
| `update-verify` | 1 / 10 / 50 components × 64 KiB | signature + payload digests + policy |

## 5. Results

See [`../experiments/results/summary.md`](../experiments/results/summary.md) for
the generated table and `experiments/results/plots/` for plots. Key observations
from this host:

- SHA-256 reaches ~137 MiB/s for large buffers; small-buffer overhead is
  visible at 4 KiB (~103 MiB/s).
- An Ed25519 verification (69.7 µs) dominates a small component verification
  (109.9 µs at 1 KiB); for 1 MiB payloads, hashing dominates (11.0 ms).
- Boot verification scales roughly linearly with component count
  (0.71 ms at 2 → 1.89 ms at 16).
- Measured-log verification is linear (0.49 ms / 4.12 ms / 40.92 ms for
  100 / 1,000 / 10,000 events); append stays ~3.5–4.2 µs.
- Capability evaluation grows linearly with policy size
  (0.71 µs / 14.86 µs / 137.09 µs for 10 / 100 / 1,000).
- Integrity scans are dominated by per-file hashing and syscalls
  (0.46 / 4.26 / 42.95 ms for 10 / 100 / 1,000 files).
- Update verification scales with total payload bytes
  (0.57 / 4.55 / 24.73 ms for 1 / 10 / 50 × 64 KiB).

## 6. Threats to validity

- Single host, single run per case, no CPU pinning, no frequency control; CPU
  turbo and background load add noise.
- The calibration target is short; very fast operations get many iterations,
  slow ones very few (the 32 MiB hash case ran once).
- Filesystem `fsync` cost depends on the underlying device; `/tmp` on this host
  is fast. Audit append numbers will differ elsewhere.
- File-system cache state affects integrity and package benchmarks.
- The ed25519 numbers include RAMPART's hex encoding/decoding wrappers, not just
  the primitive.
- Cryptographic implementations may use CPU-specific optimizations; results do
  not transfer directly to other CPUs.
- No statistical confidence intervals are computed; medians are not claimed.
  Treat differences smaller than the run-to-run variance as noise.

## 7. What is not measured

- Memory peak usage (no allocator instrumentation).
- Long-running audit growth or rotation.
- Multi-threaded/parallel verification (the code is single-threaded).
- Adversarial workloads (the isolation benchmark times the harness, not hostile
  code).
- Any security-detection rate: detection behavior is tested functionally, not
  statistically, because there is no labeled attack corpus. No detection rate
  is claimed.
