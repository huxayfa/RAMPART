# RAMPART benchmark summary

## Environment

- **timestamp_unix_ms**: `1798023304671`
- **os**: `linux`
- **kernel**: `7.3.8-300.fc45.x86_64`
- **architecture**: `x86_64`
- **cpu**: `Intel(R) Core(TM) i5-8350U CPU @ 1.70GHz`
- **logical_cpus**: `8`
- **rustc**: `rustc 1.100.1 (20ddd0171 2026-11-25)`
- **rampart_version**: `0.1.0`
- **profile**: `release`
- **git_revision**: `None`

## Measurements

| Benchmark | Parameter | Iterations | ns/op | Derived |
|---|---:|---:|---:|---:|
| sha256 | `size_bytes=4096` | 5074 | 37.836 µs | 103.2 MiB/s |
| sha256 | `size_bytes=65536` | 449 | 467.475 µs | 133.7 MiB/s |
| sha256 | `size_bytes=1048576` | 27 | 7.264 ms | 137.7 MiB/s |
| sha256 | `size_bytes=8388608` | 3 | 58.184 ms | 137.5 MiB/s |
| sha256 | `size_bytes=33554432` | 1 | 234.856 ms | 136.3 MiB/s |
| ed25519-sign | `message_bytes=128` | 3122 | 32.358 µs |  |
| ed25519-verify | `message_bytes=128` | 3199 | 69.664 µs |  |
| component-verify | `payload_bytes=1024` | 2575 | 109.870 µs |  |
| component-verify | `payload_bytes=65536` | 378 | 726.351 µs |  |
| component-verify | `payload_bytes=1048576` | 16 | 11.038 ms |  |
| boot-verify | `components=2` | 618 | 712.089 µs |  |
| boot-verify | `components=8` | 154 | 1.144 ms |  |
| boot-verify | `components=16` | 119 | 1.885 ms |  |
| measured-log-verify | `events=100` | 544 | 489.301 µs |  |
| measured-log-append | `initial_events=100` | 51282 | 4.233 µs |  |
| measured-log-verify | `events=1000` | 41 | 4.116 ms |  |
| measured-log-append | `initial_events=1000` | 58241 | 3.840 µs |  |
| measured-log-verify | `events=10000` | 4 | 40.923 ms |  |
| measured-log-append | `initial_events=10000` | 56561 | 3.525 µs |  |
| audit-append-fsync | `records=incremental` | 200 | 6.316 µs |  |
| audit-verify | `records=204` | 419 | 483.296 µs |  |
| capability-authorize | `capabilities=10` | 229885 | 710.9 ns |  |
| capability-authorize | `capabilities=100` | 15965 | 14.857 µs |  |
| capability-authorize | `capabilities=1000` | 1137 | 137.089 µs |  |
| integrity-scan | `files=10,file_bytes=4096` | 452 | 461.005 µs |  |
| integrity-scan | `files=100,file_bytes=4096` | 45 | 4.261 ms |  |
| integrity-scan | `files=1000,file_bytes=4096` | 4 | 42.954 ms |  |
| update-verify | `components=1,component_bytes=65536` | 370 | 569.966 µs |  |
| update-verify | `components=10,component_bytes=65536` | 43 | 4.545 ms |  |
| update-verify | `components=50,component_bytes=65536` | 8 | 24.731 ms |  |

Measurements are single-host, single-process medians of a calibration-based fixed-iteration run. They are performance observations, not security claims.
