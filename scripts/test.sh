#!/usr/bin/env bash
# Full local verification: formatting, lints, tests.
# The isolation test skips unless bwrap and user namespaces are available.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test "$@"
