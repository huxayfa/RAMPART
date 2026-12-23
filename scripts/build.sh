#!/usr/bin/env bash
# Reproducible release build.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release "$@"
