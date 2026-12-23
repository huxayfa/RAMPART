#!/usr/bin/env bash
# Run the end-to-end demonstration. Extra arguments are passed through
# (for example: scripts/demo.sh --keep).
set -euo pipefail
cd "$(dirname "$0")/.."
cargo run --release -- demo "$@"
