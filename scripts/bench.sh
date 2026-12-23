#!/usr/bin/env bash
# Run the benchmark harness and regenerate the analysis artifacts.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p experiments/results
cargo bench --bench rampart -- --out experiments/results/raw.jsonl
python3 experiments/analyze.py
