#!/usr/bin/env bash
# Run the same quality gate as CI: formatting, lints, tests, generated-doc checks.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-$(command -v python3 || command -v python)}
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
if command -v cargo-nextest >/dev/null 2>&1; then
  cargo nextest run --workspace
else
  cargo test --workspace
fi
"$PY" scripts/sync_spec.py --check
"$PY" scripts/readme_table.py --check
