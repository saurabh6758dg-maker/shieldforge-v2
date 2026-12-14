#!/usr/bin/env bash
set -euo pipefail

echo "=== 1. Building Release Workspace ==="
cargo build --workspace --release

echo "=== 2. Running All Unit & 100K Adversarial Fuzz Tests ==="
cargo test --workspace --release

echo "=== 3. Running Plane A (Offline Vault + Witness) Verification ==="
./target/release/shieldforge vault-demo

echo "=== 4. Running Plane B (Live PrivSep PQC Gateway) Smoke Check ==="
./target/release/shieldforge up --demo-seconds 1

echo "=== 5. Generating Deterministic SHA-256 Binary Manifest ==="
sha256sum target/release/shieldforge target/release/sf-core target/release/sf-edge target/release/sf-sidecar

echo "ALL SHIELDFORGE v2 VERIFICATION CHECKS PASSED!"
