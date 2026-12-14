# SHIELDFORGE v2

Minimal, formally verified **2-Plane Post-Quantum & Anti-AI Security System** in Rust:
- **Plane B (`shieldforge` / `sf-core` / `sf-edge` / `sf-sidecar` / `sf-pqc` / `sf-cap` / `sf-wire`):** PrivSep + 512-byte binary CDR + `ML-KEM-1024 + X25519` symmetric ratchet + 1-chance burn capability tokens + `mlock`/`MADV_DONTDUMP`.
- **Plane A (`sf-vault` + `sf-witness`):** Dual-entropy One-Time Pad + Wegman-Carter `GF(2^128)` MAC + Shamir `M-of-N` + atomic monotonic counter + Merkle transparency log + auto-cancel time-lock governance.

## Quick Start (1-Minute Verification)

Run all unit tests, 100k adversarial fuzz tests, and live Plane A + Plane B demos:

    ./verify-all.sh

Start Plane B gateway in front of any local HTTP/JSON backend:

    ./target/release/shieldforge up --upstream 127.0.0.1:8081

Run Plane A offline vault + witness demo:

    ./target/release/shieldforge vault-demo
