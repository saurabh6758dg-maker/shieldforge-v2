# SHIELDFORGE v2 Threat Model

## 1. Security Goals & Proven Invariants
SHIELDFORGE v2 splits defense into two isolated planes:
- **Plane B (`shieldforge-gateway` — Online Frontline):** Stops autonomous AI probing, parser smuggling (`NemesIIS`/`PHP2Shell` classes), stolen token replay, and memory over-reads (`IIS2Bleed` class).
- **Plane A (`sf-vault` + `sf-witness` — Offline Root Vault):** Protects root secrets and model weights with information-theoretic One-Time Pads, `M-of-N` Shamir quorum, monotonic pad counters, and auto-cancel time-locks.

### Machine-Checked Invariants (11 Kani Harnesses, 0 Failures)
1. **No Double Execution (`sf-cap`):** A capability token `token_id` can transition to `AllowExecute` at most once.
2. **Atomic Burn-on-Tamper (`sf-cap`):** Any parameter or action mismatch against a valid-MAC token permanently burns the token before execution.
3. **Canary Dominance (`sf-cap`):** Touching a canary capability permanently freezes the entire `subject_hash`.
4. **Bounded Same-Hash Retry (`sf-cap`):** Network retries succeed (`AllowCached`) only within the 5-second window with identical `(token_id, action_id, params_hash)`.
5. **Monotonic Clock & Bounded RAM Eviction (`sf-cap`):** Capacity saturation evicts only expired records (`now > expires_at`), fails closed otherwise, and blocks NTP rollback replay.
6. **Ratchet Nonce Monotonicity (`sf-pqc`):** Symmetric ratchet counters never wrap at `u64::MAX` and never reuse nonces.
7. **Zero OTP Pad Reuse (`sf-vault`):** Pad offsets advance monotonically before XOR/MAC derivation and persist atomically via `flock` + `fsync`.
8. **Threshold Reconstruction (`sf-vault`):** `M-of-N` Shamir reconstruction over `GF(2^8)` recovers exact secrets while `< M` shares fail closed.
9. **Information-Theoretic Integrity (`sf-vault`):** Wegman-Carter `GF(2^128)` MAC rejects any tampered ciphertext or tag.
10. **Auto-Cancel Governance (`sf-witness`):** Time-locked proposals never execute early, never auto-approve after expiry, and require explicit second confirmation.
11. **Anti-Equivocation (`sf-witness`):** Split-view witness tree heads at equal log size produce cryptographic fraud proofs.

## 2. Explicit Out-of-Scope Boundaries
- **Physical Coercion & Compromised Endpoints:** If an authorized human operator's unlocked workstation is screen-captured or coerced, gateway tokens minted by that operator remain valid for their single bound action.
- **Upstream Business-Logic Flaws:** The gateway enforces capability binding and schema reconstruction, not application-specific business rules inside the backend.
- **Volumetric Fiber-Saturation DDoS:** Software edge drop prevents CPU/memory exhaustion on the host, while multi-terabit upstream link saturation requires ISP/anycast capacity.
- **Silicon Fabrication Backdoors:** Mitigated via heterogeneous `M-of-N` guardians and reproducible builds, not eliminated at the foundry physics layer.
