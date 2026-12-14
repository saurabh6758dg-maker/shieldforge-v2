#![forbid(unsafe_code)]

use subtle::ConstantTimeEq;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const WITNESS_SIGN_TAG: &[u8] = b"SFv2-PQ-MERKLE-WITNESS-HEAD-V1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub siblings: Vec<([u8; 32], bool)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedTreeHead {
    pub witness_id: [u8; 16],
    pub log_size: u64,
    pub root_hash: [u8; 32],
    pub auth_tag: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EquivocationFraudProof {
    pub witness_id: [u8; 16],
    pub log_size: u64,
    pub root_a: [u8; 32],
    pub root_b: [u8; 32],
}

pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[LEAF_PREFIX]);
    h.update(data);
    *h.finalize().as_bytes()
}

pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[NODE_PREFIX]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Append-only Post-Quantum Hash-Based Merkle Transparency Log.
#[derive(Default)]
pub struct TransparencyLog {
    leaves: Vec<[u8; 32]>,
}

impl TransparencyLog {
    pub fn append(&mut self, entry: &[u8]) -> usize {
        let idx = self.leaves.len();
        self.leaves.push(hash_leaf(entry));
        idx
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn root(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return [0u8; 32];
        }
        let mut level = self.leaves.clone();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                if pair.len() == 2 {
                    next.push(hash_node(&pair[0], &pair[1]));
                } else {
                    next.push(hash_node(&pair[0], &pair[0]));
                }
            }
            level = next;
        }
        level[0]
    }

    pub fn inclusion_proof(&self, index: usize) -> Option<MerkleProof> {
        if index >= self.leaves.len() {
            return None;
        }
        let mut siblings = Vec::new();
        let mut level = self.leaves.clone();
        let mut idx = index;

        while level.len() > 1 {
            if idx % 2 == 0 {
                let sib = if idx + 1 < level.len() {
                    level[idx + 1]
                } else {
                    level[idx]
                };
                siblings.push((sib, true));
            } else {
                siblings.push((level[idx - 1], false));
            }

            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                if pair.len() == 2 {
                    next.push(hash_node(&pair[0], &pair[1]));
                } else {
                    next.push(hash_node(&pair[0], &pair[0]));
                }
            }
            level = next;
            idx /= 2;
        }

        Some(MerkleProof {
            leaf_index: index,
            total_leaves: self.leaves.len(),
            siblings,
        })
    }

    pub fn verify_inclusion(root: &[u8; 32], entry: &[u8], proof: &MerkleProof) -> bool {
        if proof.leaf_index >= proof.total_leaves {
            return false;
        }
        let mut cur = hash_leaf(entry);
        for &(sib, is_right) in &proof.siblings {
            cur = if is_right {
                hash_node(&cur, &sib)
            } else {
                hash_node(&sib, &cur)
            };
        }
        bool::from(cur.ct_eq(root))
    }

    pub fn sign_head(&self, witness_id: [u8; 16], witness_key: &[u8; 32]) -> SignedTreeHead {
        let log_size = self.leaves.len() as u64;
        let root_hash = self.root();
        let mut h = blake3::Hasher::new_keyed(witness_key);
        h.update(WITNESS_SIGN_TAG);
        h.update(&witness_id);
        h.update(&log_size.to_be_bytes());
        h.update(&root_hash);
        SignedTreeHead {
            witness_id,
            log_size,
            root_hash,
            auth_tag: *h.finalize().as_bytes(),
        }
    }
}

/// Anti-Equivocation Fraud Detector.
pub fn detect_equivocation(
    a: &SignedTreeHead,
    b: &SignedTreeHead,
) -> Option<EquivocationFraudProof> {
    if a.witness_id == b.witness_id && a.log_size == b.log_size && a.root_hash != b.root_hash {
        Some(EquivocationFraudProof {
            witness_id: a.witness_id,
            log_size: a.log_size,
            root_a: a.root_hash,
            root_b: b.root_hash,
        })
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalState {
    Pending,
    Executed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovError {
    NotPending,
    UnauthorizedGuardian,
    DuplicateApproval,
    ThresholdNotMet,
    TimeLockActive,
    SecondConfirmationRequired,
    AutoCancelledExpired,
    InvalidWindow,
}

/// Auto-Cancel (Zero Auto-Approve) Hardware Time-Lock Governance State Machine.
pub struct GovernanceProposal {
    pub action_hash: [u8; 32],
    pub threshold: u8,
    pub guardians: Vec<[u8; 16]>,
    pub approvals: Vec<[u8; 16]>,
    pub unlock_at: u64,
    pub expire_at: u64,
    pub second_confirmed: bool,
    pub state: ProposalState,
}

impl GovernanceProposal {
    pub fn new(
        action_hash: [u8; 32],
        threshold: u8,
        guardians: Vec<[u8; 16]>,
        unlock_at: u64,
        expire_at: u64,
    ) -> Result<Self, GovError> {
        if threshold == 0 || (threshold as usize) > guardians.len() || unlock_at > expire_at {
            return Err(GovError::InvalidWindow);
        }
        Ok(Self {
            action_hash,
            threshold,
            guardians,
            approvals: Vec::new(),
            unlock_at,
            expire_at,
            second_confirmed: false,
            state: ProposalState::Pending,
        })
    }

    pub fn approve(&mut self, guardian: [u8; 16], now: u64) -> Result<(), GovError> {
        if self.state != ProposalState::Pending {
            return Err(GovError::NotPending);
        }
        if now > self.expire_at {
            self.state = ProposalState::Cancelled;
            return Err(GovError::AutoCancelledExpired);
        }
        if !self.guardians.contains(&guardian) {
            return Err(GovError::UnauthorizedGuardian);
        }
        if self.approvals.contains(&guardian) {
            return Err(GovError::DuplicateApproval);
        }
        self.approvals.push(guardian);
        Ok(())
    }

    pub fn confirm_second_stage(&mut self, guardian: [u8; 16], now: u64) -> Result<(), GovError> {
        if self.state != ProposalState::Pending {
            return Err(GovError::NotPending);
        }
        if now > self.expire_at {
            self.state = ProposalState::Cancelled;
            return Err(GovError::AutoCancelledExpired);
        }
        if !self.guardians.contains(&guardian) {
            return Err(GovError::UnauthorizedGuardian);
        }
        if self.approvals.len() < self.threshold as usize {
            return Err(GovError::ThresholdNotMet);
        }
        if now < self.unlock_at {
            return Err(GovError::TimeLockActive);
        }
        self.second_confirmed = true;
        Ok(())
    }

    pub fn try_execute(&mut self, now: u64) -> Result<(), GovError> {
        if self.state != ProposalState::Pending {
            return Err(GovError::NotPending);
        }
        if now > self.expire_at {
            self.state = ProposalState::Cancelled;
            return Err(GovError::AutoCancelledExpired);
        }
        if self.approvals.len() < self.threshold as usize {
            return Err(GovError::ThresholdNotMet);
        }
        if now < self.unlock_at {
            return Err(GovError::TimeLockActive);
        }
        if !self.second_confirmed {
            return Err(GovError::SecondConfirmationRequired);
        }
        self.state = ProposalState::Executed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_transparency_log_and_anti_equivocation_work() {
        let mut log_a = TransparencyLog::default();
        log_a.append(b"vault_init:2-of-3");
        let idx = log_a.append(b"unlock_proposal:0x99");
        log_a.append(b"second_confirm:guardian_2");

        let root = log_a.root();
        let proof = log_a.inclusion_proof(idx).unwrap();
        assert!(TransparencyLog::verify_inclusion(
            &root,
            b"unlock_proposal:0x99",
            &proof
        ));
        assert!(!TransparencyLog::verify_inclusion(
            &root,
            b"tampered_entry",
            &proof
        ));

        let mut log_b = TransparencyLog::default();
        log_b.append(b"vault_init:2-of-3");
        log_b.append(b"evil_backdoor_proposal");
        log_b.append(b"second_confirm:guardian_2");

        let head_a = log_a.sign_head([1u8; 16], &[0x55; 32]);
        let head_b = log_b.sign_head([1u8; 16], &[0x55; 32]);
        let fraud = detect_equivocation(&head_a, &head_b).expect("must detect split-view");
        assert_eq!(fraud.log_size, 3);
    }

    #[test]
    fn timelock_governance_enforces_second_confirm_and_auto_cancels() {
        let g1 = [1u8; 16];
        let g2 = [2u8; 16];
        let g3 = [3u8; 16];

        let mut p1 =
            GovernanceProposal::new([0xAA; 32], 2, vec![g1, g2, g3], 1_000, 2_000).unwrap();
        p1.approve(g1, 500).unwrap();
        p1.approve(g2, 600).unwrap();
        assert_eq!(p1.try_execute(800), Err(GovError::TimeLockActive));
        assert_eq!(p1.try_execute(1_500), Err(GovError::SecondConfirmationRequired));
        assert_eq!(p1.try_execute(2_001), Err(GovError::AutoCancelledExpired));
        assert_eq!(p1.state, ProposalState::Cancelled);

        let mut p2 =
            GovernanceProposal::new([0xBB; 32], 2, vec![g1, g2, g3], 1_000, 2_000).unwrap();
        p2.approve(g1, 500).unwrap();
        p2.approve(g3, 700).unwrap();
        p2.confirm_second_stage(g2, 1_200).unwrap();
        p2.try_execute(1_201).unwrap();
        assert_eq!(p2.state, ProposalState::Executed);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Proof I10: Governance never executes early, never auto-approves on expiry, and requires 2nd confirm.
    #[kani::proof]
    fn prove_timelock_never_auto_approves_and_requires_second_confirm() {
        let unlock_at: u64 = kani::any();
        let expire_at: u64 = kani::any();
        kani::assume(unlock_at <= expire_at);

        let t_exec: u64 = kani::any();
        let second_confirmed: bool = kani::any();
        let approvals_count: usize = kani::any();
        kani::assume(approvals_count <= 3);

        let mut p = GovernanceProposal {
            action_hash: [1u8; 32],
            threshold: 2,
            guardians: vec![[1u8; 16], [2u8; 16], [3u8; 16]],
            approvals: match approvals_count {
                0 => vec![],
                1 => vec![[1u8; 16]],
                2 => vec![[1u8; 16], [2u8; 16]],
                _ => vec![[1u8; 16], [2u8; 16], [3u8; 16]],
            },
            unlock_at,
            expire_at,
            second_confirmed,
            state: ProposalState::Pending,
        };

        let res = p.try_execute(t_exec);
        if res.is_ok() {
            assert_eq!(p.state, ProposalState::Executed);
            assert!(t_exec >= unlock_at);
            assert!(t_exec <= expire_at);
            assert!(second_confirmed);
            assert!(approvals_count >= 2);
        } else if t_exec > expire_at {
            assert_eq!(p.state, ProposalState::Cancelled);
        }
    }

    /// Proof I11: Same witness + same log_size with distinct roots always triggers fraud proof.
    #[kani::proof]
    fn prove_anti_equivocation_detects_split_view() {
        let witness_id: [u8; 16] = kani::any();
        let log_size: u64 = kani::any();
        let root_a: [u8; 32] = kani::any();
        let root_b: [u8; 32] = kani::any();
        kani::assume(root_a != root_b);

        let h1 = SignedTreeHead {
            witness_id,
            log_size,
            root_hash: root_a,
            auth_tag: [0u8; 32],
        };
        let h2 = SignedTreeHead {
            witness_id,
            log_size,
            root_hash: root_b,
            auth_tag: [0u8; 32],
        };

        let fp = detect_equivocation(&h1, &h2).unwrap();
        assert_eq!(fp.witness_id, witness_id);
        assert_eq!(fp.log_size, log_size);
    }
}
