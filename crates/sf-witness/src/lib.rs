#![forbid(unsafe_code)]

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey,
    B32,
};
use subtle::ConstantTimeEq;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const WITNESS_SIGN_TAG: &[u8] = b"SFv2-PQ-MLDSA65-WITNESS-HEAD-V2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub siblings: Vec<([u8; 32], bool)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTreeHead {
    pub witness_id: [u8; 16],
    pub log_size: u64,
    pub root_hash: [u8; 32],
    pub signature_bytes: Vec<u8>,
}

impl SignedTreeHead {
    fn signing_digest(witness_id: &[u8; 16], log_size: u64, root_hash: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(WITNESS_SIGN_TAG);
        h.update(witness_id);
        h.update(&log_size.to_be_bytes());
        h.update(root_hash);
        *h.finalize().as_bytes()
    }

    pub fn verify(&self, vk: &VerifyingKey<MlDsa65>) -> bool {
        let Ok(sig) = Signature::<MlDsa65>::try_from(self.signature_bytes.as_slice()) else {
            return false;
        };
        let digest = Self::signing_digest(&self.witness_id, self.log_size, &self.root_hash);
        vk.verify(&digest, &sig).is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationFraudProof {
    pub witness_id: [u8; 16],
    pub log_size: u64,
    pub root_a: [u8; 32],
    pub root_b: [u8; 32],
}

pub struct WitnessSigner {
    pub witness_id: [u8; 16],
    signing_key: SigningKey<MlDsa65>,
    verifying_key: VerifyingKey<MlDsa65>,
}

impl WitnessSigner {
    pub fn generate(witness_id: [u8; 16]) -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS entropy unavailable");
        Self::from_seed(witness_id, &seed)
    }

    pub fn from_seed(witness_id: [u8; 16], seed: &[u8; 32]) -> Self {
        let b32: B32 = (*seed).into();
        let signing_key = SigningKey::<MlDsa65>::from_seed(&b32);
        Self {
            witness_id,
            signing_key: signing_key.clone(),
            verifying_key: signing_key.verifying_key().clone(),
        }
    }

    pub fn verifying_key(&self) -> &VerifyingKey<MlDsa65> {
        &self.verifying_key
    }

    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        self.verifying_key.encode().to_vec()
    }

    pub fn parse_verifying_key(bytes: &[u8]) -> Option<VerifyingKey<MlDsa65>> {
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).ok()?;
        Some(VerifyingKey::<MlDsa65>::decode(&enc))
    }

    pub fn sign_head(&self, log: &TransparencyLog) -> SignedTreeHead {
        let log_size = log.len() as u64;
        let root_hash = log.root();
        let digest = SignedTreeHead::signing_digest(&self.witness_id, log_size, &root_hash);
        let sig: Signature<MlDsa65> = self.signing_key.sign(&digest);
        SignedTreeHead {
            witness_id: self.witness_id,
            log_size,
            root_hash,
            signature_bytes: sig.encode().to_vec(),
        }
    }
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
}

pub fn detect_equivocation_verified(
    a: &SignedTreeHead,
    b: &SignedTreeHead,
    a_sig_valid: bool,
    b_sig_valid: bool,
) -> Option<EquivocationFraudProof> {
    if a_sig_valid
        && b_sig_valid
        && a.witness_id == b.witness_id
        && a.log_size == b.log_size
        && a.root_hash != b.root_hash
    {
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

pub fn detect_equivocation(
    a: &SignedTreeHead,
    b: &SignedTreeHead,
    vk: &VerifyingKey<MlDsa65>,
) -> Option<EquivocationFraudProof> {
    detect_equivocation_verified(a, b, a.verify(vk), b.verify(vk))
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
    fn merkle_transparency_log_and_mldsa65_anti_equivocation_work() {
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

        let signer = WitnessSigner::generate([1u8; 16]);
        let vk_bytes = signer.verifying_key_bytes();
        let vk = WitnessSigner::parse_verifying_key(&vk_bytes).unwrap();

        let head_a = signer.sign_head(&log_a);
        assert!(head_a.verify(&vk));

        let mut log_b = TransparencyLog::default();
        log_b.append(b"vault_init:2-of-3");
        log_b.append(b"evil_backdoor_proposal");
        log_b.append(b"second_confirm:guardian_2");
        let head_b = signer.sign_head(&log_b);
        assert!(head_b.verify(&vk));

        let fraud = detect_equivocation(&head_a, &head_b, &vk).expect("must detect split-view");
        assert_eq!(fraud.log_size, 3);

        let mut forged = head_b.clone();
        forged.signature_bytes[0] ^= 0xFF;
        assert!(!forged.verify(&vk));
        assert!(detect_equivocation(&head_a, &forged, &vk).is_none());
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

    #[kani::proof]
    fn prove_anti_equivocation_detects_split_view() {
        let witness_id: [u8; 16] = kani::any();
        let log_size: u64 = kani::any();
        let root_a: [u8; 32] = kani::any();
        let root_b: [u8; 32] = kani::any();
        let a_valid: bool = kani::any();
        let b_valid: bool = kani::any();
        kani::assume(root_a != root_b);

        let h1 = SignedTreeHead {
            witness_id,
            log_size,
            root_hash: root_a,
            signature_bytes: Vec::new(),
        };
        let h2 = SignedTreeHead {
            witness_id,
            log_size,
            root_hash: root_b,
            signature_bytes: Vec::new(),
        };

        let fp = detect_equivocation_verified(&h1, &h2, a_valid, b_valid);
        if a_valid && b_valid {
            let proof = fp.unwrap();
            assert_eq!(proof.witness_id, witness_id);
            assert_eq!(proof.log_size, log_size);
            assert_eq!(proof.root_a, root_a);
            assert_eq!(proof.root_b, root_b);
        } else {
            assert!(fp.is_none());
        }
    }
}
