#![forbid(unsafe_code)]

#[cfg(not(kani))]
pub mod wal;

use std::collections::{HashMap, HashSet};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const TOKEN_LEN: usize = 128;
pub const VERSION_V1: u8 = 0x01;
pub const FLAG_SINGLE_USE: u8 = 0b0000_0001;
pub const FLAG_CANARY: u8 = 0b0000_0010;
pub const DEFAULT_RETRY_WINDOW_SECS: u64 = 5;
pub const DEFAULT_MAX_BURN_ENTRIES: usize = 100_000;
const DOMAIN_TAG: &[u8] = b"SFv2-CAP-TOKEN-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayOutcome {
    AllowExecute,
    AllowCached,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapToken {
    pub version: u8,
    pub flags: u8,
    pub action_id: u16,
    pub token_id: [u8; 16],
    pub subject_hash: [u8; 16],
    pub params_hash: [u8; 32],
    pub expires_at: u64,
    pub reserved: [u8; 20],
    pub mac: [u8; 32],
}

impl CapToken {
    pub fn encode_body(&self) -> [u8; 96] {
        let mut buf = [0u8; 96];
        buf[0] = self.version;
        buf[1] = self.flags;
        buf[2..4].copy_from_slice(&self.action_id.to_be_bytes());
        buf[4..20].copy_from_slice(&self.token_id);
        buf[20..36].copy_from_slice(&self.subject_hash);
        buf[36..68].copy_from_slice(&self.params_hash);
        buf[68..76].copy_from_slice(&self.expires_at.to_be_bytes());
        buf[76..96].copy_from_slice(&self.reserved);
        buf
    }

    pub fn encode(&self) -> [u8; TOKEN_LEN] {
        let mut out = [0u8; TOKEN_LEN];
        out[..96].copy_from_slice(&self.encode_body());
        out[96..128].copy_from_slice(&self.mac);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() != TOKEN_LEN || raw[0] != VERSION_V1 {
            return None;
        }
        if (raw[1] & !(FLAG_SINGLE_USE | FLAG_CANARY)) != 0 {
            return None;
        }
        let reserved: [u8; 20] = raw[76..96].try_into().ok()?;
        if reserved != [0u8; 20] {
            return None;
        }
        Some(Self {
            version: raw[0],
            flags: raw[1],
            action_id: u16::from_be_bytes([raw[2], raw[3]]),
            token_id: raw[4..20].try_into().ok()?,
            subject_hash: raw[20..36].try_into().ok()?,
            params_hash: raw[36..68].try_into().ok()?,
            expires_at: u64::from_be_bytes(raw[68..76].try_into().ok()?),
            reserved,
            mac: raw[96..128].try_into().ok()?,
        })
    }
}

pub trait SecretKey {
    fn as_key_bytes(&self) -> &[u8; 32];
    fn prev_key_bytes(&self) -> Option<&[u8; 32]> {
        None
    }
}

impl SecretKey for Zeroizing<[u8; 32]> {
    fn as_key_bytes(&self) -> &[u8; 32] {
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurnRecord {
    pub action_id: u16,
    pub params_hash: [u8; 32],
    pub burned_at: u64,
    pub expires_at: u64,
    pub was_allowed: bool,
}

pub trait BurnLedger {
    fn get(&self, id: &[u8; 16]) -> Option<BurnRecord>;
    /// Sirf naya ID insert karta hai; capacity full hone par sirf expired entries
    /// (now_secs > rec.expires_at) evict karta hai, warna fail-closed false deta hai.
    fn insert_new(&mut self, id: [u8; 16], record: BurnRecord, now_secs: u64) -> bool;
}

pub trait SubjectSet {
    fn contains(&self, id: &[u8; 16]) -> bool;
    fn insert_once(&mut self, id: [u8; 16]) -> bool;
}

/// Production bounded RAM ledger with safe expired-only TTL eviction.
pub struct BoundedHashBurnLedger {
    inner: HashMap<[u8; 16], BurnRecord>,
    max_entries: usize,
    last_gc_secs: u64,
}

impl BoundedHashBurnLedger {
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: HashMap::new(),
            max_entries,
            last_gc_secs: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn evict_expired(&mut self, now_secs: u64) {
        self.inner.retain(|_, rec| now_secs <= rec.expires_at);
    }
}

impl Default for BoundedHashBurnLedger {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_BURN_ENTRIES)
    }
}

pub type HashBurnLedger = BoundedHashBurnLedger;

impl BurnLedger for BoundedHashBurnLedger {
    fn get(&self, id: &[u8; 16]) -> Option<BurnRecord> {
        self.inner.get(id).copied()
    }

    fn insert_new(&mut self, id: [u8; 16], record: BurnRecord, now_secs: u64) -> bool {
        if self.inner.contains_key(&id) {
            return false;
        }
        if self.inner.len() >= self.max_entries {
            if now_secs > self.last_gc_secs {
                self.evict_expired(now_secs);
                self.last_gc_secs = now_secs;
            }
            if self.inner.len() >= self.max_entries {
                return false; // Fail-closed: unexpired records kabhi evict nahi honge
            }
        }
        self.inner.insert(id, record);
        true
    }
}

#[derive(Default)]
pub struct HashSubjectSet {
    inner: HashSet<[u8; 16]>,
}

impl SubjectSet for HashSubjectSet {
    fn contains(&self, id: &[u8; 16]) -> bool {
        self.inner.contains(id)
    }

    fn insert_once(&mut self, id: [u8; 16]) -> bool {
        self.inner.insert(id)
    }
}

pub struct CapabilityCore<B: BurnLedger, S: SubjectSet, K: SecretKey = Zeroizing<[u8; 32]>> {
    mac_key: K,
    burned: B,
    frozen_subjects: S,
    retry_window_secs: u64,
    max_seen_now: u64,
}

impl<B: BurnLedger, S: SubjectSet> CapabilityCore<B, S, Zeroizing<[u8; 32]>> {
    pub fn new(mac_key: [u8; 32], burned: B, frozen_subjects: S, retry_window_secs: u64) -> Self {
        Self::with_key_store(
            Zeroizing::new(mac_key),
            burned,
            frozen_subjects,
            retry_window_secs,
        )
    }
}

impl<B: BurnLedger, S: SubjectSet, K: SecretKey> CapabilityCore<B, S, K> {
    pub fn with_key_store(
        mac_key: K,
        burned: B,
        frozen_subjects: S,
        retry_window_secs: u64,
    ) -> Self {
        Self {
            mac_key,
            burned,
            frozen_subjects,
            retry_window_secs,
            max_seen_now: 0,
        }
    }

    pub fn compute_mac(&self, body: &[u8; 96]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(self.mac_key.as_key_bytes());
        hasher.update(DOMAIN_TAG);
        hasher.update(body);
        *hasher.finalize().as_bytes()
    }

    pub fn mint(&self, mut token: CapToken) -> CapToken {
        token.version = VERSION_V1;
        token.flags |= FLAG_SINGLE_USE;
        token.reserved = [0u8; 20];
        let body = token.encode_body();
        token.mac = self.compute_mac(&body);
        token
    }

    pub fn authorize_raw(
        &mut self,
        raw_token: &[u8],
        req_action: u16,
        req_params_hash: [u8; 32],
        now_secs: u64,
    ) -> GatewayOutcome {
        let Some(token) = CapToken::decode(raw_token) else {
            return GatewayOutcome::Deny;
        };
        let body = token.encode_body();
        let expected_mac = self.compute_mac(&body);
        let cur_choice = expected_mac.ct_eq(&token.mac);
        let prev_choice = match self.mac_key.prev_key_bytes() {
            Some(prev) => {
                let mut h = blake3::Hasher::new_keyed(prev);
                h.update(DOMAIN_TAG);
                h.update(&body);
                let prev_mac = *h.finalize().as_bytes();
                prev_mac.ct_eq(&token.mac)
            }
            None => subtle::Choice::from(0u8),
        };
        let mac_valid = bool::from(cur_choice | prev_choice);
        self.decide_after_mac(&token, mac_valid, req_action, req_params_hash, now_secs)
    }

    pub fn decide_after_mac(
        &mut self,
        token: &CapToken,
        mac_valid: bool,
        req_action: u16,
        req_params_hash: [u8; 32],
        now_secs: u64,
    ) -> GatewayOutcome {
        // Monotonic clock floor: NTP rollback kabhi expired+evicted token ko zinda nahi kar sakta.
        if now_secs > self.max_seen_now {
            self.max_seen_now = now_secs;
        }
        let eff_now = self.max_seen_now;

        if !mac_valid {
            return GatewayOutcome::Deny;
        }
        if self.frozen_subjects.contains(&token.subject_hash) {
            return GatewayOutcome::Deny;
        }
        if (token.flags & FLAG_CANARY) != 0 {
            let _ = self.frozen_subjects.insert_once(token.subject_hash);
            let _ = self.burned.insert_new(
                token.token_id,
                BurnRecord {
                    action_id: req_action,
                    params_hash: req_params_hash,
                    burned_at: eff_now,
                    expires_at: token.expires_at,
                    was_allowed: false,
                },
                eff_now,
            );
            return GatewayOutcome::Deny;
        }
        if (token.flags & FLAG_SINGLE_USE) == 0 {
            return GatewayOutcome::Deny;
        }

        if let Some(rec) = self.burned.get(&token.token_id) {
            let within_window = eff_now >= rec.burned_at
                && (eff_now - rec.burned_at) <= self.retry_window_secs
                && eff_now <= token.expires_at;
            let same_request = rec.was_allowed
                && rec.action_id == req_action
                && bool::from(rec.params_hash.ct_eq(&req_params_hash));

            return if within_window && same_request {
                GatewayOutcome::AllowCached
            } else {
                GatewayOutcome::Deny
            };
        }

        let valid = eff_now <= token.expires_at
            && token.action_id == req_action
            && bool::from(token.params_hash.ct_eq(&req_params_hash));

        let record = BurnRecord {
            action_id: req_action,
            params_hash: req_params_hash,
            burned_at: eff_now,
            expires_at: token.expires_at,
            was_allowed: valid,
        };

        if !self.burned.insert_new(token.token_id, record, eff_now) {
            return GatewayOutcome::Deny;
        }

        if valid {
            GatewayOutcome::AllowExecute
        } else {
            GatewayOutcome::Deny
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_core() -> CapabilityCore<HashBurnLedger, HashSubjectSet> {
        CapabilityCore::new(
            [0x42; 32],
            HashBurnLedger::default(),
            HashSubjectSet::default(),
            DEFAULT_RETRY_WINDOW_SECS,
        )
    }

    fn base_token(id: u8, subject: u8, action: u16, flags: u8) -> CapToken {
        CapToken {
            version: VERSION_V1,
            flags,
            action_id: action,
            token_id: [id; 16],
            subject_hash: [subject; 16],
            params_hash: [0xAA; 32],
            expires_at: 2_000,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        }
    }

    #[test]
    fn single_use_allows_once_and_same_hash_retry_returns_cached() {
        let mut core = test_core();
        let tok = core.mint(base_token(1, 7, 10, FLAG_SINGLE_USE)).encode();
        assert_eq!(core.authorize_raw(&tok, 10, [0xAA; 32], 1_000), GatewayOutcome::AllowExecute);
        assert_eq!(core.authorize_raw(&tok, 10, [0xAA; 32], 1_003), GatewayOutcome::AllowCached);
    }

    #[test]
    fn retry_after_window_expires_is_denied() {
        let mut core = test_core();
        let tok = core.mint(base_token(2, 7, 10, FLAG_SINGLE_USE)).encode();
        assert_eq!(core.authorize_raw(&tok, 10, [0xAA; 32], 1_000), GatewayOutcome::AllowExecute);
        assert_eq!(core.authorize_raw(&tok, 10, [0xAA; 32], 1_006), GatewayOutcome::Deny);
    }

    #[test]
    fn tamper_attempt_burns_valid_token_permanently() {
        let mut core = test_core();
        let tok = core.mint(base_token(3, 7, 10, FLAG_SINGLE_USE)).encode();
        assert_eq!(core.authorize_raw(&tok, 10, [0xBB; 32], 1_000), GatewayOutcome::Deny);
        assert_eq!(core.authorize_raw(&tok, 10, [0xAA; 32], 1_001), GatewayOutcome::Deny);
    }

    #[test]
    fn tamper_during_retry_window_is_denied() {
        let mut core = test_core();
        let tok = core.mint(base_token(4, 7, 10, FLAG_SINGLE_USE)).encode();
        assert_eq!(core.authorize_raw(&tok, 10, [0xAA; 32], 1_000), GatewayOutcome::AllowExecute);
        assert_eq!(core.authorize_raw(&tok, 10, [0xCC; 32], 1_002), GatewayOutcome::Deny);
    }

    #[test]
    fn canary_token_freezes_entire_subject() {
        let mut core = test_core();
        let canary = core.mint(base_token(5, 9, 99, FLAG_SINGLE_USE | FLAG_CANARY)).encode();
        let legit = core.mint(base_token(6, 9, 10, FLAG_SINGLE_USE)).encode();
        assert_eq!(core.authorize_raw(&canary, 99, [0xAA; 32], 1_000), GatewayOutcome::Deny);
        assert_eq!(core.authorize_raw(&legit, 10, [0xAA; 32], 1_001), GatewayOutcome::Deny);
    }

    #[test]
    fn bounded_ledger_evicts_expired_and_fails_closed_when_full() {
        let mut core = CapabilityCore::new(
            [0x42; 32],
            BoundedHashBurnLedger::new(1),
            HashSubjectSet::default(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let t1 = core.mint(base_token(10, 7, 10, FLAG_SINGLE_USE)).encode(); // expires_at = 2_000
        let mut t2_raw = base_token(11, 7, 10, FLAG_SINGLE_USE);
        t2_raw.expires_at = 5_000;
        let t2 = core.mint(t2_raw).encode();

        assert_eq!(core.authorize_raw(&t1, 10, [0xAA; 32], 1_000), GatewayOutcome::AllowExecute);
        // Ledger capacity = 1 aur t1 unexpired hai -> t2 MUST fail-closed (Deny)
        assert_eq!(core.authorize_raw(&t2, 10, [0xAA; 32], 1_500), GatewayOutcome::Deny);
        // Ab t=2_500 par t1 expire ho chuka -> evict hokar t2 allow hoga
        assert_eq!(core.authorize_raw(&t2, 10, [0xAA; 32], 2_500), GatewayOutcome::AllowExecute);
        // NTP clock rollback attack (t=1_001) par bhi evicted t1 replay MUST Deny
        assert_eq!(core.authorize_raw(&t1, 10, [0xAA; 32], 1_001), GatewayOutcome::Deny);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    struct BoundedLedger<const N: usize> {
        occupied: [bool; N],
        keys: [[u8; 16]; N],
        vals: [BurnRecord; N],
    }

    impl<const N: usize> BoundedLedger<N> {
        fn new() -> Self {
            Self {
                occupied: [false; N],
                keys: [[0u8; 16]; N],
                vals: [BurnRecord {
                    action_id: 0,
                    params_hash: [0u8; 32],
                    burned_at: 0,
                    expires_at: 0,
                    was_allowed: false,
                }; N],
            }
        }
    }

    impl<const N: usize> BurnLedger for BoundedLedger<N> {
        fn get(&self, id: &[u8; 16]) -> Option<BurnRecord> {
            for i in 0..N {
                if self.occupied[i] && self.keys[i] == *id {
                    return Some(self.vals[i]);
                }
            }
            None
        }

        fn insert_new(&mut self, id: [u8; 16], record: BurnRecord, now_secs: u64) -> bool {
            if self.get(&id).is_some() {
                return false;
            }
            for i in 0..N {
                if !self.occupied[i] || now_secs > self.vals[i].expires_at {
                    self.occupied[i] = true;
                    self.keys[i] = id;
                    self.vals[i] = record;
                    return true;
                }
            }
            false
        }
    }

    struct BoundedSubjectSet<const N: usize> {
        items: [[u8; 16]; N],
        len: usize,
    }

    impl<const N: usize> BoundedSubjectSet<N> {
        fn new() -> Self {
            Self {
                items: [[0u8; 16]; N],
                len: 0,
            }
        }
    }

    impl<const N: usize> SubjectSet for BoundedSubjectSet<N> {
        fn contains(&self, id: &[u8; 16]) -> bool {
            for i in 0..N {
                if i < self.len && self.items[i] == *id {
                    return true;
                }
            }
            false
        }

        fn insert_once(&mut self, id: [u8; 16]) -> bool {
            if self.contains(&id) || self.len >= N {
                return false;
            }
            self.items[self.len] = id;
            self.len += 1;
            true
        }
    }

    #[kani::proof]
    fn prove_no_double_execution() {
        let mut core = CapabilityCore::new(
            [1u8; 32],
            BoundedLedger::<4>::new(),
            BoundedSubjectSet::<4>::new(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let token = CapToken {
            version: VERSION_V1,
            flags: kani::any(),
            action_id: kani::any(),
            token_id: kani::any(),
            subject_hash: kani::any(),
            params_hash: kani::any(),
            expires_at: kani::any(),
            reserved: [0u8; 20],
            mac: [0u8; 32],
        };
        let mac_ok: bool = kani::any();
        let r1 = core.decide_after_mac(&token, mac_ok, kani::any(), kani::any(), kani::any());
        let r2 = core.decide_after_mac(&token, mac_ok, kani::any(), kani::any(), kani::any());
        assert!(!(r1 == GatewayOutcome::AllowExecute && r2 == GatewayOutcome::AllowExecute));
    }

    #[kani::proof]
    fn prove_tamper_burns_token_permanently() {
        let mut core = CapabilityCore::new(
            [1u8; 32],
            BoundedLedger::<4>::new(),
            BoundedSubjectSet::<4>::new(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let token = CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: kani::any(),
            subject_hash: kani::any(),
            params_hash: kani::any(),
            expires_at: 5_000,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        };
        let wrong_action: u16 = kani::any();
        kani::assume(wrong_action != 10);

        assert_eq!(core.decide_after_mac(&token, true, wrong_action, token.params_hash, 1_000), GatewayOutcome::Deny);
        assert_eq!(core.decide_after_mac(&token, true, 10, token.params_hash, 1_001), GatewayOutcome::Deny);
    }

    #[kani::proof]
    fn prove_canary_freezes_subject() {
        let mut core = CapabilityCore::new(
            [1u8; 32],
            BoundedLedger::<4>::new(),
            BoundedSubjectSet::<4>::new(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let subject: [u8; 16] = kani::any();
        let canary = CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE | FLAG_CANARY,
            action_id: 99,
            token_id: [1u8; 16],
            subject_hash: subject,
            params_hash: [0u8; 32],
            expires_at: 5_000,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        };
        let fresh_legit = CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [2u8; 16],
            subject_hash: subject,
            params_hash: [7u8; 32],
            expires_at: 5_000,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        };

        assert_eq!(core.decide_after_mac(&canary, true, 99, [0u8; 32], 1_000), GatewayOutcome::Deny);
        assert_eq!(core.decide_after_mac(&fresh_legit, true, 10, [7u8; 32], 1_001), GatewayOutcome::Deny);
    }

    #[kani::proof]
    fn prove_retry_requires_exact_params_and_window() {
        let mut core = CapabilityCore::new(
            [1u8; 32],
            BoundedLedger::<4>::new(),
            BoundedSubjectSet::<4>::new(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let token = CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [9u8; 16],
            subject_hash: [8u8; 16],
            params_hash: [5u8; 32],
            expires_at: 5_000,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        };

        assert_eq!(core.decide_after_mac(&token, true, 10, [5u8; 32], 1_000), GatewayOutcome::AllowExecute);
        let t2: u64 = kani::any();
        kani::assume(t2 > 1_005);
        assert_eq!(core.decide_after_mac(&token, true, 10, [5u8; 32], t2), GatewayOutcome::Deny);
    }

    /// Proof I5: Bounded RAM eviction + NTP clock rollback kabhi evicted token replay nahi hone deta.
    #[kani::proof]
    fn prove_eviction_and_clock_rollback_never_allow_replay() {
        let mut core = CapabilityCore::new(
            [1u8; 32],
            BoundedLedger::<1>::new(),
            BoundedSubjectSet::<2>::new(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let t1 = CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [1u8; 16],
            subject_hash: [7u8; 16],
            params_hash: [5u8; 32],
            expires_at: 2_000,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        };
        let t2 = CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [2u8; 16],
            subject_hash: [7u8; 16],
            params_hash: [5u8; 32],
            expires_at: 5_000,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        };

        assert_eq!(core.decide_after_mac(&t1, true, 10, [5u8; 32], 1_000), GatewayOutcome::AllowExecute);
        // t=2_500 par t1 expire hokar evict hota hai aur t2 slot 0 le leta hai
        assert_eq!(core.decide_after_mac(&t2, true, 10, [5u8; 32], 2_500), GatewayOutcome::AllowExecute);
        // Ab koi bhi clock timestamp (chahe NTP rollback karke 1_001 kar de) t1 ko Allow nahi kar sakta
        let arbitrary_now: u64 = kani::any();
        assert_eq!(core.decide_after_mac(&t1, true, 10, [5u8; 32], arbitrary_now), GatewayOutcome::Deny);
    }
}

#[cfg(test)]
mod key_rotation_tests {
    use super::*;

    #[test]
    fn key_rotation_accepts_previous_key_token_and_rejects_unknown_key() {
        struct DualKey {
            current: [u8; 32],
            prev: [u8; 32],
        }
        impl SecretKey for DualKey {
            fn as_key_bytes(&self) -> &[u8; 32] {
                &self.current
            }
            fn prev_key_bytes(&self) -> Option<&[u8; 32]> {
                Some(&self.prev)
            }
        }

        let old_issuer = CapabilityCore::new(
            [0x11; 32],
            HashBurnLedger::default(),
            HashSubjectSet::default(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let new_issuer = CapabilityCore::new(
            [0x22; 32],
            HashBurnLedger::default(),
            HashSubjectSet::default(),
            DEFAULT_RETRY_WINDOW_SECS,
        );
        let stranger_issuer = CapabilityCore::new(
            [0x99; 32],
            HashBurnLedger::default(),
            HashSubjectSet::default(),
            DEFAULT_RETRY_WINDOW_SECS,
        );

        let now = 1_700_000_000;
        let params_hash = [0x44; 32];
        let tok_old = old_issuer.mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [0x01; 16],
            subject_hash: [0x02; 16],
            params_hash,
            expires_at: now + 300,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        });
        let tok_new = new_issuer.mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [0x03; 16],
            subject_hash: [0x02; 16],
            params_hash,
            expires_at: now + 300,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        });
        let tok_stranger = stranger_issuer.mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [0x04; 16],
            subject_hash: [0x02; 16],
            params_hash,
            expires_at: now + 300,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        });

        fn raw_tok(t: &CapToken) -> Vec<u8> {
            let mut v = Vec::with_capacity(128);
            v.extend_from_slice(&t.encode_body());
            v.extend_from_slice(&t.mac);
            v
        }

        let mut verifier = CapabilityCore::with_key_store(
            DualKey {
                current: [0x22; 32],
                prev: [0x11; 32],
            },
            HashBurnLedger::default(),
            HashSubjectSet::default(),
            DEFAULT_RETRY_WINDOW_SECS,
        );

        assert_eq!(
            verifier.authorize_raw(&raw_tok(&tok_old), 10, params_hash, now),
            GatewayOutcome::AllowExecute
        );
        assert_eq!(
            verifier.authorize_raw(&raw_tok(&tok_new), 10, params_hash, now),
            GatewayOutcome::AllowExecute
        );
        assert_eq!(
            verifier.authorize_raw(&raw_tok(&tok_stranger), 10, params_hash, now),
            GatewayOutcome::Deny
        );
    }
}
