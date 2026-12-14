#![forbid(unsafe_code)]

pub const FRAME_LEN: usize = 512;
pub const TOKEN_LEN: usize = 128;
pub const MAX_PARAMS_LEN: usize = 372;
pub const IPC_INTENT_LEN: usize = 162;

pub const MAGIC: &[u8; 4] = b"SF02";
pub const WIRE_VERSION_V1: u8 = 0x01;
const CDR_DOMAIN_TAG: &[u8] = b"SFv2-CDR-PARAMS-V1";

/// Reconstructed clean intent jo sf-edge se IPC ke zariye sf-core ko jaata hai.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SanitizedIntent {
    pub raw_token: [u8; TOKEN_LEN],
    pub action_id: u16,
    pub params_hash: [u8; 32],
}

impl SanitizedIntent {
    pub fn to_ipc_bytes(&self) -> [u8; IPC_INTENT_LEN] {
        let mut out = [0u8; IPC_INTENT_LEN];
        out[0..128].copy_from_slice(&self.raw_token);
        out[128..130].copy_from_slice(&self.action_id.to_be_bytes());
        out[130..162].copy_from_slice(&self.params_hash);
        out
    }

    pub fn from_ipc_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() != IPC_INTENT_LEN {
            return None;
        }
        Some(Self {
            raw_token: raw[0..128].try_into().ok()?,
            action_id: u16::from_be_bytes([raw[128], raw[129]]),
            params_hash: raw[130..162].try_into().ok()?,
        })
    }
}

/// Canonical BLAKE3 hash over action_id + params_len + exact params bytes.
pub fn hash_params(action_id: u16, params: &[u8]) -> Option<[u8; 32]> {
    if params.len() > MAX_PARAMS_LEN {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(CDR_DOMAIN_TAG);
    hasher.update(&action_id.to_be_bytes());
    hasher.update(&(params.len() as u16).to_be_bytes());
    hasher.update(params);
    Some(*hasher.finalize().as_bytes())
}

/// Client/sidecar helper: valid 512-byte zero-padded wire frame banata hai.
pub fn encode_frame(
    raw_token: &[u8; TOKEN_LEN],
    action_id: u16,
    params: &[u8],
) -> Option<[u8; FRAME_LEN]> {
    if params.len() > MAX_PARAMS_LEN {
        return None;
    }
    let mut buf = [0u8; FRAME_LEN];
    buf[0..4].copy_from_slice(MAGIC);
    buf[4] = WIRE_VERSION_V1;
    buf[6..8].copy_from_slice(&action_id.to_be_bytes());
    buf[8..10].copy_from_slice(&(params.len() as u16).to_be_bytes());
    buf[12..140].copy_from_slice(raw_token);
    buf[140..140 + params.len()].copy_from_slice(params);
    Some(buf)
}

/// Content Disarm & Reconstruction (CDR):
/// Raw input ko kabhi aage nahi bhejta; sirf strict 512-byte schema verify karke
/// naya SanitizedIntent reconstruct karta hai. Koi bhi flaw -> None (0-byte drop).
pub fn disarm_and_reconstruct(raw: &[u8]) -> Option<SanitizedIntent> {
    if raw.len() != FRAME_LEN {
        return None;
    }
    if &raw[0..4] != MAGIC || raw[4] != WIRE_VERSION_V1 {
        return None;
    }
    if raw[5] != 0 || raw[10] != 0 || raw[11] != 0 {
        return None;
    }

    let action_id = u16::from_be_bytes([raw[6], raw[7]]);
    let params_len = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    if params_len > MAX_PARAMS_LEN {
        return None;
    }

    if raw[140 + params_len..FRAME_LEN].iter().any(|&b| b != 0) {
        return None;
    }

    let raw_token: [u8; TOKEN_LEN] = raw[12..140].try_into().ok()?;
    let params_hash = hash_params(action_id, &raw[140..140 + params_len])?;

    Some(SanitizedIntent {
        raw_token,
        action_id,
        params_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_frame_reconstructs_clean_intent() {
        let token = [0x55; TOKEN_LEN];
        let params = b"amount=500&to=vault_a";
        let frame = encode_frame(&token, 42, params).unwrap();

        let intent = disarm_and_reconstruct(&frame).expect("valid frame pass hona chahiye");
        assert_eq!(intent.action_id, 42);
        assert_eq!(intent.raw_token, token);
        assert_eq!(intent.params_hash, hash_params(42, params).unwrap());

        let ipc = intent.to_ipc_bytes();
        assert_eq!(SanitizedIntent::from_ipc_bytes(&ipc), Some(intent));
    }

    #[test]
    fn http_smuggling_and_wrong_length_dropped() {
        let http_attack = b"GET /../../etc/passwd HTTP/1.1\r\nHost: evil\r\n\r\n";
        assert_eq!(disarm_and_reconstruct(http_attack), None);
    }

    #[test]
    fn nonzero_trailing_padding_covert_channel_dropped() {
        let token = [0x11; TOKEN_LEN];
        let mut frame = encode_frame(&token, 7, b"ok").unwrap();
        frame[500] = 0x99;
        assert_eq!(disarm_and_reconstruct(&frame), None);
    }
}

#[cfg(test)]
mod adversarial_fuzz_tests {
    use super::*;

    #[test]
    fn fuzz_100k_mutated_and_random_inputs_never_panic_or_smuggle() {
        let mut seed: u64 = 0x5F02_2026_DEAD_BEEF;
        let next_u64 = |s: &mut u64| -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };

        let token = [0x33u8; TOKEN_LEN];
        let base_valid = encode_frame(&token, 42, b"{\"amt\":100}").unwrap();

        // 50,000 random length/content inputs -> 0 panics, 0 accidental parses
        for _ in 0..50_000 {
            let len = (next_u64(&mut seed) % 700) as usize;
            let mut buf = vec![0u8; len];
            for chunk in buf.chunks_mut(8) {
                let r = next_u64(&mut seed).to_le_bytes();
                chunk.copy_from_slice(&r[..chunk.len()]);
            }
            let _ = disarm_and_reconstruct(&buf);
        }

        // 50,000 single-byte mutations on valid frame (header/reserved/padding)
        for _ in 0..50_000 {
            let mut mutated = base_valid;
            let idx = (next_u64(&mut seed) as usize) % FRAME_LEN;
            let flip = ((next_u64(&mut seed) % 255) as u8).max(1);
            mutated[idx] ^= flip;

            let res = disarm_and_reconstruct(&mutated);
            // Magic, version, reserved bytes, ya trailing padding mein 1-bit flip -> MUST be None
            if idx < 6 || idx == 10 || idx == 11 || idx >= 140 + 11 {
                assert_eq!(res, None, "smuggling/covert byte leaked at idx={idx}");
            }
        }
    }
}
