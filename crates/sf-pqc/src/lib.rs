#![forbid(unsafe_code)]

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use libcrux_ml_kem::mlkem1024::{
    self, MlKem1024Ciphertext, MlKem1024KeyPair, MlKem1024PublicKey,
};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, Zeroizing};

pub const MLKEM1024_PK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const X25519_PK_LEN: usize = 32;
pub const AEAD_TAG_LEN: usize = 16;

const KDF_HYBRID_TAG: &[u8] = b"SFv2-HYBRID-MLKEM1024-X25519-V1";
const KDF_DIR_C2S: &[u8] = b"SFv2-DIR-CLIENT-TO-EDGE";
const KDF_DIR_S2C: &[u8] = b"SFv2-DIR-EDGE-TO-CLIENT";
const RATCHET_MSG_TAG: &[u8] = b"SFv2-RATCHET-MSG-KEY";
const RATCHET_NEXT_TAG: &[u8] = b"SFv2-RATCHET-NEXT-CHAIN";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcError {
    RngFailure,
    InvalidPublicKey,
    NonContributoryEcdh,
    CounterExhausted,
    CryptoFailure,
    InvalidLength,
}

fn fill_random<const N: usize>() -> Result<[u8; N], PqcError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| PqcError::RngFailure)?;
    Ok(buf)
}

/// Edge server ka ephemeral hybrid identity (ML-KEM-1024 + X25519).
pub struct ServerHandshakeState {
    kem_kp: MlKem1024KeyPair,
    x25519_sk: EphemeralSecret,
    x25519_pk: X25519PublicKey,
}

/// Public handshake bundle jo sf-edge client/sidecar ko bhejta hai.
#[derive(Clone)]
pub struct ServerHello {
    pub kem_pk: [u8; MLKEM1024_PK_LEN],
    pub x25519_pk: [u8; X25519_PK_LEN],
}

/// Client/sidecar ka encapsulated hybrid response.
#[derive(Clone)]
pub struct ClientHandshake {
    pub kem_ct: [u8; MLKEM1024_CT_LEN],
    pub x25519_pk: [u8; X25519_PK_LEN],
}

/// Single-direction symmetric ratchet (har frame par key aage badh kar purani key wipe hoti hai).
pub struct SymmetricRatchet {
    chain_key: Zeroizing<[u8; 32]>,
    counter: u64,
    direction_id: u8,
}

impl SymmetricRatchet {
    fn new(initial_chain: [u8; 32], direction_id: u8) -> Self {
        Self {
            chain_key: Zeroizing::new(initial_chain),
            counter: 0,
            direction_id,
        }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Deterministic state transition (Kani + production dono exact isi logic ko chalate hain).
    fn advance_counter_and_nonce(&mut self) -> Result<(u64, [u8; 12]), PqcError> {
        // Fail-closed: u64::MAX par wrap-around aur nonce reuse kabhi nahi hone denge.
        if self.counter == u64::MAX {
            return Err(PqcError::CounterExhausted);
        }
        let seq = self.counter;
        self.counter += 1;
        let mut nonce = [0u8; 12];
        nonce[0] = self.direction_id;
        nonce[4..12].copy_from_slice(&seq.to_be_bytes());
        Ok((seq, nonce))
    }

    fn next_message_key(&mut self) -> Result<(u64, [u8; 12], Zeroizing<[u8; 32]>), PqcError> {
        let (seq, nonce) = self.advance_counter_and_nonce()?;

        let mut msg_hasher = blake3::Hasher::new_keyed(&self.chain_key);
        msg_hasher.update(RATCHET_MSG_TAG);
        msg_hasher.update(&seq.to_be_bytes());
        let msg_key = Zeroizing::new(*msg_hasher.finalize().as_bytes());

        let mut next_hasher = blake3::Hasher::new_keyed(&self.chain_key);
        next_hasher.update(RATCHET_NEXT_TAG);
        next_hasher.update(&seq.to_be_bytes());
        let next_chain = *next_hasher.finalize().as_bytes();

        // Forward secrecy: purani chain_key memory mein overwrite ho jaati hai.
        self.chain_key.as_mut().copy_from_slice(&next_chain);
        Ok((seq, nonce, msg_key))
    }

    /// Plaintext frame ko ratcheted ChaCha20-Poly1305 se seal karta hai.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PqcError> {
        let (seq, nonce_bytes, msg_key) = self.next_message_key()?;
        let cipher = ChaCha20Poly1305::new_from_slice(&msg_key[..])
            .map_err(|_| PqcError::CryptoFailure)?;
        let mut aad = [0u8; 9];
        aad[0] = self.direction_id;
        aad[1..9].copy_from_slice(&seq.to_be_bytes());

        cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| PqcError::CryptoFailure)
    }

    /// Ciphertext frame ko exact expected ratchet step par open karta hai;
    /// decrypt fail hone par ratchet state ko roll back karke stream desync se bachaata hai.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, PqcError> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(PqcError::InvalidLength);
        }
        let saved_chain = self.chain_key.clone();
        let saved_counter = self.counter;

        let res = (|| {
            let (seq, nonce_bytes, msg_key) = self.next_message_key()?;
            let cipher = ChaCha20Poly1305::new_from_slice(&msg_key[..])
                .map_err(|_| PqcError::CryptoFailure)?;
            let mut aad = [0u8; 9];
            aad[0] = self.direction_id;
            aad[1..9].copy_from_slice(&seq.to_be_bytes());

            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| PqcError::CryptoFailure)
        })();

        if res.is_err() {
            self.chain_key = saved_chain;
            self.counter = saved_counter;
        }
        res
    }
}

/// Full bidirectional PQC hybrid session (send + recv alag ratchets).
pub struct HybridSession {
    pub send: SymmetricRatchet,
    pub recv: SymmetricRatchet,
}

pub fn compute_handshake_mac(
    psk: &[u8; 32],
    srv_kem_pk: &[u8; MLKEM1024_PK_LEN],
    srv_x25519_pk: &[u8; X25519_PK_LEN],
    cli_kem_ct: &[u8; MLKEM1024_CT_LEN],
    cli_x25519_pk: &[u8; X25519_PK_LEN],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(psk);
    h.update(b"SFv2-HYBRID-HANDSHAKE-AUTH-V1");
    h.update(srv_kem_pk);
    h.update(srv_x25519_pk);
    h.update(cli_kem_ct);
    h.update(cli_x25519_pk);
    *h.finalize().as_bytes()
}

pub fn verify_handshake_mac(
    psk: &[u8; 32],
    srv_kem_pk: &[u8; MLKEM1024_PK_LEN],
    srv_x25519_pk: &[u8; X25519_PK_LEN],
    cli_kem_ct: &[u8; MLKEM1024_CT_LEN],
    cli_x25519_pk: &[u8; X25519_PK_LEN],
    tag: &[u8; 32],
) -> bool {
    use subtle::ConstantTimeEq;
    let expected = compute_handshake_mac(psk, srv_kem_pk, srv_x25519_pk, cli_kem_ct, cli_x25519_pk);
    bool::from(expected.ct_eq(tag))
}

fn derive_directional_keys(
    kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    srv_kem_pk: &[u8; MLKEM1024_PK_LEN],
    srv_x25519_pk: &[u8; X25519_PK_LEN],
    cli_kem_ct: &[u8; MLKEM1024_CT_LEN],
    cli_x25519_pk: &[u8; X25519_PK_LEN],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut master_hasher = blake3::Hasher::new();
    master_hasher.update(KDF_HYBRID_TAG);
    master_hasher.update(kem_ss);
    master_hasher.update(x25519_ss);
    master_hasher.update(srv_kem_pk);
    master_hasher.update(srv_x25519_pk);
    master_hasher.update(cli_kem_ct);
    master_hasher.update(cli_x25519_pk);
    let master = Zeroizing::new(*master_hasher.finalize().as_bytes());

    let mut c2s = blake3::Hasher::new_keyed(&master);
    c2s.update(KDF_DIR_C2S);
    let c2s_key = Zeroizing::new(*c2s.finalize().as_bytes());

    let mut s2c = blake3::Hasher::new_keyed(&master);
    s2c.update(KDF_DIR_S2C);
    let s2c_key = Zeroizing::new(*s2c.finalize().as_bytes());

    (c2s_key, s2c_key)
}

impl ServerHandshakeState {
    pub fn generate() -> Result<(Self, ServerHello), PqcError> {
        let mut kem_seed = fill_random::<64>()?;
        let kem_kp = mlkem1024::generate_key_pair(kem_seed);
        kem_seed.zeroize();

        let x25519_sk = EphemeralSecret::random();
        let x25519_pk = X25519PublicKey::from(&x25519_sk);

        let kem_pk: [u8; MLKEM1024_PK_LEN] = *kem_kp.public_key().as_slice();

        let hello = ServerHello {
            kem_pk,
            x25519_pk: x25519_pk.to_bytes(),
        };

        Ok((
            Self {
                kem_kp,
                x25519_sk,
                x25519_pk,
            },
            hello,
        ))
    }

    pub fn accept(self, client: &ClientHandshake) -> Result<HybridSession, PqcError> {
        let cli_x25519_pk = X25519PublicKey::from(client.x25519_pk);
        let x25519_shared = self.x25519_sk.diffie_hellman(&cli_x25519_pk);
        if !x25519_shared.was_contributory() {
            return Err(PqcError::NonContributoryEcdh);
        }

        let ct = MlKem1024Ciphertext::from(client.kem_ct);
        let mut kem_ss = mlkem1024::decapsulate(self.kem_kp.private_key(), &ct);

        let srv_kem_pk: [u8; MLKEM1024_PK_LEN] = *self.kem_kp.public_key().as_slice();

        let (c2s_key, s2c_key) = derive_directional_keys(
            &kem_ss,
            x25519_shared.as_bytes(),
            &srv_kem_pk,
            &self.x25519_pk.to_bytes(),
            &client.kem_ct,
            &client.x25519_pk,
        );
        kem_ss.zeroize();

        Ok(HybridSession {
            send: SymmetricRatchet::new(*s2c_key, 0x02),
            recv: SymmetricRatchet::new(*c2s_key, 0x01),
        })
    }
}

pub fn client_connect(server: &ServerHello) -> Result<(ClientHandshake, HybridSession), PqcError> {
    let kem_pk = MlKem1024PublicKey::from(server.kem_pk);
    if !mlkem1024::validate_public_key(&kem_pk) {
        return Err(PqcError::InvalidPublicKey);
    }

    let mut enc_seed = fill_random::<32>()?;
    let (ct, mut kem_ss) = mlkem1024::encapsulate(&kem_pk, enc_seed);
    enc_seed.zeroize();

    let x25519_sk = EphemeralSecret::random();
    let x25519_pk = X25519PublicKey::from(&x25519_sk);
    let srv_x25519_pk = X25519PublicKey::from(server.x25519_pk);
    let x25519_shared = x25519_sk.diffie_hellman(&srv_x25519_pk);
    if !x25519_shared.was_contributory() {
        kem_ss.zeroize();
        return Err(PqcError::NonContributoryEcdh);
    }

    let kem_ct: [u8; MLKEM1024_CT_LEN] = *ct.as_slice();

    let (c2s_key, s2c_key) = derive_directional_keys(
        &kem_ss,
        x25519_shared.as_bytes(),
        &server.kem_pk,
        &server.x25519_pk,
        &kem_ct,
        &x25519_pk.to_bytes(),
    );
    kem_ss.zeroize();

    let msg = ClientHandshake {
        kem_ct,
        x25519_pk: x25519_pk.to_bytes(),
    };

    let session = HybridSession {
        send: SymmetricRatchet::new(*c2s_key, 0x01),
        recv: SymmetricRatchet::new(*s2c_key, 0x02),
    };

    Ok((msg, session))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_mlkem1024_x25519_handshake_and_ratchet_roundtrip() {
        let (srv_state, srv_hello) = ServerHandshakeState::generate().unwrap();
        let (cli_msg, mut cli_sess) = client_connect(&srv_hello).unwrap();
        let mut srv_sess = srv_state.accept(&cli_msg).unwrap();

        // 512-byte CDR frame encrypt + decrypt across 3 ratcheted steps
        for step in 0..3u8 {
            let frame = [step; 512];
            let ct = cli_sess.send.seal(&frame).unwrap();
            let pt = srv_sess.recv.open(&ct).unwrap();
            assert_eq!(pt.as_slice(), &frame);
        }

        // Reverse direction (Edge -> Client)
        let reply = [0x01u8];
        let ct_reply = srv_sess.send.seal(&reply).unwrap();
        let pt_reply = cli_sess.recv.open(&ct_reply).unwrap();
        assert_eq!(pt_reply, vec![0x01]);
    }

    #[test]
    fn tampered_ciphertext_and_replay_rejected() {
        let (srv_state, srv_hello) = ServerHandshakeState::generate().unwrap();
        let (cli_msg, mut cli_sess) = client_connect(&srv_hello).unwrap();
        let mut srv_sess = srv_state.accept(&cli_msg).unwrap();

        let ct1 = cli_sess.send.seal(&[0xAB; 512]).unwrap();
        assert_eq!(srv_sess.recv.open(&ct1).unwrap(), vec![0xAB; 512]);

        // Same ciphertext replay -> ratchet aage badh chuka hai, so decryption MUST fail
        assert_eq!(srv_sess.recv.open(&ct1), Err(PqcError::CryptoFailure));

        // 1 bit flip tamper -> Poly1305 tag fail
        let mut ct2 = cli_sess.send.seal(&[0xCD; 512]).unwrap();
        ct2[10] ^= 0x01;
        assert_eq!(srv_sess.recv.open(&ct2), Err(PqcError::CryptoFailure));
    }

    #[test]
    fn non_contributory_zero_x25519_key_rejected() {
        let (srv_state, mut srv_hello) = ServerHandshakeState::generate().unwrap();
        srv_hello.x25519_pk = [0u8; 32];
        assert!(matches!(
            client_connect(&srv_hello),
            Err(PqcError::NonContributoryEcdh)
        ));

        let bad_cli = ClientHandshake {
            kem_ct: [0u8; MLKEM1024_CT_LEN],
            x25519_pk: [0u8; 32],
        };
        assert!(matches!(
            srv_state.accept(&bad_cli),
            Err(PqcError::NonContributoryEcdh)
        ));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Proof I6: Symmetric ratchet counter kabhi wrap-around ya nonce repeat nahi karta.
    #[kani::proof]
    fn prove_ratchet_nonce_strictly_monotonic_and_no_wrap() {
        let start: u64 = kani::any();
        let dir: u8 = kani::any();
        let mut r = SymmetricRatchet {
            chain_key: Zeroizing::new([0x55; 32]),
            counter: start,
            direction_id: dir,
        };

        if start == u64::MAX {
            assert_eq!(r.advance_counter_and_nonce(), Err(PqcError::CounterExhausted));
        } else {
            let (s1, n1) = r.advance_counter_and_nonce().unwrap();
            assert_eq!(s1, start);
            assert_eq!(r.counter, start + 1);

            if start + 1 == u64::MAX {
                assert_eq!(r.advance_counter_and_nonce(), Err(PqcError::CounterExhausted));
            } else {
                let (s2, n2) = r.advance_counter_and_nonce().unwrap();
                assert!(s2 > s1);
                assert_ne!(n1, n2);
            }
        }
    }
}
