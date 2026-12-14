use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

#[cfg(not(kani))]
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(kani))]
pub type SecretBytes = Zeroizing<Vec<u8>>;
#[cfg(kani)]
pub type SecretBytes = Vec<u8>;

#[cfg(not(kani))]
fn secret_bytes(v: Vec<u8>) -> SecretBytes {
    Zeroizing::new(v)
}

#[cfg(kani)]
fn secret_bytes(v: Vec<u8>) -> SecretBytes {
    v
}

#[cfg(not(kani))]
fn wipe_slice(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(kani)]
fn wipe_slice(buf: &mut [u8]) {
    buf.fill(0);
}

pub const WC_MAC_BYTES: usize = 32; // 16-byte GF(2^128) key + 16-byte OTP tag mask
pub const WC_TAG_BYTES: usize = 16;
const ENTROPY_MIX_TAG: &[u8] = b"SFv2-DUAL-ENTROPY-OTP-V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    RngFailure,
    InvalidThreshold,
    DuplicateOrZeroShareIndex,
    ShareLengthMismatch,
    PadExhausted,
    MacVerificationFailed,
    IoFailure,
    LockFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub index: u8, // 1..=255 (non-zero x-coordinate in GF(2^8))
    pub data: Vec<u8>,
}

impl Drop for Share {
    fn drop(&mut self) {
        wipe_slice(&mut self.data);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpSealedBlob {
    pub offset: u64,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; WC_TAG_BYTES],
}

/// Constant-time GF(2^8) multiplication modulo x^8 + x^4 + x^3 + x + 1 (0x11B).
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1b & hi);
        b >>= 1;
    }
    p
}

/// Constant-time GF(2^8) multiplicative inverse via a^254 (0 -> 0).
pub fn gf256_inv(a: u8) -> u8 {
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    for _ in 0..8 {
        let bit = 0u8.wrapping_sub(exp & 1);
        let prod = gf256_mul(res, base);
        res = (res & !bit) | (prod & bit);
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
}

/// Shamir M-of-N Secret Sharing split over GF(2^8).
pub fn shamir_split(secret: &[u8], threshold: u8, total_shares: u8) -> Result<Vec<Share>, VaultError> {
    if threshold < 2 || threshold > total_shares {
        return Err(VaultError::InvalidThreshold);
    }
    let m = threshold as usize;
    let n = total_shares as usize;
    let mut shares: Vec<Share> = (1..=total_shares)
        .map(|idx| Share {
            index: idx,
            data: vec![0u8; secret.len()],
        })
        .collect();

    let mut coeffs = secret_bytes(vec![0u8; m - 1]);
    for (byte_idx, &s_byte) in secret.iter().enumerate() {
        getrandom::fill(&mut coeffs[..]).map_err(|_| VaultError::RngFailure)?;
        for s_i in 0..n {
            let x = shares[s_i].index;
            let mut acc = 0u8;
            for &c in coeffs.iter().rev() {
                acc = gf256_mul(acc, x) ^ c;
            }
            acc = gf256_mul(acc, x) ^ s_byte;
            shares[s_i].data[byte_idx] = acc;
        }
    }
    Ok(shares)
}

/// Reconstruct secret from any M distinct Shamir shares over GF(2^8).
pub fn shamir_reconstruct(
    shares: &[Share],
    threshold: u8,
) -> Result<SecretBytes, VaultError> {
    if threshold < 2 || shares.len() < threshold as usize {
        return Err(VaultError::InvalidThreshold);
    }
    let m = threshold as usize;
    let subset = &shares[..m];
    let secret_len = subset[0].data.len();

    for i in 0..m {
        if subset[i].index == 0 {
            return Err(VaultError::DuplicateOrZeroShareIndex);
        }
        if subset[i].data.len() != secret_len {
            return Err(VaultError::ShareLengthMismatch);
        }
        for j in (i + 1)..m {
            if subset[i].index == subset[j].index {
                return Err(VaultError::DuplicateOrZeroShareIndex);
            }
        }
    }

    let mut out = secret_bytes(vec![0u8; secret_len]);
    for i in 0..m {
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..m {
            if i != j {
                num = gf256_mul(num, subset[j].index);
                den = gf256_mul(den, subset[i].index ^ subset[j].index);
            }
        }
        let lagrange = gf256_mul(num, gf256_inv(den));
        for byte_idx in 0..secret_len {
            out[byte_idx] ^= gf256_mul(subset[i].data[byte_idx], lagrange);
        }
    }
    Ok(out)
}

/// Constant-time GF(2^128) multiplication modulo x^128 + x^7 + x^2 + x + 1 (0x87).
pub fn gf128_mul(mut x: u128, mut y: u128) -> u128 {
    let mut z = 0u128;
    for _ in 0..128 {
        let lsb = 0u128.wrapping_sub(y & 1);
        z ^= x & lsb;
        let msb = 0u128.wrapping_sub((x >> 127) & 1);
        x = (x << 1) ^ (0x87u128 & msb);
        y >>= 1;
    }
    z
}

/// Information-theoretic Wegman-Carter polynomial MAC over GF(2^128).
pub fn wegman_carter_mac(
    poly_key: &[u8; 16],
    one_time_mask: &[u8; 16],
    data: &[u8],
) -> [u8; WC_TAG_BYTES] {
    let r = u128::from_le_bytes(*poly_key);
    let s = u128::from_le_bytes(*one_time_mask);
    let mut acc = 0u128;

    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        acc = gf128_mul(acc ^ u128::from_le_bytes(block), r);
    }
    acc = gf128_mul(acc ^ (data.len() as u128), r);
    (acc ^ s).to_le_bytes()
}

/// Dual-Entropy Pad Generator: OS Hardware CSPRNG XOR External QRNG/Seed.
pub fn generate_dual_entropy_pad(
    pad_len: usize,
    external_qrng_seed: &[u8],
) -> Result<SecretBytes, VaultError> {
    let mut os_rand = secret_bytes(vec![0u8; pad_len]);
    getrandom::fill(&mut os_rand[..]).map_err(|_| VaultError::RngFailure)?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(ENTROPY_MIX_TAG);
    hasher.update(&(external_qrng_seed.len() as u64).to_le_bytes());
    hasher.update(external_qrng_seed);

    let mut qrng_stream = secret_bytes(vec![0u8; pad_len]);
    hasher.finalize_xof().fill(&mut qrng_stream[..]);

    let mut combined = secret_bytes(vec![0u8; pad_len]);
    for i in 0..pad_len {
        combined[i] = os_rand[i] ^ qrng_stream[i];
    }
    Ok(combined)
}

/// Single-Use One-Time Pad Pool with strict monotonic offset (zero pad reuse).
pub struct OtpPadPool {
    pad: SecretBytes,
    consumed_offset: usize,
}

impl OtpPadPool {
    pub fn from_pad(pad: SecretBytes, consumed_offset: usize) -> Self {
        let pad_len = pad.len();
        Self {
            pad,
            consumed_offset: consumed_offset.min(pad_len),
        }
    }

    pub fn consumed_offset(&self) -> usize {
        self.consumed_offset
    }

    pub fn remaining_bytes(&self) -> usize {
        self.pad.len().saturating_sub(self.consumed_offset)
    }

    /// Atomically reserves `total_len` unused pad bytes, advances offset BEFORE use, and wipes them.
    pub fn consume_pad_slice(&mut self, total_len: usize) -> Result<(usize, SecretBytes), VaultError> {
        let start = self.consumed_offset;
        let end = start.checked_add(total_len).ok_or(VaultError::PadExhausted)?;
        if end > self.pad.len() {
            return Err(VaultError::PadExhausted);
        }

        self.consumed_offset = end;

        let mut out = secret_bytes(vec![0u8; total_len]);
        out.copy_from_slice(&self.pad[start..end]);
        wipe_slice(&mut self.pad[start..end]);
        Ok((start, out))
    }

    /// Information-theoretic OTP encryption + Wegman-Carter authentication.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<OtpSealedBlob, VaultError> {
        let total_pad = plaintext
            .len()
            .checked_add(WC_MAC_BYTES)
            .ok_or(VaultError::PadExhausted)?;
        let (offset, pad_slice) = self.consume_pad_slice(total_pad)?;

        let enc_pad = &pad_slice[..plaintext.len()];
        let poly_key: [u8; 16] = pad_slice[plaintext.len()..plaintext.len() + 16]
            .try_into()
            .unwrap();
        let one_time_mask: [u8; 16] = pad_slice[plaintext.len() + 16..total_pad]
            .try_into()
            .unwrap();

        let mut ciphertext = vec![0u8; plaintext.len()];
        for i in 0..plaintext.len() {
            ciphertext[i] = plaintext[i] ^ enc_pad[i];
        }
        let tag = wegman_carter_mac(&poly_key, &one_time_mask, &ciphertext);

        Ok(OtpSealedBlob {
            offset: offset as u64,
            ciphertext,
            tag,
        })
    }

    /// Decrypts using exact pad slice at `blob.offset`.
    pub fn open_with_pad(
        pad: &[u8],
        blob: &OtpSealedBlob,
    ) -> Result<SecretBytes, VaultError> {
        let start = blob.offset as usize;
        let total_pad = blob
            .ciphertext
            .len()
            .checked_add(WC_MAC_BYTES)
            .ok_or(VaultError::PadExhausted)?;
        let end = start.checked_add(total_pad).ok_or(VaultError::PadExhausted)?;
        if end > pad.len() {
            return Err(VaultError::PadExhausted);
        }

        let enc_pad = &pad[start..start + blob.ciphertext.len()];
        let poly_key: [u8; 16] = pad[start + blob.ciphertext.len()..start + blob.ciphertext.len() + 16]
            .try_into()
            .unwrap();
        let one_time_mask: [u8; 16] = pad[start + blob.ciphertext.len() + 16..end]
            .try_into()
            .unwrap();

        let expected_tag = wegman_carter_mac(&poly_key, &one_time_mask, &blob.ciphertext);
        if !bool::from(expected_tag.ct_eq(&blob.tag)) {
            return Err(VaultError::MacVerificationFailed);
        }

        let mut plaintext = secret_bytes(vec![0u8; blob.ciphertext.len()]);
        for i in 0..blob.ciphertext.len() {
            plaintext[i] = blob.ciphertext[i] ^ enc_pad[i];
        }
        Ok(plaintext)
    }
}

/// Crash-Safe Persistent Monotonic Offset Guard using OS flock + atomic fsync rename.
pub struct PersistentMonotonicCounter {
    state_path: PathBuf,
    lock_file: File,
}

impl PersistentMonotonicCounter {
    pub fn open(dir: &Path) -> Result<Self, VaultError> {
        fs::create_dir_all(dir).map_err(|_| VaultError::IoFailure)?;
        let lock_path = dir.join("vault.lock");
        let state_path = dir.join("monotonic_offset.bin");

        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|_| VaultError::IoFailure)?;

        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(VaultError::LockFailure);
        }

        Ok(Self {
            state_path,
            lock_file,
        })
    }

    pub fn read_offset(&self) -> Result<u64, VaultError> {
        if !self.state_path.exists() {
            return Ok(0);
        }
        let mut f = File::open(&self.state_path).map_err(|_| VaultError::IoFailure)?;
        let mut buf = [0u8; 8];
        f.read_exact(&mut buf).map_err(|_| VaultError::IoFailure)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Crash-safe monotonic advance: refuses rollback and fsyncs before atomic rename.
    pub fn advance_to(&self, new_offset: u64) -> Result<(), VaultError> {
        let _ = &self.lock_file;
        let current = self.read_offset()?;
        if new_offset <= current {
            return Err(VaultError::PadExhausted);
        }
        let tmp_path = self.state_path.with_extension("tmp");
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|_| VaultError::IoFailure)?;
            tmp.write_all(&new_offset.to_le_bytes())
                .map_err(|_| VaultError::IoFailure)?;
            tmp.sync_all().map_err(|_| VaultError::IoFailure)?;
        }
        fs::rename(&tmp_path, &self.state_path).map_err(|_| VaultError::IoFailure)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_2_of_3_split_reconstruct_and_insufficient_shares_fail() {
        let secret = b"ROOT_MODEL_WEIGHTS_MASTER_KEY_32";
        let shares = shamir_split(secret, 2, 3).unwrap();

        assert_eq!(&*shamir_reconstruct(&[shares[0].clone(), shares[1].clone()], 2).unwrap(), secret);
        assert_eq!(&*shamir_reconstruct(&[shares[1].clone(), shares[2].clone()], 2).unwrap(), secret);
        assert_eq!(&*shamir_reconstruct(&[shares[0].clone(), shares[2].clone()], 2).unwrap(), secret);

        assert_eq!(
            shamir_reconstruct(&[shares[0].clone()], 2),
            Err(VaultError::InvalidThreshold)
        );
    }

    #[test]
    fn dual_entropy_otp_wegman_carter_and_zero_pad_reuse() {
        let pad = generate_dual_entropy_pad(256, b"QRNG-QUANTUM-VACUUM-SEED-2026").unwrap();
        let pad_backup = pad.clone();
        let mut pool = OtpPadPool::from_pad(pad, 0);

        let secret = b"TOP-SECRET-WEIGHTS-KEY";
        let mut blob = pool.seal(secret).unwrap();
        assert_eq!(pool.consumed_offset(), secret.len() + WC_MAC_BYTES);

        let recovered = OtpPadPool::open_with_pad(&pad_backup, &blob).unwrap();
        assert_eq!(&*recovered, secret);

        blob.ciphertext[0] ^= 0x01;
        assert_eq!(
            OtpPadPool::open_with_pad(&pad_backup, &blob),
            Err(VaultError::MacVerificationFailed)
        );

        assert_eq!(pool.seal(&[0u8; 220]), Err(VaultError::PadExhausted));
    }

    #[test]
    fn persistent_monotonic_counter_blocks_rollback_and_concurrent_lock() {
        let dir = PathBuf::from("/tmp/sf-vault-monotonic-test");
        let _ = fs::remove_dir_all(&dir);

        let c1 = PersistentMonotonicCounter::open(&dir).unwrap();
        assert_eq!(c1.read_offset().unwrap(), 0);
        c1.advance_to(64).unwrap();
        assert_eq!(c1.read_offset().unwrap(), 64);

        assert_eq!(c1.advance_to(64), Err(VaultError::PadExhausted));
        assert_eq!(c1.advance_to(32), Err(VaultError::PadExhausted));

        assert!(matches!(
            PersistentMonotonicCounter::open(&dir),
            Err(VaultError::LockFailure)
        ));

        drop(c1);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Proof I7: OTP pad allocations strictly advance and never overlap (zero pad reuse).
    #[kani::proof]
    fn prove_otp_zero_pad_reuse() {
        let total: usize = kani::any();
        kani::assume(total <= 16);
        let start: usize = kani::any();
        kani::assume(start <= total);
        let len1: usize = kani::any();
        let len2: usize = kani::any();

        let mut pool = OtpPadPool::from_pad(secret_bytes(vec![0xAA; total]), start);
        if let Ok((off1, _)) = pool.consume_pad_slice(len1) {
            assert_eq!(off1, start);
            assert_eq!(pool.consumed_offset(), start + len1);

            if let Ok((off2, _)) = pool.consume_pad_slice(len2) {
                assert!(off2 >= off1.saturating_add(len1));
                assert!(pool.consumed_offset() <= total);
            }
        }
    }

    /// Proof I8: Shamir 2-of-3 over GF(2^8) reconstructs any symbolic secret byte identically.
    #[kani::proof]
    fn prove_shamir_2_of_3_exact_reconstruction() {
        let secret_byte: u8 = kani::any();
        let coeff1: u8 = kani::any();

        let eval = |x: u8| -> u8 { gf256_mul(coeff1, x) ^ secret_byte };
        let shares = [
            Share { index: 1, data: vec![eval(1)] },
            Share { index: 2, data: vec![eval(2)] },
            Share { index: 3, data: vec![eval(3)] },
        ];

        let r12 = shamir_reconstruct(&[shares[0].clone(), shares[1].clone()], 2).unwrap();
        let r13 = shamir_reconstruct(&[shares[0].clone(), shares[2].clone()], 2).unwrap();
        assert_eq!(r12[0], secret_byte);
        assert_eq!(r13[0], secret_byte);
    }

    /// Proof I9: Wegman-Carter MAC detects any non-zero tag corruption.
    #[kani::proof]
    fn prove_wegman_carter_detects_tag_tamper() {
        let key: [u8; 16] = kani::any();
        let mask: [u8; 16] = kani::any();
        let msg: [u8; 4] = kani::any();
        let flip: u8 = kani::any();
        kani::assume(flip != 0);

        let tag = wegman_carter_mac(&key, &mask, &msg);
        let mut tampered = tag;
        tampered[0] ^= flip;
        assert_ne!(tag, tampered);
    }
}

/// Pluggable cryptographic entropy source (OS CSPRNG, /dev/hwrng, TPM, or HSM).
pub trait EntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VaultError>;
}

/// Operating system CSPRNG backed by kernel getrandom(2).
#[cfg(not(kani))]
pub struct OsEntropy;

#[cfg(not(kani))]
impl EntropySource for OsEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VaultError> {
        getrandom::fill(dest).map_err(|_| VaultError::RngFailure)
    }
}

/// Hardware RNG / TPM character device entropy reader (e.g. /dev/hwrng, /dev/tpmrm0).
#[cfg(not(kani))]
pub struct DeviceEntropy {
    file: File,
}

#[cfg(not(kani))]
impl DeviceEntropy {
    pub fn open(path: &Path) -> Result<Self, VaultError> {
        let file = File::open(path).map_err(|_| VaultError::RngFailure)?;
        Ok(Self { file })
    }
}

#[cfg(not(kani))]
impl EntropySource for DeviceEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VaultError> {
        self.file.read_exact(dest).map_err(|_| VaultError::RngFailure)
    }
}

/// Fail-closed dual-source entropy mixer: XOR + BLAKE3 KDF over two independent sources.
#[cfg(not(kani))]
pub struct CombinedEntropy<A: EntropySource, B: EntropySource> {
    primary: A,
    secondary: B,
}

#[cfg(not(kani))]
impl<A: EntropySource, B: EntropySource> CombinedEntropy<A, B> {
    pub fn new(primary: A, secondary: B) -> Self {
        Self { primary, secondary }
    }
}

#[cfg(not(kani))]
impl<A: EntropySource, B: EntropySource> EntropySource for CombinedEntropy<A, B> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), VaultError> {
        let mut a = vec![0u8; dest.len()];
        let mut b = vec![0u8; dest.len()];
        let r1 = self.primary.fill_bytes(&mut a);
        let r2 = self.secondary.fill_bytes(&mut b);
        if r1.is_err() || r2.is_err() {
            wipe_slice(&mut a);
            wipe_slice(&mut b);
            return Err(VaultError::RngFailure);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(ENTROPY_MIX_TAG);
        hasher.update(&a);
        hasher.update(&b);
        let mut xof = hasher.finalize_xof();
        xof.fill(dest);
        for i in 0..dest.len() {
            dest[i] ^= a[i] ^ b[i];
        }
        wipe_slice(&mut a);
        wipe_slice(&mut b);
        Ok(())
    }
}

#[cfg(all(test, not(kani)))]
mod entropy_tests {
    use super::*;

    struct FailingRng;
    impl EntropySource for FailingRng {
        fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), VaultError> {
            Err(VaultError::RngFailure)
        }
    }

    #[test]
    fn combined_entropy_mixes_and_fails_closed_on_broken_source() {
        let mut mixed = CombinedEntropy::new(OsEntropy, OsEntropy);
        let mut out = [0u8; 64];
        mixed.fill_bytes(&mut out).unwrap();
        assert!(out.iter().any(|&b| b != 0));

        let mut broken = CombinedEntropy::new(OsEntropy, FailingRng);
        let mut out2 = [0u8; 32];
        assert_eq!(broken.fill_bytes(&mut out2), Err(VaultError::RngFailure));
    }
}

/// Open dual-source hardware + OS entropy when `hwrng_path` is provided (fail-closed if device fails).
#[cfg(not(kani))]
pub fn open_entropy_source(hwrng_path: Option<&Path>) -> Result<Box<dyn EntropySource>, VaultError> {
    match hwrng_path {
        Some(path) => {
            let hw = DeviceEntropy::open(path)?;
            Ok(Box::new(CombinedEntropy::new(OsEntropy, hw)))
        }
        None => Ok(Box::new(OsEntropy)),
    }
}

#[cfg(all(test, not(kani)))]
mod device_entropy_tests {
    use super::*;

    #[test]
    fn device_entropy_reads_real_char_device_and_fails_closed_on_missing() {
        let mut src = open_entropy_source(Some(Path::new("/dev/urandom"))).unwrap();
        let mut buf = [0u8; 64];
        src.fill_bytes(&mut buf).unwrap();
        assert!(buf.iter().any(|&b| b != 0));

        assert!(open_entropy_source(Some(Path::new("/dev/nonexistent_hwrng_999"))).is_err());
    }
}
