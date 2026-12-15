use crate::{BoundedHashBurnLedger, BurnLedger, BurnRecord, HashSubjectSet, SubjectSet};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const BURN_MAGIC: [u8; 4] = *b"SFB1";
const FREEZE_MAGIC: [u8; 4] = *b"SFF1";

// Burn frame: 4 (magic) + 16 (id) + 2 (action_id) + 32 (params_hash) + 8 (burned_at) + 8 (expires_at) + 1 (was_allowed) + 32 (blake3) = 103 bytes
const BURN_PAYLOAD_LEN: usize = 4 + 16 + 2 + 32 + 8 + 8 + 1;
const BURN_FRAME_LEN: usize = BURN_PAYLOAD_LEN + 32;

// Freeze frame: 4 (magic) + 16 (subject_id) + 32 (blake3) = 52 bytes
const FREEZE_PAYLOAD_LEN: usize = 4 + 16;
const FREEZE_FRAME_LEN: usize = FREEZE_PAYLOAD_LEN + 32;

#[derive(Debug)]
pub enum WalError {
    Io(std::io::Error),
    LockBusy,
    CorruptRecord { offset: u64 },
}

impl From<std::io::Error> for WalError {
    fn from(e: std::io::Error) -> Self {
        WalError::Io(e)
    }
}

fn open_regular_no_follow(path: &Path, create: bool) -> Result<File, WalError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(target_os = "linux")]
    {
        // Linux O_NOFOLLOW (0o400000 on x86_64/aarch64)
        opts.custom_flags(0o400000);
    }
    if create {
        opts.create(true).truncate(false);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(WalError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "WAL/lock path is not a regular file",
        )));
    }
    Ok(file)
}

fn acquire_lock(dir: &Path, name: &str) -> Result<File, WalError> {
    fs::create_dir_all(dir)?;
    let lock_file = open_regular_no_follow(&dir.join(name), true)?;
    lock_file.try_lock().map_err(|_| WalError::LockBusy)?;
    Ok(lock_file)
}

/// Crash-safe persistent BurnLedger backed by an fsync'd BLAKE3-authenticated WAL.
pub struct WalBurnLedger {
    ram: BoundedHashBurnLedger,
    file: File,
    _lock: File,
    recovered_count: usize,
}

impl WalBurnLedger {
    pub fn open(dir: &Path, max_entries: usize) -> Result<Self, WalError> {
        let lock = acquire_lock(dir, "burn.lock")?;
        let path = dir.join("burn.wal");
        let mut file = open_regular_no_follow(&path, true)?;

        let mut ram = BoundedHashBurnLedger::new(max_entries);
        let mut recovered_count = 0usize;
        let mut valid_len = 0u64;
        let file_len = file.metadata()?.len();

        file.seek(SeekFrom::Start(0))?;
        let mut buf = [0u8; BURN_FRAME_LEN];

        while valid_len < file_len {
            let remaining = file_len - valid_len;
            if remaining < BURN_FRAME_LEN as u64 {
                // Torn tail from mid-write crash: truncate cleanly.
                file.set_len(valid_len)?;
                file.sync_data()?;
                break;
            }
            file.read_exact(&mut buf)?;
            let expected_hash = blake3::hash(&buf[..BURN_PAYLOAD_LEN]);
            if buf[..4] != BURN_MAGIC || expected_hash.as_bytes() != &buf[BURN_PAYLOAD_LEN..] {
                if valid_len + BURN_FRAME_LEN as u64 == file_len {
                    // Corrupted final frame from crash: truncate tail.
                    file.set_len(valid_len)?;
                    file.sync_data()?;
                    break;
                }
                return Err(WalError::CorruptRecord { offset: valid_len });
            }

            let mut id = [0u8; 16];
            id.copy_from_slice(&buf[4..20]);
            let action_id = u16::from_le_bytes([buf[20], buf[21]]);
            let mut params_hash = [0u8; 32];
            params_hash.copy_from_slice(&buf[22..54]);
            let burned_at = u64::from_le_bytes(buf[54..62].try_into().unwrap());
            let expires_at = u64::from_le_bytes(buf[62..70].try_into().unwrap());
            let was_allowed = buf[70] != 0;

            let rec = BurnRecord {
                action_id,
                params_hash,
                burned_at,
                expires_at,
                was_allowed,
            };
            let _ = ram.insert_new(id, rec, burned_at);
            recovered_count += 1;
            valid_len += BURN_FRAME_LEN as u64;
        }

        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            ram,
            file,
            _lock: lock,
            recovered_count,
        })
    }

    pub fn recovered_count(&self) -> usize {
        self.recovered_count
    }

    fn append_frame(&mut self, id: &[u8; 16], rec: &BurnRecord) -> std::io::Result<()> {
        let mut frame = [0u8; BURN_FRAME_LEN];
        frame[..4].copy_from_slice(&BURN_MAGIC);
        frame[4..20].copy_from_slice(id);
        frame[20..22].copy_from_slice(&rec.action_id.to_le_bytes());
        frame[22..54].copy_from_slice(&rec.params_hash);
        frame[54..62].copy_from_slice(&rec.burned_at.to_le_bytes());
        frame[62..70].copy_from_slice(&rec.expires_at.to_le_bytes());
        frame[70] = if rec.was_allowed { 1 } else { 0 };
        let hash = blake3::hash(&frame[..BURN_PAYLOAD_LEN]);
        frame[BURN_PAYLOAD_LEN..].copy_from_slice(hash.as_bytes());

        self.file.write_all(&frame)?;
        self.file.sync_data()?;
        Ok(())
    }
}

impl BurnLedger for WalBurnLedger {
    fn get(&self, id: &[u8; 16]) -> Option<BurnRecord> {
        self.ram.get(id)
    }

    fn insert_new(&mut self, id: [u8; 16], record: BurnRecord, now_secs: u64) -> bool {
        if self.ram.get(&id).is_some() {
            return false;
        }
        // Fail-closed: disk fsync MUST succeed before committing to RAM.
        if self.append_frame(&id, &record).is_err() {
            return false;
        }
        self.ram.insert_new(id, record, now_secs)
    }
}

/// Crash-safe persistent SubjectSet for canary-frozen subjects.
pub struct WalSubjectSet {
    ram: HashSubjectSet,
    file: File,
    _lock: File,
    recovered_count: usize,
}

impl WalSubjectSet {
    pub fn open(dir: &Path) -> Result<Self, WalError> {
        let lock = acquire_lock(dir, "frozen.lock")?;
        let path = dir.join("frozen.wal");
        let mut file = open_regular_no_follow(&path, true)?;

        let mut ram = HashSubjectSet::default();
        let mut recovered_count = 0usize;
        let mut valid_len = 0u64;
        let file_len = file.metadata()?.len();

        file.seek(SeekFrom::Start(0))?;
        let mut buf = [0u8; FREEZE_FRAME_LEN];

        while valid_len < file_len {
            let remaining = file_len - valid_len;
            if remaining < FREEZE_FRAME_LEN as u64 {
                file.set_len(valid_len)?;
                file.sync_data()?;
                break;
            }
            file.read_exact(&mut buf)?;
            let expected_hash = blake3::hash(&buf[..FREEZE_PAYLOAD_LEN]);
            if buf[..4] != FREEZE_MAGIC || expected_hash.as_bytes() != &buf[FREEZE_PAYLOAD_LEN..] {
                if valid_len + FREEZE_FRAME_LEN as u64 == file_len {
                    file.set_len(valid_len)?;
                    file.sync_data()?;
                    break;
                }
                return Err(WalError::CorruptRecord { offset: valid_len });
            }

            let mut id = [0u8; 16];
            id.copy_from_slice(&buf[4..20]);
            let _ = ram.insert_once(id);
            recovered_count += 1;
            valid_len += FREEZE_FRAME_LEN as u64;
        }

        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            ram,
            file,
            _lock: lock,
            recovered_count,
        })
    }

    pub fn recovered_count(&self) -> usize {
        self.recovered_count
    }

    fn append_frame(&mut self, id: &[u8; 16]) -> std::io::Result<()> {
        let mut frame = [0u8; FREEZE_FRAME_LEN];
        frame[..4].copy_from_slice(&FREEZE_MAGIC);
        frame[4..20].copy_from_slice(id);
        let hash = blake3::hash(&frame[..FREEZE_PAYLOAD_LEN]);
        frame[FREEZE_PAYLOAD_LEN..].copy_from_slice(hash.as_bytes());

        self.file.write_all(&frame)?;
        self.file.sync_data()?;
        Ok(())
    }
}

impl SubjectSet for WalSubjectSet {
    fn contains(&self, id: &[u8; 16]) -> bool {
        self.ram.contains(id)
    }

    fn insert_once(&mut self, id: [u8; 16]) -> bool {
        if self.ram.contains(&id) {
            return false;
        }
        if self.append_frame(&id).is_err() {
            return false;
        }
        self.ram.insert_once(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn wal_survives_crash_restart_and_truncates_torn_tail() {
        let dir = PathBuf::from("/tmp/sf-cap-wal-crash-test");
        let _ = fs::remove_dir_all(&dir);

        let token_id = [0x11u8; 16];
        let subject_id = [0x22u8; 16];
        let rec = BurnRecord {
            action_id: 7,
            params_hash: [0x33u8; 32],
            burned_at: 1_700_000_000,
            expires_at: 1_700_000_600,
            was_allowed: true,
        };

        {
            let mut ledger = WalBurnLedger::open(&dir, 1024).unwrap();
            let mut frozen = WalSubjectSet::open(&dir).unwrap();
            assert!(ledger.insert_new(token_id, rec, 1_700_000_000));
            assert!(frozen.insert_once(subject_id));
            // Exclusive flock blocks second instance
            assert!(matches!(WalBurnLedger::open(&dir, 1024), Err(WalError::LockBusy)));
        }

        // Simulate mid-write crash: append 17 garbage bytes to burn.wal
        {
            let mut f = OpenOptions::new().append(true).open(dir.join("burn.wal")).unwrap();
            f.write_all(&[0xDE; 17]).unwrap();
        }

        // Restart & verify full recovery
        {
            let ledger = WalBurnLedger::open(&dir, 1024).unwrap();
            let frozen = WalSubjectSet::open(&dir).unwrap();
            assert_eq!(ledger.recovered_count(), 1);
            assert_eq!(frozen.recovered_count(), 1);
            assert_eq!(ledger.get(&token_id), Some(rec));
            assert!(frozen.contains(&subject_id));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
