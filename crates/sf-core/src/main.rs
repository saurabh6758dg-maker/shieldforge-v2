mod sandbox;
use sf_cap::{
    wal::{WalBurnLedger, WalSubjectSet}, CapabilityCore, GatewayOutcome, SecretKey,
    DEFAULT_MAX_BURN_ENTRIES, DEFAULT_RETRY_WINDOW_SECS,
};
use sf_wire::{SanitizedIntent, IPC_INTENT_LEN};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const CORE_SOCK: &str = "/tmp/sf-core.sock";
const KEY_PAGE_LEN: usize = 4096;

/// Single 4 KB mmap page locked in RAM (mlock) + excluded from core dumps (MADV_DONTDUMP).
struct MlockedKey {
    ptr: *mut u8,
}

impl MlockedKey {
    fn new(mut raw: [u8; 32]) -> Self {
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                KEY_PAGE_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED, "mmap(4096) failed; refusing to start");

        let rc_lock = unsafe { libc::mlock(addr, KEY_PAGE_LEN) };
        assert_eq!(
            rc_lock, 0,
            "mlock(4096) failed; check `ulimit -l` (fail-closed)"
        );

        let rc_adv = unsafe { libc::madvise(addr, KEY_PAGE_LEN, libc::MADV_DONTDUMP) };
        assert_eq!(
            rc_adv, 0,
            "madvise(MADV_DONTDUMP) failed; refusing to start"
        );

        let ptr = addr as *mut u8;
        unsafe {
            ptr::copy_nonoverlapping(raw.as_ptr(), ptr, 32);
        }
        raw.zeroize();
        Self { ptr }
    }
}


struct RotatingMlockedKey {
    current: MlockedKey,
    previous: Option<MlockedKey>,
}

impl SecretKey for RotatingMlockedKey {
    fn as_key_bytes(&self) -> &[u8; 32] {
        self.current.as_key_bytes()
    }

    fn prev_key_bytes(&self) -> Option<&[u8; 32]> {
        self.previous.as_ref().map(|k| k.as_key_bytes())
    }
}

impl SecretKey for MlockedKey {
    fn as_key_bytes(&self) -> &[u8; 32] {
        unsafe { &*(self.ptr as *const [u8; 32]) }
    }
}

impl Drop for MlockedKey {
    fn drop(&mut self) {
        unsafe {
            for i in 0..KEY_PAGE_LEN {
                ptr::write_volatile(self.ptr.add(i), 0u8);
            }
            compiler_fence(Ordering::SeqCst);
            let _ = libc::munlock(self.ptr as *const libc::c_void, KEY_PAGE_LEN);
            let _ = libc::munmap(self.ptr as *mut libc::c_void, KEY_PAGE_LEN);
        }
    }
}

fn disable_core_dumps() {
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    assert_eq!(rc, 0, "PR_SET_DUMPABLE failed; refusing to start");
}

fn parse_key_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (bytes[2 * i] as char).to_digit(16)? as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
}


fn load_key_from_file(path: &Path) -> Result<[u8; 32], String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("keyfile open error (O_NOFOLLOW): {}", e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("keyfile fstat metadata error: {}", e))?;
    if !meta.file_type().is_file() {
        return Err("keyfile must be a regular file (fail-closed)".to_string());
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(format!(
            "insecure keyfile permissions {:04o}; must be 0400 or 0600 (fail-closed)",
            mode
        ));
    }
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|e| format!("keyfile read error: {}", e))?;
    let res = if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    } else if let Ok(s) = std::str::from_utf8(&raw) {
        parse_key_hex(s).ok_or_else(|| "keyfile must be 32 raw bytes or 64 hex chars".to_string())
    } else {
        Err("keyfile must be 32 raw bytes or 64 hex chars".to_string())
    };
    raw.zeroize();
    res
}

fn load_key_from_fd(fd: RawFd) -> Result<[u8; 32], String> {
    if fd < 3 {
        return Err("SF_KEY_FD must be >= 3".to_string());
    }
    let mut f = unsafe { fs::File::from_raw_fd(fd) };
    let mut raw = Vec::with_capacity(64);
    f.read_to_end(&mut raw)
        .map_err(|e| format!("SF_KEY_FD read error: {}", e))?;
    let res = if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    } else if let Ok(s) = std::str::from_utf8(&raw) {
        parse_key_hex(s).ok_or_else(|| "SF_KEY_FD must provide 32 raw bytes or 64 hex chars".to_string())
    } else {
        Err("SF_KEY_FD must provide 32 raw bytes or 64 hex chars".to_string())
    };
    raw.zeroize();
    res
}

fn load_master_key() -> [u8; 32] {
    if let Ok(fd_str) = env::var("SF_KEY_FD") {
        let fd: RawFd = fd_str.parse().expect("SF_KEY_FD must be a valid integer fd");
        env::remove_var("SF_KEY_FD");
        return load_key_from_fd(fd).expect("failed to load master key from SF_KEY_FD");
    }
    if let Ok(path_str) = env::var("SF_KEY_FILE") {
        env::remove_var("SF_KEY_FILE");
        return load_key_from_file(Path::new(&path_str))
            .expect("failed to load master key from SF_KEY_FILE");
    }
    if env::var("SF_DEV_ALLOW_ENV_KEY").as_deref() == Ok("1") {
        let mut key_hex = env::var("SF_KEY_HEX").expect("SF_KEY_HEX required when SF_DEV_ALLOW_ENV_KEY=1");
        let raw = parse_key_hex(&key_hex).expect("SF_KEY_HEX must be valid 64-char hex");
        key_hex.zeroize();
        env::remove_var("SF_KEY_HEX");
        return raw;
    }
    panic!("No secure key source configured: set SF_KEY_FD or SF_KEY_FILE (0400/0600). Refusing insecure SF_KEY_HEX without SF_DEV_ALLOW_ENV_KEY=1.");
}


fn load_prev_key_if_configured() -> Option<MlockedKey> {
    let path_str = env::var("SF_PREV_KEY_FILE").ok()?;
    env::remove_var("SF_PREV_KEY_FILE");
    let raw = load_key_from_file(Path::new(&path_str))
        .expect("SF_PREV_KEY_FILE failed permission/format check (fail-closed)");
    Some(MlockedKey::new(raw))
}

fn main() {
    disable_core_dumps();

    let mac_key_raw = load_master_key();

    let key_ring = RotatingMlockedKey {
        current: MlockedKey::new(mac_key_raw),
        previous: load_prev_key_if_configured(),
    };
    let max_entries: usize = env::var("SF_MAX_BURN_ENTRIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_BURN_ENTRIES);

    if Path::new(CORE_SOCK).exists() {
        fs::remove_file(CORE_SOCK).expect("failed to clean stale socket");
    }

    let listener = UnixListener::bind(CORE_SOCK).expect("sf-core Unix socket bind failed");
    fs::set_permissions(CORE_SOCK, fs::Permissions::from_mode(0o600))
        .expect("failed to restrict socket permissions to 0600");

    let wal_dir = env::var("SF_WAL_DIR").unwrap_or_else(|_| "/tmp/sf-core-wal".to_string());
    let burn_ledger = WalBurnLedger::open(Path::new(&wal_dir), max_entries)
        .expect("failed to open crash-safe burn WAL (fail-closed)");
    let frozen_set = WalSubjectSet::open(Path::new(&wal_dir))
        .expect("failed to open crash-safe frozen-subject WAL (fail-closed)");
    let recovered_burns = burn_ledger.recovered_count();
    let recovered_frozen = frozen_set.recovered_count();

    let mut core = CapabilityCore::with_key_store(
        key_ring,
        burn_ledger,
        frozen_set,
        DEFAULT_RETRY_WINDOW_SECS,
    );

    eprintln!(
        "[sf-core PID={}] Isolated core ready on {} (mlock=4KB, WAL={}, recovered_burns={}, recovered_frozen={}, cap={})",
        std::process::id(),
        CORE_SOCK,
        wal_dir,
        recovered_burns,
        recovered_frozen,
        max_entries
    );

    sandbox::drop_privileges_if_configured();
    sandbox::install_seccomp_sandbox();

    for mut stream in listener.incoming().flatten() {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));

        let mut buf = [0u8; IPC_INTENT_LEN];
        if stream.read_exact(&mut buf).is_err() {
            continue;
        }

        let decision = match SanitizedIntent::from_ipc_bytes(&buf) {
            Some(intent) => core.authorize_raw(
                &intent.raw_token,
                intent.action_id,
                intent.params_hash,
                now_unix_secs(),
            ),
            None => GatewayOutcome::Deny,
        };

        let code: u8 = match decision {
            GatewayOutcome::AllowExecute => 0x01,
            GatewayOutcome::AllowCached => 0x02,
            GatewayOutcome::Deny => 0x00,
        };
        let _ = stream.write_all(&[code]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfile_rejects_world_readable_and_accepts_0400() {
        let dir = Path::new("/tmp/sf-core-keyfile-test");
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir).unwrap();

        let bad = dir.join("bad.key");
        fs::write(&bad, [0xABu8; 32]).unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_key_from_file(&bad).is_err());

        let good = dir.join("good.key");
        fs::write(&good, [0xCDu8; 32]).unwrap();
        fs::set_permissions(&good, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(load_key_from_file(&good).unwrap(), [0xCDu8; 32]);

        let _ = fs::remove_dir_all(dir);
    }
}
