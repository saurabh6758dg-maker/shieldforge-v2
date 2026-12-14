use sf_cap::{
    wal::{WalBurnLedger, WalSubjectSet}, CapabilityCore, GatewayOutcome, SecretKey,
    DEFAULT_MAX_BURN_ENTRIES, DEFAULT_RETRY_WINDOW_SECS,
};
use sf_wire::{SanitizedIntent, IPC_INTENT_LEN};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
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

fn main() {
    disable_core_dumps();

    let mut key_hex = env::var("SF_KEY_HEX").expect("SF_KEY_HEX env var required (64 hex chars)");
    let mac_key_raw = parse_key_hex(&key_hex).expect("SF_KEY_HEX must be valid 64-char hex");
    key_hex.zeroize();
    env::remove_var("SF_KEY_HEX");

    let locked_key = MlockedKey::new(mac_key_raw);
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
        locked_key,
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
