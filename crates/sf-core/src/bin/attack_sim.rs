use sf_cap::{
    CapToken, CapabilityCore, HashBurnLedger, HashSubjectSet, DEFAULT_RETRY_WINDOW_SECS,
    FLAG_CANARY, FLAG_SINGLE_USE, VERSION_V1,
};
use sf_wire::{encode_frame, hash_params};
use std::env;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EDGE_ADDR: &str = "127.0.0.1:9000";

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn load_sealed_key() -> [u8; 32] {
    if let Ok(path_str) = env::var("SF_KEY_FILE") {
        let p = Path::new(&path_str);
        let meta = fs::metadata(p).expect("SF_KEY_FILE metadata failed");
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "SF_KEY_FILE must not be group/world accessible (fail-closed)");
        let raw = fs::read(p).expect("SF_KEY_FILE read failed");
        assert_eq!(raw.len(), 32, "SF_KEY_FILE must be exact 32 raw bytes");
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        return out;
    }
    if env::var("SF_DEV_ALLOW_ENV_KEY").as_deref() == Ok("1") {
        return load_sealed_key();
    }
    panic!("Set SF_KEY_FILE (0400/0600); SF_KEY_HEX requires SF_DEV_ALLOW_ENV_KEY=1");
}

#[allow(dead_code)]
fn parse_key_hex(hex: &str) -> [u8; 32] {
    let bytes = hex.trim().as_bytes();
    assert_eq!(bytes.len(), 64, "SF_KEY_HEX must be 64 hex chars");
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn send_to_edge(payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(EDGE_ADDR).expect("connect to sf-edge failed");
    stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    stream.write_all(payload).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    resp
}

fn main() {
    let mac_key = load_sealed_key();
    let minter = CapabilityCore::new(
        mac_key,
        HashBurnLedger::default(),
        HashSubjectSet::default(),
        DEFAULT_RETRY_WINDOW_SECS,
    );
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;

    // 1. NemesIIS-style HTTP smuggling
    let r1 = send_to_edge(b"GET /.../cookieless/../../etc/passwd HTTP/1.1\r\nHost: evil\r\n\r\n");
    assert!(r1.is_empty(), "HTTP smuggling must get 0-byte silent drop");
    println!("[PASS 1/7] HTTP/NemesIIS smuggling -> 0-byte silent drop at sf-edge");

    // 2. Covert channel (trailing non-zero byte in 512-byte frame)
    let p_ok = b"op=transfer&amt=100";
    let t_legit = minter
        .mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [1u8; 16],
            subject_hash: [7u8; 16],
            params_hash: hash_params(10, p_ok).unwrap(),
            expires_at: expires,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        })
        .encode();
    let mut covert_frame = encode_frame(&t_legit, 10, p_ok).unwrap();
    covert_frame[505] = 0xFF;
    let r2 = send_to_edge(&covert_frame);
    assert!(r2.is_empty(), "Covert trailing byte must get 0-byte silent drop");
    println!("[PASS 2/7] Covert padding smuggling -> 0-byte silent drop at sf-edge (token unburned)");

    // 3. Valid request (1st execution)
    let valid_frame = encode_frame(&t_legit, 10, p_ok).unwrap();
    let r3 = send_to_edge(&valid_frame);
    assert_eq!(r3, vec![0x01], "First valid request must AllowExecute (0x01)");
    println!("[PASS 3/7] Valid capability request -> AllowExecute (0x01)");

    // 4. Legit network retry within 5s window (same exact hash)
    let r4 = send_to_edge(&valid_frame);
    assert_eq!(r4, vec![0x02], "Same-hash retry within 5s must AllowCached (0x02)");
    println!("[PASS 4/7] Same-hash network retry -> AllowCached (0x02, no double execution)");

    // 5. AI parameter tamper probe on a fresh valid token
    let t_tamper = minter
        .mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [2u8; 16],
            subject_hash: [7u8; 16],
            params_hash: hash_params(10, b"amt=100").unwrap(),
            expires_at: expires,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        })
        .encode();
    let tamper_frame = encode_frame(&t_tamper, 10, b"amt=999999").unwrap();
    let r5 = send_to_edge(&tamper_frame);
    assert!(r5.is_empty(), "Tampered params must get 0-byte silent drop");
    println!("[PASS 5/7] AI parameter tamper -> 0-byte silent drop + token burned");

    // 6. Follow-up with original valid params on that burned token
    let orig_frame = encode_frame(&t_tamper, 10, b"amt=100").unwrap();
    let r6 = send_to_edge(&orig_frame);
    assert!(r6.is_empty(), "Burned token must remain permanently denied");
    println!("[PASS 6/7] Retry after tamper burn -> permanently denied (0 bytes)");

    // 7. Canary tripwire hit -> freezes entire subject
    let t_canary = minter
        .mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE | FLAG_CANARY,
            action_id: 99,
            token_id: [3u8; 16],
            subject_hash: [9u8; 16],
            params_hash: hash_params(99, b"admin_dump").unwrap(),
            expires_at: expires,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        })
        .encode();
    let r7a = send_to_edge(&encode_frame(&t_canary, 99, b"admin_dump").unwrap());
    assert!(r7a.is_empty());

    let t_after_canary = minter
        .mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [4u8; 16],
            subject_hash: [9u8; 16],
            params_hash: hash_params(10, b"normal").unwrap(),
            expires_at: expires,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        })
        .encode();
    let r7b = send_to_edge(&encode_frame(&t_after_canary, 10, b"normal").unwrap());
    assert!(r7b.is_empty(), "Frozen subject must be denied even with fresh legit token");
    println!("[PASS 7/7] Canary hit -> entire subject permanently frozen (0 bytes)");

    println!("\nALL 7 LIVE PRIVSEP GATEWAY ATTACK SCENARIOS PASSED!");
}
