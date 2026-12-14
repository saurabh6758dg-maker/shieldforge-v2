use sf_cap::{
    CapToken, CapabilityCore, HashBurnLedger, HashSubjectSet, DEFAULT_RETRY_WINDOW_SECS,
    FLAG_CANARY, FLAG_SINGLE_USE, VERSION_V1,
};
use sf_wire::hash_params;
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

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

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: mint_token <action_id> <params_str> [token_byte=1] [subject_byte=7] [normal|canary]");
        std::process::exit(2);
    }
    let action_id: u16 = args[1].parse().expect("valid u16 action_id");
    let params = args[2].as_bytes();
    let tok_byte: u8 = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(1);
    let subj_byte: u8 = args.get(4).and_then(|v| v.parse().ok()).unwrap_or(7);
    let is_canary = args.get(5).map(|s| s == "canary").unwrap_or(false);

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

    let flags = if is_canary {
        FLAG_SINGLE_USE | FLAG_CANARY
    } else {
        FLAG_SINGLE_USE
    };

    let tok = minter
        .mint(CapToken {
            version: VERSION_V1,
            flags,
            action_id,
            token_id: [tok_byte; 16],
            subject_hash: [subj_byte; 16],
            params_hash: hash_params(action_id, params).expect("params <= 372 bytes"),
            expires_at: expires,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        })
        .encode();

    println!("{}", to_hex(&tok));
}
