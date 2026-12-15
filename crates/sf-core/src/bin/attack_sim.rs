use sf_cap::{
    CapToken, CapabilityCore, HashBurnLedger, HashSubjectSet, DEFAULT_RETRY_WINDOW_SECS,
    FLAG_CANARY, FLAG_SINGLE_USE, VERSION_V1,
};
use sf_pqc::{
    client_connect, HybridSession, ServerHello, AEAD_TAG_LEN,
    MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, X25519_PK_LEN,
};
use sf_wire::{encode_frame, hash_params, FRAME_LEN};
use std::env;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const EDGE_ADDR: &str = "127.0.0.1:9000";
const PQC_KNOCK: &[u8; 8] = b"SF02PQC1";
const SERVER_HELLO_LEN: usize = MLKEM1024_PK_LEN + X25519_PK_LEN;
const CLIENT_HELLO_LEN: usize = MLKEM1024_CT_LEN + X25519_PK_LEN;
const SEALED_DECISION_LEN: usize = 1 + AEAD_TAG_LEN;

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

fn load_sealed_key() -> [u8; 32] {
    if let Ok(path_str) = env::var("SF_KEY_FILE") {
        let p = Path::new(&path_str);
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "linux")]
        {
            opts.custom_flags(0o400000);
        }
        let mut f = opts.open(p).expect("SF_KEY_FILE open failed (O_NOFOLLOW)");
        let meta = f.metadata().expect("SF_KEY_FILE fstat metadata failed");
        assert!(meta.file_type().is_file(), "SF_KEY_FILE must be a regular file");
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o077,
            0,
            "SF_KEY_FILE must not be group/world accessible (fail-closed)"
        );
        let mut raw = Vec::new();
        f.read_to_end(&mut raw).expect("SF_KEY_FILE read failed");
        assert_eq!(raw.len(), 32, "SF_KEY_FILE must be exact 32 raw bytes");
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        raw.zeroize();
        return out;
    }
    if env::var("SF_DEV_ALLOW_ENV_KEY").as_deref() == Ok("1") {
        let mut hex = env::var("SF_KEY_HEX").expect("SF_KEY_HEX required when SF_DEV_ALLOW_ENV_KEY=1");
        let out = parse_key_hex(&hex);
        hex.zeroize();
        return out;
    }
    panic!("Set SF_KEY_FILE (0400/0600); SF_KEY_HEX requires SF_DEV_ALLOW_ENV_KEY=1");
}

fn open_pqc_session() -> (TcpStream, HybridSession) {
    let mut stream = TcpStream::connect(EDGE_ADDR).expect("connect to sf-edge failed");
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    stream.write_all(PQC_KNOCK).unwrap();

    let mut hello_buf = [0u8; SERVER_HELLO_LEN];
    stream.read_exact(&mut hello_buf).unwrap();
    let mut kem_pk = [0u8; MLKEM1024_PK_LEN];
    kem_pk.copy_from_slice(&hello_buf[..MLKEM1024_PK_LEN]);
    let mut x25519_pk = [0u8; X25519_PK_LEN];
    x25519_pk.copy_from_slice(&hello_buf[MLKEM1024_PK_LEN..]);

    let (cli_hs, session) = client_connect(&ServerHello { kem_pk, x25519_pk })
        .expect("PQC client_connect handshake failed");

    let mut cli_buf = [0u8; CLIENT_HELLO_LEN];
    cli_buf[..MLKEM1024_CT_LEN].copy_from_slice(&cli_hs.kem_ct);
    cli_buf[MLKEM1024_CT_LEN..].copy_from_slice(&cli_hs.x25519_pk);
    stream.write_all(&cli_buf).unwrap();

    (stream, session)
}

fn send_pqc_frame(stream: &mut TcpStream, session: &mut HybridSession, frame: &[u8]) -> Option<u8> {
    assert_eq!(frame.len(), FRAME_LEN);
    let sealed = session.send.seal(frame).expect("PQC seal failed");
    if stream.write_all(&sealed).is_err() {
        return None;
    }
    let mut reply_ct = [0u8; SEALED_DECISION_LEN];
    if stream.read_exact(&mut reply_ct).is_err() {
        return None;
    }
    let pt = session.recv.open(&reply_ct).ok()?;
    if pt.len() != 1 {
        return None;
    }
    Some(pt[0])
}

fn send_raw_unencrypted(payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(EDGE_ADDR).expect("connect to sf-edge failed");
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.write_all(payload);
    let _ = stream.shutdown(Shutdown::Write);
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

    // 1. Raw unencrypted HTTP/NemesIIS probe without PQC handshake -> silent drop at sf-edge
    let r1 = send_raw_unencrypted(b"GET /.../cookieless/../../etc/passwd HTTP/1.1\r\nHost: evil\r\n\r\n");
    assert!(r1.is_empty(), "Raw unencrypted probe must get 0-byte silent drop");
    println!("[PASS 1/7] Raw HTTP/NemesIIS without PQC tunnel -> 0-byte silent drop at sf-edge");

    let (mut stream, mut session) = open_pqc_session();

    // 2. Covert channel (trailing non-zero byte in 512-byte frame) inside PQC tunnel -> 0x00 Deny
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
    let r2 = send_pqc_frame(&mut stream, &mut session, &covert_frame);
    assert_eq!(r2, Some(0x00), "Covert trailing byte must be denied (0x00)");
    println!("[PASS 2/7] Covert padding smuggling over PQC tunnel -> Deny (0x00)");

    // 3. Valid request (1st execution) -> AllowExecute (0x01)
    let valid_frame = encode_frame(&t_legit, 10, p_ok).unwrap();
    let r3 = send_pqc_frame(&mut stream, &mut session, &valid_frame);
    assert_eq!(r3, Some(0x01), "First valid request must AllowExecute (0x01)");
    println!("[PASS 3/7] Valid capability request over PQC tunnel -> AllowExecute (0x01)");

    // 4. Legit retry within 5s window (same exact hash) -> AllowCached (0x02)
    let r4 = send_pqc_frame(&mut stream, &mut session, &valid_frame);
    assert_eq!(r4, Some(0x02), "Same-hash retry within 5s must AllowCached (0x02)");
    println!("[PASS 4/7] Same-hash retry -> AllowCached (0x02)");

    // 5. AI parameter tamper probe on fresh valid token -> Deny (0x00) + token burned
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
    let r5 = send_pqc_frame(&mut stream, &mut session, &tamper_frame);
    assert_eq!(r5, Some(0x00), "Tampered params must be denied (0x00)");
    println!("[PASS 5/7] AI parameter tamper -> Deny (0x00) + token burned");

    // 6. Follow-up with original valid params on burned token -> Deny (0x00)
    let orig_frame = encode_frame(&t_tamper, 10, b"amt=100").unwrap();
    let r6 = send_pqc_frame(&mut stream, &mut session, &orig_frame);
    assert_eq!(r6, Some(0x00), "Burned token must remain denied (0x00)");
    println!("[PASS 6/7] Retry after tamper burn -> permanently denied (0x00)");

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
    let r7a = send_pqc_frame(
        &mut stream,
        &mut session,
        &encode_frame(&t_canary, 99, b"admin_dump").unwrap(),
    );
    assert_eq!(r7a, Some(0x00));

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
    let r7b = send_pqc_frame(
        &mut stream,
        &mut session,
        &encode_frame(&t_after_canary, 10, b"normal").unwrap(),
    );
    assert_eq!(r7b, Some(0x00), "Frozen subject must be denied (0x00)");
    println!("[PASS 7/7] Canary hit -> entire subject permanently frozen (0x00)");

    println!("\nALL 7 PQC-ALIGNED GATEWAY ATTACK SCENARIOS PASSED!");
}
