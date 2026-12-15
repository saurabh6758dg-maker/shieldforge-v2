#![forbid(unsafe_code)]

use sf_cap::{
    CapToken, CapabilityCore, HashBurnLedger, HashSubjectSet, DEFAULT_RETRY_WINDOW_SECS,
    FLAG_SINGLE_USE, VERSION_V1,
};
use sf_vault::{
    generate_dual_entropy_pad, shamir_reconstruct, shamir_split, OtpPadPool,
    PersistentMonotonicCounter, VaultError,
};
use sf_wire::hash_params;
use sf_witness::{detect_equivocation, GovernanceProposal, ProposalState, TransparencyLog};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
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

struct ChildGuard(Vec<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_file("/tmp/sf-core.sock");
    }
}

fn run_gateway_up(args: &[String]) {
    let mut upstream = "127.0.0.1:8081".to_string();
    let mut listen = "127.0.0.1:8080".to_string();
    let mut edge = "127.0.0.1:9000".to_string();
    let mut demo_secs: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--upstream" if i + 1 < args.len() => {
                upstream = args[i + 1].clone();
                i += 2;
            }
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--edge" if i + 1 < args.len() => {
                edge = args[i + 1].clone();
                i += 2;
            }
            "--demo-seconds" if i + 1 < args.len() => {
                demo_secs = args[i + 1].parse().ok();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let key_raw = if env::var("SF_DEV_ALLOW_ENV_KEY").as_deref() == Ok("1") {
        let mut existing = env::var("SF_KEY_HEX")
            .expect("SF_KEY_HEX required when SF_DEV_ALLOW_ENV_KEY=1");
        let parsed = parse_key_hex(&existing).expect("SF_KEY_HEX must be 64 hex chars");
        existing.zeroize();
        Zeroizing::new(parsed)
    } else {
        if env::var("SF_KEY_HEX").is_ok() {
            eprintln!("[shieldforge] ignoring SF_KEY_HEX without SF_DEV_ALLOW_ENV_KEY=1");
        }
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).expect("OS CSPRNG failed");
        Zeroizing::new(buf)
    };

    let exe = env::current_exe().expect("current_exe failed");
    let bin_dir = exe.parent().expect("missing bin dir");

    let key_path = PathBuf::from(format!("/tmp/sf-cli-key-{}.key", std::process::id()));
    let _ = fs::remove_file(&key_path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    #[cfg(target_os = "linux")]
    {
        opts.custom_flags(0o400000);
    }
    let mut kf = opts.open(&key_path).expect("failed to atomically create 0600 keyfile");
    kf.write_all(&*key_raw).expect("failed to write sealed keyfile");
    kf.sync_all().expect("failed to sync sealed keyfile");
    drop(kf);
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400))
        .expect("failed to chmod 0400 keyfile");

    let core_child = Command::new(bin_dir.join("sf-core"))
        .env("SF_KEY_FILE", &key_path)
        .spawn()
        .expect("failed to start sf-core");
    thread::sleep(Duration::from_millis(250));
    let _ = fs::remove_file(&key_path);

    let edge_child = Command::new(bin_dir.join("sf-edge"))
        .spawn()
        .expect("failed to start sf-edge");
    thread::sleep(Duration::from_millis(150));

    let sidecar_child = Command::new(bin_dir.join("sf-sidecar"))
        .env("SF_SIDECAR_ADDR", &listen)
        .env("SF_EDGE_ADDR", &edge)
        .env("SF_UPSTREAM_ADDR", &upstream)
        .spawn()
        .expect("failed to start sf-sidecar");
    thread::sleep(Duration::from_millis(200));

    let _guard = ChildGuard(vec![sidecar_child, edge_child, core_child]);

    let minter = CapabilityCore::new(
        *key_raw,
        HashBurnLedger::default(),
        HashSubjectSet::default(),
        DEFAULT_RETRY_WINDOW_SECS,
    );
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let sample_params = br#"{"amt":100}"#;
    let sample_tok = minter
        .mint(CapToken {
            version: VERSION_V1,
            flags: FLAG_SINGLE_USE,
            action_id: 10,
            token_id: [0xA1; 16],
            subject_hash: [0x07; 16],
            params_hash: hash_params(10, sample_params).unwrap(),
            expires_at: expires,
            reserved: [0u8; 20],
            mac: [0u8; 32],
        })
        .encode();

    println!("\n=== SHIELDFORGE v2 PLANE B GATEWAY LIVE ===");
    println!("Sidecar HTTP/JSON : http://{}", listen);
    println!("PQC+CDR Dark Edge : {} (ML-KEM-1024 + X25519)", edge);
    println!("Isolated Core     : /tmp/sf-core.sock (mlock=4KB, PR_SET_DUMPABLE=0)");
    println!("Upstream Backend  : http://{}", upstream);
    println!("\nTest curl command (valid 5 mins):");
    println!(
        "curl -i -X POST http://{}/action/10 -H 'X-SF-Token: {}' -d '{{\"amt\":100}}'\n",
        listen,
        to_hex(&sample_tok)
    );

    if let Some(secs) = demo_secs {
        thread::sleep(Duration::from_secs(secs));
        println!("[shieldforge] Demo window ({}s) complete; shutting down cleanly.", secs);
    } else {
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
}

fn run_vault_demo() {
    println!("=== SHIELDFORGE v2 PLANE A: AIR-GAPPED VAULT + WITNESS DEMO ===");

    let pad = generate_dual_entropy_pad(128, b"EXTERNAL-QRNG-HARDWARE-SEED-0x9F2A").unwrap();
    let pad_backup = pad.clone();

    let shares = shamir_split(&pad_backup, 2, 3).unwrap();
    assert_eq!(
        shamir_reconstruct(&[shares[0].clone()], 2),
        Err(VaultError::InvalidThreshold)
    );
    let reconstructed_pad = shamir_reconstruct(&[shares[0].clone(), shares[2].clone()], 2).unwrap();
    assert_eq!(&*reconstructed_pad, &*pad_backup);
    println!("[PASS 1/5] Dual-Entropy OTP (128B) + Shamir 2-of-3 Split & Quorum Reconstruction");

    let dir = PathBuf::from("/tmp/sf-vault-cli-demo");
    let _ = fs::remove_dir_all(&dir);
    let counter = PersistentMonotonicCounter::open(&dir).unwrap();
    let mut pool = OtpPadPool::from_pad(pad, counter.read_offset().unwrap() as usize);

    let root_secret = b"MODEL-WEIGHTS-ROOT-KEY-2026";
    let mut sealed = pool.seal(root_secret).unwrap();
    counter.advance_to(pool.consumed_offset() as u64).unwrap();

    let decrypted = OtpPadPool::open_with_pad(&reconstructed_pad, &sealed).unwrap();
    assert_eq!(&*decrypted, root_secret);

    sealed.ciphertext[3] ^= 0x80;
    assert_eq!(
        OtpPadPool::open_with_pad(&reconstructed_pad, &sealed),
        Err(VaultError::MacVerificationFailed)
    );
    println!(
        "[PASS 2/5] Information-Theoretic OTP + Wegman-Carter MAC (tamper rejected, monotonic offset={})",
        counter.read_offset().unwrap()
    );

    let mut log_honest = TransparencyLog::default();
    log_honest.append(b"genesis:shamir-2-of-3");
    let idx = log_honest.append(b"unlock_request:model_root");
    let root = log_honest.root();
    let proof = log_honest.inclusion_proof(idx).unwrap();
    assert!(TransparencyLog::verify_inclusion(
        &root,
        b"unlock_request:model_root",
        &proof
    ));

    let mut log_rogue = TransparencyLog::default();
    log_rogue.append(b"genesis:shamir-2-of-3");
    log_rogue.append(b"rogue_exfiltrate_request");

    let signer = sf_witness::WitnessSigner::from_seed([0x77; 16], &[0x33; 32]);
    let h1 = signer.sign_head(&log_honest);
    let h2 = signer.sign_head(&log_rogue);
    assert!(detect_equivocation(&h1, &h2, signer.verifying_key()).is_some());
    println!("[PASS 3/5] PQ Merkle Transparency Log + Anti-Equivocation Split-View Fraud Proof");

    let g1 = [1u8; 16];
    let g2 = [2u8; 16];
    let g3 = [3u8; 16];

    let mut expired_prop =
        GovernanceProposal::new([0x11; 32], 2, vec![g1, g2, g3], 1_000, 2_000).unwrap();
    expired_prop.approve(g1, 500).unwrap();
    expired_prop.approve(g2, 600).unwrap();
    assert!(expired_prop.try_execute(2_001).is_err());
    assert_eq!(expired_prop.state, ProposalState::Cancelled);
    println!("[PASS 4/5] Time-Lock Expiry -> Automatic Cancel (Zero Auto-Approve)");

    let mut valid_prop =
        GovernanceProposal::new([0x22; 32], 2, vec![g1, g2, g3], 1_000, 2_000).unwrap();
    valid_prop.approve(g1, 500).unwrap();
    valid_prop.approve(g3, 700).unwrap();
    valid_prop.confirm_second_stage(g2, 1_100).unwrap();
    valid_prop.try_execute(1_101).unwrap();
    assert_eq!(valid_prop.state, ProposalState::Executed);
    println!("[PASS 5/5] 2-of-3 Quorum + Time-Lock Elapsed + Second Confirmation -> Executed");

    drop(counter);
    let _ = fs::remove_dir_all(&dir);
    println!("\nALL 5 PLANE A VAULT & WITNESS CHECKS PASSED!");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("up") => run_gateway_up(&args[1..]),
        Some("vault-demo") => run_vault_demo(),
        _ => {
            eprintln!("SHIELDFORGE v2 Unified CLI");
            eprintln!("Usage:");
            eprintln!("  shieldforge up [--upstream 127.0.0.1:8081] [--listen 127.0.0.1:8080] [--demo-seconds N]");
            eprintln!("  shieldforge vault-demo");
            std::process::exit(2);
        }
    }
}
