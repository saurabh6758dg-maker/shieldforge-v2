#![forbid(unsafe_code)]

use sf_pqc::{
    ClientHandshake, ServerHandshakeState, AEAD_TAG_LEN, MLKEM1024_CT_LEN, MLKEM1024_PK_LEN,
    X25519_PK_LEN,
};
use sf_wire::{disarm_and_reconstruct, FRAME_LEN};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const LISTEN_ADDR: &str = "127.0.0.1:9000";
const CORE_SOCK: &str = "/tmp/sf-core.sock";
const PQC_KNOCK: &[u8; 8] = b"SF02PQC1";
const SERVER_HELLO_LEN: usize = MLKEM1024_PK_LEN + X25519_PK_LEN;
const CLIENT_HELLO_LEN: usize = MLKEM1024_CT_LEN + X25519_PK_LEN;
const SEALED_FRAME_LEN: usize = FRAME_LEN + AEAD_TAG_LEN;
const SEALED_DECISION_LEN: usize = 1 + AEAD_TAG_LEN;
const MAX_ACTIVE_CONNS: usize = 64;

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn query_core(ipc_bytes: &[u8; 162]) -> u8 {
    let Ok(mut ipc) = UnixStream::connect(CORE_SOCK) else {
        return 0x00;
    };
    let _ = ipc.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = ipc.set_write_timeout(Some(Duration::from_millis(200)));

    if ipc.write_all(ipc_bytes).is_err() {
        return 0x00;
    }
    let mut decision = [0u8; 1];
    if ipc.read_exact(&mut decision).is_err() {
        return 0x00;
    }
    if decision[0] == 0x01 || decision[0] == 0x02 {
        decision[0]
    } else {
        0x00
    }
}

fn handle_client(mut stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    // 1. Dark Edge Knock: raw HTTP / port scanners turant 0-byte silent drop.
    let mut knock = [0u8; 8];
    if stream.read_exact(&mut knock).is_err() || &knock != PQC_KNOCK {
        return;
    }

    // 2. Hybrid Post-Quantum Handshake (ML-KEM-1024 + X25519).
    let Ok((srv_state, hello)) = ServerHandshakeState::generate() else {
        return;
    };
    let mut hello_buf = [0u8; SERVER_HELLO_LEN];
    hello_buf[..MLKEM1024_PK_LEN].copy_from_slice(&hello.kem_pk);
    hello_buf[MLKEM1024_PK_LEN..].copy_from_slice(&hello.x25519_pk);
    if stream.write_all(&hello_buf).is_err() {
        return;
    }

    let mut cli_buf = [0u8; CLIENT_HELLO_LEN];
    if stream.read_exact(&mut cli_buf).is_err() {
        return;
    }
    let mut kem_ct = [0u8; MLKEM1024_CT_LEN];
    kem_ct.copy_from_slice(&cli_buf[..MLKEM1024_CT_LEN]);
    let mut x25519_pk = [0u8; X25519_PK_LEN];
    x25519_pk.copy_from_slice(&cli_buf[MLKEM1024_CT_LEN..]);

    let Ok(mut session) = srv_state.accept(&ClientHandshake { kem_ct, x25519_pk }) else {
        return; // Invalid / non-contributory key -> 0-byte drop
    };

    eprintln!(
        "[sf-edge PID={}] PQC hybrid tunnel established (ML-KEM-1024 + X25519)",
        std::process::id()
    );

    // 3. Persistent ratcheted transport loop (idle timeout 30s).
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut ct_frame = [0u8; SEALED_FRAME_LEN];

    loop {
        if stream.read_exact(&mut ct_frame).is_err() {
            return;
        }

        // Tampered ciphertext / replay -> AEAD fail -> kill tunnel with 0 bytes.
        let Ok(pt_frame) = session.recv.open(&ct_frame) else {
            return;
        };
        if pt_frame.len() != FRAME_LEN {
            return;
        }

        // Content Disarm & Reconstruction (CDR) -> IPC to isolated sf-core.
        let decision = match disarm_and_reconstruct(&pt_frame) {
            Some(intent) => query_core(&intent.to_ipc_bytes()),
            None => 0x00,
        };

        // Constant-size 17-byte encrypted reply (zero length side-channel).
        let Ok(ct_reply) = session.send.seal(&[decision]) else {
            return;
        };
        if ct_reply.len() != SEALED_DECISION_LEN || stream.write_all(&ct_reply).is_err() {
            return;
        }
    }
}

fn main() {
    let listener = TcpListener::bind(LISTEN_ADDR).expect("sf-edge TCP bind failed");
    let active = Arc::new(AtomicUsize::new(0));
    eprintln!(
        "[sf-edge PID={}] Untrusted PQC+CDR edge listening on {} -> IPC {}",
        std::process::id(),
        LISTEN_ADDR,
        CORE_SOCK
    );

    for stream in listener.incoming().flatten() {
        let prev = active.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_ACTIVE_CONNS {
            active.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let guard = ConnGuard(Arc::clone(&active));
        thread::spawn(move || {
            let _guard = guard;
            handle_client(stream);
        });
    }
}
