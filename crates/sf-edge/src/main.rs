#![forbid(unsafe_code)]

use sf_pqc::{
    ClientHandshake, ServerHandshakeState, AEAD_TAG_LEN, MLKEM1024_CT_LEN, MLKEM1024_PK_LEN,
    X25519_PK_LEN,
};
use sf_wire::{disarm_and_reconstruct, FRAME_LEN, IPC_INTENT_LEN};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const LISTEN_ADDR: &str = "127.0.0.1:9000";
const CORE_SOCK: &str = "/tmp/sf-core.sock";
const PQC_KNOCK: &[u8; 8] = b"SF02PQC1";
const SERVER_HELLO_LEN: usize = MLKEM1024_PK_LEN + X25519_PK_LEN;
const CLIENT_HELLO_LEN: usize = MLKEM1024_CT_LEN + X25519_PK_LEN;
const SEALED_FRAME_LEN: usize = FRAME_LEN + AEAD_TAG_LEN;
const SEALED_DECISION_LEN: usize = 1 + AEAD_TAG_LEN;

const MAX_ACTIVE_CONNS: usize = 1024;
const HANDSHAKE_DEADLINE: Duration = Duration::from_millis(500);
const IPC_DEADLINE: Duration = Duration::from_millis(200);
const IDLE_DEADLINE: Duration = Duration::from_secs(30);

const MAX_TRACKED_IPS: usize = 10_000;
const IP_BURST_CAPACITY: f64 = 32.0;
const IP_REFILL_PER_SEC: f64 = 16.0;

struct Bucket {
    tokens: f64,
    last: Instant,
}

struct IpRateLimiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl IpRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let Ok(mut map) = self.buckets.lock() else {
            return false;
        };
        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&ip) {
            map.retain(|_, b| now.duration_since(b.last) < Duration::from_secs(60));
            if map.len() >= MAX_TRACKED_IPS {
                if let Some((&oldest_ip, _)) = map.iter().min_by_key(|(_, b)| b.last) {
                    map.remove(&oldest_ip);
                }
            }
        }
        let entry = map.entry(ip).or_insert(Bucket {
            tokens: IP_BURST_CAPACITY,
            last: now,
        });
        let elapsed = now.duration_since(entry.last).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * IP_REFILL_PER_SEC).min(IP_BURST_CAPACITY);
        entry.last = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

async fn query_core(ipc_bytes: [u8; IPC_INTENT_LEN]) -> u8 {
    let res = timeout(IPC_DEADLINE, async {
        let mut ipc = UnixStream::connect(CORE_SOCK).await.ok()?;
        ipc.write_all(&ipc_bytes).await.ok()?;
        let mut decision = [0u8; 1];
        ipc.read_exact(&mut decision).await.ok()?;
        Some(decision[0])
    })
    .await;

    match res {
        Ok(Some(0x01)) => 0x01,
        Ok(Some(0x02)) => 0x02,
        _ => 0x00,
    }
}

async fn handle_client(mut stream: TcpStream) {
    let _ = stream.set_nodelay(true);

    // 1 + 2. Total 500ms deadline for Dark Edge Knock + ML-KEM-1024/X25519 Handshake (defeats Slowloris).
    let hs_result = timeout(HANDSHAKE_DEADLINE, async {
        let mut knock = [0u8; 8];
        stream.read_exact(&mut knock).await.ok()?;
        if &knock != PQC_KNOCK {
            return None;
        }

        let (srv_state, hello) = ServerHandshakeState::generate().ok()?;
        let mut hello_buf = [0u8; SERVER_HELLO_LEN];
        hello_buf[..MLKEM1024_PK_LEN].copy_from_slice(&hello.kem_pk);
        hello_buf[MLKEM1024_PK_LEN..].copy_from_slice(&hello.x25519_pk);
        stream.write_all(&hello_buf).await.ok()?;

        let mut cli_buf = [0u8; CLIENT_HELLO_LEN];
        stream.read_exact(&mut cli_buf).await.ok()?;
        let mut kem_ct = [0u8; MLKEM1024_CT_LEN];
        kem_ct.copy_from_slice(&cli_buf[..MLKEM1024_CT_LEN]);
        let mut x25519_pk = [0u8; X25519_PK_LEN];
        x25519_pk.copy_from_slice(&cli_buf[MLKEM1024_CT_LEN..]);

        srv_state.accept(&ClientHandshake { kem_ct, x25519_pk }).ok()
    })
    .await;

    let Ok(Some(mut session)) = hs_result else {
        return; // Timeout / invalid knock / bad key -> 0-byte silent drop
    };

    eprintln!(
        "[sf-edge PID={}] PQC hybrid tunnel established (ML-KEM-1024 + X25519)",
        std::process::id()
    );

    // 3. Async ratcheted transport loop with strict idle deadline.
    let mut ct_frame = [0u8; SEALED_FRAME_LEN];
    loop {
        if timeout(IDLE_DEADLINE, stream.read_exact(&mut ct_frame))
            .await
            .map_or(true, |r| r.is_err())
        {
            return;
        }

        let Ok(pt_frame) = session.recv.open(&ct_frame) else {
            return;
        };
        if pt_frame.len() != FRAME_LEN {
            return;
        }

        let decision = match disarm_and_reconstruct(&pt_frame) {
            Some(intent) => query_core(intent.to_ipc_bytes()).await,
            None => 0x00,
        };

        let Ok(ct_reply) = session.send.seal(&[decision]) else {
            return;
        };
        if ct_reply.len() != SEALED_DECISION_LEN {
            return;
        }
        if timeout(HANDSHAKE_DEADLINE, stream.write_all(&ct_reply))
            .await
            .map_or(true, |r| r.is_err())
        {
            return;
        }
    }
}

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind(LISTEN_ADDR)
        .await
        .expect("sf-edge TCP bind failed");
    let sem = Arc::new(Semaphore::new(MAX_ACTIVE_CONNS));
    let limiter = Arc::new(IpRateLimiter::new());

    eprintln!(
        "[sf-edge PID={}] Async PQC+CDR edge listening on {} -> IPC {} (max_conns={}, handshake_timeout=500ms)",
        std::process::id(),
        LISTEN_ADDR,
        CORE_SOCK,
        MAX_ACTIVE_CONNS
    );

    loop {
        let Ok((stream, addr)) = listener.accept().await else {
            continue;
        };
        if !limiter.allow(addr.ip(), Instant::now()) {
            drop(stream);
            continue;
        }
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            handle_client(stream).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rate_limiter_enforces_burst_and_refills() {
        let rl = IpRateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Instant::now();

        for _ in 0..32 {
            assert!(rl.allow(ip, t0));
        }
        // 33rd immediate connection must be dropped
        assert!(!rl.allow(ip, t0));
        // After 1 second, tokens refill
        assert!(rl.allow(ip, t0 + Duration::from_secs(1)));
    }
}
