#![forbid(unsafe_code)]

use sf_pqc::{
    client_connect, compute_handshake_mac, HybridSession, ServerHello, AEAD_TAG_LEN,
    MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, X25519_PK_LEN,
};
use sf_wire::{encode_frame, hash_params, FRAME_LEN, MAX_PARAMS_LEN, TOKEN_LEN};
use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;

const MAX_HTTP_REQ: usize = 4096;
const MAX_CACHE_ENTRIES: usize = 4096;
const CACHE_TTL_SECS: u64 = 5;
const MAX_ACTIVE_HTTP: usize = 512;
const HTTP_READ_DEADLINE: Duration = Duration::from_millis(500);
const EDGE_IO_DEADLINE: Duration = Duration::from_secs(1);
const UPSTREAM_DEADLINE: Duration = Duration::from_secs(2);

const PQC_KNOCK: &[u8; 8] = b"SF02PQC1";
const SERVER_HELLO_LEN: usize = MLKEM1024_PK_LEN + X25519_PK_LEN;
const CLIENT_HELLO_LEN: usize = MLKEM1024_CT_LEN + X25519_PK_LEN;
const SEALED_FRAME_LEN: usize = FRAME_LEN + AEAD_TAG_LEN;
const SEALED_DECISION_LEN: usize = 1 + AEAD_TAG_LEN;

type CacheKey = ([u8; 16], u16, [u8; 32]);

struct CachedResp {
    stored_at: u64,
    body: Vec<u8>,
}

struct ParsedHttp {
    action_id: u16,
    raw_token: [u8; TOKEN_LEN],
    body: Vec<u8>,
}

struct PqcEdgeClient {
    edge_addr: String,
    conn: Option<(TcpStream, HybridSession)>,
}

impl PqcEdgeClient {
    fn new(edge_addr: String) -> Self {
        Self {
            edge_addr,
            conn: None,
        }
    }

    async fn connect(&self) -> Option<(TcpStream, HybridSession)> {
        timeout(EDGE_IO_DEADLINE, async {
            let mut edge = TcpStream::connect(&self.edge_addr).await.ok()?;
            let _ = edge.set_nodelay(true);

            edge.write_all(PQC_KNOCK).await.ok()?;

            let mut hello_buf = [0u8; SERVER_HELLO_LEN];
            edge.read_exact(&mut hello_buf).await.ok()?;
            let mut kem_pk = [0u8; MLKEM1024_PK_LEN];
            kem_pk.copy_from_slice(&hello_buf[..MLKEM1024_PK_LEN]);
            let mut x25519_pk = [0u8; X25519_PK_LEN];
            x25519_pk.copy_from_slice(&hello_buf[MLKEM1024_PK_LEN..]);

            let (cli_hs, session) = client_connect(&ServerHello { kem_pk, x25519_pk }).ok()?;
            let mut cli_buf = [0u8; CLIENT_HELLO_LEN];
            cli_buf[..MLKEM1024_CT_LEN].copy_from_slice(&cli_hs.kem_ct);
            cli_buf[MLKEM1024_CT_LEN..].copy_from_slice(&cli_hs.x25519_pk);
            edge.write_all(&cli_buf).await.ok()?;

            if let Some(psk) = load_edge_psk() {
                let auth_mac = compute_handshake_mac(
                    &psk,
                    &kem_pk,
                    &x25519_pk,
                    &cli_hs.kem_ct,
                    &cli_hs.x25519_pk,
                );
                edge.write_all(&auth_mac).await.ok()?;
            }

            eprintln!(
                "[sf-sidecar PID={}] PQC hybrid tunnel established -> {}",
                std::process::id(),
                self.edge_addr
            );
            Some((edge, session))
        })
        .await
        .ok()
        .flatten()
    }

    async fn query_once(&mut self, frame: &[u8; FRAME_LEN]) -> Option<(u8, u64)> {
        let (stream, session) = self.conn.as_mut()?;

        let Ok(ct_frame) = session.send.seal(frame) else {
            self.conn = None;
            return None;
        };
        if ct_frame.len() != SEALED_FRAME_LEN {
            self.conn = None;
            return None;
        }

        let io_res = timeout(EDGE_IO_DEADLINE, async {
            stream.write_all(&ct_frame).await.ok()?;
            let mut ct_resp = [0u8; SEALED_DECISION_LEN];
            stream.read_exact(&mut ct_resp).await.ok()?;
            Some(ct_resp)
        })
        .await;

        let Ok(Some(ct_resp)) = io_res else {
            self.conn = None;
            return None;
        };

        let Ok(pt_resp) = session.recv.open(&ct_resp) else {
            self.conn = None;
            return None;
        };
        if pt_resp.len() != 1 {
            self.conn = None;
            return None;
        }
        Some((pt_resp[0], session.send.counter()))
    }

    async fn query(&mut self, frame: &[u8; FRAME_LEN]) -> Option<(u8, u64)> {
        let had_existing = self.conn.is_some();
        if !had_existing {
            self.conn = self.connect().await;
        }
        if let Some(res) = self.query_once(frame).await {
            return Some(res);
        }
        if had_existing {
            self.conn = self.connect().await;
            return self.query_once(frame).await;
        }
        None
    }
}

fn load_edge_psk() -> Option<[u8; 32]> {
    let hex = env::var("SF_EDGE_AUTH_PSK_HEX").ok()?;
    let b = hex.trim().as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (b[2 * i] as char).to_digit(16)? as u8;
        let lo = (b[2 * i + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock error")
        .as_secs()
}

fn decode_hex_token(hex: &str) -> Option<[u8; TOKEN_LEN]> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != TOKEN_LEN * 2 {
        return None;
    }
    let mut out = [0u8; TOKEN_LEN];
    for i in 0..TOKEN_LEN {
        let hi = (bytes[2 * i] as char).to_digit(16)? as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

async fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttp> {
    // Hard total 500ms deadline for the entire HTTP headers + body (defeats Slowloris).
    timeout(HTTP_READ_DEADLINE, async {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 512];
        let mut header_end = None;

        while buf.len() < MAX_HTTP_REQ {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                break;
            }
        }

        let body_start = header_end?;
        let header_str = std::str::from_utf8(&buf[..body_start - 4]).ok()?;
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?;
        let path = parts.next()?;
        let _version = parts.next()?;

        if method != "POST" || parts.next().is_some() {
            return None;
        }
        let action_id: u16 = path.strip_prefix("/action/")?.parse().ok()?;

        let mut content_len: usize = 0;
        let mut token_hex: Option<&str> = None;

        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().ok()?;
                } else if k.eq_ignore_ascii_case("x-sf-token") {
                    token_hex = Some(v.trim());
                }
            }
        }

        if content_len > MAX_PARAMS_LEN {
            return None;
        }
        let raw_token = decode_hex_token(token_hex?)?;

        while buf.len() < body_start + content_len {
            let need = (body_start + content_len - buf.len()).min(chunk.len());
            let n = stream.read(&mut chunk[..need]).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        if buf.len() != body_start + content_len {
            return None;
        }

        Some(ParsedHttp {
            action_id,
            raw_token,
            body: buf[body_start..body_start + content_len].to_vec(),
        })
    })
    .await
    .ok()
    .flatten()
}

async fn forward_upstream(upstream_addr: &str, action_id: u16, body: &[u8]) -> Option<Vec<u8>> {
    timeout(UPSTREAM_DEADLINE, async {
        let mut up = TcpStream::connect(upstream_addr).await.ok()?;
        let req_hdr = format!(
            "POST /action/{} HTTP/1.1\r\nHost: upstream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            action_id,
            body.len()
        );
        up.write_all(req_hdr.as_bytes()).await.ok()?;
        up.write_all(body).await.ok()?;

        let mut raw = Vec::new();
        up.take(65_536).read_to_end(&mut raw).await.ok()?;
        let pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        Some(raw[pos + 4..].to_vec())
    })
    .await
    .ok()
    .flatten()
}

async fn write_deny(stream: &mut TcpStream) {
    let _ = stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
}

async fn write_ok(stream: &mut TcpStream, status_hdr: &str, _ratchet_step: u64, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nX-SF-Status: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_hdr,
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes()).await;
    let _ = stream.write_all(body).await;
}

async fn handle_http(
    mut stream: TcpStream,
    edge_client: Arc<Mutex<PqcEdgeClient>>,
    cache: Arc<Mutex<HashMap<CacheKey, CachedResp>>>,
    upstream_addr: Arc<String>,
) {
    let Some(req) = read_http_request(&mut stream).await else {
        write_deny(&mut stream).await;
        return;
    };

    let Some(frame) = encode_frame(&req.raw_token, req.action_id, &req.body) else {
        write_deny(&mut stream).await;
        return;
    };
    let Some(params_hash) = hash_params(req.action_id, &req.body) else {
        write_deny(&mut stream).await;
        return;
    };
    let token_id: [u8; 16] = req.raw_token[4..20].try_into().unwrap();
    let cache_key: CacheKey = (token_id, req.action_id, params_hash);
    let now = now_secs();

    let edge_res = {
        let mut client = edge_client.lock().await;
        client.query(&frame).await
    };

    match edge_res {
        Some((0x01, step)) => {
            if let Some(up_body) = forward_upstream(&upstream_addr, req.action_id, &req.body).await {
                {
                    let mut map = cache.lock().await;
                    if map.len() >= MAX_CACHE_ENTRIES {
                        map.retain(|_, v| now.saturating_sub(v.stored_at) <= CACHE_TTL_SECS);
                    }
                    if map.len() < MAX_CACHE_ENTRIES {
                        map.insert(
                            cache_key,
                            CachedResp {
                                stored_at: now,
                                body: up_body.clone(),
                            },
                        );
                    }
                }
                write_ok(&mut stream, "EXECUTED", step, &up_body).await;
            } else {
                write_deny(&mut stream).await;
            }
        }
        Some((0x02, step)) => {
            let cached = {
                let map = cache.lock().await;
                map.get(&cache_key).and_then(|entry| {
                    if now.saturating_sub(entry.stored_at) <= CACHE_TTL_SECS {
                        Some(entry.body.clone())
                    } else {
                        None
                    }
                })
            };
            if let Some(body) = cached {
                write_ok(&mut stream, "CACHED", step, &body).await;
            } else {
                write_deny(&mut stream).await;
            }
        }
        _ => write_deny(&mut stream).await,
    }
}

#[tokio::main]
async fn main() {
    let listen_addr = env::var("SF_SIDECAR_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let edge_addr = env::var("SF_EDGE_ADDR").unwrap_or_else(|_| "127.0.0.1:9000".into());
    let upstream_addr = Arc::new(
        env::var("SF_UPSTREAM_ADDR").unwrap_or_else(|_| "127.0.0.1:8081".into()),
    );

    let listener = TcpListener::bind(&listen_addr)
        .await
        .expect("sf-sidecar bind failed");
    let edge_client = Arc::new(Mutex::new(PqcEdgeClient::new(edge_addr.clone())));
    let cache = Arc::new(Mutex::new(HashMap::<CacheKey, CachedResp>::new()));
    let sem = Arc::new(Semaphore::new(MAX_ACTIVE_HTTP));

    eprintln!(
        "[sf-sidecar PID={}] Async HTTP/JSON + PQC Ratchet adapter on {} -> edge {} -> upstream {} (max_http={})",
        std::process::id(),
        listen_addr,
        edge_addr,
        upstream_addr,
        MAX_ACTIVE_HTTP
    );

    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let edge_c = Arc::clone(&edge_client);
        let cache_c = Arc::clone(&cache);
        let up_c = Arc::clone(&upstream_addr);
        tokio::spawn(async move {
            let _permit = permit;
            handle_http(stream, edge_c, cache_c, up_c).await;
        });
    }
}
