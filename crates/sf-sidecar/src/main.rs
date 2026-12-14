#![forbid(unsafe_code)]

use sf_pqc::{
    client_connect, HybridSession, ServerHello, AEAD_TAG_LEN, MLKEM1024_CT_LEN, MLKEM1024_PK_LEN,
    X25519_PK_LEN,
};
use sf_wire::{encode_frame, hash_params, FRAME_LEN, MAX_PARAMS_LEN, TOKEN_LEN};
use std::collections::HashMap;
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HTTP_REQ: usize = 4096;
const MAX_CACHE_ENTRIES: usize = 4096;
const CACHE_TTL_SECS: u64 = 5;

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

    fn connect(&self) -> Option<(TcpStream, HybridSession)> {
        let mut edge = TcpStream::connect(&self.edge_addr).ok()?;
        let _ = edge.set_nodelay(true);
        let _ = edge.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = edge.set_write_timeout(Some(Duration::from_secs(1)));

        edge.write_all(PQC_KNOCK).ok()?;

        let mut hello_buf = [0u8; SERVER_HELLO_LEN];
        edge.read_exact(&mut hello_buf).ok()?;
        let mut kem_pk = [0u8; MLKEM1024_PK_LEN];
        kem_pk.copy_from_slice(&hello_buf[..MLKEM1024_PK_LEN]);
        let mut x25519_pk = [0u8; X25519_PK_LEN];
        x25519_pk.copy_from_slice(&hello_buf[MLKEM1024_PK_LEN..]);

        let (cli_hs, session) = client_connect(&ServerHello { kem_pk, x25519_pk }).ok()?;
        let mut cli_buf = [0u8; CLIENT_HELLO_LEN];
        cli_buf[..MLKEM1024_CT_LEN].copy_from_slice(&cli_hs.kem_ct);
        cli_buf[MLKEM1024_CT_LEN..].copy_from_slice(&cli_hs.x25519_pk);
        edge.write_all(&cli_buf).ok()?;

        eprintln!(
            "[sf-sidecar PID={}] PQC hybrid tunnel established -> {}",
            std::process::id(),
            self.edge_addr
        );
        Some((edge, session))
    }

    /// Ratcheted PQC request -> returns (decision_byte, ratchet_counter_after_step).
    fn query(&mut self, frame: &[u8; FRAME_LEN]) -> Option<(u8, u64)> {
        if self.conn.is_none() {
            self.conn = self.connect();
        }
        let (stream, session) = self.conn.as_mut()?;

        let Ok(ct_frame) = session.send.seal(frame) else {
            self.conn = None;
            return None;
        };
        if ct_frame.len() != SEALED_FRAME_LEN || stream.write_all(&ct_frame).is_err() {
            self.conn = None;
            return None;
        }

        let mut ct_resp = [0u8; SEALED_DECISION_LEN];
        if stream.read_exact(&mut ct_resp).is_err() {
            self.conn = None;
            return None;
        }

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

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttp> {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let mut header_end = None;

    while buf.len() < MAX_HTTP_REQ {
        let n = stream.read(&mut chunk).ok()?;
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
        let n = stream.read(&mut chunk[..need]).ok()?;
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
}

fn forward_upstream(upstream_addr: &str, action_id: u16, body: &[u8]) -> Option<Vec<u8>> {
    let mut up = TcpStream::connect(upstream_addr).ok()?;
    let _ = up.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = up.set_write_timeout(Some(Duration::from_secs(1)));

    let req_hdr = format!(
        "POST /action/{} HTTP/1.1\r\nHost: upstream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        action_id,
        body.len()
    );
    up.write_all(req_hdr.as_bytes()).ok()?;
    up.write_all(body).ok()?;

    let mut raw = Vec::new();
    up.take(65_536).read_to_end(&mut raw).ok()?;
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some(raw[pos + 4..].to_vec())
}

fn write_deny(stream: &mut TcpStream) {
    let _ = stream.write_all(
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
}

fn write_ok(stream: &mut TcpStream, status_hdr: &str, ratchet_step: u64, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nX-SF-Status: {}\r\nX-SF-PQC-Ratchet-Step: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_hdr,
        ratchet_step,
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
}

fn main() {
    let listen_addr = env::var("SF_SIDECAR_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let edge_addr = env::var("SF_EDGE_ADDR").unwrap_or_else(|_| "127.0.0.1:9000".into());
    let upstream_addr = env::var("SF_UPSTREAM_ADDR").unwrap_or_else(|_| "127.0.0.1:8081".into());

    let listener = TcpListener::bind(&listen_addr).expect("sf-sidecar bind failed");
    let mut edge_client = PqcEdgeClient::new(edge_addr.clone());
    let mut cache: HashMap<CacheKey, CachedResp> = HashMap::new();

    eprintln!(
        "[sf-sidecar PID={}] HTTP/JSON + PQC Ratchet adapter on {} -> edge {} -> upstream {}",
        std::process::id(),
        listen_addr,
        edge_addr,
        upstream_addr
    );

    for mut stream in listener.incoming().flatten() {
        let Some(req) = read_http_request(&mut stream) else {
            write_deny(&mut stream);
            continue;
        };

        let Some(frame) = encode_frame(&req.raw_token, req.action_id, &req.body) else {
            write_deny(&mut stream);
            continue;
        };
        let Some(params_hash) = hash_params(req.action_id, &req.body) else {
            write_deny(&mut stream);
            continue;
        };
        let token_id: [u8; 16] = req.raw_token[4..20].try_into().unwrap();
        let cache_key: CacheKey = (token_id, req.action_id, params_hash);
        let now = now_secs();

        match edge_client.query(&frame) {
            Some((0x01, step)) => {
                if let Some(up_body) = forward_upstream(&upstream_addr, req.action_id, &req.body) {
                    if cache.len() >= MAX_CACHE_ENTRIES {
                        cache.retain(|_, v| now.saturating_sub(v.stored_at) <= CACHE_TTL_SECS);
                    }
                    if cache.len() < MAX_CACHE_ENTRIES {
                        cache.insert(
                            cache_key,
                            CachedResp {
                                stored_at: now,
                                body: up_body.clone(),
                            },
                        );
                    }
                    write_ok(&mut stream, "EXECUTED", step, &up_body);
                } else {
                    write_deny(&mut stream);
                }
            }
            Some((0x02, step)) => {
                if let Some(entry) = cache.get(&cache_key) {
                    if now.saturating_sub(entry.stored_at) <= CACHE_TTL_SECS {
                        write_ok(&mut stream, "CACHED", step, &entry.body);
                        continue;
                    }
                }
                write_deny(&mut stream);
            }
            _ => write_deny(&mut stream),
        }
    }
}
