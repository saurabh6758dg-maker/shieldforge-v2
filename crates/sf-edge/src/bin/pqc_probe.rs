#![forbid(unsafe_code)]

use sf_pqc::{
    client_connect, ServerHello, AEAD_TAG_LEN, MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, X25519_PK_LEN,
};
use sf_wire::FRAME_LEN;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

const EDGE_ADDR: &str = "127.0.0.1:9000";
const PQC_KNOCK: &[u8; 8] = b"SF02PQC1";
const SERVER_HELLO_LEN: usize = MLKEM1024_PK_LEN + X25519_PK_LEN;
const CLIENT_HELLO_LEN: usize = MLKEM1024_CT_LEN + X25519_PK_LEN;

fn main() {
    // Probe 1: Raw HTTP / NemesIIS smuggling straight to PQC edge -> 0-byte drop
    {
        let mut s = TcpStream::connect(EDGE_ADDR).expect("connect failed");
        s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        s.write_all(b"GET /.../cookieless/../../etc/passwd HTTP/1.1\r\nHost: evil\r\n\r\n")
            .unwrap();
        let _ = s.shutdown(Shutdown::Write);
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        assert!(resp.is_empty(), "Raw HTTP must get 0-byte silent drop");
        println!("[PASS 1/3] Raw HTTP/NemesIIS smuggling -> 0-byte Dark Edge silent drop");
    }

    // Probe 2: Malicious all-zero X25519 key in PQC handshake -> rejected with 0 bytes
    {
        let mut s = TcpStream::connect(EDGE_ADDR).expect("connect failed");
        s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        s.write_all(PQC_KNOCK).unwrap();
        let mut hello_buf = [0u8; SERVER_HELLO_LEN];
        s.read_exact(&mut hello_buf).unwrap();

        let bad_cli = [0u8; CLIENT_HELLO_LEN]; // All-zero non-contributory X25519 pk
        s.write_all(&bad_cli).unwrap();
        s.write_all(&[0xAA; FRAME_LEN + AEAD_TAG_LEN]).unwrap();
        let _ = s.shutdown(Shutdown::Write);

        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        assert!(resp.is_empty(), "Zero X25519 key must be silently dropped");
        println!("[PASS 2/3] Non-contributory zero X25519 handshake -> 0-byte silent drop");
    }

    // Probe 3: Valid ML-KEM-1024 + X25519 handshake, then MITM 1-bit flip -> tunnel killed
    {
        let mut s = TcpStream::connect(EDGE_ADDR).expect("connect failed");
        s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        s.write_all(PQC_KNOCK).unwrap();

        let mut hello_buf = [0u8; SERVER_HELLO_LEN];
        s.read_exact(&mut hello_buf).unwrap();
        let mut kem_pk = [0u8; MLKEM1024_PK_LEN];
        kem_pk.copy_from_slice(&hello_buf[..MLKEM1024_PK_LEN]);
        let mut x25519_pk = [0u8; X25519_PK_LEN];
        x25519_pk.copy_from_slice(&hello_buf[MLKEM1024_PK_LEN..]);

        let (cli_hs, mut sess) = client_connect(&ServerHello { kem_pk, x25519_pk }).unwrap();
        let mut cli_buf = [0u8; CLIENT_HELLO_LEN];
        cli_buf[..MLKEM1024_CT_LEN].copy_from_slice(&cli_hs.kem_ct);
        cli_buf[MLKEM1024_CT_LEN..].copy_from_slice(&cli_hs.x25519_pk);
        s.write_all(&cli_buf).unwrap();

        let mut ct = sess.send.seal(&[0x42; FRAME_LEN]).unwrap();
        ct[12] ^= 0x01; // Active MITM 1-bit ciphertext flip
        s.write_all(&ct).unwrap();
        let _ = s.shutdown(Shutdown::Write);

        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        assert!(resp.is_empty(), "MITM 1-bit flip must kill tunnel with 0 bytes");
        println!("[PASS 3/3] MITM 1-bit ciphertext tamper -> Poly1305 fail & tunnel killed (0 bytes)");
    }

    println!("\nALL 3 LIVE PQC TRANSPORT ADVERSARIAL PROBES PASSED!");
}
