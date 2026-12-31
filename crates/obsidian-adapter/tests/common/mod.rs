#![allow(dead_code, unused_imports)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest as Sha2Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

/// A local test server with recorded metadata.
pub struct TestServer {
    pub addr: SocketAddr,
    pub targets: Arc<Mutex<Vec<(String, u16)>>>,
    pub accepted: Arc<AtomicUsize>,
    pub active: Arc<AtomicUsize>,
    pub datagrams: Arc<AtomicUsize>,
    handles: Vec<JoinHandle<()>>,
}

impl TestServer {
    pub fn abort(&self) {
        for h in &self.handles {
            h.abort();
        }
    }

    pub fn target_seen(&self, host: &str, port: u16) -> bool {
        self.targets
            .lock()
            .unwrap()
            .iter()
            .any(|(h, p)| h == host && *p == port)
    }

    pub async fn wait_idle(active: &Arc<AtomicUsize>, label: &str) {
        for _ in 0..100 {
            if active.load(Ordering::SeqCst) == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{label}: server connections did not close");
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.abort();
    }
}

type ServerState = (
    Arc<Mutex<Vec<(String, u16)>>>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
);

fn new_state(_addr: SocketAddr) -> ServerState {
    (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    )
}

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// Plain TCP / UDP echo servers
// ---------------------------------------------------------------------------

pub async fn spawn_tcp_echo(bind: &str) -> TestServer {
    let listener = TcpListener::bind(bind).await.expect("bind TCP echo");
    let addr = listener.local_addr().unwrap();
    let (targets, accepted, active, datagrams) = new_state(addr);
    let acc = accepted.clone();
    let act = active.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            acc.fetch_add(1, Ordering::SeqCst);
            act.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveGuard(act.clone());
            tokio::spawn(async move {
                let _guard = guard;
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    TestServer {
        addr,
        targets,
        accepted,
        active,
        datagrams,
        handles: vec![handle],
    }
}

pub async fn spawn_udp_echo(bind: &str) -> TestServer {
    let sock = UdpSocket::bind(bind).await.expect("bind UDP echo");
    let addr = sock.local_addr().unwrap();
    let (targets, accepted, active, datagrams) = new_state(addr);
    let dgrams = datagrams.clone();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            dgrams.fetch_add(1, Ordering::SeqCst);
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    TestServer {
        addr,
        targets,
        accepted,
        active,
        datagrams,
        handles: vec![handle],
    }
}

// ---------------------------------------------------------------------------
// Shadowsocks AEAD test server (TCP and UDP on the same port)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum SsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha,
    XChaCha,
}

impl SsCipher {
    fn parse(name: &str) -> Self {
        match name {
            "aes-128-gcm" => SsCipher::Aes128Gcm,
            "aes-256-gcm" => SsCipher::Aes256Gcm,
            "chacha20-ietf-poly1305" => SsCipher::ChaCha,
            "xchacha20-ietf-poly1305" => SsCipher::XChaCha,
            other => panic!("unexpected test cipher {}", other),
        }
    }
    fn salt_size(self) -> usize {
        match self {
            SsCipher::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn key_size(self) -> usize {
        match self {
            SsCipher::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn nonce_size(self) -> usize {
        match self {
            SsCipher::XChaCha => 24,
            _ => 12,
        }
    }
}

fn ss_master(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        let d = h.finalize();
        prev = d.to_vec();
        out.extend_from_slice(&d);
    }
    out.truncate(key_len);
    out
}

fn ss_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master);
    let mut okm = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut okm).expect("hkdf expand");
    okm
}

fn ss_seal(kind: SsCipher, key: &[u8], nonce: &[u8], plain: &[u8]) -> Vec<u8> {
    match kind {
        SsCipher::Aes128Gcm => Aes128Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .unwrap(),
        SsCipher::Aes256Gcm => Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .unwrap(),
        SsCipher::ChaCha => ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .encrypt(
                chacha20poly1305::Nonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .unwrap(),
        SsCipher::XChaCha => XChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .encrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .unwrap(),
    }
}

fn ss_open(kind: SsCipher, key: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    let res = match kind {
        SsCipher::Aes128Gcm => Aes128Gcm::new_from_slice(key).unwrap().decrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload { msg: ct, aad: &[] },
        ),
        SsCipher::Aes256Gcm => Aes256Gcm::new_from_slice(key).unwrap().decrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload { msg: ct, aad: &[] },
        ),
        SsCipher::ChaCha => ChaCha20Poly1305::new_from_slice(key).unwrap().decrypt(
            chacha20poly1305::Nonce::from_slice(nonce),
            Payload { msg: ct, aad: &[] },
        ),
        SsCipher::XChaCha => XChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &[] }),
    };
    res.map_err(|_| "shadowsocks decrypt failed".to_string())
}

fn ss_incr_nonce(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

fn ss_decode_addr(buf: &[u8]) -> Option<(usize, String, u16)> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        1 if buf.len() >= 7 => {
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((7, ip.to_string(), port))
        }
        4 if buf.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((19, Ipv6Addr::from(o).to_string(), port))
        }
        3 if buf.len() >= 2 => {
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8(buf[2..2 + len].to_vec()).ok()?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Some((2 + len + 2, host, port))
        }
        _ => None,
    }
}

async fn ss_write_frame(
    stream: &mut TcpStream,
    kind: SsCipher,
    key: &[u8],
    nonce: &mut [u8],
    payload: &[u8],
) -> Result<(), String> {
    let len_ct = ss_seal(kind, key, nonce, &(payload.len() as u16).to_be_bytes());
    ss_incr_nonce(nonce);
    let payload_ct = ss_seal(kind, key, nonce, payload);
    ss_incr_nonce(nonce);
    stream.write_all(&len_ct).await.map_err(|e| e.to_string())?;
    stream
        .write_all(&payload_ct)
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())
}

async fn ss_handle_tcp(
    mut stream: TcpStream,
    kind: SsCipher,
    master: Vec<u8>,
    targets: Arc<Mutex<Vec<(String, u16)>>>,
) {
    eprintln!("SS-HANDLER: start");
    let salt_size = kind.salt_size();
    let nonce_size = kind.nonce_size();
    let mut salt = vec![0u8; salt_size];
    if stream.read_exact(&mut salt).await.is_err() {
        eprintln!("SS: salt read failed");
        return;
    }
    let subkey = ss_subkey(&master, &salt, kind.key_size());
    let mut nonce = vec![0u8; nonce_size];
    let mut len_ct = [0u8; 18];
    if stream.read_exact(&mut len_ct).await.is_err() {
        eprintln!("SS-HANDLER: len_ct read failed");
        return;
    }
    let Ok(len_plain) = ss_open(kind, &subkey, &nonce, &len_ct) else {
        eprintln!("SS: len_ct open failed");
        return;
    };
    if len_plain.len() != 2 {
        eprintln!("SS-HANDLER: bad len_plain len={}", len_plain.len());
        return;
    }
    let plen = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    ss_incr_nonce(&mut nonce);
    let mut payload_ct = vec![0u8; plen + 16];
    if stream.read_exact(&mut payload_ct).await.is_err() {
        eprintln!("SS-HANDLER: payload_ct read failed");
        return;
    }
    let Ok(payload) = ss_open(kind, &subkey, &nonce, &payload_ct) else {
        eprintln!("SS: payload open failed");
        return;
    };
    ss_incr_nonce(&mut nonce);
    let Some((consumed, host, port)) = ss_decode_addr(&payload) else {
        eprintln!("SS: decode_addr failed, payload={:?}", payload);
        return;
    };
    targets.lock().unwrap().push((host, port));
    let initial = payload[consumed..].to_vec();

    let mut resp_salt = vec![0u8; salt_size];
    rand::thread_rng().fill_bytes(&mut resp_salt);
    let resp_key = ss_subkey(&master, &resp_salt, kind.key_size());
    if stream.write_all(&resp_salt).await.is_err() {
        eprintln!("SS-HANDLER: write resp_salt failed");
        return;
    }
    eprintln!(
        "SS-HANDLER: resp_salt written, initial_len={}",
        initial.len()
    );
    let mut resp_nonce = vec![0u8; nonce_size];
    if !initial.is_empty()
        && ss_write_frame(&mut stream, kind, &resp_key, &mut resp_nonce, &initial)
            .await
            .is_err()
    {
        eprintln!("SS-HANDLER: initial write failed");
        return;
    }
    eprintln!("SS-HANDLER: entering loop");
    loop {
        let mut lct = [0u8; 18];
        if stream.read_exact(&mut lct).await.is_err() {
            break;
        }
        let Ok(lp) = ss_open(kind, &subkey, &nonce, &lct) else {
            break;
        };
        if lp.len() != 2 {
            break;
        }
        let n = u16::from_be_bytes([lp[0], lp[1]]) as usize;
        ss_incr_nonce(&mut nonce);
        let mut pct = vec![0u8; n + 16];
        if stream.read_exact(&mut pct).await.is_err() {
            break;
        }
        let Ok(data) = ss_open(kind, &subkey, &nonce, &pct) else {
            break;
        };
        ss_incr_nonce(&mut nonce);
        if ss_write_frame(&mut stream, kind, &resp_key, &mut resp_nonce, &data)
            .await
            .is_err()
        {
            eprintln!("SS-HANDLER: write_frame failed in loop");
            break;
        }
    }
    eprintln!("SS-HANDLER: loop ended");
}

async fn ss_handle_udp(
    sock: Arc<UdpSocket>,
    kind: SsCipher,
    master: Vec<u8>,
    targets: Arc<Mutex<Vec<(String, u16)>>>,
    datagrams: Arc<AtomicUsize>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            break;
        };
        let salt_size = kind.salt_size();
        if n < salt_size + 16 {
            continue;
        }
        let salt = &buf[..salt_size];
        let subkey = ss_subkey(&master, salt, kind.key_size());
        let nonce = vec![0u8; kind.nonce_size()];
        let Ok(plain) = ss_open(kind, &subkey, &nonce, &buf[salt_size..n]) else {
            continue;
        };
        let Some((_consumed, host, port)) = ss_decode_addr(&plain) else {
            continue;
        };
        targets.lock().unwrap().push((host, port));
        datagrams.fetch_add(1, Ordering::SeqCst);
        let mut resp_salt = vec![0u8; salt_size];
        rand::thread_rng().fill_bytes(&mut resp_salt);
        let resp_key = ss_subkey(&master, &resp_salt, kind.key_size());
        let resp_ct = ss_seal(kind, &resp_key, &vec![0u8; kind.nonce_size()], &plain);
        let mut out = resp_salt;
        out.extend_from_slice(&resp_ct);
        let _ = sock.send_to(&out, peer).await;
    }
}

pub async fn spawn_ss_server(cipher: &str, password: &str) -> TestServer {
    spawn_ss_server_at(cipher, password, 0).await
}

pub async fn spawn_ss_server_at(cipher: &str, password: &str, port: u16) -> TestServer {
    let kind = SsCipher::parse(cipher);
    let master = ss_master(password.as_bytes(), kind.key_size());
    let udp = UdpSocket::bind(("127.0.0.1", port))
        .await
        .expect("bind SS UDP");
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.expect("bind SS TCP");
    let (targets, accepted, active, datagrams) = new_state(addr);
    let acc = accepted.clone();
    let act = active.clone();
    let targets_tcp = targets.clone();
    let master_tcp = master.clone();
    let tcp_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = tcp.accept().await else {
                break;
            };
            acc.fetch_add(1, Ordering::SeqCst);
            act.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveGuard(act.clone());
            let targets_cl = targets_tcp.clone();
            let master_cl = master_tcp.clone();
            tokio::spawn(async move {
                let _guard = guard;
                ss_handle_tcp(stream, kind, master_cl, targets_cl).await;
            });
        }
    });
    let udp_sock = Arc::new(udp);
    let udp_handle = tokio::spawn(ss_handle_udp(
        udp_sock,
        kind,
        master,
        targets.clone(),
        datagrams.clone(),
    ));
    TestServer {
        addr,
        targets,
        accepted,
        active,
        datagrams,
        handles: vec![tcp_handle, udp_handle],
    }
}

// ---------------------------------------------------------------------------
// VLESS test server (TCP and UDP-over-stream command 2)
// ---------------------------------------------------------------------------

async fn vless_read_addr(stream: &mut TcpStream) -> Result<String, String> {
    let mut atyp = [0u8; 1];
    stream
        .read_exact(&mut atyp)
        .await
        .map_err(|e| e.to_string())?;
    let host = match atyp[0] {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Ipv4Addr::from(b).to_string()
        }
        3 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            Ipv6Addr::from(b).to_string()
        }
        2 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut host = vec![0u8; l[0] as usize];
            stream
                .read_exact(&mut host)
                .await
                .map_err(|e| e.to_string())?;
            String::from_utf8(host).map_err(|_| "invalid domain".to_string())?
        }
        other => return Err(format!("unsupported address type {}", other)),
    };
    Ok(host)
}

fn packetaddr_target(data: &[u8]) -> Option<(String, u16)> {
    match data.first().copied()? {
        0x01 if data.len() >= 7 => Some((
            Ipv4Addr::new(data[1], data[2], data[3], data[4]).to_string(),
            u16::from_be_bytes([data[5], data[6]]),
        )),
        0x02 if data.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&data[1..17]);
            Some((
                Ipv6Addr::from(o).to_string(),
                u16::from_be_bytes([data[17], data[18]]),
            ))
        }
        _ => None,
    }
}

async fn vless_handle(
    mut stream: TcpStream,
    uuid: [u8; 16],
    targets: Arc<Mutex<Vec<(String, u16)>>>,
    datagrams: Arc<AtomicUsize>,
) {
    let mut ver = [0u8; 1];
    let mut got_uuid = [0u8; 16];
    let mut addons_len = [0u8; 1];
    if stream.read_exact(&mut ver).await.is_err()
        || stream.read_exact(&mut got_uuid).await.is_err()
        || stream.read_exact(&mut addons_len).await.is_err()
    {
        return;
    }
    if ver[0] != 0 || got_uuid != uuid {
        return;
    }
    if addons_len[0] > 0 {
        let mut skip = vec![0u8; addons_len[0] as usize];
        if stream.read_exact(&mut skip).await.is_err() {
            return;
        }
    }
    let mut cmd = [0u8; 1];
    let mut port = [0u8; 2];
    if stream.read_exact(&mut cmd).await.is_err() || stream.read_exact(&mut port).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port);
    let Ok(host) = vless_read_addr(&mut stream).await else {
        return;
    };
    targets.lock().unwrap().push((host, port));
    if stream.write_all(&[0u8, 0u8]).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    if cmd[0] == 1 {
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    } else if cmd[0] == 2 {
        loop {
            let mut l = [0u8; 2];
            if stream.read_exact(&mut l).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(l) as usize;
            let mut data = vec![0u8; len];
            if stream.read_exact(&mut data).await.is_err() {
                break;
            }
            if let Some((host, port)) = packetaddr_target(&data) {
                targets.lock().unwrap().push((host, port));
                datagrams.fetch_add(1, Ordering::SeqCst);
            }
            if stream.write_all(&l).await.is_err() || stream.write_all(&data).await.is_err() {
                break;
            }
        }
    }
}

pub async fn spawn_vless_server(uuid: &str) -> TestServer {
    let parsed = uuid::Uuid::parse_str(uuid).expect("uuid");
    let uuid_bytes = *parsed.as_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind VLESS");
    let addr = listener.local_addr().unwrap();
    let (targets, accepted, active, datagrams) = new_state(addr);
    let acc = accepted.clone();
    let act = active.clone();
    let targets_task = targets.clone();
    let datagrams_task = datagrams.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            acc.fetch_add(1, Ordering::SeqCst);
            act.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveGuard(act.clone());
            let targets_cl = targets_task.clone();
            let datagrams_cl = datagrams_task.clone();
            tokio::spawn(async move {
                let _guard = guard;
                vless_handle(stream, uuid_bytes, targets_cl, datagrams_cl).await;
            });
        }
    });
    TestServer {
        addr,
        targets,
        accepted,
        active,
        datagrams,
        handles: vec![handle],
    }
}

// ---------------------------------------------------------------------------
// VMess AEAD test server (TCP and UDP command 2, ChunkStream body)
// ---------------------------------------------------------------------------

const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const HEADER_LEN_KEY_SALT: &[u8] = b"VMess Header AEAD Key_Length";
const HEADER_LEN_NONCE_SALT: &[u8] = b"VMess Header AEAD Nonce_Length";
const HEADER_KEY_SALT: &[u8] = b"VMess Header AEAD Key";
const HEADER_NONCE_SALT: &[u8] = b"VMess Header AEAD Nonce";
const RESP_LEN_KEY_SALT: &[u8] = b"AEAD Resp Header Len Key";
const RESP_LEN_NONCE_SALT: &[u8] = b"AEAD Resp Header Len IV";
const RESP_KEY_SALT: &[u8] = b"AEAD Resp Header Key";
const RESP_NONCE_SALT: &[u8] = b"AEAD Resp Header IV";
const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

fn kdf_nested(chain: &[Vec<u8>], data: &[u8]) -> Vec<u8> {
    if chain.len() == 1 {
        return hmac_sha256(&chain[0], data).to_vec();
    }
    let key = &chain[chain.len() - 1];
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let prev = &chain[..chain.len() - 1];
    let mut inner_in = Vec::with_capacity(64 + data.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(data);
    let inner = kdf_nested(prev, &inner_in);
    let mut outer_in = Vec::with_capacity(64 + inner.len());
    outer_in.extend_from_slice(&opad);
    outer_in.extend_from_slice(&inner);
    kdf_nested(prev, &outer_in)
}

fn kdf(key: &[u8], paths: &[&[u8]]) -> Vec<u8> {
    let mut chain: Vec<Vec<u8>> = Vec::with_capacity(1 + paths.len());
    chain.push(KDF_SALT.to_vec());
    for p in paths {
        chain.push(p.to_vec());
    }
    kdf_nested(&chain, key)
}

fn kdf16(key: &[u8], paths: &[&[u8]]) -> [u8; 16] {
    let r = kdf(key, paths);
    let mut out = [0u8; 16];
    out.copy_from_slice(&r[..16]);
    out
}

fn vmess_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(CMD_KEY_SUFFIX);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d);
    out
}

#[derive(Clone)]
enum VmessBodyCipher {
    Aes128Gcm([u8; 16]),
    ChaCha20Poly1305([u8; 32]),
}

impl VmessBodyCipher {
    fn new(security: u8, key: &[u8; 16]) -> Option<Self> {
        match security {
            3 => Some(VmessBodyCipher::Aes128Gcm(*key)),
            4 => {
                let mut k = [0u8; 32];
                let d1 = Md5::digest(key);
                k[..16].copy_from_slice(&d1);
                let d2 = Md5::digest(&k[..16]);
                k[16..].copy_from_slice(&d2);
                Some(VmessBodyCipher::ChaCha20Poly1305(k))
            }
            _ => None,
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            VmessBodyCipher::Aes128Gcm(k) => Aes128Gcm::new_from_slice(k)
                .map_err(|_| "bad key".to_string())?
                .encrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    Payload {
                        msg: plain,
                        aad: &[],
                    },
                )
                .map_err(|_| "vmess encrypt failed".to_string()),
            VmessBodyCipher::ChaCha20Poly1305(k) => ChaCha20Poly1305::new_from_slice(k)
                .map_err(|_| "bad key".to_string())?
                .encrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    Payload {
                        msg: plain,
                        aad: &[],
                    },
                )
                .map_err(|_| "vmess encrypt failed".to_string()),
        }
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            VmessBodyCipher::Aes128Gcm(k) => Aes128Gcm::new_from_slice(k)
                .map_err(|_| "bad key".to_string())?
                .decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    Payload { msg: ct, aad: &[] },
                )
                .map_err(|_| "vmess decrypt failed".to_string()),
            VmessBodyCipher::ChaCha20Poly1305(k) => ChaCha20Poly1305::new_from_slice(k)
                .map_err(|_| "bad key".to_string())?
                .decrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    Payload { msg: ct, aad: &[] },
                )
                .map_err(|_| "vmess decrypt failed".to_string()),
        }
    }
}

fn vmess_chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    nonce[0..2].copy_from_slice(&count.to_be_bytes());
    nonce
}

fn aes128_seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, String> {
    let c = Aes128Gcm::new_from_slice(key).map_err(|_| "bad key".to_string())?;
    c.encrypt(
        aes_gcm::Nonce::from_slice(nonce),
        Payload { msg: plain, aad },
    )
    .map_err(|_| "aes encrypt failed".to_string())
}

fn aes128_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    let c = Aes128Gcm::new_from_slice(key).map_err(|_| "bad key".to_string())?;
    c.decrypt(aes_gcm::Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| "aes decrypt failed".to_string())
}

fn take16(v: &[u8], off: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&v[off..off + 16]);
    out
}

type VmessHeader = ([u8; 16], [u8; 16], u8, u8, String, u16);

fn vmess_parse_header(header: &[u8]) -> Option<VmessHeader> {
    if header.len() < 45 {
        return None;
    }
    let body_iv = take16(header, 1);
    let body_key = take16(header, 17);
    let response_v = header[33];
    let security = header[35] & 0x0f;
    let port = u16::from_be_bytes([header[38], header[39]]);
    let host = match header[40] {
        1 if header.len() >= 49 => {
            Ipv4Addr::new(header[41], header[42], header[43], header[44]).to_string()
        }
        3 if header.len() >= 61 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&header[41..57]);
            Ipv6Addr::from(o).to_string()
        }
        2 if header.len() >= 46 => {
            let len = header[41] as usize;
            if header.len() < 42 + len + 4 {
                return None;
            }
            String::from_utf8(header[42..42 + len].to_vec()).ok()?
        }
        _ => return None,
    };
    Some((body_iv, body_key, response_v, security, host, port))
}

const KECCAK_ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const KECCAK_ROTATIONS: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for round in 0..24 {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = state[x + 5 * y].rotate_left(KECCAK_ROTATIONS[x][y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= KECCAK_ROUND_CONSTANTS[round];
    }
}

struct Shake128 {
    state: [u64; 25],
    buf: [u8; 168],
    pos: usize,
}

impl Shake128 {
    fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut block = [0u8; 168];
        let mut off = 0usize;
        for &byte in seed {
            block[off] = byte;
            off += 1;
            if off == 168 {
                for i in 0..21 {
                    let mut lane = [0u8; 8];
                    lane.copy_from_slice(&block[i * 8..i * 8 + 8]);
                    state[i] ^= u64::from_le_bytes(lane);
                }
                keccak_f1600(&mut state);
                block = [0u8; 168];
                off = 0;
            }
        }
        block[off] ^= 0x1f;
        block[167] ^= 0x80;
        for i in 0..21 {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&block[i * 8..i * 8 + 8]);
            state[i] ^= u64::from_le_bytes(lane);
        }
        keccak_f1600(&mut state);
        Shake128 {
            state,
            buf: [0u8; 168],
            pos: 168,
        }
    }

    fn next_u16(&mut self) -> u16 {
        let mut out = [0u8; 2];
        for b in out.iter_mut() {
            if self.pos >= 168 {
                for i in 0..21 {
                    self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
                }
                self.pos = 0;
                keccak_f1600(&mut self.state);
            }
            *b = self.buf[self.pos];
            self.pos += 1;
        }
        u16::from_be_bytes(out)
    }
}

async fn vmess_handle(
    mut stream: TcpStream,
    uuid: [u8; 16],
    targets: Arc<Mutex<Vec<(String, u16)>>>,
    datagrams: Arc<AtomicUsize>,
) {
    let ck = vmess_cmd_key(&uuid);
    let mut fixed = [0u8; 16 + 18 + 8];
    if stream.read_exact(&mut fixed).await.is_err() {
        return;
    }
    let auth_id = fixed[..16].to_vec();
    let enc_len = &fixed[16..34];
    let conn_nonce = fixed[34..42].to_vec();
    let len_key = kdf16(&ck, &[HEADER_LEN_KEY_SALT, &auth_id, &conn_nonce]);
    let len_nonce_full = kdf(&ck, &[HEADER_LEN_NONCE_SALT, &auth_id, &conn_nonce]);
    let mut len_nonce = [0u8; 12];
    len_nonce.copy_from_slice(&len_nonce_full[..12]);
    let Ok(len_plain) = aes128_open(&len_key, &len_nonce, &auth_id, enc_len) else {
        return;
    };
    if len_plain.len() != 2 {
        return;
    }
    let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if !(42..=4096).contains(&header_len) {
        return;
    }
    let hdr_key = kdf16(&ck, &[HEADER_KEY_SALT, &auth_id, &conn_nonce]);
    let hdr_nonce_full = kdf(&ck, &[HEADER_NONCE_SALT, &auth_id, &conn_nonce]);
    let mut hdr_nonce = [0u8; 12];
    hdr_nonce.copy_from_slice(&hdr_nonce_full[..12]);
    let mut enc_hdr = vec![0u8; header_len + 16];
    if stream.read_exact(&mut enc_hdr).await.is_err() {
        return;
    }
    let Ok(header) = aes128_open(&hdr_key, &hdr_nonce, &auth_id, &enc_hdr) else {
        return;
    };
    if header.len() != header_len {
        return;
    }
    let Some((body_iv, body_key, response_v, security, host, port)) = vmess_parse_header(&header)
    else {
        return;
    };
    let cmd = header[37];
    targets.lock().unwrap().push((host, port));

    let resp_key_full = Sha256::digest(body_key);
    let mut resp_key = [0u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    let resp_iv_full = Sha256::digest(body_iv);
    let mut resp_iv = [0u8; 16];
    resp_iv.copy_from_slice(&resp_iv_full[..16]);

    let rl_key = kdf16(&resp_key, &[RESP_LEN_KEY_SALT]);
    let rl_nonce_full = kdf(&resp_iv, &[RESP_LEN_NONCE_SALT]);
    let mut rl_nonce = [0u8; 12];
    rl_nonce.copy_from_slice(&rl_nonce_full[..12]);
    let enc_rlen = match aes128_seal(&rl_key, &rl_nonce, &[], &4u16.to_be_bytes()) {
        Ok(v) => v,
        Err(_) => return,
    };
    let rh_key = kdf16(&resp_key, &[RESP_KEY_SALT]);
    let rh_nonce_full = kdf(&resp_iv, &[RESP_NONCE_SALT]);
    let mut rh_nonce = [0u8; 12];
    rh_nonce.copy_from_slice(&rh_nonce_full[..12]);
    let resp_header = [response_v, 0x01, 0x00, 0x00];
    let enc_rhdr = match aes128_seal(&rh_key, &rh_nonce, &[], &resp_header) {
        Ok(v) => v,
        Err(_) => return,
    };
    if stream.write_all(&enc_rlen).await.is_err() || stream.write_all(&enc_rhdr).await.is_err() {
        return;
    }
    let _ = stream.flush().await;

    let Some(client_cipher) = VmessBodyCipher::new(security, &body_key) else {
        return;
    };
    let Some(server_cipher) = VmessBodyCipher::new(security, &resp_key) else {
        return;
    };
    let mut c_count: u16 = 0;
    let mut s_count: u16 = 0;
    // sing-vmess masks the 2-byte chunk length with a SHAKE128 stream seeded by the body IV.
    let mut client_mask = Shake128::new(&body_iv);
    let mut server_mask = Shake128::new(&resp_iv);
    loop {
        let mut lenbuf = [0u8; 2];
        if stream.read_exact(&mut lenbuf).await.is_err() {
            break;
        }
        let masked_len = u16::from_be_bytes(lenbuf);
        let frame_len = (masked_len ^ client_mask.next_u16()) as usize;
        if !(16..=(1 << 14)).contains(&frame_len) {
            break;
        }
        let mut ct = vec![0u8; frame_len];
        if stream.read_exact(&mut ct).await.is_err() {
            break;
        }
        let cnonce = vmess_chunk_nonce(&body_iv, c_count);
        c_count = c_count.wrapping_add(1);
        let Ok(plain) = client_cipher.open(&cnonce, &ct) else {
            break;
        };
        let snonce = vmess_chunk_nonce(&resp_iv, s_count);
        s_count = s_count.wrapping_add(1);
        let Ok(out_ct) = server_cipher.seal(&snonce, &plain) else {
            break;
        };
        if cmd == 2 {
            datagrams.fetch_add(1, Ordering::SeqCst);
        }
        let masked_out_len = (out_ct.len() as u16) ^ server_mask.next_u16();
        let out_len = masked_out_len.to_be_bytes();
        if stream.write_all(&out_len).await.is_err() || stream.write_all(&out_ct).await.is_err() {
            break;
        }
    }
}

pub async fn spawn_vmess_server(uuid: &str) -> TestServer {
    let parsed = uuid::Uuid::parse_str(uuid).expect("uuid");
    let uuid_bytes = *parsed.as_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind VMess");
    let addr = listener.local_addr().unwrap();
    let (targets, accepted, active, datagrams) = new_state(addr);
    let acc = accepted.clone();
    let act = active.clone();
    let targets_task = targets.clone();
    let datagrams_task = datagrams.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            acc.fetch_add(1, Ordering::SeqCst);
            act.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveGuard(act.clone());
            let targets_cl = targets_task.clone();
            let datagrams_cl = datagrams_task.clone();
            tokio::spawn(async move {
                let _guard = guard;
                vmess_handle(stream, uuid_bytes, targets_cl, datagrams_cl).await;
            });
        }
    });
    TestServer {
        addr,
        targets,
        accepted,
        active,
        datagrams,
        handles: vec![handle],
    }
}

// ---------------------------------------------------------------------------
// Fake privileged helper (authorization only)
// ---------------------------------------------------------------------------

pub fn spawn_fake_helper(socket_path: &std::path::Path) {
    let _ = std::fs::remove_file(socket_path);
    let listener = std::os::unix::net::UnixListener::bind(socket_path).expect("bind fake helper");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else {
                continue;
            };
            std::thread::spawn(move || {
                use std::os::unix::io::AsRawFd;
                while let Ok((bytes, passed)) =
                    obsidian_common::helper_io::recv_frame_fd(conn.as_raw_fd())
                {
                    if let Some(fd) = passed {
                        unsafe {
                            libc::close(fd);
                        }
                    }
                    let Ok(req) = serde_json::from_slice::<obsidian_common::HelperRequest>(&bytes)
                    else {
                        break;
                    };
                    let resp = match req {
                        obsidian_common::HelperRequest::Authorize { .. }
                        | obsidian_common::HelperRequest::AuthorizeTun { .. } => {
                            obsidian_common::HelperResponse::Authorized {
                                allowed: true,
                                reason: "matrix test helper allow".into(),
                            }
                        }
                        obsidian_common::HelperRequest::DestroyTun { .. } => {
                            obsidian_common::HelperResponse::Ok
                        }
                        obsidian_common::HelperRequest::CreateTun { .. } => {
                            obsidian_common::HelperResponse::Error {
                                message: "test helper does not create TUN devices".into(),
                            }
                        }
                    };
                    let out = match serde_json::to_vec(&resp) {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    if obsidian_common::helper_io::send_frame_fd(conn.as_raw_fd(), &out, None)
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
}

// ---------------------------------------------------------------------------
// DNS query/response helpers and mock upstream server (UDP + TCP same port)
// ---------------------------------------------------------------------------

pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

pub fn parse_dns_answers(resp: &[u8]) -> Vec<IpAddr> {
    assert!(resp.len() >= 12, "short DNS response");
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        while pos < resp.len() && resp[pos] != 0 {
            pos += 1 + resp[pos] as usize;
        }
        pos += 1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        if resp[pos] & 0xC0 == 0xC0 {
            pos += 2;
        } else {
            while resp[pos] != 0 {
                pos += 1 + resp[pos] as usize;
            }
            pos += 1;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if rtype == 1 && rdlen == 4 {
            out.push(IpAddr::V4(Ipv4Addr::new(
                resp[pos],
                resp[pos + 1],
                resp[pos + 2],
                resp[pos + 3],
            )));
        } else if rtype == 28 && rdlen == 16 {
            let mut o = [0u8; 16];
            o.copy_from_slice(&resp[pos..pos + 16]);
            out.push(IpAddr::V6(Ipv6Addr::from(o)));
        }
        pos += rdlen;
    }
    out
}

pub struct DnsMock {
    pub addr: SocketAddr,
    pub queries: Arc<Mutex<Vec<(String, u16, String)>>>,
    handles: Vec<JoinHandle<()>>,
}

impl Drop for DnsMock {
    fn drop(&mut self) {
        for h in &self.handles {
            h.abort();
        }
    }
}

fn dns_parse_question(query: &[u8]) -> Option<(String, u16, usize)> {
    if query.len() < 12 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < query.len() && query[pos] != 0 {
        let len = query[pos] as usize;
        pos += 1;
        if pos + len > query.len() {
            return None;
        }
        labels.push(String::from_utf8(query[pos..pos + len].to_vec()).ok()?);
        pos += len;
    }
    if pos + 1 + 4 > query.len() {
        return None;
    }
    pos += 1;
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    Some((labels.join(".").to_ascii_lowercase(), qtype, pos + 4))
}

fn dns_build_answer(query: &[u8], answers: &[(String, u16, IpAddr)]) -> Vec<u8> {
    let Some((name, qtype, qend)) = dns_parse_question(query) else {
        return Vec::new();
    };
    let matched: Vec<IpAddr> = answers
        .iter()
        .filter(|(n, t, _)| n == &name && *t == qtype)
        .map(|(_, _, ip)| *ip)
        .collect();
    let mut out = Vec::new();
    out.extend_from_slice(&query[..2]);
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(matched.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..qend]);
    for ip in matched {
        out.extend_from_slice(&[0xC0, 0x0C]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

pub async fn spawn_dns_mock(answers: Vec<(String, u16, IpAddr)>) -> DnsMock {
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind DNS UDP");
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.expect("bind DNS TCP");
    let queries = Arc::new(Mutex::new(Vec::new()));
    let answers = Arc::new(answers);
    let udp_sock = Arc::new(udp);

    let q_udp = queries.clone();
    let ans_udp = answers.clone();
    let u_sock = udp_sock.clone();
    let udp_handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = u_sock.recv_from(&mut buf).await else {
                break;
            };
            let query = buf[..n].to_vec();
            if let Some((name, qtype, _)) = dns_parse_question(&query) {
                q_udp.lock().unwrap().push((name, qtype, "udp".to_string()));
            }
            let resp = dns_build_answer(&query, &ans_udp);
            if !resp.is_empty() {
                let _ = u_sock.send_to(&resp, peer).await;
            }
        }
    });

    let q_tcp = queries.clone();
    let ans_tcp = answers;
    let tcp_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tcp.accept().await else {
                break;
            };
            let q_cl = q_tcp.clone();
            let a_cl = ans_tcp.clone();
            tokio::spawn(async move {
                loop {
                    let mut lenbuf = [0u8; 2];
                    if stream.read_exact(&mut lenbuf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(lenbuf) as usize;
                    let mut query = vec![0u8; len];
                    if stream.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    if let Some((name, qtype, _)) = dns_parse_question(&query) {
                        q_cl.lock().unwrap().push((name, qtype, "tcp".to_string()));
                    }
                    let resp = dns_build_answer(&query, &a_cl);
                    if resp.is_empty() {
                        break;
                    }
                    let rlen = (resp.len() as u16).to_be_bytes();
                    if stream.write_all(&rlen).await.is_err()
                        || stream.write_all(&resp).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    DnsMock {
        addr,
        queries,
        handles: vec![udp_handle, tcp_handle],
    }
}

pub async fn read_with_timeout<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    buf: &mut [u8],
    label: &str,
) {
    tokio::time::timeout(Duration::from_secs(5), r.read_exact(buf))
        .await
        .unwrap_or_else(|_| panic!("{}: timed out waiting for {} bytes", label, buf.len()))
        .unwrap_or_else(|e| panic!("{}: read failed: {}", label, e));
}
