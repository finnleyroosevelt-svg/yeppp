//! Shadowsocks classic AEAD (SIP004/SIP007) client: TCP and UDP.
//! Supported ciphers: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305,
//! xchacha20-ietf-poly1305. Plugins and Shadowsocks 2022 are not implemented
//! and are rejected by configuration validation.

use super::{measure_latency, AsyncReadWrite, ProxyConnector, UdpTunnel};
use crate::config::ProxyDef;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use async_trait::async_trait;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl CipherKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(CipherKind::Aes128Gcm),
            "aes-256-gcm" => Ok(CipherKind::Aes256Gcm),
            "chacha20-ietf-poly1305" => Ok(CipherKind::ChaCha20Poly1305),
            "xchacha20-ietf-poly1305" => Ok(CipherKind::XChaCha20Poly1305),
            other => Err(format!("unsupported shadowsocks cipher {}", other)),
        }
    }
    pub fn salt_size(&self) -> usize {
        match self {
            CipherKind::Aes128Gcm => 16,
            _ => 32,
        }
    }
    pub fn key_size(&self) -> usize {
        match self {
            CipherKind::Aes128Gcm => 16,
            _ => 32,
        }
    }
    pub fn nonce_size(&self) -> usize {
        match self {
            CipherKind::XChaCha20Poly1305 => 24,
            _ => 12,
        }
    }
}

/// OpenSSL EVP_BytesToKey(password, no salt, MD5, 1 iteration).
fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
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

fn derive_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Result<Vec<u8>, String> {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut okm = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut okm)
        .map_err(|_| "hkdf expand failed".to_string())?;
    Ok(okm)
}

fn increment_nonce_le(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

fn aead_seal(kind: CipherKind, key: &[u8], nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    match kind {
        CipherKind::Aes128Gcm => {
            let c = Aes128Gcm::new_from_slice(key)
                .map_err(|_| "invalid AES-128-GCM key".to_string())?;
            c.encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .map_err(|_| "encrypt failed".to_string())
        }
        CipherKind::Aes256Gcm => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| "invalid AES-256-GCM key".to_string())?;
            c.encrypt(
                aes_gcm::Nonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .map_err(|_| "encrypt failed".to_string())
        }
        CipherKind::ChaCha20Poly1305 => {
            let c = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| "invalid ChaCha20 key".to_string())?;
            c.encrypt(
                chacha20poly1305::Nonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .map_err(|_| "encrypt failed".to_string())
        }
        CipherKind::XChaCha20Poly1305 => {
            let c = XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| "invalid XChaCha20 key".to_string())?;
            c.encrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .map_err(|_| "encrypt failed".to_string())
        }
    }
}

fn aead_open(kind: CipherKind, key: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    match kind {
        CipherKind::Aes128Gcm => {
            let c = Aes128Gcm::new_from_slice(key)
                .map_err(|_| "invalid AES-128-GCM key".to_string())?;
            c.decrypt(
                aes_gcm::Nonce::from_slice(nonce),
                Payload { msg: ct, aad: &[] },
            )
            .map_err(|_| "decrypt failed".to_string())
        }
        CipherKind::Aes256Gcm => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| "invalid AES-256-GCM key".to_string())?;
            c.decrypt(
                aes_gcm::Nonce::from_slice(nonce),
                Payload { msg: ct, aad: &[] },
            )
            .map_err(|_| "decrypt failed".to_string())
        }
        CipherKind::ChaCha20Poly1305 => {
            let c = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| "invalid ChaCha20 key".to_string())?;
            c.decrypt(
                chacha20poly1305::Nonce::from_slice(nonce),
                Payload { msg: ct, aad: &[] },
            )
            .map_err(|_| "decrypt failed".to_string())
        }
        CipherKind::XChaCha20Poly1305 => {
            let c = XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| "invalid XChaCha20 key".to_string())?;
            c.decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &[] })
                .map_err(|_| "decrypt failed".to_string())
        }
    }
}

fn encode_addr(target: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match target.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let b = target.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err("invalid target domain length".into());
            }
            out.push(3);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn decode_addr(buf: &[u8]) -> Option<(usize, String, u16)> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        1 if buf.len() >= 7 => {
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((7, ip.to_string(), port))
        }
        4 if buf.len() >= 19 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((19, std::net::Ipv6Addr::from(o).to_string(), port))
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

pub struct SsConnector {
    pub def: ProxyDef,
}

impl SsConnector {
    fn params(&self) -> Result<(CipherKind, Vec<u8>, String), String> {
        let cipher = self.def.cipher.as_deref().unwrap_or("");
        let kind = CipherKind::parse(cipher)?;
        let password = self.def.password.clone().unwrap_or_default();
        if password.is_empty() {
            return Err("shadowsocks password is required".into());
        }
        let master = evp_bytes_to_key(password.as_bytes(), kind.key_size());
        Ok((kind, master, password))
    }
}

#[async_trait]
impl ProxyConnector for SsConnector {
    async fn connect_tcp(
        &self,
        target: &str,
        port: u16,
    ) -> Result<Box<dyn AsyncReadWrite>, String> {
        let (kind, master, _pw) = self.params()?;
        eprintln!("SS-CLIENT: connect_tcp target={} port={}", target, port);
        let mut stream = crate::transport::connect_tcp(&self.def.server, self.def.port)
            .await
            .map_err(|e| format!("connect shadowsocks server: {}", e))?;

        let salt_size = kind.salt_size();
        let mut salt = vec![0u8; salt_size];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = derive_subkey(&master, &salt, kind.key_size())?;
        let nonce_len = kind.nonce_size();

        // Send our salt, then target address as the first encrypted chunk.
        use tokio::io::AsyncWriteExt;
        stream.write_all(&salt).await.map_err(|e| e.to_string())?;

        let mut out_buf = Vec::new();
        let mut nonce = vec![0u8; nonce_len];
        let addr_bytes = encode_addr(target, port)?;
        // Encrypt length chunk
        let len_plain = (addr_bytes.len() as u16).to_be_bytes();
        let ct_len = aead_seal(kind, &subkey, &nonce, &len_plain)?;
        increment_nonce_le(&mut nonce);
        let ct_payload = aead_seal(kind, &subkey, &nonce, &addr_bytes)?;
        increment_nonce_le(&mut nonce);
        out_buf.extend_from_slice(&ct_len);
        out_buf.extend_from_slice(&ct_payload);
        stream
            .write_all(&out_buf)
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        eprintln!("SS-CLIENT: addr frame sent bytes={}", out_buf.len());

        let ss = SsStream::new(Box::pin(stream), kind, Some((subkey, nonce)), master);
        Ok(Box::new(ss))
    }

    async fn connect_udp(&self, target: &str, port: u16) -> Result<Box<dyn UdpTunnel>, String> {
        let (kind, master, _pw) = self.params()?;
        let sock = crate::transport::udp_socket_connected(&self.def.server, self.def.port).await?;
        let addr_hdr = encode_addr(target, port)?;
        Ok(Box::new(SsUdp {
            sock,
            kind,
            master,
            addr_hdr,
        }))
    }
}

struct SsUdp {
    sock: UdpSocket,
    kind: CipherKind,
    master: Vec<u8>,
    addr_hdr: Vec<u8>,
}

#[async_trait]
impl UdpTunnel for SsUdp {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        let salt_size = self.kind.salt_size();
        let mut salt = vec![0u8; salt_size];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = derive_subkey(&self.master, &salt, self.kind.key_size())?;
        let nonce = vec![0u8; self.kind.nonce_size()];
        let mut plain = Vec::with_capacity(self.addr_hdr.len() + data.len());
        plain.extend_from_slice(&self.addr_hdr);
        plain.extend_from_slice(data);
        let ct = aead_seal(self.kind, &subkey, &nonce, &plain)?;
        let mut pkt = salt;
        pkt.extend_from_slice(&ct);
        self.sock.send(&pkt).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; 65535];
        let n = self.sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
        buf.truncate(n);
        let salt_size = self.kind.salt_size();
        if buf.len() < salt_size + 16 {
            return Err("short shadowsocks udp datagram".into());
        }
        let salt = &buf[..salt_size];
        let subkey = derive_subkey(&self.master, salt, self.kind.key_size())?;
        let nonce = vec![0u8; self.kind.nonce_size()];
        let plain = aead_open(self.kind, &subkey, &nonce, &buf[salt_size..])?;
        // SIP004: server UDP responses always carry the source address tuple
        // (ATYP + ADDR + PORT) before the payload. Requiring it avoids
        // mis-parsing binary payloads that begin with an address-like byte.
        let (consumed, _host, _port) = decode_addr(&plain)
            .ok_or_else(|| "shadowsocks udp response missing address header".to_string())?;
        if consumed > plain.len() {
            return Err("shadowsocks udp response truncated address header".into());
        }
        Ok(plain[consumed..].to_vec())
    }
}

struct SsStream {
    inner: Pin<Box<dyn AsyncReadWrite>>,
    kind: CipherKind,
    // encryption state (client direction)
    enc_key: Vec<u8>,
    enc_nonce: Vec<u8>,
    // decryption state (server direction)
    dec_key: Option<Vec<u8>>,
    dec_nonce: Vec<u8>,
    master: Vec<u8>,
    // raw input buffer and decrypted plaintext buffer
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    dec_state: DecState,
    eof_seen: bool,
    // outgoing encrypted buffer awaiting flush
    out: Vec<u8>,
    out_pos: usize,
}

#[derive(PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
#[derive(Debug)]
enum DecState {
    WaitSalt,
    WaitLen,
    WaitPayload(usize),
}

impl SsStream {
    fn new(
        inner: Pin<Box<dyn AsyncReadWrite>>,
        kind: CipherKind,
        enc: Option<(Vec<u8>, Vec<u8>)>,
        master: Vec<u8>,
    ) -> Self {
        let (enc_key, enc_nonce) = enc.unwrap_or((Vec::new(), vec![0u8; kind.nonce_size()]));
        Self {
            inner,
            kind,
            enc_key,
            enc_nonce,
            dec_key: None,
            dec_nonce: vec![0u8; kind.nonce_size()],
            master,
            raw: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            dec_state: DecState::WaitSalt,
            eof_seen: false,
            out: Vec::new(),
            out_pos: 0,
        }
    }

    fn poll_fill_raw(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<()>> {
        while self.raw.len() < need {
            if self.eof_seen {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "shadowsocks stream ended mid-frame",
                )));
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match self.inner.as_mut().poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.eof_seen = true;
                        eprintln!("SS-CLIENT: inner EOF (raw_len={})", self.raw.len());
                        if self.raw.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "shadowsocks stream ended mid-frame",
                        )));
                    }
                    self.raw.extend_from_slice(rb.filled());
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn decrypt_available(&mut self) -> io::Result<()> {
        loop {
            match self.dec_state {
                DecState::WaitSalt => {
                    let salt_size = self.kind.salt_size();
                    if self.raw.len() < salt_size {
                        return Ok(());
                    }
                    let salt = self.raw[..salt_size].to_vec();
                    self.dec_key = Some(
                        derive_subkey(&self.master, &salt, self.kind.key_size())
                            .map_err(io::Error::other)?,
                    );
                    self.raw.drain(..salt_size);
                    self.dec_state = DecState::WaitLen;
                }
                DecState::WaitLen => {
                    if self.raw.len() < 2 + 16 {
                        return Ok(());
                    }
                    let key = self.dec_key.as_ref().unwrap().clone();
                    let plain_len = aead_open(self.kind, &key, &self.dec_nonce, &self.raw[..18])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    if plain_len.len() != 2 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad ss length"));
                    }
                    let plen = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
                    if plen > 0x3FFF {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss chunk too large",
                        ));
                    }
                    increment_nonce_le(&mut self.dec_nonce);
                    self.raw.drain(..18);
                    self.dec_state = DecState::WaitPayload(plen);
                }
                DecState::WaitPayload(plen) => {
                    if self.raw.len() < plen + 16 {
                        return Ok(());
                    }
                    let key = self.dec_key.as_ref().unwrap().clone();
                    let data = aead_open(self.kind, &key, &self.dec_nonce, &self.raw[..plen + 16])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    increment_nonce_le(&mut self.dec_nonce);
                    self.raw.drain(..plen + 16);
                    self.plain.extend_from_slice(&data);
                    self.dec_state = DecState::WaitLen;
                }
            }
        }
    }

    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            match self
                .inner
                .as_mut()
                .poll_write(cx, &self.out[self.out_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write encrypted frame",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        loop {
            if me.plain_pos < me.plain.len() {
                let n = (me.plain.len() - me.plain_pos).min(buf.remaining());
                buf.put_slice(&me.plain[me.plain_pos..me.plain_pos + n]);
                me.plain_pos += n;
                if me.plain_pos >= me.plain.len() {
                    me.plain.clear();
                    me.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            me.decrypt_available()?;
            if me.plain_pos < me.plain.len() {
                continue;
            }
            eprintln!(
                "SS-CLIENT: poll_read state={:?} raw_len={} plain_len={}",
                me.dec_state,
                me.raw.len(),
                me.plain.len()
            );
            // Need more raw data.
            let need = match me.dec_state {
                DecState::WaitSalt => me.kind.salt_size(),
                DecState::WaitLen => 18,
                DecState::WaitPayload(plen) => plen + 16,
            };
            if me.raw.len() >= need {
                continue;
            }
            match me.poll_fill_raw(cx, need) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    // EOF at frame boundary.
                    if me.raw.is_empty() {
                        eprintln!("SS-CLIENT: poll_read EOF at frame boundary");
                        return Poll::Ready(Ok(()));
                    }
                    me.decrypt_available()?;
                    if me.plain_pos < me.plain.len() {
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        eprintln!(
            "SS-CLIENT: poll_write buf_len={} out_pending={}",
            buf.len(),
            me.out.len()
        );
        if !me.out.is_empty() {
            match me.poll_drain_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(0x3FFF);
        let payload = &buf[..take];
        let len_bytes = (payload.len() as u16).to_be_bytes();
        let ct_len =
            aead_seal(me.kind, &me.enc_key, &me.enc_nonce, &len_bytes).map_err(io::Error::other)?;
        increment_nonce_le(&mut me.enc_nonce);
        let ct_payload =
            aead_seal(me.kind, &me.enc_key, &me.enc_nonce, payload).map_err(io::Error::other)?;
        increment_nonce_le(&mut me.enc_nonce);
        me.out.clear();
        me.out_pos = 0;
        me.out.extend_from_slice(&ct_len);
        me.out.extend_from_slice(&ct_payload);
        eprintln!(
            "SS-CLIENT: poll_write framed take={} out_len={}",
            take,
            me.out.len()
        );
        // The complete encrypted frame is now buffered. A pending flush is
        // allowed; a write error must be returned instead of hidden.
        match me.poll_drain_out(cx) {
            Poll::Pending => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        match me.poll_drain_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => me.inner.as_mut().poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        match me.poll_drain_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        me.inner.as_mut().poll_shutdown(cx)
    }
}

pub async fn ss_latency(def: &ProxyDef, url: &str) -> Result<u64, String> {
    let connector = SsConnector { def: def.clone() };
    measure_latency(&connector, url).await
}

#[doc(hidden)]
pub fn evp_key_for_test(password: &[u8], len: usize) -> Vec<u8> {
    evp_bytes_to_key(password, len)
}

#[doc(hidden)]
pub fn nonce_increment_for_test(nonce: &mut [u8]) {
    increment_nonce_le(nonce);
}
