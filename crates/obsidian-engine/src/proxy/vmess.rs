//! VMess AEAD client.
//!
//! Implements the standard VMess AEAD request header and ChunkStream body
//! framing used by v2ray/xray/mihomo:
//!   EAuID(16) | ALength(18) | Nonce(8) | AHeader(len+16) | body
//! Body ciphers: AES-128-GCM and ChaCha20-Poly1305. Legacy MD5 authentication,
//! mux, ChunkMasking and GlobalPadding are not implemented and are rejected in
//! configuration validation.

use super::{measure_latency, AsyncReadWrite, ProxyConnector, UdpTunnel};
use crate::config::ProxyDef;
use crate::transport;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes128Gcm;
use async_trait::async_trait;
use chacha20poly1305::ChaCha20Poly1305;
use md5::Md5;
use rand::RngCore;
use sha2::{Digest as Sha2Digest, Sha256};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const AUTH_ID_SALT: &[u8] = b"AES Auth ID Encryption";
const HEADER_LEN_KEY_SALT: &[u8] = b"VMess Header AEAD Key_Length";
const HEADER_LEN_NONCE_SALT: &[u8] = b"VMess Header AEAD Nonce_Length";
const HEADER_KEY_SALT: &[u8] = b"VMess Header AEAD Key";
const HEADER_NONCE_SALT: &[u8] = b"VMess Header AEAD Nonce";
const RESP_LEN_KEY_SALT: &[u8] = b"AEAD Resp Header Len Key";
const RESP_LEN_NONCE_SALT: &[u8] = b"AEAD Resp Header Len IV";
const RESP_KEY_SALT: &[u8] = b"AEAD Resp Header Key";
const RESP_NONCE_SALT: &[u8] = b"AEAD Resp Header IV";
const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// Maximum chunk length field value (2^14 per the VMess specification).
const VMESS_MAX_FRAME: usize = 1 << 14;
/// Maximum plaintext payload in one encrypted chunk (frame minus 16-byte tag).
const VMESS_MAX_PAYLOAD: usize = VMESS_MAX_FRAME - 16;
const VMESS_EMPTY_FRAME: usize = 16;

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in data {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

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

/// VMess KDF: KDF(key, path...) per V2Ray specification.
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

fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(CMD_KEY_SUFFIX);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d);
    out
}

fn aes_ecb_encrypt_block(key: &[u8; 16], block: &mut [u8; 16]) -> Result<(), String> {
    let cipher =
        Aes128::new_from_slice(key).map_err(|_| "invalid AES-128 key length".to_string())?;
    let mut ga = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut ga);
    block.copy_from_slice(&ga);
    Ok(())
}

fn create_auth_id(cmd_key: &[u8; 16]) -> Result<[u8; 16], String> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as i64;
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&ts.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut buf[8..12]);
    let crc = crc32fast::hash(&buf[..12]);
    buf[12..16].copy_from_slice(&crc.to_be_bytes());
    let key = kdf16(cmd_key, &[AUTH_ID_SALT]);
    aes_ecb_encrypt_block(&key, &mut buf)?;
    Ok(buf)
}

#[derive(Clone, Copy)]
enum Security {
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
}

impl Security {
    fn from_def(def: &ProxyDef) -> Result<Self, String> {
        match def
            .cipher
            .as_deref()
            .unwrap_or("auto")
            .to_ascii_lowercase()
            .as_str()
        {
            "auto" | "aes-128-gcm" => Ok(Security::Aes128Gcm),
            "chacha20-poly1305" => Ok(Security::ChaCha20Poly1305),
            other => Err(format!("unsupported vmess cipher {}", other)),
        }
    }
}

#[derive(Clone)]
enum BodyCipher {
    Aes128Gcm([u8; 16]),
    ChaCha20Poly1305([u8; 32]),
}

impl BodyCipher {
    fn new(security: Security, key: &[u8; 16]) -> Result<Self, String> {
        match security {
            Security::Aes128Gcm => Ok(BodyCipher::Aes128Gcm(*key)),
            Security::ChaCha20Poly1305 => {
                let mut k = [0u8; 32];
                let d1 = Md5::digest(key);
                k[..16].copy_from_slice(&d1);
                let d2 = Md5::digest(&k[..16]);
                k[16..].copy_from_slice(&d2);
                Ok(BodyCipher::ChaCha20Poly1305(k))
            }
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            BodyCipher::Aes128Gcm(k) => {
                let c = Aes128Gcm::new_from_slice(k)
                    .map_err(|_| "invalid AES-128-GCM key length".to_string())?;
                c.encrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    Payload {
                        msg: plain,
                        aad: &[],
                    },
                )
                .map_err(|_| "vmess encrypt failed".to_string())
            }
            BodyCipher::ChaCha20Poly1305(k) => {
                let c = ChaCha20Poly1305::new_from_slice(k)
                    .map_err(|_| "invalid ChaCha20-Poly1305 key length".to_string())?;
                c.encrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    Payload {
                        msg: plain,
                        aad: &[],
                    },
                )
                .map_err(|_| "vmess encrypt failed".to_string())
            }
        }
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            BodyCipher::Aes128Gcm(k) => {
                let c = Aes128Gcm::new_from_slice(k)
                    .map_err(|_| "invalid AES-128-GCM key length".to_string())?;
                c.decrypt(
                    aes_gcm::Nonce::from_slice(nonce),
                    Payload { msg: ct, aad: &[] },
                )
                .map_err(|_| "vmess decrypt failed".to_string())
            }
            BodyCipher::ChaCha20Poly1305(k) => {
                let c = ChaCha20Poly1305::new_from_slice(k)
                    .map_err(|_| "invalid ChaCha20-Poly1305 key length".to_string())?;
                c.decrypt(
                    chacha20poly1305::Nonce::from_slice(nonce),
                    Payload { msg: ct, aad: &[] },
                )
                .map_err(|_| "vmess decrypt failed".to_string())
            }
        }
    }
}

fn chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[..12]);
    nonce[0..2].copy_from_slice(&count.to_be_bytes());
    nonce
}

fn encode_address(target: &str, port: u16, out: &mut Vec<u8>) -> Result<(), String> {
    out.extend_from_slice(&port.to_be_bytes());
    match target.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            out.push(3);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let b = target.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err("invalid target domain".into());
            }
            out.push(2);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    Ok(())
}

struct VmessSession {
    enc_cipher: BodyCipher,
    dec_cipher: BodyCipher,
    enc_iv: [u8; 16],
    dec_iv: [u8; 16],
}

async fn open_session(
    def: &ProxyDef,
    cmd: u8,
    target: &str,
    port: u16,
) -> Result<(Box<dyn AsyncReadWrite>, VmessSession), String> {
    let uuid = Uuid::parse_str(def.uuid.as_deref().unwrap_or(""))
        .map_err(|e| format!("invalid vmess uuid: {}", e))?;
    let uuid_bytes = *uuid.as_bytes();
    let ck = cmd_key(&uuid_bytes);
    let security = Security::from_def(def)?;

    let mut stream = transport::connect_proxy(def).await?;

    let mut body_iv = [0u8; 16];
    let mut body_key = [0u8; 16];
    let mut response_v = [0u8; 1];
    rand::thread_rng().fill_bytes(&mut body_iv);
    rand::thread_rng().fill_bytes(&mut body_key);
    rand::thread_rng().fill_bytes(&mut response_v);

    // Build plaintext instruction section.
    let mut header = Vec::new();
    header.push(1u8); // version
    header.extend_from_slice(&body_iv);
    header.extend_from_slice(&body_key);
    header.push(response_v[0]);
    header.push(0x01u8); // Option: ChunkStream only
    header.push(security as u8); // padding length 0, security type
    header.push(0u8); // reserved
    header.push(cmd); // 1=TCP, 2=UDP
    encode_address(target, port, &mut header)?;
    let checksum = fnv1a32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    // Outer AEAD header.
    let auth_id = create_auth_id(&ck)?;
    let mut conn_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut conn_nonce);

    let len_key = kdf16(&ck, &[HEADER_LEN_KEY_SALT, &auth_id, &conn_nonce]);
    let len_nonce_full = kdf(&ck, &[HEADER_LEN_NONCE_SALT, &auth_id, &conn_nonce]);
    let mut len_nonce = [0u8; 12];
    len_nonce.copy_from_slice(&len_nonce_full[..12]);
    let len_cipher =
        Aes128Gcm::new_from_slice(&len_key).map_err(|_| "invalid VMess length key".to_string())?;
    let header_len_u16 = header.len() as u16;
    let enc_len = len_cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&len_nonce),
            Payload {
                msg: &header_len_u16.to_be_bytes(),
                aad: &auth_id,
            },
        )
        .map_err(|_| "vmess header length encrypt failed".to_string())?;

    let hdr_key = kdf16(&ck, &[HEADER_KEY_SALT, &auth_id, &conn_nonce]);
    let hdr_nonce_full = kdf(&ck, &[HEADER_NONCE_SALT, &auth_id, &conn_nonce]);
    let mut hdr_nonce = [0u8; 12];
    hdr_nonce.copy_from_slice(&hdr_nonce_full[..12]);
    let hdr_cipher =
        Aes128Gcm::new_from_slice(&hdr_key).map_err(|_| "invalid VMess header key".to_string())?;
    let enc_hdr = hdr_cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&hdr_nonce),
            Payload {
                msg: &header,
                aad: &auth_id,
            },
        )
        .map_err(|_| "vmess header encrypt failed".to_string())?;

    let mut wire = Vec::new();
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&enc_len);
    wire.extend_from_slice(&conn_nonce);
    wire.extend_from_slice(&enc_hdr);
    stream.write_all(&wire).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    // Derive response header/body keys.
    let resp_key_full = Sha256::digest(&body_key);
    let mut resp_key = [0u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    let resp_iv_full = Sha256::digest(&body_iv);
    let mut resp_iv = [0u8; 16];
    resp_iv.copy_from_slice(&resp_iv_full[..16]);

    let rl_key = kdf16(&resp_key, &[RESP_LEN_KEY_SALT]);
    let rl_nonce_full = kdf(&resp_iv, &[RESP_LEN_NONCE_SALT]);
    let mut rl_nonce = [0u8; 12];
    rl_nonce.copy_from_slice(&rl_nonce_full[..12]);
    let rl_cipher = Aes128Gcm::new_from_slice(&rl_key)
        .map_err(|_| "invalid VMess response length key".to_string())?;
    let mut enc_rlen = [0u8; 18];
    stream
        .read_exact(&mut enc_rlen)
        .await
        .map_err(|e| format!("vmess read response length: {}", e))?;
    let rlen_plain = rl_cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&rl_nonce),
            Payload {
                msg: &enc_rlen,
                aad: &[],
            },
        )
        .map_err(|_| "vmess response length decrypt failed".to_string())?;
    if rlen_plain.len() != 2 {
        return Err("vmess invalid response header length".into());
    }
    let rlen = u16::from_be_bytes([rlen_plain[0], rlen_plain[1]]) as usize;
    if rlen > 4096 {
        return Err("vmess response header too large".into());
    }
    let rh_key = kdf16(&resp_key, &[RESP_KEY_SALT]);
    let rh_nonce_full = kdf(&resp_iv, &[RESP_NONCE_SALT]);
    let mut rh_nonce = [0u8; 12];
    rh_nonce.copy_from_slice(&rh_nonce_full[..12]);
    let rh_cipher = Aes128Gcm::new_from_slice(&rh_key)
        .map_err(|_| "invalid VMess response header key".to_string())?;
    let mut enc_rhdr = vec![0u8; rlen + 16];
    stream
        .read_exact(&mut enc_rhdr)
        .await
        .map_err(|e| format!("vmess read response header: {}", e))?;
    let rhdr = rh_cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&rh_nonce),
            Payload {
                msg: &enc_rhdr,
                aad: &[],
            },
        )
        .map_err(|_| "vmess response header decrypt failed".to_string())?;
    if rhdr.len() < 4 {
        return Err("vmess response header too short".into());
    }
    if rhdr[0] != response_v[0] {
        return Err("vmess response header mismatch".into());
    }
    if rhdr[1] & !0x01 != 0 {
        return Err(format!(
            "vmess unsupported response option 0x{:02x}",
            rhdr[1]
        ));
    }
    let cmd_id = rhdr[2];
    let cmd_len = rhdr[3] as usize;
    if cmd_id != 0 {
        // Dynamic port command is not supported; refusing it avoids silently
        // ignoring a redirect to another port.
        return Err(format!("vmess unsupported response command {}", cmd_id));
    }
    if rhdr.len() < 4 + cmd_len {
        return Err("vmess truncated response command".into());
    }

    let enc_cipher = BodyCipher::new(security, &body_key)?;
    let dec_cipher = BodyCipher::new(security, &resp_key)?;
    let session = VmessSession {
        enc_cipher,
        dec_cipher,
        enc_iv: body_iv,
        dec_iv: resp_iv,
    };
    Ok((stream, session))
}

struct VmessStream {
    inner: Pin<Box<dyn AsyncReadWrite>>,
    session: VmessSession,
    enc_count: u16,
    dec_count: u16,
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    eof_seen: bool,
    done: bool,
    out: Vec<u8>,
    out_pos: usize,
}

impl VmessStream {
    fn new(inner: Box<dyn AsyncReadWrite>, session: VmessSession) -> Self {
        Self {
            inner: Pin::from(inner),
            session,
            enc_count: 0,
            dec_count: 0,
            raw: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            eof_seen: false,
            done: false,
            out: Vec::new(),
            out_pos: 0,
        }
    }

    fn encrypt_frame(&mut self, plain: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = chunk_nonce(&self.session.enc_iv, self.enc_count);
        self.enc_count = self.enc_count.wrapping_add(1);
        let ct = self.session.enc_cipher.seal(&nonce, plain)?;
        let mut frame = Vec::with_capacity(2 + ct.len());
        frame.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        frame.extend_from_slice(&ct);
        Ok(frame)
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
                        "vmess write failed",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
            }
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<()>> {
        while self.raw.len() < need {
            if self.eof_seen {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vmess stream ended mid-chunk",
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
                        if self.raw.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vmess stream ended mid-chunk",
                        )));
                    }
                    self.raw.extend_from_slice(rb.filled());
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn try_decrypt(&mut self) -> io::Result<()> {
        loop {
            if self.done {
                return Ok(());
            }
            if self.raw.len() < 2 {
                return Ok(());
            }
            let frame_len = u16::from_be_bytes([self.raw[0], self.raw[1]]) as usize;
            if frame_len == VMESS_EMPTY_FRAME {
                // Empty encrypted chunk: end of stream.
                self.raw.drain(..2);
                self.done = true;
                return Ok(());
            }
            if frame_len < VMESS_EMPTY_FRAME || frame_len > VMESS_MAX_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid vmess chunk size",
                ));
            }
            if self.raw.len() < 2 + frame_len {
                return Ok(());
            }
            let nonce = chunk_nonce(&self.session.dec_iv, self.dec_count);
            self.dec_count = self.dec_count.wrapping_add(1);
            let plain = self
                .session
                .dec_cipher
                .open(&nonce, &self.raw[2..2 + frame_len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.raw.drain(..2 + frame_len);
            self.plain.extend_from_slice(&plain);
        }
    }
}

impl AsyncRead for VmessStream {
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
            me.try_decrypt()?;
            if me.done {
                return Poll::Ready(Ok(()));
            }
            let need = if me.raw.len() < 2 {
                2
            } else {
                let fl = u16::from_be_bytes([me.raw[0], me.raw[1]]) as usize;
                if fl == VMESS_EMPTY_FRAME {
                    2
                } else if fl < VMESS_EMPTY_FRAME || fl > VMESS_MAX_FRAME {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid vmess chunk size",
                    )));
                } else {
                    2 + fl
                }
            };
            if me.raw.len() >= need {
                continue;
            }
            match me.poll_fill(cx, need) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if me.raw.is_empty() {
                        me.done = true;
                        return Poll::Ready(Ok(()));
                    }
                    me.try_decrypt()?;
                    if me.plain_pos < me.plain.len() {
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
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
        let take = buf.len().min(VMESS_MAX_PAYLOAD);
        let frame = me
            .encrypt_frame(&buf[..take])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        me.out = frame;
        me.out_pos = 0;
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

pub struct VmessConnector {
    pub def: ProxyDef,
}

#[async_trait]
impl ProxyConnector for VmessConnector {
    async fn connect_tcp(
        &self,
        target: &str,
        port: u16,
    ) -> Result<Box<dyn AsyncReadWrite>, String> {
        let (stream, session) = open_session(&self.def, 1, target, port).await?;
        Ok(Box::new(VmessStream::new(stream, session)))
    }

    async fn connect_udp(&self, target: &str, port: u16) -> Result<Box<dyn UdpTunnel>, String> {
        let (stream, session) = open_session(&self.def, 2, target, port).await?;
        Ok(Box::new(VmessUdp {
            stream,
            session,
            enc_count: 0,
            dec_count: 0,
        }))
    }
}

struct VmessUdp {
    stream: Box<dyn AsyncReadWrite>,
    session: VmessSession,
    enc_count: u16,
    dec_count: u16,
}

#[async_trait]
impl UdpTunnel for VmessUdp {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() || data.len() > VMESS_MAX_PAYLOAD {
            return Err("invalid vmess udp payload length".into());
        }
        let nonce = chunk_nonce(&self.session.enc_iv, self.enc_count);
        self.enc_count = self.enc_count.wrapping_add(1);
        let ct = self.session.enc_cipher.seal(&nonce, data)?;
        let mut frame = Vec::with_capacity(2 + ct.len());
        frame.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        frame.extend_from_slice(&ct);
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| e.to_string())?;
        self.stream.flush().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut lenbuf = [0u8; 2];
        self.stream
            .read_exact(&mut lenbuf)
            .await
            .map_err(|e| e.to_string())?;
        let frame_len = u16::from_be_bytes(lenbuf) as usize;
        if frame_len == VMESS_EMPTY_FRAME {
            return Err("vmess udp stream closed".into());
        }
        if frame_len < VMESS_EMPTY_FRAME || frame_len > VMESS_MAX_FRAME {
            return Err("invalid vmess udp frame length".into());
        }
        let mut ct = vec![0u8; frame_len];
        self.stream
            .read_exact(&mut ct)
            .await
            .map_err(|e| e.to_string())?;
        let nonce = chunk_nonce(&self.session.dec_iv, self.dec_count);
        self.dec_count = self.dec_count.wrapping_add(1);
        self.session.dec_cipher.open(&nonce, &ct)
    }
}

pub async fn vmess_latency(def: &ProxyDef, url: &str) -> Result<u64, String> {
    let connector = VmessConnector { def: def.clone() };
    measure_latency(&connector, url).await
}
