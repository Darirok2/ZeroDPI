//! Pure-Rust MTProto Obfuscated2 (`dd`-secret) <-> Telegram WebSocket bridge
//! with embedded FIPS-197 AES-256-CTR cipher (zero new external crate dependencies).

use std::net::{IpAddr, SocketAddr};

use ring::digest::{Context as DigestContext, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ws_client::{
    OPCODE_BINARY, OPCODE_CLOSE, OPCODE_CONTINUATION, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT,
    WsError, WsStream, try_decode_frame, write_masked_frame,
};

/// Default loopback MTProto `dd`-prefixed padded-intermediate secret (`0xdd` + `"zerodpitgwsproxy"`).
pub const DEFAULT_LOCAL_MTPROTO_SECRET_HEX: &str = "dd7a65726f6470697467777370726f7879";

const CLIENT_BUF_BYTES: usize = 64 * 1024;
const MAX_FRAG_BUF_BYTES: usize = 4 * 1024 * 1024;

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

#[inline]
fn xtime(x: u8) -> u8 {
    let shifted = x << 1;
    if (x & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

/// Pure-Rust FIPS-197 AES-256-CTR stream cipher.
#[derive(Clone)]
pub struct Aes256Ctr {
    round_keys: [[u8; 16]; 15],
    counter: [u8; 16],
    keystream: [u8; 16],
    ks_offset: usize,
}

impl Aes256Ctr {
    pub fn new(key: [u8; 32], iv: [u8; 16]) -> Self {
        let mut w = [0u8; 240];
        w[..32].copy_from_slice(&key);
        let mut i = 32usize;
        let mut rcon_idx = 0usize;
        while i < 240 {
            let mut t = [w[i - 4], w[i - 3], w[i - 2], w[i - 1]];
            if i.is_multiple_of(32) {
                t = [
                    SBOX[t[1] as usize] ^ RCON[rcon_idx],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                    SBOX[t[0] as usize],
                ];
                rcon_idx += 1;
            } else if i % 32 == 16 {
                t = [
                    SBOX[t[0] as usize],
                    SBOX[t[1] as usize],
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                ];
            }
            for k in 0..4 {
                w[i + k] = w[i - 32 + k] ^ t[k];
            }
            i += 4;
        }
        let mut round_keys = [[0u8; 16]; 15];
        for (idx, rk) in round_keys.iter_mut().enumerate() {
            rk.copy_from_slice(&w[idx * 16..(idx + 1) * 16]);
        }
        Self {
            round_keys,
            counter: iv,
            keystream: [0u8; 16],
            ks_offset: 16,
        }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for (i, byte) in s.iter_mut().enumerate() {
            *byte ^= self.round_keys[0][i];
        }
        for (round, rk) in self.round_keys.iter().enumerate().skip(1) {
            // SubBytes
            for byte in &mut s {
                *byte = SBOX[*byte as usize];
            }
            // ShiftRows (column-major 4x4 state)
            let t1 = s[1];
            s[1] = s[5];
            s[5] = s[9];
            s[9] = s[13];
            s[13] = t1;

            s.swap(2, 10);
            s.swap(6, 14);

            let t3 = s[15];
            s[15] = s[11];
            s[11] = s[7];
            s[7] = s[3];
            s[3] = t3;

            // MixColumns (skip on final round 14)
            if round < 14 {
                for c in 0..4 {
                    let b = c * 4;
                    let a0 = s[b];
                    let a1 = s[b + 1];
                    let a2 = s[b + 2];
                    let a3 = s[b + 3];
                    let t = a0 ^ a1 ^ a2 ^ a3;
                    s[b] ^= t ^ xtime(a0 ^ a1);
                    s[b + 1] ^= t ^ xtime(a1 ^ a2);
                    s[b + 2] ^= t ^ xtime(a2 ^ a3);
                    s[b + 3] ^= t ^ xtime(a3 ^ a0);
                }
            }
            // AddRoundKey
            for (i, byte) in s.iter_mut().enumerate() {
                *byte ^= rk[i];
            }
        }
        s
    }

    fn increment_counter(&mut self) {
        for b in self.counter.iter_mut().rev() {
            let (next, overflow) = b.overflowing_add(1);
            *b = next;
            if !overflow {
                break;
            }
        }
    }

    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        for byte in data {
            if self.ks_offset >= 16 {
                self.keystream = self.encrypt_block(&self.counter);
                self.increment_counter();
                self.ks_offset = 0;
            }
            *byte ^= self.keystream[self.ks_offset];
            self.ks_offset += 1;
        }
    }
}

/// Parsed client Obfuscated2 MTProto state after verifying the 64-byte init packet.
pub struct ClientMtprotoState {
    pub dec: Aes256Ctr,
    pub enc: Aes256Ctr,
    pub protocol_tag: [u8; 4],
    pub raw_dc: i16,
    pub dc: u8,
    pub is_media: bool,
    pub is_test: bool,
}

/// Parses an MTProto hex secret (`32` hex plain, or `dd`/`ee` prefixed).
pub fn parse_mtproto_secret(hex_str: &str) -> Result<[u8; 16], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() < 32 || !trimmed.len().is_multiple_of(2) {
        return Err("MTProto secret hex length invalid".to_string());
    }
    let mut raw = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        raw.push((hi << 4) | lo);
    }
    let key_slice = match raw.as_slice() {
        s if s.len() == 16 => s,
        [0xdd, rest @ ..] if rest.len() >= 16 => &rest[..16],
        [0xee, rest @ ..] if rest.len() >= 16 => {
            return Err(
                "MTProto Fake-TLS (ee-prefixed) secret is not supported yet; use 32-hex or dd-prefixed secret"
                    .to_string(),
            );
        }
        _ => {
            return Err("MTProto secret must be 16 bytes or dd-prefixed 16+ bytes".to_string());
        }
    };
    let mut out = [0u8; 16];
    out.copy_from_slice(key_slice);
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte '{}'", b as char)),
    }
}

/// Formats clickable Telegram deep-link and web-link MTProto proxy URIs for `addr`.
pub fn build_tg_mtproto_links(addr: SocketAddr, secret_hex: &str) -> (String, String) {
    let host = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) if v6.is_unspecified() => "::1".to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    };
    let port = addr.port();
    let sec = secret_hex.trim();
    (
        format!("tg://proxy?server={host}&port={port}&secret={sec}"),
        format!("https://t.me/proxy?server={host}&port={port}&secret={sec}"),
    )
}

fn sha256_with_secret(material: &[u8], secret: &[u8; 16]) -> [u8; 32] {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(material);
    ctx.update(secret);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Decrypts and validates a client's 64-byte MTProto Obfuscated2 handshake header.
pub fn handshake_client_mtproto(
    init: &[u8; 64],
    secret: &[u8; 16],
) -> Result<ClientMtprotoState, String> {
    let dec_key = sha256_with_secret(&init[8..40], secret);
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&init[40..56]);

    let mut rev = [0u8; 48];
    rev.copy_from_slice(&init[8..56]);
    rev.reverse();
    let enc_key = sha256_with_secret(&rev[..32], secret);
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&rev[32..48]);

    let mut dec = Aes256Ctr::new(dec_key, dec_iv);
    let enc = Aes256Ctr::new(enc_key, enc_iv);

    let mut decrypted = *init;
    dec.apply_keystream(&mut decrypted);

    let tag: [u8; 4] = decrypted[56..60].try_into().unwrap();
    if !matches!(
        tag,
        [0xef, 0xef, 0xef, 0xef] | [0xee, 0xee, 0xee, 0xee] | [0xdd, 0xdd, 0xdd, 0xdd]
    ) {
        return Err(format!(
            "invalid MTProto Obfuscated2 protocol tag {:02x?}",
            tag
        ));
    }

    let raw_dc = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let is_test = raw_dc.unsigned_abs() >= 10000;
    let abs_dc = raw_dc.unsigned_abs() % 10000;
    let dc = if (1..=5).contains(&abs_dc) {
        abs_dc as u8
    } else {
        2
    };
    let is_media = raw_dc < 0;
    let effective_raw_dc = if raw_dc == 0 {
        2
    } else if abs_dc == 203 {
        if raw_dc < 0 { -2 } else { 2 }
    } else {
        raw_dc
    };

    Ok(ClientMtprotoState {
        dec,
        enc,
        protocol_tag: tag,
        raw_dc: effective_raw_dc,
        dc,
        is_media,
        is_test,
    })
}

/// Inspects a plain (no-secret) 64-byte Telegram Obfuscated2 handshake header,
/// extracting `(dc, is_media, is_test, raw_dc)` for SOCKS5 media/DC routing.
pub fn inspect_plain_obfuscated2(init: &[u8; 64]) -> Option<(u8, bool, bool, i16)> {
    if is_forbidden_obf2_prefix(init) {
        return None;
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&init[8..40]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&init[40..56]);

    let mut dec = Aes256Ctr::new(key, iv);
    let mut decrypted = *init;
    dec.apply_keystream(&mut decrypted);

    let tag: [u8; 4] = decrypted[56..60].try_into().ok()?;
    if !matches!(
        tag,
        [0xef, 0xef, 0xef, 0xef] | [0xee, 0xee, 0xee, 0xee] | [0xdd, 0xdd, 0xdd, 0xdd]
    ) {
        return None;
    }

    let raw_dc = i16::from_le_bytes([decrypted[60], decrypted[61]]);
    let is_media = raw_dc < 0;
    let is_test = raw_dc.unsigned_abs() >= 10000;
    let abs_dc = raw_dc.unsigned_abs() % 10000;
    let dc = if (1..=5).contains(&abs_dc) {
        abs_dc as u8
    } else if abs_dc == 203 {
        2
    } else {
        0
    };

    Some((dc, is_media, is_test, raw_dc))
}

fn is_forbidden_obf2_prefix(init: &[u8; 64]) -> bool {
    if init[0] == 0xef || init[4..8] == [0, 0, 0, 0] {
        return true;
    }
    matches!(
        &init[0..4],
        b"HEAD"
            | b"POST"
            | b"GET "
            | b"OPTI"
            | [0x16, 0x03, 0x01, 0x02]
            | [0xee, 0xee, 0xee, 0xee]
            | [0xdd, 0xdd, 0xdd, 0xdd]
            | [0x02, 0x01, 0x03, 0x16]
    )
}

/// Builds a fresh 64-byte Telegram WebSocket Obfuscated2 handshake header (no proxy secret)
/// together with upstream `(up_enc, up_dec)` AES-256-CTR ciphers advanced past byte 64.
pub fn build_upstream_obfuscated2(
    protocol_tag: [u8; 4],
    raw_dc: i16,
) -> Result<([u8; 64], Aes256Ctr, Aes256Ctr), WsError> {
    let rng = SystemRandom::new();
    let mut init = [0u8; 64];
    loop {
        rng.fill(&mut init).map_err(|_| WsError::Rng)?;
        if !is_forbidden_obf2_prefix(&init) {
            break;
        }
    }

    init[56..60].copy_from_slice(&protocol_tag);
    init[60..62].copy_from_slice(&raw_dc.to_le_bytes());
    init[62..64].copy_from_slice(&[0x00, 0x00]);

    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(&init[8..40]);
    let mut enc_iv = [0u8; 16];
    enc_iv.copy_from_slice(&init[40..56]);

    let mut rev = [0u8; 48];
    rev.copy_from_slice(&init[8..56]);
    rev.reverse();
    let mut dec_key = [0u8; 32];
    dec_key.copy_from_slice(&rev[..32]);
    let mut dec_iv = [0u8; 16];
    dec_iv.copy_from_slice(&rev[32..48]);

    let mut up_enc = Aes256Ctr::new(enc_key, enc_iv);
    let up_dec = Aes256Ctr::new(dec_key, dec_iv);

    let mut encrypted = init;
    up_enc.apply_keystream(&mut encrypted);
    init[56..64].copy_from_slice(&encrypted[56..64]);

    Ok((init, up_enc, up_dec))
}

/// Bridges an authenticated MTProto Obfuscated2 client stream to a Telegram WebSocket stream,
/// sending the fresh upstream obfuscated2 init frame and re-encrypting payloads bidirectionally.
pub async fn bridge_mtproto_ws<C, W>(
    client: C,
    mut client_dec: Aes256Ctr,
    mut client_enc: Aes256Ctr,
    ws: WsStream<W>,
    up_init: [u8; 64],
    mut up_enc: Aes256Ctr,
    mut up_dec: Aes256Ctr,
) -> Result<(u64, u64), WsError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (ws_inner, mut ws_read_buf, rng) = ws.into_parts();
    let (mut ws_r, mut ws_w) = tokio::io::split(ws_inner);

    // Send the 64-byte upstream Obfuscated2 header as the initial binary WS frame.
    write_masked_frame(&mut ws_w, OPCODE_BINARY, &up_init, &rng).await?;

    enum CtrlMsg {
        Pong(Vec<u8>),
        Close,
    }

    let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<CtrlMsg>(16);
    let (eof_tx, mut eof_rx) = tokio::sync::oneshot::channel::<()>();

    let ws_to_client = async {
        let mut frag_buf: Option<Vec<u8>> = None;
        let mut bytes_rx: u64 = 0;
        let mut client_eof = false;

        loop {
            while let Some(frame) = try_decode_frame(&mut ws_read_buf)? {
                match frame.opcode {
                    OPCODE_BINARY | OPCODE_TEXT => {
                        let mut payload = if frame.fin {
                            if let Some(mut acc) = frag_buf.take() {
                                if acc.len().saturating_add(frame.payload.len())
                                    > MAX_FRAG_BUF_BYTES
                                {
                                    return Err(WsError::Protocol(format!(
                                        "fragmented WebSocket message exceeds {MAX_FRAG_BUF_BYTES} byte limit"
                                    )));
                                }
                                acc.extend_from_slice(&frame.payload);
                                acc
                            } else {
                                frame.payload
                            }
                        } else {
                            if frame.payload.len() > MAX_FRAG_BUF_BYTES {
                                return Err(WsError::Protocol(format!(
                                    "fragmented WebSocket message exceeds {MAX_FRAG_BUF_BYTES} byte limit"
                                )));
                            }
                            frag_buf = Some(frame.payload);
                            continue;
                        };
                        if !payload.is_empty() {
                            up_dec.apply_keystream(&mut payload);
                            client_enc.apply_keystream(&mut payload);
                            client_w.write_all(&payload).await?;
                            bytes_rx += payload.len() as u64;
                        }
                    }
                    OPCODE_CONTINUATION => {
                        let Some(acc) = frag_buf.as_mut() else {
                            return Err(WsError::Protocol(
                                "unexpected continuation frame in MTProto bridge".into(),
                            ));
                        };
                        if acc.len().saturating_add(frame.payload.len()) > MAX_FRAG_BUF_BYTES {
                            return Err(WsError::Protocol(format!(
                                "fragmented WebSocket message exceeds {MAX_FRAG_BUF_BYTES} byte limit"
                            )));
                        }
                        acc.extend_from_slice(&frame.payload);
                        if frame.fin {
                            let mut full = frag_buf.take().unwrap_or_default();
                            if !full.is_empty() {
                                up_dec.apply_keystream(&mut full);
                                client_enc.apply_keystream(&mut full);
                                client_w.write_all(&full).await?;
                                bytes_rx += full.len() as u64;
                            }
                        }
                    }
                    OPCODE_PING => {
                        let _ = ctrl_tx.send(CtrlMsg::Pong(frame.payload)).await;
                    }
                    OPCODE_PONG => {}
                    OPCODE_CLOSE => {
                        let _ = ctrl_tx.send(CtrlMsg::Close).await;
                        let _ = client_w.shutdown().await;
                        return Ok::<u64, WsError>(bytes_rx);
                    }
                    other => {
                        return Err(WsError::Protocol(format!(
                            "unsupported WebSocket opcode: 0x{other:02x}"
                        )));
                    }
                }
            }

            if client_eof {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    ws_r.read_buf(&mut ws_read_buf),
                )
                .await
                {
                    Ok(Ok(0)) | Err(_) => {
                        let _ = client_w.shutdown().await;
                        return Ok::<u64, WsError>(bytes_rx);
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => return Err(WsError::Io(err)),
                }
            } else {
                tokio::select! {
                    _ = &mut eof_rx => {
                        client_eof = true;
                    }
                    res = ws_r.read_buf(&mut ws_read_buf) => {
                        let n = res?;
                        if n == 0 {
                            let _ = ctrl_tx.send(CtrlMsg::Close).await;
                            let _ = client_w.shutdown().await;
                            return Ok::<u64, WsError>(bytes_rx);
                        }
                    }
                }
            }
        }
    };

    let client_to_ws = async {
        let mut client_buf = vec![0u8; CLIENT_BUF_BYTES];
        let mut bytes_tx: u64 = 0;

        loop {
            tokio::select! {
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(CtrlMsg::Pong(data)) => {
                            write_masked_frame(&mut ws_w, OPCODE_PONG, &data, &rng).await?;
                        }
                        Some(CtrlMsg::Close) | None => {
                            let _ = write_masked_frame(&mut ws_w, OPCODE_CLOSE, &[], &rng).await;
                            let _ = ws_w.shutdown().await;
                            return Ok::<u64, WsError>(bytes_tx);
                        }
                    }
                }
                res = client_r.read(&mut client_buf) => {
                    let n = res?;
                    if n == 0 {
                        let _ = write_masked_frame(&mut ws_w, OPCODE_CLOSE, &[], &rng).await;
                        let _ = ws_w.shutdown().await;
                        let _ = eof_tx.send(());
                        return Ok::<u64, WsError>(bytes_tx);
                    }
                    let slice = &mut client_buf[..n];
                    client_dec.apply_keystream(slice);
                    up_enc.apply_keystream(slice);
                    write_masked_frame(&mut ws_w, OPCODE_BINARY, slice, &rng).await?;
                    bytes_tx += n as u64;
                }
            }
        }
    };

    let (bytes_rx, bytes_tx) = tokio::try_join!(ws_to_client, client_to_ws)?;
    Ok((bytes_tx, bytes_rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_ctr_matches_nist_sp800_38a_f55() {
        // NIST SP 800-38A F.5.5 AES-256-CTR (first 2 blocks)
        let key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let iv: [u8; 16] = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ];
        let mut buf: [u8; 32] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        let expected: [u8; 32] = [
            0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3,
            0xd2, 0x28, 0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90,
            0xca, 0xca, 0xf5, 0xc5,
        ];

        let mut cipher = Aes256Ctr::new(key, iv);
        cipher.apply_keystream(&mut buf);
        assert_eq!(buf, expected);

        let mut dec = Aes256Ctr::new(key, iv);
        dec.apply_keystream(&mut buf);
        assert_eq!(
            buf,
            [
                0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
                0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
                0x45, 0xaf, 0x8e, 0x51
            ]
        );
    }

    #[test]
    fn mtproto_secret_and_handshake_extracts_dc_and_media() {
        let secret = parse_mtproto_secret(DEFAULT_LOCAL_MTPROTO_SECRET_HEX).unwrap();
        assert_eq!(&secret, b"zerodpitgwsproxy");

        let mut client_init = [0x42u8; 64];
        client_init[0] = 0x11;
        client_init[56..60].copy_from_slice(&[0xdd; 4]);
        client_init[60..62].copy_from_slice(&(-4i16).to_le_bytes());
        client_init[62..64].copy_from_slice(&[0, 0]);

        let c_enc_key = sha256_with_secret(&client_init[8..40], &secret);
        let mut c_enc_iv = [0u8; 16];
        c_enc_iv.copy_from_slice(&client_init[40..56]);
        let mut c_enc = Aes256Ctr::new(c_enc_key, c_enc_iv);
        let mut encrypted = client_init;
        c_enc.apply_keystream(&mut encrypted);
        client_init[56..64].copy_from_slice(&encrypted[56..64]);

        let parsed = handshake_client_mtproto(&client_init, &secret).expect("valid handshake");
        assert_eq!(parsed.dc, 4);
        assert!(parsed.is_media);
        assert!(!parsed.is_test);
        assert_eq!(parsed.protocol_tag, [0xdd; 4]);
    }

    #[test]
    fn inspect_plain_obfuscated2_extracts_media_test_and_rejects_http_tls() {
        let mut init = [0x21u8; 64];
        init[0] = 0x15;
        init[4] = 0x44;
        init[56..60].copy_from_slice(&[0xee; 4]);
        init[60..62].copy_from_slice(&(-4i16).to_le_bytes());
        init[62..64].copy_from_slice(&[0, 0]);
        let mut key = [0u8; 32];
        key.copy_from_slice(&init[8..40]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&init[40..56]);
        let mut enc = Aes256Ctr::new(key, iv);
        let mut copy = init;
        enc.apply_keystream(&mut copy);
        init[56..64].copy_from_slice(&copy[56..64]);

        assert_eq!(inspect_plain_obfuscated2(&init), Some((4, true, false, -4)));

        // Reject HTTP/TLS prefixes
        let mut http_init = [0u8; 64];
        http_init[..4].copy_from_slice(b"POST");
        assert_eq!(inspect_plain_obfuscated2(&http_init), None);
    }

    #[tokio::test]
    async fn mtproto_bridge_rejects_oversized_fragment_and_bridges_duplex() {
        use tokio::net::TcpListener;

        fn encode_server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(10 + payload.len());
            out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0f));
            if payload.len() < 126 {
                out.push(payload.len() as u8);
            } else if payload.len() <= u16::MAX as usize {
                out.push(126);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            } else {
                out.push(127);
                out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            }
            out.extend_from_slice(payload);
            out
        }

        async fn accept_ws(mut sock: tokio::net::TcpStream) -> tokio::net::TcpStream {
            let mut buf = [0u8; 2048];
            let mut total = 0;
            loop {
                let n = sock.read(&mut buf[total..]).await.unwrap();
                assert!(n > 0);
                total += n;
                if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                    let req = std::str::from_utf8(&buf[..pos + 4]).unwrap();
                    let key = req
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap();
                    let accept = crate::ws_client::compute_accept_key(&key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                    sock.flush().await.unwrap();
                    return sock;
                }
            }
        }

        // 1. Duplex roundtrip test
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut sock = accept_ws(sock).await;
            let mut buf = bytes::BytesMut::with_capacity(1024);
            let mut recv_frames = Vec::new();
            while recv_frames.len() < 2 {
                if let Some(f) = try_decode_frame(&mut buf).unwrap() {
                    recv_frames.push(f);
                    continue;
                }
                let n = sock.read_buf(&mut buf).await.unwrap();
                assert!(n > 0);
            }
            assert_eq!(recv_frames[0].payload.len(), 64);
            // Echo back the first payload encrypted identically by sending frame with 0-keystream placeholder:
            sock.write_all(&encode_server_frame(
                true,
                OPCODE_BINARY,
                &recv_frames[1].payload,
            ))
            .await
            .unwrap();
            sock.write_all(&encode_server_frame(true, OPCODE_CLOSE, &[]))
                .await
                .unwrap();
            sock.flush().await.unwrap();
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ws = WsStream::handshake(tcp, "kws1.web.telegram.org", "/apiws")
            .await
            .unwrap();
        let (mut local_client, proxy_side) = tokio::io::duplex(4096);
        let zero_key = [0u8; 32];
        let zero_iv = [0u8; 16];
        let bridge_task = tokio::spawn(async move {
            bridge_mtproto_ws(
                proxy_side,
                Aes256Ctr::new(zero_key, zero_iv),
                Aes256Ctr::new(zero_key, zero_iv),
                ws,
                [0u8; 64],
                Aes256Ctr::new(zero_key, zero_iv),
                Aes256Ctr::new(zero_key, zero_iv),
            )
            .await
        });

        local_client.write_all(b"ping-mtproto").await.unwrap();
        let mut out = vec![0u8; 64];
        let n = local_client.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"ping-mtproto");
        drop(local_client);
        let (tx, rx) = bridge_task.await.unwrap().unwrap();
        assert_eq!(tx, b"ping-mtproto".len() as u64);
        assert_eq!(rx, b"ping-mtproto".len() as u64);
        server_task.await.unwrap();

        // 2. Fragmented WS message exceeding MAX_FRAG_BUF_BYTES must fail cleanly
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server_task2 = tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.unwrap();
            let mut sock = accept_ws(sock).await;
            let big = vec![0xAAu8; MAX_FRAG_BUF_BYTES + 1];
            let _ = sock
                .write_all(&encode_server_frame(false, OPCODE_BINARY, &big))
                .await;
            let _ = sock.flush().await;
        });
        let tcp2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
        let ws2 = WsStream::handshake(tcp2, "kws1.web.telegram.org", "/apiws")
            .await
            .unwrap();
        let (_c2, p2) = tokio::io::duplex(1024);
        let res = bridge_mtproto_ws(
            p2,
            Aes256Ctr::new([0u8; 32], [0u8; 16]),
            Aes256Ctr::new([0u8; 32], [0u8; 16]),
            ws2,
            [0u8; 64],
            Aes256Ctr::new([0u8; 32], [0u8; 16]),
            Aes256Ctr::new([0u8; 32], [0u8; 16]),
        )
        .await;
        assert!(res.is_err());
        server_task2.await.unwrap();
    }
}
