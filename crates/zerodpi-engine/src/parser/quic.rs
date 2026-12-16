//! QUIC v1 (RFC 9000/9001) & QUIC v2 (RFC 9369) Initial packet decryptor + SNI extractor.
//!
//! Solves `bol-van/zapret` issues #1539 and #2073: extracts SNI from QUIC Initial packets
//! for ANY domain (not only Google) with strict bounds checking (solving #2147).

use ring::{aead, hkdf};

use super::tls::parse_tls_handshake_body;

pub const QUIC_V1: u32 = 0x0000_0001;
pub const QUIC_V2: u32 = 0x6b33_43cf;

const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialInfo {
    pub version: u32,
    pub dcid_len: usize,
    pub sni: Option<String>,
}

/// Decodes a QUIC Variable-Length Integer (RFC 9000 Section 16).
pub fn decode_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &data[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

/// Decrypts a QUIC v1/v2 Initial packet and extracts the TLS ClientHello SNI from its CRYPTO frames.
pub fn parse_quic_initial_sni(pkt: &[u8]) -> Option<QuicInitialInfo> {
    if pkt.len() < 12 {
        return None;
    }
    // Long header bit must be set
    if (pkt[0] & 0x80) == 0 {
        return None;
    }

    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let long_type = (pkt[0] & 0x30) >> 4;
    let is_v2 = match version {
        QUIC_V1 => {
            if long_type != 0 {
                return None;
            }
            false
        }
        QUIC_V2 => {
            // RFC 9369: QUIC v2 Initial packet type is 0b01
            if long_type != 1 {
                return None;
            }
            true
        }
        _ => return None,
    };

    let mut pos = 5usize;
    let dcid_len = *pkt.get(pos)? as usize;
    pos += 1;
    let dcid = pkt.get(pos..pos.checked_add(dcid_len)?)?;
    pos += dcid_len;

    let scid_len = *pkt.get(pos)? as usize;
    pos += 1;
    pos = pos.checked_add(scid_len)?;

    let (token_len, tok_var_len) = decode_varint(pkt.get(pos..)?)?;
    pos += tok_var_len;
    let token_len_usize = usize::try_from(token_len).ok()?;
    pos = pos.checked_add(token_len_usize)?;

    let (payload_len, len_var_len) = decode_varint(pkt.get(pos..)?)?;
    pos += len_var_len;
    let payload_len_usize = usize::try_from(payload_len).ok()?;
    let pn_offset = pos;

    // Header protection sample starts at pn_offset + 4 and is 16 bytes long.
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    let sample = pkt.get(sample_start..sample_end)?;

    // Derive initial key, iv, hp
    let salt_bytes = if is_v2 { &QUIC_V2_SALT } else { &QUIC_V1_SALT };
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt_bytes);
    let initial_secret = salt.extract(dcid);

    let client_secret_bytes = hkdf_expand_label(&initial_secret, b"client in", 32)?;
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_secret_bytes);

    let (lbl_key, lbl_iv, lbl_hp) = if is_v2 {
        (
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
        )
    } else {
        (
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
        )
    };

    let key_bytes = hkdf_expand_label(&client_prk, lbl_key, 16)?;
    let iv_bytes = hkdf_expand_label(&client_prk, lbl_iv, 12)?;
    let hp_bytes = hkdf_expand_label(&client_prk, lbl_hp, 16)?;

    // AES-128-ECB header protection mask via ring::aead::quic (hardware-accelerated, zero extra crates)
    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    let first_unmasked = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first_unmasked & 0x03) as usize) + 1;
    let encrypted_start = pn_offset.checked_add(pn_len)?;
    let packet_end = pn_offset.checked_add(payload_len_usize)?;
    if packet_end > pkt.len() || encrypted_start >= packet_end {
        return None;
    }

    let mut pn: u64 = 0;
    let mut header = pkt[..encrypted_start].to_vec();
    header[0] = first_unmasked;
    for i in 0..pn_len {
        let unmasked = pkt[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = unmasked;
        pn = (pn << 8) | (unmasked as u64);
    }

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv_bytes);
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let unbound = aead::UnboundKey::new(&aead::AES_128_GCM, &key_bytes).ok()?;
    let less_safe = aead::LessSafeKey::new(unbound);
    let mut plaintext = pkt[encrypted_start..packet_end].to_vec();
    let decrypted = less_safe
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&header),
            &mut plaintext,
        )
        .ok()?;

    let sni = extract_sni_from_quic_frames(decrypted);
    Some(QuicInitialInfo {
        version,
        dcid_len,
        sni,
    })
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], out_len: usize) -> Option<Vec<u8>> {
    // TLS 1.3 HkdfLabel = uint16 length + opaque label<7..255>("tls13 " + label) + opaque context<0..255>("")
    let full_label_len = 6 + label.len();
    if full_label_len > 255 || out_len > 65535 {
        return None;
    }
    let mut info = Vec::with_capacity(4 + full_label_len);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context

    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    let info_slice = [info.as_slice()];
    let okm = prk.expand(&info_slice, Len(out_len)).ok()?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).ok()?;
    Some(out)
}

fn extract_sni_from_quic_frames(frames: &[u8]) -> Option<String> {
    let mut crypto_stream = [0u8; 4096];
    let mut crypto_max_end = 0usize;
    let mut crypto_chunks: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;

    while pos < frames.len() {
        let frame_type = frames[pos];
        pos += 1;
        match frame_type {
            0x00 | 0x01 => {
                // PADDING / PING
            }
            0x06 => {
                // CRYPTO frame: offset (varint), length (varint), data
                let (offset, o_len) = decode_varint(frames.get(pos..)?)?;
                pos += o_len;
                let (len, l_len) = decode_varint(frames.get(pos..)?)?;
                pos += l_len;

                let off_u = usize::try_from(offset).ok()?;
                let len_u = usize::try_from(len).ok()?;
                let end_u = pos.checked_add(len_u)?;
                let chunk = frames.get(pos..end_u)?;
                pos = end_u;
                crypto_chunks.push(chunk);

                if off_u < crypto_stream.len() {
                    let copy_len = chunk.len().min(crypto_stream.len() - off_u);
                    crypto_stream[off_u..off_u + copy_len].copy_from_slice(&chunk[..copy_len]);
                    crypto_max_end = crypto_max_end.max(off_u + copy_len);
                }
            }
            0x02 | 0x03 => {
                // ACK frame (skip safely if encountered)
                let (_, l1) = decode_varint(frames.get(pos..)?)?;
                pos += l1;
                let (_, l2) = decode_varint(frames.get(pos..)?)?;
                pos += l2;
                let (range_cnt, l3) = decode_varint(frames.get(pos..)?)?;
                pos += l3;
                let (_, l4) = decode_varint(frames.get(pos..)?)?;
                pos += l4;
                for _ in 0..range_cnt.min(64) {
                    let (_, ga) = decode_varint(frames.get(pos..)?)?;
                    pos += ga;
                    let (_, gb) = decode_varint(frames.get(pos..)?)?;
                    pos += gb;
                }
            }
            _ => {
                // Other frame types inside Initial are unexpected or trailing; stop safely
                break;
            }
        }
    }

    if crypto_max_end >= 4
        && let Some(info) = parse_tls_handshake_body(&crypto_stream[..crypto_max_end], 0)
    {
        return Some(info.sni.to_string());
    }

    for chunk in crypto_chunks {
        if let Some(sni) = scan_sni_extension_in_crypto_chunk(chunk) {
            return Some(sni);
        }
    }

    None
}

fn is_valid_sni_hostname(bytes: &[u8]) -> bool {
    if !(4..=253).contains(&bytes.len()) || !bytes.contains(&b'.') {
        return false;
    }
    if bytes[0] == b'.'
        || bytes[0] == b'-'
        || bytes[bytes.len() - 1] == b'.'
        || bytes[bytes.len() - 1] == b'-'
    {
        return false;
    }
    let mut last_label_start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            if idx == last_label_start || bytes[idx - 1] == b'-' {
                return false;
            }
            last_label_start = idx + 1;
            continue;
        }
        if idx == last_label_start && b == b'-' {
            return false;
        }
        if !(b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    let tld = &bytes[last_label_start..];
    tld.len() >= 2 && tld.iter().all(|b| b.is_ascii_alphabetic())
}

/// Scans a fragmented CRYPTO frame (e.g. packet #2 of a PQ X25519MLKEM768 Chrome QUIC Initial)
/// for a well-formed TLS SNI extension `[0x00, 0x00, ext_len(2), list_len(2), 0x00, name_len(2), host]`.
fn scan_sni_extension_in_crypto_chunk(chunk: &[u8]) -> Option<String> {
    if chunk.len() < 13 {
        return None;
    }
    for i in 0..=chunk.len() - 9 {
        if chunk[i] != 0x00 || chunk[i + 1] != 0x00 || chunk[i + 6] != 0x00 {
            continue;
        }
        let ext_len = u16::from_be_bytes([chunk[i + 2], chunk[i + 3]]) as usize;
        let list_len = u16::from_be_bytes([chunk[i + 4], chunk[i + 5]]) as usize;
        let name_len = u16::from_be_bytes([chunk[i + 7], chunk[i + 8]]) as usize;
        if !(4..=253).contains(&name_len) || list_len != name_len + 3 || ext_len != list_len + 2 {
            continue;
        }
        let Some(end) = i.checked_add(9).and_then(|s| s.checked_add(name_len)) else {
            continue;
        };
        if end > chunk.len() {
            continue;
        }
        let host_bytes = &chunk[i + 9..end];
        if is_valid_sni_hostname(host_bytes)
            && let Ok(s) = std::str::from_utf8(host_bytes)
        {
            return Some(s.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sni_from_fragmented_pq_crypto_chunk() {
        let host = b"rr1---sn-4g5ednsz.googlevideo.com";
        let list_len = (host.len() + 3) as u16;
        let ext_len = list_len + 2;

        // Simulate QUIC Initial #2 containing CRYPTO frame at offset=1100 (without 0x01 ClientHello header)
        let mut sni_ext = vec![0xaa; 24]; // trailing PQ key_share bytes before SNI extension
        sni_ext.extend_from_slice(&[0x00, 0x00]);
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        // Encode as QUIC CRYPTO frame: type=0x06, offset=1100 (2-byte varint 0x44, 0x4c), len=2-byte varint
        let mut frame = vec![0x06];
        let off_var: u16 = 0x4000 | 1100u16;
        frame.extend_from_slice(&off_var.to_be_bytes());
        let len_var: u16 = 0x4000 | (sni_ext.len() as u16);
        frame.extend_from_slice(&len_var.to_be_bytes());
        frame.extend_from_slice(&sni_ext);

        let extracted = extract_sni_from_quic_frames(&frame);
        assert_eq!(
            extracted.as_deref(),
            Some("rr1---sn-4g5ednsz.googlevideo.com")
        );

        // Random bytes without valid SNI structure must return None
        assert_eq!(scan_sni_extension_in_crypto_chunk(&[0u8; 32]), None);
    }
}
