//! Zero-copy TLS ClientHello parser with bounds checks and bounded Kyber/ML-KEM
//! multi-packet reassembly (`ClientHelloReassembler`).

use std::cmp::min;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;

/// Maximum per-flow ClientHello reassembly buffer (covers Kyber/ML-KEM >1400B ClientHello).
pub const MAX_REASM_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo<'a> {
    pub sni: &'a str,
    pub sni_offset: usize,
    pub sni_len: usize,
    pub sni_ext_offset: usize,
    pub sld_offset: usize,
    pub sld_len: usize,
    pub midsld_offset: usize,
    pub tls_record_len: usize,
    pub handshake_total_len: usize,
}

/// Computes `(sld_offset, sld_len, midsld_offset)` for a hostname starting at `host_offset`.
pub fn compute_sld_markers(host: &str, host_offset: usize) -> (usize, usize, usize) {
    let bytes = host.as_bytes();
    if bytes.is_empty() {
        return (host_offset, 0, host_offset);
    }

    // Strip trailing dot if present
    let trimmed_len = if bytes.last() == Some(&b'.') {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    let trimmed = &host[..trimmed_len];

    // Find SLD: for "www.youtube.com" -> "youtube"; for "youtu.be" -> "youtu"; for "localhost" -> "localhost"
    let dots: Vec<usize> = trimmed.match_indices('.').map(|(idx, _)| idx).collect();
    let (rel_start, rel_end) = match dots.len() {
        0 => (0, trimmed.len()),
        1 => (0, dots[0]),
        _ => (dots[dots.len() - 2] + 1, dots[dots.len() - 1]),
    };

    let sld_offset = host_offset + rel_start;
    let sld_len = rel_end.saturating_sub(rel_start);
    let midsld_offset = sld_offset + (sld_len / 2);
    (sld_offset, sld_len, midsld_offset)
}

/// Resolves zapret-compatible split markers (`host`, `endhost`, `sld`, `endsld`, `midsld`, `sniext`).
pub fn resolve_tls_marker(
    info: &TlsClientHelloInfo<'_>,
    marker: &str,
    offset: i32,
) -> Option<usize> {
    let base: isize = match marker {
        "host" => info.sni_offset as isize,
        "endhost" => (info.sni_offset + info.sni_len) as isize,
        "sld" => info.sld_offset as isize,
        "endsld" => (info.sld_offset + info.sld_len) as isize,
        "midsld" => info.midsld_offset as isize,
        "sniext" => info.sni_ext_offset as isize,
        _ => return None,
    };
    let pos = base + offset as isize;
    if pos >= 0 { Some(pos as usize) } else { None }
}

/// Checks whether a buffer looks like the start of a TLS ClientHello record.
pub fn is_tls_client_hello_prefix(data: &[u8]) -> bool {
    data.len() >= 6
        && data[0] == TLS_CONTENT_HANDSHAKE
        && data[1] == 0x03
        && data[2] <= 0x04
        && data[5] == TLS_HANDSHAKE_CLIENT_HELLO
}

/// Parses a TLS Record containing a ClientHello without heap allocations.
pub fn parse_tls_client_hello(data: &[u8]) -> Option<TlsClientHelloInfo<'_>> {
    if data.len() < 5 {
        return None;
    }
    if data[0] != TLS_CONTENT_HANDSHAKE || data[1] != 0x03 || data[2] > 0x04 {
        return None;
    }
    let record_payload_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let tls_record_len = 5usize.checked_add(record_payload_len)?;
    let avail = min(data.len(), tls_record_len);
    if avail <= 5 {
        return None;
    }
    let mut info = parse_tls_handshake_body(&data[5..avail], 5)?;
    info.tls_record_len = tls_record_len;
    Some(info)
}

/// Parses a raw TLS Handshake ClientHello (`0x01 ...`, without the 5-byte TLS record header).
/// Reused directly by both TLS TCP parser and QUIC CRYPTO frame parser.
pub fn parse_tls_handshake_body<'a>(
    handshake: &'a [u8],
    base_offset: usize,
) -> Option<TlsClientHelloInfo<'a>> {
    if handshake.len() < 4 || handshake[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = ((handshake[1] as usize) << 16)
        | ((handshake[2] as usize) << 8)
        | (handshake[3] as usize);
    let handshake_total_len = 4usize.checked_add(hs_len)?;
    let end = min(handshake.len(), handshake_total_len);
    let body = handshake.get(4..end)?;

    // legacy_version (2) + random (32) = 34 bytes
    let mut pos = 34usize;
    if pos >= body.len() {
        return None;
    }

    // legacy_session_id
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;

    // cipher_suites
    let cs_hi = *body.get(pos)? as usize;
    let cs_lo = *body.get(pos + 1)? as usize;
    let cs_len = (cs_hi << 8) | cs_lo;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;

    // legacy_compression_methods
    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    // extensions length
    let ext_hi = *body.get(pos)? as usize;
    let ext_lo = *body.get(pos + 1)? as usize;
    let ext_total = (ext_hi << 8) | ext_lo;
    pos = pos.checked_add(2)?;

    let ext_end = min(body.len(), pos.checked_add(ext_total)?);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        let ext_payload_start = pos + 4;
        let ext_payload_end = ext_payload_start.checked_add(ext_len)?;
        if ext_payload_end > ext_end {
            return None;
        }

        if ext_type == TLS_EXT_SERVER_NAME {
            let ext_data = &body[ext_payload_start..ext_payload_end];
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list_end = min(ext_data.len(), 2usize.checked_add(list_len)?);
            let mut lpos = 2usize;
            while lpos + 3 <= list_end {
                let name_type = ext_data[lpos];
                let name_len = u16::from_be_bytes([ext_data[lpos + 1], ext_data[lpos + 2]]) as usize;
                let name_start = lpos + 3;
                let name_end = name_start.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == TLS_SNI_HOST_NAME && name_len > 0 {
                    let sni_bytes = &ext_data[name_start..name_end];
                    let sni = std::str::from_utf8(sni_bytes).ok()?;
                    let sni_ext_offset = base_offset + 4 + pos;
                    let sni_offset = base_offset + 4 + ext_payload_start + name_start;
                    let (sld_offset, sld_len, midsld_offset) =
                        compute_sld_markers(sni, sni_offset);
                    return Some(TlsClientHelloInfo {
                        sni,
                        sni_offset,
                        sni_len: name_len,
                        sni_ext_offset,
                        sld_offset,
                        sld_len,
                        midsld_offset,
                        tls_record_len: handshake_total_len,
                        handshake_total_len,
                    });
                }
                lpos = name_end;
            }
        }
        pos = ext_payload_end;
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasmFeed {
    Ready,
    NeedMore,
    NotTls,
    Overflow,
}

/// Bounded per-flow reassembler for multi-packet TLS ClientHello (e.g., Kyber/ML-KEM).
pub struct ClientHelloReassembler {
    buf: Vec<u8>,
    expected_record_len: Option<usize>,
}

impl ClientHelloReassembler {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(2048),
            expected_record_len: None,
        }
    }

    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> ReasmFeed {
        if self.buf.is_empty() && !is_tls_client_hello_prefix(chunk) {
            return ReasmFeed::NotTls;
        }
        if self.buf.len() + chunk.len() > MAX_REASM_BYTES {
            return ReasmFeed::Overflow;
        }
        self.buf.extend_from_slice(chunk);

        if self.expected_record_len.is_none() && self.buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
            let total = 5usize.saturating_add(rec_len);
            if total > MAX_REASM_BYTES {
                return ReasmFeed::Overflow;
            }
            self.expected_record_len = Some(total);
        }

        if parse_tls_client_hello(&self.buf).is_some() {
            return ReasmFeed::Ready;
        }

        if let Some(exp) = self.expected_record_len
            && self.buf.len() >= exp
        {
            return ReasmFeed::NotTls;
        }
        ReasmFeed::NeedMore
    }

    pub fn parsed(&self) -> Option<TlsClientHelloInfo<'_>> {
        parse_tls_client_hello(&self.buf)
    }
}

impl Default for ClientHelloReassembler {
    fn default() -> Self {
        Self::new()
    }
}
