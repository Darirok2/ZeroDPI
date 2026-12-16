//! Minimal bounds-checked RFC 1035 DNS wire-format parser and response builder.

use thiserror::Error;

/// Standard 12-byte DNS message header size.
pub const DNS_HEADER_LEN: usize = 12;
/// DNS QTYPE for IPv4 host address (`A`).
pub const QTYPE_A: u16 = 1;
/// DNS QTYPE for IPv6 host address (`AAAA`).
pub const QTYPE_AAAA: u16 = 28;
/// DNS QTYPE for `HTTPS` service binding / ECH configuration (`Type 65`).
pub const QTYPE_HTTPS: u16 = 65;

const MAX_POINTER_JUMPS: usize = 16;
const MAX_DNS_NAME_WIRE_LEN: usize = 255;
const DNS_FLAG_QR: u16 = 0x8000;
const DNS_FLAG_OPCODE_MASK: u16 = 0x7800;
const DNS_FLAG_RD: u16 = 0x0100;
const DNS_FLAG_RA: u16 = 0x0080;

/// Errors produced when parsing or constructing DNS wire messages.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DnsWireError {
    #[error("DNS packet shorter than 12-byte header")]
    TooShort,
    #[error("DNS packet is truncated")]
    Truncated,
    #[error("DNS message is not a query (QR=1)")]
    NotAQuery,
    #[error("DNS message has zero questions")]
    NoQuestion,
    #[error("DNS compression pointer loop exceeded {MAX_POINTER_JUMPS} jumps")]
    PointerLoop,
    #[error("DNS compression pointer points out of bounds")]
    InvalidPointer,
    #[error("DNS label uses unsupported reserved type bits")]
    InvalidLabelType,
    #[error("DNS domain name exceeds {MAX_DNS_NAME_WIRE_LEN} wire bytes")]
    NameTooLong,
}

/// Parsed first question from a DNS query packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub rd: bool,
    pub question_end_offset: usize,
}

/// Parses a DNS domain name starting at `start`, safely following compression pointers.
pub fn parse_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsWireError> {
    if start >= packet.len() {
        return Err(DnsWireError::Truncated);
    }

    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_wire_len = 0usize;
    let mut labels: Vec<String> = Vec::new();

    loop {
        if pos >= packet.len() {
            return Err(DnsWireError::Truncated);
        }

        let len_byte = packet[pos];
        if len_byte == 0 {
            if end_offset.is_none() {
                end_offset = Some(pos + 1);
            }
            break;
        }

        match len_byte & 0xC0 {
            0xC0 => {
                if pos + 1 >= packet.len() {
                    return Err(DnsWireError::Truncated);
                }
                let ptr = (((len_byte as usize) & 0x3F) << 8) | (packet[pos + 1] as usize);
                if end_offset.is_none() {
                    end_offset = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(DnsWireError::PointerLoop);
                }
                if ptr < DNS_HEADER_LEN || ptr >= packet.len() {
                    return Err(DnsWireError::InvalidPointer);
                }
                pos = ptr;
            }
            0x00 => {
                let label_len = len_byte as usize;
                pos += 1;
                if pos + label_len > packet.len() {
                    return Err(DnsWireError::Truncated);
                }
                total_wire_len += 1 + label_len;
                if total_wire_len > MAX_DNS_NAME_WIRE_LEN {
                    return Err(DnsWireError::NameTooLong);
                }
                labels.push(String::from_utf8_lossy(&packet[pos..pos + label_len]).into_owned());
                pos += label_len;
            }
            _ => return Err(DnsWireError::InvalidLabelType),
        }
    }

    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };

    Ok((name, end_offset.unwrap_or(pos)))
}

/// Encodes a domain name into uncompressed DNS wire labels.
fn encode_dns_name(name: &str) -> Vec<u8> {
    if name.is_empty() || name == "." {
        return vec![0];
    }
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
    out
}

/// Parses the first question from an RFC 1035 DNS query packet.
pub fn parse_dns_question(packet: &[u8]) -> Result<DnsQuestion, DnsWireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::TooShort);
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & DNS_FLAG_QR != 0 {
        return Err(DnsWireError::NotAQuery);
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(DnsWireError::NoQuestion);
    }

    let (qname, name_end) = parse_dns_name(packet, DNS_HEADER_LEN)?;
    if name_end + 4 > packet.len() {
        return Err(DnsWireError::Truncated);
    }

    let qtype = u16::from_be_bytes([packet[name_end], packet[name_end + 1]]);
    let qclass = u16::from_be_bytes([packet[name_end + 2], packet[name_end + 3]]);
    let rd = (flags & DNS_FLAG_RD) != 0;

    Ok(DnsQuestion {
        id,
        qname,
        qtype,
        qclass,
        rd,
        question_end_offset: name_end + 4,
    })
}

/// Synthesizes a valid `NOERROR` / `NODATA` DNS response for `query`,
/// neutralizing `Type 65 (HTTPS/ECH)` lookups without contacting upstream resolvers.
pub fn build_nodata_response(query: &[u8]) -> Result<Vec<u8>, DnsWireError> {
    let question = parse_dns_question(query)?;
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let resp_flags = DNS_FLAG_QR
        | (query_flags & DNS_FLAG_OPCODE_MASK)
        | (query_flags & DNS_FLAG_RD)
        | DNS_FLAG_RA;

    let mut resp = Vec::with_capacity(question.question_end_offset);
    resp.extend_from_slice(&question.id.to_be_bytes());
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(&query[DNS_HEADER_LEN..question.question_end_offset]);
    Ok(resp)
}

struct ParsedAnswerRr {
    owner: String,
    rtype: u16,
    fixed_header_offset: usize,
    rdata_offset: usize,
    rdata_len: usize,
    end_offset: usize,
}

fn skip_questions(packet: &[u8], qdcount: u16) -> Result<usize, DnsWireError> {
    let mut offset = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let (_, name_end) = parse_dns_name(packet, offset)?;
        if name_end + 4 > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        offset = name_end + 4;
    }
    Ok(offset)
}

fn parse_answer_rrs(
    packet: &[u8],
    start: usize,
    ancount: u16,
) -> Result<Vec<ParsedAnswerRr>, DnsWireError> {
    let max_possible = packet.len().saturating_sub(start) / 11;
    let mut rrs = Vec::with_capacity((ancount as usize).min(max_possible));
    let mut offset = start;
    for _ in 0..ancount {
        let (owner, fixed_header_offset) = parse_dns_name(packet, offset)?;
        if fixed_header_offset + 10 > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        let rtype =
            u16::from_be_bytes([packet[fixed_header_offset], packet[fixed_header_offset + 1]]);
        let rdata_len = u16::from_be_bytes([
            packet[fixed_header_offset + 8],
            packet[fixed_header_offset + 9],
        ]) as usize;
        let rdata_offset = fixed_header_offset + 10;
        let end_offset = rdata_offset + rdata_len;
        if end_offset > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        rrs.push(ParsedAnswerRr {
            owner,
            rtype,
            fixed_header_offset,
            rdata_offset,
            rdata_len,
            end_offset,
        });
        offset = end_offset;
    }
    Ok(rrs)
}

/// Strips `Type 65 (HTTPS)` resource records from a DNS response packet.
///
/// Returns `resp` unchanged if it is malformed or contains no `Type 65` answers.
/// If all answers are `Type 65`, rebuilds a clean `NODATA` response header.
/// If mixed answers exist, removes `Type 65` answers and re-encodes kept answers
/// without dangling compression pointers.
pub fn strip_https_rrs_from_response(resp: &[u8]) -> Vec<u8> {
    if resp.len() < DNS_HEADER_LEN {
        return resp.to_vec();
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        return resp.to_vec();
    }

    let Ok(questions_end) = skip_questions(resp, qdcount) else {
        return resp.to_vec();
    };
    let Ok(answers) = parse_answer_rrs(resp, questions_end, ancount) else {
        return resp.to_vec();
    };

    let type65_count = answers.iter().filter(|rr| rr.rtype == QTYPE_HTTPS).count();
    if type65_count == 0 {
        return resp.to_vec();
    }

    let orig_flags = u16::from_be_bytes([resp[2], resp[3]]);
    // Preserve AD (0x0020), CD (0x0010), RCODE (0x000F), AA (0x0400), OPCODE, and RD while clearing TC (0x0200).
    let clean_flags = (orig_flags & !0x0200) | DNS_FLAG_QR | DNS_FLAG_RA;

    if type65_count == answers.len() {
        let mut out = Vec::with_capacity(questions_end);
        out.extend_from_slice(&resp[0..2]);
        out.extend_from_slice(&clean_flags.to_be_bytes());
        out.extend_from_slice(&qdcount.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
        out.extend_from_slice(&resp[DNS_HEADER_LEN..questions_end]);
        return out;
    }

    let kept_count = (answers.len() - type65_count) as u16;
    let mut out = Vec::with_capacity(resp.len());
    out.extend_from_slice(&resp[0..2]);
    out.extend_from_slice(&clean_flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&kept_count.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&resp[DNS_HEADER_LEN..questions_end]);

    for rr in answers.into_iter().filter(|rr| rr.rtype != QTYPE_HTTPS) {
        out.extend_from_slice(&encode_dns_name(&rr.owner));
        // Copy TYPE, CLASS, TTL (8 bytes)
        out.extend_from_slice(&resp[rr.fixed_header_offset..rr.fixed_header_offset + 8]);

        // Decompress domain-name RDATA for NS (2), CNAME (5), PTR (12), MX (15), SRV (33), SOA (6)
        // so offsets stay valid after header/Type-65 stripping.
        if matches!(rr.rtype, 2 | 5 | 12)
            && let Ok((target, _)) = parse_dns_name(resp, rr.rdata_offset)
        {
            let encoded = encode_dns_name(&target);
            let rdlen = encoded.len() as u16;
            out.extend_from_slice(&rdlen.to_be_bytes());
            out.extend_from_slice(&encoded);
            continue;
        }
        if rr.rtype == 15
            && rr.rdata_len > 2
            && let Ok((exch, _)) = parse_dns_name(resp, rr.rdata_offset + 2)
        {
            let encoded = encode_dns_name(&exch);
            let rdlen = (2 + encoded.len()) as u16;
            out.extend_from_slice(&rdlen.to_be_bytes());
            out.extend_from_slice(&resp[rr.rdata_offset..rr.rdata_offset + 2]);
            out.extend_from_slice(&encoded);
            continue;
        }
        if rr.rtype == 33
            && rr.rdata_len > 6
            && let Ok((target, _)) = parse_dns_name(resp, rr.rdata_offset + 6)
        {
            let encoded = encode_dns_name(&target);
            let rdlen = (6 + encoded.len()) as u16;
            out.extend_from_slice(&rdlen.to_be_bytes());
            out.extend_from_slice(&resp[rr.rdata_offset..rr.rdata_offset + 6]);
            out.extend_from_slice(&encoded);
            continue;
        }
        if rr.rtype == 6
            && let Ok((mname, after_m)) = parse_dns_name(resp, rr.rdata_offset)
            && let Ok((rname, after_r)) = parse_dns_name(resp, after_m)
            && after_r + 20 <= rr.end_offset
        {
            let em = encode_dns_name(&mname);
            let er = encode_dns_name(&rname);
            let rdlen = (em.len() + er.len() + 20) as u16;
            out.extend_from_slice(&rdlen.to_be_bytes());
            out.extend_from_slice(&em);
            out.extend_from_slice(&er);
            out.extend_from_slice(&resp[after_r..after_r + 20]);
            continue;
        }

        let rdlen = rr.rdata_len as u16;
        out.extend_from_slice(&rdlen.to_be_bytes());
        out.extend_from_slice(&resp[rr.rdata_offset..rr.end_offset]);
    }

    out
}

/// Extracts the minimum TTL (in seconds) across all Answer RRs in a DNS response.
pub fn extract_min_ttl_secs(resp: &[u8]) -> Option<u32> {
    if resp.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        return None;
    }

    let questions_end = skip_questions(resp, qdcount).ok()?;
    let answers = parse_answer_rrs(resp, questions_end, ancount).ok()?;

    answers
        .into_iter()
        .map(|rr| {
            let off = rr.fixed_header_offset + 4;
            u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]])
        })
        .min()
}

/// Rewrites the 2-byte transaction ID at the start of a DNS wire packet.
pub fn rewrite_transaction_id(resp: &mut [u8], new_id: u16) {
    if resp.len() >= 2 {
        let bytes = new_id.to_be_bytes();
        resp[0] = bytes[0];
        resp[1] = bytes[1];
    }
}
