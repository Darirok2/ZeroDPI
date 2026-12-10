//! Zero-copy HTTP/1.x request parser extracting method, `Host:` header, and SLD/midsld offsets.

use super::tls::compute_sld_markers;

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"CONNECT ",
    b"PATCH ",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub method_offset: usize,
    pub host_offset: usize,
    pub host_len: usize,
    pub sld_offset: usize,
    pub sld_len: usize,
    pub midsld_offset: usize,
}

pub fn parse_http_request(data: &[u8]) -> Option<HttpRequestInfo<'_>> {
    let method_bytes = HTTP_METHODS
        .iter()
        .copied()
        .find(|m| data.starts_with(m))?;
    let method = std::str::from_utf8(&method_bytes[..method_bytes.len() - 1]).ok()?;

    // Scan lines up to header terminator
    let mut pos = 0usize;
    while pos < data.len() {
        let rel_nl = data[pos..].iter().position(|&b| b == b'\n');
        let line_end = match rel_nl {
            Some(off) => pos + off,
            None => data.len(),
        };
        let mut line = &data[pos..line_end];
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            break;
        }

        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let mut val_start = 5usize;
            while val_start < line.len() && (line[val_start] == b' ' || line[val_start] == b'\t') {
                val_start += 1;
            }
            let mut val_end = line.len();
            while val_end > val_start && (line[val_end - 1] == b' ' || line[val_end - 1] == b'\t')
            {
                val_end -= 1;
            }
            let raw_host = std::str::from_utf8(&line[val_start..val_end]).ok()?;
            let host = strip_port(raw_host);
            if host.is_empty() {
                return None;
            }
            let host_offset = pos + val_start;
            let host_len = host.len();
            let (sld_offset, sld_len, midsld_offset) = compute_sld_markers(host, host_offset);
            return Some(HttpRequestInfo {
                method,
                host,
                method_offset: 0,
                host_offset,
                host_len,
                sld_offset,
                sld_len,
                midsld_offset,
            });
        }

        if rel_nl.is_none() {
            break;
        }
        pos = line_end + 1;
    }

    None
}

fn strip_port(host: &str) -> &str {
    if let Some(bracket_end) = host.strip_prefix('[').and_then(|s| s.find(']')) {
        return &host[..bracket_end + 2];
    }
    match host.split_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}
