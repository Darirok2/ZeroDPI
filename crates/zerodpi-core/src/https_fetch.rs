//! SSRF-safe HTTPS text fetcher built on `tokio-rustls` and `webpki-roots`.
//!
//! Used for resolving personal VPN subscription links (`https://sub.example.com/...`)
//! without introducing external HTTP client crates or exposing internal/loopback hosts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;

const DEFAULT_USER_AGENT: &str = "Happ/1.0";
const DEFAULT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_MAX_BYTES: usize = 1_048_576;
/// Maximum allowed subscription payload size (16 MiB) for large Xray/Happ profiles.
pub const MAX_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_REDIRECTS: usize = 3;
const MAX_HEADER_BYTES: usize = 32 * 1024;

/// Configuration for [`fetch_https_text_ssrf_safe`].
#[derive(Debug, Clone)]
pub struct HttpsFetchOptions {
    pub user_agent: String,
    pub timeout: Duration,
    pub max_bytes: usize,
    pub max_redirects: usize,
    pub extra_headers: Vec<(String, String)>,
}

impl Default for HttpsFetchOptions {
    fn default() -> Self {
        Self {
            user_agent: DEFAULT_USER_AGENT.to_string(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_bytes: DEFAULT_MAX_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            extra_headers: Vec::new(),
        }
    }
}

/// Decoded HTTP/1.1 response from [`fetch_https_text_ssrf_safe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsFetchResponse {
    pub status: u16,
    pub final_url: String,
    pub content_type: Option<String>,
    pub body: String,
    pub profile_title: Option<String>,
    pub subscription_userinfo: Option<String>,
    pub hwid_limit_reached: bool,
}

fn read_stable_machine_id() -> String {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Ok(out) = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .creation_flags(0x0800_0000)
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(idx) = line.find("REG_SZ") {
                    let guid = line[idx + 6..].trim();
                    if !guid.is_empty() {
                        return guid.to_string();
                    }
                }
            }
        }
        let comp = std::env::var("COMPUTERNAME").unwrap_or_default();
        let user = std::env::var("USERNAME").unwrap_or_default();
        if !comp.is_empty() || !user.is_empty() {
            return format!("{comp}:{user}");
        }
    }
    #[cfg(not(windows))]
    {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(id) = std::fs::read_to_string(p)
                && !id.trim().is_empty()
            {
                return id.trim().to_string();
            }
        }
        if let Ok(host) = std::env::var("HOSTNAME")
            && !host.trim().is_empty()
        {
            return host.trim().to_string();
        }
    }
    "zerodpi-fallback-machine".to_string()
}

/// Returns Happ/Remnawave-compatible device HWID headers (`x-hwid`, `x-device-os`,
/// `x-ver-os`, `x-device-model`) built from a privacy-preserving salted SHA-256 hash.
pub fn build_subscription_hwid_headers() -> Vec<(String, String)> {
    let raw = format!("zerodpi-hwid-v1:{}", read_stable_machine_id());
    let digest = crate::sync_bundle::sha256(raw.as_bytes());
    let mut hwid = String::with_capacity(24);
    for b in &digest[..12] {
        use std::fmt::Write;
        let _ = write!(&mut hwid, "{b:02x}");
    }
    let device_os = if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    };
    let ver_os = if cfg!(windows) { "11" } else { "1.0" };
    vec![
        ("x-hwid".to_string(), hwid),
        ("x-device-os".to_string(), device_os.to_string()),
        ("x-ver-os".to_string(), ver_os.to_string()),
        ("x-device-model".to_string(), "ZeroDPI Desktop".to_string()),
    ]
}

fn sanitize_header_value(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ").trim().to_string()
}

fn format_extra_headers(headers: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in headers {
        let key = sanitize_header_value(k);
        let val = sanitize_header_value(v);
        if key.is_empty()
            || key.contains(':')
            || key.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || val.is_empty()
        {
            continue;
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{key}: {val}\r\n");
    }
    out
}

/// Returns `true` only if `ip` is globally routable on the public internet.
///
/// Rejects loopback, RFC 1918 private, link-local, unspecified, multicast,
/// broadcast, CGNAT (`100.64.0.0/10`), benchmark (`198.18.0.0/15`),
/// documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
/// `2001:db8::/32`), IPv6 ULA (`fc00::/7`), and IPv4-mapped IPv6 addresses
/// resolving to non-public IPv4 ranges.
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped);
            }
            is_public_v6(v6)
        }
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    if v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
    {
        return false;
    }
    let [a, b, c, _] = v4.octets();
    // 0.0.0.0/8 ("this host on this network")
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10 CGNAT / shared address space
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 IETF protocol assignments
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 198.18.0.0/15 benchmarking
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 240.0.0.0/4 reserved
    if a >= 240 {
        return false;
    }
    true
}

fn is_public_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    let segs = v6.segments();
    // fc00::/7 Unique Local Addresses
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 Link-local
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // fec0::/10 Deprecated site-local
    if (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // 2001:db8::/32 Documentation
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    true
}

/// Validates that `raw` is a syntactically safe `https://` URL targeting a non-private host.
///
/// Returns `(host, port, path_and_query)`.
pub fn validate_https_url(raw: &str) -> Result<(String, u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("subscription URL cannot be empty");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("subscription URL contains forbidden whitespace or control characters");
    }

    let prefix = trimmed
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .ok_or_else(|| anyhow!("subscription URL must use https:// scheme"))?;
    let _ = prefix;
    let rest = &trimmed[8..];

    let before_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match before_frag.find(['/', '?']) {
        Some(idx) => {
            let p = &before_frag[idx..];
            let norm_path = if p.starts_with('?') {
                format!("/{p}")
            } else {
                p.to_string()
            };
            (&before_frag[..idx], norm_path)
        }
        None => (before_frag, "/".to_string()),
    };

    if authority.is_empty() || authority.contains('@') {
        bail!("subscription URL authority is missing or contains forbidden userinfo");
    }

    let (host, port) = parse_authority_host_port(authority)?;
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        bail!("subscription URL host '{host}' points to a local/internal domain");
    }

    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_public_routable_ip(ip)
    {
        bail!("subscription URL targets non-public IP address '{ip}'");
    }

    Ok((host, port, path_and_query))
}

fn parse_authority_host_port(authority: &str) -> Result<(String, u16)> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 bracket in URL"))?;
        let host = after_bracket[..close].trim();
        let rest = &after_bracket[close + 1..];
        let port = if let Some(p) = rest.strip_prefix(':') {
            let parsed: u16 = p.parse().context("invalid URL port")?;
            if parsed == 0 {
                bail!("URL port cannot be 0");
            }
            parsed
        } else if rest.is_empty() {
            443
        } else {
            bail!("invalid IPv6 URL authority");
        };
        if host.is_empty() {
            bail!("empty IPv6 host in URL");
        }
        return Ok((host.to_string(), port));
    }

    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            bail!("unbracketed IPv6 literal in URL");
        }
        let parsed: u16 = p.parse().context("invalid URL port")?;
        if parsed == 0 {
            bail!("URL port cannot be 0");
        }
        (h.to_string(), parsed)
    } else {
        (authority.to_string(), 443)
    };

    if host.is_empty() || host.len() > 255 || host.contains(['\\', ';']) {
        bail!("invalid host in subscription URL");
    }

    Ok((host, port))
}

fn build_tls_connector(alpn_http11: bool) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if alpn_http11 {
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn shared_http11_tls_connector() -> Result<&'static TlsConnector> {
    static CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
    let res = CONNECTOR.get_or_init(|| build_tls_connector(true));
    res.as_ref().map_err(|e| anyhow!("TLS setup error: {e}"))
}

/// Fetches an `https://` URL with strict SSRF protection, redirect validation,
/// timeout, and response byte limit.
pub async fn fetch_https_text_ssrf_safe(
    url: &str,
    opts: &HttpsFetchOptions,
) -> Result<HttpsFetchResponse> {
    let deadline = tokio::time::Instant::now() + opts.timeout.max(Duration::from_millis(100));
    tokio::time::timeout_at(deadline, fetch_https_inner(url, opts))
        .await
        .map_err(|_| anyhow!("subscription fetch timed out after {:?}", opts.timeout))?
}

async fn fetch_https_inner(url: &str, opts: &HttpsFetchOptions) -> Result<HttpsFetchResponse> {
    let mut current_url = url.trim().to_string();

    for hop in 0..=opts.max_redirects {
        let (host, port, path_and_query) = validate_https_url(&current_url)?;
        let addrs: Vec<SocketAddr> = lookup_host((host.as_str(), port))
            .await
            .with_context(|| format!("DNS lookup failed for '{host}'"))?
            .collect();

        if addrs.is_empty() {
            bail!("DNS lookup returned no addresses for '{host}'");
        }

        for addr in &addrs {
            if !is_public_routable_ip(addr.ip()) {
                bail!(
                    "SSRF protection blocked non-public IP {} resolved for '{host}'",
                    addr.ip()
                );
            }
        }

        let target_addr = addrs[0];
        let tcp = TcpStream::connect(target_addr)
            .await
            .with_context(|| format!("TCP connect failed for {host} ({target_addr})"))?;
        let _ = tcp.set_nodelay(true);

        let connector = shared_http11_tls_connector()?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("invalid TLS SNI host '{host}'"))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .with_context(|| format!("TLS handshake failed for '{host}'"))?;

        let host_header = if port == 443 {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let ua = sanitize_header_value(&opts.user_agent);
        let extra = format_extra_headers(&opts.extra_headers);
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: {ua}\r\n\
             {extra}\
             Accept: */*\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n\
             \r\n"
        );
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 16384];
        let max_total = opts
            .max_bytes
            .saturating_add(MAX_HEADER_BYTES)
            .saturating_add(64 * 1024);
        let mut parsed_state: Option<(usize, ParsedHeaders)> = None;
        loop {
            if let Some((hdr_end, ref hdrs)) = parsed_state
                && http_response_body_complete(&raw[hdr_end..], hdrs)
            {
                break;
            }
            let n = tls.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_total {
                bail!("subscription response exceeded {} bytes", opts.max_bytes);
            }
            raw.extend_from_slice(&chunk[..n]);
            if parsed_state.is_none()
                && let Some(hdr_end) = find_double_crlf(&raw)
            {
                if hdr_end > MAX_HEADER_BYTES {
                    bail!("HTTP response headers exceeded 32 KiB limit");
                }
                let header_text = std::str::from_utf8(&raw[..hdr_end - 4])
                    .context("HTTP response headers are not valid UTF-8")?;
                let parsed = parse_http_headers(header_text)?;
                if !parsed.is_chunked
                    && let Some(cl) = parsed.content_length
                    && cl > opts.max_bytes
                {
                    bail!("subscription response exceeded {} bytes", opts.max_bytes);
                }
                parsed_state = Some((hdr_end, parsed));
            } else if parsed_state.is_none() && raw.len() > MAX_HEADER_BYTES {
                bail!("HTTP response headers exceeded 32 KiB limit");
            }
        }

        let (header_end, parsed) = match parsed_state {
            Some(pair) => pair,
            None => {
                let hdr_end = find_double_crlf(&raw).ok_or_else(|| {
                    anyhow!("malformed HTTP response (missing header terminator)")
                })?;
                if hdr_end > MAX_HEADER_BYTES {
                    bail!("HTTP response headers exceeded 32 KiB limit");
                }
                let header_text = std::str::from_utf8(&raw[..hdr_end - 4])
                    .context("HTTP response headers are not valid UTF-8")?;
                (hdr_end, parse_http_headers(header_text)?)
            }
        };
        let raw_body = &raw[header_end..];

        if matches!(parsed.status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = parsed.location.as_deref()
        {
            if hop >= opts.max_redirects {
                bail!("too many HTTPS redirects (> {})", opts.max_redirects);
            }
            current_url = resolve_redirect_url(&host, port, &path_and_query, loc)?;
            continue;
        }

        let decoded_body = if parsed.is_chunked {
            decode_chunked_body(raw_body, opts.max_bytes)?
        } else {
            let body_slice = match parsed.content_length {
                Some(cl) => &raw_body[..cl.min(raw_body.len())],
                None => raw_body,
            };
            if body_slice.len() > opts.max_bytes {
                bail!("subscription body exceeded {} bytes", opts.max_bytes);
            }
            body_slice.to_vec()
        };

        let body = String::from_utf8(decoded_body)
            .context("subscription response body is not valid UTF-8")?;

        if parsed.hwid_limit_reached {
            bail!("Достигнут лимит устройств по вашей VPN-подписке (HWID)");
        }

        if parsed.status < 200 || parsed.status >= 300 {
            bail!("subscription HTTP error status {}", parsed.status);
        }

        return Ok(HttpsFetchResponse {
            status: parsed.status,
            final_url: current_url,
            content_type: parsed.content_type,
            body,
            profile_title: parsed.profile_title,
            subscription_userinfo: parsed.subscription_userinfo,
            hwid_limit_reached: parsed.hwid_limit_reached,
        });
    }

    bail!("redirect loop exceeded limit")
}

struct ParsedHeaders {
    status: u16,
    location: Option<String>,
    content_type: Option<String>,
    content_length: Option<usize>,
    is_chunked: bool,
    profile_title: Option<String>,
    subscription_userinfo: Option<String>,
    hwid_limit_reached: bool,
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn parse_http_headers(header_text: &str) -> Result<ParsedHeaders> {
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP response status line"))?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        bail!("unexpected HTTP protocol '{proto}'");
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status code"))?
        .parse()
        .context("invalid HTTP status code")?;

    let mut location = None;
    let mut content_type = None;
    let mut content_length = None;
    let mut is_chunked = false;
    let mut profile_title = None;
    let mut subscription_userinfo = None;
    let mut hwid_limit_reached = false;

    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = val.trim();
        match key.as_str() {
            "location" if !val.is_empty() => location = Some(val.to_string()),
            "content-type" if !val.is_empty() => content_type = Some(val.to_string()),
            "content-length" if !val.is_empty() => {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = Some(len);
                }
            }
            "transfer-encoding" => {
                if val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            }
            "profile-title" if !val.is_empty() => {
                profile_title = Some(decode_profile_title(val));
            }
            "subscription-userinfo" if !val.is_empty() => {
                subscription_userinfo = Some(val.to_string());
            }
            "x-hwid-max-devices-reached" if !val.eq_ignore_ascii_case("false") && val != "0" => {
                hwid_limit_reached = true;
            }
            _ => {}
        }
    }

    Ok(ParsedHeaders {
        status,
        location,
        content_type,
        content_length,
        is_chunked,
        profile_title,
        subscription_userinfo,
        hwid_limit_reached,
    })
}

fn resolve_redirect_url(
    cur_host: &str,
    cur_port: u16,
    _cur_path: &str,
    location: &str,
) -> Result<String> {
    let loc = location.trim();
    if loc
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        return Ok(loc.to_string());
    }
    if loc
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        bail!("redirect downgraded HTTPS subscription to plain http://");
    }
    if loc.starts_with("//") {
        return Ok(format!("https:{loc}"));
    }
    let host_hdr = if cur_port == 443 {
        if cur_host.contains(':') {
            format!("[{cur_host}]")
        } else {
            cur_host.to_string()
        }
    } else if cur_host.contains(':') {
        format!("[{cur_host}]:{cur_port}")
    } else {
        format!("{cur_host}:{cur_port}")
    };
    if loc.starts_with('/') {
        Ok(format!("https://{host_hdr}{loc}"))
    } else {
        Ok(format!("https://{host_hdr}/{loc}"))
    }
}

pub(crate) fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < raw.len() {
        let rel_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("malformed chunked response (missing size CRLF)"))?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .context("chunk size line is not UTF-8")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid chunk size '{hex_part}'"))?;
        pos += rel_end + 2;

        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            bail!("chunked subscription body exceeded {max_bytes} bytes");
        }
        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| anyhow!("chunk length overflow"))?;
        if end + 2 > raw.len() {
            bail!("truncated chunk payload in HTTP response");
        }
        out.extend_from_slice(&raw[pos..end]);
        if &raw[end..end + 2] != b"\r\n" {
            bail!("missing CRLF after chunk payload");
        }
        pos = end + 2;
    }

    bail!("unexpected EOF in chunked HTTP body")
}

pub(crate) fn decode_profile_title(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed
        .strip_prefix("base64:")
        .or_else(|| trimmed.strip_prefix("BASE64:"))
        && let Ok(bytes) = decode_base64(b64.trim())
        && let Ok(text) = String::from_utf8(bytes)
    {
        return text;
    }
    trimmed.to_string()
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 == 1 {
        bail!("invalid base64 length");
    }
    let val = |b: u8| -> Result<u8> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' | b'-' => Ok(62),
            b'/' | b'_' => Ok(63),
            _ => bail!("invalid base64 byte"),
        }
    };
    let mut out = Vec::with_capacity((cleaned.len() * 3) / 4);
    let mut i = 0;
    while i < cleaned.len() {
        let rem = cleaned.len() - i;
        let v0 = val(cleaned[i])?;
        let v1 = val(cleaned[i + 1])?;
        out.push((v0 << 2) | (v1 >> 4));
        let c2 = if rem > 2 { cleaned[i + 2] } else { b'=' };
        let c3 = if rem > 3 { cleaned[i + 3] } else { b'=' };
        if c2 != b'=' {
            let v2 = val(c2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 != b'=' {
                let v3 = val(c3)?;
                out.push((v2 << 6) | v3);
            }
        } else if c3 != b'=' {
            bail!("invalid base64 padding");
        }
        i += 4;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsStreamProbeOutcome {
    pub tls_ok: bool,
    pub http_ok: bool,
    pub status: Option<u16>,
    pub bytes_read: usize,
    pub tls_version: &'static str,
    pub freeze_16kb: bool,
    pub error: Option<String>,
}

fn chunked_stream_finished(raw_body: &[u8]) -> bool {
    raw_body.starts_with(b"0\r\n\r\n") || raw_body.windows(7).any(|w| w == b"\r\n0\r\n\r\n")
}

fn http_response_body_complete(raw_body: &[u8], hdrs: &ParsedHeaders) -> bool {
    if hdrs.is_chunked {
        chunked_stream_finished(raw_body)
    } else {
        hdrs.content_length.is_some_and(|cl| raw_body.len() >= cl)
    }
}

/// Runs a TLS 1.3/1.2 HTTP/1.1 GET probe over a caller-provided connected stream
/// (such as a DPI-desynced or `VpnService.protect()` socket) and checks whether
/// response data flows past the 16KB DPI stall point.
pub async fn probe_https_get_on_stream<S>(
    stream: S,
    sni_host: &str,
    path: &str,
    min_bytes: usize,
    timeout_dur: Duration,
) -> HttpsStreamProbeOutcome
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let Ok(connector) = shared_http11_tls_connector() else {
        return HttpsStreamProbeOutcome {
            tls_ok: false,
            http_ok: false,
            status: None,
            bytes_read: 0,
            tls_version: "",
            freeze_16kb: false,
            error: Some("TLS connector initialization failed".to_string()),
        };
    };

    let Ok(server_name) = ServerName::try_from(sni_host.trim().to_string()) else {
        return HttpsStreamProbeOutcome {
            tls_ok: false,
            http_ok: false,
            status: None,
            bytes_read: 0,
            tls_version: "",
            freeze_16kb: false,
            error: Some(format!("invalid TLS ServerName '{sni_host}'")),
        };
    };

    let hs_res = tokio::time::timeout_at(deadline, connector.connect(server_name, stream)).await;
    let mut tls = match hs_res {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return HttpsStreamProbeOutcome {
                tls_ok: false,
                http_ok: false,
                status: None,
                bytes_read: 0,
                tls_version: "",
                freeze_16kb: false,
                error: Some(format!("TLS handshake error: {err}")),
            };
        }
        Err(_) => {
            return HttpsStreamProbeOutcome {
                tls_ok: false,
                http_ok: false,
                status: None,
                bytes_read: 0,
                tls_version: "",
                freeze_16kb: false,
                error: Some("TLS handshake timed out".to_string()),
            };
        }
    };

    let tls_version = match tls.get_ref().1.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "TLS",
    };

    let norm_path = if path.trim().is_empty() {
        "/"
    } else if path.trim().starts_with('/') {
        path.trim()
    } else {
        "/"
    };
    let req = format!(
        "GET {norm_path} HTTP/1.1\r\n\
         Host: {sni_host}\r\n\
         User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36\r\n\
         Accept: */*\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n\
         \r\n"
    );

    match tokio::time::timeout_at(deadline, tls.write_all(req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            return HttpsStreamProbeOutcome {
                tls_ok: true,
                http_ok: false,
                status: None,
                bytes_read: 0,
                tls_version,
                freeze_16kb: false,
                error: Some(format!("HTTP request write failed: {err}")),
            };
        }
        Err(_) => {
            return HttpsStreamProbeOutcome {
                tls_ok: true,
                http_ok: false,
                status: None,
                bytes_read: 0,
                tls_version,
                freeze_16kb: false,
                error: Some("HTTP request write timed out".to_string()),
            };
        }
    }

    let target_bytes = min_bytes.clamp(512, 64 * 1024);
    let mut raw = Vec::with_capacity(target_bytes.min(32 * 1024));
    let mut buf = [0u8; 4096];
    let mut parsed_headers: Option<(usize, ParsedHeaders)> = None;
    let mut clean_eof = false;
    let mut body_complete = false;
    let mut read_error: Option<String> = None;

    loop {
        if let Some((hdr_end, ref hdrs)) = parsed_headers {
            let raw_body = &raw[hdr_end..];
            if hdrs.content_length.is_some_and(|cl| raw_body.len() >= cl)
                || (hdrs.is_chunked && chunked_stream_finished(raw_body))
            {
                body_complete = true;
                break;
            }
            if raw.len() >= target_bytes {
                body_complete = true;
                break;
            }
        }
        if raw.len() >= 96 * 1024 {
            body_complete = parsed_headers.is_some();
            break;
        }

        match tokio::time::timeout_at(deadline, tls.read(&mut buf)).await {
            Ok(Ok(0)) => {
                clean_eof = true;
                break;
            }
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if parsed_headers.is_none()
                    && let Some(hdr_end) = find_double_crlf(&raw)
                {
                    if hdr_end > MAX_HEADER_BYTES {
                        read_error = Some("HTTP response headers exceeded 32 KiB".to_string());
                        break;
                    }
                    if let Ok(hdr_str) = std::str::from_utf8(&raw[..hdr_end - 4]) {
                        match parse_http_headers(hdr_str) {
                            Ok(h) => parsed_headers = Some((hdr_end, h)),
                            Err(err) => {
                                read_error = Some(err.to_string());
                                break;
                            }
                        }
                    }
                }
            }
            Ok(Err(err)) => {
                read_error = Some(format!("HTTP read error: {err}"));
                break;
            }
            Err(_) => {
                read_error = Some("HTTP body read timed out".to_string());
                break;
            }
        }
    }

    let bytes_read = raw.len();
    let status = parsed_headers.as_ref().map(|(_, h)| h.status);
    let content_completed = if let Some((hdr_end, ref hdrs)) = parsed_headers {
        let raw_body = &raw[hdr_end..];
        let full_by_len = hdrs.content_length.is_some_and(|cl| raw_body.len() >= cl);
        let full_by_chunk = hdrs.is_chunked && chunked_stream_finished(raw_body);
        let small_clean_eof = clean_eof && hdrs.content_length.is_none();
        body_complete
            || full_by_len
            || full_by_chunk
            || small_clean_eof
            || bytes_read >= target_bytes
    } else {
        false
    };

    let freeze_16kb = !content_completed
        && bytes_read > 0
        && bytes_read < target_bytes
        && (read_error.is_some() || clean_eof)
        && (parsed_headers.is_some() || bytes_read >= 256);

    let status_ok = status.is_some_and(|s| (200..500).contains(&s));
    let http_ok = status_ok && content_completed && !freeze_16kb;

    if http_ok {
        read_error = None;
    } else if read_error.is_none() {
        if freeze_16kb {
            read_error = Some(format!("16KB stream stall at {bytes_read} bytes"));
        } else if let Some(code) = status {
            if !status_ok {
                read_error = Some(format!("HTTP status {code}"));
            }
        } else {
            read_error = Some("incomplete HTTP response".to_string());
        }
    }

    HttpsStreamProbeOutcome {
        tls_ok: true,
        http_ok,
        status,
        bytes_read,
        tls_version,
        freeze_16kb,
        error: read_error,
    }
}

/// Sends an RFC 8484 DNS-over-HTTPS (`application/dns-message`) POST request over
/// an already-connected TCP stream (e.g. an Android `protect()`ed socket).
pub async fn send_doh_query_on_stream<S>(
    stream: S,
    sni_host: &str,
    doh_path: &str,
    dns_wire_query: &[u8],
    timeout_dur: Duration,
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if dns_wire_query.is_empty() || dns_wire_query.len() > 4096 {
        bail!(
            "DoH DNS query length {} out of bounds",
            dns_wire_query.len()
        );
    }
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let connector = shared_http11_tls_connector()?;
    let server_name = ServerName::try_from(sni_host.trim().to_string())
        .map_err(|_| anyhow!("invalid DoH TLS ServerName '{sni_host}'"))?;
    let mut tls = tokio::time::timeout_at(deadline, connector.connect(server_name, stream))
        .await
        .context("DoH TLS handshake timed out")?
        .context("DoH TLS handshake failed")?;

    let path = if doh_path.trim().starts_with('/') {
        doh_path.trim()
    } else {
        "/dns-query"
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {sni_host}\r\n\
         User-Agent: ZeroDPI-DoH/1.0\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        dns_wire_query.len()
    );
    tokio::time::timeout_at(deadline, async {
        tls.write_all(head.as_bytes()).await?;
        tls.write_all(dns_wire_query).await?;
        tls.flush().await
    })
    .await
    .context("DoH request write timed out")?
    .context("DoH request write failed")?;

    let mut raw = Vec::with_capacity(2048);
    let mut buf = [0u8; 4096];
    let mut parsed_hdrs: Option<(usize, ParsedHeaders)> = None;
    loop {
        if let Some((hdr_end, ref hdrs)) = parsed_hdrs {
            let raw_body = &raw[hdr_end..];
            if hdrs.content_length.is_some_and(|cl| raw_body.len() >= cl)
                || (hdrs.is_chunked && chunked_stream_finished(raw_body))
            {
                break;
            }
        }
        if raw.len() >= 64 * 1024 {
            bail!("DoH HTTP response exceeded 64 KiB");
        }
        let n = tokio::time::timeout_at(deadline, tls.read(&mut buf))
            .await
            .context("DoH response read timed out")?
            .context("DoH response read failed")?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if parsed_hdrs.is_none()
            && let Some(hdr_end) = find_double_crlf(&raw)
        {
            if hdr_end > MAX_HEADER_BYTES {
                bail!("DoH HTTP headers exceeded 32 KiB");
            }
            let hdr_str = std::str::from_utf8(&raw[..hdr_end - 4])
                .context("DoH HTTP headers not valid UTF-8")?;
            parsed_hdrs = Some((hdr_end, parse_http_headers(hdr_str)?));
        }
    }

    let (hdr_end, hdrs) =
        parsed_hdrs.ok_or_else(|| anyhow!("malformed DoH HTTP response (no header end)"))?;
    if hdrs.status != 200 {
        bail!("DoH HTTP error status {}", hdrs.status);
    }
    let raw_body = &raw[hdr_end..];
    let body = if hdrs.is_chunked {
        decode_chunked_body(raw_body, 64 * 1024)?
    } else if let Some(cl) = hdrs.content_length {
        if raw_body.len() < cl {
            bail!("truncated DoH response ({} < {cl})", raw_body.len());
        }
        raw_body[..cl].to_vec()
    } else {
        raw_body.to_vec()
    };
    if body.len() < 12 {
        bail!("DoH DNS wire response too short ({} bytes)", body.len());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_non_public_ips_and_schemes() {
        for bad in [
            "http://sub.tokervpn.com/token",
            "https://127.0.0.1/sub",
            "https://localhost/sub",
            "https://foo.localhost/sub",
            "https://10.0.0.1/sub",
            "https://192.168.1.1/sub",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/sub",
            "https://[::1]/sub",
            "https://[::ffff:127.0.0.1]/sub",
            "https://user:pass@sub.tokervpn.com/sub",
            "https://sub.tokervpn.com/sub\r\nHost: evil",
        ] {
            assert!(
                validate_https_url(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        let (host, port, path) =
            validate_https_url("https://sub.tokervpn.com/MUzMeoqUBhRW_c4Y").unwrap();
        assert_eq!(host, "sub.tokervpn.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/MUzMeoqUBhRW_c4Y");

        assert!(!is_public_routable_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("172.16.5.1".parse().unwrap()));
        assert!(!is_public_routable_ip("198.18.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("fc00::1".parse().unwrap()));
        assert!(is_public_routable_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_routable_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));
    }

    #[test]
    fn decodes_chunked_body_and_enforces_limit() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(raw, 1024).unwrap();
        assert_eq!(decoded, b"hello world");
        assert!(decode_chunked_body(raw, 8).is_err());
    }

    #[test]
    fn decodes_base64_profile_title() {
        // "TokerVPN" in base64 = "VG9rZXJWUE4="
        assert_eq!(decode_profile_title("base64:VG9rZXJWUE4="), "TokerVPN");
        assert_eq!(decode_profile_title("Plain Name"), "Plain Name");
    }

    #[test]
    fn subscription_hwid_headers_are_deterministic_and_sanitized() {
        let headers = build_subscription_hwid_headers();
        assert_eq!(headers.len(), 4);
        let hwid = headers
            .iter()
            .find(|(k, _)| k == "x-hwid")
            .map(|(_, v)| v.as_str())
            .expect("x-hwid header");
        assert_eq!(hwid.len(), 24);
        assert!(hwid.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(headers, build_subscription_hwid_headers());

        let formatted = format_extra_headers(&[
            ("x-hwid".to_string(), hwid.to_string()),
            ("bad:name".to_string(), "ignored".to_string()),
            ("x-custom".to_string(), "val\r\ninjected".to_string()),
        ]);
        assert!(formatted.contains(&format!("x-hwid: {hwid}\r\n")));
        assert!(!formatted.contains("bad:name"));
        assert!(formatted.contains("x-custom: val  injected\r\n"));
    }

    #[test]
    fn parses_content_length_and_chunked_terminator() {
        let hdrs = parse_http_headers(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 42\r\nConnection: close",
        )
        .unwrap();
        assert_eq!(hdrs.status, 200);
        assert_eq!(hdrs.content_length, Some(42));
        assert!(!hdrs.is_chunked);

        assert!(chunked_stream_finished(b"5\r\nhello\r\n0\r\n\r\n"));
        assert!(chunked_stream_finished(b"0\r\n\r\n"));
        assert!(!chunked_stream_finished(b"5\r\nhello\r\n"));

        assert_eq!(MAX_SUBSCRIPTION_BYTES, 16 * 1024 * 1024);
        assert!(!http_response_body_complete(b"12345", &hdrs));
        assert!(http_response_body_complete(&[b'a'; 42], &hdrs));
        let chunked_hdrs = parse_http_headers(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive",
        )
        .unwrap();
        assert!(!http_response_body_complete(
            b"5\r\nhello\r\n",
            &chunked_hdrs
        ));
        assert!(http_response_body_complete(
            b"5\r\nhello\r\n0\r\n\r\n",
            &chunked_hdrs
        ));
    }

    #[tokio::test]
    async fn stream_probe_and_doh_reject_invalid_inputs_cleanly() {
        let (client, _server) = tokio::io::duplex(64);
        let res = probe_https_get_on_stream(
            client,
            "bad host name",
            "/",
            1024,
            Duration::from_millis(200),
        )
        .await;
        assert!(!res.tls_ok);
        assert!(!res.http_ok);
        assert!(res.error.as_deref().unwrap_or("").contains("ServerName"));

        let (client2, server2) = tokio::io::duplex(64);
        drop(server2);
        let res2 = probe_https_get_on_stream(
            client2,
            "example.com",
            "/",
            1024,
            Duration::from_millis(200),
        )
        .await;
        assert!(!res2.tls_ok);
        assert!(!res2.http_ok);
        assert!(!res2.freeze_16kb);

        let (client3, _server3) = tokio::io::duplex(64);
        let doh_err = send_doh_query_on_stream(
            client3,
            "1.1.1.1",
            "/dns-query",
            &[],
            Duration::from_millis(200),
        )
        .await;
        assert!(doh_err.is_err());
    }
}
