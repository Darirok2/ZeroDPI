//! Built-in local DoH/DoT DNS resolver proxy with `Type 65 (HTTPS/ECH)` blocking,
//! bounded TTL response caching, and Windows DNS resolver cache flushing.

pub mod server;
pub mod upstream;
pub mod wire;

pub use server::{
    DnsProxyConfig, DnsProxyError, DnsProxyStats, DnsProxyStatsSnapshot, flush_system_dns_cache,
    run_dns_proxy, run_dns_proxy_with_transport,
};
pub use upstream::{
    DnsFuture, DnsTransport, DnsUpstreamError, DnsUpstreamKind, TlsDnsClient,
    build_doh_http_request, build_dot_frame, parse_doh_http_response, parse_dot_frame,
    read_dot_frame,
};
pub use wire::{
    DNS_HEADER_LEN, DnsQuestion, DnsWireError, QTYPE_A, QTYPE_AAAA, QTYPE_HTTPS,
    build_nodata_response, extract_min_ttl_secs, parse_dns_name, parse_dns_question,
    rewrite_transaction_id, strip_https_rrs_from_response,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::net::UdpSocket;
    use tokio::sync::watch;

    use super::*;

    fn build_dns_query(id: u16, qname: &str, qtype: u16, rd: bool) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        let flags: u16 = if rd { 0x0100 } else { 0x0000 };
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in qname.trim_end_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        pkt
    }

    fn build_a_response(query: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let q = parse_dns_question(query).expect("valid query");
        let mut resp = Vec::new();
        resp.extend_from_slice(&q.id.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
        resp.extend_from_slice(&query[DNS_HEADER_LEN..q.question_end_offset]);
        // Answer RR with compression pointer to offset 12 (0xC00C)
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }

    fn build_mixed_a_and_https_response(query: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let q = parse_dns_question(query).expect("valid query");
        let mut resp = Vec::new();
        resp.extend_from_slice(&q.id.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT = 2
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&query[DNS_HEADER_LEN..q.question_end_offset]);
        // RR 1: TYPE 65 HTTPS
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&3u16.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01, 0x00]);
        // RR 2: TYPE 1 A
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }

    #[test]
    fn wire_question_parse_and_nodata_synthesis() {
        let query = build_dns_query(0x1234, "example.com", QTYPE_HTTPS, true);
        let q = parse_dns_question(&query).expect("question parses");
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.qname, "example.com");
        assert_eq!(q.qtype, QTYPE_HTTPS);
        assert_eq!(q.qclass, 1);
        assert!(q.rd);
        assert_eq!(q.question_end_offset, query.len());

        let nodata = build_nodata_response(&query).expect("nodata builds");
        assert_eq!(&nodata[0..2], &[0x12, 0x34]);
        let flags = u16::from_be_bytes([nodata[2], nodata[3]]);
        assert_eq!(flags & 0x8000, 0x8000); // QR = 1
        assert_eq!(flags & 0x0100, 0x0100); // RD = 1
        assert_eq!(flags & 0x0080, 0x0080); // RA = 1
        assert_eq!(flags & 0x000F, 0); // RCODE = NOERROR
        assert_eq!(u16::from_be_bytes([nodata[4], nodata[5]]), 1); // QDCOUNT
        assert_eq!(u16::from_be_bytes([nodata[6], nodata[7]]), 0); // ANCOUNT
        assert_eq!(u16::from_be_bytes([nodata[8], nodata[9]]), 0); // NSCOUNT
        assert_eq!(u16::from_be_bytes([nodata[10], nodata[11]]), 0); // ARCOUNT
        assert_eq!(&nodata[12..], &query[12..]);
    }

    #[test]
    fn wire_rejects_pointer_loops_and_truncated_packets() {
        assert_eq!(parse_dns_question(&[0u8; 8]), Err(DnsWireError::TooShort));

        // Self-referencing compression pointer at offset 12 (0xC00C)
        let mut loop_pkt = vec![0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        loop_pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_dns_question(&loop_pkt),
            Err(DnsWireError::PointerLoop)
        );

        // Truncated question missing QCLASS
        let trunc = build_dns_query(0x4242, "a.b", QTYPE_A, true);
        assert_eq!(
            parse_dns_question(&trunc[..trunc.len() - 2]),
            Err(DnsWireError::Truncated)
        );
    }

    #[test]
    fn wire_strip_https_txid_rewrite_and_ttl_extract() {
        let query = build_dns_query(0xABCD, "example.com", QTYPE_A, true);
        let mixed = build_mixed_a_and_https_response(&query, [93, 184, 216, 34], 240);
        assert_eq!(extract_min_ttl_secs(&mixed), Some(120));

        let mut stripped = strip_https_rrs_from_response(&mixed);
        assert_eq!(u16::from_be_bytes([stripped[6], stripped[7]]), 1); // Only A remains
        assert_eq!(extract_min_ttl_secs(&stripped), Some(240));

        rewrite_transaction_id(&mut stripped, 0x9988);
        assert_eq!(&stripped[0..2], &[0x99, 0x88]);

        // Pure Type 65 answer -> clean NODATA header
        let mut pure_https = Vec::new();
        pure_https.extend_from_slice(&0x7766u16.to_be_bytes());
        pure_https.extend_from_slice(&0x8180u16.to_be_bytes());
        pure_https.extend_from_slice(&1u16.to_be_bytes());
        pure_https.extend_from_slice(&1u16.to_be_bytes());
        pure_https.extend_from_slice(&0u16.to_be_bytes());
        pure_https.extend_from_slice(&0u16.to_be_bytes());
        pure_https.extend_from_slice(&query[DNS_HEADER_LEN..]);
        pure_https.extend_from_slice(&[0xC0, 0x0C]);
        pure_https.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
        pure_https.extend_from_slice(&1u16.to_be_bytes());
        pure_https.extend_from_slice(&60u32.to_be_bytes());
        pure_https.extend_from_slice(&3u16.to_be_bytes());
        pure_https.extend_from_slice(&[0x00, 0x01, 0x00]);
        let clean = strip_https_rrs_from_response(&pure_https);
        assert_eq!(u16::from_be_bytes([clean[6], clean[7]]), 0);
        assert_eq!(clean[3] & 0x0F, 0);

        let cfg = DnsProxyConfig::default();
        let json = cfg.to_json().expect("serialize config");
        let roundtrip = DnsProxyConfig::from_json(&json).expect("deserialize config");
        assert_eq!(roundtrip.bind_addr, cfg.bind_addr);
        assert_eq!(roundtrip.upstreams, cfg.upstreams);
        assert!(roundtrip.block_type65_ech);
    }

    #[test]
    fn doh_http_and_dot_framing_roundtrip() {
        let query = build_dns_query(0x55AA, "cloudflare.com", QTYPE_A, true);
        let http_req = build_doh_http_request("cloudflare-dns.com", "/dns-query", &query);
        let req_str = String::from_utf8_lossy(&http_req);
        assert!(req_str.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(req_str.contains("Content-Type: application/dns-message\r\n"));
        assert!(req_str.contains(&format!("Content-Length: {}\r\n", query.len())));
        assert!(http_req.ends_with(&query));

        let resp_payload = build_a_response(&query, [104, 16, 132, 229], 300);

        // Content-Length DoH response
        let mut raw_cl = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            resp_payload.len()
        )
        .into_bytes();
        raw_cl.extend_from_slice(&resp_payload);
        assert_eq!(parse_doh_http_response(&raw_cl).unwrap(), resp_payload);

        // Chunked DoH response
        let split = resp_payload.len() / 2;
        let mut raw_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        raw_chunked.extend_from_slice(format!("{:x}\r\n", split).as_bytes());
        raw_chunked.extend_from_slice(&resp_payload[..split]);
        raw_chunked.extend_from_slice(b"\r\n");
        raw_chunked.extend_from_slice(format!("{:x}\r\n", resp_payload.len() - split).as_bytes());
        raw_chunked.extend_from_slice(&resp_payload[split..]);
        raw_chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(parse_doh_http_response(&raw_chunked).unwrap(), resp_payload);

        // DoT 2-byte length prefix roundtrip
        let frame = build_dot_frame(&resp_payload);
        assert_eq!(
            u16::from_be_bytes([frame[0], frame[1]]) as usize,
            resp_payload.len()
        );
        let (decoded, consumed) = parse_dot_frame(&frame).unwrap();
        assert_eq!(decoded, resp_payload);
        assert_eq!(consumed, frame.len());
    }

    struct MockUpstream {
        calls: AtomicUsize,
    }

    impl DnsTransport for MockUpstream {
        fn query<'a>(
            &'a self,
            wire_query: &'a [u8],
            _upstreams: &'a [DnsUpstreamKind],
            _timeout: Duration,
        ) -> DnsFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(build_mixed_a_and_https_response(
                    wire_query,
                    [1, 1, 1, 1],
                    180,
                ))
            })
        }
    }

    #[tokio::test]
    async fn udp_proxy_caches_rewrites_txid_and_blocks_type65() {
        let server_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind loopback");
        let server_addr = server_sock.local_addr().unwrap();

        let mock = Arc::new(MockUpstream {
            calls: AtomicUsize::new(0),
        });
        let transport: Arc<dyn DnsTransport> = mock.clone();
        let stats = DnsProxyStats::new();
        let (tx_shutdown, rx_shutdown) = watch::channel(false);

        let config = DnsProxyConfig {
            bind_addr: server_addr,
            upstreams: vec![DnsUpstreamKind::cloudflare_doh()],
            block_type65_ech: true,
            cache_capacity: 64,
            timeout_ms: 1000,
        };

        let server_task = tokio::spawn(run_dns_proxy_with_transport(
            server_sock,
            config,
            Arc::clone(&stats),
            rx_shutdown,
            transport,
        ));

        let client = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind client");
        let mut buf = [0u8; 1024];

        // 1. First A query -> calls mock upstream once, strips TYPE 65 from mixed answer
        let q1 = build_dns_query(0x1111, "Example.COM", QTYPE_A, true);
        client.send_to(&q1, server_addr).await.unwrap();
        let (n1, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[0..2], &[0x11, 0x11]);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1); // TYPE 65 stripped
        assert!(n1 > DNS_HEADER_LEN);
        assert_eq!(mock.calls.load(Ordering::SeqCst), 1);

        // 2. Second identical A query (lowercase, new TXID) -> cache hit, upstream calls stays 1
        let q2 = build_dns_query(0x2222, "example.com", QTYPE_A, true);
        client.send_to(&q2, server_addr).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[0..2], &[0x22, 0x22]);
        assert_eq!(n2, n1);
        assert_eq!(mock.calls.load(Ordering::SeqCst), 1);

        // 3. TYPE 65 (HTTPS/ECH) query -> immediate NODATA without touching upstream
        let q3 = build_dns_query(0x3333, "example.com", QTYPE_HTTPS, true);
        client.send_to(&q3, server_addr).await.unwrap();
        let (n3, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[0..2], &[0x33, 0x33]);
        assert_eq!(buf[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0); // ANCOUNT = 0
        assert_eq!(n3, q3.len());
        assert_eq!(mock.calls.load(Ordering::SeqCst), 1);

        let snap = stats.snapshot();
        assert_eq!(snap.queries_total, 3);
        assert_eq!(snap.cache_hits, 1);
        assert_eq!(snap.type65_blocked, 1);
        assert_eq!(snap.upstream_ok, 1);
        assert_eq!(snap.upstream_errors, 0);

        let _ = tx_shutdown.send(true);
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn doh_chunk_overflow_and_wire_ancount_dos_are_rejected_cleanly() {
        let overflow_http = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n";
        assert!(upstream::parse_doh_http_response(overflow_http).is_err());

        // 12-byte DNS header claiming ANCOUNT = 65535 must not pre-allocate huge memory or panic.
        let crafted = [
            0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(extract_min_ttl_secs(&crafted), None);
        assert_eq!(strip_https_rrs_from_response(&crafted), crafted.to_vec());
    }
}
