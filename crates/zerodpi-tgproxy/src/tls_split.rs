//! Pure-Rust user-space TLS `ClientHello` TCP segment splitter.
//!
//! Splits the initial TLS `ClientHello` record into two separate TCP writes so
//! stateless DPI boxes inspecting only the first segment fail to extract the
//! full SNI extension, while remaining 100% cross-platform (no raw sockets or
//! kernel drivers).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// User-space outgoing TLS `ClientHello` evasion mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    Passthrough,
    TcpChunk(usize),
    TlsRecordSplit(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SplitState {
    /// Waiting for the first TLS `ClientHello` write.
    Initial,
    /// First TCP fragment written; yield once before writing the remainder so the
    /// OS flushes fragment 1 independently of fragment 2.
    YieldOnce,
    /// Streaming first split TLS record.
    WritingFirst {
        first: Vec<u8>,
        first_pos: usize,
        rest: Vec<u8>,
    },
    /// First split TLS record flushed; yield once before sending the second TLS record.
    YieldRecord { rest: Vec<u8> },
    /// Streaming second split TLS record.
    WritingRest { rest: Vec<u8>, rest_pos: usize },
    /// Zero-overhead passthrough mode for all subsequent writes.
    Done,
}

/// Async stream wrapper that splits an outgoing TLS `ClientHello` record into
/// two TCP segments or two TLS Handshake records and then switches to zero-overhead passthrough mode.
#[derive(Debug)]
pub struct SplittingStream<S = TcpStream> {
    inner: S,
    mode: SplitMode,
    state: SplitState,
}

impl SplittingStream<TcpStream> {
    /// Wraps a [`TcpStream`] with `TCP_NODELAY` enabled to prevent Nagle
    /// coalescing between the two `ClientHello` fragments.
    pub fn from_tcp(stream: TcpStream, split_chunk_len: usize) -> Self {
        Self::from_tcp_with_mode(stream, SplitMode::TcpChunk(split_chunk_len))
    }

    /// Wraps a [`TcpStream`] with `TCP_NODELAY` enabled and an explicit [`SplitMode`].
    pub fn from_tcp_with_mode(stream: TcpStream, mode: SplitMode) -> Self {
        let _ = stream.set_nodelay(true);
        Self::new_with_mode(stream, mode)
    }
}

impl<S> SplittingStream<S> {
    /// Creates a [`SplittingStream`] that splits the first TLS `ClientHello`
    /// write into a prefix of at most `split_chunk_len` bytes (or inside the
    /// SNI hostname when `split_chunk_len == 0`) followed by the remainder.
    pub fn new(inner: S, split_chunk_len: usize) -> Self {
        Self::new_with_mode(inner, SplitMode::TcpChunk(split_chunk_len))
    }

    /// Creates a [`SplittingStream`] using an explicit [`SplitMode`].
    pub fn new_with_mode(inner: S, mode: SplitMode) -> Self {
        let state = if matches!(mode, SplitMode::Passthrough) {
            SplitState::Done
        } else {
            SplitState::Initial
        };
        Self { inner, mode, state }
    }

    /// Creates a [`SplittingStream`] already in passthrough mode (no splitting).
    pub fn passthrough(inner: S) -> Self {
        Self {
            inner,
            mode: SplitMode::Passthrough,
            state: SplitState::Done,
        }
    }

    /// Returns a shared reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Unwraps this [`SplittingStream`], returning the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Returns `true` once the initial `ClientHello` split has completed.
    pub fn is_passthrough(&self) -> bool {
        self.state == SplitState::Done
    }
}

/// Returns `true` if `buf` begins with a TLS Handshake `ClientHello` record.
#[inline]
pub fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() > 5 && buf[0] == 0x16 && buf[5] == 0x01
}

/// Parses a TLS `ClientHello` record and returns the byte offset of the SNI
/// hostname inside `buf`, if present.
pub fn find_sni_offset(buf: &[u8]) -> Option<usize> {
    if !is_tls_client_hello(buf) {
        return None;
    }
    // Record header (5) + Handshake header (4) + legacy_version (2) + random (32) = 43
    let mut pos = 43;
    if pos >= buf.len() {
        return None;
    }

    // Session ID
    let session_id_len = *buf.get(pos)? as usize;
    pos = pos.checked_add(1 + session_id_len)?;

    // Cipher suites
    let cipher_len = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cipher_len)?;

    // Compression methods
    let comp_len = *buf.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;

    // Extensions total length
    let ext_total_len = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total_len)?.min(buf.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;

        let next = pos.checked_add(ext_len)?;
        if next > ext_end {
            return None;
        }

        // Extension 0x0000: server_name (SNI)
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            let name_type = buf[pos + 2];
            let name_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            let host_offset = pos + 5;
            if name_type == 0x00
                && list_len >= 3 + name_len
                && name_len > 0
                && host_offset.checked_add(name_len)? <= next
            {
                return Some(host_offset);
            }
        }
        pos = next;
    }

    None
}

fn compute_split_pos(buf: &[u8], split_chunk_len: usize) -> usize {
    debug_assert!(buf.len() > 1);
    if split_chunk_len > 0 {
        split_chunk_len.min(buf.len() - 1)
    } else if let Some(sni) = find_sni_offset(buf) {
        (sni + 1).min(buf.len() - 1).max(1)
    } else {
        2.min(buf.len() - 1)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SplittingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SplittingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match std::mem::replace(&mut self.state, SplitState::Done) {
                SplitState::Done => {
                    self.state = SplitState::Done;
                    return Pin::new(&mut self.inner).poll_write(cx, buf);
                }
                SplitState::YieldOnce => {
                    self.state = SplitState::Done;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                SplitState::YieldRecord { rest } => {
                    self.state = SplitState::WritingRest { rest, rest_pos: 0 };
                }
                SplitState::WritingFirst {
                    first,
                    mut first_pos,
                    rest,
                } => match Pin::new(&mut self.inner).poll_write(cx, &first[first_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write first split TLS record",
                        )));
                    }
                    Poll::Ready(Ok(k)) => {
                        first_pos += k;
                        if first_pos < first.len() {
                            self.state = SplitState::WritingFirst {
                                first,
                                first_pos,
                                rest,
                            };
                        } else {
                            let _ = Pin::new(&mut self.inner).poll_flush(cx);
                            self.state = SplitState::YieldRecord { rest };
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        self.state = SplitState::WritingFirst {
                            first,
                            first_pos,
                            rest,
                        };
                        return Poll::Pending;
                    }
                },
                SplitState::WritingRest { rest, mut rest_pos } => {
                    match Pin::new(&mut self.inner).poll_write(cx, &rest[rest_pos..]) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "failed to write second split TLS record",
                            )));
                        }
                        Poll::Ready(Ok(k)) => {
                            rest_pos += k;
                            if rest_pos < rest.len() {
                                self.state = SplitState::WritingRest { rest, rest_pos };
                            } else {
                                self.state = SplitState::Done;
                                return Poll::Ready(Ok(buf.len()));
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {
                            self.state = SplitState::WritingRest { rest, rest_pos };
                            return Poll::Pending;
                        }
                    }
                }
                SplitState::Initial => {
                    if buf.is_empty() {
                        self.state = SplitState::Initial;
                        return Poll::Ready(Ok(0));
                    }
                    if !is_tls_client_hello(buf) || buf.len() <= 1 {
                        self.state = SplitState::Done;
                        return Pin::new(&mut self.inner).poll_write(cx, buf);
                    }
                    let chunk_len = match self.mode {
                        SplitMode::Passthrough => {
                            self.state = SplitState::Done;
                            return Pin::new(&mut self.inner).poll_write(cx, buf);
                        }
                        SplitMode::TlsRecordSplit(rec_chunk) => {
                            let n = rec_chunk.max(1);
                            let declared_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                            if buf.len() > 5 + n && declared_len == buf.len() - 5 {
                                let payload = &buf[5..];
                                let rem = payload.len() - n;
                                let mut first = Vec::with_capacity(5 + n);
                                first.extend_from_slice(&[
                                    buf[0],
                                    buf[1],
                                    buf[2],
                                    (n >> 8) as u8,
                                    (n & 0xFF) as u8,
                                ]);
                                first.extend_from_slice(&payload[..n]);

                                let mut rest = Vec::with_capacity(5 + rem);
                                rest.extend_from_slice(&[
                                    buf[0],
                                    buf[1],
                                    buf[2],
                                    (rem >> 8) as u8,
                                    (rem & 0xFF) as u8,
                                ]);
                                rest.extend_from_slice(&payload[n..]);

                                self.state = SplitState::WritingFirst {
                                    first,
                                    first_pos: 0,
                                    rest,
                                };
                                continue;
                            }
                            n
                        }
                        SplitMode::TcpChunk(n) => n,
                    };

                    let split_pos = compute_split_pos(buf, chunk_len);
                    match Pin::new(&mut self.inner).poll_write(cx, &buf[..split_pos]) {
                        Poll::Ready(Ok(0)) => {
                            self.state = SplitState::Done;
                            return Poll::Ready(Ok(0));
                        }
                        Poll::Ready(Ok(n)) => {
                            let _ = Pin::new(&mut self.inner).poll_flush(cx);
                            self.state = SplitState::YieldOnce;
                            return Poll::Ready(Ok(n));
                        }
                        Poll::Ready(Err(e)) => {
                            self.state = SplitState::Done;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            self.state = SplitState::Initial;
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn build_synthetic_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let sni_ext_data_len = 2 + 1 + 2 + sni_bytes.len();
        let extensions_len = 4 + sni_ext_data_len;

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0x00); // Session ID len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // Compression methods
        body.extend_from_slice(&(extensions_len as u16).to_be_bytes());
        // SNI extension
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
        body.extend_from_slice(&((sni_ext_data_len - 2) as u16).to_be_bytes());
        body.push(0x00); // host_name
        body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(sni_bytes);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn finds_sni_offset_in_client_hello() {
        let ch = build_synthetic_client_hello("kws1.web.telegram.org");
        let offset = find_sni_offset(&ch).expect("SNI offset should be parsed");
        assert_eq!(
            &ch[offset..offset + "kws1.web.telegram.org".len()],
            b"kws1.web.telegram.org"
        );
    }

    #[tokio::test]
    async fn splits_client_hello_into_two_fragments_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_hello = build_synthetic_client_hello("kws2.web.telegram.org");
        let app_data = b"APPLICATION_DATA_PAYLOAD";
        let split_chunk_len = 3;

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut reads = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                reads.push(buf[..n].to_vec());
            }
            reads
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut split_stream = SplittingStream::from_tcp(tcp, split_chunk_len);

        split_stream.write_all(&client_hello).await.unwrap();
        assert!(split_stream.is_passthrough());
        // Wait briefly so app_data is observed as its own unsplit write
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        split_stream.write_all(app_data).await.unwrap();
        split_stream.shutdown().await.unwrap();

        let reads = server_task.await.unwrap();
        assert!(
            reads.len() >= 2,
            "expected at least 2 fragments, got {:?}",
            reads.iter().map(|r| r.len()).collect::<Vec<_>>()
        );
        assert!(
            reads[0].len() <= split_chunk_len,
            "first fragment len {} exceeded split_chunk_len {}",
            reads[0].len(),
            split_chunk_len
        );

        let reassembled: Vec<u8> = reads.into_iter().flatten().collect();
        let mut expected = client_hello.clone();
        expected.extend_from_slice(app_data);
        assert_eq!(reassembled, expected);
    }

    #[tokio::test]
    async fn tls_record_split_emits_two_valid_handshake_records_preserving_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_hello = build_synthetic_client_hello("kws4.web.telegram.org");
        let app_data = b"AFTER_TLS_RECORD_SPLIT";

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut all = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
            }
            all
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = SplittingStream::from_tcp_with_mode(tcp, SplitMode::TlsRecordSplit(2));
        stream.write_all(&client_hello).await.unwrap();
        assert!(stream.is_passthrough());
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        stream.write_all(app_data).await.unwrap();
        stream.shutdown().await.unwrap();

        let received = server_task.await.unwrap();
        assert!(received.len() > client_hello.len() + app_data.len());
        // Record 1: 5-byte TLS header + 2-byte payload
        assert_eq!(&received[0..3], &[0x16, 0x03, 0x01]);
        let r1_len = u16::from_be_bytes([received[3], received[4]]) as usize;
        assert_eq!(r1_len, 2);

        // Record 2 starts at offset 7
        let r2_off = 5 + r1_len;
        assert_eq!(&received[r2_off..r2_off + 3], &[0x16, 0x03, 0x01]);
        let r2_len = u16::from_be_bytes([received[r2_off + 3], received[r2_off + 4]]) as usize;
        let combined_payload: Vec<u8> = received[5..5 + r1_len]
            .iter()
            .chain(&received[r2_off + 5..r2_off + 5 + r2_len])
            .copied()
            .collect();
        assert_eq!(combined_payload, client_hello[5..]);
        assert_eq!(&received[r2_off + 5 + r2_len..], app_data);
    }
}
