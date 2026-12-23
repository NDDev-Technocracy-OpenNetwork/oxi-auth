//! HTTP listener with Slowloris header-read and idle/body timeouts.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep};

/// Default maximum time a client may take to finish sending HTTP request headers.
pub const DEFAULT_HEADER_READ_TIMEOUT_SECS: u64 = 10;
/// Lower bound for `--header-read-timeout-secs`.
pub const MIN_HEADER_READ_TIMEOUT_SECS: u64 = 1;
/// Upper bound for `--header-read-timeout-secs`.
pub const MAX_HEADER_READ_TIMEOUT_SECS: u64 = 60;

/// Minimum deadline for in-flight request bodies and idle HTTP/1 keep-alive connections.
const IN_FLIGHT_OR_IDLE_MIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Full RFC 9113 §3.4 HTTP/2 client connection preface (24 bytes).
const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Serve an Axum router with `ConnectInfo<SocketAddr>`, graceful shutdown, `TCP_NODELAY`,
/// and a strict header-read timeout on every incoming connection.
pub async fn serve_with_timeouts<F>(
    listener: TcpListener,
    app: Router,
    header_read_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let idle_timeout = header_read_timeout.max(IN_FLIGHT_OR_IDLE_MIN_TIMEOUT);
    serve_with_bounds(listener, app, header_read_timeout, idle_timeout, shutdown).await
}

async fn serve_with_bounds<F>(
    listener: TcpListener,
    app: Router,
    header_read_timeout: Duration,
    idle_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TimeoutListener::new(listener, header_read_timeout, idle_timeout);
    let app = app.layer(middleware::from_fn(expose_socket_addr));
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<PeerAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

#[derive(Clone, Copy)]
struct PeerAddr(SocketAddr);

impl Connected<IncomingStream<'_, TimeoutListener>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, TimeoutListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

async fn expose_socket_addr(mut req: Request, next: Next) -> Response {
    if let Some(ConnectInfo(PeerAddr(addr))) =
        req.extensions().get::<ConnectInfo<PeerAddr>>().copied()
    {
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    next.run(req).await
}

struct TimeoutListener {
    inner: TcpListener,
    header_read_timeout: Duration,
    idle_timeout: Duration,
}

impl TimeoutListener {
    fn new(inner: TcpListener, header_read_timeout: Duration, idle_timeout: Duration) -> Self {
        Self {
            inner,
            header_read_timeout,
            idle_timeout,
        }
    }
}

impl Listener for TimeoutListener {
    type Io = BoundedIo;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) = Listener::accept(&mut self.inner).await;
        let _ = stream.set_nodelay(true);
        (
            BoundedIo::new(stream, self.header_read_timeout, self.idle_timeout),
            addr,
        )
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    /// Receiving HTTP/1 request line + headers (or initial HTTP/2 preface) until `\r\n\r\n`.
    /// Deadline never resets while headers remain incomplete, stopping byte-dripping Slowloris.
    /// `crlf_matched` is `None` once `\r\n\r\n` has been seen while still matching the 24-byte
    /// HTTP/2 preface (bytes 18..24).
    ReadingHeaders { crlf_matched: Option<u8> },
    /// Headers complete; sliding idle timeout resets on read or write progress until the HTTP/1
    /// response completes and flushes.
    InFlight,
    /// HTTP/1 keep-alive connection sitting idle after a final response was completely flushed.
    KeepAliveIdle,
    /// HTTP/2 cleartext connection (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`); enforces a sliding idle
    /// timeout reset on read/write activity so silent HTTP/2 peers cannot hold tasks indefinitely.
    Http2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    /// Reading a hex chunk size line (`<hex>[;ext]\r\n`).
    Size {
        size: u64,
        in_ext: bool,
        saw_digit: bool,
    },
    /// Consuming `remaining` bytes of chunk payload plus its trailing `\r\n`.
    Data { remaining: u64 },
    /// Consuming optional trailers after `0\r\n` until the terminating blank line (`\r\n`).
    Trailers { crlf: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseState {
    Headers,
    FixedBody { remaining: u64 },
    Chunked(ChunkState),
    UntilClose,
    Done,
}

/// Zero-allocation HTTP/1.1 response framing tracker so `poll_flush` only moves `InFlight` back to
/// `KeepAliveIdle` once the full response (all fixed-length bytes or final chunk + trailers) has
/// been written.
struct ResponseTracker {
    request_is_head: bool,
    state: ResponseState,
    line_buf: [u8; 128],
    line_len: usize,
    line_overflow: bool,
    first_line: bool,
    status_code: Option<u16>,
    has_chunked: bool,
    content_length: Option<u64>,
}

impl ResponseTracker {
    const fn new(request_is_head: bool) -> Self {
        Self {
            request_is_head,
            state: ResponseState::Headers,
            line_buf: [0u8; 128],
            line_len: 0,
            line_overflow: false,
            first_line: true,
            status_code: None,
            has_chunked: false,
            content_length: None,
        }
    }

    const fn is_complete(&self) -> bool {
        matches!(self.state, ResponseState::Done)
    }

    fn reset_header_fields(&mut self) {
        self.line_len = 0;
        self.line_overflow = false;
        self.first_line = true;
        self.status_code = None;
        self.has_chunked = false;
        self.content_length = None;
    }

    fn finish_header_line(&mut self) {
        let len = if self.line_len > 0 && self.line_buf[self.line_len - 1] == b'\r' {
            self.line_len - 1
        } else {
            self.line_len
        };
        if len == 0 && !self.line_overflow {
            self.transition_after_headers();
        } else if !self.line_overflow
            && let Ok(line) = std::str::from_utf8(&self.line_buf[..len])
        {
            if self.first_line {
                let mut parts = line.split_ascii_whitespace();
                let _version = parts.next();
                if let Some(code_str) = parts.next()
                    && code_str.len() == 3
                    && let Ok(code) = code_str.parse::<u16>()
                {
                    self.status_code = Some(code);
                }
            } else if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                if name.eq_ignore_ascii_case("transfer-encoding") {
                    if value
                        .split(',')
                        .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
                    {
                        self.has_chunked = true;
                    }
                } else if name.eq_ignore_ascii_case("content-length")
                    && let Ok(cl) = value.trim().parse::<u64>()
                {
                    self.content_length = Some(cl);
                }
            }
        }
        if len > 0 || self.line_overflow {
            self.first_line = false;
        }
        self.line_len = 0;
        self.line_overflow = false;
    }

    fn transition_after_headers(&mut self) {
        let status = self.status_code.unwrap_or(200);
        if (100..200).contains(&status) && status != 101 {
            // Informational response (e.g. 100 Continue): final response headers follow.
            self.reset_header_fields();
            self.state = ResponseState::Headers;
            return;
        }
        if status == 101 {
            self.state = ResponseState::UntilClose;
            return;
        }
        if self.request_is_head || status == 204 || status == 304 {
            self.state = ResponseState::Done;
            return;
        }
        if self.has_chunked {
            self.state = ResponseState::Chunked(ChunkState::Size {
                size: 0,
                in_ext: false,
                saw_digit: false,
            });
        } else if let Some(len) = self.content_length {
            self.state = if len == 0 {
                ResponseState::Done
            } else {
                ResponseState::FixedBody { remaining: len }
            };
        } else {
            self.state = ResponseState::UntilClose;
        }
    }

    fn observe(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match self.state {
                ResponseState::Headers => {
                    if let Some(pos) = bytes.iter().position(|&b| b == b'\n') {
                        self.append_line_fragment(&bytes[..pos]);
                        self.finish_header_line();
                        bytes = &bytes[pos + 1..];
                    } else {
                        self.append_line_fragment(bytes);
                        break;
                    }
                }
                ResponseState::FixedBody { remaining } => {
                    let take =
                        usize::try_from(remaining).map_or(bytes.len(), |r| r.min(bytes.len()));
                    let left = remaining.saturating_sub(take as u64);
                    bytes = &bytes[take..];
                    self.state = if left == 0 {
                        ResponseState::Done
                    } else {
                        ResponseState::FixedBody { remaining: left }
                    };
                }
                ResponseState::Chunked(ChunkState::Size {
                    mut size,
                    mut in_ext,
                    mut saw_digit,
                }) => {
                    let mut consumed = 0usize;
                    let mut next_state = None;
                    for &b in bytes {
                        consumed += 1;
                        if b == b'\n' {
                            next_state = Some(if saw_digit && size == 0 {
                                ResponseState::Chunked(ChunkState::Trailers { crlf: 2 })
                            } else if saw_digit {
                                ResponseState::Chunked(ChunkState::Data {
                                    remaining: size.saturating_add(2),
                                })
                            } else {
                                ResponseState::UntilClose
                            });
                            break;
                        }
                        if b == b'\r' || in_ext {
                            continue;
                        }
                        if b == b';' {
                            in_ext = true;
                        } else if let Some(digit) = (b as char).to_digit(16) {
                            size = size.saturating_mul(16).saturating_add(u64::from(digit));
                            saw_digit = true;
                        } else if b.is_ascii_whitespace() {
                            // Ignore optional whitespace around chunk-size.
                        } else {
                            in_ext = true;
                        }
                    }
                    bytes = &bytes[consumed..];
                    self.state = next_state.unwrap_or(ResponseState::Chunked(ChunkState::Size {
                        size,
                        in_ext,
                        saw_digit,
                    }));
                }
                ResponseState::Chunked(ChunkState::Data { remaining }) => {
                    let take =
                        usize::try_from(remaining).map_or(bytes.len(), |r| r.min(bytes.len()));
                    let left = remaining.saturating_sub(take as u64);
                    bytes = &bytes[take..];
                    self.state = if left == 0 {
                        ResponseState::Chunked(ChunkState::Size {
                            size: 0,
                            in_ext: false,
                            saw_digit: false,
                        })
                    } else {
                        ResponseState::Chunked(ChunkState::Data { remaining: left })
                    };
                }
                ResponseState::Chunked(ChunkState::Trailers { mut crlf }) => {
                    let mut consumed = 0usize;
                    let mut finished = false;
                    for &b in bytes {
                        consumed += 1;
                        match advance_header_end(crlf, &[b]) {
                            Some(next) => crlf = next,
                            None => {
                                finished = true;
                                break;
                            }
                        }
                    }
                    bytes = &bytes[consumed..];
                    self.state = if finished {
                        ResponseState::Done
                    } else {
                        ResponseState::Chunked(ChunkState::Trailers { crlf })
                    };
                }
                ResponseState::UntilClose | ResponseState::Done => break,
            }
        }
    }

    fn append_line_fragment(&mut self, fragment: &[u8]) {
        if self.line_overflow {
            return;
        }
        let avail = self.line_buf.len() - self.line_len;
        if fragment.len() > avail {
            self.line_overflow = true;
            return;
        }
        self.line_buf[self.line_len..self.line_len + fragment.len()].copy_from_slice(fragment);
        self.line_len += fragment.len();
    }
}

struct BoundedIo {
    inner: TcpStream,
    header_read_timeout: Duration,
    idle_timeout: Duration,
    phase: ReadPhase,
    deadline: Pin<Box<Sleep>>,
    first_request: bool,
    preface_buf: [u8; 24],
    preface_len: usize,
    req_method_buf: [u8; 5],
    req_method_len: usize,
    response: ResponseTracker,
    wrote_since_flush: bool,
}

impl BoundedIo {
    fn new(inner: TcpStream, header_read_timeout: Duration, idle_timeout: Duration) -> Self {
        Self {
            inner,
            header_read_timeout,
            idle_timeout,
            phase: ReadPhase::ReadingHeaders {
                crlf_matched: Some(0),
            },
            deadline: Box::pin(tokio::time::sleep(header_read_timeout)),
            first_request: true,
            preface_buf: [0u8; 24],
            preface_len: 0,
            req_method_buf: [0u8; 5],
            req_method_len: 0,
            response: ResponseTracker::new(false),
            wrote_since_flush: false,
        }
    }

    fn record_initial_bytes(&mut self, bytes: &[u8]) {
        if !self.first_request || self.preface_len >= self.preface_buf.len() {
            return;
        }
        let remaining = self.preface_buf.len() - self.preface_len;
        let copy_len = remaining.min(bytes.len());
        self.preface_buf[self.preface_len..self.preface_len + copy_len]
            .copy_from_slice(&bytes[..copy_len]);
        self.preface_len += copy_len;
    }

    fn record_request_method(&mut self, bytes: &[u8]) {
        if self.req_method_len >= self.req_method_buf.len() {
            return;
        }
        let remaining = self.req_method_buf.len() - self.req_method_len;
        let copy_len = remaining.min(bytes.len());
        self.req_method_buf[self.req_method_len..self.req_method_len + copy_len]
            .copy_from_slice(&bytes[..copy_len]);
        self.req_method_len += copy_len;
    }

    fn is_head_request(&self) -> bool {
        self.req_method_len == 5 && &self.req_method_buf == b"HEAD "
    }

    fn matches_http2_prefix(&self) -> bool {
        self.preface_len > 0 && HTTP2_PREFACE.starts_with(&self.preface_buf[..self.preface_len])
    }

    fn is_http2_preface(&self) -> bool {
        self.preface_len == HTTP2_PREFACE.len() && self.preface_buf == HTTP2_PREFACE
    }

    fn arm_idle_deadline(&mut self, cx: &mut Context<'_>) {
        let next_deadline = Instant::now() + self.idle_timeout;
        self.deadline.as_mut().reset(next_deadline);
        let _ = self.deadline.as_mut().poll(cx);
    }

    fn arm_header_deadline(&mut self, cx: &mut Context<'_>) {
        let next_deadline = Instant::now() + self.header_read_timeout;
        self.deadline.as_mut().reset(next_deadline);
        let _ = self.deadline.as_mut().poll(cx);
    }

    fn enter_in_flight(&mut self, cx: &mut Context<'_>) {
        self.first_request = false;
        self.phase = ReadPhase::InFlight;
        self.response = ResponseTracker::new(self.is_head_request());
        self.wrote_since_flush = false;
        self.arm_idle_deadline(cx);
    }

    const fn write_timeout_message(&self) -> &'static str {
        match self.phase {
            ReadPhase::ReadingHeaders { .. } => "HTTP header read timeout",
            ReadPhase::InFlight => "HTTP write idle timeout",
            ReadPhase::KeepAliveIdle => "HTTP keep-alive idle timeout",
            ReadPhase::Http2 => "HTTP/2 idle timeout",
        }
    }
}

/// Four-state DFA scanning for `\r\n\r\n` across arbitrarily split TCP reads.
/// Returns `None` once the end of headers (`\r\n\r\n`) is reached; otherwise the next state `0..=3`.
fn advance_header_end(mut state: u8, bytes: &[u8]) -> Option<u8> {
    for &b in bytes {
        state = match (state, b) {
            (0, b'\r') => 1,
            (1, b'\n') => 2,
            (1, b'\r') => 1,
            (2, b'\r') => 3,
            (3, b'\n') => return None,
            (3, b'\r') => 1,
            _ => 0,
        };
    }
    Some(state)
}

impl AsyncRead for BoundedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.phase {
            ReadPhase::ReadingHeaders { crlf_matched } => {
                if self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP header read timeout",
                    )));
                }
                let before = buf.filled().len();
                match Pin::new(&mut self.inner).poll_read(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        let newly_read = &buf.filled()[before..];
                        if newly_read.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        self.record_initial_bytes(newly_read);
                        self.record_request_method(newly_read);
                        let next_matched =
                            crlf_matched.and_then(|state| advance_header_end(state, newly_read));
                        if self.first_request && self.is_http2_preface() {
                            self.first_request = false;
                            self.phase = ReadPhase::Http2;
                            self.wrote_since_flush = false;
                            self.arm_idle_deadline(cx);
                        } else if self.first_request && self.matches_http2_prefix() {
                            // Still receiving the 24-byte HTTP/2 preface (including after byte 18's
                            // `\r\n\r\n`): preserve `crlf_matched = None` while staying under the
                            // strict header_read_timeout until all 24 preface bytes arrive.
                            self.phase = ReadPhase::ReadingHeaders {
                                crlf_matched: next_matched,
                            };
                        } else if let Some(next_state) = next_matched {
                            self.first_request = false;
                            self.phase = ReadPhase::ReadingHeaders {
                                crlf_matched: Some(next_state),
                            };
                        } else {
                            self.enter_in_flight(cx);
                        }
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            }
            ReadPhase::InFlight => {
                if self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP request timeout",
                    )));
                }
                let before = buf.filled().len();
                match Pin::new(&mut self.inner).poll_read(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        if buf.filled().len() > before {
                            self.arm_idle_deadline(cx);
                        }
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            }
            ReadPhase::KeepAliveIdle => {
                if self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP keep-alive idle timeout",
                    )));
                }
                let before = buf.filled().len();
                match Pin::new(&mut self.inner).poll_read(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        let newly_read = &buf.filled()[before..];
                        if newly_read.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        self.record_request_method(newly_read);
                        if let Some(next_matched) = advance_header_end(0, newly_read) {
                            self.phase = ReadPhase::ReadingHeaders {
                                crlf_matched: Some(next_matched),
                            };
                            self.arm_header_deadline(cx);
                        } else {
                            self.enter_in_flight(cx);
                        }
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            }
            ReadPhase::Http2 => {
                if self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP/2 idle timeout",
                    )));
                }
                let before = buf.filled().len();
                match Pin::new(&mut self.inner).poll_read(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        if buf.filled().len() > before {
                            self.arm_idle_deadline(cx);
                        }
                        Poll::Ready(Ok(()))
                    }
                    other => other,
                }
            }
        }
    }
}

impl AsyncWrite for BoundedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                self.write_timeout_message(),
            )));
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            match self.phase {
                ReadPhase::KeepAliveIdle => {
                    // Pipelined HTTP/1.1 request already buffered by Hyper before the next read.
                    self.phase = ReadPhase::InFlight;
                    self.response = ResponseTracker::new(false);
                    self.response.observe(&buf[..n]);
                    self.wrote_since_flush = true;
                    self.arm_idle_deadline(cx);
                }
                ReadPhase::InFlight => {
                    self.response.observe(&buf[..n]);
                    self.wrote_since_flush = true;
                    self.arm_idle_deadline(cx);
                }
                ReadPhase::Http2 => {
                    self.wrote_since_flush = true;
                    self.arm_idle_deadline(cx);
                }
                ReadPhase::ReadingHeaders { .. } => {}
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                self.write_timeout_message(),
            )));
        }
        let res = Pin::new(&mut self.inner).poll_flush(cx);
        if let Poll::Ready(Ok(())) = res {
            match self.phase {
                ReadPhase::InFlight => {
                    if self.response.is_complete() {
                        self.phase = ReadPhase::KeepAliveIdle;
                        self.req_method_len = 0;
                        self.wrote_since_flush = false;
                        self.arm_idle_deadline(cx);
                    } else if self.wrote_since_flush {
                        self.wrote_since_flush = false;
                        self.arm_idle_deadline(cx);
                    }
                }
                ReadPhase::Http2 => {
                    if self.wrote_since_flush {
                        self.wrote_since_flush = false;
                        self.arm_idle_deadline(cx);
                    }
                }
                ReadPhase::ReadingHeaders { .. } | ReadPhase::KeepAliveIdle => {}
            }
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, Bytes};
    use axum::routing::get;
    use futures_core::Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{mpsc, oneshot};

    use super::*;

    struct TestChunkStream {
        rx: mpsc::Receiver<Result<Bytes, io::Error>>,
        on_drop: Option<oneshot::Sender<()>>,
    }

    impl Stream for TestChunkStream {
        type Item = Result<Bytes, io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.rx.poll_recv(cx)
        }
    }

    impl Drop for TestChunkStream {
        fn drop(&mut self) {
            if let Some(tx) = self.on_drop.take() {
                let _ = tx.send(());
            }
        }
    }

    #[test]
    fn header_end_scanner_handles_split_chunks_and_overlapping_cr() {
        assert_eq!(
            advance_header_end(0, b"GET / HTTP/1.1\r\nHost: a\r\n"),
            Some(2)
        );
        assert_eq!(advance_header_end(2, b"\r\n"), None);
        assert_eq!(advance_header_end(0, b"\r\r\n\r\n"), None);
        assert_eq!(advance_header_end(0, b"\r\n\r\r\n\r\n"), None);
        let s1 = advance_header_end(0, b"GET / HTTP/1.1\r").unwrap();
        let s2 = advance_header_end(s1, b"\n").unwrap();
        let s3 = advance_header_end(s2, b"\r").unwrap();
        assert_eq!(advance_header_end(s3, b"\n"), None);
    }

    #[tokio::test]
    async fn slowloris_clients_are_disconnected_while_normal_and_keepalive_requests_succeed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/ping",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                format!("peer={}", peer.ip())
            }),
        );
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = serve_with_timeouts(listener, app, Duration::from_millis(250), async move {
                let _ = stop_rx.await;
            })
            .await;
        });

        // 1. Normal request + HTTP/1.1 keep-alive second request succeed and observe ConnectInfo.
        let mut normal = TcpStream::connect(addr).await.unwrap();
        normal
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n1 = tokio::time::timeout(Duration::from_secs(2), normal.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp1 = String::from_utf8_lossy(&buf[..n1]);
        assert!(resp1.contains("200 OK"), "{resp1}");
        assert!(resp1.contains("peer=127.0.0.1"), "{resp1}");

        // Second request over the SAME keep-alive connection.
        normal
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let n2 = tokio::time::timeout(Duration::from_secs(2), normal.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp2 = String::from_utf8_lossy(&buf[..n2]);
        assert!(resp2.contains("200 OK"), "{resp2}");

        // 2. Keep-alive second-request Slowloris: partial headers after 200 OK must time out!
        normal
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let keepalive_closed = tokio::time::timeout(Duration::from_secs(2), normal.read(&mut buf))
            .await
            .expect("keep-alive slowloris client must be disconnected promptly");
        assert!(
            matches!(keepalive_closed, Ok(0) | Err(_)),
            "expected closed socket on keep-alive slowloris, got {keepalive_closed:?}"
        );

        // 3. Silent idle connection (0 bytes sent) must be closed within header_read_timeout.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let silent_res = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut buf))
            .await
            .expect("silent client must be disconnected promptly");
        assert!(
            matches!(silent_res, Ok(0) | Err(_)),
            "expected closed socket on silent client, got {silent_res:?}"
        );

        // 4. Partial header Slowloris (never sends final \r\n) must be closed promptly.
        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let partial_res = tokio::time::timeout(Duration::from_secs(2), partial.read(&mut buf))
            .await
            .expect("partial-header slowloris must be disconnected promptly");
        assert!(
            matches!(partial_res, Ok(0) | Err(_)),
            "expected closed socket on partial-header slowloris, got {partial_res:?}"
        );

        // 5. Drip-feed Slowloris (sends one header every 60ms without ending headers) must STILL time out!
        let mut drip = TcpStream::connect(addr).await.unwrap();
        drip.write_all(b"GET /ping HTTP/1.1\r\n").await.unwrap();
        let mut disconnected = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(60)).await;
            if drip.write_all(b"X-Drip: a\r\n").await.is_err() {
                disconnected = true;
                break;
            }
            if let Ok(Ok(0) | Err(_)) =
                tokio::time::timeout(Duration::from_millis(5), drip.read(&mut buf)).await
            {
                disconnected = true;
                break;
            }
        }
        assert!(
            disconnected,
            "byte-dripping slowloris client must be closed after header_read_timeout"
        );

        // 6. Partial HTTP/2 connection preface bypass attempts (16, 18 with \r\n\r\n, and 23 bytes)
        //    followed by silence MUST still disconnect promptly within header_read_timeout!
        for (label, prefix) in [
            ("16-byte HTTP/2 prefix", &b"PRI * HTTP/2.0\r\n"[..]),
            (
                "18-byte HTTP/2 prefix with CRLFCRLF",
                &b"PRI * HTTP/2.0\r\n\r\n"[..],
            ),
            (
                "23-byte partial HTTP/2 preface",
                &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r"[..],
            ),
        ] {
            let mut h2_partial = TcpStream::connect(addr).await.unwrap();
            h2_partial.write_all(prefix).await.unwrap();
            let mut drained = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_secs(2), h2_partial.read_to_end(&mut drained))
                    .await
                    .unwrap_or_else(|_| {
                        panic!("{label} must be disconnected within header_read_timeout")
                    });
        }

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    #[tokio::test]
    async fn http2_preface_requires_all_24_bytes_and_enforces_idle_timeout() {
        // Direct BoundedIo verification with short header_read_timeout (150ms) and long
        // idle_timeout (30s): partial HTTP/2 prefaces (16, 18 with \r\n\r\n, 23 bytes) MUST stay
        // in ReadingHeaders and fire TimedOut at 150ms, never escalating to Http2 or 30s idle!
        for (label, prefix) in [
            ("16-byte prefix", &b"PRI * HTTP/2.0\r\n"[..]),
            (
                "18-byte prefix with CRLFCRLF",
                &b"PRI * HTTP/2.0\r\n\r\n"[..],
            ),
            (
                "23-byte partial preface",
                &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r"[..],
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_task = tokio::spawn(async move {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.write_all(prefix).await.unwrap();
                client
            });
            let (server_stream, _) = listener.accept().await.unwrap();
            let _client = client_task.await.unwrap();

            let mut io = BoundedIo::new(
                server_stream,
                Duration::from_millis(150),
                Duration::from_secs(30),
            );
            let mut buf = [0u8; 64];
            let first_n = io.read(&mut buf).await.unwrap();
            assert_eq!(first_n, prefix.len(), "{label}");
            assert!(
                matches!(io.phase, ReadPhase::ReadingHeaders { .. }),
                "{label} must remain in ReadingHeaders, not enter Http2 or InFlight"
            );
            let err = tokio::time::timeout(Duration::from_secs(1), io.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("{label} timed out waiting for header_read_timeout"))
                .expect_err("partial HTTP/2 preface + silence must return TimedOut");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{label}");
        }

        // Full 24-byte HTTP/2 preface enters ReadPhase::Http2, resets idle deadline while active,
        // and disconnects with TimedOut once the client goes silent.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(HTTP2_PREFACE).await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            client.write_all(b"ping").await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            client.write_all(b"pong").await.unwrap();
            client
        });
        let (server_stream, _) = listener.accept().await.unwrap();
        let mut io = BoundedIo::new(
            server_stream,
            Duration::from_millis(100),
            Duration::from_millis(160),
        );
        let mut buf = [0u8; 64];
        let mut preface = Vec::new();
        while preface.len() < HTTP2_PREFACE.len() {
            let n = io.read(&mut buf).await.unwrap();
            preface.extend_from_slice(&buf[..n]);
        }
        assert_eq!(preface, HTTP2_PREFACE);
        assert!(io.phase == ReadPhase::Http2);
        // Active reads at 80ms and 160ms both succeed because each read refreshes the 160ms idle deadline.
        let n1 = io.read(&mut buf).await.unwrap();
        assert!(n1 > 0);
        let n2 = io.read(&mut buf).await.unwrap();
        assert!(n2 > 0);
        let _client = client_task.await.unwrap();
        // Now client stays silent: Http2 idle timeout must fire promptly.
        let err = tokio::time::timeout(Duration::from_secs(1), io.read(&mut buf))
            .await
            .expect("silent HTTP/2 client must trigger idle timeout")
            .expect_err("expected TimedOut on idle HTTP/2 connection");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // End-to-end axum::serve verification: silent client after full 24-byte HTTP/2 preface is closed.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/ping", get(|| async { "ok" }));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = serve_with_bounds(
                listener,
                app,
                Duration::from_millis(150),
                Duration::from_millis(250),
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        });
        let mut h2_silent = TcpStream::connect(addr).await.unwrap();
        h2_silent.write_all(HTTP2_PREFACE).await.unwrap();
        let mut drained = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), h2_silent.read_to_end(&mut drained))
            .await
            .expect("silent HTTP/2 client must be closed by idle_timeout on live server");
        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    #[tokio::test]
    async fn active_chunked_streaming_longer_than_idle_timeout_completes_and_preserves_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/stream",
                get(|| async {
                    let (tx, rx) = mpsc::channel(2);
                    tokio::spawn(async move {
                        for idx in 0..6 {
                            let line = format!("{{\"seq\":{idx}}}\n");
                            if tx.send(Ok(Bytes::from(line))).await.is_err() {
                                break;
                            }
                            if idx < 5 {
                                tokio::time::sleep(Duration::from_millis(150)).await;
                            }
                        }
                    });
                    Body::from_stream(TestChunkStream { rx, on_drop: None })
                }),
            )
            .route("/ping", get(|| async { "pong" }));

        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = serve_with_bounds(
                listener,
                app,
                Duration::from_millis(250),
                Duration::from_millis(500),
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !received.windows(5).any(|w| w == b"0\r\n\r\n") {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let n = tokio::time::timeout(remaining, client.read(&mut buf))
                .await
                .expect("chunked stream must finish before overall timeout")
                .unwrap();
            assert!(
                n > 0,
                "active chunked stream was cut off prematurely; got: {}",
                String::from_utf8_lossy(&received)
            );
            received.extend_from_slice(&buf[..n]);
        }
        let stream_text = String::from_utf8_lossy(&received);
        assert!(stream_text.contains("200 OK"), "{stream_text}");
        for idx in 0..6 {
            assert!(
                stream_text.contains(&format!("{{\"seq\":{idx}}}")),
                "missing chunk {idx} in {stream_text}"
            );
        }

        // Connection must transition cleanly to KeepAliveIdle after the terminal chunk so a
        // subsequent keep-alive request succeeds and a slowloris follow-up still times out.
        client
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let second = String::from_utf8_lossy(&buf[..n]);
        assert!(
            second.contains("200 OK") && second.contains("pong"),
            "{second}"
        );

        client
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("keep-alive slowloris after streaming must still time out");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "expected closed socket on follow-up slowloris, got {closed:?}"
        );

        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    #[tokio::test]
    async fn stalled_slow_http1_reader_is_disconnected_on_write_idle_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
        let dropped_slot = std::sync::Arc::new(std::sync::Mutex::new(Some(dropped_tx)));

        let app = Router::new().route(
            "/big",
            get(move || {
                let dropped_slot = std::sync::Arc::clone(&dropped_slot);
                async move {
                    let on_drop = dropped_slot.lock().ok().and_then(|mut g| g.take());
                    let (tx, rx) = mpsc::channel(2);
                    tokio::spawn(async move {
                        let block = Bytes::from(vec![b'x'; 65_536]);
                        for _ in 0..4096 {
                            if tx.send(Ok(block.clone())).await.is_err() {
                                break;
                            }
                        }
                    });
                    Body::from_stream(TestChunkStream { rx, on_drop })
                }
            }),
        );

        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = serve_with_bounds(
                listener,
                app,
                Duration::from_millis(120),
                Duration::from_millis(180),
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        });

        // Client sends a complete HTTP/1.1 request and NEVER reads a single byte from the socket.
        let mut slow_reader = TcpStream::connect(addr).await.unwrap();
        slow_reader
            .write_all(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), dropped_rx)
            .await
            .expect("stalled HTTP/1.1 slow reader must be aborted on write idle timeout")
            .unwrap();

        drop(slow_reader);
        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    #[tokio::test]
    async fn http2_18_byte_prefix_followed_by_non_http2_preserves_crlf_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(b"PRI * HTTP/2.0\r\n\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            // Diverges from "SM\r\n\r\n" right after the 18-byte CRLFCRLF prefix.
            client.write_all(b"XX").await.unwrap();
            client
        });
        let (server_stream, _) = listener.accept().await.unwrap();

        let mut io = BoundedIo::new(
            server_stream,
            Duration::from_millis(200),
            Duration::from_secs(5),
        );
        let mut buf = [0u8; 64];
        let n1 = io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"PRI * HTTP/2.0\r\n\r\n");
        assert!(
            matches!(io.phase, ReadPhase::ReadingHeaders { .. }),
            "18-byte HTTP/2 prefix must remain under header_read_timeout"
        );

        let n2 = io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"XX");
        assert!(
            io.phase == ReadPhase::InFlight,
            "diverging after 18-byte CRLFCRLF must preserve that header end was already seen"
        );

        let _client = client_task.await.unwrap();
    }

    #[tokio::test]
    async fn bounded_io_poll_write_aborts_stalled_reader_without_poll_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            // Keep socket open and never read a single byte so server's TCP send buffer stalls.
            client
        });
        let (server_stream, _) = listener.accept().await.unwrap();
        let _client = client_task.await.unwrap();

        let mut io = BoundedIo::new(
            server_stream,
            Duration::from_millis(120),
            Duration::from_millis(180),
        );
        let mut req_buf = [0u8; 128];
        let n = io.read(&mut req_buf).await.unwrap();
        assert!(n > 0);
        assert!(io.phase == ReadPhase::InFlight);

        // Write without ever calling `poll_read` again: `poll_write` itself must enforce the
        // write-side idle deadline once the kernel send buffer fills up.
        let header = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
        io.write_all(header).await.unwrap();
        let mut chunk = Vec::with_capacity(65_548);
        chunk.extend_from_slice(b"10000\r\n");
        chunk.extend_from_slice(&vec![b'y'; 65_536]);
        chunk.extend_from_slice(b"\r\n");

        let write_loop = async {
            for _ in 0..4096 {
                io.write_all(&chunk).await?;
            }
            Ok::<(), io::Error>(())
        };
        let err = tokio::time::timeout(Duration::from_secs(3), write_loop)
            .await
            .expect("poll_write must time out on a stalled slow reader")
            .expect_err("expected TimedOut from poll_write");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn response_tracker_handles_fixed_chunked_head_trailers_and_informational() {
        // 1. Fixed Content-Length split byte-by-byte.
        let mut fixed = ResponseTracker::new(false);
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        for (i, byte) in resp.iter().enumerate() {
            fixed.observe(&[*byte]);
            assert_eq!(fixed.is_complete(), i + 1 == resp.len(), "byte {i}");
        }

        // 2. HEAD with non-zero Content-Length finishes immediately after headers.
        let mut head = ResponseTracker::new(true);
        head.observe(b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n");
        assert!(head.is_complete());

        // 3. 204 No Content and 304 Not Modified finish immediately after headers.
        for status in ["204 No Content", "304 Not Modified"] {
            let mut tracker = ResponseTracker::new(false);
            tracker.observe(format!("HTTP/1.1 {status}\r\nDate: now\r\n\r\n").as_bytes());
            assert!(tracker.is_complete(), "{status}");
        }

        // 4. 100 Continue followed by 200 OK stays incomplete until final response body ends.
        let mut cont = ResponseTracker::new(false);
        cont.observe(b"HTTP/1.1 100 Continue\r\n\r\n");
        assert!(!cont.is_complete());
        cont.observe(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
        assert!(!cont.is_complete());
        cont.observe(b"ok");
        assert!(cont.is_complete());

        // 5. Chunked with uppercase hex, extensions, and trailers split byte-by-byte.
        let mut chunked = ResponseTracker::new(false);
        let wire = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n\r\n",
            "A;ext=1\r\n0123456789\r\n",
            "0\r\nX-Trailer: yes\r\n\r\n",
        )
        .as_bytes();
        for (i, byte) in wire.iter().enumerate() {
            chunked.observe(&[*byte]);
            assert_eq!(chunked.is_complete(), i + 1 == wire.len(), "chunk byte {i}");
        }

        // 6. Chunked with empty trailers (`0\r\n\r\n`).
        let mut empty_trailer = ResponseTracker::new(false);
        empty_trailer.observe(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\nx\r\n");
        assert!(!empty_trailer.is_complete());
        empty_trailer.observe(b"0\r\n\r\n");
        assert!(empty_trailer.is_complete());

        // 7. Close-delimited response (no Content-Length or Transfer-Encoding) never completes.
        let mut close_delim = ResponseTracker::new(false);
        close_delim.observe(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npayload");
        assert!(!close_delim.is_complete());
    }
}
