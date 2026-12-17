//! Minimal HTTP endpoint for Kubernetes-style probes, self-monitoring
//! metrics, and the Prometheus lifecycle API.
//!
//! Serves exactly what an agent deployment needs and nothing more — no web
//! UI, no TSDB endpoints, no TLS:
//!
//! - `GET /metrics`   — self-monitoring metrics in Prometheus text exposition
//! - `GET /-/healthy` — liveness, always 200 while the process runs
//! - `GET /-/ready`   — readiness, 200 once scraping has started
//! - `POST /-/reload` — config reload (403 unless `--web.enable-lifecycle`)
//! - `POST /-/quit`   — graceful shutdown (403 unless lifecycle is enabled)
//!
//! The server is hand-rolled on a `TcpListener`: probe traffic is a handful
//! of tiny GET requests per second, not worth an HTTP framework dependency.

use std::{
    borrow::Cow,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{
            AtomicBool,
            AtomicUsize,
            Ordering,
        },
    },
    time::Duration,
};

use anyhow::Context as _;
use tokio::{
    io::{
        AsyncReadExt as _,
        AsyncWriteExt as _,
    },
    net::{
        TcpListener,
        TcpStream,
    },
    sync::{
        Notify,
        mpsc,
        oneshot,
    },
    task::JoinHandle,
};
use tracing::{
    debug,
    info,
    warn,
};

/// Shared readiness flag and active-connection tracker for graceful shutdown.
#[derive(Debug, Default)]
pub struct WebState {
    ready: AtomicBool,
    active_connections: AtomicUsize,
    drained: Notify,
}

impl WebState {
    /// Update the readiness flag reported by `GET /-/ready`.
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    /// Whether the agent has marked itself ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    /// Wait up to `timeout` for all currently active HTTP responses (such as
    /// `POST /-/quit`) to finish writing and shutting down their sockets.
    pub async fn wait_idle(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, async {
            while self.active_connections.load(Ordering::Acquire) > 0 {
                let notified = self.drained.notified();
                tokio::pin!(notified);
                // Register with `Notify` before re-checking
                // `active_connections` so a concurrent `notify_waiters()`
                // cannot be missed.
                notified.as_mut().enable();
                if self.active_connections.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await;
    }
}

struct ActiveConnGuard(Arc<WebState>);

impl ActiveConnGuard {
    fn acquire(state: Arc<WebState>) -> Self {
        state.active_connections.fetch_add(1, Ordering::AcqRel);
        Self(state)
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.0.active_connections.fetch_sub(1, Ordering::Release) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleCommand {
    Reload,
    Quit,
}

/// A lifecycle request from the HTTP API; the main loop answers via
/// `respond` so the HTTP status reflects the actual outcome.
#[derive(Debug)]
pub struct LifecycleRequest {
    pub command: LifecycleCommand,
    pub respond: oneshot::Sender<Result<(), String>>,
}

/// Upper bound on concurrently handled probe/lifecycle TCP connections.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Bind `listen_address` and serve probes forever.
///
/// `lifecycle` is `None` when `--web.enable-lifecycle` is not set; the
/// lifecycle endpoints then answer 403 like Prometheus.
pub async fn serve(
    listen_address: &str,
    state: Arc<WebState>,
    lifecycle: Option<mpsc::Sender<LifecycleRequest>>,
) -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(listen_address)
        .await
        .with_context(|| format!("binding web listen address {listen_address}"))?;
    let local_addr = listener
        .local_addr()
        .context("resolving web listen address")?;
    info!(address = %local_addr, lifecycle = lifecycle.is_some(), "web endpoint listening");

    let conn_limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let handle = tokio::spawn(async move {
        loop {
            let Ok(permit) = Arc::clone(&conn_limit).acquire_owned().await else {
                break;
            };
            let Ok((stream, peer)) = listener.accept().await else {
                drop(permit);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let guard = ActiveConnGuard::acquire(Arc::clone(&state));
            let lifecycle = lifecycle.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let served = tokio::time::timeout(
                    Duration::from_secs(5),
                    handle_connection(stream, &guard.0, lifecycle.as_ref()),
                )
                .await;
                match served {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => debug!(%peer, %err, "web connection error"),
                    Err(_) => debug!(%peer, "web connection timed out"),
                }
                drop(guard);
            });
        }
    });
    Ok((local_addr, handle))
}

async fn handle_connection(
    mut stream: TcpStream,
    state: &WebState,
    lifecycle: Option<&mpsc::Sender<LifecycleRequest>>,
) -> std::io::Result<()> {
    // Read until end of headers; probe requests have no meaningful body.
    const MAX_HEADER_BYTES: usize = 8192;
    // Probes send their headers at once. A client that has not finished them
    // within this deadline is dropped, so idle or trickling connections
    // cannot hold every connection slot (and starve the kubelet's liveness
    // probe) for the whole per-connection timeout.
    const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(1);
    let header_deadline = tokio::time::Instant::now() + HEADER_READ_TIMEOUT;
    let mut request = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let mut found_end = false;
    let mut oversized = false;
    loop {
        let Ok(read) = tokio::time::timeout_at(header_deadline, stream.read(&mut chunk)).await
        else {
            return Ok(());
        };
        let n = read?;
        if n == 0 {
            break;
        }
        let scan_from = request.len().saturating_sub(3);
        request.extend_from_slice(&chunk[..n]);
        if let Some(pos) = request[scan_from..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let header_end = scan_from + pos + 4;
            if header_end > MAX_HEADER_BYTES {
                oversized = true;
            } else {
                found_end = true;
            }
            break;
        }
        if request.len() > MAX_HEADER_BYTES {
            oversized = true;
            break;
        }
    }

    if !found_end {
        if request.is_empty() {
            return stream.shutdown().await;
        }
        let response = if oversized {
            HttpResponse::text(
                "431 Request Header Fields Too Large",
                "Request header fields too large.\n",
            )
        } else {
            HttpResponse::text("400 Bad Request", "Incomplete HTTP request.\n")
        };
        return write_response(&mut stream, &response, false).await;
    }

    let line_end = request
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(request.len());
    let Ok(request_line) = std::str::from_utf8(&request[..line_end]) else {
        return write_response(
            &mut stream,
            &HttpResponse::text("400 Bad Request", "Bad request line.\n"),
            false,
        )
        .await;
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return write_response(
            &mut stream,
            &HttpResponse::text("400 Bad Request", "Bad request line.\n"),
            false,
        )
        .await;
    };
    if !version.starts_with("HTTP/1.") {
        return write_response(
            &mut stream,
            &HttpResponse::text("400 Bad Request", "Unsupported HTTP version.\n"),
            false,
        )
        .await;
    }
    let path = extract_request_path(target);

    let response = route(method, path, state, lifecycle).await;
    write_response(&mut stream, &response, method == "HEAD").await
}

const CONTENT_TYPE_TEXT: &str = "text/plain; charset=utf-8";
const CONTENT_TYPE_OPENMETRICS_OR_TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";

struct HttpResponse {
    status: &'static str,
    content_type: &'static str,
    allow: Option<&'static str>,
    body: Cow<'static, str>,
}

impl HttpResponse {
    const fn text(status: &'static str, body: &'static str) -> Self {
        Self {
            status,
            content_type: CONTENT_TYPE_TEXT,
            allow: None,
            body: Cow::Borrowed(body),
        }
    }

    const fn method_not_allowed(allow: &'static str, body: &'static str) -> Self {
        Self {
            status: "405 Method Not Allowed",
            content_type: CONTENT_TYPE_TEXT,
            allow: Some(allow),
            body: Cow::Borrowed(body),
        }
    }
}

/// Extract the path component from either origin-form (`/-/healthy?x=1`) or
/// RFC 9112 §3.2.2 absolute-form (`http://host:9090/-/healthy?x=1`) targets,
/// matching the scheme case-insensitively while preserving the path's case.
fn extract_request_path(target: &str) -> &str {
    let without_query = target.split('?').next().unwrap_or("");
    if let Some((scheme, after_scheme)) = without_query.split_once("://") {
        let lower_scheme = scheme.to_lowercase();
        if lower_scheme == "http" || lower_scheme == "https" {
            return after_scheme
                .find('/')
                .map_or("/", |idx| &after_scheme[idx..]);
        }
    }
    without_query
}

async fn write_response(
    stream: &mut TcpStream,
    response: &HttpResponse,
    head_only: bool,
) -> std::io::Result<()> {
    let body_out = if head_only { "" } else { &response.body };
    let allow_header = response
        .allow
        .map_or_else(String::new, |methods| format!("allow: {methods}\r\n"));
    let wire = format!(
        "HTTP/1.1 {}\r\n{allow_header}content-type: {}\r\ncontent-length: {}\r\nconnection: \
         close\r\n\r\n{body_out}",
        response.status,
        response.content_type,
        response.body.len()
    );
    stream.write_all(wire.as_bytes()).await?;
    stream.shutdown().await
}

async fn route(
    method: &str,
    path: &str,
    state: &WebState,
    lifecycle: Option<&mpsc::Sender<LifecycleRequest>>,
) -> HttpResponse {
    match (method, path) {
        ("GET" | "HEAD", "/metrics") => HttpResponse {
            status: "200 OK",
            content_type: CONTENT_TYPE_OPENMETRICS_OR_TEXT,
            allow: None,
            body: Cow::Owned(crate::telemetry::METRICS.render()),
        },
        ("GET" | "HEAD", "/-/healthy") => HttpResponse::text("200 OK", "Healthy.\n"),
        ("GET" | "HEAD", "/-/ready") => {
            if state.is_ready() {
                HttpResponse::text("200 OK", "Ready.\n")
            } else {
                HttpResponse::text("503 Service Unavailable", "Not ready.\n")
            }
        }
        ("POST" | "PUT", "/-/reload") => {
            lifecycle_request(
                lifecycle,
                LifecycleCommand::Reload,
                "Configuration reloaded.\n",
            )
            .await
        }
        ("POST" | "PUT", "/-/quit") => {
            lifecycle_request(
                lifecycle,
                LifecycleCommand::Quit,
                "Requesting termination.\n",
            )
            .await
        }
        (_, "/-/reload" | "/-/quit") => {
            HttpResponse::method_not_allowed("POST, PUT", "Only POST or PUT requests allowed.\n")
        }
        (_, "/metrics" | "/-/healthy" | "/-/ready") => {
            HttpResponse::method_not_allowed("GET, HEAD", "Only GET or HEAD requests allowed.\n")
        }
        _ => HttpResponse::text(
            "404 Not Found",
            "404 - this agent serves no web UI; probe endpoints are /-/healthy and /-/ready\n",
        ),
    }
}

async fn lifecycle_request(
    lifecycle: Option<&mpsc::Sender<LifecycleRequest>>,
    command: LifecycleCommand,
    success: &'static str,
) -> HttpResponse {
    let Some(lifecycle) = lifecycle else {
        return HttpResponse::text(
            "403 Forbidden",
            "Lifecycle API is not enabled. Pass --web.enable-lifecycle.\n",
        );
    };
    let (respond, outcome) = oneshot::channel();
    if lifecycle
        .send(LifecycleRequest { command, respond })
        .await
        .is_err()
    {
        return HttpResponse::text("500 Internal Server Error", "lifecycle handler is gone\n");
    }
    match outcome.await {
        Ok(Ok(())) => HttpResponse::text("200 OK", success),
        Ok(Err(message)) => {
            warn!(?command, message, "lifecycle request failed");
            HttpResponse {
                status: "500 Internal Server Error",
                content_type: CONTENT_TYPE_TEXT,
                allow: None,
                body: Cow::Owned(format!("{message}\n")),
            }
        }
        Err(_) => HttpResponse::text(
            "500 Internal Server Error",
            "lifecycle handler dropped the request\n",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(addr: SocketAddr, path: &str) -> (u16, String) {
        request(addr, "GET", path).await
    }

    async fn request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
        crate::auth::ensure_crypto_provider();
        let client = reqwest::Client::new();
        let url = format!("http://{addr}{path}");
        let response = match method {
            "GET" => client.get(&url),
            "POST" => client.post(&url),
            other => panic!("unsupported test method {other}"),
        }
        .send()
        .await
        .expect("request must succeed");
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn probes_reflect_readiness() -> anyhow::Result<()> {
        let state = Arc::new(WebState::default());
        let (addr, _server) = serve("127.0.0.1:0", Arc::clone(&state), None).await?;

        assert_eq!(get(addr, "/-/healthy").await.0, 200);
        assert_eq!(get(addr, "/-/ready").await.0, 503);
        state.set_ready(true);
        assert_eq!(get(addr, "/-/ready").await.0, 200);
        assert_eq!(get(addr, "/graph").await.0, 404);
        assert_eq!(get(addr, "/-/reload").await.0, 405);
        Ok(())
    }

    #[tokio::test]
    async fn lifecycle_disabled_returns_forbidden() -> anyhow::Result<()> {
        let (addr, _server) = serve("127.0.0.1:0", Arc::new(WebState::default()), None).await?;
        let (status, body) = request(addr, "POST", "/-/reload").await;
        assert_eq!(status, 403);
        assert!(body.contains("--web.enable-lifecycle"));
        Ok(())
    }

    #[tokio::test]
    async fn lifecycle_round_trips_to_handler() -> anyhow::Result<()> {
        let (tx, mut rx) = mpsc::channel(1);
        let (addr, _server) = serve("127.0.0.1:0", Arc::new(WebState::default()), Some(tx)).await?;

        let handler = tokio::spawn(async move {
            let first = rx.recv().await.expect("must receive reload");
            assert_eq!(first.command, LifecycleCommand::Reload);
            first.respond.send(Ok(())).expect("respond ok");
            let second = rx.recv().await.expect("must receive reload");
            second
                .respond
                .send(Err("bad config".to_owned()))
                .expect("respond err");
        });

        assert_eq!(request(addr, "POST", "/-/reload").await.0, 200);
        let (status, body) = request(addr, "POST", "/-/reload").await;
        assert_eq!(status, 500);
        assert!(body.contains("bad config"));
        handler.await?;
        Ok(())
    }

    #[tokio::test]
    async fn head_requests_omit_body_and_binary_post_body_parses_request_line() -> anyhow::Result<()>
    {
        let (addr, _server) = serve("127.0.0.1:0", Arc::new(WebState::default()), None).await?;

        // HEAD must return headers with content-length but zero body bytes.
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(b"HEAD /-/healthy HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        let (headers, body) = text.split_once("\r\n\r\n").expect("http headers");
        assert!(headers.starts_with("HTTP/1.1 200 OK"), "{headers}");
        assert!(headers.contains("content-length: 9"), "{headers}");
        assert!(body.is_empty(), "HEAD must not send body, got {body:?}");

        // Non-UTF-8 bytes after request line must not corrupt request routing.
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(b"POST /-/reload HTTP/1.1\r\nHost: localhost\r\n\r\n\xff\xfe")
            .await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        assert!(
            text.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 Forbidden (lifecycle disabled), got {text:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn incomplete_and_oversized_requests_do_not_trigger_lifecycle() -> anyhow::Result<()> {
        let (tx, mut rx) = mpsc::channel(4);
        let (addr, _server) = serve("127.0.0.1:0", Arc::new(WebState::default()), Some(tx)).await?;

        // Truncated request without `\r\n\r\n` or HTTP version must return 400
        // and must NOT enqueue a lifecycle quit.
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(b"POST /-/quit").await?;
        stream.shutdown().await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text:?}");
        assert!(rx.try_recv().is_err(), "truncated request must not quit");

        // Oversized header block without `\r\n\r\n` must return 431 and must
        // NOT enqueue a lifecycle reload.
        let mut stream = TcpStream::connect(addr).await?;
        let mut oversized = b"POST /-/reload HTTP/1.1\r\nX-Pad: ".to_vec();
        oversized.resize(9000, b'a');
        stream.write_all(&oversized).await?;
        stream.shutdown().await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        assert!(
            text.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "{text:?}"
        );
        assert!(rx.try_recv().is_err(), "oversized request must not reload");
        Ok(())
    }

    #[tokio::test]
    async fn metrics_content_type_absolute_form_and_method_not_allowed() -> anyhow::Result<()> {
        let (addr, _server) = serve("127.0.0.1:0", Arc::new(WebState::default()), None).await?;

        // `/metrics` must advertise Prometheus text format version 0.0.4.
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(
            text.contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
            "{text}"
        );

        // RFC 9112 §3.2.2 absolute-form target with mixed-case scheme.
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(
                b"GET HtTp://localhost:9090/-/healthy?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");

        // Disallowed methods on known paths must return 405 with route-specific
        // Allow header.
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(b"POST /-/healthy HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        assert!(
            text.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{text}"
        );
        assert!(text.contains("allow: GET, HEAD\r\n"), "{text}");

        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(b"HEAD /-/reload HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        let (headers, body) = text.split_once("\r\n\r\n").expect("http headers");
        assert!(
            headers.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{headers}"
        );
        assert!(headers.contains("allow: POST, PUT\r\n"), "{headers}");
        assert!(body.is_empty(), "HEAD 405 must omit body, got {body:?}");

        assert_eq!(request(addr, "POST", "/metrics").await.0, 405);
        Ok(())
    }

    #[tokio::test]
    async fn terminated_oversized_headers_return_431_and_do_not_trigger_lifecycle()
    -> anyhow::Result<()> {
        let (tx, mut rx) = mpsc::channel(4);
        let (addr, _server) = serve("127.0.0.1:0", Arc::new(WebState::default()), Some(tx)).await?;

        // A properly terminated header block between MAX_HEADER_BYTES (8192)
        // and MAX_HEADER_BYTES + 1024 must still be rejected with 431.
        let mut stream = TcpStream::connect(addr).await?;
        let mut oversized = b"POST /-/reload HTTP/1.1\r\nX-Pad: ".to_vec();
        oversized.resize(8500, b'a');
        oversized.extend_from_slice(b"\r\n\r\n");
        stream.write_all(&oversized).await?;
        stream.shutdown().await?;
        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut resp).await?;
        let text = String::from_utf8(resp)?;
        assert!(
            text.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "{text:?}"
        );
        assert!(rx.try_recv().is_err(), "oversized request must not reload");
        Ok(())
    }
}
