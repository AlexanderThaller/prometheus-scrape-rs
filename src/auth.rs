//! Shared HTTP client construction and authentication.

use std::{
    borrow::Cow,
    collections::HashMap,
    path::{
        Path,
        PathBuf,
    },
    sync::{
        Arc,
        LazyLock,
        RwLock,
        RwLockReadGuard,
        RwLockWriteGuard,
        atomic::{
            AtomicBool,
            AtomicU64,
            Ordering,
        },
    },
    time::{
        Duration,
        Instant,
    },
};

use anyhow::Context as _;

use crate::config::{
    Authorization,
    BasicAuth,
    TlsConfig,
};

/// Install ring as the process-wide rustls crypto provider (idempotent).
///
/// reqwest is built without a baked-in provider (`rustls-no-provider`) so
/// the whole process — reqwest and kube alike — uses exactly one crypto
/// stack: ring, which builds cleanly for static targets.
#[expect(
    deprecated,
    reason = "ring is deliberate (static builds); rustls 0.23.48 deprecates it only for lacking \
              post-quantum key exchange"
)]
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build an HTTP client honoring the given TLS settings.
///
/// DNS goes through hickory-resolver (pure Rust, async) instead of the
/// libc `getaddrinfo` threadpool — reqwest enables it by default when the
/// `hickory-dns` feature is on.
pub fn build_client(timeout: Duration, tls: &TlsConfig) -> anyhow::Result<reqwest::Client> {
    build_client_with_headers(timeout, tls, reqwest::header::HeaderMap::new(), None)
}

/// Build an HTTP client honoring the given TLS settings and attaching
/// `default_headers` to every request made through it (avoiding per-request
/// header parsing and map insertion).
///
/// `ca_pem` is the contents of `tls.ca_file` when the caller already read it;
/// `None` reads the file.
pub fn build_client_with_headers(
    timeout: Duration,
    tls: &TlsConfig,
    default_headers: reqwest::header::HeaderMap,
    ca_pem: Option<&[u8]>,
) -> anyhow::Result<reqwest::Client> {
    let mut builder = base_client_builder(tls, ca_pem)?.timeout(timeout);
    if !default_headers.is_empty() {
        builder = builder.default_headers(default_headers);
    }
    builder.build().context("building HTTP client")
}

/// Build an HTTP client honoring the given TLS settings without a baked-in
/// default timeout or request headers, suitable for sharing across scrape jobs
/// that attach their own timeout and headers per request.
pub fn build_scrape_client(tls: &TlsConfig) -> anyhow::Result<reqwest::Client> {
    build_scrape_client_with_ca(tls, None)
}

/// [`build_scrape_client`] with the `ca_file` contents already read
/// (`None` reads the file).
pub fn build_scrape_client_with_ca(
    tls: &TlsConfig,
    ca_pem: Option<&[u8]>,
) -> anyhow::Result<reqwest::Client> {
    base_client_builder(tls, ca_pem)?
        // Scrapes ask for gzip and decode it themselves, see `gunzip`.
        .gzip(false)
        .build()
        .context("building HTTP client")
}

fn base_client_builder(
    tls: &TlsConfig,
    ca_pem: Option<&[u8]>,
) -> anyhow::Result<reqwest::ClientBuilder> {
    ensure_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("prometheus-scrape-rs/", env!("CARGO_PKG_VERSION")))
        .gzip(true)
        // Like Prometheus without `proxy_url` / `proxy_from_environment`:
        // connect directly and ignore HTTP(S)_PROXY / ALL_PROXY.
        .no_proxy();

    if tls.insecure_skip_verify {
        builder = builder.danger_accept_invalid_certs(true);
    }
    if let Some(ca_file) = &tls.ca_file {
        let pem = match ca_pem {
            Some(pem) => Cow::Borrowed(pem),
            None => Cow::Owned(
                std::fs::read(ca_file)
                    .with_context(|| format!("reading ca_file {}", ca_file.display()))?,
            ),
        };
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .with_context(|| format!("parsing ca_file {}", ca_file.display()))?;
        if certs.is_empty() {
            anyhow::bail!("ca_file {} contains no PEM certificates", ca_file.display());
        }
        // Match Prometheus: setting `ca_file` replaces the system root pool
        // with only the configured CA bundle.
        builder = builder.tls_certs_only(certs);
    }
    if tls.cert_file.is_some() || tls.key_file.is_some() {
        anyhow::bail!("tls_config cert_file/key_file (client certificates) are not supported yet");
    }

    Ok(builder)
}

/// How often credential and CA files are checked for changes, in milliseconds.
/// Prometheus re-reads them on every request; checking at most this often picks
/// up a rotated token or CA within seconds without a file read per request.
const FILE_RECHECK_INTERVAL_MS: u64 = 5_000;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn now_ms() -> u64 {
    u64::try_from(EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Decides when a file is re-read: at most once per
/// [`FILE_RECHECK_INTERVAL_MS`], and never while the previous re-read is still
/// running, so a slow read cannot finish after a newer one and restore an
/// older value.
#[derive(Debug)]
struct Refresher {
    next_ms: AtomicU64,
    running: AtomicBool,
}

impl Refresher {
    fn new() -> Self {
        Self {
            next_ms: AtomicU64::new(now_ms().saturating_add(FILE_RECHECK_INTERVAL_MS)),
            running: AtomicBool::new(false),
        }
    }

    /// Whether the caller should start a re-read now. A `true` must be
    /// followed by [`Self::done`].
    fn claim(&self) -> bool {
        let now = now_ms();
        if now < self.next_ms.load(Ordering::Relaxed) {
            return false;
        }
        if self.running.swap(true, Ordering::Acquire) {
            return false;
        }
        if now < self.next_ms.load(Ordering::Relaxed) {
            self.running.store(false, Ordering::Release);
            return false;
        }
        self.next_ms.store(
            now.saturating_add(FILE_RECHECK_INTERVAL_MS),
            Ordering::Relaxed,
        );
        true
    }

    fn done(&self) {
        self.running.store(false, Ordering::Release);
    }

    /// Makes the next [`Self::claim`] succeed.
    #[cfg(test)]
    fn expire(&self) {
        self.next_ms.store(0, Ordering::Relaxed);
    }

    /// Makes [`Self::claim`] fail until [`Self::expire`].
    #[cfg(test)]
    fn hold(&self) {
        self.next_ms.store(u64::MAX, Ordering::Relaxed);
    }
}

/// Cached value built from the raw contents of a file, kept in sync via
/// background re-reads.
struct CachedFile<Raw, Val> {
    path: PathBuf,
    current: RwLock<(Raw, Val)>,
    refresher: Refresher,
}

impl<Raw: PartialEq, Val: Clone> CachedFile<Raw, Val> {
    fn new(path: PathBuf, raw: Raw, value: Val) -> Self {
        Self {
            path,
            current: RwLock::new((raw, value)),
            refresher: Refresher::new(),
        }
    }

    fn value(&self) -> Val {
        read_lock(&self.current).1.clone()
    }

    fn is_unchanged(&self, raw: &Raw) -> bool {
        read_lock(&self.current).0 == *raw
    }

    fn update(&self, raw: Raw, value: Val) {
        *write_lock(&self.current) = (raw, value);
    }
}

/// Something holding the last good value read from a file.
trait FileBacked: Send + Sync + 'static {
    fn refresher(&self) -> &Refresher;

    /// Re-read the file and publish the new value if it is usable. Blocking.
    fn refresh(&self);
}

/// Start a re-read of `owner`'s file when one is due. The read runs on its
/// own thread, so a stalled file (a hung network mount, a FIFO) never blocks
/// an async worker, a request or shutdown; callers keep using the last good
/// value meanwhile.
fn refresh_if_due<T: FileBacked>(owner: &Arc<T>) {
    struct Done<T: FileBacked>(Arc<T>);
    impl<T: FileBacked> Drop for Done<T> {
        fn drop(&mut self) {
            self.0.refresher().done();
        }
    }

    if !owner.refresher().claim() {
        return;
    }
    let done = Done(Arc::clone(owner));
    let spawned = std::thread::Builder::new()
        .name("file-refresh".to_owned())
        .spawn(move || done.0.refresh());
    if let Err(err) = spawned {
        // The closure, and with it `done`, was dropped: the next interval
        // tries again.
        tracing::warn!(%err, "cannot start a thread to re-read a credentials or CA file");
    }
}

type ClientBuilder = Box<dyn Fn(Option<&[u8]>) -> anyhow::Result<reqwest::Client> + Send + Sync>;

/// A [`reqwest::Client`] that is rebuilt when its `ca_file` changes, so a
/// rotated CA bundle (cert-manager, service-account CA) is picked up without
/// a reload, as in Prometheus.
#[derive(Clone)]
pub struct TlsClient(TlsClientKind);

#[derive(Clone)]
enum TlsClientKind {
    Static(reqwest::Client),
    Reloading(Arc<ReloadingClient>),
}

struct ReloadingClient {
    file: CachedFile<Vec<u8>, reqwest::Client>,
    /// Builds a client trusting the given CA bundle contents.
    build: ClientBuilder,
}

impl std::fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            TlsClientKind::Static(_) => f.debug_tuple("TlsClient::Static").finish(),
            TlsClientKind::Reloading(reloading) => f
                .debug_struct("TlsClient::Reloading")
                .field("ca_file", &reloading.file.path)
                .finish_non_exhaustive(),
        }
    }
}

impl From<reqwest::Client> for TlsClient {
    fn from(client: reqwest::Client) -> Self {
        Self(TlsClientKind::Static(client))
    }
}

impl TlsClient {
    /// Build with `build`, rebuilding later whenever `tls.ca_file` changes.
    ///
    /// `build` gets the `ca_file` contents to trust (`None` without a
    /// `ca_file`), so the client always matches the bytes compared against
    /// later.
    pub fn new(
        tls: &TlsConfig,
        build: impl Fn(Option<&[u8]>) -> anyhow::Result<reqwest::Client> + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        let Some(ca_file) = tls.ca_file.clone() else {
            return Ok(Self::from(build(None)?));
        };
        let ca = std::fs::read(&ca_file)
            .with_context(|| format!("reading ca_file {}", ca_file.display()))?;
        let client = build(Some(&ca))?;
        Ok(Self(TlsClientKind::Reloading(Arc::new(ReloadingClient {
            file: CachedFile::new(ca_file, ca, client),
            build: Box::new(build),
        }))))
    }

    /// The client to use for the next request.
    #[must_use]
    pub fn get(&self) -> reqwest::Client {
        match &self.0 {
            TlsClientKind::Static(client) => client.clone(),
            TlsClientKind::Reloading(reloading) => {
                refresh_if_due(reloading);
                reloading.file.value()
            }
        }
    }

    #[cfg(test)]
    fn reloading(&self) -> &ReloadingClient {
        match &self.0 {
            TlsClientKind::Reloading(reloading) => reloading,
            TlsClientKind::Static(_) => panic!("TlsClient without a ca_file does not reload"),
        }
    }
}

impl FileBacked for ReloadingClient {
    fn refresher(&self) -> &Refresher {
        &self.file.refresher
    }

    fn refresh(&self) {
        let ca = match std::fs::read(&self.file.path) {
            Ok(ca) => ca,
            Err(err) => {
                tracing::warn!(
                    ca_file = %self.file.path.display(),
                    %err,
                    "cannot re-read ca_file; keeping the previous CA bundle"
                );
                return;
            }
        };
        if self.file.is_unchanged(&ca) {
            return;
        }
        // Built from exactly the bytes stored next to it: a file changing
        // again mid-build is seen by the next check.
        match (self.build)(Some(&ca)) {
            Ok(client) => {
                tracing::info!(
                    ca_file = %self.file.path.display(),
                    "ca_file changed; TLS client rebuilt"
                );
                self.file.update(ca, client);
            }
            Err(err) => tracing::warn!(
                ca_file = %self.file.path.display(),
                err = format!("{err:#}"),
                "ca_file changed but is not usable; keeping the previous CA bundle"
            ),
        }
    }
}

/// Cache of [`TlsClient`] instances keyed by [`TlsConfig`].
///
/// Sharing one client per unique TLS configuration across scrape jobs lets
/// jobs reuse a single rustls root certificate store, parsed CA bundle,
/// hickory DNS resolver cache, and HTTP keep-alive connection pool instead of
/// initializing one per job.
#[derive(Debug, Default)]
pub struct ClientPool {
    clients: HashMap<TlsConfig, TlsClient>,
}

impl ClientPool {
    /// Return a cached client for `tls` or build and cache a new one.
    pub fn get_or_build(&mut self, tls: &TlsConfig) -> anyhow::Result<TlsClient> {
        if let Some(client) = self.clients.get(tls) {
            return Ok(client.clone());
        }
        let owned = tls.clone();
        let client = TlsClient::new(tls, move |ca| build_scrape_client_with_ca(&owned, ca))?;
        self.clients.insert(tls.clone(), client.clone());
        Ok(client)
    }

    /// Number of distinct underlying HTTP clients currently pooled.
    #[must_use]
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// Whether no clients have been cached yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }
}

/// Request credentials, stored as a validated, sensitive `Authorization`
/// [`reqwest::header::HeaderValue`] so per-request application does no
/// Base64 encoding or header parsing.
///
/// Secrets from files (`password_file`, `credentials_file`,
/// `bearer_token_file`) are re-read when they change, checked at most every
/// 5 seconds in the background: rotated tokens (projected
/// service-account tokens, Vault agents) are picked up without a reload.
/// Prometheus re-reads them on every request. A file that becomes unreadable,
/// or a token file that becomes empty, keeps the last good value (with a
/// warning); an empty password file is a valid empty password.
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    source: Option<CredentialSource>,
}

#[derive(Debug, Clone)]
enum CredentialSource {
    /// Marked sensitive: its `Debug` output is redacted.
    Static(reqwest::header::HeaderValue),
    File(Arc<FileCredential>),
}

/// How a secret read from a file becomes an `Authorization` value.
#[derive(Debug, Clone)]
enum Render {
    Basic { username: String },
    Scheme(String),
}

impl Render {
    fn header(&self, secret: &str) -> anyhow::Result<reqwest::header::HeaderValue> {
        let text = match self {
            Self::Basic { username } => basic_auth_header(username, secret),
            Self::Scheme(scheme) => format!("{scheme} {secret}"),
        };
        sensitive_header(&text)
    }

    /// Basic auth allows an empty password; a token must not be empty.
    fn allows_empty(&self) -> bool {
        matches!(self, Self::Basic { .. })
    }
}

struct FileCredential {
    file: CachedFile<String, reqwest::header::HeaderValue>,
    render: Render,
}

/// Never prints the secret.
impl std::fmt::Debug for FileCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileCredential")
            .field("path", &self.file.path)
            .field("render", &self.render)
            .finish_non_exhaustive()
    }
}

impl FileCredential {
    fn load(path: &Path, render: Render, what: &str) -> anyhow::Result<Self> {
        let secret = read_secret_file(path)?;
        if secret.is_empty() && !render.allows_empty() {
            anyhow::bail!("{what} {} is empty", path.display());
        }
        let header = render.header(&secret)?;
        Ok(Self {
            file: CachedFile::new(path.to_owned(), secret, header),
            render,
        })
    }

    fn header(&self) -> reqwest::header::HeaderValue {
        self.file.value()
    }
}

impl FileBacked for FileCredential {
    fn refresher(&self) -> &Refresher {
        &self.file.refresher
    }

    fn refresh(&self) {
        let secret = match read_secret_file(&self.file.path) {
            Ok(secret) if secret.is_empty() && !self.render.allows_empty() => {
                tracing::warn!(
                    file = %self.file.path.display(),
                    "credentials file is empty; keeping the previous credentials"
                );
                return;
            }
            Ok(secret) => secret,
            Err(err) => {
                tracing::warn!(
                    file = %self.file.path.display(),
                    err = format!("{err:#}"),
                    "cannot re-read credentials file; keeping the previous credentials"
                );
                return;
            }
        };
        if self.file.is_unchanged(&secret) {
            return;
        }
        match self.render.header(&secret) {
            Ok(header) => {
                tracing::info!(file = %self.file.path.display(), "credentials file changed; reloaded");
                self.file.update(secret, header);
            }
            Err(err) => tracing::warn!(
                file = %self.file.path.display(),
                err = format!("{err:#}"),
                "credentials file changed but is not a valid header value; keeping the previous \
                 credentials"
            ),
        }
    }
}

fn sensitive_header(text: &str) -> anyhow::Result<reqwest::header::HeaderValue> {
    let mut value = reqwest::header::HeaderValue::from_str(text)
        .context("invalid Authorization header value in credentials")?;
    value.set_sensitive(true);
    Ok(value)
}

impl Credentials {
    pub fn resolve(
        basic_auth: Option<&BasicAuth>,
        authorization: Option<&Authorization>,
        bearer_token: Option<&str>,
        bearer_token_file: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let source = if let Some(basic) = basic_auth {
            if basic.username.contains(':') {
                anyhow::bail!("basic_auth: username must not contain ':'");
            }
            match (&basic.password, &basic.password_file) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("basic_auth: password and password_file are mutually exclusive")
                }
                (None, Some(file)) => Some(CredentialSource::File(Arc::new(FileCredential::load(
                    file,
                    Render::Basic {
                        username: basic.username.clone(),
                    },
                    "basic_auth: password_file",
                )?))),
                (password, None) => Some(CredentialSource::Static(sensitive_header(
                    &basic_auth_header(&basic.username, password.as_deref().unwrap_or("")),
                )?)),
            }
        } else if let Some(authorization) = authorization {
            let scheme = if authorization.r#type.is_empty() {
                "Bearer".to_owned()
            } else {
                authorization.r#type.clone()
            };
            match (&authorization.credentials, &authorization.credentials_file) {
                (Some(_), Some(_)) => anyhow::bail!(
                    "authorization: credentials and credentials_file are mutually exclusive"
                ),
                (Some(credentials), None) if !credentials.is_empty() => Some(
                    CredentialSource::Static(sensitive_header(&format!("{scheme} {credentials}"))?),
                ),
                (Some(_) | None, None) => None,
                (None, Some(file)) => Some(CredentialSource::File(Arc::new(FileCredential::load(
                    file,
                    Render::Scheme(scheme),
                    "authorization: credentials_file",
                )?))),
            }
        } else if let Some(token) = bearer_token {
            if token.is_empty() {
                None
            } else {
                Some(CredentialSource::Static(sensitive_header(&format!(
                    "Bearer {token}"
                ))?))
            }
        } else if let Some(file) = bearer_token_file {
            Some(CredentialSource::File(Arc::new(FileCredential::load(
                file,
                Render::Scheme("Bearer".to_owned()),
                "bearer_token_file",
            )?)))
        } else {
            None
        };
        Ok(Self { source })
    }

    /// The `Authorization` header value for the next request, if any.
    #[must_use]
    pub fn header_value(&self) -> Option<reqwest::header::HeaderValue> {
        match self.source.as_ref()? {
            CredentialSource::Static(value) => Some(value.clone()),
            CredentialSource::File(file) => {
                refresh_if_due(file);
                Some(file.header())
            }
        }
    }

    pub fn apply(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self.header_value() {
            None => builder,
            Some(value) => builder.header(reqwest::header::AUTHORIZATION, value),
        }
    }

    #[cfg(test)]
    fn file(&self) -> &FileCredential {
        match &self.source {
            Some(CredentialSource::File(file)) => file,
            _ => panic!("credentials are not read from a file"),
        }
    }
}

/// Format an RFC 7617 HTTP Basic `Authorization` header value (`Basic <b64>`).
fn basic_auth_header(username: &str, password: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut plain = Vec::with_capacity(username.len() + 1 + password.len());
    plain.extend_from_slice(username.as_bytes());
    plain.push(b':');
    plain.extend_from_slice(password.as_bytes());

    let mut out = String::with_capacity(6 + plain.len().div_ceil(3) * 4);
    out.push_str("Basic ");
    for chunk in plain.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, usize::from);
        let b2 = chunk.get(2).copied().map_or(0, usize::from);
        out.push(char::from(TABLE[b0 >> 2]));
        out.push(char::from(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[b2 & 0x3f]));
        } else {
            out.push('=');
        }
    }
    out
}

fn read_secret_file(path: &Path) -> anyhow::Result<String> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("reading credentials file {}", path.display()))?;
    // Match Prometheus's `strings.TrimSpace` on secret files.
    Ok(contents.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_matches_reqwest_encoding() {
        ensure_crypto_provider();
        let client = reqwest::Client::new();
        for (username, password) in [
            ("a", ""),
            ("user", "pass"),
            ("alice", "s3cr3t!"),
            ("prometheus-agent", "long-password-1234567890"),
            ("üser", "päss"),
        ] {
            let basic = BasicAuth {
                username: username.to_owned(),
                password: Some(password.to_owned()),
                password_file: None,
            };
            let creds = Credentials::resolve(Some(&basic), None, None, None)
                .expect("basic credentials resolve");
            let ours = creds.header_value().expect("header present");
            assert!(ours.is_sensitive());

            let req = client
                .get("http://example.com")
                .basic_auth(username, Some(password))
                .build()
                .expect("request builds");
            let expected = req
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .expect("reqwest sets Authorization");
            assert_eq!(
                ours, expected,
                "username={username:?} password={password:?}"
            );
        }
    }

    #[test]
    fn client_pool_shares_by_tls_config_and_isolates_errors() {
        let mut pool = ClientPool::default();
        assert!(pool.is_empty());

        let default_tls = TlsConfig::default();
        let _c1 = pool.get_or_build(&default_tls).expect("default tls builds");
        let _c2 = pool
            .get_or_build(&default_tls)
            .expect("second lookup reuses cached client");
        assert_eq!(pool.len(), 1);

        let insecure_tls = TlsConfig {
            insecure_skip_verify: true,
            ..TlsConfig::default()
        };
        let _c3 = pool
            .get_or_build(&insecure_tls)
            .expect("insecure tls builds");
        assert_eq!(pool.len(), 2);

        let broken_tls = TlsConfig {
            ca_file: Some(std::path::PathBuf::from("/nonexistent/ca.pem")),
            ..TlsConfig::default()
        };
        assert!(pool.get_or_build(&broken_tls).is_err());
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn empty_authorization_type_defaults_to_bearer() {
        let auth = Authorization {
            r#type: String::new(),
            credentials: Some("secret-token".to_owned()),
            credentials_file: None,
        };
        let creds = Credentials::resolve(None, Some(&auth), None, None)
            .expect("empty authorization type resolves");
        assert_eq!(
            creds.header_value().expect("header present"),
            "Bearer secret-token"
        );
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "prom-scrape-auth-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn empty_ca_file_is_rejected_and_secret_file_trims_whitespace() {
        let dir = TestDir::new("ca-secret");

        let ca_path = dir.join("empty-ca.pem");
        std::fs::write(&ca_path, "# no certs here\n").expect("write empty ca");
        let tls = TlsConfig {
            ca_file: Some(ca_path),
            ..TlsConfig::default()
        };
        let err = build_scrape_client(&tls)
            .expect_err("empty ca_file must fail")
            .to_string();
        assert!(err.contains("no PEM certificates"), "{err}");

        let token_path = dir.join("token");
        std::fs::write(&token_path, "\n  secret-token \t\r\n").expect("write token");
        let creds = Credentials::resolve(None, None, None, Some(&token_path))
            .expect("trimmed token resolves");
        assert_eq!(
            creds.header_value().expect("header present"),
            "Bearer secret-token"
        );

        // Empty / whitespace-only secret files fail loudly instead of sending
        // a malformed `Authorization: Bearer ` header.
        let empty_token = dir.join("empty-token");
        std::fs::write(&empty_token, "   \r\n").expect("write empty token");
        assert!(Credentials::resolve(None, None, None, Some(&empty_token)).is_err());

        // Empty inline bearer_token / empty authorization produce no header.
        assert!(
            Credentials::resolve(None, None, Some(""), None)
                .expect("empty bearer resolves to none")
                .header_value()
                .is_none()
        );
        let empty_auth = Authorization::default();
        assert!(
            Credentials::resolve(None, Some(&empty_auth), None, None)
                .expect("empty authorization resolves to none")
                .header_value()
                .is_none()
        );

        // Colon in basic_auth username violates RFC 7617.
        let bad_basic = BasicAuth {
            username: "alice:bob".to_owned(),
            password: Some("secret".to_owned()),
            password_file: None,
        };
        assert!(Credentials::resolve(Some(&bad_basic), None, None, None).is_err());
    }

    #[test]
    fn credential_files_are_reloaded_when_they_change() {
        let dir = TestDir::new("cred-reload");
        let token = dir.join("token");
        std::fs::write(&token, "first\n").expect("write token");
        let credentials =
            Credentials::resolve(None, None, None, Some(&token)).expect("token file loads");
        let file = credentials.file();
        file.file.refresher.hold();
        assert_eq!(credentials.header_value().expect("header"), "Bearer first");

        // Rotated: seen at the next check, not before.
        std::fs::write(&token, "second").expect("rotate token");
        assert_eq!(credentials.header_value().expect("header"), "Bearer first");
        file.refresh();
        assert_eq!(credentials.header_value().expect("header"), "Bearer second");

        // Emptied or deleted: the last good token stays.
        std::fs::write(&token, "  \n").expect("empty token");
        file.refresh();
        assert_eq!(credentials.header_value().expect("header"), "Bearer second");
        std::fs::remove_file(&token).expect("remove token");
        file.refresh();
        assert_eq!(credentials.header_value().expect("header"), "Bearer second");

        // Basic auth password files reload too, and may be empty.
        let password = dir.join("password");
        std::fs::write(&password, "pw1").expect("write password");
        let basic = BasicAuth {
            username: "user".to_owned(),
            password: None,
            password_file: Some(password.clone()),
        };
        let credentials =
            Credentials::resolve(Some(&basic), None, None, None).expect("password file loads");
        std::fs::write(&password, "").expect("empty password");
        credentials.file().refresh();
        assert_eq!(
            credentials.header_value().expect("header"),
            basic_auth_header("user", "")
        );
    }

    /// A due check re-reads the file on a background thread: the request
    /// that triggers it is not blocked, later ones see the new value.
    #[test]
    fn due_credential_refresh_runs_in_the_background() {
        let dir = TestDir::new("cred-bg");
        let token = dir.join("token");
        std::fs::write(&token, "first").expect("write token");
        let credentials =
            Credentials::resolve(None, None, None, Some(&token)).expect("token file loads");
        std::fs::write(&token, "second").expect("rotate token");
        credentials.file().file.refresher.expire();
        let deadline = Instant::now() + Duration::from_secs(10);
        while credentials.header_value().expect("header") != "Bearer second" {
            assert!(Instant::now() < deadline, "background refresh never landed");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !credentials
                .file()
                .file
                .refresher
                .running
                .load(Ordering::Acquire)
        );
    }

    #[test]
    fn only_one_refresh_runs_at_a_time() {
        let refresher = Refresher::new();
        refresher.expire();
        assert!(refresher.claim());
        // Due again, but the first re-read has not finished.
        refresher.expire();
        assert!(!refresher.claim());
        refresher.done();
        // Because the rejected claim did not push `next_ms` forward, the
        // refresh is immediately claimable once the in-flight one finishes.
        assert!(refresher.claim());
    }

    #[test]
    fn credentials_debug_does_not_print_secrets() {
        let dir = TestDir::new("cred-debug");
        let token = dir.join("token");
        std::fs::write(&token, "file-secret-7f3a").expect("write token");
        let from_file =
            Credentials::resolve(None, None, None, Some(&token)).expect("token file loads");
        let inline = Credentials::resolve(None, None, Some("inline-secret-9c1d"), None)
            .expect("inline token");
        let debug = format!("{from_file:?} {inline:?}");
        assert!(!debug.contains("file-secret-7f3a"), "{debug}");
        assert!(!debug.contains("inline-secret-9c1d"), "{debug}");
    }

    #[test]
    fn tls_client_is_rebuilt_from_the_ca_bytes_it_compares() {
        ensure_crypto_provider();
        let dir = TestDir::new("ca-reload");
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, "v1").expect("write ca");
        let built = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let record = Arc::clone(&built);
        let tls = TlsConfig {
            ca_file: Some(ca.clone()),
            ..TlsConfig::default()
        };
        let client = TlsClient::new(&tls, move |pem| {
            record
                .lock()
                .expect("lock")
                .push(pem.expect("ca bytes are passed").to_vec());
            Ok(reqwest::Client::new())
        })
        .expect("client");
        let reloading = client.reloading();
        reloading.file.refresher.hold();
        reloading.refresh();
        assert_eq!(
            *built.lock().expect("lock"),
            [b"v1".to_vec()],
            "unchanged CA: no rebuild"
        );
        std::fs::write(&ca, "v2").expect("rotate ca");
        reloading.refresh();
        assert_eq!(
            *built.lock().expect("lock"),
            [b"v1".to_vec(), b"v2".to_vec()],
            "changed CA: rebuilt from the bytes just read"
        );
        assert_eq!(read_lock(&reloading.file.current).0, b"v2");
    }
}
