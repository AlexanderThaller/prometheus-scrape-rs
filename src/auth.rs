//! Shared HTTP client construction and authentication.

use std::{
    collections::HashMap,
    path::{
        Path,
        PathBuf,
    },
    sync::{
        Arc,
        LazyLock,
        RwLock,
        atomic::{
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
/// stack: ring, which builds cleanly for static musl targets.
#[expect(
    deprecated,
    reason = "ring is deliberate (static musl builds); rustls 0.23.48 deprecates it only for \
              lacking post-quantum key exchange"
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
    build_client_with_headers(timeout, tls, reqwest::header::HeaderMap::new())
}

/// Build an HTTP client honoring the given TLS settings and attaching
/// `default_headers` to every request made through it (avoiding per-request
/// header parsing and map insertion).
pub fn build_client_with_headers(
    timeout: Duration,
    tls: &TlsConfig,
    default_headers: reqwest::header::HeaderMap,
) -> anyhow::Result<reqwest::Client> {
    let mut builder = base_client_builder(tls)?.timeout(timeout);
    if !default_headers.is_empty() {
        builder = builder.default_headers(default_headers);
    }
    builder.build().context("building HTTP client")
}

/// Build an HTTP client honoring the given TLS settings without a baked-in
/// default timeout or request headers, suitable for sharing across scrape jobs
/// that attach their own timeout and headers per request.
pub fn build_scrape_client(tls: &TlsConfig) -> anyhow::Result<reqwest::Client> {
    base_client_builder(tls)?
        .build()
        .context("building HTTP client")
}

fn base_client_builder(tls: &TlsConfig) -> anyhow::Result<reqwest::ClientBuilder> {
    ensure_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("prometheus-scrape-rs/", env!("CARGO_PKG_VERSION")))
        .gzip(true);

    if tls.insecure_skip_verify {
        builder = builder.danger_accept_invalid_certs(true);
    }
    if let Some(ca_file) = &tls.ca_file {
        let pem = std::fs::read(ca_file)
            .with_context(|| format!("reading ca_file {}", ca_file.display()))?;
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

/// How often credential and CA files are checked for changes. Prometheus
/// re-reads them on every request; checking at most this often picks up a
/// rotated token or CA within seconds without a file read per request.
const FILE_RECHECK_INTERVAL: Duration = Duration::from_secs(5);

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn now_ms() -> u64 {
    u64::try_from(EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Lets one caller at a time through every [`FILE_RECHECK_INTERVAL`].
#[derive(Debug, Default)]
struct RecheckGate {
    next_ms: AtomicU64,
}

impl RecheckGate {
    fn new() -> Self {
        let gate = Self::default();
        gate.next_ms
            .store(now_ms().saturating_add(interval_ms()), Ordering::Relaxed);
        gate
    }

    fn due(&self) -> bool {
        let now = now_ms();
        let next = self.next_ms.load(Ordering::Relaxed);
        now >= next
            && self
                .next_ms
                .compare_exchange(
                    next,
                    now.saturating_add(interval_ms()),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    #[cfg(test)]
    fn expire(&self) {
        self.next_ms.store(0, Ordering::Relaxed);
    }
}

fn interval_ms() -> u64 {
    u64::try_from(FILE_RECHECK_INTERVAL.as_millis()).unwrap_or(u64::MAX)
}

type ClientBuilder = Box<dyn Fn() -> anyhow::Result<reqwest::Client> + Send + Sync>;

/// A [`reqwest::Client`] that is rebuilt when its `ca_file` changes, so a
/// rotated CA bundle (cert-manager, service-account CA) is picked up without
/// a reload, as in Prometheus.
#[derive(Clone)]
pub struct TlsClient(Arc<TlsClientInner>);

enum TlsClientInner {
    Static(reqwest::Client),
    Reloading {
        ca_file: PathBuf,
        build: ClientBuilder,
        /// The client and the CA file contents it was built from.
        current: RwLock<(reqwest::Client, Vec<u8>)>,
        gate: RecheckGate,
    },
}

impl std::fmt::Debug for TlsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &*self.0 {
            TlsClientInner::Static(_) => f.debug_tuple("TlsClient::Static").finish(),
            TlsClientInner::Reloading { ca_file, .. } => f
                .debug_struct("TlsClient::Reloading")
                .field("ca_file", ca_file)
                .finish_non_exhaustive(),
        }
    }
}

impl From<reqwest::Client> for TlsClient {
    fn from(client: reqwest::Client) -> Self {
        Self(Arc::new(TlsClientInner::Static(client)))
    }
}

impl TlsClient {
    /// Build with `build`, rebuilding later whenever `tls.ca_file` changes.
    pub fn new(
        tls: &TlsConfig,
        build: impl Fn() -> anyhow::Result<reqwest::Client> + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        let Some(ca_file) = tls.ca_file.clone() else {
            return Ok(Self::from(build()?));
        };
        // Snapshot before building: a change in between is seen next check.
        let ca = std::fs::read(&ca_file)
            .with_context(|| format!("reading ca_file {}", ca_file.display()))?;
        let client = build()?;
        Ok(Self(Arc::new(TlsClientInner::Reloading {
            ca_file,
            build: Box::new(build),
            current: RwLock::new((client, ca)),
            gate: RecheckGate::new(),
        })))
    }

    /// The client to use for the next request.
    #[must_use]
    pub fn get(&self) -> reqwest::Client {
        match &*self.0 {
            TlsClientInner::Static(client) => client.clone(),
            TlsClientInner::Reloading {
                ca_file,
                build,
                current,
                gate,
            } => {
                if gate.due() {
                    refresh_client(ca_file, build, current);
                }
                current
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0
                    .clone()
            }
        }
    }

    #[cfg(test)]
    fn expire(&self) {
        if let TlsClientInner::Reloading { gate, .. } = &*self.0 {
            gate.expire();
        }
    }
}

fn refresh_client(
    ca_file: &Path,
    build: &ClientBuilder,
    current: &RwLock<(reqwest::Client, Vec<u8>)>,
) {
    let ca = match std::fs::read(ca_file) {
        Ok(ca) => ca,
        Err(err) => {
            tracing::warn!(
                ca_file = %ca_file.display(),
                %err,
                "cannot re-read ca_file; keeping the previous CA bundle"
            );
            return;
        }
    };
    let unchanged = current
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .1
        == ca;
    if unchanged {
        return;
    }
    match build() {
        Ok(client) => {
            tracing::info!(ca_file = %ca_file.display(), "ca_file changed; TLS client rebuilt");
            *current
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (client, ca);
        }
        Err(err) => tracing::warn!(
            ca_file = %ca_file.display(),
            err = format!("{err:#}"),
            "ca_file changed but is not usable; keeping the previous CA bundle"
        ),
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
        let client = TlsClient::new(tls, move || build_scrape_client(&owned))?;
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
/// [`FILE_RECHECK_INTERVAL`]: rotated tokens (projected service-account
/// tokens, Vault agents) are picked up without a reload. Prometheus re-reads
/// them on every request. A file that becomes unreadable or empty keeps the
/// last good value (with a warning).
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    source: Option<Arc<CredentialSource>>,
}

#[derive(Debug)]
enum CredentialSource {
    Static(reqwest::header::HeaderValue),
    File(FileCredential),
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

#[derive(Debug)]
struct FileCredential {
    path: PathBuf,
    render: Render,
    /// The secret and the header built from it.
    current: RwLock<(String, reqwest::header::HeaderValue)>,
    gate: RecheckGate,
}

impl FileCredential {
    fn load(path: &Path, render: Render, what: &str) -> anyhow::Result<Self> {
        let secret = read_secret_file(path)?;
        if secret.is_empty() && !render.allows_empty() {
            anyhow::bail!("{what} {} is empty", path.display());
        }
        let header = render.header(&secret)?;
        Ok(Self {
            path: path.to_owned(),
            render,
            current: RwLock::new((secret, header)),
            gate: RecheckGate::new(),
        })
    }

    fn header(&self) -> reqwest::header::HeaderValue {
        if self.gate.due() {
            self.refresh();
        }
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .clone()
    }

    fn refresh(&self) {
        let secret = match read_secret_file(&self.path) {
            Ok(secret) if secret.is_empty() && !self.render.allows_empty() => {
                tracing::warn!(
                    file = %self.path.display(),
                    "credentials file is empty; keeping the previous credentials"
                );
                return;
            }
            Ok(secret) => secret,
            Err(err) => {
                tracing::warn!(
                    file = %self.path.display(),
                    err = format!("{err:#}"),
                    "cannot re-read credentials file; keeping the previous credentials"
                );
                return;
            }
        };
        let unchanged = self
            .current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            == secret;
        if unchanged {
            return;
        }
        match self.render.header(&secret) {
            Ok(header) => {
                tracing::info!(file = %self.path.display(), "credentials file changed; reloaded");
                *self
                    .current
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (secret, header);
            }
            Err(err) => tracing::warn!(
                file = %self.path.display(),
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
                (None, Some(file)) => Some(CredentialSource::File(FileCredential::load(
                    file,
                    Render::Basic {
                        username: basic.username.clone(),
                    },
                    "basic_auth: password_file",
                )?)),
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
                (None, Some(file)) => Some(CredentialSource::File(FileCredential::load(
                    file,
                    Render::Scheme(scheme),
                    "authorization: credentials_file",
                )?)),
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
            Some(CredentialSource::File(FileCredential::load(
                file,
                Render::Scheme("Bearer".to_owned()),
                "bearer_token_file",
            )?))
        } else {
            None
        };
        Ok(Self {
            source: source.map(Arc::new),
        })
    }

    /// The `Authorization` header value for the next request, if any.
    #[must_use]
    pub fn header_value(&self) -> Option<reqwest::header::HeaderValue> {
        match self.source.as_deref()? {
            CredentialSource::Static(value) => Some(value.clone()),
            CredentialSource::File(file) => Some(file.header()),
        }
    }

    pub fn apply(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self.header_value() {
            None => builder,
            Some(value) => builder.header(reqwest::header::AUTHORIZATION, value),
        }
    }

    #[cfg(test)]
    fn expire(&self) {
        if let Some(CredentialSource::File(file)) = self.source.as_deref() {
            file.gate.expire();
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

    #[test]
    fn empty_ca_file_is_rejected_and_secret_file_trims_whitespace() {
        let dir =
            std::env::temp_dir().join(format!("prom-scrape-auth-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let ca_path = dir.join("empty-ca.pem");
        std::fs::write(&ca_path, "# no certs here\n").expect("write empty ca");
        let tls = TlsConfig {
            ca_file: Some(ca_path.clone()),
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

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn credential_files_are_reloaded_when_they_change() {
        let dir = std::env::temp_dir().join(format!(
            "prom-scrape-cred-reload-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let token = dir.join("token");
        std::fs::write(&token, "first\n").expect("write token");
        let credentials =
            Credentials::resolve(None, None, None, Some(&token)).expect("token file loads");
        assert_eq!(credentials.header_value().expect("header"), "Bearer first");

        // Rotated: seen at the next check, not before.
        std::fs::write(&token, "second").expect("rotate token");
        assert_eq!(credentials.header_value().expect("header"), "Bearer first");
        credentials.expire();
        assert_eq!(credentials.header_value().expect("header"), "Bearer second");

        // Emptied or deleted: the last good token stays.
        std::fs::write(&token, "  \n").expect("empty token");
        credentials.expire();
        assert_eq!(credentials.header_value().expect("header"), "Bearer second");
        std::fs::remove_file(&token).expect("remove token");
        credentials.expire();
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
        credentials.expire();
        assert_eq!(
            credentials.header_value().expect("header"),
            basic_auth_header("user", "")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_client_is_rebuilt_when_the_ca_file_changes() {
        ensure_crypto_provider();
        let dir = std::env::temp_dir().join(format!(
            "prom-scrape-ca-reload-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, "v1").expect("write ca");
        let builds = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&builds);
        let tls = TlsConfig {
            ca_file: Some(ca.clone()),
            ..TlsConfig::default()
        };
        let client = TlsClient::new(&tls, move || {
            counter.fetch_add(1, Ordering::Relaxed);
            Ok(reqwest::Client::new())
        })
        .expect("client");
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        client.expire();
        let _ = client.get();
        assert_eq!(
            builds.load(Ordering::Relaxed),
            1,
            "unchanged CA: no rebuild"
        );
        std::fs::write(&ca, "v2").expect("rotate ca");
        client.expire();
        let _ = client.get();
        assert_eq!(builds.load(Ordering::Relaxed), 2, "changed CA: rebuilt");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
