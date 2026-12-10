//! Shared HTTP client construction and authentication.

use std::{
    collections::HashMap,
    path::Path,
    time::Duration,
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

/// Cache of [`reqwest::Client`] instances keyed by [`TlsConfig`].
///
/// Sharing one client per unique TLS configuration across scrape jobs lets
/// jobs reuse a single rustls root certificate store, parsed CA bundle,
/// hickory DNS resolver cache, and HTTP keep-alive connection pool instead of
/// initializing one per job.
#[derive(Debug, Default)]
pub struct ClientPool {
    clients: HashMap<TlsConfig, reqwest::Client>,
}

impl ClientPool {
    /// Return a cached client for `tls` or build and cache a new one.
    pub fn get_or_build(&mut self, tls: &TlsConfig) -> anyhow::Result<reqwest::Client> {
        if let Some(client) = self.clients.get(tls) {
            return Ok(client.clone());
        }
        let client = build_scrape_client(tls)?;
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

/// Pre-resolved request credentials, stored as a validated, sensitive
/// `Authorization` [`reqwest::header::HeaderValue`] so per-request application
/// does no Base64 encoding or header parsing.
///
/// Credential files are read once at startup, matching how often Prometheus
/// effectively re-reads them per scrape; hot-reload of credential files is not
/// supported.
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    authorization: Option<reqwest::header::HeaderValue>,
}

impl Credentials {
    pub fn resolve(
        basic_auth: Option<&BasicAuth>,
        authorization: Option<&Authorization>,
        bearer_token: Option<&str>,
        bearer_token_file: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let raw = if let Some(basic) = basic_auth {
            if basic.username.contains(':') {
                anyhow::bail!("basic_auth: username must not contain ':'");
            }
            let password = match (&basic.password, &basic.password_file) {
                (Some(password), None) => password.clone(),
                (None, Some(file)) => read_secret_file(file)?,
                (None, None) => String::new(),
                (Some(_), Some(_)) => {
                    anyhow::bail!("basic_auth: password and password_file are mutually exclusive")
                }
            };
            Some(basic_auth_header(&basic.username, &password))
        } else if let Some(authorization) = authorization {
            let credentials = match (&authorization.credentials, &authorization.credentials_file) {
                (Some(credentials), None) if !credentials.is_empty() => Some(credentials.clone()),
                (Some(_) | None, None) => None,
                (None, Some(file)) => {
                    let secret = read_secret_file(file)?;
                    if secret.is_empty() {
                        anyhow::bail!(
                            "authorization: credentials_file {} is empty",
                            file.display()
                        );
                    }
                    Some(secret)
                }
                (Some(_), Some(_)) => anyhow::bail!(
                    "authorization: credentials and credentials_file are mutually exclusive"
                ),
            };
            let scheme = if authorization.r#type.is_empty() {
                "Bearer"
            } else {
                authorization.r#type.as_str()
            };
            credentials.map(|credentials| format!("{scheme} {credentials}"))
        } else if let Some(token) = bearer_token {
            (!token.is_empty()).then(|| format!("Bearer {token}"))
        } else if let Some(file) = bearer_token_file {
            let secret = read_secret_file(file)?;
            if secret.is_empty() {
                anyhow::bail!("bearer_token_file {} is empty", file.display());
            }
            Some(format!("Bearer {secret}"))
        } else {
            None
        };

        let authorization = match raw {
            Some(text) => {
                let mut value = reqwest::header::HeaderValue::from_str(&text)
                    .context("invalid Authorization header value in credentials")?;
                value.set_sensitive(true);
                Some(value)
            }
            None => None,
        };
        Ok(Self { authorization })
    }

    /// Pre-parsed `Authorization` header value, if any.
    #[must_use]
    pub fn header_value(&self) -> Option<&reqwest::header::HeaderValue> {
        self.authorization.as_ref()
    }

    pub fn apply(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.authorization {
            None => builder,
            Some(value) => builder.header(reqwest::header::AUTHORIZATION, value.clone()),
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
}
