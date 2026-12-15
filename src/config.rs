//! Prometheus configuration file (`prometheus.yml`) parsing.
//!
//! Supports the subset of the upstream Prometheus configuration schema
//! relevant to agent-mode operation: global settings, scrape configs
//! (static, file, and Kubernetes service discovery), relabeling and
//! remote-write.

use std::{
    collections::{
        BTreeMap,
        HashMap,
    },
    path::{
        Path,
        PathBuf,
    },
    sync::LazyLock,
    time::Duration,
};

use serde::{
    Deserialize,
    Deserializer,
};

use crate::{
    model::{
        NameEscapingScheme,
        NameValidationScheme,
    },
    relabel::RelabelConfig,
};

/// Parse and validate a Prometheus YAML configuration string (expanding
/// `$(VAR)` environment placeholders).
pub fn parse_yaml(raw: &str) -> anyhow::Result<Config> {
    let raw = expand_env_vars(raw);
    let mut config: Config =
        serde_saphyr::from_str(&raw).map_err(|err| anyhow::anyhow!("parsing config: {err}"))?;
    config.resolve_name_validation();
    config.validate()?;
    Ok(config)
}

/// Load and validate a Prometheus configuration file from `path`.
pub fn load(path: &Path) -> anyhow::Result<Config> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| anyhow::anyhow!("reading config file {}: {err}", path.display()))?;
    let mut config = parse_yaml(&raw)
        .map_err(|err| anyhow::anyhow!("loading config file {}: {err}", path.display()))?;
    if let Some(dir) = path.parent() {
        config.resolve_paths(dir);
    }
    Ok(config)
}

/// Join a relative config path onto the config file's directory, like
/// Prometheus' `config.JoinDir`: empty and absolute paths are unchanged.
fn join_dir(dir: &Path, path: &mut PathBuf) {
    if !path.as_os_str().is_empty() && path.is_relative() {
        *path = dir.join(&*path);
    }
}

fn resolve_auth_paths(
    dir: &Path,
    basic_auth: Option<&mut BasicAuth>,
    authorization: Option<&mut Authorization>,
    tls_config: &mut TlsConfig,
) {
    if let Some(file) = basic_auth.and_then(|auth| auth.password_file.as_mut()) {
        join_dir(dir, file);
    }
    if let Some(file) = authorization.and_then(|auth| auth.credentials_file.as_mut()) {
        join_dir(dir, file);
    }
    for file in [
        &mut tls_config.ca_file,
        &mut tls_config.cert_file,
        &mut tls_config.key_file,
    ]
    .into_iter()
    .flatten()
    {
        join_dir(dir, file);
    }
}

/// Expand `$(VAR)` references from the process environment.
///
/// prometheus-operator renders configs with `$(SHARD)` / `$(POD_NAME)`
/// placeholders and relies on its config-reloader sidecar to substitute
/// them. This agent runs without the sidecar, so it performs the same
/// expansion itself. References to unset variables are left untouched (with
/// a warning) so a stray `$(...)` in a regex cannot silently vanish.
fn expand_env_vars(raw: &str) -> String {
    static ENV_VAR_PATTERN: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(\$+)\(([A-Za-z_][A-Za-z0-9_]*)\)").expect("valid env var regex")
    });
    ENV_VAR_PATTERN
        .replace_all(raw, |caps: &regex::Captures<'_>| {
            let dollars = caps[1].len();
            let name = &caps[2];
            let literal_prefix = "$".repeat(dollars / 2);
            if dollars.is_multiple_of(2) {
                return format!("{literal_prefix}({name})");
            }
            if let Ok(val) = std::env::var(name) {
                format!("{literal_prefix}{val}")
            } else {
                tracing::warn!(
                    variable = name,
                    "config references $({name}) but the environment variable is not set; leaving \
                     it as-is"
                );
                format!("{literal_prefix}$({name})")
            }
        })
        .into_owned()
}

/// Expand `$VAR` / `${VAR}` in an external label value like Prometheus 3,
/// which always runs Go's `os.Expand` over them: `$$` is a literal `$`, an
/// unset or empty variable expands to `""`, malformed `${...` is dropped and
/// a `$` not followed by a name is kept.
fn expand_external_label_value(value: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    if !value.contains('$') {
        return value.to_owned();
    }
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut literal_start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' || i + 1 >= bytes.len() {
            i += 1;
            continue;
        }
        out.push_str(&value[literal_start..i]);
        let rest = &value[i + 1..];
        // Mirrors Go's `os.getShellName`: (name, bytes consumed after `$`).
        let (name, consumed): (&str, usize) = match rest.as_bytes()[0] {
            b'{' => match rest[1..].find('}') {
                Some(0) => ("", 2),
                Some(end) => (&rest[1..=end], end + 2),
                None => ("", 1),
            },
            b'*' | b'#' | b'$' | b'@' | b'!' | b'?' | b'-' | b'0'..=b'9' => (&rest[..1], 1),
            _ => {
                let len = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                (&rest[..len], len)
            }
        };
        if name.is_empty() && consumed == 0 {
            // Not a variable reference: keep the `$`.
            out.push('$');
        } else if name == "$" {
            out.push('$');
        } else if !name.is_empty() {
            if let Some(v) = lookup(name).filter(|v| !v.is_empty()) {
                out.push_str(&v);
            } else {
                tracing::warn!(
                    variable = name,
                    "external label references an empty or unset environment variable"
                );
            }
        }
        i += 1 + consumed;
        literal_start = i;
    }
    out.push_str(&value[literal_start..]);
    out
}

/// Deserialize a YAML null (a key without a value) as `T::default()`, which
/// for scalars is Go's zero value — what `yaml.v2` stores for a null in
/// Prometheus, even where the field's default is something else.
pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserialize a name scheme where null or `""` means unset, as for
/// Prometheus' `metric_name_validation_scheme` (common's
/// `ValidationScheme.Set("")`) and `metric_name_escaping_scheme` (a string
/// whose `""` means "derive from the validation scheme").
fn empty_as_unset<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    use serde::de::IntoDeserializer as _;
    match Option::<String>::deserialize(deserializer)? {
        None => Ok(None),
        Some(name) if name.is_empty() => Ok(None),
        Some(name) => T::deserialize(name.as_str().into_deserializer()).map(Some),
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// An empty `global:` key (YAML null) means the defaults, as in
    /// Prometheus.
    #[serde(deserialize_with = "null_as_default")]
    pub global: GlobalConfig,
    #[serde(deserialize_with = "null_as_default")]
    pub scrape_configs: Vec<ScrapeConfig>,
    #[serde(deserialize_with = "null_as_default")]
    pub remote_write: Vec<RemoteWriteConfig>,
    // Server-only sections. Parsed so a server config is diagnosed with a
    // clear "not supported in agent mode" error instead of a generic
    // unknown-field failure, mirroring Prometheus --agent.
    rule_files: Option<serde::de::IgnoredAny>,
    alerting: Option<serde::de::IgnoredAny>,
    remote_read: Option<serde::de::IgnoredAny>,
}

impl Config {
    /// Resolve relative file paths (secret, TLS and `file_sd` files) against
    /// `dir`, the config file's directory, like Prometheus' `SetDirectory`;
    /// otherwise they would depend on the process working directory.
    pub fn resolve_paths(&mut self, dir: &Path) {
        for job in &mut self.scrape_configs {
            resolve_auth_paths(
                dir,
                job.basic_auth.as_mut(),
                job.authorization.as_mut(),
                &mut job.tls_config,
            );
            if let Some(file) = job.bearer_token_file.as_mut() {
                join_dir(dir, file);
            }
            for sd in &mut job.file_sd_configs {
                for pattern in &mut sd.files {
                    if !pattern.is_empty() && Path::new(pattern.as_str()).is_relative() {
                        // The directory is literal: a `[` or `*` in it must
                        // not turn into glob syntax.
                        let escaped = glob::Pattern::escape(&dir.to_string_lossy());
                        *pattern = Path::new(&escaped)
                            .join(pattern.as_str())
                            .to_string_lossy()
                            .into_owned();
                    }
                }
            }
        }
        for rw in &mut self.remote_write {
            resolve_auth_paths(
                dir,
                rw.basic_auth.as_mut(),
                rw.authorization.as_mut(),
                &mut rw.tls_config,
            );
        }
    }

    /// Hand every relabel rule the name validation scheme that governs it:
    /// the job's for `relabel_configs` and `metric_relabel_configs`, the
    /// global one for `write_relabel_configs`, as in Prometheus.
    fn resolve_name_validation(&mut self) {
        for job in &mut self.scrape_configs {
            let scheme = job.name_validation(&self.global);
            for rule in job
                .relabel_configs
                .iter_mut()
                .chain(&mut job.metric_relabel_configs)
            {
                rule.name_validation = scheme;
            }
        }
        let scheme = self.global.name_validation();
        for remote_write in &mut self.remote_write {
            for rule in &mut remote_write.write_relabel_configs {
                rule.name_validation = scheme;
            }
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        for (section, value) in [
            ("rule_files", &self.rule_files),
            ("alerting", &self.alerting),
            ("remote_read", &self.remote_read),
        ] {
            if value.is_some() {
                anyhow::bail!(
                    "field {section} is not supported: this is a scraping agent (like Prometheus \
                     agent mode); remove the section from the config"
                );
            }
        }
        self.global.validate()?;
        let mut seen_job_names = std::collections::HashSet::new();
        for scrape_config in &self.scrape_configs {
            scrape_config.validate(&self.global)?;
            if !seen_job_names.insert(scrape_config.job_name.as_str()) {
                anyhow::bail!(
                    "duplicate job_name {:?} in scrape_configs",
                    scrape_config.job_name
                );
            }
        }
        let mut seen_remote_write_names = std::collections::HashSet::new();
        for name in self.remote_write.iter().filter_map(|rw| rw.name.as_deref()) {
            if !name.is_empty() && !seen_remote_write_names.insert(name) {
                anyhow::bail!("found multiple remote_write configs with name {name:?}");
            }
        }
        // Go has no unset string: an empty name and an omitted one are the
        // same config there.
        for (i, remote_write) in self.remote_write.iter().enumerate() {
            remote_write.validate()?;
            // Like Prometheus' `WriteStorage.ApplyConfig`: two identical
            // entries would send every sample twice.
            if self.remote_write[..i]
                .iter()
                .any(|prev| prev.eq_ignoring_empty_name(remote_write))
            {
                anyhow::bail!(
                    "duplicate remote write configs are not allowed, found duplicate for URL: {}",
                    redact_url_str(&remote_write.url)
                );
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(from = "RawGlobalConfig")]
pub struct GlobalConfig {
    pub scrape_interval: PromDuration,
    pub scrape_timeout: PromDuration,
    pub external_labels: BTreeMap<String, String>,
    /// Exposition formats offered to targets, most preferred first. `None`
    /// picks the default for the job's native-histogram setting (see
    /// [`ScrapeConfig::protocols`]).
    pub scrape_protocols: Option<Vec<ScrapeProtocol>>,
    /// Ingest native histograms (protobuf exposition only). Off by default,
    /// like Prometheus.
    pub scrape_native_histograms: bool,
    /// Also ingest the classic `_bucket`/`_sum`/`_count` series of
    /// histograms that are ingested as native histograms.
    pub always_scrape_classic_histograms: bool,
    /// Which metric and label names are valid; unset means UTF-8, as in
    /// Prometheus 3.
    pub metric_name_validation_scheme: Option<NameValidationScheme>,
    /// How targets are asked to escape names; unset follows the validation
    /// scheme (see [`GlobalConfig::name_escaping`]).
    pub metric_name_escaping_scheme: Option<NameEscapingScheme>,
    /// Invalid `external_labels` names dropped during env-var expansion
    /// (empty value), retained solely so [`Self::validate`] still rejects
    /// them. Always empty for valid configs.
    dropped_invalid_external_labels: Vec<String>,
}

/// Deserialization wire view of [`GlobalConfig`] that tracks whether
/// `scrape_timeout` was explicitly set, matching Prometheus: when omitted,
/// `scrape_timeout` defaults to `min(10s, scrape_interval)`, while an explicit
/// timeout exceeding `scrape_interval` is rejected by
/// [`GlobalConfig::validate`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawGlobalConfig {
    /// A YAML null is zero, which (like an explicit `0s`) means the default.
    #[serde(deserialize_with = "null_as_default")]
    scrape_interval: PromDuration,
    scrape_timeout: Option<PromDuration>,
    #[serde(deserialize_with = "null_as_default")]
    external_labels: BTreeMap<String, String>,
    scrape_protocols: Option<Vec<ScrapeProtocol>>,
    #[serde(deserialize_with = "null_as_default")]
    scrape_native_histograms: bool,
    #[serde(deserialize_with = "null_as_default")]
    always_scrape_classic_histograms: bool,
    #[serde(deserialize_with = "empty_as_unset")]
    metric_name_validation_scheme: Option<NameValidationScheme>,
    #[serde(deserialize_with = "empty_as_unset")]
    metric_name_escaping_scheme: Option<NameEscapingScheme>,
    // Accepted but unused, like Prometheus agent mode: rule evaluation and
    // query logging do not exist in a scraping agent.
    evaluation_interval: Option<PromDuration>,
    query_log_file: Option<String>,
}

impl Default for RawGlobalConfig {
    fn default() -> Self {
        Self {
            scrape_interval: PromDuration::from_secs(60),
            scrape_timeout: None,
            external_labels: BTreeMap::new(),
            scrape_protocols: None,
            scrape_native_histograms: false,
            always_scrape_classic_histograms: false,
            metric_name_validation_scheme: None,
            metric_name_escaping_scheme: None,
            evaluation_interval: None,
            query_log_file: None,
        }
    }
}

impl From<RawGlobalConfig> for GlobalConfig {
    fn from(raw: RawGlobalConfig) -> Self {
        let _ = (raw.evaluation_interval, raw.query_log_file);
        let default_timeout = Duration::from_secs(10);
        // As in Prometheus, an explicit zero means "use the default".
        let scrape_interval = if raw.scrape_interval.as_duration().is_zero() {
            PromDuration::from_secs(60)
        } else {
            raw.scrape_interval
        };
        let scrape_timeout = raw
            .scrape_timeout
            .filter(|timeout| !timeout.as_duration().is_zero())
            .unwrap_or_else(|| {
                PromDuration::from_duration(scrape_interval.as_duration().min(default_timeout))
            });
        let scheme = raw.metric_name_validation_scheme.unwrap_or_default();
        let mut external_labels = BTreeMap::new();
        let mut dropped_invalid_external_labels = Vec::new();
        // Prometheus expands env vars in external label values; a label whose
        // value ends up empty is the same as no label at all (its remote-write
        // label builder deletes it), but invalid names must still fail
        // `validate()`.
        for (name, value) in raw.external_labels {
            let value = expand_external_label_value(&value, |var| std::env::var(var).ok());
            if !value.is_empty() {
                external_labels.insert(name, value);
            } else if !scheme.is_valid_label_name(&name) || name == crate::model::METRIC_NAME_LABEL
            {
                dropped_invalid_external_labels.push(name);
            }
        }
        Self {
            scrape_interval,
            scrape_timeout,
            external_labels,
            scrape_protocols: raw.scrape_protocols,
            scrape_native_histograms: raw.scrape_native_histograms,
            always_scrape_classic_histograms: raw.always_scrape_classic_histograms,
            metric_name_validation_scheme: raw.metric_name_validation_scheme,
            metric_name_escaping_scheme: raw.metric_name_escaping_scheme,
            dropped_invalid_external_labels,
        }
    }
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            scrape_interval: PromDuration::from_secs(60),
            scrape_timeout: PromDuration::from_secs(10),
            external_labels: BTreeMap::new(),
            scrape_protocols: None,
            scrape_native_histograms: false,
            always_scrape_classic_histograms: false,
            metric_name_validation_scheme: None,
            metric_name_escaping_scheme: None,
            dropped_invalid_external_labels: Vec::new(),
        }
    }
}

/// An exposition format a target may be asked for (`scrape_protocols`),
/// spelled as in the Prometheus configuration. `OpenMetrics` 2.0, still
/// behind a feature flag in Prometheus, is not supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum ScrapeProtocol {
    /// Length-delimited `io.prometheus.client.MetricFamily` protobuf
    /// messages — the only format carrying native histograms.
    PrometheusProto,
    #[serde(rename = "PrometheusText0.0.4")]
    PrometheusText0_0_4,
    #[serde(rename = "PrometheusText1.0.0")]
    PrometheusText1_0_0,
    #[serde(rename = "OpenMetricsText0.0.1")]
    OpenMetricsText0_0_1,
    #[serde(rename = "OpenMetricsText1.0.0")]
    OpenMetricsText1_0_0,
}

impl ScrapeProtocol {
    /// The media type offered in the `Accept` header (Prometheus'
    /// `ScrapeProtocolsHeaders`).
    #[must_use]
    pub fn media_type(self) -> &'static str {
        match self {
            Self::PrometheusProto => {
                "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;\
                 encoding=delimited"
            }
            Self::PrometheusText0_0_4 => "text/plain;version=0.0.4",
            Self::PrometheusText1_0_0 => "text/plain;version=1.0.0",
            Self::OpenMetricsText0_0_1 => "application/openmetrics-text;version=0.0.1",
            Self::OpenMetricsText1_0_0 => "application/openmetrics-text;version=1.0.0",
        }
    }
}

const DEFAULT_PROTOCOLS: &[ScrapeProtocol] = &[
    ScrapeProtocol::OpenMetricsText1_0_0,
    ScrapeProtocol::OpenMetricsText0_0_1,
    ScrapeProtocol::PrometheusText1_0_0,
    ScrapeProtocol::PrometheusText0_0_4,
];

const NATIVE_HISTOGRAM_PROTOCOLS: &[ScrapeProtocol] = &[
    ScrapeProtocol::PrometheusProto,
    ScrapeProtocol::OpenMetricsText1_0_0,
    ScrapeProtocol::OpenMetricsText0_0_1,
    ScrapeProtocol::PrometheusText1_0_0,
    ScrapeProtocol::PrometheusText0_0_4,
];

fn validate_scrape_protocols(protocols: &[ScrapeProtocol]) -> anyhow::Result<()> {
    if protocols.is_empty() {
        anyhow::bail!("scrape_protocols must not be empty");
    }
    for (i, protocol) in protocols.iter().enumerate() {
        if protocols[..i].contains(protocol) {
            anyhow::bail!("scrape_protocols: duplicate {protocol:?}");
        }
    }
    Ok(())
}

fn default_escaping_for(validation: NameValidationScheme) -> NameEscapingScheme {
    match validation {
        NameValidationScheme::Utf8 => NameEscapingScheme::AllowUtf8,
        NameValidationScheme::Legacy => NameEscapingScheme::Underscores,
    }
}

fn validate_name_schemes(
    validation: NameValidationScheme,
    escaping: NameEscapingScheme,
) -> anyhow::Result<()> {
    if escaping == NameEscapingScheme::AllowUtf8 && validation != NameValidationScheme::Utf8 {
        anyhow::bail!(
            "metric_name_escaping_scheme allow-utf-8 requires metric_name_validation_scheme utf8"
        );
    }
    Ok(())
}

impl GlobalConfig {
    /// Effective name validation scheme (UTF-8 unless set).
    #[must_use]
    pub fn name_validation(&self) -> NameValidationScheme {
        self.metric_name_validation_scheme.unwrap_or_default()
    }

    /// Effective escaping scheme: as set, else unescaped UTF-8 names under
    /// UTF-8 validation and underscores under legacy validation.
    #[must_use]
    pub fn name_escaping(&self) -> NameEscapingScheme {
        self.metric_name_escaping_scheme
            .unwrap_or_else(|| default_escaping_for(self.name_validation()))
    }

    fn validate(&self) -> anyhow::Result<()> {
        let interval = self.scrape_interval.as_duration();
        let timeout = self.scrape_timeout.as_duration();
        validate_positive_duration("global.scrape_interval", interval)?;
        validate_positive_duration("global.scrape_timeout", timeout)?;
        if timeout > interval {
            anyhow::bail!(
                "global: scrape_timeout ({timeout:?}) must not exceed scrape_interval \
                 ({interval:?})"
            );
        }
        let scheme = self.name_validation();
        for name in self
            .external_labels
            .keys()
            .chain(&self.dropped_invalid_external_labels)
        {
            if !scheme.is_valid_label_name(name) || name == crate::model::METRIC_NAME_LABEL {
                anyhow::bail!("global.external_labels: invalid label name {name:?}");
            }
        }
        if let Some(protocols) = &self.scrape_protocols {
            validate_scrape_protocols(protocols).map_err(|err| anyhow::anyhow!("global: {err}"))?;
        }
        validate_name_schemes(self.name_validation(), self.name_escaping())
            .map_err(|err| anyhow::anyhow!("global: {err}"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScrapeConfig {
    #[serde(deserialize_with = "null_as_default")]
    pub job_name: String,
    pub scrape_interval: Option<PromDuration>,
    pub scrape_timeout: Option<PromDuration>,
    #[serde(deserialize_with = "null_as_default")]
    pub metrics_path: String,
    #[serde(deserialize_with = "null_as_default")]
    pub scheme: String,
    #[serde(deserialize_with = "null_as_default")]
    pub params: HashMap<String, Vec<String>>,
    #[serde(deserialize_with = "null_as_default")]
    pub honor_labels: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub honor_timestamps: bool,
    pub basic_auth: Option<BasicAuth>,
    pub authorization: Option<Authorization>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub bearer_token: Option<String>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub bearer_token_file: Option<PathBuf>,
    #[serde(deserialize_with = "null_as_default")]
    pub tls_config: TlsConfig,
    #[serde(deserialize_with = "null_as_default")]
    pub sample_limit: u64,
    /// Maximum decoded scrape body accepted from a target. `0` disables the
    /// limit; unlike Prometheus, the default is a cap rather than unlimited,
    /// so a hostile or broken target cannot push the agent out of memory.
    /// A YAML null is `0`, as in Prometheus.
    #[serde(deserialize_with = "null_as_default")]
    pub body_size_limit: PromSize,
    /// Per-job overrides of the [`GlobalConfig`] settings of the same name.
    pub scrape_protocols: Option<Vec<ScrapeProtocol>>,
    pub scrape_native_histograms: Option<bool>,
    pub always_scrape_classic_histograms: Option<bool>,
    /// Maximum buckets of a native histogram; larger ones are reduced in
    /// resolution until they fit, and fail the scrape if they cannot. `0`
    /// disables the limit.
    #[serde(deserialize_with = "null_as_default")]
    pub native_histogram_bucket_limit: u32,
    /// Per-job overrides of the [`GlobalConfig`] name schemes.
    #[serde(deserialize_with = "empty_as_unset")]
    pub metric_name_validation_scheme: Option<NameValidationScheme>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub metric_name_escaping_scheme: Option<NameEscapingScheme>,
    #[serde(deserialize_with = "null_as_default")]
    pub static_configs: Vec<StaticConfig>,
    #[serde(deserialize_with = "null_as_default")]
    pub file_sd_configs: Vec<FileSdConfig>,
    #[serde(deserialize_with = "null_as_default")]
    pub kubernetes_sd_configs: Vec<KubernetesSdConfig>,
    #[serde(deserialize_with = "null_as_default")]
    pub relabel_configs: Vec<RelabelConfig>,
    #[serde(deserialize_with = "null_as_default")]
    pub metric_relabel_configs: Vec<RelabelConfig>,
}

impl Default for ScrapeConfig {
    fn default() -> Self {
        Self {
            job_name: String::new(),
            scrape_interval: None,
            scrape_timeout: None,
            metrics_path: "/metrics".to_owned(),
            scheme: "http".to_owned(),
            params: HashMap::new(),
            honor_labels: false,
            honor_timestamps: true,
            basic_auth: None,
            authorization: None,
            bearer_token: None,
            bearer_token_file: None,
            tls_config: TlsConfig::default(),
            sample_limit: 0,
            body_size_limit: PromSize::from_bytes(DEFAULT_BODY_SIZE_LIMIT),
            scrape_protocols: None,
            scrape_native_histograms: None,
            always_scrape_classic_histograms: None,
            native_histogram_bucket_limit: 0,
            metric_name_validation_scheme: None,
            metric_name_escaping_scheme: None,
            static_configs: Vec::new(),
            file_sd_configs: Vec::new(),
            kubernetes_sd_configs: Vec::new(),
            relabel_configs: Vec::new(),
            metric_relabel_configs: Vec::new(),
        }
    }
}

impl ScrapeConfig {
    /// Effective name validation scheme: the job's, else the global one.
    #[must_use]
    pub fn name_validation(&self, global: &GlobalConfig) -> NameValidationScheme {
        self.metric_name_validation_scheme
            .unwrap_or_else(|| global.name_validation())
    }

    /// Effective escaping scheme, resolved like Prometheus: the job's, else
    /// the global one when the job does not set its own validation scheme,
    /// else the default for the job's validation scheme (so a job that only
    /// opts into legacy validation does not inherit `allow-utf-8`).
    #[must_use]
    pub fn name_escaping(&self, global: &GlobalConfig) -> NameEscapingScheme {
        if let Some(escaping) = self.metric_name_escaping_scheme {
            return escaping;
        }
        match self.metric_name_validation_scheme {
            None => global.name_escaping(),
            Some(validation) => default_escaping_for(validation),
        }
    }

    /// Effective scrape interval, falling back to the global default when
    /// unset.
    #[must_use]
    pub fn interval(&self, global: &GlobalConfig) -> Duration {
        // As in Prometheus, an explicit zero inherits the global value.
        self.scrape_interval
            .filter(|interval| !interval.as_duration().is_zero())
            .unwrap_or(global.scrape_interval)
            .as_duration()
    }

    /// Effective scrape timeout, falling back to the global default clamped to
    /// the effective scrape interval when unset.
    #[must_use]
    pub fn timeout(&self, global: &GlobalConfig) -> Duration {
        let interval = self.interval(global);
        match self
            .scrape_timeout
            .filter(|timeout| !timeout.as_duration().is_zero())
        {
            Some(timeout) => timeout.as_duration(),
            None => global.scrape_timeout.as_duration().min(interval),
        }
    }

    /// Whether native histograms are ingested, falling back to the global
    /// setting when unset.
    #[must_use]
    pub fn native_histograms(&self, global: &GlobalConfig) -> bool {
        self.scrape_native_histograms
            .unwrap_or(global.scrape_native_histograms)
    }

    /// Whether classic series are also kept for native histograms, falling
    /// back to the global setting when unset.
    #[must_use]
    pub fn classic_histograms(&self, global: &GlobalConfig) -> bool {
        self.always_scrape_classic_histograms
            .unwrap_or(global.always_scrape_classic_histograms)
    }

    /// Effective exposition formats, most preferred first: the job's list,
    /// else the global one, else Prometheus' defaults: protobuf first when
    /// native histograms are on (only protobuf carries them), then
    /// `OpenMetrics` 1.0.0 and 0.0.1, then text 1.0.0 and 0.0.4.
    #[must_use]
    pub fn protocols<'a>(&'a self, global: &'a GlobalConfig) -> &'a [ScrapeProtocol] {
        if let Some(protocols) = self
            .scrape_protocols
            .as_deref()
            .or(global.scrape_protocols.as_deref())
        {
            return protocols;
        }
        if self.native_histograms(global) {
            NATIVE_HISTOGRAM_PROTOCOLS
        } else {
            DEFAULT_PROTOCOLS
        }
    }

    fn validate(&self, global: &GlobalConfig) -> anyhow::Result<()> {
        if self.job_name.is_empty() {
            anyhow::bail!("job_name must not be empty");
        }
        self.validate_inner(global)
            .map_err(|err| anyhow::anyhow!("scrape config {:?}: {err}", self.job_name))
    }

    fn validate_inner(&self, global: &GlobalConfig) -> anyhow::Result<()> {
        let effective_timeout = self.timeout(global);
        let effective_interval = self.interval(global);
        validate_positive_duration("scrape_interval", effective_interval)?;
        validate_positive_duration("scrape_timeout", effective_timeout)?;
        if effective_timeout > effective_interval {
            anyhow::bail!(
                "scrape_timeout ({effective_timeout:?}) must not exceed scrape_interval \
                 ({effective_interval:?})"
            );
        }
        if let Some(protocols) = &self.scrape_protocols {
            validate_scrape_protocols(protocols)?;
        }
        validate_name_schemes(self.name_validation(global), self.name_escaping(global))?;
        if self.scheme != "http" && self.scheme != "https" {
            anyhow::bail!(
                "scheme must be \"http\" or \"https\", got {:?}",
                self.scheme
            );
        }
        validate_http_auth_and_tls(
            self.basic_auth.as_ref(),
            self.authorization.as_ref(),
            self.bearer_token.as_deref(),
            self.bearer_token_file.as_deref(),
            &self.tls_config,
        )?;
        // Like Prometheus: with relabeling, a URL-looking target may be
        // rewritten (blackbox `__param_target`); the final `__address__`
        // is checked per target instead.
        let address_check = if self.relabel_configs.is_empty() {
            AddressCheck::Strict
        } else {
            AddressCheck::DeferredToRelabel
        };
        validate_static_configs(
            &self.static_configs,
            self.name_validation(global),
            address_check,
        )?;
        for file_sd in &self.file_sd_configs {
            if let Some(name) = file_sd.files.iter().find(|name| !is_file_sd_name(name)) {
                anyhow::bail!(
                    "file_sd_configs: path name {name:?} is not valid for file discovery"
                );
            }
            validate_positive_duration(
                "file_sd_configs.refresh_interval",
                file_sd.refresh_interval.as_duration(),
            )?;
        }
        validate_relabel_rules("relabel_configs", &self.relabel_configs)?;
        validate_relabel_rules("metric_relabel_configs", &self.metric_relabel_configs)?;
        for kubernetes_sd in &self.kubernetes_sd_configs {
            kubernetes_sd.validate()?;
        }
        Ok(())
    }
}

/// Kubernetes service discovery (`kubernetes_sd_configs`).
///
/// The client configuration (API server, credentials) always comes from the
/// environment — in-cluster service account or `KUBECONFIG` — matching how
/// Prometheus is deployed by prometheus-operator. The `api_server`,
/// `kubeconfig_file` and `selectors` fields are not supported.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesSdConfig {
    /// Required, as in Prometheus ("role missing").
    pub role: KubernetesRole,
    #[serde(default, deserialize_with = "null_as_default")]
    pub namespaces: NamespaceDiscovery,
    #[serde(default, deserialize_with = "null_as_default")]
    pub attach_metadata: AttachMetadata,
}

impl KubernetesSdConfig {
    fn validate(&self) -> anyhow::Result<()> {
        match self.role {
            KubernetesRole::Pod | KubernetesRole::Endpointslice => Ok(()),
            unsupported => anyhow::bail!(
                "kubernetes_sd_configs role {unsupported:?} is not supported yet (supported: pod, \
                 endpointslice)"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KubernetesRole {
    #[default]
    Pod,
    Endpointslice,
    Endpoints,
    Service,
    Node,
    Ingress,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NamespaceDiscovery {
    /// Discover in the namespace this agent runs in (read from the service
    /// account namespace file).
    pub own_namespace: bool,
    /// Namespaces to discover in; empty means all namespaces.
    #[serde(deserialize_with = "null_as_default")]
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AttachMetadata {
    /// Attach `__meta_kubernetes_node_*` labels of the node running the pod.
    pub node: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StaticConfig {
    #[serde(deserialize_with = "null_as_default")]
    pub targets: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FileSdConfig {
    #[serde(deserialize_with = "null_as_default")]
    pub files: Vec<String>,
    pub refresh_interval: PromDuration,
}

impl Default for FileSdConfig {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            refresh_interval: PromDuration::from_secs(5 * 60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BasicAuth {
    pub username: String,
    pub password: Option<String>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub password_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Authorization {
    pub r#type: String,
    #[serde(deserialize_with = "empty_as_unset")]
    pub credentials: Option<String>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub credentials_file: Option<PathBuf>,
}

impl Default for Authorization {
    fn default() -> Self {
        Self {
            r#type: "Bearer".to_owned(),
            credentials: None,
            credentials_file: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    pub insecure_skip_verify: bool,
    #[serde(deserialize_with = "empty_as_unset")]
    pub ca_file: Option<PathBuf>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub cert_file: Option<PathBuf>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub key_file: Option<PathBuf>,
}

/// `url` with any userinfo password replaced by `xxxxx`, like Go's
/// `url.Redacted()`, for logs and error messages.
#[must_use]
pub fn redact_url(url: &reqwest::Url) -> String {
    if url.password().is_none() {
        return url.to_string();
    }
    let mut redacted = url.clone();
    let _ = redacted.set_password(Some("xxxxx"));
    redacted.to_string()
}

/// [`redact_url`] for a URL that may not parse (then it is not echoed back).
#[must_use]
pub fn redact_url_str(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(parsed) => redact_url(&parsed),
        Err(_) if url.contains('@') => "<invalid url>".to_owned(),
        Err(_) => url.to_owned(),
    }
}

/// Headers a `remote_write.headers` entry must not set (lowercase): the
/// protocol and transport own them. Same list as Prometheus'
/// `reservedHeaders`; `authorization` is rejected separately because it has
/// dedicated auth fields.
pub(crate) const RESERVED_REMOTE_WRITE_HEADERS: &[&str] = &[
    "host",
    "content-encoding",
    "content-length",
    "content-type",
    "user-agent",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "www-authenticate",
    "accept-encoding",
    "x-prometheus-remote-write-version",
    "x-prometheus-remote-read-version",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
];

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RemoteWriteConfig {
    pub url: String,
    pub name: Option<String>,
    pub remote_timeout: PromDuration,
    #[serde(deserialize_with = "null_as_default")]
    pub headers: HashMap<String, String>,
    pub basic_auth: Option<BasicAuth>,
    pub authorization: Option<Authorization>,
    #[serde(deserialize_with = "empty_as_unset")]
    pub bearer_token: Option<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub tls_config: TlsConfig,
    #[serde(deserialize_with = "null_as_default")]
    pub write_relabel_configs: Vec<RelabelConfig>,
    #[serde(deserialize_with = "null_as_default")]
    pub queue_config: QueueConfig,
    /// Remote-write protocol: the 1.0 `prometheus.WriteRequest` (default)
    /// or the 2.0 `io.prometheus.write.v2.Request` with its symbol table.
    /// Field name and values match the Prometheus configuration.
    pub protobuf_message: ProtobufMessage,
    /// Whether native histogram samples are sent. Off by default, as in
    /// Prometheus: an endpoint without it drops them before queueing.
    pub send_native_histograms: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum ProtobufMessage {
    #[default]
    #[serde(rename = "prometheus.WriteRequest")]
    WriteRequestV1,
    #[serde(rename = "io.prometheus.write.v2.Request")]
    WriteRequestV2,
}

impl Default for RemoteWriteConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            name: None,
            remote_timeout: PromDuration::from_secs(30),
            headers: HashMap::new(),
            basic_auth: None,
            authorization: None,
            bearer_token: None,
            tls_config: TlsConfig::default(),
            write_relabel_configs: Vec::new(),
            queue_config: QueueConfig::default(),
            protobuf_message: ProtobufMessage::default(),
            send_native_histograms: false,
        }
    }
}

impl RemoteWriteConfig {
    fn eq_ignoring_empty_name(&self, other: &Self) -> bool {
        fn norm_name(name: Option<&str>) -> Option<&str> {
            name.filter(|s| !s.is_empty())
        }
        self.url == other.url
            && norm_name(self.name.as_deref()) == norm_name(other.name.as_deref())
            && self.remote_timeout == other.remote_timeout
            && self.headers == other.headers
            && self.basic_auth == other.basic_auth
            && self.authorization == other.authorization
            && self.bearer_token == other.bearer_token
            && self.tls_config == other.tls_config
            && self.write_relabel_configs == other.write_relabel_configs
            && self.queue_config == other.queue_config
            && self.protobuf_message == other.protobuf_message
            && self.send_native_histograms == other.send_native_histograms
    }

    fn validate(&self) -> anyhow::Result<()> {
        // Error messages must not leak a `user:password@` from the URL.
        self.validate_inner()
            .map_err(|err| anyhow::anyhow!("remote_write {:?}: {err}", redact_url_str(&self.url)))
    }

    fn validate_inner(&self) -> anyhow::Result<()> {
        let mut seen_headers = std::collections::HashSet::with_capacity(self.headers.len());
        for (name, value) in &self.headers {
            let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|err| anyhow::anyhow!("invalid header name {name:?}: {err}"))?;
            let canonical = header_name.as_str();
            if canonical == "authorization" {
                anyhow::bail!(
                    "the authorization header must be set via the basic_auth, authorization or \
                     bearer_token parameter"
                );
            }
            if RESERVED_REMOTE_WRITE_HEADERS.contains(&canonical) {
                anyhow::bail!("{name} is a reserved header and must not be changed");
            }
            if !seen_headers.insert(header_name) {
                anyhow::bail!("duplicate header {name:?} (header names are case-insensitive)");
            }
            reqwest::header::HeaderValue::from_str(value)
                .map_err(|err| anyhow::anyhow!("invalid value for header {name:?}: {err}"))?;
        }
        validate_url(&self.url)?;
        validate_positive_duration("remote_timeout", self.remote_timeout.as_duration())?;
        validate_http_auth_and_tls(
            self.basic_auth.as_ref(),
            self.authorization.as_ref(),
            self.bearer_token.as_deref(),
            None,
            &self.tls_config,
        )?;
        validate_relabel_rules("write_relabel_configs", &self.write_relabel_configs)?;
        self.queue_config.validate()?;
        Ok(())
    }
}

fn validate_relabel_rules(field: &str, rules: &[RelabelConfig]) -> anyhow::Result<()> {
    for (i, rule) in rules.iter().enumerate() {
        rule.validate()
            .map_err(|err| anyhow::anyhow!("{field}[{i}]: {err}"))?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct QueueConfig {
    pub capacity: usize,
    pub max_shards: usize,
    pub min_shards: usize,
    pub max_samples_per_send: usize,
    pub batch_send_deadline: PromDuration,
    pub min_backoff: PromDuration,
    pub max_backoff: PromDuration,
    /// Retry a request answered with HTTP 429 like a 5xx (honouring
    /// `Retry-After`). Off by default like Prometheus: a 429 then drops the
    /// batch like any other 4xx.
    pub retry_on_http_429: bool,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            capacity: 10_000,
            max_shards: 50,
            min_shards: 1,
            max_samples_per_send: 2_000,
            batch_send_deadline: PromDuration::from_secs(5),
            min_backoff: PromDuration(Duration::from_millis(30)),
            max_backoff: PromDuration::from_secs(5),
            retry_on_http_429: false,
        }
    }
}

impl QueueConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.capacity == 0 {
            anyhow::bail!("queue_config.capacity must be non-zero");
        }
        if self.max_samples_per_send == 0 {
            anyhow::bail!("queue_config.max_samples_per_send must be non-zero");
        }
        if self.min_shards == 0 {
            anyhow::bail!("queue_config.min_shards must be non-zero");
        }
        if self.max_shards == 0 {
            anyhow::bail!("queue_config.max_shards must be non-zero");
        }
        if self.max_shards < self.min_shards {
            anyhow::bail!("queue_config.max_shards must be >= min_shards");
        }
        validate_positive_duration(
            "queue_config.batch_send_deadline",
            self.batch_send_deadline.as_duration(),
        )?;
        validate_positive_duration("queue_config.min_backoff", self.min_backoff.as_duration())?;
        validate_positive_duration("queue_config.max_backoff", self.max_backoff.as_duration())?;
        if self.min_backoff.as_duration() > self.max_backoff.as_duration() {
            anyhow::bail!(
                "queue_config.min_backoff ({:?}) must not exceed max_backoff ({:?})",
                self.min_backoff.as_duration(),
                self.max_backoff.as_duration()
            );
        }
        Ok(())
    }
}

/// Whether `name` is a valid `file_sd_configs` pattern: a `.json`, `.yml` or
/// `.yaml` file, with at most one `*`, in the last path segment. Prometheus'
/// `patFileSDName`.
fn is_file_sd_name(name: &str) -> bool {
    static PATTERN: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"^[^*]*(\*[^/]*)?\.(json|yml|yaml|JSON|YML|YAML)$").expect("valid regex")
    });
    PATTERN.is_match(name)
}

/// Reject zero or absurdly huge durations (> 365 days) that would panic
/// `tokio::time::interval` or overflow `Instant::now() + period`.
fn validate_positive_duration(field: &str, dur: Duration) -> anyhow::Result<()> {
    const MAX_DURATION: Duration = Duration::from_hours(8760);
    if dur.is_zero() {
        anyhow::bail!("{field} must be greater than 0");
    }
    if dur > MAX_DURATION {
        anyhow::bail!("{field} ({dur:?}) exceeds maximum allowed duration of 365d");
    }
    Ok(())
}

fn validate_http_auth_and_tls(
    basic_auth: Option<&BasicAuth>,
    authorization: Option<&Authorization>,
    bearer_token: Option<&str>,
    bearer_token_file: Option<&Path>,
    tls: &TlsConfig,
) -> anyhow::Result<()> {
    validate_basic_auth(basic_auth)?;
    validate_authorization(authorization)?;
    validate_exclusive_auth(basic_auth, authorization, bearer_token, bearer_token_file)?;
    validate_tls_config(tls)
}

fn validate_basic_auth(basic_auth: Option<&BasicAuth>) -> anyhow::Result<()> {
    if let Some(basic_auth) = basic_auth {
        if basic_auth.username.contains(':') {
            anyhow::bail!("basic_auth: username must not contain ':'");
        }
        if basic_auth.password.is_some() && basic_auth.password_file.is_some() {
            anyhow::bail!("basic_auth: password and password_file are mutually exclusive");
        }
    }
    Ok(())
}

fn validate_authorization(authorization: Option<&Authorization>) -> anyhow::Result<()> {
    if let Some(authorization) = authorization {
        if authorization.r#type.to_lowercase() == "basic" {
            anyhow::bail!("authorization: cannot set type to Basic, use basic_auth instead");
        }
        if authorization.r#type.chars().any(char::is_whitespace) {
            anyhow::bail!(
                "authorization: type {:?} must not contain whitespace",
                authorization.r#type
            );
        }
        if authorization.credentials.is_some() && authorization.credentials_file.is_some() {
            anyhow::bail!("authorization: credentials and credentials_file are mutually exclusive");
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddressCheck {
    Strict,
    DeferredToRelabel,
}

fn validate_static_configs(
    static_configs: &[StaticConfig],
    name_validation: NameValidationScheme,
    address_check: AddressCheck,
) -> anyhow::Result<()> {
    for static_config in static_configs {
        for target in &static_config.targets {
            if target.is_empty() {
                anyhow::bail!("static target must not be empty");
            }
            // A target is a `host:port` address; a URL here would be scraped as
            // a nonsensical host. Same check as Prometheus.
            if address_check == AddressCheck::Strict && target.contains('/') {
                anyhow::bail!(
                    "static target {target:?} is not a valid hostname (targets are host:port; set \
                     scheme and metrics_path separately)"
                );
            }
        }
        for name in static_config.labels.keys() {
            if !name_validation.is_valid_label_name(name) {
                anyhow::bail!("static_configs: invalid label name {name:?}");
            }
        }
    }
    Ok(())
}

fn validate_tls_config(tls: &TlsConfig) -> anyhow::Result<()> {
    if tls.cert_file.is_some() || tls.key_file.is_some() {
        anyhow::bail!("tls_config cert_file/key_file (client certificates) are not supported yet");
    }
    Ok(())
}

fn validate_exclusive_auth(
    basic_auth: Option<&BasicAuth>,
    authorization: Option<&Authorization>,
    bearer_token: Option<&str>,
    bearer_token_file: Option<&Path>,
) -> anyhow::Result<()> {
    let set_count = usize::from(basic_auth.is_some())
        + usize::from(authorization.is_some())
        + usize::from(bearer_token.is_some())
        + usize::from(bearer_token_file.is_some());
    if set_count > 1 {
        anyhow::bail!(
            "at most one of basic_auth, authorization, or bearer_token / bearer_token_file may be \
             set"
        );
    }
    Ok(())
}

/// Validate that `url` is a parseable `http://` or `https://` URL with a host.
fn validate_url(url: &str) -> anyhow::Result<()> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        anyhow::bail!("url must start with http:// or https://");
    }
    let parsed = reqwest::Url::parse(url).map_err(|err| anyhow::anyhow!("invalid url: {err}"))?;
    if parsed.host_str().is_none() {
        anyhow::bail!("url is missing a host");
    }
    Ok(())
}

/// Default cap on a decoded scrape body, used when `body_size_limit` is unset.
///
/// Well above any real exposition endpoint (the largest observed corpus body
/// is a few MB) and far below what would exhaust a scraping agent.
const DEFAULT_BODY_SIZE_LIMIT: u64 = 128 * 1024 * 1024;

/// A Prometheus-style byte size, e.g. `100MB`, `64MiB`, `1.5GiB`, `0`.
///
/// Mirrors the `units.Base2Bytes` syntax Prometheus accepts for
/// `body_size_limit`: every unit suffix is a power of 1024, so `1KB` and
/// `1KiB` both mean 1024 bytes; values may be fractional (`1.5MiB`) and
/// components may be concatenated (`1MiB512KiB`, summed). Every component
/// needs a unit (`1048576B`, not `1048576`), except the bare `0`, which means
/// "no limit".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PromSize(u64);

impl PromSize {
    #[must_use]
    pub const fn as_bytes(&self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// Parse a Prometheus size string.
    pub fn parse(input: &str) -> Result<Self, PromSizeError> {
        // The exact token set of Go's `units.ParseBase2Bytes`, which is what
        // Prometheus parses `body_size_limit` with: `B`, the six IEC
        // suffixes, and their `B` spellings — all powers of 1024, no
        // case folding (so `kB` is not a unit).
        const KI: u64 = 1024;
        const UNITS: &[(&str, u64)] = &[
            ("B", 1),
            ("KB", KI),
            ("KiB", KI),
            ("MB", KI.pow(2)),
            ("MiB", KI.pow(2)),
            ("GB", KI.pow(3)),
            ("GiB", KI.pow(3)),
            ("TB", KI.pow(4)),
            ("TiB", KI.pow(4)),
            ("PB", KI.pow(5)),
            ("PiB", KI.pow(5)),
            ("EB", KI.pow(6)),
            ("EiB", KI.pow(6)),
        ];

        let input = input.trim();
        if input.is_empty() {
            return Err(PromSizeError::Empty);
        }
        // `units.ParseUnit` special-cases `0`; any other number needs a
        // unit, so a bare `100` is rejected rather than read as bytes.
        if input == "0" {
            return Ok(Self(0));
        }
        if input.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(PromSizeError::MissingUnit(input.to_owned()));
        }

        // `units.ParseUnit`'s grammar, which is a *sequence* of
        // `<number><unit>` components: `1.5MiB` and `1MiB512KiB` are both
        // valid, and components are summed rather than ordered.
        let mut remaining = input;
        let mut total: u64 = 0;
        while !remaining.is_empty() {
            let whole_len = leading_digits(remaining);
            let (whole, rest) = remaining.split_at(whole_len);
            let (fraction, rest) = match rest.strip_prefix('.') {
                Some(after_point) => after_point.split_at(leading_digits(after_point)),
                None => ("", rest),
            };
            if whole.is_empty() && fraction.is_empty() {
                return Err(PromSizeError::InvalidFormat(input.to_owned()));
            }

            // The unit runs to the next digit or decimal point. Non-ASCII
            // bytes land inside it and simply fail to match a known unit.
            let unit_len = rest
                .bytes()
                .take_while(|byte| !byte.is_ascii_digit() && *byte != b'.')
                .count();
            let (unit, next) = rest.split_at(unit_len);
            let bytes_per_unit = UNITS
                .iter()
                .find(|(known, _)| *known == unit)
                .map(|&(_, bytes)| bytes)
                .ok_or_else(|| PromSizeError::UnknownUnit(input.to_owned()))?;

            let overflow = || PromSizeError::NumberOverflow(input.to_owned());
            let mut component = if whole.is_empty() {
                0
            } else {
                whole
                    .parse::<u64>()
                    .map_err(|_err| overflow())?
                    .checked_mul(bytes_per_unit)
                    .ok_or_else(overflow)?
            };
            if !fraction.is_empty() {
                // Truncating integer maths rather than f64: `units` rounds
                // its float total down too, and this keeps large units exact.
                // Digits past the 19th cannot move a `u64` byte count.
                let digits = &fraction[..fraction.len().min(19)];
                let scale = 10u128.pow(u32::try_from(digits.len()).unwrap_or(u32::MAX));
                let numerator = u128::from(digits.parse::<u64>().map_err(|_err| overflow())?)
                    * u128::from(bytes_per_unit);
                let part = u64::try_from(numerator / scale).map_err(|_err| overflow())?;
                component = component.checked_add(part).ok_or_else(overflow)?;
            }
            total = total.checked_add(component).ok_or_else(overflow)?;
            remaining = next;
        }
        Ok(Self(total))
    }
}

impl std::str::FromStr for PromSize {
    type Err = PromSizeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Length of the leading run of ASCII digits in `input`.
fn leading_digits(input: &str) -> usize {
    input.bytes().take_while(u8::is_ascii_digit).count()
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum PromSizeError {
    #[error("size string must not be empty")]
    Empty,
    #[error("invalid size format: {0:?}")]
    InvalidFormat(String),
    #[error("unknown unit in size: {0:?}")]
    UnknownUnit(String),
    #[error("size {0:?} needs a unit, e.g. B, KiB or MiB (only 0 may be bare)")]
    MissingUnit(String),
    #[error("size number overflow: {0:?}")]
    NumberOverflow(String),
}

impl<'de> Deserialize<'de> for PromSize {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SizeVisitor;

        impl serde::de::Visitor<'_> for SizeVisitor {
            type Value = PromSize;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a byte size such as 100MB, 64MiB or 0")
            }

            // A bare `body_size_limit: 0` arrives as an integer, not a
            // string; any other bare number lacks a unit.
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                if value == 0 {
                    Ok(PromSize(0))
                } else {
                    Err(E::custom(PromSizeError::MissingUnit(value.to_string())))
                }
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                match u64::try_from(value) {
                    Ok(value) => self.visit_u64(value),
                    Err(_err) => Err(E::custom(format!("size must not be negative: {value}"))),
                }
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                PromSize::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(SizeVisitor)
    }
}

/// A Prometheus-style duration, e.g. `15s`, `1h30m`, `5m`, `30ms`, `1d`, `1w`,
/// `1y`, `0`.
///
/// Mirrors the parsing rules of Prometheus's `model.ParseDuration`: one or
/// more `<number><unit>` groups in strictly descending unit order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PromDuration(Duration);

impl PromDuration {
    /// Units in strictly descending order: `(suffix, ms_per_unit,
    /// exact_only_in_display)`. Checked in order so that e.g. `"m"` is not
    /// matched before `"ms"`.
    const UNITS: &[(&str, u64, bool)] = &[
        ("y", 365 * 24 * 60 * 60 * 1000, true),
        ("w", 7 * 24 * 60 * 60 * 1000, true),
        ("d", 24 * 60 * 60 * 1000, false),
        ("h", 60 * 60 * 1000, false),
        ("m", 60 * 1000, false),
        ("s", 1000, false),
        ("ms", 1, false),
    ];

    #[must_use]
    pub const fn as_duration(&self) -> Duration {
        self.0
    }

    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    #[must_use]
    pub const fn from_duration(duration: Duration) -> Self {
        Self(duration)
    }

    /// Parse a Prometheus duration string.
    pub fn parse(input: &str) -> Result<Self, PromDurationError> {
        if input.is_empty() {
            return Err(PromDurationError::Empty);
        }
        if input == "0" {
            return Ok(Self(Duration::ZERO));
        }

        let mut remaining = input;
        let mut last_unit_index: Option<usize> = None;
        let mut total_ms: u128 = 0;

        while !remaining.is_empty() {
            let digits_len = leading_digits(remaining);
            if digits_len == 0 {
                return Err(PromDurationError::InvalidFormat(input.to_owned()));
            }
            let (digits, rest) = remaining.split_at(digits_len);
            let number: u64 = digits
                .parse()
                .map_err(|_err| PromDurationError::NumberOverflow(input.to_owned()))?;

            // Match the longest unit prefix first (needed to distinguish "m"
            // from "ms").
            let unit_match = Self::UNITS
                .iter()
                .enumerate()
                .filter(|(_, (unit, ..))| rest.starts_with(unit))
                .max_by_key(|(_, (unit, ..))| unit.len());

            let Some((unit_index, &(unit, ms_per_unit, _))) = unit_match else {
                return Err(PromDurationError::UnknownUnit(input.to_owned()));
            };

            if let Some(last_index) = last_unit_index
                && unit_index <= last_index
            {
                return Err(PromDurationError::UnitOrder(input.to_owned()));
            }
            last_unit_index = Some(unit_index);

            let contribution = u128::from(number)
                .checked_mul(u128::from(ms_per_unit))
                .ok_or_else(|| PromDurationError::NumberOverflow(input.to_owned()))?;
            total_ms = total_ms
                .checked_add(contribution)
                .ok_or_else(|| PromDurationError::NumberOverflow(input.to_owned()))?;

            remaining = &rest[unit.len()..];
        }

        let total_ms: u64 = total_ms
            .try_into()
            .map_err(|_err| PromDurationError::NumberOverflow(input.to_owned()))?;
        Ok(Self(Duration::from_millis(total_ms)))
    }
}

impl std::str::FromStr for PromDuration {
    type Err = PromDurationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Formats like Prometheus' `model.Duration.String()` (`1m30s`, `500ms`,
/// `0s`, years and weeks only when exact), which is what Prometheus puts
/// into the `__scrape_interval__` / `__scrape_timeout__` target labels.
impl std::fmt::Display for PromDuration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ms = self.0.as_millis();
        if ms == 0 {
            return f.write_str("0s");
        }
        for &(unit, mult, exact) in Self::UNITS {
            let mult = u128::from(mult);
            if exact && !ms.is_multiple_of(mult) {
                continue;
            }
            let value = ms / mult;
            if value > 0 {
                write!(f, "{value}{unit}")?;
                ms -= value * mult;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum PromDurationError {
    #[error("duration string must not be empty")]
    Empty,
    #[error("invalid duration format: {0:?}")]
    InvalidFormat(String),
    #[error("unknown or misplaced unit in duration: {0:?}")]
    UnknownUnit(String),
    #[error("duration units must appear in descending order without repeats: {0:?}")]
    UnitOrder(String),
    #[error("duration number overflow: {0:?}")]
    NumberOverflow(String),
}

impl<'de> Deserialize<'de> for PromDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_server_only_global_fields() {
        let yaml = r"
global:
  scrape_interval: 15s
  evaluation_interval: 15s
  query_log_file: /var/log/queries.log
";
        let config: Config = serde_saphyr::from_str(yaml).expect("must parse");
        assert_eq!(
            config.global.scrape_interval.as_duration(),
            Duration::from_secs(15)
        );
    }

    #[test]
    fn rejects_server_only_sections_with_agent_hint() {
        for section in [
            "rule_files: ['alerts.yml']",
            "alerting: {}",
            "remote_read: []",
        ] {
            let yaml = format!("{section}\nscrape_configs: []\n");
            let config: Config = serde_saphyr::from_str(&yaml).expect("must parse");
            let err = config.validate().expect_err("must be rejected").to_string();
            assert!(
                err.contains("agent mode"),
                "error should mention agent mode: {err}"
            );
        }
    }

    #[test]
    fn yaml_null_scalars_are_zero_values_like_prometheus() {
        let yaml = r#"
global:
  scrape_interval:
  scrape_native_histograms:
  always_scrape_classic_histograms:
  metric_name_validation_scheme: ""
  metric_name_escaping_scheme: ""
scrape_configs:
  - job_name: nulls
    metrics_path:
    honor_labels:
    honor_timestamps:
    sample_limit:
    body_size_limit:
    native_histogram_bucket_limit:
    metric_name_validation_scheme: ""
    metric_name_escaping_scheme:
"#;
        let config = parse_yaml(yaml).expect("must load");
        assert_eq!(config.global.scrape_interval, PromDuration::from_secs(60));
        assert!(!config.global.scrape_native_histograms);
        assert!(!config.global.always_scrape_classic_histograms);
        assert_eq!(config.global.metric_name_validation_scheme, None);
        assert_eq!(config.global.metric_name_escaping_scheme, None);
        let job = &config.scrape_configs[0];
        assert_eq!(job.metrics_path, "");
        assert!(!job.honor_labels);
        assert!(
            !job.honor_timestamps,
            "null is false, not the `true` default"
        );
        assert_eq!(job.sample_limit, 0);
        assert_eq!(job.body_size_limit.as_bytes(), 0);
        assert_eq!(job.native_histogram_bucket_limit, 0);
        assert_eq!(job.metric_name_validation_scheme, None);
        assert_eq!(job.metric_name_escaping_scheme, None);

        let err = parse_yaml("scrape_configs:\n  - job_name: a\n    scheme:\n")
            .expect_err("empty scheme");
        assert!(err.to_string().contains("scheme"), "{err}");
        let err = parse_yaml(
            "scrape_configs:\n  - job_name: a\n    metric_name_validation_scheme: ascii\n",
        )
        .expect_err("unknown scheme");
        assert!(err.to_string().contains("ascii"), "{err}");
    }

    #[test]
    fn relabel_rules_get_their_scope_name_validation() {
        let yaml = r"
global:
  metric_name_validation_scheme: legacy
scrape_configs:
  - job_name: legacy_job
    relabel_configs:
      - target_label: t
        replacement: x
    metric_relabel_configs:
      - target_label: t
        replacement: x
  - job_name: utf8_job
    metric_name_validation_scheme: utf8
    metric_relabel_configs:
      - target_label: t.x
        replacement: x
remote_write:
  - url: http://rw/api/v1/write
    write_relabel_configs:
      - target_label: t
        replacement: x
";
        let config = parse_yaml(yaml).expect("must load");
        let [legacy_job, utf8_job] = config.scrape_configs.as_slice() else {
            panic!("two jobs");
        };
        assert_eq!(
            legacy_job.relabel_configs[0].name_validation,
            NameValidationScheme::Legacy
        );
        assert_eq!(
            legacy_job.metric_relabel_configs[0].name_validation,
            NameValidationScheme::Legacy
        );
        assert_eq!(
            utf8_job.metric_relabel_configs[0].name_validation,
            NameValidationScheme::Utf8
        );
        assert_eq!(
            config.remote_write[0].write_relabel_configs[0].name_validation,
            NameValidationScheme::Legacy
        );

        // The same UTF-8 target under the legacy scheme fails to load.
        let err = parse_yaml(
            r"
global:
  metric_name_validation_scheme: legacy
scrape_configs:
  - job_name: j
    metric_relabel_configs:
      - target_label: t.x
        replacement: x
",
        )
        .expect_err("must be rejected")
        .to_string();
        assert!(err.contains("invalid 'target_label'"), "{err}");
    }

    #[test]
    fn external_labels_follow_the_name_validation_scheme() {
        parse_yaml("global:\n  external_labels:\n    cluster.name: a\n")
            .expect("utf8 label name accepted by default");
        let err = parse_yaml(
            "global:\n  metric_name_validation_scheme: legacy\n  external_labels:\n    \
             cluster.name: a\n",
        )
        .expect_err("legacy rejects it")
        .to_string();
        assert!(err.contains("invalid label name"), "{err}");
    }

    #[test]
    fn parses_body_size_limit() {
        for (input, want) in [
            ("0", 0),
            ("1024B", 1024),
            ("100MB", 100 * 1024 * 1024),
            ("64MiB", 64 * 1024 * 1024),
            ("1GB", 1024 * 1024 * 1024),
            ("512B", 512),
            ("2TiB", 2 * 1024_u64.pow(4)),
            ("3PB", 3 * 1024_u64.pow(5)),
            ("3PiB", 3 * 1024_u64.pow(5)),
            ("1EB", 1024_u64.pow(6)),
            ("1EiB", 1024_u64.pow(6)),
        ] {
            let yaml = format!("job_name: j\nbody_size_limit: {input}\n");
            let config: ScrapeConfig = serde_saphyr::from_str(&yaml).expect("must parse");
            assert_eq!(config.body_size_limit.as_bytes(), want, "input {input:?}");
        }
        // `units.ParseBase2Bytes` does not case-fold, so the lowercase
        // spellings are not units; `20EB` overflows u64.
        for input in ["MB", "1kB", "1kiB", "1mb", "20EB", "-1", "10 20"] {
            let yaml = format!("job_name: j\nbody_size_limit: \"{input}\"\n");
            serde_saphyr::from_str::<ScrapeConfig>(&yaml)
                .expect_err(&format!("{input:?} must be rejected"));
        }
    }

    #[test]
    fn body_size_limit_requires_a_unit_except_zero() {
        // Prometheus rejects `body_size_limit: 100` ("unknown unit"), both as
        // a YAML integer and as a string; only `0` may be bare.
        for yaml in [
            "job_name: j\nbody_size_limit: 100\n",
            "job_name: j\nbody_size_limit: \"100\"\n",
            "job_name: j\nbody_size_limit: 1048576\n",
        ] {
            let err = serde_saphyr::from_str::<ScrapeConfig>(yaml)
                .expect_err(&format!("{yaml:?} must be rejected"))
                .to_string();
            assert!(err.contains("needs a unit"), "{err}");
        }
        for yaml in [
            "job_name: j\nbody_size_limit: 0\n",
            "job_name: j\nbody_size_limit: \"0\"\n",
        ] {
            let config: ScrapeConfig = serde_saphyr::from_str(yaml).expect("must parse");
            assert_eq!(config.body_size_limit.as_bytes(), 0);
        }
    }

    #[test]
    fn rejects_identical_remote_write_configs() {
        let err = parse_yaml(
            "remote_write:\n  - url: http://user:secret@r/api/v1/write\n  - url: \
             http://user:secret@r/api/v1/write\n",
        )
        .expect_err("must be rejected")
        .to_string();
        assert!(err.contains("duplicate remote write configs"), "{err}");
        assert!(!err.contains("secret"), "{err}");
        // An empty name is the same as none.
        let err = parse_yaml(
            "remote_write:\n  - url: http://r/api/v1/write\n  - url: http://r/api/v1/write\n    \
             name: ''\n",
        )
        .expect_err("must be rejected")
        .to_string();
        assert!(err.contains("duplicate remote write configs"), "{err}");
        // Same URL, different settings (e.g. one tenant each) is fine.
        parse_yaml(
            "remote_write:\n  - url: http://r/api/v1/write\n    headers: {X-Scope-OrgID: a}\n  \
             - url: http://r/api/v1/write\n    headers: {X-Scope-OrgID: b}\n",
        )
        .expect("distinct configs for one URL are allowed");
    }

    #[test]
    fn rejects_url_as_static_target() {
        let yaml = "scrape_configs:\n  - job_name: j\n    static_configs:\n      - targets: \
                    ['ok:9100', 'http://bad/metrics']\n";
        let err = parse_yaml(yaml).expect_err("must be rejected").to_string();
        assert!(err.contains("not a valid hostname"), "{err}");
        // With relabel_configs the check is left to the final __address__
        // (the blackbox exporter pattern), as in Prometheus.
        parse_yaml(
            "scrape_configs:\n  - job_name: j\n    static_configs:\n      - targets: \
             ['https://example.com/health']\n    relabel_configs:\n      - target_label: \
             __address__\n        replacement: 127.0.0.1:9115\n",
        )
        .expect("URL targets are allowed when relabeling may rewrite them");
        parse_yaml(
            "scrape_configs:\n  - job_name: j\n    static_configs:\n      - targets: ['ok:9100', \
             '[::1]:9100']\n",
        )
        .expect("host:port targets must be accepted");
    }

    #[test]
    fn rejects_reserved_and_authorization_remote_write_headers() {
        for header in [
            "x-prometheus-remote-write-version",
            "Content-Type",
            "User-Agent",
            "Host",
        ] {
            let yaml = format!(
                "remote_write:\n  - url: http://rw/api/v1/write\n    headers:\n      {header}: x\n"
            );
            let err = parse_yaml(&yaml).expect_err("must be rejected").to_string();
            assert!(err.contains("reserved header"), "{header}: {err}");
        }
        let err = parse_yaml(
            "remote_write:\n  - url: http://rw/api/v1/write\n    headers:\n      Authorization: \
             Basic eA==\n",
        )
        .expect_err("must be rejected")
        .to_string();
        assert!(err.contains("authorization header"), "{err}");
        parse_yaml(
            "remote_write:\n  - url: http://rw/api/v1/write\n    headers:\n      X-Scope-OrgID: \
             tenant\n",
        )
        .expect("custom headers must be accepted");
    }

    #[test]
    fn rejects_duplicate_remote_write_names() {
        let err = parse_yaml(
            "remote_write:\n  - url: http://a/w\n    name: q\n  - url: http://b/w\n    name: q\n",
        )
        .expect_err("must be rejected")
        .to_string();
        assert!(err.contains("multiple remote_write configs"), "{err}");
        // Unnamed endpoints never collide.
        parse_yaml("remote_write:\n  - url: http://a/w\n  - url: http://b/w\n")
            .expect("unnamed endpoints must be accepted");
    }

    #[test]
    fn parses_fractional_and_concatenated_sizes() {
        // The `units.ParseUnit` grammar: [0-9]*(\.[0-9]*)?<unit>, repeated.
        for (input, want) in [
            ("1.5MiB", 1024 * 1024 + 512 * 1024),
            ("0.5GiB", 512 * 1024 * 1024),
            (".5MiB", 512 * 1024),
            ("1.MiB", 1024 * 1024),
            ("1MiB512KiB", 1024 * 1024 + 512 * 1024),
            ("1GB512MB1KB", 1024 * 1024 * 1024 + 512 * 1024 * 1024 + 1024),
            // Components are summed, not required to descend.
            ("512KiB1MiB", 1024 * 1024 + 512 * 1024),
            // A fraction that does not divide evenly truncates.
            ("1.1KiB", 1126),
        ] {
            assert_eq!(
                PromSize::parse(input).expect("must parse").as_bytes(),
                want,
                "input {input:?}"
            );
        }
        // A component without a unit is not part of the grammar.
        for input in ["1MiB512", ".MiB", "1.5", "1.5.5MiB"] {
            PromSize::parse(input).expect_err(&format!("{input:?} must be rejected"));
        }
    }

    #[test]
    fn body_size_limit_defaults_to_a_cap() {
        let config: ScrapeConfig = serde_saphyr::from_str("job_name: j\n").expect("must parse");
        assert_eq!(
            config.body_size_limit.as_bytes(),
            DEFAULT_BODY_SIZE_LIMIT,
            "an unset body_size_limit must still bound the response"
        );
    }

    #[test]
    fn expands_env_var_references() {
        // PATH is set in every test environment; unset and malformed
        // references must survive untouched.
        let path = std::env::var("PATH").expect("PATH is always set");
        let raw = "a $(PATH) b $(DEFINITELY_UNSET_VAR_XYZ) $(1bad) $PATH ${PATH}";
        assert_eq!(
            expand_env_vars(raw),
            format!("a {path} b $(DEFINITELY_UNSET_VAR_XYZ) $(1bad) $PATH ${{PATH}}")
        );
    }

    #[test]
    fn parses_kubernetes_sd_configs() {
        let yaml = r"
job_name: kube
kubernetes_sd_configs:
  - role: endpointslice
    namespaces:
      names:
        - monitoring
        - default
  - role: pod
    attach_metadata:
      node: true
";
        let config: ScrapeConfig = serde_saphyr::from_str(yaml).expect("must parse");
        config
            .validate(&GlobalConfig::default())
            .expect("must validate");
        assert_eq!(config.kubernetes_sd_configs.len(), 2);
        assert_eq!(
            config.kubernetes_sd_configs[0].role,
            KubernetesRole::Endpointslice
        );
        assert_eq!(
            config.kubernetes_sd_configs[0].namespaces.names,
            vec!["monitoring", "default"]
        );
        assert!(config.kubernetes_sd_configs[1].attach_metadata.node);
    }

    #[test]
    fn file_sd_patterns_must_name_json_or_yaml_files() {
        for valid in [
            "/etc/sd/*.json",
            "targets.yml",
            "/etc/sd/a*b.YAML",
            "/x/y.yaml",
        ] {
            assert!(is_file_sd_name(valid), "{valid:?} must be accepted");
        }
        for invalid in [
            "/etc/sd/*",
            "targets.txt",
            "/etc/*/x.json",
            "/etc/sd/**.json.bak",
        ] {
            assert!(!is_file_sd_name(invalid), "{invalid:?} must be rejected");
        }
        let yaml = "
job_name: files
file_sd_configs:
  - files: ['/etc/sd/*']
";
        let config: ScrapeConfig = serde_saphyr::from_str(yaml).expect("must parse");
        let err = config
            .validate(&GlobalConfig::default())
            .expect_err("must fail")
            .to_string();
        assert!(
            err.contains("not valid for file discovery"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn kubernetes_sd_configs_require_a_role() {
        let yaml = "
job_name: kube
kubernetes_sd_configs:
  - namespaces:
      names: [default]
";
        let err = serde_saphyr::from_str::<ScrapeConfig>(yaml)
            .expect_err("a missing role must be rejected")
            .to_string();
        assert!(err.contains("role"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_unsupported_kubernetes_roles() {
        let yaml = "
job_name: kube
kubernetes_sd_configs:
  - role: ingress
";
        let config: ScrapeConfig = serde_saphyr::from_str(yaml).expect("must parse");
        let err = config
            .validate(&GlobalConfig::default())
            .expect_err("must fail")
            .to_string();
        assert!(err.contains("not supported yet"), "unexpected error: {err}");
    }

    #[test]
    fn parses_realistic_agent_config() {
        let yaml = r#"
global:
  scrape_interval: 30s
  scrape_timeout: 15s
  external_labels:
    region: eu-central
    cluster: prod-1

scrape_configs:
  - job_name: node
    metrics_path: /metrics
    scheme: http
    params:
      collect[]: ["cpu", "meminfo"]
    basic_auth:
      username: scraper
      password: hunter2
    static_configs:
      - targets: ["10.0.0.1:9100", "10.0.0.2:9100"]
        labels:
          env: prod
    file_sd_configs:
      - files: ["/etc/prometheus/sd/*.json"]
        refresh_interval: 1m
    relabel_configs:
      - source_labels: [__address__]
        target_label: instance
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: "go_.*"
        action: drop

remote_write:
  - url: "https://remote.example.com/api/v1/write"
    name: primary
    headers:
      X-Scope-OrgID: tenant-a
    queue_config:
      capacity: 20000
      max_samples_per_send: 5000
    write_relabel_configs:
      - source_labels: [__name__]
        regex: "expensive_.*"
        action: drop
"#;
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        config.validate().unwrap();

        assert_eq!(config.global.scrape_interval, PromDuration::from_secs(30));
        assert_eq!(config.global.scrape_timeout, PromDuration::from_secs(15));
        assert_eq!(
            config
                .global
                .external_labels
                .get("region")
                .map(String::as_str),
            Some("eu-central")
        );
        assert_eq!(
            config
                .global
                .external_labels
                .get("cluster")
                .map(String::as_str),
            Some("prod-1")
        );

        assert_eq!(config.scrape_configs.len(), 1);
        let scrape = &config.scrape_configs[0];
        assert_eq!(scrape.job_name, "node");
        assert_eq!(scrape.metrics_path, "/metrics");
        assert_eq!(scrape.scheme, "http");
        assert_eq!(
            scrape.params.get("collect[]"),
            Some(&vec!["cpu".to_owned(), "meminfo".to_owned()])
        );
        assert!(!scrape.honor_labels);
        assert!(scrape.honor_timestamps);

        let basic_auth = scrape.basic_auth.as_ref().unwrap();
        assert_eq!(basic_auth.username, "scraper");
        assert_eq!(basic_auth.password.as_deref(), Some("hunter2"));
        assert!(basic_auth.password_file.is_none());

        assert_eq!(scrape.static_configs.len(), 1);
        assert_eq!(
            scrape.static_configs[0].targets,
            vec!["10.0.0.1:9100".to_owned(), "10.0.0.2:9100".to_owned()]
        );
        assert_eq!(
            scrape.static_configs[0]
                .labels
                .get("env")
                .map(String::as_str),
            Some("prod")
        );

        assert_eq!(scrape.file_sd_configs.len(), 1);
        assert_eq!(
            scrape.file_sd_configs[0].files,
            vec!["/etc/prometheus/sd/*.json".to_owned()]
        );
        assert_eq!(
            scrape.file_sd_configs[0].refresh_interval,
            PromDuration::from_secs(60)
        );

        assert_eq!(scrape.relabel_configs.len(), 1);
        assert_eq!(scrape.relabel_configs[0].target_label, "instance");

        assert_eq!(scrape.metric_relabel_configs.len(), 1);
        assert_eq!(scrape.metric_relabel_configs[0].regex.source, "go_.*");

        assert_eq!(config.remote_write.len(), 1);
        let remote_write = &config.remote_write[0];
        assert_eq!(remote_write.url, "https://remote.example.com/api/v1/write");
        assert_eq!(remote_write.name.as_deref(), Some("primary"));
        assert_eq!(
            remote_write
                .headers
                .get("X-Scope-OrgID")
                .map(String::as_str),
            Some("tenant-a")
        );
        assert_eq!(remote_write.queue_config.capacity, 20_000);
        assert_eq!(remote_write.queue_config.max_samples_per_send, 5_000);
        assert_eq!(remote_write.write_relabel_configs.len(), 1);
    }

    #[test]
    fn defaults_applied_when_absent() {
        let yaml = r"
scrape_configs:
  - job_name: minimal
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        config.validate().unwrap();

        assert_eq!(config.global.scrape_interval, PromDuration::from_secs(60));
        assert_eq!(config.global.scrape_timeout, PromDuration::from_secs(10));
        assert!(config.global.external_labels.is_empty());

        let scrape = &config.scrape_configs[0];
        assert_eq!(scrape.metrics_path, "/metrics");
        assert_eq!(scrape.scheme, "http");
        assert!(scrape.params.is_empty());
        assert!(!scrape.honor_labels);
        assert!(scrape.honor_timestamps);
        assert!(scrape.basic_auth.is_none());
        assert!(scrape.authorization.is_none());
        assert!(scrape.bearer_token.is_none());
        assert_eq!(scrape.sample_limit, 0);
        assert_eq!(scrape.static_configs.len(), 0);
        assert_eq!(scrape.file_sd_configs.len(), 0);
        assert_eq!(scrape.relabel_configs, [] as [RelabelConfig; 0]);
        assert_eq!(scrape.metric_relabel_configs, [] as [RelabelConfig; 0]);
        assert!(!scrape.tls_config.insecure_skip_verify);

        assert_eq!(scrape.interval(&config.global), Duration::from_mins(1));
        assert_eq!(scrape.timeout(&config.global), Duration::from_secs(10));

        assert_eq!(config.remote_write, [] as [RemoteWriteConfig; 0]);
    }

    #[test]
    fn per_job_interval_overrides_global() {
        let yaml = r"
global:
  scrape_interval: 60s
  scrape_timeout: 10s
scrape_configs:
  - job_name: fast
    scrape_interval: 5s
    scrape_timeout: 2s
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let scrape = &config.scrape_configs[0];
        assert_eq!(scrape.interval(&config.global), Duration::from_secs(5));
        assert_eq!(scrape.timeout(&config.global), Duration::from_secs(2));
    }

    #[test]
    fn queue_config_defaults() {
        let queue_config = QueueConfig::default();
        assert_eq!(queue_config.capacity, 10_000);
        assert_eq!(queue_config.max_shards, 50);
        assert_eq!(queue_config.min_shards, 1);
        assert_eq!(queue_config.max_samples_per_send, 2_000);
        assert_eq!(queue_config.batch_send_deadline, PromDuration::from_secs(5));
        assert_eq!(
            queue_config.min_backoff.as_duration(),
            Duration::from_millis(30)
        );
        assert_eq!(queue_config.max_backoff, PromDuration::from_secs(5));
        assert!(!queue_config.retry_on_http_429);
    }

    #[test]
    fn queue_config_parses_retry_on_http_429() {
        let config: RemoteWriteConfig = serde_saphyr::from_str(
            "url: http://localhost/write\nqueue_config:\n  retry_on_http_429: true\n",
        )
        .unwrap();
        assert!(config.queue_config.retry_on_http_429);
        let config: RemoteWriteConfig =
            serde_saphyr::from_str("url: http://localhost/write\nqueue_config:\n  capacity: 5\n")
                .unwrap();
        assert!(!config.queue_config.retry_on_http_429);
    }

    #[test]
    fn tls_config_default() {
        let tls_config = TlsConfig::default();
        assert!(!tls_config.insecure_skip_verify);
        assert!(tls_config.ca_file.is_none());
        assert!(tls_config.cert_file.is_none());
        assert!(tls_config.key_file.is_none());
    }

    #[test]
    fn duration_parsing_table() {
        let valid = [
            ("0", Duration::ZERO),
            ("0s", Duration::ZERO),
            ("30ms", Duration::from_millis(30)),
            ("15s", Duration::from_secs(15)),
            ("5m", Duration::from_mins(5)),
            ("1h", Duration::from_hours(1)),
            ("1d", Duration::from_hours(24)),
            ("1w", Duration::from_hours(7 * 24)),
            ("1y", Duration::from_hours(365 * 24)),
            ("1h30m", Duration::from_hours(1) + Duration::from_mins(30)),
            (
                "1h30m15s",
                Duration::from_hours(1) + Duration::from_mins(30) + Duration::from_secs(15),
            ),
            (
                "1d2h3m4s5ms",
                Duration::from_hours(26)
                    + Duration::from_mins(3)
                    + Duration::from_secs(4)
                    + Duration::from_millis(5),
            ),
        ];
        for (input, expected) in valid {
            let parsed = PromDuration::parse(input)
                .unwrap_or_else(|err| panic!("expected {input:?} to parse, got error {err}"));
            assert_eq!(parsed.as_duration(), expected, "input was {input:?}");
        }

        let invalid = [
            "", "5", "s", "5x", "5s5s", "5m5h", "-5s", "5.5s", " 5s", "5s ", "5ms5s",
        ];
        for input in invalid {
            assert!(
                PromDuration::parse(input).is_err(),
                "expected {input:?} to fail to parse"
            );
        }
    }

    #[test]
    fn rejects_duplicate_job_names() {
        let yaml = r#"
scrape_configs:
  - job_name: dup
    static_configs:
      - targets: ["a:9100"]
  - job_name: dup
    static_configs:
      - targets: ["b:9100"]
"#;
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("duplicate job_name"), "{err}");
    }

    #[test]
    fn rejects_empty_job_name() {
        let yaml = r#"
scrape_configs:
  - job_name: ""
"#;
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(
            err.to_string().contains("job_name must not be empty"),
            "{err}"
        );
    }

    #[test]
    fn rejects_bad_scheme() {
        let yaml = r"
scrape_configs:
  - job_name: bad
    scheme: ftp
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("scheme"), "{err}");
    }

    #[test]
    fn rejects_bad_duration_in_yaml() {
        let yaml = r#"
global:
  scrape_interval: "not-a-duration"
"#;
        let result: Result<Config, _> = serde_saphyr::from_str(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_unknown_field() {
        let yaml = r"
scrape_configs:
  - job_name: node
    not_a_real_field: true
";
        let result: Result<Config, _> = serde_saphyr::from_str(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_unknown_top_level_field() {
        let yaml = r"
totally_unknown_section: {}
";
        let result: Result<Config, _> = serde_saphyr::from_str(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_conflicting_basic_auth_password_fields() {
        let yaml = r"
scrape_configs:
  - job_name: node
    basic_auth:
      username: u
      password: p
      password_file: /etc/secret
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn rejects_conflicting_authorization_credentials_fields() {
        let yaml = r"
scrape_configs:
  - job_name: node
    authorization:
      credentials: abc
      credentials_file: /etc/secret
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn rejects_basic_auth_and_bearer_token_together() {
        let yaml = r"
scrape_configs:
  - job_name: node
    basic_auth:
      username: u
      password: p
    bearer_token: xyz
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(
            err.to_string()
                .contains("at most one of basic_auth, authorization, or bearer_token"),
            "{err}"
        );
    }

    #[test]
    fn send_native_histograms_defaults_off() {
        let yaml = r"
remote_write:
  - url: http://100.64.0.1:9009/api/v1/push
    send_native_histograms: true
  - url: http://localhost:9090/write
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        config.validate().unwrap();
        assert!(config.remote_write[0].send_native_histograms);
        assert!(!config.remote_write[1].send_native_histograms);
    }

    #[test]
    fn rejects_bad_remote_write_url() {
        let yaml = r"
remote_write:
  - url: not-a-url
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("http"), "{err}");
    }

    #[test]
    fn rejects_zero_queue_capacity() {
        let yaml = r"
remote_write:
  - url: http://localhost:9090/write
    queue_config:
      capacity: 0
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("capacity"), "{err}");
    }

    #[test]
    fn rejects_zero_max_samples_per_send() {
        let yaml = r"
remote_write:
  - url: http://localhost:9090/write
    queue_config:
      max_samples_per_send: 0
";
        let config: Config = serde_saphyr::from_str(yaml).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("max_samples_per_send"), "{err}");
    }

    #[test]
    fn native_histogram_settings_fall_back_to_global() {
        let yaml = r"
global:
  scrape_native_histograms: true
  always_scrape_classic_histograms: true
scrape_configs:
  - job_name: inherits
  - job_name: overrides
    scrape_native_histograms: false
    always_scrape_classic_histograms: false
    native_histogram_bucket_limit: 160
  - job_name: explicit
    scrape_protocols: [PrometheusText0.0.4, PrometheusProto]
";
        let config: Config = serde_saphyr::from_str(yaml).expect("must parse");
        config.validate().expect("must validate");
        let global = &config.global;
        let [inherits, overrides, explicit] = config.scrape_configs.as_slice() else {
            panic!("three jobs");
        };

        assert!(inherits.native_histograms(global));
        assert!(inherits.classic_histograms(global));
        assert_eq!(
            inherits.protocols(global),
            [
                ScrapeProtocol::PrometheusProto,
                ScrapeProtocol::OpenMetricsText1_0_0,
                ScrapeProtocol::OpenMetricsText0_0_1,
                ScrapeProtocol::PrometheusText1_0_0,
                ScrapeProtocol::PrometheusText0_0_4
            ],
            "native histograms put protobuf first by default"
        );

        assert!(!overrides.native_histograms(global));
        assert!(!overrides.classic_histograms(global));
        assert_eq!(overrides.native_histogram_bucket_limit, 160);
        assert_eq!(
            overrides.protocols(global),
            [
                ScrapeProtocol::OpenMetricsText1_0_0,
                ScrapeProtocol::OpenMetricsText0_0_1,
                ScrapeProtocol::PrometheusText1_0_0,
                ScrapeProtocol::PrometheusText0_0_4
            ]
        );

        assert_eq!(
            explicit.protocols(global),
            [
                ScrapeProtocol::PrometheusText0_0_4,
                ScrapeProtocol::PrometheusProto
            ]
        );
    }

    #[test]
    fn defaults_scrape_text_formats_only() {
        let config: Config =
            serde_saphyr::from_str("scrape_configs:\n  - job_name: a\n").expect("must parse");
        let job = &config.scrape_configs[0];
        assert!(!job.native_histograms(&config.global));
        assert_eq!(
            job.protocols(&config.global),
            [
                ScrapeProtocol::OpenMetricsText1_0_0,
                ScrapeProtocol::OpenMetricsText0_0_1,
                ScrapeProtocol::PrometheusText1_0_0,
                ScrapeProtocol::PrometheusText0_0_4
            ]
        );
    }

    #[test]
    fn rejects_invalid_scrape_protocols() {
        for (yaml, expected) in [
            (
                "scrape_configs:\n  - job_name: a\n    scrape_protocols: []\n",
                "must not be empty",
            ),
            (
                "global:\n  scrape_protocols: [PrometheusProto, PrometheusProto]\n",
                "duplicate",
            ),
        ] {
            let config: Config = serde_saphyr::from_str(yaml).expect("must parse");
            let err = config.validate().expect_err(expected).to_string();
            assert!(err.contains(expected), "{err} vs {expected}");
        }
        assert!(
            serde_saphyr::from_str::<Config>("global:\n  scrape_protocols: [Bogus]\n").is_err()
        );
    }

    #[test]
    fn rejects_zero_durations_unvalidated_relabels_and_conflicting_auth() {
        for (yaml, expected) in [
            (
                "scrape_configs:\n  - job_name: a\n    scrape_interval: 10s\n    scrape_timeout: \
                 20s\n",
                "must not exceed",
            ),
            (
                "global:\n  external_labels:\n    __name__: bad\n",
                "invalid label name",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    bearer_token: x\n    bearer_token_file: \
                 /tmp/tok\n",
                "at most one",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    relabel_configs:\n      - action: \
                 hashmod\n        target_label: t\n",
                "modulus > 0",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    file_sd_configs:\n      - files: \
                 [\"*.yml\"]\n        refresh_interval: 0s\n",
                "greater than 0",
            ),
            (
                "remote_write:\n  - url: http://localhost:9090/write\n    queue_config:\n      \
                 batch_send_deadline: 0s\n",
                "greater than 0",
            ),
            (
                "remote_write:\n  - url: http://localhost:9090/write\n    queue_config:\n      \
                 min_backoff: 10s\n      max_backoff: 5s\n",
                "must not exceed",
            ),
            (
                "remote_write:\n  - url: http://localhost:9090/write\n    \
                 write_relabel_configs:\n      - action: hashmod\n        target_label: t\n",
                "modulus > 0",
            ),
            (
                "global:\n  metric_name_validation_scheme: legacy\n  metric_name_escaping_scheme: \
                 allow-utf-8\n",
                "allow-utf-8 requires",
            ),
            (
                "global:\n  metric_name_validation_scheme: legacy\n  metric_name_escaping_scheme: \
                 allow-utf-8\nscrape_configs:\n  - job_name: a\n    \
                 metric_name_validation_scheme: utf8\n",
                "allow-utf-8 requires",
            ),
        ] {
            let config: Config = serde_saphyr::from_str(yaml).expect("must parse");
            let err = config.validate().expect_err(expected).to_string();
            assert!(err.contains(expected), "{err} vs {expected} for {yaml}");
        }

        // Inherited global.scrape_timeout (default 10s) clamps to a shorter job
        // scrape_interval so effective timeout never exceeds interval, while an
        // explicit shorter timeout is preserved.
        let yaml = r"
global:
  scrape_interval: 15s
  scrape_timeout: 10s
scrape_configs:
  - job_name: inherited_clamped
    scrape_interval: 3s
  - job_name: explicit_shorter
    scrape_interval: 5s
    scrape_timeout: 2s
";
        let config: Config = serde_saphyr::from_str(yaml).expect("must parse");
        config.validate().expect("must validate");
        assert_eq!(
            config.scrape_configs[0].timeout(&config.global),
            Duration::from_secs(3)
        );
        assert_eq!(
            config.scrape_configs[1].timeout(&config.global),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn validates_global_timeout_auth_tls_static_and_accepts_null_sections() {
        for (yaml, expected) in [
            (
                "global:\n  scrape_interval: 5s\n  scrape_timeout: 20s\n",
                "must not exceed",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    authorization:\n      type: Basic\n      \
                 credentials: user:pass\n",
                "cannot set type to Basic",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    authorization:\n      type: \"Bad \
                 Scheme\"\n      credentials: tok\n",
                "must not contain whitespace",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    tls_config:\n      cert_file: /tmp/c.pem\n",
                "not supported yet",
            ),
            (
                "remote_write:\n  - url: http://localhost:9090/write\n    tls_config:\n      \
                 key_file: /tmp/k.pem\n",
                "not supported yet",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    static_configs:\n      - targets: [\"\"]\n",
                "must not be empty",
            ),
            (
                "global:\n  metric_name_validation_scheme: legacy\nscrape_configs:\n  - job_name: \
                 a\n    static_configs:\n      - targets: [\"localhost:9100\"]\n        \
                 labels:\n          \"bad.label\": x\n",
                "invalid label name",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    static_configs:\n      - targets: \
                 [\"localhost:9100\"]\n        labels:\n          \"\": broken\n",
                "invalid label name",
            ),
            (
                "scrape_configs:\n  - job_name: a\n    basic_auth:\n      username: \"a:b\"\n      \
                 password: p\n",
                "must not contain ':'",
            ),
            (
                "remote_write:\n  - url: http://localhost:9090/write\n    headers:\n      \
                 X-Scope-OrgID: a\n      x-scope-orgid: b\n",
                "duplicate header",
            ),
        ] {
            let config: Config = serde_saphyr::from_str(yaml).expect("must parse");
            let err = config.validate().expect_err(expected).to_string();
            assert!(err.contains(expected), "{err} vs {expected} for {yaml}");
        }

        // Empty YAML sections (null) default cleanly, omitted global
        // scrape_timeout clamps to scrape_interval, and `$$(VAR)` escapes.
        let yaml = r#"
global:
  scrape_interval: 2s
  external_labels:
scrape_configs:
  - job_name: node
    tls_config:
    params:
    relabel_configs:
    metric_relabel_configs:
    static_configs:
      - targets: ["localhost:9100"]
        labels:
remote_write:
"#;
        let config = parse_yaml(yaml).expect("null sections must parse");
        assert_eq!(
            config.global.scrape_timeout.as_duration(),
            Duration::from_secs(2)
        );
        assert!(config.global.external_labels.is_empty());
        assert_eq!(config.scrape_configs.len(), 1);
        assert_eq!(config.remote_write, [] as [RemoteWriteConfig; 0]);
        assert_eq!(
            expand_env_vars("literal $$(HOME) stay"),
            "literal $(HOME) stay"
        );
        assert_eq!(
            expand_env_vars("literal $$$$(HOME) stay"),
            "literal $$(HOME) stay"
        );
        let expected_triple = format!(
            "${}",
            std::env::var("HOME").unwrap_or_else(|_| "$(HOME)".to_owned())
        );
        assert_eq!(expand_env_vars("$$$(HOME)"), expected_triple);
    }

    #[test]
    fn external_label_values_expand_like_go_os_expand() {
        let lookup = |var: &str| (var == "TEST").then(|| "TestValue".to_owned());
        let cases = [
            ("foo", "foo"),
            ("${TEST}", "TestValue"),
            ("foo${TEST}bar", "fooTestValuebar"),
            ("foo$${TEST}", "foo${TEST}"),
            ("foo$$bar", "foo$bar"),
            ("$TEST.x", "TestValue.x"),
            ("$UNSET", ""),
            ("a$", "a$"),
            ("a$-b", "ab"),
            ("a$ b", "a$ b"),
            ("a${}b", "ab"),
            ("a${TEST", "aTEST"),
        ];
        for (raw, expected) in cases {
            assert_eq!(
                expand_external_label_value(raw, lookup),
                expected,
                "expanding {raw:?}"
            );
        }
    }

    #[test]
    fn empty_external_labels_are_dropped_and_zero_durations_default() {
        let config = parse_yaml(
            "global:\n  scrape_interval: 0s\n  scrape_timeout: 0s\n  external_labels:\n    env: \
             \"\"\n    cluster: a\nscrape_configs:\n  - job_name: j\n    scrape_interval: 0s\n    \
             scrape_timeout: 0s\n",
        )
        .expect("zero durations and empty external labels load like Prometheus");
        assert_eq!(
            config.global.scrape_interval.as_duration(),
            Duration::from_secs(60)
        );
        assert_eq!(
            config.global.scrape_timeout.as_duration(),
            Duration::from_secs(10)
        );
        assert_eq!(
            config.global.external_labels.keys().collect::<Vec<_>>(),
            ["cluster"]
        );
        let job = &config.scrape_configs[0];
        assert_eq!(job.interval(&config.global), Duration::from_secs(60));
        assert_eq!(job.timeout(&config.global), Duration::from_secs(10));
    }

    #[test]
    fn relative_paths_resolve_against_the_config_directory() {
        let mut config = parse_yaml(
            r"
scrape_configs:
  - job_name: j
    bearer_token_file: secrets/token
    tls_config:
      ca_file: /abs/ca.pem
    file_sd_configs:
      - files: ['targets/*.json', '/abs/*.yml']
remote_write:
  - url: http://rw/
    basic_auth:
      username: u
      password_file: rw-pass
",
        )
        .expect("valid config");
        let mut bracketed = config.clone();
        bracketed.resolve_paths(Path::new("/tmp/agent[prod]"));
        assert_eq!(
            bracketed.scrape_configs[0].file_sd_configs[0].files[0],
            "/tmp/agent[[]prod[]]/targets/*.json"
        );
        config.resolve_paths(Path::new("/etc/prometheus"));
        let job = &config.scrape_configs[0];
        assert_eq!(
            job.bearer_token_file.as_deref(),
            Some(Path::new("/etc/prometheus/secrets/token"))
        );
        assert_eq!(
            job.tls_config.ca_file.as_deref(),
            Some(Path::new("/abs/ca.pem"))
        );
        assert_eq!(
            job.file_sd_configs[0].files,
            ["/etc/prometheus/targets/*.json", "/abs/*.yml"]
        );
        assert_eq!(
            config.remote_write[0]
                .basic_auth
                .as_ref()
                .and_then(|auth| auth.password_file.as_deref()),
            Some(Path::new("/etc/prometheus/rw-pass"))
        );
    }

    #[test]
    fn remote_write_urls_are_redacted_in_errors() {
        assert_eq!(
            redact_url_str("https://user:s3cret@mimir/api/v1/write"),
            "https://user:xxxxx@mimir/api/v1/write"
        );
        assert_eq!(
            redact_url_str("https://mimir/api/v1/write"),
            "https://mimir/api/v1/write"
        );
        let err = parse_yaml(
            "remote_write:\n  - url: https://user:s3cret@mimir/api/v1/write\n    remote_timeout: \
             0s\n",
        )
        .expect_err("zero remote_timeout is invalid")
        .to_string();
        assert!(!err.contains("s3cret"), "{err}");
    }

    #[test]
    fn empty_auth_and_tls_fields_are_treated_as_unset() {
        let cfg = parse_yaml(
            r#"
scrape_configs:
  - job_name: app
    bearer_token: ""
    bearer_token_file: /var/run/secrets/token
    tls_config:
      ca_file: ""
      cert_file: ""
      key_file: ""
    static_configs:
      - targets: ["127.0.0.1:9100"]
remote_write:
  - url: https://mimir.example/api/v1/push
    authorization:
      credentials: ""
      credentials_file: /var/run/secrets/cred
"#,
        )
        .expect("empty string path/token fields mean unset");
        let job = &cfg.scrape_configs[0];
        assert!(job.bearer_token.is_none());
        assert_eq!(
            job.bearer_token_file.as_deref(),
            Some(Path::new("/var/run/secrets/token"))
        );
        assert!(job.tls_config.ca_file.is_none());
        assert!(job.tls_config.cert_file.is_none());
        assert!(job.tls_config.key_file.is_none());
        let auth = cfg.remote_write[0].authorization.as_ref().expect("auth");
        assert!(auth.credentials.is_none());
        assert_eq!(
            auth.credentials_file.as_deref(),
            Some(Path::new("/var/run/secrets/cred"))
        );
    }

    #[test]
    fn empty_valued_external_labels_still_validate_names() {
        for bad in [
            "global:\n  external_labels:\n    __name__: \"\"\n",
            "global:\n  metric_name_validation_scheme: legacy\n  external_labels:\n    \
             invalid-name: \"$PROMETHEUS_SCRAPE_RS_UNSET_VAR_FOR_TEST\"\n",
        ] {
            assert!(parse_yaml(bad).is_err(), "expected error for:\n{bad}");
        }
    }
}
