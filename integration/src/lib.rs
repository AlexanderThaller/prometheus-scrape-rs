//! Shared plumbing for the integration tests: reading back what each agent
//! stored in Mimir and `ClickHouse`, and comparing the results.
//!
//! All reads cover the same fixed window ending at [`Env::at_ms`], so every
//! test (and every tenant) looks at the same stretch of time.

use std::{
    collections::{
        BTreeMap,
        HashMap,
    },
    fmt::Write as _,
    sync::{
        Arc,
        Mutex,
        OnceLock,
    },
    time::{
        Duration,
        Instant,
        SystemTime,
        UNIX_EPOCH,
    },
};

use serde_json::Value;

/// The four agents; each writes to the Mimir tenant of the same name.
pub const AGENTS: [&str; 4] = ["rs-rw1", "rs-rw2", "prom-rw1", "prom-rw2"];

/// Pairs compared series by series: each rs agent against the Prometheus
/// agent using the same remote-write protocol, and the two rs agents
/// against each other (which isolates the 1.0 vs 2.0 encoders).
pub const PAIRS: [(&str, &str); 3] = [
    ("rs-rw1", "prom-rw1"),
    ("rs-rw2", "prom-rw2"),
    ("rs-rw1", "rs-rw2"),
];

/// Agents that also write to `ClickHouse`, with their table.
pub const CLICKHOUSE_TABLES: [(&str, &str); 2] = [("rs-rw1", "rs_rw1"), ("prom-rw1", "prom_rw1")];

/// Scrape jobs from `config/scrape.yml`. The rs agents also push their own
/// metrics as `job="prometheus-scrape-rs"`; Prometheus has no equivalent,
/// so that job is never compared.
pub const JOBS: [&str; 8] = [
    "fixtures",
    "node-exporter",
    "kube-state-metrics",
    "apiserver",
    "coredns",
    "mimir",
    "agents",
    "clickhouse",
];

/// Jobs scraped with `scrape_native_histograms: true`.
pub const NATIVE_HISTOGRAM_JOBS: [&str; 2] = ["mimir", "agents"];

pub const SCRAPE_INTERVAL_MS: i64 = 15_000;

/// Length of the compared window.
pub const WINDOW_MS: i64 = 120_000;

/// Two agents scrape the same target at different phases, so a series that
/// appears or vanishes during the window can be seen by one agent a scrape
/// earlier than by the other. A series only counts as missing from B if A
/// has it at least this far inside the window.
pub const SLACK_MS: i64 = 2 * SCRAPE_INTERVAL_MS;

/// `ClickHouse`'s representation of a Prometheus stale marker.
const STALE_NAN_BITS: u64 = 0x7ff0_0000_0000_0002;

pub type Labels = BTreeMap<String, String>;

/// One series' samples inside the window.
#[derive(Debug, Default, Clone)]
pub struct Series {
    pub floats: Vec<(i64, f64)>,
    /// Timestamps of native histogram samples; their contents are not
    /// compared, only that they exist where Prometheus has them.
    pub histograms: Vec<i64>,
}

impl Series {
    #[must_use]
    pub fn is_histogram(&self) -> bool {
        !self.histograms.is_empty()
    }

    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.floats.len() + self.histograms.len()
    }

    fn timestamps(&self) -> impl Iterator<Item = i64> + '_ {
        self.floats
            .iter()
            .map(|(t, _)| *t)
            .chain(self.histograms.iter().copied())
    }

    /// Whether the series has a sample in `(from, to]`.
    #[must_use]
    pub fn has_sample_in(&self, from: i64, to: i64) -> bool {
        self.timestamps().any(|t| t > from && t <= to)
    }

    #[must_use]
    pub fn last_float(&self) -> Option<f64> {
        self.floats.iter().max_by_key(|(t, _)| *t).map(|(_, v)| *v)
    }
}

pub type SeriesSet = BTreeMap<Labels, Series>;

/// Float equality where every NaN equals every other NaN: exposition bodies
/// contain plain NaN values (empty summaries) and both agents store them.
#[must_use]
pub fn same_float(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits() || (a.is_nan() && b.is_nan())
}

#[derive(Debug)]
pub struct Env {
    http: ureq::Agent,
    mimir: String,
    clickhouse: String,
    /// End of the compared window, in Unix milliseconds.
    pub at_ms: i64,
    cache: Mutex<HashMap<(String, String), Arc<SeriesSet>>>,
}

impl Env {
    /// The shared environment. The first caller waits until every agent has
    /// stored `WARMUP` seconds of data for every job (or gives up after ten
    /// more minutes and lets the tests report what is missing).
    pub fn get() -> &'static Env {
        static ENV: OnceLock<Env> = OnceLock::new();
        ENV.get_or_init(|| {
            let http: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(120)))
                .http_status_as_error(false)
                .build()
                .into();
            let mut env = Env {
                http,
                mimir: std::env::var("MIMIR_URL")
                    .unwrap_or_else(|_| "http://127.0.0.1:29009".to_owned()),
                clickhouse: std::env::var("CLICKHOUSE_URL")
                    .unwrap_or_else(|_| "http://127.0.0.1:28123".to_owned()),
                at_ms: 0,
                cache: Mutex::default(),
            };
            env.wait_for_data();
            // Leave remote-write batching (batch_send_deadline: 5s) time to
            // deliver the end of the window before reading it.
            env.at_ms = (now_ms() - 20_000) / 1000 * 1000;
            env
        })
    }

    fn wait_for_data(&self) {
        let warmup: i64 = std::env::var("WARMUP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(180);
        let needed = warmup * 1000 / SCRAPE_INTERVAL_MS - 1;
        let deadline = Instant::now() + Duration::from_secs(warmup.unsigned_abs() + 600);
        let query = format!("min by (job) (count_over_time(up[{warmup}s]))");
        loop {
            let mut missing = Vec::new();
            for agent in AGENTS {
                let have: HashMap<String, f64> = self
                    .mimir_instant(agent, &query, now_ms())
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|(labels, v)| Some((labels.get("job")?.clone(), v)))
                    .collect();
                for job in JOBS {
                    #[expect(clippy::cast_precision_loss, reason = "small sample counts")]
                    if have.get(job).is_none_or(|n| *n < needed as f64) {
                        missing.push(format!("{agent}/{job}"));
                    }
                }
            }
            if missing.is_empty() {
                return;
            }
            if Instant::now() > deadline {
                eprintln!(
                    "warm-up timed out, still short of data: {}",
                    missing.join(", ")
                );
                return;
            }
            eprintln!(
                "waiting for {warmup}s of data from {} agent/job pairs, e.g. {}",
                missing.len(),
                missing[0]
            );
            std::thread::sleep(Duration::from_secs(10));
        }
    }

    /// Instant query; float results only.
    pub fn mimir_instant(
        &self,
        tenant: &str,
        query: &str,
        at_ms: i64,
    ) -> Result<Vec<(Labels, f64)>, String> {
        let data = self.mimir_query(tenant, query, at_ms)?;
        let result = data["result"].as_array().cloned().unwrap_or_default();
        Ok(result
            .iter()
            .filter_map(|r| Some((labels_of(&r["metric"]), parse_float(&r["value"][1])?)))
            .collect())
    }

    /// Every sample of `{selector}` in the window, as one series set.
    /// Cached: several tests read the same tenant and job.
    pub fn mimir_series(&self, tenant: &str, selector: &str) -> Arc<SeriesSet> {
        let key = (tenant.to_owned(), selector.to_owned());
        if let Some(hit) = self.cache.lock().expect("cache lock").get(&key) {
            return Arc::clone(hit);
        }
        let query = format!("{selector}[{WINDOW_MS}ms]");
        let data = self
            .mimir_query(tenant, &query, self.at_ms)
            .unwrap_or_else(|err| panic!("{tenant}: {query}: {err}"));
        let mut set = SeriesSet::new();
        for r in data["result"].as_array().into_iter().flatten() {
            let mut series = Series::default();
            for v in r["values"].as_array().into_iter().flatten() {
                if let (Some(t), Some(value)) = (timestamp_ms(&v[0]), parse_float(&v[1])) {
                    series.floats.push((t, value));
                }
            }
            for h in r["histograms"].as_array().into_iter().flatten() {
                if let Some(t) = timestamp_ms(&h[0]) {
                    series.histograms.push(t);
                }
            }
            set.insert(labels_of(&r["metric"]), series);
        }
        let set = Arc::new(set);
        self.cache
            .lock()
            .expect("cache lock")
            .insert(key, Arc::clone(&set));
        set
    }

    /// The series of one job, for one tenant.
    pub fn job(&self, tenant: &str, job: &str) -> Arc<SeriesSet> {
        self.mimir_series(tenant, &format!("{{job=\"{job}\"}}"))
    }

    fn mimir_query(&self, tenant: &str, query: &str, at_ms: i64) -> Result<Value, String> {
        let url = format!("{}/prometheus/api/v1/query", self.mimir);
        let time = format!("{}.{:03}", at_ms / 1000, at_ms % 1000);
        let mut response = self
            .http
            .get(&url)
            .header("X-Scope-OrgID", tenant)
            .query("query", query)
            .query("time", &time)
            .call()
            .map_err(|e| e.to_string())?;
        let status = response.status();
        let body = response
            .body_mut()
            .with_config()
            .limit(1 << 30)
            .read_to_string()
            .map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("HTTP {status}: {body}"));
        }
        let mut json: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        Ok(json["data"].take())
    }

    /// Float samples a `ClickHouse` `TimeSeries` table holds for the window,
    /// stale markers excluded (Mimir's query API hides them too).
    pub fn clickhouse_series(&self, table: &str) -> SeriesSet {
        let from = self.at_ms - WINDOW_MS;
        let to = self.at_ms;
        // The data table stores samples as arrays per (id, time bucket);
        // unnest them, keep the window, and attach the (deduplicated) tags.
        // Values travel as their bit patterns: ClickHouse's JSON output
        // does not round-trip every f64 exactly.
        let sql = format!(
            "
            SELECT t.name AS name, t.tags AS tags, d.window AS samples
            FROM (
                SELECT id, groupArray((toUnixTimestamp64Milli(s.timestamp), \
             reinterpretAsUInt64(s.value))) AS window
                FROM timeSeriesData(metrics.{table}) ARRAY JOIN samples AS s
                WHERE s.timestamp > fromUnixTimestamp64Milli(toInt64({from}))
                  AND s.timestamp <= fromUnixTimestamp64Milli(toInt64({to}))
                  AND reinterpretAsUInt64(s.value) != {STALE_NAN_BITS}
                GROUP BY id
            ) AS d
            INNER JOIN (
                SELECT id, any(metric_name) AS name, any(tags) AS tags
                FROM timeSeriesTags(metrics.{table})
                GROUP BY id
            ) AS t ON d.id = t.id
            "
        );
        let body = self
            .clickhouse_query(&sql)
            .unwrap_or_else(|err| panic!("clickhouse {table}: {err}"));
        let mut set = SeriesSet::new();
        for line in body.lines().filter(|l| !l.is_empty()) {
            let row: Value = serde_json::from_str(line).expect("JSONEachRow line");
            let mut labels = labels_of(&row["tags"]);
            labels.insert(
                "__name__".to_owned(),
                row["name"].as_str().unwrap_or_default().to_owned(),
            );
            let series: &mut Series = set.entry(labels).or_default();
            for sample in row["samples"].as_array().into_iter().flatten() {
                if let (Some(t), Some(bits)) = (sample[0].as_i64(), sample[1].as_u64()) {
                    series.floats.push((t, f64::from_bits(bits)));
                }
            }
            // Unmerged parts can repeat a sample.
            series.floats.sort_by_key(|(t, _)| *t);
            series.floats.dedup_by_key(|(t, _)| *t);
        }
        set
    }

    pub fn clickhouse_query(&self, sql: &str) -> Result<String, String> {
        let mut response = self
            .http
            .post(&self.clickhouse)
            .header("X-ClickHouse-User", "default")
            .header("X-ClickHouse-Key", "integration")
            .query("default_format", "JSONEachRow")
            .query("output_format_json_quote_64bit_integers", "0")
            .send(sql)
            .map_err(|e| e.to_string())?;
        let status = response.status();
        let body = response
            .body_mut()
            .with_config()
            .limit(1 << 30)
            .read_to_string()
            .map_err(|e| e.to_string())?;
        if status.is_success() {
            Ok(body)
        } else {
            Err(format!("HTTP {status}: {body}"))
        }
    }
}

fn now_ms() -> i64 {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970");
    i64::try_from(since_epoch.as_millis()).expect("timestamp fits i64")
}

fn labels_of(value: &Value) -> Labels {
    value
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
        .collect()
}

/// Prometheus JSON timestamps are float seconds.
fn timestamp_ms(value: &Value) -> Option<i64> {
    #[expect(clippy::cast_possible_truncation, reason = "ms timestamps fit i64")]
    value.as_f64().map(|s| (s * 1000.0).round() as i64)
}

/// Prometheus sends values as strings (`"NaN"`, `"+Inf"`).
fn parse_float(value: &Value) -> Option<f64> {
    if let Some(f) = value.as_f64() {
        return Some(f);
    }
    match value.as_str()? {
        "NaN" => Some(f64::NAN),
        "+Inf" => Some(f64::INFINITY),
        "-Inf" => Some(f64::NEG_INFINITY),
        s => s.parse().ok(),
    }
}

/// Labels in `PromQL` notation, for failure messages.
pub fn show(labels: &Labels) -> String {
    let name = labels.get("__name__").map_or("", String::as_str);
    let rest: Vec<String> = labels
        .iter()
        .filter(|(k, _)| *k != "__name__")
        .map(|(k, v)| format!("{k}={v:?}"))
        .collect();
    format!("{name}{{{}}}", rest.join(", "))
}

/// Series that `a` has well inside the window (see [`SLACK_MS`]) but `b`
/// has nowhere in it.
pub fn missing_from<'a>(env: &Env, a: &'a SeriesSet, b: &SeriesSet) -> Vec<&'a Labels> {
    let from = env.at_ms - WINDOW_MS + SLACK_MS;
    let to = env.at_ms - SLACK_MS;
    a.iter()
        .filter(|(labels, series)| series.has_sample_in(from, to) && !b.contains_key(*labels))
        .map(|(labels, _)| labels)
        .collect()
}

/// Collects failures across jobs and pairs so one test run reports all of
/// them, not only the first.
#[derive(Debug, Default)]
pub struct Report {
    failures: Vec<String>,
}

impl Report {
    /// Records a failure listing the first few of `items`.
    pub fn fail_with<I: IntoIterator<Item = String>>(&mut self, headline: &str, items: I) {
        const SHOWN: usize = 15;
        let items: Vec<String> = items.into_iter().collect();
        if items.is_empty() {
            return;
        }
        let mut message = format!("{headline} ({} total)", items.len());
        for item in items.iter().take(SHOWN) {
            let _ = write!(message, "\n      {item}");
        }
        if items.len() > SHOWN {
            let _ = write!(message, "\n      ... and {} more", items.len() - SHOWN);
        }
        self.failures.push(message);
    }

    pub fn fail(&mut self, message: String) {
        self.failures.push(message);
    }

    pub fn finish(self) {
        assert!(
            self.failures.is_empty(),
            "{} problem(s):\n  - {}",
            self.failures.len(),
            self.failures.join("\n  - ")
        );
    }
}
