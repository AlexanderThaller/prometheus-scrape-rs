//! Self-monitoring: an allocation-free metrics registry, rendered either as
//! a text exposition body (`GET /metrics`) or as wire-ready series pushed
//! through the normal remote-write pipeline.
//!
//! Deliberately dependency-free: the agent's own metrics are a fixed set of
//! counters and gauges, not worth a client-library dependency.

use std::{
    sync::atomic::{
        AtomicU64,
        Ordering,
    },
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use crate::model::{
    Label,
    METRIC_NAME_LABEL,
    Sample,
    TimeSeries,
    sort_labels,
};

/// Current Unix timestamp in milliseconds.
#[must_use]
pub fn unix_timestamp_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

const BUILD_INFO_NAME: &str = "prometheus_scrape_rs_build_info";
const BUILD_INFO_HELP: &str = "Build information.";

/// Global registry; incremented from the scrape and remote-write paths.
pub static METRICS: Metrics = Metrics::new();

#[derive(Debug)]
pub struct Metrics {
    /// Scrapes attempted, including failed ones.
    pub(crate) scrapes_total: Value,
    /// Scrapes that failed (fetch, parse or `sample_limit`).
    pub(crate) scrape_failures_total: Value,
    /// Samples parsed from scrape bodies (before metric relabeling).
    pub(crate) samples_scraped_total: Value,
    /// Staleness markers emitted.
    pub(crate) staleness_markers_total: Value,
    /// Series currently tracked for staleness (gauge).
    pub(crate) tracked_series: Value,
    /// Remote-write batches accepted by an endpoint.
    pub(crate) remote_write_batches_total: Value,
    /// Compressed bytes accepted by remote-write endpoints.
    pub(crate) remote_write_sent_bytes_total: Value,
    /// Send attempts that will be retried (5xx/429/transport).
    pub(crate) remote_write_retries_total: Value,
    /// Batches dropped after an unrecoverable (4xx) response.
    pub(crate) remote_write_failed_batches_total: Value,
    /// Series dropped because an endpoint queue was full.
    pub(crate) remote_write_dropped_series_total: Value,
    /// Unix time the process started, set once at startup.
    start_time_seconds: Value,
}

/// A metric value backed by one atomic; counter or gauge is a matter of the
/// exposition TYPE line.
#[derive(Debug)]
pub(crate) struct Value(AtomicU64);

impl Value {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(crate) fn add(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::Relaxed);
    }

    pub(crate) fn sub(&self, delta: u64) {
        self.0.fetch_sub(delta, Ordering::Relaxed);
    }

    pub(crate) fn inc(&self) {
        self.add(1);
    }

    pub(crate) fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Counter,
    Gauge,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
        }
    }
}

struct MetricEntry {
    name: &'static str,
    help: &'static str,
    kind: Kind,
    value: f64,
}

impl MetricEntry {
    const fn new(name: &'static str, help: &'static str, kind: Kind, value: f64) -> Self {
        Self {
            name,
            help,
            kind,
            value,
        }
    }
}

impl Metrics {
    const fn new() -> Self {
        Self {
            scrapes_total: Value::new(),
            scrape_failures_total: Value::new(),
            samples_scraped_total: Value::new(),
            staleness_markers_total: Value::new(),
            tracked_series: Value::new(),
            remote_write_batches_total: Value::new(),
            remote_write_sent_bytes_total: Value::new(),
            remote_write_retries_total: Value::new(),
            remote_write_failed_batches_total: Value::new(),
            remote_write_dropped_series_total: Value::new(),
            start_time_seconds: Value::new(),
        }
    }

    /// Record the process start time; call once at startup.
    pub fn mark_started(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.start_time_seconds.set(now);
    }

    fn snapshot(&self) -> Vec<MetricEntry> {
        let process = ProcessStats::read();
        #[expect(clippy::cast_precision_loss, reason = "counters stay far below 2^52")]
        let mut values = vec![
            MetricEntry::new(
                "prometheus_scrape_rs_scrapes_total",
                "Scrapes attempted, including failures.",
                Kind::Counter,
                self.scrapes_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_scrape_failures_total",
                "Scrapes that failed (fetch, parse or sample_limit).",
                Kind::Counter,
                self.scrape_failures_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_samples_scraped_total",
                "Samples parsed from scrape bodies.",
                Kind::Counter,
                self.samples_scraped_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_staleness_markers_total",
                "Staleness markers emitted.",
                Kind::Counter,
                self.staleness_markers_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_tracked_series",
                "Series currently tracked for staleness.",
                Kind::Gauge,
                self.tracked_series.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_remote_write_batches_total",
                "Remote-write batches accepted by an endpoint.",
                Kind::Counter,
                self.remote_write_batches_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_remote_write_sent_bytes_total",
                "Compressed bytes accepted by remote-write endpoints.",
                Kind::Counter,
                self.remote_write_sent_bytes_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_remote_write_retries_total",
                "Remote-write attempts that will be retried.",
                Kind::Counter,
                self.remote_write_retries_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_remote_write_failed_batches_total",
                "Batches dropped after an unrecoverable response.",
                Kind::Counter,
                self.remote_write_failed_batches_total.get() as f64,
            ),
            MetricEntry::new(
                "prometheus_scrape_rs_remote_write_dropped_series_total",
                "Series dropped because an endpoint queue was full.",
                Kind::Counter,
                self.remote_write_dropped_series_total.get() as f64,
            ),
            MetricEntry::new(
                "process_start_time_seconds",
                "Unix time the process started.",
                Kind::Gauge,
                self.start_time_seconds.get() as f64,
            ),
        ];
        if let Some(process) = process {
            values.push(MetricEntry::new(
                "process_cpu_seconds_total",
                "Total user and system CPU time.",
                Kind::Counter,
                process.cpu_seconds,
            ));
            values.push(MetricEntry::new(
                "process_resident_memory_bytes",
                "Resident set size.",
                Kind::Gauge,
                process.resident_bytes,
            ));
        }
        values
    }

    /// Render the registry as a text exposition body for `GET /metrics`.
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut body = String::with_capacity(2048);
        for entry in self.snapshot() {
            let _ = writeln!(body, "# HELP {} {}", entry.name, entry.help);
            let _ = writeln!(body, "# TYPE {} {}", entry.name, entry.kind.as_str());
            let _ = writeln!(body, "{} {}", entry.name, entry.value);
        }
        let _ = writeln!(
            body,
            "# HELP {BUILD_INFO_NAME} {BUILD_INFO_HELP}\n# TYPE {BUILD_INFO_NAME} \
             gauge\n{BUILD_INFO_NAME}{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        body
    }

    /// Snapshot as remote-write series carrying `extra_labels`.
    #[must_use]
    pub fn series(&self, extra_labels: &[Label], timestamp: i64) -> Vec<TimeSeries> {
        let mut out: Vec<TimeSeries> = self
            .snapshot()
            .into_iter()
            .map(|entry| (entry.name, Vec::new(), entry.value))
            .chain(std::iter::once((
                BUILD_INFO_NAME,
                vec![Label::new("version", env!("CARGO_PKG_VERSION"))],
                1.0,
            )))
            .map(|(name, mut labels, value)| {
                labels.push(Label::new(METRIC_NAME_LABEL, name));
                for extra in extra_labels {
                    if !labels.iter().any(|existing| existing.name == extra.name) {
                        labels.push(extra.clone());
                    }
                }
                sort_labels(&mut labels);
                TimeSeries {
                    labels,
                    sample: Sample { value, timestamp },
                    identity_hash: 0,
                    histogram: None,
                }
            })
            .collect();
        out.sort_by(|a, b| a.labels.cmp(&b.labels));
        out
    }
}

struct ProcessStats {
    cpu_seconds: f64,
    resident_bytes: f64,
}

impl ProcessStats {
    /// Read CPU and RSS from procfs; `None` off-Linux or on parse issues.
    fn read() -> Option<Self> {
        // /proc/self/stat: fields 14/15 are utime/stime in clock ticks
        // (USER_HZ, 100 on Linux for glibc and musl alike). The comm field
        // may contain spaces but is parenthesized: split after ')'.
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let after_comm = stat.rsplit_once(')')?.1;
        let mut fields = after_comm.split_whitespace();
        let utime: f64 = fields.nth(11)?.parse().ok()?;
        let stime: f64 = fields.next()?.parse().ok()?;

        // /proc/self/status reports `VmRSS: <kib> kB`, which is page-size
        // independent (works on 4 KiB, 16 KiB, and 64 KiB Linux kernels).
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let rss_kib: f64 = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|num| num.parse().ok())?;

        Some(Self {
            cpu_seconds: (utime + stime) / 100.0,
            resident_bytes: rss_kib * 1024.0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_exposition_format_that_parses() {
        let metrics = Metrics::new();
        metrics.scrapes_total.inc();
        metrics.tracked_series.set(42);
        let body = metrics.render();
        let series = crate::parser::parse(&body, 1_000, true).expect("must parse");
        assert!(series.iter().any(|s| {
            s.labels[0].value == "prometheus_scrape_rs_tracked_series"
                && (s.sample.value - 42.0).abs() < f64::EPSILON
        }));
        assert!(
            series
                .iter()
                .any(|s| s.labels[0].value == "prometheus_scrape_rs_build_info")
        );
    }

    #[test]
    fn series_deduplicates_version_and_metric_name_in_extra_labels() {
        let series = METRICS.series(
            &[
                Label::new("version", "custom-external"),
                Label::new("__name__", "bogus"),
                Label::new("cluster", "eu"),
            ],
            1_000,
        );
        for ts in &series {
            assert!(
                ts.labels.windows(2).all(|w| w[0].name < w[1].name),
                "duplicate or unsorted labels in {:?}",
                ts.labels
            );
        }
        let build_info = series
            .iter()
            .find(|s| {
                s.labels
                    .iter()
                    .any(|l| l.name == "__name__" && l.value == "prometheus_scrape_rs_build_info")
            })
            .expect("build_info present");
        let version = build_info
            .labels
            .iter()
            .find(|l| l.name == "version")
            .expect("version present");
        assert_eq!(version.value, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn series_snapshot_is_sorted_and_labeled() {
        let extra = [Label::new("job", "self"), Label::new("instance", "here")];
        let series = METRICS.series(&extra, 5_000);
        assert_ne!(series, Vec::<TimeSeries>::new());
        for s in &series {
            assert!(s.labels.windows(2).all(|w| w[0].name < w[1].name));
            assert!(
                s.labels
                    .iter()
                    .any(|l| l.name == "job" && l.value == "self")
            );
            assert_eq!(s.sample.timestamp, 5_000);
        }
    }

    #[test]
    fn process_stats_read_on_linux() {
        let stats = ProcessStats::read().expect("procfs must be readable on linux");
        assert!(stats.resident_bytes > 0.0);
        assert!(stats.cpu_seconds >= 0.0);
    }
}
