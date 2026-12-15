//! Measures the CPU and memory each agent uses while the integration cluster
//! runs, and prints a Markdown table (see integration/README.md).
//!
//! It samples the kubelet's cAdvisor metrics through the API server, so all
//! agents are measured the same way, from their containers' cgroups,
//! whatever each one reports about itself. It also reads each agent's own
//! `/metrics` at the start and end, to show how much work each one did:
//! samples taken in, compressed remote-write bytes sent, and samples or
//! batches lost on the way out.
//!
//! Environment (run.sh sets `KUBECONFIG`):
//!
//! - `DURATION`: seconds to measure for (default 1800)
//! - `WARMUP`: measuring starts once every agent container has run this many
//!   seconds (default 180), so start-up is never part of the numbers
//! - `SAMPLE_INTERVAL`: seconds between samples (default 30; cAdvisor refreshes
//!   its counters only every 10-15s)
//! - `NAMESPACE`: the agents' namespace (default `integration`)
//! - `AGENTS`: comma-separated agent Deployments (default: the integration
//!   suite's four). Names starting with `prom` are Prometheus, the rest rs.
//! - `JSON_OUT`: also append one JSON object per agent to this file, with
//!   `WORKLOAD` (if set) as its `workload` field

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    io::Write as _,
    process::Command,
    thread,
    time::{
        Duration,
        Instant,
        SystemTime,
        UNIX_EPOCH,
    },
};

use prometheus_scrape_rs_integration::AGENTS;

const CONTAINER: &str = "agent";

/// One reading of an agent's container.
#[derive(Debug, Clone, Copy, Default)]
struct Reading {
    cpu_seconds: f64,
    /// Unix seconds.
    start_time: f64,
    working_set: f64,
    rss: f64,
}

impl Reading {
    /// Whether `later` was read from the same container run as `self`, so
    /// their CPU counters can be subtracted.
    #[expect(
        clippy::float_cmp,
        reason = "both start times are parsed from cAdvisor's exact text"
    )]
    fn same_lifetime(&self, later: &Reading) -> bool {
        self.start_time == later.start_time && later.cpu_seconds >= self.cpu_seconds
    }
}

/// An agent's own counters, read from its `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Counters {
    /// Samples appended: scraped samples, the five report series per scrape
    /// and staleness markers.
    samples: f64,
    /// Compressed bytes accepted by remote-write endpoints.
    sent_bytes: f64,
    /// Samples (Prometheus) or batches and series (rs) that never reached the
    /// endpoint.
    errors: f64,
    /// `process_start_time_seconds`: which process the counters came from.
    process_start: Option<f64>,
}

/// [`Counters`] at a point in time.
#[derive(Debug, Clone, Copy)]
struct CounterReading {
    at: Instant,
    counters: Counters,
}

#[derive(Debug, Default)]
struct Samples {
    /// Seconds since the start, with the reading taken then.
    readings: Vec<(f64, Reading)>,
    restarts_seen: bool,
    first_counters: Option<CounterReading>,
    last_counters: Option<CounterReading>,
}

#[derive(Debug)]
struct Setup {
    namespace: String,
    agents: Vec<String>,
}

fn main() {
    let duration = env_secs("DURATION", 1800);
    let interval = env_secs("SAMPLE_INTERVAL", 30);
    let setup = Setup {
        namespace: std::env::var("NAMESPACE").unwrap_or_else(|_| "integration".to_owned()),
        agents: std::env::var("AGENTS").map_or_else(
            |_| AGENTS.iter().map(|a| (*a).to_owned()).collect(),
            |v| {
                v.split(',')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_owned)
                    .collect()
            },
        ),
    };
    let node = node_name();
    wait_for_warmup(&setup, &node, env_secs("WARMUP", 180));
    eprintln!(
        "measuring agent CPU and memory for {}s (a sample every {}s, node {node})",
        duration.as_secs(),
        interval.as_secs()
    );

    let mut samples: BTreeMap<String, Samples> = setup
        .agents
        .iter()
        .map(|a| (a.clone(), Samples::default()))
        .collect();
    let start = Instant::now();
    let mut next = start;
    loop {
        let now = Instant::now();
        let elapsed = now.duration_since(start).as_secs_f64();
        match cadvisor(&node) {
            Ok(body) => {
                let readings = parse_readings(&body, &setup);
                for (agent, s) in &mut samples {
                    let Some(reading) = readings.get(agent) else {
                        continue;
                    };
                    // A restarted or replaced container starts a new CPU
                    // counter, which would make the averages meaningless.
                    if s.readings
                        .last()
                        .is_some_and(|(_, last)| !last.same_lifetime(reading))
                    {
                        s.restarts_seen = true;
                    }
                    s.readings.push((elapsed, *reading));
                    if s.first_counters.is_none() {
                        s.first_counters = read_counters(&setup, agent);
                    }
                }
            }
            Err(e) => eprintln!("cAdvisor scrape failed: {e}"),
        }
        if now.duration_since(start) >= duration {
            break;
        }
        next += interval;
        if let Some(wait) = next.checked_duration_since(Instant::now()) {
            thread::sleep(wait);
        }
    }
    for (agent, s) in &mut samples {
        if !s.readings.is_empty() {
            s.last_counters = read_counters(&setup, agent);
        }
    }

    let rows: Vec<Row> = setup
        .agents
        .iter()
        .map(|a| Row::new(a, &samples[a]))
        .collect();
    print!("{}", table(&rows));
    if let Ok(path) = std::env::var("JSON_OUT") {
        let workload = std::env::var("WORKLOAD").ok();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("opening {path}: {e}"));
        for row in &rows {
            writeln!(file, "{}", row.json(workload.as_deref()))
                .unwrap_or_else(|e| panic!("writing {path}: {e}"));
        }
    }
}

/// Waits until every agent container has been running for `warmup`.
fn wait_for_warmup(setup: &Setup, node: &str, warmup: Duration) {
    loop {
        let wait = cadvisor(node).map(|body| {
            let readings = parse_readings(&body, setup);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before 1970")
                .as_secs_f64();
            setup
                .agents
                .iter()
                .map(|a| {
                    readings.get(a).map_or(warmup.as_secs_f64(), |r| {
                        warmup.as_secs_f64() - (now - r.start_time)
                    })
                })
                .fold(0.0, f64::max)
        });
        match wait {
            Ok(wait) if wait <= 0.0 => return,
            Ok(wait) => {
                eprintln!(
                    "waiting {wait:.0}s until every agent has run for {}s",
                    warmup.as_secs()
                );
                thread::sleep(Duration::from_secs_f64(wait.min(30.0)));
            }
            Err(e) => {
                eprintln!("cAdvisor scrape failed: {e}");
                thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

fn env_secs(name: &str, default: u64) -> Duration {
    let secs = std::env::var(name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{name} must be a number of seconds, got {v:?}"))
    });
    Duration::from_secs(secs)
}

fn kubectl(args: &[&str]) -> Result<String, String> {
    let out = Command::new("kubectl")
        .args(args)
        .output()
        .map_err(|e| format!("running kubectl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "kubectl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("kubectl output: {e}"))
}

fn node_name() -> String {
    let names = kubectl(&["get", "nodes", "-o", "jsonpath={.items[*].metadata.name}"])
        .unwrap_or_else(|e| panic!("{e}"));
    let mut names = names.split_whitespace();
    let node = names.next().expect("the cluster has no nodes").to_owned();
    assert!(names.next().is_none(), "expected a single-node cluster");
    node
}

fn cadvisor(node: &str) -> Result<String, String> {
    kubectl(&[
        "get",
        "--raw",
        &format!("/api/v1/nodes/{node}/proxy/metrics/cadvisor"),
    ])
}

/// The agent's counters, read through the API server's pod proxy. `None`
/// (with a message) if the pod cannot be read.
fn read_counters(setup: &Setup, agent: &str) -> Option<CounterReading> {
    let ns = &setup.namespace;
    let result = kubectl(&[
        "-n",
        ns,
        "get",
        "pods",
        "-l",
        &format!("app={agent}"),
        "--field-selector=status.phase=Running",
        "-o",
        "jsonpath={.items[*].metadata.name}",
    ])
    .and_then(|pods| {
        let mut pods = pods.split_whitespace();
        match (pods.next(), pods.next()) {
            (Some(pod), None) => Ok(pod.to_owned()),
            _ => Err(format!("expected one running {agent} pod")),
        }
    })
    .and_then(|pod| {
        kubectl(&[
            "get",
            "--raw",
            &format!("/api/v1/namespaces/{ns}/pods/{pod}:9090/proxy/metrics"),
        ])
    });
    match result {
        Ok(body) => Some(CounterReading {
            at: Instant::now(),
            counters: parse_counters(agent, &body),
        }),
        Err(e) => {
            eprintln!("reading {agent}'s metrics failed: {e}");
            None
        }
    }
}

fn is_prometheus(agent: &str) -> bool {
    agent.starts_with("prom")
}

/// Sums the counters that make up [`Counters`] from an agent's `/metrics`.
fn parse_counters(agent: &str, body: &str) -> Counters {
    let mut c = Counters::default();
    for line in body.lines().filter(|l| !l.starts_with('#')) {
        let (name, rest) = match line.find(['{', ' ']) {
            Some(i) if line.as_bytes()[i] == b'{' => match line.rsplit_once('}') {
                Some((_, value)) => (&line[..i], value),
                None => continue,
            },
            Some(i) => (&line[..i], &line[i..]),
            None => continue,
        };
        let Some(Ok(value)) = rest.split_whitespace().next().map(str::parse::<f64>) else {
            continue;
        };
        if name == "process_start_time_seconds" {
            c.process_start = Some(value);
        } else if is_prometheus(agent) {
            match name {
                "prometheus_agent_samples_appended_total" => c.samples += value,
                "prometheus_remote_storage_bytes_total" => c.sent_bytes += value,
                "prometheus_remote_storage_samples_failed_total"
                | "prometheus_remote_storage_samples_dropped_total" => c.errors += value,
                _ => {}
            }
        } else {
            match name {
                "prometheus_scrape_rs_samples_scraped_total"
                | "prometheus_scrape_rs_staleness_markers_total" => c.samples += value,
                // up, scrape_duration_seconds, scrape_samples_scraped,
                // scrape_samples_post_metric_relabeling, scrape_series_added
                "prometheus_scrape_rs_scrapes_total" => c.samples += 5.0 * value,
                "prometheus_scrape_rs_remote_write_sent_bytes_total" => c.sent_bytes += value,
                "prometheus_scrape_rs_remote_write_failed_batches_total"
                | "prometheus_scrape_rs_remote_write_dropped_series_total" => c.errors += value,
                _ => {}
            }
        }
    }
    c
}

/// The agent containers' readings from a cAdvisor body, by agent name.
fn parse_readings(body: &str, setup: &Setup) -> BTreeMap<String, Reading> {
    let mut readings: BTreeMap<String, Reading> = BTreeMap::new();
    for line in body.lines() {
        let Some((name, rest)) = line.split_once('{') else {
            continue;
        };
        let field: fn(&mut Reading) -> &mut f64 = match name {
            "container_cpu_usage_seconds_total" => |r| &mut r.cpu_seconds,
            "container_start_time_seconds" => |r| &mut r.start_time,
            "container_memory_working_set_bytes" => |r| &mut r.working_set,
            "container_memory_rss" => |r| &mut r.rss,
            _ => continue,
        };
        let Some((labels, value)) = rest.rsplit_once('}') else {
            continue;
        };
        let labels = parse_labels(labels);
        if labels.get("namespace") != Some(&setup.namespace)
            || labels.get("container").map(String::as_str) != Some(CONTAINER)
        {
            continue;
        }
        // Pods are named <deployment>-<replicaset hash>-<pod hash>.
        let Some(agent) = labels.get("pod").and_then(|pod| {
            setup.agents.iter().find(|a| {
                pod.strip_prefix(a.as_str())
                    .is_some_and(|r| r.starts_with('-') && r.matches('-').count() == 2)
            })
        }) else {
            continue;
        };
        let Some(Ok(value)) = value.split_whitespace().next().map(str::parse::<f64>) else {
            continue;
        };
        *field(readings.entry(agent.clone()).or_default()) = value;
    }
    readings
}

/// `a="x",b="y"` with the exposition format's escapes.
fn parse_labels(s: &str) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    let mut chars = s.chars().peekable();
    loop {
        let name: String = chars.by_ref().take_while(|c| *c != '=').collect();
        let name = name.trim().trim_start_matches(',').trim().to_owned();
        if name.is_empty() || chars.next() != Some('"') {
            break;
        }
        let mut value = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => value.push('\n'),
                    Some(other) => value.push(other),
                    None => break,
                },
                other => value.push(other),
            }
        }
        labels.insert(name, value);
    }
    labels
}

/// One agent's results. `None` where there was not enough data.
#[derive(Debug)]
struct Row {
    agent: String,
    has_data: bool,
    restarted: bool,
    cpu_avg: Option<f64>,
    cpu_peak: Option<f64>,
    ws_avg_mib: f64,
    ws_max_mib: f64,
    rss_max_mib: f64,
    samples_per_sec: Option<f64>,
    sent_kib_per_sec: Option<f64>,
    errors: Option<f64>,
}

impl Row {
    #[expect(
        clippy::cast_precision_loss,
        reason = "sample counts are tiny; this is only for averages"
    )]
    fn new(agent: &str, s: &Samples) -> Row {
        let mib = |b: f64| b / (1024.0 * 1024.0);
        let mut row = Row {
            agent: agent.to_owned(),
            has_data: false,
            restarted: s.restarts_seen,
            cpu_avg: None,
            cpu_peak: None,
            ws_avg_mib: 0.0,
            ws_max_mib: 0.0,
            rss_max_mib: 0.0,
            samples_per_sec: None,
            sent_kib_per_sec: None,
            errors: None,
        };
        let (Some((t0, first)), Some((t1, last))) = (s.readings.first(), s.readings.last()) else {
            return row;
        };
        row.has_data = true;
        if !s.restarts_seen && t1 > t0 {
            row.cpu_avg = Some((last.cpu_seconds - first.cpu_seconds) / (t1 - t0) * 1000.0);
        }
        // Only windows within one container run; with fewer than two
        // readings there are none.
        row.cpu_peak = s
            .readings
            .windows(2)
            .filter(|w| w[0].1.same_lifetime(&w[1].1) && w[1].0 > w[0].0)
            .map(|w| (w[1].1.cpu_seconds - w[0].1.cpu_seconds) / (w[1].0 - w[0].0) * 1000.0)
            .reduce(f64::max);
        let n = s.readings.len() as f64;
        row.ws_avg_mib = mib(s.readings.iter().map(|(_, r)| r.working_set).sum::<f64>() / n);
        row.ws_max_mib = mib(s
            .readings
            .iter()
            .map(|(_, r)| r.working_set)
            .fold(0.0, f64::max));
        row.rss_max_mib = mib(s.readings.iter().map(|(_, r)| r.rss).fold(0.0, f64::max));
        if let (Some(a), Some(b)) = (s.first_counters, s.last_counters) {
            // A restart between the two reads resets every counter.
            let same_process = a.counters.process_start.is_some()
                && a.counters.process_start == b.counters.process_start;
            if !same_process {
                row.restarted = true;
            }
            let secs = b.at.duration_since(a.at).as_secs_f64();
            if same_process && secs > 0.0 {
                let (a, b) = (a.counters, b.counters);
                row.samples_per_sec = Some((b.samples - a.samples) / secs);
                row.sent_kib_per_sec = Some((b.sent_bytes - a.sent_bytes) / secs / 1024.0);
                row.errors = Some(b.errors - a.errors);
            }
        }
        row
    }

    fn json(&self, workload: Option<&str>) -> String {
        serde_json::json!({
            "workload": workload,
            "agent": self.agent,
            "has_data": self.has_data,
            "restarted": self.restarted,
            "cpu_avg_millicores": self.cpu_avg,
            "cpu_peak_millicores": self.cpu_peak,
            "working_set_avg_mib": self.ws_avg_mib,
            "working_set_max_mib": self.ws_max_mib,
            "rss_max_mib": self.rss_max_mib,
            "samples_per_sec": self.samples_per_sec,
            "sent_kib_per_sec": self.sent_kib_per_sec,
            "remote_write_errors": self.errors,
        })
        .to_string()
    }
}

fn table(rows: &[Row]) -> String {
    let mut out = String::from(
        "| Agent | CPU avg (millicores) | CPU peak (millicores) | Working set avg (MiB) | Working \
         set max (MiB) | RSS max (MiB) | Samples/s in | Remote write KiB/s | Remote write errors \
         |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n",
    );
    let num = |v: Option<f64>| v.map_or_else(|| "n/a".to_owned(), |v| format!("{v:.0}"));
    for row in rows {
        if !row.has_data {
            let _ = writeln!(out, "| {} | no data | | | | | | | |", row.agent);
            continue;
        }
        let avg_cpu = if row.restarted {
            "restarted".to_owned()
        } else {
            num(row.cpu_avg)
        };
        let _ = writeln!(
            out,
            "| {} | {avg_cpu} | {} | {:.1} | {:.1} | {:.1} | {} | {} | {} |",
            row.agent,
            num(row.cpu_peak),
            row.ws_avg_mib,
            row.ws_max_mib,
            row.rss_max_mib,
            num(row.samples_per_sec),
            num(row.sent_kib_per_sec),
            num(row.errors),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Setup {
        Setup {
            namespace: "integration".to_owned(),
            agents: AGENTS.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    #[test]
    fn reads_agent_containers_only() {
        let body = r#"# HELP container_cpu_usage_seconds_total x
container_cpu_usage_seconds_total{container="agent",id="/x",namespace="integration",pod="rs-rw1-5d8f7c9b4-abcde"} 12.5 1700000000000
container_cpu_usage_seconds_total{container="agent",namespace="integration",pod="rs-rw10-5d8f7c9b4-abcde"} 99
container_cpu_usage_seconds_total{container="",namespace="integration",pod="rs-rw1-5d8f7c9b4-abcde"} 99
container_cpu_usage_seconds_total{container="agent",namespace="other",pod="prom-rw1-5d8f7c9b4-abcde"} 99
container_memory_working_set_bytes{container="agent",name="a \"b\"",namespace="integration",pod="prom-rw2-6c-xyz12"} 1048576
container_memory_rss{container="agent",namespace="integration",pod="rs-rw1-5d8f7c9b4-abcde"} 2048
container_start_time_seconds{container="agent",namespace="integration",pod="rs-rw1-5d8f7c9b4-abcde"} 1.7e+09
"#;
        let readings = parse_readings(body, &setup());
        assert_eq!(readings.len(), 2);
        let rs = readings["rs-rw1"];
        assert!((rs.cpu_seconds - 12.5).abs() < f64::EPSILON);
        assert!((rs.rss - 2048.0).abs() < f64::EPSILON);
        assert!((rs.start_time - 1.7e9).abs() < f64::EPSILON);
        assert!((readings["prom-rw2"].working_set - 1_048_576.0).abs() < f64::EPSILON);
    }

    #[test]
    fn agent_names_must_match_the_whole_deployment() {
        let body = r#"container_memory_rss{container="agent",namespace="scaling",pod="rs-stale-5d8f7c9b4-abcde"} 1
container_memory_rss{container="agent",namespace="scaling",pod="rs-5d8f7c9b4-abcde"} 2
"#;
        let setup = Setup {
            namespace: "scaling".to_owned(),
            agents: vec!["rs".to_owned(), "rs-stale".to_owned()],
        };
        let readings = parse_readings(body, &setup);
        assert!((readings["rs-stale"].rss - 1.0).abs() < f64::EPSILON);
        assert!((readings["rs"].rss - 2.0).abs() < f64::EPSILON);
    }

    #[test]
    fn counters_per_implementation() {
        let rs = "# TYPE prometheus_scrape_rs_scrapes_total counter
prometheus_scrape_rs_scrapes_total 10
prometheus_scrape_rs_samples_scraped_total 1000
prometheus_scrape_rs_staleness_markers_total 7
prometheus_scrape_rs_remote_write_sent_bytes_total 4096
prometheus_scrape_rs_remote_write_failed_batches_total 1
prometheus_scrape_rs_remote_write_dropped_series_total 2
prometheus_agent_samples_appended_total{type=\"float\"} 99
process_start_time_seconds 1700000000
";
        assert_eq!(
            parse_counters("rs", rs),
            Counters {
                samples: 1057.0,
                sent_bytes: 4096.0,
                errors: 3.0,
                process_start: Some(1.7e9),
            }
        );
        let prom = "prometheus_agent_samples_appended_total{type=\"float\"} 1000
prometheus_agent_samples_appended_total{type=\"histogram\"} \
                    50 1700000000000
prometheus_remote_storage_bytes_total{remote_name=\"a\",url=\"http://x/{y}\"} \
                    2048
prometheus_remote_storage_samples_failed_total{remote_name=\"a\"} 4
prometheus_remote_storage_samples_total{remote_name=\"a\"} 99999
prometheus_scrape_rs_scrapes_total 10
";
        assert_eq!(
            parse_counters("prom", prom),
            Counters {
                samples: 1050.0,
                sent_bytes: 2048.0,
                errors: 4.0,
                process_start: None,
            }
        );
    }

    fn reading(start_time: f64, cpu_seconds: f64) -> Reading {
        Reading {
            cpu_seconds,
            start_time,
            ..Reading::default()
        }
    }

    fn row<'a>(table: &'a str, agent: &str) -> Vec<&'a str> {
        let line = table
            .lines()
            .find(|l| l.starts_with(&format!("| {agent} |")))
            .expect("agent row");
        line.split('|').map(str::trim).collect()
    }

    #[test]
    fn cpu_needs_two_readings_from_one_container_run() {
        let mut samples: BTreeMap<String, Samples> = AGENTS
            .iter()
            .map(|a| ((*a).to_owned(), Samples::default()))
            .collect();
        // One reading: no CPU rate, but no restart either.
        samples.get_mut("rs-rw1").expect("agent").readings = vec![(0.0, reading(100.0, 1.0))];
        // A restart whose new counter already exceeds the old one.
        let restarted = samples.get_mut("rs-rw2").expect("agent");
        restarted.readings = vec![(0.0, reading(100.0, 1.0)), (30.0, reading(120.0, 3.0))];
        restarted.restarts_seen = true;
        // Steady: 30ms of CPU per second, then 60.
        samples.get_mut("prom-rw1").expect("agent").readings = vec![
            (0.0, reading(100.0, 1.0)),
            (10.0, reading(100.0, 1.3)),
            (20.0, reading(100.0, 1.9)),
        ];

        let rows: Vec<Row> = AGENTS.iter().map(|a| Row::new(a, &samples[*a])).collect();
        let table = table(&rows);
        assert_eq!(row(&table, "rs-rw1")[2..4], ["n/a", "n/a"]);
        assert_eq!(row(&table, "rs-rw2")[2..4], ["restarted", "n/a"]);
        assert_eq!(row(&table, "prom-rw1")[2..4], ["45", "60"]);
        assert_eq!(row(&table, "prom-rw1")[7..10], ["n/a", "n/a", "n/a"]);
        assert_eq!(row(&table, "prom-rw2")[2], "no data");
        assert!(!table.contains("NaN"));
    }

    #[test]
    fn counter_rates_need_one_process() {
        let at = Instant::now();
        let counters = |samples, process_start| Counters {
            samples,
            sent_bytes: samples * 1024.0,
            errors: 0.0,
            process_start: Some(process_start),
        };
        let mut s = Samples {
            readings: vec![(0.0, reading(100.0, 1.0)), (10.0, reading(100.0, 2.0))],
            first_counters: Some(CounterReading {
                at,
                counters: counters(0.0, 100.0),
            }),
            last_counters: Some(CounterReading {
                at: at + Duration::from_secs(10),
                counters: counters(500.0, 100.0),
            }),
            ..Samples::default()
        };
        let row = Row::new("prom", &s);
        assert_eq!(row.samples_per_sec, Some(50.0));
        assert_eq!(row.sent_kib_per_sec, Some(50.0));
        assert_eq!(row.errors, Some(0.0));
        assert!(!row.restarted);

        // Restarted after the last cAdvisor reading, before the last read.
        s.last_counters
            .as_mut()
            .expect("set")
            .counters
            .process_start = Some(200.0);
        let row = Row::new("prom", &s);
        assert_eq!(row.samples_per_sec, None);
        assert!(row.restarted);
    }

    #[test]
    fn a_new_start_time_is_a_new_lifetime() {
        assert!(reading(100.0, 1.0).same_lifetime(&reading(100.0, 2.0)));
        assert!(!reading(100.0, 1.0).same_lifetime(&reading(120.0, 2.0)));
        assert!(!reading(100.0, 2.0).same_lifetime(&reading(100.0, 1.0)));
    }
}
