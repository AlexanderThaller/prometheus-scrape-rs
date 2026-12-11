//! Measures the CPU and memory each agent uses while the integration cluster
//! runs, and prints a Markdown table (see integration/README.md).
//!
//! It samples the kubelet's cAdvisor metrics through the API server, so all
//! four agents are measured the same way, from their containers' cgroups,
//! whatever each one reports about itself.
//!
//! Environment (run.sh sets `KUBECONFIG`):
//!
//! - `DURATION`: seconds to measure for (default 1800)
//! - `WARMUP`: measuring starts once every agent container has run this many
//!   seconds (default 180), so start-up is never part of the numbers
//! - `SAMPLE_INTERVAL`: seconds between samples (default 30; cAdvisor refreshes
//!   its counters only every 10-15s)

use std::{
    collections::BTreeMap,
    fmt::Write as _,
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

const NAMESPACE: &str = "integration";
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

#[derive(Debug, Default)]
struct Samples {
    /// Seconds since the start, with the reading taken then.
    readings: Vec<(f64, Reading)>,
    restarts_seen: bool,
}

fn main() {
    let duration = env_secs("DURATION", 1800);
    let interval = env_secs("SAMPLE_INTERVAL", 30);
    let node = node_name();
    wait_for_warmup(&node, env_secs("WARMUP", 180));
    eprintln!(
        "measuring agent CPU and memory for {}s (a sample every {}s, node {node})",
        duration.as_secs(),
        interval.as_secs()
    );

    let mut samples: BTreeMap<&str, Samples> =
        AGENTS.iter().map(|a| (*a, Samples::default())).collect();
    let start = Instant::now();
    let mut next = start;
    loop {
        let now = Instant::now();
        let elapsed = now.duration_since(start).as_secs_f64();
        match cadvisor(&node) {
            Ok(body) => {
                let readings = parse_readings(&body);
                for (agent, s) in &mut samples {
                    let Some(reading) = readings.get(*agent) else {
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

    print!("{}", table(&samples));
}

/// Waits until all four agent containers have been running for `warmup`.
fn wait_for_warmup(node: &str, warmup: Duration) {
    loop {
        let wait = cadvisor(node).map(|body| {
            let readings = parse_readings(&body);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock before 1970")
                .as_secs_f64();
            AGENTS
                .iter()
                .map(|a| {
                    readings.get(*a).map_or(warmup.as_secs_f64(), |r| {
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

/// The agent containers' readings from a cAdvisor body, by agent name.
fn parse_readings(body: &str) -> BTreeMap<String, Reading> {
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
        if labels.get("namespace").map(String::as_str) != Some(NAMESPACE)
            || labels.get("container").map(String::as_str) != Some(CONTAINER)
        {
            continue;
        }
        // Pods are named <deployment>-<replicaset hash>-<pod hash>.
        let Some(agent) = labels.get("pod").and_then(|pod| {
            AGENTS.iter().find(|a| {
                pod.strip_prefix(**a)
                    .is_some_and(|r| r.starts_with('-') && r.matches('-').count() == 2)
            })
        }) else {
            continue;
        };
        let Some(Ok(value)) = value.split_whitespace().next().map(str::parse::<f64>) else {
            continue;
        };
        *field(readings.entry((*agent).to_owned()).or_default()) = value;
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

#[expect(
    clippy::cast_precision_loss,
    reason = "sample counts are tiny; this is only for averages"
)]
fn table(samples: &BTreeMap<&str, Samples>) -> String {
    let mut out = String::from(
        "| Agent | CPU avg (millicores) | CPU peak (millicores) | Working set avg (MiB) | Working \
         set max (MiB) | RSS max (MiB) |\n| --- | ---: | ---: | ---: | ---: | ---: |\n",
    );
    let mib = |b: f64| b / (1024.0 * 1024.0);
    for agent in AGENTS {
        let s = &samples[agent];
        let (Some((t0, first)), Some((t1, last))) = (s.readings.first(), s.readings.last()) else {
            let _ = writeln!(out, "| {agent} | no data | | | | |");
            continue;
        };
        let avg_cpu = if s.restarts_seen {
            "restarted".to_owned()
        } else if t1 > t0 {
            format!(
                "{:.0}",
                (last.cpu_seconds - first.cpu_seconds) / (t1 - t0) * 1000.0
            )
        } else {
            "n/a".to_owned()
        };
        // Only windows within one container run; with fewer than two
        // readings there are none.
        let peak_cpu = s
            .readings
            .windows(2)
            .filter(|w| w[0].1.same_lifetime(&w[1].1) && w[1].0 > w[0].0)
            .map(|w| (w[1].1.cpu_seconds - w[0].1.cpu_seconds) / (w[1].0 - w[0].0) * 1000.0)
            .reduce(f64::max)
            .map_or_else(|| "n/a".to_owned(), |peak| format!("{peak:.0}"));
        let n = s.readings.len() as f64;
        let ws_avg = s.readings.iter().map(|(_, r)| r.working_set).sum::<f64>() / n;
        let ws_max = s
            .readings
            .iter()
            .map(|(_, r)| r.working_set)
            .fold(0.0, f64::max);
        let rss_max = s.readings.iter().map(|(_, r)| r.rss).fold(0.0, f64::max);
        let _ = writeln!(
            out,
            "| {agent} | {avg_cpu} | {peak_cpu} | {:.1} | {:.1} | {:.1} |",
            mib(ws_avg),
            mib(ws_max),
            mib(rss_max)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let readings = parse_readings(body);
        assert_eq!(readings.len(), 2);
        let rs = readings["rs-rw1"];
        assert!((rs.cpu_seconds - 12.5).abs() < f64::EPSILON);
        assert!((rs.rss - 2048.0).abs() < f64::EPSILON);
        assert!((rs.start_time - 1.7e9).abs() < f64::EPSILON);
        assert!((readings["prom-rw2"].working_set - 1_048_576.0).abs() < f64::EPSILON);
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
        let mut samples: BTreeMap<&str, Samples> =
            AGENTS.iter().map(|a| (*a, Samples::default())).collect();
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

        let table = table(&samples);
        assert_eq!(row(&table, "rs-rw1")[2..4], ["n/a", "n/a"]);
        assert_eq!(row(&table, "rs-rw2")[2..4], ["restarted", "n/a"]);
        assert_eq!(row(&table, "prom-rw1")[2..4], ["45", "60"]);
        assert_eq!(row(&table, "prom-rw2")[2], "no data");
        assert!(!table.contains("NaN"));
    }

    #[test]
    fn a_new_start_time_is_a_new_lifetime() {
        assert!(reading(100.0, 1.0).same_lifetime(&reading(100.0, 2.0)));
        assert!(!reading(100.0, 1.0).same_lifetime(&reading(120.0, 2.0)));
        assert!(!reading(100.0, 2.0).same_lifetime(&reading(100.0, 1.0)));
    }
}
