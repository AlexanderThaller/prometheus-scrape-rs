//! Differential tester: feeds generated inputs to prometheus-scrape-rs and to
//! Prometheus' own code (`oracle/main.go`), and reports where they disagree.
//!
//! See `differential/README.md`.

use std::{
    collections::BTreeMap,
    io::{
        BufReader,
        BufWriter,
        Read as _,
        Write as _,
    },
    process::{
        Command,
        Stdio,
    },
    time::{
        Duration,
        Instant,
    },
};

use prometheus_scrape_rs::{
    batch::{
        SeriesBatch,
        StringInterner,
    },
    config,
    model::{
        Histogram,
        HistogramCount,
        Label,
    },
    parser,
    protobuf,
    relabel,
};

mod generate;

/// Scrape time given to our parsers; stands for "no timestamp of its own".
const DEFAULT_TS: i64 = -987_654_321;

/// How many cases are sent to the oracle before reading its answers.
const BATCH: usize = 256;

fn quote(value: &str) -> String {
    // Go's encoding/json escapes these too.
    serde_json::Value::from(value)
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn render_labels<'a>(labels: impl Iterator<Item = (&'a str, &'a str)>) -> String {
    let mut parts: Vec<String> = labels
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| format!("{}={}", quote(name), quote(value)))
        .collect();
    parts.sort();
    format!("{{{}}}", parts.join(","))
}

fn float(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else {
        format!("{:016x}", value.to_bits())
    }
}

fn list<T>(items: &[T], render: impl Fn(&T) -> String) -> String {
    let parts: Vec<String> = items.iter().map(render).collect();
    format!("[{}]", parts.join(","))
}

fn render_histogram(h: &Histogram) -> String {
    let spans = |s: &[prometheus_scrape_rs::model::BucketSpan]| {
        list(s, |s| format!("{}:{}", s.offset, s.length))
    };
    let count = |c: HistogramCount| match c {
        HistogramCount::Int(n) => n.to_string(),
        HistogramCount::Float(f) => float(f),
    };
    let (kind, positive, negative) = if matches!(h.count, HistogramCount::Int(_)) {
        (
            "int",
            list(&h.positive_deltas, ToString::to_string),
            list(&h.negative_deltas, ToString::to_string),
        )
    } else {
        (
            "float",
            list(&h.positive_counts, |v| float(*v)),
            list(&h.negative_counts, |v| float(*v)),
        )
    };
    format!(
        "{kind} schema={} count={} sum={} zt={} zc={} hint={} ps={} p={positive} ns={} \
         n={negative}",
        h.schema,
        count(h.count),
        float(h.sum),
        float(h.zero_threshold),
        count(h.zero_count),
        h.reset_hint as i32,
        spans(&h.positive_spans),
        spans(&h.negative_spans),
    )
}

fn render_batch(batch: &SeriesBatch) -> String {
    let mut out = String::new();
    for entry in &batch.series {
        let labels = render_labels(
            batch
                .entry_labels(entry)
                .iter()
                .map(|l| (batch.arena.get(l.name), batch.arena.get(l.value))),
        );
        let ts = if entry.sample.timestamp == DEFAULT_TS {
            "-".to_owned()
        } else {
            entry.sample.timestamp.to_string()
        };
        let value = batch
            .entry_histogram(entry)
            .map_or_else(|| float(entry.sample.value), render_histogram);
        out.push_str(&format!("{labels} {ts} {value}\n"));
    }
    out
}

/// What prometheus-scrape-rs does with a request, in the oracle's notation.
fn ours(request: &[u8]) -> String {
    let (op, payload) = (request[0], &request[1..]);
    let result = match op {
        b'T' | b'O' => std::str::from_utf8(payload)
            .map_err(|err| err.to_string())
            .and_then(|text| {
                let batch = if op == b'T' {
                    parser::parse_batch(text, DEFAULT_TS, true)
                } else {
                    parser::parse_batch_openmetrics(text, DEFAULT_TS, true)
                };
                batch.map_err(|err| err.to_string())
            })
            .map(|batch| render_batch(&batch)),
        b'P' | b'N' | b'K' => {
            let options = protobuf::Options {
                honor_timestamps: true,
                native_histograms: op != b'P',
                classic_histograms: op == b'K',
                ..protobuf::Options::default()
            };
            protobuf::parse_batch_with_options(
                payload,
                DEFAULT_TS,
                options,
                false,
                &mut StringInterner::default(),
            )
            .map_err(|err| err.to_string())
            .map(|batch| render_batch(&batch))
        }
        b'C' => config::parse_yaml(std::str::from_utf8(payload).expect("generated as UTF-8"))
            .map(|_| String::new())
            .map_err(|err| format!("{err:#}")),
        b'R' => ours_relabel(payload),
        _ => unreachable!("unknown op"),
    };
    result.unwrap_or_else(|err| format!("ERR {err}"))
}

fn ours_relabel(payload: &[u8]) -> Result<String, String> {
    let case: serde_json::Value = serde_json::from_slice(payload).expect("generated as JSON");
    let config = config::parse_yaml(case["config"].as_str().expect("config"))
        .map_err(|err| format!("{err:#}"))?;
    let rules = &config.scrape_configs[0].metric_relabel_configs;
    let mut out = String::new();
    for set in case["sets"].as_array().expect("sets") {
        let labels: Vec<Label> = set
            .as_object()
            .expect("set")
            .iter()
            .map(|(k, v)| Label::new(k.as_str(), v.as_str().expect("value")))
            .collect();
        match relabel::process(labels, rules) {
            Some(labels) => {
                let labels = labels.iter().map(|l| (l.name.as_str(), l.value.as_str()));
                out.push_str(&render_labels(labels));
                out.push('\n');
            }
            None => out.push_str("dropped\n"),
        }
    }
    Ok(out)
}

/// `true` if both sides agree. Error messages are not compared.
fn agree(ours: &str, theirs: &str) -> bool {
    match (ours.starts_with("ERR "), theirs.starts_with("ERR ")) {
        (true, true) => true,
        (false, false) => ours == theirs,
        _ => false,
    }
}

struct Oracle {
    input: BufWriter<std::process::ChildStdin>,
    output: BufReader<std::process::ChildStdout>,
    child: std::process::Child,
}

impl Oracle {
    fn spawn(path: &str) -> Self {
        let mut child = Command::new(path)
            .env("GOMAXPROCS", "2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("starting the oracle {path}: {err}"));
        Self {
            input: BufWriter::new(child.stdin.take().expect("piped")),
            output: BufReader::new(child.stdout.take().expect("piped")),
            child,
        }
    }

    fn ask(&mut self, requests: &[Vec<u8>]) -> Vec<String> {
        let Self { input, output, .. } = self;
        // Written from a second thread, so neither pipe can fill up while the
        // other side waits.
        std::thread::scope(|scope| {
            scope.spawn(move || {
                for request in requests {
                    let len = u32::try_from(request.len()).expect("small request");
                    input.write_all(&len.to_be_bytes()).expect("oracle input");
                    input.write_all(request).expect("oracle input");
                }
                input.flush().expect("oracle input");
            });
            requests
                .iter()
                .map(|_| {
                    let mut len = [0; 4];
                    output.read_exact(&mut len).expect("oracle output");
                    let mut answer = vec![0; u32::from_be_bytes(len) as usize];
                    output.read_exact(&mut answer).expect("oracle output");
                    String::from_utf8_lossy(&answer).into_owned()
                })
                .collect()
        })
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Finding {
    request: Vec<u8>,
    ours: String,
    theirs: String,
}

/// `text` without its double-quoted parts, which repeat the input.
fn without_quoted(text: &str) -> String {
    let mut out = String::new();
    let (mut quoted, mut escaped) = (false, false);
    for c in text.chars() {
        if c == '"' && !escaped {
            quoted = !quoted;
        } else if !quoted {
            out.push(c);
        }
        escaped = c == '\\' && !escaped;
    }
    out
}

/// Groups findings that probably share a cause: the operation, who failed,
/// and the error with its specifics removed.
fn signature(finding: &Finding) -> String {
    let side = |text: &str| {
        if let Some(err) = text.strip_prefix("ERR ") {
            let err = without_quoted(err);
            let words: Vec<&str> = err
                .split(|c: char| !c.is_ascii_alphabetic())
                .filter(|w| w.len() > 3)
                .take(9)
                .collect();
            format!("ERR {}", words.join(" "))
        } else if text.starts_with("PANIC") {
            "PANIC".to_owned()
        } else {
            "ok".to_owned()
        }
    };
    let mut out = format!(
        "{} | ours: {} | prometheus: {}",
        char::from(finding.request[0]),
        side(&finding.ours),
        side(&finding.theirs)
    );
    // Different relabeling results mostly come down to a regex.
    if finding.request[0] == b'R' {
        let case: serde_json::Value = serde_json::from_slice(&finding.request[1..]).expect("JSON");
        let config: serde_json::Value =
            serde_json::from_str(case["config"].as_str().unwrap_or_default()).unwrap_or_default();
        for rule in config["scrape_configs"][0]["metric_relabel_configs"]
            .as_array()
            .into_iter()
            .flatten()
        {
            out.push_str(&format!(" | {} {}", rule["action"], rule["regex"]));
        }
    }
    out
}

/// Drop chunks of the request as long as the two sides still disagree in the
/// same way.
fn shrink(oracle: &mut Oracle, finding: Finding) -> Finding {
    let wanted = signature(&finding);
    let mut best = finding;
    let mut chunk = best.request.len() / 2;
    let deadline = Instant::now() + Duration::from_secs(5);
    while chunk > 0 && Instant::now() < deadline {
        let mut start = 1;
        while start < best.request.len() {
            let mut request = best.request.clone();
            request.drain(start..(start + chunk).min(best.request.len()));
            let parses = match request[0] {
                b'R' => serde_json::from_slice::<serde_json::Value>(&request[1..]).is_ok_and(|v| {
                    v["config"].is_string()
                        && v["sets"].as_array().is_some_and(|sets| {
                            sets.iter()
                                .all(|set| set.as_object().is_some_and(|set| !set.contains_key("")))
                        })
                }),
                b'C' => std::str::from_utf8(&request).is_ok(),
                _ => true,
            };
            if parses {
                let candidate = Finding {
                    ours: ours_caught(&request),
                    theirs: oracle.ask(std::slice::from_ref(&request)).remove(0),
                    request,
                };
                if !agree(&candidate.ours, &candidate.theirs) && signature(&candidate) == wanted {
                    best = candidate;
                    continue;
                }
            }
            start += chunk;
        }
        chunk /= 2;
    }
    best
}

thread_local! {
    /// Set while our code runs, whose panics are findings and not printed.
    static CATCHING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn ours_caught(request: &[u8]) -> String {
    CATCHING.set(true);
    let result = std::panic::catch_unwind(|| ours(request));
    CATCHING.set(false);
    result.unwrap_or_else(|_| "PANIC".to_owned())
}

fn run_worker(oracle_path: &str, ops: &str, seed: u64, until: Instant) -> (u64, u64, Vec<Finding>) {
    let mut oracle = Oracle::spawn(oracle_path);
    let mut generator = generate::Generator::new(seed);
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings = Vec::new();
    let (mut cases, mut accepted) = (0, 0);
    while Instant::now() < until {
        let requests: Vec<Vec<u8>> = (0..BATCH).map(|_| generator.request(ops)).collect();
        let answers = oracle.ask(&requests);
        for (request, theirs) in requests.into_iter().zip(answers) {
            cases += 1;
            accepted += u64::from(!theirs.starts_with("ERR "));
            let ours = ours_caught(&request);
            if agree(&ours, &theirs) {
                continue;
            }
            let finding = Finding {
                request,
                ours,
                theirs,
            };
            let count = seen.entry(signature(&finding)).or_default();
            *count += 1;
            if *count <= 3 {
                findings.push(shrink(&mut oracle, finding));
            }
        }
    }
    (cases, accepted, findings)
}

fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let oracle = args
        .next()
        .expect("usage: differential ORACLE [SECONDS] [OPS] [SEED]");
    let seconds: u64 = args.next().map_or(60, |s| s.parse().expect("SECONDS"));
    let ops = args.next().unwrap_or_else(|| "TOPNKRC".to_owned());
    let seed: u64 = args.next().map_or(1, |s| s.parse().expect("SEED"));
    let print_panic = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !CATCHING.get() {
            print_panic(info);
        }
    }));

    let until = Instant::now() + Duration::from_secs(seconds);
    let workers = std::thread::available_parallelism().map_or(2, |n| (n.get() / 4).max(1)) as u64;
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker| {
                let (oracle, ops) = (&oracle, &ops);
                scope.spawn(move || run_worker(oracle, ops, seed * 1000 + worker, until))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("worker"))
            .collect()
    });

    let cases: u64 = results.iter().map(|r| r.0).sum();
    let accepted: u64 = results.iter().map(|r| r.1).sum();
    let mut groups: BTreeMap<String, Finding> = BTreeMap::new();
    for finding in results.into_iter().flat_map(|r| r.2) {
        let key = signature(&finding);
        if groups
            .get(&key)
            .is_none_or(|best| finding.request.len() < best.request.len())
        {
            groups.insert(key, finding);
        }
    }
    for (key, finding) in &groups {
        println!("=== {key}");
        println!("input: {}", finding.request[1..].escape_ascii());
        println!("ours:  {}", finding.ours.trim_end());
        println!("prom:  {}\n", finding.theirs.trim_end());
    }
    println!(
        "{cases} cases (Prometheus accepted {accepted}), {} kinds of differences",
        groups.len()
    );
    std::process::ExitCode::from(u8::from(!groups.is_empty()))
}
