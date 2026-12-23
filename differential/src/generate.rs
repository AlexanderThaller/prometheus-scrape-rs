//! Generates requests: recombined and mutated lines of real scrape bodies and
//! upstream fixtures, protobuf messages, and relabel rules.

use std::path::Path;

use prometheus_scrape_rs::protobuf::dto;
use prost::Message as _;

/// Snippets that parsers treat specially.
const TOKENS: &[&str] = &[
    " ",
    "  ",
    "\t",
    "\n",
    "\"",
    "\\",
    "\\\\",
    "\\n",
    "\\\"",
    "\\x",
    "{",
    "}",
    "{}",
    ",",
    ",,",
    "=",
    "#",
    "# ",
    "# TYPE ",
    "# HELP ",
    "# UNIT ",
    "# EOF",
    "# EOF\n",
    "#\n",
    "# {",
    " # {} 1",
    " # {a=\"b\"} 1 2",
    " # {trace_id=\"x\"} 0.5",
    "le=\"1\"",
    "le=\"+Inf\"",
    "le=\"1e3\"",
    "quantile=\"0.5\"",
    "quantile=\"nan\"",
    "__name__=\"x\"",
    "\"quoted.name\"",
    "\"a b\"=\"c\"",
    "a=\"\"",
    "a=\"b\"",
    ":",
    "_",
    "é",
    "日本",
    "\u{b}",
    "\u{85}",
    "\u{a0}",
    "\u{2028}",
    "\u{feff}",
    "NaN",
    "nan",
    "+Inf",
    "-Inf",
    "inf",
    "Infinity",
    "infinity",
    "0x1p-2",
    "0x1F",
    "1_000",
    "1e400",
    "-1e400",
    "1e-400",
    "-0",
    "+1",
    "1.",
    ".5",
    ".",
    "1e",
    "1e+",
    "0b1",
    "0o7",
    "9223372036854775807",
    "9223372036854775808",
    "-9223372036854775808",
    "1700000000000",
    "1700000000.123",
    "1700000000.9999",
    "-1.5",
    "1e3",
    "0",
    "007",
    " 1",
    " 1 2",
    " 1 2 3",
    "histogram",
    "summary",
    "counter",
    "gauge",
    "untyped",
    "unknown",
    "info",
    "stateset",
    "gaugehistogram",
    "_total",
    "_bucket",
    "_sum",
    "_count",
    "_created",
];

const LINES: &[&str] = &[
    "m 1",
    "m{} 1",
    "m{a=\"b\"} 1",
    "m{a=\"b\",} 1 1700000000000",
    "m {a=\"b\"} 1",
    "{\"m.x\"} 1",
    "{\"m.x\",\"a.b\"=\"c\"} 2",
    "m{\"a.b\"=\"c\"} 2",
    "{a=\"b\",\"m\"} 1",
    "{__name__=\"m\"} 1",
    "{} 1",
    "",
    "# TYPE h histogram",
    "h_bucket{le=\"1\"} 1",
    "h_bucket{le=\"0.10\"} 1",
    "h_bucket{a=\"b\",le=\"+Inf\"} 3 # {t=\"x\"} 0.5 1700000000.5",
    "h_count 3",
    "h_sum 1.5",
    "h_created 1700000000.5",
    "# TYPE s summary",
    "s{quantile=\"0.5\"} 1",
    "s{quantile=\"1e-5\"} 1",
    "# TYPE c counter",
    "c_total 1 # {t=\"x\"} 1",
    "c_total 5 1700000000.123",
    "# TYPE \"m.x\" counter",
    "# HELP m some \\n help \\\\ text",
    "# HELP \"m.x\" text",
    "# UNIT m_seconds seconds",
    "# UNIT m seconds",
    "# comment",
    "#",
    "# EOF",
    "# TYPE m",
    "# TYPE m counter",
    "# HELP m",
    "m{a=\"b\",a=\"c\"} 1",
    "m{a=\"\\\\ \\n \\\"\"} 1",
];

const VALUES: &[&str] = &[
    "",
    "a",
    "api",
    "API",
    "ß",
    "İstanbul",
    "ǅ",
    "ΑΣ",
    "a;b",
    "a\nb",
    "host:9100",
    "10.0.0.1:80",
    "http_requests_total",
    "x.y",
    "日本語",
    "foo-bar",
    "<a",
    "a>",
    "A",
    "aa",
    "a.b",
    "\0",
    "200",
    "$1",
    "a b",
    "K",
    "ſ",
];
const NAMES: &[&str] = &[
    "__name__",
    "job",
    "instance",
    "a",
    "b",
    "a.b",
    "__tmp_x",
    "env",
    "__meta_pod",
    "日本",
];
const REGEXES: &[&str] = &[
    "(.*)",
    ".*",
    ".+",
    "",
    "a",
    "a|api",
    "(?i)api",
    "(?i)k",
    "(?i)ß",
    "(a)(b)?",
    "(?P<n>.+):(.*)",
    "(?<n>.+):(.*)",
    "([^:]+)(?::\\d+)?",
    "\\w+",
    "\\s*",
    "\\d+",
    "[[:alpha:]]+",
    "\\pL+",
    "\\p{Greek}+",
    "\\p{L}+",
    "[^a]",
    "(?s).*",
    "(?-s).+",
    "(?U)a+",
    "(?m)^a$",
    "^a$",
    "a$|b",
    "\\bapi\\b",
    "\\Qa.b\\E",
    "x{2,3}",
    "x{0}",
    "x{1001}",
    "a**",
    "a{,2}",
    "[a-",
    "(",
    ")",
    "\\1",
    "\\C",
    "\\z",
    "\\Z",
    "\\A.*",
    "\\x41PI",
    "\\x{41}PI",
    "\\07",
    "\\a",
    "[\\w-]+",
    "[a-z&&[^b]]+",
    "[[a]]",
    "[a[b]",
    "[~~a]",
    "[a--b]",
    "(?x)a b",
    "(?:a|b)+",
    "__meta_(.+)",
    "a.*|b.*",
    "(a|)(b|)",
    "\\-",
    "\\_",
    "\\é",
    "\\/",
    "\\ ",
    "(?i:A)pi",
    "\\D+\\S\\W?",
    "\\p{Lu}+",
    "\\p{IsGreek}",
    "\\pN",
    "\\u0041",
    "[^\\n]+",
    "[\\d\\D]*",
    "[]a]",
    "[^]a]+",
    "{",
    "a{",
    "}",
    "\\<a",
    "a\\>",
    "(?R)a",
    "(?u)a",
    "(?i-s:.)+",
    "\\X",
];
const REPLACEMENTS: &[&str] = &[
    "$1", "${1}", "$1_x", "${1}_x", "$$1", "$", "$$", "${n}", "$n", "$n_", "${n}_", "$0", "$2",
    "${", "${1", "$ {1}", "x", "", "${n.a}", "$é", "$10", "$01", "${01}", "$1$2", "a.b",
];
const TARGETS: &[&str] = &[
    "a", "b", "job", "__name__", "${1}", "$1", "x_$1", "a.b", "", "${1}_y", "日本", "$n", "1a",
];
const ACTIONS: &[&str] = &[
    "replace",
    "keep",
    "drop",
    "hashmod",
    "labelmap",
    "labeldrop",
    "labelkeep",
    "lowercase",
    "uppercase",
    "keepequal",
    "dropequal",
    "Replace",
    "HASHMOD",
];

pub struct Generator {
    state: u64,
    lines: Vec<Vec<u8>>,
    protobuf: Vec<dto::MetricFamily>,
}

fn read_tree(dir: &Path, out: &mut Vec<Vec<u8>>) {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("reading {}: {err}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            read_tree(&path, out);
        } else {
            out.push(std::fs::read(&path).expect("seed file"));
        }
    }
}

fn families(mut body: &[u8]) -> Vec<dto::MetricFamily> {
    let mut out = Vec::new();
    while !body.is_empty() {
        match dto::MetricFamily::decode_length_delimited(&mut body) {
            Ok(family) => out.push(family),
            Err(_) => break,
        }
    }
    out
}

impl Generator {
    pub fn new(seed: u64) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut fixtures = Vec::new();
        read_tree(&root.join("tests/upstream/scrape-rs/input"), &mut fixtures);
        let mut corpus = Vec::new();
        read_tree(&root.join("pgo-corpus"), &mut corpus);
        let protobuf = fixtures
            .iter()
            .flat_map(|body| families(body))
            .filter(|family| family.encoded_len() < 4096)
            .collect();
        let mut lines: Vec<Vec<u8>> = LINES.iter().map(|l| l.as_bytes().to_vec()).collect();
        lines.extend(
            fixtures
                .iter()
                .flat_map(|b| b.split(|b| *b == b'\n'))
                .chain(
                    corpus
                        .iter()
                        .flat_map(|b| b.split(|b| *b == b'\n').step_by(97)),
                )
                .filter(|line| line.len() < 300)
                .map(<[u8]>::to_vec),
        );
        Self {
            state: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            lines,
            protobuf,
        }
    }

    fn next(&mut self) -> u64 {
        // xorshift64*
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 32) as usize) % n
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }

    pub fn request(&mut self, ops: &str) -> Vec<u8> {
        let op = ops.as_bytes()[self.below(ops.len())];
        let mut out = vec![op];
        match op {
            b'T' | b'O' => self.text(op == b'O', &mut out),
            b'P' | b'N' | b'K' => self.protobuf(&mut out),
            b'C' => {
                let rules = self.rules(1);
                out.extend(config(&rules).into_bytes());
            }
            b'R' => {
                let count = if self.one_in(2) { 1 } else { 1 + self.below(3) };
                let rules = self.rules(count);
                let sets: Vec<serde_json::Value> = (0..8).map(|_| self.label_set()).collect();
                let case = serde_json::json!({ "config": config(&rules), "sets": sets });
                out.extend(case.to_string().into_bytes());
            }
            _ => panic!("unknown op {}", char::from(op)),
        }
        out
    }

    fn text(&mut self, openmetrics: bool, out: &mut Vec<u8>) {
        let start = out.len();
        for _ in 0..=self.below(5) {
            // Half the lines come from the short hand-written list.
            let bound = if self.one_in(2) {
                LINES.len()
            } else {
                self.lines.len()
            };
            let line = self.below(bound);
            out.extend_from_slice(&self.lines[line]);
            out.push(b'\n');
        }
        for _ in 0..self.below(4) {
            let at = start + self.below(out.len() - start + 1);
            match self.below(8) {
                0..=3 => {
                    let token = self.pick(TOKENS).as_bytes();
                    out.splice(at..at, token.iter().copied());
                }
                4 | 5 => {
                    let end = (at + 1 + self.below(4)).min(out.len());
                    out.drain(at..end);
                }
                // NUL ends Prometheus' lexer, in odd places; no exporter sends
                // it.
                6 if at < out.len() => out[at] = self.next().to_be_bytes()[0].max(1),
                _ => {
                    let end = (at + self.below(12)).min(out.len());
                    let copy = out[at..end].to_vec();
                    out.splice(at..at, copy);
                }
            }
        }
        if out.len() > start && self.one_in(6) {
            out.pop();
        }
        if openmetrics && !self.one_in(10) {
            out.extend_from_slice(b"# EOF\n");
        }
    }

    fn number(&mut self) -> f64 {
        const VALUES: &[f64] = &[
            0.0,
            -0.0,
            1.0,
            0.1,
            2.5,
            1e21,
            1e-7,
            1e6,
            123_456_789.0,
            5e-324,
            f64::MAX,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            10.0,
        ];
        if self.one_in(4) {
            f64::from_bits(self.next())
        } else {
            VALUES[self.below(VALUES.len())]
        }
    }

    fn integer(&mut self) -> i64 {
        const VALUES: &[i64] = &[0, 1, 2, 3, -1, -2, 10, i64::MAX, i64::MIN, 1 << 53];
        VALUES[if self.one_in(6) {
            self.below(VALUES.len())
        } else {
            self.below(6)
        }]
    }

    fn maybe<T>(&mut self, value: impl FnOnce(&mut Self) -> T) -> Option<T> {
        (!self.one_in(8)).then(|| value(self))
    }

    fn spans(&mut self) -> Vec<dto::BucketSpan> {
        (0..self.below(4))
            .map(|_| dto::BucketSpan {
                offset: self.maybe(|g| {
                    i32::try_from(g.below(6)).expect("small") - i32::from(g.one_in(4)) * 3
                }),
                length: self.maybe(|g| u32::try_from(g.below(4)).expect("small")),
            })
            .collect()
    }

    fn histogram(&mut self, native: bool) -> dto::Histogram {
        let is_float = self.one_in(3);
        let mut h = dto::Histogram {
            sample_sum: self.maybe(Self::number),
            ..dto::Histogram::default()
        };
        let mut cumulative = 0;
        for _ in 0..self.below(4) {
            cumulative += self.below(5) as u64;
            h.bucket.push(dto::Bucket {
                cumulative_count: (!is_float).then_some(cumulative),
                cumulative_count_float: is_float.then_some(cumulative as f64),
                upper_bound: Some(self.number()),
            });
        }
        let mut total = cumulative;
        if native {
            h.schema = Some(i32::try_from(self.below(14)).expect("small") - 4);
            h.zero_threshold = Some(if self.one_in(3) { 0.5 } else { 1e-128 });
            h.positive_span = self.spans();
            h.negative_span = self.spans();
            let zero = self.below(3) as u64;
            total = zero;
            for negative in [false, true] {
                let spans = if negative {
                    &h.negative_span
                } else {
                    &h.positive_span
                };
                let mut len: usize = spans.iter().map(|s| s.length.unwrap_or(0) as usize).sum();
                if self.one_in(10) {
                    len += 1;
                }
                let mut previous = 0;
                for _ in 0..len {
                    let count = i64::try_from(self.below(5)).expect("small");
                    total += count as u64;
                    let (delta, float) = (count - previous, count as f64);
                    previous = count;
                    match (is_float, negative) {
                        (false, false) => h.positive_delta.push(delta),
                        (false, true) => h.negative_delta.push(delta),
                        (true, false) => h.positive_count.push(float),
                        (true, true) => h.negative_count.push(float),
                    }
                }
            }
            if is_float {
                h.zero_count_float = Some(zero as f64);
            } else {
                h.zero_count = Some(zero);
            }
        }
        if self.one_in(30) {
            total = self.integer() as u64;
        }
        if is_float {
            h.sample_count_float = Some(total as f64);
        } else {
            h.sample_count = Some(total);
        }
        h
    }

    fn family(&mut self) -> dto::MetricFamily {
        let kind = self.below(6) as i32;
        // One kind of histogram per family: Prometheus' parser misreads native
        // histograms that follow classic ones.
        let native = !self.one_in(3);
        let metric = (0..=self.below(3))
            .map(|_| {
                let mut m = dto::Metric {
                    label: NAMES[1..]
                        .iter()
                        .filter_map(|name| {
                            if !self.one_in(6) {
                                return None;
                            }
                            Some(dto::LabelPair {
                                name: Some((*name).to_owned()),
                                value: Some(self.pick(VALUES).to_owned()),
                            })
                        })
                        .collect(),
                    timestamp_ms: self.one_in(2).then(|| self.integer()),
                    ..dto::Metric::default()
                };
                match kind {
                    0 => {
                        m.counter = Some(dto::Counter {
                            value: Some(self.number()),
                        })
                    }
                    1 => {
                        m.gauge = Some(dto::Gauge {
                            value: Some(self.number()),
                        })
                    }
                    2 => {
                        m.summary = Some(dto::Summary {
                            sample_count: self.maybe(|g| g.integer() as u64),
                            sample_sum: self.maybe(Self::number),
                            quantile: (0..self.below(3))
                                .map(|_| dto::Quantile {
                                    quantile: self.maybe(Self::number),
                                    value: self.maybe(Self::number),
                                })
                                .collect(),
                        });
                    }
                    3 => {
                        m.untyped = Some(dto::Untyped {
                            value: Some(self.number()),
                        })
                    }
                    _ => m.histogram = Some(self.histogram(native)),
                }
                m
            })
            .collect();
        dto::MetricFamily {
            name: Some("metric".to_owned()),
            help: None,
            r#type: Some(kind),
            metric,
        }
    }

    fn protobuf(&mut self, out: &mut Vec<u8>) {
        for _ in 0..=self.below(2) {
            let family = if self.one_in(4) {
                let at = self.below(self.protobuf.len());
                self.protobuf[at].clone()
            } else {
                self.family()
            };
            out.extend(family.encode_length_delimited_to_vec());
        }
        if self.one_in(50) {
            for _ in 0..=self.below(2) {
                let at = 1 + self.below(out.len());
                match self.below(3) {
                    0 if at < out.len() => out[at] = self.next().to_be_bytes()[0],
                    1 if at < out.len() => {
                        out.remove(at);
                    }
                    _ => out.insert(at, self.next().to_be_bytes()[0]),
                }
            }
        }
    }

    fn label_set(&mut self) -> serde_json::Value {
        let mut set = serde_json::Map::new();
        for name in NAMES {
            if self.one_in(2) {
                set.insert((*name).to_owned(), self.pick(VALUES).into());
            }
        }
        set.into()
    }

    fn rules(&mut self, count: usize) -> Vec<serde_json::Value> {
        (0..count)
            .map(|_| {
                let mut rule = serde_json::Map::new();
                let action = self.pick(ACTIONS);
                if action != "replace" || self.one_in(2) {
                    rule.insert("action".into(), action.into());
                }
                let label_only = matches!(action, "labeldrop" | "labelkeep");
                let equal = matches!(action, "keepequal" | "dropequal");
                let odd = self.one_in(12);
                if !label_only || odd {
                    let sources: Vec<&str> = (0..self.below(3)).map(|_| self.pick(NAMES)).collect();
                    rule.insert("source_labels".into(), sources.into());
                }
                if !(label_only || matches!(action, "keep" | "drop" | "labelmap")) || odd {
                    rule.insert("target_label".into(), self.pick(TARGETS).into());
                }
                if action.to_lowercase() == "hashmod" {
                    rule.insert("modulus".into(), (self.below(9)).into());
                }
                if (!equal && !self.one_in(4)) || odd {
                    let mut regex = self.pick(REGEXES).to_owned();
                    if self.one_in(4) {
                        regex.push_str(self.pick(REGEXES));
                    }
                    rule.insert("regex".into(), regex.into());
                }
                if (matches!(action, "replace" | "labelmap") && !self.one_in(4)) || odd {
                    rule.insert("replacement".into(), self.pick(REPLACEMENTS).into());
                }
                if self.one_in(8) && (!(label_only || equal) || odd) {
                    rule.insert("separator".into(), self.pick(&["", ",", "ab"]).into());
                }
                rule.into()
            })
            .collect()
    }
}

/// A minimal config with `rules` as the job's `metric_relabel_configs`. JSON
/// is valid YAML, which keeps quoting out of the comparison.
fn config(rules: &[serde_json::Value]) -> String {
    serde_json::json!({
        "scrape_configs": [{ "job_name": "x", "metric_relabel_configs": rules }],
    })
    .to_string()
}
