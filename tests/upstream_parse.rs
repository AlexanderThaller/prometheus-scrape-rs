//! Differential parser test against Prometheus' own `textparse`.
//!
//! [prometheus/scrape.rs](https://github.com/prometheus/scrape.rs) runs
//! Prometheus' Go parsers over upstream's parser fixtures and commits what
//! they return, one line per entry. `tests/upstream/scrape-rs/` holds those
//! inputs and expectations, verbatim (Apache-2.0, see
//! `tests/upstream/README.md`). This test parses every input with our parsers
//! and requires the same series: label sets, value bits, timestamps, and
//! native histograms field by field.
//!
//! Only series and histograms are compared. Help, type, unit, comment,
//! exemplar and start-timestamp entries have no counterpart in this agent,
//! which forwards samples only.
//!
//! Where the Go harness ran a parser with options this agent does not use,
//! the difference is bridged here, not in the fixtures:
//!
//! * `OpenMetrics`: the harness skips `_created` series
//!   (`WithOMParserSTSeriesSkipped`); we keep them, as Prometheus does without
//!   `created-timestamp-zero-ingestion`. Our `_created` series the expectations
//!   lack are ignored.
//! * Protobuf: the harness converts classic-only histograms to native
//!   histograms with custom buckets (NHCB), which we do not implement; we emit
//!   their classic `_bucket`/`_sum`/`_count` series instead. Both sides of such
//!   a histogram are ignored.

use std::{
    collections::{
        BTreeMap,
        BTreeSet,
    },
    fmt::Write as _,
    path::{
        Path,
        PathBuf,
    },
};

use prometheus_scrape_rs::{
    batch::SeriesBatch,
    model::{
        BucketSpan,
        Histogram,
        HistogramCount,
        NameValidationScheme,
        TimeSeries,
    },
    parser,
    protobuf,
};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/upstream/scrape-rs");

/// Fixtures where we knowingly differ from Prometheus' parser, by path under
/// `expected/`. They are not compared; a listed fixture that starts to match
/// fails the test, so this list only ever shrinks.
const KNOWN_DIFFERENCES: &[(&str, &str)] = &[
    (
        "omparse/omerrors/malformed_exemplar.om.txt",
        "Prometheus fails the scrape on a malformed exemplar; we skip exemplars without parsing \
         them",
    ),
    (
        "protobufparse/textparse/TestProtobufParse.pb",
        "`test_histogram` counts 175 observations but has 19 in its buckets. Prometheus' parser \
         passes it on and the appender's `Validate` then fails the scrape; we fail it while \
         parsing. Same end result",
    ),
    // The harness converts classic histograms to NHCB, and these fixtures
    // are classic histograms that conversion rejects. We do not convert, so
    // there is nothing to reject.
    (
        "protobufparse/nhcb/count_mismatch.pb",
        "NHCB conversion error",
    ),
    ("protobufparse/nhcb/nan_bound.pb", "NHCB conversion error"),
    (
        "protobufparse/nhcb/negative_bucket_count.pb",
        "NHCB conversion error",
    ),
    (
        "protobufparse/nhcb/negative_count.pb",
        "NHCB conversion error",
    ),
    (
        "protobufparse/nhcb/not_cumulative.pb",
        "NHCB conversion error",
    ),
    (
        "protobufparse/nhcb/not_cumulative_insert.pb",
        "NHCB conversion error",
    ),
];

/// Scrape time handed to the parsers. Expectations print `-` for a sample
/// without its own timestamp; ours then carries this value.
const DEFAULT_TS: i64 = -987_654_321;

/// One series or histogram entry, reduced to what both sides can express.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    /// Sorted `(name, value)` pairs, `__name__` included.
    labels: Vec<(String, String)>,
    timestamp: Option<i64>,
    /// `float <bits>` (all NaNs as `NaN`) or the histogram rendered like the
    /// Go harness renders it.
    value: String,
}

impl Entry {
    fn name(&self) -> &str {
        self.labels
            .iter()
            .find(|(k, _)| k == "__name__")
            .map_or("", |(_, v)| v.as_str())
    }

    /// Labels without `__name__` and `le`: identifies the histogram a classic
    /// `_bucket`/`_sum`/`_count` series belongs to.
    fn histogram_key(&self, name: &str) -> (String, Vec<(String, String)>) {
        let labels = self
            .labels
            .iter()
            .filter(|(k, _)| k != "__name__" && k != "le")
            .cloned()
            .collect();
        (name.to_owned(), labels)
    }
}

impl std::fmt::Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let labels: Vec<String> = self
            .labels
            .iter()
            .map(|(k, v)| format!("{k}={v:?}"))
            .collect();
        let ts = self.timestamp.map_or("-".to_owned(), |t| t.to_string());
        write!(f, "{{{}}} @{ts} {}", labels.join(", "), self.value)
    }
}

fn float_value(value: f64) -> String {
    if value.is_nan() {
        "float NaN".to_owned()
    } else {
        format!("float {:016x}", value.to_bits())
    }
}

/// What a fixture is expected to produce.
struct Expected {
    entries: Vec<Entry>,
    /// The Go parser stopped with an error.
    error: bool,
}

/// Reads one expectation file. Its lines are `<kind> <fields>`; see
/// `renderEntries` in scrape.rs' `tests/go-harness/promparse_expected.go`.
fn read_expected(path: &Path) -> Expected {
    // The protobuf expectations print Go's raw series bytes, which use
    // `\xff` separators; that field is skipped, so lossy decoding is safe.
    let bytes =
        std::fs::read(path).unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
    let text = String::from_utf8_lossy(&bytes);
    let mut expected = Expected {
        entries: Vec::new(),
        error: false,
    };
    for (n, line) in text.lines().enumerate() {
        let context = || format!("{}:{}: {line}", path.display(), n + 1);
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        match kind {
            "series" => {
                let mut cursor = Cursor::new(rest);
                cursor.quoted().unwrap_or_else(|| panic!("{}", context()));
                let bits = cursor.word();
                let timestamp = parse_timestamp(cursor.word());
                let bits = u64::from_str_radix(bits, 16)
                    .unwrap_or_else(|err| panic!("{}: {err}", context()));
                let value = float_value(f64::from_bits(bits));
                expected.entries.push(Entry {
                    labels: cursor.labels().unwrap_or_else(|| panic!("{}", context())),
                    timestamp,
                    value,
                });
            }
            "histogram" => {
                let mut cursor = Cursor::new(rest);
                cursor.quoted().unwrap_or_else(|| panic!("{}", context()));
                let timestamp = parse_timestamp(cursor.word());
                // Everything up to the first quoted label is the histogram.
                let mut fields = Vec::new();
                while !cursor.at_quote() && !cursor.done() {
                    fields.push(cursor.word());
                }
                expected.entries.push(Entry {
                    labels: cursor.labels().unwrap_or_else(|| panic!("{}", context())),
                    timestamp,
                    value: fields.join(" "),
                });
            }
            "error" => expected.error = true,
            "help" | "type" | "unit" | "comment" | "exemplar" | "st" => {}
            other => panic!("{}: unknown entry kind {other:?}", context()),
        }
    }
    expected
}

fn parse_timestamp(word: &str) -> Option<i64> {
    (word != "-").then(|| word.parse().expect("timestamp"))
}

/// Tokenizer for the expectation lines: bare words and Go-quoted strings
/// (`\\`, `\"`, `\xNN`).
struct Cursor<'a> {
    rest: &'a str,
}

impl<'a> Cursor<'a> {
    fn new(rest: &'a str) -> Self {
        Self { rest }
    }

    fn done(&self) -> bool {
        self.rest.trim_start().is_empty()
    }

    fn at_quote(&self) -> bool {
        self.rest.trim_start().starts_with('"')
    }

    fn word(&mut self) -> &'a str {
        let trimmed = self.rest.trim_start();
        let end = trimmed.find(' ').unwrap_or(trimmed.len());
        self.rest = &trimmed[end..];
        &trimmed[..end]
    }

    fn quoted(&mut self) -> Option<String> {
        let trimmed = self.rest.trim_start();
        let mut bytes = trimmed.strip_prefix('"')?.bytes().enumerate();
        let mut out = Vec::new();
        while let Some((i, b)) = bytes.next() {
            match b {
                b'"' => {
                    self.rest = &trimmed[i + 2..];
                    return String::from_utf8(out).ok();
                }
                b'\\' => match bytes.next()?.1 {
                    b'x' => {
                        let hi = bytes.next()?.1;
                        let lo = bytes.next()?.1;
                        let hex = [hi, lo];
                        out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
                    }
                    escaped => out.push(escaped),
                },
                _ => out.push(b),
            }
        }
        None
    }

    /// The trailing `"name"="value"` pairs.
    fn labels(&mut self) -> Option<Vec<(String, String)>> {
        let mut labels = Vec::new();
        while !self.done() {
            let name = self.quoted()?;
            self.rest = self.rest.strip_prefix('=')?;
            let value = self.quoted()?;
            labels.push((name, value));
        }
        labels.sort();
        Some(labels)
    }
}

fn spans(spans: &[BucketSpan]) -> String {
    let parts: Vec<String> = spans
        .iter()
        .map(|s| format!("{}:{}", s.offset, s.length))
        .collect();
    format!("[{}]", parts.join(","))
}

fn ints(values: &[i64]) -> String {
    let parts: Vec<String> = values.iter().map(ToString::to_string).collect();
    format!("[{}]", parts.join(","))
}

fn floats(values: &[f64]) -> String {
    let parts: Vec<String> = values
        .iter()
        .map(|v| format!("{:016x}", v.to_bits()))
        .collect();
    format!("[{}]", parts.join(","))
}

/// Our native histogram in the Go harness' notation.
fn render_histogram(h: &Histogram) -> String {
    let hint = h.reset_hint as i32;
    let mut out = String::new();
    match (h.count, h.zero_count) {
        (HistogramCount::Int(count), HistogramCount::Int(zero_count)) => {
            let _ = write!(
                out,
                "int schema={} count={count} sum={:016x} zero_threshold={:016x} \
                 zero_count={zero_count} hint={hint} pos_spans={} pos={} neg_spans={} neg={} \
                 custom=[]",
                h.schema,
                h.sum.to_bits(),
                h.zero_threshold.to_bits(),
                spans(&h.positive_spans),
                ints(&h.positive_deltas),
                spans(&h.negative_spans),
                ints(&h.negative_deltas),
            );
        }
        (count, zero_count) => {
            let bits = |c: HistogramCount| match c {
                #[expect(clippy::cast_precision_loss, reason = "rendering only")]
                HistogramCount::Int(n) => (n as f64).to_bits(),
                HistogramCount::Float(f) => f.to_bits(),
            };
            let _ = write!(
                out,
                "float schema={} count={:016x} sum={:016x} zero_threshold={:016x} \
                 zero_count={:016x} hint={hint} pos_spans={} pos={} neg_spans={} neg={} custom=[]",
                h.schema,
                bits(count),
                h.sum.to_bits(),
                h.zero_threshold.to_bits(),
                bits(zero_count),
                spans(&h.positive_spans),
                floats(&h.positive_counts),
                spans(&h.negative_spans),
                floats(&h.negative_counts),
            );
        }
    }
    out
}

/// Entries of the batch parser's output, the one scraping uses.
fn batch_entries(batch: &SeriesBatch) -> Vec<Entry> {
    batch
        .series
        .iter()
        .map(|entry| {
            let mut labels: Vec<(String, String)> = batch
                .entry_labels(entry)
                .iter()
                .map(|l| {
                    (
                        batch.arena.get(l.name).to_owned(),
                        batch.arena.get(l.value).to_owned(),
                    )
                })
                .collect();
            labels.sort();
            let value = batch
                .entry_histogram(entry)
                .map_or_else(|| float_value(entry.sample.value), render_histogram);
            Entry {
                labels,
                timestamp: (entry.sample.timestamp != DEFAULT_TS).then_some(entry.sample.timestamp),
                value,
            }
        })
        .collect()
}

fn entries(series: Vec<TimeSeries>) -> Vec<Entry> {
    series
        .into_iter()
        .map(|s| {
            let mut labels: Vec<(String, String)> = s
                .labels
                .iter()
                .map(|l| (l.name.to_string(), l.value.to_string()))
                .collect();
            labels.sort();
            let value = s
                .histogram
                .as_deref()
                .map_or_else(|| float_value(s.sample.value), render_histogram);
            Entry {
                labels,
                timestamp: (s.sample.timestamp != DEFAULT_TS).then_some(s.sample.timestamp),
                value,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum Format {
    Prometheus,
    OpenMetrics,
    Protobuf,
}

const PROTOBUF_OPTIONS: protobuf::Options = protobuf::Options {
    honor_timestamps: true,
    native_histograms: true,
    classic_histograms: false,
    bucket_limit: 0,
    name_validation: NameValidationScheme::Utf8,
};

/// The two parser entry points: `parse*` returns owned series, `parse_batch*`
/// the interned batch scraping uses. They share no line-parsing code, so each
/// is held to Prometheus separately.
#[derive(Debug, Clone, Copy)]
enum Path_ {
    Owned,
    Batch,
}

fn parse(format: Format, path: Path_, body: &[u8]) -> Result<Vec<Entry>, String> {
    let text = || std::str::from_utf8(body).map_err(|e| e.to_string());
    let error = |e: &dyn std::fmt::Display| e.to_string();
    Ok(match (format, path) {
        (Format::Prometheus, Path_::Owned) => {
            entries(parser::parse(text()?, DEFAULT_TS, true).map_err(|e| error(&e))?)
        }
        (Format::Prometheus, Path_::Batch) => {
            batch_entries(&parser::parse_batch(text()?, DEFAULT_TS, true).map_err(|e| error(&e))?)
        }
        (Format::OpenMetrics, Path_::Owned) => {
            entries(parser::parse_openmetrics(text()?, DEFAULT_TS, true).map_err(|e| error(&e))?)
        }
        (Format::OpenMetrics, Path_::Batch) => batch_entries(
            &parser::parse_batch_openmetrics(text()?, DEFAULT_TS, true).map_err(|e| error(&e))?,
        ),
        (Format::Protobuf, Path_::Owned) => {
            entries(protobuf::parse(body, DEFAULT_TS, PROTOBUF_OPTIONS).map_err(|e| error(&e))?)
        }
        (Format::Protobuf, Path_::Batch) => batch_entries(
            &protobuf::parse_batch(body, DEFAULT_TS, PROTOBUF_OPTIONS).map_err(|e| error(&e))?,
        ),
    })
}

/// Multiset difference: entries in `a` not matched by one in `b`.
fn minus(a: &[Entry], b: &[Entry]) -> Vec<Entry> {
    let mut counts: BTreeMap<&Entry, usize> = BTreeMap::new();
    for e in b {
        *counts.entry(e).or_default() += 1;
    }
    a.iter()
        .filter(|e| match counts.get_mut(e) {
            Some(n) if *n > 0 => {
                *n -= 1;
                false
            }
            _ => true,
        })
        .cloned()
        .collect()
}

/// Compares one fixture; returns a description of every difference.
fn check(format: Format, expected_path: &Path, input_path: &Path) -> Option<String> {
    let differences: Vec<String> = [Path_::Owned, Path_::Batch]
        .into_iter()
        .filter_map(|path| check_path(format, path, expected_path, input_path))
        .collect();
    (!differences.is_empty()).then(|| differences.join("\n"))
}

fn check_path(
    format: Format,
    path: Path_,
    expected_path: &Path,
    input_path: &Path,
) -> Option<String> {
    let expected = read_expected(expected_path);
    let body = std::fs::read(input_path)
        .unwrap_or_else(|err| panic!("reading {}: {err}", input_path.display()));
    let name = format!(
        "{} ({path:?} parser)",
        input_path
            .strip_prefix(ROOT)
            .unwrap_or(input_path)
            .display()
    );

    let mut ours = match (parse(format, path, &body), expected.error) {
        (Err(_), true) => return None,
        (Ok(_), true) => return Some(format!("{name}: Prometheus rejects it, we accept it")),
        (Err(err), false) => return Some(format!("{name}: we reject it: {err}")),
        (Ok(ours), false) => ours,
    };
    let mut theirs = expected.entries;

    match format {
        Format::OpenMetrics => {
            let known: BTreeSet<&str> = theirs.iter().map(Entry::name).collect();
            ours.retain(|e| !e.name().ends_with("_created") || known.contains(e.name()));
        }
        Format::Protobuf => {
            let nhcb: BTreeSet<_> = theirs
                .iter()
                .filter(|e| e.value.contains(" schema=-53 "))
                .map(|e| e.histogram_key(e.name()))
                .collect();
            theirs.retain(|e| !e.value.contains(" schema=-53 "));
            ours.retain(|e| {
                let name = e.name();
                let family = ["_bucket", "_sum", "_count"]
                    .iter()
                    .find_map(|suffix| name.strip_suffix(suffix));
                family.is_none_or(|family| !nhcb.contains(&e.histogram_key(family)))
            });
        }
        Format::Prometheus => {}
    }

    let missing = minus(&theirs, &ours);
    let extra = minus(&ours, &theirs);
    if missing.is_empty() && extra.is_empty() {
        return None;
    }
    let mut report = format!(
        "{name}: {} entries only in Prometheus' output, {} only in ours",
        missing.len(),
        extra.len()
    );
    for e in missing.iter().take(10) {
        let _ = write!(report, "\n    - prometheus: {e}");
    }
    for e in extra.iter().take(10) {
        let _ = write!(report, "\n    + ours:       {e}");
    }
    Some(report)
}

fn run(dir: &str, format: Format) {
    let expected_root = PathBuf::from(ROOT).join("expected").join(dir);
    let mut files = Vec::new();
    collect(&expected_root, &mut files);
    assert!(
        !files.is_empty(),
        "no fixtures under {}",
        expected_root.display()
    );
    let failures: Vec<String> = files
        .iter()
        .filter_map(|expected| {
            let rel = expected.strip_prefix(&expected_root).expect("under root");
            let key = format!("{dir}/{}", rel.display());
            let known = KNOWN_DIFFERENCES.iter().find(|(path, _)| *path == key);
            let difference = check(
                format,
                expected,
                &PathBuf::from(ROOT).join("input").join(rel),
            );
            match (known, difference) {
                (Some(_), None) => Some(format!(
                    "{key} now matches Prometheus: remove it from KNOWN_DIFFERENCES"
                )),
                (Some(_), Some(_)) => None,
                (None, difference) => difference,
            }
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} fixtures differ from Prometheus:\n{}",
        failures.len(),
        files.len(),
        failures.join("\n")
    );
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("reading {}: {err}", dir.display()))
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn prometheus_text_matches_prometheus() {
    run("promparse", Format::Prometheus);
}

#[test]
fn openmetrics_matches_prometheus() {
    run("omparse", Format::OpenMetrics);
}

#[test]
fn protobuf_matches_prometheus() {
    run("protobufparse", Format::Protobuf);
}
