//! Property-based tests powered by `proptest` (with automatic shrinking).
//!
//! Covers differential parity and panic-freedom across:
//! - Text exposition parser (`parser::parse` vs `parser::parse_batch`)
//! - Protobuf exposition parser (`protobuf::parse` vs `protobuf::parse_batch`,
//!   structured DTOs, interleaved wire orderings, and arbitrary wire bytes)
//! - Relabeling (`relabel::process` vs `BatchRelabeler::process` vs
//!   `keep_readonly`)
//! - Remote-write 1.0 & 2.0 encoding (single batch, multi-segment,
//!   `SortScratch`, and filter-only vs general `write_relabel_configs`)
//! - Target building (`build_targets` pre-filter vs full relabeling, IPv6,
//!   params)
//! - Config duration & byte-size parsers (`PromDuration`, `PromSize`)

use std::{
    collections::{
        BTreeMap,
        HashMap,
    },
    fmt::Write as _,
    sync::Arc,
};

use proptest::{
    collection::vec as prop_vec,
    prelude::*,
};
use prost::Message as _;

use crate::{
    batch::{
        BatchV2Scratch,
        LabelRef,
        SeriesBatch,
        SortScratch,
        StringArena,
        StringInterner,
    },
    config::{
        GlobalConfig,
        PromDuration,
        PromSize,
        ScrapeConfig,
    },
    model::{
        BucketSpan,
        Histogram,
        HistogramCount,
        Label,
        NameValidationScheme,
        ResetHint,
        Sample,
        TimeSeries,
        WriteRequest,
    },
    parser,
    protobuf::{
        self,
        dto,
    },
    relabel::{
        self,
        Action,
        AnchoredRegex,
        BatchRelabeler,
        RelabelConfig,
    },
    remote_write::{
        self,
        BenchWriteRelabelScratch,
        V2Scratch,
    },
    sd::TargetGroup,
    wire::put_varint,
};

fn f64_eq_nan(a: f64, b: f64) -> bool {
    (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits()
}

fn histogram_count_eq(a: HistogramCount, b: HistogramCount) -> bool {
    match (a, b) {
        (HistogramCount::Int(x), HistogramCount::Int(y)) => x == y,
        (HistogramCount::Float(x), HistogramCount::Float(y)) => f64_eq_nan(x, y),
        _ => false,
    }
}

fn histogram_eq(a: Option<&Histogram>, b: Option<&Histogram>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            histogram_count_eq(x.count, y.count)
                && f64_eq_nan(x.sum, y.sum)
                && x.schema == y.schema
                && f64_eq_nan(x.zero_threshold, y.zero_threshold)
                && histogram_count_eq(x.zero_count, y.zero_count)
                && x.negative_spans == y.negative_spans
                && x.negative_deltas == y.negative_deltas
                && x.negative_counts.len() == y.negative_counts.len()
                && x.negative_counts
                    .iter()
                    .zip(&y.negative_counts)
                    .all(|(&l, &r)| f64_eq_nan(l, r))
                && x.positive_spans == y.positive_spans
                && x.positive_deltas == y.positive_deltas
                && x.positive_counts.len() == y.positive_counts.len()
                && x.positive_counts
                    .iter()
                    .zip(&y.positive_counts)
                    .all(|(&l, &r)| f64_eq_nan(l, r))
                && x.reset_hint == y.reset_hint
        }
        _ => false,
    }
}

fn assert_series_eq(left: &[TimeSeries], right: &[TimeSeries]) -> Result<(), TestCaseError> {
    prop_assert_eq!(left.len(), right.len());
    for (idx, (a, b)) in left.iter().zip(right.iter()).enumerate() {
        prop_assert_eq!(&a.labels, &b.labels, "labels mismatch at series {}", idx);
        prop_assert_eq!(
            a.sample.timestamp,
            b.sample.timestamp,
            "timestamp mismatch at series {}",
            idx
        );
        prop_assert!(
            f64_eq_nan(a.sample.value, b.sample.value),
            "value mismatch at series {}: a={} b={}",
            idx,
            a.sample.value,
            b.sample.value
        );
        prop_assert_eq!(
            a.identity_hash,
            b.identity_hash,
            "identity_hash mismatch at series {}",
            idx
        );
        prop_assert!(
            histogram_eq(a.histogram.as_deref(), b.histogram.as_deref()),
            "histogram mismatch at series {}: left={:?} right={:?}",
            idx,
            a.histogram,
            b.histogram
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strategies
// ---------------------------------------------------------------------------

fn arb_f64_interesting() -> impl Strategy<Value = f64> {
    prop_oneof![
        Just(0.0),
        Just(-0.0),
        Just(1.0),
        Just(-1.0),
        Just(f64::INFINITY),
        Just(f64::NEG_INFINITY),
        Just(f64::NAN),
        Just(1e-308),
        Just(1e308),
        Just(f64::MIN_POSITIVE),
        (-1_000_000i64..=1_000_000i64).prop_map(|n| {
            #[expect(clippy::cast_precision_loss, reason = "bounded test float")]
            let v = (n as f64) / 100.0;
            v
        }),
    ]
}

fn arb_timestamp() -> impl Strategy<Value = i64> {
    prop_oneof![
        Just(0i64),
        Just(-1i64),
        Just(1_700_000_000_000i64),
        1_700_000_000_000i64..1_700_000_060_000i64,
        Just(i64::MAX / 2),
    ]
}

fn arb_label_name() -> impl Strategy<Value = &'static str> {
    prop::sample::select(&[
        "__name__",
        "job",
        "env",
        "code",
        "path",
        "pod",
        "tmp_a",
        "tmp_b",
        "__meta_foo",
    ])
}

fn arb_label_value() -> impl Strategy<Value = &'static str> {
    prop::sample::select(&[
        "http_requests_total",
        "api",
        "API",
        "prod",
        "host:8080",
        "200",
        "500",
        "foo_12",
        "line1\nline2",
        "日本語",
        "",
    ])
}

/// A sample value as exporters spell them.
fn arb_text_value() -> impl Strategy<Value = &'static str> {
    prop::sample::select(&[
        "0",
        "-0",
        "1",
        "42.5",
        "-123.456e-2",
        "1e+10",
        "+Inf",
        "-Inf",
        "Inf",
        "NaN",
        ".5",
        "1.",
        "0.0000000000000000000001",
    ])
}

/// One sample line, possibly preceded by a `# TYPE` line, valid in the
/// Prometheus text format, or in `OpenMetrics` if `openmetrics`.
fn arb_text_line(openmetrics: bool) -> impl Strategy<Value = String> {
    let metric = prop::sample::select(&[
        "http_requests_total",
        "http_request_duration_seconds_bucket",
        "http_request_duration_seconds_sum",
        "a:b:c_0",
        "m",
    ]);
    let key = prop::sample::select(&["job", "env", "code", "path", "le", "quantile", "pod", "k_1"]);
    let val = prop::sample::select(&[
        "200",
        "500",
        "",
        "/api/v1/items",
        "a\\nb\\\"c\\\\d",
        "héllo-日本語",
        "+Inf",
        "0.005",
        "1",
        "1.0",
        "1e3",
        "nan",
    ]);
    // A `# TYPE` line before the sample switches which label values are
    // normalized, which the batch parser's label copying must respect.
    let type_line = prop::option::of(prop::sample::select(if openmetrics {
        &["histogram", "summary", "gauge", "gaugehistogram"]
    } else {
        &["histogram", "summary", "gauge", "untyped"]
    }));
    let num = arb_text_value();
    (
        metric,
        prop_vec((key, val), 0..=5),
        prop::bool::ANY,
        num,
        prop::option::of(1_700_000_000_000i64..1_700_000_010_000i64),
        // Exemplars exist only in OpenMetrics; labels may omit the comma
        // only in the Prometheus format.
        prop::bool::ANY.prop_map(move |b| b && openmetrics),
        prop::bool::ANY,
        type_line,
        prop::sample::select(if openmetrics {
            &[","][..]
        } else {
            &[",", " ", "", " , "][..]
        }),
    )
        .prop_map(
            move |(m, pairs, trailing_comma, n, ts, exemplar, crlf, kind, sep)| {
                let mut line = String::new();
                if let Some(kind) = kind {
                    let _ = writeln!(line, "# TYPE {m} {kind}");
                }
                line.push_str(m);
                let mut seen: Vec<&str> = Vec::new();
                let mut deduped: Vec<(&str, &str)> = Vec::new();
                for (k, v) in pairs {
                    if !seen.contains(&k) {
                        seen.push(k);
                        deduped.push((k, v));
                    }
                }
                if !deduped.is_empty() {
                    line.push('{');
                    for (i, (k, v)) in deduped.iter().enumerate() {
                        if i > 0 {
                            line.push_str(sep);
                        }
                        let _ = write!(line, "{k}=\"{v}\"");
                    }
                    if trailing_comma {
                        line.push(',');
                    }
                    line.push('}');
                }
                line.push(' ');
                line.push_str(n);
                if let Some(ts) = ts {
                    if openmetrics {
                        // Seconds, with millisecond precision.
                        let _ = write!(line, " {}.{:03}", ts / 1000, ts % 1000);
                    } else {
                        let _ = write!(line, " {ts}");
                    }
                }
                if exemplar {
                    line.push_str(" # {trace_id=\"abc\"} 0.5 1700000000.123");
                }
                line.push_str(if crlf { "\r\n" } else { "\n" });
                line
            },
        )
}

fn arb_text_token_noise() -> impl Strategy<Value = String> {
    let tok = prop::sample::select(&[
        "metric", "_", "^", ":", "a", "0", "+", "-", ".", "\"", "\\", "\\n", "\\\"", "{", "}", ",",
        "=", " ", "\t", "\r", "\n", "#", "1", "e", "Inf", "NaN", "é", "日",
    ]);
    prop_vec(tok, 0..=40).prop_map(|parts| parts.concat())
}

fn arb_dto_labels() -> impl Strategy<Value = Vec<dto::LabelPair>> {
    let key = prop::sample::select(&["job", "env", "method", "code", "path", "pod", "region"]);
    let val = prop::sample::select(&["api", "prod", "GET", "200", "/v1/a", "/v1/b", "", "日本語"]);
    prop_vec((key, val), 0..=5).prop_map(|pairs| {
        let mut seen: Vec<&str> = Vec::new();
        let mut out = Vec::new();
        for (k, v) in pairs {
            if !seen.contains(&k) {
                seen.push(k);
                out.push(dto::LabelPair {
                    name: Some(k.to_owned()),
                    value: Some(v.to_owned()),
                });
            }
        }
        out
    })
}

fn build_dto_metric(
    kind: dto::MetricType,
    labels: Vec<dto::LabelPair>,
    val: f64,
    ts: Option<i64>,
    is_native: bool,
    float_hist: bool,
    schema: i32,
) -> dto::Metric {
    let mut m = dto::Metric {
        label: labels,
        timestamp_ms: ts,
        ..dto::Metric::default()
    };
    match kind {
        dto::MetricType::Counter => {
            m.counter = Some(dto::Counter { value: Some(val) });
        }
        dto::MetricType::Gauge => {
            m.gauge = Some(dto::Gauge { value: Some(val) });
        }
        dto::MetricType::Untyped => {
            m.untyped = Some(dto::Untyped { value: Some(val) });
        }
        dto::MetricType::Summary => {
            m.summary = Some(dto::Summary {
                sample_count: Some(42),
                sample_sum: Some(val),
                quantile: vec![
                    dto::Quantile {
                        quantile: Some(0.5),
                        value: Some(val),
                    },
                    dto::Quantile {
                        quantile: Some(0.99),
                        value: Some(1.0),
                    },
                ],
            });
        }
        dto::MetricType::Histogram | dto::MetricType::GaugeHistogram => {
            let mut h = dto::Histogram {
                sample_count: Some(10),
                sample_sum: Some(val),
                bucket: vec![
                    dto::Bucket {
                        cumulative_count: Some(3),
                        upper_bound: Some(0.1),
                        ..dto::Bucket::default()
                    },
                    dto::Bucket {
                        cumulative_count: Some(10),
                        upper_bound: Some(f64::INFINITY),
                        ..dto::Bucket::default()
                    },
                ],
                ..dto::Histogram::default()
            };
            if is_native {
                h.schema = Some(schema);
                h.zero_threshold = Some(1e-128);
                h.positive_span = vec![
                    dto::BucketSpan {
                        offset: Some(-1),
                        length: Some(2),
                    },
                    dto::BucketSpan {
                        offset: Some(1),
                        length: Some(2),
                    },
                ];
                if float_hist {
                    h.sample_count = None;
                    h.sample_count_float = Some(10.0);
                    h.zero_count_float = Some(1.0);
                    h.positive_count = vec![1.0, 2.0, 3.0, 4.0];
                } else {
                    h.zero_count = Some(2);
                    h.positive_delta = vec![2, 1, -1, 3];
                }
            }
            m.histogram = Some(h);
        }
    }
    m
}

fn arb_dto_family() -> impl Strategy<Value = dto::MetricFamily> {
    let name = prop::sample::select(&[
        "http_requests_total",
        "cpu_usage",
        "req_duration_seconds",
        "rpc_latency",
    ]);
    let kind_idx = 0usize..6;
    let schema = prop_oneof![-4i32..=10, Just(72i32), Just(i32::MAX)];
    (
        name,
        kind_idx,
        prop_vec(
            (
                arb_dto_labels(),
                arb_f64_interesting(),
                prop::option::of(arb_timestamp()),
                prop::bool::ANY,
                prop::bool::ANY,
                schema,
            ),
            1..=4,
        ),
    )
        .prop_map(|(name, kind_idx, specs)| {
            let kind = match kind_idx {
                0 => dto::MetricType::Counter,
                1 => dto::MetricType::Gauge,
                2 => dto::MetricType::Summary,
                3 => dto::MetricType::Untyped,
                4 => dto::MetricType::Histogram,
                _ => dto::MetricType::GaugeHistogram,
            };
            let metrics = specs
                .into_iter()
                .map(|(labels, val, ts, is_native, float_hist, schema)| {
                    build_dto_metric(kind, labels, val, ts, is_native, float_hist, schema)
                })
                .collect();
            dto::MetricFamily {
                name: Some(name.to_owned()),
                help: None,
                r#type: Some(kind as i32),
                metric: metrics,
            }
        })
}

fn arb_relabel_rule(filter_only: bool) -> impl Strategy<Value = RelabelConfig> {
    let action = if filter_only {
        prop::sample::select(&[
            Action::Keep,
            Action::Drop,
            Action::KeepEqual,
            Action::DropEqual,
        ])
    } else {
        prop::sample::select(&[
            Action::Replace,
            Action::Keep,
            Action::Drop,
            Action::KeepEqual,
            Action::DropEqual,
            Action::HashMod,
            Action::LabelMap,
            Action::LabelDrop,
            Action::LabelKeep,
            Action::Lowercase,
            Action::Uppercase,
        ])
    };
    let pattern = prop::sample::select(&[
        ".*",
        "(.*)",
        ".+",
        "(.+)",
        "api",
        "prod",
        "200|204|404",
        "(a|b|c|d|e|f|g|h|i|j|api)",
        "http_.*",
        "http_(.*)",
        "([^:]+):.*",
        "__meta_(.*)",
        "tmp_(.*)",
        "^[a-z]+_[0-9]+$",
        "",
    ]);
    let repl = prop::sample::select(&["$1", "prefix_$1", "${1}_end", "const", "", "$$1", "$0"]);
    let sep = prop::sample::select(&[";", ":", "/", ""]);

    (
        action,
        prop_vec(arb_label_name(), 1..=3),
        arb_label_name(),
        pattern,
        repl,
        sep,
        1u64..=16,
    )
        .prop_map(|(action, srcs, tgt, pat, repl, sep, modulus)| {
            let source_labels = match action {
                Action::LabelMap | Action::LabelDrop | Action::LabelKeep => Vec::new(),
                _ => srcs.into_iter().map(str::to_owned).collect(),
            };
            let target_label = match action {
                Action::Replace
                | Action::KeepEqual
                | Action::DropEqual
                | Action::HashMod
                | Action::Lowercase
                | Action::Uppercase => tgt.to_owned(),
                _ => String::new(),
            };
            RelabelConfig {
                source_labels,
                separator: sep.to_owned(),
                target_label,
                regex: AnchoredRegex::new(pat).expect("static valid regex"),
                modulus,
                replacement: repl.to_owned(),
                action,
                name_validation: NameValidationScheme::Legacy,
            }
        })
}

fn arb_label_set() -> impl Strategy<Value = Vec<Label>> {
    prop_vec((arb_label_name(), arb_label_value()), 1..=6).prop_map(|pairs| {
        let mut seen: Vec<&str> = Vec::new();
        let mut out = Vec::new();
        for (k, v) in pairs {
            if !seen.contains(&k) {
                seen.push(k);
                out.push(Label::new(k, v));
            }
        }
        out
    })
}

fn arb_histogram() -> impl Strategy<Value = Histogram> {
    (
        prop::bool::ANY,
        arb_f64_interesting(),
        -4i32..=8,
        prop::sample::select(&[
            ResetHint::Unknown,
            ResetHint::Yes,
            ResetHint::No,
            ResetHint::Gauge,
        ]),
    )
        .prop_map(|(float_counts, sum, schema, reset_hint)| Histogram {
            count: if float_counts {
                HistogramCount::Float(12.5)
            } else {
                HistogramCount::Int(12)
            },
            sum,
            schema,
            zero_threshold: 1e-128,
            zero_count: if float_counts {
                HistogramCount::Float(1.5)
            } else {
                HistogramCount::Int(1)
            },
            negative_spans: vec![BucketSpan {
                offset: -1,
                length: 2,
            }],
            negative_deltas: if float_counts { vec![] } else { vec![3, -1] },
            negative_counts: if float_counts { vec![1.0, 2.0] } else { vec![] },
            positive_spans: vec![BucketSpan {
                offset: 0,
                length: 2,
            }],
            positive_deltas: if float_counts { vec![] } else { vec![4, 2] },
            positive_counts: if float_counts { vec![2.5, 3.5] } else { vec![] },
            reset_hint,
        })
}

fn arb_timeseries() -> impl Strategy<Value = TimeSeries> {
    let labels = prop_oneof![
        // Standard short labels (sorted, unique names)
        arb_label_set().prop_map(|mut ls| {
            ls.sort_by(|a, b| a.name.cmp(&b.name));
            ls
        }),
        // Wide (>32) labels to stress RW1.0 `prev_offsets` cap & `SortScratch`
        (33usize..37).prop_map(|n| {
            (0..n)
                .map(|i| Label::new(format!("k{i:02}"), format!("v{i:02}")))
                .collect()
        }),
        // Long (>128B) label to force RW1.0 general fallback mid-batch
        Just(vec![
            Label::new("__name__", "long_metric"),
            Label::new("long", "x".repeat(140)),
        ]),
    ];
    (
        labels,
        arb_f64_interesting(),
        arb_timestamp(),
        prop::option::weighted(0.15, arb_histogram()),
    )
        .prop_map(|(labels, value, timestamp, histogram)| TimeSeries {
            labels,
            sample: Sample {
                value: if histogram.is_some() { 0.0 } else { value },
                timestamp,
            },
            identity_hash: 0,
            histogram: histogram.map(Box::new),
        })
}

// ---------------------------------------------------------------------------
// Property Tests
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_text_parser_structured_owned_vs_batch(
        (openmetrics, lines) in prop::bool::ANY
            .prop_flat_map(|om| (Just(om), prop_vec(arb_text_line(om), 1..=16))),
        eof in prop::bool::ANY,
        honor_ts in prop::bool::ANY,
    ) {
        let mut body = lines.concat();
        if eof {
            body.push_str("# EOF\n");
        }
        let (owned, batch) = if openmetrics {
            (
                parser::parse_openmetrics(&body, 1_700_000_000_000, honor_ts),
                parser::parse_batch_openmetrics(&body, 1_700_000_000_000, honor_ts),
            )
        } else {
            (
                parser::parse(&body, 1_700_000_000_000, honor_ts),
                parser::parse_batch(&body, 1_700_000_000_000, honor_ts),
            )
        };
        match (owned, batch) {
            (Ok(left), Ok(right)) => {
                assert_series_eq(&left, &right.to_timeseries())?;
            }
            (Err(_), Err(_)) => {}
            (o, b) => prop_assert!(false, "divergence: owned={:?} batch={:?}", o.is_ok(), b.is_ok()),
        }
    }

    #[test]
    fn prop_text_parser_noise_and_arbitrary_strings_parity(
        input in prop_oneof![arb_text_token_noise(), any::<String>()],
        honor_ts in prop::bool::ANY,
    ) {
        let owned = parser::parse(&input, 1_700_000_000_000, honor_ts);
        let batch = parser::parse_batch(&input, 1_700_000_000_000, honor_ts);
        match (owned, batch) {
            (Ok(left), Ok(right)) => {
                assert_series_eq(&left, &right.to_timeseries())?;
                for ts in &left {
                    for label in &ts.labels {
                        prop_assert!(parser::is_valid_name(&label.name, false));
                        if label.name.as_str() == "__name__" {
                            prop_assert!(parser::is_valid_name(&label.value, true));
                        }
                    }
                }
            }
            (Err(_), Err(_)) => {}
            (o, b) => prop_assert!(false, "divergence on {:?}: owned={} batch={}", input, o.is_ok(), b.is_ok()),
        }
    }

    #[test]
    fn prop_protobuf_structured_owned_vs_batch(
        families in prop_vec(arb_dto_family(), 1..=3),
        honor_ts in prop::bool::ANY,
        native_hist in prop::bool::ANY,
        classic_hist in prop::bool::ANY,
        bucket_limit in prop_oneof![Just(0u32), Just(2u32), Just(8u32)],
    ) {
        let mut wire = Vec::new();
        for fam in &families {
            fam.encode_length_delimited(&mut wire).expect("Vec encoding cannot fail");
        }
        let opts = protobuf::Options {
            honor_timestamps: honor_ts,
            native_histograms: native_hist,
            classic_histograms: classic_hist,
            bucket_limit,
            name_validation: NameValidationScheme::Legacy,
        };
        let owned = protobuf::parse(&wire, 1_700_000_000_000, opts);
        let batch = protobuf::parse_batch(&wire, 1_700_000_000_000, opts);
        match (owned, batch) {
            (Ok(left), Ok(right)) => assert_series_eq(&left, &right.to_timeseries())?,
            (Err(_), Err(_)) => {}
            (o, b) => prop_assert!(false, "protobuf divergence: owned={} batch={}", o.is_ok(), b.is_ok()),
        }
    }

    #[test]
    fn prop_protobuf_interleaved_wire_owned_vs_batch(
        shared_a in prop::sample::select(&["1", "2", ""]),
        shared_b in prop::sample::select(&["x", "y", ""]),
        include_b in prop_vec(prop::bool::ANY, 2..=5),
        trailing_val in prop::sample::select(&["t1", "t2", ""]),
    ) {
        fn put_len(tag: u8, payload: &[u8], out: &mut Vec<u8>) {
            out.push(tag);
            put_varint(payload.len() as u64, out);
            out.extend_from_slice(payload);
        }
        fn enc_lp(k: &str, v: &str) -> Vec<u8> {
            let mut lp = Vec::new();
            put_len(0x0a, k.as_bytes(), &mut lp);
            put_len(0x12, v.as_bytes(), &mut lp);
            lp
        }
        let mut fam = Vec::new();
        put_len(0x0a, b"interleaved_total", &mut fam);
        fam.extend_from_slice(&[0x18, 0x00]); // Counter
        let lp_a = enc_lp("a", shared_a);
        let lp_b = enc_lp("b", shared_b);
        for (i, &with_b) in include_b.iter().enumerate() {
            let mut m = Vec::new();
            put_len(0x0a, &lp_a, &mut m);
            if with_b {
                put_len(0x0a, &lp_b, &mut m);
            }
            let mut counter = vec![0x09];
            #[expect(clippy::cast_precision_loss, reason = "small loop index")]
            counter.extend_from_slice(&(i as f64).to_le_bytes());
            put_len(0x1a, &counter, &mut m);
            let extra = enc_lp(if i % 2 == 0 { "c" } else { "d" }, trailing_val);
            put_len(0x0a, &extra, &mut m);
            put_len(0x22, &m, &mut fam);
        }
        let mut wire = Vec::new();
        put_varint(fam.len() as u64, &mut wire);
        wire.extend_from_slice(&fam);

        let opts = protobuf::Options::default();
        let owned = protobuf::parse(&wire, 1_700_000_000_000, opts);
        let batch = protobuf::parse_batch(&wire, 1_700_000_000_000, opts);
        match (owned, batch) {
            (Ok(left), Ok(right)) => assert_series_eq(&left, &right.to_timeseries())?,
            (Err(_), Err(_)) => {}
            (o, b) => prop_assert!(false, "interleaved divergence: owned={o:?} batch={b:?}"),
        }
    }

    #[test]
    fn prop_protobuf_arbitrary_bytes_no_panic(wire in prop_vec(any::<u8>(), 0..=256)) {
        let opts = protobuf::Options {
            honor_timestamps: true,
            native_histograms: true,
            classic_histograms: true,
            bucket_limit: 8,
            name_validation: NameValidationScheme::Legacy,
        };
        let _ = protobuf::parse(&wire, 1_700_000_000_000, opts);
        let _ = protobuf::parse_batch(&wire, 1_700_000_000_000, opts);
    }

    #[test]
    fn prop_relabel_owned_vs_batch_and_readonly(
        filter_only in prop::bool::ANY,
        configs in prop_vec(arb_relabel_rule(false), 1..=5),
        filter_configs in prop_vec(arb_relabel_rule(true), 1..=4),
        sets in prop_vec(arb_label_set(), 1..=10),
    ) {
        let active_configs = if filter_only { &filter_configs } else { &configs };
        let mut arena = StringArena::default();
        let mut interner = StringInterner::default();
        let batch_sets: Vec<Vec<LabelRef>> = sets
            .iter()
            .map(|ls| {
                ls.iter()
                    .map(|l| LabelRef {
                        name: interner.intern(&mut arena, &l.name),
                        value: interner.intern(&mut arena, &l.value),
                    })
                    .collect()
            })
            .collect();

        let mut relabeler = BatchRelabeler::default();
        let mut scratch = relabel::Scratch::default();

        if BatchRelabeler::is_filter_only(active_configs) {
            relabeler.prepare_readonly(active_configs, &arena);
            for (owned_ls, ref_ls) in sets.iter().zip(&batch_sets) {
                let owned_keep =
                    relabel::process_with_scratch(owned_ls.clone(), active_configs, &mut scratch)
                        .is_some();
                let ro_keep = relabeler.keep_readonly(ref_ls, &arena, active_configs);
                prop_assert_eq!(owned_keep, ro_keep);
            }
        }

        relabeler.prepare(active_configs, &arena, &interner);
        let mut refs_buf = Vec::new();
        for (owned_ls, ref_ls) in sets.iter().zip(&batch_sets) {
            let owned_out =
                relabel::process_with_scratch(owned_ls.clone(), active_configs, &mut scratch);
            refs_buf.clear();
            refs_buf.extend_from_slice(ref_ls);
            let batch_keep =
                relabeler.process(&mut refs_buf, &mut arena, &mut interner, active_configs);
            match (owned_out, batch_keep) {
                (None, false) => {}
                (Some(mut expected), true) => {
                    expected.sort_by(|a, b| a.name.cmp(&b.name));
                    let mut actual: Vec<Label> = refs_buf
                        .iter()
                        .map(|r| Label::new(arena.get(r.name), arena.get(r.value)))
                        .collect();
                    actual.sort_by(|a, b| a.name.cmp(&b.name));
                    prop_assert_eq!(actual, expected);
                }
                (o, b) => prop_assert!(false, "keep/drop mismatch: owned={:?} batch={}", o.is_some(), b),
            }
        }
    }

    #[test]
    fn prop_rw1_rw2_encoding_and_segments_parity(
        owned_batches in prop_vec(prop_vec(arb_timeseries(), 1..=12), 1..=3),
        seg_specs in prop_vec((0usize..3, 0usize..13, 0usize..13), 1..=6),
    ) {
        let batches: Vec<SeriesBatch> = owned_batches
            .iter()
            .map(|ts| SeriesBatch::from_timeseries(ts))
            .collect();

        let mut segments: Vec<(&SeriesBatch, std::ops::Range<usize>)> = Vec::new();
        let mut expected_series: Vec<TimeSeries> = Vec::new();
        for (b_raw, a_raw, c_raw) in seg_specs {
            let b_idx = b_raw % batches.len();
            let len = batches[b_idx].len();
            let a = a_raw % (len + 1);
            let c = c_raw % (len + 1);
            let range = a.min(c)..a.max(c);
            expected_series.extend_from_slice(&owned_batches[b_idx][range.clone()]);
            segments.push((&batches[b_idx], range));
        }

        let mut v1_owned = Vec::new();
        WriteRequest {
            timeseries: expected_series.clone(),
        }
        .encode_into(&mut v1_owned);
        let mut v1_segs = Vec::new();
        SeriesBatch::encode_v1_segments(&segments, &mut v1_segs);
        prop_assert_eq!(v1_segs, v1_owned);

        let mut owned_v2_scratch = V2Scratch::default();
        let mut batch_v2_scratch = BatchV2Scratch::default();
        let mut v2_owned = Vec::new();
        remote_write::encode_v2_into(&expected_series, &mut v2_owned, &mut owned_v2_scratch);
        let mut v2_segs = Vec::new();
        SeriesBatch::encode_v2_segments(&segments, &mut v2_segs, &mut batch_v2_scratch);
        prop_assert_eq!(v2_segs, v2_owned);

        let mut b0 = batches[0].clone();
        let mut sort_scratch = SortScratch::default();
        b0.sort_all_labels(&mut sort_scratch);
        for ts in b0.to_timeseries() {
            prop_assert!(ts.labels.windows(2).all(|w| w[0].name <= w[1].name));
        }
    }

    #[test]
    fn prop_write_relabel_filter_only_matches_general_v2(
        series in prop_vec(arb_timeseries(), 1..=12),
        configs in prop_vec(arb_relabel_rule(true), 1..=4),
    ) {
        let batch = Arc::new(SeriesBatch::from_timeseries(&series));
        let mid = batch.len() / 2;
        let taken = vec![
            (Arc::clone(&batch), 0..mid),
            (Arc::clone(&batch), mid..batch.len()),
        ];
        let mut s_fast = BenchWriteRelabelScratch::default();
        let mut s_gen = BenchWriteRelabelScratch::default();
        let _ = remote_write::bench_write_relabel_v2(&taken, &configs, &mut s_fast, false);
        let _ = remote_write::bench_write_relabel_v2(&taken, &configs, &mut s_gen, true);
        prop_assert_eq!(s_fast.encoded_bytes(), s_gen.encoded_bytes());
    }

    #[test]
    fn prop_write_relabel_same_batch_two_ranges_distinct_values_byte_exact(
        labels in arb_label_set().prop_map(|mut ls| {
            ls.sort_by(|a, b| a.name.cmp(&b.name));
            ls
        }),
        ts in arb_timestamp(),
        v1 in arb_f64_interesting(),
        v2 in arb_f64_interesting(),
        configs in prop_vec(arb_relabel_rule(true), 1..=3),
    ) {
        // Two series with identical labels and timestamps but distinct values,
        // selected as two separate ranges from the same batch: lengths alone
        // would match even if values were swapped or duplicated.
        let series = vec![
            TimeSeries {
                labels: labels.clone(),
                sample: Sample { value: v1, timestamp: ts },
                identity_hash: 0,
                histogram: None,
            },
            TimeSeries {
                labels,
                sample: Sample { value: v2, timestamp: ts },
                identity_hash: 0,
                histogram: None,
            },
        ];
        let batch = Arc::new(SeriesBatch::from_timeseries(&series));
        let taken = vec![(Arc::clone(&batch), 0..1), (Arc::clone(&batch), 1..2)];
        let mut s_fast = BenchWriteRelabelScratch::default();
        let mut s_gen = BenchWriteRelabelScratch::default();
        let _ = remote_write::bench_write_relabel_v2(&taken, &configs, &mut s_fast, false);
        let _ = remote_write::bench_write_relabel_v2(&taken, &configs, &mut s_gen, true);
        prop_assert_eq!(s_fast.encoded_bytes(), s_gen.encoded_bytes());
    }

    #[test]
    fn prop_build_targets_prefilter_matches_full_relabel(
        groups in prop_vec(
            (
                prop_vec(
                    prop::sample::select(&["10.0.0.1:8080", "10.0.0.2:9090", "fd00::1", "[::1]:8080"]),
                    0..=3,
                ),
                prop_vec(
                    (
                        prop::sample::select(&[
                            "__meta_kubernetes_namespace",
                            "__meta_kubernetes_pod_name",
                            "__meta_kubernetes_service_name",
                            "__scheme__",
                            "__metrics_path__",
                            "job",
                        ]),
                        prop::sample::select(&["default", "prod", "app-a", "app-b", "https", "/m", ""]),
                    ),
                    0..=4,
                ),
            ),
            0..=6,
        ),
        configs in prop_vec(arb_relabel_rule(true), 0..=4),
    ) {
        let target_groups: Vec<TargetGroup> = groups
            .into_iter()
            .map(|(targets, pairs)| TargetGroup {
                targets: targets.into_iter().map(str::to_owned).collect(),
                labels: pairs
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect::<BTreeMap<_, _>>(),
            })
            .collect();

        // Compare pre-filtered `build_targets` against a config where a no-op
        // leading `labeldrop: ^$` disables the leading filter fast path.
        let noop_rule = RelabelConfig {
            regex: AnchoredRegex::new("^$").expect("valid regex"),
            action: Action::LabelDrop,
            ..Default::default()
        };
        let mut unprefiltered_configs = Vec::with_capacity(configs.len() + 1);
        unprefiltered_configs.push(noop_rule);
        unprefiltered_configs.extend(configs.iter().cloned());

        let mut params = HashMap::new();
        params.insert("collect".to_owned(), vec!["cpu".to_owned(), "mem".to_owned()]);
        let job_fast = ScrapeConfig {
            job_name: "prop-job".to_owned(),
            params: params.clone(),
            relabel_configs: configs,
            ..Default::default()
        };
        let job_full = ScrapeConfig {
            job_name: "prop-job".to_owned(),
            params,
            relabel_configs: unprefiltered_configs,
            ..Default::default()
        };
        let global = GlobalConfig::default();
        prop_assert_eq!(
            crate::scrape::bench_build_targets(&job_fast, &global, &target_groups),
            crate::scrape::bench_build_targets(&job_full, &global, &target_groups)
        );
    }

    #[test]
    fn prop_config_duration_and_size_parsers_no_panic(s in any::<String>()) {
        let _ = PromDuration::parse(&s);
        let _ = PromSize::parse(&s);
    }

    #[test]
    fn prop_anchored_regex_matches_std_regex(
        pattern in prop_oneof![
            Just(".*".to_owned()),
            Just("(.*)".to_owned()),
            Just(".+".to_owned()),
            Just("(.+)".to_owned()),
            Just(String::new()),
            Just("literal_abc".to_owned()),
            Just("prefix_.*".to_owned()),
            Just("prefix_(.*)".to_owned()),
            Just("([^:]+):.*".to_owned()),
            Just("([^/]+)/.*".to_owned()),
            Just("a|b|c".to_owned()),
            Just("(a|b|c|d|e|f|g|h|i|j|k)".to_owned()),
            Just("a||b".to_owned()),
            Just("^[a-z]+_[0-9]+$".to_owned()),
            prop_vec(
                prop::sample::select(&["a", "b", "foo", "bar", "0", "x_y", ""]),
                1..=12,
            )
            .prop_map(|parts| parts.join("|")),
        ],
        input in prop_oneof![
            prop::sample::select(&[
                "",
                "a",
                "k",
                "literal_abc",
                "prefix_",
                "prefix_123",
                "prefix_123\n456",
                "host:8080",
                ":8080",
                "host:8080\nline2",
                "a/b/c",
                "foo_42",
                "日本語:9090",
                "line1\r\nline2",
            ])
            .prop_map(str::to_owned),
            any::<String>(),
        ],
    ) {
        let anchored = AnchoredRegex::new(&pattern).expect("generated pattern is valid");
        // Prometheus compiles relabel regexes as `^(?s:...)$`: `.` matches `\n`.
        let reference = regex::Regex::new(&format!(
            "^(?s:{})$",
            crate::relabel::go_regex_to_rust(&pattern).expect("generated pattern is valid")
        ))
        .expect("reference compiles");
        prop_assert_eq!(
            anchored.matches(&input),
            reference.is_match(&input),
            "AnchoredRegex mismatch for pattern={:?} input={:?}",
            pattern,
            input
        );
    }

    #[test]
    fn prop_protobuf_float_and_int_native_histogram_invariants(
        is_float in prop::bool::ANY,
        schema in prop_oneof![-4i32..=12, Just(72i32), Just(i32::MAX)],
        bucket_limit in prop_oneof![Just(0u32), Just(2u32), Just(6u32)],
        pos_counts in prop_vec(0u32..=20, 1..=6),
        neg_counts in prop_vec(0u32..=20, 0..=4),
        zero_count in 0u32..=10,
        zero_threshold in prop_oneof![Just(0.0), Just(1e-128), Just(0.01)],
    ) {
        let mut h = dto::Histogram {
            schema: Some(schema),
            zero_threshold: Some(zero_threshold),
            sample_sum: Some(42.5),
            positive_span: vec![dto::BucketSpan {
                offset: Some(-2),
                length: Some(u32::try_from(pos_counts.len()).unwrap_or(0)),
            }],
            negative_span: if neg_counts.is_empty() {
                Vec::new()
            } else {
                vec![dto::BucketSpan {
                    offset: Some(0),
                    length: Some(u32::try_from(neg_counts.len()).unwrap_or(0)),
                }]
            },
            ..dto::Histogram::default()
        };
        let total_pos: u64 = pos_counts.iter().map(|&c| u64::from(c)).sum();
        let total_neg: u64 = neg_counts.iter().map(|&c| u64::from(c)).sum();
        let total = total_pos + total_neg + u64::from(zero_count);
        if is_float {
            #[expect(clippy::cast_precision_loss, reason = "small bounded test counts")]
            {
                h.sample_count_float = Some(total as f64);
                h.zero_count_float = Some(f64::from(zero_count));
                h.positive_count = pos_counts.iter().map(|&c| f64::from(c)).collect();
                h.negative_count = neg_counts.iter().map(|&c| f64::from(c)).collect();
            }
        } else {
            h.sample_count = Some(total);
            h.zero_count = Some(u64::from(zero_count));
            let mut prev = 0i64;
            for &c in &pos_counts {
                let c = i64::from(c);
                h.positive_delta.push(c - prev);
                prev = c;
            }
            let mut prev = 0i64;
            for &c in &neg_counts {
                let c = i64::from(c);
                h.negative_delta.push(c - prev);
                prev = c;
            }
        }

        let fam = dto::MetricFamily {
            name: Some("prop_native_hist".to_owned()),
            help: None,
            r#type: Some(dto::MetricType::Histogram as i32),
            metric: vec![dto::Metric {
                histogram: Some(h),
                ..dto::Metric::default()
            }],
        };
        let mut wire = Vec::new();
        fam.encode_length_delimited(&mut wire).expect("encode");
        let opts = protobuf::Options {
            honor_timestamps: true,
            native_histograms: true,
            classic_histograms: false,
            bucket_limit,
            name_validation: NameValidationScheme::Legacy,
        };
        let owned = protobuf::parse(&wire, 1_000, opts);
        let batch = protobuf::parse_batch(&wire, 1_000, opts);
        match (owned, batch) {
            (Ok(left), Ok(right)) => {
                assert_series_eq(&left, &right.to_timeseries())?;
                let hist = left[0].histogram.as_ref().expect("native histogram");
                prop_assert!(hist.schema <= 8 && hist.schema >= -4);
                prop_assert_eq!(matches!(hist.count, HistogramCount::Float(_)), is_float);
                if bucket_limit > 0 {
                    let count = hist.positive_deltas.len()
                        + hist.positive_counts.len()
                        + hist.negative_deltas.len()
                        + hist.negative_counts.len();
                    prop_assert!(count <= bucket_limit as usize);
                }
                // Total bucket count must be conserved across any resolution reduction.
                if is_float {
                    let got_pos: f64 = hist.positive_counts.iter().sum();
                    let got_neg: f64 = hist.negative_counts.iter().sum();
                    #[expect(clippy::cast_precision_loss, reason = "small integer sum")]
                    {
                        prop_assert!((got_pos - total_pos as f64).abs() < 1e-6);
                        prop_assert!((got_neg - total_neg as f64).abs() < 1e-6);
                    }
                } else {
                    let got_pos = sum_deltas(&hist.positive_deltas);
                    let got_neg = sum_deltas(&hist.negative_deltas);
                    prop_assert_eq!(got_pos, total_pos);
                    prop_assert_eq!(got_neg, total_neg);
                }
            }
            (Err(_), Err(_)) => {}
            (o, b) => prop_assert!(false, "divergence: owned={} batch={}", o.is_ok(), b.is_ok()),
        }
    }

    #[test]
    fn prop_rw1_rw2_wire_decode_roundtrip(series in prop_vec(arb_timeseries(), 1..=10)) {
        let batch = SeriesBatch::from_timeseries(&series);

        // RW1.0 encode -> decode via prost DTO -> compare every series.
        let mut v1_wire = Vec::new();
        batch.encode_v1_into(0..batch.len(), &mut v1_wire);
        let decoded_v1 = wire_dto::Rw1WriteRequest::decode(v1_wire.as_slice())
            .expect("valid RW1.0 protobuf wire");
        prop_assert_eq!(decoded_v1.timeseries.len(), series.len());
        for (orig, dec) in series.iter().zip(&decoded_v1.timeseries) {
            let dec_labels: Vec<Label> = dec
                .labels
                .iter()
                .map(|l| Label::new(l.name.as_str(), l.value.as_str()))
                .collect();
            prop_assert_eq!(&dec_labels, &orig.labels);
            if orig.histogram.is_none() {
                prop_assert_eq!(dec.samples.len(), 1);
                prop_assert_eq!(dec.samples[0].timestamp, orig.sample.timestamp);
                // Proto3 omits both +0.0 and -0.0, decoding as 0.0.
                let expected_val = if orig.sample.value == 0.0 {
                    0.0
                } else {
                    orig.sample.value
                };
                prop_assert!(f64_eq_nan(dec.samples[0].value, expected_val));
            } else {
                prop_assert_eq!(dec.histograms.len(), 1);
                prop_assert_eq!(dec.histograms[0].timestamp, orig.sample.timestamp);
            }
        }

        // RW2.0 encode -> decode via prost DTO -> resolve symbol refs -> compare.
        let mut v2_wire = Vec::new();
        let mut scratch = BatchV2Scratch::default();
        batch.encode_v2_into(0..batch.len(), &mut v2_wire, &mut scratch);
        let decoded_v2 = wire_dto::Rw2Request::decode(v2_wire.as_slice())
            .expect("valid RW2.0 protobuf wire");
        prop_assert!(!decoded_v2.symbols.is_empty());
        prop_assert_eq!(decoded_v2.symbols[0].as_str(), "");
        prop_assert_eq!(decoded_v2.timeseries.len(), series.len());
        for (orig, dec) in series.iter().zip(&decoded_v2.timeseries) {
            prop_assert_eq!(dec.labels_refs.len(), orig.labels.len() * 2);
            let mut dec_labels = Vec::with_capacity(orig.labels.len());
            for &[k_idx, v_idx] in dec.labels_refs.as_chunks::<2>().0 {
                let k = &decoded_v2.symbols[k_idx as usize];
                let v = &decoded_v2.symbols[v_idx as usize];
                dec_labels.push(Label::new(k.as_str(), v.as_str()));
            }
            prop_assert_eq!(&dec_labels, &orig.labels);
            if orig.histogram.is_none() {
                prop_assert_eq!(dec.samples.len(), 1);
                prop_assert_eq!(dec.samples[0].timestamp, orig.sample.timestamp);
                let expected_val = if orig.sample.value == 0.0 {
                    0.0
                } else {
                    orig.sample.value
                };
                prop_assert!(f64_eq_nan(dec.samples[0].value, expected_val));
            } else {
                prop_assert_eq!(dec.histograms.len(), 1);
                prop_assert_eq!(dec.histograms[0].timestamp, orig.sample.timestamp);
            }
        }
    }

    #[test]
    fn prop_finalize_batch_invariants_and_reference_parity(
        lines in prop_vec(arb_text_line(false), 1..=8),
        target_pairs in prop_vec(
            (
                prop::sample::select(&["job", "instance", "env", "pod"]),
                prop::sample::select(&["svc", "10.0.0.1:8080", "prod", "pod-0"]),
            ),
            1..=3,
        ),
        ext_pairs in prop_vec(
            (
                prop::sample::select(&["cluster", "region", "job", "exported_job", "exported_env"]),
                prop::sample::select(&["eu", "us", "ext-val"]),
            ),
            0..=3,
        ),
        honor_labels in prop::bool::ANY,
        relabels in prop_vec(arb_relabel_rule(false), 0..=3),
    ) {
        let body = lines.concat();
        let target_labels = dedup_pairs(target_pairs);
        let external_labels = dedup_pairs(ext_pairs);

        let actual = crate::scrape::finalize_for_test(
            &body,
            target_labels.clone(),
            external_labels.clone(),
            honor_labels,
            relabels.clone(),
        );
        let expected = reference_finalize(
            &body,
            &target_labels,
            &external_labels,
            honor_labels,
            &relabels,
        );

        prop_assert_eq!(actual.len(), expected.len());
        for (a, e) in actual.iter().zip(&expected) {
            // Strictly sorted with zero duplicate label names and zero empty values.
            prop_assert!(a.labels.windows(2).all(|w| w[0].name < w[1].name));
            prop_assert!(a.labels.iter().all(|l| !l.value.is_empty()));
            prop_assert_eq!(&a.labels, &e.labels);
            prop_assert_eq!(a.sample.timestamp, e.sample.timestamp);
            prop_assert!(f64_eq_nan(a.sample.value, e.sample.value));
        }
    }

    #[test]
    fn prop_series_tracker_staleness_invariants(
        scrapes in prop_vec(
            prop_vec(
                (
                    prop::sample::select(&["m1", "m2", "m3", "m4"]),
                    prop::sample::select(&["1", "2"]),
                    prop::sample::select(&["x", "y"]),
                    prop::bool::ANY, // reorder labels
                    prop::bool::ANY, // explicit ts (including == start_ms)
                ),
                0..=5,
            ),
            2..=4,
        ),
        drop_tmp in prop::bool::ANY,
    ) {
        let mut bodies: Vec<(String, i64)> = Vec::with_capacity(scrapes.len());
        for (step, specs) in scrapes.into_iter().enumerate() {
            let start_ms = 1_000 * i64::try_from(step + 1).unwrap_or(1);
            let mut body = String::new();
            for (idx, (m, a, tmp, reorder, explicit)) in specs.into_iter().enumerate() {
                if reorder {
                    let _ = write!(body, "{m}{{tmp=\"{tmp}\",a=\"{a}\"}} {}", idx + 1);
                } else {
                    let _ = write!(body, "{m}{{a=\"{a}\",tmp=\"{tmp}\"}} {}", idx + 1);
                }
                if explicit {
                    // Deliberately stamp `start_ms` itself to test `has_explicit_timestamp`.
                    let _ = write!(body, " {start_ms}");
                }
                body.push('\n');
            }
            bodies.push((body, start_ms));
        }
        let relabels = if drop_tmp {
            vec![RelabelConfig {
                action: Action::LabelDrop,
                regex: AnchoredRegex::new("tmp").expect("valid"),
                ..Default::default()
            }]
        } else {
            Vec::new()
        };
        let borrowed: Vec<(&str, i64)> = bodies.iter().map(|(s, ts)| (s.as_str(), *ts)).collect();
        let steps = crate::scrape::run_staleness_sequence_for_test(&borrowed, relabels);

        for (step_idx, (live, markers, _added)) in steps.iter().enumerate() {
            // Invariant 1: every marker must carry StaleNaN and never collide
            // with any live series emitted in the same scrape.
            for marker in markers {
                prop_assert!(crate::model::is_stale_nan(marker.sample.value));
                prop_assert!(
                    !live.iter().any(|l| l.labels == marker.labels),
                    "false StaleNaN for live series at step {}: {:?}",
                    step_idx,
                    marker.labels
                );
            }
        }
    }

    #[test]
    fn prop_sd_k8s_targets_determinism_and_invariants(
        pod_specs in prop_vec(
            (
                prop::sample::select(&["10.0.0.1", "10.0.0.2", "fd00::1", "fd00::2"]),
                prop::sample::select(&["node-a", "node-b"]),
                8080i32..=8083i32,
                prop::bool::ANY, // extra uncovered port
            ),
            1..=5,
        ),
        attach_node in prop::bool::ANY,
    ) {
        let (pods, services, slices, nodes) = build_k8s_fixtures(&pod_specs);
        let svc_map: HashMap<(&str, &str), &Arc<k8s_openapi::api::core::v1::Service>> = services
            .iter()
            .filter_map(|s| Some(((s.metadata.namespace.as_deref()?, s.metadata.name.as_deref()?), s)))
            .collect();
        let pod_map: HashMap<(&str, &str), &Arc<k8s_openapi::api::core::v1::Pod>> = pods
            .iter()
            .filter_map(|p| Some(((p.metadata.namespace.as_deref()?, p.metadata.name.as_deref()?), p)))
            .collect();
        let node_map: HashMap<&str, &Arc<k8s_openapi::api::core::v1::Node>> = nodes
            .iter()
            .filter_map(|n| Some((n.metadata.name.as_deref()?, n)))
            .collect();
        let nodes_opt = attach_node.then_some(&node_map);

        let rev_pods: Vec<_> = pods.iter().rev().cloned().collect();
        let rev_slices: Vec<_> = slices
            .iter()
            .rev()
            .map(|slice| {
                let mut cloned = (**slice).clone();
                if let Some(endpoints) = &mut cloned.endpoints {
                    endpoints.reverse();
                }
                Arc::new(cloned)
            })
            .collect();

        let pods_fwd = crate::sd_k8s::targets::pod_target_groups(&pods, nodes_opt);
        let pods_rev = crate::sd_k8s::targets::pod_target_groups(&rev_pods, nodes_opt);
        prop_assert_eq!(&pods_fwd, &pods_rev);

        let es_fwd = crate::sd_k8s::targets::endpointslice_target_groups(
            &slices, &svc_map, &pod_map, nodes_opt,
        );
        let es_rev = crate::sd_k8s::targets::endpointslice_target_groups(
            &rev_slices, &svc_map, &pod_map, nodes_opt,
        );
        prop_assert_eq!(&es_fwd, &es_rev);

        for group in pods_fwd.iter().chain(&es_fwd) {
            for name in group.labels.keys() {
                prop_assert!(parser::is_valid_name(name, false), "invalid k8s label {name:?}");
            }
        }
        for group in &pods_fwd {
            if attach_node {
                prop_assert!(group.labels.contains_key("__meta_kubernetes_node_name"));
            }
            if group.labels.contains_key("__meta_kubernetes_pod_container_name") {
                prop_assert!(group.labels.contains_key("__meta_kubernetes_pod_container_id"));
            }
        }
        for group in &es_fwd {
            // Like Prometheus, only targets built from a slice endpoint carry
            // node metadata; extra pod-port targets do not. Neither carries a
            // container ID (that is a pod-role label).
            if attach_node && group.labels.contains_key("__meta_kubernetes_endpointslice_port") {
                prop_assert!(group.labels.contains_key("__meta_kubernetes_node_name"));
            }
            prop_assert!(!group.labels.contains_key("__meta_kubernetes_pod_container_id"));
        }
    }
}

fn sum_deltas(deltas: &[i64]) -> u64 {
    let mut acc = 0i64;
    let mut total = 0u64;
    for &d in deltas {
        acc += d;
        total += u64::try_from(acc).unwrap_or(0);
    }
    total
}

fn dedup_pairs(pairs: Vec<(&str, &str)>) -> Vec<Label> {
    let mut seen: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for (k, v) in pairs {
        if !seen.contains(&k) {
            seen.push(k);
            out.push(Label::new(k, v));
        }
    }
    out
}

fn reference_finalize(
    body: &str,
    target_labels: &[Label],
    external_labels: &[Label],
    honor_labels: bool,
    relabels: &[RelabelConfig],
) -> Vec<TimeSeries> {
    let parsed = parser::parse(body, 1_700_000_000_000, true).expect("parse");
    let mut out = Vec::new();
    for mut ts in parsed {
        // An empty scraped label equals an absent one, except that under
        // `honor_labels` it keeps the target label out.
        if !honor_labels {
            ts.labels.retain(|l| !l.value.is_empty());
        }
        // Merge target labels matching Prometheus's `applyTargetLabels` +
        // `resolveConflictingExposedLabels`.
        let mut conflicts: Vec<(String, compact_str::CompactString)> = Vec::new();
        for t in target_labels {
            if let Some(pos) = ts.labels.iter().position(|l| l.name == t.name) {
                if !honor_labels {
                    let old_val = std::mem::replace(&mut ts.labels[pos].value, t.value.clone());
                    conflicts.push((t.name.to_string(), old_val));
                }
            } else {
                ts.labels.push(t.clone());
            }
        }
        conflicts.sort_by_key(|(name, _)| name.len());
        for (mut name, old_val) in conflicts {
            loop {
                name.insert_str(0, "exported_");
                if !ts.labels.iter().any(|l| l.name == name.as_str()) {
                    ts.labels.push(Label::new(name, old_val));
                    break;
                }
            }
        }
        ts.labels.retain(|l| !l.value.is_empty());
        // Relabel + empty strip.
        let Some(mut labels) = relabel::process(ts.labels, relabels) else {
            continue;
        };
        if labels.is_empty() {
            continue;
        }
        // External labels (only where absent).
        for ext in external_labels {
            if !labels.iter().any(|l| l.name == ext.name) {
                labels.push(ext.clone());
            }
        }
        labels.sort_by(|a, b| a.name.cmp(&b.name));
        ts.labels = labels;
        out.push(ts);
    }
    out
}

fn build_k8s_pod_and_endpoint(
    i: usize,
    ip: &str,
    node_name: &str,
    port: i32,
    extra_port: bool,
) -> (
    Arc<k8s_openapi::api::core::v1::Pod>,
    k8s_openapi::api::discovery::v1::Endpoint,
) {
    use k8s_openapi::{
        api::{
            core::v1::{
                Container,
                ContainerPort,
                ContainerStatus,
                ObjectReference,
                Pod,
                PodSpec,
                PodStatus,
            },
            discovery::v1::Endpoint,
        },
        apimachinery::pkg::apis::meta::v1::ObjectMeta,
    };

    let pod_name = format!("pod-{i}");
    let mut ports = vec![ContainerPort {
        container_port: port,
        name: Some("http".to_owned()),
        protocol: Some("TCP".to_owned()),
        ..Default::default()
    }];
    if extra_port {
        ports.push(ContainerPort {
            container_port: 9099,
            name: Some("metrics".to_owned()),
            protocol: Some("TCP".to_owned()),
            ..Default::default()
        });
    }
    let pod = Arc::new(Pod {
        metadata: ObjectMeta {
            name: Some(pod_name.clone()),
            namespace: Some("default".to_owned()),
            labels: Some(BTreeMap::from([(
                "app.k8s/name".to_owned(),
                "demo".to_owned(),
            )])),
            ..Default::default()
        },
        spec: Some(PodSpec {
            node_name: Some(node_name.to_owned()),
            containers: vec![Container {
                name: "app".to_owned(),
                image: Some("demo:v1".to_owned()),
                ports: Some(ports),
                ..Default::default()
            }],
            ..Default::default()
        }),
        status: Some(PodStatus {
            pod_ip: Some(ip.to_owned()),
            container_statuses: Some(vec![ContainerStatus {
                name: "app".to_owned(),
                container_id: Some(format!("containerd://id-{i}")),
                ..Default::default()
            }]),
            ..Default::default()
        }),
    });
    let endpoint = Endpoint {
        addresses: vec![ip.to_owned()],
        node_name: Some(node_name.to_owned()),
        target_ref: Some(ObjectReference {
            kind: Some("Pod".to_owned()),
            namespace: Some("default".to_owned()),
            name: Some(pod_name),
            ..Default::default()
        }),
        ..Default::default()
    };
    (pod, endpoint)
}

#[expect(
    clippy::type_complexity,
    reason = "test fixture tuple of K8s objects for property test"
)]
fn build_k8s_fixtures(
    pod_specs: &[(&str, &str, i32, bool)],
) -> (
    Vec<Arc<k8s_openapi::api::core::v1::Pod>>,
    Vec<Arc<k8s_openapi::api::core::v1::Service>>,
    Vec<Arc<k8s_openapi::api::discovery::v1::EndpointSlice>>,
    Vec<Arc<k8s_openapi::api::core::v1::Node>>,
) {
    use k8s_openapi::{
        api::{
            core::v1::{
                Node,
                Service,
            },
            discovery::v1::{
                EndpointPort,
                EndpointSlice,
            },
        },
        apimachinery::pkg::apis::meta::v1::ObjectMeta,
    };

    let (pods, mut endpoints): (Vec<_>, Vec<_>) = pod_specs
        .iter()
        .enumerate()
        .map(|(i, &(ip, node, port, extra))| build_k8s_pod_and_endpoint(i, ip, node, port, extra))
        .unzip();
    let services = vec![Arc::new(Service {
        metadata: ObjectMeta {
            name: Some("svc".to_owned()),
            namespace: Some("default".to_owned()),
            ..Default::default()
        },
        ..Default::default()
    })];
    let make_slice = |name: &str, eps| {
        Arc::new(EndpointSlice {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                namespace: Some("default".to_owned()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".to_owned(),
                    "svc".to_owned(),
                )])),
                ..Default::default()
            },
            address_type: "IPv4".to_owned(),
            endpoints: Some(eps),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                port: Some(8080),
                protocol: Some("TCP".to_owned()),
                ..Default::default()
            }]),
        })
    };
    let tail = endpoints.split_off(endpoints.len() / 2);
    let slices = if endpoints.is_empty() {
        vec![make_slice("svc-slice-0", tail)]
    } else {
        vec![
            make_slice("svc-slice-0", endpoints),
            make_slice("svc-slice-1", tail),
        ]
    };
    let nodes = ["node-a", "node-b"]
        .into_iter()
        .map(|name| {
            Arc::new(Node {
                metadata: ObjectMeta {
                    name: Some(name.to_owned()),
                    labels: Some(BTreeMap::from([(
                        "topology.k8s/zone".to_owned(),
                        "z1".to_owned(),
                    )])),
                    ..Default::default()
                },
                ..Default::default()
            })
        })
        .collect();
    (pods, services, slices, nodes)
}

/// Minimal `prost` DTOs for independent wire-level round-trip decoding of
/// RW1.0 (`prometheus.WriteRequest`) and RW2.0
/// (`io.prometheus.write.v2.Request`).
mod wire_dto {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Rw1WriteRequest {
        #[prost(message, repeated, tag = "1")]
        pub timeseries: Vec<Rw1TimeSeries>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Rw1TimeSeries {
        #[prost(message, repeated, tag = "1")]
        pub labels: Vec<Rw1Label>,
        #[prost(message, repeated, tag = "2")]
        pub samples: Vec<RwSample>,
        #[prost(message, repeated, tag = "4")]
        pub histograms: Vec<RwHistogram>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Rw1Label {
        #[prost(string, tag = "1")]
        pub name: String,
        #[prost(string, tag = "2")]
        pub value: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct RwSample {
        #[prost(double, tag = "1")]
        pub value: f64,
        #[prost(int64, tag = "2")]
        pub timestamp: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct RwHistogram {
        #[prost(int64, tag = "15")]
        pub timestamp: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Rw2Request {
        #[prost(string, repeated, tag = "4")]
        pub symbols: Vec<String>,
        #[prost(message, repeated, tag = "5")]
        pub timeseries: Vec<Rw2TimeSeries>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Rw2TimeSeries {
        #[prost(uint32, repeated, tag = "1")]
        pub labels_refs: Vec<u32>,
        #[prost(message, repeated, tag = "2")]
        pub samples: Vec<RwSample>,
        #[prost(message, repeated, tag = "3")]
        pub histograms: Vec<RwHistogram>,
    }
}
