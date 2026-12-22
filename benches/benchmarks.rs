//! Criterion benchmarks for the hot paths: exposition parsing, relabeling,
//! and remote-write encoding (protobuf + snappy).

use std::{
    fmt::Write as _,
    hint::black_box,
};

use criterion::{
    Criterion,
    Throughput,
    criterion_group,
    criterion_main,
};
use prometheus_scrape_rs::{
    batch::{
        BatchV2Scratch,
        LabelRef,
        SeriesBatch,
        SeriesEntry,
        SortScratch,
        StringInterner,
    },
    model::{
        Label,
        Sample,
        TimeSeries,
        WriteRequest,
        sort_labels,
    },
    parser,
    protobuf::{
        self,
        dto,
    },
    relabel::{
        self,
        RelabelConfig,
    },
    remote_write::{
        V2Scratch,
        compress_snappy,
        encode_v2_into,
    },
};
use prost::Message as _;

/// Same allocator as the shipped binary so numbers reflect production.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// A realistic scrape body: counters, gauges, and histograms with HELP/TYPE
/// comments, roughly what a `node_exporter` or app endpoint produces.
fn scrape_body(series: usize) -> String {
    let mut body = String::with_capacity(series * 96);
    body.push_str("# HELP http_requests_total Total HTTP requests.\n");
    body.push_str("# TYPE http_requests_total counter\n");
    for i in 0..series / 2 {
        let _ = writeln!(
            body,
            "http_requests_total{{method=\"GET\",code=\"200\",path=\"/api/v1/resource/{i}\"}} {}",
            i * 3 + 1
        );
    }
    body.push_str("# HELP request_duration_seconds Request latency.\n");
    body.push_str("# TYPE request_duration_seconds histogram\n");
    let buckets = ["0.005", "0.01", "0.05", "0.1", "0.5", "1", "+Inf"];
    let mut emitted = body.matches('\n').count();
    let mut handler = 0usize;
    while emitted < series {
        for le in &buckets {
            let _ = writeln!(
                body,
                "request_duration_seconds_bucket{{handler=\"h{handler}\",le=\"{le}\"}} {emitted}"
            );
            emitted += 1;
        }
        handler += 1;
    }
    body
}

/// [`scrape_body`] with UTF-8 names (text format 1.0.0): every metric name
/// and one label name per series contain dots, so they are quoted. Same
/// series count and label shape, to price the quoted-name path against the
/// legacy one.
fn scrape_body_utf8(series: usize) -> String {
    let mut body = String::with_capacity(series * 112);
    body.push_str("# HELP \"http.requests.total\" Total HTTP requests.\n");
    body.push_str("# TYPE \"http.requests.total\" counter\n");
    for i in 0..series / 2 {
        let _ = writeln!(
            body,
            "{{\"http.requests.total\",method=\"GET\",code=\"200\",\"url.path\"=\"/api/v1/\
             resource/{i}\"}} {}",
            i * 3 + 1
        );
    }
    body.push_str("# TYPE \"request.duration.seconds\" histogram\n");
    let buckets = ["0.005", "0.01", "0.05", "0.1", "0.5", "1", "+Inf"];
    let mut emitted = body.matches('\n').count();
    let mut handler = 0usize;
    while emitted < series {
        for le in &buckets {
            let _ = writeln!(
                body,
                "{{\"request.duration.seconds_bucket\",\"http.handler\"=\"h{handler}\",le=\"{le}\"\
                 }} {emitted}"
            );
            emitted += 1;
        }
        handler += 1;
    }
    body
}

fn bench_parser(c: &mut Criterion) {
    let mut group = c.benchmark_group("parser");
    for series in [100usize, 1_000, 10_000] {
        let body = scrape_body(series);
        group.throughput(Throughput::Bytes(body.len() as u64));
        group.bench_function(format!("parse_{series}_series"), |b| {
            b.iter(|| parser::parse(black_box(&body), 1_700_000_000_000, true));
        });
    }
    let body = scrape_body_utf8(10_000);
    let parsed = parser::parse(&body, 1_700_000_000_000, true).expect("utf8 body parses");
    // The generator counts comment lines too, so a few short of 10 000.
    assert!(
        parsed.len() > 9_990,
        "utf8 body must not hit the error path"
    );
    group.throughput(Throughput::Bytes(body.len() as u64));
    group.bench_function("parse_10000_series_utf8_names", |b| {
        b.iter(|| parser::parse(black_box(&body), 1_700_000_000_000, true));
    });
    group.finish();
}

fn relabel_configs() -> Vec<RelabelConfig> {
    let yaml = r#"
- source_labels: [__name__]
  regex: "http_.*"
  action: keep
- source_labels: [method, code]
  separator: "_"
  target_label: method_code
- regex: "path"
  action: labeldrop
"#;
    serde_saphyr::from_str(yaml).expect("static relabel config is valid")
}

fn bench_relabel(c: &mut Criterion) {
    let configs = relabel_configs();
    let labels: Vec<Label> = vec![
        Label::new("__name__", "http_requests_total"),
        Label::new("method", "GET"),
        Label::new("code", "200"),
        Label::new("path", "/api/v1/resource/42"),
        Label::new("instance", "app-1:8080"),
        Label::new("job", "app"),
    ];
    c.bench_function("relabel/6_labels_3_rules", |b| {
        b.iter_batched(
            || labels.clone(),
            |labels| relabel::process(black_box(labels), black_box(&configs)),
            criterion::BatchSize::SmallInput,
        );
    });

    let pgo_configs: Vec<RelabelConfig> = serde_saphyr::from_str(
        r#"
- source_labels: [__name__]
  regex: "go_gc_duration_seconds.*"
  action: drop
- source_labels: [__name__, le]
  separator: "@"
  target_label: __tmp_bucket
- source_labels: [instance]
  regex: "([^:]+):.*"
  target_label: host
  replacement: "${1}"
- regex: "__tmp_.*"
  action: labeldrop
"#,
    )
    .expect("static pgo relabel config is valid");
    let pgo_labels: Vec<Label> = vec![
        Label::new("__name__", "http_requests_total"),
        Label::new("method", "GET"),
        Label::new("code", "200"),
        Label::new("le", "0.5"),
        Label::new("instance", "node-1.example.com:9100"),
        Label::new("job", "training"),
        Label::new("cluster", "pgo"),
    ];
    c.bench_function("relabel/pgo_7_labels_4_rules", |b| {
        b.iter_batched(
            || pgo_labels.clone(),
            |labels| relabel::process(black_box(labels), black_box(&pgo_configs)),
            criterion::BatchSize::SmallInput,
        );
    });

    // The batch path live scrapes take, relabeling only.
    for name in ["cilium-agent", "mimir", "node-exporter"] {
        let path = format!("{}/pgo-corpus/{name}.prom", env!("CARGO_MANIFEST_DIR"));
        let body = std::fs::read_to_string(path).expect("read corpus body");
        let mut relabeler = relabel::BatchRelabeler::default();
        let mut line = Vec::new();
        c.bench_function(&format!("relabel/batch_corpus_{name}"), |b| {
            b.iter_batched(
                // Relabeling interns new strings into the batch, so each
                // iteration needs a freshly parsed one, as in a scrape.
                || {
                    let mut interner = StringInterner::default();
                    let mut batch =
                        parser::parse_batch_with_options(&body, 0, true, false, &mut interner)
                            .expect("corpus body parses");
                    let instance = LabelRef {
                        name: interner.intern(&mut batch.arena, "instance"),
                        value: interner.intern(&mut batch.arena, "node-1.example.com:9100"),
                    };
                    (batch, interner, instance)
                },
                |(mut batch, mut interner, instance)| {
                    relabeler.prepare(&pgo_configs, &batch.arena, &interner);
                    let mut kept = 0usize;
                    for entry in &batch.series {
                        let start = entry.label_start as usize;
                        line.clear();
                        line.extend_from_slice(
                            &batch.labels[start..start + entry.label_len as usize],
                        );
                        line.push(instance);
                        if relabeler.process(
                            &mut line,
                            &mut batch.arena,
                            &mut interner,
                            &pgo_configs,
                        ) {
                            kept += line.len();
                        }
                    }
                    // Returned so that dropping them is not timed.
                    (kept, batch, interner)
                },
                criterion::BatchSize::LargeInput,
            );
        });
    }
}

fn write_request(series: usize) -> WriteRequest {
    WriteRequest {
        timeseries: (0..series)
            .map(|i| TimeSeries {
                labels: vec![
                    Label::new("__name__", "http_requests_total"),
                    Label::new("code", "200"),
                    Label::new("instance", "app-1:8080"),
                    Label::new("job", "app"),
                    Label::new("path", format!("/api/v1/resource/{i}")),
                ],
                sample: Sample {
                    value: 42.0,
                    timestamp: 1_700_000_000_000 + i64::try_from(i).unwrap_or(0),
                },
                identity_hash: 0,
                histogram: None,
            })
            .collect(),
    }
}

fn bench_encode(c: &mut Criterion) {
    let mut group = c.benchmark_group("remote_write_encode");
    for series in [500usize, 2_000] {
        let request = write_request(series);
        group.throughput(Throughput::Elements(series as u64));
        group.bench_function(format!("protobuf_snappy_{series}_series"), |b| {
            let mut proto_buf = Vec::new();
            let mut encoder = snap::raw::Encoder::new();
            b.iter(|| {
                proto_buf.clear();
                black_box(&request).encode_into(&mut proto_buf);
                black_box(
                    encoder
                        .compress_vec(&proto_buf)
                        .expect("snappy compress cannot fail"),
                );
            });
        });
    }
    group.finish();
}

fn bench_encode_v2(c: &mut Criterion) {
    let body = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pgo-corpus/cilium-agent.prom"),
    )
    .expect("committed corpus is readable");
    let target_labels = [
        Label::new("cluster", "prod"),
        Label::new("instance", "10.0.0.1:9962"),
        Label::new("job", "cilium-agent"),
    ];
    let mut batch = parser::parse(&body, 1_700_000_000_000, true).expect("corpus parses");
    for series in &mut batch {
        series.labels.extend(target_labels.iter().cloned());
        sort_labels(&mut series.labels);
    }

    let mut group = c.benchmark_group("remote_write_encode_v2");
    group.throughput(Throughput::Elements(batch.len() as u64));
    group.bench_function("cilium_corpus_encode_only", |b| {
        let mut proto_buf = Vec::new();
        let mut scratch = V2Scratch::default();
        b.iter(|| {
            proto_buf.clear();
            encode_v2_into(black_box(&batch), &mut proto_buf, &mut scratch);
            black_box(proto_buf.len());
        });
    });
    group.bench_function("cilium_corpus_snappy", |b| {
        let mut proto_buf = Vec::new();
        let mut scratch = V2Scratch::default();
        let mut encoder = snap::raw::Encoder::new();
        b.iter(|| {
            proto_buf.clear();
            encode_v2_into(black_box(&batch), &mut proto_buf, &mut scratch);
            black_box(
                encoder
                    .compress_vec(&proto_buf)
                    .expect("snappy compress cannot fail"),
            );
        });
    });
    group.finish();
}

fn protobuf_scrape_body() -> Vec<u8> {
    let mut buf = Vec::new();
    let counters = dto::MetricFamily {
        name: Some("http_requests_total".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Counter as i32),
        metric: (0..250)
            .map(|i| dto::Metric {
                label: vec![
                    dto::LabelPair {
                        name: Some("method".to_owned()),
                        value: Some("GET".to_owned()),
                    },
                    dto::LabelPair {
                        name: Some("code".to_owned()),
                        value: Some("200".to_owned()),
                    },
                    dto::LabelPair {
                        name: Some("path".to_owned()),
                        value: Some(format!("/api/v1/resource/long-endpoint-name/{i}")),
                    },
                ],
                counter: Some(dto::Counter {
                    value: Some(f64::from(i * 3 + 1)),
                }),
                ..dto::Metric::default()
            })
            .collect(),
    };
    counters
        .encode_length_delimited(&mut buf)
        .expect("Vec grows");

    let native = dto::MetricFamily {
        name: Some("request_duration_seconds".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Histogram as i32),
        metric: (0..100)
            .map(|i| dto::Metric {
                label: vec![dto::LabelPair {
                    name: Some("handler".to_owned()),
                    value: Some(format!("handler_endpoint_name_{i}")),
                }],
                histogram: Some(dto::Histogram {
                    // Buckets (46) plus the zero bucket (5).
                    sample_count: Some(51),
                    sample_sum: Some(14.5),
                    schema: Some(3),
                    zero_threshold: Some(1e-128),
                    zero_count: Some(5),
                    positive_span: vec![
                        dto::BucketSpan {
                            offset: Some(-2),
                            length: Some(4),
                        },
                        dto::BucketSpan {
                            offset: Some(1),
                            length: Some(3),
                        },
                    ],
                    positive_delta: vec![2, 5, -1, 3, -2, 1, -1],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            })
            .collect(),
    };
    native.encode_length_delimited(&mut buf).expect("Vec grows");

    let classic = dto::MetricFamily {
        name: Some("db_query_duration_seconds".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Histogram as i32),
        metric: (0..50)
            .map(|i| dto::Metric {
                label: vec![dto::LabelPair {
                    name: Some("query".to_owned()),
                    value: Some(format!("select_item_{i}")),
                }],
                histogram: Some(dto::Histogram {
                    sample_count: Some(42),
                    sample_sum: Some(1.23),
                    bucket: [0.005, 0.01, 0.05, 0.1, 0.5, 1.0, f64::INFINITY]
                        .into_iter()
                        .enumerate()
                        .map(|(j, ub)| dto::Bucket {
                            cumulative_count: Some((j as u64 + 1) * 6),
                            cumulative_count_float: None,
                            upper_bound: Some(ub),
                        })
                        .collect(),
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            })
            .collect(),
    };
    classic
        .encode_length_delimited(&mut buf)
        .expect("Vec grows");
    buf
}

fn bench_protobuf_parse(c: &mut Criterion) {
    let body = protobuf_scrape_body();
    let options = protobuf::Options {
        honor_timestamps: true,
        native_histograms: true,
        classic_histograms: false,
        bucket_limit: 0,
        ..protobuf::Options::default()
    };
    protobuf::parse(&body, 1_700_000_000_000, options).expect("benchmark body must parse");
    let mut group = c.benchmark_group("protobuf_parse");
    group.throughput(Throughput::Bytes(body.len() as u64));
    group.bench_function("mixed_metrics", |b| {
        b.iter(|| protobuf::parse(black_box(&body), 1_700_000_000_000, options));
    });
    group.finish();
}

fn bench_batch_parse(c: &mut Criterion) {
    let mut group = c.benchmark_group("batch");
    let bodies = [
        ("parse_1000_series", scrape_body(1_000)),
        ("parse_10000_series", scrape_body(10_000)),
        ("parse_10000_series_utf8_names", scrape_body_utf8(10_000)),
    ];
    for (name, body) in &bodies {
        group.throughput(Throughput::Bytes(body.len() as u64));
        group.bench_function(*name, |b| {
            let mut interner = StringInterner::default();
            b.iter(|| {
                parser::parse_batch_with_options(
                    black_box(body),
                    1_700_000_000_000,
                    true,
                    true,
                    &mut interner,
                )
            });
        });
    }

    let pb_body = protobuf_scrape_body();
    let pb_opts = protobuf::Options {
        honor_timestamps: true,
        native_histograms: true,
        classic_histograms: false,
        bucket_limit: 0,
        ..protobuf::Options::default()
    };
    protobuf::parse_batch_with_options(
        &pb_body,
        1_700_000_000_000,
        pb_opts,
        true,
        &mut StringInterner::default(),
    )
    .expect("benchmark body must parse");
    group.throughput(Throughput::Bytes(pb_body.len() as u64));
    group.bench_function("protobuf_parse_mixed_metrics", |b| {
        let mut interner = StringInterner::default();
        b.iter(|| {
            protobuf::parse_batch_with_options(
                black_box(&pb_body),
                1_700_000_000_000,
                pb_opts,
                true,
                &mut interner,
            )
        });
    });
    group.finish();
}

fn bench_batch_encode(c: &mut Criterion) {
    let mut group = c.benchmark_group("batch");
    let cilium_body = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pgo-corpus/cilium-agent.prom"),
    )
    .expect("committed corpus is readable");
    let target_labels = [
        Label::new("cluster", "prod"),
        Label::new("instance", "10.0.0.1:9962"),
        Label::new("job", "cilium-agent"),
    ];
    let mut owned_cilium =
        parser::parse(&cilium_body, 1_700_000_000_000, true).expect("corpus parses");
    for series in &mut owned_cilium {
        series.labels.extend(target_labels.iter().cloned());
        sort_labels(&mut series.labels);
    }
    let batch_cilium = SeriesBatch::from_timeseries(&owned_cilium);

    group.throughput(Throughput::Elements(batch_cilium.len() as u64));
    group.bench_function("rw2_cilium_encode_only", |b| {
        let mut proto_buf = Vec::new();
        let mut scratch = BatchV2Scratch::default();
        b.iter(|| {
            proto_buf.clear();
            black_box(&batch_cilium).encode_v2_into(
                0..batch_cilium.len(),
                &mut proto_buf,
                &mut scratch,
            );
            black_box(proto_buf.len());
        });
    });
    group.bench_function("rw2_cilium_snappy", |b| {
        let mut proto_buf = Vec::new();
        let mut compress_buf = Vec::new();
        let mut scratch = BatchV2Scratch::default();
        let mut encoder = snap::raw::Encoder::new();
        b.iter(|| {
            proto_buf.clear();
            black_box(&batch_cilium).encode_v2_into(
                0..batch_cilium.len(),
                &mut proto_buf,
                &mut scratch,
            );
            let compressed = compress_snappy(&mut encoder, &proto_buf, &mut compress_buf)
                .expect("snappy compress cannot fail");
            black_box(bytes::Bytes::copy_from_slice(compressed));
        });
    });

    let v1_req = write_request(2_000);
    let v1_batch = SeriesBatch::from_timeseries(&v1_req.timeseries);
    group.throughput(Throughput::Elements(v1_batch.len() as u64));
    group.bench_function("rw1_2000_series_snappy", |b| {
        let mut proto_buf = Vec::new();
        let mut compress_buf = Vec::new();
        let mut encoder = snap::raw::Encoder::new();
        b.iter(|| {
            proto_buf.clear();
            black_box(&v1_batch).encode_v1_into(0..v1_batch.len(), &mut proto_buf);
            let compressed = compress_snappy(&mut encoder, &proto_buf, &mut compress_buf)
                .expect("snappy compress cannot fail");
            black_box(bytes::Bytes::copy_from_slice(compressed));
        });
    });
    group.finish();
}

fn pgo_relabel_configs() -> Vec<RelabelConfig> {
    serde_saphyr::from_str(
        r#"
- source_labels: [__name__]
  regex: "go_gc_duration_seconds.*"
  action: drop
- source_labels: [__name__, le]
  separator: "@"
  target_label: __tmp_bucket
- source_labels: [instance]
  regex: "([^:]+):.*"
  target_label: host
  replacement: "${1}"
- regex: "__tmp_.*"
  action: labeldrop
"#,
    )
    .expect("valid yaml")
}

#[derive(Default)]
struct BenchBatchScratch {
    interner: StringInterner,
    relabeler: relabel::BatchRelabeler,
    sort_scratch: SortScratch,
    raw_labels: Vec<LabelRef>,
    line_labels: Vec<LabelRef>,
    target_refs: Vec<LabelRef>,
    last_final_labels: usize,
}

fn run_batch_cilium_relabel(
    body: &str,
    target_labels: &[Label],
    configs: &[RelabelConfig],
    s: &mut BenchBatchScratch,
) -> SeriesBatch {
    let raw_labels = std::mem::take(&mut s.raw_labels);
    let mut batch = parser::parse_batch_with_labels(
        body,
        1_700_000_000_000,
        true,
        true,
        &mut s.interner,
        raw_labels,
        parser::TextFormat::Prometheus,
    )
    .expect("parses");
    s.target_refs.clear();
    s.target_refs
        .extend(target_labels.iter().map(|label| LabelRef {
            name: s.interner.intern(&mut batch.arena, &label.name),
            value: s.interner.intern(&mut batch.arena, &label.value),
        }));
    s.relabeler.prepare(configs, &batch.arena, &s.interner);
    let mut old_labels = std::mem::take(&mut batch.labels);
    batch.labels.reserve(
        (old_labels.len() + batch.series.len() * target_labels.len()).max(s.last_final_labels),
    );
    s.sort_scratch.reset();
    let mut write_idx = 0usize;
    let total = batch.series.len();
    for read_idx in 0..total {
        let entry = &batch.series[read_idx];
        let start = entry.label_start as usize;
        let histogram_idx = entry.histogram_idx;
        let sample = entry.sample;
        let identity_hash = entry.identity_hash;
        s.line_labels.clear();
        s.line_labels
            .extend_from_slice(&old_labels[start..start + entry.label_len as usize]);
        s.line_labels.extend_from_slice(&s.target_refs);
        if !s.relabeler.process(
            &mut s.line_labels,
            &mut batch.arena,
            &mut s.interner,
            configs,
        ) {
            continue;
        }
        let label_start = u32::try_from(batch.labels.len()).unwrap_or(u32::MAX);
        let label_len = u32::try_from(s.line_labels.len()).unwrap_or(u32::MAX);
        s.sort_scratch
            .push_sorted(&batch.arena, &s.line_labels, &mut batch.labels);
        batch.series[write_idx] = SeriesEntry {
            label_start,
            label_len,
            histogram_idx,
            has_explicit_timestamp: false,
            sample,
            identity_hash,
        };
        write_idx += 1;
    }
    batch.series.truncate(write_idx);
    s.last_final_labels = batch.labels.len();
    old_labels.clear();
    s.raw_labels = old_labels;
    batch
}

fn bench_full_pipeline(c: &mut Criterion) {
    let body = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pgo-corpus/cilium-agent.prom"),
    )
    .expect("committed corpus is readable");
    let target_labels = [
        Label::new("cluster", "prod"),
        Label::new("instance", "10.0.0.1:9962"),
        Label::new("job", "cilium-agent"),
    ];
    let pgo_configs = pgo_relabel_configs();

    let mut group = c.benchmark_group("pipeline");
    group.throughput(Throughput::Bytes(body.len() as u64));

    group.bench_function("owned_cilium_rw2_snappy", |b| {
        let mut proto_buf = Vec::new();
        let mut v2_scratch = V2Scratch::default();
        let mut encoder = snap::raw::Encoder::new();
        b.iter(|| {
            let parsed = parser::parse(black_box(&body), 1_700_000_000_000, true).expect("parses");
            let mut out = Vec::with_capacity(parsed.len());
            for mut single in parsed {
                let mut labels = std::mem::take(&mut single.labels);
                labels.extend(target_labels.iter().cloned());
                let Some(mut labels) = relabel::process(labels, &pgo_configs) else {
                    continue;
                };
                sort_labels(&mut labels);
                single.labels = labels;
                out.push(single);
            }
            proto_buf.clear();
            encode_v2_into(&out, &mut proto_buf, &mut v2_scratch);
            black_box(
                encoder
                    .compress_vec(&proto_buf)
                    .expect("snappy compress cannot fail"),
            );
        });
    });

    group.bench_function("batch_cilium_rw2_snappy", |b| {
        let mut proto_buf = Vec::new();
        let mut compress_buf = Vec::new();
        let mut v2_scratch = BatchV2Scratch::default();
        let mut scratch = BenchBatchScratch::default();
        let mut encoder = snap::raw::Encoder::new();
        b.iter(|| {
            let batch = run_batch_cilium_relabel(
                black_box(&body),
                &target_labels,
                &pgo_configs,
                &mut scratch,
            );
            proto_buf.clear();
            batch.encode_v2_into(0..batch.len(), &mut proto_buf, &mut v2_scratch);
            let compressed = compress_snappy(&mut encoder, &proto_buf, &mut compress_buf)
                .expect("snappy compress cannot fail");
            black_box(bytes::Bytes::copy_from_slice(compressed));
        });
    });

    group.finish();
}

fn make_coalesce_batches() -> Vec<SeriesBatch> {
    (0..10)
        .map(|target_idx| {
            let mut body = scrape_body(250);
            body = body.replace("h0", &format!("t{target_idx}_h0"));
            let mut interner = StringInterner::default();
            let mut batch = parser::parse_batch_with_options(
                &body,
                1_700_000_000_000,
                true,
                false,
                &mut interner,
            )
            .expect("parses");
            let mut sort = SortScratch::default();
            batch.sort_all_labels(&mut sort);
            batch
        })
        .collect()
}

fn collect_segments<'a>(
    batches: &'a [SeriesBatch],
    limit: usize,
    out: &mut Vec<(&'a SeriesBatch, std::ops::Range<usize>)>,
) {
    out.clear();
    let mut rem = limit;
    for batch in batches {
        if rem == 0 {
            break;
        }
        let take = batch.len().min(rem);
        out.push((batch, 0..take));
        rem -= take;
    }
}

fn bench_sender_coalesce(c: &mut Criterion) {
    // 10 target scrapes of 250 series each (= 2,500 series), flushed at
    // max_samples_per_send = 2,000 leaving a 500-series tail remainder.
    let small_batches = make_coalesce_batches();
    let total_series: usize = small_batches.iter().map(SeriesBatch::len).sum();
    let flush_count = 2_000usize.min(total_series);

    let mut group = c.benchmark_group("sender");
    group.throughput(Throughput::Elements(flush_count as u64));

    group.bench_function("coalesce_merge_rw2_2000", |b| {
        let mut pending = SeriesBatch::default();
        let mut pending_interner = StringInterner::default();
        let mut merge_remap = Vec::new();
        let mut v2 = BatchV2Scratch::default();
        let mut proto_buf = Vec::new();
        b.iter(|| {
            pending.clear();
            pending_interner.clear();
            for batch in black_box(&small_batches) {
                pending.append_batch(batch, &mut pending_interner, &mut merge_remap);
            }
            proto_buf.clear();
            pending.encode_v2_into(0..flush_count, &mut proto_buf, &mut v2);
            let mut compacted = SeriesBatch::default();
            pending_interner.clear();
            compacted.append_batch_range(
                &pending,
                flush_count..pending.len(),
                &mut pending_interner,
                &mut merge_remap,
            );
            black_box((proto_buf.len(), compacted.len()));
        });
    });

    group.bench_function("coalesce_segments_rw2_2000", |b| {
        let mut v2 = BatchV2Scratch::default();
        let mut proto_buf = Vec::new();
        let mut segs = Vec::with_capacity(10);
        b.iter(|| {
            collect_segments(black_box(&small_batches), flush_count, &mut segs);
            proto_buf.clear();
            SeriesBatch::encode_v2_segments(&segs, &mut proto_buf, &mut v2);
            black_box(proto_buf.len());
        });
    });

    group.bench_function("coalesce_merge_rw1_2000", |b| {
        let mut pending = SeriesBatch::default();
        let mut pending_interner = StringInterner::default();
        let mut merge_remap = Vec::new();
        let mut proto_buf = Vec::new();
        b.iter(|| {
            pending.clear();
            pending_interner.clear();
            for batch in black_box(&small_batches) {
                pending.append_batch(batch, &mut pending_interner, &mut merge_remap);
            }
            proto_buf.clear();
            pending.encode_v1_into(0..flush_count, &mut proto_buf);
            let mut compacted = SeriesBatch::default();
            pending_interner.clear();
            compacted.append_batch_range(
                &pending,
                flush_count..pending.len(),
                &mut pending_interner,
                &mut merge_remap,
            );
            black_box((proto_buf.len(), compacted.len()));
        });
    });

    group.bench_function("coalesce_segments_rw1_2000", |b| {
        let mut proto_buf = Vec::new();
        let mut segs = Vec::with_capacity(10);
        b.iter(|| {
            collect_segments(black_box(&small_batches), flush_count, &mut segs);
            proto_buf.clear();
            SeriesBatch::encode_v1_segments(&segs, &mut proto_buf);
            black_box(proto_buf.len());
        });
    });

    group.finish();
}

fn bench_sender_fanout(c: &mut Criterion) {
    // 3-endpoint fan-out of a 2,000-series batch: deep clone vs Arc::clone.
    let body = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pgo-corpus/cilium-agent.prom"),
    )
    .expect("committed corpus is readable");
    let mut interner = StringInterner::default();
    let cilium_batch =
        parser::parse_batch_with_options(&body, 1_700_000_000_000, true, false, &mut interner)
            .expect("corpus parses");

    let mut group = c.benchmark_group("sender");
    group.throughput(Throughput::Elements(cilium_batch.len() as u64));

    group.bench_function("fanout_3_clone", |b| {
        b.iter(|| {
            let b1 = black_box(&cilium_batch).clone();
            let b2 = black_box(&cilium_batch).clone();
            black_box((b1.len(), b2.len()));
        });
    });

    group.bench_function("fanout_3_arc", |b| {
        let shared = std::sync::Arc::new(cilium_batch.clone());
        b.iter(|| {
            let a1 = std::sync::Arc::clone(black_box(&shared));
            let a2 = std::sync::Arc::clone(black_box(&shared));
            black_box((a1.len(), a2.len()));
        });
    });

    let mut sorted_cilium = cilium_batch;
    let mut sort = SortScratch::default();
    sorted_cilium.sort_all_labels(&mut sort);
    let shared_cilium = std::sync::Arc::new(sorted_cilium);
    let taken = vec![(
        std::sync::Arc::clone(&shared_cilium),
        0..shared_cilium.len(),
    )];
    let filter_configs: Vec<RelabelConfig> = serde_saphyr::from_str(
        r#"
- source_labels: [__name__]
  regex: "go_.*"
  action: drop
- source_labels: [__name__]
  regex: "cilium_.*"
  action: keep
"#,
    )
    .expect("valid yaml");

    group.bench_function("write_relabel_v2_merge_baseline", |b| {
        let mut scratch = prometheus_scrape_rs::remote_write::BenchWriteRelabelScratch::default();
        b.iter(|| {
            black_box(prometheus_scrape_rs::remote_write::bench_write_relabel_v2(
                black_box(&taken),
                &filter_configs,
                &mut scratch,
                true,
            ))
        });
    });

    group.bench_function("write_relabel_v2_zero_copy", |b| {
        let mut scratch = prometheus_scrape_rs::remote_write::BenchWriteRelabelScratch::default();
        b.iter(|| {
            black_box(prometheus_scrape_rs::remote_write::bench_write_relabel_v2(
                black_box(&taken),
                &filter_configs,
                &mut scratch,
                false,
            ))
        });
    });

    group.finish();
}

fn bench_staleness(c: &mut Criterion) {
    let mut group = c.benchmark_group("staleness");
    let ts = 1_700_000_000_000i64;
    for series in [2_000usize, 10_000] {
        let body = scrape_body(series);
        let mut interner = StringInterner::default();
        let batch = parser::parse_batch_with_options(&body, ts, true, true, &mut interner)
            .expect("corpus parses");
        group.throughput(Throughput::Elements(batch.len() as u64));

        group.bench_function(format!("sort_dedup_baseline_{series}"), |b| {
            let mut prev: Vec<u64> = batch
                .series
                .iter()
                .filter(|e| e.sample.timestamp == ts)
                .map(|e| e.identity_hash)
                .collect();
            prev.sort_unstable();
            prev.dedup();
            let mut scratch = Vec::with_capacity(batch.len());
            b.iter(|| {
                scratch.clear();
                scratch.extend(
                    black_box(&batch)
                        .series
                        .iter()
                        .filter(|e| e.sample.timestamp == ts)
                        .map(|e| e.identity_hash),
                );
                scratch.sort_unstable();
                scratch.dedup();
                black_box(prev == scratch)
            });
        });

        group.bench_function(format!("advance_steady_{series}"), |b| {
            let mut tracker = prometheus_scrape_rs::scrape::BenchSeriesTracker::new(&batch, ts);
            b.iter(|| black_box(tracker.advance_steady(black_box(&batch), ts)));
        });

        // The per-scrape hot path that computes the series identities the
        // cache below consumes: parse + finalize.
        group.bench_function(format!("parse_finalize_{series}"), |b| {
            let mut scrape = prometheus_scrape_rs::scrape::BenchFinalize::default();
            b.iter(|| black_box(scrape.scrape(black_box(&body), ts)));
        });

        // `scrape_series_added` cache alone (staleness tracking off).
        group.bench_function(format!("series_added_steady_{series}"), |b| {
            let mut tracker =
                prometheus_scrape_rs::scrape::BenchSeriesTracker::with_staleness(&batch, ts, false);
            b.iter(|| black_box(tracker.advance_added(black_box(&batch), ts)));
        });

        // Worst case: the series set changes every scrape (sort + diff).
        let churned_body = format!("{body}churn_series_total 1\n");
        let churned =
            parser::parse_batch_with_options(&churned_body, ts, true, true, &mut interner)
                .expect("corpus parses");
        group.bench_function(format!("series_added_churn_{series}"), |b| {
            let mut tracker =
                prometheus_scrape_rs::scrape::BenchSeriesTracker::with_staleness(&batch, ts, false);
            let mut flip = false;
            b.iter(|| {
                flip = !flip;
                let next = if flip { &churned } else { &batch };
                black_box(tracker.advance_added(black_box(next), ts))
            });
        });
    }

    // The same path over the committed production-shaped bodies.
    for name in ["cilium-agent", "grafana", "mimir", "node-exporter"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("pgo-corpus/{name}.prom"));
        let body = std::fs::read_to_string(path).expect("committed corpus is readable");
        let mut scrape = prometheus_scrape_rs::scrape::BenchFinalize::default();
        group.throughput(Throughput::Elements(scrape.scrape(&body, ts) as u64));
        group.bench_function(format!("parse_finalize_corpus_{name}"), |b| {
            b.iter(|| black_box(scrape.scrape(black_box(&body), ts)));
        });
    }
    group.finish();
}

fn bench_client_pool(c: &mut Criterion) {
    use std::time::Duration;

    use prometheus_scrape_rs::{
        auth::{
            ClientPool,
            build_scrape_client,
        },
        config::TlsConfig,
    };

    // 50 scrape jobs: 48 with default TLS + 2 with insecure_skip_verify,
    // matching a typical prometheus-operator cluster.
    let jobs: Vec<TlsConfig> = (0..50)
        .map(|i| TlsConfig {
            insecure_skip_verify: i >= 48,
            ..TlsConfig::default()
        })
        .collect();

    let mut group = c.benchmark_group("client_pool");
    group.sample_size(20);
    group.throughput(Throughput::Elements(jobs.len() as u64));

    group.bench_function("build_50_jobs_unpooled", |b| {
        b.iter(|| {
            let clients: Vec<_> = black_box(&jobs)
                .iter()
                .map(|tls| {
                    prometheus_scrape_rs::auth::build_client(Duration::from_secs(10), tls)
                        .expect("builds")
                })
                .collect();
            black_box(clients.len())
        });
    });

    group.bench_function("build_50_jobs_pooled", |b| {
        b.iter(|| {
            let mut pool = ClientPool::default();
            let clients: Vec<_> = black_box(&jobs)
                .iter()
                .map(|tls| pool.get_or_build(tls).expect("builds"))
                .collect();
            black_box((clients.len(), pool.len()))
        });
    });

    // Ensure `build_scrape_client` stays directly benchmarked/reachable too.
    let _ = build_scrape_client(&TlsConfig::default());
    group.finish();
}

type K8sFixtures = (
    Vec<std::sync::Arc<k8s_openapi::api::core::v1::Node>>,
    Vec<std::sync::Arc<k8s_openapi::api::core::v1::Service>>,
    Vec<std::sync::Arc<k8s_openapi::api::core::v1::Pod>>,
    Vec<std::sync::Arc<k8s_openapi::api::discovery::v1::EndpointSlice>>,
);

#[expect(
    clippy::too_many_lines,
    reason = "synthetic Kubernetes cluster fixture for benchmark"
)]
fn k8s_bench_fixtures() -> K8sFixtures {
    use std::{
        collections::BTreeMap,
        sync::Arc,
    };

    use k8s_openapi::{
        api::{
            core::v1::{
                Container,
                ContainerPort,
                Node,
                ObjectReference,
                Pod,
                PodCondition,
                PodSpec,
                PodStatus,
                Service,
            },
            discovery::v1::{
                Endpoint,
                EndpointConditions,
                EndpointPort,
                EndpointSlice,
            },
        },
        apimachinery::pkg::apis::meta::v1::ObjectMeta,
    };

    let nodes: Vec<Arc<Node>> = (0..10)
        .map(|i| {
            Arc::new(Node {
                metadata: ObjectMeta {
                    name: Some(format!("node-{i}")),
                    labels: Some(BTreeMap::from([
                        (
                            "topology.kubernetes.io/zone".to_owned(),
                            format!("eu-{}", i % 3),
                        ),
                        ("kubernetes.io/hostname".to_owned(), format!("node-{i}")),
                    ])),
                    ..Default::default()
                },
                ..Default::default()
            })
        })
        .collect();

    let services: Vec<Arc<Service>> = (0..50)
        .map(|s| {
            Arc::new(Service {
                metadata: ObjectMeta {
                    name: Some(format!("svc-{s}")),
                    namespace: Some(format!("ns-{}", s % 5)),
                    labels: Some(BTreeMap::from([
                        ("app.kubernetes.io/name".to_owned(), format!("app-{s}")),
                        ("team".to_owned(), "platform".to_owned()),
                    ])),
                    ..Default::default()
                },
                ..Default::default()
            })
        })
        .collect();

    let pods: Vec<Arc<Pod>> = (0..200)
        .map(|p| {
            let ns = format!("ns-{}", (p / 4) % 5);
            Arc::new(Pod {
                metadata: ObjectMeta {
                    name: Some(format!("pod-{p}")),
                    namespace: Some(ns),
                    uid: Some(format!("uid-{p}")),
                    labels: Some(BTreeMap::from([
                        (
                            "app.kubernetes.io/name".to_owned(),
                            format!("app-{}", p / 4),
                        ),
                        ("tier".to_owned(), "backend".to_owned()),
                    ])),
                    annotations: Some(BTreeMap::from([(
                        "prometheus.io/scrape".to_owned(),
                        "true".to_owned(),
                    )])),
                    ..Default::default()
                },
                spec: Some(PodSpec {
                    node_name: Some(format!("node-{}", p % 10)),
                    containers: vec![Container {
                        name: "app".to_owned(),
                        image: Some("ghcr.io/example/app:v1.2.3".to_owned()),
                        ports: Some(vec![
                            ContainerPort {
                                name: Some("http".to_owned()),
                                container_port: 8080,
                                protocol: Some("TCP".to_owned()),
                                ..Default::default()
                            },
                            ContainerPort {
                                name: Some("metrics".to_owned()),
                                container_port: 9090,
                                protocol: Some("TCP".to_owned()),
                                ..Default::default()
                            },
                        ]),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                status: Some(PodStatus {
                    pod_ip: Some(format!("10.244.{}.{}", p / 256, p % 256)),
                    host_ip: Some(format!("192.168.1.{}", p % 10 + 1)),
                    phase: Some("Running".to_owned()),
                    conditions: Some(vec![PodCondition {
                        type_: "Ready".to_owned(),
                        status: "True".to_owned(),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
            })
        })
        .collect();

    let slices: Vec<Arc<EndpointSlice>> = (0..50)
        .map(|s| {
            let ns = format!("ns-{}", s % 5);
            let endpoints = (0..4)
                .map(|j| {
                    let p = s * 4 + j;
                    Endpoint {
                        addresses: vec![format!("10.244.{}.{}", p / 256, p % 256)],
                        conditions: Some(EndpointConditions {
                            ready: Some(true),
                            serving: Some(true),
                            terminating: Some(false),
                        }),
                        hostname: Some(format!("pod-{p}")),
                        node_name: Some(format!("node-{}", p % 10)),
                        zone: Some(format!("eu-{}", (p % 10) % 3)),
                        target_ref: Some(ObjectReference {
                            kind: Some("Pod".to_owned()),
                            namespace: Some(ns.clone()),
                            name: Some(format!("pod-{p}")),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }
                })
                .collect();
            Arc::new(EndpointSlice {
                metadata: ObjectMeta {
                    name: Some(format!("svc-{s}-abcde")),
                    namespace: Some(ns),
                    labels: Some(BTreeMap::from([(
                        "kubernetes.io/service-name".to_owned(),
                        format!("svc-{s}"),
                    )])),
                    ..Default::default()
                },
                address_type: "IPv4".to_owned(),
                endpoints: Some(endpoints),
                ports: Some(vec![EndpointPort {
                    name: Some("http".to_owned()),
                    port: Some(8080),
                    protocol: Some("TCP".to_owned()),
                    ..Default::default()
                }]),
            })
        })
        .collect();
    (nodes, services, pods, slices)
}

fn bench_sd_k8s(c: &mut Criterion) {
    use std::{
        collections::HashMap,
        sync::Arc,
    };

    use k8s_openapi::api::core::v1::{
        Node,
        Pod,
        Service,
    };

    let (nodes, services, pods, slices) = k8s_bench_fixtures();
    let mut group = c.benchmark_group("sd_k8s");
    group.throughput(Throughput::Elements(pods.len() as u64));

    group.bench_function("endpointslice_build_200_pods", |b| {
        b.iter(|| {
            let mut nodes_map: HashMap<&str, &Arc<Node>> = HashMap::with_capacity(nodes.len());
            for n in black_box(&nodes) {
                if let Some(name) = n.metadata.name.as_deref() {
                    nodes_map.insert(name, n);
                }
            }
            let mut svc_map: HashMap<(&str, &str), &Arc<Service>> =
                HashMap::with_capacity(services.len());
            for s in black_box(&services) {
                if let (Some(ns), Some(name)) =
                    (s.metadata.namespace.as_deref(), s.metadata.name.as_deref())
                {
                    svc_map.insert((ns, name), s);
                }
            }
            let mut pod_map: HashMap<(&str, &str), &Arc<Pod>> = HashMap::with_capacity(pods.len());
            for p in black_box(&pods) {
                if let (Some(ns), Some(name)) =
                    (p.metadata.namespace.as_deref(), p.metadata.name.as_deref())
                {
                    pod_map.insert((ns, name), p);
                }
            }
            black_box(
                prometheus_scrape_rs::sd_k8s::targets::endpointslice_target_groups(
                    black_box(&slices),
                    &svc_map,
                    &pod_map,
                    Some(&nodes_map),
                ),
            )
        });
    });

    group.bench_function("pod_build_200_pods", |b| {
        b.iter(|| {
            let mut nodes_map: HashMap<&str, &Arc<Node>> = HashMap::with_capacity(nodes.len());
            for n in black_box(&nodes) {
                if let Some(name) = n.metadata.name.as_deref() {
                    nodes_map.insert(name, n);
                }
            }
            black_box(prometheus_scrape_rs::sd_k8s::targets::pod_target_groups(
                black_box(&pods),
                Some(&nodes_map),
            ))
        });
    });

    bench_sd_k8s_build_targets(&mut group, &services, &pods, &slices);
    group.finish();
}

fn bench_sd_k8s_build_targets(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    services: &[std::sync::Arc<k8s_openapi::api::core::v1::Service>],
    pods: &[std::sync::Arc<k8s_openapi::api::core::v1::Pod>],
    slices: &[std::sync::Arc<k8s_openapi::api::discovery::v1::EndpointSlice>],
) {
    use std::{
        collections::HashMap,
        sync::Arc,
    };

    use k8s_openapi::api::core::v1::{
        Node,
        Pod,
        Service,
    };

    // Realistic prometheus-operator ServiceMonitor target relabeling: 400
    // target groups from 50 services, keeping 1 service's 4 pods.
    let mut svc_map: HashMap<(&str, &str), &Arc<Service>> = HashMap::with_capacity(services.len());
    for s in services {
        if let (Some(ns), Some(name)) =
            (s.metadata.namespace.as_deref(), s.metadata.name.as_deref())
        {
            svc_map.insert((ns, name), s);
        }
    }
    let mut pod_map: HashMap<(&str, &str), &Arc<Pod>> = HashMap::with_capacity(pods.len());
    for p in pods {
        if let (Some(ns), Some(name)) =
            (p.metadata.namespace.as_deref(), p.metadata.name.as_deref())
        {
            pod_map.insert((ns, name), p);
        }
    }
    let built_groups = prometheus_scrape_rs::sd_k8s::targets::endpointslice_target_groups(
        slices,
        &svc_map,
        &pod_map,
        None::<&HashMap<&str, &Arc<Node>>>,
    );
    let sm_relabel: Vec<RelabelConfig> = serde_saphyr::from_str(
        r"
- source_labels: [__meta_kubernetes_service_label_app_kubernetes_io_name]
  regex: app-25
  action: keep
- source_labels: [__meta_kubernetes_endpointslice_port_name]
  regex: http
  action: keep
- source_labels: [__meta_kubernetes_namespace]
  target_label: namespace
- source_labels: [__meta_kubernetes_pod_name]
  target_label: pod
",
    )
    .expect("valid yaml");
    let sm_job = prometheus_scrape_rs::config::ScrapeConfig {
        job_name: "serviceMonitor/ns-0/app-25/0".to_owned(),
        relabel_configs: sm_relabel,
        ..Default::default()
    };
    let global = prometheus_scrape_rs::config::GlobalConfig::default();

    group.throughput(Throughput::Elements(built_groups.len() as u64));
    group.bench_function("build_targets_400_groups_filtered", |b| {
        b.iter(|| {
            black_box(prometheus_scrape_rs::scrape::bench_build_targets(
                black_box(&sm_job),
                &global,
                black_box(&built_groups),
            ))
        });
    });
}

criterion_group!(
    benches,
    bench_parser,
    bench_relabel,
    bench_encode,
    bench_encode_v2,
    bench_protobuf_parse,
    bench_batch_parse,
    bench_batch_encode,
    bench_full_pipeline,
    bench_sender_coalesce,
    bench_sender_fanout,
    bench_staleness,
    bench_client_pool,
    bench_sd_k8s
);
criterion_main!(benches);
