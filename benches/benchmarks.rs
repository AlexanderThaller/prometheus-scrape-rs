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

fn bench_parser(c: &mut Criterion) {
    let mut group = c.benchmark_group("parser");
    for series in [100usize, 1_000, 10_000] {
        let body = scrape_body(series);
        group.throughput(Throughput::Bytes(body.len() as u64));
        group.bench_function(format!("parse_{series}_series"), |b| {
            b.iter(|| parser::parse(black_box(&body), 1_700_000_000_000, true));
        });
    }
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
        r#type: Some(dto::MetricType::Histogram as i32),
        metric: (0..100)
            .map(|i| dto::Metric {
                label: vec![dto::LabelPair {
                    name: Some("handler".to_owned()),
                    value: Some(format!("handler_endpoint_name_{i}")),
                }],
                histogram: Some(dto::Histogram {
                    sample_count: Some(120),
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
    };
    let mut group = c.benchmark_group("protobuf_parse");
    group.throughput(Throughput::Bytes(body.len() as u64));
    group.bench_function("mixed_metrics", |b| {
        b.iter(|| protobuf::parse(black_box(&body), 1_700_000_000_000, options));
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_parser,
    bench_relabel,
    bench_encode,
    bench_encode_v2,
    bench_protobuf_parse
);
criterion_main!(benches);
