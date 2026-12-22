//! PGO training workload (`--pgo-training`, hidden).
//!
//! Deterministically exercises the CPU-hot paths — exposition parsing,
//! relabeling, label sorting, protobuf encoding, snappy compression and
//! config parsing — so an instrumented build can collect a representative
//! profile without network access. Used by the two-phase container build.

use std::{
    fmt::Write as _,
    hash::Hasher as _,
    io::Write as _,
    path::PathBuf,
};

use prost::Message as _;

use crate::{
    batch::{
        BatchV2Scratch,
        LabelRef,
        SeriesEntry,
        SortScratch,
        StringInterner,
    },
    model::Label,
    protobuf::dto,
    relabel::RelabelConfig,
};

/// Total bytes of exposition text to push through the pipeline; roughly ten
/// seconds of training on one core.
const TARGET_BYTES: usize = 750_000_000;

/// Print without panicking when stdout is a closed pipe — with
/// `panic = "abort"` that would kill the process before the PGO runtime
/// flushes its .profraw files at exit.
fn note(message: &str) {
    let _ = writeln!(std::io::stdout(), "{message}");
}

pub fn run_training_workload(corpus: &[PathBuf]) -> anyhow::Result<()> {
    // Production-shaped relabel chain: a rarely-matching drop, capture-group
    // replaces, and a labeldrop — without discarding the bulk of the series,
    // so the encode path trains on realistic batch sizes.
    let relabel_configs: Vec<RelabelConfig> = serde_saphyr::from_str(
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
    )?;
    let target_labels = [
        Label::new("instance", "node-1.example.com:9100"),
        Label::new("job", "training"),
        Label::new("cluster", "pgo"),
    ];

    let bodies = load_corpus(corpus);
    let bodies = if bodies.is_empty() {
        note("pgo training on synthetic data (no corpus)");
        vec![training_scrape_body(10_000)]
    } else {
        note(&format!("pgo training on {} corpus bodies", bodies.len()));
        bodies
    };
    let bytes_per_round: usize = bodies.iter().map(String::len).sum();
    let rounds = (TARGET_BYTES / bytes_per_round.max(1)).clamp(3, 100_000);

    let mut checksum = FnvHasher::default();
    let mut state = PgoState::new(target_labels.len());

    // `process_pgo_body` has its own merge and sort loop. Live scrapes go
    // through `finalize_batch`, which LLVM would otherwise treat as cold.
    let mut finalize = crate::scrape::BenchFinalize::default();

    // Most targets answer gzipped. Decode in pieces, as bodies arrive.
    let zipped = bodies
        .iter()
        .map(|body| crate::gunzip::gzip(body.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut unzipped = Vec::new();

    for round in 0..rounds {
        for (body, zipped) in bodies.iter().zip(&zipped) {
            unzipped.clear();
            let mut gunzip = crate::gunzip::Gunzip::new(0);
            for chunk in zipped.chunks(16 * 1024) {
                gunzip.push(chunk, &mut unzipped)?;
            }
            gunzip.finish()?;
            checksum.write_usize(unzipped.len());
            checksum.write_usize(finalize.scrape(body, 0));
            let ts = 1_700_000_000_000 + i64::try_from(round).unwrap_or(0);
            process_pgo_body(
                body,
                ts,
                &target_labels,
                &relabel_configs,
                &mut state,
                &mut checksum,
            )?;
        }
    }

    // Exercise protobuf exposition parsing (counters, summaries, classic and
    // native histograms) and RW2 histogram encoding so neither path is treated
    // as cold by LLVM PGO.
    let protobuf_body = training_protobuf_body()?;
    let protobuf_rounds = ((TARGET_BYTES / 10) / protobuf_body.len().max(1)).clamp(5, 5_000);
    for round in 0..protobuf_rounds {
        let ts = 1_700_000_000_000 + i64::try_from(round).unwrap_or(0);
        let opts = crate::protobuf::Options {
            honor_timestamps: true,
            native_histograms: round % 2 == 0,
            classic_histograms: false,
            bucket_limit: 0,
            name_validation: crate::model::NameValidationScheme::Utf8,
        };
        let mut batch = crate::protobuf::parse_batch_with_options(
            &protobuf_body,
            ts,
            opts,
            true,
            &mut state.interner,
        )?;
        batch.sort_all_labels(&mut state.sort_scratch);
        state.proto_buf.clear();
        batch.encode_v2_into(0..batch.len(), &mut state.proto_buf, &mut state.v2_scratch);
        let compressed = crate::remote_write::compress_snappy(
            &mut state.encoder,
            &state.proto_buf,
            &mut state.compress_buf,
        )?;
        checksum.write(compressed);
    }

    // Config parsing is startup-only but cheap to include.
    for _ in 0..50 {
        let _: crate::config::GlobalConfig =
            serde_saphyr::from_str("scrape_interval: 15s\nscrape_timeout: 10s\n")?;
    }

    // Print the checksum so the whole workload is observably used and the
    // optimizer cannot discard it.
    note(&format!(
        "pgo training done, checksum {:x}",
        checksum.finish()
    ));
    Ok(())
}

struct PgoState {
    proto_buf: Vec<u8>,
    compress_buf: Vec<u8>,
    v2_scratch: BatchV2Scratch,
    encoder: snap::raw::Encoder,
    relabeler: crate::relabel::BatchRelabeler,
    sort_scratch: SortScratch,
    interner: StringInterner,
    raw_labels: Vec<LabelRef>,
    line_labels: Vec<LabelRef>,
    target_refs: Vec<LabelRef>,
    last_final_labels: usize,
}

impl PgoState {
    fn new(target_len: usize) -> Self {
        Self {
            proto_buf: Vec::new(),
            compress_buf: Vec::new(),
            v2_scratch: BatchV2Scratch::default(),
            encoder: snap::raw::Encoder::new(),
            relabeler: crate::relabel::BatchRelabeler::default(),
            sort_scratch: SortScratch::default(),
            interner: StringInterner::default(),
            raw_labels: Vec::new(),
            line_labels: Vec::new(),
            target_refs: Vec::with_capacity(target_len),
            last_final_labels: 0,
        }
    }
}

fn process_pgo_body(
    body: &str,
    timestamp_ms: i64,
    target_labels: &[Label],
    relabel_configs: &[RelabelConfig],
    state: &mut PgoState,
    checksum: &mut FnvHasher,
) -> anyhow::Result<()> {
    let raw_labels = std::mem::take(&mut state.raw_labels);
    let mut batch = crate::parser::parse_batch_with_labels(
        body,
        timestamp_ms,
        true,
        true,
        &mut state.interner,
        raw_labels,
        crate::parser::TextFormat::Prometheus,
    )?;
    state.target_refs.clear();
    state
        .target_refs
        .extend(target_labels.iter().map(|label| LabelRef {
            name: state.interner.intern(&mut batch.arena, &label.name),
            value: state.interner.intern(&mut batch.arena, &label.value),
        }));
    state
        .relabeler
        .prepare(relabel_configs, &batch.arena, &state.interner);
    let mut old_labels = std::mem::take(&mut batch.labels);
    batch.labels.reserve(
        (old_labels.len() + batch.series.len() * target_labels.len()).max(state.last_final_labels),
    );
    state.sort_scratch.reset();

    let mut write_idx = 0usize;
    let total = batch.series.len();
    for read_idx in 0..total {
        let entry = &batch.series[read_idx];
        let start = entry.label_start as usize;
        let histogram_idx = entry.histogram_idx;
        let sample = entry.sample;
        let identity_hash = entry.identity_hash;
        state.line_labels.clear();
        state
            .line_labels
            .extend_from_slice(&old_labels[start..start + entry.label_len as usize]);
        state.line_labels.extend_from_slice(&state.target_refs);
        if !state.relabeler.process(
            &mut state.line_labels,
            &mut batch.arena,
            &mut state.interner,
            relabel_configs,
        ) {
            continue;
        }
        let label_start = crate::wire::to_u32(batch.labels.len());
        let label_len = crate::wire::to_u32(state.line_labels.len());
        state
            .sort_scratch
            .push_sorted(&batch.arena, &state.line_labels, &mut batch.labels);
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
    state.last_final_labels = batch.labels.len();
    old_labels.clear();
    state.raw_labels = old_labels;

    // Train both remote-write 1.0 and 2.0 encoders so neither is
    // cold-optimized.
    state.proto_buf.clear();
    batch.encode_v1_into(0..batch.len(), &mut state.proto_buf);
    let compressed_v1 = crate::remote_write::compress_snappy(
        &mut state.encoder,
        &state.proto_buf,
        &mut state.compress_buf,
    )?;
    checksum.write(compressed_v1);

    state.proto_buf.clear();
    batch.encode_v2_into(0..batch.len(), &mut state.proto_buf, &mut state.v2_scratch);
    let compressed_v2 = crate::remote_write::compress_snappy(
        &mut state.encoder,
        &state.proto_buf,
        &mut state.compress_buf,
    )?;
    checksum.write(compressed_v2);
    Ok(())
}

/// Load the corpus exposition bodies. Unreadable files and parse failures are
/// skipped with a note — training must not fail because one collected sample
/// is stale or malformed.
///
/// Takes files rather than a directory: listing one returns them in an order
/// that depends on the filesystem, and sorting them would leave a trace of
/// that order in the profile, which has to be reproducible.
fn load_corpus(paths: &[PathBuf]) -> Vec<String> {
    let mut bodies = Vec::new();
    for path in paths {
        match std::fs::read_to_string(path) {
            Ok(body) if !body.trim().is_empty() => {
                if crate::parser::parse(&body, 0, true).is_ok() {
                    bodies.push(body);
                } else {
                    note(&format!(
                        "pgo corpus {} does not parse; skipped",
                        path.display()
                    ));
                }
            }
            Ok(_) => note(&format!("pgo corpus {} is empty; skipped", path.display())),
            Err(err) => note(&format!("pgo corpus {}: {err}; skipped", path.display())),
        }
    }
    bodies
}

/// Realistic scrape body: counters with varied label values plus histogram
/// buckets, matching what exporters produce.
fn training_scrape_body(series: usize) -> String {
    let mut body = String::with_capacity(series * 96);
    body.push_str("# HELP http_requests_total Total HTTP requests.\n");
    body.push_str("# TYPE http_requests_total counter\n");
    for i in 0..series / 2 {
        let _ = writeln!(
            body,
            "http_requests_total{{method=\"GET\",code=\"200\",path=\"/api/v1/resource/{i}\",\
             handler=\"h{}\"}} {}",
            i % 97,
            i * 3 + 1
        );
    }
    body.push_str("# TYPE request_duration_seconds histogram\n");
    let buckets = ["0.005", "0.01", "0.05", "0.1", "0.5", "1", "+Inf"];
    let mut emitted = body.matches('\n').count();
    let mut handler = 0usize;
    while emitted < series {
        for le in &buckets {
            let _ = writeln!(
                body,
                "request_duration_seconds_bucket{{handler=\"h{handler}\",le=\"{le}\"}} {emitted}.5"
            );
            emitted += 1;
        }
        handler += 1;
    }
    body
}

/// Realistic protobuf scrape body: counters, native histograms, classic
/// histograms and summaries, exercising `protobuf::parse_batch_with_options`
/// and native-histogram encoding during PGO training.
fn training_protobuf_body() -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let label = |name: &str, value: String| dto::LabelPair {
        name: Some(name.to_owned()),
        value: Some(value),
    };
    let counters = dto::MetricFamily {
        name: Some("http_requests_total".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Counter as i32),
        metric: (0..200)
            .map(|i| dto::Metric {
                label: vec![
                    label("method", "GET".to_owned()),
                    label("code", "200".to_owned()),
                    label("path", format!("/api/v1/resource/{i}")),
                ],
                counter: Some(dto::Counter {
                    value: Some(f64::from(i * 3 + 1)),
                }),
                ..dto::Metric::default()
            })
            .collect(),
    };
    counters.encode_length_delimited(&mut buf)?;
    encode_training_histograms(&mut buf)?;

    let summary = dto::MetricFamily {
        name: Some("rpc_duration_seconds".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Summary as i32),
        metric: (0..20)
            .map(|i| dto::Metric {
                label: vec![label("service", format!("svc_{i}"))],
                summary: Some(dto::Summary {
                    sample_count: Some(100),
                    sample_sum: Some(25.0),
                    quantile: [0.5, 0.9, 0.99]
                        .into_iter()
                        .map(|q| dto::Quantile {
                            quantile: Some(q),
                            value: Some(q * 0.1),
                        })
                        .collect(),
                }),
                ..dto::Metric::default()
            })
            .collect(),
    };
    summary.encode_length_delimited(&mut buf)?;
    Ok(buf)
}

fn encode_training_histograms(buf: &mut Vec<u8>) -> anyhow::Result<()> {
    let native = dto::MetricFamily {
        name: Some("request_duration_seconds".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Histogram as i32),
        metric: (0..80)
            .map(|i| dto::Metric {
                label: vec![dto::LabelPair {
                    name: Some("handler".to_owned()),
                    value: Some(format!("h{i}")),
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
    native.encode_length_delimited(buf)?;

    let classic = dto::MetricFamily {
        name: Some("db_query_duration_seconds".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Histogram as i32),
        metric: (0..40)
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
    classic.encode_length_delimited(buf)?;
    Ok(())
}

struct FnvHasher {
    hash: u64,
}

impl Default for FnvHasher {
    fn default() -> Self {
        Self {
            hash: 0xcbf2_9ce4_8422_2325,
        }
    }
}

impl std::hash::Hasher for FnvHasher {
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.hash ^= u64::from(*byte);
            self.hash = self.hash.wrapping_mul(0x100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        self.hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn training_protobuf_body_parses_and_encodes_v2() -> anyhow::Result<()> {
        let body = training_protobuf_body()?;
        let mut interner = StringInterner::default();
        let mut sort_scratch = SortScratch::default();
        let mut v2_scratch = BatchV2Scratch::default();
        let mut proto_buf = Vec::new();
        for native_histograms in [true, false] {
            let opts = crate::protobuf::Options {
                honor_timestamps: true,
                native_histograms,
                classic_histograms: false,
                bucket_limit: 0,
                name_validation: crate::model::NameValidationScheme::Utf8,
            };
            let mut batch = crate::protobuf::parse_batch_with_options(
                &body,
                1_700_000_000_000,
                opts,
                true,
                &mut interner,
            )?;
            assert!(!batch.is_empty());
            if native_histograms {
                assert!(batch.histogram_count(0..batch.len()) > 0);
            }
            batch.sort_all_labels(&mut sort_scratch);
            proto_buf.clear();
            batch.encode_v2_into(0..batch.len(), &mut proto_buf, &mut v2_scratch);
            assert_ne!(proto_buf.len(), 0);
        }
        Ok(())
    }
}
