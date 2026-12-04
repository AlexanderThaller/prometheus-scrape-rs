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
    path::Path,
};

use crate::{
    batch::{
        LabelRef,
        SeriesEntry,
        SortScratch,
        StringInterner,
    },
    model::Label,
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

pub fn run_training_workload(corpus_dir: Option<&Path>) -> anyhow::Result<()> {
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

    let bodies = corpus_dir.map_or_else(Vec::new, load_corpus);
    let bodies = if bodies.is_empty() {
        note("pgo training on synthetic data (no corpus)");
        vec![training_scrape_body(10_000)]
    } else {
        note(&format!("pgo training on {} corpus bodies", bodies.len()));
        bodies
    };
    let bytes_per_round: usize = bodies.iter().map(String::len).sum();
    let rounds = (TARGET_BYTES / bytes_per_round.max(1)).clamp(3, 100_000);

    let mut checksum = FnvChecksum::default();
    let mut state = PgoState::new(target_labels.len());

    for round in 0..rounds {
        for body in &bodies {
            #[expect(clippy::cast_possible_wrap, reason = "round count is tiny")]
            let ts = 1_700_000_000_000 + round as i64;
            let compressed =
                process_pgo_body(body, ts, &target_labels, &relabel_configs, &mut state)?;
            checksum.0.write(&compressed);
        }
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
        checksum.0.finish()
    ));
    Ok(())
}

struct PgoState {
    proto_buf: Vec<u8>,
    encoder: snap::raw::Encoder,
    relabeler: crate::relabel::BatchRelabeler,
    sort_scratch: SortScratch,
    interner: StringInterner,
    line_labels: Vec<LabelRef>,
    target_refs: Vec<LabelRef>,
}

impl PgoState {
    fn new(target_len: usize) -> Self {
        Self {
            proto_buf: Vec::new(),
            encoder: snap::raw::Encoder::new(),
            relabeler: crate::relabel::BatchRelabeler::default(),
            sort_scratch: SortScratch::default(),
            interner: StringInterner::default(),
            line_labels: Vec::new(),
            target_refs: Vec::with_capacity(target_len),
        }
    }
}

fn process_pgo_body(
    body: &str,
    timestamp_ms: i64,
    target_labels: &[Label],
    relabel_configs: &[RelabelConfig],
    state: &mut PgoState,
) -> anyhow::Result<Vec<u8>> {
    let mut batch = crate::parser::parse_batch_with_options(
        body,
        timestamp_ms,
        true,
        true,
        &mut state.interner,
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
    let old_labels = std::mem::take(&mut batch.labels);
    let old_series = std::mem::take(&mut batch.series);
    batch
        .labels
        .reserve(old_labels.len() + old_series.len() * target_labels.len());
    batch.series.reserve(old_series.len());

    for entry in old_series {
        let start = entry.label_start as usize;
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
        let label_start = u32::try_from(batch.labels.len()).unwrap_or(u32::MAX);
        let label_len = u32::try_from(state.line_labels.len()).unwrap_or(u32::MAX);
        batch.labels.extend_from_slice(&state.line_labels);
        batch.series.push(SeriesEntry {
            label_start,
            label_len,
            histogram_idx: entry.histogram_idx,
            sample: entry.sample,
            identity_hash: entry.identity_hash,
        });
    }
    batch.sort_all_labels(&mut state.sort_scratch);
    state.proto_buf.clear();
    batch.encode_v1_into(0..batch.len(), &mut state.proto_buf);
    Ok(state.encoder.compress_vec(&state.proto_buf)?)
}

/// Load `*.prom` exposition bodies from the corpus directory. Unreadable
/// files and parse failures are skipped with a note — training must not
/// fail because one collected sample is stale or malformed.
fn load_corpus(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        note(&format!(
            "pgo corpus directory {} not readable",
            dir.display()
        ));
        return Vec::new();
    };
    let mut bodies = Vec::new();
    let mut paths: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "prom"))
        .collect();
    paths.sort();
    for path in paths {
        match std::fs::read_to_string(&path) {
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

struct FnvChecksum(FnvHasher);

impl Default for FnvChecksum {
    fn default() -> Self {
        Self(FnvHasher {
            hash: 0xcbf2_9ce4_8422_2325,
        })
    }
}

struct FnvHasher {
    hash: u64,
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
