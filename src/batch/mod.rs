//! Flat, arena-backed [`SeriesBatch`] representation for the scrape →
//! finalize → channel → remote-write pipeline.
//!
//! Instead of allocating one `Vec<Label>` and heap-spilled `CompactString`s
//! per series per scrape, a [`SeriesBatch`] stores all distinct label strings
//! in one contiguous UTF-8 [`StringArena`], all label pairs as 8-byte
//! `(name, value)` [`LabelRef`]s in one flat `Vec`, and all series metadata in
//! one flat `Vec<SeriesEntry>`.
//!
//! Benefits:
//! * **Allocations:** ~4 flat `Vec` allocations per scrape instead of ~2.1×
//!   series count.
//! * **Memory / RSS:** ~120 B/series queued instead of ~680 B/series (~5.5×
//!   smaller in channel queues and remote-write `pending` buffers), with no
//!   per-series `Vec` capacity slack and no hash table retained on the batch.
//! * **CPU:** label lookups/merges compare `u32` symbol IDs instead of strings,
//!   sorting moves 8-byte `LabelRef`s instead of 48-byte `Label`s, and
//!   remote-write 2.0 encoding maps arena symbol ID → wire symbol via a direct
//!   array lookup (`remap[sym]`) with zero hashing or string comparisons.

mod arena;
mod encode;
mod sort;

use std::ops::Range;

use self::sort::SORT_FAST_MAX_LABELS;
pub use self::{
    arena::{
        StringArena,
        StringInterner,
    },
    encode::BatchV2Scratch,
    sort::SortScratch,
};
use crate::{
    model::{
        Histogram,
        Label,
        Sample,
        TimeSeries,
    },
    wire::to_u32,
};

/// A label pair referencing interned strings in [`SeriesBatch::arena`].
///
/// 8 bytes (vs 48 bytes for an owned [`Label`]): sorting moves 6× less data
/// and name equality is a single `u32` comparison.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LabelRef {
    pub name: u32,
    pub value: u32,
}

/// One series entry in a [`SeriesBatch`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SeriesEntry {
    /// Start index into [`SeriesBatch::labels`].
    pub label_start: u32,
    /// Number of labels in [`SeriesBatch::labels`].
    pub label_len: u32,
    /// `0` for a float sample, or `idx + 1` indexing
    /// [`SeriesBatch::histograms`].
    pub histogram_idx: u32,
    /// `true` when the exposition carried an explicit timestamp that was
    /// honored (`honor_timestamps: true`); exempts the series from staleness
    /// tracking even when that timestamp happens to equal `start_ms`.
    pub has_explicit_timestamp: bool,
    pub sample: Sample,
    /// Series identity hash over the final sorted label set (used for
    /// `scrape_series_added` and optional staleness tracking; 0 for synthetic
    /// series).
    pub identity_hash: u64,
}

/// A batch of time series stored in flat, contiguous arenas.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SeriesBatch {
    pub arena: StringArena,
    pub labels: Vec<LabelRef>,
    pub series: Vec<SeriesEntry>,
    pub histograms: Vec<Histogram>,
    /// Whether a metric or label name may fall outside the legacy name rules:
    /// the text body quoted a name (format 1.0.0), or the body was protobuf
    /// scraped for a legacy job, which is decoded under UTF-8 rules so metric
    /// relabeling can still repair names. Legacy validation scans only such
    /// batches (and those that target labels or relabeling could change).
    pub may_have_non_legacy_names: bool,
}

impl SeriesBatch {
    #[must_use]
    pub fn with_capacity(series_cap: usize, labels_cap: usize, bytes_cap: usize) -> Self {
        Self {
            arena: StringArena::with_capacity(bytes_cap, (series_cap / 2).clamp(64, 4096)),
            labels: Vec::with_capacity(labels_cap),
            series: Vec::with_capacity(series_cap),
            histograms: Vec::new(),
            may_have_non_legacy_names: false,
        }
    }

    /// Like [`Self::with_capacity`], reusing a caller-supplied `labels` buffer
    /// (cleared and grown to at least `labels_cap`) so scrape loops recycle
    /// pre-finalization label allocations across intervals.
    #[must_use]
    #[inline]
    pub fn with_capacity_and_labels(
        series_cap: usize,
        labels_cap: usize,
        bytes_cap: usize,
        mut labels: Vec<LabelRef>,
    ) -> Self {
        labels.clear();
        if labels.capacity() < labels_cap {
            labels.reserve(labels_cap);
        }
        Self {
            arena: StringArena::with_capacity(bytes_cap, (series_cap / 2).clamp(64, 4096)),
            labels,
            series: Vec::with_capacity(series_cap),
            histograms: Vec::new(),
            may_have_non_legacy_names: false,
        }
    }

    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.series.len()
    }

    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }

    /// Clear all series, labels, histograms and strings while retaining
    /// backing buffer capacities.
    pub fn clear(&mut self) {
        self.arena.clear();
        self.labels.clear();
        self.series.clear();
        self.histograms.clear();
        self.may_have_non_legacy_names = false;
    }

    /// Label slice belonging to `entry`.
    #[must_use]
    #[inline]
    pub fn entry_labels(&self, entry: &SeriesEntry) -> &[LabelRef] {
        let start = entry.label_start as usize;
        &self.labels[start..start + entry.label_len as usize]
    }

    /// Native histogram belonging to `entry`, if any.
    #[must_use]
    #[inline]
    pub fn entry_histogram(&self, entry: &SeriesEntry) -> Option<&Histogram> {
        entry
            .histogram_idx
            .checked_sub(1)
            .map(|idx| &self.histograms[idx as usize])
    }

    /// Count how many series in `range` carry native histograms.
    #[must_use]
    pub fn histogram_count(&self, range: Range<usize>) -> u64 {
        if self.histograms.is_empty() {
            return 0;
        }
        self.series[range]
            .iter()
            .filter(|entry| entry.histogram_idx != 0)
            .count() as u64
    }

    /// Append one series whose labels are already interned in `self.arena`.
    #[inline]
    pub fn push_series(
        &mut self,
        labels: &[LabelRef],
        sample: Sample,
        identity_hash: u64,
        histogram: Option<Histogram>,
    ) {
        self.push_series_with_explicit_ts(labels, sample, false, identity_hash, histogram);
    }

    /// Append one series, explicitly recording whether `sample.timestamp` came
    /// from an honored exposition timestamp.
    #[inline]
    pub(crate) fn push_series_with_explicit_ts(
        &mut self,
        labels: &[LabelRef],
        sample: Sample,
        has_explicit_timestamp: bool,
        identity_hash: u64,
        histogram: Option<Histogram>,
    ) {
        let label_start = to_u32(self.labels.len());
        let label_len = to_u32(labels.len());
        self.labels.extend_from_slice(labels);
        let histogram_idx = match histogram {
            Some(hist) => {
                self.histograms.push(hist);
                to_u32(self.histograms.len())
            }
            None => 0,
        };
        self.series.push(SeriesEntry {
            label_start,
            label_len,
            histogram_idx,
            has_explicit_timestamp,
            sample,
            identity_hash,
        });
    }

    /// Sort every series's label slice in `self` by label name using
    /// [`SortScratch`]'s 2-slot schema permutation cache.
    pub fn sort_all_labels(&mut self, scratch: &mut SortScratch) {
        if self.series.is_empty() {
            return;
        }
        scratch.reset();
        let mut tmp = [LabelRef::default(); SORT_FAST_MAX_LABELS];
        for entry in &self.series {
            let start = entry.label_start as usize;
            let len = entry.label_len as usize;
            if len <= 1 {
                continue;
            }
            let slice = &mut self.labels[start..start + len];
            if len <= SORT_FAST_MAX_LABELS {
                let slot = scratch.find_or_compute_schema(&self.arena, slice);
                let schema = &scratch.schemas[slot];
                if !schema.is_identity {
                    tmp[..len].copy_from_slice(slice);
                    for (dst, &idx) in slice.iter_mut().zip(&schema.perm[..len]) {
                        *dst = tmp[idx as usize];
                    }
                }
            } else {
                Self::sort_label_refs(&self.arena, slice);
            }
        }
    }

    /// Sort a slice of [`LabelRef`]s by label name, using `arena`.
    #[inline]
    pub fn sort_label_refs(arena: &StringArena, labels: &mut [LabelRef]) {
        labels.sort_unstable_by(|a, b| arena.get_bytes(a.name).cmp(arena.get_bytes(b.name)));
    }

    /// Remove all native-histogram series from the batch in place, matching
    /// `send_native_histograms: false`.
    pub fn drop_native_histograms(&mut self) {
        if self.histograms.is_empty() {
            return;
        }
        self.series.retain(|entry| entry.histogram_idx == 0);
        self.histograms.clear();
    }

    /// Append `other.series[range]` into `self`, interning only the distinct
    /// strings referenced by `range` via `interner`.
    pub fn append_batch_range(
        &mut self,
        other: &Self,
        range: Range<usize>,
        interner: &mut StringInterner,
        remap: &mut Vec<u32>,
    ) {
        let slice = &other.series[range];
        if slice.is_empty() {
            return;
        }
        interner.sync_with(&self.arena);
        remap.clear();
        remap.resize(other.arena.len(), u32::MAX);
        remap[0] = 0;
        let label_count: usize = slice.iter().map(|e| e.label_len as usize).sum();
        self.labels.reserve(label_count);
        self.series.reserve(slice.len());
        for entry in slice {
            let label_start = to_u32(self.labels.len());
            for label in other.entry_labels(entry) {
                let name =
                    map_or_intern(label.name, &other.arena, &mut self.arena, interner, remap);
                let value =
                    map_or_intern(label.value, &other.arena, &mut self.arena, interner, remap);
                self.labels.push(LabelRef { name, value });
            }
            let histogram_idx = if let Some(hist) = other.entry_histogram(entry) {
                self.histograms.push(hist.clone());
                to_u32(self.histograms.len())
            } else {
                0
            };
            self.series.push(SeriesEntry {
                label_start,
                label_len: entry.label_len,
                histogram_idx,
                has_explicit_timestamp: entry.has_explicit_timestamp,
                sample: entry.sample,
                identity_hash: entry.identity_hash,
            });
        }
    }

    /// Append all series from `other` into `self`, interning only `other`'s
    /// distinct strings via `interner` and remapping `other.labels` with a
    /// flat array lookup.
    pub fn append_batch(
        &mut self,
        other: &Self,
        interner: &mut StringInterner,
        remap: &mut Vec<u32>,
    ) {
        self.append_batch_range(other, 0..other.len(), interner, remap);
    }

    fn from_timeseries_iter<I, F>(
        series_len: usize,
        total_labels: usize,
        iter: I,
        mut parts: F,
    ) -> Self
    where
        I: IntoIterator,
        F: FnMut(I::Item) -> (Vec<Label>, Sample, u64, Option<Histogram>),
    {
        if series_len == 0 {
            return Self::default();
        }
        let mut batch = Self::with_capacity(series_len, total_labels, total_labels * 16);
        let mut interner = StringInterner::default();
        let mut scratch = Vec::with_capacity(16);
        for item in iter {
            let (labels, sample, identity_hash, histogram) = parts(item);
            scratch.clear();
            for label in &labels {
                let name = interner.intern(&mut batch.arena, &label.name);
                let value = interner.intern(&mut batch.arena, &label.value);
                scratch.push(LabelRef { name, value });
            }
            batch.push_series(&scratch, sample, identity_hash, histogram);
        }
        batch
    }

    /// Convert owned [`TimeSeries`] into a [`SeriesBatch`], moving any native
    /// histograms without cloning them.
    #[must_use]
    pub fn from_timeseries_owned(series: Vec<TimeSeries>) -> Self {
        let total_labels: usize = series.iter().map(|s| s.labels.len()).sum();
        Self::from_timeseries_iter(series.len(), total_labels, series, |item| {
            (
                item.labels,
                item.sample,
                item.identity_hash,
                item.histogram.map(|h| *h),
            )
        })
    }

    /// Convert a slice of owned [`TimeSeries`] into a [`SeriesBatch`].
    #[must_use]
    pub fn from_timeseries(series: &[TimeSeries]) -> Self {
        if series.is_empty() {
            return Self::default();
        }
        let total_labels: usize = series.iter().map(|s| s.labels.len()).sum();
        let mut batch = Self::with_capacity(series.len(), total_labels, total_labels * 16);
        let mut interner = StringInterner::default();
        let mut scratch = Vec::with_capacity(16);
        for item in series {
            scratch.clear();
            for label in &item.labels {
                let name = interner.intern(&mut batch.arena, &label.name);
                let value = interner.intern(&mut batch.arena, &label.value);
                scratch.push(LabelRef { name, value });
            }
            batch.push_series(
                &scratch,
                item.sample,
                item.identity_hash,
                item.histogram.as_deref().cloned(),
            );
        }
        batch
    }

    /// Materialize this batch into owned [`TimeSeries`] (used by tests and
    /// compatibility bridges).
    #[must_use]
    pub fn to_timeseries(&self) -> Vec<TimeSeries> {
        self.series
            .iter()
            .map(|entry| {
                let labels = self
                    .entry_labels(entry)
                    .iter()
                    .map(|l| Label::new(self.arena.get(l.name), self.arena.get(l.value)))
                    .collect();
                TimeSeries {
                    labels,
                    sample: entry.sample,
                    identity_hash: entry.identity_hash,
                    histogram: self.entry_histogram(entry).cloned().map(Box::new),
                }
            })
            .collect()
    }
}

impl From<Vec<TimeSeries>> for SeriesBatch {
    fn from(series: Vec<TimeSeries>) -> Self {
        Self::from_timeseries_owned(series)
    }
}

impl From<&[TimeSeries]> for SeriesBatch {
    fn from(series: &[TimeSeries]) -> Self {
        Self::from_timeseries(series)
    }
}

#[inline]
fn map_or_intern(
    sym: u32,
    src_arena: &StringArena,
    dst_arena: &mut StringArena,
    interner: &mut StringInterner,
    remap: &mut [u32],
) -> u32 {
    let slot = &mut remap[sym as usize];
    if *slot != u32::MAX {
        return *slot;
    }
    let mapped = interner.intern(dst_arena, src_arena.get(sym));
    *slot = mapped;
    mapped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::WriteRequest,
        remote_write::{
            V2Scratch,
            encode_v2_into,
        },
    };

    #[test]
    fn batch_encode_v1_and_v2_match_owned_encoders_on_corpus() {
        let body = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pgo-corpus/cilium-agent.prom"),
        )
        .expect("corpus readable");
        let owned = crate::parser::parse(&body, 1_700_000_000_000, true).expect("parses");
        let batch = SeriesBatch::from_timeseries(&owned);

        assert_eq!(batch.to_timeseries(), owned);

        // V1 parity (full batch and sub-range).
        let mut owned_v1 = Vec::new();
        WriteRequest {
            timeseries: owned.clone(),
        }
        .encode_into(&mut owned_v1);
        let mut batch_v1 = Vec::new();
        batch.encode_v1_into(0..batch.len(), &mut batch_v1);
        assert_eq!(batch_v1, owned_v1);

        // V2 parity (full batch).
        let mut owned_v2 = Vec::new();
        let mut old_scratch = V2Scratch::default();
        encode_v2_into(&owned, &mut owned_v2, &mut old_scratch);
        let mut batch_v2 = Vec::new();
        let mut new_scratch = BatchV2Scratch::default();
        batch.encode_v2_into(0..batch.len(), &mut batch_v2, &mut new_scratch);
        assert_eq!(batch_v2, owned_v2);

        // V2 parity on a sub-range (proves unused symbols outside the slice
        // are omitted and first-appearance interning order is preserved).
        let sub = &owned[100..600];
        owned_v2.clear();
        encode_v2_into(sub, &mut owned_v2, &mut old_scratch);
        batch_v2.clear();
        batch.encode_v2_into(100..600, &mut batch_v2, &mut new_scratch);
        assert_eq!(batch_v2, owned_v2);
    }

    #[test]
    fn batch_append_and_histograms_preserve_wire_parity() {
        let hists = crate::model::tests::sample_histograms();
        let part1: Vec<TimeSeries> = hists
            .iter()
            .enumerate()
            .map(|(i, h)| TimeSeries {
                labels: vec![
                    Label::new("__name__", format!("hist_{i}")),
                    Label::new("job", "a"),
                ],
                sample: Sample {
                    value: 0.0,
                    timestamp: 1_700_000_000_000,
                },
                identity_hash: i as u64 + 1,
                histogram: Some(Box::new(h.clone())),
            })
            .collect();
        let part2 = vec![TimeSeries {
            labels: vec![
                Label::new("__name__", "up"),
                Label::new("empty", ""),
                Label::new("job", "b"),
            ],
            sample: Sample {
                value: 1.0,
                timestamp: 1_700_000_000_500,
            },
            identity_hash: 99,
            histogram: None,
        }];

        let b1 = SeriesBatch::from_timeseries(&part1);
        let b2 = SeriesBatch::from_timeseries(&part2);
        let mut merged = SeriesBatch::default();
        let mut interner = StringInterner::default();
        let mut remap = Vec::new();
        merged.append_batch(&b1, &mut interner, &mut remap);
        merged.append_batch(&b2, &mut interner, &mut remap);

        let mut expected = part1;
        expected.extend(part2);
        assert_eq!(merged.to_timeseries(), expected);

        let mut want_v2 = Vec::new();
        encode_v2_into(&expected, &mut want_v2, &mut V2Scratch::default());
        let mut got_v2 = Vec::new();
        merged.encode_v2_into(0..merged.len(), &mut got_v2, &mut BatchV2Scratch::default());
        assert_eq!(got_v2, want_v2);

        let mut want_v1 = Vec::new();
        WriteRequest {
            timeseries: expected,
        }
        .encode_into(&mut want_v1);
        let mut got_v1 = Vec::new();
        merged.encode_v1_into(0..merged.len(), &mut got_v1);
        assert_eq!(got_v1, want_v1);
    }

    #[test]
    fn label_ref_stays_8_bytes() {
        assert_eq!(std::mem::size_of::<LabelRef>(), 8);
    }

    #[test]
    fn encode_v1_and_v2_edge_cases_match_owned_encoders() {
        let mut wide_labels = vec![Label::new("__name__", "wide_metric")];
        for i in 0..40 {
            wide_labels.push(Label::new(format!("k{i:02}"), format!("v{i:02}")));
        }
        let series = vec![
            TimeSeries::default(),
            TimeSeries {
                labels: vec![
                    Label::new("__name__", "edge_metric"),
                    Label::new("empty", ""),
                    Label::new("long", "x".repeat(200)),
                ],
                sample: Sample {
                    value: 0.0,
                    timestamp: 0,
                },
                identity_hash: 0,
                histogram: None,
            },
            TimeSeries {
                labels: vec![
                    Label::new("__name__", "edge_metric"),
                    Label::new("job", "a"),
                ],
                sample: Sample {
                    value: 1.5,
                    timestamp: -1,
                },
                identity_hash: 0,
                histogram: None,
            },
            TimeSeries {
                labels: wide_labels,
                sample: Sample {
                    value: 42.0,
                    timestamp: 1_700_000_000_000,
                },
                identity_hash: 0,
                histogram: None,
            },
        ];
        let batch = SeriesBatch::from_timeseries(&series);

        let mut want_v1 = Vec::new();
        WriteRequest {
            timeseries: series.clone(),
        }
        .encode_into(&mut want_v1);
        let mut got_v1 = Vec::new();
        batch.encode_v1_into(0..batch.len(), &mut got_v1);
        assert_eq!(got_v1, want_v1);

        let mut want_v2 = Vec::new();
        encode_v2_into(&series, &mut want_v2, &mut V2Scratch::default());
        let mut got_v2 = Vec::new();
        batch.encode_v2_into(0..batch.len(), &mut got_v2, &mut BatchV2Scratch::default());
        assert_eq!(got_v2, want_v2);
    }

    #[test]
    fn sort_scratch_push_sorted_and_sort_all_labels_match_across_schemas() {
        let mut arena = StringArena::default();
        let mut interner = StringInterner::default();
        let mut mk = |pairs: &[(&str, &str)]| -> Vec<LabelRef> {
            pairs
                .iter()
                .map(|(k, v)| LabelRef {
                    name: interner.intern(&mut arena, k),
                    value: interner.intern(&mut arena, v),
                })
                .collect()
        };
        let wide_pairs: Vec<(String, String)> = (0..28)
            .rev()
            .map(|i| (format!("lbl_{i:02}"), format!("val_{i}")))
            .collect();
        let wide_refs: Vec<(&str, &str)> = wide_pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let wide = mk(&wide_refs);

        // Interleave unsorted _bucket, _sum, already-sorted, _bucket again
        // (exercises 2-slot cache hits), a 3rd schema (eviction), and >24
        // labels.
        let inputs = vec![
            mk(&[
                ("__name__", "h_bucket"),
                ("z", "1"),
                ("le", "0.1"),
                ("a", "2"),
            ]),
            mk(&[
                ("__name__", "h_bucket"),
                ("z", "3"),
                ("le", "0.5"),
                ("a", "4"),
            ]),
            mk(&[("__name__", "h_sum"), ("z", "1"), ("a", "2")]),
            mk(&[("__name__", "h_count"), ("z", "1"), ("a", "2")]),
            mk(&[
                ("__name__", "h_bucket"),
                ("z", "5"),
                ("le", "+Inf"),
                ("a", "6"),
            ]),
            mk(&[("__name__", "sorted"), ("a", "1"), ("b", "2")]),
            mk(&[("__name__", "sorted"), ("a", "3"), ("b", "4")]),
            mk(&[("__name__", "third"), ("m", "1"), ("c", "2")]),
            wide,
        ];

        let mut scratch = SortScratch::default();
        let mut hashed_scratch = SortScratch::default();
        let mut sym_cache = crate::hash::SymHashCache::default();
        let mut hashed_labels = Vec::new();
        let mut pushed_labels = Vec::new();
        let mut batch = SeriesBatch {
            arena: arena.clone(),
            ..SeriesBatch::default()
        };
        for src in &inputs {
            let start = pushed_labels.len();
            scratch.push_sorted(&arena, src, &mut pushed_labels);
            let mut expected = src.clone();
            SeriesBatch::sort_label_refs(&arena, &mut expected);
            assert_eq!(&pushed_labels[start..], expected.as_slice());

            // The cached name half must not change the identity hash.
            let hash =
                hashed_scratch.push_sorted_hashed(&arena, &mut sym_cache, src, &mut hashed_labels);
            let mut hasher = crate::hash::LabelSetHasher::default();
            for label in &expected {
                hasher.write_label(
                    crate::hash::hash_bytes(arena.get(label.name).as_bytes()),
                    crate::hash::hash_bytes(arena.get(label.value).as_bytes()),
                );
            }
            assert_eq!(hash, hasher.finish());
            assert_eq!(hashed_labels, pushed_labels);
            batch.push_series(src, Sample::default(), 0, None);
        }
        batch.sort_all_labels(&mut scratch);
        assert_eq!(batch.labels, pushed_labels);
    }

    #[test]
    fn encode_v2_shared_leading_labels_match_owned_encoder() {
        // Runs of series sharing none, some or all of their leading labels,
        // growing and shrinking, across all symbol reference widths. The
        // batches number different strings alike, so references kept across a
        // batch boundary would show.
        let series = |tag: &str, count: usize| -> Vec<TimeSeries> {
            (0..count)
                .map(|i| {
                    let mut labels = vec![
                        Label::new("__name__", format!("{tag}_{}", i / 7)),
                        Label::new("a", format!("{tag}{}", i / 3)),
                    ];
                    // Every 50th is too long for the framed encoder.
                    let extra = if i % 50 == 49 { 40 } else { i % 5 };
                    for k in 0..extra {
                        labels.push(Label::new(
                            format!("l{k:02}"),
                            format!("{tag}{}", i / (k + 1)),
                        ));
                    }
                    TimeSeries {
                        labels,
                        sample: Sample {
                            value: 1.5,
                            timestamp: 1_700_000_000_000,
                        },
                        identity_hash: 0,
                        histogram: None,
                    }
                })
                .collect()
        };
        for counts in [[3, 4], [90, 80], [12_000, 9_000]] {
            let owned = [series("x", counts[0]), series("y", counts[1])];
            let batches = owned
                .each_ref()
                .map(|series| SeriesBatch::from_timeseries(series));
            let mut v2_scratch = BatchV2Scratch::default();
            for (series, batch) in owned.iter().zip(&batches) {
                let (mut got, mut want) = (Vec::new(), Vec::new());
                batch.encode_v2_into(0..batch.len(), &mut got, &mut v2_scratch);
                encode_v2_into(series, &mut want, &mut V2Scratch::default());
                assert!(got == want, "single batch of {}", series.len());
            }
            let (mut got, mut want) = (Vec::new(), Vec::new());
            let segments = batches.each_ref().map(|batch| (batch, 0..batch.len()));
            SeriesBatch::encode_v2_segments(&segments, &mut got, &mut v2_scratch);
            encode_v2_into(&owned.concat(), &mut want, &mut V2Scratch::default());
            assert!(got == want, "segments of {counts:?}");
        }
    }

    #[test]
    fn encode_v1_and_v2_segments_match_merged_encoding() {
        let mut s1 = Vec::new();
        for i in 0..600 {
            s1.push(TimeSeries {
                labels: vec![
                    Label::new("__name__", "http_requests_total"),
                    Label::new("code", if i % 2 == 0 { "200" } else { "500" }),
                    Label::new("empty", ""),
                    Label::new("job", "api"),
                    Label::new("path", format!("/v1/item/{i}")),
                ],
                sample: Sample {
                    value: f64::from(i),
                    timestamp: 1_700_000_000_000,
                },
                identity_hash: 0,
                histogram: None,
            });
        }
        let mut s2 = Vec::new();
        for i in 0..700 {
            s2.push(TimeSeries {
                labels: vec![
                    Label::new("__name__", "http_requests_total"),
                    Label::new("code", "200"),
                    Label::new("job", "worker"),
                    Label::new("path", format!("/v2/job/{i}")),
                ],
                sample: Sample {
                    value: 1.5,
                    timestamp: 1_700_000_000_123,
                },
                identity_hash: 0,
                histogram: None,
            });
        }
        // Wide series + native histogram in a third batch.
        let mut s3 = vec![TimeSeries {
            labels: (0..40)
                .map(|i| Label::new(format!("k{i:02}"), format!("v{i:02}")))
                .collect(),
            sample: Sample {
                value: 9.0,
                timestamp: 1_700_000_000_456,
            },
            identity_hash: 0,
            histogram: None,
        }];
        for hist in crate::model::tests::sample_histograms() {
            s3.push(TimeSeries {
                labels: vec![
                    Label::new("__name__", "latency_seconds"),
                    Label::new("job", "api"),
                ],
                sample: Sample {
                    value: 0.0,
                    timestamp: 1_700_000_000_789,
                },
                identity_hash: 0,
                histogram: Some(Box::new(hist)),
            });
        }

        let b1 = SeriesBatch::from_timeseries(&s1);
        let b2 = SeriesBatch::from_timeseries(&s2);
        let b3 = SeriesBatch::from_timeseries(&s3);
        let empty = SeriesBatch::default();

        // Mix sub-ranges, an empty segment, and >1,300 distinct symbols (forces
        // cross-segment table growth).
        let segments: Vec<(&SeriesBatch, Range<usize>)> = vec![
            (&b1, 50..550),
            (&empty, 0..0),
            (&b2, 10..690),
            (&b3, 0..b3.len()),
        ];

        // Build ground-truth merged batch.
        let mut merged = SeriesBatch::default();
        let mut interner = StringInterner::default();
        let mut remap = Vec::new();
        for (batch, range) in &segments {
            merged.append_batch_range(batch, range.clone(), &mut interner, &mut remap);
        }

        let mut v1_expected = Vec::new();
        merged.encode_v1_into(0..merged.len(), &mut v1_expected);
        let mut v1_actual = Vec::new();
        SeriesBatch::encode_v1_segments(&segments, &mut v1_actual);
        assert_eq!(v1_actual, v1_expected);

        let mut scratch = BatchV2Scratch::default();
        let mut v2_expected = Vec::new();
        merged.encode_v2_into(0..merged.len(), &mut v2_expected, &mut scratch);

        let mut v2_actual = Vec::new();
        SeriesBatch::encode_v2_segments(&segments, &mut v2_actual, &mut scratch);
        assert_eq!(v2_actual, v2_expected);

        // Repeat with the same scratch to exercise O(1) generation clear.
        v2_actual.clear();
        SeriesBatch::encode_v2_segments(&segments, &mut v2_actual, &mut scratch);
        assert_eq!(v2_actual, v2_expected);

        // Single-segment fast path & empty segments edge case.
        let mut single_expected = Vec::new();
        b1.encode_v2_into(10..40, &mut single_expected, &mut scratch);
        let mut single_actual = Vec::new();
        SeriesBatch::encode_v2_segments(&[(&b1, 10..40)], &mut single_actual, &mut scratch);
        assert_eq!(single_actual, single_expected);

        let mut empty_expected = Vec::new();
        empty.encode_v2_into(0..0, &mut empty_expected, &mut scratch);
        let mut empty_actual = Vec::new();
        SeriesBatch::encode_v2_segments(&[], &mut empty_actual, &mut scratch);
        assert_eq!(empty_actual, empty_expected);
    }

    #[test]
    fn encode_v1_prefix_cache_matches_owned_across_edge_cases() {
        const T0: i64 = 1_700_000_000_000;
        const T1: i64 = 1_700_000_005_000;
        let make = |labels: Vec<Label>, value: f64, timestamp: i64| TimeSeries {
            labels,
            sample: Sample { value, timestamp },
            identity_hash: 0,
            histogram: None,
        };
        let mk = |pairs: &[(&str, &str)], value: f64, ts: i64| {
            make(
                pairs.iter().map(|&(k, v)| Label::new(k, v)).collect(),
                value,
                ts,
            )
        };
        let long_val = "x".repeat(140);
        let wide_base: Vec<Label> = (0..35)
            .map(|i| Label::new(format!("a{i:02}"), format!("v{i:02}")))
            .collect();
        let mut wide_next = wide_base.clone();
        wide_next[34] = Label::new("a34", "w34");
        let hist = crate::model::tests::sample_histograms()
            .into_iter()
            .next()
            .expect("at least one sample histogram");

        let mut hist_series = mk(&[("__name__", "m"), ("code", "204")], 0.0, T1);
        hist_series.histogram = Some(Box::new(hist));

        let series = vec![
            // Consecutive framed series sharing 3/4 labels, identical labels,
            // then shorter.
            mk(
                &[("__name__", "m"), ("c", "200"), ("j", "api"), ("p", "/a")],
                1.0,
                T0,
            ),
            mk(
                &[("__name__", "m"), ("c", "200"), ("j", "api"), ("p", "/b")],
                0.0,
                T0,
            ),
            mk(
                &[("__name__", "m"), ("c", "200"), ("j", "api"), ("p", "/b")],
                2.5,
                T1,
            ),
            mk(&[("__name__", "m"), ("c", "200")], 3.0, T1),
            // >32 short labels fitting in the 480-byte frame, differing at
            // index 34.
            make(wide_base, 4.0, T1),
            make(wide_next, 5.0, T1),
            // Long label fallback mid-prefix, then framed recovery.
            mk(
                &[("__name__", "m"), ("code", "500"), ("long", &long_val)],
                6.0,
                T1,
            ),
            mk(
                &[("__name__", "m"), ("code", "500"), ("path", "/ok")],
                7.0,
                T1,
            ),
            // Empty label value fallback, then framed recovery.
            mk(&[("__name__", "m"), ("empty", "")], 8.0, T1),
            mk(&[("__name__", "m"), ("code", "204")], 9.0, T1),
            // Native histogram fallback, then framed recovery.
            hist_series,
            mk(
                &[("__name__", "m"), ("code", "204"), ("path", "/hist")],
                10.0,
                T1,
            ),
        ];

        let batch = SeriesBatch::from_timeseries(&series);
        let mut actual = Vec::new();
        batch.encode_v1_into(0..batch.len(), &mut actual);

        let mut expected = Vec::new();
        let req = WriteRequest { timeseries: series };
        req.encode_into(&mut expected);
        assert_eq!(actual, expected);
    }

    #[test]
    fn append_batch_with_fresh_interner_deduplicates_arena_symbols() {
        let s1 = TimeSeries {
            labels: vec![Label::new("__name__", "up"), Label::new("job", "a")],
            sample: Sample {
                value: 1.0,
                timestamp: 1_000,
            },
            identity_hash: 0,
            histogram: None,
        };
        let s2 = TimeSeries {
            labels: vec![Label::new("__name__", "up"), Label::new("job", "b")],
            sample: Sample {
                value: 1.0,
                timestamp: 1_000,
            },
            identity_hash: 0,
            histogram: None,
        };
        let mut combined = SeriesBatch::from_timeseries(std::slice::from_ref(&s1));
        let other = SeriesBatch::from_timeseries(std::slice::from_ref(&s2));
        let mut fresh_interner = StringInterner::default();
        let mut remap = Vec::new();
        combined.append_batch(&other, &mut fresh_interner, &mut remap);

        // Arena must contain each distinct string exactly once:
        // "", "__name__", "up", "job", "a", "b".
        assert_eq!(combined.arena.len(), 6);
        let direct = SeriesBatch::from_timeseries(&[s1, s2]);
        let mut combined_v2 = Vec::new();
        let mut direct_v2 = Vec::new();
        combined.encode_v2_into(
            0..combined.len(),
            &mut combined_v2,
            &mut BatchV2Scratch::default(),
        );
        direct.encode_v2_into(
            0..direct.len(),
            &mut direct_v2,
            &mut BatchV2Scratch::default(),
        );
        assert_eq!(combined_v2, direct_v2);
    }

    #[test]
    fn sync_with_handles_cleared_and_swapped_arenas_without_panic_or_duplicates() {
        let mut interner = StringInterner::default();
        let mut remap = Vec::new();

        // Populate interner with a larger batch `b1` (7 non-empty strings).
        let mut b1 = SeriesBatch::default();
        let src_large = SeriesBatch::from_timeseries(&[TimeSeries {
            labels: vec![
                Label::new("__name__", "m1"),
                Label::new("a", "1"),
                Label::new("b", "2"),
                Label::new("c", "3"),
            ],
            sample: Sample {
                value: 1.0,
                timestamp: 1_000,
            },
            identity_hash: 0,
            histogram: None,
        }]);
        b1.append_batch(&src_large, &mut interner, &mut remap);

        // Reuse the SAME interner on a smaller distinct batch `b2` (must not
        // OOB-index `b2.arena` or duplicate `"__name__"` / `"m1"`).
        let mut b2 = SeriesBatch::from_timeseries(&[TimeSeries {
            labels: vec![Label::new("__name__", "m1")],
            sample: Sample {
                value: 2.0,
                timestamp: 1_000,
            },
            identity_hash: 0,
            histogram: None,
        }]);
        b2.append_batch(&src_large, &mut interner, &mut remap);
        assert_eq!(b2.arena.len(), src_large.arena.len());

        // Clear `b2` without clearing `interner`, then append again.
        b2.clear();
        b2.append_batch(&src_large, &mut interner, &mut remap);
        assert_eq!(b2.arena.len(), src_large.arena.len());

        // Repeatedly syncing across distinct small arenas must reuse the
        // existing table capacity instead of doubling on every swap.
        let cap_before = interner.table_capacity();
        for _ in 0..8 {
            let mut b = SeriesBatch::from_timeseries(&[TimeSeries {
                labels: vec![Label::new("__name__", "m1")],
                sample: Sample {
                    value: 1.0,
                    timestamp: 1_000,
                },
                identity_hash: 0,
                histogram: None,
            }]);
            b.append_batch(&src_large, &mut interner, &mut remap);
        }
        assert_eq!(interner.table_capacity(), cap_before);
    }

    #[test]
    fn fresh_interner_syncs_with_non_empty_arena_without_duplicating_symbols() {
        let mut batch = SeriesBatch::from_timeseries(&[TimeSeries {
            labels: vec![Label::new("__name__", "up")],
            sample: Sample {
                value: 1.0,
                timestamp: 1_000,
            },
            identity_hash: 0,
            histogram: None,
        }]);
        let before_len = batch.arena.len();
        let existing_sym = batch.entry_labels(&batch.series[0])[0].value;

        let mut interner = StringInterner::default();
        assert_eq!(interner.intern(&mut batch.arena, "up"), existing_sym);
        assert_eq!(batch.arena.len(), before_len);
        assert_eq!(interner.lookup(&batch.arena, "up"), Some(existing_sym));
    }
}
