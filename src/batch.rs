//! Flat, arena-backed [`SeriesBatch`] representation for the scrape →
//! finalize → channel → remote-write pipeline.
//!
//! Instead of allocating one `Vec<Label>` and ~1.14 heap-spilled
//! `CompactString`s per series per scrape (88% of live allocation calls under
//! the owned [`TimeSeries`] model), a [`SeriesBatch`] stores all distinct label
//! strings in one contiguous UTF-8 [`StringArena`], all label pairs as 8-byte
//! `(name_sym, value_sym)` [`LabelRef`]s in one flat `Vec`, and all series
//! metadata in one flat `Vec<SeriesEntry>`.
//!
//! Benefits:
//! * **Allocations:** ~4 flat `Vec` allocations per scrape instead of ~2.1×
//!   series count.
//! * **Memory / RSS:** ~120 B/series queued instead of ~680 B/series (~5.5×
//!   smaller in channel queues and remote-write `pending` buffers), with no
//!   per-series `Vec` capacity slack and no hash table retained on the batch.
//! * **CPU:** label lookups/merges compare `u32` symbol IDs instead of strings,
//!   sorting moves 8-byte `LabelRef`s instead of 48-byte `Label`s, and
//!   remote-write 2.0 encoding maps `SymId` → wire symbol via a direct array
//!   lookup (`remap[sym]`) with zero hashing or string comparisons.

use std::ops::Range;

use crate::model::{
    Histogram,
    Label,
    Sample,
    TimeSeries,
    put_varint,
    put_varint_u32,
    varint_len,
};

/// Wire tag for length-delimited field 1 (`labels`, `name`, `timeseries`).
const TAG1_LEN: u8 = 0x0a;
/// Wire tag for length-delimited field 2 (`samples`, `value`).
const TAG2_LEN: u8 = 0x12;
/// Wire tag for `double` field 1 of `Sample`.
const TAG1_DOUBLE: u8 = 0x09;
/// Wire tag for `int64` field 2 of `Sample`.
const TAG2_VARINT: u8 = 0x10;
/// Wire tag of `prompb.TimeSeries.histograms` (field 4, length-delimited).
const TAG4_LEN: u8 = 0x22;

/// Contiguous UTF-8 string arena indexed by `u32` symbol IDs.
///
/// Symbol `0` is always the empty string `""` (matching remote-write 2.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringArena {
    bytes: String,
    spans: Vec<(u32, u32)>,
}

impl Default for StringArena {
    fn default() -> Self {
        Self {
            bytes: String::new(),
            spans: vec![(0, 0)],
        }
    }
}

impl StringArena {
    /// Pre-size the arena for an expected number of unique strings and bytes.
    #[must_use]
    pub fn with_capacity(bytes_cap: usize, spans_cap: usize) -> Self {
        let mut spans = Vec::with_capacity(spans_cap.max(1));
        spans.push((0, 0));
        Self {
            bytes: String::with_capacity(bytes_cap),
            spans,
        }
    }

    /// Reset to only symbol `0` (`""`), keeping allocated capacity.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.spans.clear();
        self.spans.push((0, 0));
    }

    /// Number of symbols currently in the arena (including symbol `0` = `""`).
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    /// Always `false` because symbol `0` (`""`) is always present.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.spans.len() <= 1
    }

    /// Resolve a symbol ID to its UTF-8 string slice.
    #[must_use]
    #[inline]
    pub fn get(&self, sym: u32) -> &str {
        let (offset, len) = self.spans[sym as usize];
        let start = offset as usize;
        &self.bytes[start..start + len as usize]
    }

    /// Append a new non-empty string unconditionally and return its symbol ID.
    /// Callers must ensure `text` is not already present (via
    /// [`StringInterner`]).
    #[inline]
    fn push_raw(&mut self, text: &str) -> u32 {
        let offset = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        let len = u32::try_from(text.len()).unwrap_or(u32::MAX);
        self.bytes.push_str(text);
        let sym = u32::try_from(self.spans.len()).unwrap_or(0);
        self.spans.push((offset, len));
        sym
    }
}

/// One slot in the reusable open-addressed string interning table.
///
/// 8 bytes per slot (8 slots per cache line). `generation` allows O(1)
/// clearing between batches without zeroing memory; `tag` filters hash
/// collisions before touching [`StringArena`].
#[derive(Debug, Clone, Copy, Default)]
struct InternSlot {
    generation: u16,
    tag: u16,
    sym: u32,
}

/// Reusable open-addressed interner operating against a [`StringArena`].
///
/// Stored on long-lived scrape/sender tasks — never inside a queued
/// [`SeriesBatch`] — so steady-state scrapes allocate no hash table and
/// queued batches carry zero table overhead.
#[derive(Debug, Default)]
pub struct StringInterner {
    slots: Vec<InternSlot>,
    generation: u16,
    len: usize,
}

impl StringInterner {
    const INITIAL_CAPACITY: usize = 2048;

    /// Clear all entries in O(1) via a generation bump (zeroing only on
    /// 16-bit wraparound).
    pub fn clear(&mut self) {
        self.len = 0;
        if self.slots.is_empty() {
            self.slots = vec![InternSlot::default(); Self::INITIAL_CAPACITY];
            self.generation = 1;
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.slots.fill(InternSlot::default());
            self.generation = 1;
        }
    }

    /// Intern `text` into `arena`, returning its `u32` symbol ID (`0` for
    /// `""`).
    #[inline]
    pub fn intern(&mut self, arena: &mut StringArena, text: &str) -> u32 {
        if text.is_empty() {
            return 0;
        }
        if self.slots.is_empty() {
            self.clear();
        }
        let hash = crate::hash::hash_bytes(text.as_bytes());
        let tag = (hash >> 48) as u16;
        let mask = self.slots.len() - 1;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "masked to power-of-two table size"
        )]
        let mut idx = (hash as usize) & mask;
        let generation = self.generation;
        loop {
            let slot = self.slots[idx];
            if slot.generation != generation {
                if (self.len + 1) * 2 > self.slots.len() {
                    self.grow(arena);
                    return self.insert_new(arena, text, hash, tag);
                }
                let sym = arena.push_raw(text);
                self.slots[idx] = InternSlot {
                    generation,
                    tag,
                    sym,
                };
                self.len += 1;
                return sym;
            }
            if slot.tag == tag && arena.get(slot.sym) == text {
                return slot.sym;
            }
            idx = (idx + 1) & mask;
        }
    }

    /// Look up `text` without inserting it. Returns `Some(0)` for `""`.
    #[must_use]
    #[inline]
    pub fn lookup(&self, arena: &StringArena, text: &str) -> Option<u32> {
        if text.is_empty() {
            return Some(0);
        }
        if self.slots.is_empty() || self.len == 0 {
            return None;
        }
        let hash = crate::hash::hash_bytes(text.as_bytes());
        let tag = (hash >> 48) as u16;
        let mask = self.slots.len() - 1;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "masked to power-of-two table size"
        )]
        let mut idx = (hash as usize) & mask;
        let generation = self.generation;
        loop {
            let slot = self.slots[idx];
            if slot.generation != generation {
                return None;
            }
            if slot.tag == tag && arena.get(slot.sym) == text {
                return Some(slot.sym);
            }
            idx = (idx + 1) & mask;
        }
    }

    #[cold]
    fn grow(&mut self, arena: &StringArena) {
        let new_cap = (self.slots.len() * 2).max(Self::INITIAL_CAPACITY);
        self.slots = vec![InternSlot::default(); new_cap];
        self.generation = 1;
        let mask = new_cap - 1;
        for sym_idx in 1..arena.len() {
            let sym = u32::try_from(sym_idx).unwrap_or(0);
            let text = arena.get(sym);
            let hash = crate::hash::hash_bytes(text.as_bytes());
            let tag = (hash >> 48) as u16;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "masked to power-of-two table size"
            )]
            let mut idx = (hash as usize) & mask;
            while self.slots[idx].generation == 1 {
                idx = (idx + 1) & mask;
            }
            self.slots[idx] = InternSlot {
                generation: 1,
                tag,
                sym,
            };
        }
    }

    #[cold]
    fn insert_new(&mut self, arena: &mut StringArena, text: &str, hash: u64, tag: u16) -> u32 {
        let mask = self.slots.len() - 1;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "masked to power-of-two table size"
        )]
        let mut idx = (hash as usize) & mask;
        let generation = self.generation;
        while self.slots[idx].generation == generation {
            idx = (idx + 1) & mask;
        }
        let sym = arena.push_raw(text);
        self.slots[idx] = InternSlot {
            generation,
            tag,
            sym,
        };
        self.len += 1;
        sym
    }
}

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
    pub sample: Sample,
    /// Raw-line staleness identity hash (0 when staleness tracking is off or
    /// for synthetic series).
    pub identity_hash: u64,
}

/// A batch of time series stored in flat, contiguous arenas.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SeriesBatch {
    pub arena: StringArena,
    pub labels: Vec<LabelRef>,
    pub series: Vec<SeriesEntry>,
    pub histograms: Vec<Histogram>,
}

/// Reusable scratch state for [`SeriesBatch::sort_all_labels`].
///
/// Ranks every distinct label name in a batch once (`O(distinct_names log
/// distinct_names)` string comparisons instead of `O(series * labels log
/// labels)`), then sorts every series's 8-byte [`LabelRef`] slice by `u32`
/// rank.
#[derive(Debug, Default)]
pub struct SortScratch {
    /// Indexed by symbol ID; `0` = unseen, otherwise `rank`.
    rank: Vec<u32>,
    unique_names: Vec<u32>,
}

impl SeriesBatch {
    #[must_use]
    pub fn with_capacity(series_cap: usize, labels_cap: usize, bytes_cap: usize) -> Self {
        Self {
            arena: StringArena::with_capacity(bytes_cap, (series_cap / 2).clamp(64, 4096)),
            labels: Vec::with_capacity(labels_cap),
            series: Vec::with_capacity(series_cap),
            histograms: Vec::new(),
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
        let label_start = u32::try_from(self.labels.len()).unwrap_or(u32::MAX);
        let label_len = u32::try_from(labels.len()).unwrap_or(u32::MAX);
        self.labels.extend_from_slice(labels);
        let histogram_idx = match histogram {
            Some(hist) => {
                self.histograms.push(hist);
                u32::try_from(self.histograms.len()).unwrap_or(0)
            }
            None => 0,
        };
        self.series.push(SeriesEntry {
            label_start,
            label_len,
            histogram_idx,
            sample,
            identity_hash,
        });
    }

    /// Sort every series's label slice in `self` by label name, computing
    /// lexicographic ranks once over the batch's distinct label names (~10–50
    /// strings) so per-series sorting compares `u32` ranks with zero string
    /// dereferences.
    pub fn sort_all_labels(&mut self, scratch: &mut SortScratch) {
        if self.series.is_empty() {
            return;
        }
        let arena_len = self.arena.len();
        if scratch.rank.len() < arena_len {
            scratch.rank.resize(arena_len, 0);
        }
        let rank = &mut scratch.rank[..arena_len];
        rank.fill(0);
        scratch.unique_names.clear();
        for label in &self.labels {
            let slot = &mut rank[label.name as usize];
            if *slot == 0 {
                *slot = 1;
                scratch.unique_names.push(label.name);
            }
        }
        let arena = &self.arena;
        scratch
            .unique_names
            .sort_unstable_by(|a, b| arena.get(*a).cmp(arena.get(*b)));
        for (idx, &sym) in scratch.unique_names.iter().enumerate() {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "distinct label names fit in u32"
            )]
            {
                rank[sym as usize] = idx as u32;
            }
        }
        for entry in &self.series {
            let start = entry.label_start as usize;
            let len = entry.label_len as usize;
            if len <= 1 {
                continue;
            }
            let slice = &mut self.labels[start..start + len];
            if len <= 24 {
                // Insertion sort over 8-byte LabelRefs using L1-resident u32
                // ranks: optimal for 4-16 labels and zero-move when sorted.
                for i in 1..len {
                    let key = slice[i];
                    let key_rank = rank[key.name as usize];
                    if key_rank >= rank[slice[i - 1].name as usize] {
                        continue;
                    }
                    let mut j = i;
                    while j > 0 && rank[slice[j - 1].name as usize] > key_rank {
                        slice[j] = slice[j - 1];
                        j -= 1;
                    }
                    slice[j] = key;
                }
            } else {
                slice.sort_unstable_by_key(|l| rank[l.name as usize]);
            }
        }
    }

    /// Sort a slice of [`LabelRef`]s by label name, using `self.arena`.
    #[inline]
    pub fn sort_label_refs(arena: &StringArena, labels: &mut [LabelRef]) {
        labels.sort_unstable_by(|a, b| arena.get(a.name).cmp(arena.get(b.name)));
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
        remap.clear();
        remap.resize(other.arena.len(), u32::MAX);
        remap[0] = 0;
        let label_count: usize = slice.iter().map(|e| e.label_len as usize).sum();
        self.labels.reserve(label_count);
        self.series.reserve(slice.len());
        for entry in slice {
            let label_start = u32::try_from(self.labels.len()).unwrap_or(u32::MAX);
            for label in other.entry_labels(entry) {
                let name =
                    map_or_intern(label.name, &other.arena, &mut self.arena, interner, remap);
                let value =
                    map_or_intern(label.value, &other.arena, &mut self.arena, interner, remap);
                self.labels.push(LabelRef { name, value });
            }
            let histogram_idx = if let Some(hist) = other.entry_histogram(entry) {
                self.histograms.push(hist.clone());
                u32::try_from(self.histograms.len()).unwrap_or(0)
            } else {
                0
            };
            self.series.push(SeriesEntry {
                label_start,
                label_len: entry.label_len,
                histogram_idx,
                sample: entry.sample.clone(),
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

    /// Convert owned [`TimeSeries`] into a [`SeriesBatch`], moving any native
    /// histograms without cloning them.
    #[must_use]
    pub fn from_timeseries_owned(series: Vec<TimeSeries>) -> Self {
        let total_labels: usize = series.iter().map(|s| s.labels.len()).sum();
        let mut batch = Self::with_capacity(series.len(), total_labels, total_labels * 16);
        let mut interner = StringInterner::default();
        interner.clear();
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
                item.histogram.map(|h| *h),
            );
        }
        batch
    }

    /// Convert a slice of owned [`TimeSeries`] into a [`SeriesBatch`].
    #[must_use]
    pub fn from_timeseries(series: &[TimeSeries]) -> Self {
        let total_labels: usize = series.iter().map(|s| s.labels.len()).sum();
        let mut batch = Self::with_capacity(series.len(), total_labels, total_labels * 16);
        let mut interner = StringInterner::default();
        interner.clear();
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
                item.sample.clone(),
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
                    sample: entry.sample.clone(),
                    identity_hash: entry.identity_hash,
                    histogram: self.entry_histogram(entry).cloned().map(Box::new),
                }
            })
            .collect()
    }

    /// Encode `self.series[range]` in remote-write 1.0
    /// (`prometheus.WriteRequest`) format into `buf`, byte-identical to
    /// [`crate::model::WriteRequest::encode_into`].
    pub fn encode_v1_into(&self, range: Range<usize>, buf: &mut Vec<u8>) {
        let slice = &self.series[range];
        if buf.capacity() == 0 && !slice.is_empty() {
            buf.reserve(slice.len().saturating_mul(160));
        }
        let mut label_cache: [(&str, &str, usize); 16] = [("", "", 0); 16];
        for entry in slice {
            let labels = self.entry_labels(entry);
            let value_len = match self.entry_histogram(entry) {
                Some(hist) => hist.wire_len(entry.sample.timestamp),
                None => entry.sample.wire_len(),
            };
            let mut series_len = 1 + varint_len(value_len as u64) + value_len;
            if labels.len() <= label_cache.len() {
                for (slot, label) in label_cache.iter_mut().zip(labels) {
                    let name = self.arena.get(label.name);
                    let value = self.arena.get(label.value);
                    let len = v1_label_len(name, value);
                    *slot = (name, value, len);
                    series_len += 2
                        + usize::from(len >= 0x80)
                        + len
                        + if len >= 0x4000 {
                            varint_len(len as u64) - 2
                        } else {
                            0
                        };
                }
                buf.reserve(1 + varint_len(series_len as u64) + series_len);
                buf.push(TAG1_LEN);
                put_varint(series_len as u64, buf);
                for &(name, value, len) in &label_cache[..labels.len()] {
                    put_v1_label(name, value, len, buf);
                }
            } else {
                for label in labels {
                    let len = v1_label_len(self.arena.get(label.name), self.arena.get(label.value));
                    series_len += 1 + varint_len(len as u64) + len;
                }
                buf.reserve(1 + varint_len(series_len as u64) + series_len);
                buf.push(TAG1_LEN);
                put_varint(series_len as u64, buf);
                for label in labels {
                    let name = self.arena.get(label.name);
                    let value = self.arena.get(label.value);
                    let len = v1_label_len(name, value);
                    put_v1_label(name, value, len, buf);
                }
            }
            put_entry_value(
                &entry.sample,
                self.entry_histogram(entry),
                TAG2_LEN,
                TAG4_LEN,
                value_len,
                buf,
            );
        }
    }

    /// Encode `self.series[range]` in remote-write 2.0
    /// (`io.prometheus.write.v2.Request`) format into `buf`.
    ///
    /// Because strings are already deduplicated to `u32` symbol IDs in
    /// `self.arena`, pass 1 maps each referenced symbol via a direct
    /// generation-counted `remap[sym]` array lookup — **zero hashing, zero
    /// hash-table probing, and zero string comparisons** — while emitting only
    /// symbols referenced by `range` in exact first-appearance order
    /// (byte-identical to [`crate::remote_write::encode_v2_into`]).
    pub fn encode_v2_into(
        &self,
        range: Range<usize>,
        buf: &mut Vec<u8>,
        scratch: &mut BatchV2Scratch,
    ) {
        let slice = &self.series[range];
        scratch.prepare(self.arena.len(), slice.len());
        scratch.symbol_ids.push(0);

        // Pass 1: remap batch symbol IDs to chunk-local wire symbol IDs via
        // direct array indexing (no hashing, no string compares, no arena
        // reads) and accumulate per-series packed ref lengths.
        let generation = scratch.generation;
        let mut total_series_bytes = 0usize;
        for entry in slice {
            let mut packed = 0usize;
            for label in self.entry_labels(entry) {
                let n = remap_sym(
                    label.name,
                    &mut scratch.remap,
                    generation,
                    &mut scratch.symbol_ids,
                );
                let v = remap_sym(
                    label.value,
                    &mut scratch.remap,
                    generation,
                    &mut scratch.symbol_ids,
                );
                scratch.refs.push(n);
                scratch.refs.push(v);
                packed += varint_len_u32(n) + varint_len_u32(v);
            }
            #[expect(
                clippy::cast_possible_truncation,
                reason = "packed length of one series' refs is far below 4 GiB"
            )]
            scratch.packed_lens.push(packed as u32);
            total_series_bytes += packed + 28;
        }

        write_v2_symbols(&self.arena, &scratch.symbol_ids, total_series_bytes, buf);

        let mut frame = [0u8; 256];
        let max_sym = u32::try_from(scratch.symbol_ids.len()).unwrap_or(u32::MAX);
        let mut offset = 0usize;
        for (entry, &packed) in slice.iter().zip(&scratch.packed_lens) {
            let count = entry.label_len as usize * 2;
            let refs = &scratch.refs[offset..offset + count];
            offset += count;
            if entry.histogram_idx == 0 && packed <= 200 {
                write_v2_float_framed(&entry.sample, refs, packed, max_sym, &mut frame, buf);
            } else {
                write_v2_general(
                    &entry.sample,
                    self.entry_histogram(entry),
                    refs,
                    packed,
                    buf,
                );
            }
        }
    }
}

/// Reusable scratch buffers for [`SeriesBatch::encode_v2_into`].
#[derive(Debug, Default)]
pub struct BatchV2Scratch {
    /// Generation-stamped `arena_sym -> wire_sym` direct-index map.
    remap: Vec<(u16, u32)>,
    generation: u16,
    symbol_ids: Vec<u32>,
    refs: Vec<u32>,
    packed_lens: Vec<u32>,
}

impl BatchV2Scratch {
    fn prepare(&mut self, arena_syms: usize, series_len: usize) {
        self.symbol_ids.clear();
        self.refs.clear();
        self.packed_lens.clear();
        self.packed_lens.reserve(series_len);
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.remap.fill((0, 0));
            self.generation = 1;
        }
        if self.remap.len() < arena_syms {
            self.remap.resize(arena_syms, (0, 0));
        }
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

#[inline]
fn remap_sym(
    sym: u32,
    remap: &mut [(u16, u32)],
    generation: u16,
    symbol_ids: &mut Vec<u32>,
) -> u32 {
    if sym == 0 {
        return 0;
    }
    let slot = &mut remap[sym as usize];
    if slot.0 == generation {
        return slot.1;
    }
    let wire = u32::try_from(symbol_ids.len()).unwrap_or(0);
    symbol_ids.push(sym);
    *slot = (generation, wire);
    wire
}

#[inline]
fn varint_len_u32(value: u32) -> usize {
    if value < 0x4000 {
        1 + usize::from(value >= 0x80)
    } else {
        varint_len(u64::from(value))
    }
}

#[inline]
fn v1_label_len(name: &str, value: &str) -> usize {
    let nlen = name.len();
    let vlen = value.len();
    if nlen > 0 && nlen < 0x80 && vlen > 0 && vlen < 0x80 {
        nlen + vlen + 4
    } else {
        string_field_len(name) + string_field_len(value)
    }
}

#[inline]
fn string_field_len(value: &str) -> usize {
    if value.is_empty() {
        0
    } else {
        1 + varint_len(value.len() as u64) + value.len()
    }
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "fast path checks len < 0x80 before cast"
)]
fn put_string_field(tag: u8, value: &str, buf: &mut Vec<u8>) {
    let len = value.len();
    if len == 0 {
        return;
    }
    if len < 0x80 {
        buf.extend_from_slice(&[tag, len as u8]);
    } else {
        buf.push(tag);
        put_varint(len as u64, buf);
    }
    buf.extend_from_slice(value.as_bytes());
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "fast path checks lengths < 0x80 before cast"
)]
fn put_v1_label(name: &str, value: &str, len: usize, buf: &mut Vec<u8>) {
    let nlen = name.len();
    let vlen = value.len();
    if len < 0x80 && nlen > 0 && nlen < 0x80 && vlen > 0 && vlen < 0x80 {
        buf.extend_from_slice(&[TAG1_LEN, len as u8, TAG1_LEN, nlen as u8]);
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(&[TAG2_LEN, vlen as u8]);
        buf.extend_from_slice(value.as_bytes());
    } else {
        buf.push(TAG1_LEN);
        put_varint(len as u64, buf);
        put_string_field(TAG1_LEN, name, buf);
        put_string_field(TAG2_LEN, value, buf);
    }
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "Sample wire_len <= 20 (< 0x80) and varint bytes masked to 7 bits"
)]
fn put_entry_value(
    sample: &Sample,
    histogram: Option<&Histogram>,
    sample_tag: u8,
    histogram_tag: u8,
    value_len: usize,
    buf: &mut Vec<u8>,
) {
    if let Some(hist) = histogram {
        buf.push(histogram_tag);
        put_varint(value_len as u64, buf);
        hist.put_fields(sample.timestamp, buf);
    } else {
        let mut tmp = [0u8; 24];
        tmp[0] = sample_tag;
        tmp[1] = value_len as u8;
        let mut pos = 2usize;
        if sample.value != 0.0 {
            tmp[pos] = TAG1_DOUBLE;
            pos += 1;
            tmp[pos..pos + 8].copy_from_slice(&sample.value.to_le_bytes());
            pos += 8;
        }
        if sample.timestamp != 0 {
            tmp[pos] = TAG2_VARINT;
            pos += 1;
            write_varint_u64(
                u64::from_le_bytes(sample.timestamp.to_le_bytes()),
                &mut tmp,
                &mut pos,
            );
        }
        buf.extend_from_slice(&tmp[..pos]);
    }
}

fn write_v2_symbols(
    arena: &StringArena,
    symbol_ids: &[u32],
    total_series_bytes: usize,
    buf: &mut Vec<u8>,
) {
    if buf.capacity().saturating_sub(buf.len()) < symbol_ids.len() * 24 + total_series_bytes {
        let symbols_bytes: usize = symbol_ids
            .iter()
            .map(|&sym| {
                let len = arena.get(sym).len();
                1 + varint_len(len as u64) + len
            })
            .sum();
        buf.reserve(symbols_bytes + total_series_bytes);
    }
    for &sym in symbol_ids {
        let symbol = arena.get(sym);
        let len = symbol.len();
        if len < 0x80 {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "len < 0x80 fits in one varint byte"
            )]
            buf.extend_from_slice(&[0x22, len as u8]);
        } else {
            buf.push(0x22);
            put_varint(len as u64, buf);
        }
        buf.extend_from_slice(symbol.as_bytes());
    }
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "varint byte masks and max_sym bounds guarantee values fit in u8"
)]
fn write_v2_float_framed(
    sample: &Sample,
    refs: &[u32],
    packed: u32,
    max_sym: u32,
    frame: &mut [u8; 256],
    buf: &mut Vec<u8>,
) {
    let value_len = sample.wire_len();
    let mut series_len = 1 + varint_len(value_len as u64) + value_len;
    if !refs.is_empty() {
        series_len += 1 + varint_len_u32(packed) + packed as usize;
    }
    let mut pos = 0usize;
    frame[pos] = 0x2a;
    pos += 1;
    write_varint_u64(series_len as u64, frame, &mut pos);
    if !refs.is_empty() {
        frame[pos] = 0x0a;
        pos += 1;
        write_varint_u32(packed, frame, &mut pos);
        if max_sym <= 0x80 {
            for (&reference, dst) in refs.iter().zip(&mut frame[pos..pos + refs.len()]) {
                *dst = reference as u8;
            }
            pos += refs.len();
        } else if max_sym <= 0x4000 {
            for &reference in refs {
                let hi = (reference >> 7) as u8;
                let is_two = usize::from(hi != 0);
                let lo = (reference & 0x7f) as u8 | ((is_two as u8) << 7);
                frame[pos] = lo;
                frame[pos + 1] = hi;
                pos += 1 + is_two;
            }
        } else {
            for &reference in refs {
                write_varint_u32(reference, frame, &mut pos);
            }
        }
    }
    frame[pos] = 0x12;
    pos += 1;
    frame[pos] = value_len as u8;
    pos += 1;
    if sample.value != 0.0 {
        frame[pos] = TAG1_DOUBLE;
        pos += 1;
        frame[pos..pos + 8].copy_from_slice(&sample.value.to_le_bytes());
        pos += 8;
    }
    if sample.timestamp != 0 {
        frame[pos] = TAG2_VARINT;
        pos += 1;
        write_varint_u64(
            u64::from_le_bytes(sample.timestamp.to_le_bytes()),
            frame,
            &mut pos,
        );
    }
    buf.extend_from_slice(&frame[..pos]);
}

#[cold]
fn write_v2_general(
    sample: &Sample,
    histogram: Option<&Histogram>,
    refs: &[u32],
    packed: u32,
    buf: &mut Vec<u8>,
) {
    let mut series_len = 0usize;
    if !refs.is_empty() {
        series_len += 1 + varint_len(u64::from(packed)) + packed as usize;
    }
    let value_len = match histogram {
        Some(hist) => hist.wire_len(sample.timestamp),
        None => sample.wire_len(),
    };
    series_len += 1 + varint_len(value_len as u64) + value_len;
    buf.push(0x2a);
    put_varint(series_len as u64, buf);
    if !refs.is_empty() {
        buf.push(0x0a);
        put_varint_u32(packed, buf);
        for &reference in refs {
            put_varint_u32(reference, buf);
        }
    }
    put_entry_value(sample, histogram, 0x12, 0x1a, value_len, buf);
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bytes are masked to 7 bits before cast"
)]
fn write_varint_u64(mut value: u64, dst: &mut [u8], pos: &mut usize) {
    while value >= 0x80 {
        dst[*pos] = (value & 0x7f) as u8 | 0x80;
        *pos += 1;
        value >>= 7;
    }
    dst[*pos] = value as u8;
    *pos += 1;
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bytes are masked to 7 bits before cast"
)]
fn write_varint_u32(value: u32, dst: &mut [u8], pos: &mut usize) {
    if value < 0x80 {
        dst[*pos] = value as u8;
        *pos += 1;
    } else if value < 0x4000 {
        dst[*pos] = (value & 0x7f) as u8 | 0x80;
        dst[*pos + 1] = (value >> 7) as u8;
        *pos += 2;
    } else {
        write_varint_u64(u64::from(value), dst, pos);
    }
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
}
