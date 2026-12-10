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

use std::{
    ops::Range,
    sync::atomic::{
        AtomicU64,
        Ordering,
    },
};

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

static NEXT_ARENA_ID: AtomicU64 = AtomicU64::new(1);

fn next_arena_id() -> u64 {
    NEXT_ARENA_ID.fetch_add(1, Ordering::Relaxed)
}

/// Contiguous UTF-8 string arena indexed by `u32` symbol IDs.
///
/// Symbol `0` is always the empty string `""` (matching remote-write 2.0).
/// Stores dense 4-byte start `offsets` (plus one trailing sentinel equal to
/// `bytes.len()`) so symbol `i` occupies `offsets[i]..offsets[i + 1]` — half
/// the index footprint of `(offset, len)` pairs.
#[derive(Debug)]
pub struct StringArena {
    id: u64,
    bytes: String,
    offsets: Vec<u32>,
}

impl Clone for StringArena {
    fn clone(&self) -> Self {
        Self {
            id: next_arena_id(),
            bytes: self.bytes.clone(),
            offsets: self.offsets.clone(),
        }
    }
}

impl PartialEq for StringArena {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.offsets == other.offsets
    }
}

impl Eq for StringArena {}

impl Default for StringArena {
    fn default() -> Self {
        Self {
            id: next_arena_id(),
            bytes: String::new(),
            offsets: vec![0, 0],
        }
    }
}

impl StringArena {
    /// Pre-size the arena for an expected number of unique strings and bytes.
    #[must_use]
    pub fn with_capacity(bytes_cap: usize, spans_cap: usize) -> Self {
        let mut offsets = Vec::with_capacity(spans_cap.max(1) + 1);
        offsets.push(0);
        offsets.push(0);
        Self {
            id: next_arena_id(),
            bytes: String::with_capacity(bytes_cap),
            offsets,
        }
    }

    /// Reset to only symbol `0` (`""`), keeping allocated capacity.
    pub fn clear(&mut self) {
        self.id = next_arena_id();
        self.bytes.clear();
        self.offsets.clear();
        self.offsets.push(0);
        self.offsets.push(0);
    }

    /// Number of symbols currently in the arena (including symbol `0` = `""`).
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.offsets.len() - 1
    }

    /// Always `true` when only symbol `0` (`""`) is present.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.offsets.len() <= 2
    }

    /// Resolve a symbol ID to its raw UTF-8 byte slice without `str`
    /// char-boundary checks.
    #[must_use]
    #[inline]
    pub fn get_bytes(&self, sym: u32) -> &[u8] {
        let idx = sym as usize;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.bytes.as_bytes()[start..end]
    }

    /// Resolve a symbol ID to its UTF-8 string slice.
    #[must_use]
    #[inline]
    pub fn get(&self, sym: u32) -> &str {
        let idx = sym as usize;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.bytes[start..end]
    }

    /// Linearly search the arena for `text`, returning its symbol ID if
    /// present. Used once per batch by read-only relabel preparation when no
    /// [`StringInterner`] is attached to the arena.
    #[must_use]
    pub fn find(&self, text: &str) -> Option<u32> {
        if text.is_empty() {
            return Some(0);
        }
        let needle = text.as_bytes();
        let needle_len = u32::try_from(needle.len()).ok()?;
        let raw = self.bytes.as_bytes();
        for (idx, pair) in self.offsets.windows(2).enumerate().skip(1) {
            let start = pair[0];
            let end = pair[1];
            if end - start == needle_len && &raw[start as usize..end as usize] == needle {
                return u32::try_from(idx).ok();
            }
        }
        None
    }

    /// Append a new non-empty string unconditionally and return its symbol ID.
    /// Callers must ensure `text` is not already present (via
    /// [`StringInterner`]).
    #[inline]
    fn push_raw(&mut self, text: &str) -> u32 {
        let sym = u32::try_from(self.offsets.len() - 1).unwrap_or(0);
        self.bytes.push_str(text);
        let end = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        self.offsets.push(end);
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
    arena_id: u64,
}

impl StringInterner {
    const INITIAL_CAPACITY: usize = 2048;

    /// Clear all entries in O(1) via a generation bump (zeroing only on
    /// 16-bit wraparound).
    pub fn clear(&mut self) {
        self.len = 0;
        self.arena_id = 0;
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

    #[cold]
    fn init_cold(&mut self) {
        self.clear();
    }

    /// Ensure every symbol already present in `arena` (and no stale symbols
    /// from another or cleared arena) is indexed in this interner. In the
    /// steady-state synced path this is two integer comparisons.
    #[inline]
    pub fn sync_with(&mut self, arena: &StringArena) {
        let arena_syms = arena.len().saturating_sub(1);
        if self.arena_id != arena.id || self.len != arena_syms {
            if arena_syms == 0 {
                self.clear();
                self.arena_id = arena.id;
            } else {
                self.reindex(arena, false);
            }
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
            self.init_cold();
        }
        if self.arena_id == 0 {
            self.arena_id = arena.id;
        }
        let text_bytes = text.as_bytes();
        let hash = crate::hash::hash_bytes(text_bytes);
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
            if slot.tag == tag && arena.get_bytes(slot.sym) == text_bytes {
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
        let text_bytes = text.as_bytes();
        let hash = crate::hash::hash_bytes(text_bytes);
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
            if slot.tag == tag && arena.get_bytes(slot.sym) == text_bytes {
                return Some(slot.sym);
            }
            idx = (idx + 1) & mask;
        }
    }

    #[cold]
    fn grow(&mut self, arena: &StringArena) {
        self.reindex(arena, true);
    }

    #[cold]
    fn reindex(&mut self, arena: &StringArena, grow_cap: bool) {
        let min_for_arena = arena.len().saturating_mul(2).next_power_of_two();
        let target_cap = if grow_cap {
            (self.slots.len() * 2)
                .max(min_for_arena)
                .max(Self::INITIAL_CAPACITY)
        } else {
            min_for_arena.max(Self::INITIAL_CAPACITY)
        };
        if !grow_cap && self.slots.len() >= target_cap {
            // Current table already fits `arena`; reset via O(1) generation
            // bump without reallocating or doubling capacity.
            self.clear();
        } else {
            self.slots = vec![InternSlot::default(); target_cap];
            self.generation = 1;
        }
        let generation = self.generation;
        self.len = arena.len().saturating_sub(1);
        self.arena_id = arena.id;
        let mask = self.slots.len() - 1;
        for sym_idx in 1..arena.len() {
            let sym = u32::try_from(sym_idx).unwrap_or(0);
            let hash = crate::hash::hash_bytes(arena.get_bytes(sym));
            let tag = (hash >> 48) as u16;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "masked to power-of-two table size"
            )]
            let mut idx = (hash as usize) & mask;
            while self.slots[idx].generation == generation {
                idx = (idx + 1) & mask;
            }
            self.slots[idx] = InternSlot {
                generation,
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
        let text_bytes = text.as_bytes();
        while self.slots[idx].generation == generation {
            let slot = self.slots[idx];
            if slot.tag == tag && arena.get_bytes(slot.sym) == text_bytes {
                return slot.sym;
            }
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
    /// `true` when the exposition carried an explicit timestamp that was
    /// honored (`honor_timestamps: true`); exempts the series from staleness
    /// tracking even when that timestamp happens to equal `start_ms`.
    pub has_explicit_timestamp: bool,
    pub sample: Sample,
    /// Staleness identity hash (0 when staleness tracking is off or for
    /// synthetic series).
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

/// Maximum label count per series handled by the stack-resident 2-slot
/// schema permutation cache in [`SortScratch`].
const SORT_FAST_MAX_LABELS: usize = 24;

#[derive(Debug, Clone, Copy)]
struct SortSchema {
    len: u8,
    is_identity: bool,
    names: [u32; SORT_FAST_MAX_LABELS],
    perm: [u8; SORT_FAST_MAX_LABELS],
}

impl Default for SortSchema {
    fn default() -> Self {
        Self {
            len: 0,
            is_identity: true,
            names: [0; SORT_FAST_MAX_LABELS],
            perm: [0; SORT_FAST_MAX_LABELS],
        }
    }
}

/// Reusable scratch state for label sorting across a [`SeriesBatch`].
///
/// Caches the sorted permutation of the last two distinct unsorted label-name
/// schemas (so histogram `_bucket` and `_sum`/`_count` series do not evict
/// each other). Consecutive series sharing a schema skip all string/rank
/// comparisons and apply the cached permutation directly via a stack gather.
#[derive(Debug, Default)]
pub struct SortScratch {
    schemas: [SortSchema; 2],
    next_slot: usize,
}

impl SortScratch {
    /// Reset cached schemas before sorting a new batch (symbol IDs are
    /// batch-local).
    #[inline]
    pub fn reset(&mut self) {
        self.schemas[0].len = 0;
        self.schemas[1].len = 0;
        self.next_slot = 0;
    }

    /// Append `src` into `dst` sorted by label name against `arena`, reusing a
    /// cached permutation whenever `src`'s unsorted label-name sequence matches
    /// one of the last two seen schemas.
    #[inline]
    pub fn push_sorted(&mut self, arena: &StringArena, src: &[LabelRef], dst: &mut Vec<LabelRef>) {
        let len = src.len();
        if len <= 1 {
            dst.extend_from_slice(src);
            return;
        }
        if len <= SORT_FAST_MAX_LABELS {
            let slot = self.find_or_compute_schema(arena, src);
            let schema = &self.schemas[slot];
            if schema.is_identity {
                dst.extend_from_slice(src);
            } else {
                dst.extend(schema.perm[..len].iter().map(|&idx| src[idx as usize]));
            }
        } else {
            let start = dst.len();
            dst.extend_from_slice(src);
            SeriesBatch::sort_label_refs(arena, &mut dst[start..]);
        }
    }

    #[inline]
    fn find_or_compute_schema(&mut self, arena: &StringArena, slice: &[LabelRef]) -> usize {
        let len = slice.len();
        if self.schemas[0].len as usize == len
            && schema_names_match(&self.schemas[0].names[..len], slice)
        {
            return 0;
        }
        if self.schemas[1].len as usize == len
            && schema_names_match(&self.schemas[1].names[..len], slice)
        {
            return 1;
        }
        self.insert_schema(arena, slice)
    }

    #[cold]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "len <= SORT_FAST_MAX_LABELS (24) fits in u8"
    )]
    fn insert_schema(&mut self, arena: &StringArena, slice: &[LabelRef]) -> usize {
        let len = slice.len();
        let slot = self.next_slot;
        self.next_slot ^= 1;
        let schema = &mut self.schemas[slot];
        schema.len = len as u8;
        for (i, label) in slice.iter().enumerate() {
            schema.names[i] = label.name;
            schema.perm[i] = i as u8;
        }
        let mut moved = false;
        for i in 1..len {
            let key_idx = schema.perm[i];
            let key_bytes = arena.get_bytes(slice[key_idx as usize].name);
            if key_bytes >= arena.get_bytes(slice[schema.perm[i - 1] as usize].name) {
                continue;
            }
            moved = true;
            let mut j = i;
            while j > 0 && arena.get_bytes(slice[schema.perm[j - 1] as usize].name) > key_bytes {
                schema.perm[j] = schema.perm[j - 1];
                j -= 1;
            }
            schema.perm[j] = key_idx;
        }
        schema.is_identity = !moved;
        slot
    }
}

#[inline]
fn schema_names_match(cached: &[u32], slice: &[LabelRef]) -> bool {
    cached
        .iter()
        .zip(slice)
        .all(|(&name, label)| name == label.name)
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

    /// Sort a slice of [`LabelRef`]s by label name, using `self.arena`.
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
                has_explicit_timestamp: entry.has_explicit_timestamp,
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
        let mut frame = [0u8; 512];
        let mut prev_offsets = [0u16; 32];
        let mut prev_labels: &[LabelRef] = &[];
        let mut cached_ts = CachedTs::default();
        for entry in slice {
            let labels = self.entry_labels(entry);
            if entry.histogram_idx == 0
                && try_encode_v1_float_framed(
                    &self.arena,
                    labels,
                    &entry.sample,
                    &mut cached_ts,
                    &mut frame,
                    prev_labels,
                    &mut prev_offsets,
                    buf,
                )
            {
                prev_labels = labels;
            } else {
                prev_labels = &[];
                encode_v1_series_general(
                    &self.arena,
                    labels,
                    &entry.sample,
                    self.entry_histogram(entry),
                    buf,
                );
            }
        }
    }

    /// Encode multiple `(batch, range)` slices as a single remote-write 1.0
    /// (`prometheus.WriteRequest`) into `buf` without merging them into an
    /// intermediate [`SeriesBatch`].
    pub fn encode_v1_segments(segments: &[(&Self, Range<usize>)], buf: &mut Vec<u8>) {
        let total_series: usize = segments.iter().map(|(_, r)| r.len()).sum();
        if buf.capacity() == 0 && total_series > 0 {
            buf.reserve(total_series.saturating_mul(160));
        }
        for (batch, range) in segments {
            batch.encode_v1_into(range.clone(), buf);
        }
    }

    /// Encode `self.series[range]` in remote-write 2.0
    /// (`io.prometheus.write.v2.Request`) format into `buf`.
    ///
    /// Single-pass over `self.series[range]`: maps each referenced symbol via a
    /// direct generation-counted `remap[sym]` lookup (**zero hashing, zero
    /// string comparisons**) while encoding each `TimeSeriesV2` straight into
    /// `scratch.series_buf`, then writes the deduplicated `symbols` table into
    /// `buf` followed by a single `extend_from_slice(&scratch.series_buf)`.
    /// Byte-identical to [`crate::remote_write::encode_v2_into`].
    pub fn encode_v2_into(
        &self,
        range: Range<usize>,
        buf: &mut Vec<u8>,
        scratch: &mut BatchV2Scratch,
    ) {
        let slice = &self.series[range];
        scratch.prepare(self.arena.len(), slice.len());
        scratch.symbol_ids.push(0);

        let generation = scratch.generation;
        let mut frame = [0u8; 384];
        let mut cached_ts = CachedTs::default();
        for entry in slice {
            let labels = self.entry_labels(entry);
            let sym_count = scratch.symbol_ids.len();
            if entry.histogram_idx == 0 && labels.len() <= 32 {
                encode_v2_float_framed(
                    labels,
                    &entry.sample,
                    sym_count,
                    &mut cached_ts,
                    &mut frame,
                    &mut scratch.series_buf,
                    |sym| remap_sym(sym, &mut scratch.remap, generation, &mut scratch.symbol_ids),
                );
            } else {
                encode_v2_general_entry(
                    labels,
                    &entry.sample,
                    self.entry_histogram(entry),
                    &mut scratch.series_buf,
                    |sym| remap_sym(sym, &mut scratch.remap, generation, &mut scratch.symbol_ids),
                );
            }
        }

        write_v2_symbols(
            &self.arena,
            &scratch.symbol_ids,
            scratch.series_buf.len(),
            buf,
        );
        buf.extend_from_slice(&scratch.series_buf);
    }

    /// Encode multiple `(batch, range)` slices as a single remote-write 2.0
    /// (`io.prometheus.write.v2.Request`) into `buf` without merging them into
    /// an intermediate [`SeriesBatch`].
    ///
    /// Within each segment, repeated symbols hit the generation-stamped
    /// `remap[sym]` array with zero hashing; only distinct symbols per segment
    /// probe the cross-segment dedup table, and string bytes are copied once
    /// straight from each segment's [`StringArena`] into `buf`. Byte-identical
    /// to concatenating the slices into one batch and calling
    /// [`Self::encode_v2_into`].
    pub fn encode_v2_segments(
        segments: &[(&Self, Range<usize>)],
        buf: &mut Vec<u8>,
        scratch: &mut BatchV2Scratch,
    ) {
        if let [(batch, range)] = segments {
            batch.encode_v2_into(range.clone(), buf, scratch);
            return;
        }
        let total_series: usize = segments.iter().map(|(_, r)| r.len()).sum();
        // Fast path when all segments slice the same underlying `SeriesBatch`
        // (e.g. after filter-only `write_relabel_configs` splits one batch into
        // surviving runs): use the single-arena zero-hash remap path.
        if let Some((first_batch, _)) = segments.first()
            && segments.iter().all(|(b, _)| std::ptr::eq(*b, *first_batch))
        {
            first_batch.encode_v2_same_batch_segments(segments, total_series, buf, scratch);
            return;
        }

        scratch.series_buf.clear();
        let est = total_series.saturating_mul(36);
        if scratch.series_buf.capacity() < est {
            scratch.series_buf.reserve(est - scratch.series_buf.len());
        }
        scratch.multi_intern.clear();
        scratch.multi_symbols.clear();
        scratch.multi_symbols.push((0, 0));

        let mut frame = [0u8; 384];
        let mut cached_ts = CachedTs::default();
        let mut prev_batch: Option<*const Self> = None;
        let mut generation = 0u16;
        for (seg_idx, (batch, range)) in segments.iter().enumerate() {
            let slice = &batch.series[range.clone()];
            if slice.is_empty() {
                continue;
            }
            let seg_idx_u32 = u32::try_from(seg_idx).unwrap_or(0);
            let batch_ptr = std::ptr::from_ref(*batch);
            if prev_batch != Some(batch_ptr) {
                generation = scratch.bump_remap(batch.arena.len());
                prev_batch = Some(batch_ptr);
            }
            for entry in slice {
                let labels = batch.entry_labels(entry);
                let sym_count = scratch.multi_symbols.len();
                if entry.histogram_idx == 0 && labels.len() <= 32 {
                    encode_v2_float_framed(
                        labels,
                        &entry.sample,
                        sym_count,
                        &mut cached_ts,
                        &mut frame,
                        &mut scratch.series_buf,
                        |sym| {
                            remap_seg_sym(
                                sym,
                                seg_idx_u32,
                                &batch.arena,
                                segments,
                                &mut scratch.remap,
                                generation,
                                &mut scratch.multi_intern,
                                &mut scratch.multi_symbols,
                            )
                        },
                    );
                } else {
                    encode_v2_general_entry(
                        labels,
                        &entry.sample,
                        batch.entry_histogram(entry),
                        &mut scratch.series_buf,
                        |sym| {
                            remap_seg_sym(
                                sym,
                                seg_idx_u32,
                                &batch.arena,
                                segments,
                                &mut scratch.remap,
                                generation,
                                &mut scratch.multi_intern,
                                &mut scratch.multi_symbols,
                            )
                        },
                    );
                }
            }
        }

        write_v2_segment_symbols(
            segments,
            &scratch.multi_symbols,
            scratch.series_buf.len(),
            buf,
        );
        buf.extend_from_slice(&scratch.series_buf);
    }

    fn encode_v2_same_batch_segments(
        &self,
        segments: &[(&Self, Range<usize>)],
        total_series: usize,
        buf: &mut Vec<u8>,
        scratch: &mut BatchV2Scratch,
    ) {
        scratch.prepare(self.arena.len(), total_series);
        scratch.symbol_ids.push(0);
        let generation = scratch.generation;
        let mut frame = [0u8; 384];
        let mut cached_ts = CachedTs::default();
        for (_, range) in segments {
            for entry in &self.series[range.clone()] {
                let labels = self.entry_labels(entry);
                let sym_count = scratch.symbol_ids.len();
                if entry.histogram_idx == 0 && labels.len() <= 32 {
                    encode_v2_float_framed(
                        labels,
                        &entry.sample,
                        sym_count,
                        &mut cached_ts,
                        &mut frame,
                        &mut scratch.series_buf,
                        |sym| {
                            remap_sym(sym, &mut scratch.remap, generation, &mut scratch.symbol_ids)
                        },
                    );
                } else {
                    encode_v2_general_entry(
                        labels,
                        &entry.sample,
                        self.entry_histogram(entry),
                        &mut scratch.series_buf,
                        |sym| {
                            remap_sym(sym, &mut scratch.remap, generation, &mut scratch.symbol_ids)
                        },
                    );
                }
            }
        }
        write_v2_symbols(
            &self.arena,
            &scratch.symbol_ids,
            scratch.series_buf.len(),
            buf,
        );
        buf.extend_from_slice(&scratch.series_buf);
    }
}

/// Cross-segment open-addressed deduplication table for
/// [`SeriesBatch::encode_v2_segments`], mapping distinct label bytes across
/// multiple [`SeriesBatch`]es to a single wire symbol ID without copying
/// string bytes into an intermediate arena.
#[derive(Debug, Default)]
struct SegmentInternTable {
    slots: Vec<InternSlot>,
    generation: u16,
    len: usize,
}

impl SegmentInternTable {
    const INITIAL_CAPACITY: usize = 2048;

    fn clear(&mut self) {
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

    #[inline]
    fn intern(
        &mut self,
        segments: &[(&SeriesBatch, Range<usize>)],
        symbols: &mut Vec<(u32, u32)>,
        seg_idx: u32,
        arena_sym: u32,
        text: &[u8],
    ) -> u32 {
        if text.is_empty() {
            return 0;
        }
        let hash = crate::hash::hash_bytes(text);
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
                    self.grow(segments, symbols);
                    return self.insert_new(symbols, seg_idx, arena_sym, hash, tag);
                }
                let wire = u32::try_from(symbols.len()).unwrap_or(0);
                symbols.push((seg_idx, arena_sym));
                self.slots[idx] = InternSlot {
                    generation,
                    tag,
                    sym: wire,
                };
                self.len += 1;
                return wire;
            }
            if slot.tag == tag {
                let (existing_seg, existing_sym) = symbols[slot.sym as usize];
                if segments[existing_seg as usize]
                    .0
                    .arena
                    .get_bytes(existing_sym)
                    == text
                {
                    return slot.sym;
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    #[cold]
    fn grow(&mut self, segments: &[(&SeriesBatch, Range<usize>)], symbols: &[(u32, u32)]) {
        let new_cap = (self.slots.len() * 2).max(Self::INITIAL_CAPACITY);
        self.slots = vec![InternSlot::default(); new_cap];
        self.generation = 1;
        let mask = new_cap - 1;
        for (wire_idx, &(seg_idx, arena_sym)) in symbols.iter().enumerate().skip(1) {
            let text = segments[seg_idx as usize].0.arena.get_bytes(arena_sym);
            let hash = crate::hash::hash_bytes(text);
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
                sym: u32::try_from(wire_idx).unwrap_or(0),
            };
        }
    }

    #[cold]
    fn insert_new(
        &mut self,
        symbols: &mut Vec<(u32, u32)>,
        seg_idx: u32,
        arena_sym: u32,
        hash: u64,
        tag: u16,
    ) -> u32 {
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
        let wire = u32::try_from(symbols.len()).unwrap_or(0);
        symbols.push((seg_idx, arena_sym));
        self.slots[idx] = InternSlot {
            generation,
            tag,
            sym: wire,
        };
        self.len += 1;
        wire
    }
}

/// Reusable scratch buffers for [`SeriesBatch::encode_v2_into`] and
/// [`SeriesBatch::encode_v2_segments`].
#[derive(Debug, Default)]
pub struct BatchV2Scratch {
    /// Generation-stamped `arena_sym -> wire_sym` direct-index map.
    remap: Vec<(u16, u32)>,
    generation: u16,
    symbol_ids: Vec<u32>,
    /// Encoded `repeated TimeSeriesV2` bytes built in pass 1 and copied into
    /// `buf` immediately after the `symbols` table.
    series_buf: Vec<u8>,
    /// Cross-segment dedup table, allocated lazily on multi-segment encodes.
    multi_intern: SegmentInternTable,
    /// `(seg_idx, arena_sym)` entries for multi-segment wire symbols.
    multi_symbols: Vec<(u32, u32)>,
}

impl BatchV2Scratch {
    fn bump_remap(&mut self, arena_syms: usize) -> u16 {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.remap.fill((0, 0));
            self.generation = 1;
        }
        let needed = arena_syms.max(1);
        if self.remap.len() < needed {
            self.remap.resize(needed, (0, 0));
        }
        // Pre-seed symbol `0` (`""`) so remap helpers need no `sym == 0`
        // branch.
        self.remap[0] = (self.generation, 0);
        self.generation
    }

    fn prepare(&mut self, arena_syms: usize, series_len: usize) {
        self.symbol_ids.clear();
        self.series_buf.clear();
        let est = series_len.saturating_mul(36);
        if self.series_buf.capacity() < est {
            self.series_buf.reserve(est - self.series_buf.len());
        }
        let _ = self.bump_remap(arena_syms);
    }
}

/// Single-entry cache of the wire-encoded `[TAG2_VARINT, varint(timestamp)]`
/// bytes for `Sample.timestamp`. Almost every series in a scrape shares
/// `default_timestamp_ms`, so this replaces a 6-iteration bit-shift loop per
/// series with a fixed slice copy.
#[derive(Default)]
struct CachedTs {
    ts: i64,
    bytes: [u8; 11],
    len: usize,
}

impl CachedTs {
    #[inline]
    fn encoded(&mut self, ts: i64) -> &[u8] {
        if ts != self.ts {
            self.update(ts);
        }
        &self.bytes[..self.len]
    }

    #[cold]
    fn update(&mut self, ts: i64) {
        self.ts = ts;
        if ts == 0 {
            self.len = 0;
            return;
        }
        self.bytes[0] = TAG2_VARINT;
        let mut pos = 1usize;
        write_varint_u64(
            u64::from_le_bytes(ts.to_le_bytes()),
            &mut self.bytes,
            &mut pos,
        );
        self.len = pos;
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
    let slot = &mut remap[sym as usize];
    if slot.0 == generation {
        return slot.1;
    }
    let wire = u32::try_from(symbol_ids.len()).unwrap_or(0);
    symbol_ids.push(sym);
    *slot = (generation, wire);
    wire
}

/// Fast single-pass RW1.0 encoding of a float series into a 512-byte stack
/// frame, reusing in-place the already-encoded wire prefix of matching leading
/// labels from `prev_labels` and prepending the `TimeSeries` header backwards
/// once all labels and the sample are written. Returns `false` if any label is
/// empty/long or the encoded series exceeds the stack frame.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "lengths are bounds-checked (< 0x80 / < 0x4000 / <= 480) before casting"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "internal hot-loop RW1.0 encoder sharing stack frame and prefix state"
)]
fn try_encode_v1_float_framed(
    arena: &StringArena,
    labels: &[LabelRef],
    sample: &Sample,
    cached_ts: &mut CachedTs,
    frame: &mut [u8; 512],
    prev_labels: &[LabelRef],
    prev_offsets: &mut [u16; 32],
    buf: &mut Vec<u8>,
) -> bool {
    const HDR_OFFSET: usize = 8;
    let max_common = prev_labels.len().min(labels.len()).min(prev_offsets.len());
    let mut common = 0usize;
    while common < max_common && prev_labels[common] == labels[common] {
        common += 1;
    }
    let mut pos = if common > 0 {
        prev_offsets[common - 1] as usize
    } else {
        HDR_OFFSET
    };
    for (idx, label) in labels.iter().enumerate().skip(common) {
        let name = arena.get_bytes(label.name);
        let value = arena.get_bytes(label.value);
        let nlen = name.len();
        let vlen = value.len();
        let lbl_len = nlen + vlen + 4;
        if nlen == 0 || vlen == 0 || lbl_len >= 0x80 || pos + 2 + lbl_len > 480 {
            return false;
        }
        frame[pos] = TAG1_LEN;
        frame[pos + 1] = lbl_len as u8;
        frame[pos + 2] = TAG1_LEN;
        frame[pos + 3] = nlen as u8;
        pos += 4;
        frame[pos..pos + nlen].copy_from_slice(name);
        pos += nlen;
        frame[pos] = TAG2_LEN;
        frame[pos + 1] = vlen as u8;
        pos += 2;
        frame[pos..pos + vlen].copy_from_slice(value);
        pos += vlen;
        if idx < prev_offsets.len() {
            prev_offsets[idx] = pos as u16;
        }
    }

    let ts_bytes = cached_ts.encoded(sample.timestamp);
    let has_value = sample.value != 0.0;
    let value_len = if has_value { 9 } else { 0 } + ts_bytes.len();
    frame[pos] = TAG2_LEN;
    frame[pos + 1] = value_len as u8;
    pos += 2;
    if has_value {
        frame[pos] = TAG1_DOUBLE;
        frame[pos + 1..pos + 9].copy_from_slice(&sample.value.to_le_bytes());
        pos += 9;
    }
    if !ts_bytes.is_empty() {
        frame[pos..pos + ts_bytes.len()].copy_from_slice(ts_bytes);
        pos += ts_bytes.len();
    }

    let series_len = pos - HDR_OFFSET;
    let hdr_start = if series_len < 0x80 {
        let s = HDR_OFFSET - 2;
        frame[s] = TAG1_LEN;
        frame[s + 1] = series_len as u8;
        s
    } else {
        let s = HDR_OFFSET - 3;
        frame[s] = TAG1_LEN;
        frame[s + 1] = (series_len & 0x7f) as u8 | 0x80;
        frame[s + 2] = (series_len >> 7) as u8;
        s
    };
    buf.extend_from_slice(&frame[hdr_start..pos]);
    true
}

#[cold]
fn encode_v1_series_general(
    arena: &StringArena,
    labels: &[LabelRef],
    sample: &Sample,
    histogram: Option<&Histogram>,
    buf: &mut Vec<u8>,
) {
    let value_len = match histogram {
        Some(hist) => hist.wire_len(sample.timestamp),
        None => sample.wire_len(),
    };
    let mut series_len = 1 + varint_len(value_len as u64) + value_len;
    for label in labels {
        let len = v1_label_len(arena.get_bytes(label.name), arena.get_bytes(label.value));
        series_len += 1 + varint_len(len as u64) + len;
    }
    buf.reserve(1 + varint_len(series_len as u64) + series_len);
    buf.push(TAG1_LEN);
    put_varint(series_len as u64, buf);
    for label in labels {
        let name = arena.get_bytes(label.name);
        let value = arena.get_bytes(label.value);
        let len = v1_label_len(name, value);
        put_v1_label(name, value, len, buf);
    }
    put_entry_value(sample, histogram, TAG2_LEN, TAG4_LEN, value_len, buf);
}

#[inline]
fn v1_label_len(name: &[u8], value: &[u8]) -> usize {
    let nlen = name.len();
    let vlen = value.len();
    if nlen > 0 && nlen < 0x80 && vlen > 0 && vlen < 0x80 {
        nlen + vlen + 4
    } else {
        bytes_field_len(name) + bytes_field_len(value)
    }
}

#[inline]
fn bytes_field_len(value: &[u8]) -> usize {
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
fn put_bytes_field(tag: u8, value: &[u8], buf: &mut Vec<u8>) {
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
    buf.extend_from_slice(value);
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "fast path checks lengths < 0x80 before cast"
)]
fn put_v1_label(name: &[u8], value: &[u8], len: usize, buf: &mut Vec<u8>) {
    let nlen = name.len();
    let vlen = value.len();
    if len < 0x80 && nlen > 0 && nlen < 0x80 && vlen > 0 && vlen < 0x80 {
        buf.extend_from_slice(&[TAG1_LEN, len as u8, TAG1_LEN, nlen as u8]);
        buf.extend_from_slice(name);
        buf.extend_from_slice(&[TAG2_LEN, vlen as u8]);
        buf.extend_from_slice(value);
    } else {
        buf.push(TAG1_LEN);
        put_varint(len as u64, buf);
        put_bytes_field(TAG1_LEN, name, buf);
        put_bytes_field(TAG2_LEN, value, buf);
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

#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "internal hot-path symbol remap sharing scratch state"
)]
fn remap_seg_sym(
    sym: u32,
    seg_idx: u32,
    arena: &StringArena,
    segments: &[(&SeriesBatch, Range<usize>)],
    remap: &mut [(u16, u32)],
    generation: u16,
    multi_intern: &mut SegmentInternTable,
    multi_symbols: &mut Vec<(u32, u32)>,
) -> u32 {
    let slot = &mut remap[sym as usize];
    if slot.0 == generation {
        return slot.1;
    }
    remap_seg_sym_miss(
        sym,
        seg_idx,
        arena,
        segments,
        slot,
        generation,
        multi_intern,
        multi_symbols,
    )
}

#[cold]
#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "out-of-line miss handler keeping encode_v2_float_framed compact"
)]
fn remap_seg_sym_miss(
    sym: u32,
    seg_idx: u32,
    arena: &StringArena,
    segments: &[(&SeriesBatch, Range<usize>)],
    slot: &mut (u16, u32),
    generation: u16,
    multi_intern: &mut SegmentInternTable,
    multi_symbols: &mut Vec<(u32, u32)>,
) -> u32 {
    let wire = multi_intern.intern(segments, multi_symbols, seg_idx, sym, arena.get_bytes(sym));
    *slot = (generation, wire);
    wire
}

fn write_v2_symbols(
    arena: &StringArena,
    symbol_ids: &[u32],
    exact_series_bytes: usize,
    buf: &mut Vec<u8>,
) {
    if buf.capacity().saturating_sub(buf.len()) < symbol_ids.len() * 24 + exact_series_bytes {
        let symbols_bytes: usize = symbol_ids
            .iter()
            .map(|&sym| {
                let len = arena.get_bytes(sym).len();
                1 + varint_len(len as u64) + len
            })
            .sum();
        buf.reserve(symbols_bytes + exact_series_bytes);
    }
    for &sym in symbol_ids {
        write_v2_symbol_bytes(arena.get_bytes(sym), buf);
    }
}

fn write_v2_segment_symbols(
    segments: &[(&SeriesBatch, Range<usize>)],
    multi_symbols: &[(u32, u32)],
    exact_series_bytes: usize,
    buf: &mut Vec<u8>,
) {
    if buf.capacity().saturating_sub(buf.len()) < multi_symbols.len() * 24 + exact_series_bytes {
        let symbols_bytes: usize = 2 + multi_symbols[1..]
            .iter()
            .map(|&(seg_idx, sym)| {
                let len = segments[seg_idx as usize].0.arena.get_bytes(sym).len();
                1 + varint_len(len as u64) + len
            })
            .sum::<usize>();
        buf.reserve(symbols_bytes + exact_series_bytes);
    }
    // symbols[0] is always "".
    buf.extend_from_slice(&[0x22, 0x00]);
    for &(seg_idx, sym) in &multi_symbols[1..] {
        let symbol = segments[seg_idx as usize].0.arena.get_bytes(sym);
        write_v2_symbol_bytes(symbol, buf);
    }
}

#[inline]
fn write_v2_symbol_bytes(symbol: &[u8], buf: &mut Vec<u8>) {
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
    buf.extend_from_slice(symbol);
}

/// Single-pass RW2.0 float series encoder: remaps `labels` directly into
/// varint bytes in `frame[REFS_OFFSET..]`, appends the `Sample` using
/// `cached_ts`, backfills the `labels_refs` and `TimeSeriesV2` headers
/// backwards before `REFS_OFFSET`, and copies the finished message into
/// `series_buf` in one `extend_from_slice`.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "varint masks/bounds guarantee u8 fit"
)]
fn encode_v2_float_framed(
    labels: &[LabelRef],
    sample: &Sample,
    sym_count: usize,
    cached_ts: &mut CachedTs,
    frame: &mut [u8; 384],
    series_buf: &mut Vec<u8>,
    mut map: impl FnMut(u32) -> u32,
) {
    const REFS_OFFSET: usize = 16;
    let mut pos = REFS_OFFSET;
    let max_possible_sym = sym_count + labels.len() * 2;
    if max_possible_sym <= 0x80 {
        for label in labels {
            let n = map(label.name);
            let v = map(label.value);
            frame[pos] = n as u8;
            frame[pos + 1] = v as u8;
            pos += 2;
        }
    } else if max_possible_sym <= 0x4000 {
        for label in labels {
            let n = map(label.name);
            let hi = (n >> 7) as u8;
            let is_two = usize::from(hi != 0);
            frame[pos] = (n & 0x7f) as u8 | ((is_two as u8) << 7);
            frame[pos + 1] = hi;
            pos += 1 + is_two;

            let v = map(label.value);
            let hi = (v >> 7) as u8;
            let is_two = usize::from(hi != 0);
            frame[pos] = (v & 0x7f) as u8 | ((is_two as u8) << 7);
            frame[pos + 1] = hi;
            pos += 1 + is_two;
        }
    } else {
        for label in labels {
            let n = map(label.name);
            write_varint_u32(n, frame, &mut pos);
            let v = map(label.value);
            write_varint_u32(v, frame, &mut pos);
        }
    }

    let packed = pos - REFS_OFFSET;
    let ts_bytes = cached_ts.encoded(sample.timestamp);
    let has_value = sample.value != 0.0;
    let value_len = if has_value { 9 } else { 0 } + ts_bytes.len();
    frame[pos] = 0x12;
    frame[pos + 1] = value_len as u8;
    pos += 2;
    if has_value {
        frame[pos] = TAG1_DOUBLE;
        frame[pos + 1..pos + 9].copy_from_slice(&sample.value.to_le_bytes());
        pos += 9;
    }
    if !ts_bytes.is_empty() {
        frame[pos..pos + ts_bytes.len()].copy_from_slice(ts_bytes);
        pos += ts_bytes.len();
    }

    let mut hdr_start = REFS_OFFSET;
    if packed > 0 {
        if packed < 0x80 {
            hdr_start -= 2;
            frame[hdr_start] = 0x0a;
            frame[hdr_start + 1] = packed as u8;
        } else {
            hdr_start -= 3;
            frame[hdr_start] = 0x0a;
            frame[hdr_start + 1] = (packed & 0x7f) as u8 | 0x80;
            frame[hdr_start + 2] = (packed >> 7) as u8;
        }
    }
    let series_len = pos - hdr_start;
    if series_len < 0x80 {
        hdr_start -= 2;
        frame[hdr_start] = 0x2a;
        frame[hdr_start + 1] = series_len as u8;
    } else {
        hdr_start -= 3;
        frame[hdr_start] = 0x2a;
        frame[hdr_start + 1] = (series_len & 0x7f) as u8 | 0x80;
        frame[hdr_start + 2] = (series_len >> 7) as u8;
    }
    series_buf.extend_from_slice(&frame[hdr_start..pos]);
}

#[cold]
fn encode_v2_general_entry(
    labels: &[LabelRef],
    sample: &Sample,
    histogram: Option<&Histogram>,
    buf: &mut Vec<u8>,
    mut map: impl FnMut(u32) -> u32,
) {
    let mut refs = Vec::with_capacity(labels.len() * 2);
    let mut packed = 0usize;
    for label in labels {
        let n = map(label.name);
        let v = map(label.value);
        refs.push(n);
        refs.push(v);
        packed += varint_len(u64::from(n)) + varint_len(u64::from(v));
    }
    let mut series_len = 0usize;
    if !refs.is_empty() {
        series_len += 1 + varint_len(packed as u64) + packed;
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
        put_varint(packed as u64, buf);
        for reference in refs {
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
        let mut wide_pairs = Vec::new();
        for i in (0..28).rev() {
            wide_pairs.push((format!("lbl_{i:02}"), format!("val_{i}")));
        }
        let wide: Vec<LabelRef> = wide_pairs
            .iter()
            .map(|(k, v)| LabelRef {
                name: interner.intern(&mut arena, k),
                value: interner.intern(&mut arena, v),
            })
            .collect();
        let mut mk = |pairs: &[(&str, &str)]| -> Vec<LabelRef> {
            pairs
                .iter()
                .map(|(k, v)| LabelRef {
                    name: interner.intern(&mut arena, k),
                    value: interner.intern(&mut arena, v),
                })
                .collect()
        };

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
            batch.push_series(src, Sample::default(), 0, None);
        }
        batch.sort_all_labels(&mut scratch);
        assert_eq!(batch.labels, pushed_labels);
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
        // SegmentInternTable::grow).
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
        let cap_before = interner.slots.len();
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
        assert_eq!(interner.slots.len(), cap_before);
    }
}
