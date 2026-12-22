//! Hand-rolled remote-write 1.0 and 2.0 wire encoders over [`SeriesBatch`].

use std::ops::Range;

use super::{
    LabelRef,
    SeriesBatch,
    StringArena,
};
use crate::{
    model::{
        Histogram,
        Sample,
    },
    wire::{
        CachedTs,
        ProbeTable,
        TAG1_LEN,
        TAG2_LEN,
        TAG3_LEN,
        TAG4_LEN,
        TAG5_LEN,
        backfill_len_header,
        put_entry_value,
        put_v1_label,
        put_varint,
        put_varint_u32,
        to_u32,
        v1_label_len,
        varint_len,
        write_framed_sample,
        write_v2_symbol_bytes,
        write_varint_u32,
    },
};

/// One entry in the generation-stamped `arena_sym -> wire_sym` remap array.
#[derive(Debug, Clone, Copy, Default)]
struct RemapEntry {
    generation: u16,
    wire_sym: u32,
}

/// Identifies a symbol within a slice of `(batch, range)` segments.
#[derive(Debug, Clone, Copy, Default)]
struct SegSym {
    seg_idx: u32,
    arena_sym: u32,
}

/// Cross-segment wire symbol table, separated from `series_buf` so encoding can
/// borrow both mutably without unpacking fields across argument lists.
#[derive(Debug, Default)]
struct V2RemapState {
    remap: Vec<RemapEntry>,
    generation: u16,
    symbol_ids: Vec<u32>,
    multi_intern: ProbeTable,
    multi_symbols: Vec<SegSym>,
}

impl V2RemapState {
    fn bump_remap(&mut self, arena_syms: usize) -> u16 {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.remap.fill(RemapEntry::default());
            self.generation = 1;
        }
        let needed = arena_syms.max(1);
        if self.remap.len() < needed {
            self.remap.resize(needed, RemapEntry::default());
        }
        // Pre-seed symbol `0` (`""`) so remap helpers need no `sym == 0`
        // branch.
        self.remap[0] = RemapEntry {
            generation: self.generation,
            wire_sym: 0,
        };
        self.generation
    }

    #[inline]
    fn remap_single(&mut self, sym: u32) -> u32 {
        let slot = &mut self.remap[sym as usize];
        if slot.generation == self.generation {
            return slot.wire_sym;
        }
        let wire = to_u32(self.symbol_ids.len());
        self.symbol_ids.push(sym);
        *slot = RemapEntry {
            generation: self.generation,
            wire_sym: wire,
        };
        wire
    }

    #[inline]
    fn remap_segment(
        &mut self,
        sym: u32,
        seg_idx: u32,
        arena: &StringArena,
        segments: &[(&SeriesBatch, Range<usize>)],
    ) -> u32 {
        let slot = &mut self.remap[sym as usize];
        if slot.generation == self.generation {
            return slot.wire_sym;
        }
        self.remap_segment_miss(sym, seg_idx, arena, segments)
    }

    #[cold]
    #[inline(never)]
    fn remap_segment_miss(
        &mut self,
        sym: u32,
        seg_idx: u32,
        arena: &StringArena,
        segments: &[(&SeriesBatch, Range<usize>)],
    ) -> u32 {
        let text = arena.get_bytes(sym);
        let wire = if text.is_empty() {
            0
        } else {
            let mut ctx = (segments, &mut self.multi_symbols);
            self.multi_intern.intern(
                &mut ctx,
                text,
                |&(segs, ref syms), wire_sym| {
                    let entry = syms[wire_sym as usize];
                    segs[entry.seg_idx as usize]
                        .0
                        .arena
                        .get_bytes(entry.arena_sym)
                },
                |(_, syms)| syms.len(),
                |(_, syms)| {
                    let id = to_u32(syms.len());
                    syms.push(SegSym {
                        seg_idx,
                        arena_sym: sym,
                    });
                    id
                },
            )
        };
        self.remap[sym as usize] = RemapEntry {
            generation: self.generation,
            wire_sym: wire,
        };
        wire
    }
}

/// Reusable scratch buffers for [`SeriesBatch::encode_v2_into`] and
/// [`SeriesBatch::encode_v2_segments`].
#[derive(Debug, Default)]
pub struct BatchV2Scratch {
    state: V2RemapState,
    /// Encoded `repeated TimeSeriesV2` bytes built in pass 1 and copied into
    /// `buf` immediately after the `symbols` table.
    series_buf: Vec<u8>,
}

impl BatchV2Scratch {
    fn prepare_series_buf(&mut self, series_len: usize) {
        self.series_buf.clear();
        self.series_buf.reserve(series_len.saturating_mul(36));
    }

    fn prepare_single(&mut self, arena_syms: usize, series_len: usize) {
        self.state.symbol_ids.clear();
        self.state.symbol_ids.push(0);
        self.prepare_series_buf(series_len);
        let _ = self.state.bump_remap(arena_syms);
    }
}

/// Stack-resident prefix-caching RW1.0 float series encoder.
struct V1FrameEncoder<'a> {
    frame: [u8; 512],
    prev_offsets: [u16; 32],
    prev_labels: &'a [LabelRef],
    cached_ts: CachedTs,
}

impl Default for V1FrameEncoder<'_> {
    fn default() -> Self {
        Self {
            frame: [0u8; 512],
            prev_offsets: [0u16; 32],
            prev_labels: &[],
            cached_ts: CachedTs::default(),
        }
    }
}

impl<'a> V1FrameEncoder<'a> {
    /// Fast single-pass RW1.0 encoding of a float series into the 512-byte
    /// stack frame, reusing in-place the already-encoded wire prefix of
    /// matching leading labels from `prev_labels` and prepending the
    /// `TimeSeries` header backwards once all labels and the sample are
    /// written. Returns `false` if any label is empty/long or the encoded
    /// series exceeds the stack frame.
    #[inline]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "lengths are bounds-checked (< 0x80 / <= 480) before casting"
    )]
    fn try_encode(
        &mut self,
        arena: &StringArena,
        labels: &'a [LabelRef],
        sample: Sample,
        buf: &mut Vec<u8>,
    ) -> bool {
        const HDR_OFFSET: usize = 8;
        let max_common = self
            .prev_labels
            .len()
            .min(labels.len())
            .min(self.prev_offsets.len());
        let mut common = 0usize;
        while common < max_common && self.prev_labels[common] == labels[common] {
            common += 1;
        }
        let mut pos = if common > 0 {
            self.prev_offsets[common - 1] as usize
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
                self.prev_labels = &[];
                return false;
            }
            self.frame[pos] = TAG1_LEN;
            self.frame[pos + 1] = lbl_len as u8;
            self.frame[pos + 2] = TAG1_LEN;
            self.frame[pos + 3] = nlen as u8;
            pos += 4;
            self.frame[pos..pos + nlen].copy_from_slice(name);
            pos += nlen;
            self.frame[pos] = TAG2_LEN;
            self.frame[pos + 1] = vlen as u8;
            pos += 2;
            self.frame[pos..pos + vlen].copy_from_slice(value);
            pos += vlen;
            if idx < self.prev_offsets.len() {
                self.prev_offsets[idx] = pos as u16;
            }
        }

        write_framed_sample(sample, &mut self.cached_ts, &mut self.frame, &mut pos);
        let series_len = pos - HDR_OFFSET;
        let hdr_start = backfill_len_header(TAG1_LEN, series_len, &mut self.frame, HDR_OFFSET);
        buf.extend_from_slice(&self.frame[hdr_start..pos]);
        self.prev_labels = labels;
        true
    }
}

impl SeriesBatch {
    /// Encode `self.series[range]` in remote-write 1.0
    /// (`prometheus.WriteRequest`) format into `buf`, byte-identical to
    /// [`crate::model::WriteRequest::encode_into`].
    pub fn encode_v1_into(&self, range: Range<usize>, buf: &mut Vec<u8>) {
        let slice = &self.series[range];
        if buf.capacity() == 0 && !slice.is_empty() {
            buf.reserve(slice.len().saturating_mul(160));
        }
        let mut encoder = V1FrameEncoder::default();
        for entry in slice {
            let labels = self.entry_labels(entry);
            if entry.histogram_idx != 0
                || !encoder.try_encode(&self.arena, labels, entry.sample, buf)
            {
                encoder.prev_labels = &[];
                encode_v1_series_general(
                    &self.arena,
                    labels,
                    entry.sample,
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
        let total = range.len();
        self.encode_v2_same_batch_segments(&[(self, range)], total, buf, scratch);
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
        let total_series: usize = segments.iter().map(|(_, r)| r.len()).sum();
        // Fast path when all segments share the same underlying `StringArena`
        // (including single-segment encodes and filter-only
        // `write_relabel_configs` runs): use the single-arena zero-hash remap
        // path.
        if let Some((first_batch, _)) = segments.first()
            && segments
                .iter()
                .all(|(b, _)| b.arena.id() == first_batch.arena.id())
        {
            first_batch.encode_v2_same_batch_segments(segments, total_series, buf, scratch);
            return;
        }

        scratch.prepare_series_buf(total_series);
        scratch.state.multi_intern.clear();
        scratch.state.multi_symbols.clear();
        scratch.state.multi_symbols.push(SegSym::default());

        let mut frame = V2Frame::default();
        let mut cached_ts = CachedTs::default();
        let mut prev_arena_id: Option<u64> = None;
        for (seg_idx, (batch, range)) in segments.iter().enumerate() {
            let slice = &batch.series[range.clone()];
            if slice.is_empty() {
                continue;
            }
            let seg_idx_u32 = to_u32(seg_idx);
            let arena_id = batch.arena.id();
            if prev_arena_id != Some(arena_id) {
                let _ = scratch.state.bump_remap(batch.arena.len());
                prev_arena_id = Some(arena_id);
                frame.labels = &[];
            }
            for entry in slice {
                let labels = batch.entry_labels(entry);
                let sym_count = scratch.state.multi_symbols.len();
                if entry.histogram_idx == 0 && labels.len() <= MAX_FRAMED_LABELS {
                    encode_v2_float_framed(
                        labels,
                        entry.sample,
                        sym_count,
                        &mut cached_ts,
                        &mut frame,
                        &mut scratch.series_buf,
                        |sym| {
                            scratch
                                .state
                                .remap_segment(sym, seg_idx_u32, &batch.arena, segments)
                        },
                    );
                } else {
                    encode_v2_general_entry(
                        labels,
                        entry.sample,
                        batch.entry_histogram(entry),
                        &mut scratch.series_buf,
                        |sym| {
                            scratch
                                .state
                                .remap_segment(sym, seg_idx_u32, &batch.arena, segments)
                        },
                    );
                }
            }
        }

        write_v2_segment_symbols(
            segments,
            &scratch.state.multi_symbols,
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
        scratch.prepare_single(self.arena.len(), total_series);
        let mut frame = V2Frame::default();
        let mut cached_ts = CachedTs::default();
        for (_, range) in segments {
            for entry in &self.series[range.clone()] {
                let labels = self.entry_labels(entry);
                let sym_count = scratch.state.symbol_ids.len();
                if entry.histogram_idx == 0 && labels.len() <= MAX_FRAMED_LABELS {
                    encode_v2_float_framed(
                        labels,
                        entry.sample,
                        sym_count,
                        &mut cached_ts,
                        &mut frame,
                        &mut scratch.series_buf,
                        |sym| scratch.state.remap_single(sym),
                    );
                } else {
                    encode_v2_general_entry(
                        labels,
                        entry.sample,
                        self.entry_histogram(entry),
                        &mut scratch.series_buf,
                        |sym| scratch.state.remap_single(sym),
                    );
                }
            }
        }
        write_v2_symbols(
            &self.arena,
            &scratch.state.symbol_ids,
            scratch.series_buf.len(),
            buf,
        );
        buf.extend_from_slice(&scratch.series_buf);
    }
}

#[cold]
fn encode_v1_series_general(
    arena: &StringArena,
    labels: &[LabelRef],
    sample: Sample,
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
    multi_symbols: &[SegSym],
    exact_series_bytes: usize,
    buf: &mut Vec<u8>,
) {
    if buf.capacity().saturating_sub(buf.len()) < multi_symbols.len() * 24 + exact_series_bytes {
        let symbols_bytes: usize = 2 + multi_symbols[1..]
            .iter()
            .map(|&entry| {
                let len = segments[entry.seg_idx as usize]
                    .0
                    .arena
                    .get_bytes(entry.arena_sym)
                    .len();
                1 + varint_len(len as u64) + len
            })
            .sum::<usize>();
        buf.reserve(symbols_bytes + exact_series_bytes);
    }
    // symbols[0] is always "".
    buf.extend_from_slice(&[TAG4_LEN, 0x00]);
    for &entry in &multi_symbols[1..] {
        let symbol = segments[entry.seg_idx as usize]
            .0
            .arena
            .get_bytes(entry.arena_sym);
        write_v2_symbol_bytes(symbol, buf);
    }
}

/// Reusable frame of [`encode_v2_float_framed`], which still holds the label
/// references of the last series encoded into it.
struct V2Frame<'a> {
    bytes: [u8; 384],
    /// Labels encoded at `REFS_OFFSET`. Symbols only compare within one batch,
    /// so this must be reset when moving on to another one.
    labels: &'a [LabelRef],
    /// Offset in `bytes` just past each of `labels`.
    ends: [u16; MAX_FRAMED_LABELS],
}

/// Longest label set [`encode_v2_float_framed`] takes.
const MAX_FRAMED_LABELS: usize = 32;

impl Default for V2Frame<'_> {
    fn default() -> Self {
        Self {
            bytes: [0; 384],
            labels: &[],
            ends: [0; MAX_FRAMED_LABELS],
        }
    }
}

/// Single-pass RW2.0 float series encoder: remaps `labels` directly into
/// varint bytes in `frame[REFS_OFFSET..]`, appends the `Sample` using
/// `cached_ts`, backfills the `labels_refs` and `TimeSeriesV2` headers
/// backwards before `REFS_OFFSET`, and copies the finished message into
/// `series_buf` in one `extend_from_slice`. References of leading labels
/// shared with the previous series are left in place.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "varint masks/bounds guarantee u8 fit"
)]
fn encode_v2_float_framed<'a>(
    labels: &'a [LabelRef],
    sample: Sample,
    sym_count: usize,
    cached_ts: &mut CachedTs,
    state: &mut V2Frame<'a>,
    series_buf: &mut Vec<u8>,
    mut map: impl FnMut(u32) -> u32,
) {
    const REFS_OFFSET: usize = 16;
    let shared = labels
        .iter()
        .zip(state.labels)
        .take_while(|(label, prev)| label == prev)
        .count();
    let mut pos = if shared == 0 {
        REFS_OFFSET
    } else {
        usize::from(state.ends[shared - 1])
    };
    state.labels = labels;
    let frame = &mut state.bytes;
    let rest = labels[shared..].iter().zip(&mut state.ends[shared..]);
    let max_possible_sym = sym_count + labels.len() * 2;
    if max_possible_sym <= 0x80 {
        for (label, end) in rest {
            let n = map(label.name);
            let v = map(label.value);
            frame[pos] = n as u8;
            frame[pos + 1] = v as u8;
            pos += 2;
            *end = pos as u16;
        }
    } else if max_possible_sym <= 0x4000 {
        for (label, end) in rest {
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
            *end = pos as u16;
        }
    } else {
        for (label, end) in rest {
            let n = map(label.name);
            write_varint_u32(n, frame, &mut pos);
            let v = map(label.value);
            write_varint_u32(v, frame, &mut pos);
            *end = pos as u16;
        }
    }

    let packed = pos - REFS_OFFSET;
    write_framed_sample(sample, cached_ts, frame, &mut pos);

    let mut hdr_start = REFS_OFFSET;
    if packed > 0 {
        hdr_start = backfill_len_header(TAG1_LEN, packed, frame, hdr_start);
    }
    let series_len = pos - hdr_start;
    hdr_start = backfill_len_header(TAG5_LEN, series_len, frame, hdr_start);
    series_buf.extend_from_slice(&frame[hdr_start..pos]);
}

#[cold]
fn encode_v2_general_entry(
    labels: &[LabelRef],
    sample: Sample,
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
    buf.push(TAG5_LEN);
    put_varint(series_len as u64, buf);
    if !refs.is_empty() {
        buf.push(TAG1_LEN);
        put_varint(packed as u64, buf);
        for reference in refs {
            put_varint_u32(reference, buf);
        }
    }
    put_entry_value(sample, histogram, TAG2_LEN, TAG3_LEN, value_len, buf);
}
