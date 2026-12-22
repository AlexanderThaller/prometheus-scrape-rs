//! Shared protobuf wire encoding primitives and reusable open-addressed
//! interning table.
//!
//! Used by `model`, `batch`, and `remote_write` so varint encoding, tag
//! constants, `Sample`/`Label` wire formatting, timestamp caching, and
//! generation-counted string interning live in one place.

use crate::model::{
    Histogram,
    Sample,
};

pub(crate) const WIRE_VARINT: u8 = 0;
pub(crate) const WIRE_FIXED64: u8 = 1;
pub(crate) const WIRE_LEN: u8 = 2;

/// Compute a single-byte protobuf field key for field numbers 1..=15.
#[must_use]
pub(crate) const fn wire_tag(field: u8, wire_type: u8) -> u8 {
    (field << 3) | wire_type
}

/// Wire tag for length-delimited field 1 (`labels`, `name`, `timeseries`,
/// `labels_refs`).
pub(crate) const TAG1_LEN: u8 = wire_tag(1, WIRE_LEN);
/// Wire tag for length-delimited field 2 (`samples`, `value`).
pub(crate) const TAG2_LEN: u8 = wire_tag(2, WIRE_LEN);
/// Wire tag for length-delimited field 3 (`TimeSeriesV2.histograms`).
pub(crate) const TAG3_LEN: u8 = wire_tag(3, WIRE_LEN);
/// Wire tag for length-delimited field 4 (`prompb.TimeSeries.histograms`,
/// `WriteRequestV2.symbols`).
pub(crate) const TAG4_LEN: u8 = wire_tag(4, WIRE_LEN);
/// Wire tag for length-delimited field 5 (`WriteRequestV2.timeseries`).
pub(crate) const TAG5_LEN: u8 = wire_tag(5, WIRE_LEN);
/// Wire tag for `double` field 1 of `Sample`.
pub(crate) const TAG1_DOUBLE: u8 = wire_tag(1, WIRE_FIXED64);
/// Wire tag for `int64` field 2 of `Sample`.
pub(crate) const TAG2_VARINT: u8 = wire_tag(2, WIRE_VARINT);

/// Encoded size of `value` as a protobuf varint (prost's branch-free form).
#[inline]
#[must_use]
pub(crate) const fn varint_len(value: u64) -> usize {
    (((value | 1).leading_zeros() as usize ^ 63) * 9 + 73) / 64
}

/// Zigzag encoding of `sint32`/`sint64` fields.
#[inline]
#[must_use]
pub(crate) const fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)).cast_unsigned()
}

/// Encoded size of a packed repeated field's payload, 0 when empty.
#[inline]
#[must_use]
pub(crate) const fn packed_field_len(payload: usize) -> usize {
    if payload == 0 {
        0
    } else {
        1 + varint_len(payload as u64) + payload
    }
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bytes are masked to 7 bits before the cast"
)]
pub(crate) fn put_varint(mut value: u64, buf: &mut Vec<u8>) {
    if value < 0x80 {
        buf.push(value as u8);
        return;
    }
    if value < 0x4000 {
        buf.extend_from_slice(&[(value & 0x7f) as u8 | 0x80, (value >> 7) as u8]);
        return;
    }
    let mut tmp = [0u8; 10];
    let mut i = 0;
    while value >= 0x80 {
        tmp[i] = (value & 0x7f) as u8 | 0x80;
        value >>= 7;
        i += 1;
    }
    tmp[i] = value as u8;
    buf.extend_from_slice(&tmp[..=i]);
}

/// Fast varint write for `u32` (symbol indices, packed lengths): avoids the
/// loop for the 1-byte and 2-byte cases that cover >99% of remote-write 2.0
/// symbol references.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bytes are masked to 7 bits before the cast"
)]
pub(crate) fn put_varint_u32(value: u32, buf: &mut Vec<u8>) {
    if value < 0x80 {
        buf.push(value as u8);
    } else if value < 0x4000 {
        buf.extend_from_slice(&[(value & 0x7f) as u8 | 0x80, (value >> 7) as u8]);
    } else {
        put_varint(u64::from(value), buf);
    }
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bytes are masked to 7 bits before the cast"
)]
pub(crate) fn write_varint_u64(mut value: u64, dst: &mut [u8], pos: &mut usize) {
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
    reason = "bytes are masked to 7 bits before the cast"
)]
pub(crate) fn write_varint_u32(value: u32, dst: &mut [u8], pos: &mut usize) {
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

/// Encoded size of a byte/string field, 0 when empty (proto3 skips default).
#[inline]
#[must_use]
pub(crate) fn bytes_field_len(value: &[u8]) -> usize {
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
pub(crate) fn put_bytes_field(tag: u8, value: &[u8], buf: &mut Vec<u8>) {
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
#[must_use]
pub(crate) fn v1_label_len(name: &[u8], value: &[u8]) -> usize {
    let nlen = name.len();
    let vlen = value.len();
    if nlen > 0 && nlen < 0x80 && vlen > 0 && vlen < 0x80 {
        nlen + vlen + 4
    } else {
        bytes_field_len(name) + bytes_field_len(value)
    }
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "fast path checks lengths < 0x80 before cast"
)]
pub(crate) fn put_v1_label(name: &[u8], value: &[u8], len: usize, buf: &mut Vec<u8>) {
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

/// Write a single `Sample` or `Histogram` as a repeated field of one.
/// `value_len` must equal the message's encoded wire length.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "Sample wire_len <= 20 (< 0x80)"
)]
pub(crate) fn put_entry_value(
    sample: Sample,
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
            write_varint_u64(sample.timestamp.cast_unsigned(), &mut tmp, &mut pos);
        }
        buf.extend_from_slice(&tmp[..pos]);
    }
}

/// Append one `WriteRequestV2.symbols` entry (field 4, length-delimited).
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "len < 0x80 fits in one varint byte"
)]
pub(crate) fn write_v2_symbol_bytes(symbol: &[u8], buf: &mut Vec<u8>) {
    let len = symbol.len();
    if len < 0x80 {
        buf.extend_from_slice(&[TAG4_LEN, len as u8]);
    } else {
        buf.push(TAG4_LEN);
        put_varint(len as u64, buf);
    }
    buf.extend_from_slice(symbol);
}

/// Append a `Sample` message into a stack frame using `cached_ts`.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "Sample wire_len is at most 20 bytes (< 0x80)"
)]
pub(crate) fn write_framed_sample(
    sample: Sample,
    cached_ts: &mut CachedTs,
    frame: &mut [u8],
    pos: &mut usize,
) {
    let ts_bytes = cached_ts.encoded(sample.timestamp);
    let has_value = sample.value != 0.0;
    let value_len = if has_value { 9 } else { 0 } + ts_bytes.len();
    frame[*pos] = TAG2_LEN;
    frame[*pos + 1] = value_len as u8;
    *pos += 2;
    if has_value {
        frame[*pos] = TAG1_DOUBLE;
        frame[*pos + 1..*pos + 9].copy_from_slice(&sample.value.to_le_bytes());
        *pos += 9;
    }
    if !ts_bytes.is_empty() {
        frame[*pos..*pos + ts_bytes.len()].copy_from_slice(ts_bytes);
        *pos += ts_bytes.len();
    }
}

/// Prepend a 1- or 2-byte length-delimited field header immediately before
/// `hdr_start`, returning the new header start offset.
///
/// Caller guarantees `len < 0x4000` and `hdr_start >= 3`.
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "caller guarantees len < 0x4000"
)]
pub(crate) fn backfill_len_header(
    tag: u8,
    len: usize,
    frame: &mut [u8],
    hdr_start: usize,
) -> usize {
    if len < 0x80 {
        let start = hdr_start - 2;
        frame[start] = tag;
        frame[start + 1] = len as u8;
        start
    } else {
        let start = hdr_start - 3;
        frame[start] = tag;
        frame[start + 1] = (len & 0x7f) as u8 | 0x80;
        frame[start + 2] = (len >> 7) as u8;
        start
    }
}

/// Single-entry cache of the wire-encoded `[TAG2_VARINT, varint(timestamp)]`
/// bytes for `Sample.timestamp`. Almost every series in a scrape shares
/// `default_timestamp_ms`, so this replaces a 6-iteration bit-shift loop per
/// series with a fixed slice copy.
#[derive(Default)]
pub(crate) struct CachedTs {
    ts: i64,
    bytes: [u8; 11],
    len: usize,
}

impl CachedTs {
    #[inline]
    pub(crate) fn encoded(&mut self, ts: i64) -> &[u8] {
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
        write_varint_u64(ts.cast_unsigned(), &mut self.bytes, &mut pos);
        self.len = pos;
    }
}

/// One slot in [`ProbeTable`]: 8 bytes (8 slots per cache line).
///
/// `generation` enables O(1) clearing between batches without zeroing memory;
/// `tag` filters hash collisions before touching the backing string store.
#[derive(Debug, Clone, Copy, Default)]
struct ProbeSlot {
    generation: u16,
    tag: u16,
    sym: u32,
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "masked to power-of-two table size"
)]
const fn slot_index(hash: u64, mask: usize) -> usize {
    (hash as usize) & mask
}

#[inline]
pub(crate) fn to_u32(value: usize) -> u32 {
    u32::try_from(value).expect("batch symbol/index count exceeds u32::MAX")
}

/// Reusable generation-counted open-addressed interning table shared by
/// `StringInterner`, `SegmentInternTable`, and `V2Scratch`.
#[derive(Debug, Default)]
pub(crate) struct ProbeTable {
    slots: Vec<ProbeSlot>,
    generation: u16,
    len: usize,
}

impl ProbeTable {
    const INITIAL_CAPACITY: usize = 2048;

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Clear all entries in O(1) via a generation bump (zeroing only on
    /// 16-bit wraparound).
    pub(crate) fn clear(&mut self) {
        self.len = 0;
        if self.slots.is_empty() {
            self.slots = vec![ProbeSlot::default(); Self::INITIAL_CAPACITY];
            self.generation = 1;
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.slots.fill(ProbeSlot::default());
            self.generation = 1;
        }
    }

    #[cold]
    fn init_cold(&mut self) {
        self.clear();
    }

    /// Look up `key` without inserting. Caller handles empty-key fast path.
    #[inline]
    pub(crate) fn lookup<C>(
        &self,
        ctx: &C,
        key: &[u8],
        get_bytes: impl Fn(&C, u32) -> &[u8],
    ) -> Option<u32> {
        if self.slots.is_empty() || self.len == 0 {
            return None;
        }
        let hash = crate::hash::hash_bytes(key);
        let tag = (hash >> 48) as u16;
        let mask = self.slots.len() - 1;
        let mut idx = slot_index(hash, mask);
        let generation = self.generation;
        loop {
            let slot = self.slots[idx];
            if slot.generation != generation {
                return None;
            }
            if slot.tag == tag && crate::hash::bytes_eq(get_bytes(ctx, slot.sym), key) {
                return Some(slot.sym);
            }
            idx = (idx + 1) & mask;
        }
    }

    /// Look up `key` or insert it via `push(ctx)`. Caller handles the empty
    /// key (`""` -> `0`) fast path.
    #[inline]
    pub(crate) fn intern<C>(
        &mut self,
        ctx: &mut C,
        key: &[u8],
        get_bytes: impl Fn(&C, u32) -> &[u8],
        total_symbols: impl Fn(&C) -> usize,
        push: impl FnOnce(&mut C) -> u32,
    ) -> u32 {
        if self.slots.is_empty() {
            self.init_cold();
        }
        let hash = crate::hash::hash_bytes(key);
        let tag = (hash >> 48) as u16;
        let mask = self.slots.len() - 1;
        let mut idx = slot_index(hash, mask);
        let generation = self.generation;
        loop {
            let slot = self.slots[idx];
            if slot.generation != generation {
                if (self.len + 1) * 2 > self.slots.len() {
                    self.reindex(ctx, total_symbols(ctx), true, &get_bytes);
                    return self.insert_new(ctx, key, hash, tag, &get_bytes, push);
                }
                let sym = push(ctx);
                self.slots[idx] = ProbeSlot {
                    generation,
                    tag,
                    sym,
                };
                self.len += 1;
                return sym;
            }
            if slot.tag == tag && crate::hash::bytes_eq(get_bytes(ctx, slot.sym), key) {
                return slot.sym;
            }
            idx = (idx + 1) & mask;
        }
    }

    /// Rebuild the probe table over symbol IDs `1..total_symbols`.
    #[cold]
    pub(crate) fn reindex<C>(
        &mut self,
        ctx: &C,
        total_symbols: usize,
        grow_cap: bool,
        get_bytes: impl Fn(&C, u32) -> &[u8],
    ) {
        let min_cap = total_symbols.saturating_mul(2).next_power_of_two();
        let target_cap = if grow_cap {
            (self.slots.len() * 2)
                .max(min_cap)
                .max(Self::INITIAL_CAPACITY)
        } else {
            min_cap.max(Self::INITIAL_CAPACITY)
        };
        if !grow_cap && self.slots.len() >= target_cap {
            self.clear();
        } else {
            self.slots = vec![ProbeSlot::default(); target_cap];
            self.generation = 1;
        }
        let generation = self.generation;
        self.len = total_symbols.saturating_sub(1);
        let mask = self.slots.len() - 1;
        for sym_idx in 1..total_symbols {
            let sym = to_u32(sym_idx);
            let hash = crate::hash::hash_bytes(get_bytes(ctx, sym));
            let tag = (hash >> 48) as u16;
            let mut idx = slot_index(hash, mask);
            while self.slots[idx].generation == generation {
                idx = (idx + 1) & mask;
            }
            self.slots[idx] = ProbeSlot {
                generation,
                tag,
                sym,
            };
        }
    }

    #[cold]
    fn insert_new<C>(
        &mut self,
        ctx: &mut C,
        key: &[u8],
        hash: u64,
        tag: u16,
        get_bytes: impl Fn(&C, u32) -> &[u8],
        push: impl FnOnce(&mut C) -> u32,
    ) -> u32 {
        let mask = self.slots.len() - 1;
        let mut idx = slot_index(hash, mask);
        let generation = self.generation;
        while self.slots[idx].generation == generation {
            let slot = self.slots[idx];
            if slot.tag == tag && crate::hash::bytes_eq(get_bytes(ctx, slot.sym), key) {
                return slot.sym;
            }
            idx = (idx + 1) & mask;
        }
        let sym = push(ctx);
        self.slots[idx] = ProbeSlot {
            generation,
            tag,
            sym,
        };
        self.len += 1;
        sym
    }
}
