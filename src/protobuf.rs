//! Parser for the Prometheus protobuf exposition format: a stream of
//! varint-length-delimited `io.prometheus.client.MetricFamily` messages,
//! served as `application/vnd.google.protobuf;
//! proto=io.prometheus.client.MetricFamily; encoding=delimited`.
//!
//! It is the only exposition format that carries native histograms. The
//! conversion to series follows Prometheus' `textparse.ProtobufParser`:
//! counters, gauges and untyped metrics become one series each; summaries
//! become `_count`, `_sum` and one series per quantile; histograms become a
//! native histogram series (when enabled and the histogram is native), the
//! classic `_count`, `_sum` and `_bucket` series, or both.
//!
//! Like the text parser, any malformed message fails the whole scrape.

use std::{
    collections::HashSet,
    hash::Hasher as _,
};

use compact_str::CompactString;
use prost::Message as _;

use crate::{
    batch::{
        LabelRef,
        SeriesBatch,
        StringInterner,
    },
    hash::SymHashCache,
    model::{
        BucketSpan,
        Histogram,
        HistogramCount,
        Label,
        METRIC_NAME_LABEL,
        NameValidationScheme,
        ResetHint,
        Sample,
        TimeSeries,
    },
    openmetrics_float,
    parser::{
        DUPLICATE_SCAN_LINEAR_LIMIT,
        MAX_LABELS_PER_SERIES,
    },
    wire::{
        WIRE_FIXED64,
        WIRE_LEN,
        WIRE_VARINT,
    },
};

const WIRE_START_GROUP: u8 = 3;
const WIRE_FIXED32: u8 = 5;

/// Media type of the protobuf exposition format (without parameters).
pub const MEDIA_TYPE: &str = "application/vnd.google.protobuf";

/// The `proto` media-type parameter value naming the message type.
pub const MESSAGE_TYPE: &str = "io.prometheus.client.MetricFamily";

/// Finest exponential schema Prometheus' `Histogram.Validate` accepts. Finer
/// (reserved) schemas fail the scrape: Prometheus only reduces them with
/// `native_histogram_min_bucket_factor`, which is not supported here.
const SCHEMA_MAX: i32 = 8;

/// Coarsest exponential schema.
const SCHEMA_MIN: i32 = -4;

/// Hand-written `prost` messages matching `io/prometheus/client/metrics.proto`
/// (proto2, hence the `Option` scalars). Only the fields the conversion
/// reads are declared; prost skips the rest (help, unit, exemplars, created
/// timestamps) without allocating.
pub mod dto {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct MetricFamily {
        #[prost(string, optional, tag = "1")]
        pub name: Option<String>,
        /// Raw bytes, so that invalid UTF-8 is a conversion error (as in
        /// Prometheus) rather than a decode error for families that are
        /// skipped anyway.
        #[prost(bytes = "vec", optional, tag = "2")]
        pub help: Option<Vec<u8>>,
        /// Raw [`MetricType`] value, kept as `i32` so an unknown type is an
        /// error rather than prost's silent fallback to the default.
        #[prost(enumeration = "MetricType", optional, tag = "3")]
        pub r#type: Option<i32>,
        #[prost(message, repeated, tag = "4")]
        pub metric: Vec<Metric>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
    #[repr(i32)]
    pub enum MetricType {
        Counter = 0,
        Gauge = 1,
        Summary = 2,
        Untyped = 3,
        Histogram = 4,
        GaugeHistogram = 5,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Metric {
        #[prost(message, repeated, tag = "1")]
        pub label: Vec<LabelPair>,
        #[prost(message, optional, tag = "2")]
        pub gauge: Option<Gauge>,
        #[prost(message, optional, tag = "3")]
        pub counter: Option<Counter>,
        #[prost(message, optional, tag = "4")]
        pub summary: Option<Summary>,
        #[prost(message, optional, tag = "5")]
        pub untyped: Option<Untyped>,
        #[prost(message, optional, tag = "7")]
        pub histogram: Option<Histogram>,
        #[prost(int64, optional, tag = "6")]
        pub timestamp_ms: Option<i64>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct LabelPair {
        #[prost(string, optional, tag = "1")]
        pub name: Option<String>,
        #[prost(string, optional, tag = "2")]
        pub value: Option<String>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Gauge {
        #[prost(double, optional, tag = "1")]
        pub value: Option<f64>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Counter {
        #[prost(double, optional, tag = "1")]
        pub value: Option<f64>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Untyped {
        #[prost(double, optional, tag = "1")]
        pub value: Option<f64>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Quantile {
        #[prost(double, optional, tag = "1")]
        pub quantile: Option<f64>,
        #[prost(double, optional, tag = "2")]
        pub value: Option<f64>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Summary {
        #[prost(uint64, optional, tag = "1")]
        pub sample_count: Option<u64>,
        #[prost(double, optional, tag = "2")]
        pub sample_sum: Option<f64>,
        #[prost(message, repeated, tag = "3")]
        pub quantile: Vec<Quantile>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Histogram {
        #[prost(uint64, optional, tag = "1")]
        pub sample_count: Option<u64>,
        #[prost(double, optional, tag = "4")]
        pub sample_count_float: Option<f64>,
        #[prost(double, optional, tag = "2")]
        pub sample_sum: Option<f64>,
        /// Classic buckets, cumulative and ordered by upper bound.
        #[prost(message, repeated, tag = "3")]
        pub bucket: Vec<Bucket>,
        #[prost(sint32, optional, tag = "5")]
        pub schema: Option<i32>,
        #[prost(double, optional, tag = "6")]
        pub zero_threshold: Option<f64>,
        #[prost(uint64, optional, tag = "7")]
        pub zero_count: Option<u64>,
        #[prost(double, optional, tag = "8")]
        pub zero_count_float: Option<f64>,
        #[prost(message, repeated, tag = "9")]
        pub negative_span: Vec<BucketSpan>,
        #[prost(sint64, repeated, packed = "false", tag = "10")]
        pub negative_delta: Vec<i64>,
        #[prost(double, repeated, packed = "false", tag = "11")]
        pub negative_count: Vec<f64>,
        #[prost(message, repeated, tag = "12")]
        pub positive_span: Vec<BucketSpan>,
        #[prost(sint64, repeated, packed = "false", tag = "13")]
        pub positive_delta: Vec<i64>,
        #[prost(double, repeated, packed = "false", tag = "14")]
        pub positive_count: Vec<f64>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Bucket {
        #[prost(uint64, optional, tag = "1")]
        pub cumulative_count: Option<u64>,
        #[prost(double, optional, tag = "4")]
        pub cumulative_count_float: Option<f64>,
        #[prost(double, optional, tag = "2")]
        pub upper_bound: Option<f64>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct BucketSpan {
        #[prost(sint32, optional, tag = "1")]
        pub offset: Option<i32>,
        #[prost(uint32, optional, tag = "2")]
        pub length: Option<u32>,
    }
}

/// Per-job conversion settings. Part of the deterministic pipeline: the
/// staleness tracker re-parses retained bodies with the same options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Use exposed timestamps; otherwise every series gets the scrape time.
    pub honor_timestamps: bool,
    /// Emit native histograms. Off, every histogram is converted to its
    /// classic series.
    pub native_histograms: bool,
    /// With native histograms on, also emit the classic series of native
    /// histograms that expose classic buckets.
    pub classic_histograms: bool,
    /// Maximum buckets per native histogram; `0` disables the limit.
    pub bucket_limit: u32,
    /// Which metric and label names are accepted. Under `Legacy` a name
    /// outside the legacy rules fails the scrape here; under `Utf8` any
    /// non-empty name passes.
    pub name_validation: NameValidationScheme,
}

/// Error produced when a protobuf scrape body cannot be converted.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(String);

/// Parse a delimited `MetricFamily` stream into remote-write-ready series.
///
/// `default_timestamp_ms` is the scrape start time, used for metrics without
/// a timestamp and for all of them unless `options.honor_timestamps`. Labels
/// are ordered `__name__` first, then as exposed — sorted later by the scrape
/// pipeline, like the text parser's output.
pub fn parse(
    body: &[u8],
    default_timestamp_ms: i64,
    options: Options,
) -> Result<Vec<TimeSeries>, ParseError> {
    parse_with_options(body, default_timestamp_ms, options, true)
}

/// Parse a delimited `MetricFamily` stream directly into a flat
/// [`SeriesBatch`].
pub fn parse_batch(
    body: &[u8],
    default_timestamp_ms: i64,
    options: Options,
) -> Result<SeriesBatch, ParseError> {
    let mut interner = StringInterner::default();
    parse_batch_with_options(body, default_timestamp_ms, options, true, &mut interner)
}

/// Direct-mapped cache from `f64::to_bits()` to interned symbol ID in
/// `batch.arena`, eliminating repeated [`openmetrics_float::format`] and
/// [`StringInterner`] calls across classic histogram `le` bounds and summary
/// `quantile` labels.
struct FloatSymCache {
    entries: [(u64, u32); 64],
    nan_sym: u32,
}

impl Default for FloatSymCache {
    fn default() -> Self {
        Self {
            entries: [(0, u32::MAX); 64],
            nan_sym: u32::MAX,
        }
    }
}

impl FloatSymCache {
    #[inline]
    fn intern(
        &mut self,
        value: f64,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
    ) -> u32 {
        if value.is_nan() {
            if self.nan_sym == u32::MAX {
                self.nan_sym = interner.intern(&mut batch.arena, "NaN");
            }
            return self.nan_sym;
        }
        let bits = value.to_bits();
        let slot = (bits.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize;
        let entry = &mut self.entries[slot];
        if entry.1 != u32::MAX && entry.0 == bits {
            return entry.1;
        }
        let formatted = openmetrics_float::format(value);
        let sym = interner.intern(&mut batch.arena, &formatted);
        *entry = (bits, sym);
        sym
    }
}

struct RawBucket {
    cumulative_count: u64,
    cumulative_count_float: f64,
    upper_bound: f64,
}

#[derive(Default)]
struct RawSummary {
    sample_count: u64,
    sample_sum: f64,
    quantiles: Vec<(f64, f64)>,
}

impl RawSummary {
    fn clear(&mut self) {
        self.sample_count = 0;
        self.sample_sum = 0.0;
        self.quantiles.clear();
    }
}

#[derive(Default)]
struct RawHistogram {
    sample_count: u64,
    sample_count_float: Option<f64>,
    sample_sum: f64,
    buckets: Vec<RawBucket>,
    schema: i32,
    zero_threshold: f64,
    zero_count: u64,
    zero_count_float: Option<f64>,
    negative_spans: Vec<BucketSpan>,
    negative_deltas: Vec<i64>,
    negative_counts: Vec<f64>,
    positive_spans: Vec<BucketSpan>,
    positive_deltas: Vec<i64>,
    positive_counts: Vec<f64>,
}

impl RawHistogram {
    fn clear(&mut self) {
        self.sample_count = 0;
        self.sample_count_float = None;
        self.sample_sum = 0.0;
        self.buckets.clear();
        self.schema = 0;
        self.zero_threshold = 0.0;
        self.zero_count = 0;
        self.zero_count_float = None;
        self.negative_spans.clear();
        self.negative_deltas.clear();
        self.negative_counts.clear();
        self.positive_spans.clear();
        self.positive_deltas.clear();
        self.positive_counts.clear();
    }

    fn is_native(&self) -> bool {
        !self.positive_spans.is_empty()
            || !self.negative_spans.is_empty()
            || self.zero_threshold > 0.0
            || self.zero_count > 0
            || self.zero_count_float.unwrap_or_default() > 0.0
    }
}

/// Reusable scratch state for streaming protobuf-to-[`SeriesBatch`] parsing,
/// avoiding intermediate `dto::MetricFamily` / `String` / `Vec` AST
/// allocations.
struct StreamParseState<'a> {
    metric_name_sym: u32,
    le_name_sym: Option<u32>,
    inf_val_sym: Option<u32>,
    quantile_name_sym: Option<u32>,
    float_cache: FloatSymCache,
    sym_hashes: SymHashCache,
    metric_slices: Vec<&'a [u8]>,
    raw_labels: Vec<(&'a [u8], &'a [u8])>,
    base: Vec<LabelRef>,
    derived: Vec<LabelRef>,
    summary: RawSummary,
    histogram: RawHistogram,
    name_buf: CompactString,
}

impl StreamParseState<'_> {
    fn new(metric_name_sym: u32) -> Self {
        Self {
            metric_name_sym,
            le_name_sym: None,
            inf_val_sym: None,
            quantile_name_sym: None,
            float_cache: FloatSymCache::default(),
            sym_hashes: SymHashCache::default(),
            metric_slices: Vec::with_capacity(64),
            raw_labels: Vec::with_capacity(16),
            base: Vec::with_capacity(32),
            derived: Vec::with_capacity(32),
            summary: RawSummary::default(),
            histogram: RawHistogram::default(),
            name_buf: CompactString::default(),
        }
    }

    fn intern_suffixed(
        &mut self,
        family_name: &str,
        suffix: &str,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
    ) -> u32 {
        self.name_buf.clear();
        self.name_buf.push_str(family_name);
        self.name_buf.push_str(suffix);
        interner.intern(&mut batch.arena, &self.name_buf)
    }

    fn le_sym(&mut self, batch: &mut SeriesBatch, interner: &mut StringInterner) -> u32 {
        *self
            .le_name_sym
            .get_or_insert_with(|| interner.intern(&mut batch.arena, "le"))
    }

    fn inf_sym(&mut self, batch: &mut SeriesBatch, interner: &mut StringInterner) -> u32 {
        *self
            .inf_val_sym
            .get_or_insert_with(|| interner.intern(&mut batch.arena, "+Inf"))
    }

    fn quantile_sym(&mut self, batch: &mut SeriesBatch, interner: &mut StringInterner) -> u32 {
        *self
            .quantile_name_sym
            .get_or_insert_with(|| interner.intern(&mut batch.arena, "quantile"))
    }
}

#[inline]
fn read_varint(buf: &mut &[u8]) -> Result<u64, String> {
    let &[first, ref rest @ ..] = *buf else {
        return Err("unexpected EOF while decoding varint".to_owned());
    };
    if first < 0x80 {
        *buf = rest;
        return Ok(u64::from(first));
    }
    read_varint_slow(buf)
}

#[cold]
fn read_varint_slow(buf: &mut &[u8]) -> Result<u64, String> {
    prost::encoding::decode_varint(buf).map_err(|err| err.to_string())
}

#[inline]
fn read_key(buf: &mut &[u8]) -> Result<(u32, u8), String> {
    let key = read_varint(buf)?;
    let key_u32 = u32::try_from(key).map_err(|_| "protobuf key out of range".to_owned())?;
    let tag = key_u32 >> 3;
    if tag == 0 {
        return Err("invalid protobuf tag 0".to_owned());
    }
    Ok((tag, (key_u32 & 0x07) as u8))
}

#[inline]
fn read_bytes<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let len = usize::try_from(read_varint(buf)?)
        .map_err(|_| "protobuf length exceeds usize".to_owned())?;
    let Some((head, tail)) = buf.split_at_checked(len) else {
        return Err("buffer underflow while decoding length-delimited field".to_owned());
    };
    *buf = tail;
    Ok(head)
}

#[inline]
fn read_f64(buf: &mut &[u8]) -> Result<f64, String> {
    let Some((head, tail)) = buf.split_first_chunk::<8>() else {
        return Err("buffer underflow while decoding fixed64 field".to_owned());
    };
    *buf = tail;
    Ok(f64::from_le_bytes(*head))
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "protobuf sint32 zigzag decoding wraps u32 bits to i32"
)]
fn decode_sint32(v: u64) -> i32 {
    let v = v as u32;
    ((v >> 1) as i32) ^ -((v & 1) as i32)
}

#[inline]
#[expect(
    clippy::cast_possible_wrap,
    reason = "protobuf sint64 zigzag decoding wraps u64 bits to i64"
)]
fn decode_sint64(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

#[inline]
fn expect_wire_type(actual: u8, expected: u8) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "unexpected wire type {actual}, expected {expected}"
        ))
    }
}

#[inline]
fn skip_wire_field(wire_type: u8, tag: u32, buf: &mut &[u8]) -> Result<(), String> {
    match wire_type {
        WIRE_VARINT => {
            let _ = read_varint(buf)?;
            Ok(())
        }
        WIRE_FIXED64 => {
            let Some((_, tail)) = buf.split_at_checked(8) else {
                return Err("buffer underflow skipping 64-bit field".to_owned());
            };
            *buf = tail;
            Ok(())
        }
        WIRE_LEN => {
            let _ = read_bytes(buf)?;
            Ok(())
        }
        WIRE_FIXED32 => {
            let Some((_, tail)) = buf.split_at_checked(4) else {
                return Err("buffer underflow skipping 32-bit field".to_owned());
            };
            *buf = tail;
            Ok(())
        }
        WIRE_START_GROUP => skip_group_slow(tag, buf),
        other => Err(format!("invalid protobuf wire type {other}")),
    }
}

#[cold]
fn skip_group_slow(tag: u32, buf: &mut &[u8]) -> Result<(), String> {
    prost::encoding::skip_field(
        prost::encoding::WireType::StartGroup,
        tag,
        buf,
        prost::encoding::DecodeContext::default(),
    )
    .map_err(|err| err.to_string())
}

#[inline]
fn decode_label_pair(mut buf: &[u8]) -> Result<(&[u8], &[u8]), String> {
    // Fast path for the standard `LabelPair` wire layout:
    // `[0x0a, nlen (< 128), name..., 0x12, vlen (< 128), value...]`.
    if buf.len() >= 4 && buf[0] == 0x0a && buf[1] < 0x80 {
        let nlen = buf[1] as usize;
        let vstart = 2 + nlen;
        if vstart + 2 <= buf.len() && buf[vstart] == 0x12 && buf[vstart + 1] < 0x80 {
            let vlen = buf[vstart + 1] as usize;
            if vstart + 2 + vlen == buf.len() {
                return Ok((&buf[2..vstart], &buf[vstart + 2..]));
            }
        }
    }
    // Slow path validates each occurrence as UTF-8 before storing it so an
    // invalid earlier occurrence is still rejected even when a later
    // occurrence is valid (matching proto2/prost decoding), while preserving
    // last-occurrence wins when all occurrences are valid.
    let mut name: &[u8] = b"";
    let mut value: &[u8] = b"";
    while !buf.is_empty() {
        let (tag, wire) = read_key(&mut buf)?;
        match tag {
            1 => {
                expect_wire_type(wire, WIRE_LEN)?;
                let raw = read_bytes(&mut buf)?;
                let _ = std::str::from_utf8(raw)
                    .map_err(|_| "invalid UTF-8 in protobuf label name".to_owned())?;
                name = raw;
            }
            2 => {
                expect_wire_type(wire, WIRE_LEN)?;
                let raw = read_bytes(&mut buf)?;
                let _ = std::str::from_utf8(raw)
                    .map_err(|_| "invalid UTF-8 in protobuf label value".to_owned())?;
                value = raw;
            }
            _ => skip_wire_field(wire, tag, &mut buf)?,
        }
    }
    Ok((name, value))
}

#[inline]
fn decode_scalar_value(mut buf: &[u8], out: &mut f64) -> Result<(), String> {
    if let &[0x09, ref rest @ ..] = buf
        && let Ok(arr) = <[u8; 8]>::try_from(rest)
    {
        *out = f64::from_le_bytes(arr);
        return Ok(());
    }
    while !buf.is_empty() {
        let (tag, wire) = read_key(&mut buf)?;
        if tag == 1 {
            expect_wire_type(wire, WIRE_FIXED64)?;
            *out = read_f64(&mut buf)?;
        } else {
            skip_wire_field(wire, tag, &mut buf)?;
        }
    }
    Ok(())
}

fn decode_summary(mut buf: &[u8], out: &mut RawSummary) -> Result<(), String> {
    while !buf.is_empty() {
        let (tag, wire) = read_key(&mut buf)?;
        match tag {
            1 => {
                expect_wire_type(wire, WIRE_VARINT)?;
                out.sample_count = read_varint(&mut buf)?;
            }
            2 => {
                expect_wire_type(wire, WIRE_FIXED64)?;
                out.sample_sum = read_f64(&mut buf)?;
            }
            3 => {
                expect_wire_type(wire, WIRE_LEN)?;
                let mut qbuf = read_bytes(&mut buf)?;
                let mut quantile = 0.0;
                let mut value = 0.0;
                while !qbuf.is_empty() {
                    let (qtag, qwire) = read_key(&mut qbuf)?;
                    match qtag {
                        1 => {
                            expect_wire_type(qwire, WIRE_FIXED64)?;
                            quantile = read_f64(&mut qbuf)?;
                        }
                        2 => {
                            expect_wire_type(qwire, WIRE_FIXED64)?;
                            value = read_f64(&mut qbuf)?;
                        }
                        _ => skip_wire_field(qwire, qtag, &mut qbuf)?,
                    }
                }
                out.quantiles.push((quantile, value));
            }
            _ => skip_wire_field(wire, tag, &mut buf)?,
        }
    }
    Ok(())
}

#[inline]
fn decode_bucket_span(mut buf: &[u8]) -> Result<BucketSpan, String> {
    // Fast path for the common 4-byte wire layout:
    // `[0x08, sint32(<128), 0x10, uint32(<128)]`.
    if let &[0x08, off, 0x10, len] = buf
        && off < 0x80
        && len < 0x80
    {
        return Ok(BucketSpan {
            offset: decode_sint32(u64::from(off)),
            length: u32::from(len),
        });
    }
    let mut offset = 0i32;
    let mut length = 0u32;
    while !buf.is_empty() {
        let (tag, wire) = read_key(&mut buf)?;
        match tag {
            1 => {
                expect_wire_type(wire, WIRE_VARINT)?;
                offset = decode_sint32(read_varint(&mut buf)?);
            }
            2 => {
                expect_wire_type(wire, WIRE_VARINT)?;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "protobuf uint32 wire decoding truncates to low 32 bits"
                )]
                {
                    length = read_varint(&mut buf)? as u32;
                }
            }
            _ => skip_wire_field(wire, tag, &mut buf)?,
        }
    }
    Ok(BucketSpan { offset, length })
}

#[inline]
fn decode_classic_bucket(mut buf: &[u8]) -> Result<RawBucket, String> {
    // Fast path for the standard wire layout:
    // `[0x08, varint(cumulative_count), 0x11, f64(upper_bound)]`.
    if buf.len() >= 11 && buf[0] == 0x08 {
        let mut cursor = &buf[1..];
        let count = read_varint(&mut cursor)?;
        if let &[0x11, ref rest @ ..] = cursor
            && let Ok(arr) = <[u8; 8]>::try_from(rest)
        {
            return Ok(RawBucket {
                cumulative_count: count,
                cumulative_count_float: 0.0,
                upper_bound: f64::from_le_bytes(arr),
            });
        }
    }
    let mut cumulative_count = 0u64;
    let mut cumulative_count_float = 0.0;
    let mut upper_bound = 0.0;
    while !buf.is_empty() {
        let (tag, wire) = read_key(&mut buf)?;
        match tag {
            1 => {
                expect_wire_type(wire, WIRE_VARINT)?;
                cumulative_count = read_varint(&mut buf)?;
            }
            2 => {
                expect_wire_type(wire, WIRE_FIXED64)?;
                upper_bound = read_f64(&mut buf)?;
            }
            4 => {
                expect_wire_type(wire, WIRE_FIXED64)?;
                cumulative_count_float = read_f64(&mut buf)?;
            }
            _ => skip_wire_field(wire, tag, &mut buf)?,
        }
    }
    Ok(RawBucket {
        cumulative_count,
        cumulative_count_float,
        upper_bound,
    })
}

fn decode_repeated_sint64(wire: u8, buf: &mut &[u8], out: &mut Vec<i64>) -> Result<(), String> {
    match wire {
        WIRE_VARINT => {
            if out.is_empty() {
                out.reserve(8);
            }
            out.push(decode_sint64(read_varint(buf)?));
        }
        WIRE_LEN => {
            let mut packed = read_bytes(buf)?;
            while !packed.is_empty() {
                out.push(decode_sint64(read_varint(&mut packed)?));
            }
        }
        other => {
            return Err(format!(
                "unexpected wire type {other} for repeated sint64 field"
            ));
        }
    }
    Ok(())
}

fn decode_repeated_f64(wire: u8, buf: &mut &[u8], out: &mut Vec<f64>) -> Result<(), String> {
    match wire {
        WIRE_FIXED64 => out.push(read_f64(buf)?),
        WIRE_LEN => {
            let packed = read_bytes(buf)?;
            let (chunks, rem) = packed.as_chunks::<8>();
            if !rem.is_empty() {
                return Err("packed double field length is not a multiple of 8".to_owned());
            }
            out.extend(chunks.iter().copied().map(f64::from_le_bytes));
        }
        other => {
            return Err(format!(
                "unexpected wire type {other} for repeated double field"
            ));
        }
    }
    Ok(())
}

fn decode_histogram(mut buf: &[u8], out: &mut RawHistogram) -> Result<(), String> {
    while !buf.is_empty() {
        let (tag, wire) = read_key(&mut buf)?;
        match tag {
            1 => {
                expect_wire_type(wire, 0)?;
                out.sample_count = read_varint(&mut buf)?;
            }
            2 => {
                expect_wire_type(wire, 1)?;
                out.sample_sum = read_f64(&mut buf)?;
            }
            3 => {
                expect_wire_type(wire, 2)?;
                out.buckets
                    .push(decode_classic_bucket(read_bytes(&mut buf)?)?);
            }
            4 => {
                expect_wire_type(wire, 1)?;
                out.sample_count_float = Some(read_f64(&mut buf)?);
            }
            5 => {
                expect_wire_type(wire, 0)?;
                out.schema = decode_sint32(read_varint(&mut buf)?);
            }
            6 => {
                expect_wire_type(wire, 1)?;
                out.zero_threshold = read_f64(&mut buf)?;
            }
            7 => {
                expect_wire_type(wire, 0)?;
                out.zero_count = read_varint(&mut buf)?;
            }
            8 => {
                expect_wire_type(wire, 1)?;
                out.zero_count_float = Some(read_f64(&mut buf)?);
            }
            9 => {
                expect_wire_type(wire, 2)?;
                if out.negative_spans.is_empty() {
                    out.negative_spans.reserve(4);
                }
                out.negative_spans
                    .push(decode_bucket_span(read_bytes(&mut buf)?)?);
            }
            10 => decode_repeated_sint64(wire, &mut buf, &mut out.negative_deltas)?,
            11 => decode_repeated_f64(wire, &mut buf, &mut out.negative_counts)?,
            12 => {
                expect_wire_type(wire, 2)?;
                if out.positive_spans.is_empty() {
                    out.positive_spans.reserve(4);
                }
                out.positive_spans
                    .push(decode_bucket_span(read_bytes(&mut buf)?)?);
            }
            13 => decode_repeated_sint64(wire, &mut buf, &mut out.positive_deltas)?,
            14 => decode_repeated_f64(wire, &mut buf, &mut out.positive_counts)?,
            _ => skip_wire_field(wire, tag, &mut buf)?,
        }
    }
    Ok(())
}

/// Internal entry point reusing `interner` across scrapes and skipping
/// staleness identity hashing when staleness tracking is disabled.
///
/// Decodes the delimited `MetricFamily` wire stream directly into
/// [`SeriesBatch`] without building intermediate `dto::MetricFamily` ASTs,
/// hoisting per-family derived symbols and caching formatted `le`/`quantile`
/// float labels across the scrape.
#[doc(hidden)]
#[inline]
pub fn parse_batch_with_options(
    body: &[u8],
    default_timestamp_ms: i64,
    options: Options,
    compute_identity_hash: bool,
    interner: &mut StringInterner,
) -> Result<SeriesBatch, ParseError> {
    let mut batch = parse_batch_with_labels(
        body,
        default_timestamp_ms,
        options,
        compute_identity_hash,
        interner,
        Vec::new(),
    )?;
    finish_native_histograms(&mut batch, options.bucket_limit)?;
    Ok(batch)
}

/// Validate, compact and fit into `bucket_limit` every native histogram that
/// `batch`'s series still reference, as Prometheus' scrape appenders do after
/// metric relabeling. The first invalid one fails the scrape.
///
/// Required after `parse_batch_with_labels`, which leaves this step to its
/// caller so that histograms dropped by `metric_relabel_configs` are never
/// checked.
pub fn finish_native_histograms(
    batch: &mut SeriesBatch,
    bucket_limit: u32,
) -> Result<(), ParseError> {
    if batch.histograms.is_empty() {
        return Ok(());
    }
    for entry in &batch.series {
        let Some(idx) = (entry.histogram_idx as usize).checked_sub(1) else {
            continue;
        };
        if let Err(message) = finish_native_histogram(&mut batch.histograms[idx], bucket_limit) {
            let name = batch.labels
                [entry.label_start as usize..(entry.label_start + entry.label_len) as usize]
                .iter()
                .find(|label| batch.arena.get(label.name) == METRIC_NAME_LABEL)
                .map_or("", |label| batch.arena.get(label.value));
            return Err(ParseError(format!("series {name:?}: {message}")));
        }
    }
    Ok(())
}

fn decode_family_header<'a>(
    mut cursor: &'a [u8],
    metric_slices: &mut Vec<&'a [u8]>,
) -> Result<(&'a [u8], &'a [u8], i32), String> {
    let mut name: &[u8] = &[];
    let mut help: &[u8] = &[];
    let mut raw_type: i32 = 0;
    metric_slices.clear();
    while !cursor.is_empty() {
        let (tag, wire) = read_key(&mut cursor)?;
        match tag {
            1 | 2 => {
                expect_wire_type(wire, WIRE_LEN)?;
                let bytes = read_bytes(&mut cursor)?;
                if tag == 1 {
                    name = bytes;
                } else {
                    help = bytes;
                }
            }
            3 => {
                expect_wire_type(wire, WIRE_VARINT)?;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "protobuf enum wire decoding takes the low 32 bits as i32"
                )]
                {
                    raw_type = read_varint(&mut cursor)? as i32;
                }
            }
            4 => {
                expect_wire_type(wire, WIRE_LEN)?;
                metric_slices.push(read_bytes(&mut cursor)?);
            }
            _ => skip_wire_field(wire, tag, &mut cursor)?,
        }
    }
    Ok((name, help, raw_type))
}

/// Like [`parse_batch_with_options`], but reuses a caller-supplied
/// `labels_buf` allocation as `batch.labels` so steady-state scrapes recycle
/// the pre-finalization label buffer instead of allocating and freeing it per
/// scrape.
///
/// Native histograms get only the span/bucket consistency check Prometheus'
/// parser makes: call [`finish_native_histograms`] on the batch after metric
/// relabeling, before using them.
pub(crate) fn parse_batch_with_labels(
    body: &[u8],
    default_timestamp_ms: i64,
    options: Options,
    compute_identity_hash: bool,
    interner: &mut StringInterner,
    labels_buf: Vec<LabelRef>,
) -> Result<SeriesBatch, ParseError> {
    let estimate = (body.len() / 40).saturating_add(1).min(1 << 16);
    let mut batch = SeriesBatch::with_capacity_and_labels(
        estimate,
        estimate.saturating_mul(5),
        (body.len() / 2).clamp(4096, 1 << 20),
        labels_buf,
    );
    interner.clear();
    let metric_name_sym = interner.intern(&mut batch.arena, METRIC_NAME_LABEL);
    let mut state = StreamParseState::new(metric_name_sym);
    let mut ctx = StreamCtx {
        default_timestamp_ms,
        options,
        compute_identity_hash,
        batch: &mut batch,
        interner,
        state: &mut state,
    };

    let mut rest = body;
    let mut index = 0usize;
    while !rest.is_empty() {
        index += 1;
        let family_bytes = read_bytes(&mut rest)
            .map_err(|err| ParseError(format!("metric family #{index}: {err}")))?;
        let (name, help, raw_type) =
            decode_family_header(family_bytes, &mut ctx.state.metric_slices)
                .map_err(|err| ParseError(format!("metric family #{index}: {err}")))?;
        // Like Prometheus, a family without metrics is skipped before its
        // name, help or type is looked at.
        if ctx.state.metric_slices.is_empty() {
            continue;
        }
        let family_name = std::str::from_utf8(name).map_err(|_| {
            ParseError(format!(
                "metric family #{index}: invalid UTF-8 in metric name"
            ))
        })?;
        let kind = family_kind(family_name, help, raw_type, options.name_validation)
            .map_err(|message| ParseError(format!("metric family {family_name:?}: {message}")))?;
        ctx.convert_family(family_name, kind)
            .map_err(|message| ParseError(format!("metric family {family_name:?}: {message}")))?;
    }
    Ok(batch)
}

/// Decode one `Metric` wire message starting after `skip_prefix_bytes` (an
/// already-matched leading sequence of `LabelPair` wire fields).
///
/// Returns `(scalar_val, timestamp_ms, prefix_end)` where `prefix_end` is the
/// byte offset into `slice` right before the *last* contiguous leading
/// `LabelPair` (0 when fewer than 2 leading label pairs exist or when label
/// fields are non-contiguous).
fn decode_metric_wire<'a>(
    slice: &'a [u8],
    skip_prefix_bytes: usize,
    kind: dto::MetricType,
    raw_labels: &mut Vec<(&'a [u8], &'a [u8])>,
    summary: &mut RawSummary,
    histogram: &mut RawHistogram,
) -> Result<(f64, Option<i64>, usize), String> {
    use dto::MetricType;

    raw_labels.clear();
    let mut scalar_val = 0.0f64;
    let mut timestamp_ms: Option<i64> = None;
    if matches!(kind, MetricType::Summary) {
        summary.clear();
    } else if matches!(kind, MetricType::Histogram | MetricType::GaugeHistogram) {
        histogram.clear();
    }
    let mut buf = &slice[skip_prefix_bytes..];
    let mut labels_contiguous = true;
    let mut trailing_label = false;
    let mut prev_label_end = skip_prefix_bytes;
    let mut last_label_end = skip_prefix_bytes;

    while !buf.is_empty() {
        let field_start = slice.len() - buf.len();
        if buf[0] == 0x0a {
            buf = &buf[1..];
            raw_labels.push(decode_label_pair(read_bytes(&mut buf)?)?);
            if labels_contiguous {
                prev_label_end = field_start;
                last_label_end = slice.len() - buf.len();
            } else {
                trailing_label = true;
            }
            continue;
        }
        labels_contiguous = false;
        let (tag, wire) = read_key(&mut buf)?;
        match (tag, kind) {
            (1, _) => {
                expect_wire_type(wire, 2)?;
                trailing_label = true;
                raw_labels.push(decode_label_pair(read_bytes(&mut buf)?)?);
            }
            (2, MetricType::Gauge) | (3, MetricType::Counter) | (5, MetricType::Untyped) => {
                expect_wire_type(wire, 2)?;
                decode_scalar_value(read_bytes(&mut buf)?, &mut scalar_val)?;
            }
            (4, MetricType::Summary) => {
                expect_wire_type(wire, 2)?;
                decode_summary(read_bytes(&mut buf)?, summary)?;
            }
            (7, MetricType::Histogram | MetricType::GaugeHistogram) => {
                expect_wire_type(wire, 2)?;
                decode_histogram(read_bytes(&mut buf)?, histogram)?;
            }
            (6, _) => {
                expect_wire_type(wire, 0)?;
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "protobuf int64 wire decoding reinterprets u64 bits as i64"
                )]
                {
                    timestamp_ms = Some(read_varint(&mut buf)? as i64);
                }
            }
            (2 | 3 | 4 | 5 | 7, _) => validate_unused_metric_payload(tag, wire, &mut buf)?,
            _ => skip_wire_field(wire, tag, &mut buf)?,
        }
    }
    let prefix_end = if !trailing_label && last_label_end > prev_label_end {
        prev_label_end
    } else {
        0
    };
    Ok((scalar_val, timestamp_ms, prefix_end))
}

/// Validate a `Metric` payload field whose tag does not match the family's
/// `MetricType` (matching prost decoding in [`parse_with_options`]).
#[cold]
fn validate_unused_metric_payload(tag: u32, wire: u8, buf: &mut &[u8]) -> Result<(), String> {
    expect_wire_type(wire, WIRE_LEN)?;
    let bytes = read_bytes(buf)?;
    match tag {
        2 | 3 | 5 => {
            let mut ignored = 0.0;
            decode_scalar_value(bytes, &mut ignored)
        }
        4 => {
            let mut ignored = RawSummary::default();
            decode_summary(bytes, &mut ignored)
        }
        7 => {
            let mut ignored = RawHistogram::default();
            decode_histogram(bytes, &mut ignored)
        }
        _ => Ok(()),
    }
}

#[derive(Default)]
struct FamilyDerivedSyms {
    count: Option<u32>,
    sum: Option<u32>,
    bucket: Option<u32>,
    reserved_histograms: bool,
}

impl FamilyDerivedSyms {
    fn count(
        &mut self,
        name: &str,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
        state: &mut StreamParseState<'_>,
    ) -> u32 {
        *self
            .count
            .get_or_insert_with(|| state.intern_suffixed(name, "_count", batch, interner))
    }

    fn sum(
        &mut self,
        name: &str,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
        state: &mut StreamParseState<'_>,
    ) -> u32 {
        *self
            .sum
            .get_or_insert_with(|| state.intern_suffixed(name, "_sum", batch, interner))
    }

    fn bucket(
        &mut self,
        name: &str,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
        state: &mut StreamParseState<'_>,
    ) -> u32 {
        *self
            .bucket
            .get_or_insert_with(|| state.intern_suffixed(name, "_bucket", batch, interner))
    }
}

/// Borrowed per-scrape streaming parser context, avoiding threading 8–12
/// parameters across internal helpers.
struct StreamCtx<'a, 'b> {
    default_timestamp_ms: i64,
    options: Options,
    compute_identity_hash: bool,
    batch: &'b mut SeriesBatch,
    interner: &'b mut StringInterner,
    state: &'b mut StreamParseState<'a>,
}

/// The checks Prometheus' parser makes on a (non-empty) family's name, help
/// and type, returning its type.
fn family_kind(
    name: &str,
    help: &[u8],
    raw_type: i32,
    name_validation: NameValidationScheme,
) -> Result<dto::MetricType, String> {
    if name.is_empty() {
        return Err("metric family without a name".to_owned());
    }
    if !name_validation.is_valid_metric_name(name) {
        return Err(format!("invalid metric name {name:?}"));
    }
    if std::str::from_utf8(help).is_err() {
        return Err("invalid UTF-8 in help text".to_owned());
    }
    dto::MetricType::try_from(raw_type).map_err(|_| format!("unknown metric type {raw_type}"))
}

impl StreamCtx<'_, '_> {
    fn convert_family(&mut self, name: &str, kind: dto::MetricType) -> Result<(), String> {
        let name_sym = self.interner.intern(&mut self.batch.arena, name);
        let mut syms = FamilyDerivedSyms::default();
        let mut prev_label_start: Option<usize> = None;
        let mut prev_wire_prefix: &[u8] = &[];
        let mut prev_prefix_labels: usize = 0;
        let metric_count = self.state.metric_slices.len();

        for metric_idx in 0..metric_count {
            let slice = self.state.metric_slices[metric_idx];
            let (matched_prefix_labels, skip_bytes) =
                if !prev_wire_prefix.is_empty() && slice.starts_with(prev_wire_prefix) {
                    (prev_prefix_labels, prev_wire_prefix.len())
                } else {
                    (0, 0)
                };
            let (scalar_val, timestamp_ms, next_prefix_end) = decode_metric_wire(
                slice,
                skip_bytes,
                kind,
                &mut self.state.raw_labels,
                &mut self.state.summary,
                &mut self.state.histogram,
            )?;

            self.populate_base_labels_raw(name_sym, matched_prefix_labels, prev_label_start)?;
            let (timestamp, has_explicit_timestamp) = match timestamp_ms {
                Some(ts) if self.options.honor_timestamps && ts != 0 => (ts, true),
                _ => (self.default_timestamp_ms, false),
            };
            let emitted_start = self.batch.len();
            self.emit_metric(
                kind,
                name,
                scalar_val,
                timestamp,
                metric_count - metric_idx,
                &mut syms,
            )?;
            if has_explicit_timestamp {
                for entry in &mut self.batch.series[emitted_start..] {
                    entry.has_explicit_timestamp = true;
                }
            }
            prev_label_start = Some(emitted_start);
            (prev_wire_prefix, prev_prefix_labels) =
                if next_prefix_end > 0 && self.state.base.len() >= 3 {
                    (&slice[..next_prefix_end], self.state.base.len() - 2)
                } else {
                    (&[][..], 0)
                };
        }
        Ok(())
    }

    fn emit_metric(
        &mut self,
        kind: dto::MetricType,
        name: &str,
        scalar_val: f64,
        timestamp: i64,
        remaining_metrics: usize,
        syms: &mut FamilyDerivedSyms,
    ) -> Result<(), String> {
        use dto::MetricType;
        match kind {
            MetricType::Counter | MetricType::Gauge | MetricType::Untyped => push_batch_series(
                self.batch,
                &self.state.base,
                scalar_val,
                timestamp,
                None,
                self.compute_identity_hash,
                &mut self.state.sym_hashes,
            ),
            MetricType::Summary => {
                let c_sym = syms.count(name, self.batch, self.interner, self.state);
                let s_sym = syms.sum(name, self.batch, self.interner, self.state);
                self.emit_summary(c_sym, s_sym, timestamp)?;
            }
            MetricType::Histogram | MetricType::GaugeHistogram => {
                if !syms.reserved_histograms
                    && self.options.native_histograms
                    && self.state.histogram.is_native()
                {
                    self.batch.histograms.reserve(remaining_metrics.min(64));
                    syms.reserved_histograms = true;
                }
                let reset_hint = if kind == MetricType::GaugeHistogram {
                    ResetHint::Gauge
                } else {
                    ResetHint::Unknown
                };
                self.emit_histogram(name, reset_hint, timestamp, syms)?;
            }
        }
        Ok(())
    }

    fn emit_histogram(
        &mut self,
        name: &str,
        reset_hint: ResetHint,
        timestamp: i64,
        syms: &mut FamilyDerivedSyms,
    ) -> Result<(), String> {
        let native = self.options.native_histograms && self.state.histogram.is_native();
        let emit_classic = !native
            || (self.options.classic_histograms && !self.state.histogram.buckets.is_empty());
        if native {
            let converted = native_histogram_raw(&mut self.state.histogram, reset_hint)?;
            push_batch_series(
                self.batch,
                &self.state.base,
                0.0,
                timestamp,
                Some(converted),
                self.compute_identity_hash,
                &mut self.state.sym_hashes,
            );
        }
        if emit_classic {
            let c_sym = syms.count(name, self.batch, self.interner, self.state);
            let s_sym = syms.sum(name, self.batch, self.interner, self.state);
            let b_sym = syms.bucket(name, self.batch, self.interner, self.state);
            self.emit_classic_histogram(c_sym, s_sym, b_sym, timestamp)?;
        }
        Ok(())
    }

    fn populate_base_labels_raw(
        &mut self,
        name_sym: u32,
        matched_prefix_labels: usize,
        prev_entry_idx: Option<usize>,
    ) -> Result<(), String> {
        let pairs = &self.state.raw_labels;
        let out = &mut self.state.base;
        let total_labels = 1 + matched_prefix_labels + pairs.len();
        if total_labels > MAX_LABELS_PER_SERIES {
            return Err(format!(
                "series has more than {MAX_LABELS_PER_SERIES} labels"
            ));
        }
        out.clear();
        out.push(LabelRef {
            name: self.state.metric_name_sym,
            value: name_sym,
        });
        let prev_range = prev_entry_idx.map(|idx| {
            let entry = &self.batch.series[idx];
            let start = entry.label_start as usize;
            start..start + entry.label_len as usize
        });
        if matched_prefix_labels > 0
            && let Some(ref range) = prev_range
        {
            out.extend_from_slice(
                &self.batch.labels[range.start + 1..range.start + 1 + matched_prefix_labels],
            );
        }

        let mut matched_prev = prev_range
            .as_ref()
            .is_some_and(|range| range.len() == total_labels);
        for (idx, &(label_name_bytes, label_value_bytes)) in pairs.iter().enumerate() {
            let pos = 1 + matched_prefix_labels + idx;
            if matched_prev && let Some(ref range) = prev_range {
                let prev = self.batch.labels[range.start + pos];
                if self.batch.arena.get_bytes(prev.name) == label_name_bytes {
                    let val_sym = if self.batch.arena.get_bytes(prev.value) == label_value_bytes {
                        prev.value
                    } else {
                        let label_value = std::str::from_utf8(label_value_bytes)
                            .map_err(|_| "invalid UTF-8 in protobuf label value".to_owned())?;
                        self.interner.intern(&mut self.batch.arena, label_value)
                    };
                    out.push(LabelRef {
                        name: prev.name,
                        value: val_sym,
                    });
                    continue;
                }
            }
            matched_prev = false;
            let label_name = std::str::from_utf8(label_name_bytes)
                .map_err(|_| "invalid UTF-8 in protobuf label name".to_owned())?;
            if !self.options.name_validation.is_valid_label_name(label_name) {
                return Err(format!("invalid label name {label_name:?}"));
            }
            let label_value = std::str::from_utf8(label_value_bytes)
                .map_err(|_| "invalid UTF-8 in protobuf label value".to_owned())?;
            let n_sym = self.interner.intern(&mut self.batch.arena, label_name);
            let v_sym = self.interner.intern(&mut self.batch.arena, label_value);
            out.push(LabelRef {
                name: n_sym,
                value: v_sym,
            });
        }
        if matched_prev {
            return Ok(());
        }
        if out.len() <= DUPLICATE_SCAN_LINEAR_LIMIT {
            for (i, label) in out.iter().enumerate() {
                if out[..i].iter().any(|seen| seen.name == label.name) {
                    return Err(format!(
                        "duplicate label name {:?}",
                        self.batch.arena.get(label.name)
                    ));
                }
            }
        } else {
            let mut seen: HashSet<u32> = HashSet::with_capacity(out.len());
            for label in out.iter() {
                if !seen.insert(label.name) {
                    return Err(format!(
                        "duplicate label name {:?}",
                        self.batch.arena.get(label.name)
                    ));
                }
            }
        }
        Ok(())
    }

    fn emit_count_and_sum(
        &mut self,
        count_sym: u32,
        count_val: f64,
        sum_sym: u32,
        sum_val: f64,
        timestamp: i64,
    ) {
        self.state.derived.clear();
        self.state.derived.extend_from_slice(&self.state.base);
        self.state.derived[0].value = count_sym;
        push_batch_series(
            self.batch,
            &self.state.derived,
            count_val,
            timestamp,
            None,
            self.compute_identity_hash,
            &mut self.state.sym_hashes,
        );
        self.state.derived[0].value = sum_sym;
        push_batch_series(
            self.batch,
            &self.state.derived,
            sum_val,
            timestamp,
            None,
            self.compute_identity_hash,
            &mut self.state.sym_hashes,
        );
    }

    fn emit_summary(&mut self, count_sym: u32, sum_sym: u32, timestamp: i64) -> Result<(), String> {
        let q_name_sym = if self.state.summary.quantiles.is_empty() {
            None
        } else {
            let sym = self.state.quantile_sym(self.batch, self.interner);
            if self.state.base.iter().any(|l| l.name == sym) {
                return Err(
                    "label \"quantile\" collides with the \"quantile\" the series derives"
                        .to_owned(),
                );
            }
            Some(sym)
        };

        let q_len = self.state.summary.quantiles.len();
        self.batch.series.reserve(q_len + 2);
        self.batch
            .labels
            .reserve((q_len + 2).saturating_mul(self.state.base.len() + 1));

        self.emit_count_and_sum(
            count_sym,
            to_f64(self.state.summary.sample_count),
            sum_sym,
            self.state.summary.sample_sum,
            timestamp,
        );

        let Some(q_name_sym) = q_name_sym else {
            return Ok(());
        };
        if self.state.derived.len() >= MAX_LABELS_PER_SERIES {
            return Err(format!(
                "series has more than {MAX_LABELS_PER_SERIES} labels"
            ));
        }
        self.state.derived[0].value = self.state.base[0].value;
        let prefix_hash = self.compute_identity_hash.then(|| {
            let mut h = hash_labels_prefix(
                &self.batch.arena,
                &self.state.derived,
                &mut self.state.sym_hashes,
            );
            self.state
                .sym_hashes
                .write_sym(&self.batch.arena, q_name_sym, &mut h);
            h
        });
        let last_idx = self.state.derived.len();
        self.state.derived.push(LabelRef {
            name: q_name_sym,
            value: 0,
        });
        for i in 0..q_len {
            let (quantile, value) = self.state.summary.quantiles[i];
            let q_val_sym = self
                .state
                .float_cache
                .intern(quantile, self.batch, self.interner);
            self.state.derived[last_idx].value = q_val_sym;
            let identity_hash = finish_derived_hash(
                prefix_hash,
                &self.batch.arena,
                q_val_sym,
                &mut self.state.sym_hashes,
            );
            self.batch.push_series(
                &self.state.derived,
                Sample { value, timestamp },
                identity_hash,
                None,
            );
        }
        Ok(())
    }

    fn emit_classic_histogram(
        &mut self,
        count_sym: u32,
        sum_sym: u32,
        bucket_sym: u32,
        timestamp: i64,
    ) -> Result<(), String> {
        let le_name_sym = self.state.le_sym(self.batch, self.interner);
        let inf_val_sym = self.state.inf_sym(self.batch, self.interner);
        // Like Prometheus (`GetSampleCountFloat() != 0`), any non-zero float
        // count wins, NaN and negative values included.
        let count = match self.state.histogram.sample_count_float {
            Some(count) if count != 0.0 => count,
            _ => to_f64(self.state.histogram.sample_count),
        };

        let bucket_len = self.state.histogram.buckets.len();
        self.batch.series.reserve(bucket_len + 3);
        self.batch
            .labels
            .reserve((bucket_len + 3).saturating_mul(self.state.base.len() + 1));

        self.emit_count_and_sum(
            count_sym,
            count,
            sum_sym,
            self.state.histogram.sample_sum,
            timestamp,
        );

        if self.state.base.iter().any(|l| l.name == le_name_sym) {
            return Err("label \"le\" collides with the \"le\" the series derives".to_owned());
        }
        if self.state.derived.len() >= MAX_LABELS_PER_SERIES {
            return Err(format!(
                "series has more than {MAX_LABELS_PER_SERIES} labels"
            ));
        }

        self.state.derived[0].value = bucket_sym;
        let prefix_hash = self.compute_identity_hash.then(|| {
            let mut h = hash_labels_prefix(
                &self.batch.arena,
                &self.state.derived,
                &mut self.state.sym_hashes,
            );
            self.state
                .sym_hashes
                .write_sym(&self.batch.arena, le_name_sym, &mut h);
            h
        });
        let last_idx = self.state.derived.len();
        self.state.derived.push(LabelRef {
            name: le_name_sym,
            value: 0,
        });

        // Like Prometheus, the first `+Inf` bucket ends the classic series;
        // later buckets are ignored and no synthetic `+Inf` bucket follows.
        let mut explicit_inf = false;
        for i in 0..bucket_len {
            let bucket = &self.state.histogram.buckets[i];
            let value = if bucket.cumulative_count_float == 0.0 {
                to_f64(bucket.cumulative_count)
            } else {
                bucket.cumulative_count_float
            };
            let le_val_sym =
                self.state
                    .float_cache
                    .intern(bucket.upper_bound, self.batch, self.interner);
            self.state.derived[last_idx].value = le_val_sym;
            let identity_hash = finish_derived_hash(
                prefix_hash,
                &self.batch.arena,
                le_val_sym,
                &mut self.state.sym_hashes,
            );
            self.batch.push_series(
                &self.state.derived,
                Sample { value, timestamp },
                identity_hash,
                None,
            );
            if bucket.upper_bound == f64::INFINITY {
                explicit_inf = true;
                break;
            }
        }

        if !explicit_inf {
            self.state.derived[last_idx].value = inf_val_sym;
            let identity_hash = finish_derived_hash(
                prefix_hash,
                &self.batch.arena,
                inf_val_sym,
                &mut self.state.sym_hashes,
            );
            self.batch.push_series(
                &self.state.derived,
                Sample {
                    value: count,
                    timestamp,
                },
                identity_hash,
                None,
            );
        }
        Ok(())
    }
}

#[inline]
fn hash_labels_prefix(
    arena: &crate::batch::StringArena,
    labels: &[LabelRef],
    sym_hashes: &mut SymHashCache,
) -> crate::hash::FxHasher {
    let mut hasher = crate::hash::FxHasher::default();
    for label in labels {
        sym_hashes.write_sym(arena, label.name, &mut hasher);
        sym_hashes.write_sym(arena, label.value, &mut hasher);
    }
    hasher
}

fn push_batch_series(
    batch: &mut SeriesBatch,
    labels: &[LabelRef],
    value: f64,
    timestamp: i64,
    histogram: Option<Histogram>,
    compute_identity_hash: bool,
    sym_hashes: &mut SymHashCache,
) {
    let identity_hash = if compute_identity_hash {
        let mut hasher = hash_labels_prefix(&batch.arena, labels, sym_hashes);
        hasher.write_u8(u8::from(histogram.is_some()));
        hasher.finish()
    } else {
        0
    };
    batch.push_series(
        labels,
        Sample { value, timestamp },
        identity_hash,
        histogram,
    );
}

#[inline]
fn finish_derived_hash(
    prefix_hash: Option<crate::hash::FxHasher>,
    arena: &crate::batch::StringArena,
    val_sym: u32,
    sym_hashes: &mut SymHashCache,
) -> u64 {
    match prefix_hash {
        Some(mut h) => {
            sym_hashes.write_sym(arena, val_sym, &mut h);
            h.write_u8(0);
            h.finish()
        }
        None => 0,
    }
}

/// The native histogram as exposed, with only the span/bucket consistency
/// check Prometheus' parser makes. The rest of the validation, compaction and
/// `native_histogram_bucket_limit` happen in [`finish_native_histogram`],
/// after metric relabeling.
fn native_histogram_raw(
    exposed: &mut RawHistogram,
    reset_hint: ResetHint,
) -> Result<Histogram, String> {
    let float = exposed.sample_count_float.is_some_and(|v| v > 0.0)
        || exposed.zero_count_float.is_some_and(|v| v > 0.0)
        || !exposed.negative_counts.is_empty()
        || !exposed.positive_counts.is_empty();
    let mut histogram = Histogram {
        sum: exposed.sample_sum,
        schema: exposed.schema,
        zero_threshold: exposed.zero_threshold,
        negative_spans: std::mem::take(&mut exposed.negative_spans),
        positive_spans: std::mem::take(&mut exposed.positive_spans),
        reset_hint,
        ..Histogram::default()
    };
    if float {
        histogram.count = HistogramCount::Float(exposed.sample_count_float.unwrap_or_default());
        histogram.zero_count = HistogramCount::Float(exposed.zero_count_float.unwrap_or_default());
        histogram.negative_counts = std::mem::take(&mut exposed.negative_counts);
        histogram.positive_counts = std::mem::take(&mut exposed.positive_counts);
    } else {
        histogram.count = HistogramCount::Int(exposed.sample_count);
        histogram.zero_count = HistogramCount::Int(exposed.zero_count);
        histogram.negative_deltas = std::mem::take(&mut exposed.negative_deltas);
        histogram.positive_deltas = std::mem::take(&mut exposed.positive_deltas);
    }
    check_span_consistency(&histogram)?;
    Ok(histogram)
}

/// Internal decode view of [`dto::MetricFamily`] keeping `name` as raw bytes
/// (like `help`) so empty families with invalid UTF-8 names are skipped before
/// validation, matching Prometheus and [`parse_batch_with_labels`].
#[derive(Clone, PartialEq, prost::Message)]
struct RawMetricFamily {
    #[prost(bytes = "vec", optional, tag = "1")]
    name: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    help: Option<Vec<u8>>,
    #[prost(enumeration = "dto::MetricType", optional, tag = "3")]
    r#type: Option<i32>,
    #[prost(message, repeated, tag = "4")]
    metric: Vec<dto::Metric>,
}

/// Internal entry point that lets the scrape pipeline skip staleness identity
/// hashing when staleness tracking is disabled (the default).
pub(crate) fn parse_with_options(
    body: &[u8],
    default_timestamp_ms: i64,
    options: Options,
    compute_identity_hash: bool,
) -> Result<Vec<TimeSeries>, ParseError> {
    let mut out = Vec::with_capacity((body.len() / 64).min(1 << 16));
    let mut rest = body;
    let mut index = 0usize;
    let mut family = RawMetricFamily::default();
    while !rest.is_empty() {
        index += 1;
        family.clear();
        family
            .merge_length_delimited(&mut rest)
            .map_err(|err| ParseError(format!("metric family #{index}: {err}")))?;
        convert_family(
            &mut family,
            default_timestamp_ms,
            options,
            compute_identity_hash,
            &mut out,
        )
        .map_err(|message| {
            let name = family
                .name
                .as_deref()
                .map_or_else(Default::default, String::from_utf8_lossy);
            ParseError(format!("metric family {name:?}: {message}"))
        })?;
    }
    for series in &mut out {
        if let Some(histogram) = series.histogram.as_deref_mut() {
            finish_native_histogram(histogram, options.bucket_limit).map_err(|message| {
                ParseError(format!(
                    "series {:?}: {message}",
                    series.labels[0].value.as_str()
                ))
            })?;
        }
    }
    Ok(out)
}

fn convert_family(
    family: &mut RawMetricFamily,
    default_timestamp_ms: i64,
    options: Options,
    compute_identity_hash: bool,
    out: &mut Vec<TimeSeries>,
) -> Result<(), String> {
    use dto::MetricType;

    // Like Prometheus, a family without metrics is skipped before its name,
    // help or type is looked at.
    if family.metric.is_empty() {
        return Ok(());
    }
    let name = std::str::from_utf8(family.name.as_deref().unwrap_or_default())
        .map_err(|_| "invalid UTF-8 in metric name".to_owned())?;
    let kind = family_kind(
        name,
        family.help.as_deref().unwrap_or_default(),
        family.r#type.unwrap_or_default(),
        options.name_validation,
    )?;

    out.reserve(family.metric.len());
    let mut prev_label_start: Option<usize> = None;
    for metric in &mut family.metric {
        let prev_labels = prev_label_start.map_or(&[][..], |idx| out[idx].labels.as_slice());
        let labels = base_labels(
            name,
            &mut metric.label,
            prev_labels,
            options.name_validation,
        )?;
        let timestamp = match metric.timestamp_ms {
            // Like Prometheus, an exposed timestamp of 0 means "none".
            Some(timestamp) if options.honor_timestamps && timestamp != 0 => timestamp,
            _ => default_timestamp_ms,
        };
        let emitted_start = out.len();
        match kind {
            MetricType::Counter | MetricType::Gauge | MetricType::Untyped => {
                let value = match kind {
                    MetricType::Counter => metric.counter.as_ref().and_then(|c| c.value),
                    MetricType::Gauge => metric.gauge.as_ref().and_then(|g| g.value),
                    _ => metric.untyped.as_ref().and_then(|u| u.value),
                };
                out.push(build_series(
                    labels,
                    value.unwrap_or_default(),
                    timestamp,
                    None,
                    compute_identity_hash,
                ));
                prev_label_start = Some(emitted_start);
            }
            MetricType::Summary => {
                let series = SeriesBuilder {
                    name,
                    labels: &labels,
                    timestamp,
                    compute_identity_hash,
                };
                let empty = dto::Summary::default();
                series.summary(metric.summary.as_ref().unwrap_or(&empty), out)?;
                prev_label_start = Some(emitted_start);
            }
            MetricType::Histogram | MetricType::GaugeHistogram => {
                let mut empty = dto::Histogram::default();
                let histogram = metric.histogram.as_mut().unwrap_or(&mut empty);
                let native = options.native_histograms && is_native(histogram);
                let emit_classic =
                    !native || (options.classic_histograms && !histogram.bucket.is_empty());
                if native && !emit_classic {
                    let converted =
                        native_histogram(histogram, kind == MetricType::GaugeHistogram)?;
                    out.push(build_series(
                        labels,
                        0.0,
                        timestamp,
                        Some(Box::new(converted)),
                        compute_identity_hash,
                    ));
                    prev_label_start = Some(emitted_start);
                } else {
                    let series = SeriesBuilder {
                        name,
                        labels: &labels,
                        timestamp,
                        compute_identity_hash,
                    };
                    if native {
                        let converted =
                            native_histogram(histogram, kind == MetricType::GaugeHistogram)?;
                        out.push(series.histogram(converted));
                    }
                    if emit_classic {
                        series.classic_histogram(histogram, out)?;
                    }
                    prev_label_start = Some(emitted_start);
                }
            }
        }
    }
    Ok(())
}

/// `__name__` plus the exposed labels, checked for empty, reserved and
/// duplicate names and the per-series label cap. Moves prost's decoded
/// `String`s into `CompactString` so strings >24 bytes reuse the existing
/// heap allocation without copying.
///
/// When all label names match `prev_labels` (from the preceding metric in the
/// same family) in order, name syntax and uniqueness were already validated
/// and both checks are skipped.
fn base_labels(
    name: &str,
    pairs: &mut [dto::LabelPair],
    prev_labels: &[Label],
    name_validation: NameValidationScheme,
) -> Result<Vec<Label>, String> {
    if pairs.len() + 1 > MAX_LABELS_PER_SERIES {
        return Err(format!(
            "series has more than {MAX_LABELS_PER_SERIES} labels"
        ));
    }
    // Headroom for target, external and derived (`le`/`quantile`) labels,
    // as in the text parser.
    let mut labels = Vec::with_capacity(pairs.len() + 12);
    labels.push(Label::new(METRIC_NAME_LABEL, name));
    let mut matched_prev = prev_labels.len() == pairs.len() + 1;
    for (idx, pair) in pairs.iter_mut().enumerate() {
        let label_name = pair.name.take().unwrap_or_default();
        if matched_prev && prev_labels[idx + 1].name.as_str() == label_name {
            let label_value = pair.value.take().unwrap_or_default();
            labels.push(Label {
                name: prev_labels[idx + 1].name.clone(),
                value: CompactString::from(label_value),
            });
            continue;
        }
        matched_prev = false;
        if !name_validation.is_valid_label_name(&label_name) {
            return Err(format!("invalid label name {label_name:?}"));
        }
        let label_value = pair.value.take().unwrap_or_default();
        labels.push(Label {
            name: CompactString::from(label_name),
            value: CompactString::from(label_value),
        });
    }
    if matched_prev {
        return Ok(labels);
    }
    // Small sets (the norm) are scanned; large ones would go quadratic.
    if labels.len() <= 32 {
        for (i, label) in labels.iter().enumerate() {
            if labels[..i].iter().any(|seen| seen.name == label.name) {
                return Err(format!("duplicate label name {:?}", label.name));
            }
        }
    } else {
        let mut seen: HashSet<&CompactString> = HashSet::with_capacity(labels.len());
        for label in &labels {
            if !seen.insert(&label.name) {
                return Err(format!("duplicate label name {:?}", label.name));
            }
        }
    }
    Ok(labels)
}

fn build_series(
    labels: Vec<Label>,
    value: f64,
    timestamp: i64,
    histogram: Option<Box<Histogram>>,
    compute_identity_hash: bool,
) -> TimeSeries {
    // The staleness identity: deterministic across re-parses of the same
    // body, distinct between a native histogram and a float series with the
    // same labels. Skipped when staleness tracking is disabled.
    let identity_hash = if compute_identity_hash {
        let mut hasher = crate::hash::FxHasher::default();
        for label in &labels {
            hasher.write(label.name.as_bytes());
            hasher.write(label.value.as_bytes());
        }
        hasher.write_u8(u8::from(histogram.is_some()));
        hasher.finish()
    } else {
        0
    };
    TimeSeries {
        labels,
        sample: Sample { value, timestamp },
        identity_hash,
        histogram,
    }
}

/// Builds the derived series of a multi-series metric (summary / classic
/// histogram / dual histogram).
struct SeriesBuilder<'a> {
    name: &'a str,
    labels: &'a [Label],
    timestamp: i64,
    compute_identity_hash: bool,
}

impl SeriesBuilder<'_> {
    /// The metric's labels with `__name__` set to the family name plus
    /// `suffix`, and `extra` (`le`/`quantile`) appended. Preserves headroom
    /// for downstream target/external labels.
    fn labels(&self, suffix: &str, extra: Option<(&str, &str)>) -> Result<Vec<Label>, String> {
        let mut labels = Vec::with_capacity(self.labels.len() + 12);
        labels.extend_from_slice(self.labels);
        if !suffix.is_empty() {
            let mut name = CompactString::with_capacity(self.name.len() + suffix.len());
            name.push_str(self.name);
            name.push_str(suffix);
            labels[0].value = name;
        }
        if let Some((name, value)) = extra {
            if labels.iter().any(|label| label.name == name) {
                return Err(format!(
                    "label {name:?} collides with the {name:?} the series derives"
                ));
            }
            if labels.len() >= MAX_LABELS_PER_SERIES {
                return Err(format!(
                    "series has more than {MAX_LABELS_PER_SERIES} labels"
                ));
            }
            labels.push(Label::new(name, value));
        }
        Ok(labels)
    }

    /// A float series named after the family plus `suffix`, with an
    /// optional derived label.
    fn float(
        &self,
        suffix: &str,
        extra: Option<(&str, &str)>,
        value: f64,
    ) -> Result<TimeSeries, String> {
        Ok(build_series(
            self.labels(suffix, extra)?,
            value,
            self.timestamp,
            None,
            self.compute_identity_hash,
        ))
    }

    fn histogram(&self, histogram: Histogram) -> TimeSeries {
        let mut labels = Vec::with_capacity(self.labels.len() + 12);
        labels.extend_from_slice(self.labels);
        build_series(
            labels,
            0.0,
            self.timestamp,
            Some(Box::new(histogram)),
            self.compute_identity_hash,
        )
    }

    fn summary(&self, summary: &dto::Summary, out: &mut Vec<TimeSeries>) -> Result<(), String> {
        out.push(self.float(
            "_count",
            None,
            to_f64(summary.sample_count.unwrap_or_default()),
        )?);
        out.push(self.float("_sum", None, summary.sample_sum.unwrap_or_default())?);
        for quantile in &summary.quantile {
            let label = openmetrics_float::format(quantile.quantile.unwrap_or_default());
            out.push(self.float(
                "",
                Some(("quantile", &label)),
                quantile.value.unwrap_or_default(),
            )?);
        }
        Ok(())
    }

    /// The classic `_count`, `_sum` and cumulative `_bucket` series up to and
    /// including the first `+Inf` bucket, plus a `+Inf` bucket when the
    /// exposition leaves it implicit (Prometheus' `getMagicLabel`).
    fn classic_histogram(
        &self,
        histogram: &dto::Histogram,
        out: &mut Vec<TimeSeries>,
    ) -> Result<(), String> {
        let count = match histogram.sample_count_float {
            Some(count) if count != 0.0 => count,
            _ => to_f64(histogram.sample_count.unwrap_or_default()),
        };
        out.push(self.float("_count", None, count)?);
        out.push(self.float("_sum", None, histogram.sample_sum.unwrap_or_default())?);
        let mut explicit_inf = false;
        for bucket in &histogram.bucket {
            let value = match bucket.cumulative_count_float {
                Some(count) if count != 0.0 => count,
                _ => to_f64(bucket.cumulative_count.unwrap_or_default()),
            };
            let upper_bound = bucket.upper_bound.unwrap_or_default();
            let le = openmetrics_float::format(upper_bound);
            out.push(self.float("_bucket", Some(("le", &le)), value)?);
            if upper_bound == f64::INFINITY {
                explicit_inf = true;
                break;
            }
        }
        if !explicit_inf {
            out.push(self.float("_bucket", Some(("le", "+Inf")), count)?);
        }
        Ok(())
    }
}

/// Prometheus' `isNativeHistogram`: anything with spans, a zero bucket or
/// zero observations in it. A native histogram without observations must
/// expose a no-op span to be recognized, as instrumentation libraries do.
fn is_native(histogram: &dto::Histogram) -> bool {
    !histogram.positive_span.is_empty()
        || !histogram.negative_span.is_empty()
        || histogram.zero_threshold.unwrap_or_default() > 0.0
        || histogram.zero_count.unwrap_or_default() > 0
        || histogram.zero_count_float.unwrap_or_default() > 0.0
}

/// Owned-path twin of [`native_histogram_raw`].
fn native_histogram(exposed: &mut dto::Histogram, gauge: bool) -> Result<Histogram, String> {
    let schema = exposed.schema.unwrap_or_default();
    let spans = |spans: &[dto::BucketSpan]| -> Vec<BucketSpan> {
        spans
            .iter()
            .map(|span| BucketSpan {
                offset: span.offset.unwrap_or_default(),
                length: span.length.unwrap_or_default(),
            })
            .collect()
    };
    // Mirrors Prometheus `isFloatHistogram`: positive float counts or any
    // float bucket marks a float histogram, whose buckets are absolute counts
    // instead of deltas. Otherwise the float count fields are ignored, as
    // upstream, whatever their value.
    let float = exposed.sample_count_float.is_some_and(|v| v > 0.0)
        || exposed.zero_count_float.is_some_and(|v| v > 0.0)
        || !exposed.negative_count.is_empty()
        || !exposed.positive_count.is_empty();
    let mut histogram = Histogram {
        sum: exposed.sample_sum.unwrap_or_default(),
        schema,
        zero_threshold: exposed.zero_threshold.unwrap_or_default(),
        negative_spans: spans(&exposed.negative_span),
        positive_spans: spans(&exposed.positive_span),
        reset_hint: if gauge {
            ResetHint::Gauge
        } else {
            ResetHint::Unknown
        },
        ..Histogram::default()
    };
    if float {
        histogram.count = HistogramCount::Float(exposed.sample_count_float.unwrap_or_default());
        histogram.zero_count = HistogramCount::Float(exposed.zero_count_float.unwrap_or_default());
        histogram.negative_counts = std::mem::take(&mut exposed.negative_count);
        histogram.positive_counts = std::mem::take(&mut exposed.positive_count);
    } else {
        histogram.count = HistogramCount::Int(exposed.sample_count.unwrap_or_default());
        histogram.zero_count = HistogramCount::Int(exposed.zero_count.unwrap_or_default());
        histogram.negative_deltas = std::mem::take(&mut exposed.negative_delta);
        histogram.positive_deltas = std::mem::take(&mut exposed.positive_delta);
    }
    check_span_consistency(&histogram)?;
    Ok(histogram)
}

/// Prometheus' `checkNativeHistogramConsistency`, the only native histogram
/// check its protobuf parser makes: the span lengths of each side must add
/// up to the number of exposed buckets.
fn check_span_consistency(histogram: &Histogram) -> Result<(), String> {
    for (side, spans, buckets) in [
        (
            "positive",
            &histogram.positive_spans,
            bucket_len(histogram, Side::Positive),
        ),
        (
            "negative",
            &histogram.negative_spans,
            bucket_len(histogram, Side::Negative),
        ),
    ] {
        let covered: u64 = spans.iter().map(|span| u64::from(span.length)).sum();
        if covered != buckets as u64 {
            return Err(format!(
                "{side} spans cover {covered} buckets but {buckets} are exposed"
            ));
        }
    }
    Ok(())
}

/// Validate, compact and fit a native histogram into `bucket_limit`, as
/// Prometheus' scrape appenders and `Histogram.Validate` do after metric
/// relabeling. An error fails the scrape.
///
/// Schemas outside `-4..=8` are rejected, as Prometheus' `Validate` rejects
/// them: without `native_histogram_min_bucket_factor` (not supported here),
/// Prometheus does not reduce finer schemas before validating.
fn finish_native_histogram(histogram: &mut Histogram, bucket_limit: u32) -> Result<(), String> {
    if !(SCHEMA_MIN..=SCHEMA_MAX).contains(&histogram.schema) {
        return Err(format!(
            "native histogram schema {} is outside the valid range {SCHEMA_MIN}..={SCHEMA_MAX}",
            histogram.schema
        ));
    }
    if !histogram.zero_threshold.is_finite() || histogram.zero_threshold < 0.0 {
        return Err(format!(
            "native histogram zero_threshold {} must be finite and non-negative",
            histogram.zero_threshold
        ));
    }
    if let HistogramCount::Float(v) = histogram.count
        && (!v.is_finite() || v < 0.0)
    {
        return Err(format!(
            "native histogram sample_count_float {v} must be finite and non-negative"
        ));
    }
    if let HistogramCount::Float(v) = histogram.zero_count
        && (!v.is_finite() || v < 0.0)
    {
        return Err(format!(
            "native histogram zero_count_float {v} must be finite and non-negative"
        ));
    }
    validate_side(
        "negative",
        &histogram.negative_spans,
        bucket_len(histogram, Side::Negative),
        &histogram.negative_deltas,
        &histogram.negative_counts,
    )?;
    validate_side(
        "positive",
        &histogram.positive_spans,
        bucket_len(histogram, Side::Positive),
        &histogram.positive_deltas,
        &histogram.positive_counts,
    )?;
    check_integer_count(histogram)?;
    // Like Prometheus' protobuf parser (`Compact(0)`), drop empty buckets
    // before the bucket limit: client_golang pads small gaps with empty
    // buckets, which would otherwise be sent on the wire and count against
    // `native_histogram_bucket_limit`.
    compact_empty_buckets(histogram)?;

    if bucket_limit > 0 {
        let limit = usize::try_from(bucket_limit).unwrap_or(usize::MAX);
        while bucket_len(histogram, Side::Negative) + bucket_len(histogram, Side::Positive) > limit
        {
            if histogram.schema <= SCHEMA_MIN {
                return Err(format!(
                    "native histogram has more than native_histogram_bucket_limit of {limit} \
                     buckets even at the coarsest schema"
                ));
            }
            let coarser = histogram.schema - 1;
            reduce_resolution(histogram, coarser)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum Side {
    Negative,
    Positive,
}

/// Populated buckets on one side, whichever representation is in use.
fn bucket_len(histogram: &Histogram, side: Side) -> usize {
    match side {
        Side::Negative => histogram.negative_deltas.len() + histogram.negative_counts.len(),
        Side::Positive => histogram.positive_deltas.len() + histogram.positive_counts.len(),
    }
}

/// Structural checks a receiver would otherwise reject the whole request
/// for: span lengths must add up to the bucket count, spans after the first
/// must not go backwards, bucket indices must fit `i32`, and integer deltas
/// must describe non-negative counts.
fn validate_side(
    side: &str,
    spans: &[BucketSpan],
    buckets: usize,
    deltas: &[i64],
    counts: &[f64],
) -> Result<(), String> {
    let mut covered = 0u64;
    // Index of the bucket right after the previous span.
    let mut next = 0i64;
    for (i, span) in spans.iter().enumerate() {
        if i > 0 && span.offset < 0 {
            return Err(format!(
                "{side} span {i} has negative offset {}",
                span.offset
            ));
        }
        let first = next + i64::from(span.offset);
        let last = first + i64::from(span.length.max(1)) - 1;
        if i32::try_from(first).is_err() || i32::try_from(last).is_err() {
            return Err(format!("{side} bucket index {last} out of range"));
        }
        covered += u64::from(span.length);
        next = first + i64::from(span.length);
    }
    if covered != buckets as u64 {
        return Err(format!(
            "{side} spans cover {covered} buckets but {buckets} are exposed"
        ));
    }
    let mut count = 0i64;
    for delta in deltas {
        count = count
            .checked_add(*delta)
            .ok_or_else(|| format!("{side} bucket count overflows"))?;
        if count < 0 {
            return Err(format!("{side} bucket count {count} is negative"));
        }
    }
    for &c in counts {
        if !c.is_finite() || c < 0.0 {
            return Err(format!(
                "{side} float bucket count {c} must be finite and non-negative"
            ));
        }
    }
    Ok(())
}

/// Prometheus' `Histogram.Validate` count check for integer histograms: the
/// buckets plus the zero bucket must add up to `count` exactly (or at most
/// `count` when `sum` is NaN). Receivers run the same check and reject the
/// whole remote-write request otherwise. Float histograms are not checked,
/// as upstream (rounding makes an exact comparison meaningless).
fn check_integer_count(histogram: &Histogram) -> Result<(), String> {
    let (HistogramCount::Int(count), HistogramCount::Int(zero_count)) =
        (histogram.count, histogram.zero_count)
    else {
        return Ok(());
    };
    let mut total = zero_count;
    for deltas in [&histogram.negative_deltas, &histogram.positive_deltas] {
        let mut bucket = 0i64;
        for delta in deltas {
            // Non-negative and overflow-free: checked by `validate_side`.
            bucket = bucket.saturating_add(*delta);
            total = total
                .checked_add(bucket.unsigned_abs())
                .ok_or_else(|| "native histogram bucket counts overflow".to_owned())?;
        }
    }
    let mismatch = if histogram.sum.is_nan() {
        total > count
    } else {
        total != count
    };
    if mismatch {
        return Err(format!(
            "native histogram has {total} observations in buckets, but sample_count is {count}"
        ));
    }
    Ok(())
}

fn histogram_side_mut(
    histogram: &mut Histogram,
    side: Side,
) -> (&mut Vec<BucketSpan>, &mut Vec<i64>, &mut Vec<f64>) {
    match side {
        Side::Negative => (
            &mut histogram.negative_spans,
            &mut histogram.negative_deltas,
            &mut histogram.negative_counts,
        ),
        Side::Positive => (
            &mut histogram.positive_spans,
            &mut histogram.positive_deltas,
            &mut histogram.positive_counts,
        ),
    }
}

/// Whether no span is empty and none directly continues the previous one.
fn spans_are_compact(spans: &[BucketSpan]) -> bool {
    spans.iter().all(|span| span.length > 0) && spans.iter().skip(1).all(|span| span.offset != 0)
}

/// Remove empty buckets on both sides and re-cut the spans around them, like
/// Prometheus' `Compact(0)`.
fn compact_empty_buckets(histogram: &mut Histogram) -> Result<(), String> {
    for side in [Side::Negative, Side::Positive] {
        let (spans, deltas, counts) = histogram_side_mut(histogram, side);
        if counts.is_empty() {
            // Check for zero buckets without allocating; already-compacted
            // histograms (the common case) skip allocation completely.
            let has_zero = deltas
                .iter()
                .scan(0i64, |acc, &delta| {
                    *acc = acc.saturating_add(delta);
                    Some(*acc)
                })
                .any(|count| count == 0);
            if !has_zero && spans_are_compact(spans) {
                continue;
            }
            let mut absolute = Vec::with_capacity(deltas.len());
            let mut count = 0i64;
            for &delta in deltas.iter() {
                count = count.saturating_add(delta);
                absolute.push(count);
            }
            let (new_spans, kept) = drop_empty_buckets(spans, &absolute, |c| c == 0)?;
            *spans = new_spans;
            deltas.clear();
            let mut previous = 0i64;
            for count in kept {
                deltas.push(count - previous);
                previous = count;
            }
        } else {
            if !counts.contains(&0.0) && spans_are_compact(spans) {
                continue;
            }
            let (new_spans, kept) = drop_empty_buckets(spans, counts, |c| c == 0.0)?;
            *spans = new_spans;
            *counts = kept;
        }
    }
    Ok(())
}

/// Keep only the buckets of `counts` (laid out by `spans`) for which
/// `is_empty` is false, merging adjacent ones into the same span.
fn drop_empty_buckets<T: Copy>(
    spans: &[BucketSpan],
    counts: &[T],
    is_empty: impl Fn(T) -> bool,
) -> Result<(Vec<BucketSpan>, Vec<T>), String> {
    let mut out_spans: Vec<BucketSpan> = Vec::new();
    let mut out_counts: Vec<T> = Vec::with_capacity(counts.len());
    let mut counts = counts.iter();
    let mut index = 0i64;
    let mut last: Option<i64> = None;
    let to_i32 =
        |value: i64| i32::try_from(value).map_err(|_| format!("bucket index {value} out of range"));
    for span in spans {
        index += i64::from(span.offset);
        for _ in 0..span.length {
            let Some(&count) = counts.next() else {
                return Err("spans cover more buckets than exposed".to_owned());
            };
            if !is_empty(count) {
                match last {
                    Some(previous) if previous + 1 == index => {
                        if let Some(span) = out_spans.last_mut() {
                            span.length += 1;
                        }
                    }
                    Some(previous) => {
                        // Dropping empty buckets can widen a gap past what
                        // one span offset holds; bridge it with empty spans.
                        let mut gap = index - previous - 1;
                        while gap > i64::from(i32::MAX) {
                            out_spans.push(BucketSpan {
                                offset: i32::MAX,
                                length: 0,
                            });
                            gap -= i64::from(i32::MAX);
                        }
                        out_spans.push(BucketSpan {
                            offset: to_i32(gap)?,
                            length: 1,
                        });
                    }
                    None => out_spans.push(BucketSpan {
                        offset: to_i32(index)?,
                        length: 1,
                    }),
                }
                out_counts.push(count);
                last = Some(index);
            }
            index += 1;
        }
    }
    Ok((out_spans, out_counts))
}

/// Merge buckets down to `target` (coarser than the current schema). Each
/// step down merges pairs of neighbouring buckets; the zero bucket, sum and
/// count are unaffected.
fn reduce_resolution(histogram: &mut Histogram, target: i32) -> Result<(), String> {
    let shift = i64::from(histogram.schema) - i64::from(target);
    for side in [Side::Negative, Side::Positive] {
        let (spans, deltas, counts) = histogram_side_mut(histogram, side);
        if counts.is_empty() {
            // Integer histogram (or an empty side): merge absolute counts,
            // then re-encode as deltas.
            let mut absolute = Vec::with_capacity(deltas.len());
            let mut count = 0i64;
            for delta in deltas.iter() {
                count = count
                    .checked_add(*delta)
                    .ok_or_else(|| "histogram bucket count overflows".to_owned())?;
                absolute.push(count);
            }
            let (merged_spans, merged) = merge_buckets(spans, &absolute, shift, |acc, c| {
                acc.checked_add(c)
                    .ok_or_else(|| "histogram bucket count overflows".to_owned())
            })?;
            *spans = merged_spans;
            deltas.clear();
            let mut previous = 0i64;
            for count in merged {
                let delta = count
                    .checked_sub(previous)
                    .ok_or_else(|| "histogram bucket delta overflows".to_owned())?;
                deltas.push(delta);
                previous = count;
            }
        } else {
            let (merged_spans, merged) = merge_buckets(spans, counts, shift, |acc, c| {
                let sum = acc + c;
                if !sum.is_finite() {
                    return Err("histogram float bucket count overflows".to_owned());
                }
                Ok(sum)
            })?;
            *spans = merged_spans;
            *counts = merged;
        }
    }
    histogram.schema = target;
    Ok(())
}

/// Re-bucket `counts` (absolute, laid out by `spans`) `shift` schemas
/// coarser: bucket `i` lands in `((i - 1) >> shift) + 1`, Prometheus'
/// `targetIdx`. Indices only ever move towards 1, so the output stays in
/// `i32` when the input does (checked by [`validate_side`]).
fn merge_buckets<T, F>(
    spans: &[BucketSpan],
    counts: &[T],
    shift: i64,
    mut add_count: F,
) -> Result<(Vec<BucketSpan>, Vec<T>), String>
where
    T: Copy,
    F: FnMut(T, T) -> Result<T, String>,
{
    let mut out_spans: Vec<BucketSpan> = Vec::new();
    let mut out_counts: Vec<T> = Vec::with_capacity(counts.len());
    let mut counts = counts.iter();
    let mut index = 0i64;
    let mut last: Option<i64> = None;
    let to_i32 =
        |value: i64| i32::try_from(value).map_err(|_| format!("bucket index {value} out of range"));
    for span in spans {
        index += i64::from(span.offset);
        for _ in 0..span.length {
            let Some(&count) = counts.next() else {
                return Err("spans cover more buckets than exposed".to_owned());
            };
            let target = ((index - 1) >> shift) + 1;
            match last {
                Some(previous) if previous == target => {
                    if let Some(merged) = out_counts.last_mut() {
                        *merged = add_count(*merged, count)?;
                    }
                }
                Some(previous) if previous + 1 == target => {
                    if let Some(span) = out_spans.last_mut() {
                        span.length += 1;
                    }
                    out_counts.push(count);
                }
                Some(previous) => {
                    out_spans.push(BucketSpan {
                        offset: to_i32(target - previous - 1)?,
                        length: 1,
                    });
                    out_counts.push(count);
                }
                None => {
                    out_spans.push(BucketSpan {
                        offset: to_i32(target)?,
                        length: 1,
                    });
                    out_counts.push(count);
                }
            }
            last = Some(target);
            index += 1;
        }
    }
    Ok((out_spans, out_counts))
}

#[expect(
    clippy::cast_precision_loss,
    reason = "Prometheus converts uint64 counts to float64 the same way"
)]
fn to_f64(count: u64) -> f64 {
    count as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    const TS: i64 = 1_700_000_000_000;

    fn options() -> Options {
        Options {
            honor_timestamps: true,
            native_histograms: true,
            classic_histograms: false,
            bucket_limit: 0,
            name_validation: NameValidationScheme::Legacy,
        }
    }

    fn body(families: &[dto::MetricFamily]) -> Vec<u8> {
        let mut buf = Vec::new();
        for family in families {
            family
                .encode_length_delimited(&mut buf)
                .expect("Vec grows as needed");
        }
        buf
    }

    fn family(name: &str, kind: dto::MetricType, metric: Vec<dto::Metric>) -> dto::MetricFamily {
        dto::MetricFamily {
            name: Some(name.to_owned()),
            help: None,
            r#type: Some(kind as i32),
            metric,
        }
    }

    fn label_pairs(pairs: &[(&str, &str)]) -> Vec<dto::LabelPair> {
        pairs
            .iter()
            .map(|(name, value)| dto::LabelPair {
                name: Some((*name).to_owned()),
                value: Some((*value).to_owned()),
            })
            .collect()
    }

    fn label<'a>(series: &'a TimeSeries, name: &str) -> Option<&'a str> {
        series
            .labels
            .iter()
            .find(|label| label.name == name)
            .map(|label| label.value.as_str())
    }

    fn names(series: &[TimeSeries]) -> Vec<String> {
        series
            .iter()
            .map(|s| {
                let mut name = label(s, METRIC_NAME_LABEL).unwrap_or_default().to_owned();
                for extra in ["le", "quantile"] {
                    if let Some(value) = label(s, extra) {
                        name = format!("{name}{{{extra}={value}}}");
                    }
                }
                name
            })
            .collect()
    }

    fn span(offset: i32, length: u32) -> dto::BucketSpan {
        dto::BucketSpan {
            offset: Some(offset),
            length: Some(length),
        }
    }

    /// A histogram as `client_golang` exposes one with both native and
    /// classic buckets: observations 0.5, 1.5, 1.5, 3 at schema 0.
    fn mixed_histogram() -> dto::Histogram {
        dto::Histogram {
            sample_count: Some(4),
            sample_sum: Some(6.5),
            bucket: vec![
                dto::Bucket {
                    cumulative_count: Some(1),
                    upper_bound: Some(1.0),
                    ..dto::Bucket::default()
                },
                dto::Bucket {
                    cumulative_count: Some(3),
                    upper_bound: Some(2.0),
                    ..dto::Bucket::default()
                },
            ],
            schema: Some(0),
            zero_threshold: Some(2.938_735_877_055_719e-39),
            zero_count: Some(0),
            // Buckets (0.5,1], (1,2], (2,4] are indices 0, 1, 2.
            positive_span: vec![span(0, 3)],
            positive_delta: vec![1, 1, -1],
            ..dto::Histogram::default()
        }
    }

    #[test]
    fn scalar_types() -> Result<(), ParseError> {
        let families = [
            family(
                "requests_total",
                dto::MetricType::Counter,
                vec![dto::Metric {
                    label: label_pairs(&[("code", "200")]),
                    counter: Some(dto::Counter { value: Some(7.0) }),
                    ..dto::Metric::default()
                }],
            ),
            family(
                "temperature",
                dto::MetricType::Gauge,
                vec![dto::Metric {
                    gauge: Some(dto::Gauge { value: Some(-3.5) }),
                    timestamp_ms: Some(1_234),
                    ..dto::Metric::default()
                }],
            ),
            family(
                "mystery",
                dto::MetricType::Untyped,
                vec![dto::Metric {
                    untyped: Some(dto::Untyped { value: Some(1.0) }),
                    ..dto::Metric::default()
                }],
            ),
        ];
        let series = parse(&body(&families), TS, options())?;
        assert_eq!(names(&series), ["requests_total", "temperature", "mystery"]);
        assert_eq!(label(&series[0], "code"), Some("200"));
        assert!((series[0].sample.value - 7.0).abs() < f64::EPSILON);
        assert_eq!(series[0].sample.timestamp, TS);
        assert!((series[1].sample.value + 3.5).abs() < f64::EPSILON);
        assert_eq!(
            series[1].sample.timestamp, 1_234,
            "exposed timestamp honored"
        );
        assert!(series.iter().all(|s| s.histogram.is_none()));

        let ignored = parse(
            &body(&families),
            TS,
            Options {
                honor_timestamps: false,
                ..options()
            },
        )?;
        assert_eq!(ignored[1].sample.timestamp, TS);
        Ok(())
    }

    #[test]
    fn summary_expands_like_prometheus() -> Result<(), ParseError> {
        let families = [family(
            "rpc_seconds",
            dto::MetricType::Summary,
            vec![dto::Metric {
                summary: Some(dto::Summary {
                    sample_count: Some(10),
                    sample_sum: Some(2.5),
                    quantile: vec![
                        dto::Quantile {
                            quantile: Some(0.5),
                            value: Some(0.2),
                        },
                        dto::Quantile {
                            quantile: Some(1.0),
                            value: Some(0.9),
                        },
                    ],
                }),
                ..dto::Metric::default()
            }],
        )];
        let series = parse(&body(&families), TS, options())?;
        assert_eq!(
            names(&series),
            [
                "rpc_seconds_count",
                "rpc_seconds_sum",
                "rpc_seconds{quantile=0.5}",
                "rpc_seconds{quantile=1.0}",
            ]
        );
        assert!((series[0].sample.value - 10.0).abs() < f64::EPSILON);
        Ok(())
    }

    #[test]
    fn native_histogram_when_enabled() -> Result<(), ParseError> {
        let families = [family(
            "latency_seconds",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                label: label_pairs(&[("path", "/")]),
                histogram: Some(mixed_histogram()),
                ..dto::Metric::default()
            }],
        )];
        let series = parse(&body(&families), TS, options())?;
        assert_eq!(names(&series), ["latency_seconds"]);
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        assert_eq!(histogram.count, HistogramCount::Int(4));
        assert!((histogram.sum - 6.5).abs() < f64::EPSILON);
        assert_eq!(histogram.schema, 0);
        assert_eq!(histogram.zero_count, HistogramCount::Int(0));
        assert_eq!(
            histogram.positive_spans,
            [BucketSpan {
                offset: 0,
                length: 3
            }]
        );
        assert_eq!(histogram.positive_deltas, [1, 1, -1]);
        assert_eq!(histogram.positive_counts, Vec::<f64>::new());
        assert_eq!(histogram.reset_hint, ResetHint::Unknown);
        assert_eq!(series[0].sample.timestamp, TS);
        assert_eq!(label(&series[0], "path"), Some("/"));
        Ok(())
    }

    #[test]
    fn classic_series_without_native_histograms() -> Result<(), ParseError> {
        let families = [family(
            "latency_seconds",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(mixed_histogram()),
                ..dto::Metric::default()
            }],
        )];
        let series = parse(
            &body(&families),
            TS,
            Options {
                native_histograms: false,
                ..options()
            },
        )?;
        assert_eq!(
            names(&series),
            [
                "latency_seconds_count",
                "latency_seconds_sum",
                "latency_seconds_bucket{le=1.0}",
                "latency_seconds_bucket{le=2.0}",
                "latency_seconds_bucket{le=+Inf}",
            ]
        );
        let values: Vec<f64> = series.iter().map(|s| s.sample.value).collect();
        assert_eq!(values, [4.0, 6.5, 1.0, 3.0, 4.0]);
        assert!(series.iter().all(|s| s.histogram.is_none()));
        Ok(())
    }

    #[test]
    fn always_scrape_classic_histograms_emits_both() -> Result<(), ParseError> {
        let families = [family(
            "latency_seconds",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(mixed_histogram()),
                ..dto::Metric::default()
            }],
        )];
        let both = Options {
            classic_histograms: true,
            ..options()
        };
        let series = parse(&body(&families), TS, both)?;
        assert_eq!(series.len(), 6);
        assert!(series[0].histogram.is_some());
        assert_eq!(
            names(&series[1..]),
            [
                "latency_seconds_count",
                "latency_seconds_sum",
                "latency_seconds_bucket{le=1.0}",
                "latency_seconds_bucket{le=2.0}",
                "latency_seconds_bucket{le=+Inf}",
            ]
        );
        // Identities of the native and classic series differ.
        let mut hashes: Vec<u64> = series.iter().map(|s| s.identity_hash).collect();
        hashes.sort_unstable();
        hashes.dedup();
        assert_eq!(hashes.len(), 6);

        // A native-only histogram has no classic buckets to add.
        let mut native_only = mixed_histogram();
        native_only.bucket.clear();
        let families = [family(
            "native_only",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(native_only),
                ..dto::Metric::default()
            }],
        )];
        assert_eq!(names(&parse(&body(&families), TS, both)?), ["native_only"]);
        Ok(())
    }

    #[test]
    fn classic_only_histogram_stays_classic_with_native_enabled() -> Result<(), ParseError> {
        let mut classic = mixed_histogram();
        classic.positive_span.clear();
        classic.positive_delta.clear();
        classic.zero_threshold = None;
        let families = [family(
            "classic",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(classic),
                ..dto::Metric::default()
            }],
        )];
        let series = parse(&body(&families), TS, options())?;
        assert_eq!(series.len(), 5);
        assert!(series.iter().all(|s| s.histogram.is_none()));
        Ok(())
    }

    #[test]
    fn float_gauge_histogram() -> Result<(), ParseError> {
        let families = [family(
            "queue_size",
            dto::MetricType::GaugeHistogram,
            vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    sample_count_float: Some(2.5),
                    sample_sum: Some(10.0),
                    schema: Some(1),
                    zero_threshold: Some(0.001),
                    zero_count_float: Some(0.5),
                    negative_span: vec![span(-1, 1)],
                    negative_count: vec![1.0],
                    positive_span: vec![span(2, 1)],
                    positive_count: vec![1.0],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        )];
        let series = parse(&body(&families), TS, options())?;
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        assert_eq!(histogram.count, HistogramCount::Float(2.5));
        assert_eq!(histogram.zero_count, HistogramCount::Float(0.5));
        assert_eq!(histogram.negative_counts, [1.0]);
        assert_eq!(histogram.positive_counts, [1.0]);
        assert_eq!(histogram.positive_deltas, Vec::<i64>::new());
        assert_eq!(histogram.reset_hint, ResetHint::Gauge);
        Ok(())
    }

    /// An observation-free native histogram is recognized by its no-op
    /// span, as `client_golang` exposes it.
    #[test]
    fn empty_native_histogram_with_noop_span() -> Result<(), ParseError> {
        let families = [family(
            "idle",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    schema: Some(3),
                    positive_span: vec![span(0, 0)],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        )];
        let series = parse(&body(&families), TS, options())?;
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        assert_eq!(histogram.count, HistogramCount::Int(0));
        assert_eq!(histogram.schema, 3);
        Ok(())
    }

    fn histogram_family(histogram: dto::Histogram) -> Vec<u8> {
        body(&[family(
            "h",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(histogram),
                ..dto::Metric::default()
            }],
        )])
    }

    /// Absolute bucket counts by bucket index, decoded from spans + deltas.
    fn absolute(spans: &[BucketSpan], deltas: &[i64]) -> Vec<(i64, i64)> {
        let mut out = Vec::new();
        let mut index = 0i64;
        let mut count = 0i64;
        let mut deltas = deltas.iter();
        for span in spans {
            index += i64::from(span.offset);
            for _ in 0..span.length {
                count += deltas.next().expect("enough deltas");
                out.push((index, count));
                index += 1;
            }
        }
        out
    }

    /// Prometheus' agent appender runs `Histogram.Validate`, which accepts
    /// exponential schemas -4..=8 only. Finer schemas (Prometheus reserves
    /// up to 52) are only reduced with `native_histogram_min_bucket_factor`,
    /// which is not supported here, so they fail the scrape as upstream.
    #[test]
    fn schema_outside_minus_four_to_eight_fails_the_scrape() -> Result<(), ParseError> {
        let exposed = |schema| {
            histogram_family(dto::Histogram {
                sample_count: Some(5),
                schema: Some(schema),
                positive_span: vec![span(1, 4), span(2, 1)],
                positive_delta: vec![1, 0, 0, 0, 0],
                ..dto::Histogram::default()
            })
        };
        for schema in [-4, 0, 8] {
            let series = parse(&exposed(schema), TS, options())?;
            let histogram = series[0].histogram.as_deref().expect("native histogram");
            assert_eq!(histogram.schema, schema);
            parse_batch(&exposed(schema), TS, options())?;
        }
        for schema in [-53, -9, -5, 9, 52, 53] {
            let err = parse(&exposed(schema), TS, options()).expect_err("invalid schema");
            assert!(err.to_string().contains("outside the valid range"), "{err}");
            assert!(parse_batch(&exposed(schema), TS, options()).is_err());
        }
        Ok(())
    }

    #[test]
    fn empty_buckets_are_compacted_before_the_bucket_limit() -> Result<(), ParseError> {
        // client_golang pads one-bucket gaps with empty buckets: index 2 is
        // empty. Prometheus compacts it away, so 2 real buckets fit a limit
        // of 2 without reducing the schema.
        let exposed = dto::Histogram {
            sample_count: Some(2),
            sample_sum: Some(1.0),
            schema: Some(0),
            positive_span: vec![span(1, 3)],
            positive_delta: vec![1, -1, 1],
            ..dto::Histogram::default()
        };
        let options = Options {
            bucket_limit: 2,
            ..options()
        };
        let series = parse(&histogram_family(exposed.clone()), TS, options)?;
        let batch = parse_batch(&histogram_family(exposed), TS, options)?;
        assert_eq!(batch.to_timeseries(), series);
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        assert_eq!(histogram.schema, 0);
        assert_eq!(
            histogram.positive_spans,
            vec![
                BucketSpan {
                    offset: 1,
                    length: 1
                },
                BucketSpan {
                    offset: 1,
                    length: 1
                },
            ]
        );
        assert_eq!(
            absolute(&histogram.positive_spans, &histogram.positive_deltas),
            [(1, 1), (3, 1)]
        );
        Ok(())
    }

    #[test]
    fn adjacent_spans_are_merged() -> Result<(), ParseError> {
        let exposed = dto::Histogram {
            sample_count: Some(5),
            sample_sum: Some(1.0),
            schema: Some(0),
            positive_span: vec![span(1, 1), span(0, 2), span(3, 1)],
            positive_delta: vec![1, 0, 1, -1],
            ..dto::Histogram::default()
        };
        let series = parse(&histogram_family(exposed), TS, options())?;
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        let spans: Vec<_> = histogram
            .positive_spans
            .iter()
            .map(|span| (span.offset, span.length))
            .collect();
        assert_eq!(spans, [(1, 3), (3, 1)]);
        assert_eq!(histogram.positive_deltas, [1, 0, 1, -1]);
        Ok(())
    }

    #[test]
    fn compaction_bridges_gaps_wider_than_a_span_offset() -> Result<(), ParseError> {
        // Index -2 holds 1, -1 is empty, i32::MAX holds 1: once -1 is gone
        // the gap from -2 no longer fits one i32 offset.
        let exposed = dto::Histogram {
            sample_count: Some(2),
            sample_sum: Some(1.0),
            schema: Some(0),
            positive_span: vec![span(-2, 2), span(i32::MAX, 1)],
            positive_delta: vec![1, -1, 1],
            ..dto::Histogram::default()
        };
        let series = parse(&histogram_family(exposed.clone()), TS, options())?;
        assert_eq!(
            parse_batch(&histogram_family(exposed), TS, options())?.to_timeseries(),
            series
        );
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        assert_eq!(
            absolute(&histogram.positive_spans, &histogram.positive_deltas),
            [(-2, 1), (i64::from(i32::MAX), 1)]
        );
        Ok(())
    }

    #[test]
    fn integer_histogram_count_must_match_its_buckets() {
        let exposed = |sample_count, sample_sum| dto::Histogram {
            sample_count: Some(sample_count),
            sample_sum: Some(sample_sum),
            zero_count: Some(1),
            schema: Some(0),
            positive_span: vec![span(0, 2)],
            positive_delta: vec![1, 1],
            ..dto::Histogram::default()
        };
        // 1 + 2 in buckets plus 1 in the zero bucket.
        assert!(parse(&histogram_family(exposed(4, 1.0)), TS, options()).is_ok());
        for bad in [exposed(5, 1.0), exposed(3, 1.0)] {
            let err = parse(&histogram_family(bad.clone()), TS, options()).expect_err("mismatch");
            assert!(err.to_string().contains("sample_count"), "{err}");
            assert!(parse_batch(&histogram_family(bad), TS, options()).is_err());
        }
        // With a NaN sum, Prometheus only requires the count to be big enough.
        assert!(parse(&histogram_family(exposed(5, f64::NAN)), TS, options()).is_ok());
        assert!(parse(&histogram_family(exposed(3, f64::NAN)), TS, options()).is_err());
    }

    #[test]
    fn bucket_limit_reduces_resolution() -> Result<(), ParseError> {
        // Negative indices exercise the arithmetic shift: at schema 2,
        // -3..=0 and 1..=4 each fold into two buckets per step.
        let exposed = dto::Histogram {
            sample_count: Some(8),
            schema: Some(2),
            negative_span: vec![span(-3, 4)],
            negative_delta: vec![1, 0, 0, 0],
            positive_span: vec![span(1, 4)],
            positive_delta: vec![1, 0, 0, 0],
            ..dto::Histogram::default()
        };
        let limited = |limit| Options {
            bucket_limit: limit,
            ..options()
        };
        let series = parse(&histogram_family(exposed.clone()), TS, limited(4))?;
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        assert_eq!(histogram.schema, 1);
        assert_eq!(
            absolute(&histogram.negative_spans, &histogram.negative_deltas),
            [(-1, 2), (0, 2)]
        );
        assert_eq!(
            absolute(&histogram.positive_spans, &histogram.positive_deltas),
            [(1, 2), (2, 2)]
        );

        // Every bucket count is 1, so no schema fits a limit of 1 per side
        // plus the other side: the scrape fails.
        let err = parse(&histogram_family(exposed), TS, limited(1)).expect_err("over limit");
        assert!(
            err.to_string().contains("native_histogram_bucket_limit"),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn float_histogram_reduction_sums_counts() -> Result<(), ParseError> {
        let series = parse(
            &histogram_family(dto::Histogram {
                sample_count_float: Some(3.0),
                schema: Some(1),
                positive_span: vec![span(1, 2)],
                positive_count: vec![1.5, 1.5],
                ..dto::Histogram::default()
            }),
            TS,
            Options {
                bucket_limit: 1,
                ..options()
            },
        )?;
        let histogram = series[0].histogram.as_deref().expect("native histogram");
        assert_eq!(histogram.schema, 0);
        assert_eq!(
            histogram.positive_spans,
            [BucketSpan {
                offset: 1,
                length: 1
            }]
        );
        assert_eq!(histogram.positive_counts, [3.0]);
        Ok(())
    }

    #[test]
    fn malformed_native_histograms_fail_the_scrape() {
        let cases = [
            (
                dto::Histogram {
                    positive_span: vec![span(0, 2)],
                    positive_delta: vec![1],
                    ..dto::Histogram::default()
                },
                "cover 2 buckets but 1",
            ),
            (
                dto::Histogram {
                    positive_span: vec![span(0, 1), span(-2, 1)],
                    positive_delta: vec![1, 0],
                    ..dto::Histogram::default()
                },
                "negative offset",
            ),
            (
                dto::Histogram {
                    positive_span: vec![span(0, 2)],
                    positive_delta: vec![1, -2],
                    ..dto::Histogram::default()
                },
                "is negative",
            ),
            (
                dto::Histogram {
                    schema: Some(-5),
                    positive_span: vec![span(0, 0)],
                    ..dto::Histogram::default()
                },
                "outside the valid range",
            ),
            (
                dto::Histogram {
                    positive_span: vec![span(i32::MAX, 1), span(i32::MAX, 1)],
                    positive_delta: vec![1, 0],
                    ..dto::Histogram::default()
                },
                "out of range",
            ),
        ];
        for (histogram, expected) in cases {
            let err = parse(&histogram_family(histogram), TS, options()).expect_err(expected);
            assert!(err.to_string().contains(expected), "{err} vs {expected}");
        }
    }

    #[test]
    fn malformed_families_fail_the_scrape() {
        let counter = |labels: &[(&str, &str)]| dto::Metric {
            label: label_pairs(labels),
            counter: Some(dto::Counter { value: Some(1.0) }),
            ..dto::Metric::default()
        };
        let cases = [
            (
                family("", dto::MetricType::Counter, vec![counter(&[])]),
                "without a name",
            ),
            (
                dto::MetricFamily {
                    name: Some("m".to_owned()),
                    help: None,
                    r#type: Some(42),
                    metric: vec![counter(&[])],
                },
                "unknown metric type 42",
            ),
            (
                family(
                    "m",
                    dto::MetricType::Counter,
                    vec![counter(&[("a", "1"), ("a", "2")])],
                ),
                "duplicate label name",
            ),
            (
                family(
                    "m",
                    dto::MetricType::Counter,
                    vec![counter(&[("__name__", "x")])],
                ),
                "duplicate label name",
            ),
            (
                family("m", dto::MetricType::Counter, vec![counter(&[("", "x")])]),
                "invalid label name \"\"",
            ),
            (
                family(
                    "m",
                    dto::MetricType::Histogram,
                    vec![dto::Metric {
                        label: label_pairs(&[("le", "x")]),
                        histogram: Some(dto::Histogram::default()),
                        ..dto::Metric::default()
                    }],
                ),
                "collides",
            ),
        ];
        for (family, expected) in cases {
            let err = parse(&body(&[family]), TS, options()).expect_err(expected);
            assert!(err.to_string().contains(expected), "{err} vs {expected}");
        }

        let too_many: Vec<(String, String)> = (0..MAX_LABELS_PER_SERIES)
            .map(|i| (format!("l{i}"), String::new()))
            .collect();
        let pairs: Vec<(&str, &str)> = too_many
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let err = parse(
            &body(&[family("m", dto::MetricType::Counter, vec![counter(&pairs)])]),
            TS,
            options(),
        )
        .expect_err("too many labels");
        assert!(err.to_string().contains("more than"), "{err}");

        // Duplicates past the linear-scan size are still caught.
        let mut pairs: Vec<(&str, &str)> = pairs[..40].to_vec();
        pairs.push(("l3", "again"));
        let err = parse(
            &body(&[family("m", dto::MetricType::Counter, vec![counter(&pairs)])]),
            TS,
            options(),
        )
        .expect_err("duplicate");
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    /// Under legacy validation, names follow the text format's legacy
    /// character rules, so a target cannot get names past the agent that a
    /// legacy-only remote-write receiver would reject.
    #[test]
    fn names_follow_the_text_format_rules() {
        let series = |name: &str, label: &str| {
            let metric = dto::Metric {
                label: label_pairs(&[(label, "x")]),
                counter: Some(dto::Counter { value: Some(1.0) }),
                ..dto::Metric::default()
            };
            parse(
                &body(&[family(name, dto::MetricType::Counter, vec![metric])]),
                TS,
                options(),
            )
            .map(|series| series.len())
            .map_err(|err| err.to_string())
        };

        for (name, label, expected) in [
            ("m", "a-b", "invalid label name \"a-b\""),
            ("m", "a:b", "invalid label name \"a:b\""),
            ("m", "1a", "invalid label name \"1a\""),
            ("my.metric", "a", "invalid metric name \"my.metric\""),
            ("1m", "a", "invalid metric name \"1m\""),
            ("métric", "a", "invalid metric name \"métric\""),
        ] {
            let err = series(name, label).expect_err(expected);
            assert!(err.contains(expected), "{err} vs {expected}");
        }
        // Colons stay valid in metric names (recording-rule style).
        assert_eq!(series("job:requests:rate5m", "_a1"), Ok(1));
    }

    /// Under UTF-8 validation (the default) any non-empty name passes, as in
    /// Prometheus 3; parsing must agree between the owned and batch paths.
    #[test]
    fn utf8_names_pass_under_utf8_validation() {
        let opts = Options {
            name_validation: NameValidationScheme::Utf8,
            ..options()
        };
        for (name, label) in [
            ("my.metric", "a-b"),
            ("métric", "a:b"),
            ("1m", "1a"),
            ("m", "strange©™ \"name\""),
        ] {
            let metric = dto::Metric {
                label: label_pairs(&[(label, "x")]),
                counter: Some(dto::Counter { value: Some(1.0) }),
                ..dto::Metric::default()
            };
            let wire = body(&[family(name, dto::MetricType::Counter, vec![metric])]);
            let owned = parse(&wire, TS, opts).expect("owned parses");
            let batch = parse_batch(&wire, TS, opts)
                .expect("batch parses")
                .to_timeseries();
            assert_eq!(owned, batch, "{name} {label}");
            assert_eq!(owned[0].labels[0].value, name);
            assert_eq!(owned[0].labels[1].name, label);
        }
    }

    #[test]
    fn truncated_body_is_an_error() {
        let families = [family(
            "m",
            dto::MetricType::Gauge,
            vec![dto::Metric {
                gauge: Some(dto::Gauge { value: Some(1.0) }),
                ..dto::Metric::default()
            }],
        )];
        let full = body(&families);
        assert!(parse(&full[..full.len() - 1], TS, options()).is_err());
        assert_eq!(
            parse(&[], TS, options()).expect("empty body"),
            Vec::<TimeSeries>::new()
        );
    }

    #[test]
    fn identity_is_deterministic() -> Result<(), ParseError> {
        let families = [family(
            "latency_seconds",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(mixed_histogram()),
                ..dto::Metric::default()
            }],
        )];
        let first = parse(&body(&families), TS, options())?;
        let second = parse(&body(&families), TS + 1, options())?;
        assert_eq!(first[0].identity_hash, second[0].identity_hash);
        assert_ne!(first[0].identity_hash, 0);
        Ok(())
    }

    #[test]
    fn parse_batch_matches_owned_parse_on_mixed_metrics() -> Result<(), ParseError> {
        let families = [
            family(
                "http_requests_total",
                dto::MetricType::Counter,
                vec![
                    dto::Metric {
                        label: vec![
                            dto::LabelPair {
                                name: Some("method".to_owned()),
                                value: Some("GET".to_owned()),
                            },
                            dto::LabelPair {
                                name: Some("code".to_owned()),
                                value: Some("200".to_owned()),
                            },
                        ],
                        counter: Some(dto::Counter { value: Some(42.0) }),
                        ..dto::Metric::default()
                    },
                    dto::Metric {
                        label: vec![
                            dto::LabelPair {
                                name: Some("method".to_owned()),
                                value: Some("POST".to_owned()),
                            },
                            dto::LabelPair {
                                name: Some("code".to_owned()),
                                value: Some("201".to_owned()),
                            },
                        ],
                        counter: Some(dto::Counter { value: Some(7.0) }),
                        timestamp_ms: Some(12_345),
                        ..dto::Metric::default()
                    },
                ],
            ),
            family(
                "rpc_duration_seconds",
                dto::MetricType::Summary,
                vec![dto::Metric {
                    summary: Some(dto::Summary {
                        sample_count: Some(10),
                        sample_sum: Some(3.5),
                        quantile: vec![dto::Quantile {
                            quantile: Some(0.99),
                            value: Some(0.5),
                        }],
                    }),
                    ..dto::Metric::default()
                }],
            ),
            family(
                "latency_seconds",
                dto::MetricType::Histogram,
                vec![dto::Metric {
                    label: vec![dto::LabelPair {
                        name: Some("route".to_owned()),
                        value: Some("/api".to_owned()),
                    }],
                    histogram: Some(mixed_histogram()),
                    ..dto::Metric::default()
                }],
            ),
        ];
        let encoded = body(&families);
        for opts in [
            options(),
            Options {
                native_histograms: true,
                classic_histograms: true,
                ..options()
            },
            Options {
                native_histograms: false,
                classic_histograms: true,
                ..options()
            },
        ] {
            let owned = parse(&encoded, TS, opts)?;
            let batch = parse_batch(&encoded, TS, opts)?;
            assert_eq!(batch.to_timeseries(), owned);
        }
        Ok(())
    }

    #[test]
    fn streaming_parse_batch_handles_out_of_order_fields_packed_repeated_and_errors()
    -> Result<(), ParseError> {
        // Hand-craft a MetricFamily where tag 4 (metric) appears BEFORE tag 1
        // (name) and tag 3 (type), with an unknown skipped tag 99, and a
        // histogram using PACKED sint64 positive_delta (tag 13, wire type 2)
        // and PACKED double negative_count (tag 11, wire type 2).
        let mut hist_msg = Vec::new();
        // sample_count_float (tag 4, wire 1) = 4.5
        hist_msg.push((4 << 3) | 1);
        hist_msg.extend_from_slice(&4.5f64.to_le_bytes());
        // sample_sum (tag 2, wire 1) = 9.25
        hist_msg.push((2 << 3) | 1);
        hist_msg.extend_from_slice(&9.25f64.to_le_bytes());
        // schema (tag 5, wire 0, sint32 = 2 -> zigzag 4)
        hist_msg.extend_from_slice(&[(5 << 3), 4]);
        // negative_span (tag 9, wire 2): offset = -1 (zigzag 1), length = 2
        let span_bytes = [1 << 3, 1, 2 << 3, 2];
        hist_msg.push((9 << 3) | 2);
        prost::encoding::encode_varint(span_bytes.len() as u64, &mut hist_msg);
        hist_msg.extend_from_slice(&span_bytes);
        // negative_count packed (tag 11, wire 2): [1.5, 2.5]
        let mut packed_f64 = Vec::new();
        packed_f64.extend_from_slice(&1.5f64.to_le_bytes());
        packed_f64.extend_from_slice(&2.5f64.to_le_bytes());
        hist_msg.push((11 << 3) | 2);
        prost::encoding::encode_varint(packed_f64.len() as u64, &mut hist_msg);
        hist_msg.extend_from_slice(&packed_f64);

        let mut metric_msg = Vec::new();
        // label: a="1"
        let lp = [(1 << 3) | 2, 1, b'a', (2 << 3) | 2, 1, b'1'];
        metric_msg.push((1 << 3) | 2);
        prost::encoding::encode_varint(lp.len() as u64, &mut metric_msg);
        metric_msg.extend_from_slice(&lp);
        // histogram (tag 7, wire 2)
        metric_msg.push((7 << 3) | 2);
        prost::encoding::encode_varint(hist_msg.len() as u64, &mut metric_msg);
        metric_msg.extend_from_slice(&hist_msg);

        let mut fam_msg = Vec::new();
        // Unknown tag 15 (wire 0, varint 7)
        fam_msg.extend_from_slice(&[15 << 3, 7]);
        // Metric BEFORE name and type!
        fam_msg.push((4 << 3) | 2);
        prost::encoding::encode_varint(metric_msg.len() as u64, &mut fam_msg);
        fam_msg.extend_from_slice(&metric_msg);
        // type = GaugeHistogram (5)
        fam_msg.extend_from_slice(&[(3 << 3), 5]);
        // name = "ooo_hist"
        fam_msg.push((1 << 3) | 2);
        fam_msg.push(8);
        fam_msg.extend_from_slice(b"ooo_hist");

        let mut framed = Vec::new();
        prost::encoding::encode_varint(fam_msg.len() as u64, &mut framed);
        framed.extend_from_slice(&fam_msg);

        let owned = parse(&framed, TS, options())?;
        let batch = parse_batch(&framed, TS, options())?;
        assert_eq!(batch.to_timeseries(), owned);

        // Also test packed sint64 positive_delta + multiple classic buckets
        // with NaN / -0.0 / +0.0 / repeated bounds exercising FloatSymCache.
        let classic_multi = body(&[family(
            "bounds_test",
            dto::MetricType::Histogram,
            (0..4)
                .map(|i| dto::Metric {
                    label: label_pairs(&[("env", "prod"), ("id", &format!("n{i}"))]),
                    histogram: Some(dto::Histogram {
                        sample_count: Some(10),
                        sample_sum: Some(1.0),
                        bucket: [0.0, -0.0, 0.005, 1.0, f64::NAN, f64::INFINITY]
                            .into_iter()
                            .enumerate()
                            .map(|(j, ub)| dto::Bucket {
                                cumulative_count: Some(j as u64),
                                cumulative_count_float: None,
                                upper_bound: Some(ub),
                            })
                            .collect(),
                        ..dto::Histogram::default()
                    }),
                    ..dto::Metric::default()
                })
                .collect(),
        )]);
        let classic_opts = Options {
            native_histograms: false,
            ..options()
        };
        assert_eq!(
            parse_batch(&classic_multi, TS, classic_opts)?.to_timeseries(),
            parse(&classic_multi, TS, classic_opts)?
        );

        // Truncated & malformed inputs fail parse_batch cleanly.
        assert!(parse_batch(&framed[..framed.len() - 1], TS, options()).is_err());
        // Invalid UTF-8 in the name of a family with a metric.
        assert!(
            parse_batch(
                &[6, (1 << 3) | 2, 2, 0xff, 0xfe, (4 << 3) | 2, 0],
                TS,
                options()
            )
            .is_err()
        );
        // Wrong wire type on family name (varint instead of length-delimited).
        assert!(parse_batch(&[2, 1 << 3, 1], TS, options()).is_err());
        // Invalid wire type 6.
        assert!(parse_batch(&[1, (1 << 3) | 6], TS, options()).is_err());
        Ok(())
    }

    #[test]
    fn native_histogram_extreme_schema_and_bucket_merge_overflow_do_not_panic() {
        // schema >= 72 (and i32::MAX) used to shift-overflow in merge_buckets;
        // now they are rejected before any reduction, like every schema
        // outside -4..=8.
        for schema in [72, 100, i32::MAX, i32::MIN] {
            let wire = body(&[family(
                "extreme_schema",
                dto::MetricType::Histogram,
                vec![dto::Metric {
                    histogram: Some(dto::Histogram {
                        sample_count: Some(5),
                        sample_sum: Some(1.0),
                        schema: Some(schema),
                        positive_span: vec![dto::BucketSpan {
                            offset: Some(-2),
                            length: Some(4),
                        }],
                        positive_delta: vec![1, 0, 1, -1],
                        ..dto::Histogram::default()
                    }),
                    ..dto::Metric::default()
                }],
            )]);
            for limit in [0, 1] {
                let options = Options {
                    bucket_limit: limit,
                    ..options()
                };
                let err = parse(&wire, TS, options).expect_err("extreme schema");
                assert!(err.to_string().contains("outside the valid range"), "{err}");
                assert!(parse_batch(&wire, TS, options).is_err());
            }
        }

        // Two adjacent buckets with i64::MAX count merging at schema 1 -> 0
        // (forced by the bucket limit) must return Err instead of
        // overflowing i64.
        let overflow_wire = body(&[family(
            "overflow_merge",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    // Buckets total 2 * i64::MAX: the count check passes, so
                    // the error must come from the merge itself.
                    sample_count: Some(u64::MAX - 1),
                    sample_sum: Some(1.0),
                    schema: Some(1),
                    positive_span: vec![dto::BucketSpan {
                        offset: Some(1),
                        length: Some(2),
                    }],
                    positive_delta: vec![i64::MAX, 0],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        )]);
        let limited = Options {
            bucket_limit: 1,
            ..options()
        };
        assert!(parse(&overflow_wire, TS, options()).is_ok());
        assert!(parse(&overflow_wire, TS, limited).is_err());
        assert!(parse_batch(&overflow_wire, TS, limited).is_err());
    }

    #[test]
    fn float_native_histogram_detection_and_validation() {
        // Valid zero-count float histogram with positive_count must parse as
        // Float.
        let zero_float = body(&[family(
            "zero_float_hist",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    schema: Some(0),
                    sample_count_float: Some(0.0),
                    zero_count_float: Some(0.0),
                    zero_threshold: Some(0.001),
                    positive_span: vec![dto::BucketSpan {
                        offset: Some(0),
                        length: Some(1),
                    }],
                    positive_count: vec![0.0],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        )]);
        let owned = parse(&zero_float, TS, options()).expect("valid zero float histogram");
        let batch = parse_batch(&zero_float, TS, options()).expect("batch valid zero float");
        assert_eq!(batch.to_timeseries(), owned);
        let hist = owned[0].histogram.as_ref().expect("native histogram");
        assert_eq!(hist.count, HistogramCount::Float(0.0));
        assert_eq!(hist.zero_count, HistogramCount::Float(0.0));
        // The empty bucket is compacted away, as Prometheus does.
        assert_eq!(hist.positive_counts, Vec::<f64>::new());
        assert_eq!(hist.positive_spans, Vec::<BucketSpan>::new());

        // Negative and NaN float counts or zero_threshold must be rejected.
        let invalid_cases = [
            dto::Histogram {
                schema: Some(0),
                sample_count_float: Some(1.0),
                zero_threshold: Some(-0.1),
                positive_span: vec![dto::BucketSpan {
                    offset: Some(0),
                    length: Some(1),
                }],
                positive_count: vec![1.0],
                ..dto::Histogram::default()
            },
            dto::Histogram {
                schema: Some(0),
                sample_count_float: Some(1.0),
                zero_threshold: Some(0.001),
                positive_span: vec![dto::BucketSpan {
                    offset: Some(0),
                    length: Some(1),
                }],
                positive_count: vec![-1.0],
                ..dto::Histogram::default()
            },
            dto::Histogram {
                schema: Some(0),
                sample_count_float: Some(f64::NAN),
                zero_threshold: Some(0.001),
                positive_span: vec![span(0, 1)],
                positive_count: vec![1.0],
                ..dto::Histogram::default()
            },
            dto::Histogram {
                schema: Some(0),
                sample_count_float: Some(-5.0),
                zero_threshold: Some(0.001),
                positive_span: vec![span(0, 1)],
                positive_count: vec![1.0],
                ..dto::Histogram::default()
            },
            dto::Histogram {
                schema: Some(0),
                zero_count_float: Some(-1.0),
                zero_threshold: Some(0.001),
                positive_span: vec![span(0, 1)],
                positive_count: vec![1.0],
                ..dto::Histogram::default()
            },
        ];
        for bad in invalid_cases {
            let wire = body(&[family(
                "bad_float_hist",
                dto::MetricType::Histogram,
                vec![dto::Metric {
                    histogram: Some(bad),
                    ..dto::Metric::default()
                }],
            )]);
            assert!(parse(&wire, TS, options()).is_err());
            assert!(parse_batch(&wire, TS, options()).is_err());
        }
    }

    #[test]
    fn explicit_zero_float_counts_preserve_integer_native_histogram() {
        let wire = body(&[family(
            "int_with_zero_float_fields",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    schema: Some(0),
                    sample_count: Some(5),
                    sample_count_float: Some(0.0),
                    zero_count: Some(2),
                    zero_count_float: Some(0.0),
                    zero_threshold: Some(0.001),
                    positive_span: vec![dto::BucketSpan {
                        offset: Some(0),
                        length: Some(1),
                    }],
                    positive_delta: vec![3],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        )]);
        let owned = parse(&wire, TS, options()).expect("integer histogram with zero float counts");
        let batch =
            parse_batch(&wire, TS, options()).expect("batch integer histogram with zero float");
        assert_eq!(batch.to_timeseries(), owned);
        let hist = owned[0].histogram.as_ref().expect("native histogram");
        assert_eq!(hist.count, HistogramCount::Int(5));
        assert_eq!(hist.zero_count, HistogramCount::Int(2));
        assert_eq!(hist.positive_deltas, vec![3]);
        assert_eq!(hist.positive_counts, [] as [f64; 0]);
    }

    /// Prometheus' `isFloatHistogram` needs a positive float count or float
    /// buckets; otherwise the float count fields are ignored, whatever their
    /// value, and the histogram is ingested as an integer one.
    #[test]
    fn invalid_float_counts_are_ignored_on_integer_histograms() -> Result<(), ParseError> {
        for (sample_count_float, zero_count_float) in [
            (Some(f64::NAN), None),
            (Some(-5.0), None),
            (None, Some(-1.0)),
            (Some(f64::NAN), Some(f64::NAN)),
            (Some(f64::NEG_INFINITY), Some(-0.5)),
        ] {
            let wire = histogram_family(dto::Histogram {
                schema: Some(0),
                sample_count: Some(3),
                sample_count_float,
                zero_count: Some(1),
                zero_count_float,
                zero_threshold: Some(0.001),
                positive_span: vec![span(0, 1)],
                positive_delta: vec![2],
                ..dto::Histogram::default()
            });
            let owned = parse(&wire, TS, options())?;
            assert_eq!(parse_batch(&wire, TS, options())?.to_timeseries(), owned);
            let hist = owned[0].histogram.as_deref().expect("native histogram");
            assert_eq!(hist.count, HistogramCount::Int(3));
            assert_eq!(hist.zero_count, HistogramCount::Int(1));
            assert_eq!(hist.positive_deltas, [2]);
        }
        Ok(())
    }

    #[test]
    fn summary_and_classic_histogram_enforce_max_labels_including_derived_label() {
        let labels_127: Vec<dto::LabelPair> = (0..MAX_LABELS_PER_SERIES - 1)
            .map(|i| dto::LabelPair {
                name: Some(format!("l{i}")),
                value: Some("v".to_owned()),
            })
            .collect();

        let summary_wire = body(&[family(
            "too_many_summary",
            dto::MetricType::Summary,
            vec![dto::Metric {
                label: labels_127.clone(),
                summary: Some(dto::Summary {
                    sample_count: Some(1),
                    sample_sum: Some(1.0),
                    quantile: vec![dto::Quantile {
                        quantile: Some(0.5),
                        value: Some(1.0),
                    }],
                }),
                ..dto::Metric::default()
            }],
        )]);
        assert!(parse(&summary_wire, TS, options()).is_err());
        assert!(parse_batch(&summary_wire, TS, options()).is_err());

        let hist_wire = body(&[family(
            "too_many_hist",
            dto::MetricType::Histogram,
            vec![dto::Metric {
                label: labels_127,
                histogram: Some(dto::Histogram {
                    sample_count: Some(1),
                    sample_sum: Some(1.0),
                    bucket: vec![dto::Bucket {
                        cumulative_count: Some(1),
                        upper_bound: Some(1.0),
                        ..dto::Bucket::default()
                    }],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        )]);
        assert!(parse(&hist_wire, TS, options()).is_err());
        assert!(parse_batch(&hist_wire, TS, options()).is_err());
    }

    #[test]
    fn native_histogram_rejects_non_finite_zero_threshold_and_float_counts() {
        let invalid_cases = [
            dto::Histogram {
                schema: Some(0),
                zero_threshold: Some(f64::INFINITY),
                ..dto::Histogram::default()
            },
            dto::Histogram {
                schema: Some(0),
                sample_count_float: Some(f64::INFINITY),
                zero_threshold: Some(0.001),
                ..dto::Histogram::default()
            },
            dto::Histogram {
                schema: Some(0),
                sample_count_float: Some(1.0),
                zero_count_float: Some(f64::INFINITY),
                zero_threshold: Some(0.001),
                ..dto::Histogram::default()
            },
            dto::Histogram {
                schema: Some(0),
                sample_count_float: Some(1.0),
                zero_threshold: Some(0.001),
                positive_span: vec![dto::BucketSpan {
                    offset: Some(0),
                    length: Some(1),
                }],
                positive_count: vec![f64::INFINITY],
                ..dto::Histogram::default()
            },
        ];
        for bad in invalid_cases {
            let wire = body(&[family(
                "inf_hist",
                dto::MetricType::Histogram,
                vec![dto::Metric {
                    histogram: Some(bad),
                    ..dto::Metric::default()
                }],
            )]);
            assert!(parse(&wire, TS, options()).is_err());
            assert!(parse_batch(&wire, TS, options()).is_err());
        }

        // Merging two `f64::MAX` buckets when the bucket limit reduces
        // schema 1 -> 0 overflows to +Inf.
        let wire = histogram_family(dto::Histogram {
            schema: Some(1),
            sample_count_float: Some(f64::MAX),
            zero_threshold: Some(0.001),
            positive_span: vec![span(1, 2)],
            positive_count: vec![f64::MAX, f64::MAX],
            ..dto::Histogram::default()
        });
        let limited = Options {
            bucket_limit: 1,
            ..options()
        };
        assert!(parse(&wire, TS, limited).is_err());
        assert!(parse_batch(&wire, TS, limited).is_err());
    }

    fn classic_bucket(upper_bound: f64, count: u64) -> dto::Bucket {
        dto::Bucket {
            cumulative_count: Some(count),
            upper_bound: Some(upper_bound),
            ..dto::Bucket::default()
        }
    }

    /// Prometheus' `getMagicLabel` stops at the first `+Inf` bucket: later
    /// buckets are ignored and no synthetic `+Inf` follows, so there is
    /// never a duplicate `le="+Inf"` series.
    #[test]
    fn classic_buckets_stop_at_the_first_inf_bucket() -> Result<(), ParseError> {
        let classic = Options {
            native_histograms: false,
            ..options()
        };
        for (buckets, expected_le) in [
            (
                vec![
                    classic_bucket(1.0, 1),
                    classic_bucket(f64::INFINITY, 3),
                    classic_bucket(5.0, 4),
                ],
                vec!["1.0", "+Inf"],
            ),
            (
                vec![
                    classic_bucket(f64::INFINITY, 3),
                    classic_bucket(f64::INFINITY, 4),
                ],
                vec!["+Inf"],
            ),
            (vec![classic_bucket(1.0, 1)], vec!["1.0", "+Inf"]),
            (Vec::new(), vec!["+Inf"]),
        ] {
            let wire = histogram_family(dto::Histogram {
                sample_count: Some(9),
                sample_sum: Some(1.0),
                bucket: buckets,
                ..dto::Histogram::default()
            });
            let owned = parse(&wire, TS, classic)?;
            assert_eq!(parse_batch(&wire, TS, classic)?.to_timeseries(), owned);
            let les: Vec<&str> = owned.iter().filter_map(|s| label(s, "le")).collect();
            assert_eq!(les, expected_le);
        }
        // An explicit `+Inf` bucket keeps its own count; only a synthetic
        // one takes the histogram's.
        let wire = histogram_family(dto::Histogram {
            sample_count: Some(9),
            bucket: vec![classic_bucket(f64::INFINITY, 3), classic_bucket(2.0, 4)],
            ..dto::Histogram::default()
        });
        let owned = parse(&wire, TS, classic)?;
        assert_eq!(owned.len(), 3);
        assert_eq!(owned[2].sample.value, 3.0);
        Ok(())
    }

    /// Prometheus uses a float count whenever it is non-zero
    /// (`GetSampleCountFloat() != 0`, `GetCumulativeCountFloat() != 0`),
    /// negative and NaN values included.
    #[test]
    fn classic_float_counts_override_when_non_zero() -> Result<(), ParseError> {
        let classic = Options {
            native_histograms: false,
            ..options()
        };
        let wire = histogram_family(dto::Histogram {
            sample_count: Some(9),
            sample_count_float: Some(-2.0),
            bucket: vec![
                dto::Bucket {
                    cumulative_count: Some(1),
                    cumulative_count_float: Some(f64::NAN),
                    upper_bound: Some(1.0),
                },
                dto::Bucket {
                    cumulative_count: Some(2),
                    cumulative_count_float: Some(-1.5),
                    upper_bound: Some(2.0),
                },
                dto::Bucket {
                    cumulative_count: Some(3),
                    cumulative_count_float: Some(0.0),
                    upper_bound: Some(3.0),
                },
            ],
            ..dto::Histogram::default()
        });
        let owned = parse(&wire, TS, classic)?;
        let batch = parse_batch(&wire, TS, classic)?.to_timeseries();
        for series in [&owned, &batch] {
            let values: Vec<f64> = series.iter().map(|s| s.sample.value).collect();
            // _count, _sum, le=1, le=2, le=3, synthetic +Inf.
            assert_eq!(values.len(), 6);
            assert_eq!(values[0], -2.0);
            assert!(values[2].is_nan());
            assert_eq!(values[3], -1.5);
            assert_eq!(values[4], 3.0);
            assert_eq!(values[5], -2.0);
        }
        Ok(())
    }

    /// Prometheus skips a family without metrics before validating its
    /// name, help or type.
    #[test]
    fn empty_families_are_skipped_before_validation() -> Result<(), ParseError> {
        let empty = |name: &str, kind: i32, help: Option<Vec<u8>>| dto::MetricFamily {
            name: Some(name.to_owned()),
            help,
            r#type: Some(kind),
            metric: Vec::new(),
        };
        let counter = family(
            "ok_total",
            dto::MetricType::Counter,
            vec![dto::Metric {
                counter: Some(dto::Counter { value: Some(1.0) }),
                ..dto::Metric::default()
            }],
        );
        let wire = body(&[
            empty("", 0, None),
            empty("bad name", 0, None),
            empty("unknown_type", 42, None),
            empty("bad_help", 0, Some(vec![0xff, 0xfe])),
            counter,
        ]);
        let owned = parse(&wire, TS, options())?;
        assert_eq!(names(&owned), ["ok_total"]);
        assert_eq!(parse_batch(&wire, TS, options())?.to_timeseries(), owned);
        Ok(())
    }

    /// Prometheus fails the scrape on HELP text that is not valid UTF-8.
    #[test]
    fn invalid_utf8_help_fails_the_scrape() {
        let with_help = |help: Vec<u8>| {
            body(&[dto::MetricFamily {
                help: Some(help),
                ..family(
                    "m_total",
                    dto::MetricType::Counter,
                    vec![dto::Metric {
                        counter: Some(dto::Counter { value: Some(1.0) }),
                        ..dto::Metric::default()
                    }],
                )
            }])
        };
        let valid = with_help("Requests, über alles.".as_bytes().to_vec());
        assert!(parse(&valid, TS, options()).is_ok());
        assert!(parse_batch(&valid, TS, options()).is_ok());
        let invalid = with_help(vec![b'o', b'k', 0xc3]);
        let err = parse(&invalid, TS, options()).expect_err("invalid help");
        assert!(err.to_string().contains("help"), "{err}");
        let err = parse_batch(&invalid, TS, options()).expect_err("invalid help");
        assert!(err.to_string().contains("help"), "{err}");
    }

    /// Only the span/bucket consistency check runs at parse time, as in
    /// Prometheus' parser; everything else waits for
    /// [`finish_native_histograms`], which sees only the series that are
    /// still in the batch.
    #[test]
    fn parse_batch_with_labels_defers_all_but_the_consistency_check() {
        let parse_deferred = |wire: &[u8]| {
            parse_batch_with_labels(
                wire,
                TS,
                options(),
                false,
                &mut StringInterner::default(),
                Vec::new(),
            )
        };
        let inconsistent = histogram_family(dto::Histogram {
            positive_span: vec![span(0, 2)],
            positive_delta: vec![1],
            ..dto::Histogram::default()
        });
        assert!(parse_deferred(&inconsistent).is_err());

        let count_mismatch = histogram_family(dto::Histogram {
            sample_count: Some(7),
            schema: Some(12),
            positive_span: vec![span(0, 1)],
            positive_delta: vec![1],
            ..dto::Histogram::default()
        });
        let mut batch = parse_deferred(&count_mismatch).expect("deferred");
        assert!(finish_native_histograms(&mut batch, 0).is_err());
        // Without the series (as after relabeling drops it), nothing fails.
        batch.series.clear();
        assert!(finish_native_histograms(&mut batch, 0).is_ok());
    }

    #[test]
    fn decode_label_pair_rejects_invalid_utf8_even_when_overwritten() {
        // Field 1 (invalid UTF-8), Field 1 ("k"), Field 2 ("v").
        let invalid_name = [0x0a, 0x01, 0xff, 0x0a, 0x01, b'k', 0x12, 0x01, b'v'];
        assert!(decode_label_pair(&invalid_name).is_err());

        // Field 1 ("k"), Field 2 (invalid UTF-8), Field 2 ("v").
        let invalid_value = [0x0a, 0x01, b'k', 0x12, 0x01, 0xff, 0x12, 0x01, b'v'];
        assert!(decode_label_pair(&invalid_value).is_err());

        // Valid repeated occurrences keep last-value-wins.
        let repeated_valid = [
            0x0a, 0x01, b'a', 0x0a, 0x01, b'k', 0x12, 0x01, b'1', 0x12, 0x01, b'2',
        ];
        assert_eq!(
            decode_label_pair(&repeated_valid).expect("valid"),
            (&b"k"[..], &b"2"[..])
        );
    }

    #[test]
    fn owned_and_batch_match_on_empty_invalid_name_and_malformed_unused_payload() {
        // Empty MetricFamily with invalid UTF-8 name is skipped by both paths.
        let empty_invalid_name = [4, 0x0a, 2, 0xff, 0xfe];
        assert_eq!(
            parse(&empty_invalid_name, TS, options()).expect("owned"),
            []
        );
        assert!(
            parse_batch(&empty_invalid_name, TS, options())
                .expect("batch")
                .is_empty()
        );

        // Counter Metric carrying a malformed unused Gauge field (wrong wire
        // type or truncated nested fixed64) is rejected by both paths.
        for bad in [
            [9, 0x0a, 1, b'm', 0x22, 4, 0x1a, 0x00, 0x10, 0x01].as_slice(),
            [10, 0x0a, 1, b'm', 0x22, 5, 0x1a, 0x00, 0x12, 0x01, 0x09].as_slice(),
        ] {
            assert!(parse(bad, TS, options()).is_err(), "owned accepted {bad:?}");
            assert!(
                parse_batch(bad, TS, options()).is_err(),
                "batch accepted {bad:?}"
            );
        }
    }
}
