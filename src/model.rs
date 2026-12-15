//! Prometheus domain types, naming schemes, and remote-write 1.0 / 2.0 wire
//! views.
//!
//! Includes the internal single-sample [`TimeSeries`] / [`Histogram`] types,
//! prost-derived wire-decode views matching `prompb/remote.proto`,
//! `prompb/types.proto`, and `io.prometheus.write.v2.Request`, and the
//! [`WriteRequest::encode_into`] reference encoder. Metadata and exemplars are
//! intentionally omitted to keep payloads small.

use compact_str::CompactString;

use crate::wire::{
    TAG1_LEN,
    TAG2_LEN,
    TAG4_LEN,
    WIRE_FIXED64,
    WIRE_LEN,
    WIRE_VARINT,
    bytes_field_len,
    packed_field_len,
    put_entry_value,
    put_v1_label,
    put_varint,
    v1_label_len,
    varint_len,
    wire_tag,
    zigzag,
};

/// Reserved label name carrying the metric name.
pub const METRIC_NAME_LABEL: &str = "__name__";

/// Which metric and label names are valid (`metric_name_validation_scheme`).
///
/// `Utf8`, Prometheus 3's default, accepts any non-empty UTF-8 name.
/// `Legacy` restricts metric names to `[a-zA-Z_:][a-zA-Z0-9_:]*` and label
/// names to `[a-zA-Z_][a-zA-Z0-9_]*`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Deserialize)]
pub enum NameValidationScheme {
    #[default]
    #[serde(rename = "utf8")]
    Utf8,
    #[serde(rename = "legacy")]
    Legacy,
}

impl NameValidationScheme {
    #[must_use]
    #[inline]
    pub fn is_valid_label_name(self, name: &str) -> bool {
        match self {
            Self::Utf8 => !name.is_empty(),
            Self::Legacy => crate::parser::is_valid_name(name, false),
        }
    }

    #[must_use]
    #[inline]
    pub fn is_valid_metric_name(self, name: &str) -> bool {
        match self {
            Self::Utf8 => !name.is_empty(),
            Self::Legacy => crate::parser::is_valid_name(name, true),
        }
    }
}

/// How a target should escape names that are not legacy-valid
/// (`metric_name_escaping_scheme`), sent to it in the `Accept` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize)]
pub enum NameEscapingScheme {
    /// Send names unescaped; requires [`NameValidationScheme::Utf8`].
    #[serde(rename = "allow-utf-8")]
    AllowUtf8,
    #[serde(rename = "underscores")]
    Underscores,
    #[serde(rename = "dots")]
    Dots,
    #[serde(rename = "values")]
    Values,
}

impl NameEscapingScheme {
    /// The value of the `escaping` media-type parameter.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowUtf8 => "allow-utf-8",
            Self::Underscores => "underscores",
            Self::Dots => "dots",
            Self::Values => "values",
        }
    }
}

/// Prometheus staleness marker: a NaN with this exact bit pattern tells the
/// receiver "this series ended here" instead of applying query lookback.
/// Must be compared/constructed via bits — `==` on NaN is always false.
pub const STALE_NAN_BITS: u64 = 0x7ff0_0000_0000_0002;

#[must_use]
pub const fn stale_nan() -> f64 {
    f64::from_bits(STALE_NAN_BITS)
}

#[must_use]
pub const fn is_stale_nan(value: f64) -> bool {
    value.to_bits() == STALE_NAN_BITS
}

/// A label pair backed by [`CompactString`]: strings up to 24 bytes live
/// inline (no heap allocation), longer ones on the heap like a `String`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label {
    pub name: CompactString,
    pub value: CompactString,
}

impl Label {
    pub fn new(name: impl Into<CompactString>, value: impl Into<CompactString>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Hand-written `prost::Message` so `TimeSeries`/`WriteRequest` can keep
/// their derives on top of the `CompactString` fields. Wire-compatible with
/// the former `#[prost(string, tag = "1"/"2")]` definition; only the decode
/// path allocates a transient `String`.
impl prost::Message for Label {
    fn encode_raw(&self, buf: &mut impl bytes::BufMut) {
        use prost::encoding::{
            WireType,
            encode_key,
            encode_varint,
        };
        if !self.name.is_empty() {
            encode_key(1, WireType::LengthDelimited, buf);
            encode_varint(self.name.len() as u64, buf);
            buf.put_slice(self.name.as_bytes());
        }
        if !self.value.is_empty() {
            encode_key(2, WireType::LengthDelimited, buf);
            encode_varint(self.value.len() as u64, buf);
            buf.put_slice(self.value.as_bytes());
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: prost::encoding::WireType,
        buf: &mut impl bytes::Buf,
        ctx: prost::encoding::DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        match tag {
            1 | 2 => {
                let mut text = String::new();
                prost::encoding::string::merge(wire_type, &mut text, buf, ctx)?;
                if tag == 1 {
                    self.name = text.into();
                } else {
                    self.value = text.into();
                }
                Ok(())
            }
            _ => prost::encoding::skip_field(wire_type, tag, buf, ctx),
        }
    }

    fn encoded_len(&self) -> usize {
        bytes_field_len(self.name.as_bytes()) + bytes_field_len(self.value.as_bytes())
    }

    fn clear(&mut self) {
        self.name.clear();
        self.value.clear();
    }
}

#[derive(Clone, Copy, PartialEq, prost::Message)]
pub struct Sample {
    #[prost(double, tag = "1")]
    pub value: f64,
    /// Milliseconds since Unix epoch.
    #[prost(int64, tag = "2")]
    pub timestamp: i64,
}

/// One series carrying one sample — the owned representation of a scraped
/// series (production hot paths use the flat arena-backed
/// [`crate::batch::SeriesBatch`]).
///
/// Every series in this agent holds exactly one sample by construction, so the
/// wire protocols' `repeated samples` is written as a repeated-of-one by the
/// hand-rolled encoders.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TimeSeries {
    /// Must be sorted by label name and contain no duplicates when sent.
    pub labels: Vec<Label>,
    pub sample: Sample,
    /// Series identity hash over the final sorted label set, used for
    /// `scrape_series_added` and optional staleness tracking. Zero for
    /// synthetic series (report series, staleness markers); never on the wire.
    pub identity_hash: u64,
    /// A native histogram sample. When set, the series carries this
    /// histogram *instead of* `sample.value`; `sample.timestamp` still holds
    /// its timestamp, so timestamp-based logic (staleness tracking) treats
    /// both kinds alike. Boxed: histograms are rare next to float samples
    /// and this keeps the float path's series 8 bytes wider, not ~250.
    pub histogram: Option<Box<Histogram>>,
}

/// A native histogram count: integer histograms carry integer counts, float
/// histograms float ones. A `oneof` on the wire — receivers tell the two
/// kinds apart by which variant is set, so it is written even when zero.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HistogramCount {
    Int(u64),
    Float(f64),
}

impl Default for HistogramCount {
    fn default() -> Self {
        Self::Int(0)
    }
}

/// A run of `length` consecutive populated buckets, starting `offset`
/// buckets after the end of the previous span (the first span's offset is
/// the absolute index of its first bucket).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BucketSpan {
    pub offset: i32,
    pub length: u32,
}

/// Counter-reset hint of a native histogram (`prompb.Histogram.ResetHint`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ResetHint {
    /// Receiver must detect counter resets itself (scraped counters).
    #[default]
    Unknown = 0,
    Yes = 1,
    No = 2,
    /// Gauge histogram: no counter semantics at all.
    Gauge = 3,
}

/// A native (sparse, exponential-bucket) histogram, in the shape of
/// `prompb.Histogram` — identical in remote-write 1.0 and 2.0.
///
/// Integer histograms ([`HistogramCount::Int`]) store their buckets as
/// `*_deltas` (each the difference to the previous bucket's count), float
/// histograms as absolute `*_counts`; the other list stays empty.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Histogram {
    pub count: HistogramCount,
    pub sum: f64,
    /// Bucket resolution: bucket boundaries grow by `2^(2^-schema)`.
    pub schema: i32,
    pub zero_threshold: f64,
    pub zero_count: HistogramCount,
    pub negative_spans: Vec<BucketSpan>,
    pub negative_deltas: Vec<i64>,
    pub negative_counts: Vec<f64>,
    pub positive_spans: Vec<BucketSpan>,
    pub positive_deltas: Vec<i64>,
    pub positive_counts: Vec<f64>,
    pub reset_hint: ResetHint,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct WriteRequest {
    pub timeseries: Vec<TimeSeries>,
}

/// Remote-write 2.0 request (`io.prometheus.write.v2.Request`).
///
/// Every label name and value is written once into `symbols`; series
/// reference them by index — the protocol-level fix for per-series label
/// duplication (measured 40-60% smaller payloads upstream). `symbols[0]`
/// MUST be the empty string per spec. Exemplars and metadata are
/// intentionally omitted (we forward samples and histograms only).
///
/// Production encoding is hand-rolled (`SeriesBatch::encode_v2_into` /
/// `encode_v2_segments`); this prost view pins that wire format and decodes it
/// in tests.
#[derive(Clone, PartialEq, prost::Message)]
pub struct WriteRequestV2 {
    #[prost(string, repeated, tag = "4")]
    pub symbols: Vec<String>,
    #[prost(message, repeated, tag = "5")]
    pub timeseries: Vec<TimeSeriesV2>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TimeSeriesV2 {
    /// Pairs of symbol indices: even positions are label names, odd
    /// positions the corresponding values.
    #[prost(uint32, repeated, tag = "1")]
    pub labels_refs: Vec<u32>,
    #[prost(message, repeated, tag = "2")]
    pub samples: Vec<Sample>,
    #[prost(message, repeated, tag = "3")]
    pub histograms: Vec<WireHistogram>,
}

/// Prost-derived view of `prompb.Histogram` (wire-identical in remote-write
/// 1.0 and 2.0). Production encoding goes through [`Histogram`] and the
/// hand-rolled encoder; this type pins that wire format and lets tests and
/// receivers decode it.
#[derive(Clone, PartialEq, prost::Message)]
pub struct WireHistogram {
    #[prost(oneof = "WireCount", tags = "1, 2")]
    pub count: Option<WireCount>,
    #[prost(double, tag = "3")]
    pub sum: f64,
    #[prost(sint32, tag = "4")]
    pub schema: i32,
    #[prost(double, tag = "5")]
    pub zero_threshold: f64,
    #[prost(oneof = "WireZeroCount", tags = "6, 7")]
    pub zero_count: Option<WireZeroCount>,
    #[prost(message, repeated, tag = "8")]
    pub negative_spans: Vec<WireBucketSpan>,
    #[prost(sint64, repeated, tag = "9")]
    pub negative_deltas: Vec<i64>,
    #[prost(double, repeated, tag = "10")]
    pub negative_counts: Vec<f64>,
    #[prost(message, repeated, tag = "11")]
    pub positive_spans: Vec<WireBucketSpan>,
    #[prost(sint64, repeated, tag = "12")]
    pub positive_deltas: Vec<i64>,
    #[prost(double, repeated, tag = "13")]
    pub positive_counts: Vec<f64>,
    /// [`ResetHint`] discriminant.
    #[prost(int32, tag = "14")]
    pub reset_hint: i32,
    #[prost(int64, tag = "15")]
    pub timestamp: i64,
}

#[derive(Clone, Copy, PartialEq, prost::Oneof)]
pub enum WireCount {
    #[prost(uint64, tag = "1")]
    CountInt(u64),
    #[prost(double, tag = "2")]
    CountFloat(f64),
}

#[derive(Clone, Copy, PartialEq, prost::Oneof)]
pub enum WireZeroCount {
    #[prost(uint64, tag = "6")]
    ZeroCountInt(u64),
    #[prost(double, tag = "7")]
    ZeroCountFloat(f64),
}

#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct WireBucketSpan {
    #[prost(sint32, tag = "1")]
    pub offset: i32,
    #[prost(uint32, tag = "2")]
    pub length: u32,
}

impl WireHistogram {
    /// The wire view of `histogram` sampled at `timestamp`.
    #[must_use]
    pub fn from_histogram(histogram: &Histogram, timestamp: i64) -> Self {
        let spans = |spans: &[BucketSpan]| {
            spans
                .iter()
                .map(|span| WireBucketSpan {
                    offset: span.offset,
                    length: span.length,
                })
                .collect()
        };
        Self {
            count: Some(match histogram.count {
                HistogramCount::Int(count) => WireCount::CountInt(count),
                HistogramCount::Float(count) => WireCount::CountFloat(count),
            }),
            sum: histogram.sum,
            schema: histogram.schema,
            zero_threshold: histogram.zero_threshold,
            zero_count: Some(match histogram.zero_count {
                HistogramCount::Int(count) => WireZeroCount::ZeroCountInt(count),
                HistogramCount::Float(count) => WireZeroCount::ZeroCountFloat(count),
            }),
            negative_spans: spans(&histogram.negative_spans),
            negative_deltas: histogram.negative_deltas.clone(),
            negative_counts: histogram.negative_counts.clone(),
            positive_spans: spans(&histogram.positive_spans),
            positive_deltas: histogram.positive_deltas.clone(),
            positive_counts: histogram.positive_counts.clone(),
            reset_hint: histogram.reset_hint as i32,
            timestamp,
        }
    }
}

/// Sort labels by name as required by the remote-write spec.
pub fn sort_labels(labels: &mut [Label]) {
    labels.sort_unstable_by(|a, b| a.name.cmp(&b.name));
}

// --- hand-rolled remote-write 1.0 encoder ---
//
// The derived `prost::Message::encode` computes every nested message length
// twice: once inside the parent's `encoded_len` and again when writing the
// length delimiter. On this three-level schema that doubles the tree walk;
// the encoder below computes each length once, bottom-up, and is
// byte-identical to the derived implementation (verified by test).

const TAG_SPAN_OFFSET: u8 = wire_tag(1, WIRE_VARINT);
const TAG_SPAN_LENGTH: u8 = wire_tag(2, WIRE_VARINT);

const TAG_HIST_COUNT_INT: u8 = wire_tag(1, WIRE_VARINT);
const TAG_HIST_COUNT_FLOAT: u8 = wire_tag(2, WIRE_FIXED64);
const TAG_HIST_SUM: u8 = wire_tag(3, WIRE_FIXED64);
const TAG_HIST_SCHEMA: u8 = wire_tag(4, WIRE_VARINT);
const TAG_HIST_ZERO_THRESHOLD: u8 = wire_tag(5, WIRE_FIXED64);
const TAG_HIST_ZERO_COUNT_INT: u8 = wire_tag(6, WIRE_VARINT);
const TAG_HIST_ZERO_COUNT_FLOAT: u8 = wire_tag(7, WIRE_FIXED64);
const TAG_HIST_NEG_SPANS: u8 = wire_tag(8, WIRE_LEN);
const TAG_HIST_NEG_DELTAS: u8 = wire_tag(9, WIRE_LEN);
const TAG_HIST_NEG_COUNTS: u8 = wire_tag(10, WIRE_LEN);
const TAG_HIST_POS_SPANS: u8 = wire_tag(11, WIRE_LEN);
const TAG_HIST_POS_DELTAS: u8 = wire_tag(12, WIRE_LEN);
const TAG_HIST_POS_COUNTS: u8 = wire_tag(13, WIRE_LEN);
const TAG_HIST_RESET_HINT: u8 = wire_tag(14, WIRE_VARINT);
const TAG_HIST_TIMESTAMP: u8 = wire_tag(15, WIRE_VARINT);

impl Sample {
    pub(crate) fn wire_len(self) -> usize {
        let mut len = 0;
        if self.value != 0.0 {
            len += 9;
        }
        if self.timestamp != 0 {
            len += 1 + varint_len(self.timestamp.cast_unsigned());
        }
        len
    }
}

impl HistogramCount {
    /// The oneof is written whichever variant is set, zero included.
    fn wire_len(self) -> usize {
        match self {
            Self::Int(count) => 1 + varint_len(count),
            Self::Float(_) => 9,
        }
    }

    /// `int_tag`/`float_tag` are the full key bytes of the two variants.
    fn put(self, int_tag: u8, float_tag: u8, buf: &mut Vec<u8>) {
        match self {
            Self::Int(count) => {
                buf.push(int_tag);
                put_varint(count, buf);
            }
            Self::Float(count) => {
                buf.push(float_tag);
                buf.extend_from_slice(&count.to_le_bytes());
            }
        }
    }
}

impl BucketSpan {
    fn wire_len(self) -> usize {
        let mut len = 0;
        if self.offset != 0 {
            len += 1 + varint_len(zigzag(i64::from(self.offset)));
        }
        if self.length != 0 {
            len += 1 + varint_len(u64::from(self.length));
        }
        len
    }

    fn put_fields(self, buf: &mut Vec<u8>) {
        if self.offset != 0 {
            buf.push(TAG_SPAN_OFFSET);
            put_varint(zigzag(i64::from(self.offset)), buf);
        }
        if self.length != 0 {
            buf.push(TAG_SPAN_LENGTH);
            put_varint(u64::from(self.length), buf);
        }
    }
}

fn spans_len(spans: &[BucketSpan]) -> usize {
    spans
        .iter()
        .map(|span| {
            let len = span.wire_len();
            1 + varint_len(len as u64) + len
        })
        .sum()
}

fn put_spans(tag: u8, spans: &[BucketSpan], buf: &mut Vec<u8>) {
    for span in spans {
        buf.push(tag);
        put_varint(span.wire_len() as u64, buf);
        span.put_fields(buf);
    }
}

fn deltas_payload_len(deltas: &[i64]) -> usize {
    deltas.iter().map(|&delta| varint_len(zigzag(delta))).sum()
}

fn put_deltas(tag: u8, deltas: &[i64], buf: &mut Vec<u8>) {
    if deltas.is_empty() {
        return;
    }
    buf.push(tag);
    put_varint(deltas_payload_len(deltas) as u64, buf);
    for &delta in deltas {
        put_varint(zigzag(delta), buf);
    }
}

fn put_counts(tag: u8, counts: &[f64], buf: &mut Vec<u8>) {
    if counts.is_empty() {
        return;
    }
    buf.push(tag);
    put_varint(counts.len() as u64 * 8, buf);
    for count in counts {
        buf.extend_from_slice(&count.to_le_bytes());
    }
}

impl Histogram {
    /// Encoded size of the `prompb.Histogram` message body carrying
    /// `timestamp` (field 15). Proto3 skips default scalars and empty
    /// packed fields; the two count oneofs are always present.
    pub(crate) fn wire_len(&self, timestamp: i64) -> usize {
        let mut len = self.count.wire_len() + self.zero_count.wire_len();
        if self.sum != 0.0 {
            len += 9;
        }
        if self.schema != 0 {
            len += 1 + varint_len(zigzag(i64::from(self.schema)));
        }
        if self.zero_threshold != 0.0 {
            len += 9;
        }
        len += spans_len(&self.negative_spans) + spans_len(&self.positive_spans);
        len += packed_field_len(deltas_payload_len(&self.negative_deltas))
            + packed_field_len(deltas_payload_len(&self.positive_deltas));
        len += packed_field_len(self.negative_counts.len() * 8)
            + packed_field_len(self.positive_counts.len() * 8);
        if self.reset_hint != ResetHint::Unknown {
            len += 2;
        }
        if timestamp != 0 {
            len += 1 + varint_len(timestamp.cast_unsigned());
        }
        len
    }

    /// Write the message body (without its header), fields in tag order —
    /// shared by the v1 and v2 encoders, whose `Histogram` messages are
    /// wire-identical.
    pub(crate) fn put_fields(&self, timestamp: i64, buf: &mut Vec<u8>) {
        self.count
            .put(TAG_HIST_COUNT_INT, TAG_HIST_COUNT_FLOAT, buf);
        if self.sum != 0.0 {
            buf.push(TAG_HIST_SUM);
            buf.extend_from_slice(&self.sum.to_le_bytes());
        }
        if self.schema != 0 {
            buf.push(TAG_HIST_SCHEMA);
            put_varint(zigzag(i64::from(self.schema)), buf);
        }
        if self.zero_threshold != 0.0 {
            buf.push(TAG_HIST_ZERO_THRESHOLD);
            buf.extend_from_slice(&self.zero_threshold.to_le_bytes());
        }
        self.zero_count
            .put(TAG_HIST_ZERO_COUNT_INT, TAG_HIST_ZERO_COUNT_FLOAT, buf);
        put_spans(TAG_HIST_NEG_SPANS, &self.negative_spans, buf);
        put_deltas(TAG_HIST_NEG_DELTAS, &self.negative_deltas, buf);
        put_counts(TAG_HIST_NEG_COUNTS, &self.negative_counts, buf);
        put_spans(TAG_HIST_POS_SPANS, &self.positive_spans, buf);
        put_deltas(TAG_HIST_POS_DELTAS, &self.positive_deltas, buf);
        put_counts(TAG_HIST_POS_COUNTS, &self.positive_counts, buf);
        if self.reset_hint != ResetHint::Unknown {
            buf.push(TAG_HIST_RESET_HINT);
            buf.push(self.reset_hint as u8);
        }
        if timestamp != 0 {
            buf.push(TAG_HIST_TIMESTAMP);
            put_varint(timestamp.cast_unsigned(), buf);
        }
    }
}

impl TimeSeries {
    /// Encoded size of the series' one value message: its `Sample`, or its
    /// `Histogram` when it carries one.
    #[inline]
    pub(crate) fn value_wire_len(&self) -> usize {
        match &self.histogram {
            Some(histogram) => histogram.wire_len(self.sample.timestamp),
            None => self.sample.wire_len(),
        }
    }

    /// Write the series' one value as a repeated field of one: tag
    /// `sample_tag` for a float sample, `histogram_tag` for a histogram.
    /// `value_len` must equal [`Self::value_wire_len`].
    #[inline]
    pub(crate) fn put_value(
        &self,
        sample_tag: u8,
        histogram_tag: u8,
        value_len: usize,
        buf: &mut Vec<u8>,
    ) {
        put_entry_value(
            self.sample,
            self.histogram.as_deref(),
            sample_tag,
            histogram_tag,
            value_len,
            buf,
        );
    }
}

impl WriteRequest {
    /// Encode into `buf` (appending) in a single pass.
    ///
    /// Produces exactly the bytes prost's derive would emit for the
    /// equivalent `prompb` message (each series' single sample or histogram
    /// as a repeated field of one).
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        // Rough pre-size when the caller passed an empty buffer so large
        // batches do not grow repeatedly.
        if buf.capacity() == 0 && !self.timeseries.is_empty() {
            buf.reserve(self.timeseries.len().saturating_mul(160));
        }
        // Cache per-label wire lengths on the stack for the common <=16-label
        // series so each label's size is computed once instead of twice.
        let mut label_lens = [0usize; 16];
        for series in &self.timeseries {
            let value_len = series.value_wire_len();
            let mut series_len = 1 + varint_len(value_len as u64) + value_len;
            if series.labels.len() <= label_lens.len() {
                for (slot, label) in label_lens.iter_mut().zip(&series.labels) {
                    let len = v1_label_len(label.name.as_bytes(), label.value.as_bytes());
                    *slot = len;
                    series_len += 1 + varint_len(len as u64) + len;
                }
                buf.reserve(1 + varint_len(series_len as u64) + series_len);
                buf.push(TAG1_LEN);
                put_varint(series_len as u64, buf);
                for (label, &len) in series.labels.iter().zip(&label_lens) {
                    put_v1_label(label.name.as_bytes(), label.value.as_bytes(), len, buf);
                }
            } else {
                for label in &series.labels {
                    let len = v1_label_len(label.name.as_bytes(), label.value.as_bytes());
                    series_len += 1 + varint_len(len as u64) + len;
                }
                buf.reserve(1 + varint_len(series_len as u64) + series_len);
                buf.push(TAG1_LEN);
                put_varint(series_len as u64, buf);
                for label in &series.labels {
                    let len = v1_label_len(label.name.as_bytes(), label.value.as_bytes());
                    put_v1_label(label.name.as_bytes(), label.value.as_bytes(), len, buf);
                }
            }
            series.put_value(TAG2_LEN, TAG4_LEN, value_len, buf);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use prost::Message as _;

    use super::*;

    /// Prost-derived shadow of the `prompb` wire format, used to pin the
    /// hand-rolled encoders now that the internal [`TimeSeries`] is not a
    /// prost message. Also used by the remote-write round-trip test.
    #[derive(Clone, PartialEq, prost::Message)]
    pub(crate) struct PbTimeSeries {
        #[prost(message, repeated, tag = "1")]
        pub(crate) labels: Vec<Label>,
        #[prost(message, repeated, tag = "2")]
        pub(crate) samples: Vec<Sample>,
        #[prost(message, repeated, tag = "4")]
        pub(crate) histograms: Vec<WireHistogram>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub(crate) struct PbWriteRequest {
        #[prost(message, repeated, tag = "1")]
        pub(crate) timeseries: Vec<PbTimeSeries>,
    }

    /// The wire view of an internal series: its single sample (or
    /// histogram) becomes a repeated field of one.
    fn shadow(request: &WriteRequest) -> PbWriteRequest {
        PbWriteRequest {
            timeseries: request
                .timeseries
                .iter()
                .map(|series| match &series.histogram {
                    Some(histogram) => PbTimeSeries {
                        labels: series.labels.clone(),
                        samples: Vec::new(),
                        histograms: vec![WireHistogram::from_histogram(
                            histogram,
                            series.sample.timestamp,
                        )],
                    },
                    None => PbTimeSeries {
                        labels: series.labels.clone(),
                        samples: vec![series.sample],
                        histograms: Vec::new(),
                    },
                })
                .collect(),
        }
    }

    /// The hand-rolled encoder must be byte-identical to the prost derive
    /// across the edge cases prost handles specially: default (skipped)
    /// fields, -0.0, negative and huge varints, empty messages, multi-byte
    /// length delimiters and non-ASCII strings.
    #[test]
    fn encode_into_matches_prost_derive() {
        let request = WriteRequest {
            timeseries: vec![
                TimeSeries {
                    labels: vec![
                        Label::new(METRIC_NAME_LABEL, "http_requests_total"),
                        Label::new("code", "200"),
                        Label::new("empty_value", ""),
                        Label::new("", "empty_name"),
                        Label::new("unicode", "héllo→世界"),
                        Label::new("long", "x".repeat(300)),
                    ],
                    sample: Sample {
                        value: 1027.0,
                        timestamp: 1_395_066_363_000,
                    },
                    identity_hash: 0,
                    histogram: None,
                },
                TimeSeries {
                    labels: Vec::new(),
                    sample: Sample {
                        value: 0.0,
                        timestamp: 0,
                    },
                    identity_hash: 0,
                    histogram: None,
                },
                TimeSeries {
                    labels: vec![Label::new("edge", "cases")],
                    sample: Sample {
                        value: -0.0,
                        timestamp: -1,
                    },
                    identity_hash: 0,
                    histogram: None,
                },
                TimeSeries {
                    labels: vec![Label::new("edge", "stale")],
                    sample: Sample {
                        value: stale_nan(),
                        timestamp: i64::MAX,
                    },
                    identity_hash: 0,
                    histogram: None,
                },
                TimeSeries {
                    labels: vec![Label::new("edge", "min")],
                    sample: Sample {
                        value: f64::MIN_POSITIVE,
                        timestamp: i64::MIN,
                    },
                    identity_hash: 0,
                    histogram: None,
                },
            ],
        };
        let mut buf = Vec::new();
        request.encode_into(&mut buf);
        assert_eq!(buf, shadow(&request).encode_to_vec());

        // The stale-NaN bit pattern survives a decode round-trip.
        let decoded = PbWriteRequest::decode(buf.as_slice()).expect("decode");
        assert!(is_stale_nan(decoded.timeseries[3].samples[0].value));
    }

    /// Native histograms covering what prost treats specially: the count
    /// oneofs at zero (must still be written), negative schemas and
    /// offsets (zigzag), zero-offset spans, empty and float bucket lists,
    /// and the reset-hint/timestamp defaults.
    pub(crate) fn sample_histograms() -> Vec<Histogram> {
        vec![
            Histogram::default(),
            Histogram {
                count: HistogramCount::Int(12),
                sum: 18.4,
                schema: 3,
                zero_threshold: 1e-128,
                zero_count: HistogramCount::Int(2),
                negative_spans: vec![BucketSpan {
                    offset: -2,
                    length: 2,
                }],
                negative_deltas: vec![1, -1],
                positive_spans: vec![
                    BucketSpan {
                        offset: 0,
                        length: 2,
                    },
                    BucketSpan {
                        offset: 1,
                        length: 0,
                    },
                    BucketSpan {
                        offset: 300,
                        length: 1,
                    },
                ],
                positive_deltas: vec![2, 1, -3],
                ..Histogram::default()
            },
            Histogram {
                count: HistogramCount::Float(0.0),
                sum: -0.0,
                schema: -4,
                zero_count: HistogramCount::Float(0.5),
                positive_spans: vec![BucketSpan {
                    offset: i32::MIN,
                    length: u32::MAX,
                }],
                positive_counts: vec![0.25, f64::INFINITY, 0.0],
                negative_counts: vec![f64::MIN_POSITIVE],
                reset_hint: ResetHint::Gauge,
                ..Histogram::default()
            },
        ]
    }

    #[test]
    fn histogram_encoding_matches_prost_derive() {
        let mut timeseries = Vec::new();
        for (i, histogram) in sample_histograms().into_iter().enumerate() {
            for timestamp in [0, -1, 1_700_000_000_000] {
                timeseries.push(TimeSeries {
                    labels: vec![Label::new(METRIC_NAME_LABEL, format!("h{i}"))],
                    sample: Sample {
                        value: 0.0,
                        timestamp,
                    },
                    identity_hash: 0,
                    histogram: Some(Box::new(histogram.clone())),
                });
            }
        }
        let request = WriteRequest { timeseries };
        let mut buf = Vec::new();
        request.encode_into(&mut buf);
        assert_eq!(buf, shadow(&request).encode_to_vec());

        // A float histogram whose counts are all zero still decodes as a
        // float histogram: the oneof is present.
        let decoded = PbWriteRequest::decode(buf.as_slice()).expect("decode");
        let float = &decoded.timeseries[6].histograms[0];
        assert_eq!(float.count, Some(WireCount::CountFloat(0.0)));
        assert_eq!(decoded.timeseries[6].samples, Vec::<Sample>::new());
    }

    /// Guard against accidental growth of `Label` (two `CompactString`s = 48
    /// B).
    #[test]
    fn label_stays_48_bytes() {
        assert_eq!(std::mem::size_of::<Label>(), 48);
    }

    #[test]
    fn varint_len_matches_encoding() {
        for value in [
            0u64,
            1,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            put_varint(value, &mut buf);
            assert_eq!(varint_len(value), buf.len(), "value {value:#x}");
        }
    }
}
