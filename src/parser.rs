//! Parser for the Prometheus text exposition formats (0.0.4 and 1.0.0) and
//! `OpenMetrics` 1.0 text ([`TextFormat`]).
//!
//! The two share their syntax; `OpenMetrics` differs in what the parser has
//! to know: timestamps are seconds rather than milliseconds, exemplars may
//! follow them (checked like Prometheus checks them, then dropped), labels
//! must be separated by commas, and the
//! body must end with `# EOF`. The Prometheus format follows upstream's
//! `PromParser`: an optional comma between labels, integer-millisecond
//! timestamps, and `# HELP` / `# TYPE` lines that must be well formed.
//!
//! The parser is single-pass and operates directly on the input bytes. The
//! production batch path interns names and values directly into a flat
//! [`StringArena`][crate::batch::StringArena], while the owned path stores
//! short strings inline via [`CompactString`]. Label values without backslash
//! escapes take a zero-copy slice fast path; only values containing `\` are
//! unescaped.
//!
//! Reference: <https://prometheus.io/docs/instrumenting/exposition_formats/>

use std::collections::{
    HashMap,
    HashSet,
};

use compact_str::CompactString;

use crate::{
    batch::{
        LabelRef,
        SeriesBatch,
        StringInterner,
    },
    hash::bytes_eq,
    model::{
        Label,
        METRIC_NAME_LABEL,
        Sample,
        TimeSeries,
    },
    openmetrics_float,
};

/// Hard cap on the labels of a single series, `__name__` included.
///
/// No legitimate exposition line comes close; the cap keeps a hostile target
/// from making one line cost arbitrarily much time and memory.
pub(crate) const MAX_LABELS_PER_SERIES: usize = 128;

/// Label count up to which duplicate names are detected with a linear scan
/// over the labels parsed so far.
///
/// Real series sit far below this, so the common path never builds a set.
/// Past it the scan would turn quadratic, so the names move into one.
pub(crate) const DUPLICATE_SCAN_LINEAR_LIMIT: usize = 32;

/// Error produced when a scrape body cannot be parsed.
///
/// Carries the 1-based line number of the offending line and a human-readable
/// message. The whole scrape fails on any malformed line, matching Prometheus
/// behaviour.
#[derive(Debug, thiserror::Error)]
#[error("line {line}: {message}")]
pub struct ParseError {
    line: usize,
    message: String,
}

impl ParseError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }

    /// The 1-based line number the error occurred on.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    /// The human-readable error message (without the line prefix).
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Parse a scrape body into remote-write-ready series, one [`TimeSeries`] per
/// sample line (each holding a single sample).
///
/// `default_timestamp_ms` is the scrape start time; it is used when a line has
/// no explicit timestamp, or for every sample when `honor_timestamps` is
/// `false`.
///
/// Labels in the output are ordered with `__name__` first, then the remaining
/// labels in order of appearance. They are intentionally left unsorted; the
/// scrape pipeline sorts later, after adding job/instance labels.
pub fn parse(
    body: &str,
    default_timestamp_ms: i64,
    honor_timestamps: bool,
) -> Result<Vec<TimeSeries>, ParseError> {
    parse_with_options(
        body,
        default_timestamp_ms,
        honor_timestamps,
        true,
        TextFormat::Prometheus,
    )
}

/// Like [`parse`], for an `OpenMetrics` 1.0 text body.
pub fn parse_openmetrics(
    body: &str,
    default_timestamp_ms: i64,
    honor_timestamps: bool,
) -> Result<Vec<TimeSeries>, ParseError> {
    parse_with_options(
        body,
        default_timestamp_ms,
        honor_timestamps,
        true,
        TextFormat::OpenMetrics,
    )
}

/// The text of a scrape body, validated instead of converted lossily so that no
/// copy of the body is made and broken label values fail the scrape.
///
/// As in Prometheus, a plain comment in the Prometheus format may hold any
/// bytes; only such a body is copied, with those comments replaced. The error
/// is the one for the whole body.
#[doc(hidden)]
pub fn body_text(
    body: &[u8],
    format: TextFormat,
) -> Result<std::borrow::Cow<'_, str>, std::str::Utf8Error> {
    match std::str::from_utf8(body) {
        Ok(text) => Ok(std::borrow::Cow::Borrowed(text)),
        Err(_) if format == TextFormat::Prometheus && comments_only_invalid(body) => {
            Ok(String::from_utf8_lossy(body))
        }
        Err(err) => Err(err),
    }
}

/// Whether every line of `body` that is not UTF-8 is a plain comment.
#[cold]
fn comments_only_invalid(body: &[u8]) -> bool {
    body.split(|&b| b == b'\n').all(|line| {
        std::str::from_utf8(line).is_ok()
            || line.strip_prefix(b"#").is_some_and(|comment| {
                let word = comment.trim_ascii_start();
                !word.starts_with(b"HELP") && !word.starts_with(b"TYPE")
            })
    })
}

/// The end of the sample that starts at `start`, if it is not `line_end`: the
/// first newline outside a quoted string. Prometheus accepts unescaped
/// newlines inside quoted label values and names, so a line that fails to
/// parse may continue after its newline.
///
/// Only called for such lines, and each call is linear, so finding the end
/// costs nothing for other bodies.
#[cold]
fn multiline_end(bytes: &[u8], start: usize, line_end: usize) -> Option<usize> {
    let mut quoted = false;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => quoted = !quoted,
            // An escaped newline is not a valid escape.
            b'\\' if quoted => {
                i += 1;
                if bytes.get(i) == Some(&b'\n') {
                    return None;
                }
            }
            b'\n' if !quoted => break,
            _ => {}
        }
        i += 1;
    }
    (!quoted && i > line_end).then_some(i.min(bytes.len()))
}

/// The new line end for parsing the sample at `line_start` again as one that
/// continues past `line_end`, or `err`, the error for the line alone. Never
/// returns `line_end` itself, so the retries end.
#[cold]
fn continue_line(
    bytes: &[u8],
    line_start: usize,
    line_end: usize,
    line_no: &mut usize,
    err: ParseError,
) -> Result<usize, ParseError> {
    let sample_end = multiline_end(bytes, line_start, line_end).ok_or(err)?;
    *line_no += memchr::memchr_iter(b'\n', &bytes[line_end..sample_end]).count();
    Ok(sample_end)
}

/// `line_end` without the `\r` of a CRLF line ending.
#[inline]
fn trim_carriage_return(bytes: &[u8], line_start: usize, line_end: usize) -> usize {
    if line_end > line_start && bytes[line_end - 1] == b'\r' {
        line_end - 1
    } else {
        line_end
    }
}

/// Which text exposition format a body is in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TextFormat {
    /// The Prometheus text format, 0.0.4 or 1.0.0: timestamps in
    /// milliseconds.
    #[default]
    Prometheus,
    /// `OpenMetrics` 1.0 (and 0.0.1): timestamps in seconds, possibly
    /// fractional, and a mandatory `# EOF` as the last line.
    OpenMetrics,
}

/// How a line's timestamp is read.
#[derive(Clone, Copy)]
struct Timestamps {
    /// Use an exposed timestamp; otherwise it is only validated.
    honor: bool,
    /// `OpenMetrics`: a timestamp counts seconds, a `#` may start an exemplar
    /// after it, and labels must be separated by commas. In the Prometheus
    /// format a timestamp is a run of digits (milliseconds), nothing may
    /// follow it, and the comma between labels is optional.
    openmetrics: bool,
}

impl Timestamps {
    fn new(honor: bool, format: TextFormat) -> Self {
        Self {
            honor,
            openmetrics: format == TextFormat::OpenMetrics,
        }
    }
}

/// The `OpenMetrics` terminator line.
const OPENMETRICS_EOF: &[u8] = b"# EOF";

/// `OpenMetrics` only: `line` (a comment line) is the `# EOF` terminator.
/// Errors if anything follows it in the body.
#[cold]
fn is_openmetrics_eof(
    line: &[u8],
    next_line_start: usize,
    body_len: usize,
    line_no: usize,
) -> Result<bool, ParseError> {
    if line != OPENMETRICS_EOF {
        return Ok(false);
    }
    if next_line_start < body_len {
        return Err(ParseError::new(line_no, "unexpected data after # EOF"));
    }
    Ok(true)
}

/// `OpenMetrics` only: a non-empty body must have ended with `# EOF`.
/// (An empty body is an empty scrape, as in Prometheus.)
fn check_openmetrics_end(
    format: TextFormat,
    seen_eof: bool,
    body_len: usize,
    line_no: usize,
) -> Result<(), ParseError> {
    if format == TextFormat::OpenMetrics && !seen_eof && body_len > 0 {
        return Err(ParseError::new(line_no, "data does not end with # EOF"));
    }
    Ok(())
}

/// The label whose values a sample line has re-spelled in canonical float
/// form ([`openmetrics_float::normalize`]), per the last `# TYPE` line:
/// classic histograms' `le` and summaries' `quantile`, as upstream's
/// `normalizeFloatsInLabelValues` does.
///
/// Like upstream, this follows the last `# TYPE` line whatever family it
/// named, and a `gaugehistogram` normalizes nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FloatLabel {
    #[default]
    None,
    Le,
    Quantile,
}

impl FloatLabel {
    fn name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Le => Some("le"),
            Self::Quantile => Some("quantile"),
        }
    }

    /// `Some` for a `# TYPE <name> <type>` line, with what its type
    /// normalizes. Other comments, and `TYPE` lines too malformed to name a
    /// type, are `None`. As in upstream's lexer, the line may be indented,
    /// and `#` and `TYPE` must be followed by whitespace.
    fn from_comment(line: &[u8]) -> Option<Self> {
        let line = &line[line.iter().take_while(|&&b| is_space(b)).count()..];
        let rest = skip_required_space(line.strip_prefix(b"#")?)?;
        let rest = skip_required_space(rest.strip_prefix(b"TYPE")?)?;
        let rest = skip_required_space(skip_type_name(rest)?)?;
        let kind = rest.trim_ascii_end();
        if kind.is_empty() {
            return None;
        }
        Some(match kind {
            b"histogram" => Self::Le,
            b"summary" => Self::Quantile,
            _ => Self::None,
        })
    }

    /// Owned path: re-spell this line's matching label value, remembering
    /// each spelling seen in `cache` (a histogram's bucket bounds repeat on
    /// every series).
    fn normalize(
        self,
        labels: &mut [Label],
        cache: &mut HashMap<CompactString, Option<CompactString>>,
    ) {
        let Some(name) = self.name() else {
            return;
        };
        // Label names are unique within a line, so there is at most one.
        let Some(label) = labels.iter_mut().find(|label| label.name == name) else {
            return;
        };
        let canonical = if let Some(canonical) = cache.get(&label.value) {
            canonical.clone()
        } else {
            let canonical = openmetrics_float::normalize(&label.value);
            cache.insert(label.value.clone(), canonical.clone());
            canonical
        };
        if let Some(value) = canonical {
            label.value = value;
        }
    }
}

/// Reject a `# HELP` or `# TYPE` line of the Prometheus text format that
/// upstream's lexer and parser reject, failing the scrape as there:
///
/// - `# HELP` / `# TYPE` (each followed by whitespace) must be followed by a
///   metric name: `[a-zA-Z_:][a-zA-Z0-9_:]*` or a quoted string;
/// - a `TYPE` must be exactly `counter`, `gauge`, `histogram`, `summary` or
///   `untyped`, after the single separator upstream drops (so trailing or
///   doubled whitespace is an invalid type there too).
///
/// Any other comment is fine, including `#HELP` and `# HELPER`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MetadataKind {
    Help,
    Type,
}

impl MetadataKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Help => "HELP",
            Self::Type => "TYPE",
        }
    }
}

#[cold]
fn check_prometheus_metadata(line: &[u8], line_no: usize) -> Result<(), ParseError> {
    let line = &line[line.iter().take_while(|&&b| is_space(b)).count()..];
    let Some(rest) = line.strip_prefix(b"#").and_then(skip_required_space) else {
        return Ok(());
    };
    let (kind, rest) = if let Some(rest) = rest.strip_prefix(b"HELP") {
        (MetadataKind::Help, rest)
    } else if let Some(rest) = rest.strip_prefix(b"TYPE") {
        (MetadataKind::Type, rest)
    } else {
        return Ok(());
    };
    let Some(rest) = skip_required_space(rest) else {
        return Ok(());
    };
    let Some(text) = skip_metadata_name(rest) else {
        return Err(ParseError::new(
            line_no,
            format!("expected metric name after {}", kind.as_str()),
        ));
    };
    if !text.is_empty() && !is_space(text[0]) {
        return Err(ParseError::new(
            line_no,
            format!("expected whitespace after {} metric name", kind.as_str()),
        ));
    }
    if kind == MetadataKind::Type {
        let metric_type = text.get(1..).unwrap_or_default();
        if !matches!(
            metric_type,
            b"counter" | b"gauge" | b"histogram" | b"summary" | b"untyped"
        ) {
            return Err(ParseError::new(
                line_no,
                format!(
                    "invalid metric type {:?}",
                    String::from_utf8_lossy(metric_type)
                ),
            ));
        }
    }
    Ok(())
}

/// [`check_prometheus_metadata`] (for the Prometheus text format) and
/// [`FloatLabel::from_comment`] for one comment line.
///
/// Canonically spelled `# HELP name ...` and `# TYPE name type` lines, which
/// is nearly all of them, are classified in one pass; every other line goes
/// through the two strict functions.
#[inline]
fn comment_float_label(
    line: &[u8],
    line_no: usize,
    format: TextFormat,
) -> Result<Option<FloatLabel>, ParseError> {
    if format == TextFormat::Prometheus {
        if let Some((prefix, rest)) = line.split_first_chunk::<7>()
            && (prefix == b"# HELP " || prefix == b"# TYPE ")
            && rest.first().is_some_and(|&b| is_name_start(b, true))
        {
            let text = &rest[scan_name_continue(rest, 1, rest.len(), true)..];
            if prefix == b"# HELP " {
                if text.first().is_none_or(|&b| is_space(b)) {
                    return Ok(None);
                }
            } else if let Some((&separator, kind)) = text.split_first()
                && is_space(separator)
            {
                match kind {
                    b"counter" | b"gauge" | b"untyped" => return Ok(Some(FloatLabel::None)),
                    b"histogram" => return Ok(Some(FloatLabel::Le)),
                    b"summary" => return Ok(Some(FloatLabel::Quantile)),
                    _ => {}
                }
            }
        }
        check_prometheus_metadata(line, line_no)?;
    }
    Ok(FloatLabel::from_comment(line))
}

/// `bytes` past the metric name of a `# HELP` / `# TYPE` line as upstream's
/// lexer reads it: a quoted string, or `[a-zA-Z_:][a-zA-Z0-9_:]*`.
fn skip_metadata_name(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.first() == Some(&b'"') {
        return skip_type_name(bytes);
    }
    if !bytes.first().is_some_and(|&b| is_name_start(b, true)) {
        return None;
    }
    let len = bytes
        .iter()
        .take_while(|&&b| is_name_continue(b, true))
        .count();
    Some(&bytes[len..])
}

/// `bytes` past at least one space or tab, or `None` if it starts with
/// neither.
fn skip_required_space(bytes: &[u8]) -> Option<&[u8]> {
    let skipped = bytes.iter().take_while(|&&b| is_space(b)).count();
    (skipped > 0).then(|| &bytes[skipped..])
}

/// `bytes` past the metric name a `# TYPE` line starts with: a non-empty
/// quoted string (text format 1.0.0) or a run up to the next space or tab.
fn skip_type_name(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.first() == Some(&b'"') {
        let mut i = 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => return (i > 1).then(|| &bytes[i + 1..]),
                _ => i += 1,
            }
        }
        return None;
    }
    let len = bytes.iter().take_while(|&&b| !is_space(b)).count();
    (len > 0).then(|| &bytes[len..])
}

/// Batch path of [`FloatLabel`]: the current kind, the interned label name
/// it matches, and a direct-mapped cache from a raw value's symbol to its
/// canonical one (a histogram's bucket bounds repeat on every series).
struct FloatLabelNormalizer {
    kind: FloatLabel,
    name_sym: u32,
    /// [`Self::CACHE_SLOTS`] entries once a histogram or summary was seen,
    /// empty before.
    cache: Vec<(u32, u32)>,
}

impl Default for FloatLabelNormalizer {
    fn default() -> Self {
        Self {
            kind: FloatLabel::None,
            name_sym: u32::MAX,
            cache: Vec::new(),
        }
    }
}

impl FloatLabelNormalizer {
    /// Large bodies have 150+ distinct bounds spread over 1000+ symbols; with
    /// 64 slots, collisions re-formatted the float on a third of the lookups.
    const CACHE_SLOTS: usize = 512;

    /// Switch to `kind`; `true` if that changed it.
    fn set(
        &mut self,
        kind: FloatLabel,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
    ) -> bool {
        if kind == self.kind {
            return false;
        }
        self.kind = kind;
        if kind != FloatLabel::None && self.cache.is_empty() {
            self.cache = vec![(u32::MAX, 0); Self::CACHE_SLOTS];
        }
        self.name_sym = kind
            .name()
            .map_or(u32::MAX, |name| interner.intern(&mut batch.arena, name));
        true
    }

    /// Re-spell the matching values among `batch.labels[start..start + len]`.
    #[inline]
    fn apply(
        &mut self,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
        start: usize,
        len: usize,
    ) {
        if self.kind == FloatLabel::None {
            return;
        }
        // Label names are unique within a line, so there is at most one.
        let Some(i) = batch.labels[start..start + len]
            .iter()
            .position(|label| label.name == self.name_sym)
        else {
            return;
        };
        let sym = batch.labels[start + i].value;
        let entry = self.cache[sym as usize % Self::CACHE_SLOTS];
        batch.labels[start + i].value = if entry.0 == sym {
            entry.1
        } else {
            self.canonical_miss(sym, batch, interner)
        };
    }

    #[cold]
    #[inline(never)]
    fn canonical_miss(
        &mut self,
        sym: u32,
        batch: &mut SeriesBatch,
        interner: &mut StringInterner,
    ) -> u32 {
        let canonical = openmetrics_float::normalize(batch.arena.get(sym))
            .map_or(sym, |text| interner.intern(&mut batch.arena, &text));
        self.cache[sym as usize % Self::CACHE_SLOTS] = (sym, canonical);
        canonical
    }
}

/// Lightweight schema hint carried from the previous parsed line so
/// consecutive series in the same metric family can match metric names via
/// SIMD `memcmp` and skip redundant name scans, duplicate checks, and
/// escape scans for unchanged labels. Holds no heap state.
struct PrevLine<'a> {
    metric_name: &'a [u8],
    unescaped_mask: u64,
    /// The line spelled a name as a quoted string, so its decoded label names
    /// must not be matched against the next line's raw bytes.
    quoted: bool,
}

/// Parse a scrape body directly into a flat, arena-backed [`SeriesBatch`].
///
/// Produces the exact same series, labels, values, timestamps and staleness
/// hashes as [`parse`], but with zero per-series `Vec<Label>` allocations and
/// zero per-label heap string allocations.
pub fn parse_batch(
    body: &str,
    default_timestamp_ms: i64,
    honor_timestamps: bool,
) -> Result<SeriesBatch, ParseError> {
    let mut interner = StringInterner::default();
    parse_batch_with_options(
        body,
        default_timestamp_ms,
        honor_timestamps,
        true,
        &mut interner,
    )
}

/// Like [`parse_batch`], for an `OpenMetrics` 1.0 text body.
pub fn parse_batch_openmetrics(
    body: &str,
    default_timestamp_ms: i64,
    honor_timestamps: bool,
) -> Result<SeriesBatch, ParseError> {
    let mut interner = StringInterner::default();
    parse_batch_with_labels(
        body,
        default_timestamp_ms,
        honor_timestamps,
        true,
        &mut interner,
        Vec::new(),
        TextFormat::OpenMetrics,
    )
}

/// Internal entry point reusing `interner` across scrapes and skipping
/// staleness identity hashing when staleness tracking is disabled.
#[doc(hidden)]
#[inline]
pub fn parse_batch_with_options(
    body: &str,
    default_timestamp_ms: i64,
    honor_timestamps: bool,
    compute_identity_hash: bool,
    interner: &mut StringInterner,
) -> Result<SeriesBatch, ParseError> {
    parse_batch_with_labels(
        body,
        default_timestamp_ms,
        honor_timestamps,
        compute_identity_hash,
        interner,
        Vec::new(),
        TextFormat::Prometheus,
    )
}

/// Like [`parse_batch_with_options`], but reuses a caller-supplied
/// `labels_buf` allocation as `batch.labels` so steady-state scrapes recycle
/// the pre-finalization label buffer instead of allocating and freeing it per
/// scrape.
#[doc(hidden)]
pub fn parse_batch_with_labels(
    body: &str,
    default_timestamp_ms: i64,
    honor_timestamps: bool,
    compute_identity_hash: bool,
    interner: &mut StringInterner,
    labels_buf: Vec<LabelRef>,
    format: TextFormat,
) -> Result<SeriesBatch, ParseError> {
    let bytes = body.as_bytes();
    let timestamps = Timestamps::new(honor_timestamps, format);
    let mut seen_eof = false;
    let estimate = (bytes.len() / 96).saturating_add(1).min(1 << 16);
    let mut batch = SeriesBatch::with_capacity_and_labels(
        estimate,
        estimate.saturating_mul(6),
        (bytes.len() / 4).clamp(4096, 1 << 20),
        labels_buf,
    );
    interner.clear();
    let metric_name_sym = interner.intern(&mut batch.arena, METRIC_NAME_LABEL);
    let mut float_label = FloatLabelNormalizer::default();

    let mut unescape_buf = String::new();
    let mut predictor = ValuePredictor::default();
    let mut ctx = BatchLineCtx {
        body,
        line_no: 0,
        default_timestamp_ms,
        timestamps,
        compute_identity_hash,
        metric_name_sym,
        batch: &mut batch,
        interner,
        unescape_buf: &mut unescape_buf,
        predictor: &mut predictor,
        label_start: 0,
        prev_label_start: 0,
        prev_label_len: 0,
        prev_metric: &[],
        prev_metric_sym: 0,
        prev_unescaped: 0,
        prev_prefix: &[],
        prefix_matches: false,
        prev_brace: &[],
        quoted: QuotedNames::default(),
    };

    let mut pos: usize = 0;
    let len = bytes.len();

    while pos < len {
        ctx.line_no += 1;
        let line_no = ctx.line_no;
        let line_start = pos;
        // A line starting with the prefix need not be searched for its end
        // there: a newline in the prefix is inside a quoted string.
        let prefix = ctx.prev_prefix;
        ctx.prefix_matches = !prefix.is_empty() && bytes[pos..].starts_with(prefix);
        let search_start = if ctx.prefix_matches {
            pos + prefix.len()
        } else {
            pos
        };
        let mut line_end = memchr::memchr(b'\n', &bytes[search_start..])
            .map_or(len, |offset| search_start + offset);
        pos = if line_end < len {
            line_end + 1
        } else {
            line_end
        };
        let mut end = trim_carriage_return(bytes, line_start, line_end);
        // An indented line may be a `# TYPE` line too; any other indented
        // line still goes to the line parser.
        if line_start >= end || bytes[line_start] == b'#' || is_space(bytes[line_start]) {
            let line = &bytes[line_start..end];
            if format == TextFormat::OpenMetrics && is_openmetrics_eof(line, pos, len, line_no)? {
                seen_eof = true;
            } else if let Some(kind) = comment_float_label(line, line_no, format)?
                && float_label.set(kind, ctx.batch, ctx.interner)
            {
                // The previous line's labels were normalized for the old
                // kind, so they must not be copied by raw-byte match.
                ctx.forget();
            }
            if line_start >= end || bytes[line_start] == b'#' {
                continue;
            }
        }

        ctx.quoted.line = false;
        let labels_before = ctx.batch.labels.len();
        // One call for both the first try and the retry, so that it is inlined.
        let parsed = loop {
            match parse_line_into_batch(&mut ctx, line_start, end) {
                Ok(parsed) => break parsed,
                Err(err) => {
                    line_end = continue_line(bytes, line_start, line_end, &mut ctx.line_no, err)?;
                    end = trim_carriage_return(bytes, line_start, line_end);
                    pos = (line_end + 1).min(len);
                    ctx.batch.labels.truncate(labels_before);
                    ctx.quoted.line = false;
                }
            }
        };
        if let Some(parsed) = parsed {
            float_label.apply(
                ctx.batch,
                ctx.interner,
                parsed.label_start,
                parsed.label_len,
            );
            ctx.remember(&parsed);
        }
    }
    let line_no = ctx.line_no;
    check_openmetrics_end(format, seen_eof, len, line_no)?;

    Ok(batch)
}

impl<'a> BatchLineCtx<'a, '_> {
    /// Share nothing with the previous line.
    fn forget(&mut self) {
        self.prev_label_len = 0;
        self.prev_metric = &[];
        self.prev_prefix = &[];
        self.prefix_matches = false;
        self.prev_brace = &[];
    }

    /// Keep what the next line may share with the one just parsed.
    #[inline]
    fn remember(&mut self, parsed: &ParsedBatchLine<'a>) {
        self.prev_label_start = parsed.label_start;
        self.prev_label_len = parsed.label_len;
        self.prev_metric = parsed.metric_bytes;
        self.prev_metric_sym = parsed.metric_sym;
        self.prev_unescaped = parsed.unescaped_mask;
        self.prev_prefix = parsed.prefix_bytes;
        self.prev_brace = parsed.brace_bytes;
        self.quoted.prev = parsed.quoted;
        self.batch.may_have_non_legacy_names |= parsed.quoted;
    }
}

struct ParsedBatchLine<'a> {
    label_start: usize,
    label_len: usize,
    metric_bytes: &'a [u8],
    metric_sym: u32,
    unescaped_mask: u64,
    prefix_bytes: &'a [u8],
    brace_bytes: &'a [u8],
    quoted: bool,
}

/// Guesses the next label value from the last one parsed.
///
/// Exporters write a family's label values in the same order for every label
/// set (`le` bounds, `mode`, `quantile`), so what followed a value last time
/// usually follows it again. A right guess costs one comparison in place of
/// the search for the closing quote and the interner's hash and probe.
struct ValuePredictor {
    /// Symbol of the last value as written, before [`FloatLabelNormalizer`].
    last: u32,
    /// Direct-mapped `(value, following value)` pairs. Only values written
    /// without escapes are stored, so equal raw bytes mean an equal value.
    next: [(u32, u32); Self::SLOTS],
}

impl Default for ValuePredictor {
    fn default() -> Self {
        Self {
            last: 0,
            next: [(u32::MAX, 0); Self::SLOTS],
        }
    }
}

impl ValuePredictor {
    const SLOTS: usize = 256;

    /// The guessed value's symbol and the index past its closing quote, if
    /// the value starting at `bytes[content_start]` is the guessed one.
    #[inline]
    fn predict(
        &mut self,
        bytes: &[u8],
        content_start: usize,
        end: usize,
        arena: &crate::batch::StringArena,
    ) -> Option<(u32, usize)> {
        let (key, sym) = self.next[self.last as usize % Self::SLOTS];
        if key != self.last {
            return None;
        }
        let value = arena.get_bytes(sym);
        let close = content_start + value.len();
        if close < end && bytes[close] == b'"' && bytes_eq(&bytes[content_start..close], value) {
            self.last = sym;
            return Some((sym, close + 1));
        }
        None
    }

    #[inline]
    fn learn(&mut self, sym: u32, unescaped: bool) {
        if unescaped {
            self.next[self.last as usize % Self::SLOTS] = (self.last, sym);
        }
        self.last = sym;
    }
}

struct BatchLineCtx<'a, 'b> {
    body: &'a str,
    line_no: usize,
    default_timestamp_ms: i64,
    timestamps: Timestamps,
    compute_identity_hash: bool,
    metric_name_sym: u32,
    batch: &'b mut SeriesBatch,
    interner: &'b mut StringInterner,
    unescape_buf: &'b mut String,
    predictor: &'b mut ValuePredictor,
    label_start: usize,
    prev_label_start: usize,
    prev_label_len: usize,
    prev_metric: &'a [u8],
    prev_metric_sym: u32,
    prev_unescaped: u64,
    /// Raw byte prefix from `name_start` through the opening `"` of the last
    /// label on the previous line (`metric{l1="v1",...,last_k="`). Matching
    /// this in one SIMD `memcmp` lets consecutive histogram buckets and
    /// metric-family series skip re-verifying every unchanged leading label.
    prev_prefix: &'a [u8],
    /// Whether the line starts with `prev_prefix`, indentation included.
    prefix_matches: bool,
    /// Raw `{...}` brace slice of the previous line (including braces). Lets
    /// `_sum{...}` -> `_count{...}` and sibling metrics with identical label
    /// sets copy all labels with one `memcmp` + `extend_from_within`.
    prev_brace: &'a [u8],
    quoted: QuotedNames,
}

/// Whether lines spell names as quoted strings (text format 1.0.0).
#[derive(Clone, Copy, Default)]
struct QuotedNames {
    /// The previous line did, so its decoded names must not be matched
    /// against this line's raw bytes.
    prev: bool,
    /// This line does (or copied such names from the previous line).
    line: bool,
}

fn parse_line_into_batch<'a>(
    ctx: &mut BatchLineCtx<'a, '_>,
    start: usize,
    end: usize,
) -> Result<Option<ParsedBatchLine<'a>>, ParseError> {
    let bytes = ctx.body.as_bytes();
    let mut i = start;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    if i >= end || bytes[i] == b'#' {
        return Ok(None);
    }

    let name_start = i;
    let label_start = ctx.batch.labels.len();
    ctx.label_start = label_start;

    let prefix_len = ctx.prev_prefix.len();
    let parsed = if prefix_len > 0
        && end - name_start > prefix_len
        && if name_start == start {
            ctx.prefix_matches
        } else {
            &bytes[name_start..name_start + prefix_len] == ctx.prev_prefix
        } {
        parse_prefixed_labels_into_batch(ctx, name_start, end, prefix_len)?
    } else {
        parse_metric_and_labels_into_batch(ctx, name_start, end)?
    };

    // --- value ---
    if parsed.next_i >= end {
        return Err(ParseError::new(ctx.line_no, "missing value"));
    }
    let (value, next_i) = scan_and_parse_value(ctx.body, parsed.next_i, end, ctx.line_no)?;

    let (timestamp, has_explicit_timestamp) = if next_i < end {
        parse_trailing(
            ctx.body,
            next_i,
            end,
            ctx.line_no,
            ctx.default_timestamp_ms,
            ctx.timestamps,
        )?
    } else {
        (ctx.default_timestamp_ms, false)
    };

    let identity_hash = if ctx.compute_identity_hash {
        crate::hash::hash_bytes(&bytes[name_start..parsed.identity_end])
    } else {
        0
    };

    let label_len = ctx.batch.labels.len() - label_start;
    ctx.batch.series.push(crate::batch::SeriesEntry {
        label_start: u32::try_from(label_start).unwrap_or(u32::MAX),
        label_len: u32::try_from(label_len).unwrap_or(u32::MAX),
        histogram_idx: 0,
        has_explicit_timestamp,
        sample: Sample { value, timestamp },
        identity_hash,
    });
    Ok(Some(ParsedBatchLine {
        label_start,
        label_len,
        metric_bytes: parsed.metric_bytes,
        metric_sym: parsed.metric_sym,
        unescaped_mask: parsed.unescaped_mask,
        prefix_bytes: parsed.prefix_bytes,
        brace_bytes: parsed.brace_bytes,
        quoted: ctx.quoted.line,
    }))
}

#[inline]
fn parse_prefixed_labels_into_batch<'a>(
    ctx: &mut BatchLineCtx<'a, '_>,
    name_start: usize,
    end: usize,
    prefix_len: usize,
) -> Result<ParsedMetricLabels<'a>, ParseError> {
    let bytes = ctx.body.as_bytes();
    // The copied labels carry over any quoted names of the previous line.
    ctx.quoted.line |= ctx.quoted.prev;
    let prev_start = ctx.prev_label_start;
    let last_idx = ctx.prev_label_len - 1;
    let last_name_sym = ctx.batch.labels[prev_start + last_idx].name;
    ctx.batch
        .labels
        .extend_from_within(prev_start..prev_start + last_idx);
    let last_quote_pos = name_start + prefix_len - 1;
    let (val_sym, next_i, last_unescaped) = parse_batch_label_value(ctx, last_quote_pos, end)?;
    ctx.batch.labels.push(LabelRef {
        name: last_name_sym,
        value: val_sym,
    });
    let mut unescaped_mask = ctx.prev_unescaped & !(1u64 << last_idx);
    if last_unescaped {
        unescaped_mask |= 1u64 << last_idx;
    }

    let mut i;
    let identity_end;
    let mut prefix_bytes: &'a [u8] = &[];
    if next_i < end && bytes[next_i] == b'}' {
        i = next_i + 1;
        identity_end = i;
        prefix_bytes = &bytes[name_start..=last_quote_pos];
    } else {
        let after_delim =
            finish_label_delimiter(bytes, next_i, end, ctx.line_no, !ctx.timestamps.openmetrics)?;
        if bytes[after_delim - 1] == b'}' {
            i = after_delim;
            identity_end = i;
            prefix_bytes = &bytes[name_start..=last_quote_pos];
        } else {
            let (next, mask, tail_quote) =
                parse_remaining_labels_into_batch(ctx, after_delim, end, unescaped_mask)?;
            i = next;
            identity_end = i;
            unescaped_mask = mask;
            let final_quote = tail_quote.unwrap_or(last_quote_pos);
            if ctx.batch.labels.len() - ctx.label_start <= DUPLICATE_SCAN_LINEAR_LIMIT {
                prefix_bytes = &bytes[name_start..=final_quote];
            }
        }
    }
    // A quoted metric name lives inside the braces (`prev_metric` is empty
    // then), so the braces are not a label set another metric could reuse.
    let brace_offset = ctx.prev_metric.len();
    let brace_bytes = if brace_offset > 0
        && name_start + brace_offset < identity_end
        && bytes[name_start + brace_offset] == b'{'
    {
        &bytes[name_start + brace_offset..identity_end]
    } else {
        &[]
    };
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    Ok(ParsedMetricLabels {
        metric_bytes: ctx.prev_metric,
        metric_sym: ctx.prev_metric_sym,
        unescaped_mask,
        prefix_bytes,
        brace_bytes,
        identity_end,
        next_i: i,
    })
}

struct ParsedMetricLabels<'a> {
    metric_bytes: &'a [u8],
    metric_sym: u32,
    unescaped_mask: u64,
    prefix_bytes: &'a [u8],
    brace_bytes: &'a [u8],
    identity_end: usize,
    next_i: usize,
}

fn parse_metric_and_labels_into_batch<'a>(
    ctx: &mut BatchLineCtx<'a, '_>,
    name_start: usize,
    end: usize,
) -> Result<ParsedMetricLabels<'a>, ParseError> {
    let bytes = ctx.body.as_bytes();
    let mut i = name_start;
    let prev_len = ctx.prev_metric.len();
    let metric_sym = if prev_len > 0
        && end - i >= prev_len
        && bytes_eq(&bytes[i..i + prev_len], ctx.prev_metric)
        && (i + prev_len == end || !is_name_continue(bytes[i + prev_len], true))
    {
        i += prev_len;
        ctx.prev_metric_sym
    } else {
        if !is_name_start(bytes[i], true) {
            if bytes[i] == b'{' {
                return parse_quoted_metric_into_batch(ctx, name_start, end);
            }
            return Err(ParseError::new(
                ctx.line_no,
                format!("invalid start of metric name: {:?}", bytes[i] as char),
            ));
        }
        i = scan_name_continue(bytes, i + 1, end, true);
        let metric_name = str_from(ctx.body, name_start, i);
        ctx.interner.intern(&mut ctx.batch.arena, metric_name)
    };
    let metric_bytes = &bytes[name_start..i];
    let mut identity_end = i;

    ctx.batch.labels.push(LabelRef {
        name: ctx.metric_name_sym,
        value: metric_sym,
    });

    while i < end && is_space(bytes[i]) {
        i += 1;
    }

    let mut unescaped_mask = 0u64;
    let mut prefix_bytes: &'a [u8] = &[];
    let mut brace_bytes: &'a [u8] = &[];
    if i < end && bytes[i] == b'{' {
        let brace_start = i;
        let prev_brace_len = ctx.prev_brace.len();
        if prev_brace_len > 0
            && end - brace_start >= prev_brace_len
            && &bytes[brace_start..brace_start + prev_brace_len] == ctx.prev_brace
        {
            ctx.batch.labels.extend_from_within(
                ctx.prev_label_start + 1..ctx.prev_label_start + ctx.prev_label_len,
            );
            ctx.quoted.line |= ctx.quoted.prev;
            i = brace_start + prev_brace_len;
            unescaped_mask = ctx.prev_unescaped;
            identity_end = i;
            brace_bytes = &bytes[brace_start..i];
        } else {
            let (next, mask, last_quote_pos) = parse_labels_into_batch(ctx, brace_start, end)?;
            i = next;
            unescaped_mask = mask;
            identity_end = i;
            brace_bytes = &bytes[brace_start..i];
            if let Some(quote_pos) = last_quote_pos
                && ctx.batch.labels.len() - ctx.label_start <= DUPLICATE_SCAN_LINEAR_LIMIT
            {
                prefix_bytes = &bytes[name_start..=quote_pos];
            }
        }
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
    } else if i == identity_end && i < end {
        return Err(ParseError::new(
            ctx.line_no,
            format!(
                "unexpected character after metric name: {:?}",
                bytes[i] as char
            ),
        ));
    }

    Ok(ParsedMetricLabels {
        metric_bytes,
        metric_sym,
        unescaped_mask,
        prefix_bytes,
        brace_bytes,
        identity_end,
        next_i: i,
    })
}

#[inline]
fn try_parse_prev_batch_label(
    ctx: &mut BatchLineCtx<'_, '_>,
    i: usize,
    end: usize,
    prev_ref: LabelRef,
    prev_unescaped: bool,
) -> Result<Option<(usize, bool, usize)>, ParseError> {
    let bytes = ctx.body.as_bytes();
    let pname = ctx.batch.arena.get_bytes(prev_ref.name);
    if end - i <= pname.len() + 1
        || !bytes_eq(&bytes[i..i + pname.len()], pname)
        || bytes[i + pname.len()] != b'='
        || bytes[i + pname.len() + 1] != b'"'
    {
        return Ok(None);
    }
    let quote_pos = i + pname.len() + 1;
    let content_start = quote_pos + 1;
    if prev_unescaped {
        let pval = ctx.batch.arena.get_bytes(prev_ref.value);
        if end - content_start > pval.len()
            && bytes_eq(&bytes[content_start..content_start + pval.len()], pval)
            && bytes[content_start + pval.len()] == b'"'
        {
            ctx.batch.labels.push(prev_ref);
            return Ok(Some((content_start + pval.len() + 1, true, quote_pos)));
        }
    }
    let (val_sym, next, unescaped) = parse_batch_label_value(ctx, quote_pos, end)?;
    ctx.batch.labels.push(LabelRef {
        name: prev_ref.name,
        value: val_sym,
    });
    Ok(Some((next, unescaped, quote_pos)))
}

fn parse_labels_into_batch(
    ctx: &mut BatchLineCtx<'_, '_>,
    open: usize,
    end: usize,
) -> Result<(usize, u64, Option<usize>), ParseError> {
    let bytes = ctx.body.as_bytes();
    debug_assert_eq!(bytes[open], b'{');
    let mut i = open + 1;
    let mut seen: Option<HashSet<u32>> = None;
    let mut matched_prev_names = !ctx.quoted.prev;
    let mut unescaped_mask = 0u64;
    let mut last_quote_pos: Option<usize> = None;

    loop {
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
        if i >= end {
            return Err(ParseError::new(
                ctx.line_no,
                "unterminated label set (expected '}')",
            ));
        }
        if bytes[i] == b'}' {
            return Ok((i + 1, unescaped_mask, last_quote_pos));
        }

        let k = ctx.batch.labels.len() - ctx.label_start;
        if matched_prev_names
            && k <= DUPLICATE_SCAN_LINEAR_LIMIT
            && k < ctx.prev_label_len
            && let Some((next, unescaped, quote_pos)) = try_parse_prev_batch_label(
                ctx,
                i,
                end,
                ctx.batch.labels[ctx.prev_label_start + k],
                (ctx.prev_unescaped & (1u64 << k)) != 0,
            )?
        {
            i = next;
            last_quote_pos = Some(quote_pos);
            if unescaped {
                unescaped_mask |= 1u64 << k;
            }
            if i < end && bytes[i] == b',' {
                i += 1;
                continue;
            }
            if i < end && bytes[i] == b'}' {
                return Ok((i + 1, unescaped_mask, last_quote_pos));
            }
            i = finish_label_delimiter(bytes, i, end, ctx.line_no, !ctx.timestamps.openmetrics)?;
            if bytes[i - 1] == b'}' {
                return Ok((i, unescaped_mask, last_quote_pos));
            }
            continue;
        }
        matched_prev_names = false;

        // --- label name & value ---
        let (next, unescaped, quote_pos) = parse_new_batch_label(ctx, i, end, &mut seen)?;
        i = next;
        last_quote_pos = Some(quote_pos);
        if unescaped && k <= DUPLICATE_SCAN_LINEAR_LIMIT {
            unescaped_mask |= 1u64 << k;
        }

        i = finish_label_delimiter(bytes, i, end, ctx.line_no, !ctx.timestamps.openmetrics)?;
        if bytes[i - 1] == b'}' {
            return Ok((i, unescaped_mask, last_quote_pos));
        }
    }
}

/// Continuation of [`parse_labels_into_batch`] used only when a line matches
/// the previous line's whole prefix and then carries additional labels (or a
/// trailing comma) after the matched final label.
#[cold]
fn parse_remaining_labels_into_batch(
    ctx: &mut BatchLineCtx<'_, '_>,
    mut i: usize,
    end: usize,
    mut unescaped_mask: u64,
) -> Result<(usize, u64, Option<usize>), ParseError> {
    let bytes = ctx.body.as_bytes();
    let mut seen: Option<HashSet<u32>> = None;
    let mut last_quote_pos: Option<usize> = None;

    loop {
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
        if i >= end {
            return Err(ParseError::new(
                ctx.line_no,
                "unterminated label set (expected '}')",
            ));
        }
        if bytes[i] == b'}' {
            return Ok((i + 1, unescaped_mask, last_quote_pos));
        }
        let k = ctx.batch.labels.len() - ctx.label_start;
        let (next, unescaped, quote_pos) = parse_new_batch_label(ctx, i, end, &mut seen)?;
        i = next;
        last_quote_pos = Some(quote_pos);
        if unescaped && k <= DUPLICATE_SCAN_LINEAR_LIMIT {
            unescaped_mask |= 1u64 << k;
        }
        i = finish_label_delimiter(bytes, i, end, ctx.line_no, !ctx.timestamps.openmetrics)?;
        if bytes[i - 1] == b'}' {
            return Ok((i, unescaped_mask, last_quote_pos));
        }
    }
}

fn parse_new_batch_label(
    ctx: &mut BatchLineCtx<'_, '_>,
    mut i: usize,
    end: usize,
    seen: &mut Option<HashSet<u32>>,
) -> Result<(usize, bool, usize), ParseError> {
    let bytes = ctx.body.as_bytes();
    let name_sym = if is_name_start(bytes[i], false) {
        let name_start = i;
        i = scan_name_continue(bytes, i + 1, end, false);
        let name = str_from(ctx.body, name_start, i);
        ctx.interner.intern(&mut ctx.batch.arena, name)
    } else if bytes[i] == b'"' {
        let open = i;
        let (sym, next, metric_name) = parse_quoted_batch_label_name(ctx, i, end)?;
        i = next;
        if metric_name {
            return Ok((i, false, open));
        }
        sym
    } else {
        return Err(ParseError::new(
            ctx.line_no,
            format!("invalid start of label name: {:?}", bytes[i] as char),
        ));
    };

    let line_labels = &ctx.batch.labels[ctx.label_start..];
    let duplicate = match seen {
        Some(set) => set.contains(&name_sym),
        None => line_labels.iter().any(|l| l.name == name_sym),
    };
    if duplicate {
        if name_sym == ctx.metric_name_sym {
            return Err(ParseError::new(
                ctx.line_no,
                "label name '__name__' is not allowed inside braces",
            ));
        }
        return Err(ParseError::new(
            ctx.line_no,
            format!("duplicate label name: {:?}", ctx.batch.arena.get(name_sym)),
        ));
    }
    if line_labels.len() >= MAX_LABELS_PER_SERIES {
        return Err(ParseError::new(
            ctx.line_no,
            format!("too many labels (limit {MAX_LABELS_PER_SERIES})"),
        ));
    }

    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    if i >= end || bytes[i] != b'=' {
        return Err(ParseError::new(
            ctx.line_no,
            format!(
                "expected '=' after label name {:?}",
                ctx.batch.arena.get(name_sym)
            ),
        ));
    }
    i += 1;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    if i >= end || bytes[i] != b'"' {
        return Err(ParseError::new(
            ctx.line_no,
            format!(
                "expected '\"' to start value of label {:?}",
                ctx.batch.arena.get(name_sym)
            ),
        ));
    }

    let quote_pos = i;
    let (val_sym, next, unescaped) = parse_batch_label_value(ctx, quote_pos, end)?;
    ctx.batch.labels.push(LabelRef {
        name: name_sym,
        value: val_sym,
    });
    let current_len = ctx.batch.labels.len() - ctx.label_start;
    match seen {
        Some(set) => {
            set.insert(name_sym);
        }
        None if current_len > DUPLICATE_SCAN_LINEAR_LIMIT => {
            *seen = Some(
                ctx.batch.labels[ctx.label_start..]
                    .iter()
                    .map(|l| l.name)
                    .collect(),
            );
        }
        None => {}
    }
    Ok((next, unescaped, quote_pos))
}

/// Parse a quoted metric or label name (text format 1.0.0) starting at the
/// opening `"` at `bytes[open]`. Names use the same escapes as label values
/// and may hold any UTF-8 but must not be empty. Returns the name's symbol and
/// the index past the closing quote.
#[cold]
#[inline(never)]
fn parse_quoted_batch_name(
    ctx: &mut BatchLineCtx<'_, '_>,
    open: usize,
    end: usize,
    kind: &str,
) -> Result<(u32, usize), ParseError> {
    let (sym, next, _) = parse_label_value_interned(
        ctx.body,
        open,
        end,
        ctx.line_no,
        &mut ctx.batch.arena,
        ctx.interner,
        ctx.unescape_buf,
    )?;
    if ctx.batch.arena.get(sym).is_empty() {
        return Err(ParseError::new(
            ctx.line_no,
            format!("{kind} name must not be empty"),
        ));
    }
    ctx.quoted.line = true;
    Ok((sym, next))
}

/// Parse a line whose metric name is quoted inside the braces, as in
/// `{"my.metric", label="v"} 1` (text format 1.0.0), from the `{` at
/// `name_start`. Of the previous-line hints it leaves only the raw prefix:
/// that one compares bytes, so it holds for quoted names too, and it carries
/// histogram buckets and label families, where repetition is.
///
/// Like upstream, the quoted name may come after labels too
/// (`{label="v", "my.metric"}`); see [`parse_late_metric_name_into_batch`].
#[cold]
#[inline(never)]
fn parse_quoted_metric_into_batch<'a>(
    ctx: &mut BatchLineCtx<'a, '_>,
    name_start: usize,
    end: usize,
) -> Result<ParsedMetricLabels<'a>, ParseError> {
    let bytes = ctx.body.as_bytes();
    let mut i = name_start + 1;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    if i >= end || bytes[i] != b'"' {
        return parse_late_metric_name_into_batch(ctx, i, end);
    }
    let first = i;
    let (metric_sym, next) = parse_quoted_batch_name(ctx, i, end, "metric")?;
    i = next;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    if !ends_quoted_metric_name(bytes, i, end) {
        // `{"label"="value", ...}`: the first quoted name names a label.
        return parse_late_metric_name_into_batch(ctx, first, end);
    }
    ctx.batch.labels.push(LabelRef {
        name: ctx.metric_name_sym,
        value: metric_sym,
    });
    let mut prefix_bytes: &'a [u8] = &[];
    let (mut i, unescaped_mask) = if i < end && bytes[i] == b'}' {
        (i + 1, 0)
    } else {
        let after_delim =
            finish_label_delimiter(bytes, i, end, ctx.line_no, !ctx.timestamps.openmetrics)?;
        if bytes[after_delim - 1] == b'}' {
            (after_delim, 0)
        } else {
            let (next, mask, last_quote_pos) =
                parse_remaining_labels_into_batch(ctx, after_delim, end, 0)?;
            if let Some(quote_pos) = last_quote_pos
                && ctx.batch.labels.len() - ctx.label_start <= DUPLICATE_SCAN_LINEAR_LIMIT
            {
                prefix_bytes = &bytes[name_start..=quote_pos];
            }
            (next, mask)
        }
    };
    let identity_end = i;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    Ok(ParsedMetricLabels {
        metric_bytes: &[],
        metric_sym,
        unescaped_mask,
        prefix_bytes,
        brace_bytes: &[],
        identity_end,
        next_i: i,
    })
}

/// A brace-only line whose first entry is a label: the metric name, a quoted
/// string not followed by `=`, may come later (`{a="1", "m"}`), as upstream
/// allows. Until it does, `__name__` holds the empty string, which no quoted
/// name can be. The line is not used as a prefix for the next one: its
/// leading bytes do not hold its metric name.
#[cold]
#[inline(never)]
fn parse_late_metric_name_into_batch<'a>(
    ctx: &mut BatchLineCtx<'a, '_>,
    first: usize,
    end: usize,
) -> Result<ParsedMetricLabels<'a>, ParseError> {
    let bytes = ctx.body.as_bytes();
    let unset = ctx.interner.intern(&mut ctx.batch.arena, "");
    ctx.batch.labels.push(LabelRef {
        name: ctx.metric_name_sym,
        value: unset,
    });
    let (mut i, unescaped_mask, _) = parse_remaining_labels_into_batch(ctx, first, end, 0)?;
    let metric_sym = ctx.batch.labels[ctx.label_start].value;
    if metric_sym == unset {
        return Err(ParseError::new(ctx.line_no, "metric name not set"));
    }
    let identity_end = i;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    Ok(ParsedMetricLabels {
        metric_bytes: &[],
        metric_sym,
        unescaped_mask,
        prefix_bytes: &[],
        brace_bytes: &[],
        identity_end,
        next_i: i,
    })
}

/// Whether a quoted string ending at `i` (spaces skipped) is a metric name
/// rather than a label name: upstream takes it as one only when a `,` or the
/// closing `}` follows; anything else must be a label's `=`.
#[inline]
fn ends_quoted_metric_name(bytes: &[u8], i: usize, end: usize) -> bool {
    i < end && matches!(bytes[i], b',' | b'}')
}

/// Parse a quoted name inside the braces where a label name is expected,
/// at the opening `"` in `bytes[open]`. Returns its symbol, the index past
/// it, and whether it was this line's metric name instead: a `,` or `}`
/// follows it, and none was set yet (see
/// [`parse_late_metric_name_into_batch`]); it is recorded then.
#[cold]
#[inline(never)]
fn parse_quoted_batch_label_name(
    ctx: &mut BatchLineCtx<'_, '_>,
    open: usize,
    end: usize,
) -> Result<(u32, usize, bool), ParseError> {
    let (sym, next) = parse_quoted_batch_name(ctx, open, end, "label")?;
    let bytes = ctx.body.as_bytes();
    let mut i = next;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    let slot = ctx.label_start;
    let metric_name = ends_quoted_metric_name(bytes, i, end)
        && ctx.batch.arena.get(ctx.batch.labels[slot].value).is_empty();
    if metric_name {
        ctx.batch.labels[slot].value = sym;
    }
    Ok((sym, next, metric_name))
}

/// [`parse_label_value_interned`] for a label value, trying the predicted one
/// first.
#[inline]
fn parse_batch_label_value(
    ctx: &mut BatchLineCtx<'_, '_>,
    open: usize,
    end: usize,
) -> Result<(u32, usize, bool), ParseError> {
    let predicted = ctx
        .predictor
        .predict(ctx.body.as_bytes(), open + 1, end, &ctx.batch.arena);
    if let Some((sym, next)) = predicted {
        return Ok((sym, next, true));
    }
    let (sym, next, unescaped) = parse_label_value_interned(
        ctx.body,
        open,
        end,
        ctx.line_no,
        &mut ctx.batch.arena,
        ctx.interner,
        ctx.unescape_buf,
    )?;
    ctx.predictor.learn(sym, unescaped);
    Ok((sym, next, unescaped))
}

#[inline]
fn parse_label_value_interned(
    body: &str,
    open: usize,
    end: usize,
    line_no: usize,
    arena: &mut crate::batch::StringArena,
    interner: &mut StringInterner,
    unescape_buf: &mut String,
) -> Result<(u32, usize, bool), ParseError> {
    let bytes = body.as_bytes();
    debug_assert_eq!(bytes[open], b'"');
    let content_start = open + 1;
    let Some(offset) = memchr::memchr2(b'"', b'\\', &bytes[content_start..end]) else {
        return Err(ParseError::new(
            line_no,
            "unterminated label value (missing closing '\"')",
        ));
    };
    let i = content_start + offset;
    if bytes[i] == b'"' {
        // Both `open` and `i` are ASCII `"`, so `&body[content_start..i]` is
        // guaranteed to lie on UTF-8 char boundaries.
        let sym = interner.intern(arena, &body[content_start..i]);
        return Ok((sym, i + 1, true));
    }
    let close = unescape_quoted_into(body, content_start, i, end, line_no, unescape_buf)?;
    Ok((interner.intern(arena, unescape_buf), close + 1, false))
}

/// Cold escape-decoding path shared by the interned and owned label-value
/// parsers: scans from `first_backslash` to the unescaped closing `"` and
/// writes the unescaped text into `dst`, returning the index of the closing
/// `"`.
#[cold]
fn unescape_quoted_into(
    body: &str,
    content_start: usize,
    first_backslash: usize,
    end: usize,
    line_no: usize,
    dst: &mut String,
) -> Result<usize, ParseError> {
    let bytes = body.as_bytes();
    let mut i = first_backslash;
    loop {
        if i + 1 >= end {
            return Err(ParseError::new(
                line_no,
                "unterminated label value (trailing backslash)",
            ));
        }
        i += 2;
        let Some(offset) = memchr::memchr2(b'"', b'\\', &bytes[i..end]) else {
            return Err(ParseError::new(
                line_no,
                "unterminated label value (missing closing '\"')",
            ));
        };
        i += offset;
        if bytes[i] == b'"' {
            break;
        }
    }
    let close = i;

    dst.clear();
    let raw = &bytes[content_start..close];
    let mut j = 0;
    while j < raw.len() {
        if raw[j] == b'\\' {
            j += 1;
            match raw[j] {
                b'\\' => dst.push('\\'),
                b'"' => dst.push('"'),
                b'n' => dst.push('\n'),
                // Like Prometheus' `lvalReplacer`, any other escape is kept
                // as written; the escaped char is copied with the next run.
                _ => {
                    dst.push('\\');
                    continue;
                }
            }
            j += 1;
        } else {
            let run_start = j;
            while j < raw.len() && raw[j] != b'\\' {
                j += 1;
            }
            dst.push_str(utf8_from(
                body,
                content_start + run_start,
                content_start + j,
                line_no,
            )?);
        }
    }
    Ok(close)
}

/// Internal entry point that lets the scrape pipeline skip the staleness
/// identity hash when staleness tracking is disabled (the default).
pub(crate) fn parse_with_options(
    body: &str,
    default_timestamp_ms: i64,
    honor_timestamps: bool,
    compute_identity_hash: bool,
    format: TextFormat,
) -> Result<Vec<TimeSeries>, ParseError> {
    let bytes = body.as_bytes();
    let timestamps = Timestamps::new(honor_timestamps, format);
    let mut seen_eof = false;
    // O(1) capacity heuristic (~96 bytes per series across real exposition
    // bodies): avoids scanning the entire body twice before parsing line 1
    // (which evicts the head of multi-MB bodies from L1/L2 cache).
    let estimate = (bytes.len() / 96).saturating_add(1);
    let mut out: Vec<TimeSeries> = Vec::with_capacity(estimate.min(1 << 16));

    let mut line_no: usize = 0;
    let mut pos: usize = 0;
    let len = bytes.len();
    let mut float_label = FloatLabel::None;
    let mut float_label_cache = HashMap::new();
    let mut prev = PrevLine {
        metric_name: &[],
        unescaped_mask: 0,
        quoted: false,
    };

    while pos < len {
        line_no += 1;
        // Find end of the current line.
        let line_start = pos;
        let mut line_end = memchr::memchr(b'\n', &bytes[pos..]).map_or(len, |offset| pos + offset);
        // Next iteration starts after the '\n' (or at len if none).
        pos = if line_end < len {
            line_end + 1
        } else {
            line_end
        };

        let mut end = trim_carriage_return(bytes, line_start, line_end);

        // As in the batch path, an indented line may be a `# TYPE` line.
        if let Some(&first) = bytes.get(line_start)
            && (first == b'#' || is_space(first))
        {
            let line = &bytes[line_start..end];
            if format == TextFormat::Prometheus {
                check_prometheus_metadata(line, line_no)?;
            }
            if format == TextFormat::OpenMetrics && is_openmetrics_eof(line, pos, len, line_no)? {
                seen_eof = true;
            } else if let Some(kind) = FloatLabel::from_comment(line) {
                float_label = kind;
            }
            if first == b'#' {
                continue;
            }
        }

        let prev_labels = out.last().map_or(&[][..], |s| s.labels.as_slice());
        let opts = OwnedLineOpts {
            body,
            line_no,
            default_timestamp_ms,
            timestamps,
            compute_identity_hash,
        };
        let parsed = loop {
            match parse_line(opts, line_start, end, &prev, prev_labels) {
                Ok(parsed) => break parsed,
                Err(err) => {
                    line_end = continue_line(bytes, line_start, line_end, &mut line_no, err)?;
                    end = trim_carriage_return(bytes, line_start, line_end);
                    pos = (line_end + 1).min(len);
                }
            }
        };
        if let Some((series, next_prev)) = parsed {
            let mut series = series;
            float_label.normalize(&mut series.labels, &mut float_label_cache);
            prev = next_prev;
            out.push(series);
        }
    }
    check_openmetrics_end(format, seen_eof, len, line_no)?;

    Ok(out)
}

/// Return `true` for ASCII space or tab.
#[inline]
fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Per-byte class bits for name scanning, indexed by byte value. One table
/// lookup replaces the alphanumeric/underscore/colon comparison chain in the
/// hottest parser loops.
const NAME_START: u8 = 1 << 0; // [a-zA-Z_]
const NAME_CONTINUE: u8 = 1 << 1; // [a-zA-Z0-9_]
const NAME_COLON: u8 = 1 << 2; // ':'

const NAME_CLASS: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut byte = 0u8;
    loop {
        if byte.is_ascii_alphabetic() || byte == b'_' {
            table[byte as usize] = NAME_START | NAME_CONTINUE;
        } else if byte.is_ascii_digit() {
            table[byte as usize] = NAME_CONTINUE;
        } else if byte == b':' {
            table[byte as usize] = NAME_COLON;
        }
        if byte == u8::MAX {
            break;
        }
        byte += 1;
    }
    table
};

/// First byte of a metric name / label name: `[a-zA-Z_:]` (label names
/// disallow `:`, checked by the caller passing `allow_colon`).
#[inline]
fn is_name_start(b: u8, allow_colon: bool) -> bool {
    let mask = NAME_START | if allow_colon { NAME_COLON } else { 0 };
    NAME_CLASS[b as usize] & mask != 0
}

/// Continuation byte of a name: `[a-zA-Z0-9_:]` (`:` gated by `allow_colon`).
#[inline]
fn is_name_continue(b: u8, allow_colon: bool) -> bool {
    let mask = NAME_CONTINUE | if allow_colon { NAME_COLON } else { 0 };
    NAME_CLASS[b as usize] & mask != 0
}

const fn splat(b: u8) -> u64 {
    u64::from_le_bytes([b; 8])
}

/// Advance `i` past all name-continuation bytes (`[a-zA-Z0-9_]` plus `:` when
/// `allow_colon`) within `bytes[..end]` using 8-byte SWAR classification.
#[inline]
fn scan_name_continue(bytes: &[u8], mut i: usize, end: usize, allow_colon: bool) -> usize {
    const HIGH_BITS: u64 = splat(0x80);
    const LOWER_BIT: u64 = splat(0x20);
    const ALPHA_LO: u64 = splat(0x80 - b'a');
    const ALPHA_HI: u64 = splat(0x7f - b'z');
    const DIGIT_LO: u64 = splat(0x80 - b'0');
    const UNDER: u64 = splat(b'_');
    const MAX_LOW: u64 = splat(0x7f);

    let digit_hi = if allow_colon {
        splat(0x7f - b':')
    } else {
        splat(0x7f - b'9')
    };

    let (chunks, _) = bytes[i..end].as_chunks::<8>();
    for chunk in chunks {
        let w = u64::from_le_bytes(*chunk);
        if w & HIGH_BITS != 0 {
            break;
        }
        let lc = w | LOWER_BIT;
        let is_alpha = (lc + ALPHA_LO) & !(lc + ALPHA_HI);
        let is_digit = (w + DIGIT_LO) & !(w + digit_hi);
        // Per-lane zero test with zero cross-lane borrow: since `w & HIGH_BITS
        // == 0`, every byte of `u` is <= 0x7f, so `u + 0x7f` cannot carry into
        // the next lane and has bit 7 == 0 iff `u == 0`.
        let u = w ^ UNDER;
        let is_under = !((u + MAX_LOW) | u);
        let valid = (is_alpha | is_digit | is_under) & HIGH_BITS;
        if valid != HIGH_BITS {
            let invalid = !valid & HIGH_BITS;
            return i + (invalid.trailing_zeros() as usize / 8);
        }
        i += 8;
    }
    while i < end && is_name_continue(bytes[i], allow_colon) {
        i += 1;
    }
    i
}

/// Whether `name` is a metric name (`allow_colon`) or label name the text
/// format accepts, so other exposition formats apply the same rules.
#[inline]
pub(crate) fn is_valid_name(name: &str, allow_colon: bool) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| is_name_start(b, allow_colon))
        && bytes.all(|b| is_name_continue(b, allow_colon))
}

/// Exact integer powers of 10 (`10^0..=10^22`), all represented without
/// rounding in IEEE-754 `f64` (`5^22 < 2^53`).
const EXACT_POW10: [f64; 23] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
];

/// Largest integer represented exactly in `f64` (`2^53 - 1`).
const MAX_EXACT_F64_INT: u64 = (1u64 << 53) - 1;

/// Parse a metric value starting at `bytes[i]` in a single pass.
///
/// Fast-paths non-negative integers up to `2^53 - 1`, then Clinger's exact
/// `f64` decimal/scientific fast path (significand `<= 2^53 - 1` and total
/// base-10 exponent in `-22..=22` — IEEE-754 bit-identical to `f64::from_str`),
/// falling back to [`parse_value_slow`] for wider significands, extreme
/// exponents, `NaN`, and `±Inf`. Returns `(value, next_index)`.
#[inline]
fn scan_and_parse_value(
    body: &str,
    i: usize,
    end: usize,
    line_no: usize,
) -> Result<(f64, usize), ParseError> {
    let bytes = body.as_bytes();
    let first = bytes[i];
    if first.is_ascii_digit() {
        let mut acc = u64::from(first - b'0');
        let mut j = i + 1;
        let mut overflow = false;
        while j < end {
            let d = bytes[j].wrapping_sub(b'0');
            if d < 10 {
                let next = acc * 10 + u64::from(d);
                if next > MAX_EXACT_F64_INT {
                    overflow = true;
                    break;
                }
                acc = next;
                j += 1;
            } else {
                break;
            }
        }
        // Hot path #1: plain non-negative integer (counters, histogram
        // buckets).
        if !overflow && (j == end || is_space(bytes[j])) {
            #[expect(
                clippy::cast_precision_loss,
                reason = "acc <= 2^53 - 1 is exact in f64"
            )]
            return Ok((acc as f64, j));
        }

        // Hot path #2: Clinger's exact decimal / scientific float path.
        if !overflow && let Some((val, next_j)) = parse_decimal_tail(bytes, j, end, acc, false) {
            return Ok((val, next_j));
        }

        while j < end && !is_space(bytes[j]) {
            j += 1;
        }
        let tok = str_from(body, i, j);
        let value = parse_value_slow(tok)
            .ok_or_else(|| ParseError::new(line_no, format!("invalid value: {tok:?}")))?;
        return Ok((value, j));
    }
    scan_and_parse_signed_or_slow(body, i, end, line_no)
}

#[cold]
fn scan_and_parse_signed_or_slow(
    body: &str,
    i: usize,
    end: usize,
    line_no: usize,
) -> Result<(f64, usize), ParseError> {
    let bytes = body.as_bytes();
    let first = bytes[i];
    if (first == b'-' || first == b'+') && i + 1 < end && bytes[i + 1].is_ascii_digit() {
        let neg = first == b'-';
        let mut acc = u64::from(bytes[i + 1] - b'0');
        let mut j = i + 2;
        let mut overflow = false;
        while j < end {
            let d = bytes[j].wrapping_sub(b'0');
            if d < 10 {
                let next = acc * 10 + u64::from(d);
                if next > MAX_EXACT_F64_INT {
                    overflow = true;
                    break;
                }
                acc = next;
                j += 1;
            } else {
                break;
            }
        }
        if !overflow && (j == end || is_space(bytes[j])) {
            #[expect(
                clippy::cast_precision_loss,
                reason = "acc <= 2^53 - 1 is exact in f64"
            )]
            let v = acc as f64;
            return Ok((if neg { -v } else { v }, j));
        }
        if !overflow && let Some((val, next_j)) = parse_decimal_tail(bytes, j, end, acc, neg) {
            return Ok((val, next_j));
        }
    }
    let mut j = i + 1;
    while j < end && !is_space(bytes[j]) {
        j += 1;
    }
    let tok = str_from(body, i, j);
    let value = parse_value_slow(tok)
        .ok_or_else(|| ParseError::new(line_no, format!("invalid value: {tok:?}")))?;
    Ok((value, j))
}

/// Finish parsing `.frac` and/or `e±exp` after the integer significand `acc`
/// (`<= 2^53 - 1`), returning `Some((val, next_j))` only when Clinger's exact
/// IEEE-754 conditions hold (single rounding on exact operands).
#[inline]
fn parse_decimal_tail(
    bytes: &[u8],
    mut j: usize,
    end: usize,
    mut acc: u64,
    neg: bool,
) -> Option<(f64, usize)> {
    let mut frac_digits: i32 = 0;
    if j < end && bytes[j] == b'.' {
        j += 1;
        while j < end {
            let d = bytes[j].wrapping_sub(b'0');
            if d < 10 {
                let next = acc * 10 + u64::from(d);
                if next > MAX_EXACT_F64_INT {
                    return None;
                }
                acc = next;
                frac_digits += 1;
                j += 1;
            } else {
                break;
            }
        }
    }

    let mut parsed_exp: i32 = 0;
    if j < end && (bytes[j] == b'e' || bytes[j] == b'E') {
        j += 1;
        let exp_neg = if j < end && bytes[j] == b'-' {
            j += 1;
            true
        } else if j < end && bytes[j] == b'+' {
            j += 1;
            false
        } else {
            false
        };
        let exp_start = j;
        while j < end {
            let d = bytes[j].wrapping_sub(b'0');
            if d < 10 {
                parsed_exp = parsed_exp.saturating_mul(10).saturating_add(i32::from(d));
                j += 1;
            } else {
                break;
            }
        }
        if j == exp_start || parsed_exp > 99 {
            return None;
        }
        if exp_neg {
            parsed_exp = -parsed_exp;
        }
    }

    if j < end && !is_space(bytes[j]) {
        return None;
    }

    let exp = parsed_exp - frac_digits;
    if !(-22..=22).contains(&exp) {
        return None;
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "acc <= 2^53 - 1 is exact in f64"
    )]
    let mut val = acc as f64;
    if exp > 0 {
        #[expect(clippy::cast_sign_loss, reason = "exp checked > 0 and <= 22")]
        {
            val *= EXACT_POW10[exp as usize];
        }
    } else if exp < 0 {
        #[expect(clippy::cast_sign_loss, reason = "-exp checked > 0 and <= 22")]
        {
            val /= EXACT_POW10[(-exp) as usize];
        }
    }
    if neg {
        val = -val;
    }
    Some((val, j))
}

/// Parse trailing optional timestamp and/or `OpenMetrics` exemplar after the
/// value token.
#[cold]
fn parse_trailing(
    body: &str,
    mut i: usize,
    end: usize,
    line_no: usize,
    default_timestamp_ms: i64,
    timestamps: Timestamps,
) -> Result<(i64, bool), ParseError> {
    let bytes = body.as_bytes();
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    let mut timestamp = default_timestamp_ms;
    let mut has_explicit_timestamp = false;
    // Only `OpenMetrics` has exemplars (`# {...} v`); upstream's Prometheus
    // text lexer rejects a `#` after the value or timestamp.
    let exemplar = |i: usize| timestamps.openmetrics && bytes[i] == b'#';
    if i < end && !exemplar(i) {
        let ts_start = i;
        while i < end && !is_space(bytes[i]) {
            i += 1;
        }
        let ts_tok = str_from(body, ts_start, i);
        let parsed = if timestamps.openmetrics {
            parse_timestamp_seconds(ts_tok)
        } else {
            parse_timestamp(ts_tok)
        }
        .ok_or_else(|| ParseError::new(line_no, format!("invalid timestamp: {ts_tok:?}")))?;
        if timestamps.honor {
            timestamp = parsed;
            has_explicit_timestamp = true;
        }
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
    }
    if i < end {
        if !exemplar(i) {
            return Err(ParseError::new(
                line_no,
                format!("unexpected trailing content: {:?}", str_from(body, i, end)),
            ));
        }
        check_exemplar(body, i + 1, end, line_no)?;
    }
    Ok((timestamp, has_explicit_timestamp))
}

/// Check an `OpenMetrics` exemplar from just past its `#`:
/// ` {label="value",...} value [timestamp]`, the whole rest of the line. A
/// malformed exemplar fails the scrape, as in Prometheus; a valid one is
/// dropped, as this agent forwards samples only. Label names follow the same
/// rules as a series' (quoted names allowed), but a bare quoted string, a
/// metric name, is not allowed; the value and timestamp are `OpenMetrics`
/// floats, the timestamp finite.
#[cold]
#[inline(never)]
fn check_exemplar(body: &str, mut i: usize, end: usize, line_no: usize) -> Result<(), ParseError> {
    let bytes = body.as_bytes();
    let invalid = |what: &str| ParseError::new(line_no, format!("invalid exemplar: {what}"));
    let skip_spaces = |mut i: usize| {
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
        i
    };

    if i >= end || !is_space(bytes[i]) {
        return Err(invalid("expected ' {' after '#'"));
    }
    i = skip_spaces(i);
    if i >= end || bytes[i] != b'{' {
        return Err(invalid("expected '{' after '#'"));
    }
    i += 1;
    loop {
        i = skip_spaces(i);
        if i >= end {
            return Err(invalid("unterminated label set"));
        }
        if bytes[i] == b'}' {
            i += 1;
            break;
        }
        if is_name_start(bytes[i], false) {
            i = scan_name_continue(bytes, i + 1, end, false);
        } else if bytes[i] == b'"' {
            i = parse_quoted_name(body, i, end, line_no, "label")?.1;
            let after = skip_spaces(i);
            if after < end && matches!(bytes[after], b',' | b'}') {
                return Err(invalid("metric name not allowed"));
            }
        } else {
            return Err(invalid("expected label name"));
        }
        i = skip_spaces(i);
        if i >= end || bytes[i] != b'=' {
            return Err(invalid("expected '=' after label name"));
        }
        i = skip_spaces(i + 1);
        if i >= end || bytes[i] != b'"' {
            return Err(invalid("expected label value"));
        }
        i = skip_spaces(parse_label_value(body, i, end, line_no)?.1);
        if i < end && bytes[i] == b',' {
            i += 1;
        } else if i < end && bytes[i] == b'}' {
            i += 1;
            break;
        } else {
            return Err(invalid("expected ',' or '}' after label value"));
        }
    }

    let token = |start: usize| {
        let mut stop = start;
        while stop < end && !is_space(bytes[stop]) {
            stop += 1;
        }
        (str_from(body, start, stop), stop)
    };
    if i >= end || !is_space(bytes[i]) {
        return Err(invalid("expected a value after the labels"));
    }
    let (value, next) = token(skip_spaces(i));
    if value.is_empty() || parse_value_slow(value).is_none() {
        return Err(invalid(&format!("bad value {value:?}")));
    }
    i = skip_spaces(next);
    if i < end {
        let (ts, next) = token(i);
        if parse_timestamp_seconds(ts).is_none() {
            return Err(invalid(&format!("bad timestamp {ts:?}")));
        }
        if skip_spaces(next) < end {
            return Err(invalid("unexpected content after the timestamp"));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct OwnedLineOpts<'a> {
    body: &'a str,
    line_no: usize,
    default_timestamp_ms: i64,
    timestamps: Timestamps,
    compute_identity_hash: bool,
}

#[derive(Clone, Copy)]
struct PrevLabels<'a> {
    labels: &'a [Label],
    unescaped: u64,
    quoted: bool,
}

impl PrevLabels<'_> {
    const NONE: PrevLabels<'static> = PrevLabels {
        labels: &[],
        unescaped: 0,
        quoted: true,
    };
}

/// Parse a single (already delimited) line.
///
/// `start..end` is the line content excluding the newline and trailing `\r`.
/// Returns `Ok(None)` for blank and comment lines.
fn parse_line<'a>(
    opts: OwnedLineOpts<'a>,
    start: usize,
    end: usize,
    prev: &PrevLine<'a>,
    prev_labels: &[Label],
) -> Result<Option<(TimeSeries, PrevLine<'a>)>, ParseError> {
    let body = opts.body;
    let line_no = opts.line_no;
    let bytes = body.as_bytes();
    let mut i = start;

    // Skip leading whitespace.
    while i < end && is_space(bytes[i]) {
        i += 1;
    }

    // Blank or comment line (# HELP, # TYPE, # EOF, ...).
    if i >= end || bytes[i] == b'#' {
        return Ok(None);
    }

    // --- metric name ---
    // Consecutive lines overwhelmingly belong to the same metric family;
    // compare against the previously validated metric name via SIMD memcmp
    // before falling back to byte classification.
    let name_start = i;
    let prev_len = prev.metric_name.len();
    if prev_len > 0
        && bytes[i..end].starts_with(prev.metric_name)
        && (i + prev_len == end || !is_name_continue(bytes[i + prev_len], true))
    {
        i += prev_len;
    } else {
        if !is_name_start(bytes[i], true) {
            if bytes[i] == b'{' {
                return parse_quoted_metric_line(opts, name_start, end);
            }
            return Err(ParseError::new(
                line_no,
                format!("invalid start of metric name: {:?}", bytes[i] as char),
            ));
        }
        i = scan_name_continue(bytes, i + 1, end, true);
    }
    let metric_name_bytes = &bytes[name_start..i];
    let metric_name = str_from(body, name_start, i);
    // End of the series' raw identity bytes (name, extended past the label
    // set below). Hashed for staleness tracking while the line is cache-hot.
    let mut identity_end = i;

    // Reserve label slots: name + however many appear.
    // Headroom beyond typical exposition label counts: the scrape pipeline
    // appends job/instance/external labels and relabeling may add more —
    // sizing for that here avoids one realloc per series downstream.
    let mut labels: Vec<Label> = Vec::with_capacity(12);
    labels.push(Label::new(METRIC_NAME_LABEL, metric_name));

    // Optional whitespace between name and '{' or value.
    while i < end && is_space(bytes[i]) {
        i += 1;
    }

    // --- optional label set ---
    let mut unescaped_mask = 0u64;
    let mut quoted = false;
    if i < end && bytes[i] == b'{' {
        let (next, mask, line_quoted) = parse_labels(
            body,
            i + 1,
            end,
            line_no,
            &mut labels,
            PrevLabels {
                labels: prev_labels,
                unescaped: prev.unescaped_mask,
                quoted: prev.quoted,
            },
            !opts.timestamps.openmetrics,
        )?;
        i = next;
        unescaped_mask = mask;
        quoted = line_quoted;
        identity_end = i;
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
    } else if i == identity_end && i < end {
        return Err(ParseError::new(
            line_no,
            format!(
                "unexpected character after metric name: {:?}",
                bytes[i] as char
            ),
        ));
    }

    let series = finish_line(
        opts,
        labels,
        LineSpan {
            name_start,
            identity_end,
            value_start: i,
            end,
        },
    )?;
    Ok(Some((
        series,
        PrevLine {
            metric_name: metric_name_bytes,
            unescaped_mask,
            quoted,
        },
    )))
}

/// Byte offsets of a sample line, for [`finish_line`].
#[derive(Clone, Copy)]
struct LineSpan {
    /// Start of the series' raw identity bytes (metric name or `{`).
    name_start: usize,
    /// End of the identity bytes (past the name or the closing `}`).
    identity_end: usize,
    /// Start of the value (leading whitespace already skipped).
    value_start: usize,
    end: usize,
}

/// Parse a sample line's value and optional timestamp after its labels, and
/// assemble the series.
#[inline]
fn finish_line(
    opts: OwnedLineOpts<'_>,
    labels: Vec<Label>,
    span: LineSpan,
) -> Result<TimeSeries, ParseError> {
    let OwnedLineOpts {
        body,
        line_no,
        default_timestamp_ms,
        timestamps,
        compute_identity_hash,
    } = opts;
    let LineSpan {
        name_start,
        identity_end,
        value_start,
        end,
    } = span;
    // --- value ---
    if value_start >= end {
        return Err(ParseError::new(line_no, "missing value"));
    }
    let (value, i) = scan_and_parse_value(body, value_start, end, line_no)?;

    // --- optional timestamp / exemplar (rare: most lines end right after
    // value) ---
    let (timestamp, _) = if i < end {
        parse_trailing(body, i, end, line_no, default_timestamp_ms, timestamps)?
    } else {
        (default_timestamp_ms, false)
    };

    // The series' staleness identity: one hash over the contiguous raw
    // identity bytes (metric name through the closing '}'), computed here
    // where they sit in L1. Skipped completely when staleness tracking is off.
    let identity_hash = if compute_identity_hash {
        crate::hash::hash_bytes(&body.as_bytes()[name_start..identity_end])
    } else {
        0
    };

    Ok(TimeSeries {
        labels,
        sample: Sample { value, timestamp },
        identity_hash,
        histogram: None,
    })
}

/// Owned-path counterpart of [`parse_quoted_metric_into_batch`]: a line
/// whose metric name is quoted inside the braces (`{"my.metric", l="v"} 1`).
#[cold]
#[inline(never)]
fn parse_quoted_metric_line(
    opts: OwnedLineOpts<'_>,
    name_start: usize,
    end: usize,
) -> Result<Option<(TimeSeries, PrevLine<'_>)>, ParseError> {
    let body = opts.body;
    let line_no = opts.line_no;
    let timestamps = opts.timestamps;
    let bytes = body.as_bytes();
    let mut i = name_start + 1;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    let first = i;
    // The metric name if it comes first; otherwise, like upstream, it may
    // follow the labels (`{a="1", "m"}`): `__name__` stays empty, which no
    // quoted name can be, until `parse_quoted_label` finds it.
    let mut metric_name = CompactString::const_new("");
    if i < end && bytes[i] == b'"' {
        let (name, next) = parse_quoted_name(body, i, end, line_no, "metric")?;
        i = next;
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
        if ends_quoted_metric_name(bytes, i, end) {
            metric_name = name;
        } else {
            i = first;
        }
    }
    let mut labels: Vec<Label> = Vec::with_capacity(12);
    labels.push(Label {
        name: CompactString::const_new(METRIC_NAME_LABEL),
        value: metric_name,
    });
    let mut unescaped_mask = 0;
    if labels[0].value.is_empty() {
        let (next, mask, _) = parse_labels(
            body,
            i,
            end,
            line_no,
            &mut labels,
            PrevLabels::NONE,
            !timestamps.openmetrics,
        )?;
        i = next;
        unescaped_mask = mask;
        if labels[0].value.is_empty() {
            return Err(ParseError::new(line_no, "metric name not set"));
        }
    } else if i < end && bytes[i] == b'}' {
        i += 1;
    } else {
        i = finish_label_delimiter(bytes, i, end, line_no, !timestamps.openmetrics)?;
        if bytes[i - 1] != b'}' {
            let (next, mask, _) = parse_labels(
                body,
                i,
                end,
                line_no,
                &mut labels,
                PrevLabels::NONE,
                !timestamps.openmetrics,
            )?;
            i = next;
            unescaped_mask = mask;
        }
    }
    let identity_end = i;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    let series = finish_line(
        opts,
        labels,
        LineSpan {
            name_start,
            identity_end,
            value_start: i,
            end,
        },
    )?;
    Ok(Some((
        series,
        PrevLine {
            metric_name: &[],
            unescaped_mask,
            quoted: true,
        },
    )))
}

/// Parse a whole label whose name is quoted (`"my.label"="value"`) at the
/// opening `"` in `bytes[open]`, append it to `labels`, and return the index
/// past the `,` or `}` that follows it (or at the next label). A late metric
/// name (`{a="1", "m"}`) is stored in `labels[0]` instead. Kept out of
/// [`parse_labels`]' loop so the unquoted path compiles exactly as before.
#[cold]
#[inline(never)]
fn parse_quoted_label(
    body: &str,
    open: usize,
    end: usize,
    line_no: usize,
    labels: &mut Vec<Label>,
    seen: &mut Option<HashSet<CompactString>>,
    comma_optional: bool,
) -> Result<usize, ParseError> {
    let bytes = body.as_bytes();
    let (name, mut i) = parse_quoted_name(body, open, end, line_no, "label")?;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    // A quoted string followed by `,` or `}` is the metric name, if the line
    // has none yet (see `parse_quoted_metric_line`).
    if ends_quoted_metric_name(bytes, i, end) && labels[0].value.is_empty() {
        labels[0].value = name;
        return finish_label_delimiter(bytes, i, end, line_no, comma_optional);
    }
    check_label_name(&name, line_no, labels, seen.as_ref())?;
    if i >= end || bytes[i] != b'=' {
        return Err(ParseError::new(
            line_no,
            format!("expected '=' after label name {name:?}"),
        ));
    }
    i += 1;
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    if i >= end || bytes[i] != b'"' {
        return Err(ParseError::new(
            line_no,
            format!("expected '\"' to start value of label {name:?}"),
        ));
    }
    let (value, next, _) = parse_label_value(body, i, end, line_no)?;
    labels.push(Label {
        name: name.clone(),
        value,
    });
    record_label_name(&name, labels, seen);
    finish_label_delimiter(bytes, next, end, line_no, comma_optional)
}

/// Parse a quoted name (text format 1.0.0) at the opening `"` in
/// `bytes[open]`: label-value escapes, any UTF-8, not empty.
#[cold]
#[inline(never)]
fn parse_quoted_name(
    body: &str,
    open: usize,
    end: usize,
    line_no: usize,
    kind: &str,
) -> Result<(CompactString, usize), ParseError> {
    let (name, next, _) = parse_label_value(body, open, end, line_no)?;
    if name.is_empty() {
        return Err(ParseError::new(
            line_no,
            format!("{kind} name must not be empty"),
        ));
    }
    Ok((name, next))
}

/// Reject a label name that repeats one already parsed (including `__name__`,
/// which always occupies `labels[0]`), or that would take the series past
/// [`MAX_LABELS_PER_SERIES`].
///
/// `seen` is the duplicate index maintained by [`record_label_name`]; while it
/// is `None` the check is a linear scan over `labels`, which is cheaper for the
/// label counts real series carry.
#[inline]
fn check_label_name(
    name: &str,
    line_no: usize,
    labels: &[Label],
    seen: Option<&HashSet<CompactString>>,
) -> Result<(), ParseError> {
    let duplicate = match seen {
        Some(seen) => seen.contains(name),
        None => labels.iter().any(|l| l.name == name),
    };
    if duplicate {
        if name == METRIC_NAME_LABEL {
            return Err(ParseError::new(
                line_no,
                "label name '__name__' is not allowed inside braces",
            ));
        }
        return Err(ParseError::new(
            line_no,
            format!("duplicate label name: {name:?}"),
        ));
    }
    if labels.len() >= MAX_LABELS_PER_SERIES {
        return Err(ParseError::new(
            line_no,
            format!("too many labels (limit {MAX_LABELS_PER_SERIES})"),
        ));
    }
    Ok(())
}

/// Record `name` (just appended to `labels`) in the duplicate index, building
/// the index once the line crosses [`DUPLICATE_SCAN_LINEAR_LIMIT`] labels —
/// past that the linear scan in [`check_label_name`] would be quadratic.
fn record_label_name(name: &str, labels: &[Label], seen: &mut Option<HashSet<CompactString>>) {
    match seen {
        Some(seen) => {
            seen.insert(CompactString::new(name));
        }
        // Seeded from what was parsed so far, `__name__` included (braces may
        // not repeat it anyway).
        None if labels.len() > DUPLICATE_SCAN_LINEAR_LIMIT => {
            *seen = Some(labels.iter().map(|l| l.name.clone()).collect());
        }
        None => {}
    }
}

/// Try matching the label at `bytes[i..end]` against `prev_label` (name, and
/// value if `prev_unescaped`). Returns `Ok(Some((next_i, unescaped)))` when the
/// name matched `prev_label.name` followed by `="`, or `Ok(None)` to fall back
/// to general parsing.
#[inline]
fn try_parse_prev_label(
    body: &str,
    i: usize,
    end: usize,
    line_no: usize,
    prev_label: &Label,
    prev_unescaped: bool,
    labels: &mut Vec<Label>,
) -> Result<Option<(usize, bool)>, ParseError> {
    let bytes = body.as_bytes();
    let pname = prev_label.name.as_bytes();
    if end - i <= pname.len() + 1
        || &bytes[i..i + pname.len()] != pname
        || bytes[i + pname.len()] != b'='
        || bytes[i + pname.len() + 1] != b'"'
    {
        return Ok(None);
    }
    let quote_pos = i + pname.len() + 1;
    let content_start = quote_pos + 1;
    if prev_unescaped {
        let pval = prev_label.value.as_bytes();
        if end - content_start > pval.len()
            && &bytes[content_start..content_start + pval.len()] == pval
            && bytes[content_start + pval.len()] == b'"'
        {
            labels.push(prev_label.clone());
            return Ok(Some((content_start + pval.len() + 1, true)));
        }
    }
    let (value, next, unescaped) = parse_label_value(body, quote_pos, end, line_no)?;
    labels.push(Label {
        name: prev_label.name.clone(),
        value,
    });
    Ok(Some((next, unescaped)))
}

/// Parse the labels of a label set from `bytes[start]`, just past the `{` (or
/// past the `,` after a quoted metric name). Returns `(index_past_close_brace,
/// unescaped_value_bitmask, saw_quoted_name)`.
fn parse_labels(
    body: &str,
    start: usize,
    end: usize,
    line_no: usize,
    labels: &mut Vec<Label>,
    prev: PrevLabels<'_>,
    comma_optional: bool,
) -> Result<(usize, u64, bool), ParseError> {
    let bytes = body.as_bytes();
    let mut i = start;
    // Duplicate-name index, built only once a line carries more labels than
    // `DUPLICATE_SCAN_LINEAR_LIMIT`; below that the linear scan is cheaper.
    let mut seen: Option<HashSet<CompactString>> = None;
    let mut matched_prev_names = !prev.quoted;
    let mut unescaped_mask = 0u64;
    let mut quoted = false;

    loop {
        // Skip whitespace.
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
        if i >= end {
            return Err(ParseError::new(
                line_no,
                "unterminated label set (expected '}')",
            ));
        }
        // Closing brace (possibly after a trailing comma or empty set).
        if bytes[i] == b'}' {
            return Ok((i + 1, unescaped_mask, quoted));
        }

        let k = labels.len();
        // Fast path: match the label name (and value if escape-free) at the
        // same position in the previous line. While `matched_prev_names` holds
        // and `k <= DUPLICATE_SCAN_LINEAR_LIMIT`, `prev.labels[..=k]` was
        // already validated unique and non-`__name__`.
        if matched_prev_names
            && k <= DUPLICATE_SCAN_LINEAR_LIMIT
            && let Some(prev_label) = prev.labels.get(k)
            && let Some((next, unescaped)) = try_parse_prev_label(
                body,
                i,
                end,
                line_no,
                prev_label,
                (prev.unescaped & (1u64 << k)) != 0,
                labels,
            )?
        {
            i = next;
            if unescaped {
                unescaped_mask |= 1u64 << k;
            }
            if i < end && bytes[i] == b',' {
                i += 1;
                continue;
            }
            if i < end && bytes[i] == b'}' {
                return Ok((i + 1, unescaped_mask, quoted));
            }
            i = finish_label_delimiter(bytes, i, end, line_no, comma_optional)?;
            if bytes[i - 1] == b'}' {
                return Ok((i, unescaped_mask, quoted));
            }
            continue;
        }
        matched_prev_names = false;

        // --- label name ---
        if !is_name_start(bytes[i], false) {
            if bytes[i] == b'"' {
                quoted = true;
                i = parse_quoted_label(body, i, end, line_no, labels, &mut seen, comma_optional)?;
                if bytes[i - 1] == b'}' {
                    return Ok((i, unescaped_mask, quoted));
                }
                continue;
            }
            return Err(ParseError::new(
                line_no,
                format!("invalid start of label name: {:?}", bytes[i] as char),
            ));
        }
        let name_start = i;
        i = scan_name_continue(bytes, i + 1, end, false);
        let name = str_from(body, name_start, i);

        check_label_name(name, line_no, labels, seen.as_ref())?;

        // Optional whitespace, then '='.
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
        if i >= end || bytes[i] != b'=' {
            return Err(ParseError::new(
                line_no,
                format!("expected '=' after label name {name:?}"),
            ));
        }
        i += 1;
        // Optional whitespace, then opening quote.
        while i < end && is_space(bytes[i]) {
            i += 1;
        }
        if i >= end || bytes[i] != b'"' {
            return Err(ParseError::new(
                line_no,
                format!("expected '\"' to start value of label {name:?}"),
            ));
        }

        // --- label value (double-quoted) ---
        let (value, next, unescaped) = parse_label_value(body, i, end, line_no)?;
        i = next;

        labels.push(Label::new(name, value));
        if unescaped && k <= DUPLICATE_SCAN_LINEAR_LIMIT {
            unescaped_mask |= 1u64 << k;
        }
        record_label_name(name, labels, &mut seen);

        i = finish_label_delimiter(bytes, i, end, line_no, comma_optional)?;
        if bytes[i - 1] == b'}' {
            return Ok((i, unescaped_mask, quoted));
        }
    }
}

/// Past the delimiter after a label value: a `,` or the closing `}` (with
/// optional whitespace), or, if `comma_optional` (the Prometheus format), at
/// the next label when there is no comma.
#[inline]
fn finish_label_delimiter(
    bytes: &[u8],
    mut i: usize,
    end: usize,
    line_no: usize,
    comma_optional: bool,
) -> Result<usize, ParseError> {
    while i < end && is_space(bytes[i]) {
        i += 1;
    }
    if i < end && matches!(bytes[i], b',' | b'}') {
        return Ok(i + 1);
    }
    no_label_delimiter(bytes, i, end, line_no, comma_optional)
}

/// [`finish_label_delimiter`] when neither `,` nor `}` follows a label.
#[cold]
#[inline(never)]
fn no_label_delimiter(
    bytes: &[u8],
    i: usize,
    end: usize,
    line_no: usize,
    comma_optional: bool,
) -> Result<usize, ParseError> {
    if i >= end {
        return Err(ParseError::new(
            line_no,
            "unterminated label set (expected '}')",
        ));
    }
    // Upstream's Prometheus text parser makes the comma optional:
    // `{a="1" b="2"}` and `{a="1"b="2"}` are two labels. Whatever follows is
    // parsed as the next label (and rejected there if it is not one).
    if comma_optional {
        return Ok(i);
    }
    Err(ParseError::new(
        line_no,
        format!(
            "expected ',' or '}}' after label value, found {:?}",
            bytes[i] as char
        ),
    ))
}

/// Parse a double-quoted label value starting at `bytes[open]` (the opening
/// `"`). Returns `(decoded_value, index_past_closing_quote, was_unescaped)`.
///
/// Fast path: when the value contains no backslash, the raw slice is copied
/// directly into a [`CompactString`]. Slow path (backslash present) decodes
/// escapes via [`unescape_quoted_into`].
fn parse_label_value(
    body: &str,
    open: usize,
    end: usize,
    line_no: usize,
) -> Result<(CompactString, usize, bool), ParseError> {
    let bytes = body.as_bytes();
    debug_assert_eq!(bytes[open], b'"');
    let content_start = open + 1;
    let Some(offset) = memchr::memchr2(b'"', b'\\', &bytes[content_start..end]) else {
        return Err(ParseError::new(
            line_no,
            "unterminated label value (missing closing '\"')",
        ));
    };
    let i = content_start + offset;
    if bytes[i] == b'"' {
        let s = utf8_from(body, content_start, i, line_no)?;
        // Values up to 24 bytes are stored inline — no allocation.
        return Ok((CompactString::from(s), i + 1, true));
    }

    let mut decoded = String::new();
    let close = unescape_quoted_into(body, content_start, i, end, line_no, &mut decoded)?;
    Ok((decoded.into(), close + 1, false))
}

#[cold]
fn parse_value_slow(tok: &str) -> Option<f64> {
    openmetrics_float::parse_go(tok)
}

/// Parse an `OpenMetrics` timestamp token, seconds since the epoch (integer
/// or fractional), into milliseconds. Like Prometheus, the milliseconds are
/// truncated, not rounded.
fn parse_timestamp_seconds(tok: &str) -> Option<i64> {
    if tok.is_empty()
        || !tok
            .bytes()
            .all(|b| b.is_ascii_digit() || b"+-.eE".contains(&b))
    {
        return None;
    }
    let ms = (tok.parse::<f64>().ok()? * 1000.0).trunc();
    // `i64::MAX` rounds up to `2^63` in `f64`, so use `<` on the upper bound.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        reason = "range is checked before the cast; `< i64::MAX as f64` rejects 2^63"
    )]
    (ms.is_finite() && ms >= i64::MIN as f64 && ms < i64::MAX as f64).then_some(ms as i64)
}

/// Parse a Prometheus text-format timestamp: an integer number of
/// milliseconds since the epoch.
fn parse_timestamp(tok: &str) -> Option<i64> {
    // Upstream lexes `[0-9]+` and parses it with `strconv.ParseInt`: no sign,
    // no fraction, no exponent.
    if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    tok.parse::<i64>().ok()
}

/// Slice `body[start..end]`, assuming offsets lie on ASCII/char boundaries
/// (metric names, numeric tokens).
#[inline]
fn str_from(body: &str, start: usize, end: usize) -> &str {
    body.get(start..end).unwrap_or("")
}

/// Slice `body[start..end]`, returning a parse error if offsets do not lie on
/// UTF-8 char boundaries.
#[inline]
fn utf8_from(body: &str, start: usize, end: usize, line_no: usize) -> Result<&str, ParseError> {
    body.get(start..end)
        .ok_or_else(|| ParseError::new(line_no, "invalid UTF-8 boundary in label value"))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    const TS: i64 = 1_700_000_000_000;

    /// Find the value of `name` among a series' labels.
    fn label<'a>(ts: &'a TimeSeries, name: &str) -> Option<&'a str> {
        ts.labels
            .iter()
            .find(|l| l.name == name)
            .map(|l| l.value.as_str())
    }

    /// Convenience: metric name of a series.
    fn metric(ts: &TimeSeries) -> &str {
        label(ts, METRIC_NAME_LABEL).expect("series has a metric name")
    }

    #[test]
    fn realistic_scrape_body() -> Result<(), ParseError> {
        let body = "\
# HELP http_requests_total The total number of HTTP requests.
# TYPE http_requests_total counter
http_requests_total{method=\"post\",code=\"200\"} 1027 1395066363000
http_requests_total{method=\"post\",code=\"400\"}    3 1395066363000
# HELP node_load1 1m load average
# TYPE node_load1 gauge
node_load1 0.42
# TYPE request_duration_seconds histogram
request_duration_seconds_bucket{le=\"0.1\"} 24054
request_duration_seconds_bucket{le=\"0.5\"} 129389
request_duration_seconds_bucket{le=\"+Inf\"} 144320
request_duration_seconds_sum 53423
request_duration_seconds_count 144320
# TYPE rpc_duration_seconds summary
rpc_duration_seconds{quantile=\"0.5\"} 4773
rpc_duration_seconds{quantile=\"0.99\"} 76656
rpc_duration_seconds_sum 1.7560473e+07
rpc_duration_seconds_count 2693
";
        let series = parse(body, TS, true)?;
        assert_eq!(series.len(), 12);

        // First line: labels ordered __name__, method, code.
        let first = &series[0];
        assert_eq!(
            first
                .labels
                .iter()
                .map(|l| l.name.as_str())
                .collect::<Vec<_>>(),
            vec!["__name__", "method", "code"]
        );
        assert_eq!(metric(first), "http_requests_total");
        assert_eq!(label(first, "method"), Some("post"));
        assert_eq!(label(first, "code"), Some("200"));
        assert!((first.sample.value - 1027.0).abs() < f64::EPSILON);
        assert_eq!(first.sample.timestamp, 1_395_066_363_000);

        // Gauge with no labels and a default timestamp.
        let load = series
            .iter()
            .find(|s| metric(s) == "node_load1")
            .expect("load series");
        assert_eq!(load.labels.len(), 1);
        assert_eq!(load.sample.timestamp, TS);
        assert!((load.sample.value - 0.42).abs() < 1e-9);

        // +Inf bucket.
        let inf = series
            .iter()
            .find(|s| label(s, "le") == Some("+Inf"))
            .expect("inf bucket");
        assert!((inf.sample.value - 144_320.0).abs() < f64::EPSILON);

        // Scientific notation sum.
        let sum = series
            .iter()
            .find(|s| metric(s) == "rpc_duration_seconds_sum")
            .expect("rpc sum");
        assert!((sum.sample.value - 1.756_047_3e7).abs() < 1.0);

        Ok(())
    }

    #[test]
    fn escapes_in_label_values() -> Result<(), ParseError> {
        let body = r#"metric{a="back\\slash",b="quote\"here",c="new\nline"} 1"#;
        let series = parse(body, TS, true)?;
        assert_eq!(series.len(), 1);
        let s = &series[0];
        assert_eq!(label(s, "a"), Some("back\\slash"));
        assert_eq!(label(s, "b"), Some("quote\"here"));
        assert_eq!(label(s, "c"), Some("new\nline"));
        Ok(())
    }

    #[test]
    fn utf8_and_special_chars_in_values() -> Result<(), ParseError> {
        let body = "metric{a=\"héllo→世界\",b=\"has{brace}and,comma and space\"} 1";
        let series = parse(body, TS, true)?;
        let s = &series[0];
        assert_eq!(label(s, "a"), Some("héllo→世界"));
        assert_eq!(label(s, "b"), Some("has{brace}and,comma and space"));
        Ok(())
    }

    #[test]
    fn no_labels_empty_braces_and_trailing_comma() -> Result<(), ParseError> {
        let s1 = parse("metric 5", TS, true)?;
        assert_eq!(s1[0].labels.len(), 1);

        let s2 = parse("metric{} 5", TS, true)?;
        assert_eq!(s2[0].labels.len(), 1);

        let s3 = parse("metric{a=\"b\",} 5", TS, true)?;
        assert_eq!(s3[0].labels.len(), 2);
        assert_eq!(label(&s3[0], "a"), Some("b"));

        // Empty label value.
        let s4 = parse("metric{a=\"\"} 5", TS, true)?;
        assert_eq!(label(&s4[0], "a"), Some(""));
        Ok(())
    }

    #[test]
    fn value_forms() -> Result<(), ParseError> {
        let cases = [
            ("m 5", 5.0),
            ("m 5.5", 5.5),
            ("m -3", -3.0),
            ("m 1.5e3", 1500.0),
            ("m 1.5E-3", 0.0015),
            ("m +Inf", f64::INFINITY),
            ("m Inf", f64::INFINITY),
            ("m +inf", f64::INFINITY),
            ("m -Inf", f64::NEG_INFINITY),
        ];
        for (body, expected) in cases {
            let s = parse(body, TS, true)?;
            let got = s[0].sample.value;
            let ok = if expected.is_infinite() {
                got.is_infinite() && got.is_sign_positive() == expected.is_sign_positive()
            } else {
                (got - expected).abs() < 1e-9
            };
            assert!(ok, "body {body:?}: got {got}, expected {expected}");
        }

        // NaN case variants: check they parse to NaN.
        for body in ["m NaN", "m nan", "m NAN"] {
            let s = parse(body, TS, true)?;
            assert!(s[0].sample.value.is_nan(), "body {body:?} should be NaN");
        }
        Ok(())
    }

    #[test]
    fn timestamps() -> Result<(), ParseError> {
        // Present milliseconds.
        let s = parse("m 1 1395066363000", TS, true)?;
        assert_eq!(s[0].sample.timestamp, 1_395_066_363_000);

        // Absent: default used.
        let s = parse("m 1", TS, true)?;
        assert_eq!(s[0].sample.timestamp, TS);

        // Upstream lexes a timestamp as `[0-9]+` and parses it as an int64:
        // a sign, fraction or exponent fails the scrape, even when the
        // timestamp would be ignored.
        for ts in [
            "-1000",
            "+1000",
            "1.5",
            "1395066363.123",
            "1.5e0",
            "1e3",
            "9223372036854775808",
        ] {
            for honor in [true, false] {
                let body = format!("m 1 {ts}\n");
                let err = parse(&body, TS, honor).expect_err(ts);
                assert!(err.message.contains("invalid timestamp"), "{ts}: {err}");
                assert_eq!(
                    parse_batch(&body, TS, honor).expect_err(ts).to_string(),
                    err.to_string()
                );
            }
        }
        let s = parse("m 1 9223372036854775807", TS, true)?;
        assert_eq!(s[0].sample.timestamp, i64::MAX);

        Ok(())
    }

    #[test]
    fn honor_timestamps_false_forces_default() -> Result<(), ParseError> {
        let s = parse("m 1 1395066363000", TS, false)?;
        assert_eq!(s[0].sample.timestamp, TS);

        let s = parse("m 1", TS, false)?;
        assert_eq!(s[0].sample.timestamp, TS);
        Ok(())
    }

    #[test]
    fn exemplars() -> Result<(), ParseError> {
        // OpenMetrics: an exemplar after the value, or the timestamp.
        let s = parse_openmetrics("m 1 # {trace_id=\"abc\"} 1.0\n# EOF\n", TS, true)?;
        assert!((s[0].sample.value - 1.0).abs() < f64::EPSILON);
        assert_eq!(s[0].sample.timestamp, TS);
        let s = parse_openmetrics("m 1 1.5 # {trace_id=\"abc\"} 1.0 1520\n# EOF\n", TS, true)?;
        assert_eq!(s[0].sample.timestamp, 1500);

        // Valid exemplars are dropped, malformed ones fail the scrape, as in
        // Prometheus: empty, quoted-name, trailing-comma and multi-label sets,
        // special float values.
        for line in [
            "m 1 # {} 1",
            "m 1 # {\"trace.id\"=\"abc\"} NaN",
            "m 1 # {a=\"1\",b=\"2\",} +Inf 17",
            "m 1 # { a = \"1\" } -1e3",
        ] {
            parse_both_openmetrics(&format!("{line}\n# EOF\n"))
                .map_err(|e| ParseError::new(0, format!("{line:?}: {e}")))?;
        }
        for line in [
            "m 1 #",
            "m 1 # ",
            "m 1 #{a=\"1\"} 1",
            "m 1 # a=\"1\" 1",
            "m 1 # {a=\"1\"}",
            "m 1 # {a=\"1\"} ",
            "m 1 # {a=\"1\"}1",
            "m 1 # {a=\"1\" 1",
            "m 1 # {a=1} 1",
            "m 1 # {a} 1",
            "m 1 # {\"m\"} 1",
            "m 1 # {a=\"1\" b=\"2\"} 1",
            "m 1 # {a=\"1\"} x",
            "m 1 # {a=\"1\"} 1 x",
            "m 1 # {a=\"1\"} 1 NaN",
            "m 1 # {a=\"1\"} 1 2 3",
        ] {
            assert!(
                parse_both_openmetrics(&format!("{line}\n# EOF\n")).is_err(),
                "accepted {line:?}"
            );
        }

        // The Prometheus format has no exemplars: upstream rejects a `#`
        // after the value or timestamp.
        for body in [
            "m 1 # {trace_id=\"abc\"} 1.0\n",
            "m 1 1500 # {trace_id=\"abc\"} 1.0 1520\n",
            "m 1 #\n",
            "m{a=\"b\"} 1 1500 # comment\n",
        ] {
            let err = parse(body, TS, true).expect_err(body);
            assert_eq!(
                parse_batch(body, TS, true).expect_err(body).to_string(),
                err.to_string()
            );
        }
        Ok(())
    }

    #[test]
    fn empty_and_comment_only_bodies() -> Result<(), ParseError> {
        assert_eq!(parse("", TS, true)?, Vec::<TimeSeries>::new());
        assert_eq!(parse("   \n\t\n  \n", TS, true)?, Vec::<TimeSeries>::new());
        assert_eq!(
            parse("# HELP x\n# TYPE x counter\n", TS, true)?,
            Vec::<TimeSeries>::new()
        );
        // Indented comment.
        assert_eq!(
            parse("   # a comment\n", TS, true)?,
            Vec::<TimeSeries>::new()
        );
        Ok(())
    }

    #[test]
    fn openmetrics_eof_skipped() -> Result<(), ParseError> {
        let s = parse("m 1\n# EOF\n", TS, true)?;
        assert_eq!(s.len(), 1);
        Ok(())
    }

    #[test]
    fn unescaped_newlines_inside_quotes() -> Result<(), ParseError> {
        let body = "a{x=\"1\n2\",y=\"3\"} 1\na{x=\"1\n2\",y=\"4\n\"} 2 \
                    5\r\na{x=\"1\n2\",y=\"4\n\"} 3\n{\"q\n\"} 4\nb 5\n";
        let series = parse(body, TS, true)?;
        assert_eq!(parse_batch(body, TS, true)?.to_timeseries(), series);
        let values: Vec<f64> = series.iter().map(|s| s.sample.value).collect();
        assert_eq!(values, [1.0, 2.0, 3.0, 4.0, 5.0]);
        assert_eq!(series[0].labels[1], Label::new("x", "1\n2"));
        assert_eq!(series[1].labels[2], Label::new("y", "4\n"));
        assert_eq!(series[1].sample.timestamp, 5);
        assert_eq!(series[3].labels[0], Label::new("__name__", "q\n"));

        // Errors after such a sample still name the right line.
        for body in ["a{x=\"1\n2\"} 1\nb\n", "a{x=\"1\n2\"} 1\nb"] {
            assert_eq!(parse(body, TS, true).expect_err("no value").line(), 3);
            assert_eq!(parse_batch(body, TS, true).expect_err("no value").line(), 3);
        }
        for bad in [
            "a{x=\"1\n2} 1\n",
            "a{x=\"1\\\n2\"} 1\n",
            "a{x=\"1\n2\"}\n",
            "a{\n} 1\n",
        ] {
            assert!(parse(bad, TS, true).is_err(), "{bad:?}");
            assert!(parse_batch(bad, TS, true).is_err(), "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn invalid_utf8_is_only_accepted_in_plain_comments() {
        let text = |body: &'static [u8]| body_text(body, TextFormat::Prometheus);
        assert!(matches!(
            text(b"a 1\n"),
            Ok(std::borrow::Cow::Borrowed("a 1\n"))
        ));
        assert_eq!(
            text(b"# caf\xe9\na 1\n").expect("comment"),
            "# caf\u{fffd}\na 1\n"
        );
        for bad in [
            &b"# HELP a caf\xe9\na 1\n"[..],
            b"# ok \xe9\na{x=\"\xe9\"} 1\n",
            b" # \xe9\n",
        ] {
            assert!(text(bad).is_err(), "{}", bad.escape_ascii());
        }
        assert!(body_text(b"# \xe9\n# EOF\n", TextFormat::OpenMetrics).is_err());
    }

    #[test]
    fn crlf_line_endings() -> Result<(), ParseError> {
        let s = parse("m 1\r\nn 2\r\n", TS, true)?;
        assert_eq!(s.len(), 2);
        assert_eq!(metric(&s[0]), "m");
        assert_eq!(metric(&s[1]), "n");
        Ok(())
    }

    #[test]
    fn metric_name_with_colon() -> Result<(), ParseError> {
        let s = parse("my:custom:metric 1", TS, true)?;
        assert_eq!(metric(&s[0]), "my:custom:metric");
        Ok(())
    }

    #[test]
    fn whitespace_tolerance() -> Result<(), ParseError> {
        let s = parse("m { a = \"b\" , c = \"d\" }  5  1500", TS, true)?;
        assert_eq!(label(&s[0], "a"), Some("b"));
        assert_eq!(label(&s[0], "c"), Some("d"));
        assert_eq!(s[0].sample.timestamp, 1500);
        Ok(())
    }

    // --- error cases ---

    fn err_line(body: &str) -> usize {
        parse(body, TS, true).expect_err("should fail").line()
    }

    #[test]
    fn error_bad_metric_name() {
        assert!(parse("1metric 5", TS, true).is_err());
        assert!(parse("@metric 5", TS, true).is_err());
    }

    #[test]
    fn error_bad_label_name() {
        assert!(parse("m{1a=\"b\"} 5", TS, true).is_err());
        assert!(parse("m{a-b=\"c\"} 5", TS, true).is_err());
    }

    #[test]
    fn error_unterminated_quote() {
        assert!(parse("m{a=\"b} 5", TS, true).is_err());
        assert!(parse("m{a=\"b\\\"} 5", TS, true).is_err());
    }

    #[test]
    fn unknown_escapes_are_kept_as_written() {
        // Prometheus' lexer accepts any `\X` in a label value and only
        // rewrites `\\`, `\"` and `\n`; failing the scrape would lose the
        // whole target (e.g. Windows paths like `C:\temp`).
        for (body, expected) in [
            (r#"m{a="b\tc"} 5"#, r"b\tc"),
            (r#"m{path="C:\temp"} 5"#, r"C:\temp"),
            (r#"m{a="\é\\\n"} 5"#, "\\é\\\n"),
        ] {
            let owned = parse(body, TS, true).expect("unknown escape kept");
            let value = &owned[0]
                .labels
                .iter()
                .find(|l| l.name != "__name__")
                .unwrap()
                .value;
            assert_eq!(value, expected, "{body}");
            assert_eq!(
                parse_batch(body, TS, true)
                    .expect("batch parses")
                    .to_timeseries(),
                owned
            );
        }
    }

    #[test]
    fn error_duplicate_label() {
        let e = parse("m{a=\"1\",a=\"2\"} 5", TS, true).expect_err("dup");
        assert!(
            e.message().contains("duplicate"),
            "message: {}",
            e.message()
        );
    }

    /// Duplicates are still caught past the point where the linear scan is
    /// swapped for the hash-set index.
    #[test]
    fn error_duplicate_label_beyond_linear_scan() {
        let mut line = String::from("m{");
        for n in 0..DUPLICATE_SCAN_LINEAR_LIMIT + 8 {
            let _ = write!(line, "l{n}=\"1\",");
        }
        line.push_str("l0=\"2\"} 5");
        let e = parse(&line, TS, true).expect_err("dup");
        assert!(
            e.message().contains("duplicate"),
            "message: {}",
            e.message()
        );
    }

    #[test]
    fn error_too_many_labels() {
        let mut line = String::from("m{");
        for n in 0..MAX_LABELS_PER_SERIES {
            let _ = write!(line, "l{n}=\"1\",");
        }
        line.push_str("} 5");
        let e = parse(&line, TS, true).expect_err("label limit");
        assert!(
            e.message().contains("too many labels"),
            "message: {}",
            e.message()
        );
        // One below the cap (the `__name__` label fills the last slot) parses.
        let mut ok = String::from("m{");
        for n in 0..MAX_LABELS_PER_SERIES - 1 {
            let _ = write!(ok, "l{n}=\"1\",");
        }
        ok.push_str("} 5");
        let series = parse(&ok, TS, true).expect("at limit");
        assert_eq!(series[0].labels.len(), MAX_LABELS_PER_SERIES);
    }

    #[test]
    fn error_name_label_in_braces() {
        let e = parse("m{__name__=\"x\"} 5", TS, true).expect_err("name in braces");
        assert!(e.message().contains("__name__"), "message: {}", e.message());
    }

    #[test]
    fn error_missing_value() {
        assert!(parse("m", TS, true).is_err());
        assert!(parse("m{a=\"b\"}", TS, true).is_err());
        assert!(parse("m   ", TS, true).is_err());
    }

    #[test]
    fn error_bad_value() {
        assert!(parse("m notanumber", TS, true).is_err());
        assert!(parse("m 5x", TS, true).is_err());
    }

    #[test]
    fn error_garbage_after_timestamp() {
        // Non-exemplar trailing content is an error.
        assert!(parse("m 1 1500 garbage", TS, true).is_err());
    }

    #[test]
    fn error_bad_timestamp() {
        assert!(parse("m 1 notanumber", TS, true).is_err());
    }

    #[test]
    fn error_missing_equals() {
        assert!(parse("m{a \"b\"} 5", TS, true).is_err());
        assert!(parse("m{a} 5", TS, true).is_err());
    }

    #[test]
    fn error_line_number_is_reported() {
        // Third line is malformed.
        let body = "m 1\nn 2\n@bad 3\n";
        assert_eq!(err_line(body), 3);
    }

    #[test]
    fn error_display_format() {
        let e = ParseError::new(17, "something broke");
        assert_eq!(e.to_string(), "line 17: something broke");
    }

    #[test]
    fn unterminated_label_set() {
        assert!(parse("m{a=\"b\"", TS, true).is_err());
        assert!(parse("m{a=\"b\",", TS, true).is_err());
        assert!(parse("m{", TS, true).is_err());
    }

    /// The staleness identity covers the raw name+labels bytes only:
    /// stable across value/timestamp changes and re-parses, distinct for
    /// any change to the identity bytes (including pure formatting — the
    /// same trade Prometheus' scrape cache makes).
    #[test]
    fn identity_hash_tracks_the_raw_series_text() {
        let one = |body: &str| {
            let series = parse(body, TS, true).expect("parses");
            assert_eq!(series.len(), 1);
            series.into_iter().next().expect("one series").identity_hash
        };

        // Value and timestamp are not part of the identity.
        assert_eq!(one("m{a=\"b\"} 1"), one("m{a=\"b\"} 2 500"));
        assert_eq!(one("m 1"), one("m 2"));
        // Names, label names and label values are.
        assert_ne!(one("m{a=\"b\"} 1"), one("n{a=\"b\"} 1"));
        assert_ne!(one("m{a=\"b\"} 1"), one("m{a=\"c\"} 1"));
        assert_ne!(one("m 1"), one("m{a=\"b\"} 1"));
        // Textual identity: formatting differences are new identities.
        assert_ne!(one("m{a=\"b\"} 1"), one("m{ a=\"b\" } 1"));
        assert_ne!(one("m{a=\"b\",c=\"d\"} 1"), one("m{c=\"d\",a=\"b\"} 1"));
        // Nonzero for plain series (zero is reserved for synthetics).
        assert_ne!(one("m 1"), 0);
    }

    #[test]
    fn swar_name_scan_matches_scalar_for_all_bytes_and_lanes() {
        for allow_colon in [false, true] {
            for lane in 0..8usize {
                for byte in 0u8..=255 {
                    let mut buf = [b'a'; 16];
                    buf[lane] = byte;
                    let got = scan_name_continue(&buf, 0, buf.len(), allow_colon);
                    let expected = if is_name_continue(byte, allow_colon) {
                        buf.len()
                    } else {
                        lane
                    };
                    assert_eq!(
                        got, expected,
                        "allow_colon={allow_colon} lane={lane} byte={byte:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn prev_line_fast_path_rejects_escapes_and_duplicates() {
        // Line 1 has an escaped backslash (decoded as `a\b`); line 2 has an
        // unknown escape `\b`, which Prometheus keeps as written (also `a\b`).
        // Both paths must decode both lines identically, fast path or not.
        let body = "m{k=\"a\\\\b\"} 1\nm{k=\"a\\b\"} 2\n";
        let owned = parse(body, TS, true).expect("unknown escapes are kept");
        assert_eq!(owned.len(), 2);
        for series in &owned {
            assert!(
                series
                    .labels
                    .iter()
                    .any(|l| l.name == "k" && l.value == "a\\b"),
                "{series:?}"
            );
        }
        assert_eq!(
            parse_batch(body, TS, true)
                .expect("batch parses")
                .to_timeseries(),
            owned
        );

        // Line 2 matches prefix label `a` from line 1, then duplicates `a`.
        let dup = "m{a=\"1\",b=\"2\"} 1\nm{a=\"1\",a=\"2\"} 2\n";
        assert!(parse(dup, TS, true).is_err());
        assert!(parse_batch(dup, TS, true).is_err());
    }

    #[test]
    fn parse_batch_matches_owned_parse_on_corpus_and_edge_cases() {
        for file in ["cilium-agent.prom", "mimir.prom"] {
            let body = std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("pgo-corpus")
                    .join(file),
            )
            .expect("corpus readable");
            let owned = parse(&body, TS, true).expect("owned parses");
            let batch = parse_batch(&body, TS, true)
                .expect("batch parses")
                .to_timeseries();
            assert_eq!(batch.len(), owned.len(), "length mismatch on {file}");
            for (idx, (got, want)) in batch.iter().zip(&owned).enumerate() {
                assert_eq!(got.labels, want.labels, "{file} series {idx} labels");
                assert_eq!(
                    got.sample.timestamp, want.sample.timestamp,
                    "{file} series {idx} timestamp"
                );
                assert_eq!(
                    got.sample.value.to_bits(),
                    want.sample.value.to_bits(),
                    "{file} series {idx} value"
                );
                assert_eq!(
                    got.identity_hash, want.identity_hash,
                    "{file} series {idx} identity_hash"
                );
                assert_eq!(
                    got.histogram, want.histogram,
                    "{file} series {idx} histogram"
                );
            }
        }
        let escapes = r#"metric{a="back\\slash",b="quote\"here",c="new\nline",empty=""} 1 500
metric{a="back\\slash",b="quote\"here",c="other",empty=""} 2.5
"#;
        assert_eq!(
            parse_batch(escapes, TS, true)
                .expect("parses")
                .to_timeseries(),
            parse(escapes, TS, true).expect("parses")
        );
    }

    /// Parse `body` through both paths, check they agree, and return the
    /// owned series plus the batch's `may_have_non_legacy_names`.
    fn parse_both(body: &str) -> (Vec<TimeSeries>, bool) {
        let owned = parse(body, TS, true).expect("owned parses");
        let batch = parse_batch(body, TS, true).expect("batch parses");
        let quoted = batch.may_have_non_legacy_names;
        assert_eq!(batch.to_timeseries(), owned, "batch and owned paths differ");
        (owned, quoted)
    }

    /// [`parse_openmetrics`] and the batch path, which must agree.
    fn parse_both_openmetrics(body: &str) -> Result<Vec<TimeSeries>, ParseError> {
        let owned = parse_openmetrics(body, TS, true);
        let batch = parse_batch_openmetrics(body, TS, true).map(|batch| batch.to_timeseries());
        // Debug output, so NaN samples compare equal.
        let as_strings = |r: &Result<Vec<TimeSeries>, ParseError>| {
            r.as_ref()
                .map(|series| format!("{series:?}"))
                .map_err(ToString::to_string)
        };
        assert_eq!(
            as_strings(&batch),
            as_strings(&owned),
            "batch and owned paths differ"
        );
        owned
    }

    fn find<'a>(series: &'a [TimeSeries], name: &str, labels: &[(&str, &str)]) -> &'a TimeSeries {
        series
            .iter()
            .find(|s| {
                metric(s) == name
                    && labels.iter().all(|(n, v)| label(s, n) == Some(*v))
                    && s.labels.len() == labels.len() + 1
            })
            .unwrap_or_else(|| panic!("no series {name} {labels:?}"))
    }

    /// The body of upstream's `TestOpenMetricsParse`, but for the lines
    /// [`upstream_openmetrics_body`] appends.
    const UPSTREAM_OPENMETRICS_BODY: &str = r#"# HELP go_gc_duration_seconds A summary of the GC invocation durations.
# TYPE go_gc_duration_seconds summary
# UNIT go_gc_duration_seconds seconds
go_gc_duration_seconds{quantile="0"} 4.9351e-05
go_gc_duration_seconds{quantile="0.25"} 7.424100000000001e-05
go_gc_duration_seconds{quantile="0.5",a="b"} 8.3835e-05
# HELP nohelp1 
# HELP help2 escape \ \n \\ \" \x chars
# UNIT nounit 
go_gc_duration_seconds{quantile="1.0",a="b"} 8.3835e-05
go_gc_duration_seconds_count 99
some:aggregate:rate5m{a_b="c"} 1
# HELP go_goroutines Number of goroutines that currently exist.
# TYPE go_goroutines gauge
go_goroutines 33 123.123
# TYPE hh histogram
hh_bucket{le="+Inf"} 1
# TYPE gh gaugehistogram
gh_bucket{le="+Inf"} 1
# TYPE hhh histogram
hhh_bucket{le="+Inf"} 1 # {id="histogram-bucket-test"} 4
hhh_count 1 # {id="histogram-count-test"} 4
# TYPE ggh gaugehistogram
ggh_bucket{le="+Inf"} 1 # {id="gaugehistogram-bucket-test",xx="yy"} 4 123.123
ggh_count 1 # {id="gaugehistogram-count-test",xx="yy"} 4 123.123
# TYPE smr_seconds summary
smr_seconds_count 2.0 # {id="summary-count-test"} 1 123.321
smr_seconds_sum 42.0 # {id="summary-sum-test"} 1 123.321
# TYPE ii info
ii{foo="bar"} 1
# TYPE ss stateset
ss{ss="foo"} 1
ss{ss="bar"} 0
ss{A="a"} 0
# TYPE un unknown
_metric_starting_with_underscore 1
testmetric{_label_starting_with_underscore="foo"} 1
testmetric{label="\"bar\""} 1
# HELP foo Counter with and without labels to certify ST is parsed for both cases
# TYPE foo counter
foo_total 17.0 1520879607.789 # {id="counter-test"} 5
foo_created 1520872607.123
foo_total{a="b"} 17.0 1520879607.789 # {id="counter-test"} 5
foo_created{a="b"} 1520872607.123
foo_total{le="c"} 21.0
foo_created{le="c"} 1520872621.123
foo_total{le="1"} 10.0
# HELP bar Summary with ST at the end, making sure we find ST even if it's multiple lines a far
# TYPE bar summary
bar_count 17.0
bar_sum 324789.3
bar{quantile="0.95"} 123.7
bar{quantile="0.99"} 150.0
bar_created 1520872608.124
# HELP baz Histogram with the same objective as above's summary
# TYPE baz histogram
baz_bucket{le="0.0"} 0
baz_bucket{le="+Inf"} 17
baz_count 17
baz_sum 324789.3
baz_created 1520872609.125
# HELP fizz_created Gauge which shouldn't be parsed as ST
# TYPE fizz_created gauge
fizz_created 17.0
# HELP something Histogram with _created between buckets and summary
# TYPE something histogram
something_count 18
something_sum 324789.4
something_created 1520430001
something_bucket{le="0.0"} 1
something_bucket{le="1"} 2
something_bucket{le="+Inf"} 18
# HELP yum Summary with _created between sum and quantiles
# TYPE yum summary
yum_count 20
yum_sum 324789.5
yum_created 1520430003
yum{quantile="0.95"} 123.7
yum{quantile="0.99"} 150.0
# HELP foobar Summary with _created as the first line
# TYPE foobar summary
foobar_count 21
foobar_created 1520430004
foobar_sum 324789.6
foobar{quantile="0.95"} 123.8
foobar{quantile="0.99"} 150.1
# HELP nansum Summary with NaN value
# TYPE nansum summary
nansum_count 0
nansum_sum 0.0
nansum{quantile="0.95"} nan
nansum{quantile="0.99"} NaN"#;

    fn upstream_openmetrics_body() -> String {
        let mut body = UPSTREAM_OPENMETRICS_BODY.to_owned();
        body.push_str("\n# HELP metric foo\x00bar");
        body.push_str("\nnull_byte_metric{a=\"abc\x00\"} 1");
        body.push_str("\n# TYPE esc_ex counter");
        body.push_str(
            "\nesc_ex_total 3 # {trace_id=\"a\\nb\\\"c\\\\d\",\"trace\\\"_id\"=\"a\"} 1.5 \
             1699999999.0",
        );
        body.push_str("\nesc_ex_created 1699999900.0");
        body.push_str("\n# EOF\n");
        body
    }

    #[test]
    fn openmetrics_upstream_example() {
        let body = upstream_openmetrics_body();
        let series = parse_both_openmetrics(&body).expect("parses");
        // One series per sample line: exemplars are skipped, and `_created`
        // lines are ordinary series, as in Prometheus by default.
        let sample_lines = body.lines().filter(|l| !l.starts_with('#')).count();
        assert_eq!(series.len(), sample_lines);

        // Timestamps are seconds.
        let goroutines = find(&series, "go_goroutines", &[]);
        assert_eq!(goroutines.sample.timestamp, 123_123);
        assert!((goroutines.sample.value - 33.0).abs() < f64::EPSILON);
        let counter = find(&series, "foo_total", &[("a", "b")]);
        assert_eq!(counter.sample.timestamp, 1_520_879_607_789);
        assert!((counter.sample.value - 17.0).abs() < f64::EPSILON);
        // An exemplar's own timestamp does not become the sample's.
        assert_eq!(find(&series, "ggh_count", &[]).sample.timestamp, TS);

        let created = find(&series, "foo_created", &[]);
        assert!((created.sample.value - 1_520_872_607.123).abs() < 1e-3);
        assert_eq!(created.sample.timestamp, TS);
        assert!(
            find(&series, "nansum", &[("quantile", "0.95")])
                .sample
                .value
                .is_nan()
        );
        assert_eq!(
            label(find(&series, "null_byte_metric", &[("a", "abc\0")]), "a"),
            Some("abc\0")
        );
        assert!((find(&series, "esc_ex_total", &[]).sample.value - 3.0).abs() < f64::EPSILON);
        // `le`/`quantile` values are normalized, as upstream expects.
        find(&series, "go_gc_duration_seconds", &[("quantile", "0.0")]);
    }

    /// Upstream's `normalizeFloatsInLabelValues`: after a `# TYPE` line of
    /// `histogram`, `le` values are re-spelled in canonical float form, after
    /// `summary`, `quantile` values; the last such line counts, whatever
    /// family it names.
    #[test]
    fn le_and_quantile_values_follow_the_last_type_line() {
        let body = r#"h_bucket{le="1"} 1
# TYPE h histogram
h_bucket{le="1"} 1
h_bucket{le="2.50"} 1
h_bucket{le="+inf"} 1
h_bucket{le="x",quantile="1"} 1
# HELP h summary
other_bucket{le="1e3"} 1
# TYPE s summary
s{quantile="0",le="1"} 1
#	TYPE "q.s" summary
{"q.s",quantile="1e-5"} 1
other{quantile="1"} 1
# TYPE gh gaugehistogram
gh_bucket{le="1"} 1
# TYPE g gauge
g{le="1",quantile="1"} 1
# TYPE h histogram
#TYPE x gauge
# TYPEx gauge
# TYPE x
y{le="1"} 1
  # TYPE g gauge
z{le="1"} 1
	# TYPE s summary
 z{quantile="1"} 1
"#;
        let want: Vec<Vec<(&str, &str)>> = vec![
            vec![("__name__", "h_bucket"), ("le", "1")],
            vec![("__name__", "h_bucket"), ("le", "1.0")],
            vec![("__name__", "h_bucket"), ("le", "2.5")],
            vec![("__name__", "h_bucket"), ("le", "+Inf")],
            vec![("__name__", "h_bucket"), ("le", "x"), ("quantile", "1")],
            vec![("__name__", "other_bucket"), ("le", "1000.0")],
            vec![("__name__", "s"), ("quantile", "0.0"), ("le", "1")],
            vec![("__name__", "q.s"), ("quantile", "1e-05")],
            vec![("__name__", "other"), ("quantile", "1.0")],
            vec![("__name__", "gh_bucket"), ("le", "1")],
            vec![("__name__", "g"), ("le", "1"), ("quantile", "1")],
            vec![("__name__", "y"), ("le", "1.0")],
            vec![("__name__", "z"), ("le", "1")],
            vec![("__name__", "z"), ("quantile", "1.0")],
        ];
        // The Prometheus format knows no `gaugehistogram` and rejects a
        // `TYPE` without a type; an `untyped` normalizes nothing either.
        assert!(parse(body, 0, true).is_err());
        let prom_body = body
            .replace("# TYPE gh gaugehistogram\n", "# TYPE gh untyped\n")
            .replace("# TYPE x\n", "");
        let (series, _) = parse_both(&prom_body);
        assert_eq!(series.iter().map(label_pairs).collect::<Vec<_>>(), want);
        let series = parse_both_openmetrics(&format!("{body}# EOF\n")).expect("parses");
        assert_eq!(series.iter().map(label_pairs).collect::<Vec<_>>(), want);
    }

    /// The batch parser copies the previous line's labels when their raw
    /// bytes match. Across a `# TYPE` line that changes what is normalized,
    /// the copy would carry the old spelling.
    #[test]
    fn type_change_does_not_copy_normalized_labels() {
        // Line 2 copies `le` through the label prefix, line 4 through the
        // whole label set (`_sum` to `_count`).
        let body = r#"# TYPE m histogram
m{le="1",b="c"} 1
# TYPE m gauge
m{le="1",b="d"} 1
# TYPE m histogram
m_sum{le="1"} 1
# TYPE m gauge
m_count{le="1"} 1
# TYPE m histogram
m_count{le="1"} 1
"#;
        let (series, _) = parse_both(body);
        let le: Vec<_> = series.iter().map(|s| label(s, "le")).collect();
        assert_eq!(
            le,
            [Some("1.0"), Some("1"), Some("1.0"), Some("1"), Some("1.0")]
        );
    }

    #[test]
    fn openmetrics_timestamps_are_seconds() {
        for (ts, expected) in [
            ("1520879607", 1_520_879_607_000),
            ("1520879607.789", 1_520_879_607_789),
            // Truncated like Prometheus' `int64(ts * 1000)`, not rounded.
            ("1.0009", 1_000),
            ("-1.5", -1_500),
            ("1.5e3", 1_500_000),
            ("0", 0),
        ] {
            let series = parse_both_openmetrics(&format!("m 1 {ts}\n# EOF\n")).expect(ts);
            assert_eq!(series[0].sample.timestamp, expected, "{ts}");
        }
        for bad in ["NaN", "+Inf", "inf", "0x10", "1_000", "1e400", "abc"] {
            let err = parse_both_openmetrics(&format!("m 1 {bad}\n# EOF\n")).expect_err(bad);
            assert!(err.message().contains("invalid timestamp"), "{bad}: {err}");
        }
        // The Prometheus text format keeps reading integers as milliseconds.
        assert_eq!(
            parse("m 1 1520879607\n", TS, true).expect("parses")[0]
                .sample
                .timestamp,
            1_520_879_607
        );
    }

    #[test]
    fn openmetrics_requires_eof_last() {
        // Present, with or without a final newline: fine. An empty body is
        // an empty scrape, as in Prometheus.
        for ok in ["m 1\n# EOF\n", "m 1\n# EOF", "# EOF\n", ""] {
            parse_both_openmetrics(ok).unwrap_or_else(|err| panic!("{ok:?}: {err}"));
        }
        for (body, expected) in [
            ("m 1\n", "data does not end with # EOF"),
            ("m 1\n# EOF \n", "data does not end with # EOF"),
            ("m 1\n# EOF\nn 2\n", "unexpected data after # EOF"),
            ("m 1\n# EOF\n\n", "unexpected data after # EOF"),
            ("# EOF\n# EOF\n", "unexpected data after # EOF"),
        ] {
            let err = parse_both_openmetrics(body).expect_err(body);
            assert!(err.message().contains(expected), "{body:?}: {err}");
        }
        // Not a terminator in the Prometheus text format.
        assert_eq!(
            parse("m 1\n# EOF\nn 2\n", TS, true).expect("parses").len(),
            2
        );
    }

    fn label_pairs(ts: &TimeSeries) -> Vec<(&str, &str)> {
        ts.labels
            .iter()
            .map(|l| (l.name.as_str(), l.value.as_str()))
            .collect()
    }

    #[test]
    fn quoted_utf8_names_upstream_example() {
        // Upstream's TestUTF8PromParse body
        // (model/textparse/promparse_test.go), with its `quantile="0"`
        // normalized to "0.0".
        let body = r#"# HELP "go.gc_duration_seconds" A summary of the GC invocation durations.
# 	TYPE "go.gc_duration_seconds" summary
{"go.gc_duration_seconds",quantile="0"} 4.9351e-05
{"go.gc_duration_seconds",quantile="0.25",} 7.424100000000001e-05
{"go.gc_duration_seconds",quantile="0.5",a="b"} 8.3835e-05
{"go.gc_duration_seconds",quantile="0.8", a="b"} 8.3835e-05
{"go.gc_duration_seconds", quantile="0.9", a="b"} 8.3835e-05
{"go.gc_duration_seconds", quantile="1.0", a="b" } 8.3835e-05
{ "go.gc_duration_seconds", quantile="1.0", a="b" } 8.3835e-05
{ "go.gc_duration_seconds", quantile= "1.0", a= "b", } 8.3835e-05
{ "go.gc_duration_seconds", quantile = "1.0", a = "b" } 8.3835e-05
{"go.gc_duration_seconds_count"} 99
{"Heizölrückstoßabdämpfung 10€ metric with \"interesting\" {character\nchoices}","strange©™\n'quoted' \"name\""="6"} 10.0"#;
        let (series, quoted) = parse_both(body);
        assert!(quoted);
        let name = "go.gc_duration_seconds";
        let want: Vec<Vec<(&str, &str)>> = vec![
            vec![("__name__", name), ("quantile", "0.0")],
            vec![("__name__", name), ("quantile", "0.25")],
            vec![("__name__", name), ("quantile", "0.5"), ("a", "b")],
            vec![("__name__", name), ("quantile", "0.8"), ("a", "b")],
            vec![("__name__", name), ("quantile", "0.9"), ("a", "b")],
            vec![("__name__", name), ("quantile", "1.0"), ("a", "b")],
            vec![("__name__", name), ("quantile", "1.0"), ("a", "b")],
            vec![("__name__", name), ("quantile", "1.0"), ("a", "b")],
            vec![("__name__", name), ("quantile", "1.0"), ("a", "b")],
            vec![("__name__", "go.gc_duration_seconds_count")],
            vec![
                (
                    "__name__",
                    "Heizölrückstoßabdämpfung 10€ metric with \"interesting\" {character\nchoices}",
                ),
                ("strange©™\n'quoted' \"name\"", "6"),
            ],
        ];
        assert_eq!(series.iter().map(label_pairs).collect::<Vec<_>>(), want);
        assert_eq!(series[9].sample.value, 99.0);
    }

    #[test]
    fn quoted_label_names_through_fast_paths() {
        // Prefix and brace `memcmp` fast paths over raw bytes that hold
        // quoted names, then unquoted lines after quoted ones.
        let body = r#"m{"a.b"="1",c="2"} 1
m{"a.b"="1",c="3"} 2
m{"a.b"="1",c="3"} 3
m_sum{"a.b"="1",c="3"} 4
m{a="1",c="3"} 5
m{a="1",c="4"} 6
"#;
        let (series, quoted) = parse_both(body);
        assert!(quoted);
        assert_eq!(
            label_pairs(&series[3]),
            [("__name__", "m_sum"), ("a.b", "1"), ("c", "3")]
        );
        assert_eq!(
            label_pairs(&series[4]),
            [("__name__", "m"), ("a", "1"), ("c", "3")]
        );

        // The previous line's decoded name `"a` must not be matched against
        // the raw `"a=` of the quoted name `a=` on the next line.
        let tricky = "m{\"\\\"a\"=\"x\"} 1\nm{\"a=\"=\"v\"} 2\n";
        let (series, _) = parse_both(tricky);
        assert_eq!(label_pairs(&series[0]), [("__name__", "m"), ("\"a", "x")]);
        assert_eq!(label_pairs(&series[1]), [("__name__", "m"), ("a=", "v")]);

        // A line that copies a quoted line's labels via the prefix path keeps
        // name matching off for the line after it.
        let inherited =
            "m{\"\\\"a\"=\"x\",le=\"1\"} 1\nm{\"\\\"a\"=\"x\",le=\"2\"} 2\nm{\"a=\"=\"v\"} 3\n";
        let (series, _) = parse_both(inherited);
        assert_eq!(label_pairs(&series[2]), [("__name__", "m"), ("a=", "v")]);

        // Quoted-metric lines take the raw prefix path (histogram buckets)...
        let buckets = r#"{"a.b","x.y"="1",le="1"} 1
{"a.b","x.y"="1",le="2"} 2
{"a.b","x.y"="1",le="+Inf",extra="e"} 3
"#;
        let (series, _) = parse_both(buckets);
        assert_eq!(
            label_pairs(&series[2]),
            [
                ("__name__", "a.b"),
                ("x.y", "1"),
                ("le", "+Inf"),
                ("extra", "e")
            ]
        );
        // ...but their braces are never reused as another metric's label set.
        let reuse = r#"{"a.b","x.y"="1",le="1"} 1
{"a.b","x.y"="1",le="2"} 2
m{"a.b","x.y"="1",le="2"} 3
"#;
        assert!(parse(reuse, TS, true).is_err());
        assert!(parse_batch(reuse, TS, true).is_err());
    }

    #[test]
    fn legacy_bodies_have_no_quoted_names() {
        let (_, quoted) = parse_both("m{a=\"1\"} 1\nn 2\n");
        assert!(!quoted);
    }

    #[test]
    fn quoted_name_errors() {
        for body in [
            // No metric name (upstream's error cases).
            "{a=\"ok\"} 1\n",
            "{\"a\"=\"ok\"} 1\n",
            "{} 1\n",
            "{\"a\", \"b = \"c\"} 1\n",
            "{\"a\",b\\nc=\"d\"} 1\n",
            // Empty names.
            "{\"\"} 1\n",
            "m{\"\"=\"x\"} 1\n",
            // Duplicates across quoted and unquoted spellings.
            "m{\"a\"=\"1\",a=\"2\"} 1\n",
            "{\"m\",\"__name__\"=\"x\"} 1\n",
            // A quoted name is not a value.
            "{\"m\"} \"1\"\n",
            // Unterminated.
            "{\"m\" 1\n",
            "{\"m 1\n",
            "m{\"a 1\n",
        ] {
            assert!(parse(body, TS, true).is_err(), "owned accepted {body:?}");
            assert!(
                parse_batch(body, TS, true).is_err(),
                "batch accepted {body:?}"
            );
        }
    }

    #[test]
    fn quoted_metric_name_with_timestamp_and_spacing() {
        let (series, _) = parse_both("{ \"a.b\" } 1 1000\n{\"a.b\",} 2\n");
        assert_eq!(series[0].sample.timestamp, 1000);
        assert_eq!(label_pairs(&series[1]), [("__name__", "a.b")]);
    }

    #[test]
    fn prefix_fast_path_handles_tail_labels_trailing_commas_and_errors() {
        let valid = "\
m{a=\"1\",b=\"x\\\"y\",le=\"0.005\"} 1
m{a=\"1\",b=\"x\\\"y\",le=\"0.01\"} 2
m{a=\"1\",b=\"x\\\"y\",le=\"0.05\",extra=\"yes\"} 3
m{a=\"1\",b=\"x\\\"y\",le=\"0.05\",extra=\"no\",} 4
m{a=\"1\",b=\"x\\\"y\",le=\"0.05\",extra=\"esc\\nline\"} 5
";
        assert_eq!(
            parse_batch(valid, TS, true)
                .expect("batch parses")
                .to_timeseries(),
            parse(valid, TS, true).expect("owned parses")
        );

        // Prefix matches through `le="`, then appends duplicate label `a`.
        let dup_after_prefix = "m{a=\"1\",le=\"0.005\"} 1\nm{a=\"1\",le=\"0.01\",a=\"2\"} 2\n";
        assert!(parse_batch(dup_after_prefix, TS, true).is_err());

        // Prefix matches through `le="`, then an unknown escape (kept as
        // written, like Prometheus) in the final value.
        let odd_escape = "m{a=\"1\",le=\"0.005\"} 1\nm{a=\"1\",le=\"odd\\x\"} 2\n";
        assert_eq!(
            parse_batch(odd_escape, TS, true)
                .expect("batch parses")
                .to_timeseries(),
            parse(odd_escape, TS, true).expect("owned parses")
        );

        // Prefix matches through `le="`, then missing closing brace.
        let missing_brace = "m{a=\"1\",le=\"0.005\"} 1\nm{a=\"1\",le=\"0.01\" 2\n";
        assert!(parse_batch(missing_brace, TS, true).is_err());
    }

    #[test]
    fn scan_and_parse_value_bit_identical_to_std_parse() {
        let cases = [
            "0",
            "-0",
            "+0",
            "0.0",
            "-0.0",
            "1",
            "-1",
            "+1.5",
            "1.",
            ".5",
            "0.005",
            "0.0000000000000000000001",
            "630.4191197489982",
            "2.834714812000009",
            "6.152450895999961",
            "27.084700193999662",
            "8122.265316230167",
            "1.073057e+06",
            "1.5e-05",
            "-1.5E+03",
            "1e-22",
            "1e22",
            "1e-23",
            "1e23",
            "9007199254740991",
            "9007199254740992",
            "9007199254740993",
            "-9007199254740991",
            "9007199254740991e-22",
            "9007199254740991e22",
            "Inf",
            "+Inf",
            "-Inf",
            "NaN",
        ];
        for tok in cases {
            let line = format!("m {tok} 100");
            let (got, next) = scan_and_parse_value(&line, 2, line.len(), 1)
                .unwrap_or_else(|e| panic!("failed on {tok:?}: {e}"));
            assert_eq!(next, 2 + tok.len(), "token end mismatch on {tok:?}");
            let expected = parse_value_slow(tok).expect("reference parses");
            if expected.is_nan() {
                assert!(got.is_nan(), "expected NaN for {tok:?}");
            } else {
                assert_eq!(
                    got.to_bits(),
                    expected.to_bits(),
                    "bit mismatch on {tok:?}: got={got:?} expected={expected:?}"
                );
            }
        }
        for bad in ["+", "-", ".", "1e", "1e+", "1e-", "1.2.3", "1e2e3", "1abc"] {
            assert!(
                scan_and_parse_value(bad, 0, bad.len(), 1).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn brace_fast_path_and_short_long_values_match_owned_parse() {
        let body = concat!(
            "h_bucket{a=\"1\",b=\"short\",le=\"0.01\"} 1\n",
            "h_bucket{a=\"1\",b=\"short\",le=\"0.1\"} 2\n",
            "h_sum{a=\"1\",b=\"short\"} 0.15\n",
            "h_count{a=\"1\",b=\"short\"} 2\n",
            "m1{k=\"escaped\\\"value\\\\with\\nlines\"} 3\n",
            "m2{k=\"escaped\\\"value\\\\with\\nlines\"} 4\n",
            "empty1{} 5\n",
            "empty2{} 6\n",
            "long_val{p=\"/api/v1/resource/very/long/label/value/over/16/bytes\"} 7\n",
            "long_val2{p=\"/api/v1/resource/very/long/label/value/over/16/bytes\"} 8\n",
        );
        let owned = parse(body, 1_700_000_000_000, true).expect("owned parses");
        let batch = parse_batch(body, 1_700_000_000_000, true).expect("batch parses");
        assert_eq!(batch.to_timeseries(), owned);
    }

    #[test]
    fn swar_name_scan_matches_scalar_for_all_adjacent_byte_pairs() {
        let mut buf = [b'a'; 16];
        for allow_colon in [false, true] {
            for a in 0u8..=255 {
                for b in 0u8..=255 {
                    buf[3] = a;
                    buf[4] = b;
                    let expected = buf
                        .iter()
                        .position(|&byte| !is_name_continue(byte, allow_colon))
                        .unwrap_or(buf.len());
                    assert_eq!(
                        scan_name_continue(&buf, 0, buf.len(), allow_colon),
                        expected,
                        "mismatch for pair ({a:#04x}, {b:#04x}) allow_colon={allow_colon}"
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_caret_after_underscore_double_signs_and_missing_value_space() {
        for bad in [
            "metric_^x 1\n",
            "m{a_^b=\"1\"} 1\n",
            "m +-1.0\n",
            "m ++1.0\n",
            "m +-Inf\n",
            "m ++Inf\n",
            "m +-NaN\n",
            "http-200 1\n",
            "m.5\n",
            "m+1\n",
            "m 1 9223372036854775.808\n",
            "m 1 9223372036854776.0\n",
        ] {
            assert!(parse(bad, 0, true).is_err(), "owned accepted {bad:?}");
            assert!(parse_batch(bad, 0, true).is_err(), "batch accepted {bad:?}");
        }
    }

    #[test]
    fn type_comment_with_trailing_space_and_no_kind_does_not_reset_float_label() {
        let body = "# TYPE h histogram\n# TYPE incomplete \nh_bucket{le=\"1.00\"} 1\n# EOF\n";
        // The Prometheus format rejects the incomplete `TYPE` line.
        assert!(parse(body, 0, true).is_err());
        let owned = parse_openmetrics(body, 0, true).expect("owned parses");
        let batch = parse_batch_openmetrics(body, 0, true)
            .expect("batch parses")
            .to_timeseries();
        assert_eq!(batch, owned);
        let le = owned[0]
            .labels
            .iter()
            .find(|l| l.name == "le")
            .map(|l| l.value.as_str());
        assert_eq!(le, Some("1.0"));
    }

    /// Both paths of both formats agree on `body`: the labels of every
    /// series, or that it fails.
    fn parse_all_paths(body: &str, openmetrics: bool) -> Option<Vec<Vec<(String, String)>>> {
        let pairs = |series: &[TimeSeries]| -> Vec<Vec<(String, String)>> {
            series
                .iter()
                .map(|s| {
                    s.labels
                        .iter()
                        .map(|l| (l.name.to_string(), l.value.to_string()))
                        .collect()
                })
                .collect()
        };
        let (owned, batch) = if openmetrics {
            let body = format!("{body}# EOF\n");
            (
                parse_openmetrics(&body, TS, true),
                parse_batch_openmetrics(&body, TS, true),
            )
        } else {
            (parse(body, TS, true), parse_batch(body, TS, true))
        };
        match (owned, batch) {
            (Ok(owned), Ok(batch)) => {
                assert_eq!(batch.to_timeseries(), owned, "{body:?}");
                Some(pairs(&owned))
            }
            (Err(owned), Err(batch)) => {
                assert_eq!(owned.to_string(), batch.to_string(), "{body:?}");
                None
            }
            (owned, batch) => panic!("{body:?}: owned {owned:?}, batch {batch:?}"),
        }
    }

    /// Upstream's Prometheus text parser makes the comma between labels
    /// optional; its `OpenMetrics` parser requires it.
    #[test]
    fn the_comma_between_labels_is_optional_in_the_prometheus_format() {
        let ab = vec![vec![
            ("__name__".to_owned(), "m".to_owned()),
            ("a".to_owned(), "1".to_owned()),
            ("b".to_owned(), "2".to_owned()),
        ]];
        for body in [
            "m{a=\"1\" b=\"2\"} 1\n",
            "m{a=\"1\"b=\"2\"} 1\n",
            "m{a=\"1\"\tb=\"2\" } 1\n",
            "m{a=\"1\" b=\"2\",} 1\n",
            "m{\"a\"=\"1\" \"b\"=\"2\"} 1\n",
            "{\"m\", a=\"1\" b=\"2\"} 1\n",
        ] {
            assert_eq!(parse_all_paths(body, false).as_ref(), Some(&ab), "{body:?}");
            assert_eq!(parse_all_paths(body, true), None, "{body:?}");
        }
        assert_eq!(
            parse_all_paths("m{a=\"1\" ,b=\"2\"} 1\n", false).as_ref(),
            Some(&ab)
        );
        // Repeated lines exercise the previous-line fast paths.
        let body = "m{a=\"1\" b=\"2\"} 1\nm{a=\"1\" b=\"3\"} 1\nm{a=\"1\" b=\"3\"c=\"4\"} \
                    1\nm{a=\"1\",b=\"3\"} 1\n";
        let series = parse_all_paths(body, false).expect("parses");
        assert_eq!(series.len(), 4);
        assert_eq!(series[2].len(), 4);
        // Still rejected: a doubled comma, a bare word, a missing `=`.
        for body in [
            "m{a=\"1\",,b=\"2\"} 1\n",
            "m{a=\"1\" b} 1\n",
            "m{a=\"1\" 5=\"2\"} 1\n",
            "m{a=\"1\" \"m\"} 1\n",
        ] {
            assert_eq!(parse_all_paths(body, false), None, "{body:?}");
        }
    }

    /// Like upstream, a quoted string followed by `,` or `}` is the metric
    /// name wherever it stands in the braces, once per series.
    #[test]
    fn a_quoted_metric_name_may_follow_the_labels() {
        let m_a = vec![vec![
            ("__name__".to_owned(), "m.x".to_owned()),
            ("a".to_owned(), "1".to_owned()),
        ]];
        for openmetrics in [false, true] {
            for body in [
                "{a=\"1\", \"m.x\"} 1\n",
                "{a=\"1\",\"m.x\",} 1\n",
                "{\"a\"=\"1\", \"m.x\" } 1\n",
            ] {
                assert_eq!(
                    parse_all_paths(body, openmetrics).as_ref(),
                    Some(&m_a),
                    "{body:?} {openmetrics}"
                );
            }
            for body in [
                // No name, or two.
                "{a=\"1\"} 1\n",
                "{} 1\n",
                "{\"m\", \"n\"} 1\n",
                "{a=\"1\", \"m\", \"n\"} 1\n",
                "m{a=\"1\", \"n\"} 1\n",
                // Not followed by `,` or `}`: a label name without `=`.
                "{a=\"1\", \"m\" b=\"2\"} 1\n",
                "{\"m\" a=\"1\"} 1\n",
                // A late-named line is not a prefix for the next one.
                "{a=\"1\", \"m\"} 1\n{a=\"2\"} 1\n",
            ] {
                assert_eq!(
                    parse_all_paths(body, openmetrics),
                    None,
                    "{body:?} {openmetrics}"
                );
            }
        }
        // Mixed with the previous-line fast paths.
        let body = "{a=\"1\", \"m\"} 1\n{a=\"1\", \"m\"} 2\n{\"m\", a=\"1\"} 3\nm{a=\"1\"} 4\n";
        let series = parse_all_paths(body, false).expect("parses");
        assert!(series.iter().all(|labels| labels
            == &vec![
                ("__name__".to_owned(), "m".to_owned()),
                ("a".to_owned(), "1".to_owned()),
            ]));
    }

    /// The `# HELP` / `# TYPE` lines upstream's Prometheus text parser
    /// rejects fail the scrape; other comments never do.
    #[test]
    fn malformed_metadata_fails_a_prometheus_format_scrape() {
        for line in [
            "# TYPE m counter",
            "# TYPE m gauge",
            "# TYPE m histogram",
            "# TYPE m summary",
            "# TYPE m untyped",
            "#\tTYPE\tm\tcounter",
            "  # TYPE m counter",
            "# TYPE \"m.x\" gauge",
            "# TYPE \"m \\\" x\" gauge",
            "# HELP m",
            "# HELP m ",
            "# HELP m any text, even # and {}",
            "# HELP \"m.x\" help",
            "# HELP",
            "# HELPER m x",
            "# TYPEX m x",
            "#TYPE m nonsense",
            "# some comment",
            "#",
        ] {
            let body = format!("{line}\nm 1\n");
            assert!(parse_all_paths(&body, false).is_some(), "{line:?}");
        }
        for line in [
            "# TYPE m",
            "# TYPE m ",
            "# TYPE m unknown",
            "# TYPE m gaugehistogram",
            "# TYPE m Counter",
            "# TYPE m counter ",
            "# TYPE m  counter",
            "# TYPE m.x gauge",
            "# TYPE m!counter",
            "# TYPE m.counter",
            "# TYPE \"m\"xcounter",
            "# TYPE \"\" counter",
            "# TYPE 1m gauge",
            "# TYPE \"m gauge",
            "# HELP 1m help",
            "# HELP {m} help",
            "# HELP m.x some help",
            "# HELP \"m\"garbage",
            "# HELP \"\" text",
        ] {
            let body = format!("{line}\nm 1\n");
            assert_eq!(parse_all_paths(&body, false), None, "{line:?}");
        }
    }

    #[test]
    fn rejects_signed_nan_and_overflowing_floats() {
        for bad in [
            "m +NaN\n",
            "m -NaN\n",
            "m +nan\n",
            "m -nan\n",
            "m 1e400\n",
            "m -1e400\n",
            "m 1.8e308\n",
        ] {
            assert!(parse(bad, 0, true).is_err(), "owned accepted {bad:?}");
            assert!(parse_batch(bad, 0, true).is_err(), "batch accepted {bad:?}");
            let om = format!("{bad}# EOF\n");
            assert!(
                parse_openmetrics(&om, 0, true).is_err(),
                "openmetrics owned accepted {bad:?}"
            );
            assert!(
                parse_batch_openmetrics(&om, 0, true).is_err(),
                "openmetrics batch accepted {bad:?}"
            );
        }
        // Unsigned NaN and signed/unsigned Inf remain valid.
        for good in ["m NaN\n", "m nan\n", "m +Inf\n", "m -Inf\n", "m Inf\n"] {
            assert!(parse(good, 0, true).is_ok(), "owned rejected {good:?}");
            assert!(
                parse_batch(good, 0, true).is_ok(),
                "batch rejected {good:?}"
            );
        }
    }

    #[test]
    fn comment_fast_path_matches_the_strict_functions() {
        let prefixes = [
            "# HELP ",
            "# TYPE ",
            "#HELP ",
            "# HELP",
            "# TYPE",
            " # TYPE ",
            "#\tTYPE ",
            "# TYPE\t",
            "# TYPE  ",
            "# HELP  ",
            "# HELPER ",
            "# ",
            "#",
        ];
        let names = [
            "m",
            "a_b:c9",
            "a_long_metric_name_total",
            "9m",
            "\"q m\"",
            "\"\"",
            "a-b",
            "é",
            "",
        ];
        let tails = [
            "",
            " ",
            "\t",
            " counter",
            " gauge",
            " untyped",
            " histogram",
            " summary",
            "\thistogram",
            "  histogram",
            " histogram ",
            " summary\t",
            " unknown",
            " info",
            " Counter",
            " help text",
            "\u{a0}x",
            "{",
        ];
        for prefix in prefixes {
            for name in names {
                for tail in tails {
                    let line = format!("{prefix}{name}{tail}");
                    let bytes = line.as_bytes();
                    let label = FloatLabel::from_comment(bytes);
                    let strict = check_prometheus_metadata(bytes, 7).map(|()| label);
                    let fast = comment_float_label(bytes, 7, TextFormat::Prometheus);
                    assert_eq!(
                        fast.map_err(|err| err.to_string()),
                        strict.map_err(|err| err.to_string()),
                        "{line:?}"
                    );
                    assert_eq!(
                        comment_float_label(bytes, 7, TextFormat::OpenMetrics)
                            .expect("OpenMetrics comments are not checked"),
                        label,
                        "{line:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn float_label_cache_collisions_keep_every_spelling() {
        // More distinct bounds than cache slots, twice, against the owned path.
        let mut body = String::from("# TYPE h histogram\n");
        for _ in 0..2 {
            for bound in 0..1500 {
                body.push_str("h_bucket{le=\"");
                body.push_str(&bound.to_string());
                body.push_str("\"} 1\n");
            }
        }
        let batch = parse_batch(&body, 0, true).expect("body parses");
        for (i, series) in batch.to_timeseries().iter().enumerate() {
            let le = series.labels.iter().find(|label| label.name == "le");
            let want =
                openmetrics_float::format(f64::from(u32::try_from(i % 1500).expect("small")));
            assert_eq!(le.expect("le label").value, want);
        }
    }

    #[test]
    fn predicted_values_match_the_owned_parser() {
        // Every ordered pair of values follows every other one, so right and
        // wrong guesses of all shapes occur, before and after `le` changes
        // meaning. All are spelled as in the exposition (escapes included).
        let values = [
            "",
            "1",
            "10",
            "1.0",
            "0.5",
            "a",
            "ab",
            "abc",
            "a\\\"",
            "a\\\\",
            "\\n",
            "é",
            "sixteen_bytes_ab",
            "seventeen_bytes_a",
            "+Inf",
        ];
        let mut body = String::new();
        for kind in ["histogram", "gauge", "summary", "histogram"] {
            body.push_str("# TYPE h ");
            body.push_str(kind);
            body.push('\n');
            for first in values {
                for second in values {
                    for (metric, name, value) in [
                        ("h", "le", first),
                        ("h", "le", second),
                        ("g", "quantile", first),
                    ] {
                        body.push_str(metric);
                        body.push_str("{a=\"x\",");
                        body.push_str(name);
                        body.push_str("=\"");
                        body.push_str(value);
                        body.push_str("\"} 1\n");
                    }
                }
            }
        }
        let batch = parse_batch(&body, 0, true).expect("batch parses");
        let owned = parse(&body, 0, true).expect("owned parses");
        for (got, want) in batch.to_timeseries().iter().zip(&owned) {
            assert_eq!(got.labels, want.labels);
        }
        assert_eq!(batch.series.len(), owned.len());
    }
}
