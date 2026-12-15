//! Prometheus' canonical spelling of classic histogram `le` and summary
//! `quantile` label values, shared by the text and protobuf parsers.
//!
//! The protobuf parser formats those values from their `f64`. The text
//! parsers re-spell what the exposition wrote (`le="1"` becomes `le="1.0"`),
//! like upstream's `normalizeFloatsInLabelValues`, so a series has the same
//! labels whichever format it was scraped in.

use std::fmt::Write as _;

use compact_str::CompactString;

fn format_decimal(value: f64) -> CompactString {
    // Rust's `Display` is the shortest round-trip form, never in exponent
    // notation — Go's `%f` branch of `%g` — plus `.0` on integers.
    let mut text = CompactString::default();
    let _ = write!(text, "{value}");
    if !text.contains('.') {
        text.push_str(".0");
    }
    text
}

/// Prometheus' `labels.FormatOpenMetricsFloat`: Go's shortest `%g`
/// (exponent form below 1e-4 and from 1e6 on, with a sign and at least two
/// exponent digits), plus `.0` on integers.
///
/// Formats into inline `CompactString` buffers (every `f64` representation
/// fits in ≤24 bytes), avoiding heap allocations per bucket/quantile.
pub(crate) fn format(value: f64) -> CompactString {
    if value.is_nan() {
        return CompactString::const_new("NaN");
    }
    if value.is_infinite() {
        return if value > 0.0 {
            CompactString::const_new("+Inf")
        } else {
            CompactString::const_new("-Inf")
        };
    }
    // Go's `f == 0` holds for -0 too, so both zeros are "0.0".
    if value == 0.0 {
        return CompactString::const_new("0.0");
    }
    // Fast path: values strictly inside `[1.001e-4, 999_999.0)` are guaranteed
    // to have decimal exponent in `-4..6`, so format once via `Display` instead
    // of formatting `{value:e}` first just to inspect the exponent.
    let abs = value.abs();
    if (1.001e-4..999_999.0).contains(&abs) {
        return format_decimal(value);
    }
    let mut scientific = CompactString::default();
    let _ = write!(scientific, "{value:e}");
    let (mantissa, exponent) = scientific
        .split_once('e')
        .unwrap_or((scientific.as_str(), "0"));
    let exponent: i32 = exponent.parse().unwrap_or_default();
    if (-4..6).contains(&exponent) {
        return format_decimal(value);
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    let mut text = CompactString::default();
    let _ = write!(text, "{mantissa}e{sign}{:02}", exponent.unsigned_abs());
    text
}

/// Go's `strconv.ParseFloat(text, 64)`, for the values it accepts without
/// error; `None` where Go returns one.
///
/// Rust's parser accepts the same decimal syntax and the same
/// case-insensitive `inf`/`infinity`/`nan`, but also a signed `nan` and an
/// overflow to infinity, which Go rejects. Go's hexadecimal floats
/// (`0x1p-2`) are not handled, so such a value is left as written.
pub(crate) fn parse_go(text: &str) -> Option<f64> {
    let value: f64 = text.parse().ok()?;
    let unsigned = text.strip_prefix(['+', '-']);
    if value.is_nan() && unsigned.is_some() {
        return None;
    }
    if value.is_infinite() && !unsigned.unwrap_or(text).starts_with(['i', 'I']) {
        return None;
    }
    Some(value)
}

/// Upstream's `normalizeFloatsInLabelValues` for one value: its canonical
/// spelling, or `None` if it is not a float (left as written) or already
/// canonical.
pub(crate) fn normalize(text: &str) -> Option<CompactString> {
    let formatted = format(parse_go(text)?);
    (formatted != text).then_some(formatted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Matches Go's `strconv.FormatFloat(v, 'g', -1, 64)` plus the `.0`
    /// Prometheus appends.
    #[test]
    fn format_matches_prometheus() {
        for (value, expected) in [
            (0.0, "0.0"),
            (-0.0, "0.0"),
            (1.0, "1.0"),
            (-1.0, "-1.0"),
            (0.25, "0.25"),
            (0.005, "0.005"),
            (0.0001, "0.0001"),
            (0.000_100_05, "0.00010005"),
            (0.000_099_99, "9.999e-05"),
            (0.000_01, "1e-05"),
            (100_000.0, "100000.0"),
            (999_999.0, "999999.0"),
            (999_999.5, "999999.5"),
            (1e6, "1e+06"),
            (1_234_567.0, "1.234567e+06"),
            (2.5e-300, "2.5e-300"),
            (1e21, "1e+21"),
            (-7.5, "-7.5"),
            (f64::INFINITY, "+Inf"),
            (f64::NEG_INFINITY, "-Inf"),
            (f64::NAN, "NaN"),
        ] {
            assert_eq!(format(value), expected, "{value}");
        }
    }

    #[test]
    fn normalize_matches_prometheus() {
        for (text, expected) in [
            // Re-spelled.
            ("1", Some("1.0")),
            ("0", Some("0.0")),
            ("-0", Some("0.0")),
            ("10", Some("10.0")),
            ("+5", Some("5.0")),
            ("1e3", Some("1000.0")),
            ("1000000", Some("1e+06")),
            ("0.00001", Some("1e-05")),
            ("0.50", Some("0.5")),
            (".5", Some("0.5")),
            ("5.", Some("5.0")),
            ("inf", Some("+Inf")),
            ("Infinity", Some("+Inf")),
            ("-inf", Some("-Inf")),
            ("nan", Some("NaN")),
            ("1e-400", Some("0.0")),
            // Already canonical.
            ("1.0", None),
            ("0.005", None),
            ("2.5", None),
            ("+Inf", None),
            ("-Inf", None),
            ("NaN", None),
            ("1e+06", None),
            // Not a float to Go: left as written.
            ("", None),
            ("abc", None),
            ("1_000", None),
            ("+nan", None),
            ("-NaN", None),
            ("1e400", None),
            ("-1e400", None),
            ("infi", None),
            (" 1", None),
        ] {
            assert_eq!(normalize(text).as_deref(), expected, "{text:?}");
        }
    }
}
