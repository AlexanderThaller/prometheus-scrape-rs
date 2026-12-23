//! Prometheus relabeling (`relabel_configs` / `metric_relabel_configs`).
//!
//! Semantics follow `model/relabel/relabel.go` from the Prometheus repository.

use std::{
    fmt::Write as _,
    iter::Peekable,
    str::Chars,
};

use compact_str::{
    CompactString,
    ToCompactString as _,
};
use md5::{
    Digest,
    Md5,
};
use serde::Deserialize;

use crate::{
    batch::{
        LabelRef,
        StringArena,
        StringInterner,
    },
    model::{
        Label,
        NameValidationScheme,
    },
};

/// A single relabeling rule.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(try_from = "RawRelabelConfig")]
pub struct RelabelConfig {
    pub source_labels: Vec<String>,
    pub separator: String,
    pub target_label: String,
    pub regex: AnchoredRegex,
    pub modulus: u64,
    pub replacement: String,
    pub action: Action,
    /// Which label names the rule may write. Not part of the YAML: set from
    /// the scrape job's (or, for `write_relabel_configs`, the global)
    /// `metric_name_validation_scheme` when the configuration is loaded.
    pub name_validation: NameValidationScheme,
}

/// The YAML form of [`RelabelConfig`]. As in Prometheus (`yaml.v2`), a key
/// with a null value sets the field's zero value (`separator:` is `""`, not
/// `;`), and an omitted key keeps the default.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawRelabelConfig {
    /// `Some` for a list, `None` when omitted or null (Go's nil slice):
    /// Prometheus rejects an explicit `source_labels: []` on `labeldrop` /
    /// `labelkeep`.
    source_labels: Option<Vec<String>>,
    #[serde(deserialize_with = "crate::config::null_as_default")]
    separator: String,
    #[serde(deserialize_with = "crate::config::null_as_default")]
    target_label: String,
    regex: AnchoredRegex,
    #[serde(deserialize_with = "crate::config::null_as_default")]
    modulus: u64,
    #[serde(deserialize_with = "crate::config::null_as_default")]
    replacement: String,
    action: Action,
}

const DEFAULT_SEPARATOR: &str = ";";
const DEFAULT_REPLACEMENT: &str = "$1";

impl Default for RawRelabelConfig {
    fn default() -> Self {
        Self {
            source_labels: None,
            separator: DEFAULT_SEPARATOR.to_owned(),
            target_label: String::new(),
            regex: AnchoredRegex::default(),
            modulus: 0,
            replacement: DEFAULT_REPLACEMENT.to_owned(),
            action: Action::Replace,
        }
    }
}

impl TryFrom<RawRelabelConfig> for RelabelConfig {
    type Error = String;

    fn try_from(raw: RawRelabelConfig) -> Result<Self, String> {
        if matches!(raw.action, Action::LabelDrop | Action::LabelKeep)
            && raw.source_labels.is_some()
        {
            return Err(format!(
                "{} action requires only 'regex', and no other fields",
                raw.action.name()
            ));
        }
        Ok(Self {
            source_labels: raw.source_labels.unwrap_or_default(),
            separator: raw.separator,
            target_label: raw.target_label,
            regex: raw.regex,
            modulus: raw.modulus,
            replacement: raw.replacement,
            action: raw.action,
            name_validation: NameValidationScheme::default(),
        })
    }
}

impl Default for RelabelConfig {
    fn default() -> Self {
        Self {
            source_labels: Vec::new(),
            separator: DEFAULT_SEPARATOR.to_owned(),
            target_label: String::new(),
            regex: AnchoredRegex::default(),
            modulus: 0,
            replacement: DEFAULT_REPLACEMENT.to_owned(),
            action: Action::Replace,
            name_validation: NameValidationScheme::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Replace,
    Keep,
    Drop,
    KeepEqual,
    DropEqual,
    HashMod,
    LabelMap,
    LabelDrop,
    LabelKeep,
    Lowercase,
    Uppercase,
}

impl<'de> Deserialize<'de> for Action {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        const VARIANTS: &[&str] = &[
            "replace",
            "keep",
            "drop",
            "keepequal",
            "dropequal",
            "hashmod",
            "labelmap",
            "labeldrop",
            "labelkeep",
            "lowercase",
            "uppercase",
        ];

        struct ActionVisitor;

        impl serde::de::Visitor<'_> for ActionVisitor {
            type Value = Action;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a Prometheus relabel action")
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                // Go zero value `""`, which Prometheus' `Validate` rejects.
                Err(E::custom("relabel action cannot be empty"))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                // Prometheus lowercases action names during YAML unmarshaling.
                match value.to_lowercase().as_str() {
                    "replace" => Ok(Action::Replace),
                    "keep" => Ok(Action::Keep),
                    "drop" => Ok(Action::Drop),
                    "keepequal" => Ok(Action::KeepEqual),
                    "dropequal" => Ok(Action::DropEqual),
                    "hashmod" => Ok(Action::HashMod),
                    "labelmap" => Ok(Action::LabelMap),
                    "labeldrop" => Ok(Action::LabelDrop),
                    "labelkeep" => Ok(Action::LabelKeep),
                    "lowercase" => Ok(Action::Lowercase),
                    "uppercase" => Ok(Action::Uppercase),
                    _ => Err(E::unknown_variant(value, VARIANTS)),
                }
            }
        }

        deserializer.deserialize_any(ActionVisitor)
    }
}

/// A regex that is fully anchored and compiled in dot-matches-newline mode
/// (`^(?s:...)$`), exactly like Prometheus relabel regexes since 3.0.
#[derive(Debug, Clone)]
pub struct AnchoredRegex {
    /// The original pattern as written in the config.
    pub source: String,
    pub regex: regex::Regex,
    kind: PatternKind,
    /// `true` only for the `(.*)` [`Default`] fills in when `regex` is
    /// omitted. Prometheus tells "omitted" from "written out" by comparing
    /// against its default regex by pointer, so `keepequal` / `dropequal`
    /// reject any explicit `regex:`, even `(.*)` or a YAML null.
    implicit: bool,
}

/// Structural classification of a pattern, decided once at construction.
/// Operator configs are dominated by literal, prefix, alternation, and simple
/// capture patterns; matching those with plain string operations skips the
/// regex engine and per-call capture allocations on the per-sample hot path.
#[derive(Debug, Clone)]
enum PatternKind {
    /// No metacharacters: an anchored match is string equality.
    Literal,
    /// `.*` or `(.*)`: matches any string (group 1 is the whole string when
    /// `captures` is true). Patterns compile in `(?s)` mode, as in
    /// Prometheus, so `.` matches `\n` too.
    Any { captures: bool },
    /// `.+` or `(.+)`: matches any non-empty string.
    NonEmpty { captures: bool },
    /// A literal followed by `.*`: an anchored match is `starts_with`.
    LiteralPrefix(String),
    /// A literal followed by `(.*)`: like `LiteralPrefix`, with group 1
    /// capturing the suffix.
    PrefixCapture(String),
    /// `([^d]+)d.*` for an ASCII byte `d`: matches when `d` occurs at index
    /// `> 0`; group 1 is the prefix before the first `d`. Covers the ubiquitous
    /// `([^:]+):.*` rule.
    DelimCapture(u8),
    /// Alternation of plain literals (`a|b|c` or `(a|b|c)`).
    LiteralAlternation(Vec<String>),
    /// Anything else goes through the regex engine.
    General,
}

/// Characters with special meaning in a regex pattern.
const REGEX_META: &[char] = &[
    '.', '^', '$', '*', '+', '?', '(', ')', '[', ']', '{', '}', '|', '\\',
];

fn classify(pattern: &str) -> PatternKind {
    if !pattern.contains(REGEX_META) {
        return PatternKind::Literal;
    }
    match pattern {
        ".*" => return PatternKind::Any { captures: false },
        "(.*)" => return PatternKind::Any { captures: true },
        ".+" => return PatternKind::NonEmpty { captures: false },
        "(.+)" => return PatternKind::NonEmpty { captures: true },
        _ => {}
    }
    if let Some(prefix) = pattern.strip_suffix(".*")
        && !prefix.contains(REGEX_META)
    {
        return PatternKind::LiteralPrefix(prefix.to_owned());
    }
    if let Some(prefix) = pattern.strip_suffix("(.*)")
        && !prefix.contains(REGEX_META)
    {
        return PatternKind::PrefixCapture(prefix.to_owned());
    }
    // `([^d]+)d.*` where `d` is a single non-meta ASCII byte (and not `\n`,
    // `-`, `]`, `^`, `\` which have special meaning inside `[...]`).
    if let &[
        b'(',
        b'[',
        b'^',
        delim,
        b']',
        b'+',
        b')',
        delim2,
        b'.',
        b'*',
    ] = pattern.as_bytes()
        && delim == delim2
        && delim.is_ascii()
        && delim != b'\n'
        && delim != b'-'
        && !REGEX_META.contains(&(delim as char))
    {
        return PatternKind::DelimCapture(delim);
    }
    let alt_body = pattern
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(pattern);
    if alt_body.contains('|') {
        let mut branches: Vec<String> = alt_body.split('|').map(str::to_owned).collect();
        if branches.len() >= 2 && branches.iter().all(|b| !b.contains(REGEX_META)) {
            if branches.len() > 8 {
                branches.sort_unstable();
                branches.dedup();
            }
            return PatternKind::LiteralAlternation(branches);
        }
    }
    PatternKind::General
}

/// Compiled-program size limit for relabel regexes. The `regex` crate's
/// default (10 MiB) rejects realistic generated allowlists (a few thousand
/// alternated metric names) that Go's RE2 port, which has no such limit,
/// accepts.
const RELABEL_REGEX_SIZE_LIMIT: usize = 256 * 1024 * 1024;

/// Translate a Go RE2 pattern (what Prometheus compiles) into an equivalent
/// pattern for the `regex` crate.
///
/// The syntaxes mostly agree; the differences that matter for relabeling:
/// - Go's `\d`, `\w`, `\s` and `\b` are ASCII-only, Rust's are Unicode-aware
///   (`\d` would match `١`, `\w` would match `é`).
/// - Go supports `\Q...\E` literal quoting; Rust rejects it.
/// - Go reads a `{` that does not start a well-formed repetition (`{n}`,
///   `{n,}`, `{n,m}` without leading zeros) as a literal, so `/api/{id}` is
///   valid; Rust rejects it (and accepts `{,m}` and `{01}`). Go also caps
///   repetition counts at 1000.
/// - Inside a bracket class, Go treats `[` (other than `[:name:]`), `&&`, `~~`
///   and `--` literally (`[+--]` is the range `+`..`-`); Rust reads them as
///   nested classes / set operations.
/// - `\<` and `\>` are literals in Go and word boundaries in Rust, and Go reads
///   `\0`, `\07` and `\101` as octal character codes.
///
/// # Errors
///
/// A repetition count (`a{1001}`, `a{3,2}`), escape (`\u0041`) or group flag
/// (`(?x)`) that Go rejects and Rust accepts.
pub fn go_regex_to_rust(pattern: &str) -> Result<std::borrow::Cow<'_, str>, regex::Error> {
    if !pattern.contains(['\\', '[', '{']) && !pattern.contains("(?") {
        return Ok(std::borrow::Cow::Borrowed(pattern));
    }
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('d') => out.push_str("[0-9]"),
                Some('D') => out.push_str("[^0-9]"),
                Some('w') => out.push_str("[0-9A-Za-z_]"),
                Some('W') => out.push_str("[^0-9A-Za-z_]"),
                Some('s') => out.push_str(r"[\t\n\f\r ]"),
                Some('S') => out.push_str(r"[^\t\n\f\r ]"),
                Some('b') => out.push_str(r"(?-u:\b)"),
                Some('B') => out.push_str(r"(?-u:\B)"),
                Some('Q') => {
                    let mut literal = String::new();
                    while let Some(q) = chars.next() {
                        if q == '\\' && chars.peek() == Some(&'E') {
                            chars.next();
                            break;
                        }
                        literal.push(q);
                    }
                    out.push_str(&regex::escape(&literal));
                }
                Some(next) => copy_escape(next, &mut chars, &mut out)?,
                None => out.push('\\'),
            },
            '[' => translate_class(&mut chars, &mut out)?,
            '(' => {
                check_group_flags(&chars)?;
                out.push('(');
            }
            '{' => match parse_go_repeat(chars.clone()) {
                Some((min, max, len)) => {
                    out.push('{');
                    let start = out.len();
                    out.extend(chars.by_ref().take(len));
                    if !(0..=1000).contains(&min) || max > 1000 || (max >= 0 && min > max) {
                        return Err(regex::Error::Syntax(format!(
                            "invalid repeat count: `{{{}`",
                            &out[start..]
                        )));
                    }
                }
                None => out.push_str(r"\{"),
            },
            _ => out.push(c),
        }
    }
    Ok(std::borrow::Cow::Owned(out))
}

/// Copy the escape `\next` (the `\` and `next` already consumed) to `out`,
/// including the `{...}` of `\p{Greek}` / `\x{1F600}` and the operands of
/// `\pL` / `\x41`, so they are not mistaken for repetitions or class items.
///
/// Fails for a letter that is no escape in Go but is one in Rust (`\u0041`).
fn copy_escape(
    next: char,
    chars: &mut Peekable<Chars<'_>>,
    out: &mut String,
) -> Result<(), regex::Error> {
    let operand_len = match next {
        // Literals in Go, word boundaries in Rust.
        '<' | '>' => {
            out.push(next);
            return Ok(());
        }
        // Up to three octal digits. A single non-zero digit would be a
        // backreference, which neither engine supports.
        '0'..='7' if next == '0' || chars.peek().is_some_and(|c| c.is_digit(8)) => {
            let mut code = next.to_digit(8).unwrap_or_default();
            for _ in 0..2 {
                let Some(digit) = chars.peek().and_then(|c| c.to_digit(8)) else {
                    break;
                };
                code = code * 8 + digit;
                chars.next();
            }
            let _ = write!(out, r"\x{{{code:x}}}");
            return Ok(());
        }
        'p' | 'P' => 1,
        'x' => 2,
        'A' | 'a' | 'f' | 'n' | 'r' | 't' | 'v' | 'z' => 0,
        _ if next.is_ascii_alphabetic() => {
            return Err(regex::Error::Syntax(format!(
                "invalid escape sequence: `\\{next}`"
            )));
        }
        _ => 0,
    };
    out.push('\\');
    out.push(next);
    if operand_len == 0 {
        return Ok(());
    }
    if chars.peek() == Some(&'{') {
        for c in chars.by_ref() {
            out.push(c);
            if c == '}' {
                break;
            }
        }
    } else {
        out.extend(chars.by_ref().take(operand_len));
    }
    Ok(())
}

/// Reject the group flags Rust has and Go does not (`(?x)`, `(?u)`, `(?R)`):
/// `rest` is the text after a `(`.
fn check_group_flags(rest: &Peekable<Chars<'_>>) -> Result<(), regex::Error> {
    let mut rest = rest.clone();
    if rest.next() != Some('?') {
        return Ok(());
    }
    match rest.find(|c| !matches!(c, 'i' | 'm' | 's' | 'U' | '-')) {
        Some(flag @ ('x' | 'u' | 'R')) => Err(regex::Error::Syntax(format!(
            "invalid or unsupported Perl syntax: `(?{flag}`"
        ))),
        _ => Ok(()),
    }
}

/// Translate a bracket class whose opening `[` was just consumed, through its
/// closing `]`, following Go's `parseClass`: every item is a single char, a
/// `lo-hi` range, a POSIX `[:name:]` class or a class escape. A `-` is a range
/// operator only between a single char and a following non-`]` char;
/// everywhere else it is a literal, which Rust needs escaped (its `--` is
/// class difference).
fn translate_class(chars: &mut Peekable<Chars<'_>>, out: &mut String) -> Result<(), regex::Error> {
    out.push('[');
    if chars.peek() == Some(&'^') {
        out.push('^');
        chars.next();
    }
    // A `]` right after `[` / `[^` is a literal in both dialects.
    let mut first = true;
    // The previous item was a single char, so `-x` after it makes a range.
    let mut range_lo = false;
    while let Some(c) = chars.next() {
        if c == ']' && !first {
            out.push(']');
            return Ok(());
        }
        first = false;
        match c {
            '-' if range_lo && chars.peek().is_some_and(|&hi| hi != ']') => {
                out.push('-');
                match chars.next() {
                    Some('\\') => {
                        if let Some(next) = chars.next() {
                            copy_escape(next, chars, out)?;
                        } else {
                            out.push('\\');
                        }
                    }
                    Some('[') if has_posix_class_close(chars) => {
                        return Err(regex::Error::Syntax(
                            "invalid character class range".to_owned(),
                        ));
                    }
                    Some(hi) => push_class_literal(hi, out),
                    None => {}
                }
                range_lo = false;
            }
            '\\' => {
                let expanded = match chars.peek() {
                    Some('d') => Some("0-9"),
                    Some('w') => Some("0-9A-Za-z_"),
                    Some('s') => Some(r"\t\n\f\r "),
                    Some('D') => Some("[^0-9]"),
                    Some('W') => Some("[^0-9A-Za-z_]"),
                    Some('S') => Some(r"[^\t\n\f\r ]"),
                    _ => None,
                };
                if let Some(expanded) = expanded {
                    chars.next();
                    out.push_str(expanded);
                    range_lo = false;
                } else if let Some(next) = chars.next() {
                    range_lo = !matches!(next, 'p' | 'P');
                    copy_escape(next, chars, out)?;
                } else {
                    out.push('\\');
                }
            }
            '[' if has_posix_class_close(chars) => {
                // POSIX class `[:alpha:]`: copy through the closing `:]`.
                out.push('[');
                let mut prev = '[';
                for inner in chars.by_ref() {
                    out.push(inner);
                    if prev == ':' && inner == ']' {
                        break;
                    }
                    prev = inner;
                }
                range_lo = false;
            }
            _ => {
                push_class_literal(c, out);
                range_lo = true;
            }
        }
    }
    Ok(())
}

/// Whether the remaining characters after `[` inside a character class form a
/// POSIX class `[:...:]` (a closing `:]` before any `]`).
fn has_posix_class_close(chars: &Peekable<Chars<'_>>) -> bool {
    let mut look = chars.clone();
    if look.next() != Some(':') {
        return false;
    }
    let mut prev = '\0';
    for ch in look {
        if ch == ']' {
            return prev == ':';
        }
        prev = ch;
    }
    false
}

/// Push a literal class char, escaping the ones Rust would read as class
/// syntax (nesting, set operations, ranges).
fn push_class_literal(c: char, out: &mut String) {
    if matches!(c, '[' | ']' | '&' | '~' | '-') {
        out.push('\\');
    }
    out.push(c);
}

/// Go's `parseRepeat` on the text after a `{`: the `(min, max, len)` of a
/// well-formed `n}`, `n,}` or `n,m}` (`max == -1` for "unbounded", `-1` counts
/// for numbers too big to parse, `len` in chars including the `}`), or `None`
/// when the `{` is a literal.
fn parse_go_repeat(mut chars: Peekable<Chars<'_>>) -> Option<(i64, i64, usize)> {
    let mut len = 0;
    let mut min = parse_go_int(&mut chars, &mut len)?;
    let max = match chars.next()? {
        '}' => return Some((min, min, len + 1)),
        ',' => {
            len += 1;
            if chars.peek() == Some(&'}') {
                -1
            } else {
                let max = parse_go_int(&mut chars, &mut len)?;
                if max < 0 {
                    min = -1;
                }
                max
            }
        }
        _ => return None,
    };
    (chars.next()? == '}').then_some((min, max, len + 1))
}

/// Go's `parseInt` for repetition counts: decimal digits without a leading
/// zero, `-1` once the value reaches 1e8.
fn parse_go_int(chars: &mut Peekable<Chars<'_>>, len: &mut usize) -> Option<i64> {
    let first = chars.peek().copied().filter(char::is_ascii_digit)?;
    let mut lookahead = chars.clone();
    lookahead.next();
    if first == '0' && lookahead.peek().is_some_and(char::is_ascii_digit) {
        return None;
    }
    let mut n: i64 = 0;
    while let Some(digit) = chars.peek().and_then(|c| c.to_digit(10)) {
        chars.next();
        *len += 1;
        if n >= 0 {
            n = if n >= 100_000_000 {
                -1
            } else {
                n * 10 + i64::from(digit)
            };
        }
    }
    Some(n)
}

fn compile_go_regex(pattern: &str) -> Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(pattern)
        .size_limit(RELABEL_REGEX_SIZE_LIMIT)
        .build()
}

/// Two regexes are equal when written the same way (compilation is
/// deterministic), which is what config-change detection needs.
impl PartialEq for AnchoredRegex {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl AnchoredRegex {
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        let translated = go_regex_to_rust(pattern)?;
        // Validate `pattern` independently first so unbalanced parentheses
        // (e.g. `foo)|(bar`) cannot prematurely close the `^(?s:...)$` group
        // and break anchoring.
        let _ = compile_go_regex(&translated)?;
        Ok(Self {
            source: pattern.to_owned(),
            regex: compile_go_regex(&format!("^(?s:{translated})$"))?,
            kind: classify(pattern),
            implicit: false,
        })
    }

    /// Whether the anchored pattern matches all of `value`.
    #[must_use]
    #[inline]
    pub fn matches(&self, value: &str) -> bool {
        match &self.kind {
            PatternKind::Literal => value == self.source,
            PatternKind::Any { .. } => true,
            PatternKind::NonEmpty { .. } => !value.is_empty(),
            PatternKind::LiteralPrefix(prefix) | PatternKind::PrefixCapture(prefix) => {
                value.starts_with(prefix.as_str())
            }
            PatternKind::DelimCapture(delim) => {
                memchr::memchr(*delim, value.as_bytes()).is_some_and(|pos| pos > 0)
            }
            PatternKind::LiteralAlternation(branches) => {
                if branches.len() > 8 {
                    branches.binary_search_by(|b| b.as_str().cmp(value)).is_ok()
                } else {
                    branches.iter().any(|branch| branch == value)
                }
            }
            PatternKind::General => self.regex.is_match(value),
        }
    }
}

impl RelabelConfig {
    /// Validate that this config is internally consistent.
    ///
    /// Mirrors the essential checks from Prometheus'
    /// `RelabelConfig.Validate`. Returns a human-readable error string on
    /// failure.
    pub fn validate(&self) -> Result<(), String> {
        match self.action {
            Action::HashMod => {
                if self.modulus == 0 {
                    return Err("relabel action hashmod requires modulus > 0".to_owned());
                }
                if self.target_label.is_empty() {
                    return Err("relabel action hashmod requires target_label".to_owned());
                }
            }
            Action::Replace
            | Action::Lowercase
            | Action::Uppercase
            | Action::KeepEqual
            | Action::DropEqual => {
                if self.target_label.is_empty() {
                    return Err(format!(
                        "relabel action {:?} requires target_label",
                        self.action
                    ));
                }
            }
            Action::Keep
            | Action::Drop
            | Action::LabelMap
            | Action::LabelDrop
            | Action::LabelKeep => {}
        }

        // Fields an action ignores must be left at their defaults, so a rule
        // that silently does something other than what it says is rejected
        // at load time, as in Prometheus.
        let replacement_set = self.replacement != DEFAULT_REPLACEMENT;
        match self.action {
            Action::Lowercase | Action::Uppercase if replacement_set => {
                return Err(format!(
                    "'replacement' can not be set for {} action",
                    self.action.name()
                ));
            }
            Action::KeepEqual | Action::DropEqual
                if !self.regex.implicit
                    || self.modulus != 0
                    || self.separator != DEFAULT_SEPARATOR
                    || replacement_set =>
            {
                return Err(format!(
                    "{} action requires only 'source_labels' and 'target_label', and no other \
                     fields",
                    self.action.name()
                ));
            }
            Action::LabelDrop | Action::LabelKeep
                if !self.source_labels.is_empty()
                    || !self.target_label.is_empty()
                    || self.modulus != 0
                    || self.separator != DEFAULT_SEPARATOR
                    || replacement_set =>
            {
                return Err(format!(
                    "{} action requires only 'regex', and no other fields",
                    self.action.name()
                ));
            }
            _ => {}
        }

        // The names the rule writes must be valid under its scheme. A
        // `$`-template is checked as far as it can be before expansion.
        let scheme = self.name_validation;
        let valid_template = |template: &str| match scheme {
            NameValidationScheme::Utf8 => !template.is_empty(),
            NameValidationScheme::Legacy => is_valid_legacy_template_name(template),
        };
        let target_ok = match self.action {
            Action::Replace if self.target_label.contains('$') => {
                valid_template(&self.target_label)
            }
            Action::Replace
            | Action::Lowercase
            | Action::Uppercase
            | Action::KeepEqual
            | Action::DropEqual
            | Action::HashMod => scheme.is_valid_label_name(&self.target_label),
            Action::Keep
            | Action::Drop
            | Action::LabelMap
            | Action::LabelDrop
            | Action::LabelKeep => true,
        };
        if !target_ok {
            return Err(format!(
                "{:?} is invalid 'target_label' for {} action",
                self.target_label,
                self.action.name()
            ));
        }
        if self.action == Action::LabelMap && !valid_template(&self.replacement) {
            return Err(format!(
                "{:?} is invalid 'replacement' for labelmap action",
                self.replacement
            ));
        }
        Ok(())
    }
}

/// Whether `s` is a valid legacy label name template that may contain `$1` /
/// `${name}` references: equivalent to Prometheus' `relabelTargetLegacy`
/// (`^(?:(?:[a-zA-Z_]|\$(?:\{[a-zA-Z0-9_]+\}|[a-zA-Z0-9_]+))+[a-zA-Z0-9_]*
/// )+$`).
fn is_valid_legacy_template_name(s: &str) -> bool {
    fn is_ident(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'$' {
            i += 1;
            if bytes.get(i) == Some(&b'{') {
                i += 1;
                let start = i;
                while i < bytes.len() && is_ident(bytes[i]) {
                    i += 1;
                }
                if i == start || bytes.get(i) != Some(&b'}') {
                    return false;
                }
                i += 1;
            } else {
                let start = i;
                while i < bytes.len() && is_ident(bytes[i]) {
                    i += 1;
                }
                if i == start {
                    return false;
                }
            }
        } else if i == 0 {
            if !b.is_ascii_alphabetic() && b != b'_' {
                return false;
            }
            i += 1;
        } else if is_ident(b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

impl Action {
    /// The action's name as written in the configuration.
    const fn name(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Keep => "keep",
            Self::Drop => "drop",
            Self::KeepEqual => "keepequal",
            Self::DropEqual => "dropequal",
            Self::HashMod => "hashmod",
            Self::LabelMap => "labelmap",
            Self::LabelDrop => "labeldrop",
            Self::LabelKeep => "labelkeep",
            Self::Lowercase => "lowercase",
            Self::Uppercase => "uppercase",
        }
    }
}

impl Default for AnchoredRegex {
    fn default() -> Self {
        static DEFAULT_REGEX: std::sync::LazyLock<AnchoredRegex> = std::sync::LazyLock::new(|| {
            let mut regex = AnchoredRegex::new("(.*)").expect("static pattern is valid");
            regex.implicit = true;
            regex
        });
        DEFAULT_REGEX.clone()
    }
}

impl<'de> Deserialize<'de> for AnchoredRegex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // A YAML null is Go's zero `Regexp`, which Prometheus replaces with
        // the empty regex (not the `(.*)` default).
        let pattern = Option::<String>::deserialize(deserializer)?.unwrap_or_default();
        Self::new(&pattern).map_err(serde::de::Error::custom)
    }
}

/// Reusable temporary buffers for batch relabeling so multi-source joins and
/// regex capture expansions do not allocate per series. `val` is a
/// [`CompactString`] so single-call `process()` joins ≤24 bytes stay inline
/// on the stack with zero heap allocations.
#[derive(Debug, Default)]
pub(crate) struct Scratch {
    val: CompactString,
    target: String,
    replacement: String,
    labelmap_updates: Vec<(u32, u32, u32)>,
}

const SYM_DYNAMIC: u32 = 0;
const SYM_ABSENT: u32 = u32::MAX;
const CACHE_EMPTY: u32 = u32::MAX;
const SYM_CACHE_UNKNOWN: u32 = u32::MAX;
const SYM_CACHE_NOMATCH: u32 = u32::MAX - 1;
const PAIR_CACHE_LEN: usize = 64;
const PAIR_CACHE_MASK: usize = PAIR_CACHE_LEN - 1;

#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Decision {
    #[default]
    Unknown = 0,
    Keep = 1,
    Drop = 2,
}

#[derive(Debug, Clone, Copy)]
struct PairCacheEntry {
    s0: u32,
    s1: u32,
    /// `SYM_CACHE_UNKNOWN` = empty, `SYM_CACHE_NOMATCH` = no match, else
    /// cached output symbol ID (or `Decision` discriminant for keep/drop).
    out: u32,
}

impl Default for PairCacheEntry {
    fn default() -> Self {
        Self {
            s0: CACHE_EMPTY,
            s1: CACHE_EMPTY,
            out: SYM_CACHE_UNKNOWN,
        }
    }
}

/// 64-entry direct-mapped cache for 2-source `Replace`/`Keep`/`Drop` rules
/// (e.g. `[__name__, le]`), allocated lazily on rules that use it.
#[derive(Debug, Default)]
struct PairCache(Vec<PairCacheEntry>);

impl PairCache {
    fn reset_enabled(&mut self) {
        if self.0.len() == PAIR_CACHE_LEN {
            self.0.fill(PairCacheEntry::default());
        } else {
            self.0.clear();
            self.0.resize(PAIR_CACHE_LEN, PairCacheEntry::default());
        }
    }

    #[inline]
    const fn slot(s0: u32, s1: u32) -> usize {
        ((s0 ^ s1.wrapping_mul(0x9e37_79b9)) as usize) & PAIR_CACHE_MASK
    }

    #[inline]
    fn get(&self, s0: u32, s1: u32) -> Option<u32> {
        let entry = self.0[Self::slot(s0, s1)];
        (entry.s0 == s0 && entry.s1 == s1 && entry.out != SYM_CACHE_UNKNOWN).then_some(entry.out)
    }

    #[inline]
    fn insert(&mut self, s0: u32, s1: u32, out: u32) {
        self.0[Self::slot(s0, s1)] = PairCacheEntry { s0, s1, out };
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    #[default]
    PlainValid,
    PlainInvalid,
    Dynamic,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ReplKind {
    #[default]
    Group1,
    Plain,
    Dynamic,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum RuleMode {
    #[default]
    Active,
    /// Rule is proven to be a no-op for every series in the current batch.
    Skip,
    /// Rule is proven to drop every series in the current batch.
    DropAll,
}

#[derive(Debug, Default, Clone, Copy)]
struct SourceSlot {
    /// Pre-resolved `source_labels` symbol ID for the current batch:
    /// - `SYM_ABSENT`: not present in `arena` and no earlier rule creates it.
    /// - `SYM_DYNAMIC`: may be created by an earlier rule; look up on demand
    ///   and cache.
    /// - `1..`: permanent symbol ID in `arena`.
    sym: u32,
    /// Last index in `labels` where `sym` was found, turning repeated lookups
    /// across same-schema series into an O(1) indexed check.
    last_pos: u8,
}

#[derive(Debug, Default)]
struct PlannedRule {
    sources: Vec<SourceSlot>,
    /// Pre-resolved static `target_label` symbol ID (`0` if not yet interned).
    target_sym: u32,
    /// `true` when `target_label` did not exist in `arena` at `prepare` time
    /// and no earlier rule can create it, so `set_cached_target` can push
    /// directly without scanning `labels`.
    target_initially_absent: bool,
    mode: RuleMode,
    target_kind: TargetKind,
    repl_kind: ReplKind,
    /// Per-symbol match cache for `LabelDrop`/`LabelKeep` (indexed by label
    /// name) and 1-source `Keep`/`Drop` (indexed by source value).
    decision: Vec<Decision>,
    /// Per-symbol output cache (`SYM_CACHE_UNKNOWN`, `SYM_CACHE_NOMATCH`, or
    /// output symbol ID) for 1-source `Replace`/`HashMod`/`Lowercase`/
    /// `Uppercase` (indexed by source value) and `LabelMap` (indexed by label
    /// name).
    sym_out: Vec<u32>,
    pair_cache: PairCache,
}

/// Pre-resolved, per-batch relabeling plan operating in place on interned
/// [`LabelRef`] slices.
///
/// Resolving static label names once per batch eliminates per-series
/// `StringInterner` hash lookups; per-source `last_pos` hints make repeated
/// label lookups O(1); dead-rule elision skips constant no-op rules and
/// short-circuits constant drop-all batches; symbol-indexed caches eliminate
/// repeated regex matching and interning across repeating/alternating values;
/// a 64-entry direct-mapped pair cache memoizes 2-source
/// `replace`/`keep`/`drop` rules; and `target_initially_absent` skips linear
/// target scans when creating new labels.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct BatchRelabeler {
    rules: Vec<PlannedRule>,
    drops_all: bool,
    scratch: Scratch,
}

impl BatchRelabeler {
    /// Resolve `configs` against `arena` / `interner` once before iterating
    /// through the series in a batch.
    pub fn prepare(
        &mut self,
        configs: &[RelabelConfig],
        arena: &StringArena,
        interner: &StringInterner,
    ) {
        self.rules.resize_with(configs.len(), PlannedRule::default);
        self.drops_all = false;
        let mut may_create_dynamic = false;
        for (idx, (rule, config)) in self.rules.iter_mut().zip(configs).enumerate() {
            rule.sources.clear();
            let mut all_sources_absent = !config.source_labels.is_empty();
            for src in &config.source_labels {
                let sym = if let Some(s) = interner.lookup(arena, src) {
                    all_sources_absent = false;
                    s
                } else if !may_create_dynamic
                    && !src.starts_with("exported_")
                    && !configs[..idx].iter().any(|prev| prev.target_label == *src)
                {
                    SYM_ABSENT
                } else {
                    all_sources_absent = false;
                    SYM_DYNAMIC
                };
                rule.sources.push(SourceSlot { sym, last_pos: 0 });
            }
            let target_plain = !config.target_label.contains('$');
            rule.target_kind = if !target_plain {
                TargetKind::Dynamic
            } else if config
                .name_validation
                .is_valid_label_name(&config.target_label)
            {
                TargetKind::PlainValid
            } else {
                TargetKind::PlainInvalid
            };
            rule.target_sym = if target_plain {
                interner.lookup(arena, &config.target_label).unwrap_or(0)
            } else {
                0
            };
            rule.target_initially_absent = target_plain
                && rule.target_sym == 0
                && !may_create_dynamic
                && !config.target_label.starts_with("exported_")
                && !configs[..idx]
                    .iter()
                    .any(|prev| prev.target_label == config.target_label);
            rule.repl_kind = if config.replacement == "$1" || config.replacement == "${1}" {
                ReplKind::Group1
            } else if !config.replacement.contains('$') {
                ReplKind::Plain
            } else {
                ReplKind::Dynamic
            };
            rule.mode = classify_rule_mode(config, rule.target_kind, all_sources_absent);
            if rule.mode == RuleMode::DropAll {
                self.drops_all = true;
            }
            if rule.mode == RuleMode::Active {
                if matches!(
                    config.action,
                    Action::LabelDrop | Action::LabelKeep | Action::Keep | Action::Drop
                ) {
                    rule.decision.clear();
                }
                if matches!(
                    config.action,
                    Action::Replace
                        | Action::HashMod
                        | Action::Lowercase
                        | Action::Uppercase
                        | Action::LabelMap
                ) {
                    rule.sym_out.clear();
                }
                if ((matches!(config.action, Action::Replace)
                    && rule.target_kind == TargetKind::PlainValid)
                    || matches!(config.action, Action::Keep | Action::Drop))
                    && config.source_labels.len() == 2
                {
                    rule.pair_cache.reset_enabled();
                }
            }
            if rule.mode == RuleMode::Active
                && (matches!(config.action, Action::LabelMap) || !target_plain)
            {
                may_create_dynamic = true;
            }
        }
    }

    /// Whether every rule in `configs` only keeps or drops whole series without
    /// modifying any labels (enabling zero-copy direct segment filtering).
    #[must_use]
    pub fn is_filter_only(configs: &[RelabelConfig]) -> bool {
        configs.iter().all(|c| {
            matches!(
                c.action,
                Action::Keep | Action::Drop | Action::KeepEqual | Action::DropEqual
            )
        })
    }

    /// Whether every rule in `configs` preserves an already-sorted label order
    /// (only dropping series or removing existing labels, never adding or
    /// renaming labels).
    #[must_use]
    pub fn preserves_label_order(configs: &[RelabelConfig]) -> bool {
        configs.iter().all(|c| {
            matches!(
                c.action,
                Action::Keep
                    | Action::Drop
                    | Action::KeepEqual
                    | Action::DropEqual
                    | Action::LabelDrop
                    | Action::LabelKeep
            )
        })
    }

    /// Whether the most recent `prepare` / `prepare_readonly` proved every
    /// series in the batch is dropped.
    #[must_use]
    #[inline]
    pub fn drops_all(&self) -> bool {
        self.drops_all
    }

    /// Resolve a filter-only rule chain (`Keep`/`Drop`/`KeepEqual`/`DropEqual`)
    /// directly against a read-only [`StringArena`] (without a
    /// [`StringInterner`]), for zero-copy per-segment filtering in
    /// remote-write.
    pub fn prepare_readonly(&mut self, configs: &[RelabelConfig], arena: &StringArena) {
        debug_assert!(Self::is_filter_only(configs));
        self.rules.resize_with(configs.len(), PlannedRule::default);
        self.drops_all = false;
        for (rule, config) in self.rules.iter_mut().zip(configs) {
            rule.sources.clear();
            let mut all_sources_absent = !config.source_labels.is_empty();
            for src in &config.source_labels {
                let sym = match arena.find(src) {
                    Some(s) => {
                        all_sources_absent = false;
                        s
                    }
                    None => SYM_ABSENT,
                };
                rule.sources.push(SourceSlot { sym, last_pos: 0 });
            }
            rule.target_kind = TargetKind::PlainValid;
            rule.target_sym = if matches!(config.action, Action::KeepEqual | Action::DropEqual) {
                arena.find(&config.target_label).unwrap_or(0)
            } else {
                0
            };
            rule.target_initially_absent = false;
            rule.mode = classify_rule_mode(config, rule.target_kind, all_sources_absent);
            if rule.mode == RuleMode::DropAll {
                self.drops_all = true;
            }
            if rule.mode == RuleMode::Active && matches!(config.action, Action::Keep | Action::Drop)
            {
                rule.decision.clear();
                if config.source_labels.len() == 2 {
                    rule.pair_cache.reset_enabled();
                }
            }
        }
    }

    /// Evaluate a filter-only rule chain (prepared via
    /// [`Self::prepare_readonly`]) directly against `labels` and `arena`
    /// without copying or mutating them.
    #[inline]
    pub fn keep_readonly(
        &mut self,
        labels: &[LabelRef],
        arena: &StringArena,
        configs: &[RelabelConfig],
    ) -> bool {
        debug_assert_eq!(self.rules.len(), configs.len());
        if self.drops_all {
            return false;
        }
        for (rule, config) in self.rules.iter_mut().zip(configs) {
            if rule.mode == RuleMode::Skip {
                continue;
            }
            let keep = match config.action {
                Action::Keep | Action::Drop => {
                    apply_planned_keep_drop(labels, arena, None, rule, config, &mut self.scratch)
                }
                Action::KeepEqual | Action::DropEqual => {
                    apply_planned_equal(labels, arena, None, rule, config, &mut self.scratch)
                }
                _ => true,
            };
            if !keep {
                return false;
            }
        }
        true
    }

    /// Apply `configs` (previously passed to [`Self::prepare`]) in place to
    /// `labels`. Returns `false` when the series is dropped; empty-valued
    /// labels (`value == 0`) are removed afterwards.
    pub fn process(
        &mut self,
        labels: &mut Vec<LabelRef>,
        arena: &mut StringArena,
        interner: &mut StringInterner,
        configs: &[RelabelConfig],
    ) -> bool {
        debug_assert_eq!(self.rules.len(), configs.len());
        if self.drops_all {
            return false;
        }
        for (rule, config) in self.rules.iter_mut().zip(configs) {
            if rule.mode == RuleMode::Skip {
                continue;
            }
            if !apply_planned(labels, arena, interner, rule, config, &mut self.scratch) {
                return false;
            }
        }
        labels.retain(|label| label.value != 0);
        true
    }
}

/// Detect rules whose outcome is constant across every series in the batch
/// because all referenced `source_labels` are absent from `arena` and no
/// earlier rule can create them.
fn classify_rule_mode(
    config: &RelabelConfig,
    target_kind: TargetKind,
    all_sources_absent: bool,
) -> RuleMode {
    match config.action {
        Action::Replace => {
            if target_kind == TargetKind::PlainInvalid {
                return RuleMode::Skip;
            }
            if all_sources_absent && config.source_labels.len() == 1 && !config.regex.matches("") {
                return RuleMode::Skip;
            }
        }
        Action::Keep | Action::Drop if all_sources_absent && config.source_labels.len() == 1 => {
            let keep = config.regex.matches("") == matches!(config.action, Action::Keep);
            return if keep {
                RuleMode::Skip
            } else {
                RuleMode::DropAll
            };
        }
        _ => {}
    }
    RuleMode::Active
}

#[inline]
fn resolve_source_val_sym(
    labels: &[LabelRef],
    arena: &StringArena,
    interner: Option<&StringInterner>,
    slot: &mut SourceSlot,
    name: &str,
) -> u32 {
    let sym = match slot.sym {
        SYM_ABSENT => return 0,
        SYM_DYNAMIC => match interner.and_then(|table| table.lookup(arena, name)) {
            Some(s) => {
                slot.sym = s;
                s
            }
            None => return 0,
        },
        s => s,
    };
    let pos = slot.last_pos as usize;
    if let Some(label) = labels.get(pos)
        && label.name == sym
    {
        return label.value;
    }
    for (i, label) in labels.iter().enumerate() {
        if label.name == sym {
            if let Ok(pos_u8) = u8::try_from(i) {
                slot.last_pos = pos_u8;
            }
            return label.value;
        }
    }
    0
}

#[inline]
fn join_planned<'a>(
    labels: &[LabelRef],
    arena: &'a StringArena,
    interner: Option<&StringInterner>,
    sources: &mut [SourceSlot],
    source_labels: &[String],
    separator: &str,
    buf: &'a mut CompactString,
) -> &'a str {
    match source_labels {
        [] => "",
        [single] => {
            let val_sym = resolve_source_val_sym(labels, arena, interner, &mut sources[0], single);
            arena.get(val_sym)
        }
        many => {
            buf.clear();
            for (i, (slot, name)) in sources.iter_mut().zip(many).enumerate() {
                if i > 0 {
                    buf.push_str(separator);
                }
                let val_sym = resolve_source_val_sym(labels, arena, interner, slot, name);
                buf.push_str(arena.get(val_sym));
            }
            buf.as_str()
        }
    }
}

#[inline]
fn set_cached_target(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    cached_target: &mut u32,
    initially_absent: bool,
    target_name: &str,
    val_sym: u32,
) {
    if val_sym == 0 {
        if !initially_absent {
            let target_sym = if *cached_target != 0 {
                Some(*cached_target)
            } else {
                let found = interner.lookup(arena, target_name);
                if let Some(sym) = found {
                    *cached_target = sym;
                }
                found
            };
            if let Some(target_sym) = target_sym {
                labels.retain(|label| label.name != target_sym);
            }
        }
        return;
    }
    let target_sym = if *cached_target != 0 {
        *cached_target
    } else {
        let sym = interner.intern(arena, target_name);
        *cached_target = sym;
        sym
    };
    if initially_absent {
        labels.push(LabelRef {
            name: target_sym,
            value: val_sym,
        });
        return;
    }
    if let Some(existing) = labels.iter_mut().find(|label| label.name == target_sym) {
        existing.value = val_sym;
    } else {
        labels.push(LabelRef {
            name: target_sym,
            value: val_sym,
        });
    }
}

fn apply_planned(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) -> bool {
    match config.action {
        Action::Replace => apply_planned_replace(labels, arena, interner, rule, config, scratch),
        Action::Keep | Action::Drop => {
            return apply_planned_keep_drop(labels, arena, Some(interner), rule, config, scratch);
        }
        Action::KeepEqual | Action::DropEqual => {
            return apply_planned_equal(labels, arena, Some(interner), rule, config, scratch);
        }
        Action::LabelDrop | Action::LabelKeep => {
            let keep_on_match = matches!(config.action, Action::LabelKeep);
            let decision = &mut rule.decision;
            labels.retain(|label| {
                let idx = label.name as usize;
                if let Some(&cached) = decision.get(idx)
                    && cached != Decision::Unknown
                {
                    return cached == Decision::Keep;
                }
                eval_decision_miss(decision, idx, label.name, arena, config, keep_on_match)
            });
        }
        Action::LabelMap => apply_batch_labelmap(labels, arena, interner, rule, config, scratch),
        Action::HashMod | Action::Lowercase | Action::Uppercase => {
            apply_planned_transform(labels, arena, interner, rule, config, scratch);
        }
    }
    true
}

#[cold]
#[inline(never)]
fn eval_decision_miss(
    decision: &mut Vec<Decision>,
    idx: usize,
    sym: u32,
    arena: &StringArena,
    config: &RelabelConfig,
    keep_on_match: bool,
) -> bool {
    if idx >= decision.len() {
        decision.resize(arena.len().max(idx + 1), Decision::Unknown);
    }
    let keep = config.regex.matches(arena.get(sym)) == keep_on_match;
    decision[idx] = if keep { Decision::Keep } else { Decision::Drop };
    keep
}

#[inline]
fn apply_planned_keep_drop(
    labels: &[LabelRef],
    arena: &StringArena,
    interner: Option<&StringInterner>,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) -> bool {
    let keep_on_match = matches!(config.action, Action::Keep);
    if config.source_labels.len() == 1 {
        let val_sym = resolve_source_val_sym(
            labels,
            arena,
            interner,
            &mut rule.sources[0],
            &config.source_labels[0],
        );
        let idx = val_sym as usize;
        if let Some(&cached) = rule.decision.get(idx)
            && cached != Decision::Unknown
        {
            return cached == Decision::Keep;
        }
        return eval_decision_miss(
            &mut rule.decision,
            idx,
            val_sym,
            arena,
            config,
            keep_on_match,
        );
    }
    if config.source_labels.len() == 2 {
        let s0 = resolve_source_val_sym(
            labels,
            arena,
            interner,
            &mut rule.sources[0],
            &config.source_labels[0],
        );
        let s1 = resolve_source_val_sym(
            labels,
            arena,
            interner,
            &mut rule.sources[1],
            &config.source_labels[1],
        );
        if let Some(cached) = rule.pair_cache.get(s0, s1) {
            return cached == u32::from(Decision::Keep as u8);
        }
        scratch.val.clear();
        scratch.val.push_str(arena.get(s0));
        scratch.val.push_str(&config.separator);
        scratch.val.push_str(arena.get(s1));
        let keep = config.regex.matches(&scratch.val) == keep_on_match;
        let encoded = u32::from(if keep {
            Decision::Keep as u8
        } else {
            Decision::Drop as u8
        });
        rule.pair_cache.insert(s0, s1, encoded);
        return keep;
    }
    let joined = join_planned(
        labels,
        arena,
        interner,
        &mut rule.sources,
        &config.source_labels,
        &config.separator,
        &mut scratch.val,
    );
    config.regex.matches(joined) == keep_on_match
}

fn apply_planned_equal(
    labels: &[LabelRef],
    arena: &StringArena,
    interner: Option<&StringInterner>,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) -> bool {
    let joined = join_planned(
        labels,
        arena,
        interner,
        &mut rule.sources,
        &config.source_labels,
        &config.separator,
        &mut scratch.val,
    );
    let target_sym = if rule.target_sym != 0 {
        Some(rule.target_sym)
    } else {
        let found = interner.and_then(|table| table.lookup(arena, &config.target_label));
        if let Some(s) = found {
            rule.target_sym = s;
        }
        found
    };
    let target_val = target_sym.map_or("", |sym| {
        labels
            .iter()
            .find(|l| l.name == sym)
            .map_or("", |l| arena.get(l.value))
    });
    let eq = joined == target_val;
    if matches!(config.action, Action::KeepEqual) {
        eq
    } else {
        !eq
    }
}

fn apply_planned_transform(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) {
    if config.source_labels.len() == 1 {
        let val_sym = resolve_source_val_sym(
            labels,
            arena,
            Some(interner),
            &mut rule.sources[0],
            &config.source_labels[0],
        );
        let idx = val_sym as usize;
        if idx >= rule.sym_out.len() {
            rule.sym_out
                .resize(arena.len().max(idx + 1), SYM_CACHE_UNKNOWN);
        }
        let cached = rule.sym_out[idx];
        let out_sym = if cached == SYM_CACHE_UNKNOWN {
            let computed = eval_transform_sym(arena, interner, config, val_sym);
            rule.sym_out[idx] = computed;
            computed
        } else {
            cached
        };
        set_cached_target(
            labels,
            arena,
            interner,
            &mut rule.target_sym,
            rule.target_initially_absent,
            &config.target_label,
            out_sym,
        );
        return;
    }
    let out_sym = {
        let _ = join_planned(
            labels,
            arena,
            Some(interner),
            &mut rule.sources,
            &config.source_labels,
            &config.separator,
            &mut scratch.val,
        );
        let input = if config.source_labels.is_empty() {
            ""
        } else {
            scratch.val.as_str()
        };
        eval_transform_str(input, arena, interner, config)
    };
    set_cached_target(
        labels,
        arena,
        interner,
        &mut rule.target_sym,
        rule.target_initially_absent,
        &config.target_label,
        out_sym,
    );
}

fn eval_transform_sym(
    arena: &mut StringArena,
    interner: &mut StringInterner,
    config: &RelabelConfig,
    val_sym: u32,
) -> u32 {
    match config.action {
        Action::HashMod => {
            let s = hash_mod(arena.get(val_sym), config.modulus).to_compact_string();
            interner.intern(arena, &s)
        }
        Action::Lowercase => {
            let s = go_to_lower(arena.get(val_sym));
            interner.intern(arena, &s)
        }
        Action::Uppercase => {
            let s = go_to_upper(arena.get(val_sym));
            interner.intern(arena, &s)
        }
        _ => 0,
    }
}

fn eval_transform_str(
    input: &str,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    config: &RelabelConfig,
) -> u32 {
    match config.action {
        Action::HashMod => {
            let s = hash_mod(input, config.modulus).to_compact_string();
            interner.intern(arena, &s)
        }
        Action::Lowercase => {
            let s = go_to_lower(input);
            interner.intern(arena, &s)
        }
        Action::Uppercase => {
            let s = go_to_upper(input);
            interner.intern(arena, &s)
        }
        _ => 0,
    }
}

enum FastReplaceSpan {
    NoMatch,
    WholeInput,
    /// Subslice `0..end` or `start..len` of the input.
    InputSlice(usize, usize),
    /// Static `config.replacement`.
    StaticReplacement,
    Fallback,
}

#[inline]
fn try_replace_fast_span(
    joined: &str,
    config: &RelabelConfig,
    repl_kind: ReplKind,
) -> FastReplaceSpan {
    let repl_is_g1 = repl_kind == ReplKind::Group1;
    let repl_plain = repl_kind == ReplKind::Plain;
    match &config.regex.kind {
        PatternKind::Any { captures } if *captures || repl_plain => {
            if repl_is_g1 {
                FastReplaceSpan::WholeInput
            } else {
                FastReplaceSpan::StaticReplacement
            }
        }
        PatternKind::NonEmpty { captures } if *captures || repl_plain => {
            if joined.is_empty() {
                FastReplaceSpan::NoMatch
            } else if repl_is_g1 {
                FastReplaceSpan::WholeInput
            } else {
                FastReplaceSpan::StaticReplacement
            }
        }
        PatternKind::Literal if repl_plain => {
            if joined == config.regex.source {
                FastReplaceSpan::StaticReplacement
            } else {
                FastReplaceSpan::NoMatch
            }
        }
        PatternKind::LiteralPrefix(_) | PatternKind::LiteralAlternation(_) if repl_plain => {
            if config.regex.matches(joined) {
                FastReplaceSpan::StaticReplacement
            } else {
                FastReplaceSpan::NoMatch
            }
        }
        PatternKind::PrefixCapture(prefix) => {
            if let Some(rest) = joined.strip_prefix(prefix.as_str()) {
                if repl_is_g1 {
                    FastReplaceSpan::InputSlice(prefix.len(), prefix.len() + rest.len())
                } else {
                    FastReplaceSpan::StaticReplacement
                }
            } else {
                FastReplaceSpan::NoMatch
            }
        }
        PatternKind::DelimCapture(delim) => {
            let bytes = joined.as_bytes();
            let matched = memchr::memchr(*delim, bytes).filter(|&pos| pos > 0);
            match matched {
                Some(pos) if repl_is_g1 => FastReplaceSpan::InputSlice(0, pos),
                Some(_) => FastReplaceSpan::StaticReplacement,
                None => FastReplaceSpan::NoMatch,
            }
        }
        _ => FastReplaceSpan::Fallback,
    }
}

#[inline]
fn eval_regex_replace(
    joined: &str,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    config: &RelabelConfig,
    replacement_buf: &mut String,
) -> Option<u32> {
    let caps = config.regex.regex.captures(joined)?;
    replacement_buf.clear();
    go_expand(&caps, &config.replacement, replacement_buf);
    Some(interner.intern(arena, replacement_buf))
}

/// Evaluate a `target_plain` replace rule on `joined` (whose `whole_sym` is
/// `Some(sym)` when `joined` is already interned in `arena`), returning
/// `Some(out_sym)` on match or `None` on no-match.
#[inline]
fn eval_plain_replace(
    joined: &str,
    whole_sym: Option<u32>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &PlannedRule,
    config: &RelabelConfig,
    replacement_buf: &mut String,
) -> Option<u32> {
    if rule.repl_kind != ReplKind::Dynamic {
        match try_replace_fast_span(joined, config, rule.repl_kind) {
            FastReplaceSpan::NoMatch => return None,
            FastReplaceSpan::WholeInput => {
                return Some(whole_sym.unwrap_or_else(|| interner.intern(arena, joined)));
            }
            FastReplaceSpan::StaticReplacement => {
                return Some(interner.intern(arena, &config.replacement));
            }
            FastReplaceSpan::InputSlice(start, end) => {
                return Some(interner.intern(arena, &joined[start..end]));
            }
            FastReplaceSpan::Fallback => {}
        }
    }
    eval_regex_replace(joined, arena, interner, config, replacement_buf)
}

fn apply_planned_replace(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) {
    match rule.target_kind {
        TargetKind::PlainInvalid => return,
        TargetKind::PlainValid => {
            match config.source_labels.len() {
                1 => apply_planned_replace_1(labels, arena, interner, rule, config, scratch),
                2 => apply_planned_replace_2(labels, arena, interner, rule, config, scratch),
                _ => apply_planned_replace_n(labels, arena, interner, rule, config, scratch),
            }
            return;
        }
        TargetKind::Dynamic => {}
    }

    // Dynamic `target_label` (contains `$` capture reference). Scope drops
    // the immutable borrow of `arena` before interning below.
    {
        let joined = join_planned(
            labels,
            arena,
            Some(interner),
            &mut rule.sources,
            &config.source_labels,
            &config.separator,
            &mut scratch.val,
        );
        let Some(caps) = config.regex.regex.captures(joined) else {
            return;
        };
        scratch.target.clear();
        go_expand(&caps, &config.target_label, &mut scratch.target);
        if !config.name_validation.is_valid_label_name(&scratch.target) {
            return;
        }
        scratch.replacement.clear();
        go_expand(&caps, &config.replacement, &mut scratch.replacement);
    }
    let mut target_sym = interner.lookup(arena, &scratch.target).unwrap_or(0);
    let out_sym = interner.intern(arena, &scratch.replacement);
    set_cached_target(
        labels,
        arena,
        interner,
        &mut target_sym,
        false,
        &scratch.target,
        out_sym,
    );
}

fn apply_planned_replace_1(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) {
    let s0 = resolve_source_val_sym(
        labels,
        arena,
        Some(interner),
        &mut rule.sources[0],
        &config.source_labels[0],
    );
    let idx = s0 as usize;
    let cached = rule.sym_out.get(idx).copied().unwrap_or(SYM_CACHE_UNKNOWN);
    let out_sym = if cached == SYM_CACHE_UNKNOWN {
        let computed = eval_replace_1_miss(s0, idx, arena, interner, rule, config, scratch);
        if computed == SYM_CACHE_NOMATCH {
            return;
        }
        computed
    } else if cached == SYM_CACHE_NOMATCH {
        return;
    } else {
        cached
    };
    set_cached_target(
        labels,
        arena,
        interner,
        &mut rule.target_sym,
        rule.target_initially_absent,
        &config.target_label,
        out_sym,
    );
}

#[cold]
#[inline(never)]
fn eval_replace_1_miss(
    s0: u32,
    idx: usize,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) -> u32 {
    if idx >= rule.sym_out.len() {
        rule.sym_out
            .resize(arena.len().max(idx + 1), SYM_CACHE_UNKNOWN);
    }
    let out = eval_plain_replace_sym(s0, arena, interner, rule, config, scratch)
        .unwrap_or(SYM_CACHE_NOMATCH);
    rule.sym_out[idx] = out;
    out
}

fn eval_plain_replace_sym(
    s0: u32,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) -> Option<u32> {
    let input = arena.get(s0);
    if rule.repl_kind != ReplKind::Dynamic {
        match try_replace_fast_span(input, config, rule.repl_kind) {
            FastReplaceSpan::NoMatch => return None,
            FastReplaceSpan::WholeInput => return Some(s0),
            FastReplaceSpan::StaticReplacement => {
                return Some(interner.intern(arena, &config.replacement));
            }
            FastReplaceSpan::InputSlice(start, end) => {
                scratch.replacement.clear();
                scratch.replacement.push_str(&input[start..end]);
                return Some(interner.intern(arena, &scratch.replacement));
            }
            FastReplaceSpan::Fallback => {}
        }
    }
    scratch.val.clear();
    scratch.val.push_str(input);
    eval_regex_replace(
        &scratch.val,
        arena,
        interner,
        config,
        &mut scratch.replacement,
    )
}

fn apply_planned_replace_2(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) {
    let s0 = resolve_source_val_sym(
        labels,
        arena,
        Some(interner),
        &mut rule.sources[0],
        &config.source_labels[0],
    );
    let s1 = resolve_source_val_sym(
        labels,
        arena,
        Some(interner),
        &mut rule.sources[1],
        &config.source_labels[1],
    );
    if let Some(cached) = rule.pair_cache.get(s0, s1) {
        if cached != SYM_CACHE_NOMATCH {
            set_cached_target(
                labels,
                arena,
                interner,
                &mut rule.target_sym,
                rule.target_initially_absent,
                &config.target_label,
                cached,
            );
        }
        return;
    }
    scratch.val.clear();
    scratch.val.push_str(arena.get(s0));
    scratch.val.push_str(&config.separator);
    scratch.val.push_str(arena.get(s1));
    let matched = eval_plain_replace(
        &scratch.val,
        None,
        arena,
        interner,
        rule,
        config,
        &mut scratch.replacement,
    );
    match matched {
        Some(out_sym) => {
            rule.pair_cache.insert(s0, s1, out_sym);
            set_cached_target(
                labels,
                arena,
                interner,
                &mut rule.target_sym,
                rule.target_initially_absent,
                &config.target_label,
                out_sym,
            );
        }
        None => {
            rule.pair_cache.insert(s0, s1, SYM_CACHE_NOMATCH);
        }
    }
}

fn apply_planned_replace_n(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) {
    let _ = join_planned(
        labels,
        arena,
        Some(interner),
        &mut rule.sources,
        &config.source_labels,
        &config.separator,
        &mut scratch.val,
    );
    let input = if config.source_labels.is_empty() {
        ""
    } else {
        scratch.val.as_str()
    };
    if let Some(out_sym) = eval_plain_replace(
        input,
        None,
        arena,
        interner,
        rule,
        config,
        &mut scratch.replacement,
    ) {
        set_cached_target(
            labels,
            arena,
            interner,
            &mut rule.target_sym,
            rule.target_initially_absent,
            &config.target_label,
            out_sym,
        );
    }
}

fn labelmap_prefix_fast(config: &RelabelConfig) -> Option<(&str, &str)> {
    match &config.regex.kind {
        PatternKind::PrefixCapture(prefix) => config
            .replacement
            .strip_suffix("$1")
            .or_else(|| config.replacement.strip_suffix("${1}"))
            .filter(|repl_prefix| !repl_prefix.contains('$'))
            .map(|repl_prefix| (prefix.as_str(), repl_prefix)),
        _ => None,
    }
}

fn apply_batch_labelmap(
    labels: &mut Vec<LabelRef>,
    arena: &mut StringArena,
    interner: &mut StringInterner,
    rule: &mut PlannedRule,
    config: &RelabelConfig,
    scratch: &mut Scratch,
) {
    scratch.labelmap_updates.clear();
    let prefix_fast = labelmap_prefix_fast(config);
    for label in labels.iter() {
        if label.value == 0 {
            continue;
        }
        let idx = label.name as usize;
        if idx >= rule.sym_out.len() {
            rule.sym_out
                .resize(arena.len().max(idx + 1), SYM_CACHE_UNKNOWN);
        }
        let cached = rule.sym_out[idx];
        let mapped = if cached == SYM_CACHE_UNKNOWN {
            let computed = if let Some((prefix, repl_prefix)) = prefix_fast {
                if let Some(rest) = arena.get(label.name).strip_prefix(prefix) {
                    scratch.target.clear();
                    scratch.target.push_str(repl_prefix);
                    scratch.target.push_str(rest);
                    if config.name_validation.is_valid_label_name(&scratch.target) {
                        interner.intern(arena, &scratch.target)
                    } else {
                        SYM_CACHE_NOMATCH
                    }
                } else {
                    SYM_CACHE_NOMATCH
                }
            } else if let Some(caps) = config.regex.regex.captures(arena.get(label.name)) {
                scratch.target.clear();
                go_expand(&caps, &config.replacement, &mut scratch.target);
                if config.name_validation.is_valid_label_name(&scratch.target) {
                    interner.intern(arena, &scratch.target)
                } else {
                    SYM_CACHE_NOMATCH
                }
            } else {
                SYM_CACHE_NOMATCH
            };
            rule.sym_out[idx] = computed;
            computed
        } else {
            cached
        };
        if mapped != SYM_CACHE_NOMATCH {
            scratch
                .labelmap_updates
                .push((label.name, mapped, label.value));
        }
    }
    if scratch.labelmap_updates.len() > 1 {
        // Match Prometheus's `labels.Builder.Range`, which iterates source
        // labels in lexicographical order so collisions are deterministic.
        scratch
            .labelmap_updates
            .sort_by(|a, b| arena.get(a.0).cmp(arena.get(b.0)));
    }
    for &(_src_sym, name_sym, val_sym) in &scratch.labelmap_updates {
        if let Some(existing) = labels.iter_mut().find(|label| label.name == name_sym) {
            existing.value = val_sym;
        } else {
            labels.push(LabelRef {
                name: name_sym,
                value: val_sym,
            });
        }
    }
}

/// Apply `configs` in order to `labels`.
///
/// Returns `None` when the series is dropped by a `keep`/`drop`/`keepequal`/
/// `dropequal` rule. Labels with empty values are removed afterwards.
#[must_use]
pub fn process(labels: Vec<Label>, configs: &[RelabelConfig]) -> Option<Vec<Label>> {
    let mut scratch = Scratch::default();
    process_with_scratch(labels, configs, &mut scratch)
}

/// Like [`process`], reusing `scratch` across series in a batch.
#[must_use]
pub(crate) fn process_with_scratch(
    labels: Vec<Label>,
    configs: &[RelabelConfig],
    scratch: &mut Scratch,
) -> Option<Vec<Label>> {
    let mut set = LabelSet::from(labels);
    for config in configs {
        if !apply(&mut set, config, scratch) {
            return None;
        }
    }
    let mut labels = set.into_labels();
    // Prometheus' label builder drops any label with an empty value.
    labels.retain(|label| !label.value.is_empty());
    Some(labels)
}

/// Working label set: unique names, order-insensitive linear scans.
///
/// Label sets are small, so a `Vec` with linear scans beats a map on both
/// allocations and constant factors.
#[derive(Debug)]
struct LabelSet {
    labels: Vec<Label>,
}

impl From<Vec<Label>> for LabelSet {
    fn from(labels: Vec<Label>) -> Self {
        Self { labels }
    }
}

impl LabelSet {
    #[inline]
    fn get(&self, name: &str) -> &str {
        self.labels
            .iter()
            .find(|label| label.name == name)
            .map_or("", |label| label.value.as_str())
    }

    /// Set `name` to `value`, overwriting any existing label of that name.
    /// Setting an empty value deletes `name` immediately, matching Prometheus'
    /// `labels.Builder.Set`.
    #[inline]
    fn set(&mut self, name: &str, value: impl Into<CompactString>) {
        let value = value.into();
        if value.is_empty() {
            self.remove(name);
            return;
        }
        if let Some(label) = self.labels.iter_mut().find(|label| label.name == name) {
            label.value = value;
        } else {
            self.labels.push(Label::new(name, value));
        }
    }

    #[inline]
    fn remove(&mut self, name: &str) {
        self.labels.retain(|label| label.name != name);
    }

    /// Join the values of `source_labels` with `separator`.
    ///
    /// Zero or one source label borrows directly without touching `buf`;
    /// multiple labels are joined into `buf` (cleared first, inline ≤24 bytes).
    #[inline]
    fn join<'a>(
        &'a self,
        source_labels: &[String],
        separator: &str,
        buf: &'a mut CompactString,
    ) -> &'a str {
        match source_labels {
            [] => "",
            [single] => self.get(single),
            many => {
                buf.clear();
                for (i, name) in many.iter().enumerate() {
                    if i > 0 {
                        buf.push_str(separator);
                    }
                    buf.push_str(self.get(name));
                }
                buf.as_str()
            }
        }
    }

    fn into_labels(self) -> Vec<Label> {
        self.labels
    }
}

/// Apply a single config to `set`.
///
/// Returns `false` when the series should be dropped, `true` otherwise.
fn apply(set: &mut LabelSet, config: &RelabelConfig, scratch: &mut Scratch) -> bool {
    match config.action {
        Action::Replace => {
            apply_replace(set, config, scratch);
        }
        Action::Keep => {
            let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
            if !config.regex.matches(joined) {
                return false;
            }
        }
        Action::Drop => {
            let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
            if config.regex.matches(joined) {
                return false;
            }
        }
        Action::KeepEqual => {
            let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
            if joined != set.get(&config.target_label) {
                return false;
            }
        }
        Action::DropEqual => {
            let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
            if joined == set.get(&config.target_label) {
                return false;
            }
        }
        Action::HashMod => {
            let hash = {
                let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
                hash_mod(joined, config.modulus)
            };
            set.set(&config.target_label, hash.to_compact_string());
        }
        Action::LabelMap => {
            apply_labelmap(set, config);
        }
        Action::LabelDrop => {
            set.labels
                .retain(|label| !config.regex.matches(&label.name));
        }
        Action::LabelKeep => {
            set.labels.retain(|label| config.regex.matches(&label.name));
        }
        Action::Lowercase => {
            let lowered = {
                let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
                go_to_lower(joined)
            };
            set.set(&config.target_label, lowered);
        }
        Action::Uppercase => {
            let uppered = {
                let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
                go_to_upper(joined)
            };
            set.set(&config.target_label, uppered);
        }
    }
    true
}

fn apply_labelmap(set: &mut LabelSet, config: &RelabelConfig) {
    // Collect first: we mutate `set` while iterating over matches.
    let mut updates: Vec<(usize, CompactString, CompactString)> = Vec::new();
    if let Some((prefix, repl_prefix)) = labelmap_prefix_fast(config) {
        for (idx, label) in set.labels.iter().enumerate() {
            if label.value.is_empty() {
                continue;
            }
            if let Some(rest) = label.name.strip_prefix(prefix) {
                let mut name = CompactString::with_capacity(repl_prefix.len() + rest.len());
                name.push_str(repl_prefix);
                name.push_str(rest);
                if config.name_validation.is_valid_label_name(&name) {
                    updates.push((idx, name, label.value.clone()));
                }
            }
        }
    } else {
        let re = &config.regex.regex;
        let mut name = String::new();
        for (idx, label) in set.labels.iter().enumerate() {
            if label.value.is_empty() {
                continue;
            }
            if let Some(caps) = re.captures(&label.name) {
                name.clear();
                go_expand(&caps, &config.replacement, &mut name);
                if config.name_validation.is_valid_label_name(&name) {
                    updates.push((idx, CompactString::from(name.as_str()), label.value.clone()));
                }
            }
        }
    }
    if updates.len() > 1 {
        // Match Prometheus's `labels.Builder.Range`, which iterates source
        // labels in lexicographical order so collisions are deterministic.
        updates.sort_by(|a, b| set.labels[a.0].name.cmp(&set.labels[b.0].name));
    }
    for (_src_idx, name, value) in updates {
        set.set(&name, value);
    }
}

/// The `replace` action, split out of [`apply`] for readability.
fn apply_replace(set: &mut LabelSet, config: &RelabelConfig, scratch: &mut Scratch) {
    let target_plain = !config.target_label.contains('$');
    let repl_kind = if config.replacement == "$1" || config.replacement == "${1}" {
        ReplKind::Group1
    } else if !config.replacement.contains('$') {
        ReplKind::Plain
    } else {
        ReplKind::Dynamic
    };

    let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
    if target_plain && repl_kind != ReplKind::Dynamic {
        let fast = match try_replace_fast_span(joined, config, repl_kind) {
            FastReplaceSpan::NoMatch => return,
            FastReplaceSpan::WholeInput => Some(CompactString::from(joined)),
            FastReplaceSpan::InputSlice(start, end) => {
                Some(CompactString::from(&joined[start..end]))
            }
            FastReplaceSpan::StaticReplacement => {
                Some(CompactString::from(config.replacement.as_str()))
            }
            FastReplaceSpan::Fallback => None,
        };
        if let Some(value) = fast {
            if config
                .name_validation
                .is_valid_label_name(&config.target_label)
            {
                set.set(&config.target_label, value);
            }
            return;
        }
    }

    // General path: run the regex engine, reusing scratch buffers.
    let expanded = {
        let Some(caps) = config.regex.regex.captures(joined) else {
            return;
        };
        if !target_plain {
            scratch.target.clear();
            go_expand(&caps, &config.target_label, &mut scratch.target);
        }
        let target_name = if target_plain {
            config.target_label.as_str()
        } else {
            scratch.target.as_str()
        };
        if !config.name_validation.is_valid_label_name(target_name) {
            return;
        }
        scratch.replacement.clear();
        go_expand(&caps, &config.replacement, &mut scratch.replacement);
        CompactString::from(scratch.replacement.as_str())
    };
    let target_name = if target_plain {
        config.target_label.as_str()
    } else {
        scratch.target.as_str()
    };
    set.set(target_name, expanded);
}

/// Append `template` to `dst` with `$` references replaced from `caps`,
/// exactly like Go's `Regexp.ExpandString` (which Prometheus uses for
/// `replacement` and templated `target_label`s); `regex::Captures::expand`
/// differs in what it accepts as a name and how it treats malformed
/// references.
///
/// - `$$` is a literal `$`.
/// - `$name` / `${name}`: `name` is the longest run of Unicode letters, decimal
///   digits and `_`. It is a group number if it is all ASCII digits without a
///   leading zero; otherwise a group name. A group that does not exist or did
///   not participate expands to nothing, so `$1µs` and `${01}` are empty.
/// - A malformed reference (`$` at the end, `${}`, `${1 }`, `$-`) leaves the
///   `$` as is.
fn go_expand(caps: &regex::Captures<'_>, template: &str, dst: &mut String) {
    let mut rest = template;
    while let Some(dollar) = memchr::memchr(b'$', rest.as_bytes()) {
        dst.push_str(&rest[..dollar]);
        rest = &rest[dollar + 1..];
        if let Some(after) = rest.strip_prefix('$') {
            dst.push('$');
            rest = after;
            continue;
        }
        let Some((name, after)) = go_template_ref(rest) else {
            dst.push('$');
            continue;
        };
        rest = after;
        let group = match go_group_number(name) {
            Some(number) => caps.get(number),
            None => caps.name(name),
        };
        if let Some(group) = group {
            dst.push_str(group.as_str());
        }
    }
    dst.push_str(rest);
}

/// Go's `regexp.extract`: split a leading `name` or `{name}` off `s` (the
/// text after a `$`), or `None` when there is none.
fn go_template_ref(s: &str) -> Option<(&str, &str)> {
    let (braced, body) = match s.strip_prefix('{') {
        Some(body) => (true, body),
        None => (false, s),
    };
    let bytes = body.as_bytes();
    let mut len = bytes
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .count();
    if bytes.get(len).is_some_and(|b| !b.is_ascii()) {
        // Non-ASCII slow path: match Go's `unicode.IsLetter || unicode.IsDigit
        // || '_'`.
        static UNICODE_NAME_PREFIX: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(r"\A[\p{L}\p{Nd}_]+").expect("static pattern is valid")
            });
        if let Some(m) = UNICODE_NAME_PREFIX.find(&body[len..]) {
            len += m.end();
        }
    }
    if len == 0 {
        return None;
    }
    let (name, after) = body.split_at(len);
    if braced {
        Some((name, after.strip_prefix('}')?))
    } else {
        Some((name, after))
    }
}

/// The group number `name` denotes in Go: all ASCII digits without a leading
/// zero. Go stops parsing at 1e8 and looks such a long name up as a group
/// name instead, which no group can have.
fn go_group_number(name: &str) -> Option<usize> {
    let bytes = name.as_bytes();
    if !bytes.iter().all(u8::is_ascii_digit) || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    let mut number = 0usize;
    for &digit in bytes {
        if number >= 100_000_000 {
            return None;
        }
        number = number * 10 + usize::from(digit - b'0');
    }
    Some(number)
}

/// MD5-hash `val` and reduce it modulo `modulus`, matching Prometheus:
/// `binary.BigEndian.Uint64(md5.Sum(val)[8:]) % modulus`.
fn hash_mod(val: &str, modulus: u64) -> u64 {
    let digest = Md5::digest(val.as_bytes());
    // Bytes 8..16 of the 16-byte digest, big-endian.
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[8..16]);
    let hash = u64::from_be_bytes(bytes);
    hash % modulus
}

/// Lowercase like Go's `strings.ToLower` (what Prometheus uses): each rune
/// maps to exactly one rune, with no context-sensitive rules. Rust's
/// `str::to_lowercase` instead applies full Unicode mappings, e.g. `İ` →
/// `i̇` (two chars) and a word-final `Σ` → `ς`, which would produce
/// different label values (and series) than Prometheus.
fn go_to_lower(s: &str) -> String {
    if s.is_ascii() {
        return s.to_lowercase();
    }
    s.chars()
        .map(|c| {
            // U+0130 is the only char whose full lowercase mapping is more
            // than one char; its simple mapping (Go's) is plain `i`.
            if c == '\u{130}' {
                return 'i';
            }
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(l), None) => l,
                _ => c,
            }
        })
        .collect()
}

/// The only chars whose full uppercase mapping expands but that still have
/// a (different) simple uppercase mapping, which Go uses: Greek vowels with
/// ypogegrammeni map to their prosgegrammeni forms (`ᾀ` → `ᾈ`). Everything
/// else that expands (`ß`, `ﬁ`, `ΐ`, ...) has no simple mapping.
fn greek_iota_subscript_upper(c: char) -> char {
    match c {
        '\u{1F80}'..='\u{1F87}' | '\u{1F90}'..='\u{1F97}' | '\u{1FA0}'..='\u{1FA7}' => {
            char::from_u32(u32::from(c) + 8).unwrap_or(c)
        }
        '\u{1FB3}' => '\u{1FBC}',
        '\u{1FC3}' => '\u{1FCC}',
        '\u{1FF3}' => '\u{1FFC}',
        _ => c,
    }
}

/// Uppercase like Go's `strings.ToUpper`: one rune to one rune. Chars whose
/// full uppercase mapping expands (`ß` → `SS`, `ﬁ` → `FI`) have no simple
/// mapping in Go and are kept as-is.
fn go_to_upper(s: &str) -> String {
    if s.is_ascii() {
        return s.to_uppercase();
    }
    s.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => u,
                _ => greek_iota_subscript_upper(c),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        Action,
        AnchoredRegex,
        NameValidationScheme,
        RelabelConfig,
        process,
    };
    use crate::{
        batch::{
            LabelRef,
            StringArena,
            StringInterner,
        },
        model::Label,
    };

    /// Build a label set from `(name, value)` pairs.
    fn labels(pairs: &[(&str, &str)]) -> Vec<Label> {
        pairs
            .iter()
            .map(|(name, value)| Label::new(*name, *value))
            .collect()
    }

    /// Build a config, defaulting the fields a caller does not care about.
    fn config(action: Action) -> RelabelConfig {
        RelabelConfig {
            action,
            ..RelabelConfig::default()
        }
    }

    /// Look up a label value, returning `None` when absent.
    fn get<'a>(labels: &'a [Label], name: &str) -> Option<&'a str> {
        labels
            .iter()
            .find(|label| label.name == name)
            .map(|label| label.value.as_str())
    }

    /// Assert two label sets are equal ignoring order.
    fn assert_labels_eq(mut got: Vec<Label>, mut want: Vec<Label>) {
        got.sort_by(|a, b| a.name.cmp(&b.name));
        want.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(got, want);
    }

    #[test]
    fn fast_path_matches_general_path_semantics() {
        // default regex, $1 replacement: copies joined value
        let mut copy = config(Action::Replace);
        copy.source_labels = vec!["a".to_owned()];
        copy.target_label = "copy".to_owned();
        let out = process(labels(&[("a", "v1")]), std::slice::from_ref(&copy)).expect("kept");
        assert_eq!(get(&out, "copy"), Some("v1"));

        // default regex, literal replacement
        let mut lit = copy.clone();
        lit.target_label = "lit".to_owned();
        lit.replacement = "fixed".to_owned();
        let out = process(labels(&[("a", "v1")]), std::slice::from_ref(&lit)).expect("kept");
        assert_eq!(get(&out, "lit"), Some("fixed"));

        // newline in value: `.` matches `\n` (Prometheus' `(?s)` mode), so the
        // whole value is copied
        let out = process(labels(&[("a", "v\n1")]), std::slice::from_ref(&copy)).expect("kept");
        assert_eq!(get(&out, "copy"), Some("v\n1"));

        // empty joined value deletes the target label (matches general path)
        let mut wipe = config(Action::Replace);
        wipe.source_labels = vec!["missing".to_owned()];
        wipe.target_label = "gone".to_owned();
        let out = process(
            labels(&[("gone", "was-here"), ("keep", "x")]),
            std::slice::from_ref(&wipe),
        )
        .expect("kept");
        assert_eq!(get(&out, "gone"), None);
        assert_eq!(get(&out, "keep"), Some("x"));
    }

    /// The literal / literal-prefix fast paths must agree with the regex
    /// engine for every match decision, including anchoring and newline
    /// edge cases.
    #[test]
    fn pattern_fast_paths_match_regex_engine() {
        // (pattern, values to check) — every pattern is evaluated both via
        // `matches` (fast path when classified) and the raw anchored regex.
        let cases: &[(&str, &[&str])] = &[
            // Literals: anchored match is equality, substrings must fail.
            (
                "metrics",
                &["metrics", "metrics2", "xmetrics", "metric", ""],
            ),
            (
                "D2:21:F9:90:8D:39",
                &[
                    "D2:21:F9:90:8D:39",
                    "D2:21:F9:90:8D:39x",
                    "d2:21:f9:90:8d:39",
                ],
            ),
            ("", &["", "x"]),
            // Literal prefixes: starts_with, but `.` must not cross newlines.
            (
                "__tmp_.*",
                &["__tmp_", "__tmp_hash", "x__tmp_", "__tmp", "__tmp_a\nb"],
            ),
            (
                "go_gc_duration_seconds.*",
                &[
                    "go_gc_duration_seconds",
                    "go_gc_duration_seconds_sum",
                    "go_gc",
                ],
            ),
            // New fast paths: Any, NonEmpty, PrefixCapture, DelimCapture,
            // LiteralAlternation.
            (".*", &["", "abc", "a\nb"]),
            ("(.*)", &["", "abc", "a\nb"]),
            (".+", &["", "a", "abc", "a\nb", "\n"]),
            ("(.+)", &["", "a", "abc", "a\nb", "\n"]),
            (
                "__meta_(.*)",
                &["__meta_", "__meta_foo", "x__meta_foo", "__meta_a\nb"],
            ),
            (
                "([^:]+):.*",
                &[
                    "node-1:9100",
                    "a:b:c",
                    ":9100",
                    "no-colon",
                    "",
                    "a\nb:c",
                    "a:b\nc",
                    "a:\n",
                ],
            ),
            (
                "Failed|Succeeded",
                &["Failed", "Succeeded", "Running", "Failed2", ""],
            ),
            ("(Failed|Succeeded)", &["Failed", "Succeeded", "Running"]),
            ("(.+);", &["a;", ";", "a;b"]),
        ];
        for (pattern, values) in cases {
            let regex = AnchoredRegex::new(pattern).expect("valid pattern");
            for value in *values {
                assert_eq!(
                    regex.matches(value),
                    regex.regex.is_match(value),
                    "pattern {pattern:?} value {value:?}"
                );
            }
        }
    }

    #[test]
    fn delim_capture_replace_matches_regex_engine() {
        let cfg = RelabelConfig {
            source_labels: vec!["instance".to_owned()],
            regex: AnchoredRegex::new("([^:]+):.*").unwrap(),
            target_label: "host".to_owned(),
            replacement: "${1}".to_owned(),
            ..config(Action::Replace)
        };
        for value in [
            "node-1.example.com:9100",
            "a:b:c",
            ":9100",
            "no-colon",
            "",
            "a\nb:c",
            "a:b\nc",
        ] {
            let got = process(labels(&[("instance", value)]), std::slice::from_ref(&cfg)).unwrap();
            let want = cfg.regex.regex.captures(value).map(|caps| {
                let mut out = String::new();
                caps.expand("${1}", &mut out);
                out
            });
            assert_eq!(
                get(&got, "host"),
                want.as_deref().filter(|s| !s.is_empty()),
                "value {value:?}"
            );
        }
    }

    #[test]
    fn replace_literal_regex_fast_path_matches_general_semantics() {
        // Literal regex, literal replacement: the pikvm tagging rule shape.
        let tag = RelabelConfig {
            source_labels: vec!["mac".to_owned()],
            regex: AnchoredRegex::new("AA:BB").unwrap(),
            target_label: "ap".to_owned(),
            replacement: "Office AP".to_owned(),
            ..config(Action::Replace)
        };
        // Match: target set to the replacement.
        let out = process(labels(&[("mac", "AA:BB")]), std::slice::from_ref(&tag)).unwrap();
        assert_eq!(get(&out, "ap"), Some("Office AP"));
        // No match (substring): labels untouched.
        let out = process(labels(&[("mac", "AA:BB:CC")]), std::slice::from_ref(&tag)).unwrap();
        assert_eq!(get(&out, "ap"), None);

        // Empty replacement removes the target label, like the general path.
        let mut wipe = tag.clone();
        wipe.replacement = String::new();
        let out = process(labels(&[("mac", "AA:BB"), ("ap", "stale")]), &[wipe]).unwrap();
        assert_eq!(get(&out, "ap"), None);

        // `$` in the replacement falls back to the general path: group 1
        // does not exist on a literal pattern, so it expands to empty and
        // the target label is removed.
        let mut expand = tag.clone();
        expand.replacement = "${1}".to_owned();
        let out = process(
            labels(&[("mac", "AA:BB"), ("ap", "stale")]),
            std::slice::from_ref(&expand),
        )
        .unwrap();
        assert_eq!(get(&out, "ap"), None);

        // Invalid (legacy) target label name: no change.
        let mut bad = tag.clone();
        bad.target_label = "0bad".to_owned();
        bad.name_validation = NameValidationScheme::Legacy;
        let out = process(labels(&[("mac", "AA:BB")]), &[bad]).unwrap();
        assert_labels_eq(out, labels(&[("mac", "AA:BB")]));
    }

    #[test]
    fn keep_drop_literal_prefix_fast_path() {
        let drop_prefix = RelabelConfig {
            source_labels: vec!["__name__".to_owned()],
            regex: AnchoredRegex::new("go_gc_.*").unwrap(),
            ..config(Action::Drop)
        };
        assert!(
            process(
                labels(&[("__name__", "go_gc_duration_seconds")]),
                std::slice::from_ref(&drop_prefix)
            )
            .is_none()
        );
        assert!(
            process(
                labels(&[("__name__", "node_load1")]),
                std::slice::from_ref(&drop_prefix)
            )
            .is_some()
        );
        // Newline after the prefix: `.*` crosses it (Prometheus' `(?s)` mode),
        // so the series is dropped too.
        assert!(process(labels(&[("__name__", "go_gc_x\ny")]), &[drop_prefix]).is_none());
    }

    #[test]
    fn replace_with_capture_group() {
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            regex: AnchoredRegex::new("f(.*)").unwrap(),
            target_label: "d".to_owned(),
            replacement: "ch${1}-ch${1}".to_owned(),
            ..config(Action::Replace)
        };
        let out = process(labels(&[("a", "foo")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "d"), Some("choo-choo"));
        assert_eq!(get(&out, "a"), Some("foo"));
    }

    #[test]
    fn replace_templated_target_label() {
        // The target label name itself is templated from a capture group.
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            regex: AnchoredRegex::new("(.*)").unwrap(),
            target_label: "${1}".to_owned(),
            replacement: "value".to_owned(),
            ..config(Action::Replace)
        };
        let out = process(labels(&[("a", "boo")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "boo"), Some("value"));
    }

    #[test]
    fn replace_no_match_leaves_labels_untouched() {
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            regex: AnchoredRegex::new("o(.*)a").unwrap(),
            target_label: "d".to_owned(),
            replacement: "${1}".to_owned(),
            ..config(Action::Replace)
        };
        let out = process(labels(&[("a", "foo")]), &[cfg]).unwrap();
        assert_labels_eq(out, labels(&[("a", "foo")]));
    }

    #[test]
    fn replace_empty_value_deletes_target() {
        // Replacement expands to empty -> the target label is removed.
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            regex: AnchoredRegex::new("(.*)").unwrap(),
            target_label: "b".to_owned(),
            replacement: "${2}".to_owned(),
            ..config(Action::Replace)
        };
        let out = process(labels(&[("a", "foo"), ("b", "bar")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "b"), None);
        assert_eq!(get(&out, "a"), Some("foo"));
    }

    #[test]
    fn replace_invalid_target_label_no_change() {
        // Expanded target "0foo" is not a valid legacy label name.
        let mut cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            regex: AnchoredRegex::new("(.*)").unwrap(),
            target_label: "0${1}".to_owned(),
            replacement: "x".to_owned(),
            name_validation: NameValidationScheme::Legacy,
            ..config(Action::Replace)
        };
        let out = process(labels(&[("a", "foo")]), std::slice::from_ref(&cfg)).unwrap();
        assert_labels_eq(out, labels(&[("a", "foo")]));
        // Under UTF-8 validation it is valid and gets written.
        cfg.name_validation = NameValidationScheme::Utf8;
        let out = process(labels(&[("a", "foo")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "0foo"), Some("x"));
    }

    #[test]
    fn keep_with_separator() {
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned(), "b".to_owned()],
            separator: ";".to_owned(),
            regex: AnchoredRegex::new("foo;bar").unwrap(),
            ..config(Action::Keep)
        };
        assert!(
            process(
                labels(&[("a", "foo"), ("b", "bar")]),
                std::slice::from_ref(&cfg)
            )
            .is_some()
        );
        assert!(process(labels(&[("a", "foo"), ("b", "baz")]), &[cfg]).is_none());
    }

    #[test]
    fn drop_with_separator() {
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned(), "b".to_owned()],
            separator: ";".to_owned(),
            regex: AnchoredRegex::new("foo;bar").unwrap(),
            ..config(Action::Drop)
        };
        assert!(
            process(
                labels(&[("a", "foo"), ("b", "bar")]),
                std::slice::from_ref(&cfg)
            )
            .is_none()
        );
        assert!(process(labels(&[("a", "foo"), ("b", "baz")]), &[cfg]).is_some());
    }

    #[test]
    fn keepequal() {
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            target_label: "b".to_owned(),
            ..config(Action::KeepEqual)
        };
        assert!(
            process(
                labels(&[("a", "x"), ("b", "x")]),
                std::slice::from_ref(&cfg)
            )
            .is_some()
        );
        assert!(process(labels(&[("a", "x"), ("b", "y")]), &[cfg]).is_none());
    }

    #[test]
    fn dropequal() {
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            target_label: "b".to_owned(),
            ..config(Action::DropEqual)
        };
        assert!(
            process(
                labels(&[("a", "x"), ("b", "x")]),
                std::slice::from_ref(&cfg)
            )
            .is_none()
        );
        assert!(process(labels(&[("a", "x"), ("b", "y")]), &[cfg]).is_some());
    }

    #[test]
    fn hashmod_known_value() {
        // {a="foo"} source [a] modulus 1000.
        //
        // MD5("foo") = acbd18db4cc2f85cedef654fccc4a4d8; bytes [8..16] as a
        // big-endian u64 = 0xedef654fccc4a4d8; that mod 1000 = 696.
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            target_label: "d".to_owned(),
            modulus: 1000,
            ..config(Action::HashMod)
        };
        let out = process(labels(&[("a", "foo")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "d"), Some("696"));
    }

    #[test]
    fn labelmap() {
        let cfg = RelabelConfig {
            regex: AnchoredRegex::new("__meta_(.*)").unwrap(),
            replacement: "flag_${1}".to_owned(),
            ..config(Action::LabelMap)
        };
        let out = process(labels(&[("__meta_foo", "bar")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "flag_foo"), Some("bar"));
        // The original label survives.
        assert_eq!(get(&out, "__meta_foo"), Some("bar"));
    }

    #[test]
    fn labeldrop() {
        let cfg = RelabelConfig {
            regex: AnchoredRegex::new("__.*").unwrap(),
            ..config(Action::LabelDrop)
        };
        let out = process(labels(&[("__internal", "x"), ("keep", "y")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "__internal"), None);
        assert_eq!(get(&out, "keep"), Some("y"));
    }

    #[test]
    fn labelkeep() {
        let cfg = RelabelConfig {
            regex: AnchoredRegex::new("keep.*").unwrap(),
            ..config(Action::LabelKeep)
        };
        let out = process(labels(&[("__internal", "x"), ("keep_me", "y")]), &[cfg]).unwrap();
        assert_eq!(get(&out, "__internal"), None);
        assert_eq!(get(&out, "keep_me"), Some("y"));
    }

    #[test]
    fn lowercase_and_uppercase() {
        let lower = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            target_label: "b".to_owned(),
            ..config(Action::Lowercase)
        };
        let out = process(labels(&[("a", "MixedCase")]), &[lower]).unwrap();
        assert_eq!(get(&out, "b"), Some("mixedcase"));

        let upper = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            target_label: "b".to_owned(),
            ..config(Action::Uppercase)
        };
        let out = process(labels(&[("a", "MixedCase")]), &[upper]).unwrap();
        assert_eq!(get(&out, "b"), Some("MIXEDCASE"));
    }

    #[test]
    fn chained_configs() {
        // First map __address__ into instance, then drop the __ label.
        let map = RelabelConfig {
            source_labels: vec!["__address__".to_owned()],
            regex: AnchoredRegex::new("(.*)").unwrap(),
            target_label: "instance".to_owned(),
            replacement: "${1}".to_owned(),
            ..config(Action::Replace)
        };
        let drop_meta = RelabelConfig {
            regex: AnchoredRegex::new("__.*").unwrap(),
            ..config(Action::LabelDrop)
        };
        let out = process(
            labels(&[("__address__", "host:9090"), ("job", "node")]),
            &[map, drop_meta],
        )
        .unwrap();
        assert_eq!(get(&out, "instance"), Some("host:9090"));
        assert_eq!(get(&out, "__address__"), None);
        assert_eq!(get(&out, "job"), Some("node"));
    }

    #[test]
    fn final_empty_value_labels_removed() {
        // An explicitly empty label is stripped by the final pass.
        let out = process(labels(&[("a", "foo"), ("empty", "")]), &[]).unwrap();
        assert_eq!(get(&out, "empty"), None);
        assert_eq!(get(&out, "a"), Some("foo"));
    }

    #[test]
    fn validate_hashmod_requires_modulus_and_target() {
        let mut cfg = config(Action::HashMod);
        cfg.target_label = "d".to_owned();
        assert!(cfg.validate().is_err());
        cfg.modulus = 1;
        assert!(cfg.validate().is_ok());
        cfg.target_label = String::new();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_replace_requires_target() {
        let cfg = config(Action::Replace);
        assert!(cfg.validate().is_err());
        let cfg = RelabelConfig {
            target_label: "d".to_owned(),
            ..config(Action::Replace)
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validate_labeldrop_labelkeep_accept_only_regex() -> Result<(), String> {
        for action in [Action::LabelDrop, Action::LabelKeep] {
            RelabelConfig {
                regex: AnchoredRegex::new("tmp_.*").map_err(|err| err.to_string())?,
                ..config(action)
            }
            .validate()?;
            let stray_fields = [
                RelabelConfig {
                    source_labels: vec!["a".to_owned()],
                    ..config(action)
                },
                RelabelConfig {
                    target_label: "a".to_owned(),
                    ..config(action)
                },
                RelabelConfig {
                    separator: ",".to_owned(),
                    ..config(action)
                },
                RelabelConfig {
                    modulus: 8,
                    ..config(action)
                },
                RelabelConfig {
                    replacement: "x".to_owned(),
                    ..config(action)
                },
            ];
            for cfg in stray_fields {
                let err = cfg
                    .validate()
                    .expect_err(&format!("{cfg:?} must be rejected"));
                assert!(err.contains("requires only 'regex'"), "{err}");
            }
        }
        Ok(())
    }

    #[test]
    fn validate_keepequal_dropequal_accept_only_source_and_target() -> Result<(), String> {
        for action in [Action::KeepEqual, Action::DropEqual] {
            let base = RelabelConfig {
                source_labels: vec!["a".to_owned()],
                target_label: "b".to_owned(),
                ..config(action)
            };
            base.validate()?;
            let stray_fields = [
                RelabelConfig {
                    regex: AnchoredRegex::new("foo").map_err(|err| err.to_string())?,
                    ..base.clone()
                },
                RelabelConfig {
                    separator: ",".to_owned(),
                    ..base.clone()
                },
                RelabelConfig {
                    modulus: 8,
                    ..base.clone()
                },
                RelabelConfig {
                    replacement: "x".to_owned(),
                    ..base.clone()
                },
            ];
            for cfg in stray_fields {
                let err = cfg
                    .validate()
                    .expect_err(&format!("{cfg:?} must be rejected"));
                assert!(err.contains("requires only 'source_labels'"), "{err}");
            }
        }
        Ok(())
    }

    #[test]
    fn validate_case_actions_reject_replacement() -> Result<(), String> {
        for action in [Action::Lowercase, Action::Uppercase] {
            let base = RelabelConfig {
                source_labels: vec!["a".to_owned()],
                target_label: "b".to_owned(),
                ..config(action)
            };
            base.validate()?;
            let err = RelabelConfig {
                replacement: "x".to_owned(),
                ..base
            }
            .validate()
            .expect_err("replacement must be rejected");
            assert!(err.contains("'replacement' can not be set"), "{err}");
        }
        Ok(())
    }

    #[test]
    fn validate_target_names_follow_the_scheme() {
        use NameValidationScheme::{
            Legacy,
            Utf8,
        };
        let rule = |action: Action, target: &str, scheme: NameValidationScheme| RelabelConfig {
            source_labels: vec!["a".to_owned()],
            target_label: target.to_owned(),
            modulus: if action == Action::HashMod { 4 } else { 0 },
            name_validation: scheme,
            ..config(action)
        };
        // (action, target, valid under legacy). Every non-empty target is
        // valid under UTF-8.
        for (action, target, legacy_ok) in [
            (Action::Replace, "ok_name", true),
            (Action::Replace, "a.b", false),
            (Action::Replace, "0abc", false),
            (Action::Replace, "label_$1", true),
            (Action::Replace, "${1}_x", true),
            (Action::Replace, "x.${1}", false),
            (Action::HashMod, "a.b", false),
            (Action::Lowercase, "a.b", false),
            (Action::Uppercase, "a-b", false),
            (Action::KeepEqual, "a.b", false),
            (Action::DropEqual, "ok", true),
        ] {
            assert_eq!(
                rule(action, target, Legacy).validate().is_ok(),
                legacy_ok,
                "{action:?} {target:?} under legacy"
            );
            rule(action, target, Utf8)
                .validate()
                .unwrap_or_else(|err| panic!("{action:?} {target:?} under utf8: {err}"));
        }
        // labelmap checks its replacement instead.
        for (replacement, legacy_ok) in [("$1", true), ("meta_${1}", true), ("x.$1", false)] {
            let labelmap = |scheme| RelabelConfig {
                replacement: replacement.to_owned(),
                name_validation: scheme,
                ..config(Action::LabelMap)
            };
            assert_eq!(
                labelmap(Legacy).validate().is_ok(),
                legacy_ok,
                "{replacement}"
            );
            labelmap(Utf8)
                .validate()
                .expect("utf8 accepts any template");
        }
    }

    fn run_batch_relabel_cases(
        cases: &[Vec<Label>],
        configs: &[RelabelConfig],
    ) -> Vec<Option<Vec<Label>>> {
        let mut arena = StringArena::default();
        let mut interner = StringInterner::default();
        let all_refs: Vec<Vec<LabelRef>> = cases
            .iter()
            .map(|input| {
                input
                    .iter()
                    .map(|l| LabelRef {
                        name: interner.intern(&mut arena, &l.name),
                        value: interner.intern(&mut arena, &l.value),
                    })
                    .collect()
            })
            .collect();
        let mut relabeler = super::BatchRelabeler::default();
        relabeler.prepare(configs, &arena, &interner);
        all_refs
            .into_iter()
            .map(|mut refs| {
                if !relabeler.process(&mut refs, &mut arena, &mut interner, configs) {
                    return None;
                }
                Some(
                    refs.into_iter()
                        .map(|r| Label::new(arena.get(r.name), arena.get(r.value)))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn process_batch_labels_matches_owned_process_all_actions() {
        let yaml = r#"
- source_labels: [__name__]
  regex: "drop_me.*"
  action: drop
- source_labels: [__name__]
  regex: "keep_.*|http_.*"
  action: keep
- source_labels: [env]
  target_label: env_lower
  action: lowercase
- source_labels: [env]
  target_label: env_upper
  action: uppercase
- source_labels: [instance]
  regex: "([^:]+):.*"
  target_label: host
  replacement: "${1}"
  action: replace
- source_labels: [__name__, le]
  separator: "@"
  target_label: __tmp_bucket
  action: replace
- source_labels: [__name__]
  target_label: shard
  modulus: 16
  action: hashmod
- regex: "__meta_(.+)"
  replacement: "meta_${1}"
  action: labelmap
- regex: "__tmp_.*"
  action: labeldrop
- source_labels: [a]
  target_label: b
  action: keepequal
- source_labels: [x]
  target_label: y
  action: dropequal
- regex: "__name__|instance|env.*|host|shard|meta_.*|a|b|x|y"
  action: labelkeep
"#;
        let configs: Vec<RelabelConfig> = serde_saphyr::from_str(yaml).expect("valid yaml");
        let cases = [
            labels(&[
                ("__name__", "http_requests_total"),
                ("instance", "node-1.example.com:9100"),
                ("env", "Prod"),
                ("le", "0.5"),
                ("__meta_zone", "eu-west-1"),
                ("a", "same"),
                ("b", "same"),
                ("x", "1"),
                ("y", "2"),
            ]),
            labels(&[
                ("__name__", "drop_me_now"),
                ("instance", "node-1:9100"),
                ("a", "same"),
                ("b", "same"),
            ]),
            labels(&[
                ("__name__", "keep_other"),
                ("instance", "no-port"),
                ("env", "DEV"),
                ("a", "same"),
                ("b", "diff"),
            ]),
            labels(&[
                ("__name__", "keep_eq"),
                ("instance", "a:1"),
                ("env", "Staging"),
                ("a", "same"),
                ("b", "same"),
                ("x", "9"),
                ("y", "9"),
            ]),
        ];
        // Include repeated series to exercise symbol-indexed and pair caches.
        let cases_repeated: Vec<Vec<Label>> =
            cases.iter().cloned().chain(cases.iter().cloned()).collect();
        let batch_results = run_batch_relabel_cases(&cases_repeated, &configs);
        for (input, batch) in cases_repeated.into_iter().zip(batch_results) {
            let owned = process(input, &configs);
            match (owned, batch) {
                (None, None) => {}
                (Some(w), Some(g)) => assert_labels_eq(g, w),
                (w, g) => panic!("mismatch: want {w:?}, got {g:?}"),
            }
        }
    }

    #[test]
    fn batch_relabel_pair_cache_evictions_and_alternating_caches_match_owned() {
        let yaml = r#"
- source_labels: [__name__, le]
  separator: "@"
  regex: "hist_b@(?:0\\.5|1)"
  action: drop
- source_labels: [__name__, le]
  separator: "@"
  target_label: bucket_key
  action: replace
- source_labels: [env]
  regex: "(prod|staging|dev|qa|perf|canary|sandbox|edge|local|test)"
  action: keep
- source_labels: [host]
  regex: "([^:]+):.*"
  target_label: short_host
  replacement: "$1"
  action: replace
- source_labels: [drop_short]
  regex: "yes"
  target_label: short_host
  replacement: ""
  action: replace
- regex: "__meta_k8s_(.*)"
  replacement: "k8s_$1"
  action: labelmap
"#;
        let configs: Vec<RelabelConfig> = serde_saphyr::from_str(yaml).expect("valid yaml");
        // Generate >64 distinct (metric, le) pairs, repeated twice in
        // interleaved order so both direct-mapped pair cache hits and slot
        // evictions occur.
        let metrics = ["hist_a", "hist_b", "hist_c", "hist_d", "hist_e"];
        let buckets = [
            "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "+Inf",
            "20", "30", "60",
        ];
        let envs = ["prod", "staging", "dev", "unknown", "local", "test"];
        let hosts = ["node-1:9100", "node-2:9100", "bare-host"];
        let mut cases = Vec::new();
        for pass in 0..2 {
            for (mi, metric) in metrics.iter().enumerate() {
                for (bi, le) in buckets.iter().enumerate() {
                    let idx = mi * buckets.len() + bi + pass;
                    cases.push(labels(&[
                        ("__name__", metric),
                        ("le", le),
                        ("env", envs[idx % envs.len()]),
                        ("host", hosts[idx % hosts.len()]),
                        (
                            "drop_short",
                            if idx.is_multiple_of(7) { "yes" } else { "no" },
                        ),
                        ("__meta_k8s_pod", "pod-1"),
                        ("__meta_k8s_ns", "default"),
                    ]));
                }
            }
        }
        let batch_results = run_batch_relabel_cases(&cases, &configs);
        for (input, batch) in cases.into_iter().zip(batch_results) {
            let owned = process(input, &configs);
            match (owned, batch) {
                (None, None) => {}
                (Some(w), Some(g)) => assert_labels_eq(g, w),
                (w, g) => panic!("mismatch: want {w:?}, got {g:?}"),
            }
        }
    }

    #[test]
    fn literal_alternation_large_binary_search_matches_regex() {
        let pattern = "m01|m02|m03|m04|m05|m06|m07|m08|m09|m10|m11|m12|m05|alpha|beta|gamma|delta";
        let re = AnchoredRegex::new(pattern).expect("valid pattern");
        assert!(matches!(re.kind, super::PatternKind::LiteralAlternation(_)));
        for candidate in [
            "m01", "m05", "m12", "alpha", "delta", "m00", "m13", "alph", "delta2", "",
        ] {
            assert_eq!(
                re.matches(candidate),
                re.regex.is_match(candidate),
                "candidate={candidate}"
            );
        }
    }

    #[test]
    fn batch_relabel_dead_rule_elision_and_pos_hints_match_owned() {
        // Dead no-op rules (absent source labels on drop/replace, invalid
        // target) mixed with live rules where source label positions shift
        // across series.
        let yaml = r#"
- source_labels: [never_present]
  regex: "foo.*"
  action: drop
- source_labels: [never_present]
  regex: ".+"
  target_label: ignored_out
  replacement: "x"
  action: replace
- source_labels: [env]
  regex: "prod"
  target_label: "1invalid"
  replacement: "x"
  action: replace
- source_labels: [env]
  regex: "prod"
  target_label: tier
  replacement: "p1"
  action: replace
"#;
        let configs: Vec<RelabelConfig> = serde_saphyr::from_str(yaml).expect("valid yaml");
        let cases = vec![
            labels(&[("__name__", "m1"), ("env", "prod"), ("a", "1")]),
            labels(&[("__name__", "m2"), ("a", "1"), ("b", "2"), ("env", "prod")]),
            labels(&[("__name__", "m3"), ("env", "dev")]),
            labels(&[("__name__", "m4"), ("z", "9"), ("env", "prod")]),
        ];
        let batch_results = run_batch_relabel_cases(&cases, &configs);
        for (input, batch) in cases.iter().cloned().zip(batch_results) {
            let owned = process(input, &configs);
            match (owned, batch) {
                (None, None) => {}
                (Some(w), Some(g)) => assert_labels_eq(g, w),
                (w, g) => panic!("mismatch: want {w:?}, got {g:?}"),
            }
        }

        // Absent source on `keep` with non-empty regex drops the entire batch.
        let drop_all_cfg: Vec<RelabelConfig> = serde_saphyr::from_str(
            r#"
- source_labels: [never_present]
  regex: ".+"
  action: keep
"#,
        )
        .expect("valid yaml");
        let drop_results = run_batch_relabel_cases(&cases, &drop_all_cfg);
        assert!(drop_results.iter().all(Option::is_none));
    }

    #[test]
    fn labelmap_skips_empty_source_labels_and_preserves_existing_target() {
        for yaml in [
            // Fast-path `$1` replacement.
            r#"
- action: labelmap
  regex: "src_(.*)"
  replacement: "$1"
"#,
            // General non-`$1` replacement.
            r#"
- action: labelmap
  regex: "src_(.*)"
  replacement: "mapped_$1"
"#,
        ] {
            let configs: Vec<RelabelConfig> = serde_saphyr::from_str(yaml).expect("valid yaml");
            let target_name = if yaml.contains("mapped_") {
                "mapped_env"
            } else {
                "env"
            };
            let input = labels(&[
                ("__name__", "m"),
                ("src_env", ""),
                (target_name, "prod"),
                ("src_keep", "yes"),
            ]);
            let owned = process(input.clone(), &configs).expect("series kept");
            let batch = run_batch_relabel_cases(std::slice::from_ref(&input), &configs)
                .into_iter()
                .next()
                .flatten()
                .expect("batch series kept");
            assert_labels_eq(batch, owned.clone());
            assert_eq!(
                owned
                    .iter()
                    .find(|l| l.name == target_name)
                    .map(|l| l.value.as_str()),
                Some("prod"),
                "empty source label must not delete existing {target_name}"
            );
        }
    }

    #[test]
    fn action_deserialization_is_case_insensitive_and_labelmap_order_is_lexicographical() {
        let yaml = r#"
- action: Drop
  source_labels: [__name__]
  regex: "drop_me"
- action: LABELMAP
  regex: "(?:a|b)_(.*)"
  replacement: "$1"
"#;
        let configs: Vec<RelabelConfig> = serde_saphyr::from_str(yaml).expect("valid yaml");
        assert_eq!(configs[0].action, Action::Drop);
        assert_eq!(configs[1].action, Action::LabelMap);

        // `b_env` is lexicographically greater than `a_env`, so `from_b` must
        // win regardless of label order in the input.
        for input in [
            labels(&[("__name__", "m"), ("b_env", "from_b"), ("a_env", "from_a")]),
            labels(&[("__name__", "m"), ("a_env", "from_a"), ("b_env", "from_b")]),
        ] {
            let owned = process(input.clone(), &configs).expect("kept");
            let batch = run_batch_relabel_cases(std::slice::from_ref(&input), &configs)
                .into_iter()
                .next()
                .flatten()
                .expect("batch kept");
            assert_labels_eq(batch, owned.clone());
            assert_eq!(
                owned
                    .iter()
                    .find(|l| l.name == "env")
                    .map(|l| l.value.as_str()),
                Some("from_b")
            );
        }
    }

    #[test]
    fn anchored_regex_rejects_unbalanced_parentheses() {
        for bad in ["foo)|(bar", "foo)|(", "a)(b", ")foo("] {
            assert!(
                AnchoredRegex::new(bad).is_err(),
                "unbalanced pattern {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn regex_perl_classes_are_ascii_only_like_go() {
        let digits = AnchoredRegex::new(r"\d+").unwrap();
        assert!(digits.matches("123"));
        assert!(!digits.matches("١٢٣"), "Go's \\d is ASCII-only");
        let word = AnchoredRegex::new(r"\w+").unwrap();
        assert!(word.matches("hello_42"));
        assert!(!word.matches("héllo"), "Go's \\w is ASCII-only");
        let space = AnchoredRegex::new(r"a\sb").unwrap();
        assert!(space.matches("a b"));
        assert!(!space.matches("a\u{a0}b"), "Go's \\s is ASCII-only");
        let not_digit = AnchoredRegex::new(r"\D").unwrap();
        assert!(not_digit.matches("١"));
        let in_class = AnchoredRegex::new(r"[\d.]+").unwrap();
        assert!(in_class.matches("1.2"));
        assert!(!in_class.matches("١"));
        let negated_in_class = AnchoredRegex::new(r"[\Dx]+").unwrap();
        assert!(negated_in_class.matches("ab"));
        assert!(!negated_in_class.matches("1"));
        let boundary = AnchoredRegex::new(r".*\bfoo\b.*").unwrap();
        assert!(boundary.matches("a foo b"));
        assert!(boundary.matches("éfoo"), "é is not a word char in Go's \\b");
    }

    #[test]
    fn regex_escapes_and_flags_follow_go() {
        for (pattern, value, matches) in [
            (r"\<a\>", "<a>", true),
            (r"\<a\>", "a", false),
            (r"[\<\>]+", "<>", true),
            (r"\101\0602", "A02", true),
            (r"[\101-\103]+", "ABC", true),
            (r"a\0", "a\0", true),
            (r"\_\-\/", "_-/", true),
            (r"(?i-s:A)(?P<n>b)(?<m>c)", "abc", true),
            (r"\(?x", "(x", true),
            (r"[(?x]+", "(?x", true),
        ] {
            let regex = AnchoredRegex::new(pattern).expect(pattern);
            assert_eq!(regex.matches(value), matches, "{pattern} on {value:?}");
        }
        for pattern in [
            r"\1",
            r"\8",
            r"\u0041",
            r"[\u0041]",
            r"\X",
            "(?x)a b",
            "(?u)a",
            "(?iR)a",
        ] {
            assert!(AnchoredRegex::new(pattern).is_err(), "{pattern}");
        }
    }

    #[test]
    fn regex_accepts_go_only_syntax() {
        let quoted = AnchoredRegex::new(r"\Qa.b\E").unwrap();
        assert!(quoted.matches("a.b"));
        assert!(!quoted.matches("axb"));
        let unterminated = AnchoredRegex::new(r"x\Q(y").unwrap();
        assert!(unterminated.matches("x(y"));
        let bracket = AnchoredRegex::new(r"[[]+").unwrap();
        assert!(bracket.matches("[["));
        let amp = AnchoredRegex::new(r"[a&&b]+").unwrap();
        assert!(amp.matches("a&b"));
        let posix = AnchoredRegex::new(r"[[:digit:]x]+").unwrap();
        assert!(posix.matches("1x2"));
        let leading_bracket = AnchoredRegex::new(r"[]a]+").unwrap();
        assert!(leading_bracket.matches("]a"));
        let hyphen = AnchoredRegex::new(r"[\s-z]+").unwrap();
        assert!(hyphen.matches(" -z"));
        assert!(
            !hyphen.matches("5"),
            "`-` after a class escape is literal in Go"
        );
        let word_hyphen = AnchoredRegex::new(r"[\w-z]+").unwrap();
        assert!(word_hyphen.matches("a-z"));
        assert!(!word_hyphen.matches("`"));
        let escaped_backslash = AnchoredRegex::new(r"\\d").unwrap();
        assert!(escaped_backslash.matches(r"\d"));
    }

    #[test]
    fn regex_accepts_large_generated_allowlists() {
        let names: Vec<String> = (0..10_000)
            .map(|i| format!("metric_name_{i}_total"))
            .collect();
        let pattern = format!("({})", names.join("|"));
        let regex = AnchoredRegex::new(&pattern).expect("large allowlist must compile");
        assert!(regex.matches("metric_name_9999_total"));
    }

    #[test]
    fn case_mapping_is_rune_by_rune_like_go() {
        assert_eq!(super::go_to_lower("FOO_Bar"), "foo_bar");
        assert_eq!(super::go_to_lower("İ"), "i");
        assert_eq!(
            super::go_to_lower("ΟΔΟΣ"),
            "οδοσ",
            "no final-sigma rule in Go"
        );
        assert_eq!(
            super::go_to_upper("straße"),
            "STRAßE",
            "ß has no simple uppercase"
        );
        assert_eq!(super::go_to_upper("ﬁx"), "ﬁX");
        assert_eq!(super::go_to_upper("éa"), "ÉA");
        assert_eq!(super::go_to_upper("ᾀᾳῳ"), "ᾈᾼῼ");
        assert_eq!(
            super::go_to_upper("ᾈ"),
            "ᾈ",
            "titlecase forms have no uppercase"
        );
    }

    #[test]
    fn regex_braces_that_are_not_repetitions_are_literals_like_go() {
        for pattern in [
            "/api/{id}",
            "/users/{id}/posts",
            "x{",
            "{",
            "a{}",
            "a{,3}",
            "a{1,2",
            "a{01}",
            "a{1,02}",
            "a{x}",
            "}{",
        ] {
            let regex = AnchoredRegex::new(pattern)
                .unwrap_or_else(|err| panic!("{pattern:?} must compile like in Go: {err}"));
            assert!(regex.matches(pattern), "{pattern:?} must match itself");
        }
        let id = AnchoredRegex::new("/api/{id}").expect("valid");
        assert!(!id.matches("/api/id"));

        // Well-formed repetitions keep their meaning.
        let exact = AnchoredRegex::new("a{2}").expect("valid");
        assert!(exact.matches("aa") && !exact.matches("a{2}"));
        let open = AnchoredRegex::new("a{2,}b").expect("valid");
        assert!(open.matches("aaab") && !open.matches("ab"));
        let bounded = AnchoredRegex::new("(a{1,2}?)(a*)").expect("valid");
        assert!(bounded.matches("aaa"));
        assert!(AnchoredRegex::new("a{1000}").is_ok());
        assert!(AnchoredRegex::new("a{0,1000}").is_ok());

        // Go caps repetition counts at 1000 and rejects inverted bounds.
        for pattern in ["a{1001}", "a{2,1001}", "a{1001,}", "a{3,2}", "a{100000000}"] {
            assert!(
                AnchoredRegex::new(pattern).is_err(),
                "{pattern:?} must be rejected like in Go"
            );
        }

        // Braces of escapes are not repetitions.
        let greek = AnchoredRegex::new(r"\p{Greek}+\x{41}\pL").expect("valid");
        assert!(greek.matches("αβAb"));
        let class = AnchoredRegex::new(r"[\p{Greek}{]+").expect("valid");
        assert!(class.matches("α{"));
    }

    #[test]
    fn regex_class_dashes_follow_go() {
        // `[+--]` is the range `+`..`-` (`+`, `,`, `-`), not a class
        // difference.
        let plus_dash = AnchoredRegex::new("[+--]+").expect("valid");
        assert!(plus_dash.matches("+,-"));
        assert!(!plus_dash.matches("a"));
        // `[a-c--b]` is `a-c` plus the range `-`..`b`.
        let ranges = AnchoredRegex::new("[a-c--b]").expect("valid");
        for value in ["a", "c", "-", "0", "B", "b"] {
            assert!(ranges.matches(value), "{value:?}");
        }
        assert!(!ranges.matches("d"));
        // `[--/]` is the range `-`..`/`.
        let dash_lo = AnchoredRegex::new("[--/]").expect("valid");
        assert!(dash_lo.matches(".") && !dash_lo.matches("a"));
        // A `-` after a class escape, at the end or after a range is a
        // literal.
        let after_escape = AnchoredRegex::new(r"[\d-z]").expect("valid");
        for value in ["5", "-", "z"] {
            assert!(after_escape.matches(value), "{value:?}");
        }
        assert!(!after_escape.matches("y"));
        let trailing = AnchoredRegex::new("[a-]").expect("valid");
        assert!(trailing.matches("-") && !trailing.matches("b"));
        let after_range = AnchoredRegex::new("[a-c-e]").expect("valid");
        for value in ["b", "-", "e"] {
            assert!(after_range.matches(value), "{value:?}");
        }
        assert!(!after_range.matches("d"));
        // `]` first is a literal and can start a range.
        let bracket = AnchoredRegex::new("[]-a]").expect("valid");
        assert!(bracket.matches("_") && !bracket.matches("b"));
        // An escaped range end.
        let escaped_hi = AnchoredRegex::new(r"[!-\-]").expect("valid");
        assert!(escaped_hi.matches(",") && !escaped_hi.matches("."));
        assert!(AnchoredRegex::new("[z-a]").is_err());
    }

    /// Expand `replacement` for `value` through both relabeling paths.
    fn expand_both(regex: &str, replacement: &str, value: &str) -> Option<String> {
        let cfg = RelabelConfig {
            source_labels: vec!["src".to_owned()],
            regex: AnchoredRegex::new(regex).expect("valid regex"),
            target_label: "dst".to_owned(),
            replacement: replacement.to_owned(),
            ..config(Action::Replace)
        };
        let configs = std::slice::from_ref(&cfg);
        let owned = process(labels(&[("src", value)]), configs).expect("kept");
        let owned = get(&owned, "dst").map(str::to_owned);

        let mut arena = StringArena::default();
        let mut interner = StringInterner::default();
        let mut refs = vec![LabelRef {
            name: interner.intern(&mut arena, "src"),
            value: interner.intern(&mut arena, value),
        }];
        let mut relabeler = super::BatchRelabeler::default();
        relabeler.prepare(configs, &arena, &interner);
        assert!(relabeler.process(&mut refs, &mut arena, &mut interner, configs));
        let batch = refs
            .iter()
            .find(|r| arena.get(r.name) == "dst")
            .map(|r| arena.get(r.value).to_owned());
        assert_eq!(owned, batch, "paths disagree on {replacement:?}");
        owned
    }

    #[test]
    fn replacement_expands_like_go() {
        // Expectations checked against Go's `regexp.Regexp.ExpandString`.
        let cases: &[(&str, Option<&str>)] = &[
            ("x${01}y", Some("xy")),
            ("$1µs", None),
            ("$1é", None),
            ("$1_x", None),
            ("${1}_x", Some("v_x")),
            ("${1}µs", Some("vµs")),
            ("a${}b", Some("a${}b")),
            ("${1 }", Some("${1 }")),
            ("${+1}", Some("${+1}")),
            ("${1", Some("${1")),
            ("a$", Some("a$")),
            ("$-$1", Some("$-v")),
            ("$$1", Some("$1")),
            ("$$$1", Some("$v")),
            ("$1$2", Some("v")),
            ("$0:$1", Some("v:v")),
            ("$100000000", None),
            ("pre_$1", Some("pre_v")),
        ];
        for &(replacement, want) in cases {
            assert_eq!(
                expand_both("(.*)", replacement, "v").as_deref(),
                want,
                "replacement {replacement:?}"
            );
        }
        assert_eq!(
            expand_both("(?P<word>.*)", "${word}x$word", "v").as_deref(),
            Some("vxv")
        );
    }

    #[test]
    fn templated_target_label_and_labelmap_expand_like_go() {
        let cfg = RelabelConfig {
            source_labels: vec!["src".to_owned()],
            target_label: "t_${1}_$1µs".to_owned(),
            replacement: "${1}".to_owned(),
            ..config(Action::Replace)
        };
        let out = process(labels(&[("src", "v")]), &[cfg]).expect("kept");
        assert_eq!(get(&out, "t_v_"), Some("v"));

        let map = RelabelConfig {
            regex: AnchoredRegex::new("foo_(.+)").expect("valid"),
            replacement: "${1}_${01}$$".to_owned(),
            ..config(Action::LabelMap)
        };
        let out = process(labels(&[("foo_a", "x")]), &[map]).expect("kept");
        assert_eq!(get(&out, "a_$"), Some("x"));
    }

    fn parse_rules(yaml: &str) -> Result<Vec<RelabelConfig>, String> {
        serde_saphyr::from_str(yaml).map_err(|err| err.to_string())
    }

    #[test]
    fn yaml_null_fields_are_zero_values_like_prometheus() {
        let rules = parse_rules(
            "- source_labels:\n  separator:\n  target_label:\n  regex:\n  modulus:\n  \
             replacement:\n  action: keep\n",
        )
        .expect("nulls parse");
        let rule = &rules[0];
        assert_eq!(rule.source_labels, Vec::<String>::new());
        assert_eq!(rule.separator, "");
        assert_eq!(rule.target_label, "");
        assert_eq!(rule.regex.source, "", "null regex is the empty regex");
        assert!(rule.regex.matches("") && !rule.regex.matches("x"));
        assert_eq!(rule.modulus, 0);
        assert_eq!(rule.replacement, "");

        // Omitted keys keep the defaults.
        let rules = parse_rules("- target_label: t\n").expect("parses");
        assert_eq!(rules[0].separator, ";");
        assert_eq!(rules[0].replacement, "$1");
        assert_eq!(rules[0].regex.source, "(.*)");

        let err = parse_rules("- target_label: t\n  action:\n").expect_err("null action");
        assert!(err.contains("relabel action cannot be empty"), "{err}");
    }

    #[test]
    fn keepequal_rejects_any_explicit_regex() {
        for action in ["keepequal", "dropequal"] {
            let base = format!("- source_labels: [a]\n  target_label: b\n  action: {action}\n");
            parse_rules(&base).expect("parses")[0]
                .validate()
                .expect("omitted regex is the default");
            for regex in ["\"(.*)\"", "\"\"", ""] {
                let rules = parse_rules(&format!("{base}  regex: {regex}\n")).expect("parses");
                let err = rules[0]
                    .validate()
                    .expect_err(&format!("{action} with regex: {regex} must be rejected"));
                assert!(err.contains("requires only 'source_labels'"), "{err}");
            }
        }
    }

    #[test]
    fn labeldrop_rejects_explicit_empty_source_labels() {
        for action in ["labeldrop", "labelkeep"] {
            let err = parse_rules(&format!(
                "- source_labels: []\n  regex: tmp_.*\n  action: {action}\n"
            ))
            .expect_err("explicit empty source_labels");
            assert!(
                err.contains(&format!(
                    "{action} action requires only 'regex', and no other fields"
                )),
                "{err}"
            );
            // A null is Go's nil slice, which is fine.
            let rules = parse_rules(&format!(
                "- source_labels:\n  regex: tmp_.*\n  action: {action}\n"
            ))
            .expect("null source_labels");
            rules[0].validate().expect("valid");
        }
        // Other actions may list no source labels.
        parse_rules("- source_labels: []\n  target_label: t\n").expect("replace");
    }

    #[test]
    fn translate_class_handles_literal_colon_bracket_sequences() {
        // `[[:a]b]` is class `[`, `:`, `a` followed by literal `b]`.
        let re = AnchoredRegex::new("[[:a]b]").expect("valid Go RE2");
        assert!(re.matches("[b]"));
        assert!(re.matches(":b]"));
        assert!(re.matches("ab]"));
        assert!(!re.matches("a"));
        assert!(!re.matches("b"));

        // `[[:]` is class `[`, `:`.
        let re = AnchoredRegex::new("[[:]").expect("valid Go RE2");
        assert!(re.matches("["));
        assert!(re.matches(":"));
        assert!(!re.matches("a"));

        // `[a[:b]` is class `a`, `[`, `:`, `b`.
        let re = AnchoredRegex::new("[a[:b]").expect("valid Go RE2");
        assert!(re.matches("["));
        assert!(re.matches(":"));
        assert!(re.matches("b"));

        // `[[:]]` is class `[`, `:` followed by literal `]`.
        let re = AnchoredRegex::new("[[:]]").expect("valid Go RE2");
        assert!(re.matches("[]"));
        assert!(re.matches(":]"));
        assert!(!re.matches("["));

        // Real POSIX classes still work, and invalid range endpoints fail.
        let re = AnchoredRegex::new("[[:digit:]]").expect("valid POSIX class");
        assert!(re.matches("7"));
        assert!(!re.matches("a"));
        assert!(AnchoredRegex::new("[A-[:digit:]]").is_err());
    }
}
