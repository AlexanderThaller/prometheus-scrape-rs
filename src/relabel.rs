//! Prometheus relabeling (`relabel_configs` / `metric_relabel_configs`).
//!
//! Semantics follow `model/relabel/relabel.go` from the Prometheus repository.

use compact_str::{
    CompactString,
    ToCompactString as _,
};
use md5::{
    Digest,
    Md5,
};
use serde::Deserialize;

use crate::model::Label;

/// A single relabeling rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RelabelConfig {
    pub source_labels: Vec<String>,
    pub separator: String,
    pub target_label: String,
    pub regex: AnchoredRegex,
    pub modulus: u64,
    pub replacement: String,
    pub action: Action,
}

impl Default for RelabelConfig {
    fn default() -> Self {
        Self {
            source_labels: Vec::new(),
            separator: ";".to_owned(),
            target_label: String::new(),
            regex: AnchoredRegex::default(),
            modulus: 0,
            replacement: "$1".to_owned(),
            action: Action::Replace,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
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

/// A regex that is fully anchored (`^(?:...)$`) like Prometheus relabel
/// regexes.
#[derive(Debug, Clone)]
pub struct AnchoredRegex {
    /// The original pattern as written in the config.
    pub source: String,
    pub regex: regex::Regex,
    kind: PatternKind,
}

/// Structural classification of a pattern, decided once at construction.
/// Operator configs are dominated by literal, prefix, alternation, and simple
/// capture patterns; matching those with plain string operations skips the
/// regex engine and per-call capture allocations on the per-sample hot path.
#[derive(Debug, Clone)]
enum PatternKind {
    /// No metacharacters: an anchored match is string equality.
    Literal,
    /// `.*` or `(.*)`: matches any string without `\n` (group 1 is the whole
    /// string when `captures` is true).
    Any { captures: bool },
    /// `.+` or `(.+)`: matches any non-empty string without `\n`.
    NonEmpty { captures: bool },
    /// A literal followed by `.*`: an anchored match is `starts_with`,
    /// provided the remainder has no newline (`.` does not match `\n`).
    LiteralPrefix(String),
    /// A literal followed by `(.*)`: like `LiteralPrefix`, with group 1
    /// capturing the suffix.
    PrefixCapture(String),
    /// `([^d]+)d.*` for an ASCII byte `d`: matches when `d` occurs at index
    /// `> 0` and the suffix after `d` has no `\n`; group 1 is the prefix
    /// before the first `d`. Covers the ubiquitous `([^:]+):.*` rule.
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
    let bytes = pattern.as_bytes();
    if bytes.len() == 10
        && bytes.starts_with(b"([^")
        && &bytes[4..7] == b"]+)"
        && &bytes[8..10] == b".*"
        && bytes[3] == bytes[7]
    {
        let delim = bytes[3];
        if delim.is_ascii()
            && delim != b'\n'
            && delim != b'-'
            && !REGEX_META.contains(&(delim as char))
        {
            return PatternKind::DelimCapture(delim);
        }
    }
    let alt_body = pattern
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(pattern);
    if alt_body.contains('|') {
        let branches: Vec<String> = alt_body.split('|').map(str::to_owned).collect();
        if branches.len() >= 2 && branches.iter().all(|b| !b.contains(REGEX_META)) {
            return PatternKind::LiteralAlternation(branches);
        }
    }
    PatternKind::General
}

#[inline]
fn has_newline(s: &str) -> bool {
    memchr::memchr(b'\n', s.as_bytes()).is_some()
}

impl AnchoredRegex {
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            source: pattern.to_owned(),
            regex: regex::Regex::new(&format!("^(?:{pattern})$"))?,
            kind: classify(pattern),
        })
    }

    /// Whether the anchored pattern matches all of `value`.
    #[must_use]
    #[inline]
    pub fn matches(&self, value: &str) -> bool {
        match &self.kind {
            PatternKind::Literal => value == self.source,
            PatternKind::Any { .. } => !has_newline(value),
            PatternKind::NonEmpty { .. } => !value.is_empty() && !has_newline(value),
            PatternKind::LiteralPrefix(prefix) | PatternKind::PrefixCapture(prefix) => {
                // `.*` does not cross newlines, and `$` only matches at the
                // very end, so a newline anywhere in the remainder means the
                // anchored regex would not match.
                value
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| !has_newline(rest))
            }
            PatternKind::DelimCapture(delim) => {
                let bytes = value.as_bytes();
                memchr::memchr(*delim, bytes).is_some_and(|pos| {
                    pos > 0 && memchr::memchr(b'\n', &bytes[pos + 1..]).is_none()
                })
            }
            PatternKind::LiteralAlternation(branches) => {
                branches.iter().any(|branch| branch == value)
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
        Ok(())
    }
}

impl Default for AnchoredRegex {
    fn default() -> Self {
        #[expect(clippy::unwrap_used, reason = "static pattern is known valid")]
        Self::new("(.*)").unwrap()
    }
}

impl<'de> Deserialize<'de> for AnchoredRegex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let pattern = String::deserialize(deserializer)?;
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
    #[inline]
    fn set(&mut self, name: &str, value: impl Into<CompactString>) {
        let value = value.into();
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
                joined.to_lowercase()
            };
            set.set(&config.target_label, lowered);
        }
        Action::Uppercase => {
            let uppered = {
                let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
                joined.to_uppercase()
            };
            set.set(&config.target_label, uppered);
        }
    }
    true
}

fn apply_labelmap(set: &mut LabelSet, config: &RelabelConfig) {
    // Collect first: we mutate `set` while iterating over matches.
    let mut updates: Vec<(CompactString, CompactString)> = Vec::new();
    if let PatternKind::PrefixCapture(prefix) = &config.regex.kind
        && let Some(repl_prefix) = config
            .replacement
            .strip_suffix("$1")
            .or_else(|| config.replacement.strip_suffix("${1}"))
        && !repl_prefix.contains('$')
    {
        for label in &set.labels {
            if let Some(rest) = label.name.strip_prefix(prefix.as_str())
                && !has_newline(rest)
            {
                let mut name = CompactString::with_capacity(repl_prefix.len() + rest.len());
                name.push_str(repl_prefix);
                name.push_str(rest);
                updates.push((name, label.value.clone()));
            }
        }
    } else {
        let re = &config.regex.regex;
        let mut name = String::new();
        for label in &set.labels {
            if let Some(caps) = re.captures(&label.name) {
                name.clear();
                caps.expand(&config.replacement, &mut name);
                updates.push((CompactString::from(name.as_str()), label.value.clone()));
            }
        }
    }
    for (name, value) in updates {
        set.set(&name, value);
    }
}

enum FastReplace {
    Matched(CompactString),
    NoMatch,
    Fallback,
}

/// Try evaluating a `replace` rule without invoking the regex engine.
fn try_replace_fast_path(
    set: &LabelSet,
    config: &RelabelConfig,
    val_buf: &mut CompactString,
    repl_is_g1: bool,
    repl_plain: bool,
) -> FastReplace {
    match &config.regex.kind {
        PatternKind::Any { captures } if *captures || repl_plain => {
            let joined = set.join(&config.source_labels, &config.separator, val_buf);
            if has_newline(joined) {
                FastReplace::NoMatch
            } else if repl_is_g1 {
                FastReplace::Matched(CompactString::from(joined))
            } else {
                FastReplace::Matched(CompactString::from(config.replacement.as_str()))
            }
        }
        PatternKind::NonEmpty { captures } if *captures || repl_plain => {
            let joined = set.join(&config.source_labels, &config.separator, val_buf);
            if joined.is_empty() || has_newline(joined) {
                FastReplace::NoMatch
            } else if repl_is_g1 {
                FastReplace::Matched(CompactString::from(joined))
            } else {
                FastReplace::Matched(CompactString::from(config.replacement.as_str()))
            }
        }
        PatternKind::Literal if repl_plain => {
            let joined = set.join(&config.source_labels, &config.separator, val_buf);
            if joined == config.regex.source {
                FastReplace::Matched(CompactString::from(config.replacement.as_str()))
            } else {
                FastReplace::NoMatch
            }
        }
        PatternKind::LiteralPrefix(_) | PatternKind::LiteralAlternation(_) if repl_plain => {
            let joined = set.join(&config.source_labels, &config.separator, val_buf);
            if config.regex.matches(joined) {
                FastReplace::Matched(CompactString::from(config.replacement.as_str()))
            } else {
                FastReplace::NoMatch
            }
        }
        PatternKind::PrefixCapture(prefix) => {
            let joined = set.join(&config.source_labels, &config.separator, val_buf);
            match joined
                .strip_prefix(prefix.as_str())
                .filter(|rest| !has_newline(rest))
            {
                Some(rest) if repl_is_g1 => FastReplace::Matched(CompactString::from(rest)),
                Some(_) => FastReplace::Matched(CompactString::from(config.replacement.as_str())),
                None => FastReplace::NoMatch,
            }
        }
        PatternKind::DelimCapture(delim) => {
            let joined = set.join(&config.source_labels, &config.separator, val_buf);
            let bytes = joined.as_bytes();
            let matched = memchr::memchr(*delim, bytes)
                .filter(|&pos| pos > 0 && memchr::memchr(b'\n', &bytes[pos + 1..]).is_none());
            match matched {
                Some(pos) if repl_is_g1 => {
                    FastReplace::Matched(CompactString::from(&joined[..pos]))
                }
                Some(_) => FastReplace::Matched(CompactString::from(config.replacement.as_str())),
                None => FastReplace::NoMatch,
            }
        }
        _ => FastReplace::Fallback,
    }
}

/// The `replace` action, split out of [`apply`] for readability.
fn apply_replace(set: &mut LabelSet, config: &RelabelConfig, scratch: &mut Scratch) {
    let target_plain = !config.target_label.contains('$');
    let repl_is_g1 = config.replacement == "$1" || config.replacement == "${1}";
    let repl_plain = !repl_is_g1 && !config.replacement.contains('$');

    if target_plain && (repl_is_g1 || repl_plain) {
        match try_replace_fast_path(set, config, &mut scratch.val, repl_is_g1, repl_plain) {
            FastReplace::NoMatch => return,
            FastReplace::Matched(value) => {
                if !is_valid_label_name(&config.target_label) {
                    return;
                }
                if value.is_empty() {
                    set.remove(&config.target_label);
                } else {
                    set.set(&config.target_label, value);
                }
                return;
            }
            FastReplace::Fallback => {}
        }
    }

    // General path: run the regex engine, reusing scratch buffers.
    let expanded = {
        let joined = set.join(&config.source_labels, &config.separator, &mut scratch.val);
        let Some(caps) = config.regex.regex.captures(joined) else {
            return;
        };
        if !target_plain {
            scratch.target.clear();
            caps.expand(&config.target_label, &mut scratch.target);
        }
        let target_name = if target_plain {
            config.target_label.as_str()
        } else {
            scratch.target.as_str()
        };
        if !is_valid_label_name(target_name) {
            return;
        }
        scratch.replacement.clear();
        caps.expand(&config.replacement, &mut scratch.replacement);
        CompactString::from(scratch.replacement.as_str())
    };
    let target_name = if target_plain {
        config.target_label.as_str()
    } else {
        scratch.target.as_str()
    };
    if expanded.is_empty() {
        set.remove(target_name);
    } else {
        set.set(target_name, expanded);
    }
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

/// Whether `name` matches Prometheus' valid label name syntax
/// `[a-zA-Z_][a-zA-Z0-9_]*`.
#[inline]
fn is_valid_label_name(name: &str) -> bool {
    crate::parser::is_valid_name(name, false)
}

#[cfg(test)]
mod tests {
    use super::{
        Action,
        AnchoredRegex,
        RelabelConfig,
        process,
    };
    use crate::model::Label;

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

        // newline in value: default anchored regex does not match -> unchanged
        let out = process(labels(&[("a", "v\n1")]), std::slice::from_ref(&copy)).expect("kept");
        assert_eq!(get(&out, "copy"), None);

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

        // Invalid target label name: no change.
        let mut bad = tag.clone();
        bad.target_label = "0bad".to_owned();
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
        // Newline after the prefix: the anchored regex would not match, so
        // the series must be kept.
        assert!(process(labels(&[("__name__", "go_gc_x\ny")]), &[drop_prefix]).is_some());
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
        // Expanded target "0abc" is not a valid label name.
        let cfg = RelabelConfig {
            source_labels: vec!["a".to_owned()],
            regex: AnchoredRegex::new("(.*)").unwrap(),
            target_label: "0${1}".to_owned(),
            replacement: "x".to_owned(),
            ..config(Action::Replace)
        };
        let out = process(labels(&[("a", "foo")]), &[cfg]).unwrap();
        assert_labels_eq(out, labels(&[("a", "foo")]));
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
        // big-endian u64 = 0xedef654fccc4a4d8; that mod 1000 = 696. (The
        // "976" figure floated in the task brief does not match this exact
        // input/modulus; 696 is what the documented algorithm produces and is
        // verified above by hand.)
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
}
