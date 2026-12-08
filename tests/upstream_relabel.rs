//! Upstream Prometheus' relabeling table test (`TestRelabel` in
//! `model/relabel/relabel_test.go`, commit `62fa922`), run against both
//! relabeling paths: the owned [`relabel::process`] and the arena-backed
//! [`BatchRelabeler`] used on the scrape hot path.
//!
//! The cases below are a mechanical translation of the upstream table and,
//! like the rest of `tests/upstream/`, are Apache-2.0 licensed: see
//! `tests/upstream/LICENSE` and `tests/upstream/NOTICE`. Each case records the
//! upstream line it came from. Every rule is written as `relabel_configs`
//! YAML; fields upstream leaves empty are omitted, so they take the same
//! defaults the upstream test fills in before calling `Validate`.

use std::collections::BTreeMap;

use prometheus_scrape_rs::{
    batch::{
        LabelRef,
        StringArena,
        StringInterner,
    },
    model::Label,
    relabel::{
        self,
        BatchRelabeler,
        RelabelConfig,
    },
};

struct Case {
    /// Line of the case in upstream's `relabel_test.go`.
    line: u32,
    input: &'static [(&'static str, &'static str)],
    relabel: &'static str,
    /// `None` when the series must be dropped.
    output: Option<&'static [(&'static str, &'static str)]>,
}

/// Upstream cases this agent deliberately does not follow, by upstream line.
///
/// Both write to the target label `utf-8.label`. Prometheus 3 accepts any
/// UTF-8 label name by default (and upstream runs this table in that mode);
/// this agent validates label names with the legacy
/// `[a-zA-Z_][a-zA-Z0-9_]*` rule throughout, so the rule leaves the series
/// unchanged. The test asserts these still diverge, so it fails (and this list
/// must shrink) once UTF-8 label names are supported.
const LEGACY_LABEL_NAMES_ONLY: &[u32] = &[620, 643];

type LabelMap = BTreeMap<String, String>;

fn to_map<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> LabelMap {
    pairs
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

fn run_owned(case: &Case, configs: &[RelabelConfig]) -> Option<LabelMap> {
    let input = case
        .input
        .iter()
        .map(|&(name, value)| Label::new(name, value))
        .collect();
    relabel::process(input, configs)
        .map(|out| to_map(out.iter().map(|l| (l.name.as_str(), l.value.as_str()))))
}

fn run_batch(case: &Case, configs: &[RelabelConfig]) -> Option<LabelMap> {
    let mut arena = StringArena::default();
    let mut interner = StringInterner::default();
    let mut refs: Vec<LabelRef> = case
        .input
        .iter()
        .map(|&(name, value)| LabelRef {
            name: interner.intern(&mut arena, name),
            value: interner.intern(&mut arena, value),
        })
        .collect();
    let mut relabeler = BatchRelabeler::default();
    relabeler.prepare(configs, &arena, &interner);
    if !relabeler.process(&mut refs, &mut arena, &mut interner, configs) {
        return None;
    }
    Some(to_map(
        refs.iter().map(|r| (arena.get(r.name), arena.get(r.value))),
    ))
}

#[test]
fn upstream_relabel_table() {
    let mut failures = Vec::new();
    for case in CASES {
        let configs: Vec<RelabelConfig> = match serde_saphyr::from_str(case.relabel) {
            Ok(configs) => configs,
            Err(err) => {
                failures.push(format!("line {}: config does not parse: {err}", case.line));
                continue;
            }
        };
        if let Some(err) = configs.iter().find_map(|cfg| cfg.validate().err()) {
            failures.push(format!(
                "line {}: config does not validate: {err}",
                case.line
            ));
            continue;
        }
        let want = case.output.map(|pairs| to_map(pairs.iter().copied()));
        let known_divergence = LEGACY_LABEL_NAMES_ONLY.contains(&case.line);
        for (path, got) in [
            ("process", run_owned(case, &configs)),
            ("BatchRelabeler", run_batch(case, &configs)),
        ] {
            if known_divergence {
                if got == want {
                    failures.push(format!(
                        "line {} ({path}): now matches upstream, remove it from \
                         LEGACY_LABEL_NAMES_ONLY",
                        case.line
                    ));
                }
            } else if got != want {
                failures.push(format!(
                    "line {} ({path}): want {want:?}, got {got:?}",
                    case.line
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} upstream cases failed:\n{}",
        failures.len(),
        CASES.len(),
        failures.join("\n")
    );
}

const CASES: &[Case] = &[
    Case {
        line: 37,
        input: &[("a", "foo"), ("b", "bar"), ("c", "baz")],
        relabel: r#"
- source_labels: ["a"]
  regex: "f(.*)"
  target_label: "d"
  separator: ";"
  replacement: "ch${1}-ch${1}"
  action: replace
"#,
        output: Some(&[("a", "foo"), ("b", "bar"), ("c", "baz"), ("d", "choo-choo")]),
    },
    Case {
        line: 60,
        input: &[("a", "foo"), ("b", "bar"), ("c", "baz")],
        relabel: r#"
- source_labels: ["a", "b"]
  regex: "f(.*);(.*)r"
  target_label: "a"
  separator: ";"
  replacement: "b${1}${2}m"
  action: replace
- source_labels: ["c", "a"]
  regex: "(b).*b(.*)ba(.*)"
  target_label: "d"
  separator: ";"
  replacement: "$1$2$2$3"
  action: replace
"#,
        output: Some(&[("a", "boobam"), ("b", "bar"), ("c", "baz"), ("d", "boooom")]),
    },
    Case {
        line: 91,
        input: &[("a", "foo")],
        relabel: r#"
- source_labels: ["a"]
  regex: ".*o.*"
  action: drop
- source_labels: ["a"]
  regex: "f(.*)"
  target_label: "d"
  separator: ";"
  replacement: "ch$1-ch$1"
  action: replace
"#,
        output: None,
    },
    Case {
        line: 111,
        input: &[("a", "foo"), ("b", "bar")],
        relabel: r#"
- source_labels: ["a"]
  regex: ".*o.*"
  action: drop
"#,
        output: None,
    },
    Case {
        line: 125,
        input: &[("a", "abc")],
        relabel: r#"
- source_labels: ["a"]
  regex: ".*(b).*"
  target_label: "d"
  separator: ";"
  replacement: "$1"
  action: replace
"#,
        output: Some(&[("a", "abc"), ("d", "b")]),
    },
    Case {
        line: 144,
        input: &[("a", "foo")],
        relabel: r#"
- source_labels: ["a"]
  regex: "no-match"
  action: drop
"#,
        output: Some(&[("a", "foo")]),
    },
    Case {
        line: 159,
        input: &[("a", "foo")],
        relabel: r#"
- source_labels: ["a"]
  regex: "f|o"
  action: drop
"#,
        output: Some(&[("a", "foo")]),
    },
    Case {
        line: 174,
        input: &[("a", "foo")],
        relabel: r#"
- source_labels: ["a"]
  regex: "no-match"
  action: keep
"#,
        output: None,
    },
    Case {
        line: 187,
        input: &[("a", "foo")],
        relabel: r#"
- source_labels: ["a"]
  regex: "f.*"
  action: keep
"#,
        output: Some(&[("a", "foo")]),
    },
    Case {
        line: 202,
        input: &[("a", "boo")],
        relabel: r#"
- source_labels: ["a"]
  regex: "f"
  target_label: "b"
  replacement: "bar"
  action: replace
"#,
        output: Some(&[("a", "boo")]),
    },
    Case {
        line: 220,
        input: &[("a", "foo"), ("f", "baz")],
        relabel: r#"
- source_labels: ["a"]
  regex: "(f).*"
  target_label: "$1"
  replacement: "$2"
  action: replace
"#,
        output: Some(&[("a", "foo")]),
    },
    Case {
        line: 239,
        input: &[("a", "foo"), ("b", "bar"), ("c", "baz")],
        relabel: r#"
- source_labels: ["c"]
  target_label: "d"
  separator: ";"
  action: hashmod
  modulus: 1000
"#,
        output: Some(&[("a", "foo"), ("b", "bar"), ("c", "baz"), ("d", "976")]),
    },
    Case {
        line: 261,
        input: &[("a", "foo\nbar")],
        relabel: r#"
- source_labels: ["a"]
  target_label: "b"
  separator: ";"
  action: hashmod
  modulus: 1000
"#,
        output: Some(&[("a", "foo\nbar"), ("b", "734")]),
    },
    Case {
        line: 279,
        input: &[("a", "foo"), ("b1", "bar"), ("b2", "baz")],
        relabel: r#"
- regex: "(b.*)"
  replacement: "bar_${1}"
  action: labelmap
"#,
        output: Some(&[
            ("a", "foo"),
            ("b1", "bar"),
            ("b2", "baz"),
            ("bar_b1", "bar"),
            ("bar_b2", "baz"),
        ]),
    },
    Case {
        line: 300,
        input: &[
            ("__meta_my_bar", "aaa"),
            ("__meta_my_baz", "bbb"),
            ("__meta_other", "ccc"),
            ("a", "foo"),
        ],
        relabel: r#"
- regex: "__meta_(my.*)"
  replacement: "${1}"
  action: labelmap
"#,
        output: Some(&[
            ("__meta_my_bar", "aaa"),
            ("__meta_my_baz", "bbb"),
            ("__meta_other", "ccc"),
            ("a", "foo"),
            ("my_bar", "aaa"),
            ("my_baz", "bbb"),
        ]),
    },
    Case {
        line: 323,
        input: &[("a", "some-name-value")],
        relabel: r#"
- source_labels: ["a"]
  regex: "some-([^-]+)-([^,]+)"
  action: replace
  replacement: "${2}"
  target_label: "${1}"
"#,
        output: Some(&[("a", "some-name-value"), ("name", "value")]),
    },
    Case {
        line: 341,
        input: &[("a", "some-name-value")],
        relabel: r#"
- source_labels: ["a"]
  regex: "some-([^-]+)-([^,]+)"
  action: replace
  replacement: "${3}"
  target_label: "${1}"
"#,
        output: Some(&[("a", "some-name-value")]),
    },
    Case {
        line: 358,
        input: &[("a", "some-name-0")],
        relabel: r#"
- source_labels: ["a"]
  regex: "some-([^-]+)-([^,]+)"
  action: replace
  replacement: "${1}"
  target_label: "${3}"
- source_labels: ["a"]
  regex: "some-([^-]+)-([^,]+)"
  action: replace
  replacement: "${1}"
  target_label: "${3}"
- source_labels: ["a"]
  regex: "some-([^-]+)(-[^,]+)"
  action: replace
  replacement: "${1}"
  target_label: "${3}"
"#,
        output: Some(&[("a", "some-name-0")]),
    },
    Case {
        line: 389,
        input: &[("__meta_sd_tags", "path:/secret,job:some-job,label:foo=bar")],
        relabel: r#"
- source_labels: ["__meta_sd_tags"]
  regex: "(?:.+,|^)path:(/[^,]+).*"
  action: replace
  replacement: "${1}"
  target_label: "__metrics_path__"
- source_labels: ["__meta_sd_tags"]
  regex: "(?:.+,|^)job:([^,]+).*"
  action: replace
  replacement: "${1}"
  target_label: "job"
- source_labels: ["__meta_sd_tags"]
  regex: "(?:.+,|^)label:([^=]+)=([^,]+).*"
  action: replace
  replacement: "${2}"
  target_label: "${1}"
"#,
        output: Some(&[
            ("__meta_sd_tags", "path:/secret,job:some-job,label:foo=bar"),
            ("__metrics_path__", "/secret"),
            ("foo", "bar"),
            ("job", "some-job"),
        ]),
    },
    Case {
        line: 423,
        input: &[
            ("__meta_kubernetes_pod_annotation_XXX_metrics_port", "9091"),
            ("__meta_kubernetes_pod_container_port_name", "foo"),
        ],
        relabel: r#"
- regex: "^__meta_kubernetes_pod_container_port_name$"
  action: labeldrop
- source_labels: ["__meta_kubernetes_pod_annotation_XXX_metrics_port"]
  regex: "(.+)"
  action: replace
  replacement: "metrics"
  target_label: "__meta_kubernetes_pod_container_port_name"
- source_labels: ["__meta_kubernetes_pod_container_port_name"]
  regex: "^metrics$"
  action: keep
"#,
        output: Some(&[
            ("__meta_kubernetes_pod_annotation_XXX_metrics_port", "9091"),
            ("__meta_kubernetes_pod_container_port_name", "metrics"),
        ]),
    },
    Case {
        line: 451,
        input: &[("a", "foo"), ("b1", "bar"), ("b2", "baz")],
        relabel: r#"
- regex: "(b.*)"
  action: labelkeep
"#,
        output: Some(&[("b1", "bar"), ("b2", "baz")]),
    },
    Case {
        line: 468,
        input: &[("a", "foo"), ("b1", "bar"), ("b2", "baz")],
        relabel: r#"
- regex: "(b.*)"
  action: labeldrop
"#,
        output: Some(&[("a", "foo")]),
    },
    Case {
        line: 484,
        input: &[("foo", "bAr123Foo")],
        relabel: r#"
- source_labels: ["foo"]
  action: uppercase
  target_label: "foo_uppercase"
- source_labels: ["foo"]
  action: lowercase
  target_label: "foo_lowercase"
"#,
        output: Some(&[
            ("foo", "bAr123Foo"),
            ("foo_lowercase", "bar123foo"),
            ("foo_uppercase", "BAR123FOO"),
        ]),
    },
    Case {
        line: 506,
        input: &[
            ("__port1", "1234"),
            ("__port2", "5678"),
            ("__tmp_port", "1234"),
        ],
        relabel: r#"
- source_labels: ["__tmp_port"]
  action: keepequal
  target_label: "__port1"
"#,
        output: Some(&[
            ("__port1", "1234"),
            ("__port2", "5678"),
            ("__tmp_port", "1234"),
        ]),
    },
    Case {
        line: 525,
        input: &[
            ("__port1", "1234"),
            ("__port2", "5678"),
            ("__tmp_port", "1234"),
        ],
        relabel: r#"
- source_labels: ["__tmp_port"]
  action: dropequal
  target_label: "__port1"
"#,
        output: None,
    },
    Case {
        line: 540,
        input: &[
            ("__port1", "1234"),
            ("__port2", "5678"),
            ("__tmp_port", "1234"),
        ],
        relabel: r#"
- source_labels: ["__tmp_port"]
  action: dropequal
  target_label: "__port2"
"#,
        output: Some(&[
            ("__port1", "1234"),
            ("__port2", "5678"),
            ("__tmp_port", "1234"),
        ]),
    },
    Case {
        line: 559,
        input: &[
            ("__port1", "1234"),
            ("__port2", "5678"),
            ("__tmp_port", "1234"),
        ],
        relabel: r#"
- source_labels: ["__tmp_port"]
  action: keepequal
  target_label: "__port2"
"#,
        output: None,
    },
    Case {
        line: 574,
        input: &[("a", "line1\nline2"), ("b", "bar"), ("c", "baz")],
        relabel: r#"
- source_labels: ["a"]
  regex: "line1.*line2"
  target_label: "d"
  separator: ";"
  replacement: "match${1}"
  action: replace
"#,
        output: Some(&[
            ("a", "line1\nline2"),
            ("b", "bar"),
            ("c", "baz"),
            ("d", "match"),
        ]),
    },
    Case {
        line: 597,
        input: &[("b", "bar"), ("c", "baz"), ("utf-8.label", "line1\nline2")],
        relabel: r#"
- source_labels: ["utf-8.label"]
  regex: "line1.*line2"
  target_label: "d"
  separator: ";"
  replacement: "match${1}"
  action: replace
"#,
        output: Some(&[
            ("b", "bar"),
            ("c", "baz"),
            ("d", "match"),
            ("utf-8.label", "line1\nline2"),
        ]),
    },
    Case {
        line: 620,
        input: &[("a", "line1\nline2"), ("b", "bar"), ("c", "baz")],
        relabel: r#"
- source_labels: ["a"]
  regex: "line1.*line2"
  target_label: "utf-8.label"
  separator: ";"
  replacement: "match${1}"
  action: replace
"#,
        output: Some(&[
            ("a", "line1\nline2"),
            ("b", "bar"),
            ("c", "baz"),
            ("utf-8.label", "match"),
        ]),
    },
    Case {
        line: 643,
        input: &[("a", "line1\nline2"), ("b", "bar"), ("c", "baz")],
        relabel: r#"
- source_labels: ["a"]
  regex: "line1.*line2"
  target_label: "utf-8.label${1}"
  separator: ";"
  replacement: "match${1}"
  action: replace
"#,
        output: Some(&[
            ("a", "line1\nline2"),
            ("b", "bar"),
            ("c", "baz"),
            ("utf-8.label", "match"),
        ]),
    },
    Case {
        line: 666,
        input: &[("a", "line1\nline2"), ("b", "bar"), ("c", "baz")],
        relabel: r#"
- source_labels: ["a"]
  regex: "(line1).*(?<second>line2)"
  target_label: "label1_${1}"
  separator: ";"
  replacement: "val_${second}"
  action: replace
- source_labels: ["a"]
  regex: "(line1).*(?<second>line2)"
  target_label: "label2_$1"
  separator: ";"
  replacement: "val_$second"
  action: replace
"#,
        output: Some(&[
            ("a", "line1\nline2"),
            ("b", "bar"),
            ("c", "baz"),
            ("label1_line1", "val_line2"),
            ("label2_line1", "val_line2"),
        ]),
    },
    Case {
        line: 698,
        input: &[("__name__", "http_requests_total")],
        relabel: r#"
- source_labels: ["__name__"]
  regex: ".*_total$"
  target_label: "__type__"
  replacement: "counter"
  action: replace
"#,
        output: Some(&[("__name__", "http_requests_total"), ("__type__", "counter")]),
    },
    Case {
        line: 716,
        input: &[("__name__", "disk_usage_bytes")],
        relabel: r#"
- source_labels: ["__name__"]
  regex: ".*_bytes$"
  target_label: "__unit__"
  replacement: "bytes"
  action: replace
"#,
        output: Some(&[("__name__", "disk_usage_bytes"), ("__unit__", "bytes")]),
    },
];
