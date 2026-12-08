#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::{
    batch::{
        LabelRef,
        StringArena,
        StringInterner,
    },
    model::Label,
    relabel::{
        self,
        Action,
        AnchoredRegex,
        BatchRelabeler,
        RelabelConfig,
    },
};

const LABEL_NAMES: &[&str] = &[
    "__name__",
    "job",
    "env",
    "code",
    "path",
    "pod",
    "tmp_a",
    "__meta_foo",
];
const PATTERNS: &[&str] = &[
    ".*",
    "(.*)",
    ".+",
    "(.+)",
    "api",
    "200|204|404",
    "http_.*",
    "http_(.*)",
    "([^:]+):.*",
    "__meta_(.*)",
    "",
];
const REPLACEMENTS: &[&str] = &["$1", "prefix_$1", "${1}_end", "const", "", "$$1"];

#[derive(Debug, Arbitrary)]
struct FuzzRule {
    action_idx: u8,
    src_indices: Vec<u8>,
    tgt_idx: u8,
    pat_idx: u8,
    repl_idx: u8,
    modulus: u8,
}

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    rules: Vec<FuzzRule>,
    series: Vec<Vec<(u8, String)>>,
}

fuzz_target!(|input: FuzzInput| {
    if input.rules.is_empty() || input.rules.len() > 6 || input.series.len() > 16 {
        return;
    }
    let actions = [
        Action::Replace,
        Action::Keep,
        Action::Drop,
        Action::KeepEqual,
        Action::DropEqual,
        Action::HashMod,
        Action::LabelMap,
        Action::LabelDrop,
        Action::LabelKeep,
        Action::Lowercase,
        Action::Uppercase,
    ];
    let configs: Vec<RelabelConfig> = input
        .rules
        .iter()
        .map(|r| {
            let action = actions[usize::from(r.action_idx) % actions.len()];
            let source_labels = match action {
                Action::LabelMap | Action::LabelDrop | Action::LabelKeep => Vec::new(),
                _ => r
                    .src_indices
                    .iter()
                    .take(3)
                    .map(|&i| LABEL_NAMES[usize::from(i) % LABEL_NAMES.len()].to_owned())
                    .collect(),
            };
            RelabelConfig {
                source_labels,
                separator: ";".to_owned(),
                target_label: LABEL_NAMES[usize::from(r.tgt_idx) % LABEL_NAMES.len()].to_owned(),
                regex: AnchoredRegex::new(PATTERNS[usize::from(r.pat_idx) % PATTERNS.len()])
                    .expect("valid pattern"),
                modulus: u64::from(r.modulus).max(1),
                replacement: REPLACEMENTS[usize::from(r.repl_idx) % REPLACEMENTS.len()].to_owned(),
                action,
                ..RelabelConfig::default()
            }
        })
        .collect();

    let mut arena = StringArena::default();
    let mut interner = StringInterner::default();
    let mut owned_sets = Vec::new();
    let mut batch_sets = Vec::new();
    for raw_series in &input.series {
        let mut owned = Vec::new();
        let mut refs = Vec::new();
        for (k_idx, val) in raw_series.iter().take(12) {
            let name = LABEL_NAMES[usize::from(*k_idx) % LABEL_NAMES.len()];
            if owned.iter().any(|l: &Label| l.name == name) {
                continue;
            }
            owned.push(Label::new(name, val.as_str()));
            refs.push(LabelRef {
                name: interner.intern(&mut arena, name),
                value: interner.intern(&mut arena, val),
            });
        }
        owned_sets.push(owned);
        batch_sets.push(refs);
    }

    let mut relabeler = BatchRelabeler::default();
    relabeler.prepare(&configs, &arena, &interner);
    let mut refs_buf = Vec::new();
    for (owned_ls, ref_ls) in owned_sets.into_iter().zip(batch_sets) {
        let owned_out = relabel::process(owned_ls, &configs);
        refs_buf.clear();
        refs_buf.extend_from_slice(&ref_ls);
        let kept = relabeler.process(&mut refs_buf, &mut arena, &mut interner, &configs);
        match (owned_out, kept) {
            (None, false) => {}
            (Some(mut expected), true) => {
                expected.sort_by(|a, b| a.name.cmp(&b.name));
                let mut actual: Vec<Label> = refs_buf
                    .iter()
                    .map(|r| Label::new(arena.get(r.name), arena.get(r.value)))
                    .collect();
                actual.sort_by(|a, b| a.name.cmp(&b.name));
                assert_eq!(actual, expected);
            }
            (o, b) => panic!("relabel divergence: owned={} batch={}", o.is_some(), b),
        }
    }
});
