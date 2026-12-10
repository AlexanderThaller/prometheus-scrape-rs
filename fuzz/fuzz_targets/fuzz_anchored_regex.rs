#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::relabel::{
    AnchoredRegex,
    go_regex_to_rust,
};

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    pattern: String,
    input: String,
}

fuzz_target!(|data: FuzzInput| {
    if data.pattern.len() > 256 || data.input.len() > 512 {
        return;
    }
    let Ok(anchored) = AnchoredRegex::new(&data.pattern) else {
        return;
    };
    // Prometheus compiles relabel regexes as `^(?s:...)$`, translated from
    // Go RE2 syntax the same way `AnchoredRegex::new` does.
    let reference = regex::RegexBuilder::new(&format!(
        "^(?s:{})$",
        go_regex_to_rust(&data.pattern).expect("AnchoredRegex::new accepted it")
    ))
    .size_limit(256 * 1024 * 1024)
    .build()
    .expect("anchored compiled");
    assert_eq!(
        anchored.matches(&data.input),
        reference.is_match(&data.input)
    );
});
