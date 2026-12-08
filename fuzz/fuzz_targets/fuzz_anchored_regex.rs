#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::relabel::AnchoredRegex;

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
    let reference =
        regex::Regex::new(&format!("^(?:{})$", data.pattern)).expect("anchored compiled");
    assert_eq!(
        anchored.matches(&data.input),
        reference.is_match(&data.input)
    );
});
