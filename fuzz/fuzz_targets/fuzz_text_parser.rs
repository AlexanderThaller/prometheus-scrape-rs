#![no_main]

use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::{
    batch::SeriesBatch,
    model::TimeSeries,
    parser::{
        self,
        ParseError,
    },
};

type OwnedParse = fn(&str, i64, bool) -> Result<Vec<TimeSeries>, ParseError>;
type BatchParse = fn(&str, i64, bool) -> Result<SeriesBatch, ParseError>;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Both text formats: they share the parser and differ in timestamps
    // and the `# EOF` rule.
    let formats: [(OwnedParse, BatchParse); 2] = [
        (parser::parse, parser::parse_batch),
        (parser::parse_openmetrics, parser::parse_batch_openmetrics),
    ];
    for ((parse_owned, parse_batch), honor_ts) in formats
        .into_iter()
        .flat_map(|format| [(format, false), (format, true)])
    {
        let owned = parse_owned(text, 1_700_000_000_000, honor_ts);
        let batch = parse_batch(text, 1_700_000_000_000, honor_ts);
        match (owned, batch) {
            (Ok(left), Ok(right)) => {
                let right = right.to_timeseries();
                assert_eq!(left.len(), right.len());
                for (a, b) in left.iter().zip(&right) {
                    assert_eq!(a.labels, b.labels);
                    assert_eq!(a.sample.timestamp, b.sample.timestamp);
                    assert_eq!(a.identity_hash, b.identity_hash);
                    if a.sample.value.is_nan() {
                        assert!(b.sample.value.is_nan());
                    } else {
                        assert_eq!(a.sample.value.to_bits(), b.sample.value.to_bits());
                    }
                }
            }
            (Err(_), Err(_)) => {}
            (o, b) => panic!("parser divergence: owned={} batch={}", o.is_ok(), b.is_ok()),
        }
    }
});
