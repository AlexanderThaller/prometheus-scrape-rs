#![no_main]

use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::parser;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for honor_ts in [false, true] {
        let owned = parser::parse(text, 1_700_000_000_000, honor_ts);
        let batch = parser::parse_batch(text, 1_700_000_000_000, honor_ts);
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
