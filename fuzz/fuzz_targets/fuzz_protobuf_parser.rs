#![no_main]

use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::protobuf;

fuzz_target!(|data: &[u8]| {
    let opts = protobuf::Options {
        honor_timestamps: true,
        native_histograms: true,
        classic_histograms: true,
        bucket_limit: 8,
    };
    let _ = protobuf::parse(data, 1_700_000_000_000, opts);
    let _ = protobuf::parse_batch(data, 1_700_000_000_000, opts);
});
