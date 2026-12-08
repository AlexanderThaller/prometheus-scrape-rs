#![no_main]

use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::config::{
    self,
    PromDuration,
    PromSize,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = PromDuration::parse(text);
    let _ = PromSize::parse(text);
    let _ = config::parse_yaml(text);
});
