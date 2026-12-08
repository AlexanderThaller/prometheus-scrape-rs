#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::{
    batch::{
        BatchV2Scratch,
        SeriesBatch,
    },
    model::{
        Label,
        Sample,
        TimeSeries,
        WriteRequest,
    },
    remote_write::{
        self,
        V2Scratch,
    },
};

#[derive(Debug, Arbitrary)]
struct FuzzSeries {
    labels: Vec<(String, String)>,
    value: f64,
    timestamp: i64,
}

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    batches: Vec<Vec<FuzzSeries>>,
}

fuzz_target!(|input: FuzzInput| {
    if input.batches.is_empty() || input.batches.len() > 4 {
        return;
    }
    let owned_batches: Vec<Vec<TimeSeries>> = input
        .batches
        .into_iter()
        .map(|b| {
            b.into_iter()
                .take(16)
                .map(|s| {
                    let mut labels: Vec<Label> = s
                        .labels
                        .into_iter()
                        .take(40)
                        .map(|(k, v)| Label::new(k, v))
                        .collect();
                    labels.sort_by(|a, b| a.name.cmp(&b.name));
                    TimeSeries {
                        labels,
                        sample: Sample {
                            value: s.value,
                            timestamp: s.timestamp,
                        },
                        identity_hash: 0,
                        histogram: None,
                    }
                })
                .collect()
        })
        .collect();

    let batches: Vec<SeriesBatch> = owned_batches
        .iter()
        .map(|ts| SeriesBatch::from_timeseries(ts))
        .collect();
    let segments: Vec<(&SeriesBatch, std::ops::Range<usize>)> =
        batches.iter().map(|b| (b, 0..b.len())).collect();
    let flat: Vec<TimeSeries> = owned_batches.into_iter().flatten().collect();

    let mut v1_owned = Vec::new();
    WriteRequest {
        timeseries: flat.clone(),
    }
    .encode_into(&mut v1_owned);
    let mut v1_segs = Vec::new();
    SeriesBatch::encode_v1_segments(&segments, &mut v1_segs);
    assert_eq!(v1_segs, v1_owned);

    let mut owned_v2 = V2Scratch::default();
    let mut batch_v2 = BatchV2Scratch::default();
    let mut v2_owned = Vec::new();
    remote_write::encode_v2_into(&flat, &mut v2_owned, &mut owned_v2);
    let mut v2_segs = Vec::new();
    SeriesBatch::encode_v2_segments(&segments, &mut v2_segs, &mut batch_v2);
    assert_eq!(v2_segs, v2_owned);
});
