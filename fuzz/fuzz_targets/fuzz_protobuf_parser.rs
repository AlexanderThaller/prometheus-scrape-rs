#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::protobuf::{
    self,
    dto,
};
use prost::Message as _;

#[derive(Debug, Arbitrary)]
enum FuzzMode<'a> {
    RawWire(&'a [u8]),
    Structured {
        name_idx: u8,
        kind_idx: u8,
        schema: i32,
        is_float: bool,
        bucket_limit: u8,
        pos_counts: Vec<u16>,
        val: f64,
        ts: Option<i64>,
    },
}

fuzz_target!(|mode: FuzzMode<'_>| {
    let opts = protobuf::Options {
        honor_timestamps: true,
        native_histograms: true,
        classic_histograms: true,
        bucket_limit: 8,
    };
    match mode {
        FuzzMode::RawWire(data) => {
            let _ = protobuf::parse(data, 1_700_000_000_000, opts);
            let _ = protobuf::parse_batch(data, 1_700_000_000_000, opts);
        }
        FuzzMode::Structured {
            name_idx,
            kind_idx,
            schema,
            is_float,
            bucket_limit,
            pos_counts,
            val,
            ts,
        } => {
            let names = ["m_a", "http_requests_total", "req_dur_seconds"];
            let kind = match kind_idx % 6 {
                0 => dto::MetricType::Counter,
                1 => dto::MetricType::Gauge,
                2 => dto::MetricType::Summary,
                3 => dto::MetricType::Untyped,
                4 => dto::MetricType::Histogram,
                _ => dto::MetricType::GaugeHistogram,
            };
            let mut metric = dto::Metric {
                label: vec![dto::LabelPair {
                    name: Some("job".to_owned()),
                    value: Some("fuzz".to_owned()),
                }],
                timestamp_ms: ts,
                ..dto::Metric::default()
            };
            match kind {
                dto::MetricType::Counter => {
                    metric.counter = Some(dto::Counter { value: Some(val) });
                }
                dto::MetricType::Gauge => {
                    metric.gauge = Some(dto::Gauge { value: Some(val) });
                }
                dto::MetricType::Untyped => {
                    metric.untyped = Some(dto::Untyped { value: Some(val) });
                }
                dto::MetricType::Summary => {
                    metric.summary = Some(dto::Summary {
                        sample_count: Some(5),
                        sample_sum: Some(val),
                        quantile: vec![dto::Quantile {
                            quantile: Some(0.5),
                            value: Some(val),
                        }],
                    });
                }
                dto::MetricType::Histogram | dto::MetricType::GaugeHistogram => {
                    let counts: Vec<u16> = pos_counts.into_iter().take(12).collect();
                    let mut h = dto::Histogram {
                        schema: Some(schema),
                        sample_sum: Some(val),
                        zero_threshold: Some(0.001),
                        positive_span: if counts.is_empty() {
                            Vec::new()
                        } else {
                            vec![dto::BucketSpan {
                                offset: Some(-1),
                                length: Some(u32::try_from(counts.len()).unwrap_or(0)),
                            }]
                        },
                        ..dto::Histogram::default()
                    };
                    if is_float {
                        h.sample_count_float = Some(10.0);
                        h.zero_count_float = Some(0.0);
                        h.positive_count = counts.into_iter().map(f64::from).collect();
                    } else {
                        h.sample_count = Some(10);
                        h.zero_count = Some(1);
                        let mut prev = 0i64;
                        for c in counts {
                            let c = i64::from(c);
                            h.positive_delta.push(c - prev);
                            prev = c;
                        }
                    }
                    metric.histogram = Some(h);
                }
            }
            let fam = dto::MetricFamily {
                name: Some(names[usize::from(name_idx) % names.len()].to_owned()),
                r#type: Some(kind as i32),
                metric: vec![metric],
            };
            let mut wire = Vec::new();
            fam.encode_length_delimited(&mut wire).expect("encode");
            let opts = protobuf::Options {
                bucket_limit: u32::from(bucket_limit % 16),
                ..opts
            };
            let owned = protobuf::parse(&wire, 1_700_000_000_000, opts);
            let batch = protobuf::parse_batch(&wire, 1_700_000_000_000, opts);
            assert_eq!(owned.is_ok(), batch.is_ok());
            if let (Ok(l), Ok(r)) = (owned, batch) {
                let r = r.to_timeseries();
                assert_eq!(l.len(), r.len());
                for (a, b) in l.iter().zip(&r) {
                    assert_eq!(a.labels, b.labels);
                    assert_eq!(a.sample.timestamp, b.sample.timestamp);
                    assert_eq!(a.identity_hash, b.identity_hash);
                }
            }
        }
    }
});
