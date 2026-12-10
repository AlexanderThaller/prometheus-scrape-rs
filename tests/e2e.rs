//! End-to-end test: a fake exporter is scraped and the samples must arrive
//! at a fake remote-write endpoint as a valid snappy-compressed protobuf
//! `WriteRequest`.

use std::{
    io::{
        Read as _,
        Write as _,
    },
    net::TcpListener,
    sync::{
        Arc,
        mpsc,
    },
    time::Duration,
};

use prometheus_scrape_rs::{
    config,
    model::{
        Label,
        Sample,
        WireCount,
        WireHistogram,
    },
    remote_write,
    scrape,
};
use prost::Message as _;

/// Prost view of the remote-write 1.0 wire format. The agent's internal
/// series type is no longer a prost message (it holds a single sample),
/// so this test decodes what actually crossed the wire.
#[derive(Clone, PartialEq, prost::Message)]
struct WireTimeSeries {
    #[prost(message, repeated, tag = "1")]
    labels: Vec<Label>,
    #[prost(message, repeated, tag = "2")]
    samples: Vec<Sample>,
    #[prost(message, repeated, tag = "4")]
    histograms: Vec<WireHistogram>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct WriteRequest {
    #[prost(message, repeated, tag = "1")]
    timeseries: Vec<WireTimeSeries>,
}

const SCRAPE_BODY: &str = "\
# HELP test_metric A test metric.
# TYPE test_metric counter
test_metric{case=\"e2e\"} 42
";

/// Minimal single-request HTTP server: answer one GET with `body`.
fn serve_scrapes(listener: &TcpListener) {
    serve_scrape_sequence(listener, &[SCRAPE_BODY]);
}

/// Serve `bodies[n]` for the n-th request; the last body repeats forever.
fn serve_scrape_sequence(listener: &TcpListener, bodies: &[&str]) {
    let mut served = 0usize;
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let body = bodies[served.min(bodies.len() - 1)];
        served += 1;
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/plain; version=0.0.4\r\ncontent-length: \
             {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    }
}

/// Serve a chunked response (so: no `Content-Length`) of at least `total`
/// bytes of exposition-looking text. Writes stop as soon as the client hangs
/// up, which is what an enforced body size limit looks like from here.
fn serve_chunked_scrapes(listener: &TcpListener, total: usize) {
    let line = "big_metric{filler=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"} 1\n";
    let chunk = line.repeat(256);
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        if stream
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/plain; version=0.0.4\r\ntransfer-encoding: \
                  chunked\r\nconnection: close\r\n\r\n",
            )
            .is_err()
        {
            continue;
        }
        let mut written = 0usize;
        while written < total {
            let framed = format!("{:x}\r\n{chunk}\r\n", chunk.len());
            if stream.write_all(framed.as_bytes()).is_err() {
                break;
            }
            written += chunk.len();
        }
        let _ = stream.write_all(b"0\r\n\r\n");
    }
}

/// Accept one remote-write POST, send its decoded body to `tx`, respond 204.
fn serve_remote_write(listener: &TcpListener, tx: &mpsc::Sender<WriteRequest>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        // Read until the full body (content-length) is in.
        let body = loop {
            let Ok(n) = stream.read(&mut buf) else { return };
            raw.extend_from_slice(&buf[..n]);
            if let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&raw[..header_end]).to_lowercase();
                let content_length: usize = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                let body_start = header_end + 4;
                if raw.len() >= body_start + content_length {
                    break raw[body_start..body_start + content_length].to_vec();
                }
            }
            if n == 0 {
                return;
            }
        };
        let _ = stream.write_all(
            b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        );

        let decompressed = snap::raw::Decoder::new()
            .decompress_vec(&body)
            .expect("body must be snappy compressed");
        let request =
            WriteRequest::decode(decompressed.as_slice()).expect("body must be a WriteRequest");
        let _ = tx.send(request);
    }
}

#[test]
fn scraped_samples_arrive_via_remote_write() -> anyhow::Result<()> {
    let exporter = TcpListener::bind("127.0.0.1:0")?;
    let exporter_addr = exporter.local_addr()?;
    std::thread::spawn(move || serve_scrapes(&exporter));

    let receiver = TcpListener::bind("127.0.0.1:0")?;
    let receiver_addr = receiver.local_addr()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || serve_remote_write(&receiver, &tx));

    let config_yaml = format!(
        r#"
global:
  scrape_interval: 1s
  external_labels:
    origin: e2e-test
scrape_configs:
  - job_name: e2e
    static_configs:
      - targets: ["{exporter_addr}"]
remote_write:
  - url: http://{receiver_addr}/api/v1/write
    queue_config:
      batch_send_deadline: 200ms
"#
    );
    let dir = std::env::temp_dir().join(format!("prom-scrape-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let config_path = dir.join("prometheus.yml");
    std::fs::write(&config_path, config_yaml)?;

    let config = Arc::new(config::load(&config_path)?);
    std::fs::remove_dir_all(&dir).ok();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let request = runtime.block_on(async move {
        let (handle, _senders) = remote_write::spawn(&config.remote_write)?;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let _jobs = scrape::spawn_jobs(&config, &handle, &shutdown_rx, false);
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(15)))
            .await?
            .map_err(|_| anyhow::anyhow!("no WriteRequest arrived within 15s"))
    })?;

    let mut found_metric = false;
    let mut found_up = false;
    for series in &request.timeseries {
        let name = series
            .labels
            .iter()
            .find(|l| l.name == "__name__")
            .map_or("", |l| l.value.as_str());
        // Labels must be sorted per the remote-write spec.
        assert!(
            series.labels.windows(2).all(|w| w[0].name < w[1].name),
            "labels of {name} are not sorted: {:?}",
            series.labels
        );
        let get = |want: &str| {
            series
                .labels
                .iter()
                .find(|l| l.name == want)
                .map(|l| l.value.as_str())
        };
        assert_eq!(get("origin"), Some("e2e-test"), "external label missing");
        assert_eq!(get("job"), Some("e2e"));
        match name {
            "test_metric" => {
                found_metric = true;
                assert_eq!(get("case"), Some("e2e"));
                assert_eq!(get("instance"), Some(exporter_addr.to_string().as_str()));
                assert!((series.samples[0].value - 42.0).abs() < f64::EPSILON);
                assert!(series.samples[0].timestamp > 1_700_000_000_000);
            }
            "up" => {
                found_up = true;
                assert!((series.samples[0].value - 1.0).abs() < f64::EPSILON);
            }
            _ => {}
        }
    }
    assert!(found_metric, "test_metric not found in WriteRequest");
    assert!(found_up, "up series not found in WriteRequest");
    Ok(())
}

#[test]
fn vanished_series_gets_staleness_marker() -> anyhow::Result<()> {
    let exporter = TcpListener::bind("127.0.0.1:0")?;
    let exporter_addr = exporter.local_addr()?;
    std::thread::spawn(move || {
        serve_scrape_sequence(
            &exporter,
            &[
                "steady 1\nvanishing 2\n",
                "steady 1\n", // "vanishing" is gone from the second scrape on
            ],
        );
    });

    let receiver = TcpListener::bind("127.0.0.1:0")?;
    let receiver_addr = receiver.local_addr()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || serve_remote_write(&receiver, &tx));

    let config_yaml = format!(
        r#"
global:
  scrape_interval: 1s
scrape_configs:
  - job_name: staleness
    static_configs:
      - targets: ["{exporter_addr}"]
remote_write:
  - url: http://{receiver_addr}/api/v1/write
    queue_config:
      batch_send_deadline: 200ms
"#
    );
    let dir = std::env::temp_dir().join(format!("prom-scrape-stale-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let config_path = dir.join("prometheus.yml");
    std::fs::write(&config_path, config_yaml)?;
    let config = Arc::new(config::load(&config_path)?);
    std::fs::remove_dir_all(&dir).ok();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let marker = runtime.block_on(async move {
        let (handle, _senders) = remote_write::spawn(&config.remote_write)?;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        // Markers only exist with tracking on (--staleness.enable-tracking).
        let _jobs = scrape::spawn_jobs(&config, &handle, &shutdown_rx, true);
        tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while std::time::Instant::now() < deadline {
                let Ok(request) = rx.recv_timeout(Duration::from_secs(5)) else {
                    continue;
                };
                for series in request.timeseries {
                    let name = series
                        .labels
                        .iter()
                        .find(|l| l.name == "__name__")
                        .map_or("", |l| l.value.as_str());
                    if name == "vanishing"
                        && series
                            .samples
                            .iter()
                            .any(|s| prometheus_scrape_rs::model::is_stale_nan(s.value))
                    {
                        return Some(series);
                    }
                }
            }
            None
        })
        .await
        .map_err(anyhow::Error::from)
    })?;

    let marker = marker.ok_or_else(|| anyhow::anyhow!("no staleness marker within 20s"))?;
    assert!(
        marker
            .labels
            .iter()
            .any(|l| l.name == "job" && l.value == "staleness"),
        "marker must carry target labels: {:?}",
        marker.labels
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "self-contained end-to-end scenario reads better unsplit"
)]
fn remote_write_v2_delivers_symbolized_series() -> anyhow::Result<()> {
    use prometheus_scrape_rs::model::WriteRequestV2;

    let exporter = TcpListener::bind("127.0.0.1:0")?;
    let exporter_addr = exporter.local_addr()?;
    std::thread::spawn(move || serve_scrapes(&exporter));

    // v2-aware receiver: decode WriteRequestV2 and pass it on raw.
    let receiver = TcpListener::bind("127.0.0.1:0")?;
    let receiver_addr = receiver.local_addr()?;
    let (tx, rx) = mpsc::channel::<WriteRequestV2>();
    std::thread::spawn(move || {
        for stream in receiver.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let body = loop {
                let Ok(n) = stream.read(&mut buf) else {
                    break Vec::new();
                };
                raw.extend_from_slice(&buf[..n]);
                if let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&raw[..header_end]).to_lowercase();
                    assert!(
                        headers.contains("proto=io.prometheus.write.v2.request"),
                        "content-type must announce the v2 proto: {headers}"
                    );
                    assert!(headers.contains("x-prometheus-remote-write-version: 2.0.0"));
                    let content_length: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    let body_start = header_end + 4;
                    if raw.len() >= body_start + content_length {
                        break raw[body_start..body_start + content_length].to_vec();
                    }
                }
                if n == 0 {
                    break Vec::new();
                }
            };
            let _ = stream.write_all(
                b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
            if body.is_empty() {
                continue;
            }
            let decompressed = snap::raw::Decoder::new()
                .decompress_vec(&body)
                .expect("body must be snappy compressed");
            let request =
                WriteRequestV2::decode(decompressed.as_slice()).expect("body must be a v2 Request");
            let _ = tx.send(request);
        }
    });

    let config_yaml = format!(
        r#"
global:
  scrape_interval: 1s
scrape_configs:
  - job_name: v2
    static_configs:
      - targets: ["{exporter_addr}"]
remote_write:
  - url: http://{receiver_addr}/api/v1/write
    protobuf_message: io.prometheus.write.v2.Request
    queue_config:
      batch_send_deadline: 200ms
"#
    );
    let dir = std::env::temp_dir().join(format!("prom-scrape-v2-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let config_path = dir.join("prometheus.yml");
    std::fs::write(&config_path, config_yaml)?;
    let config = Arc::new(config::load(&config_path)?);
    std::fs::remove_dir_all(&dir).ok();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let request = runtime.block_on(async move {
        let (handle, _senders) = remote_write::spawn(&config.remote_write)?;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let _jobs = scrape::spawn_jobs(&config, &handle, &shutdown_rx, false);
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(15)))
            .await?
            .map_err(|_| anyhow::anyhow!("no v2 Request arrived within 15s"))
    })?;

    assert_eq!(request.symbols[0], "", "symbols[0] must be empty per spec");
    let symbol = |r: u32| request.symbols[r as usize].as_str();
    let mut found_metric = false;
    for series in &request.timeseries {
        let labels: Vec<(&str, &str)> = series
            .labels_refs
            .chunks(2)
            .map(|pair| (symbol(pair[0]), symbol(pair[1])))
            .collect();
        assert!(
            labels
                .iter()
                .any(|(name, value)| *name == "job" && *value == "v2"),
            "series must carry the job label: {labels:?}"
        );
        if labels
            .iter()
            .any(|(name, value)| *name == "__name__" && *value == "test_metric")
        {
            found_metric = true;
            assert!((series.samples[0].value - 42.0).abs() < f64::EPSILON);
        }
    }
    assert!(found_metric, "test_metric not found in v2 request");
    Ok(())
}

/// A target streaming more than `body_size_limit` must fail the scrape
/// instead of buffering the whole body: `up` goes to 0 and no sample from
/// the oversized body is forwarded.
#[test]
fn oversized_scrape_body_is_rejected() -> anyhow::Result<()> {
    let exporter = TcpListener::bind("127.0.0.1:0")?;
    let exporter_addr = exporter.local_addr()?;
    std::thread::spawn(move || serve_chunked_scrapes(&exporter, 4 * 1024 * 1024));

    let receiver = TcpListener::bind("127.0.0.1:0")?;
    let receiver_addr = receiver.local_addr()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || serve_remote_write(&receiver, &tx));

    let config_yaml = format!(
        r#"
global:
  scrape_interval: 1s
scrape_configs:
  - job_name: oversized
    body_size_limit: 64KB
    static_configs:
      - targets: ["{exporter_addr}"]
remote_write:
  - url: http://{receiver_addr}/api/v1/write
    queue_config:
      batch_send_deadline: 200ms
"#
    );
    let dir = std::env::temp_dir().join(format!("prom-scrape-e2e-limit-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let config_path = dir.join("prometheus.yml");
    std::fs::write(&config_path, config_yaml)?;

    let config = Arc::new(config::load(&config_path)?);
    std::fs::remove_dir_all(&dir).ok();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let request = runtime.block_on(async move {
        let (handle, _senders) = remote_write::spawn(&config.remote_write)?;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let _jobs = scrape::spawn_jobs(&config, &handle, &shutdown_rx, false);
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(15)))
            .await?
            .map_err(|_| anyhow::anyhow!("no WriteRequest arrived within 15s"))
    })?;

    let mut found_up = false;
    for series in &request.timeseries {
        let name = series
            .labels
            .iter()
            .find(|l| l.name == "__name__")
            .map_or("", |l| l.value.as_str());
        assert_ne!(name, "big_metric", "oversized body must not be forwarded");
        if name == "up" {
            found_up = true;
            assert!(
                series.samples[0].value.abs() < f64::EPSILON,
                "up must be 0 for a scrape over body_size_limit"
            );
        }
    }
    assert!(found_up, "up series not found in WriteRequest");
    Ok(())
}

/// Serve `body` as a delimited protobuf exposition, but only to scrapes
/// whose `Accept` header offers it — like an exporter honoring content
/// negotiation — and plain text otherwise.
fn serve_protobuf_scrapes(listener: &TcpListener, body: &[u8]) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]).to_lowercase();
        let offers_protobuf = request.lines().any(|line| {
            line.starts_with("accept:")
                && line.contains("application/vnd.google.protobuf")
                && line.contains("encoding=delimited")
        });
        if offers_protobuf {
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/vnd.google.protobuf; \
                 proto=io.prometheus.client.MetricFamily; encoding=delimited\r\ncontent-length: \
                 {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
        } else {
            let text = "text_fallback 1\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain; version=0.0.4\r\ncontent-length: \
                 {}\r\nconnection: close\r\n\r\n{text}",
                text.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    }
}

/// A delimited protobuf body holding one integer native histogram: schema 3,
/// one zero-bucket observation and two positive buckets.
fn native_histogram_body() -> Vec<u8> {
    use prometheus_scrape_rs::protobuf::dto;

    let family = dto::MetricFamily {
        name: Some("request_duration_seconds".to_owned()),
        help: None,
        r#type: Some(dto::MetricType::Histogram as i32),
        metric: vec![dto::Metric {
            label: vec![dto::LabelPair {
                name: Some("path".to_owned()),
                value: Some("/api".to_owned()),
            }],
            histogram: Some(dto::Histogram {
                sample_count: Some(3),
                sample_sum: Some(2.5),
                schema: Some(3),
                zero_threshold: Some(1e-128),
                zero_count: Some(1),
                positive_span: vec![dto::BucketSpan {
                    offset: Some(-2),
                    length: Some(2),
                }],
                positive_delta: vec![1, 0],
                ..dto::Histogram::default()
            }),
            ..dto::Metric::default()
        }],
    };
    family.encode_length_delimited_to_vec()
}

#[test]
fn native_histograms_scraped_via_protobuf_arrive_via_remote_write() -> anyhow::Result<()> {
    let body = native_histogram_body();

    let exporter = TcpListener::bind("127.0.0.1:0")?;
    let exporter_addr = exporter.local_addr()?;
    std::thread::spawn(move || serve_protobuf_scrapes(&exporter, &body));

    let receiver = TcpListener::bind("127.0.0.1:0")?;
    let receiver_addr = receiver.local_addr()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || serve_remote_write(&receiver, &tx));

    let config_yaml = format!(
        r#"
global:
  scrape_interval: 1s
  scrape_native_histograms: true
scrape_configs:
  - job_name: native
    static_configs:
      - targets: ["{exporter_addr}"]
remote_write:
  - url: http://{receiver_addr}/api/v1/write
    send_native_histograms: true
    queue_config:
      batch_send_deadline: 200ms
"#
    );
    let dir = std::env::temp_dir().join(format!("prom-scrape-e2e-native-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let config_path = dir.join("prometheus.yml");
    std::fs::write(&config_path, config_yaml)?;
    let config = Arc::new(config::load(&config_path)?);
    std::fs::remove_dir_all(&dir).ok();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let request = runtime.block_on(async move {
        let (handle, _senders) = remote_write::spawn(&config.remote_write)?;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let _jobs = scrape::spawn_jobs(&config, &handle, &shutdown_rx, false);
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(15)))
            .await?
            .map_err(|_| anyhow::anyhow!("no WriteRequest arrived within 15s"))
    })?;

    let name_of = |series: &WireTimeSeries| {
        series
            .labels
            .iter()
            .find(|l| l.name == "__name__")
            .map_or(String::new(), |l| l.value.to_string())
    };
    let names: Vec<String> = request.timeseries.iter().map(name_of).collect();
    assert!(
        !names.iter().any(|name| name == "text_fallback"),
        "protobuf must have been negotiated: {names:?}"
    );
    let series = request
        .timeseries
        .iter()
        .find(|series| name_of(series) == "request_duration_seconds")
        .ok_or_else(|| anyhow::anyhow!("native histogram series missing: {names:?}"))?;
    assert_eq!(
        series.samples,
        Vec::<Sample>::new(),
        "histogram series carries no float sample"
    );
    assert!(
        series
            .labels
            .iter()
            .any(|l| l.name == "path" && l.value == "/api")
    );
    assert!(
        series
            .labels
            .iter()
            .any(|l| l.name == "job" && l.value == "native")
    );
    let [histogram] = series.histograms.as_slice() else {
        anyhow::bail!("expected exactly one histogram: {:?}", series.histograms);
    };
    assert_eq!(histogram.count, Some(WireCount::CountInt(3)));
    assert_eq!(histogram.schema, 3);
    assert!((histogram.sum - 2.5).abs() < f64::EPSILON);
    assert_eq!(histogram.positive_spans.len(), 1);
    assert_eq!(histogram.positive_spans[0].offset, -2);
    assert_eq!(histogram.positive_deltas, [1, 0]);
    assert!(histogram.timestamp > 1_700_000_000_000);
    Ok(())
}
