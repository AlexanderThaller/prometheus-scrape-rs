//! Prometheus remote-write 1.0 sender.
//!
//! One sender task per configured endpoint. Samples arrive as batches of
//! [`TimeSeries`] over a bounded channel (backpressure: the scrape side drops
//! and counts when an endpoint's queue is full), are accumulated until
//! `max_samples_per_send` or `batch_send_deadline`, then encoded as a snappy
//! compressed protobuf `WriteRequest`.
//!
//! Retry semantics follow the remote-write 1.0 spec: retry forever with
//! exponential backoff on 429/5xx and transport errors, never retry other
//! 4xx (the batch is dropped and logged).

use std::{
    sync::{
        Arc,
        atomic::{
            AtomicU64,
            Ordering,
        },
    },
    time::Duration,
};

use anyhow::Context as _;
use tokio::{
    sync::mpsc,
    task::JoinHandle,
};
use tracing::{
    debug,
    error,
    info,
    warn,
};

use crate::{
    auth::Credentials,
    batch::{
        BatchV2Scratch,
        LabelRef,
        SeriesBatch,
        SeriesEntry,
        SortScratch,
        StringInterner,
    },
    config::{
        ProtobufMessage,
        RemoteWriteConfig,
    },
    model::TimeSeries,
    relabel::{
        self,
        RelabelConfig,
    },
};

/// Cheap-to-clone handle used by scrape loops to fan samples out to all
/// configured remote-write endpoints.
#[derive(Debug, Clone)]
pub struct RemoteWriteHandle {
    senders: Vec<mpsc::Sender<SeriesBatch>>,
    /// Total series dropped because an endpoint queue was full.
    dropped: Arc<AtomicU64>,
}

impl RemoteWriteHandle {
    /// Fan a [`SeriesBatch`] out to every endpoint. Non-blocking: a full
    /// endpoint queue drops the batch for that endpoint (logged and counted).
    pub fn send_batch(&self, mut batch: SeriesBatch) {
        if batch.is_empty() || self.senders.is_empty() {
            return;
        }
        let last = self.senders.len() - 1;
        for (i, sender) in self.senders.iter().enumerate() {
            let payload = if i == last {
                std::mem::take(&mut batch)
            } else {
                batch.clone()
            };
            if let Err(
                mpsc::error::TrySendError::Full(payload)
                | mpsc::error::TrySendError::Closed(payload),
            ) = sender.try_send(payload)
            {
                let count = payload.len() as u64;
                crate::telemetry::METRICS
                    .remote_write_dropped_series_total
                    .add(count);
                let total = self.dropped.fetch_add(count, Ordering::Relaxed) + count;
                warn!(
                    endpoint = i,
                    dropped = payload.len(),
                    total_dropped = total,
                    "remote-write queue full or closed; dropping series"
                );
            }
        }
    }

    /// Fan owned [`TimeSeries`] out to every endpoint (used by self-monitoring
    /// and public callers).
    pub fn send(&self, batch: Vec<TimeSeries>) {
        if batch.is_empty() || self.senders.is_empty() {
            return;
        }
        self.send_batch(SeriesBatch::from_timeseries_owned(batch));
    }

    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Spawn one sender task per remote-write endpoint.
///
/// Dropping all clones of the returned handle closes the queues; the tasks
/// flush what they hold and exit — await the join handles for a clean
/// shutdown.
pub fn spawn(
    configs: &[RemoteWriteConfig],
) -> anyhow::Result<(RemoteWriteHandle, Vec<JoinHandle<()>>)> {
    let mut senders = Vec::with_capacity(configs.len());
    let mut tasks = Vec::with_capacity(configs.len());
    for config in configs {
        let endpoint = Endpoint::new(config)?;
        let (tx, rx) = mpsc::channel(queue_slots(config));
        senders.push(tx);
        tasks.push(tokio::spawn(endpoint.run(rx)));
    }
    Ok((
        RemoteWriteHandle {
            senders,
            dropped: Arc::new(AtomicU64::new(0)),
        },
        tasks,
    ))
}

/// The queue is bounded in batches, but `queue_config.capacity` is in
/// samples; scrape batches are typically hundreds of samples, so dividing by
/// a nominal batch size keeps memory in the same ballpark as Prometheus.
fn queue_slots(config: &RemoteWriteConfig) -> usize {
    (config.queue_config.capacity / 100).max(16)
}

struct Endpoint {
    name: String,
    url: reqwest::Url,
    protocol: ProtobufMessage,
    send_native_histograms: bool,
    client: reqwest::Client,
    write_relabel_configs: Vec<RelabelConfig>,
    max_samples_per_send: usize,
    batch_send_deadline: Duration,
    min_backoff: Duration,
    max_backoff: Duration,
}

/// Reserved headers must not be overridden per the spec.
const RESERVED_HEADERS: &[&str] = &[
    "content-encoding",
    "content-type",
    "x-prometheus-remote-write-version",
];

const HEADER_RW_VERSION: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-prometheus-remote-write-version");
const HEADER_SAMPLES_WRITTEN: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-prometheus-remote-write-samples-written");
const HEADER_HISTOGRAMS_WRITTEN: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-prometheus-remote-write-histograms-written");

impl Endpoint {
    fn new(config: &RemoteWriteConfig) -> anyhow::Result<Self> {
        let name = config.name.clone().unwrap_or_else(|| config.url.clone());
        let url = reqwest::Url::parse(&config.url)
            .with_context(|| format!("remote_write {name}: invalid url {:?}", config.url))?;
        let credentials = Credentials::resolve(
            config.basic_auth.as_ref(),
            config.authorization.as_ref(),
            config.bearer_token.as_deref(),
            None,
        )
        .with_context(|| format!("remote_write {name}: resolving credentials"))?;

        let mut default_headers = reqwest::header::HeaderMap::new();
        for (key, value) in &config.headers {
            if RESERVED_HEADERS.contains(&key.to_lowercase().as_str()) {
                warn!(
                    endpoint = name,
                    header = key,
                    "ignoring reserved remote-write header"
                );
                continue;
            }
            let header_name = reqwest::header::HeaderName::from_bytes(key.as_bytes())
                .with_context(|| format!("remote_write {name}: invalid header name {key:?}"))?;
            let header_value =
                reqwest::header::HeaderValue::from_str(value).with_context(|| {
                    format!("remote_write {name}: invalid header value for {key:?}")
                })?;
            default_headers.insert(header_name, header_value);
        }

        let (content_type, version) = match config.protobuf_message {
            ProtobufMessage::WriteRequestV1 => (
                reqwest::header::HeaderValue::from_static("application/x-protobuf"),
                reqwest::header::HeaderValue::from_static("0.1.0"),
            ),
            ProtobufMessage::WriteRequestV2 => (
                reqwest::header::HeaderValue::from_static(
                    "application/x-protobuf;proto=io.prometheus.write.v2.Request",
                ),
                reqwest::header::HeaderValue::from_static("2.0.0"),
            ),
        };
        default_headers.insert(reqwest::header::CONTENT_TYPE, content_type);
        default_headers.insert(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_static("snappy"),
        );
        default_headers.insert(HEADER_RW_VERSION, version);
        if let Some(auth) = credentials.header_value() {
            default_headers.insert(reqwest::header::AUTHORIZATION, auth.clone());
        }

        let client = crate::auth::build_client_with_headers(
            config.remote_timeout.as_duration(),
            &config.tls_config,
            default_headers,
        )
        .with_context(|| format!("remote_write {name}: building client"))?;

        Ok(Self {
            name,
            url,
            protocol: config.protobuf_message,
            send_native_histograms: config.send_native_histograms,
            client,
            write_relabel_configs: config.write_relabel_configs.clone(),
            max_samples_per_send: config.queue_config.max_samples_per_send,
            batch_send_deadline: config.queue_config.batch_send_deadline.as_duration(),
            min_backoff: config.queue_config.min_backoff.as_duration(),
            max_backoff: config.queue_config.max_backoff.as_duration(),
        })
    }

    async fn run(self, mut rx: mpsc::Receiver<SeriesBatch>) {
        info!(endpoint = self.name, "remote-write sender started");
        let mut pending = SeriesBatch::default();
        let mut pending_interner = StringInterner::default();
        let mut merge_remap: Vec<u32> = Vec::new();
        let mut state = SenderScratch::default();
        let mut deadline = tokio::time::interval(self.batch_send_deadline);
        deadline.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                received = rx.recv() => match received {
                    Some(mut batch) => {
                        if !self.send_native_histograms {
                            batch.drop_native_histograms();
                        }
                        if batch.is_empty() {
                            continue;
                        }
                        // Fast path: when nothing is queued and the incoming
                        // batch already fills >=1 request, encode full chunks
                        // straight from `batch` without copying into `pending`.
                        if pending.is_empty() && batch.len() >= self.max_samples_per_send {
                            let mut start = 0usize;
                            while batch.len() - start >= self.max_samples_per_send {
                                let end = start + self.max_samples_per_send;
                                let payload = self.encode_range(&batch, start..end, &mut state);
                                start = end;
                                if let Some(payload) = payload {
                                    self.deliver(payload).await;
                                    deadline.reset();
                                }
                            }
                            if start < batch.len() {
                                pending_interner.clear();
                                pending.append_batch_range(
                                    &batch,
                                    start..batch.len(),
                                    &mut pending_interner,
                                    &mut merge_remap,
                                );
                            }
                            continue;
                        }

                        if pending.is_empty() {
                            pending_interner.clear();
                        }
                        pending.append_batch(&batch, &mut pending_interner, &mut merge_remap);
                        drop(batch);

                        let mut start = 0usize;
                        while pending.len() - start >= self.max_samples_per_send {
                            let end = start + self.max_samples_per_send;
                            let payload = self.encode_range(&pending, start..end, &mut state);
                            start = end;
                            // Clear `pending` before awaiting the network when
                            // this chunk drains it completely.
                            if start == pending.len() {
                                pending.clear();
                                pending_interner.clear();
                                start = 0;
                                if let Some(payload) = payload {
                                    self.deliver(payload).await;
                                    deadline.reset();
                                }
                                break;
                            }
                            if let Some(payload) = payload {
                                self.deliver(payload).await;
                                deadline.reset();
                            }
                        }
                        if start > 0 {
                            let mut compacted = SeriesBatch::default();
                            pending_interner.clear();
                            compacted.append_batch_range(
                                &pending,
                                start..pending.len(),
                                &mut pending_interner,
                                &mut merge_remap,
                            );
                            pending = compacted;
                        }
                    }
                    None => break,
                },
                _ = deadline.tick() => {
                    if !pending.is_empty() {
                        let payload = self.encode_range(&pending, 0..pending.len(), &mut state);
                        pending.clear();
                        pending_interner.clear();
                        if let Some(payload) = payload {
                            self.deliver(payload).await;
                        }
                    }
                }
            }
        }
        if !pending.is_empty() {
            let payload = self.encode_range(&pending, 0..pending.len(), &mut state);
            pending.clear();
            if let Some(payload) = payload {
                self.deliver(payload).await;
            }
        }
        info!(endpoint = self.name, "remote-write sender stopped");
    }

    fn encode_range(
        &self,
        batch: &SeriesBatch,
        range: std::ops::Range<usize>,
        state: &mut SenderScratch,
    ) -> Option<EncodedPayload> {
        let relabeled;
        let (source, encode_range) = if self.write_relabel_configs.is_empty() {
            (batch, range)
        } else {
            relabeled = relabel_batch_range(batch, range, &self.write_relabel_configs, state);
            let len = relabeled.len();
            (&relabeled, 0..len)
        };
        let series_count = encode_range.len();
        if series_count == 0 {
            return None;
        }
        let histogram_count = source.histogram_count(encode_range.clone());
        let written = Written {
            samples: series_count as u64 - histogram_count,
            histograms: histogram_count,
        };
        state.proto_buf.clear();
        match self.protocol {
            ProtobufMessage::WriteRequestV1 => {
                source.encode_v1_into(encode_range, &mut state.proto_buf);
            }
            ProtobufMessage::WriteRequestV2 => {
                source.encode_v2_into(encode_range, &mut state.proto_buf, &mut state.v2);
            }
        }
        let compressed: bytes::Bytes = match compress_snappy(
            &mut state.encoder,
            &state.proto_buf,
            &mut state.compress_buf,
        ) {
            Ok(compressed) => bytes::Bytes::copy_from_slice(compressed),
            Err(err) => {
                error!(endpoint = self.name, %err, "snappy compression failed; dropping batch");
                return None;
            }
        };
        Some(EncodedPayload {
            compressed,
            written,
            series_count,
        })
    }

    async fn deliver(&self, payload: EncodedPayload) {
        let mut backoff = self.min_backoff;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self
                .send_once(payload.compressed.clone(), payload.written)
                .await
            {
                Ok(()) => {
                    crate::telemetry::METRICS.remote_write_batches_total.inc();
                    crate::telemetry::METRICS
                        .remote_write_sent_bytes_total
                        .add(payload.compressed.len() as u64);
                    debug!(
                        endpoint = self.name,
                        series = payload.series_count,
                        attempt,
                        "batch sent"
                    );
                    return;
                }
                Err(SendError::Unrecoverable(message)) => {
                    crate::telemetry::METRICS
                        .remote_write_failed_batches_total
                        .inc();
                    error!(
                        endpoint = self.name,
                        series = payload.series_count,
                        error = message,
                        "unrecoverable remote-write error; dropping batch"
                    );
                    return;
                }
                Err(SendError::Recoverable(message)) => {
                    crate::telemetry::METRICS.remote_write_retries_total.inc();
                    warn!(
                        endpoint = self.name,
                        attempt,
                        backoff_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                        error = message,
                        "remote-write failed; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(self.max_backoff);
                }
            }
        }
    }

    async fn send_once(&self, body: bytes::Bytes, sent: Written) -> Result<(), SendError> {
        let response = self
            .client
            .post(self.url.clone())
            .body(body)
            .send()
            .await
            .map_err(|err| SendError::Recoverable(err.to_string()))?;
        let status = response.status();
        if status.is_success() {
            // Remote-write 2.0 receivers report what they actually wrote;
            // a 2xx with fewer samples written than sent is a partial write
            // that would otherwise be silent (the failure mode of
            // grafana/mimir#12622/#13576). Float samples and histograms are
            // reported separately.
            if self.protocol == ProtobufMessage::WriteRequestV2 {
                for (header, sent, kind) in [
                    (&HEADER_SAMPLES_WRITTEN, sent.samples, "samples"),
                    (&HEADER_HISTOGRAMS_WRITTEN, sent.histograms, "histograms"),
                ] {
                    let written = response
                        .headers()
                        .get(header)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok());
                    if let Some(written) = written
                        && written < sent
                    {
                        warn!(
                            endpoint = self.name,
                            kind,
                            sent,
                            written,
                            "receiver accepted the request but wrote fewer than sent"
                        );
                    }
                }
            }
            return Ok(());
        }
        let detail = response.text().await.unwrap_or_default();
        let message = format!("HTTP {status}: {}", detail.trim());
        if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            Err(SendError::Recoverable(message))
        } else {
            Err(SendError::Unrecoverable(message))
        }
    }
}

struct EncodedPayload {
    compressed: bytes::Bytes,
    written: Written,
    series_count: usize,
}

/// Snappy-compress `input` into the reusable `scratch` buffer, returning the
/// compressed slice.
///
/// Unlike `snap::raw::Encoder::compress_vec`, this avoids allocating and
/// zero-initializing `max_compress_len(input.len())` bytes (~1.17× the
/// uncompressed size) on every call and prevents callers from retaining ~5–8×
/// trailing capacity on the resulting payload.
#[doc(hidden)]
pub fn compress_snappy<'a>(
    encoder: &mut snap::raw::Encoder,
    input: &[u8],
    scratch: &'a mut Vec<u8>,
) -> Result<&'a [u8], snap::Error> {
    let needed = snap::raw::max_compress_len(input.len());
    if scratch.len() < needed {
        scratch.resize(needed, 0);
    }
    let written = encoder.compress(input, scratch)?;
    Ok(&scratch[..written])
}

struct SenderScratch {
    proto_buf: Vec<u8>,
    compress_buf: Vec<u8>,
    v2: BatchV2Scratch,
    encoder: snap::raw::Encoder,
    relabel: relabel::BatchRelabeler,
    relabel_interner: StringInterner,
    relabel_labels: Vec<LabelRef>,
    relabel_remap: Vec<u32>,
    sort: SortScratch,
}

impl Default for SenderScratch {
    fn default() -> Self {
        Self {
            proto_buf: Vec::new(),
            compress_buf: Vec::new(),
            v2: BatchV2Scratch::default(),
            encoder: snap::raw::Encoder::new(),
            relabel: relabel::BatchRelabeler::default(),
            relabel_interner: StringInterner::default(),
            relabel_labels: Vec::with_capacity(32),
            relabel_remap: Vec::new(),
            sort: SortScratch::default(),
        }
    }
}

fn relabel_batch_range(
    batch: &SeriesBatch,
    range: std::ops::Range<usize>,
    configs: &[RelabelConfig],
    state: &mut SenderScratch,
) -> SeriesBatch {
    let mut out = SeriesBatch::with_capacity(range.len(), range.len() * 8, 4096);
    state.relabel_interner.clear();
    out.append_batch_range(
        batch,
        range,
        &mut state.relabel_interner,
        &mut state.relabel_remap,
    );
    state
        .relabel
        .prepare(configs, &out.arena, &state.relabel_interner);
    let old_labels = std::mem::take(&mut out.labels);
    out.labels.reserve(old_labels.len());
    state.sort.reset();
    let mut write_idx = 0usize;
    let total = out.series.len();
    for read_idx in 0..total {
        let entry = &out.series[read_idx];
        let start = entry.label_start as usize;
        let histogram_idx = entry.histogram_idx;
        let sample = entry.sample.clone();
        let identity_hash = entry.identity_hash;
        state.relabel_labels.clear();
        state
            .relabel_labels
            .extend_from_slice(&old_labels[start..start + entry.label_len as usize]);
        if !state.relabel.process(
            &mut state.relabel_labels,
            &mut out.arena,
            &mut state.relabel_interner,
            configs,
        ) {
            continue;
        }
        let label_start = u32::try_from(out.labels.len()).unwrap_or(u32::MAX);
        let label_len = u32::try_from(state.relabel_labels.len()).unwrap_or(u32::MAX);
        state
            .sort
            .push_sorted(&out.arena, &state.relabel_labels, &mut out.labels);
        out.series[write_idx] = SeriesEntry {
            label_start,
            label_len,
            histogram_idx,
            sample,
            identity_hash,
        };
        write_idx += 1;
    }
    out.series.truncate(write_idx);
    out
}

enum SendError {
    Recoverable(String),
    Unrecoverable(String),
}

/// What one request carries, compared against the counts a remote-write
/// 2.0 receiver reports back.
#[derive(Debug, Clone, Copy)]
struct Written {
    samples: u64,
    histograms: u64,
}

/// One slot in the reusable open-addressed symbol interning table.
///
/// 8 bytes per slot (8 slots per cache line). `generation` lets [`V2Scratch`]
/// clear the table in O(1) between batches without zeroing memory; `tag`
/// filters hash collisions before dereferencing `symbols[sym_idx]`.
#[derive(Debug, Clone, Copy, Default)]
struct InternSlot {
    generation: u16,
    tag: u16,
    sym_idx: u32,
}

/// Reusable open-addressed interning table stored inside [`V2Scratch`],
/// avoiding a per-batch `HashMap` allocation/resize/deallocation.
#[derive(Debug, Default)]
struct InternTable {
    slots: Vec<InternSlot>,
    generation: u16,
    len: usize,
}

impl InternTable {
    const INITIAL_CAPACITY: usize = 2048;

    fn clear(&mut self) {
        self.len = 0;
        if self.slots.is_empty() {
            self.slots = vec![InternSlot::default(); Self::INITIAL_CAPACITY];
            self.generation = 1;
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.slots.fill(InternSlot::default());
            self.generation = 1;
        }
    }

    #[inline]
    fn intern<'a>(&mut self, symbols: &mut Vec<&'a str>, text: &'a str) -> u32 {
        if text.is_empty() {
            // symbols[0] MUST be the empty string per the 2.0 spec.
            return 0;
        }
        let hash = crate::hash::hash_bytes(text.as_bytes());
        let tag = (hash >> 48) as u16;
        let mask = self.slots.len() - 1;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "masked to power-of-two table size"
        )]
        let mut idx = (hash as usize) & mask;
        let generation = self.generation;
        loop {
            let slot = self.slots[idx];
            if slot.generation != generation {
                if (self.len + 1) * 2 > self.slots.len() {
                    self.grow(symbols);
                    return self.insert_new(symbols, text, hash, tag);
                }
                let reference = u32::try_from(symbols.len()).unwrap_or(0);
                symbols.push(text);
                self.slots[idx] = InternSlot {
                    generation,
                    tag,
                    sym_idx: reference,
                };
                self.len += 1;
                return reference;
            }
            if slot.tag == tag && symbols[slot.sym_idx as usize] == text {
                return slot.sym_idx;
            }
            idx = (idx + 1) & mask;
        }
    }

    #[cold]
    fn grow(&mut self, symbols: &[&str]) {
        let new_cap = (self.slots.len() * 2).max(Self::INITIAL_CAPACITY);
        self.slots = vec![InternSlot::default(); new_cap];
        self.generation = 1;
        let mask = new_cap - 1;
        for (sym_idx, text) in symbols.iter().enumerate().skip(1) {
            let hash = crate::hash::hash_bytes(text.as_bytes());
            let tag = (hash >> 48) as u16;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "masked to power-of-two table size"
            )]
            let mut idx = (hash as usize) & mask;
            while self.slots[idx].generation == 1 {
                idx = (idx + 1) & mask;
            }
            self.slots[idx] = InternSlot {
                generation: 1,
                tag,
                sym_idx: u32::try_from(sym_idx).unwrap_or(0),
            };
        }
    }

    #[cold]
    fn insert_new<'a>(
        &mut self,
        symbols: &mut Vec<&'a str>,
        text: &'a str,
        hash: u64,
        tag: u16,
    ) -> u32 {
        let mask = self.slots.len() - 1;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "masked to power-of-two table size"
        )]
        let mut idx = (hash as usize) & mask;
        let generation = self.generation;
        while self.slots[idx].generation == generation {
            idx = (idx + 1) & mask;
        }
        let reference = u32::try_from(symbols.len()).unwrap_or(0);
        symbols.push(text);
        self.slots[idx] = InternSlot {
            generation,
            tag,
            sym_idx: reference,
        };
        self.len += 1;
        reference
    }
}

/// Reusable buffers for the v2 encoder, held across batches by the sender
/// task so steady state allocates nothing per series.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct V2Scratch {
    /// Flat stream of symbol refs for the whole batch, in series order —
    /// replaces the former per-series `labels_refs: Vec<u32>`.
    refs: Vec<u32>,
    /// Per-series encoded size of the packed `labels_refs` field,
    /// accumulated while pass 1 touches each ref anyway — the write loop
    /// would otherwise re-walk every ref just to sum `varint_len`s.
    packed_lens: Vec<u32>,
    /// Reusable open-addressed interning table (cleared via generation bump).
    intern: InternTable,
}

#[inline]
fn varint_len_u32(value: u32) -> usize {
    if value < 0x4000 {
        1 + usize::from(value >= 0x80)
    } else {
        crate::model::varint_len(u64::from(value))
    }
}

/// Find a label with the same name in `prev_labels` near `position` (checking
/// `position` and ±1 when label count changed by a single inserted/removed
/// label such as `le` between histogram `_bucket` and `_sum`/`_count`).
#[inline]
fn find_prev_label_pos(
    prev_labels: &[crate::model::Label],
    curr_len: usize,
    position: usize,
    name: &str,
) -> Option<usize> {
    if let Some(previous) = prev_labels.get(position)
        && previous.name == name
    {
        return Some(position);
    }
    if curr_len < prev_labels.len()
        && let Some(previous) = prev_labels.get(position + 1)
        && previous.name == name
    {
        return Some(position + 1);
    }
    if curr_len > prev_labels.len()
        && let Some(prev_pos) = position.checked_sub(1)
        && let Some(previous) = prev_labels.get(prev_pos)
        && previous.name == name
    {
        return Some(prev_pos);
    }
    None
}

/// Maximum labels per series handled by the stack-resident `prev_refs` cache
/// in [`encode_v2_into`]. Real series carry ~5–20 labels, so this covers >99.9%
/// of traffic while keeping the cache hot in L1/registers.
const STACK_PREV_LABELS: usize = 32;

/// Single-pass remote-write 2.0 encoder: every distinct label name and
/// value is written once into the symbols table and series carry pairs of
/// symbol indices. Byte-identical to prost-encoding the `WriteRequestV2`
/// the previous implementation built (verified by test), without the
/// intermediate struct: no owned symbol `String`s, no per-series ref
/// `Vec`s — those were 18% of all live allocations.
#[doc(hidden)]
pub fn encode_v2_into(batch: &[TimeSeries], buf: &mut Vec<u8>, scratch: &mut V2Scratch) {
    scratch.refs.clear();
    scratch.packed_lens.clear();
    scratch.packed_lens.reserve(batch.len());
    scratch.intern.clear();
    let mut symbols: Vec<&str> = Vec::with_capacity(1024);
    symbols.push("");

    // Pass 1: intern all strings and collect the flat ref stream.
    // Keep the previous series' refs in a small stack array (`prev_refs`) and
    // maintain `prev_packed` incrementally on same-length runs: unchanged
    // labels touch neither the intern table nor `varint_len_u32`, and each
    // series appends its refs to `scratch.refs` in one bulk copy.
    let mut prev_labels: &[crate::model::Label] = &[];
    let mut prev_refs_start = 0usize;
    let mut prev_refs = [0u32; STACK_PREV_LABELS * 2];
    let mut prev_packed = 0usize;
    let mut total_series_bytes = 0usize;
    for series in batch {
        let base = scratch.refs.len();
        let len = series.labels.len();
        let packed = if len == prev_labels.len() && len <= STACK_PREV_LABELS {
            let mut packed = prev_packed;
            for (pos, (label, prev_label)) in series.labels.iter().zip(prev_labels).enumerate() {
                if prev_label.name != label.name {
                    let old = prev_refs[pos * 2];
                    let new = scratch.intern.intern(&mut symbols, &label.name);
                    prev_refs[pos * 2] = new;
                    packed = packed - varint_len_u32(old) + varint_len_u32(new);
                }
                if prev_label.value != label.value {
                    let old = prev_refs[pos * 2 + 1];
                    let new = scratch.intern.intern(&mut symbols, &label.value);
                    prev_refs[pos * 2 + 1] = new;
                    packed = packed - varint_len_u32(old) + varint_len_u32(new);
                }
            }
            scratch.refs.extend_from_slice(&prev_refs[..len * 2]);
            packed
        } else {
            let mut packed = 0usize;
            for (position, label) in series.labels.iter().enumerate() {
                let (name_ref, value_ref) = if let Some(prev_pos) =
                    find_prev_label_pos(prev_labels, len, position, &label.name)
                {
                    let prev_idx = prev_refs_start + prev_pos * 2;
                    let n = scratch.refs[prev_idx];
                    let v = if prev_labels[prev_pos].value == label.value {
                        scratch.refs[prev_idx + 1]
                    } else {
                        scratch.intern.intern(&mut symbols, &label.value)
                    };
                    (n, v)
                } else {
                    let n = scratch.intern.intern(&mut symbols, &label.name);
                    let v = scratch.intern.intern(&mut symbols, &label.value);
                    (n, v)
                };
                scratch.refs.push(name_ref);
                scratch.refs.push(value_ref);
                packed += varint_len_u32(name_ref) + varint_len_u32(value_ref);
            }
            if len <= STACK_PREV_LABELS {
                prev_refs[..len * 2].copy_from_slice(&scratch.refs[base..base + len * 2]);
            }
            packed
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "packed length of one series' refs is far below 4 GiB"
        )]
        scratch.packed_lens.push(packed as u32);
        // Approximate upper bound for reserve (float sample <= 21 bytes).
        total_series_bytes += packed + 28;
        prev_labels = &series.labels;
        prev_refs_start = base;
        prev_packed = packed;
    }

    write_v2_symbols(&symbols, total_series_bytes, buf);

    let mut frame = [0u8; 256];
    let max_sym = u32::try_from(symbols.len()).unwrap_or(u32::MAX);

    // Field 5: repeated TimeSeriesV2.
    let mut offset = 0usize;
    for (series, &packed) in batch.iter().zip(&scratch.packed_lens) {
        let refs = &scratch.refs[offset..offset + series.labels.len() * 2];
        offset += refs.len();
        if series.histogram.is_none() && packed <= 200 {
            write_v2_float_series_framed(series, refs, packed, max_sym, &mut frame, buf);
        } else {
            write_v2_series_general(series, refs, packed, buf);
        }
    }
}

/// Write Field 4 (`repeated string symbols`) in interning order, pre-reserving
/// `buf` when its spare capacity looks too small for symbols plus series.
fn write_v2_symbols(symbols: &[&str], total_series_bytes: usize, buf: &mut Vec<u8>) {
    use crate::model::{
        put_varint,
        varint_len,
    };

    if buf.capacity().saturating_sub(buf.len()) < symbols.len() * 24 + total_series_bytes {
        let symbols_bytes: usize = symbols
            .iter()
            .map(|s| 1 + varint_len(s.len() as u64) + s.len())
            .sum();
        buf.reserve(symbols_bytes + total_series_bytes);
    }
    for symbol in symbols {
        let len = symbol.len();
        if len < 0x80 {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "len < 0x80 fits in a single varint byte"
            )]
            buf.extend_from_slice(&[0x22, len as u8]);
        } else {
            buf.push(0x22);
            put_varint(len as u64, buf);
        }
        buf.extend_from_slice(symbol.as_bytes());
    }
}

#[cold]
fn write_v2_series_general(series: &TimeSeries, refs: &[u32], packed: u32, buf: &mut Vec<u8>) {
    use crate::model::{
        put_varint,
        put_varint_u32,
        varint_len,
    };

    let mut series_len = 0usize;
    if !refs.is_empty() {
        series_len += 1 + varint_len(u64::from(packed)) + packed as usize;
    }
    let value_len = series.value_wire_len();
    series_len += 1 + varint_len(value_len as u64) + value_len;
    buf.push(0x2a);
    put_varint(series_len as u64, buf);
    // Field 1: packed uint32 labels_refs (omitted when empty, matching
    // prost's packed-repeated encoding).
    if !refs.is_empty() {
        buf.push(0x0a);
        put_varint_u32(packed, buf);
        for &reference in refs {
            put_varint_u32(reference, buf);
        }
    }
    // Field 2 (samples) or 3 (histograms): the series' single value,
    // as a repeated field of one.
    series.put_value(0x12, 0x1a, value_len, buf);
}

/// Write a single float `TimeSeriesV2` (with `packed <= 200`) into a reusable
/// 256-byte stack frame and append it to `buf` in one `extend_from_slice`,
/// eliminating per-varint `Vec::push` capacity checks.
///
/// Uses an auto-vectorizable `u32 -> u8` loop when `max_sym <= 0x80` and a
/// branchless 1-or-2-byte varint encoder when `max_sym <= 0x4000` (>99.9% of
/// real batches).
#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "varint byte masks and max_sym bounds guarantee values fit in u8"
)]
fn write_v2_float_series_framed(
    series: &TimeSeries,
    refs: &[u32],
    packed: u32,
    max_sym: u32,
    frame: &mut [u8; 256],
    buf: &mut Vec<u8>,
) {
    use crate::model::varint_len;

    let value_len = series.sample.wire_len();
    let mut series_len = 1 + varint_len(value_len as u64) + value_len;
    if !refs.is_empty() {
        series_len += 1 + varint_len_u32(packed) + packed as usize;
    }
    let mut pos = 0usize;
    frame[pos] = 0x2a;
    pos += 1;
    write_varint_u64(series_len as u64, frame, &mut pos);
    if !refs.is_empty() {
        frame[pos] = 0x0a;
        pos += 1;
        write_varint_u32(packed, frame, &mut pos);
        if max_sym <= 0x80 {
            for (&reference, dst) in refs.iter().zip(&mut frame[pos..pos + refs.len()]) {
                *dst = reference as u8;
            }
            pos += refs.len();
        } else if max_sym <= 0x4000 {
            for &reference in refs {
                let hi = (reference >> 7) as u8;
                let is_two = usize::from(hi != 0);
                let lo = (reference & 0x7f) as u8 | ((is_two as u8) << 7);
                frame[pos] = lo;
                frame[pos + 1] = hi;
                pos += 1 + is_two;
            }
        } else {
            for &reference in refs {
                write_varint_u32(reference, frame, &mut pos);
            }
        }
    }
    frame[pos] = 0x12;
    pos += 1;
    frame[pos] = value_len as u8;
    pos += 1;
    if series.sample.value != 0.0 {
        frame[pos] = 0x09;
        pos += 1;
        frame[pos..pos + 8].copy_from_slice(&series.sample.value.to_le_bytes());
        pos += 8;
    }
    if series.sample.timestamp != 0 {
        frame[pos] = 0x10;
        pos += 1;
        write_varint_u64(
            u64::from_le_bytes(series.sample.timestamp.to_le_bytes()),
            frame,
            &mut pos,
        );
    }
    buf.extend_from_slice(&frame[..pos]);
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bytes are masked to 7 bits before the cast"
)]
fn write_varint_u64(mut value: u64, dst: &mut [u8], pos: &mut usize) {
    while value >= 0x80 {
        dst[*pos] = (value & 0x7f) as u8 | 0x80;
        *pos += 1;
        value >>= 7;
    }
    dst[*pos] = value as u8;
    *pos += 1;
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "bytes are masked to 7 bits before the cast"
)]
fn write_varint_u32(value: u32, dst: &mut [u8], pos: &mut usize) {
    if value < 0x80 {
        dst[*pos] = value as u8;
        *pos += 1;
    } else if value < 0x4000 {
        dst[*pos] = (value & 0x7f) as u8 | 0x80;
        dst[*pos + 1] = (value >> 7) as u8;
        *pos += 2;
    } else {
        write_varint_u64(u64::from(value), dst, pos);
    }
}

/// Remove native histogram samples, as Prometheus does for an endpoint
/// without `send_native_histograms`. Stale markers of histogram series are
/// float samples and stay.
#[cfg(test)]
fn drop_native_histograms(batch: &mut Vec<TimeSeries>) {
    batch.retain(|series| series.histogram.is_none());
}

/// Split off up to `max_samples` worth of leading series from `pending`.
/// Returns the chunk and the number of samples it holds (one per series).
#[cfg(test)]
fn split_batch(pending: &mut Vec<TimeSeries>, max_samples: usize) -> (Vec<TimeSeries>, usize) {
    let cut = max_samples.min(pending.len());
    let rest = pending.split_off(cut);
    let chunk = std::mem::replace(pending, rest);
    let samples = chunk.len();
    (chunk, samples)
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;
    use crate::model::{
        Label,
        Sample,
        TimeSeriesV2,
        WireHistogram,
        WriteRequest,
        WriteRequestV2,
    };

    /// Reference v2 encoder via the prost-derived types — the previous
    /// production implementation, kept to pin the wire format of
    /// [`encode_v2_into`].
    fn encode_v2(batch: Vec<TimeSeries>) -> WriteRequestV2 {
        let mut symbols: Vec<String> = vec![String::new()];
        let mut index: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
        let mut intern = |symbols: &mut Vec<String>, text: &str| -> u32 {
            if text.is_empty() {
                return 0;
            }
            if let Some(reference) = index.get(text) {
                return *reference;
            }
            let reference = u32::try_from(symbols.len()).unwrap_or(0);
            symbols.push(text.to_owned());
            index.insert(text.to_owned(), reference);
            reference
        };

        let timeseries = batch
            .into_iter()
            .map(|series| {
                let mut labels_refs = Vec::with_capacity(series.labels.len() * 2);
                for label in &series.labels {
                    labels_refs.push(intern(&mut symbols, &label.name));
                    labels_refs.push(intern(&mut symbols, &label.value));
                }
                match &series.histogram {
                    Some(histogram) => TimeSeriesV2 {
                        labels_refs,
                        samples: Vec::new(),
                        histograms: vec![WireHistogram::from_histogram(
                            histogram,
                            series.sample.timestamp,
                        )],
                    },
                    None => TimeSeriesV2 {
                        labels_refs,
                        samples: vec![series.sample],
                        histograms: Vec::new(),
                    },
                }
            })
            .collect();
        WriteRequestV2 {
            symbols,
            timeseries,
        }
    }

    /// The single-pass encoder must be byte-identical to prost-encoding
    /// the reference `WriteRequestV2`, across interning order, shared
    /// symbols, the reserved empty-string ref, packed ref fields, empty
    /// series and skipped default sample fields.
    #[test]
    fn encode_v2_into_matches_reference() {
        let batches: Vec<Vec<TimeSeries>> = vec![
            Vec::new(),
            vec![TimeSeries::default()],
            vec![
                TimeSeries {
                    labels: vec![
                        Label::new("__name__", "http_requests_total"),
                        Label::new("job", "node"),
                        Label::new("empty", ""),
                        Label::new("long", "x".repeat(300)),
                    ],
                    sample: Sample {
                        value: 1027.0,
                        timestamp: 1_395_066_363_000,
                    },
                    identity_hash: 0,
                    histogram: None,
                },
                TimeSeries {
                    labels: vec![
                        Label::new("__name__", "http_requests_total"),
                        Label::new("job", "other"),
                    ],
                    sample: Sample {
                        value: crate::model::stale_nan(),
                        timestamp: -1,
                    },
                    identity_hash: 0,
                    histogram: None,
                },
            ],
            // Native histograms interleaved with float samples.
            crate::model::tests::sample_histograms()
                .into_iter()
                .enumerate()
                .flat_map(|(i, histogram)| {
                    let labels = vec![
                        Label::new("__name__", format!("histogram_{i}")),
                        Label::new("job", "node"),
                    ];
                    [
                        TimeSeries {
                            labels: labels.clone(),
                            sample: Sample {
                                value: 0.0,
                                timestamp: 1_700_000_000_000,
                            },
                            identity_hash: 0,
                            histogram: Some(Box::new(histogram)),
                        },
                        TimeSeries {
                            labels,
                            sample: Sample {
                                value: 3.0,
                                timestamp: 1_700_000_000_000,
                            },
                            identity_hash: 0,
                            histogram: None,
                        },
                    ]
                })
                .collect(),
        ];
        for batch in batches {
            let mut buf = Vec::new();
            let mut scratch = V2Scratch::default();
            encode_v2_into(&batch, &mut buf, &mut scratch);
            let reference = encode_v2(batch).encode_to_vec();
            assert_eq!(buf, reference);
        }
    }

    /// A corpus-scale batch exercises multi-byte varint symbol refs and
    /// length delimiters.
    ///
    /// The corpus is committed (pseudonymized from real scrapes), so this must
    /// run everywhere. It previously skipped when the file was absent, which
    /// meant it only ever ran on the machine holding the private capture.
    #[test]
    fn encode_v2_into_matches_reference_on_large_batch() {
        let body = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pgo-corpus/cilium-agent.prom"),
        )
        .expect("committed corpus is readable");
        let batch = crate::parser::parse(&body, 1_700_000_000_000, true).expect("corpus parses");
        let mut buf = Vec::new();
        let mut scratch = V2Scratch::default();
        encode_v2_into(&batch, &mut buf, &mut scratch);
        let reference = encode_v2(batch).encode_to_vec();
        assert_eq!(buf, reference);
    }

    fn series(name: &str, timestamp: i64) -> TimeSeries {
        TimeSeries {
            labels: vec![Label::new("__name__", name)],
            sample: Sample {
                value: 1.0,
                timestamp,
            },
            identity_hash: 0,
            histogram: None,
        }
    }

    #[test]
    fn drop_native_histograms_keeps_float_samples() {
        let histogram = TimeSeries {
            histogram: Some(Box::default()),
            ..series("h", 1)
        };
        let mut batch = vec![series("a", 1), histogram, series("b", 1)];
        drop_native_histograms(&mut batch);
        assert_eq!(batch, vec![series("a", 1), series("b", 1)]);
    }

    #[test]
    fn split_batch_respects_sample_budget() {
        let mut pending = vec![series("a", 3), series("b", 3), series("c", 3)];
        let (chunk, samples) = split_batch(&mut pending, 2);
        assert_eq!(chunk.len(), 2);
        assert_eq!(samples, 2);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].labels[0].value, "c");
    }

    #[test]
    fn split_batch_takes_all_when_under_budget() {
        let mut pending = vec![series("a", 1), series("b", 1)];
        let (chunk, samples) = split_batch(&mut pending, 100);
        assert_eq!(chunk.len(), 2);
        assert_eq!(samples, 2);
        assert_eq!(pending, Vec::<TimeSeries>::new());
    }

    #[test]
    fn v2_encoding_interns_symbols() {
        let batch = vec![
            TimeSeries {
                labels: vec![Label::new("__name__", "up"), Label::new("job", "node")],
                sample: Sample {
                    value: 1.0,
                    timestamp: 10,
                },
                identity_hash: 0,
                histogram: None,
            },
            TimeSeries {
                labels: vec![Label::new("__name__", "up"), Label::new("job", "other")],
                sample: Sample {
                    value: 0.0,
                    timestamp: 10,
                },
                identity_hash: 0,
                histogram: None,
            },
        ];
        let request = encode_v2(batch);
        // spec: symbols[0] is the empty string
        assert_eq!(request.symbols[0], "");
        // shared strings appear exactly once
        assert_eq!(
            request.symbols.iter().filter(|s| *s == "__name__").count(),
            1
        );
        assert_eq!(request.symbols.iter().filter(|s| *s == "up").count(), 1);
        assert_eq!(request.symbols.iter().filter(|s| *s == "job").count(), 1);
        // refs resolve back to the original label pairs
        let resolve = |refs: &[u32]| -> Vec<(String, String)> {
            refs.chunks(2)
                .map(|pair| {
                    (
                        request.symbols[pair[0] as usize].clone(),
                        request.symbols[pair[1] as usize].clone(),
                    )
                })
                .collect()
        };
        assert_eq!(
            resolve(&request.timeseries[0].labels_refs),
            vec![
                ("__name__".to_owned(), "up".to_owned()),
                ("job".to_owned(), "node".to_owned())
            ]
        );
        assert_eq!(resolve(&request.timeseries[1].labels_refs)[1].1, "other");
        // samples move through untouched
        assert!((request.timeseries[1].samples[0].value - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn v2_empty_label_value_uses_reserved_zero_ref() {
        let batch = vec![TimeSeries {
            labels: vec![Label::new("empty", "")],
            ..TimeSeries::default()
        }];
        let request = encode_v2(batch);
        assert_eq!(request.timeseries[0].labels_refs[1], 0);
    }

    #[test]
    fn v2_roundtrips_protobuf() -> anyhow::Result<()> {
        let request = encode_v2(vec![series("metric_a", 2), series("metric_b", 1)]);
        let decoded = WriteRequestV2::decode(request.encode_to_vec().as_slice())?;
        assert_eq!(decoded, request);
        Ok(())
    }

    #[test]
    fn write_request_roundtrips_protobuf_snappy() -> anyhow::Result<()> {
        // Round-trip through the single-pass encoder and snappy; decoding
        // uses the same prost shadow types as the model parity tests.
        let request = WriteRequest {
            timeseries: vec![series("up", 1)],
        };
        let mut encoded = Vec::new();
        request.encode_into(&mut encoded);
        let compressed = snap::raw::Encoder::new().compress_vec(&encoded)?;
        let decompressed = snap::raw::Decoder::new().decompress_vec(&compressed)?;
        let decoded = crate::model::tests::PbWriteRequest::decode(decompressed.as_slice())?;
        assert_eq!(decoded.timeseries[0].samples[0].timestamp, 1);
        assert_eq!(decoded.timeseries[0].labels[0].value, "up");
        Ok(())
    }

    #[test]
    fn compress_snappy_reuses_scratch_and_matches_compress_vec() -> anyhow::Result<()> {
        let mut encoder = snap::raw::Encoder::new();
        let mut ref_encoder = snap::raw::Encoder::new();
        let mut scratch = Vec::new();
        let corpus = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pgo-corpus/cilium-agent.prom"),
        )?;
        for input in [
            b"".as_slice(),
            b"small payload",
            corpus.as_slice(),
            &corpus[..4096],
        ] {
            let expected = ref_encoder.compress_vec(input)?;
            let actual = compress_snappy(&mut encoder, input, &mut scratch)?;
            assert_eq!(actual, expected.as_slice());
        }
        // Exact-sized Box<[u8]> / Bytes copy avoids retaining compress_vec's
        // ~1.17x uncompressed trailing capacity.
        let vec_cap = ref_encoder.compress_vec(&corpus)?.capacity();
        let exact = Box::<[u8]>::from(compress_snappy(&mut encoder, &corpus, &mut scratch)?);
        assert!(
            exact.len() * 4 < vec_cap,
            "expected >4x capacity reduction: exact={} vec_cap={}",
            exact.len(),
            vec_cap
        );
        Ok(())
    }
}
