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
    collections::VecDeque,
    ops::Range,
    sync::{
        Arc,
        atomic::{
            AtomicU64,
            AtomicUsize,
            Ordering,
        },
    },
    time::Duration,
};

use anyhow::Context as _;
use tokio::{
    sync::mpsc,
    task::{
        JoinHandle,
        JoinSet,
    },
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
    senders: Vec<mpsc::Sender<Arc<SeriesBatch>>>,
    /// Total series dropped because an endpoint queue was full.
    dropped: Arc<AtomicU64>,
    /// Closed automatically when the last handle clone drops so endpoints whose
    /// `rx.recv()` branch is paused at capacity still wake immediately and
    /// begin their bounded shutdown drain.
    _close: Arc<tokio::sync::watch::Sender<()>>,
}

impl RemoteWriteHandle {
    /// Fan a [`SeriesBatch`] out to every endpoint. Non-blocking: a full
    /// endpoint queue drops the batch for that endpoint (logged and counted).
    ///
    /// Wrapping the batch in an [`Arc`] makes multi-endpoint fan-out zero-copy
    /// (atomic refcount increment instead of deep-cloning the batch per
    /// endpoint).
    pub fn send_batch(&self, batch: SeriesBatch) {
        if batch.is_empty() {
            return;
        }
        let Some((last_sender, rest_senders)) = self.senders.split_last() else {
            return;
        };
        let batch = Arc::new(batch);
        for (i, sender) in rest_senders.iter().enumerate() {
            self.try_send_one(i, sender, Arc::clone(&batch));
        }
        self.try_send_one(rest_senders.len(), last_sender, batch);
    }

    fn try_send_one(
        &self,
        endpoint: usize,
        sender: &mpsc::Sender<Arc<SeriesBatch>>,
        payload: Arc<SeriesBatch>,
    ) {
        if let Err(
            mpsc::error::TrySendError::Full(payload) | mpsc::error::TrySendError::Closed(payload),
        ) = sender.try_send(payload)
        {
            let count = payload.len() as u64;
            crate::telemetry::METRICS
                .remote_write_dropped_series_total
                .add(count);
            let total = self.dropped.fetch_add(count, Ordering::Relaxed) + count;
            warn!(
                endpoint,
                dropped = payload.len(),
                total_dropped = total,
                "remote-write queue full or closed; dropping series"
            );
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

/// Pre-built remote-write endpoints ready to spawn without touching the
/// filesystem again.
///
/// Building endpoints during config load / reload eliminates TOCTOU crashes
/// when TLS CA or secret files change while the previous pipeline is draining.
pub struct PreparedEndpoints(Vec<(Endpoint, usize)>);

impl std::fmt::Debug for PreparedEndpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedEndpoints")
            .field("count", &self.0.len())
            .finish()
    }
}

/// Construct and validate every configured remote-write endpoint (HTTP client,
/// TLS/CA files, credentials, headers) without spawning background tasks.
pub fn prepare(configs: &[RemoteWriteConfig]) -> anyhow::Result<PreparedEndpoints> {
    let mut prepared = Vec::with_capacity(configs.len());
    for config in configs {
        prepared.push((Endpoint::new(config)?, queue_slots(config)));
    }
    Ok(PreparedEndpoints(prepared))
}

/// Validate that every configured remote-write endpoint can construct its HTTP
/// client, TLS configuration (including CA files), and credentials without
/// spawning background tasks.
pub fn validate_endpoints(configs: &[RemoteWriteConfig]) -> anyhow::Result<()> {
    let _ = prepare(configs)?;
    Ok(())
}

/// Spawn one sender task per previously prepared remote-write endpoint.
///
/// Infallible once [`prepare`] succeeded. Dropping all clones of the returned
/// handle closes the queues; the tasks flush what they hold and exit — await
/// the join handles for a clean shutdown.
#[must_use]
pub fn spawn_prepared(prepared: PreparedEndpoints) -> (RemoteWriteHandle, Vec<JoinHandle<()>>) {
    let mut senders = Vec::with_capacity(prepared.0.len());
    let mut tasks = Vec::with_capacity(prepared.0.len());
    let (close_tx, close_rx) = tokio::sync::watch::channel(());
    for (endpoint, slots) in prepared.0 {
        let (tx, rx) = mpsc::channel(slots);
        senders.push(tx);
        tasks.push(tokio::spawn(endpoint.run(rx, close_rx.clone())));
    }
    (
        RemoteWriteHandle {
            senders,
            dropped: Arc::new(AtomicU64::new(0)),
            _close: Arc::new(close_tx),
        },
        tasks,
    )
}

/// Spawn one sender task per remote-write endpoint.
///
/// Dropping all clones of the returned handle closes the queues; the tasks
/// flush what they hold and exit — await the join handles for a clean
/// shutdown.
pub fn spawn(
    configs: &[RemoteWriteConfig],
) -> anyhow::Result<(RemoteWriteHandle, Vec<JoinHandle<()>>)> {
    Ok(spawn_prepared(prepare(configs)?))
}

/// The queue is bounded in batches, but `queue_config.capacity` is in
/// samples; scrape batches are typically hundreds of samples, so dividing by
/// a nominal batch size keeps memory in the same ballpark as Prometheus.
fn queue_slots(config: &RemoteWriteConfig) -> usize {
    (config.queue_config.capacity / 100).max(16)
}

struct PendingChunk {
    batch: Arc<SeriesBatch>,
    offset: usize,
}

/// Zero-merge FIFO queue of incoming [`SeriesBatch`] chunks.
///
/// Enqueueing a batch is O(1) (`VecDeque::push_back` of an `Arc`, zero string
/// hashing or label copying); slicing out up to `max_samples_per_send` advances
/// `offset` in place and drops exhausted chunks without re-interning or
/// compacting tail remainders.
#[derive(Default)]
struct PendingQueue {
    chunks: VecDeque<PendingChunk>,
    total_series: usize,
}

impl PendingQueue {
    #[inline]
    fn len(&self) -> usize {
        self.total_series
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.total_series == 0
    }

    #[inline]
    fn push(&mut self, batch: Arc<SeriesBatch>) {
        if batch.is_empty() {
            return;
        }
        self.total_series += batch.len();
        self.chunks.push_back(PendingChunk { batch, offset: 0 });
    }

    fn take_up_to(&mut self, max: usize, out: &mut Vec<(Arc<SeriesBatch>, Range<usize>)>) -> usize {
        out.clear();
        let mut taken = 0usize;
        while taken < max {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            let avail = front.batch.len() - front.offset;
            let need = max - taken;
            if avail <= need {
                if let Some(chunk) = self.chunks.pop_front() {
                    let end = chunk.batch.len();
                    out.push((chunk.batch, chunk.offset..end));
                    taken += avail;
                }
            } else {
                let start = front.offset;
                let end = start + need;
                front.offset = end;
                out.push((Arc::clone(&front.batch), start..end));
                taken += need;
            }
        }
        self.total_series -= taken;
        taken
    }
}

/// Immutable HTTP delivery state shared across concurrent in-flight delivery
/// tasks for a single endpoint.
struct HttpSender {
    name: String,
    url: reqwest::Url,
    protocol: ProtobufMessage,
    client: reqwest::Client,
    min_backoff: Duration,
    max_backoff: Duration,
    /// Number of in-flight delivery tasks currently backing off after a
    /// recoverable error (429/5xx/transport). While > 0, the endpoint pauses
    /// dispatching new batches to avoid hammering a struggling receiver or
    /// letting newer scrapes overtake a retrying batch.
    retrying: AtomicUsize,
}

/// RAII guard keeping [`HttpSender::retrying`] balanced across retries and
/// task cancellation.
struct RetryingGuard<'a> {
    counter: &'a AtomicUsize,
    active: bool,
}

impl<'a> RetryingGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        Self {
            counter,
            active: false,
        }
    }

    fn mark_retrying(&mut self) {
        if !self.active {
            self.counter.fetch_add(1, Ordering::Relaxed);
            self.active = true;
        }
    }
}

impl Drop for RetryingGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

struct Endpoint {
    sender: Arc<HttpSender>,
    send_native_histograms: bool,
    write_relabel_configs: Vec<RelabelConfig>,
    capacity: usize,
    max_in_flight: usize,
    max_samples_per_send: usize,
    batch_send_deadline: Duration,
    remote_timeout: Duration,
}

const HEADER_RW_VERSION: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-prometheus-remote-write-version");
const HEADER_SAMPLES_WRITTEN: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-prometheus-remote-write-samples-written");
const HEADER_HISTOGRAMS_WRITTEN: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-prometheus-remote-write-histograms-written");

impl Endpoint {
    fn new(config: &RemoteWriteConfig) -> anyhow::Result<Self> {
        let parsed_url = reqwest::Url::parse(&config.url);
        // The URL may embed `user:password@`; never put that in logs.
        let name = config.name.clone().unwrap_or_else(|| match &parsed_url {
            Ok(url) => crate::config::redact_url(url),
            Err(_) => "<invalid url>".to_owned(),
        });
        let url = parsed_url.with_context(|| format!("remote_write {name}: invalid url"))?;
        let credentials = Credentials::resolve(
            config.basic_auth.as_ref(),
            config.authorization.as_ref(),
            config.bearer_token.as_deref(),
            None,
        )
        .with_context(|| format!("remote_write {name}: resolving credentials"))?;

        let mut default_headers = reqwest::header::HeaderMap::new();
        for (key, value) in &config.headers {
            if crate::config::RESERVED_REMOTE_WRITE_HEADERS.contains(&key.to_lowercase().as_str()) {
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

        let sender = Arc::new(HttpSender {
            name,
            url,
            protocol: config.protobuf_message,
            client,
            min_backoff: config.queue_config.min_backoff.as_duration(),
            max_backoff: config.queue_config.max_backoff.as_duration(),
            retrying: AtomicUsize::new(0),
        });

        Ok(Self {
            sender,
            send_native_histograms: config.send_native_histograms,
            write_relabel_configs: config.write_relabel_configs.clone(),
            capacity: config.queue_config.capacity,
            max_in_flight: config.queue_config.max_shards.max(1),
            max_samples_per_send: config.queue_config.max_samples_per_send.max(1),
            batch_send_deadline: config
                .queue_config
                .batch_send_deadline
                .as_duration()
                .max(Duration::from_millis(1)),
            remote_timeout: config.remote_timeout.as_duration(),
        })
    }

    fn filter_for_endpoint(&self, batch: Arc<SeriesBatch>) -> Option<Arc<SeriesBatch>> {
        if batch.is_empty() {
            return None;
        }
        if self.send_native_histograms || batch.histograms.is_empty() {
            return Some(batch);
        }
        let mut owned = match Arc::try_unwrap(batch) {
            Ok(batch) => batch,
            Err(shared) => (*shared).clone(),
        };
        owned.drop_native_histograms();
        if owned.is_empty() {
            None
        } else {
            Some(Arc::new(owned))
        }
    }

    fn dispatch_ready(
        &self,
        pending: &mut PendingQueue,
        taken: &mut Vec<(Arc<SeriesBatch>, Range<usize>)>,
        state: &mut SenderScratch,
        in_flight: &mut JoinSet<()>,
        deadline_due: &mut bool,
    ) -> bool {
        let mut dispatched_any = false;
        while in_flight.len() < self.max_in_flight
            && self.sender.retrying.load(Ordering::Relaxed) == 0
        {
            // A full queue is ready too: with `capacity < max_samples_per_send`
            // it would otherwise stop receiving (dropping scrapes upstream)
            // until the next `batch_send_deadline` tick.
            let ready = pending.len() >= self.max_samples_per_send.min(self.capacity.max(1))
                || (*deadline_due && !pending.is_empty());
            if !ready {
                break;
            }
            pending.take_up_to(self.max_samples_per_send, taken);
            let payload = self.encode_taken(taken, state);
            taken.clear();
            if pending.is_empty() {
                *deadline_due = false;
            }
            if let Some(payload) = payload {
                let sender = Arc::clone(&self.sender);
                in_flight.spawn(async move {
                    sender.deliver(payload).await;
                });
                dispatched_any = true;
            }
        }
        dispatched_any
    }

    async fn run(
        self,
        mut rx: mpsc::Receiver<Arc<SeriesBatch>>,
        mut close_rx: tokio::sync::watch::Receiver<()>,
    ) {
        info!(
            endpoint = self.sender.name,
            max_in_flight = self.max_in_flight,
            "remote-write sender started"
        );
        let mut pending = PendingQueue::default();
        let mut state = SenderScratch::default();
        let mut taken: Vec<(Arc<SeriesBatch>, Range<usize>)> = Vec::new();
        let mut in_flight: JoinSet<()> = JoinSet::new();
        let mut deadline = tokio::time::interval_at(
            tokio::time::Instant::now() + self.batch_send_deadline,
            self.batch_send_deadline,
        );
        deadline.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut deadline_due = false;

        loop {
            let accept_more = pending.is_empty() || pending.len() < self.capacity;
            let arm_deadline = !pending.is_empty() && !deadline_due;
            tokio::select! {
                biased;
                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    if let Err(err) = joined {
                        error!(
                            endpoint = self.sender.name,
                            %err,
                            "remote-write delivery task panicked"
                        );
                    }
                    if self.dispatch_ready(
                        &mut pending,
                        &mut taken,
                        &mut state,
                        &mut in_flight,
                        &mut deadline_due,
                    ) {
                        deadline.reset();
                    }
                }
                received = rx.recv(), if accept_more => match received {
                    Some(batch) => {
                        let was_empty = pending.is_empty();
                        if let Some(batch) = self.filter_for_endpoint(batch) {
                            pending.push(batch);
                            if self.dispatch_ready(
                                &mut pending,
                                &mut taken,
                                &mut state,
                                &mut in_flight,
                                &mut deadline_due,
                            ) || was_empty
                            {
                                deadline.reset();
                            }
                        }
                    }
                    None => break,
                },
                // When `pending` is at capacity (`!accept_more`), `rx.recv()` is
                // disabled; watching `close_rx` wakes immediately on handle drop
                // so shutdown enters the bounded drain without waiting for a
                // stuck in-flight delivery to finish.
                _ = close_rx.changed(), if !accept_more => {
                    while let Ok(batch) = rx.try_recv() {
                        if let Some(batch) = self.filter_for_endpoint(batch) {
                            pending.push(batch);
                        }
                    }
                    break;
                }
                _ = deadline.tick(), if arm_deadline => {
                    deadline_due = true;
                    if self.dispatch_ready(
                        &mut pending,
                        &mut taken,
                        &mut state,
                        &mut in_flight,
                        &mut deadline_due,
                    ) {
                        deadline.reset();
                    }
                }
            }
        }

        // Clean shutdown: flush every queued sample and wait for all in-flight
        // deliveries to finish before exiting (aborting if delivery stalls).
        self.drain_on_shutdown(&mut pending, &mut taken, &mut state, &mut in_flight)
            .await;
        info!(endpoint = self.sender.name, "remote-write sender stopped");
    }

    /// Flush queued batches and await in-flight deliveries on shutdown.
    ///
    /// Uses a progress-based stall timeout (`remote_timeout.max(10s)`) that
    /// resets whenever any delivery task completes: healthy queues making
    /// steady progress (and slow healthy requests within `remote_timeout`)
    /// finish draining cleanly, while unreachable or persistently retrying
    /// endpoints that stop making progress are aborted instead of deadlocking
    /// shutdown or config reload.
    async fn drain_on_shutdown(
        &self,
        pending: &mut PendingQueue,
        taken: &mut Vec<(Arc<SeriesBatch>, Range<usize>)>,
        state: &mut SenderScratch,
        in_flight: &mut JoinSet<()>,
    ) {
        const MIN_SHUTDOWN_STALL_TIMEOUT: Duration = Duration::from_secs(10);
        let stall_timeout = self.remote_timeout.max(MIN_SHUTDOWN_STALL_TIMEOUT);

        while !pending.is_empty() || !in_flight.is_empty() {
            if !pending.is_empty() {
                let mut deadline_due = true;
                if self.dispatch_ready(pending, taken, state, in_flight, &mut deadline_due) {
                    continue;
                }
            }
            if in_flight.is_empty() {
                break;
            }
            match tokio::time::timeout(stall_timeout, in_flight.join_next()).await {
                Ok(Some(Ok(()))) => {}
                Ok(Some(Err(err))) => {
                    error!(
                        endpoint = self.sender.name,
                        %err,
                        "remote-write delivery task panicked"
                    );
                }
                Ok(None) => break,
                Err(_) => {
                    warn!(
                        endpoint = self.sender.name,
                        pending_series = pending.len(),
                        in_flight = in_flight.len(),
                        stall_timeout_secs = stall_timeout.as_secs(),
                        "remote-write shutdown drain stalled; aborting remaining deliveries"
                    );
                    in_flight.abort_all();
                    while in_flight.join_next().await.is_some() {}
                    return;
                }
            }
        }
    }

    fn encode_segments_proto(
        &self,
        segments: &[(&SeriesBatch, Range<usize>)],
        state: &mut SenderScratch,
    ) {
        state.proto_buf.clear();
        match self.sender.protocol {
            ProtobufMessage::WriteRequestV1 => {
                SeriesBatch::encode_v1_segments(segments, &mut state.proto_buf);
            }
            ProtobufMessage::WriteRequestV2 => {
                SeriesBatch::encode_v2_segments(segments, &mut state.proto_buf, &mut state.v2);
            }
        }
    }

    fn encode_taken(
        &self,
        taken: &[(Arc<SeriesBatch>, Range<usize>)],
        state: &mut SenderScratch,
    ) -> Option<EncodedPayload> {
        let (series_count, histogram_count) = if self.write_relabel_configs.is_empty() {
            let series_count: usize = taken.iter().map(|(_, r)| r.len()).sum();
            if series_count == 0 {
                return None;
            }
            let histogram_count: u64 = taken
                .iter()
                .map(|(b, r)| b.histogram_count(r.clone()))
                .sum();
            let segs: Vec<(&SeriesBatch, Range<usize>)> =
                taken.iter().map(|(b, r)| (b.as_ref(), r.clone())).collect();
            self.encode_segments_proto(&segs, state);
            (series_count, histogram_count)
        } else if relabel::BatchRelabeler::is_filter_only(&self.write_relabel_configs) {
            // Zero-copy fast path for keep/drop/keepequal/dropequal rules:
            // evaluate directly on each segment's arena and encode surviving
            // contiguous runs without re-interning strings, copying labels,
            // cloning histograms, or re-sorting. Falls back to the general path
            // only if a surviving series contains an empty-valued label that
            // relabeling must strip.
            let mut filtered: Vec<(&SeriesBatch, Range<usize>)> = Vec::with_capacity(taken.len());
            let mut series_count = 0usize;
            let mut histogram_count = 0u64;
            let clean = filter_taken_segments(
                taken,
                &self.write_relabel_configs,
                &mut state.relabel,
                &mut filtered,
                &mut series_count,
                &mut histogram_count,
            );
            if clean {
                if series_count == 0 {
                    return None;
                }
                self.encode_segments_proto(&filtered, state);
                (series_count, histogram_count)
            } else {
                self.encode_general_relabel(taken, state)?
            }
        } else {
            self.encode_general_relabel(taken, state)?
        };

        let written = Written {
            samples: series_count as u64 - histogram_count,
            histograms: histogram_count,
        };
        let compressed: bytes::Bytes = match compress_snappy(
            &mut state.encoder,
            &state.proto_buf,
            &mut state.compress_buf,
        ) {
            Ok(compressed) => bytes::Bytes::copy_from_slice(compressed),
            Err(err) => {
                crate::telemetry::METRICS
                    .remote_write_failed_batches_total
                    .inc();
                error!(
                    endpoint = self.sender.name,
                    %err,
                    "snappy compression failed; dropping batch"
                );
                return None;
            }
        };
        Some(EncodedPayload {
            compressed,
            written,
            series_count,
        })
    }
    fn encode_general_relabel(
        &self,
        taken: &[(Arc<SeriesBatch>, Range<usize>)],
        state: &mut SenderScratch,
    ) -> Option<(usize, u64)> {
        relabel_taken_segments(taken, &self.write_relabel_configs, state);
        let series_count = state.relabel_out.len();
        if series_count == 0 {
            return None;
        }
        let histogram_count = state.relabel_out.histogram_count(0..series_count);
        state.proto_buf.clear();
        match self.sender.protocol {
            ProtobufMessage::WriteRequestV1 => {
                state
                    .relabel_out
                    .encode_v1_into(0..series_count, &mut state.proto_buf);
            }
            ProtobufMessage::WriteRequestV2 => {
                state.relabel_out.encode_v2_into(
                    0..series_count,
                    &mut state.proto_buf,
                    &mut state.v2,
                );
            }
        }
        Some((series_count, histogram_count))
    }
}

impl HttpSender {
    async fn deliver(&self, payload: EncodedPayload) {
        let mut backoff = self.min_backoff;
        let mut attempt = 0u32;
        let mut retrying_guard = RetryingGuard::new(&self.retrying);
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
                Err(SendError::Recoverable {
                    message,
                    retry_after,
                }) => {
                    retrying_guard.mark_retrying();
                    crate::telemetry::METRICS.remote_write_retries_total.inc();
                    // Honor server-supplied `Retry-After` beyond `max_backoff`
                    // (default 5s) up to a 5-minute ceiling so rate-limiting
                    // receivers are not hammered.
                    let retry_after_cap = self.max_backoff.max(Duration::from_mins(5));
                    let delay =
                        retry_after.map_or(backoff, |ra| ra.max(backoff).min(retry_after_cap));
                    warn!(
                        endpoint = self.name,
                        attempt,
                        backoff_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        error = message,
                        "remote-write failed; retrying"
                    );
                    tokio::time::sleep(delay).await;
                    backoff = backoff.saturating_mul(2).min(self.max_backoff);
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
            .map_err(|err| SendError::Recoverable {
                message: err.to_string(),
                retry_after: None,
            })?;
        let status = response.status();
        if status.is_success() {
            // Remote-write 2.0 receivers report what they actually wrote;
            // a 2xx with fewer samples written than sent is a partial write
            // that would otherwise be silent (the failure mode of
            // grafana/mimir#12622/#13576). On 2xx other than 202 Accepted,
            // omitted written-count headers mean 0 written (also catching a
            // legacy v1.0 receiver silently ignoring a v2.0 payload).
            if self.protocol == ProtobufMessage::WriteRequestV2
                && status != reqwest::StatusCode::ACCEPTED
            {
                for (header, sent, kind) in [
                    (&HEADER_SAMPLES_WRITTEN, sent.samples, "samples"),
                    (&HEADER_HISTOGRAMS_WRITTEN, sent.histograms, "histograms"),
                ] {
                    if sent == 0 {
                        continue;
                    }
                    let written = response
                        .headers()
                        .get(header)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(0);
                    if written < sent {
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
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_retry_after(s, std::time::SystemTime::now()));
        let detail = read_error_body(response).await;
        let message = format!("HTTP {status}: {}", detail.trim());
        if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            Err(SendError::Recoverable {
                message,
                retry_after,
            })
        } else {
            Err(SendError::Unrecoverable(message))
        }
    }
}

/// Read at most [`MAX_ERROR_BODY_LEN`] bytes of an error response body, like
/// Prometheus' `maxErrMsgLen`: a proxy's multi-MB HTML error page must not be
/// buffered by every in-flight task and logged on every retry.
const MAX_ERROR_BODY_LEN: usize = 1024;

async fn read_error_body(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_ERROR_BODY_LEN {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(MAX_ERROR_BODY_LEN - body.len());
                body.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// Parse an RFC 9110 §10.2.3 `Retry-After` header: either delta-seconds
/// (`"120"`) or an IMF-fixdate (`"Wed, 21 Oct 2026 07:28:00 GMT"`).
fn parse_retry_after(value: &str, now: std::time::SystemTime) -> Option<Duration> {
    let trimmed = value.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let target_unix_secs = parse_imf_fixdate(trimmed)?;
    let now_secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map_or(0, |d| d.as_secs());
    Some(Duration::from_secs(
        target_unix_secs.saturating_sub(now_secs),
    ))
}

/// Parse an RFC 9110 IMF-fixdate (`"Sun, 06 Nov 1994 08:49:37 GMT"`) into
/// seconds since the Unix epoch.
fn parse_imf_fixdate(text: &str) -> Option<u64> {
    // Format: "Day, DD Mon YYYY HH:MM:SS GMT"
    let rest = text.split_once(", ")?.1;
    let mut parts = rest.split_ascii_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month: u32 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year_str = parts.next()?;
    if year_str.len() != 4 || !year_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year_str.parse().ok()?;
    let time = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let mut hms = time.split(':');
    let hour: u64 = hms.next()?.parse().ok()?;
    let minute: u64 = hms.next()?.parse().ok()?;
    let second: u64 = hms.next()?.parse().ok()?;
    if hms.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Howard Hinnant's `days_from_civil` algorithm (UTC proleptic Gregorian).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = u64::try_from(y.rem_euclid(400)).ok()?;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .checked_mul(146_097)?
        .checked_add(i64::try_from(doe).ok()?)?
        .checked_sub(719_468)?;
    let secs = u64::try_from(days).ok()?.checked_mul(86_400)?;
    secs.checked_add(hour * 3600 + minute * 60 + second)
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
    relabel_old_labels: Vec<LabelRef>,
    relabel_remap: Vec<u32>,
    relabel_out: SeriesBatch,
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
            relabel_old_labels: Vec::new(),
            relabel_remap: Vec::new(),
            relabel_out: SeriesBatch::default(),
            sort: SortScratch::default(),
        }
    }
}

/// Zero-copy filter for filter-only `write_relabel_configs` (`Keep`, `Drop`,
/// `KeepEqual`, `DropEqual`): evaluates rules directly against each segment's
/// `SeriesBatch` and coalesces surviving series into contiguous ranges.
///
/// Returns `false` if any surviving series contains an empty-valued label
/// (`label.value == 0`) that must be stripped by the general relabel path.
fn filter_taken_segments<'a>(
    taken: &'a [(Arc<SeriesBatch>, Range<usize>)],
    configs: &[RelabelConfig],
    relabeler: &mut relabel::BatchRelabeler,
    out: &mut Vec<(&'a SeriesBatch, Range<usize>)>,
    series_count: &mut usize,
    histogram_count: &mut u64,
) -> bool {
    out.clear();
    *series_count = 0;
    *histogram_count = 0;
    for (batch, range) in taken {
        if range.is_empty() {
            continue;
        }
        relabeler.prepare_readonly(configs, &batch.arena);
        if relabeler.drops_all() {
            continue;
        }
        let mut run_start: Option<usize> = None;
        for idx in range.clone() {
            let entry = &batch.series[idx];
            let labels = batch.entry_labels(entry);
            if relabeler.keep_readonly(labels, &batch.arena, configs) {
                if labels.is_empty() || labels.iter().any(|l| l.value == 0) {
                    return false;
                }
                *series_count += 1;
                if entry.histogram_idx != 0 {
                    *histogram_count += 1;
                }
                if run_start.is_none() {
                    run_start = Some(idx);
                }
            } else if let Some(start) = run_start.take() {
                out.push((batch.as_ref(), start..idx));
            }
        }
        if let Some(start) = run_start {
            out.push((batch.as_ref(), start..range.end));
        }
    }
    true
}

fn relabel_taken_segments(
    taken: &[(Arc<SeriesBatch>, Range<usize>)],
    configs: &[RelabelConfig],
    state: &mut SenderScratch,
) {
    state.relabel_out.clear();
    state.relabel_interner.clear();
    for (batch, range) in taken {
        state.relabel_out.append_batch_range(
            batch,
            range.clone(),
            &mut state.relabel_interner,
            &mut state.relabel_remap,
        );
    }
    state
        .relabel
        .prepare(configs, &state.relabel_out.arena, &state.relabel_interner);
    std::mem::swap(&mut state.relabel_old_labels, &mut state.relabel_out.labels);
    state.relabel_out.labels.clear();
    state
        .relabel_out
        .labels
        .reserve(state.relabel_old_labels.len());
    let preserves_order = relabel::BatchRelabeler::preserves_label_order(configs);
    if !preserves_order {
        state.sort.reset();
    }
    let mut write_idx = 0usize;
    let total = state.relabel_out.series.len();
    for read_idx in 0..total {
        let entry = &state.relabel_out.series[read_idx];
        let start = entry.label_start as usize;
        let histogram_idx = entry.histogram_idx;
        let sample = entry.sample.clone();
        let identity_hash = entry.identity_hash;
        state.relabel_labels.clear();
        state
            .relabel_labels
            .extend_from_slice(&state.relabel_old_labels[start..start + entry.label_len as usize]);
        if !state.relabel.process(
            &mut state.relabel_labels,
            &mut state.relabel_out.arena,
            &mut state.relabel_interner,
            configs,
        ) || state.relabel_labels.is_empty()
        {
            continue;
        }
        let label_start = u32::try_from(state.relabel_out.labels.len()).unwrap_or(u32::MAX);
        let label_len = u32::try_from(state.relabel_labels.len()).unwrap_or(u32::MAX);
        if preserves_order {
            state
                .relabel_out
                .labels
                .extend_from_slice(&state.relabel_labels);
        } else {
            state.sort.push_sorted(
                &state.relabel_out.arena,
                &state.relabel_labels,
                &mut state.relabel_out.labels,
            );
        }
        state.relabel_out.series[write_idx] = SeriesEntry {
            label_start,
            label_len,
            histogram_idx,
            has_explicit_timestamp: false,
            sample,
            identity_hash,
        };
        write_idx += 1;
    }
    state.relabel_out.series.truncate(write_idx);
}

/// Benchmark helper comparing zero-copy filter-only `write_relabel_configs`
/// encoding against the general merge-relabel-encode path.
#[doc(hidden)]
#[derive(Default)]
pub struct BenchWriteRelabelScratch(SenderScratch);

#[cfg(test)]
impl BenchWriteRelabelScratch {
    pub(crate) fn encoded_bytes(&self) -> &[u8] {
        &self.0.proto_buf
    }
}

impl std::fmt::Debug for BenchWriteRelabelScratch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BenchWriteRelabelScratch")
            .finish_non_exhaustive()
    }
}

#[doc(hidden)]
pub fn bench_write_relabel_v2(
    taken: &[(Arc<SeriesBatch>, Range<usize>)],
    configs: &[RelabelConfig],
    scratch: &mut BenchWriteRelabelScratch,
    force_general: bool,
) -> usize {
    let state = &mut scratch.0;
    state.proto_buf.clear();
    if !force_general && relabel::BatchRelabeler::is_filter_only(configs) {
        let mut filtered = Vec::with_capacity(taken.len());
        let mut series_count = 0usize;
        let mut histogram_count = 0u64;
        if filter_taken_segments(
            taken,
            configs,
            &mut state.relabel,
            &mut filtered,
            &mut series_count,
            &mut histogram_count,
        ) {
            SeriesBatch::encode_v2_segments(&filtered, &mut state.proto_buf, &mut state.v2);
            return state.proto_buf.len();
        }
    }
    relabel_taken_segments(taken, configs, state);
    let count = state.relabel_out.len();
    state
        .relabel_out
        .encode_v2_into(0..count, &mut state.proto_buf, &mut state.v2);
    state.proto_buf.len()
}

enum SendError {
    Recoverable {
        message: String,
        retry_after: Option<Duration>,
    },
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

    #[test]
    fn pending_queue_slices_across_chunks_without_copying() {
        let b1 = Arc::new(SeriesBatch::from_timeseries(&[
            series("a0", 1),
            series("a1", 1),
            series("a2", 1),
        ]));
        let b2 = Arc::new(SeriesBatch::from_timeseries(&[
            series("b0", 2),
            series("b1", 2),
            series("b2", 2),
            series("b3", 2),
        ]));
        let b1_ptr = Arc::as_ptr(&b1);
        let b2_ptr = Arc::as_ptr(&b2);

        let mut q = PendingQueue::default();
        q.push(Arc::new(SeriesBatch::default()));
        assert!(q.is_empty());
        q.push(b1);
        q.push(b2);
        assert_eq!(q.len(), 7);

        let mut taken = Vec::new();
        assert_eq!(q.take_up_to(5, &mut taken), 5);
        assert_eq!(taken.len(), 2);
        assert_eq!(Arc::as_ptr(&taken[0].0), b1_ptr);
        assert_eq!(taken[0].1, 0..3);
        assert_eq!(Arc::as_ptr(&taken[1].0), b2_ptr);
        assert_eq!(taken[1].1, 0..2);
        assert_eq!(q.len(), 2);

        assert_eq!(q.take_up_to(5, &mut taken), 2);
        assert_eq!(taken.len(), 1);
        assert_eq!(Arc::as_ptr(&taken[0].0), b2_ptr);
        assert_eq!(taken[0].1, 2..4);
        assert!(q.is_empty());
    }

    #[test]
    fn send_batch_fans_out_zero_copy_arc_to_multiple_endpoints() {
        let (tx1, mut rx1) = mpsc::channel(4);
        let (tx2, mut rx2) = mpsc::channel(4);
        let (close_tx, _close_rx) = tokio::sync::watch::channel(());
        let handle = RemoteWriteHandle {
            senders: vec![tx1, tx2],
            dropped: Arc::new(AtomicU64::new(0)),
            _close: Arc::new(close_tx),
        };
        let batch = SeriesBatch::from_timeseries(&[series("up", 1), series("down", 2)]);
        handle.send_batch(batch);

        let a = rx1.try_recv().expect("endpoint 1 received batch");
        let b = rx2.try_recv().expect("endpoint 2 received batch");
        assert!(
            Arc::ptr_eq(&a, &b),
            "multi-endpoint fan-out must share the same SeriesBatch allocation"
        );
        assert_eq!(a.len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_delivery_runs_in_parallel_and_pauses_on_retry() -> anyhow::Result<()> {
        use tokio::{
            io::{
                AsyncReadExt as _,
                AsyncWriteExt as _,
            },
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let active = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let received_requests = Arc::new(AtomicUsize::new(0));
        let fail_first = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let srv_active = Arc::clone(&active);
        let srv_max = Arc::clone(&max_concurrent);
        let srv_received = Arc::clone(&received_requests);
        let srv_fail = Arc::clone(&fail_first);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let active = Arc::clone(&srv_active);
                let max_concurrent = Arc::clone(&srv_max);
                let received = Arc::clone(&srv_received);
                let fail_first = Arc::clone(&srv_fail);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers =
                                String::from_utf8_lossy(&raw[..header_end]).to_lowercase();
                            let content_len: usize = headers
                                .lines()
                                .find_map(|line| line.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            if raw.len() >= header_end + 4 + content_len {
                                break;
                            }
                        }
                    }

                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_concurrent.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    active.fetch_sub(1, Ordering::SeqCst);

                    if fail_first.swap(false, Ordering::SeqCst) {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbusy",
                            )
                            .await;
                    } else {
                        received.fetch_add(1, Ordering::SeqCst);
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });

        let cfg: RemoteWriteConfig = serde_saphyr::from_str(&format!(
            "
url: http://{addr}/api/v1/write
protobuf_message: io.prometheus.write.v2.Request
queue_config:
  max_shards: 4
  max_samples_per_send: 2
  capacity: 64
  batch_send_deadline: 200ms
  min_backoff: 15ms
  max_backoff: 30ms
"
        ))?;

        let (handle, tasks) = spawn(&[cfg])?;
        // Send 6 full batches of 2 series (12 series total): first request gets
        // 503 and retries; after recovery, subsequent batches fly concurrently.
        for i in 0..6 {
            handle.send_batch(SeriesBatch::from_timeseries(&[
                series(&format!("m_{i}_0"), 100 + i),
                series(&format!("m_{i}_1"), 100 + i),
            ]));
        }
        drop(handle);
        for task in tasks {
            task.await?;
        }
        server.abort();

        assert_eq!(received_requests.load(Ordering::SeqCst), 6);
        assert!(
            max_concurrent.load(Ordering::SeqCst) >= 2,
            "expected concurrent HTTP deliveries, max_concurrent={}",
            max_concurrent.load(Ordering::SeqCst)
        );
        Ok(())
    }

    fn labeled_series(name: &str, env: &str, job: &str, value: f64, timestamp: i64) -> TimeSeries {
        TimeSeries {
            labels: vec![
                Label::new("__name__", name),
                Label::new("env", env),
                Label::new("job", job),
            ],
            sample: Sample { value, timestamp },
            identity_hash: 0,
            histogram: None,
        }
    }

    #[test]
    fn filter_only_write_relabel_matches_general_path_byte_for_byte() {
        let b1 = Arc::new(SeriesBatch::from_timeseries(&[
            labeled_series("go_gc_duration_seconds", "prod", "app", 1.0, 1_000),
            labeled_series("http_requests_total", "prod", "app", 2.0, 1_000),
            labeled_series("http_errors_total", "dev", "app", 3.0, 1_000),
            labeled_series("http_latency_count", "prod", "prod", 4.0, 1_000),
        ]));
        let b2 = Arc::new(SeriesBatch::from_timeseries(&[
            labeled_series("http_requests_total", "prod", "api", 5.0, 2_000),
            labeled_series("go_goroutines", "prod", "api", 6.0, 2_000),
        ]));

        let rulesets = [
            r#"
- source_labels: [__name__]
  regex: "go_.*"
  action: drop
- source_labels: [env]
  regex: "prod"
  action: keep
"#,
            r"
- source_labels: [env]
  target_label: job
  action: dropequal
",
            r#"
- source_labels: [absent_label]
  regex: "must_match"
  action: keep
"#,
        ];

        for yaml in rulesets {
            let configs: Vec<RelabelConfig> = serde_saphyr::from_str(yaml).expect("valid yaml");
            assert!(relabel::BatchRelabeler::is_filter_only(&configs));
            for taken in [
                vec![(Arc::clone(&b1), 0..b1.len())],
                vec![
                    (Arc::clone(&b1), 0..b1.len()),
                    (Arc::clone(&b2), 0..b2.len()),
                ],
            ] {
                let mut state_fast = SenderScratch::default();
                let mut filtered = Vec::new();
                let mut fast_count = 0usize;
                let mut fast_hists = 0u64;
                filter_taken_segments(
                    &taken,
                    &configs,
                    &mut state_fast.relabel,
                    &mut filtered,
                    &mut fast_count,
                    &mut fast_hists,
                );
                let mut fast_v2 = Vec::new();
                let mut fast_v1 = Vec::new();
                if fast_count > 0 {
                    SeriesBatch::encode_v2_segments(&filtered, &mut fast_v2, &mut state_fast.v2);
                    SeriesBatch::encode_v1_segments(&filtered, &mut fast_v1);
                }

                let mut state_gen = SenderScratch::default();
                relabel_taken_segments(&taken, &configs, &mut state_gen);
                let gen_count = state_gen.relabel_out.len();
                let mut gen_v2 = Vec::new();
                let mut gen_v1 = Vec::new();
                if gen_count > 0 {
                    state_gen.relabel_out.encode_v2_into(
                        0..gen_count,
                        &mut gen_v2,
                        &mut state_gen.v2,
                    );
                    state_gen
                        .relabel_out
                        .encode_v1_into(0..gen_count, &mut gen_v1);
                }

                assert_eq!(fast_count, gen_count);
                assert_eq!(fast_v2, gen_v2, "RW2 mismatch for rules:\n{yaml}");
                assert_eq!(fast_v1, gen_v1, "RW1 mismatch for rules:\n{yaml}");
            }
        }
    }

    #[test]
    fn write_relabel_dropping_all_labels_drops_series() {
        let batch = Arc::new(SeriesBatch::from_timeseries(&[labeled_series(
            "http_requests_total",
            "prod",
            "app",
            1.0,
            1_000,
        )]));
        let configs: Vec<RelabelConfig> = serde_saphyr::from_str(
            r#"
- action: labeldrop
  regex: ".*"
"#,
        )
        .expect("valid yaml");
        let taken = vec![(batch, 0..1)];
        let mut state = SenderScratch::default();
        relabel_taken_segments(&taken, &configs, &mut state);
        assert!(
            state.relabel_out.is_empty(),
            "0-label series after write_relabel_configs must be dropped"
        );
    }

    #[test]
    fn parse_retry_after_handles_delta_seconds_and_imf_fixdate() {
        let now = std::time::UNIX_EPOCH + Duration::from_mins(29_876_127); // 2026-10-21T07:27:00Z
        assert_eq!(
            parse_retry_after(" 45 ", now),
            Some(Duration::from_secs(45))
        );
        // 60 seconds in the future: 2026-10-21T07:28:00Z.
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2026 07:28:00 GMT", now),
            Some(Duration::from_secs(60))
        );
        // Past HTTP-date saturates to 0s.
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("not-a-date", now), None);
        // Out-of-range / overflowing years must return None instead of
        // panicking.
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 100000000000000000 07:28:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after("Wed, 21 Jan -9223372036854775808 07:28:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 1969 07:28:00 GMT", now),
            None
        );
    }

    #[test]
    fn filter_only_write_relabel_falls_back_on_zero_label_series() {
        let batch = Arc::new(SeriesBatch::from_timeseries(&[TimeSeries {
            labels: Vec::new(),
            sample: Sample {
                value: 1.0,
                timestamp: 1_000,
            },
            identity_hash: 0,
            histogram: None,
        }]));
        let configs: Vec<RelabelConfig> = serde_saphyr::from_str(
            r#"
- source_labels: [job]
  regex: "drop_me"
  action: drop
"#,
        )
        .expect("valid yaml");
        assert!(relabel::BatchRelabeler::is_filter_only(&configs));
        let taken = vec![(batch, 0..1)];
        let mut state = SenderScratch::default();
        let mut filtered = Vec::new();
        let mut count = 0usize;
        let mut hists = 0u64;
        assert!(
            !filter_taken_segments(
                &taken,
                &configs,
                &mut state.relabel,
                &mut filtered,
                &mut count,
                &mut hists,
            ),
            "0-label series must trigger fallback to general path so it is dropped"
        );
        relabel_taken_segments(&taken, &configs, &mut state);
        assert!(state.relabel_out.is_empty());
    }
}
