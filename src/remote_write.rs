//! Prometheus remote-write 1.0 and 2.0 sender.
//!
//! One sender task per configured endpoint. Each scrape's samples arrive as
//! one batch keyed by its target. The scrape side drops and counts a batch
//! when the endpoint already queues `capacity * max_shards` series, like
//! Prometheus' per-shard buffers. Batches are routed to one of `max_shards`
//! shards by target, accumulated until `max_samples_per_send` or
//! `batch_send_deadline`, then encoded as a snappy-compressed protobuf
//! `WriteRequest` (1.0) or `Request` (2.0).
//!
//! Ordering: a series always comes from one target, and a target's batches
//! stay in one shard's FIFO. A shard only sends the next batch once every
//! request of the previous one has finished, so a newer sample can never
//! overtake an older one (receivers reject out-of-order samples with a 400
//! that drops the whole request). Requests carrying chunks of one and the
//! same batch may run concurrently: a scrape holds each series once.
//!
//! Retry semantics follow Prometheus: retry forever with exponential backoff
//! on 5xx and transport errors, never retry 4xx (the batch is dropped and
//! logged). A 429 is retried (honouring `Retry-After`) only with
//! `queue_config.retry_on_http_429`, which is off by default.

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

/// One scrape's batch on its way to an endpoint, with the key that orders it.
struct QueuedBatch {
    /// The target's identity: batches with the same key are delivered in
    /// order.
    key: u64,
    batch: Arc<SeriesBatch>,
}

/// The sending side of one endpoint's queue.
#[derive(Debug, Clone)]
struct EndpointQueue {
    name: Arc<str>,
    tx: mpsc::UnboundedSender<QueuedBatch>,
    /// Series queued for the endpoint but not yet handed to a request. The
    /// channel itself is unbounded; this count bounds its memory.
    queued: Arc<AtomicUsize>,
    limit: usize,
}

impl EndpointQueue {
    /// Reserve room for `series`. A batch larger than the whole limit is still
    /// accepted into an empty queue, or a big target could never be sent.
    fn try_reserve(&self, series: usize) -> bool {
        self.queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                let after = queued.saturating_add(series);
                (queued == 0 || after <= self.limit).then_some(after)
            })
            .is_ok()
    }
}

/// Cheap-to-clone handle used by scrape loops to fan samples out to all
/// configured remote-write endpoints. The default handle has no endpoints.
#[derive(Debug, Clone, Default)]
pub struct RemoteWriteHandle {
    queues: Vec<EndpointQueue>,
    /// Total series dropped because an endpoint queue was full.
    dropped: Arc<AtomicU64>,
}

/// Batches sent through a [`capture_handle`], for tests.
#[cfg(test)]
pub(crate) struct CapturedBatches(mpsc::UnboundedReceiver<QueuedBatch>);

#[cfg(test)]
impl CapturedBatches {
    /// Every batch sent so far.
    pub(crate) fn drain(&mut self) -> Vec<Arc<SeriesBatch>> {
        std::iter::from_fn(|| self.0.try_recv().ok())
            .map(|queued| queued.batch)
            .collect()
    }
}

/// A handle with one unbounded queue that the caller reads directly.
#[cfg(test)]
pub(crate) fn capture_handle() -> (RemoteWriteHandle, CapturedBatches) {
    let (tx, rx) = mpsc::unbounded_channel();
    let queue = EndpointQueue {
        name: Arc::from("capture"),
        tx,
        queued: Arc::new(AtomicUsize::new(0)),
        limit: usize::MAX,
    };
    (
        RemoteWriteHandle {
            queues: vec![queue],
            dropped: Arc::new(AtomicU64::new(0)),
        },
        CapturedBatches(rx),
    )
}

impl RemoteWriteHandle {
    /// Fan one scrape's [`SeriesBatch`] out to every endpoint. `key`
    /// identifies the target the batch came from: batches with the same key
    /// are delivered in order. Non-blocking: an endpoint whose queue is full
    /// drops the batch (logged and counted).
    ///
    /// Wrapping the batch in an [`Arc`] makes multi-endpoint fan-out zero-copy
    /// (atomic refcount increment instead of deep-cloning the batch per
    /// endpoint).
    pub fn send_batch(&self, key: u64, batch: SeriesBatch) {
        if batch.is_empty() || self.queues.is_empty() {
            return;
        }
        let series = batch.len();
        let batch = Arc::new(batch);
        for queue in &self.queues {
            if !queue.try_reserve(series) {
                self.record_drop(queue, series, "remote-write queue full; dropping series");
                continue;
            }
            let queued = QueuedBatch {
                key,
                batch: Arc::clone(&batch),
            };
            if queue.tx.send(queued).is_err() {
                queue.queued.fetch_sub(series, Ordering::AcqRel);
                self.record_drop(queue, series, "remote-write queue closed; dropping series");
            }
        }
    }

    fn record_drop(&self, queue: &EndpointQueue, series: usize, message: &'static str) {
        let count = series as u64;
        crate::telemetry::METRICS
            .remote_write_dropped_series_total
            .add(count);
        let total = self.dropped.fetch_add(count, Ordering::Relaxed) + count;
        warn!(
            endpoint = &*queue.name,
            dropped = series,
            total_dropped = total,
            "{message}"
        );
    }

    /// Fan owned [`TimeSeries`] out to every endpoint (used by self-monitoring
    /// and public callers), all under one ordering key.
    pub fn send(&self, batch: Vec<TimeSeries>) {
        if batch.is_empty() || self.queues.is_empty() {
            return;
        }
        self.send_batch(0, SeriesBatch::from_timeseries_owned(batch));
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
pub struct PreparedEndpoints(Vec<(Endpoint, RemoteWriteConfig)>);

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
        prepared.push((Endpoint::new(config)?, config.clone()));
    }
    Ok(PreparedEndpoints(prepared))
}

/// Completion of an endpoint's sender task. Cloneable, so every successor
/// sending to the same URL can wait for it.
type TaskDone = futures::future::Shared<futures::future::BoxFuture<'static, ()>>;

fn task_done(task: JoinHandle<()>) -> TaskDone {
    use futures::FutureExt as _;
    // A panicked task is done too.
    task.map(|_| ()).boxed().shared()
}

/// Start an endpoint's sender task and return its queue.
///
/// The task delivers nothing before every task in `after` finished: those
/// are senders to the same URL still draining after a reload, and their
/// older samples must reach the receiver first. Scrapes queue meanwhile.
fn spawn_endpoint(
    endpoint: Endpoint,
    after: Vec<TaskDone>,
    dropped: Arc<AtomicU64>,
) -> (EndpointQueue, JoinHandle<()>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(0));
    let queue = EndpointQueue {
        name: Arc::from(endpoint.sender.name.as_str()),
        tx,
        queued: Arc::clone(&queued),
        limit: endpoint.queue_limit,
    };
    let task = tokio::spawn(async move {
        for previous in after {
            previous.await;
        }
        EndpointRunner::new(endpoint, queued, dropped).run(rx).await;
    });
    (queue, task)
}

/// Spawn one sender task per previously prepared remote-write endpoint.
///
/// Infallible once [`prepare`] succeeded. Dropping all clones of the returned
/// handle closes the queues; the tasks flush what they hold and exit — await
/// the join handles for a clean shutdown.
#[must_use]
fn spawn_prepared(prepared: PreparedEndpoints) -> (RemoteWriteHandle, Vec<JoinHandle<()>>) {
    let mut queues = Vec::with_capacity(prepared.0.len());
    let mut tasks = Vec::with_capacity(prepared.0.len());
    let dropped = Arc::new(AtomicU64::new(0));
    for (endpoint, _config) in prepared.0 {
        let (queue, task) = spawn_endpoint(endpoint, Vec::new(), Arc::clone(&dropped));
        queues.push(queue);
        tasks.push(task);
    }
    (RemoteWriteHandle { queues, dropped }, tasks)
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

/// An endpoint of the new configuration during [`RemoteWriteManager::apply`].
enum Slot {
    Kept(RunningEndpoint),
    New(Endpoint, RemoteWriteConfig),
}

struct RunningEndpoint {
    config: RemoteWriteConfig,
    /// Credential-stripped canonical receiver URL used to order draining
    /// predecessors against their replacements across reloads.
    ordering_url: String,
    queue: EndpointQueue,
    task: TaskDone,
}

/// Canonical URL identifying the remote-write receiver across reloads:
/// strips embedded userinfo credentials and relies on `reqwest::Url`'s
/// normalization (lowercase scheme/host, elided default ports).
fn endpoint_ordering_key(url: &reqwest::Url) -> String {
    if url.username().is_empty() && url.password().is_none() {
        return url.as_str().to_owned();
    }
    let mut normalized = url.clone();
    let _ = normalized.set_username("");
    let _ = normalized.set_password(None);
    normalized.into()
}

/// Owns the running remote-write senders across config reloads.
///
/// Like Prometheus' `ApplyConfig`, an endpoint whose configuration did not
/// change keeps its sender task and everything it has queued; only new or
/// changed endpoints start fresh, and removed ones drain in the background.
#[derive(Default)]
pub struct RemoteWriteManager {
    running: Vec<RunningEndpoint>,
    /// Removed or changed senders still draining, by URL.
    stopping: Vec<(String, TaskDone)>,
    dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for RemoteWriteManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteWriteManager")
            .field("running", &self.running.len())
            .field("stopping", &self.stopping.len())
            .finish_non_exhaustive()
    }
}

impl RemoteWriteManager {
    /// Switch to `prepared`, reusing running senders with an identical
    /// configuration, and return a handle to the new set.
    ///
    /// Drop every handle from the previous `apply` promptly afterwards: a
    /// removed or changed endpoint only finishes draining (and its
    /// successor only starts) once no handle can enqueue to it anymore.
    pub fn apply(&mut self, prepared: PreparedEndpoints) -> RemoteWriteHandle {
        let mut previous = std::mem::take(&mut self.running);
        let slots: Vec<_> = prepared
            .0
            .into_iter()
            .map(|(endpoint, config)| {
                match previous.iter().position(|running| running.config == config) {
                    Some(pos) => {
                        let running = previous.swap_remove(pos);
                        info!(
                            endpoint = &*running.queue.name,
                            "remote_write configuration unchanged; keeping its queue"
                        );
                        Slot::Kept(running)
                    }
                    None => Slot::New(endpoint, config),
                }
            })
            .collect();
        // Senders still draining from earlier reloads count too: an
        // endpoint removed and re-added must not overtake its old queue.
        self.stopping
            .retain(|(_, task)| futures::FutureExt::now_or_never(task.clone()).is_none());
        self.stopping.extend(previous.into_iter().map(|removed| {
            info!(
                endpoint = &*removed.queue.name,
                "remote_write endpoint removed or changed; draining it"
            );
            drop(removed.queue);
            (removed.ordering_url, removed.task)
        }));
        for slot in slots {
            let running = match slot {
                Slot::Kept(running) => running,
                Slot::New(endpoint, config) => {
                    // Changed headers, name, auth (including URL userinfo),
                    // ...: same receiver, so wait for every old sender to that
                    // URL to drain first. Several new endpoints may share a
                    // URL (e.g. one per tenant): each waits for all of them.
                    let ordering_url = endpoint_ordering_key(&endpoint.sender.url);
                    let after = self
                        .stopping
                        .iter()
                        .filter(|(url, _)| *url == ordering_url)
                        .map(|(_, task)| task.clone())
                        .collect();
                    let (queue, task) = spawn_endpoint(endpoint, after, Arc::clone(&self.dropped));
                    RunningEndpoint {
                        config,
                        ordering_url,
                        queue,
                        task: task_done(task),
                    }
                }
            };
            self.running.push(running);
        }
        RemoteWriteHandle {
            queues: self
                .running
                .iter()
                .map(|running| running.queue.clone())
                .collect(),
            dropped: Arc::clone(&self.dropped),
        }
    }

    /// Series dropped because a queue was full or a shutdown drain stalled,
    /// across all reloads.
    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Close every queue and wait for all senders to flush and exit, returning
    /// the final dropped-series count. Every handle must be dropped first.
    pub async fn shutdown(self) -> u64 {
        let dropped = self.dropped;
        let mut tasks: Vec<TaskDone> = self.stopping.into_iter().map(|(_, task)| task).collect();
        for running in self.running {
            drop(running.queue);
            tasks.push(running.task);
        }
        for task in tasks {
            task.await;
        }
        dropped.load(Ordering::Relaxed)
    }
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

    /// The batch at the front of the queue.
    fn front(&self) -> Option<&Arc<SeriesBatch>> {
        self.chunks.front().map(|chunk| &chunk.batch)
    }

    /// Like [`Self::take_up_to`], but never past the front batch.
    fn take_front_batch(
        &mut self,
        max: usize,
        out: &mut Vec<(Arc<SeriesBatch>, Range<usize>)>,
    ) -> usize {
        let Some(front) = self.chunks.front() else {
            out.clear();
            return 0;
        };
        let remaining = front.batch.len() - front.offset;
        self.take_up_to(max.min(remaining), out)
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

/// Delivery tasks in flight, with the shard each one belongs to and the
/// series it carries.
#[derive(Default)]
struct InFlight {
    tasks: JoinSet<()>,
    shard_of: std::collections::HashMap<tokio::task::Id, (usize, usize)>,
}

impl InFlight {
    /// Series in requests that have not finished yet.
    fn series(&self) -> usize {
        self.shard_of.values().map(|&(_, series)| series).sum()
    }
}

#[derive(Default)]
struct Shard {
    pending: PendingQueue,
    in_flight: usize,
    /// Set when `batch_send_deadline` elapses while this shard has pending
    /// series; scoped per shard so one busy shard never defeats batching on
    /// unrelated idle shards.
    deadline_due: bool,
    /// Set while every in-flight request of this shard carries part of this
    /// one batch: more of its chunks may go out concurrently when the batch
    /// has no explicit timestamps (each series appears at most once with the
    /// scrape timestamp), but nothing queued after it.
    in_flight_batch: Option<Arc<SeriesBatch>>,
}

/// An endpoint's pending batches, split into shards by ordering key.
struct ShardedQueue {
    shards: Vec<Shard>,
    /// Round-robin start for [`EndpointRunner::dispatch_ready`].
    cursor: usize,
    /// Series pending across all shards.
    total: usize,
    /// Shared with the [`EndpointQueue`] that reserved room for them.
    queued: Arc<AtomicUsize>,
}

impl ShardedQueue {
    fn new(shards: usize, queued: Arc<AtomicUsize>) -> Self {
        Self {
            shards: (0..shards.max(1)).map(|_| Shard::default()).collect(),
            cursor: 0,
            total: 0,
            queued,
        }
    }

    fn len(&self) -> usize {
        self.total
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.total == 0
    }

    fn push(&mut self, key: u64, batch: Arc<SeriesBatch>) {
        // The remainder is below `shards.len()`, so it always fits.
        let index = usize::try_from(key % self.shards.len() as u64).unwrap_or(0);
        self.total += batch.len();
        self.shards[index].pending.push(batch);
    }

    /// Mark every currently non-empty shard eligible to flush below
    /// `max_samples_per_send`.
    fn mark_deadline_due(&mut self) {
        for shard in &mut self.shards {
            if !shard.pending.is_empty() {
                shard.deadline_due = true;
            }
        }
    }

    /// Give back `series` reserved by the sender once they leave the queue.
    fn release(&self, series: usize) {
        if series > 0 {
            self.queued.fetch_sub(series, Ordering::AcqRel);
        }
    }

    /// Take the next chunk of shard `index` into `out` if it may be sent now,
    /// returning the number of series taken.
    fn take_ready(
        &mut self,
        index: usize,
        max: usize,
        flush: bool,
        out: &mut Vec<(Arc<SeriesBatch>, Range<usize>)>,
    ) -> Option<usize> {
        let shard = &mut self.shards[index];
        if shard.pending.is_empty() {
            shard.deadline_due = false;
            return None;
        }
        let taken = if shard.in_flight == 0 {
            if shard.pending.len() < max && !(flush || shard.deadline_due) {
                return None;
            }
            let taken = shard.pending.take_up_to(max, out);
            shard.deadline_due = false;
            // A chunk that is part of a batch with more left lets the rest of
            // that batch follow concurrently, unless the batch carries
            // explicit timestamps (where one series may span chunks with
            // ascending timestamps and must stay ordered).
            shard.in_flight_batch = match (out.as_slice(), shard.pending.front()) {
                ([(batch, _)], Some(front))
                    if Arc::ptr_eq(batch, front)
                        && !batch.series.iter().any(|e| e.has_explicit_timestamp) =>
                {
                    Some(Arc::clone(batch))
                }
                _ => None,
            };
            taken
        } else {
            // Busy: only more of the batch already in flight may go out (its
            // tail right away, since nothing else can join it).
            match (&shard.in_flight_batch, shard.pending.front()) {
                (Some(current), Some(front)) if Arc::ptr_eq(current, front) => {
                    shard.pending.take_front_batch(max, out)
                }
                _ => return None,
            }
        };
        shard.in_flight += 1;
        self.total -= taken;
        Some(taken)
    }

    /// A request of shard `index` finished (or never started).
    fn finish(&mut self, index: usize) {
        let shard = &mut self.shards[index];
        shard.in_flight = shard.in_flight.saturating_sub(1);
        if shard.in_flight == 0 {
            shard.in_flight_batch = None;
        }
    }
}

/// Immutable HTTP delivery state shared across concurrent in-flight delivery
/// tasks for a single endpoint.
struct HttpSender {
    name: String,
    url: reqwest::Url,
    protocol: ProtobufMessage,
    client: crate::auth::TlsClient,
    credentials: Credentials,
    min_backoff: Duration,
    max_backoff: Duration,
    /// `queue_config.retry_on_http_429`: whether a 429 is recoverable.
    retry_on_rate_limit: bool,
    /// Number of in-flight delivery tasks currently backing off after a
    /// recoverable error (5xx/transport, 429 if configured). While > 0, the
    /// endpoint pauses dispatching new batches to avoid hammering a struggling
    /// receiver or letting newer scrapes overtake a retrying batch.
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
    /// Most series queued before new batches are dropped: `capacity` per
    /// shard, as in Prometheus.
    queue_limit: usize,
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

        // The client is rebuilt when the CA file changes; credentials are
        // applied per request so rotated secret files take effect.
        let timeout = config.remote_timeout.as_duration();
        let tls = config.tls_config.clone();
        let client = crate::auth::TlsClient::new(&config.tls_config, move |ca| {
            crate::auth::build_client_with_headers(timeout, &tls, default_headers.clone(), ca)
        })
        .with_context(|| format!("remote_write {name}: building client"))?;

        let sender = Arc::new(HttpSender {
            name,
            url,
            protocol: config.protobuf_message,
            client,
            credentials,
            min_backoff: config.queue_config.min_backoff.as_duration(),
            max_backoff: config.queue_config.max_backoff.as_duration(),
            retry_on_rate_limit: config.queue_config.retry_on_http_429,
            retrying: AtomicUsize::new(0),
        });

        Ok(Self {
            sender,
            send_native_histograms: config.send_native_histograms,
            write_relabel_configs: config.write_relabel_configs.clone(),
            queue_limit: config
                .queue_config
                .capacity
                .max(1)
                .saturating_mul(config.queue_config.max_shards.max(1)),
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
}

/// Stateful event loop for one remote-write endpoint task.
struct EndpointRunner {
    endpoint: Endpoint,
    queue: ShardedQueue,
    taken: Vec<(Arc<SeriesBatch>, Range<usize>)>,
    scratch: SenderScratch,
    in_flight: InFlight,
    dropped: Arc<AtomicU64>,
}

impl EndpointRunner {
    fn new(endpoint: Endpoint, queued: Arc<AtomicUsize>, dropped: Arc<AtomicU64>) -> Self {
        let queue = ShardedQueue::new(endpoint.max_in_flight, queued);
        Self {
            endpoint,
            queue,
            taken: Vec::new(),
            scratch: SenderScratch::default(),
            in_flight: InFlight::default(),
            dropped,
        }
    }

    /// Start requests for every shard that is ready, while fewer than
    /// `max_in_flight` are running and no request is backing off.
    fn dispatch_ready(&mut self, flush: bool) {
        let shard_count = self.queue.shards.len();
        let mut idle_passes = 0;
        while self.in_flight.tasks.len() < self.endpoint.max_in_flight
            && self.endpoint.sender.retrying.load(Ordering::Relaxed) == 0
            && idle_passes < shard_count
        {
            let index = self.queue.cursor;
            self.queue.cursor = (self.queue.cursor + 1) % shard_count;
            let Some(taken_series) = self.queue.take_ready(
                index,
                self.endpoint.max_samples_per_send,
                flush,
                &mut self.taken,
            ) else {
                idle_passes += 1;
                continue;
            };
            idle_passes = 0;
            self.queue.release(taken_series);
            let payload = self.endpoint.encode_taken(&self.taken, &mut self.scratch);
            self.taken.clear();
            match payload {
                Some(payload) => {
                    let series = payload.series_count;
                    let sender = Arc::clone(&self.endpoint.sender);
                    let task = self.in_flight.tasks.spawn(async move {
                        sender.deliver(payload).await;
                    });
                    self.in_flight.shard_of.insert(task.id(), (index, series));
                }
                // Nothing survived write relabeling: no request in flight.
                None => self.queue.finish(index),
            }
        }
    }

    /// Bookkeeping for a finished delivery task.
    fn delivery_finished(&mut self, joined: Result<(tokio::task::Id, ()), tokio::task::JoinError>) {
        let id = match joined {
            Ok((id, ())) => id,
            Err(err) => {
                error!(
                    endpoint = self.endpoint.sender.name,
                    %err,
                    "remote-write delivery task panicked or was aborted"
                );
                err.id()
            }
        };
        if let Some((shard, _)) = self.in_flight.shard_of.remove(&id) {
            self.queue.finish(shard);
        }
    }

    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<QueuedBatch>) {
        info!(
            endpoint = self.endpoint.sender.name,
            max_in_flight = self.endpoint.max_in_flight,
            "remote-write sender started"
        );
        let mut deadline = tokio::time::interval_at(
            tokio::time::Instant::now() + self.endpoint.batch_send_deadline,
            self.endpoint.batch_send_deadline,
        );
        deadline.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                Some(joined) = self.in_flight.tasks.join_next_with_id(), if !self.in_flight.tasks.is_empty() => {
                    self.delivery_finished(joined);
                }
                received = rx.recv() => match received {
                    Some(queued) => {
                        let series = queued.batch.len();
                        match self.endpoint.filter_for_endpoint(queued.batch) {
                            Some(batch) => {
                                // Dropped native histograms leave the queue now.
                                self.queue.release(series - batch.len());
                                self.queue.push(queued.key, batch);
                            }
                            None => self.queue.release(series),
                        }
                    }
                    None => break,
                },
                _ = deadline.tick() => {
                    self.queue.mark_deadline_due();
                }
            }
            self.dispatch_ready(false);
        }

        // Clean shutdown: flush every queued sample and wait for all in-flight
        // deliveries to finish before exiting (aborting if delivery stalls).
        self.drain_on_shutdown().await;
        info!(
            endpoint = self.endpoint.sender.name,
            "remote-write sender stopped"
        );
    }

    /// Flush queued batches and await in-flight deliveries on shutdown.
    ///
    /// Uses a progress-based stall timeout (`remote_timeout.max(10s)`) that
    /// resets whenever any delivery task completes: healthy queues making
    /// steady progress (and slow healthy requests within `remote_timeout`)
    /// finish draining cleanly, while unreachable or persistently retrying
    /// endpoints that stop making progress are aborted instead of deadlocking
    /// shutdown or config reload.
    async fn drain_on_shutdown(&mut self) {
        const MIN_SHUTDOWN_STALL_TIMEOUT: Duration = Duration::from_secs(10);
        let stall_timeout = self.endpoint.remote_timeout.max(MIN_SHUTDOWN_STALL_TIMEOUT);

        loop {
            self.dispatch_ready(true);
            if self.in_flight.tasks.is_empty() {
                break;
            }
            match tokio::time::timeout(stall_timeout, self.in_flight.tasks.join_next_with_id())
                .await
            {
                Ok(Some(joined)) => self.delivery_finished(joined),
                Ok(None) => break,
                Err(_) => {
                    let pending = self.queue.len();
                    let unsent = self.in_flight.series();
                    warn!(
                        endpoint = self.endpoint.sender.name,
                        pending_series = pending,
                        in_flight_series = unsent,
                        in_flight = self.in_flight.tasks.len(),
                        stall_timeout_secs = stall_timeout.as_secs(),
                        "remote-write shutdown drain stalled; aborting remaining deliveries"
                    );
                    self.in_flight.tasks.abort_all();
                    // A request may still finish (delivered or given up on,
                    // and counted there) before the abort reaches it: only
                    // the aborted ones are dropped here.
                    let mut aborted = 0;
                    while let Some(joined) = self.in_flight.tasks.join_next_with_id().await {
                        if let Err(err) = joined
                            && err.is_cancelled()
                            && let Some((_, series)) = self.in_flight.shard_of.remove(&err.id())
                        {
                            aborted += series;
                        }
                    }
                    let dropped = (pending + aborted) as u64;
                    self.dropped.fetch_add(dropped, Ordering::Relaxed);
                    crate::telemetry::METRICS
                        .remote_write_dropped_series_total
                        .add(dropped);
                    return;
                }
            }
        }
    }
}

impl Endpoint {
    fn encode_segments_proto(
        &self,
        segments: &[(&SeriesBatch, Range<usize>)],
        state: &mut SenderScratch,
    ) {
        encode_segments_proto_with(self.sender.protocol, segments, state);
    }

    fn encode_taken(
        &self,
        taken: &[(Arc<SeriesBatch>, Range<usize>)],
        state: &mut SenderScratch,
    ) -> Option<EncodedPayload> {
        let counts = if self.write_relabel_configs.is_empty() {
            let series: usize = taken.iter().map(|(_, r)| r.len()).sum();
            if series == 0 {
                return None;
            }
            let histograms: u64 = taken
                .iter()
                .map(|(b, r)| b.histogram_count(r.clone()))
                .sum();
            if let [(batch, range)] = taken {
                self.encode_segments_proto(&[(batch.as_ref(), range.clone())], state);
            } else {
                let segs: Vec<(&SeriesBatch, Range<usize>)> =
                    taken.iter().map(|(b, r)| (b.as_ref(), r.clone())).collect();
                self.encode_segments_proto(&segs, state);
            }
            FilterCounts { series, histograms }
        } else {
            encode_relabelled_segments(
                self.sender.protocol,
                taken,
                &self.write_relabel_configs,
                state,
                false,
            )?
        };

        let written = Written {
            samples: counts.series as u64 - counts.histograms,
            histograms: counts.histograms,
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
            series_count: counts.series,
        })
    }
}

fn encode_segments_proto_with(
    protocol: ProtobufMessage,
    segments: &[(&SeriesBatch, Range<usize>)],
    state: &mut SenderScratch,
) {
    state.proto_buf.clear();
    match protocol {
        ProtobufMessage::WriteRequestV1 => {
            SeriesBatch::encode_v1_segments(segments, &mut state.proto_buf);
        }
        ProtobufMessage::WriteRequestV2 => {
            SeriesBatch::encode_v2_segments(segments, &mut state.proto_buf, &mut state.v2);
        }
    }
}

fn encode_relabelled_segments(
    protocol: ProtobufMessage,
    taken: &[(Arc<SeriesBatch>, Range<usize>)],
    configs: &[RelabelConfig],
    state: &mut SenderScratch,
    force_general: bool,
) -> Option<FilterCounts> {
    if !force_general && relabel::BatchRelabeler::is_filter_only(configs) {
        // Zero-copy fast path for keep/drop/keepequal/dropequal rules:
        // evaluate directly on each segment's arena and encode surviving
        // contiguous runs without re-interning strings, copying labels,
        // cloning histograms, or re-sorting. Falls back to the general path
        // only if a surviving series contains an empty-valued label that
        // relabeling must strip.
        let mut filtered: Vec<(&SeriesBatch, Range<usize>)> = Vec::with_capacity(taken.len());
        if let Some(counts) =
            filter_taken_segments(taken, configs, &mut state.relabel, &mut filtered)
        {
            if counts.series == 0 {
                state.proto_buf.clear();
                return None;
            }
            encode_segments_proto_with(protocol, &filtered, state);
            return Some(counts);
        }
    }
    relabel_taken_segments(taken, configs, state);
    let series = state.relabel_out.len();
    if series == 0 {
        state.proto_buf.clear();
        return None;
    }
    let histograms = state.relabel_out.histogram_count(0..series);
    state.proto_buf.clear();
    match protocol {
        ProtobufMessage::WriteRequestV1 => {
            state
                .relabel_out
                .encode_v1_into(0..series, &mut state.proto_buf);
        }
        ProtobufMessage::WriteRequestV2 => {
            state
                .relabel_out
                .encode_v2_into(0..series, &mut state.proto_buf, &mut state.v2);
        }
    }
    Some(FilterCounts { series, histograms })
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
            .credentials
            .apply(self.client.get().post(self.url.clone()))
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
        if status.is_server_error()
            || (self.retry_on_rate_limit && status == reqwest::StatusCode::TOO_MANY_REQUESTS)
        {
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

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn parse_two_ascii_digits(text: &str) -> Option<u32> {
    if text.len() != 2 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parse an RFC 9110 IMF-fixdate (`"Sun, 06 Nov 1994 08:49:37 GMT"`) into
/// seconds since the Unix epoch.
fn parse_imf_fixdate(text: &str) -> Option<u64> {
    // Format: "Day, DD Mon YYYY HH:MM:SS GMT"
    let rest = text.split_once(", ")?.1;
    let mut parts = rest.split_ascii_whitespace();
    let day = parse_two_ascii_digits(parts.next()?)?;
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
    let hour = u64::from(parse_two_ascii_digits(hms.next()?)?);
    let minute = u64::from(parse_two_ascii_digits(hms.next()?)?);
    let second = u64::from(parse_two_ascii_digits(hms.next()?)?);
    if hms.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=days_in_month(year, month)).contains(&day)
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

struct FilterCounts {
    series: usize,
    histograms: u64,
}

/// Zero-copy filter for filter-only `write_relabel_configs` (`Keep`, `Drop`,
/// `KeepEqual`, `DropEqual`): evaluates rules directly against each segment's
/// `SeriesBatch` and coalesces surviving series into contiguous ranges.
///
/// Returns `None` if any surviving series contains an empty-valued label
/// (`label.value == 0`) that must be stripped by the general relabel path.
fn filter_taken_segments<'a>(
    taken: &'a [(Arc<SeriesBatch>, Range<usize>)],
    configs: &[RelabelConfig],
    relabeler: &mut relabel::BatchRelabeler,
    out: &mut Vec<(&'a SeriesBatch, Range<usize>)>,
) -> Option<FilterCounts> {
    out.clear();
    let mut series = 0usize;
    let mut histograms = 0u64;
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
                    return None;
                }
                series += 1;
                if entry.histogram_idx != 0 {
                    histograms += 1;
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
    Some(FilterCounts { series, histograms })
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
        let sample = entry.sample;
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
        let label_start = crate::wire::to_u32(state.relabel_out.labels.len());
        let label_len = crate::wire::to_u32(state.relabel_labels.len());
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
    let _ = encode_relabelled_segments(
        ProtobufMessage::WriteRequestV2,
        taken,
        configs,
        state,
        force_general,
    );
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

/// Reusable open-addressed interning table stored inside [`V2Scratch`],
/// avoiding a per-batch `HashMap` allocation/resize/deallocation.
#[derive(Debug, Default)]
struct InternTable {
    table: crate::wire::ProbeTable,
}

impl InternTable {
    fn clear(&mut self) {
        self.table.clear();
    }

    #[inline]
    fn intern<'a>(&mut self, symbols: &mut Vec<&'a str>, text: &'a str) -> u32 {
        if text.is_empty() {
            // symbols[0] MUST be the empty string per the 2.0 spec.
            return 0;
        }
        self.table.intern(
            symbols,
            text.as_bytes(),
            |syms, idx| syms[idx as usize].as_bytes(),
            Vec::len,
            |syms| {
                let reference = crate::wire::to_u32(syms.len());
                syms.push(text);
                reference
            },
        )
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
        crate::wire::varint_len(u64::from(value))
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
    use crate::wire::{
        varint_len,
        write_v2_symbol_bytes,
    };

    if buf.capacity().saturating_sub(buf.len()) < symbols.len() * 24 + total_series_bytes {
        let symbols_bytes: usize = symbols
            .iter()
            .map(|s| 1 + varint_len(s.len() as u64) + s.len())
            .sum();
        buf.reserve(symbols_bytes + total_series_bytes);
    }
    for symbol in symbols {
        write_v2_symbol_bytes(symbol.as_bytes(), buf);
    }
}

#[cold]
fn write_v2_series_general(series: &TimeSeries, refs: &[u32], packed: u32, buf: &mut Vec<u8>) {
    use crate::wire::{
        TAG1_LEN,
        TAG2_LEN,
        TAG3_LEN,
        TAG5_LEN,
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
    buf.push(TAG5_LEN);
    put_varint(series_len as u64, buf);
    // Field 1: packed uint32 labels_refs (omitted when empty, matching
    // prost's packed-repeated encoding).
    if !refs.is_empty() {
        buf.push(TAG1_LEN);
        put_varint_u32(packed, buf);
        for &reference in refs {
            put_varint_u32(reference, buf);
        }
    }
    // Field 2 (samples) or 3 (histograms): the series' single value,
    // as a repeated field of one.
    series.put_value(TAG2_LEN, TAG3_LEN, value_len, buf);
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
    use crate::wire::{
        TAG1_DOUBLE,
        TAG1_LEN,
        TAG2_LEN,
        TAG2_VARINT,
        TAG5_LEN,
        varint_len,
        write_varint_u32,
        write_varint_u64,
    };

    let value_len = series.sample.wire_len();
    let mut series_len = 1 + varint_len(value_len as u64) + value_len;
    if !refs.is_empty() {
        series_len += 1 + varint_len_u32(packed) + packed as usize;
    }
    let mut pos = 0usize;
    frame[pos] = TAG5_LEN;
    pos += 1;
    write_varint_u64(series_len as u64, frame, &mut pos);
    if !refs.is_empty() {
        frame[pos] = TAG1_LEN;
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
    frame[pos] = TAG2_LEN;
    pos += 1;
    frame[pos] = value_len as u8;
    pos += 1;
    if series.sample.value != 0.0 {
        frame[pos] = TAG1_DOUBLE;
        pos += 1;
        frame[pos..pos + 8].copy_from_slice(&series.sample.value.to_le_bytes());
        pos += 8;
    }
    if series.sample.timestamp != 0 {
        frame[pos] = TAG2_VARINT;
        pos += 1;
        write_varint_u64(series.sample.timestamp.cast_unsigned(), frame, &mut pos);
    }
    buf.extend_from_slice(&frame[..pos]);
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
        let mut batch = SeriesBatch::from_timeseries(&[series("a", 1), histogram, series("b", 1)]);
        batch.drop_native_histograms();
        assert_eq!(batch.to_timeseries(), vec![series("a", 1), series("b", 1)]);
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

    fn test_queue(limit: usize) -> (EndpointQueue, mpsc::UnboundedReceiver<QueuedBatch>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let queue = EndpointQueue {
            name: Arc::from("test"),
            tx,
            queued: Arc::new(AtomicUsize::new(0)),
            limit,
        };
        (queue, rx)
    }

    #[test]
    fn send_batch_fans_out_zero_copy_arc_to_multiple_endpoints() {
        let (q1, mut rx1) = test_queue(16);
        let (q2, mut rx2) = test_queue(16);
        let handle = RemoteWriteHandle {
            queues: vec![q1, q2],
            dropped: Arc::new(AtomicU64::new(0)),
        };
        let batch = SeriesBatch::from_timeseries(&[series("up", 1), series("down", 2)]);
        handle.send_batch(7, batch);

        let a = rx1.try_recv().expect("endpoint 1 received batch");
        let b = rx2.try_recv().expect("endpoint 2 received batch");
        assert!(
            Arc::ptr_eq(&a.batch, &b.batch),
            "multi-endpoint fan-out must share the same SeriesBatch allocation"
        );
        assert_eq!((a.key, a.batch.len()), (7, 2));
    }

    #[test]
    fn queue_limit_counts_series_not_batches() {
        let (queue, mut rx) = test_queue(3);
        let queued = Arc::clone(&queue.queued);
        let handle = RemoteWriteHandle {
            queues: vec![queue],
            dropped: Arc::new(AtomicU64::new(0)),
        };
        let two = || SeriesBatch::from_timeseries(&[series("a", 1), series("b", 1)]);
        handle.send_batch(1, two());
        // 2 + 2 > 3: dropped, counted.
        handle.send_batch(2, two());
        assert_eq!(handle.total_dropped(), 2);
        assert_eq!(queued.load(Ordering::Acquire), 2);
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());

        // A batch larger than the limit still fits an empty queue, or a big
        // target could never be sent.
        queued.store(0, Ordering::Release);
        let big: Vec<TimeSeries> = (0..5).map(|i| series(&format!("s{i}"), 1)).collect();
        handle.send_batch(3, SeriesBatch::from_timeseries(&big));
        assert_eq!(queued.load(Ordering::Acquire), 5);
        assert_eq!(handle.total_dropped(), 2);
    }

    #[test]
    fn sharded_queue_never_lets_a_newer_batch_overtake() {
        let queued = Arc::new(AtomicUsize::new(0));
        let mut queue = ShardedQueue::new(2, queued);
        let batch = |n: usize, ts: i64| {
            let series: Vec<TimeSeries> = (0..n).map(|i| series(&format!("s{i}"), ts)).collect();
            Arc::new(SeriesBatch::from_timeseries(&series))
        };
        let first = batch(5, 1);
        let second = batch(1, 2);
        // Same key, same shard (key 4 % 2 == 0).
        queue.push(4, Arc::clone(&first));
        queue.push(4, Arc::clone(&second));
        let mut out = Vec::new();

        // Chunks of the first batch may run concurrently...
        assert_eq!(queue.take_ready(0, 2, false, &mut out), Some(2));
        assert_eq!(queue.take_ready(0, 2, false, &mut out), Some(2));
        // ...including its short tail, sent without waiting for the deadline.
        assert_eq!(queue.take_ready(0, 2, false, &mut out), Some(1));
        assert!(Arc::ptr_eq(&out[0].0, &first));
        // The second batch waits until every request of the first finished.
        assert_eq!(queue.take_ready(0, 2, true, &mut out), None);
        queue.finish(0);
        queue.finish(0);
        assert_eq!(queue.take_ready(0, 2, true, &mut out), None);
        queue.finish(0);
        assert_eq!(queue.take_ready(0, 2, true, &mut out), Some(1));
        assert!(Arc::ptr_eq(&out[0].0, &second));
        assert!(queue.is_empty());
        // The other shard was never involved.
        assert_eq!(queue.take_ready(1, 2, true, &mut out), None);
    }

    /// A remote-write 1.0 receiver recording every sample timestamp in the
    /// order requests are processed. The first request is held back, so a
    /// sender that does not keep order lets later requests overtake it.
    async fn ordering_receiver() -> anyhow::Result<(
        std::net::SocketAddr,
        Arc<std::sync::Mutex<Vec<i64>>>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    )> {
        use tokio::io::{
            AsyncReadExt as _,
            AsyncWriteExt as _,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let srv_seen = Arc::clone(&seen);
        let srv_max = Arc::clone(&max_concurrent);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = Arc::clone(&srv_seen);
                let max_concurrent = Arc::clone(&srv_max);
                let active = Arc::clone(&active);
                let first = Arc::clone(&first);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let body_start = loop {
                        let Ok(n) = stream.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&raw[..end]).to_lowercase();
                            let len: usize = headers
                                .lines()
                                .find_map(|line| line.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            if raw.len() >= end + 4 + len {
                                break end + 4;
                            }
                        }
                    };
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_concurrent.fetch_max(current, Ordering::SeqCst);
                    if first.swap(false, Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    let body = snap::raw::Decoder::new()
                        .decompress_vec(&raw[body_start..])
                        .expect("snappy body");
                    let request = crate::model::tests::PbWriteRequest::decode(body.as_slice())
                        .expect("write request");
                    {
                        let mut seen = seen.lock().expect("lock");
                        for series in &request.timeseries {
                            seen.extend(series.samples.iter().map(|s| s.timestamp));
                        }
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        Ok((addr, seen, max_concurrent, server))
    }

    fn ordering_config(addr: std::net::SocketAddr) -> anyhow::Result<RemoteWriteConfig> {
        Ok(serde_saphyr::from_str(&format!(
            "
url: http://{addr}/api/v1/write
queue_config:
  max_shards: 8
  max_samples_per_send: 1
  batch_send_deadline: 20ms
"
        ))?)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn samples_of_one_target_arrive_in_order() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let (addr, seen, _max, server) = ordering_receiver().await?;
        let (handle, tasks) = spawn(&[ordering_config(addr)?])?;
        // Four scrapes of one target queue up behind a slow first request.
        for ts in 1..=4 {
            handle.send_batch(42, SeriesBatch::from_timeseries(&[series("up", ts)]));
        }
        drop(handle);
        for task in tasks {
            task.await?;
        }
        server.abort();
        assert_eq!(*seen.lock().expect("lock"), [1, 2, 3, 4]);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_large_scrape_is_sent_concurrently() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let (addr, seen, max_concurrent, server) = ordering_receiver().await?;
        let (handle, tasks) = spawn(&[ordering_config(addr)?])?;
        let series: Vec<TimeSeries> = (0..4).map(|i| series(&format!("s{i}"), 1)).collect();
        handle.send_batch(42, SeriesBatch::from_timeseries(&series));
        drop(handle);
        for task in tasks {
            task.await?;
        }
        server.abort();
        assert_eq!(seen.lock().expect("lock").len(), 4);
        assert!(
            max_concurrent.load(Ordering::SeqCst) >= 2,
            "chunks of one scrape hold distinct series and may be sent in parallel"
        );
        Ok(())
    }

    #[tokio::test]
    async fn manager_keeps_unchanged_endpoints_across_reloads() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let config = |url: &str| -> anyhow::Result<RemoteWriteConfig> {
            Ok(serde_saphyr::from_str(&format!("url: {url}\n"))?)
        };
        let a = config("http://127.0.0.1:1/a")?;
        let b = config("http://127.0.0.1:1/b")?;
        let mut manager = RemoteWriteManager::default();
        let first = manager.apply(prepare(&[a.clone(), b])?);
        let kept_queue = Arc::clone(&first.queues[0].queued);
        drop(first);

        // `a` is unchanged and keeps its queue; `b` is replaced by `c`.
        let c = config("http://127.0.0.1:1/c")?;
        let second = manager.apply(prepare(&[a, c])?);
        assert!(Arc::ptr_eq(&second.queues[0].queued, &kept_queue));
        assert_eq!(manager.stopping.len() + manager.running.len(), 3);
        drop(second);
        tokio::time::timeout(Duration::from_secs(5), manager.shutdown()).await?;
        Ok(())
    }

    /// A reload that changes only an endpoint's headers replaces its sender,
    /// but the new one waits for the old one to drain: the old sender's
    /// samples, held back by the receiver, still arrive first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replaced_endpoint_waits_for_its_predecessor() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let (addr, seen, _max, server) = ordering_receiver().await?;
        let old = ordering_config(addr)?;
        let mut new = old.clone();
        new.headers
            .insert("X-Generation".to_owned(), "2".to_owned());

        let mut manager = RemoteWriteManager::default();
        let handle = manager.apply(prepare(&[old])?);
        handle.send_batch(42, SeriesBatch::from_timeseries(&[series("up", 1)]));
        drop(handle);
        let handle = manager.apply(prepare(&[new])?);
        handle.send_batch(42, SeriesBatch::from_timeseries(&[series("up", 2)]));
        drop(handle);
        tokio::time::timeout(Duration::from_secs(10), manager.shutdown()).await?;
        server.abort();
        assert_eq!(*seen.lock().expect("lock"), [1, 2]);
        Ok(())
    }

    /// Two endpoints sharing a URL (one per tenant) are both changed by a
    /// reload: each new sender waits for both old ones, so no new sample
    /// arrives before an old one held back by the slow first request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_replacement_waits_for_all_predecessors_with_its_url() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let (addr, seen, _max, server) = ordering_receiver().await?;
        let tenant = |name: &str, generation: &str| -> anyhow::Result<RemoteWriteConfig> {
            let mut config = ordering_config(addr)?;
            config
                .headers
                .insert("X-Scope-OrgID".to_owned(), name.to_owned());
            config
                .headers
                .insert("X-Generation".to_owned(), generation.to_owned());
            Ok(config)
        };

        let mut manager = RemoteWriteManager::default();
        let handle = manager.apply(prepare(&[tenant("a", "1")?, tenant("b", "1")?])?);
        handle.send_batch(42, SeriesBatch::from_timeseries(&[series("up", 1)]));
        drop(handle);
        let handle = manager.apply(prepare(&[tenant("a", "2")?, tenant("b", "2")?])?);
        handle.send_batch(42, SeriesBatch::from_timeseries(&[series("up", 2)]));
        drop(handle);
        tokio::time::timeout(Duration::from_secs(10), manager.shutdown()).await?;
        server.abort();
        assert_eq!(*seen.lock().expect("lock"), [1, 1, 2, 2]);
        Ok(())
    }

    /// An endpoint removed by one reload and added back by the next waits
    /// for its old sender, which may still be draining.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn re_added_endpoint_waits_for_its_draining_predecessor() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let (addr, seen, _max, server) = ordering_receiver().await?;
        let old = ordering_config(addr)?;
        let mut new = old.clone();
        new.headers
            .insert("X-Generation".to_owned(), "2".to_owned());

        let mut manager = RemoteWriteManager::default();
        let handle = manager.apply(prepare(&[old])?);
        handle.send_batch(42, SeriesBatch::from_timeseries(&[series("up", 1)]));
        drop(handle);
        drop(manager.apply(prepare(&[])?));
        let handle = manager.apply(prepare(&[new])?);
        handle.send_batch(42, SeriesBatch::from_timeseries(&[series("up", 2)]));
        drop(handle);
        tokio::time::timeout(Duration::from_secs(10), manager.shutdown()).await?;
        server.abort();
        assert_eq!(*seen.lock().expect("lock"), [1, 2]);
        Ok(())
    }

    /// When a shutdown drain stalls, the series of the aborted requests are
    /// counted as dropped, not only the ones still queued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_drain_counts_aborted_requests_as_dropped() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        // Accepts connections and never answers: every request times out
        // and is retried, so the drain makes no progress.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let config: RemoteWriteConfig = serde_saphyr::from_str(&format!(
            "
url: http://{addr}/api/v1/write
remote_timeout: 1s
queue_config:
  max_samples_per_send: 10
  batch_send_deadline: 1ms
"
        ))?;
        let mut manager = RemoteWriteManager::default();
        let handle = manager.apply(prepare(&[config])?);
        let three: Vec<TimeSeries> = (0..3).map(|i| series(&format!("s{i}"), 1)).collect();
        handle.send_batch(1, SeriesBatch::from_timeseries(&three));
        drop(handle);
        // The stall timeout is 10s at least.
        let dropped = tokio::time::timeout(Duration::from_secs(30), manager.shutdown()).await?;
        server.abort();
        assert_eq!(dropped, 3);
        Ok(())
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
        // 6 batches of 2 series from distinct targets: the first request gets
        // 503 and retries; after recovery, the others fly concurrently.
        for i in 0_i64..6 {
            let batch: Vec<_> = (0..2)
                .map(|j| series(&format!("m_{i}_{j}"), 100 + i))
                .collect();
            handle.send_batch(i.unsigned_abs(), SeriesBatch::from_timeseries(&batch));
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

    /// A receiver answering the n-th request with `responses[n]` (the last
    /// one repeating), counting the requests it got.
    async fn scripted_receiver(
        responses: &'static [&'static [u8]],
    ) -> anyhow::Result<(
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    )> {
        use tokio::io::{
            AsyncReadExt as _,
            AsyncWriteExt as _,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let requests = Arc::new(AtomicUsize::new(0));
        let srv_requests = Arc::clone(&requests);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let requests = Arc::clone(&srv_requests);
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
                        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&raw[..end]).to_lowercase();
                            let len: usize = headers
                                .lines()
                                .find_map(|line| line.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse().ok())
                                .unwrap_or(0);
                            if raw.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    let n = requests.fetch_add(1, Ordering::SeqCst);
                    let response = responses[n.min(responses.len() - 1)];
                    let _ = stream.write_all(response).await;
                });
            }
        });
        Ok((addr, requests, server))
    }

    const TOO_MANY_REQUESTS: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nretry-after: 0\r\ncontent-length: 4\r\nconnection: close\r\n\r\nslow";
    const NO_CONTENT: &[u8] =
        b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

    fn rate_limit_config(
        addr: std::net::SocketAddr,
        retry_on_http_429: bool,
    ) -> anyhow::Result<RemoteWriteConfig> {
        Ok(serde_saphyr::from_str(&format!(
            "
url: http://{addr}/api/v1/write
queue_config:
  batch_send_deadline: 1ms
  min_backoff: 1ms
  max_backoff: 5ms
  retry_on_http_429: {retry_on_http_429}
"
        ))?)
    }

    /// Like Prometheus without `retry_on_http_429`, a 429 is a
    /// non-recoverable error: one attempt, the batch is dropped and counted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_429_drops_the_batch_by_default() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let (addr, requests, server) = scripted_receiver(&[TOO_MANY_REQUESTS, NO_CONTENT]).await?;
        // The metrics are process-wide: under plain `cargo test` other tests
        // may move them too, so only a lower bound is checked; the receiver's
        // request count is this test's own.
        let failed = || {
            crate::telemetry::METRICS
                .remote_write_failed_batches_total
                .get()
        };
        let failed_before = failed();
        let (handle, tasks) = spawn(&[rate_limit_config(addr, false)?])?;
        handle.send_batch(1, SeriesBatch::from_timeseries(&[series("up", 1)]));
        drop(handle);
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(10), task).await??;
        }
        server.abort();
        // One attempt, no retry.
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(failed() - failed_before >= 1);
        Ok(())
    }

    /// With `retry_on_http_429: true` a 429 is retried until it succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_429_is_retried_when_enabled() -> anyhow::Result<()> {
        crate::auth::ensure_crypto_provider();
        let (addr, requests, server) =
            scripted_receiver(&[TOO_MANY_REQUESTS, TOO_MANY_REQUESTS, NO_CONTENT]).await?;
        // Process-wide metric: only a lower bound (see the test above).
        let batches = || crate::telemetry::METRICS.remote_write_batches_total.get();
        let batches_before = batches();
        let (handle, tasks) = spawn(&[rate_limit_config(addr, true)?])?;
        handle.send_batch(1, SeriesBatch::from_timeseries(&[series("up", 1)]));
        drop(handle);
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(10), task).await??;
        }
        server.abort();
        // 429, 429, then accepted: the third attempt delivered the batch.
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        assert!(batches() - batches_before >= 1);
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
                let counts =
                    filter_taken_segments(&taken, &configs, &mut state_fast.relabel, &mut filtered)
                        .expect("clean filter fast path");
                let fast_count = counts.series;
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
        // Impossible calendar dates and non-2-digit signed fields must be
        // rejected instead of rolling forward.
        for invalid in [
            "Sun, 31 Feb 2026 00:00:00 GMT",
            "Sun, 29 Feb 2026 00:00:00 GMT",
            "Thu, 31 Apr 2026 00:00:00 GMT",
            "Wed, +21 Oct 2026 07:28:00 GMT",
            "Wed, 21 Oct 2026 +07:28:00 GMT",
        ] {
            assert_eq!(parse_retry_after(invalid, now), None, "{invalid}");
        }
        // Leap day in a leap year is valid.
        assert!(parse_retry_after("Thu, 29 Feb 2024 00:00:00 GMT", now).is_some());
    }

    #[test]
    fn sharded_queue_per_shard_deadline_and_explicit_timestamp_serialization() {
        let queued = Arc::new(AtomicUsize::new(0));
        let mut queue = ShardedQueue::new(2, queued);
        let mut out = Vec::new();

        // Shard 0 has an in-flight batch plus a waiting batch when the
        // deadline ticks; shard 1 is empty at the tick.
        let b0 = Arc::new(SeriesBatch::from_timeseries(&[
            series("a", 1),
            series("b", 1),
        ]));
        let b1 = Arc::new(SeriesBatch::from_timeseries(&[series("c", 2)]));
        queue.push(0, b0);
        queue.push(0, b1);
        assert_eq!(queue.take_ready(0, 2, false, &mut out), Some(2));
        queue.mark_deadline_due();
        // Shard 0 cannot send b1 while b0 is in flight.
        assert_eq!(queue.take_ready(0, 2, false, &mut out), None);

        // A small batch later arriving on shard 1 must NOT flush immediately
        // just because shard 0 still has a pending deadline.
        queue.push(1, Arc::new(SeriesBatch::from_timeseries(&[series("d", 3)])));
        assert_eq!(queue.take_ready(1, 2, false, &mut out), None);
        // Once shard 0 finishes, shard 0's overdue batch flushes, while shard
        // 1 still waits for its own deadline or batch size.
        queue.finish(0);
        assert_eq!(queue.take_ready(0, 2, false, &mut out), Some(1));
        assert_eq!(queue.take_ready(1, 2, false, &mut out), None);
        queue.finish(0);
        assert_eq!(queue.take_ready(1, 2, true, &mut out), Some(1));
        queue.finish(1);

        // A multi-chunk batch containing explicit timestamps must NOT send its
        // chunks concurrently (would risk out-of-order HTTP 400).
        let mut explicit_batch = SeriesBatch::from_timeseries(&[
            series("m", 1_000),
            series("n", 1_000),
            series("m", 2_000),
        ]);
        explicit_batch.series[0].has_explicit_timestamp = true;
        explicit_batch.series[2].has_explicit_timestamp = true;
        queue.push(0, Arc::new(explicit_batch));
        assert_eq!(queue.take_ready(0, 2, false, &mut out), Some(2));
        assert_eq!(
            queue.take_ready(0, 2, false, &mut out),
            None,
            "explicit-timestamp batch chunks must not run concurrently"
        );
        queue.finish(0);
        assert_eq!(queue.take_ready(0, 2, true, &mut out), Some(1));
    }

    #[test]
    fn endpoint_ordering_key_ignores_credentials_and_default_ports() {
        let a =
            reqwest::Url::parse("https://user:oldpass@Mimir.Example:443/api/v1/push").expect("url");
        let b = reqwest::Url::parse("https://user:newpass@mimir.example/api/v1/push").expect("url");
        let c = reqwest::Url::parse("https://mimir.example/api/v1/push").expect("url");
        assert_eq!(endpoint_ordering_key(&a), endpoint_ordering_key(&b));
        assert_eq!(endpoint_ordering_key(&b), endpoint_ordering_key(&c));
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
        assert!(
            filter_taken_segments(&taken, &configs, &mut state.relabel, &mut filtered).is_none(),
            "0-label series must trigger fallback to general path so it is dropped"
        );
        relabel_taken_segments(&taken, &configs, &mut state);
        assert!(state.relabel_out.is_empty());
    }
}
