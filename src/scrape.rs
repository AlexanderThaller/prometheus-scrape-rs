//! Scrape pool: builds targets from discovery via target relabeling and runs
//! one jittered scrape loop per target.

use std::{
    collections::HashMap,
    fmt::Write as _,
    hash::Hasher as _,
    ops::Deref,
    sync::{
        Arc,
        Mutex,
    },
    time::Duration,
};

use tokio::{
    sync::watch,
    task::JoinHandle,
};
use tracing::{
    debug,
    info,
    warn,
};

use crate::{
    auth::Credentials,
    batch::{
        LabelRef,
        SeriesBatch,
        SeriesEntry,
        SortScratch,
        StringArena,
        StringInterner,
    },
    config::{
        Config,
        GlobalConfig,
        ScrapeConfig,
        ScrapeProtocol,
    },
    gunzip::Gunzip,
    model::{
        Label,
        METRIC_NAME_LABEL,
        NameEscapingScheme,
        NameValidationScheme,
        Sample,
        sort_labels,
    },
    relabel::{
        self,
        RelabelConfig,
    },
    remote_write::RemoteWriteHandle,
    sd::TargetGroup,
};

const EXPORTED_LABEL_PREFIX: &str = "exported_";
/// How far ahead of the clock an exposed timestamp may be, as Prometheus'
/// `maxAheadTime`.
const MAX_AHEAD_MS: i64 = 10 * 60 * 1000;

const REPORT_METRIC_NAMES: [&str; 5] = [
    "up",
    "scrape_duration_seconds",
    "scrape_samples_scraped",
    "scrape_samples_post_metric_relabeling",
    "scrape_series_added",
];

/// Per-job HTTP request settings applied to requests issued on a shared
/// [`reqwest::Client`]. Stored once per job behind an `Arc` so targets share
/// pre-parsed header values while jobs with matching `TlsConfig` share one
/// TLS root store, DNS resolver, and connection pool.
struct JobHttpConfig {
    accept: reqwest::header::HeaderValue,
    /// Re-reads credential files when they change, per request.
    credentials: Credentials,
}

/// A validated scrape job with its pre-built HTTP client and static request
/// settings.
struct PreparedJob {
    job: Arc<ScrapeConfig>,
    client: crate::auth::TlsClient,
    http: Arc<JobHttpConfig>,
}

/// Pre-built scrape jobs ready to spawn without re-reading TLS CA or secret
/// files from disk.
pub struct PreparedJobs {
    global: GlobalConfig,
    external_labels: Arc<[Label]>,
    jobs: Vec<PreparedJob>,
    http_clients: usize,
}

impl std::fmt::Debug for PreparedJobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedJobs")
            .field("jobs", &self.jobs.len())
            .field("http_clients", &self.http_clients)
            .finish_non_exhaustive()
    }
}

fn prepare_single_job(
    job: &ScrapeConfig,
    global: &GlobalConfig,
    client_pool: &mut crate::auth::ClientPool,
) -> anyhow::Result<PreparedJob> {
    let client = client_pool
        .get_or_build(&job.tls_config)
        .map_err(|err| anyhow::anyhow!("scrape config {:?}: {err:#}", job.job_name))?;
    let credentials = Credentials::resolve(
        job.basic_auth.as_ref(),
        job.authorization.as_ref(),
        job.bearer_token.as_deref(),
        job.bearer_token_file.as_deref(),
    )
    .map_err(|err| anyhow::anyhow!("scrape config {:?}: {err:#}", job.job_name))?;
    let accept = reqwest::header::HeaderValue::from_str(&accept_header(
        job.protocols(global),
        job.name_escaping(global),
    ))
    .map_err(|err| {
        anyhow::anyhow!(
            "scrape config {:?}: invalid Accept header: {err}",
            job.job_name
        )
    })?;
    let http = Arc::new(JobHttpConfig {
        accept,
        credentials,
    });
    Ok(PreparedJob {
        job: Arc::new(job.clone()),
        client,
        http,
    })
}

/// Build and validate every scrape job's HTTP client (TLS/CA files),
/// credentials (including secret files), and static request headers without
/// spawning background tasks.
pub fn prepare_jobs(config: &Config) -> anyhow::Result<PreparedJobs> {
    let external_labels: Arc<[Label]> = config
        .global
        .external_labels
        .iter()
        .map(|(name, value)| Label::new(name.clone(), value.clone()))
        .collect();
    let mut client_pool = crate::auth::ClientPool::default();
    let mut jobs = Vec::with_capacity(config.scrape_configs.len());
    for job in &config.scrape_configs {
        jobs.push(prepare_single_job(job, &config.global, &mut client_pool)?);
    }
    Ok(PreparedJobs {
        global: config.global.clone(),
        external_labels,
        jobs,
        http_clients: client_pool.len(),
    })
}

/// A running scrape job and the configuration it runs with.
struct RunningJob {
    config: Arc<ScrapeConfig>,
    global: GlobalConfig,
    /// The job's discovered target groups, to notice discovery that ended.
    discovery: watch::Receiver<Arc<[TargetGroup]>>,
    stop_tx: watch::Sender<bool>,
    /// Returns the job's discovery once stopped, so a restarted job's
    /// predecessor discovery can outlive it briefly (see
    /// [`DISCOVERY_HANDOVER_TIMEOUT`]).
    handle: JoinHandle<Discovery>,
}

impl RunningJob {
    /// Whether the job can keep running with `config`: unchanged, and its
    /// dynamic discovery has not given up (e.g. the namespace file was
    /// missing). A reload retries such a job, as before.
    fn keeps(&self, config: &ScrapeConfig, global: &GlobalConfig) -> bool {
        let dynamic = !self.config.file_sd_configs.is_empty()
            || !self.config.kubernetes_sd_configs.is_empty();
        *self.config == *config
            && self.global == *global
            && !(dynamic && self.discovery.has_changed().is_err())
    }
}

/// How long a restarted job's old discovery stays alive after the job
/// stopped, at most: until every source of the new discovery has reported
/// (see [`crate::sd::DiscoveryGuard::synced_signal`]), so a shared Kubernetes
/// watch keeps a subscriber throughout and the successor does not wait for a
/// fresh initial sync. The bound only matters for a source that never
/// reports (e.g. no Kubernetes client); idle discovery costs nothing.
const DISCOVERY_HANDOVER_TIMEOUT: Duration = Duration::from_secs(60);

/// Owns the running scrape jobs across config reloads, like Prometheus'
/// scrape manager.
///
/// A job whose configuration (including the global section) is unchanged
/// keeps running untouched: its targets, discovery and series state stay
/// as they are. A changed job is restarted, and each of its targets takes
/// over the series state of its predecessor (Prometheus' `restartLoops`
/// with a reused cache), so `scrape_series_added` and staleness carry on
/// across the reload.
pub struct ScrapeManager {
    jobs: HashMap<String, RunningJob>,
    parking: Arc<ParkingLot>,
    body_pool: Arc<BodyBufferPool>,
    remote_write: RemoteWriteRx,
    shutdown_tx: watch::Sender<bool>,
    track_staleness: bool,
}

impl std::fmt::Debug for ScrapeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScrapeManager")
            .field("jobs", &self.jobs.len())
            .field("parking", &self.parking)
            .finish_non_exhaustive()
    }
}

impl ScrapeManager {
    #[must_use]
    pub fn new(remote_write: RemoteWriteRx, track_staleness: bool) -> Self {
        Self {
            jobs: HashMap::new(),
            parking: Arc::new(ParkingLot::default()),
            body_pool: Arc::new(BodyBufferPool::default()),
            remote_write,
            shutdown_tx: watch::channel(false).0,
            track_staleness,
        }
    }

    /// Switch to `prepared`: keep unchanged jobs, restart changed ones and
    /// stop removed ones. `between` runs once the changed and removed jobs
    /// have stopped and before their successors start — a reload swaps the
    /// remote-write handle there, so stopped jobs never send to the new
    /// endpoints. Infallible once [`prepare_jobs`] succeeded.
    pub async fn apply(&mut self, prepared: PreparedJobs, between: impl FnOnce()) {
        let mut previous = std::mem::take(&mut self.jobs);
        let mut stopping = Vec::new();
        let mut starting = Vec::new();
        for job in prepared.jobs {
            let name = job.job.job_name.clone();
            match previous.remove(&name) {
                Some(running) if running.keeps(&job.job, &prepared.global) => {
                    debug!(
                        job = name,
                        "scrape configuration unchanged; job keeps running"
                    );
                    self.jobs.insert(name, running);
                }
                Some(running) => {
                    info!(job = name, "scrape configuration changed; restarting job");
                    let discovery = crate::sd::watch(&job.job);
                    let synced = discovery.1.synced_signal();
                    stopping.push((running, Some(synced)));
                    starting.push((job, Some(discovery)));
                }
                None => starting.push((job, None)),
            }
        }
        for (name, removed) in previous {
            info!(job = name, "scrape job removed");
            stopping.push((removed, None));
        }
        // Old loops park their series state as they stop; only then may
        // their successors start and take it over.
        let stopped = futures::future::join_all(stopping.into_iter().map(|(job, successor)| {
            let _ = job.stop_tx.send(true);
            async move { (job.handle.await.ok(), successor) }
        }))
        .await;
        for (old, successor) in stopped {
            if let (Some(old), Some(successor)) = (old, successor) {
                let mut shutdown = self.shutdown_tx.subscribe();
                tokio::spawn(async move {
                    let _old = old;
                    tokio::select! {
                        biased;
                        _ = shutdown.wait_for(|stop| *stop) => {}
                        _ = tokio::time::timeout(DISCOVERY_HANDOVER_TIMEOUT, successor) => {}
                    }
                });
            }
        }
        between();
        for (job, discovery) in starting {
            let discovery = discovery.unwrap_or_else(|| crate::sd::watch(&job.job));
            let (stop_tx, stop_rx) = watch::channel(false);
            let env = LoopEnv {
                job: Arc::from(job.job.job_name.as_str()),
                client: job.client,
                http: job.http,
                body_pool: Arc::clone(&self.body_pool),
                remote_write: self.remote_write.clone(),
                parking: Arc::clone(&self.parking),
                shutdown: self.shutdown_tx.subscribe(),
            };
            let groups = discovery.0.clone();
            let handle = tokio::spawn(run_job(
                Arc::clone(&job.job),
                prepared.global.clone(),
                Arc::clone(&prepared.external_labels),
                env,
                discovery,
                stop_rx,
                self.track_staleness,
            ));
            self.jobs.insert(
                job.job.job_name.clone(),
                RunningJob {
                    config: job.job,
                    global: prepared.global.clone(),
                    discovery: groups,
                    stop_tx,
                    handle,
                },
            );
        }
        if prepared.http_clients > 0 {
            debug!(
                jobs = self.jobs.len(),
                http_clients = prepared.http_clients,
                "scrape jobs initialized with shared HTTP clients"
            );
        }
    }

    /// Stop every job. Pending end-of-run staleness markers are dropped: a
    /// restarted instance continues the series.
    pub async fn shutdown(self) {
        self.parking.close();
        let _ = self.shutdown_tx.send(true);
        let handles: Vec<_> = self
            .jobs
            .into_values()
            .map(|job| {
                let _ = job.stop_tx.send(true);
                job.handle
            })
            .collect();
        futures::future::join_all(handles).await;
    }
}

/// Spawn one manager task per scrape job. Tasks stop when `shutdown` flips
/// to true.
///
/// `track_staleness` enables staleness markers for series that stop being
/// exposed (`--staleness.enable-tracking`); with it off no scrape body is
/// retained and no per-series state is kept.
#[must_use]
pub fn spawn_jobs(
    config: &Arc<Config>,
    remote_write: &RemoteWriteHandle,
    shutdown: &watch::Receiver<bool>,
    track_staleness: bool,
) -> Vec<JoinHandle<()>> {
    let external_labels: Arc<[Label]> = config
        .global
        .external_labels
        .iter()
        .map(|(name, value)| Label::new(name.clone(), value.clone()))
        .collect();
    let mut client_pool = crate::auth::ClientPool::default();
    let body_pool = Arc::new(BodyBufferPool::default());
    let parking = Arc::new(ParkingLot::default());
    let remote_write = watch::channel(remote_write.clone()).1;
    // Close the parking lot as soon as shutdown is signalled so detached
    // end-of-run staleness timers abort immediately instead of firing during
    // shutdown or holding remote-write handles open past job exit.
    {
        let mut close_shutdown = shutdown.clone();
        let close_parking = Arc::clone(&parking);
        tokio::spawn(async move {
            let _ = close_shutdown.wait_for(|stop| *stop).await;
            close_parking.close();
        });
    }

    let mut handles = Vec::with_capacity(config.scrape_configs.len());
    for job in &config.scrape_configs {
        let prepared = match prepare_single_job(job, &config.global, &mut client_pool) {
            Ok(prepared) => prepared,
            Err(err) => {
                warn!(job = job.job_name, %err, "cannot initialize scrape job; job disabled");
                continue;
            }
        };
        let env = LoopEnv {
            job: Arc::from(prepared.job.job_name.as_str()),
            client: prepared.client,
            http: prepared.http,
            body_pool: Arc::clone(&body_pool),
            remote_write: remote_write.clone(),
            parking: Arc::clone(&parking),
            shutdown: shutdown.clone(),
        };
        let discovery = crate::sd::watch(&prepared.job);
        let job_parking = Arc::clone(&parking);
        let job_task = run_job(
            prepared.job,
            config.global.clone(),
            Arc::clone(&external_labels),
            env,
            discovery,
            shutdown.clone(),
            track_staleness,
        );
        handles.push(tokio::spawn(async move {
            drop(job_task.await);
            job_parking.close();
        }));
    }
    if !client_pool.is_empty() {
        debug!(
            jobs = handles.len(),
            http_clients = client_pool.len(),
            "scrape jobs initialized with shared HTTP clients"
        );
    }
    handles
}

const HEADER_SCRAPE_TIMEOUT: reqwest::header::HeaderName =
    reqwest::header::HeaderName::from_static("x-prometheus-scrape-timeout-seconds");

/// A job's discovery: its current target groups and the guard keeping the
/// discovery tasks alive.
type Discovery = (
    watch::Receiver<Arc<[TargetGroup]>>,
    crate::sd::DiscoveryGuard,
);

async fn run_job(
    job: Arc<ScrapeConfig>,
    global: GlobalConfig,
    external_labels: Arc<[Label]>,
    env: LoopEnv,
    discovery: Discovery,
    mut stop: watch::Receiver<bool>,
    track_staleness: bool,
) -> Discovery {
    let (mut groups_rx, sd_tasks) = discovery;
    // Running scrape loops keyed by target identity. On discovery change,
    // only removed targets are stopped (parking their series state, see
    // [`ParkingLot`]) and only new ones started; unchanged targets keep
    // their series intact.
    let mut running: std::collections::HashMap<u64, RunningTarget> =
        std::collections::HashMap::new();
    loop {
        let groups = groups_rx.borrow_and_update().clone();
        let targets = build_targets(&job, &global, &groups, &external_labels, track_staleness);
        let desired: std::collections::HashMap<u64, Target> = targets
            .into_iter()
            .map(|target| (target.identity(), target))
            .collect();

        let removed: Vec<u64> = running
            .keys()
            .filter(|key| !desired.contains_key(key))
            .copied()
            .collect();
        let removed_handles: Vec<JoinHandle<()>> = removed
            .into_iter()
            .filter_map(|key| {
                let target = running.remove(&key)?;
                let _ = target.removed_tx.send(true);
                Some(target.handle)
            })
            .collect();
        futures::future::join_all(removed_handles).await;
        for (key, target) in desired {
            running.entry(key).or_insert_with(|| {
                let (removed_tx, removed_rx) = watch::channel(false);
                let handle = tokio::spawn(scrape_loop(
                    Arc::new(target),
                    env.clone(),
                    stop.clone(),
                    removed_rx,
                ));
                RunningTarget { removed_tx, handle }
            });
        }
        info!(
            job = job.job_name,
            targets = running.len(),
            "scrape targets updated"
        );

        let discovery_closed = tokio::select! {
            changed = groups_rx.changed() => changed.is_err(),
            _ = stop.wait_for(|stop| *stop) => break,
        };
        if discovery_closed {
            // Static-only job: discovery never changes again.
            let _ = stop.wait_for(|stop| *stop).await;
            break;
        }
    }
    // Job stopped: every loop parks its series state (for a restarted job's
    // loops, or end-of-run markers if the job is gone). On process shutdown
    // nothing is parked and no markers are written — a replacement instance
    // continues these series and markers would punch holes into them
    // during rollouts.
    for (_, target) in running {
        let _ = target.handle.await;
    }
    (groups_rx, sd_tasks)
}

struct RunningTarget {
    /// Signals "this target left the target set": the loop parks its series
    /// state (see [`ParkingLot`]) and exits.
    removed_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

/// The current remote-write handle. A reload swaps it in place, so scrape
/// loops that keep running pick up the new endpoints.
pub type RemoteWriteRx = watch::Receiver<RemoteWriteHandle>;

/// The series state a scrape loop carries, and leaves behind when it stops.
struct ParkedLoop {
    tracker: SeriesTracker,
    /// The target whose report series (`up`, ...) were last sent, for their
    /// staleness markers (staleness tracking only).
    reported_by: Option<Arc<Target>>,
    /// Scrape timestamp of the loop's last scrape; `None` before the first.
    last_start_ms: Option<i64>,
}

impl ParkedLoop {
    fn new(track_staleness: bool) -> Self {
        Self {
            tracker: SeriesTracker::new(track_staleness),
            reported_by: None,
            last_start_ms: None,
        }
    }
}

enum Slot {
    /// Waiting to be taken over until its timer expires.
    Parked {
        ticket: u64,
        state: Box<ParkedLoop>,
        timer: tokio::task::AbortHandle,
        /// If an earlier slot for this key was already `Expiring`, a
        /// successor claiming this parked state still waits for those
        /// end-of-run markers to be queued first.
        wait_for: Option<watch::Receiver<bool>>,
    },
    /// The timer is sending the end-of-run markers; a successor waits for
    /// them so its samples are queued after them.
    Expiring {
        ticket: u64,
        done: watch::Receiver<bool>,
    },
}

/// Series state of scrape loops that stopped — target removed, job changed
/// or removed by a reload — keyed by job and the target's
/// [`Target::delivery_key`].
///
/// A loop that starts for the same key takes the state over, like
/// Prometheus reusing a target's scrape cache across a reload, so
/// `scrape_series_added` and staleness continue where the old loop left off.
/// Unclaimed state is dropped after Prometheus' end-of-run delay (one
/// interval after the first missed scrape, plus 10%), with staleness
/// markers (when tracking is on) timestamped at that missed scrape. A target
/// that comes back within that window (a readiness blip, an endpoint flap)
/// therefore gets no markers.
#[derive(Default)]
struct ParkingLot {
    entries: Mutex<HashMap<(Arc<str>, u64), Slot>>,
    next_ticket: std::sync::atomic::AtomicU64,
    /// Set on process shutdown. Markers are only queued under the read
    /// lock, so once shutdown holds the write lock none can follow.
    closed: std::sync::RwLock<bool>,
}

impl std::fmt::Debug for ParkingLot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParkingLot")
            .field("parked", &self.lock().len())
            .finish_non_exhaustive()
    }
}

impl ParkingLot {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(Arc<str>, u64), Slot>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn ticket(&self) -> u64 {
        self.next_ticket
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Park a stopped loop's state and spawn its expiry timer while holding
    /// the `closed` read lock and `entries` lock so:
    /// - if the lot is already closed (or closing), nothing is spawned or
    ///   inserted and `state` is dropped immediately;
    /// - the timer can never observe the slot missing (even with a zero delay)
    ///   and a concurrent `claim` always sees the timer's abort handle.
    ///
    /// A second loop parking under the same key replaces the first (cancelling
    /// its timer).
    fn park_with_timer(
        &self,
        job: &Arc<str>,
        key: u64,
        state: ParkedLoop,
        spawn_timer: impl FnOnce(u64) -> tokio::task::AbortHandle,
    ) {
        let closed = self
            .closed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *closed {
            return;
        }
        let ticket = self.ticket();
        let previous = {
            let mut entries = self.lock();
            let entry = (Arc::clone(job), key);
            let wait_for = match entries.get(&entry) {
                Some(Slot::Expiring { done, .. }) => Some(done.clone()),
                Some(Slot::Parked { wait_for, .. }) => wait_for.clone(),
                None => None,
            };
            let timer = spawn_timer(ticket);
            entries.insert(
                entry,
                Slot::Parked {
                    ticket,
                    state: Box::new(state),
                    timer,
                    wait_for,
                },
            )
        };
        drop(closed);
        if let Some(Slot::Parked { timer, .. }) = previous {
            timer.abort();
        }
    }

    #[cfg(test)]
    fn park(
        &self,
        job: &Arc<str>,
        key: u64,
        ticket: u64,
        state: ParkedLoop,
        timer: tokio::task::AbortHandle,
    ) {
        let previous = self.lock().insert(
            (Arc::clone(job), key),
            Slot::Parked {
                ticket,
                state: Box::new(state),
                timer,
                wait_for: None,
            },
        );
        if let Some(Slot::Parked { timer, .. }) = previous {
            timer.abort();
        }
    }

    /// Take over the state parked for `key`, cancelling its timer. If its
    /// end-of-run markers are being sent, wait until they are queued (the
    /// state is gone then).
    async fn claim(&self, job: &Arc<str>, key: u64) -> Option<ParkedLoop> {
        let entry = (Arc::clone(job), key);
        let (state, mut done) = {
            let mut entries = self.lock();
            match entries.remove(&entry) {
                Some(Slot::Parked {
                    state,
                    timer,
                    wait_for,
                    ..
                }) => {
                    timer.abort();
                    (Some(*state), wait_for)
                }
                Some(Slot::Expiring { ticket, done }) => {
                    entries.insert(
                        entry,
                        Slot::Expiring {
                            ticket,
                            done: done.clone(),
                        },
                    );
                    (None, Some(done))
                }
                None => return None,
            }
        };
        if let Some(ref mut done) = done {
            // An error means the timer task is gone, which is done as well.
            let _ = done.wait_for(|done| *done).await;
        }
        state
    }

    /// Start sending the end-of-run markers, unless the state was claimed
    /// or replaced meanwhile. The slot stays `Expiring` until
    /// [`Self::finish`].
    fn expire(
        &self,
        job: &Arc<str>,
        key: u64,
        ticket: u64,
    ) -> Option<(ParkedLoop, watch::Sender<bool>)> {
        let mut entries = self.lock();
        let entry = (Arc::clone(job), key);
        if !matches!(entries.get(&entry), Some(Slot::Parked { ticket: t, .. }) if *t == ticket) {
            return None;
        }
        let (done_tx, done) = watch::channel(false);
        let Some(Slot::Parked { state, .. }) =
            entries.insert(entry, Slot::Expiring { ticket, done })
        else {
            return None;
        };
        Some((*state, done_tx))
    }

    /// The end-of-run markers are queued (or abandoned).
    fn finish(&self, job: &Arc<str>, key: u64, ticket: u64, done: &watch::Sender<bool>) {
        let mut entries = self.lock();
        let entry = (Arc::clone(job), key);
        if matches!(entries.get(&entry), Some(Slot::Expiring { ticket: t, .. }) if *t == ticket) {
            entries.remove(&entry);
        }
        let _ = done.send(true);
    }

    /// Queue `markers` unless the process is shutting down.
    fn send_unless_closed(&self, remote_write: &RemoteWriteRx, key: u64, markers: SeriesBatch) {
        let closed = self
            .closed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*closed {
            remote_write.borrow().send_batch(key, markers);
        }
    }

    /// No end-of-run markers are queued after this returns; any parked timers
    /// are aborted and their retained state dropped immediately.
    fn close(&self) {
        *self
            .closed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        let drained: Vec<Slot> = {
            let mut entries = self.lock();
            entries.drain().map(|(_, slot)| slot).collect()
        };
        for slot in drained {
            if let Slot::Parked { timer, .. } = slot {
                timer.abort();
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

/// When a stopped loop's end-of-run staleness markers are due, like
/// Prometheus' `endOfRunStaleness`: the markers carry the time of the first
/// scrape that did not complete (the last one's start plus an interval),
/// and are sent one more interval plus 10% after it, when a re-created
/// target would have scraped and taken the state over. Returns
/// `(stale_ms, delay from now)`.
fn end_of_run_schedule(last_start_ms: i64, now_ms: i64, interval: Duration) -> (i64, Duration) {
    let interval_ms = i64::try_from(interval.as_millis()).unwrap_or(i64::MAX);
    let stale_ms = last_start_ms.saturating_add(interval_ms);
    let until_stale = u64::try_from(stale_ms.saturating_sub(now_ms)).unwrap_or(0);
    (
        stale_ms,
        Duration::from_millis(until_stale) + interval + interval / 10,
    )
}

/// Everything a scrape loop shares with its job.
#[derive(Clone)]
struct LoopEnv {
    job: Arc<str>,
    client: crate::auth::TlsClient,
    http: Arc<JobHttpConfig>,
    body_pool: Arc<BodyBufferPool>,
    remote_write: RemoteWriteRx,
    parking: Arc<ParkingLot>,
    /// Process shutdown: pending end-of-run markers are abandoned, like
    /// Prometheus does when its context is cancelled (a restarted instance
    /// continues the series).
    shutdown: watch::Receiver<bool>,
}

/// Initial body buffer for a response that announces no `Content-Length`
/// (every gzipped one).
const DEFAULT_BODY_CAPACITY: u64 = 64 * 1024;

/// Upper bound on what a single announced `Content-Length` may pre-allocate;
/// beyond it the buffer grows as the body actually arrives.
const MAX_PREALLOCATED_BODY: u64 = 8 * 1024 * 1024;

/// Maximum number of warm scrape-body buffers retained in [`BodyBufferPool`]
/// across all active scrape loops (bounds idle RSS to concurrency rather than
/// target count).
const BODY_POOL_MAX_BUFFERS: usize = 16;

/// Largest individual buffer capacity returned to [`BodyBufferPool`]; larger
/// outlier responses are freed immediately so one huge exporter cannot pin
/// memory in the pool.
const BODY_POOL_MAX_BUFFER_CAPACITY: usize = 2 * 1024 * 1024;

/// Shared bounded pool of scrape-body `Vec<u8>` buffers checked out during
/// `fetch` + `parse` and automatically returned on [`PooledBodyBuf::drop`].
#[derive(Debug, Default)]
struct BodyBufferPool {
    buffers: Mutex<Vec<Vec<u8>>>,
}

impl BodyBufferPool {
    fn checkout(self: &Arc<Self>, capacity: usize) -> PooledBodyBuf {
        let mut buf = {
            let mut guard = self
                .buffers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Pick the smallest cached buffer that already fits `capacity`, or
            // pop the largest cached buffer and grow it once.
            if let Some((idx, _)) = guard
                .iter()
                .enumerate()
                .filter(|(_, b)| b.capacity() >= capacity)
                .min_by_key(|(_, b)| b.capacity())
            {
                guard.swap_remove(idx)
            } else if let Some((idx, _)) =
                guard.iter().enumerate().max_by_key(|(_, b)| b.capacity())
            {
                guard.swap_remove(idx)
            } else {
                Vec::new()
            }
        };
        buf.clear();
        if buf.capacity() < capacity {
            buf.reserve(capacity);
        }
        PooledBodyBuf {
            buf,
            pool: Some(Arc::clone(self)),
        }
    }

    fn return_buf(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > BODY_POOL_MAX_BUFFER_CAPACITY {
            return;
        }
        buf.clear();
        let mut guard = self
            .buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < BODY_POOL_MAX_BUFFERS {
            guard.push(buf);
        }
    }
}

/// Owned scrape body buffer that returns its backing `Vec<u8>` to
/// [`BodyBufferPool`] on drop.
#[derive(Debug)]
struct PooledBodyBuf {
    buf: Vec<u8>,
    pool: Option<Arc<BodyBufferPool>>,
}

impl PooledBodyBuf {
    #[cfg(test)]
    fn from_vec(buf: Vec<u8>) -> Self {
        Self { buf, pool: None }
    }

    #[inline]
    fn extend_from_slice(&mut self, slice: &[u8]) {
        self.buf.extend_from_slice(slice);
    }
}

impl Deref for PooledBodyBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PooledBodyBuf {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            pool.return_buf(std::mem::take(&mut self.buf));
        }
    }
}

/// A fully resolved scrape target.
#[derive(Debug)]
struct Target {
    url: String,
    params: Vec<(String, String)>,
    /// Pre-parsed request URL with `params` already query-encoded so scrapes
    /// skip per-request URL parsing and query serialization; `None` if `url`
    /// is malformed (surfaced on scrape).
    request_url: Option<reqwest::Url>,
    /// Sorted, `__`-prefixed labels stripped, includes `job` and `instance`.
    labels: Vec<Label>,
    /// Pre-merged, sorted `labels` + `external_labels` used for the synthetic
    /// report series (`up`, `scrape_duration_seconds`, ...).
    report_labels: Vec<Label>,
    /// Index in `report_labels` where `__name__` belongs to stay sorted.
    report_name_pos: usize,
    /// From `__scrape_interval__` / `__scrape_timeout__` after target
    /// relabeling (seeded with the job's values), as in Prometheus.
    interval: Duration,
    timeout: Duration,
    /// `X-Prometheus-Scrape-Timeout-Seconds` value for `timeout`.
    timeout_header: reqwest::header::HeaderValue,
    honor_labels: bool,
    honor_timestamps: bool,
    sample_limit: u64,
    /// Maximum decoded response body accepted from the target, in bytes.
    /// `0` disables the limit.
    body_size_limit: u64,
    /// Conversion settings for protobuf bodies (native histograms).
    protobuf: crate::protobuf::Options,
    /// Keep per-series state so vanished series get staleness markers.
    /// Off unless `--staleness.enable-tracking` was given.
    track_staleness: bool,
    metric_relabel_configs: Vec<RelabelConfig>,
    external_labels: Arc<[Label]>,
    /// The job's `metric_name_validation_scheme`, checked after metric
    /// relabeling like Prometheus does.
    name_validation: NameValidationScheme,
}

impl Target {
    /// Stable identity across discovery updates: URL, params, final label
    /// set, interval and timeout. Targets with equal identity keep their
    /// scrape loop.
    fn identity(&self) -> u64 {
        let mut hasher = crate::hash::FxHasher::default();
        // Prometheus hashes the target's `__scrape_interval__` and
        // `__scrape_timeout__` labels too: a changed interval restarts the
        // loop.
        hasher.write_u64(self.delivery_key());
        hasher.write_u64(u64::try_from(self.interval.as_nanos()).unwrap_or(u64::MAX));
        hasher.write_u64(u64::try_from(self.timeout.as_nanos()).unwrap_or(u64::MAX));
        hasher.finish()
    }

    /// Picks the remote-write shard for the target's samples: URL, params
    /// and final label set. Unlike [`Self::identity`] it ignores interval
    /// and timeout, so when a timing change restarts the loop, the new loop's
    /// samples queue behind the old loop's on the same shard.
    fn delivery_key(&self) -> u64 {
        let mut hasher = crate::hash::FxHasher::default();
        hasher.write(self.url.as_bytes());
        hasher.write_u64(self.params.len() as u64);
        for (name, value) in &self.params {
            hasher.write(name.as_bytes());
            hasher.write(value.as_bytes());
        }
        hasher.write_u64(self.labels.len() as u64);
        hash_labels_into(&mut hasher, &self.labels);
        hasher.finish()
    }
}

/// The job's scrape interval and timeout, formatted like Prometheus for the
/// `__scrape_interval__` / `__scrape_timeout__` target labels.
struct ScrapeDurationLabels {
    interval: String,
    timeout: String,
}

impl ScrapeDurationLabels {
    fn new(job: &ScrapeConfig, global: &GlobalConfig) -> Self {
        Self {
            interval: crate::config::PromDuration::from_duration(job.interval(global)).to_string(),
            timeout: crate::config::PromDuration::from_duration(job.timeout(global)).to_string(),
        }
    }
}

const SCRAPE_INTERVAL_LABEL: &str = "__scrape_interval__";
const SCRAPE_TIMEOUT_LABEL: &str = "__scrape_timeout__";

#[inline]
fn initial_target_label<'a>(
    name: &str,
    address: &'a str,
    group: &'a TargetGroup,
    job: &'a ScrapeConfig,
    durations: &'a ScrapeDurationLabels,
) -> &'a str {
    if name == "__address__" {
        return address;
    }
    if let Some(value) = group.labels.get(name)
        && !value.is_empty()
    {
        return value.as_str();
    }
    match name {
        "job" => job.job_name.as_str(),
        "__scheme__" => job.scheme.as_str(),
        "__metrics_path__" => job.metrics_path.as_str(),
        SCRAPE_INTERVAL_LABEL => durations.interval.as_str(),
        SCRAPE_TIMEOUT_LABEL => durations.timeout.as_str(),
        _ => name
            .strip_prefix("__param_")
            .and_then(|param| job.params.get(param))
            .and_then(|values| values.first())
            .map_or("", String::as_str),
    }
}

#[inline]
fn passes_initial_filter(
    rule: &RelabelConfig,
    address: &str,
    group: &TargetGroup,
    job: &ScrapeConfig,
    durations: &ScrapeDurationLabels,
    join_buf: &mut compact_str::CompactString,
) -> bool {
    let val: &str = match rule.source_labels.as_slice() {
        [] => "",
        [single] => initial_target_label(single, address, group, job, durations),
        many => {
            join_buf.clear();
            for (idx, src) in many.iter().enumerate() {
                if idx > 0 {
                    join_buf.push_str(&rule.separator);
                }
                join_buf.push_str(initial_target_label(src, address, group, job, durations));
            }
            join_buf.as_str()
        }
    };
    let matched = rule.regex.matches(val);
    match rule.action {
        relabel::Action::Keep => matched,
        relabel::Action::Drop => !matched,
        _ => true,
    }
}

/// Prometheus `populateLabels`: seed target labels, run target relabeling,
/// derive URL parts from the resulting `__`-meta labels.
///
/// Leading `keep`/`drop` relabel rules are evaluated directly against
/// `group.labels` before materializing a `Vec<Label>` so prometheus-operator
/// jobs sharing a cluster-wide `Arc<[TargetGroup]>` drop non-matching targets
/// with zero heap allocations.
fn build_targets(
    job: &ScrapeConfig,
    global: &GlobalConfig,
    groups: &[TargetGroup],
    external_labels: &Arc<[Label]>,
    track_staleness: bool,
) -> Vec<Target> {
    let mut targets = Vec::new();
    let protobuf = crate::protobuf::Options {
        honor_timestamps: job.honor_timestamps,
        native_histograms: job.native_histograms(global),
        classic_histograms: job.classic_histograms(global),
        bucket_limit: job.native_histogram_bucket_limit,
        // Names are checked against the job's scheme after metric
        // relabeling, as in Prometheus (see `finalize_batch`), so decoding
        // only rejects what no scheme accepts.
        name_validation: NameValidationScheme::Utf8,
    };

    // Split leading non-mutating `keep`/`drop` rules into those independent of
    // `__address__` (evaluated once per `TargetGroup`) and those that inspect
    // `__address__` (evaluated per target before allocating `Vec<Label>`).
    let prefilter_count = job
        .relabel_configs
        .iter()
        .take_while(|c| matches!(c.action, relabel::Action::Keep | relabel::Action::Drop))
        .count();
    let group_filter_count = job.relabel_configs[..prefilter_count]
        .iter()
        .take_while(|c| !c.source_labels.iter().any(|s| s == "__address__"))
        .count();
    let group_filters = &job.relabel_configs[..group_filter_count];
    let addr_filters = &job.relabel_configs[group_filter_count..prefilter_count];
    let remaining_relabels = &job.relabel_configs[prefilter_count..];

    let job_params: Vec<(String, &str)> = job
        .params
        .iter()
        .filter_map(|(param, values)| {
            values
                .first()
                .map(|first| (format!("__param_{param}"), first.as_str()))
        })
        .collect();
    let durations = ScrapeDurationLabels::new(job, global);
    let ctx = TargetBuildContext {
        job,
        job_params: &job_params,
        durations: &durations,
        remaining_relabels,
        external_labels,
        protobuf,
        track_staleness,
        name_validation: job.name_validation(global),
    };
    let mut join_buf = compact_str::CompactString::default();
    let mut relabel_scratch = relabel::Scratch::default();

    for group in groups {
        if !group_filters
            .iter()
            .all(|rule| passes_initial_filter(rule, "", group, job, &durations, &mut join_buf))
        {
            continue;
        }
        for address in &group.targets {
            if !addr_filters.iter().all(|rule| {
                passes_initial_filter(rule, address, group, job, &durations, &mut join_buf)
            }) {
                debug!(job = job.job_name, address, "target dropped by relabeling");
                continue;
            }
            if let Some(target) = ctx.build_target(group, address, &mut relabel_scratch) {
                targets.push(target);
            }
        }
    }
    targets
}

/// Whether a relabeled `__address__` is usable: not empty, and (like
/// Prometheus' `CheckTargetAddress`) not a URL.
fn is_valid_target_address(job: &str, address: &str) -> bool {
    if address.is_empty() {
        warn!(
            job,
            "target has empty __address__ after relabeling; skipped"
        );
        return false;
    }
    if address.contains('/') {
        warn!(
            job,
            address, "__address__ is not a valid hostname (contains '/'); target skipped"
        );
        return false;
    }
    true
}

/// Job-wide parameters hoisted once per [`build_targets`] call and shared
/// across every discovered target.
struct TargetBuildContext<'a> {
    job: &'a ScrapeConfig,
    job_params: &'a [(String, &'a str)],
    durations: &'a ScrapeDurationLabels,
    remaining_relabels: &'a [RelabelConfig],
    external_labels: &'a Arc<[Label]>,
    protobuf: crate::protobuf::Options,
    track_staleness: bool,
    name_validation: NameValidationScheme,
}

impl TargetBuildContext<'_> {
    fn build_target(
        &self,
        group: &TargetGroup,
        address: &str,
        relabel_scratch: &mut relabel::Scratch,
    ) -> Option<Target> {
        let job = self.job;
        let mut labels: Vec<Label> =
            Vec::with_capacity(group.labels.len() + 4 + self.job_params.len());
        labels.push(Label::new("__address__", address));
        // `group.labels` is a `BTreeMap`, so keys are already unique and cannot
        // duplicate anything other than `__address__`. Empty-valued labels are
        // treated as absent per Prometheus' data model.
        for (name, value) in &group.labels {
            if name != "__address__" && !value.is_empty() {
                labels.push(Label::new(name.as_str(), value.as_str()));
            }
        }
        let has_group_label = |name: &str| group.labels.get(name).is_some_and(|v| !v.is_empty());
        // Scrape-config defaults only where discovery did not set them.
        if !has_group_label("job") {
            labels.push(Label::new("job", job.job_name.as_str()));
        }
        if !has_group_label("__scheme__") {
            labels.push(Label::new("__scheme__", job.scheme.as_str()));
        }
        if !has_group_label("__metrics_path__") {
            labels.push(Label::new("__metrics_path__", job.metrics_path.as_str()));
        }
        if !has_group_label(SCRAPE_INTERVAL_LABEL) {
            labels.push(Label::new(
                SCRAPE_INTERVAL_LABEL,
                self.durations.interval.as_str(),
            ));
        }
        if !has_group_label(SCRAPE_TIMEOUT_LABEL) {
            labels.push(Label::new(
                SCRAPE_TIMEOUT_LABEL,
                self.durations.timeout.as_str(),
            ));
        }
        for (param_label, first) in self.job_params {
            if !has_group_label(param_label) {
                labels.push(Label::new(param_label.as_str(), *first));
            }
        }

        let Some(mut labels) =
            relabel::process_with_scratch(labels, self.remaining_relabels, relabel_scratch)
        else {
            debug!(job = job.job_name, address, "target dropped by relabeling");
            return None;
        };

        let address = get_label(&labels, "__address__").to_owned();
        if !is_valid_target_address(&job.job_name, &address) {
            return None;
        }
        let (interval, timeout, timeout_header) = match target_durations(&labels) {
            Ok(durations) => durations,
            Err(err) => {
                warn!(job = job.job_name, address, %err, "invalid target; skipped");
                return None;
            }
        };
        let scheme = get_label(&labels, "__scheme__").to_owned();
        let mut path = get_label(&labels, "__metrics_path__").to_owned();
        if !path.is_empty() && !path.starts_with('/') {
            path.insert(0, '/');
        }
        let params = build_target_params(&job.params, &labels);
        add_if_absent(&mut labels, "instance", &address);

        labels.retain(|label| !label.name.is_empty() && !label.name.starts_with("__"));
        if let Some(invalid) = labels
            .iter()
            .find(|label| !self.name_validation.is_valid_label_name(&label.name))
        {
            warn!(
                job = job.job_name,
                label = %invalid.name,
                "target has invalid label name for metric_name_validation_scheme; skipped"
            );
            return None;
        }
        sort_labels(&mut labels);

        let (report_labels, report_name_pos) =
            build_report_labels(&labels, self.external_labels.as_ref());
        let (url, request_url) = target_url(&scheme, address, &path, &params);

        Some(Target {
            url,
            params,
            request_url,
            labels,
            report_labels,
            report_name_pos,
            interval,
            timeout,
            timeout_header,
            honor_labels: job.honor_labels,
            honor_timestamps: job.honor_timestamps,
            sample_limit: job.sample_limit,
            body_size_limit: job.body_size_limit.as_bytes(),
            protobuf: self.protobuf,
            track_staleness: self.track_staleness,
            metric_relabel_configs: job.metric_relabel_configs.clone(),
            external_labels: Arc::clone(self.external_labels),
            name_validation: self.name_validation,
        })
    }
}

/// The scrape URL (`scheme://host:port/path`, bracketing bare IPv6
/// addresses) and, when it parses, the pre-built request URL with `params`.
fn target_url(
    scheme: &str,
    address: String,
    path: &str,
    params: &[(String, String)],
) -> (String, Option<reqwest::Url>) {
    let host_port = if address.contains(':')
        && !address.starts_with('[')
        && address.parse::<std::net::Ipv6Addr>().is_ok()
    {
        format!("[{address}]")
    } else {
        address
    };
    let url = format!("{scheme}://{host_port}{path}");
    let request_url = reqwest::Url::parse(&url).ok().map(|mut parsed| {
        if !params.is_empty() {
            parsed
                .query_pairs_mut()
                .extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        parsed
    });
    (url, request_url)
}

/// Read the target's scrape interval and timeout back from the relabeled
/// `__scrape_interval__` / `__scrape_timeout__` labels and validate them like
/// Prometheus' `PopulateLabels`.
fn target_durations(
    labels: &[Label],
) -> Result<(Duration, Duration, reqwest::header::HeaderValue), String> {
    // Same ceiling as the config validation: `tokio::time::interval` and
    // `Instant` arithmetic must not overflow.
    const MAX_DURATION: Duration = Duration::from_hours(8760);
    let parse = |name: &str, what: &str| {
        let raw = get_label(labels, name);
        let value = crate::config::PromDuration::parse(raw)
            .map_err(|err| format!("error parsing scrape {what} {raw:?}: {err}"))?
            .as_duration();
        if value.is_zero() {
            return Err(format!("scrape {what} cannot be 0"));
        }
        if value > MAX_DURATION {
            return Err(format!("scrape {what} {raw:?} exceeds 365d"));
        }
        Ok(value)
    };
    let interval = parse(SCRAPE_INTERVAL_LABEL, "interval")?;
    let timeout = parse(SCRAPE_TIMEOUT_LABEL, "timeout")?;
    if timeout > interval {
        return Err(format!(
            "scrape timeout cannot be greater than scrape interval ({:?} > {:?})",
            get_label(labels, SCRAPE_TIMEOUT_LABEL),
            get_label(labels, SCRAPE_INTERVAL_LABEL)
        ));
    }
    let header = reqwest::header::HeaderValue::from_str(&format!("{}", timeout.as_secs_f64()))
        .map_err(|err| format!("invalid scrape timeout header: {err}"))?;
    Ok((interval, timeout, header))
}

/// Build the sorted query-parameter list for a target, matching Prometheus's
/// `Target.URL()`: start from `job_params` (preserving empty first values and
/// multi-valued entries), then overlay any surviving post-relabel `__param_*`
/// label onto index 0 (or insert a new entry).
fn build_target_params(
    job_params: &std::collections::HashMap<String, Vec<String>>,
    labels: &[Label],
) -> Vec<(String, String)> {
    let mut params_map: std::collections::BTreeMap<String, Vec<String>> = job_params
        .iter()
        .filter(|(_, values)| !values.is_empty())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for label in labels {
        if let Some(param) = label.name.strip_prefix("__param_") {
            if let Some(existing) = params_map.get_mut(param) {
                existing[0] = label.value.to_string();
            } else {
                params_map.insert(param.to_owned(), vec![label.value.to_string()]);
            }
        }
    }
    let mut params = Vec::new();
    for (param, values) in params_map {
        for value in values {
            params.push((param.clone(), value));
        }
    }
    params
}

/// Benchmark helper exposing [`build_targets`] without opening internal target
/// types.
#[doc(hidden)]
#[must_use]
pub fn bench_build_targets(
    job: &ScrapeConfig,
    global: &GlobalConfig,
    groups: &[TargetGroup],
) -> usize {
    let external: Arc<[Label]> = Arc::from([]);
    build_targets(job, global, groups, &external, false).len()
}

fn build_report_labels(target_labels: &[Label], external_labels: &[Label]) -> (Vec<Label>, usize) {
    let mut report_labels = Vec::with_capacity(target_labels.len() + external_labels.len());
    report_labels.extend_from_slice(target_labels);
    let base_len = report_labels.len();
    for external in external_labels {
        if !report_labels[..base_len]
            .iter()
            .any(|label| label.name == external.name)
        {
            report_labels.push(external.clone());
        }
    }
    sort_labels(&mut report_labels);
    let name_pos = report_labels.partition_point(|l| l.name.as_str() < METRIC_NAME_LABEL);
    (report_labels, name_pos)
}

/// Prometheus' `acceptHeader`: the protocols in preference order with
/// descending q-values, then a catch-all below them. Text 1.0.0 also carries
/// the `escaping` parameter telling the target how to spell names that are
/// not legacy-valid.
fn accept_header(protocols: &[ScrapeProtocol], escaping: NameEscapingScheme) -> String {
    // Prometheus starts at one above its number of known protocols (7,
    // counting `OpenMetrics` 2.0), so the values match its header for the
    // same list.
    let mut weight = 8usize;
    let mut header = String::new();
    for protocol in protocols {
        header.push_str(protocol.media_type());
        // Only the newer text formats take the escaping parameter.
        if matches!(
            protocol,
            ScrapeProtocol::PrometheusText1_0_0 | ScrapeProtocol::OpenMetricsText1_0_0
        ) {
            let _ = write!(header, ";escaping={}", escaping.as_str());
        }
        let _ = write!(header, ";q=0.{weight},");
        weight = weight.saturating_sub(1);
    }
    let _ = write!(header, "*/*;q=0.{weight}");
    header
}

const OPENMETRICS_MEDIA_TYPE: &str = "application/openmetrics-text";

/// Wire format of a scrape body, from the response's `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFormat {
    /// Text exposition format; also assumed when the type is missing or
    /// unknown, as before protobuf support.
    Text,
    /// `OpenMetrics` text (`application/openmetrics-text`, any version).
    OpenMetrics,
    /// Delimited `io.prometheus.client.MetricFamily` messages.
    Protobuf,
}

impl BodyFormat {
    /// Like Prometheus' `extractMediaType`, only the media type matters: the
    /// protobuf `proto` and `encoding` parameters are not checked (the body
    /// is always read as delimited `MetricFamily` messages).
    fn from_content_type(content_type: Option<&str>) -> Self {
        let Some(content_type) = content_type else {
            return Self::Text;
        };
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        match media_type.as_str() {
            OPENMETRICS_MEDIA_TYPE => Self::OpenMetrics,
            crate::protobuf::MEDIA_TYPE => Self::Protobuf,
            _ => Self::Text,
        }
    }
}

/// A fetched scrape body and the format it is in.
#[derive(Debug)]
struct ScrapeBody {
    bytes: PooledBodyBuf,
    format: BodyFormat,
}

/// Reusable per-target scrape buffers kept across scrape intervals so
/// interning, label assembly, relabeling and batch merging avoid steady-state
/// heap churn.
#[derive(Default)]
struct ScrapeScratch {
    interner: StringInterner,
    /// Recycled pre-finalization label buffer swapped into `batch.labels` for
    /// parsing and reclaimed in `finalize_batch`, avoiding per-scrape
    /// `old_labels` alloc/free churn.
    raw_labels: Vec<LabelRef>,
    line_labels: Vec<LabelRef>,
    target_refs: Vec<LabelRef>,
    external_refs: Vec<LabelRef>,
    relabel: relabel::BatchRelabeler,
    sort: SortScratch,
    sym_hashes: crate::hash::SymHashCache,
    exported_buf: String,
    merge_conflicts: Vec<(usize, u32)>,
    remap: Vec<u32>,
    /// Decoded byte length of the previous successful scrape body; seeds
    /// `read_body`'s initial allocation on gzipped/chunked responses (no
    /// `Content-Length`) without retaining the body buffer while sleeping.
    last_body_len: usize,
    /// Final label count of the previous finalized batch; sizes the next
    /// scrape's `batch.labels` in one allocation even when metric relabeling
    /// adds labels.
    last_final_labels: usize,
}

/// Validation defects discovered during [`finalize_batch`].
#[derive(Default)]
struct FinalizeStatus {
    /// Under legacy name validation: the first metric or label name of the
    /// finalized series, before external labels, that the legacy rules reject.
    invalid_legacy_name: Option<String>,
    /// Whether `metric_relabel_configs` removed `__name__` from a surviving
    /// series.
    missing_metric_name: bool,
}

/// Parse a scrape body into a flat [`SeriesBatch`]. Shared by live scrapes
/// and staleness re-derivation, which must produce the same series.
///
/// On `Ok`, `interner` stays synchronized with the returned batch's
/// [`StringArena`] so subsequent finalization can intern target/relabel
/// strings directly into the same arena without re-indexing.
fn parse_body(
    target: &Target,
    body: &[u8],
    format: BodyFormat,
    default_timestamp_ms: i64,
    interner: &mut StringInterner,
    labels_buf: Vec<LabelRef>,
) -> Result<SeriesBatch, String> {
    match format {
        BodyFormat::Text | BodyFormat::OpenMetrics => {
            let text_format = if format == BodyFormat::OpenMetrics {
                crate::parser::TextFormat::OpenMetrics
            } else {
                crate::parser::TextFormat::Prometheus
            };
            let text = crate::parser::body_text(body, text_format)
                .map_err(|err| format!("scrape body is not valid UTF-8: {err}"))?;
            crate::parser::parse_batch_with_labels(
                &text,
                default_timestamp_ms,
                target.honor_timestamps,
                false,
                interner,
                labels_buf,
                text_format,
            )
            .map_err(|err| format!("scrape body failed to parse: {err}"))
        }
        BodyFormat::Protobuf => crate::protobuf::parse_batch_with_labels(
            body,
            default_timestamp_ms,
            target.protobuf,
            false,
            interner,
            labels_buf,
        )
        .map(|mut batch| {
            // Decoded under UTF-8 rules (see `build_targets`): any name may
            // still need the legacy check.
            batch.may_have_non_legacy_names |=
                target.name_validation == NameValidationScheme::Legacy;
            batch
        })
        .map_err(|err| format!("protobuf scrape body failed to parse: {err}")),
    }
}

/// Deterministic per-target hash that spreads scrapes over the interval,
/// like Prometheus' scrape loop offset (including query params so blackbox
/// targets sharing a path spread out too).
fn target_phase_hash(target: &Target) -> u64 {
    let mut hasher = crate::hash::FxHasher::default();
    std::hash::Hasher::write(&mut hasher, target.url.as_bytes());
    for (k, v) in &target.params {
        std::hash::Hasher::write(&mut hasher, k.as_bytes());
        std::hash::Hasher::write(&mut hasher, v.as_bytes());
    }
    std::hash::Hasher::finish(&hasher)
}

/// Delay until a target's first scrape. The phase (`hash % interval`) is
/// pinned to the wall clock, like Prometheus' `Target.offset`, so a loop
/// restarted by a reload keeps its schedule instead of shifting by the
/// restart time and skipping up to one interval.
fn first_scrape_delay(interval: Duration, hash: u64, now: std::time::SystemTime) -> Duration {
    let interval_nanos = interval.as_nanos().max(1);
    let now_nanos = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos() % interval_nanos);
    let mut next = interval_nanos - now_nanos + u128::from(hash) % interval_nanos;
    if next > interval_nanos {
        next -= interval_nanos;
    }
    Duration::from_nanos(u64::try_from(next).unwrap_or(u64::MAX))
}

async fn scrape_loop(
    target: Arc<Target>,
    env: LoopEnv,
    mut stop: watch::Receiver<bool>,
    mut removed: watch::Receiver<bool>,
) {
    let interval = target.interval.max(Duration::from_millis(1));
    let key = target.delivery_key();
    // Take over the series state a previous loop for this target left
    // behind (target flap, job changed by a reload).
    let mut state = env
        .parking
        .claim(&env.job, key)
        .await
        .unwrap_or_else(|| ParkedLoop::new(target.track_staleness));
    let first_delay = first_scrape_delay(
        interval,
        target_phase_hash(&target),
        std::time::SystemTime::now(),
    );
    tokio::select! {
        biased;
        _ = stop.wait_for(|stop| *stop) => return park_loop(&target, &env, state),
        _ = removed.wait_for(|gone| *gone) => return park_loop(&target, &env, state),
        () = tokio::time::sleep(first_delay) => {}
    }

    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    debug!(url = target.url, "scrape loop started");
    // Log failures on state transitions only: one warning when a target
    // goes down (and one when it recovers), not one per interval.
    let mut last_error: Option<String> = None;
    let mut failures = 0u64;
    // `state.tracker`: series identities of the previous scrape, for
    // `scrape_series_added` and (with tracking on) staleness markers. Series
    // carrying explicit exposition timestamps are exempt from staleness,
    // matching Prometheus. With tracking off: no retained body, no markers.
    let mut scratch = ScrapeScratch::default();
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|stop| *stop) => return park_loop(&target, &env, state),
            _ = removed.wait_for(|gone| *gone) => return park_loop(&target, &env, state),
            _ = ticker.tick() => {}
        }
        let outcome = tokio::select! {
            biased;
            _ = stop.wait_for(|stop| *stop) => return park_loop(&target, &env, state),
            _ = removed.wait_for(|gone| *gone) => return park_loop(&target, &env, state),
            outcome = scrape_once(&target, &env.client, &env.http, &env.body_pool, &mut scratch) => outcome,
        };
        crate::telemetry::METRICS.scrapes_total.inc();
        if outcome.error.is_some() {
            crate::telemetry::METRICS.scrape_failures_total.inc();
        }
        log_scrape_transition(
            &target.url,
            last_error.as_deref(),
            outcome.error.as_deref(),
            &mut failures,
        );
        last_error = outcome.error;
        state.last_start_ms = Some(outcome.start_ms);

        let mut batch = outcome.series;
        let mut report = outcome.report;
        let fingerprint = state.tracker.drop_duplicate_series(&mut batch);
        let (markers, added) = state.tracker.advance_scrape(
            &target,
            &batch,
            outcome.retained_body,
            outcome.start_ms,
            outcome.flush_cache,
            Some(fingerprint),
        );
        report.series_added = to_f64(added);
        if target.track_staleness {
            crate::telemetry::METRICS
                .staleness_markers_total
                .add(markers.len() as u64);
            if !markers.is_empty() {
                batch.append_batch(&markers, &mut scratch.interner, &mut scratch.remap);
            }
            track_report_series(
                &mut state,
                &target,
                &mut batch,
                outcome.start_ms,
                &mut scratch,
            );
        }
        append_report_series(
            &mut batch,
            &target,
            outcome.start_ms,
            report,
            &mut scratch.interner,
            &mut scratch.line_labels,
        );
        env.remote_write.borrow().send_batch(key, batch);
    }
}

/// Record that `target` sends the report series from now on. If the state
/// was taken over from a target whose report series had other labels (e.g.
/// changed external labels), those series end here: their staleness
/// markers go into `batch`.
fn track_report_series(
    state: &mut ParkedLoop,
    target: &Arc<Target>,
    batch: &mut SeriesBatch,
    start_ms: i64,
    scratch: &mut ScrapeScratch,
) {
    if let Some(previous) = state
        .reported_by
        .take_if(|previous| previous.report_labels != target.report_labels)
    {
        append_report_series(
            batch,
            &previous,
            start_ms,
            ScrapeReport::stale(),
            &mut scratch.interner,
            &mut scratch.line_labels,
        );
    }
    if state.reported_by.is_none() {
        state.reported_by = Some(Arc::clone(target));
    }
}

/// A scrape loop stops (target removed, job stopped or changed): park its
/// series state for a successor and schedule the end-of-run staleness
/// markers for when none shows up. A loop that never scraped leaves
/// nothing (Prometheus: no markers without a scrape).
fn park_loop(target: &Arc<Target>, env: &LoopEnv, mut state: ParkedLoop) {
    let Some(last_start_ms) = state.last_start_ms else {
        return;
    };
    if *env.shutdown.borrow() {
        return;
    }
    state.tracker.pin_target(target);
    let key = target.delivery_key();
    let (stale_ms, delay) = end_of_run_schedule(
        last_start_ms,
        crate::telemetry::unix_timestamp_ms(),
        target.interval,
    );
    let task_env = env.clone();
    let target = Arc::clone(target);
    env.parking.park_with_timer(&env.job, key, state, |ticket| {
        tokio::spawn(async move {
            let env = task_env;
            let mut shutdown = env.shutdown.clone();
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => return,
                () = tokio::time::sleep(delay) => {}
            }
            let Some((mut parked, done)) = env.parking.expire(&env.job, key, ticket) else {
                // Taken over by a new loop for the same target.
                return;
            };
            if let Some(markers) = end_of_run_markers(&mut parked, &target, stale_ms) {
                env.parking
                    .send_unless_closed(&env.remote_write, key, markers);
            }
            env.parking.finish(&env.job, key, ticket, &done);
        })
        .abort_handle()
    });
}

/// Staleness markers for all series (and report series) a target that left
/// the target set and did not come back has written.
fn end_of_run_markers(
    state: &mut ParkedLoop,
    target: &Target,
    timestamp: i64,
) -> Option<SeriesBatch> {
    if !state.tracker.is_staleness_enabled() {
        return None;
    }
    let mut scratch = ScrapeScratch::default();
    let mut markers = state.tracker.drain_all(target, timestamp, &mut scratch);
    if let Some(reporter) = &state.reported_by {
        append_report_series(
            &mut markers,
            reporter,
            timestamp,
            ScrapeReport::stale(),
            &mut scratch.interner,
            &mut scratch.line_labels,
        );
    }
    debug!(
        url = target.url,
        series = markers.len(),
        "target gone; end-of-run staleness markers sent"
    );
    Some(markers)
}

fn log_scrape_transition(
    url: &str,
    last_error: Option<&str>,
    current_error: Option<&str>,
    failures: &mut u64,
) {
    match (last_error, current_error) {
        (None, Some(message)) => {
            *failures = 1;
            warn!(url, error = message, "target scrape failing");
        }
        (Some(previous), Some(message)) => {
            *failures += 1;
            if previous == message {
                debug!(
                    url,
                    error = message,
                    failures = *failures,
                    "target still failing"
                );
            } else {
                warn!(
                    url,
                    error = message,
                    failures = *failures,
                    "target scrape still failing, error changed"
                );
            }
        }
        (Some(_), None) => {
            info!(url, failures = *failures, "target scrape recovered");
            *failures = 0;
        }
        (None, None) => {}
    }
}

/// Salt folded into the fingerprint lanes of explicitly timestamped series,
/// so a series switching between scrape and explicit timestamps (which moves
/// it in or out of staleness tracking) changes the fingerprint.
const EXPLICIT_TS_SALT: u64 = 0xa076_1d64_78bd_642f;

/// 128-bit order-independent multiset fingerprint over a scrape's series
/// `identity_hash`es (salted for explicitly timestamped series).
///
/// Using two independent bijective 64-bit mixing lanes summed mod 2^64 makes
/// the fingerprint invariant to exporter iteration order (e.g. Go map
/// randomization) while detecting any added, removed, duplicated, or
/// re-timestamped series in O(N) with zero sorting, zero writes, and 32 bytes
/// of state per target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SeriesFingerprint {
    count: usize,
    /// How many of `count` carried an explicit timestamp.
    explicit: usize,
    sum1: u64,
    sum2: u64,
}

#[inline]
fn mix64_a(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn mix64_b(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 27)).wrapping_mul(0xd6e8_feb8_6659_fd93);
    x ^ (x >> 31)
}

#[inline]
fn fingerprint_batch(batch: &SeriesBatch) -> SeriesFingerprint {
    let mut explicit = 0usize;
    let mut sum1 = 0u64;
    let mut sum2 = 0u64;
    for entry in &batch.series {
        let mut h = entry.identity_hash;
        if entry.has_explicit_timestamp {
            explicit += 1;
            h ^= EXPLICIT_TS_SALT;
        }
        sum1 = sum1.wrapping_add(mix64_a(h));
        sum2 = sum2.wrapping_add(mix64_b(h));
    }
    SeriesFingerprint {
        count: batch.series.len(),
        explicit,
        sum1,
        sum2,
    }
}

/// The series identities of a target's last scrape — the part of Prometheus'
/// per-target `scrapeCache` that `scrape_series_added` and staleness depend
/// on. Kept for every target, whether or not staleness tracking is on.
///
/// Identities are the `identity_hash`es of the final (post metric
/// relabeling) label sets, so a series counts as added exactly when what is
/// sent is new. Stored as sorted vectors (8 bytes per series, two buffers
/// swapped per changing scrape, no per-scrape allocation in steady state).
#[derive(Debug, Default)]
struct SeriesCache {
    /// Sorted, deduplicated identities of every series of the last scrape
    /// that flushed the cache (a successful, non-empty one).
    seen: Vec<u64>,
    /// Sorted subset of `seen` whose samples all carried explicit
    /// timestamps, which are exempt from staleness. Almost always empty.
    explicit_only: Vec<u64>,
    /// Reused buffers for the incoming scrape, swapped with the above.
    next_seen: Vec<u64>,
    next_explicit_only: Vec<u64>,
    /// Fingerprint of the batch `seen` was built from, letting steady-state
    /// scrapes skip the O(N log N) sort + diff entirely.
    fingerprint: Option<SeriesFingerprint>,
}

impl SeriesCache {
    /// Fill `next_seen` / `next_explicit_only` from `batch`.
    fn collect(&mut self, batch: &SeriesBatch, fp: &SeriesFingerprint) {
        self.next_seen.clear();
        self.next_seen.reserve(fp.count);
        self.next_seen
            .extend(batch.series.iter().map(|entry| entry.identity_hash));
        self.next_seen.sort_unstable();
        self.next_seen.dedup();

        self.next_explicit_only.clear();
        if fp.explicit > 0 {
            self.next_explicit_only.extend(
                batch
                    .series
                    .iter()
                    .filter(|entry| entry.has_explicit_timestamp)
                    .map(|entry| entry.identity_hash),
            );
            self.next_explicit_only.sort_unstable();
            self.next_explicit_only.dedup();
            // An identity also exposed with the scrape timestamp is tracked.
            let mut timestamped = vec![false; self.next_explicit_only.len()];
            for entry in batch.series.iter().filter(|e| !e.has_explicit_timestamp) {
                if let Ok(index) = self.next_explicit_only.binary_search(&entry.identity_hash) {
                    timestamped[index] = true;
                }
            }
            let mut index = 0usize;
            self.next_explicit_only.retain(|_| {
                let keep = !timestamped[index];
                index += 1;
                keep
            });
        }
    }

    /// Linear two-pointer diff of `seen` against `next_seen`: returns how
    /// many incoming identities are new, and with `vanished` pushes the
    /// staleness-tracked previous identities (not in `explicit_only`) that are
    /// gone. A series still exposed, but now with an explicit timestamp, is
    /// not gone: Prometheus does not mark it stale either.
    fn diff(&self, mut vanished: Option<&mut Vec<u64>>) -> usize {
        let mut added = 0usize;
        let mut next = self.next_seen.iter().copied().peekable();
        for &old in &self.seen {
            while next.next_if(|&new| new < old).is_some() {
                added += 1;
            }
            if next.next_if_eq(&old).is_none()
                && let Some(vanished) = vanished.as_deref_mut()
                && self.explicit_only.binary_search(&old).is_err()
            {
                vanished.push(old);
            }
        }
        added + next.count()
    }

    /// Make the collected incoming scrape the cache's state.
    fn commit(&mut self, fp: SeriesFingerprint) {
        std::mem::swap(&mut self.seen, &mut self.next_seen);
        std::mem::swap(&mut self.explicit_only, &mut self.next_explicit_only);
        self.fingerprint = Some(fp);
    }

    /// Whether the collected incoming scrape has exactly the cached sets.
    fn next_matches(&self) -> bool {
        self.seen == self.next_seen && self.explicit_only == self.next_explicit_only
    }

    /// Sorted staleness-tracked identities: `seen` minus `explicit_only`.
    fn tracked_hashes(&self) -> Vec<u64> {
        if self.explicit_only.is_empty() {
            return self.seen.clone();
        }
        self.seen
            .iter()
            .copied()
            .filter(|hash| self.explicit_only.binary_search(hash).is_err())
            .collect()
    }

    fn tracked_len(&self) -> usize {
        self.seen.len() - self.explicit_only.len()
    }
}

/// Per-target series state: the [`SeriesCache`] behind
/// `scrape_series_added`, plus — with `--staleness.enable-tracking` — the
/// staleness tracking built on the same identities, vmagent-style.
///
/// Instead of one stored label set per active series (~500B each at 300k
/// series), staleness tracking retains the previous scrape's raw body — one
/// allocation with no per-series overhead — next to the cache's sorted
/// identity vector (8 bytes per series), which it shares rather than keeping
/// its own. When series vanish (pod churn, an exporter dropping a series, a
/// failed scrape), their label sets are re-derived by re-parsing the retained
/// body through the same deterministic pipeline that produced them. Steady
/// state costs one O(N) fingerprint pass per scrape; the sort + diff runs only
/// when the series set changes and the re-parse only on vanish events. A u64
/// hash collision (odds ~1e-9 at 300k series) costs at most one wrong or
/// missing marker or added count, never wrong sample data.
///
/// Like Prometheus' `iterDone(false)`, a failed or empty scrape marks every
/// tracked series stale but keeps the cache, so the next successful scrape
/// does not report its series as added again.
enum LiveState {
    /// Series in `cache` are live; holds the compressed body of the last
    /// emitted scrape when available for re-deriving vanished labels.
    Live(Option<RetainedScrape>),
    /// Every staleness-tracked series in `cache` was already marked stale
    /// (failed or empty scrape, target removal): nothing is live.
    MarkedStale,
}

struct StalenessState {
    live: LiveState,
    /// Last size reported into the global `tracked_series` gauge.
    tracked_reported: u64,
    /// Reused snappy encoder for compressing retained bodies.
    encoder: snap::raw::Encoder,
}

impl StalenessState {
    fn new() -> Self {
        Self {
            live: LiveState::Live(None),
            tracked_reported: 0,
            encoder: snap::raw::Encoder::new(),
        }
    }

    fn is_marked_stale(&self) -> bool {
        matches!(self.live, LiveState::MarkedStale)
    }

    fn retained(&self) -> Option<&RetainedScrape> {
        match &self.live {
            LiveState::Live(retained) => retained.as_ref(),
            LiveState::MarkedStale => None,
        }
    }

    fn update_retained(
        &mut self,
        target: &Target,
        retained_body: Option<ScrapeBody>,
        start_ms: i64,
        unchanged: bool,
    ) {
        let next = match retained_body {
            None => None,
            Some(body) => {
                if unchanged && matches!(self.live, LiveState::Live(Some(_))) {
                    return;
                }
                let mut tmp = Vec::new();
                match crate::remote_write::compress_snappy(&mut self.encoder, &body.bytes, &mut tmp)
                {
                    Ok(compressed) => Some(RetainedScrape {
                        compressed: Box::from(compressed),
                        format: body.format,
                        start_ms,
                        derived_by: None,
                    }),
                    Err(err) => {
                        warn!(
                            url = target.url,
                            %err,
                            "compressing retained scrape body failed; staleness markers unavailable until the next scrape"
                        );
                        None
                    }
                }
            }
        };
        self.live = LiveState::Live(next);
    }

    fn update_gauge(&mut self, live_count: usize) {
        let now = live_count as u64;
        if now >= self.tracked_reported {
            crate::telemetry::METRICS
                .tracked_series
                .add(now - self.tracked_reported);
        } else {
            crate::telemetry::METRICS
                .tracked_series
                .sub(self.tracked_reported - now);
        }
        self.tracked_reported = now;
    }
}

struct SeriesTracker {
    cache: SeriesCache,
    /// Present when `--staleness.enable-tracking` is enabled. When `None`,
    /// only `cache` is maintained and no retained body or encoder is kept.
    staleness: Option<StalenessState>,
}

impl Default for SeriesTracker {
    fn default() -> Self {
        Self::new(true)
    }
}

struct RetainedScrape {
    /// Snappy-compressed exposition body, exact-sized (`Box<[u8]>`) rather
    /// than `compress_vec`'s over-allocated `Vec<u8>` (which retained ~1.17×
    /// the uncompressed capacity). Measured ~7x smaller than the raw text on
    /// the pgo-corpus bodies at ~2.2 GB/s compression (~23 µs per 50 KiB
    /// scrape); decompressed only on vanish events.
    compressed: Box<[u8]>,
    format: BodyFormat,
    start_ms: i64,
    /// The target whose pipeline produced this body's series, once the
    /// tracker has been handed to another target (a reload may have changed
    /// relabeling). `None`: the caller's target.
    derived_by: Option<Arc<Target>>,
}

impl SeriesTracker {
    fn new(staleness: bool) -> Self {
        Self {
            cache: SeriesCache::default(),
            staleness: staleness.then(StalenessState::new),
        }
    }

    fn is_staleness_enabled(&self) -> bool {
        self.staleness.is_some()
    }

    #[cfg(test)]
    fn retained(&self) -> Option<&RetainedScrape> {
        self.staleness.as_ref().and_then(StalenessState::retained)
    }

    /// Number of live staleness-tracked series.
    fn tracked_len(&self) -> usize {
        if self
            .staleness
            .as_ref()
            .is_some_and(|state| !state.is_marked_stale())
        {
            self.cache.tracked_len()
        } else {
            0
        }
    }

    /// [`Self::advance_scrape`] returning only the markers, treating an
    /// empty `batch` as a failed scrape.
    fn advance(
        &mut self,
        target: &Target,
        batch: &SeriesBatch,
        retained_body: Option<ScrapeBody>,
        start_ms: i64,
    ) -> SeriesBatch {
        let flush = !batch.series.is_empty();
        self.advance_scrape(target, batch, retained_body, start_ms, flush, None)
            .0
    }

    /// Like Prometheus, a series exposed more than once in one scrape keeps
    /// its first sample: a later sample without an explicit timestamp is
    /// dropped (`ErrDuplicateSampleForTimestamp`), so the receiver never
    /// sees two values for one series and timestamp. The dropped samples
    /// still count in `scrape_samples_post_metric_relabeling`, as upstream.
    ///
    /// Series are compared by their final labels (Prometheus compares the
    /// raw exposition text; series that only collide after relabeling are
    /// also deduplicated here, where Prometheus would forward both).
    ///
    /// Returns the fingerprint of the resulting batch for
    /// [`Self::advance_scrape`]. In the steady state the batch matches the
    /// cached (duplicate-free) scrape and this is one O(N) pass.
    fn drop_duplicate_series(&self, batch: &mut SeriesBatch) -> SeriesFingerprint {
        let fp = fingerprint_batch(batch);
        // The fingerprint ignores timestamps and order, so with explicitly
        // timestamped samples a match does not prove the batch is
        // duplicate-free (`m 3 2000` + `m 4` matches `m 1` + `m 2 500`).
        if batch.series.len() < 2 || (fp.explicit == 0 && self.cache.fingerprint == Some(fp)) {
            return fp;
        }
        let mut order: Vec<(u64, u32)> = batch
            .series
            .iter()
            .enumerate()
            .map(|(index, entry)| (entry.identity_hash, crate::wire::to_u32(index)))
            .collect();
        order.sort_unstable();
        let mut drop = Vec::new();
        for run in order.chunk_by(|a, b| a.0 == b.0) {
            // `run` is sorted by index: the first occurrence is kept.
            for &(_, index) in &run[1..] {
                if !batch.series[index as usize].has_explicit_timestamp {
                    drop.push(index);
                }
            }
        }
        if drop.is_empty() {
            return fp;
        }
        drop.sort_unstable();
        let mut drop = drop.into_iter().peekable();
        let mut index = 0u32;
        batch.series.retain(|_| {
            let keep = drop.next_if_eq(&index).is_none();
            index += 1;
            keep
        });
        fingerprint_batch(batch)
    }

    /// Mark every currently live series stale (failed or empty scrape),
    /// preserving the identity cache like Prometheus' `iterDone(false)`.
    fn mark_all_stale(&mut self, target: &Target, start_ms: i64) -> SeriesBatch {
        let Some(state) = self.staleness.as_mut() else {
            return SeriesBatch::default();
        };
        let markers = if state.is_marked_stale() {
            SeriesBatch::default()
        } else {
            let vanished = self.cache.tracked_hashes();
            let mut scratch = ScrapeScratch::default();
            rederive_markers(state.retained(), target, &vanished, start_ms, &mut scratch)
        };
        state.live = LiveState::MarkedStale;
        state.update_gauge(0);
        markers
    }

    /// Advance by one scrape. Returns the staleness markers for every
    /// tracked series present before but gone now (only series carrying the
    /// scrape timestamp are tracked — explicitly timestamped samples are
    /// exempt from staleness, like in Prometheus), and the number of series
    /// not in the cache, for `scrape_series_added`.
    ///
    /// `flush` is false for a failed or empty scrape (`batch` is then
    /// empty): every tracked series goes stale, but the cache is kept, like
    /// Prometheus' `iterDone(false)`, and nothing counts as added.
    fn advance_scrape(
        &mut self,
        target: &Target,
        batch: &SeriesBatch,
        retained_body: Option<ScrapeBody>,
        start_ms: i64,
        flush: bool,
        fingerprint: Option<SeriesFingerprint>,
    ) -> (SeriesBatch, usize) {
        if !flush {
            debug_assert!(batch.series.is_empty(), "non-flushing scrapes emit nothing");
            return (self.mark_all_stale(target, start_ms), 0);
        }

        // O(N) steady-state fast path: when the order-independent 128-bit
        // multiset fingerprint matches the cached scrape, the series set is
        // unchanged — nothing added, nothing vanished; skip collecting,
        // sorting, diffing, and recompressing the retained body.
        let fp = fingerprint.unwrap_or_else(|| fingerprint_batch(batch));
        if self.cache.fingerprint == Some(fp) {
            if let Some(state) = self.staleness.as_mut() {
                let was_stale = state.is_marked_stale();
                state.update_retained(target, retained_body, start_ms, !was_stale);
                if was_stale {
                    state.update_gauge(self.cache.tracked_len());
                }
            }
            return (SeriesBatch::default(), 0);
        }

        self.cache.collect(batch, &fp);
        let Some(state) = self.staleness.as_mut() else {
            let added = self.cache.diff(None);
            self.cache.commit(fp);
            return (SeriesBatch::default(), added);
        };

        // After a failed scrape everything was already marked stale.
        let was_stale = state.is_marked_stale();
        let mut vanished = Vec::new();
        let added = self.cache.diff((!was_stale).then_some(&mut vanished));
        let markers = if vanished.is_empty() {
            SeriesBatch::default()
        } else {
            let mut scratch = ScrapeScratch::default();
            rederive_markers(state.retained(), target, &vanished, start_ms, &mut scratch)
        };
        // When the sets match after deduplication (e.g. a scrape previously
        // carried duplicate series that disappeared), the already-retained
        // body stays valid.
        let unchanged = !was_stale && self.cache.next_matches();
        state.update_retained(target, retained_body, start_ms, unchanged);
        self.cache.commit(fp);
        state.update_gauge(self.cache.tracked_len());
        (markers, added)
    }

    /// Record that the retained body was produced by `target`, before the
    /// tracker moves to a loop whose target (and pipeline) may differ.
    fn pin_target(&mut self, target: &Arc<Target>) {
        if let Some(StalenessState {
            live: LiveState::Live(Some(retained)),
            ..
        }) = &mut self.staleness
        {
            retained
                .derived_by
                .get_or_insert_with(|| Arc::clone(target));
        }
    }

    /// Emit markers for everything currently tracked (target removal).
    /// Leaves `scratch.interner` synchronized with the returned batch's arena.
    fn drain_all(
        &mut self,
        target: &Target,
        timestamp: i64,
        scratch: &mut ScrapeScratch,
    ) -> SeriesBatch {
        let Some(state) = self.staleness.as_mut() else {
            scratch.interner.clear();
            return SeriesBatch::default();
        };
        let vanished = if !state.is_marked_stale() && self.cache.tracked_len() > 0 {
            self.cache.tracked_hashes()
        } else {
            Vec::new()
        };
        let markers = rederive_markers(state.retained(), target, &vanished, timestamp, scratch);
        crate::telemetry::METRICS
            .staleness_markers_total
            .add(markers.len() as u64);
        state.live = LiveState::MarkedStale;
        self.cache.fingerprint = None;
        state.update_gauge(0);
        markers
    }
}

/// Re-parse `retained` and rebuild the final label sets of the `vanished`
/// hashes (must be sorted). The pipeline is deterministic, so re-derived label
/// sets are identical to what was originally sent.
///
/// Leaves `scratch.interner` synchronized with the returned batch's arena.
fn rederive_markers(
    retained: Option<&RetainedScrape>,
    target: &Target,
    vanished: &[u64],
    timestamp: i64,
    scratch: &mut ScrapeScratch,
) -> SeriesBatch {
    if vanished.is_empty() {
        scratch.interner.clear();
        return SeriesBatch::default();
    }
    let Some(retained) = retained else {
        scratch.interner.clear();
        return SeriesBatch::default();
    };
    let target = retained.derived_by.as_deref().unwrap_or(target);
    // The body compressed cleanly when it was retained; failures from
    // here on would be determinism bugs.
    let Ok(body) = snap::raw::Decoder::new().decompress_vec(&retained.compressed) else {
        warn!(
            url = target.url,
            "retained scrape body failed to decompress; staleness markers skipped"
        );
        scratch.interner.clear();
        return SeriesBatch::default();
    };
    let raw_labels = std::mem::take(&mut scratch.raw_labels);
    let mut parsed = match parse_body(
        target,
        &body,
        retained.format,
        retained.start_ms,
        &mut scratch.interner,
        raw_labels,
    ) {
        Ok(batch) => batch,
        Err(err) => {
            warn!(
                url = target.url,
                err, "retained scrape body failed to re-parse; staleness markers skipped"
            );
            scratch.interner.clear();
            return SeriesBatch::default();
        }
    };
    // Finalize through the exact same pipeline as live scrapes so
    // canonical post-relabel, sorted `identity_hash` values match even when
    // `metric_relabel_configs` drops/rewrites labels or exporters reorder
    // labels across scrapes.
    if let Err(err) = finalize_batch(&mut parsed, target, scratch) {
        warn!(
            url = target.url,
            err, "retained scrape body failed to finalize; staleness markers skipped"
        );
        scratch.interner.clear();
        return SeriesBatch::default();
    }
    parsed.histograms.clear();

    let mut consumed = vec![false; vanished.len()];
    let mut write_idx = 0usize;
    for read_idx in 0..parsed.series.len() {
        let entry = &parsed.series[read_idx];
        if entry.has_explicit_timestamp {
            continue;
        }
        let Ok(index) = vanished.binary_search(&entry.identity_hash) else {
            continue;
        };
        if consumed[index] {
            continue;
        }
        consumed[index] = true;
        parsed.series[write_idx] = SeriesEntry {
            label_start: entry.label_start,
            label_len: entry.label_len,
            histogram_idx: 0,
            has_explicit_timestamp: false,
            sample: Sample {
                value: crate::model::stale_nan(),
                timestamp,
            },
            identity_hash: 0,
        };
        write_idx += 1;
    }
    parsed.series.truncate(write_idx);
    parsed
}

/// Benchmark harness for the per-scrape hot path of a text target: parse
/// into a batch and finalize it (target labels, sorting, series identity),
/// reusing one target's scratch like the scrape loop does.
#[doc(hidden)]
pub struct BenchFinalize {
    target: Target,
    scratch: ScrapeScratch,
}

impl std::fmt::Debug for BenchFinalize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BenchFinalize").finish_non_exhaustive()
    }
}

impl Default for BenchFinalize {
    fn default() -> Self {
        let labels = vec![
            Label::new("instance", "127.0.0.1:9100"),
            Label::new("job", "node"),
        ];
        let external_labels: Arc<[Label]> = Arc::from([Label::new("cluster", "bench")]);
        let (report_labels, report_name_pos) = build_report_labels(&labels, &external_labels);
        Self {
            target: Target {
                url: "http://127.0.0.1:9100/metrics".to_owned(),
                params: Vec::new(),
                request_url: None,
                labels,
                report_labels,
                report_name_pos,
                interval: Duration::from_secs(15),
                timeout: Duration::from_secs(10),
                timeout_header: reqwest::header::HeaderValue::from_static("10"),
                honor_labels: false,
                honor_timestamps: true,
                sample_limit: 0,
                body_size_limit: 0,
                protobuf: crate::protobuf::Options::default(),
                track_staleness: false,
                metric_relabel_configs: Vec::new(),
                external_labels,
                name_validation: NameValidationScheme::default(),
            },
            scratch: ScrapeScratch::default(),
        }
    }
}

impl BenchFinalize {
    /// Parse and finalize `body` as one scrape; returns the series count.
    ///
    /// # Panics
    ///
    /// If `body` does not parse.
    pub fn scrape(&mut self, body: &str, start_ms: i64) -> usize {
        let raw_labels = std::mem::take(&mut self.scratch.raw_labels);
        let mut batch = parse_body(
            &self.target,
            body.as_bytes(),
            BodyFormat::Text,
            start_ms,
            &mut self.scratch.interner,
            raw_labels,
        )
        .expect("benchmark body parses");
        finalize_batch(&mut batch, &self.target, &mut self.scratch)
            .expect("benchmark batch finalizes");
        batch.len()
    }
}

/// Benchmark harness exposing [`SeriesTracker::advance`] on a steady-state
/// batch without opening up internal target types.
#[doc(hidden)]
pub struct BenchSeriesTracker {
    tracker: SeriesTracker,
    target: Target,
}

impl std::fmt::Debug for BenchSeriesTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BenchSeriesTracker")
            .field("tracked", &self.tracker.tracked_len())
            .finish_non_exhaustive()
    }
}

impl BenchSeriesTracker {
    /// A tracker with staleness tracking on, primed with `initial`.
    #[must_use]
    pub fn new(initial: &SeriesBatch, start_ms: i64) -> Self {
        Self::with_staleness(initial, start_ms, true)
    }

    /// A tracker primed with `initial`; with `staleness` off it maintains
    /// only the `scrape_series_added` series cache.
    #[must_use]
    pub fn with_staleness(initial: &SeriesBatch, start_ms: i64, staleness: bool) -> Self {
        let target = Target {
            url: "http://127.0.0.1:9100/metrics".to_owned(),
            params: Vec::new(),
            request_url: None,
            labels: Vec::new(),
            report_labels: Vec::new(),
            report_name_pos: 0,
            interval: Duration::from_secs(15),
            timeout: Duration::from_secs(10),
            timeout_header: reqwest::header::HeaderValue::from_static("10"),
            honor_labels: false,
            honor_timestamps: true,
            sample_limit: 0,
            body_size_limit: 0,
            protobuf: crate::protobuf::Options::default(),
            track_staleness: staleness,
            metric_relabel_configs: Vec::new(),
            external_labels: Arc::from([]),
            name_validation: NameValidationScheme::default(),
        };
        let mut tracker = SeriesTracker::new(staleness);
        let _ = tracker.advance(&target, initial, None, start_ms);
        Self { tracker, target }
    }

    /// Run one steady-state `advance` (no retained-body recompression) and
    /// return the number of emitted staleness markers.
    #[inline]
    pub fn advance_steady(&mut self, batch: &SeriesBatch, start_ms: i64) -> usize {
        self.tracker
            .advance(&self.target, batch, None, start_ms)
            .len()
    }

    /// Run one successful scrape of `batch` (no retained body) and return
    /// its `scrape_series_added` count.
    #[inline]
    pub fn advance_added(&mut self, batch: &SeriesBatch, start_ms: i64) -> usize {
        self.tracker
            .advance_scrape(&self.target, batch, None, start_ms, true, None)
            .1
    }
}

/// Every exit path — target removal, config reload, shutdown, panic — must
/// return this tracker's contribution to the global gauge, or reloads leak
/// it upward (observed: gauge at 564k with 306k live series after reloads).
impl Drop for StalenessState {
    fn drop(&mut self) {
        crate::telemetry::METRICS
            .tracked_series
            .sub(self.tracked_reported);
        self.tracked_reported = 0;
    }
}

/// Values for the 5 synthetic scrape report metrics (`up`,
/// `scrape_duration_seconds`, `scrape_samples_scraped`,
/// `scrape_samples_post_metric_relabeling`, `scrape_series_added`).
#[derive(Debug, Clone, Copy)]
struct ScrapeReport {
    up: f64,
    duration_seconds: f64,
    samples_scraped: f64,
    samples_post_metric_relabeling: f64,
    series_added: f64,
}

impl ScrapeReport {
    fn stale() -> Self {
        let stale = crate::model::stale_nan();
        Self {
            up: stale,
            duration_seconds: stale,
            samples_scraped: stale,
            samples_post_metric_relabeling: stale,
            series_added: stale,
        }
    }

    fn values(self) -> [f64; 5] {
        [
            self.up,
            self.duration_seconds,
            self.samples_scraped,
            self.samples_post_metric_relabeling,
            self.series_added,
        ]
    }
}

/// One scrape's output, kept apart so staleness tracking can tell scraped
/// data from the synthetic report series.
struct ScrapeOutcome {
    series: SeriesBatch,
    report: ScrapeReport,
    /// Raw exposition body, present only when staleness tracking is on and
    /// `series` was actually emitted — tracking must reflect what was sent.
    retained_body: Option<ScrapeBody>,
    /// Whether the scrape flushes the target's series cache: it succeeded
    /// with a non-empty body. Failed and sample-limit-exceeded scrapes do
    /// not, like Prometheus' `iterDone(false)`; `series` is then empty.
    flush_cache: bool,
    start_ms: i64,
    error: Option<String>,
}

async fn scrape_once(
    target: &Target,
    client: &crate::auth::TlsClient,
    http: &JobHttpConfig,
    body_pool: &Arc<BodyBufferPool>,
    scratch: &mut ScrapeScratch,
) -> ScrapeOutcome {
    let start_ms = crate::telemetry::unix_timestamp_ms();
    let started = std::time::Instant::now();
    let client = client.get();
    let result = fetch(target, &client, http, body_pool, scratch.last_body_len).await;

    let mut up = 0.0;
    let mut scraped = 0usize;
    let mut kept = 0usize;
    let mut error = None;
    let mut retained_body = None;
    let mut flush_cache = false;
    let mut batch = SeriesBatch::default();

    match result {
        Ok(body) => {
            scratch.last_body_len = body.bytes.len();
            let raw_labels = std::mem::take(&mut scratch.raw_labels);
            match parse_body(
                target,
                &body.bytes,
                body.format,
                start_ms,
                &mut scratch.interner,
                raw_labels,
            ) {
                Ok(mut parsed) => {
                    scraped = parsed.len();
                    crate::telemetry::METRICS
                        .samples_scraped_total
                        .add(scraped as u64);
                    match finalize_batch(&mut parsed, target, scratch) {
                        Ok(status) => {
                            let final_len = parsed.len();
                            if let Some(message) = post_relabel_error(&mut parsed, target, status) {
                                parsed.labels.clear();
                                scratch.raw_labels = parsed.labels;
                                scratch.interner.clear();
                                // Prometheus keeps counting past sample_limit,
                                // so `scrape_samples_post_metric_relabeling`
                                // still reports every sample relabeling kept.
                                if target.sample_limit > 0 && final_len as u64 > target.sample_limit
                                {
                                    kept = final_len;
                                }
                                error = Some(message);
                            } else {
                                up = 1.0;
                                kept = final_len;
                                drop_far_future_samples(&mut parsed, target);
                                batch = parsed;
                                // Like Prometheus, an empty body does not flush
                                // the series cache (but a body whose series
                                // were all dropped by relabeling does).
                                flush_cache = !body.bytes.is_empty();
                                if target.track_staleness {
                                    retained_body = Some(body);
                                }
                            }
                        }
                        Err(message) => {
                            scratch.interner.clear();
                            error = Some(message);
                        }
                    }
                }
                Err(message) => {
                    scratch.interner.clear();
                    error = Some(message);
                }
            }
        }
        Err(err) => {
            scratch.interner.clear();
            error = Some(format!("{err:#}"));
        }
    }

    // Like Prometheus, the duration covers parsing and relabeling too, not
    // just the fetch (its report runs after append).
    let duration = started.elapsed();
    ScrapeOutcome {
        series: batch,
        report: ScrapeReport {
            up,
            duration_seconds: duration.as_secs_f64(),
            samples_scraped: to_f64(scraped),
            samples_post_metric_relabeling: to_f64(kept),
            // `scrape_series_added`: filled in by the scrape loop from the
            // target's series cache.
            series_added: 0.0,
        },
        retained_body,
        flush_cache,
        start_ms,
        error,
    }
}

/// Drop samples whose exposed timestamp is too far ahead of the clock, as
/// Prometheus' `timeLimitAppender` does. They still count as kept in
/// `scrape_samples_post_metric_relabeling`.
fn drop_far_future_samples(batch: &mut SeriesBatch, target: &Target) {
    let limit = crate::telemetry::unix_timestamp_ms().saturating_add(MAX_AHEAD_MS);
    let before = batch.series.len();
    batch
        .series
        .retain(|entry| !entry.has_explicit_timestamp || entry.sample.timestamp <= limit);
    let dropped = before - batch.series.len();
    if dropped > 0 {
        warn!(
            url = target.url,
            dropped, "dropped samples with timestamps too far in the future"
        );
    }
}

/// The checks that fail a scrape after [`finalize_batch`], in order: a
/// metric name removed by relabeling, a name the legacy rules reject,
/// `sample_limit`, and the native histograms that survived relabeling
/// (validated and fit into `native_histogram_bucket_limit` in place, as
/// Prometheus' appenders do). Returns the scrape error, if any.
fn post_relabel_error(
    parsed: &mut SeriesBatch,
    target: &Target,
    status: FinalizeStatus,
) -> Option<String> {
    if status.missing_metric_name {
        return Some("metric name removed by metric_relabel_configs; scrape discarded".to_owned());
    }
    if let Some(name) = status.invalid_legacy_name {
        return Some(format!(
            "invalid name {name:?} under metric_name_validation_scheme legacy; scrape discarded"
        ));
    }
    let final_len = parsed.len();
    if target.sample_limit > 0 && final_len as u64 > target.sample_limit {
        return Some(format!(
            "sample_limit exceeded ({final_len} > {}); scrape discarded",
            target.sample_limit
        ));
    }
    crate::protobuf::finish_native_histograms(parsed, target.protobuf.bucket_limit)
        .err()
        .map(|err| format!("invalid native histogram: {err}; scrape discarded"))
}

/// Under legacy name validation, the first metric or label name in `labels`
/// that the legacy rules reject, like the check Prometheus makes after metric
/// relabeling.
fn invalid_legacy_name(labels: &[LabelRef], arena: &StringArena) -> Option<String> {
    let scheme = NameValidationScheme::Legacy;
    labels.iter().find_map(|label| {
        let name = arena.get(label.name);
        if name == METRIC_NAME_LABEL {
            let value = arena.get(label.value);
            (!scheme.is_valid_metric_name(value)).then(|| value.to_owned())
        } else {
            (!scheme.is_valid_label_name(name)).then(|| name.to_owned())
        }
    })
}

/// Whether the finalized series of `batch` need the legacy name check. Only
/// quoted text names, protobuf names (decoded under UTF-8 rules), target
/// labels and metric relabeling can produce names outside the legacy rules;
/// external labels follow the global scheme and are not checked here, as
/// Prometheus adds them only at remote write.
fn needs_legacy_name_check(batch: &SeriesBatch, target: &Target) -> bool {
    target.name_validation == NameValidationScheme::Legacy
        && (batch.may_have_non_legacy_names
            || !target.metric_relabel_configs.is_empty()
            || target
                .labels
                .iter()
                .any(|label| !NameValidationScheme::Legacy.is_valid_label_name(&label.name)))
}

/// Append the 5 synthetic report series (`up`, `scrape_duration_seconds`, ...)
/// directly into `batch`, using `target.report_labels` pre-sorted with
/// `__name__` spliced at `target.report_name_pos`.
///
/// If the target itself exposed a series with the exact same final label set
/// and timestamp (e.g., bare `up` or `scrape_duration_seconds`), the colliding
/// synthetic report series is skipped (matching Prometheus's
/// `ErrDuplicateSampleForTimestamp` on report append) so the remote-write
/// request never carries duplicate timestamps for one series.
fn append_report_series(
    batch: &mut SeriesBatch,
    target: &Target,
    timestamp: i64,
    report: ScrapeReport,
    interner: &mut StringInterner,
    line_labels: &mut Vec<LabelRef>,
) {
    let existing_len = batch.series.len();
    let name_sym = interner.intern(&mut batch.arena, METRIC_NAME_LABEL);
    let pos = target.report_name_pos;
    line_labels.clear();
    line_labels.reserve(target.report_labels.len() + 1);
    for label in &target.report_labels[..pos] {
        line_labels.push(LabelRef {
            name: interner.intern(&mut batch.arena, &label.name),
            value: interner.intern(&mut batch.arena, &label.value),
        });
    }
    line_labels.push(LabelRef {
        name: name_sym,
        value: 0,
    });
    for label in &target.report_labels[pos..] {
        line_labels.push(LabelRef {
            name: interner.intern(&mut batch.arena, &label.name),
            value: interner.intern(&mut batch.arena, &label.value),
        });
    }
    for (metric_name, value) in REPORT_METRIC_NAMES.into_iter().zip(report.values()) {
        // Fast path: if `metric_name` was never interned by the scraped
        // payload, no scraped series can collide with this report series.
        let maybe_collides =
            existing_len > 0 && interner.lookup(&batch.arena, metric_name).is_some();
        line_labels[pos].value = interner.intern(&mut batch.arena, metric_name);
        if maybe_collides {
            let mut hasher = crate::hash::LabelSetHasher::default();
            for label in line_labels.iter() {
                let name_h = crate::hash::hash_bytes(batch.arena.get_bytes(label.name));
                let val_h = crate::hash::hash_bytes(batch.arena.get_bytes(label.value));
                hasher.write_label(name_h, val_h);
            }
            let report_hash = hasher.finish();
            if batch.series[..existing_len].iter().any(|entry| {
                entry.identity_hash == report_hash && entry.sample.timestamp == timestamp
            }) {
                continue;
            }
        }
        batch.push_series(line_labels, Sample { value, timestamp }, 0, None);
    }
}

async fn fetch(
    target: &Target,
    client: &reqwest::Client,
    http: &JobHttpConfig,
    body_pool: &Arc<BodyBufferPool>,
    last_body_len: usize,
) -> anyhow::Result<ScrapeBody> {
    let mut builder = if let Some(url) = &target.request_url {
        client.get(url.clone())
    } else {
        let mut builder = client.get(&target.url);
        if !target.params.is_empty() {
            builder = builder.query(&target.params);
        }
        builder
    };
    builder = builder
        .timeout(target.timeout)
        .header(reqwest::header::ACCEPT, http.accept.clone())
        .header(reqwest::header::ACCEPT_ENCODING, "gzip")
        .header(HEADER_SCRAPE_TIMEOUT, target.timeout_header.clone());
    if let Some(auth) = http.credentials.header_value() {
        builder = builder.header(reqwest::header::AUTHORIZATION, auth);
    }
    let mut response = builder.send().await?;
    let status = response.status();
    // Like Prometheus, only 200 is a successful scrape: a 204 or 202 with an
    // empty body must report `up=0`, not an empty-but-healthy target.
    if status != reqwest::StatusCode::OK {
        anyhow::bail!("server returned HTTP {status}");
    }
    let format = BodyFormat::from_content_type(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
    );
    let bytes = read_body(
        &mut response,
        target.body_size_limit,
        last_body_len,
        body_pool,
    )
    .await?;
    Ok(ScrapeBody { bytes, format })
}

/// Read the response body, failing once it reaches `limit` decoded bytes
/// (`0` disables the limit). As in Prometheus (`n >= bodySizeLimit`), a body
/// of exactly `limit` bytes already fails.
///
/// The body is streamed rather than taken with `Response::bytes()`: an
/// announced `Content-Length` covers neither chunked nor gzipped responses, so
/// only a running count of the decoded bytes bounds what a hostile or broken
/// target can make the agent allocate.
///
/// Buffers are checked out from `body_pool` sized to the announced length or
/// `last_body_len` (+ 6.25% headroom) and returned automatically on drop,
/// eliminating steady-state allocation/page-fault churn while bounding idle
/// RSS to active scrape concurrency rather than target count.
async fn read_body(
    response: &mut reqwest::Response,
    limit: u64,
    last_body_len: usize,
    body_pool: &Arc<BodyBufferPool>,
) -> anyhow::Result<PooledBodyBuf> {
    let mut gunzip = response
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .is_some_and(|encoding| encoding.as_bytes().eq_ignore_ascii_case(b"gzip"))
        .then(|| Gunzip::new(limit));
    // The announced length of a gzipped body is its compressed one.
    let announced = response.content_length().filter(|_| gunzip.is_none());
    if limit > 0
        && let Some(length) = announced
        && length >= limit
    {
        anyhow::bail!("response body is {length} bytes, reaching body_size_limit of {limit}");
    }

    let hint = if last_body_len > 0 {
        (last_body_len as u64).saturating_add((last_body_len as u64) / 16)
    } else {
        DEFAULT_BODY_CAPACITY
    };
    let capacity = announced
        .unwrap_or(hint)
        .min(if limit == 0 { u64::MAX } else { limit })
        .min(MAX_PREALLOCATED_BODY);
    let mut body = body_pool.checkout(usize::try_from(capacity).unwrap_or(usize::MAX));
    while let Some(chunk) = response.chunk().await? {
        if let Some(gunzip) = &mut gunzip {
            gunzip.push(&chunk, &mut body.buf)?;
            continue;
        }
        if limit > 0 && (body.len() as u64).saturating_add(chunk.len() as u64) >= limit {
            anyhow::bail!("response body exceeds body_size_limit of {limit} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    if let Some(gunzip) = gunzip {
        gunzip.finish()?;
    }
    Ok(body)
}

/// Pre-intern `target.labels` and `target.external_labels` once per scrape into
/// `arena` via `scratch.interner`, so per-series merging and external-label
/// attachment reduce to `u32` symbol comparisons.
///
/// Returns `(target_conflict_free, external_conflict_free)`:
/// * `target_conflict_free` is `true` when none of `target.labels`'s names
///   existed in `arena` before interning (proving no scraped series in the
///   batch can conflict with any target label, so merging is a bulk slice
///   append with zero linear scans).
/// * `external_conflict_free` is `true` when `metric_relabel_configs` is empty
///   and none of `target.external_labels`'s names existed in `arena` before
///   interning (so external labels also bulk-append with zero scans).
fn intern_target_and_external_labels(
    target: &Target,
    arena: &mut StringArena,
    scratch: &mut ScrapeScratch,
) -> (bool, bool) {
    let pre_target_syms = arena.len();
    let mut target_conflict_free = true;
    scratch.target_refs.clear();
    for label in &target.labels {
        let name = scratch.interner.intern(arena, &label.name);
        if (name as usize) < pre_target_syms {
            target_conflict_free = false;
        }
        let value = scratch.interner.intern(arena, &label.value);
        scratch.target_refs.push(LabelRef { name, value });
    }

    let pre_external_syms = arena.len();
    // When `honor_labels == false && !target_conflict_free`,
    // `merge_target_label_refs` may synthesize `exported_<name>` labels that
    // were not in `arena` before interning; disable the blind external-label
    // append fast path in that case so an external `exported_<name>` label
    // cannot be duplicated on the wire.
    let mut external_conflict_free =
        target.metric_relabel_configs.is_empty() && (target_conflict_free || target.honor_labels);
    scratch.external_refs.clear();
    for label in target.external_labels.iter() {
        let name = scratch.interner.intern(arena, &label.name);
        if (name as usize) < pre_external_syms {
            external_conflict_free = false;
        }
        let value = scratch.interner.intern(arena, &label.value);
        scratch.external_refs.push(LabelRef { name, value });
    }
    (target_conflict_free, external_conflict_free)
}

#[derive(Clone, Copy)]
struct FinalizeFlags {
    target_conflict_free: bool,
    external_conflict_free: bool,
    check_names: bool,
    metric_name_sym: Option<u32>,
}

/// Finalize every series in `batch` in place: merge target labels, apply
/// metric relabeling, attach external labels, and emit sorted label sets in a
/// single pass (compacting `batch.series` in place and fusing sorting via
/// [`SortScratch::push_sorted`]).
///
/// Requires `scratch.interner` to be synchronized with `batch.arena` (as left
/// by [`parse_body`]); leaves it synchronized on return.
fn finalize_batch(
    batch: &mut SeriesBatch,
    target: &Target,
    scratch: &mut ScrapeScratch,
) -> Result<FinalizeStatus, String> {
    let (target_conflict_free, external_conflict_free) =
        intern_target_and_external_labels(target, &mut batch.arena, scratch);
    let check_names = needs_legacy_name_check(batch, target);
    let metric_name_sym = if target.metric_relabel_configs.is_empty() {
        None
    } else {
        scratch.relabel.prepare(
            &target.metric_relabel_configs,
            &batch.arena,
            &scratch.interner,
        );
        Some(scratch.interner.intern(&mut batch.arena, METRIC_NAME_LABEL))
    };
    let flags = FinalizeFlags {
        target_conflict_free,
        external_conflict_free,
        check_names,
        metric_name_sym,
    };
    let mut status = FinalizeStatus::default();
    let mut old_labels = std::mem::take(&mut batch.labels);
    let extra_per_series = target.labels.len() + target.external_labels.len();
    let reserve_labels =
        (old_labels.len() + batch.series.len() * extra_per_series).max(scratch.last_final_labels);
    batch.labels.reserve(reserve_labels);
    scratch.sort.reset();
    scratch.sym_hashes.clear();

    let mut write_idx = 0usize;
    let total = batch.series.len();
    for read_idx in 0..total {
        let entry = &batch.series[read_idx];
        let start = entry.label_start as usize;
        let raw = &old_labels[start..start + entry.label_len as usize];
        let histogram_idx = entry.histogram_idx;
        let has_explicit_timestamp = entry.has_explicit_timestamp;
        let sample = entry.sample;
        if !scratch.finalize_one_series_labels(raw, target, flags, &mut batch.arena, &mut status) {
            continue;
        }
        let sorted_start = batch.labels.len();
        let (Ok(label_start), Ok(label_len)) = (
            u32::try_from(sorted_start),
            u32::try_from(scratch.line_labels.len()),
        ) else {
            batch.series.clear();
            batch.labels.clear();
            old_labels.clear();
            scratch.raw_labels = old_labels;
            return Err(
                "finalized batch label offset or count exceeds u32::MAX; scrape discarded"
                    .to_owned(),
            );
        };
        // Series identity on the final labels, for `scrape_series_added`
        // and staleness tracking (computed for every target, so it must
        // stay cheap: cached per-symbol and per-schema hashes).
        let identity_hash = scratch.sort.push_sorted_hashed(
            &batch.arena,
            &mut scratch.sym_hashes,
            &scratch.line_labels,
            &mut batch.labels,
        );
        batch.series[write_idx] = SeriesEntry {
            label_start,
            label_len,
            histogram_idx,
            has_explicit_timestamp,
            sample,
            identity_hash,
        };
        write_idx += 1;
    }
    batch.series.truncate(write_idx);
    scratch.last_final_labels = batch.labels.len();
    old_labels.clear();
    scratch.raw_labels = old_labels;
    Ok(status)
}

impl ScrapeScratch {
    /// The deterministic per-series pipeline: merge target labels, apply metric
    /// relabeling, attach external labels.
    ///
    /// The series identity is *not* derived here: [`finalize_batch`] hashes the
    /// sorted final labels through the per-scrape
    /// [`crate::hash::SymHashCache`], so each distinct label name/value is
    /// byte-hashed once per scrape.
    ///
    /// With `flags.check_names`, records the first name the legacy rules reject
    /// in `status.invalid_legacy_name`, after metric relabeling (which may
    /// repair it) and before external labels.
    ///
    /// Leaves the finalized (unsorted) labels in `self.line_labels` and returns
    /// `false` if metric relabeling dropped the series.
    fn finalize_one_series_labels(
        &mut self,
        raw: &[LabelRef],
        target: &Target,
        flags: FinalizeFlags,
        arena: &mut StringArena,
        status: &mut FinalizeStatus,
    ) -> bool {
        self.line_labels.clear();
        self.line_labels
            .reserve(raw.len() + target.labels.len() + target.external_labels.len());
        self.line_labels.extend_from_slice(raw);
        // An empty label value is equivalent to the label being absent, with
        // one exception: under `honor_labels: true` it still keeps the target
        // label out. The Pushgateway and Prometheus' `/federate` expose
        // `instance=""` for that purpose.
        let has_empty = raw.iter().any(|label| label.value == 0);
        if has_empty && !target.honor_labels {
            self.line_labels.retain(|label| label.value != 0);
        }
        if flags.target_conflict_free {
            self.line_labels.extend_from_slice(&self.target_refs);
        } else {
            self.merge_target_labels(target, arena);
        }
        if has_empty && target.honor_labels {
            self.line_labels.retain(|label| label.value != 0);
        }
        if target.metric_relabel_configs.is_empty() {
            // Scraped labels are non-empty by now; target labels may not be.
            if self.target_refs.iter().any(|label| label.value == 0) {
                self.line_labels.retain(|label| label.value != 0);
            }
        } else if !self.relabel.process(
            &mut self.line_labels,
            arena,
            &mut self.interner,
            &target.metric_relabel_configs,
        ) {
            return false;
        }
        // Prometheus drops series whose label set becomes completely empty
        // after metric relabeling (`if lset.IsEmpty() { continue }`).
        if self.line_labels.is_empty() {
            return false;
        }
        if let Some(name_sym) = flags.metric_name_sym
            && !status.missing_metric_name
            && !self.line_labels.iter().any(|label| label.name == name_sym)
        {
            status.missing_metric_name = true;
        }
        if flags.check_names && status.invalid_legacy_name.is_none() {
            status.invalid_legacy_name = invalid_legacy_name(&self.line_labels, arena);
        }
        if flags.external_conflict_free {
            self.line_labels.extend_from_slice(&self.external_refs);
        } else {
            let pre_external_len = self.line_labels.len();
            for &external in &self.external_refs {
                if !self.line_labels[..pre_external_len]
                    .iter()
                    .any(|label| label.name == external.name)
                {
                    self.line_labels.push(external);
                }
            }
        }
        true
    }

    /// Attach target labels to `self.line_labels` in [`LabelRef`] form.
    ///
    /// `honor_labels: true` keeps the scraped label on conflict; `false` moves
    /// the scraped value to `exported_<name>` (prefixing `exported_` repeatedly
    /// on further collisions, matching Prometheus's
    /// `resolveConflictingExposedLabels`) and the target label wins.
    fn merge_target_labels(&mut self, target: &Target, arena: &mut StringArena) {
        // Target label names are unique, so we only need to scan the original
        // scraped labels while applying target labels. Any conflicting scraped
        // values under `honor_labels: false` are resolved afterwards so target
        // labels (including `exported_*`) are never overwritten.
        let scan_end = self.line_labels.len();
        self.merge_conflicts.clear();
        for (idx, &target_ref) in self.target_refs.iter().enumerate() {
            if target.honor_labels {
                if !self.line_labels[..scan_end]
                    .iter()
                    .any(|label| label.name == target_ref.name)
                {
                    self.line_labels.push(target_ref);
                }
            } else if let Some(existing) = self.line_labels[..scan_end]
                .iter_mut()
                .find(|label| label.name == target_ref.name)
            {
                let exported_value = std::mem::replace(&mut existing.value, target_ref.value);
                self.merge_conflicts.push((idx, exported_value));
            } else {
                self.line_labels.push(target_ref);
            }
        }
        if self.merge_conflicts.is_empty() {
            return;
        }
        if self.merge_conflicts.len() > 1 {
            self.merge_conflicts
                .sort_by_key(|&(idx, _)| target.labels[idx].name.len());
        }
        for &(idx, exported_value) in &self.merge_conflicts {
            self.exported_buf.clear();
            self.exported_buf.push_str(&target.labels[idx].name);
            loop {
                self.exported_buf.insert_str(0, EXPORTED_LABEL_PREFIX);
                let exported_name = self.interner.intern(arena, &self.exported_buf);
                if !self
                    .line_labels
                    .iter()
                    .any(|label| label.name == exported_name)
                {
                    self.line_labels.push(LabelRef {
                        name: exported_name,
                        value: exported_value,
                    });
                    break;
                }
            }
        }
    }
}

fn get_label<'a>(labels: &'a [Label], name: &str) -> &'a str {
    labels
        .iter()
        .find(|label| label.name == name)
        .map_or("", |label| label.value.as_str())
}

fn add_if_absent(labels: &mut Vec<Label>, name: &str, value: &str) {
    if !labels.iter().any(|label| label.name == name) {
        labels.push(Label::new(name, value));
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "sample counts are far below 2^52"
)]
fn to_f64(count: usize) -> f64 {
    count as f64
}

/// Hash a label set into `hasher`. [`crate::hash::FxHasher`] folds each
/// part's length into the state, which keeps `("ab","c")` distinct from
/// `("a","bc")` without separator bytes. Used for target identities; the
/// per-target *series* identities come from [`crate::hash::LabelSetHasher`].
/// Never leaves the process.
fn hash_labels_into(hasher: &mut crate::hash::FxHasher, labels: &[Label]) {
    for label in labels {
        hasher.write(label.name.as_bytes());
        hasher.write(label.value.as_bytes());
    }
}

/// Test helper exposing `finalize_batch` to property tests in
/// `src/prop_tests.rs`.
#[cfg(test)]
pub(crate) fn finalize_for_test(
    body: &str,
    target_labels: Vec<Label>,
    external_labels: Vec<Label>,
    honor_labels: bool,
    metric_relabel_configs: Vec<RelabelConfig>,
) -> Vec<crate::model::TimeSeries> {
    let mut scratch = ScrapeScratch::default();
    let mut parsed = crate::parser::parse_batch_with_options(
        body,
        1_700_000_000_000,
        true,
        false,
        &mut scratch.interner,
    )
    .expect("test body must parse");
    let external: Arc<[Label]> = Arc::from(external_labels);
    let (report_labels, report_name_pos) = build_report_labels(&target_labels, &external);
    let target = Target {
        url: "http://127.0.0.1:9090/metrics".to_owned(),
        params: Vec::new(),
        request_url: None,
        labels: target_labels,
        report_labels,
        report_name_pos,
        interval: Duration::from_secs(15),
        timeout: Duration::from_secs(10),
        timeout_header: reqwest::header::HeaderValue::from_static("10"),
        honor_labels,
        honor_timestamps: true,
        sample_limit: 0,
        body_size_limit: 0,
        protobuf: crate::protobuf::Options::default(),
        metric_relabel_configs,
        external_labels: external,
        name_validation: NameValidationScheme::default(),
        track_staleness: true,
    };
    finalize_batch(&mut parsed, &target, &mut scratch).expect("finalize succeeds");
    parsed.to_timeseries()
}

/// Test helper running a multi-scrape staleness sequence through the real
/// `parse_body` -> `finalize_batch` -> `SeriesTracker::advance_scrape`
/// pipeline, returning `(live_series, stale_markers, added_count)` per scrape.
#[cfg(test)]
pub(crate) fn run_staleness_sequence_for_test(
    scrapes: &[(&str, i64)],
    metric_relabel_configs: Vec<RelabelConfig>,
) -> Vec<(
    Vec<crate::model::TimeSeries>,
    Vec<crate::model::TimeSeries>,
    usize,
)> {
    let pool = Arc::new(BodyBufferPool::default());
    let target_labels = vec![Label::new("job", "staleness-prop")];
    let external: Arc<[Label]> = Arc::from([]);
    let (report_labels, report_name_pos) = build_report_labels(&target_labels, &external);
    let target = Target {
        url: "http://127.0.0.1:9090/metrics".to_owned(),
        params: Vec::new(),
        request_url: None,
        labels: target_labels,
        report_labels,
        report_name_pos,
        interval: Duration::from_secs(15),
        timeout: Duration::from_secs(10),
        timeout_header: reqwest::header::HeaderValue::from_static("10"),
        honor_labels: false,
        honor_timestamps: true,
        sample_limit: 0,
        body_size_limit: 0,
        protobuf: crate::protobuf::Options::default(),
        metric_relabel_configs,
        external_labels: external,
        name_validation: NameValidationScheme::default(),
        track_staleness: true,
    };
    let mut tracker = SeriesTracker::default();
    let mut scratch = ScrapeScratch::default();
    let mut out = Vec::with_capacity(scrapes.len());
    for &(body, start_ms) in scrapes {
        let mut buf = pool.checkout(body.len());
        buf.extend_from_slice(body.as_bytes());
        let raw_labels = std::mem::take(&mut scratch.raw_labels);
        let mut parsed = parse_body(
            &target,
            &buf,
            BodyFormat::Text,
            start_ms,
            &mut scratch.interner,
            raw_labels,
        )
        .expect("test scrape parses");
        finalize_batch(&mut parsed, &target, &mut scratch).expect("finalize succeeds");
        let retained = ScrapeBody {
            bytes: buf,
            format: BodyFormat::Text,
        };
        // Like `scrape_target`: any non-empty body flushes the cache, even
        // if relabeling dropped every series.
        let flush = !body.is_empty();
        let fingerprint = tracker.drop_duplicate_series(&mut parsed);
        let (markers, added) = tracker.advance_scrape(
            &target,
            &parsed,
            Some(retained),
            start_ms,
            flush,
            Some(fingerprint),
        );
        out.push((parsed.to_timeseries(), markers.to_timeseries(), added));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_scrape_is_pinned_to_the_wall_clock_phase() {
        let interval = Duration::from_secs(60);
        let at = |secs: u64| std::time::UNIX_EPOCH + Duration::from_secs(secs);
        let hash = 15_000_000_000; // phase: 15s into each minute
        // Wherever in the minute the loop starts, its first scrape lands on
        // second 15 of a minute, so a restart keeps the schedule.
        assert_eq!(
            first_scrape_delay(interval, hash, at(6_000)),
            Duration::from_secs(15)
        );
        assert_eq!(
            first_scrape_delay(interval, hash, at(6_010)),
            Duration::from_secs(5)
        );
        assert_eq!(
            first_scrape_delay(interval, hash, at(6_014)),
            Duration::from_secs(1)
        );
        assert_eq!(
            first_scrape_delay(interval, hash, at(6_016)),
            Duration::from_secs(59)
        );
        assert_eq!(
            first_scrape_delay(interval, hash, at(6_015)),
            Duration::from_secs(60)
        );
        assert_eq!(
            first_scrape_delay(interval, hash + 60_000_000_000, at(6_010)),
            Duration::from_secs(5)
        );
    }

    fn label_vec(pairs: &[(&str, &str)]) -> Vec<Label> {
        pairs
            .iter()
            .map(|(name, value)| Label::new(*name, *value))
            .collect()
    }

    fn merge_labels_for_test(
        scraped: &[(&str, &str)],
        target: &[Label],
        honor_labels: bool,
    ) -> Vec<Label> {
        let mut arena = StringArena::default();
        let mut scratch = ScrapeScratch::default();
        scratch.line_labels = scraped
            .iter()
            .map(|(n, v)| LabelRef {
                name: scratch.interner.intern(&mut arena, n),
                value: scratch.interner.intern(&mut arena, v),
            })
            .collect();
        scratch.target_refs = target
            .iter()
            .map(|l| LabelRef {
                name: scratch.interner.intern(&mut arena, &l.name),
                value: scratch.interner.intern(&mut arena, &l.value),
            })
            .collect();
        let target_cfg = Target {
            labels: target.to_vec(),
            honor_labels,
            ..test_target()
        };
        scratch.merge_target_labels(&target_cfg, &mut arena);
        scratch
            .line_labels
            .into_iter()
            .map(|l| Label::new(arena.get(l.name), arena.get(l.value)))
            .collect()
    }

    #[test]
    fn merge_honor_labels_keeps_scraped_value() {
        let target = label_vec(&[("job", "node"), ("instance", "a:9100")]);
        let merged = merge_labels_for_test(
            &[(METRIC_NAME_LABEL, "m"), ("job", "custom")],
            &target,
            true,
        );
        assert_eq!(get_label(&merged, "job"), "custom");
        assert_eq!(get_label(&merged, "instance"), "a:9100");
    }

    #[test]
    fn merge_without_honor_labels_exports_conflicts() {
        let target = label_vec(&[("job", "node"), ("instance", "a:9100")]);
        let merged = merge_labels_for_test(
            &[(METRIC_NAME_LABEL, "m"), ("job", "custom")],
            &target,
            false,
        );
        assert_eq!(get_label(&merged, "job"), "node");
        assert_eq!(get_label(&merged, "exported_job"), "custom");
        assert_eq!(get_label(&merged, "instance"), "a:9100");
    }

    #[test]
    fn finalize_batch_handles_both_conflict_free_and_conflicting_scrapes() {
        let target = test_target();
        let clean = simulate_scrape(&target, "m{z=\"1\",a=\"2\"} 1\n", 1_000).to_timeseries();
        assert_eq!(clean.len(), 1);
        assert!(clean[0].labels.windows(2).all(|w| w[0].name < w[1].name));
        assert_eq!(get_label(&clean[0].labels, "job"), "test");
        assert_eq!(get_label(&clean[0].labels, "origin"), "tracker-test");

        // Scraped label `job` conflicts with target label `job` -> triggers
        // slow path.
        let conflict =
            simulate_scrape(&target, "m{job=\"scraped\",z=\"1\"} 1\n", 1_000).to_timeseries();
        assert_eq!(conflict.len(), 1);
        assert!(conflict[0].labels.windows(2).all(|w| w[0].name < w[1].name));
        assert_eq!(get_label(&conflict[0].labels, "job"), "test");
        assert_eq!(get_label(&conflict[0].labels, "exported_job"), "scraped");
        assert_eq!(get_label(&conflict[0].labels, "origin"), "tracker-test");
    }

    #[test]
    fn hash_bytes_is_deterministic() {
        // The hash is process-internal: only self-consistency matters,
        // there is no external reference vector to pin.
        assert_eq!(crate::hash::hash_bytes(b"a"), crate::hash::hash_bytes(b"a"));
        assert_ne!(crate::hash::hash_bytes(b"a"), crate::hash::hash_bytes(b"b"));
    }

    /// Minimal target for tracker tests: no relabeling, one external label.
    fn test_target() -> Target {
        let labels = label_vec(&[("instance", "t:1"), ("job", "test")]);
        let external_labels: Arc<[Label]> = Arc::new([Label::new("origin", "tracker-test")]);
        let (report_labels, report_name_pos) = build_report_labels(&labels, &external_labels);
        Target {
            url: "http://t:1/metrics".to_owned(),
            params: Vec::new(),
            request_url: reqwest::Url::parse("http://t:1/metrics").ok(),
            labels,
            report_labels,
            report_name_pos,
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(10),
            timeout_header: reqwest::header::HeaderValue::from_static("10"),
            honor_labels: false,
            honor_timestamps: true,
            sample_limit: 0,
            body_size_limit: 0,
            protobuf: crate::protobuf::Options {
                honor_timestamps: true,
                native_histograms: true,
                ..crate::protobuf::Options::default()
            },
            track_staleness: true,
            metric_relabel_configs: Vec::new(),
            external_labels,
            name_validation: NameValidationScheme::default(),
        }
    }

    #[test]
    fn duplicates_after_an_explicit_timestamp_are_dropped_on_a_fingerprint_match() {
        let target = test_target();
        let mut tracker = SeriesTracker::new(false);
        // Scrape 1: the plain sample comes first, so both are kept.
        let mut first = simulate_scrape(&target, "m 1\nm 2 500\n", 1_000);
        let fingerprint = tracker.drop_duplicate_series(&mut first);
        assert_eq!(first.len(), 2);
        tracker.advance_scrape(&target, &first, None, 1_000, true, Some(fingerprint));
        // Scrape 2 has the same fingerprint, but the plain sample follows
        // the timestamped one and must be dropped.
        let mut second = simulate_scrape(&target, "m 3 2000\nm 4\n", 2_000);
        tracker.drop_duplicate_series(&mut second);
        let values: Vec<f64> = second
            .to_timeseries()
            .iter()
            .map(|series| series.sample.value)
            .collect();
        assert_eq!(values, [3.0]);
    }

    #[test]
    fn duplicate_series_in_one_scrape_keep_the_first_sample() {
        let target = test_target();
        let tracker = SeriesTracker::new(false);
        let body = "m{a=\"1\"} 1\nm{a=\"1\"} 2\nn 1 1000\nn 2 2000\no 5\nm{a=\"1\"} 3\n";
        let mut batch = simulate_scrape(&target, body, 5_000);
        assert_eq!(batch.len(), 6);
        let fingerprint = tracker.drop_duplicate_series(&mut batch);
        assert_eq!(fingerprint, fingerprint_batch(&batch));
        let samples: Vec<(String, f64, i64)> = batch
            .to_timeseries()
            .into_iter()
            .map(|series| {
                let name = series
                    .labels
                    .iter()
                    .find(|label| label.name == "__name__")
                    .map_or_else(String::new, |label| label.value.to_string());
                (name, series.sample.value, series.sample.timestamp)
            })
            .collect();
        // The first `m` wins; explicitly timestamped duplicates are kept,
        // as in Prometheus (`seriesAlreadyScraped && parsedTimestamp == nil`).
        assert_eq!(
            samples,
            [
                ("m".to_owned(), 1.0, 5_000),
                ("n".to_owned(), 1.0, 1_000),
                ("n".to_owned(), 2.0, 2_000),
                ("o".to_owned(), 5.0, 5_000),
            ]
        );
    }

    /// A scrape body as the tracker receives it from `fetch`.
    fn retained(body: &str) -> ScrapeBody {
        ScrapeBody {
            bytes: PooledBodyBuf::from_vec(body.as_bytes().to_vec()),
            format: BodyFormat::Text,
        }
    }

    /// Reproduce the live pipeline for a raw body: parse + finalize labels
    /// (the identity hash stays as the parser computed it).
    fn simulate_scrape(target: &Target, body: &str, start_ms: i64) -> SeriesBatch {
        let mut scratch = ScrapeScratch::default();
        let mut parsed = crate::parser::parse_batch_with_options(
            body,
            start_ms,
            target.honor_timestamps,
            target.track_staleness,
            &mut scratch.interner,
        )
        .expect("body parses");
        finalize_batch(&mut parsed, target, &mut scratch).expect("finalize succeeds");
        parsed
    }

    /// The name `scrape_once` rejects `body` for, after parsing and
    /// finalizing it like a live scrape (`None`: the scrape is kept).
    fn invalid_name_for(target: &Target, body: &ScrapeBody) -> Option<String> {
        let mut scratch = ScrapeScratch::default();
        let mut parsed = parse_body(
            target,
            &body.bytes,
            body.format,
            1_000,
            &mut scratch.interner,
            Vec::new(),
        )
        .expect("body parses");
        finalize_batch(&mut parsed, target, &mut scratch)
            .expect("finalize succeeds")
            .invalid_legacy_name
    }

    fn legacy_target() -> Target {
        Target {
            name_validation: NameValidationScheme::Legacy,
            ..test_target()
        }
    }

    /// Rules repairing the names of the bodies below.
    fn repairing_rules() -> Vec<RelabelConfig> {
        serde_saphyr::from_str(
            r#"
- source_labels: [__name__]
  regex: "my.metric"
  target_label: __name__
  replacement: my_metric
- action: labelmap
  regex: "a.b"
  replacement: a_b
- action: labeldrop
  regex: "a.b"
"#,
        )
        .expect("rules parse")
    }

    #[test]
    fn legacy_validation_rejects_utf8_names_after_relabeling() {
        let body = retained("{\"my.metric\", \"a.b\"=\"1\"} 1\nlegacy_metric 2\n");
        // UTF-8 (default): the series pass untouched.
        assert_eq!(invalid_name_for(&test_target(), &body), None);

        // Legacy: the first invalid name is reported.
        let mut legacy = legacy_target();
        assert_eq!(
            invalid_name_for(&legacy, &body).as_deref(),
            Some("my.metric")
        );

        // Metric relabeling can repair the names before the check, as in
        // Prometheus.
        legacy.metric_relabel_configs = repairing_rules();
        assert_eq!(invalid_name_for(&legacy, &body), None);

        // An unquoted legacy body is not even scanned.
        let plain = retained("legacy_metric{a=\"1\"} 1\n");
        assert!(!simulate_body(&legacy_target(), &plain, 1_000).may_have_non_legacy_names);
        assert_eq!(invalid_name_for(&legacy_target(), &plain), None);
    }

    /// Protobuf names reach metric relabeling under a legacy job too, so a
    /// rule can repair them; unrepaired ones still fail the scrape.
    #[test]
    fn legacy_validation_applies_to_protobuf_after_relabeling() {
        use prost::Message as _;

        use crate::protobuf::dto;

        let family = dto::MetricFamily {
            name: Some("my.metric".to_owned()),
            help: None,
            r#type: Some(dto::MetricType::Counter as i32),
            metric: vec![dto::Metric {
                label: vec![dto::LabelPair {
                    name: Some("a.b".to_owned()),
                    value: Some("1".to_owned()),
                }],
                counter: Some(dto::Counter { value: Some(1.0) }),
                ..dto::Metric::default()
            }],
        };
        let mut bytes = Vec::new();
        family
            .encode_length_delimited(&mut bytes)
            .expect("Vec grows as needed");
        let body = ScrapeBody {
            bytes: PooledBodyBuf::from_vec(bytes),
            format: BodyFormat::Protobuf,
        };

        assert_eq!(invalid_name_for(&test_target(), &body), None);
        let mut legacy = legacy_target();
        assert_eq!(
            invalid_name_for(&legacy, &body).as_deref(),
            Some("my.metric")
        );
        legacy.metric_relabel_configs = repairing_rules();
        assert_eq!(invalid_name_for(&legacy, &body), None);
    }

    /// Target labels are part of the checked series, as in Prometheus;
    /// external labels follow the global scheme and are not.
    #[test]
    fn legacy_validation_covers_target_labels_but_not_external_labels() {
        let body = retained("legacy_metric 1\n");
        let mut with_target_label = legacy_target();
        with_target_label
            .labels
            .push(Label::new("site.zone", "west"));
        sort_labels(&mut with_target_label.labels);
        assert_eq!(
            invalid_name_for(&with_target_label, &body).as_deref(),
            Some("site.zone")
        );

        // With metric relabeling the series are scanned; the external label
        // still does not count.
        let with_external_label = Target {
            external_labels: Arc::new([Label::new("site.zone", "west")]),
            metric_relabel_configs: repairing_rules(),
            ..legacy_target()
        };
        assert_eq!(invalid_name_for(&with_external_label, &body), None);
    }

    #[test]
    fn staleness_markers_for_vanished_series() {
        let target = test_target();
        let mut tracker = SeriesTracker::default();
        let empty = SeriesBatch::default();

        // First scrape: metric_a, metric_b, and one explicitly timestamped
        // series (exempt from staleness tracking).
        let body1 = "metric_a{case=\"x\"} 1\nmetric_b 2\nexplicit 3 500\n";
        let ts1 = 1_000;
        let batch1 = simulate_scrape(&target, body1, ts1);
        assert!(
            tracker
                .advance(&target, &batch1, Some(retained(body1)), ts1)
                .is_empty()
        );
        assert_eq!(tracker.tracked_len(), 2);

        // metric_b vanishes: its marker is re-derived from the retained
        // body with the full final label set (target + external labels).
        let body2 = "metric_a{case=\"x\"} 1\nexplicit 3 500\n";
        let ts2 = 2_000;
        let batch2 = simulate_scrape(&target, body2, ts2);
        let markers = tracker
            .advance(&target, &batch2, Some(retained(body2)), ts2)
            .to_timeseries();
        assert_eq!(markers.len(), 1);
        assert_eq!(get_label(&markers[0].labels, METRIC_NAME_LABEL), "metric_b");
        assert_eq!(get_label(&markers[0].labels, "job"), "test");
        assert_eq!(get_label(&markers[0].labels, "origin"), "tracker-test");
        assert!(
            markers[0].labels.windows(2).all(|w| w[0].name < w[1].name),
            "marker labels must be sorted"
        );
        assert!(crate::model::is_stale_nan(markers[0].sample.value));
        assert_eq!(markers[0].sample.timestamp, ts2);

        // Failed scrape (nothing emitted, no body): everything left goes
        // stale, re-derived from the retained body of scrape 2.
        let ts3 = 3_000;
        let markers = tracker.advance(&target, &empty, None, ts3).to_timeseries();
        assert_eq!(markers.len(), 1);
        assert_eq!(get_label(&markers[0].labels, METRIC_NAME_LABEL), "metric_a");
        assert_eq!(get_label(&markers[0].labels, "case"), "x");
        assert_eq!(tracker.tracked_len(), 0);
        assert!(tracker.retained().is_none());

        // Recovery: series returns, no markers.
        let ts4 = 4_000;
        let batch4 = simulate_scrape(&target, body2, ts4);
        assert!(
            tracker
                .advance(&target, &batch4, Some(retained(body2)), ts4)
                .is_empty()
        );

        // Target removal drains everything tracked.
        let mut scratch = ScrapeScratch::default();
        let markers = tracker
            .drain_all(&target, 5_000, &mut scratch)
            .to_timeseries();
        assert_eq!(markers.len(), 1);
        assert_eq!(get_label(&markers[0].labels, METRIC_NAME_LABEL), "metric_a");
        assert_eq!(tracker.tracked_len(), 0);
        assert!(tracker.retained().is_none());
    }

    #[test]
    fn stable_series_set_keeps_the_retained_body() {
        let target = test_target();
        let mut tracker = SeriesTracker::default();

        // Three scrapes of the same series set with changing values: the
        // body retained after scrape 1 must survive untouched (no
        // recompression), because it can re-derive the same identities.
        for (timestamp, body) in [
            (1_000, "metric_a 1\nmetric_b 2\n"),
            (2_000, "metric_a 5\nmetric_b 6\n"),
            (3_000, "metric_a 9\nmetric_b 10\n"),
        ] {
            let batch = simulate_scrape(&target, body, timestamp);
            assert!(
                tracker
                    .advance(&target, &batch, Some(retained(body)), timestamp)
                    .is_empty()
            );
        }
        let retained_scrape = tracker.retained().expect("body retained");
        assert_eq!(
            retained_scrape.start_ms, 1_000,
            "unchanged series set must not replace the retained body"
        );

        // metric_b vanishes: the marker is re-derived from the scrape-1
        // body, with the full final label set.
        let body4 = "metric_a 12\n";
        let batch4 = simulate_scrape(&target, body4, 4_000);
        let markers = tracker
            .advance(&target, &batch4, Some(retained(body4)), 4_000)
            .to_timeseries();
        assert_eq!(markers.len(), 1);
        assert_eq!(get_label(&markers[0].labels, METRIC_NAME_LABEL), "metric_b");
        assert_eq!(get_label(&markers[0].labels, "job"), "test");
        assert_eq!(markers[0].sample.timestamp, 4_000);
        // The set changed, so the scrape-4 body replaced the retained one.
        assert_eq!(tracker.retained().expect("body retained").start_ms, 4_000);
    }

    #[test]
    fn end_of_run_markers_wait_for_the_next_scrape_plus_an_interval() {
        let interval = Duration::from_secs(1);
        // Stopped 500ms after its last scrape: the next scrape would have
        // been at 2000, and the markers go out at 2000 + 1s + 100ms.
        assert_eq!(
            end_of_run_schedule(1_000, 1_500, interval),
            (2_000, Duration::from_millis(1_600))
        );
        // Stopped while the 2000 scrape was still running: that scrape is
        // the first one missing, so the markers carry 2000.
        assert_eq!(
            end_of_run_schedule(1_000, 2_500, interval),
            (2_000, Duration::from_millis(1_100))
        );
    }

    #[test]
    fn handed_over_tracker_rederives_with_the_old_pipeline() {
        // The old loop dropped `x` by metric relabeling; the new one (after
        // a reload) does not. Markers for the old series must still carry
        // what was sent, so they are re-derived with the old target.
        let mut old = test_target();
        old.metric_relabel_configs =
            serde_saphyr::from_str("- regex: x\n  action: labeldrop\n").expect("valid config");
        let old = Arc::new(old);
        let new = Arc::new(test_target());

        let mut tracker = SeriesTracker::new(true);
        let body1 = "m{x=\"1\"} 1\nn 1\n";
        let batch1 = simulate_scrape(&old, body1, 1_000);
        assert!(
            tracker
                .advance(&old, &batch1, Some(retained(body1)), 1_000)
                .is_empty()
        );
        tracker.pin_target(&old);

        let body2 = "n 1\n";
        let batch2 = simulate_scrape(&new, body2, 2_000);
        let markers = tracker
            .advance(&new, &batch2, Some(retained(body2)), 2_000)
            .to_timeseries();
        assert_eq!(markers.len(), 1);
        assert!(
            markers[0]
                .labels
                .iter()
                .any(|l| l.name == "__name__" && l.value == "m")
        );
        assert!(markers[0].labels.iter().all(|l| l.name != "x"));
    }

    /// A loop state that has scraped `body` once at `start_ms`.
    fn scraped_state(target: &Arc<Target>, body: &str, start_ms: i64) -> ParkedLoop {
        let mut tracker = SeriesTracker::new(true);
        let batch = simulate_scrape(target, body, start_ms);
        tracker.advance(target, &batch, Some(retained(body)), start_ms);
        ParkedLoop {
            tracker,
            reported_by: Some(Arc::clone(target)),
            last_start_ms: Some(start_ms),
        }
    }

    fn marker_names(batches: &[Arc<SeriesBatch>]) -> Vec<String> {
        let mut names: Vec<String> = batches
            .iter()
            .flat_map(|batch| batch.to_timeseries())
            .filter(|series| crate::model::is_stale_nan(series.sample.value))
            .filter_map(|series| {
                series
                    .labels
                    .iter()
                    .find(|label| label.name == "__name__")
                    .map(|label| label.value.to_string())
            })
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_target_that_does_not_come_back_gets_delayed_markers() {
        let mut target = test_target();
        target.interval = Duration::from_millis(20);
        let target = Arc::new(target);
        let (remote_write, mut captured) = crate::remote_write::capture_handle();
        let (env, _shutdown) = test_env(remote_write, Arc::new(test_http()));

        let start = crate::telemetry::unix_timestamp_ms();
        park_loop(&target, &env, scraped_state(&target, "a 1\nb 1\n", start));
        // Nothing yet: a re-created target could still take over.
        assert_eq!(captured.drain().len(), 0);
        assert_eq!(env.parking.len(), 1);

        tokio::time::sleep(Duration::from_millis(120)).await;
        let batches = captured.drain();
        // The two series plus the five report series.
        assert_eq!(
            marker_names(&batches),
            [
                "a",
                "b",
                "scrape_duration_seconds",
                "scrape_samples_post_metric_relabeling",
                "scrape_samples_scraped",
                "scrape_series_added",
                "up",
            ]
        );
        // Timestamped at the first scrape that did not happen.
        let timestamps: Vec<i64> = batches
            .iter()
            .flat_map(|batch| batch.to_timeseries())
            .map(|series| series.sample.timestamp)
            .collect();
        assert!(
            timestamps
                .iter()
                .all(|&ts| ts == timestamps[0] && ts > start),
            "{timestamps:?}"
        );
        assert_eq!(env.parking.len(), 0);
    }

    #[tokio::test]
    async fn a_target_that_comes_back_takes_over_without_markers() {
        let mut target = test_target();
        target.interval = Duration::from_millis(20);
        let target = Arc::new(target);
        let (remote_write, mut captured) = crate::remote_write::capture_handle();
        let (env, _shutdown) = test_env(remote_write, Arc::new(test_http()));

        park_loop(
            &target,
            &env,
            scraped_state(&target, "a 1\n", crate::telemetry::unix_timestamp_ms()),
        );
        let claimed = env.parking.claim(&env.job, target.delivery_key()).await;
        assert!(claimed.is_some_and(|state| state.reported_by.is_some()));
        assert_eq!(env.parking.len(), 0);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(captured.drain().len(), 0);
    }

    #[tokio::test]
    async fn shutdown_abandons_pending_markers() {
        let mut target = test_target();
        target.interval = Duration::from_millis(20);
        let target = Arc::new(target);
        let (remote_write, mut captured) = crate::remote_write::capture_handle();
        let (env, shutdown) = test_env(remote_write, Arc::new(test_http()));

        park_loop(
            &target,
            &env,
            scraped_state(&target, "a 1\n", crate::telemetry::unix_timestamp_ms()),
        );
        let _ = shutdown.send(true);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(captured.drain().len(), 0);
    }

    /// Serve `body` as a text exposition on every request; returns the
    /// address and a request counter.
    async fn serve_metrics(body: &'static str) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{
            AsyncReadExt as _,
            AsyncWriteExt as _,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \
                             {}\r\n\r\n{body}",
                            body.len()
                        );
                        if conn.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, hits)
    }

    fn manager_config(addr: &str, job_extra: &str) -> crate::config::Config {
        serde_saphyr::from_str(&format!(
            "scrape_configs:\n  - job_name: a\n    scrape_interval: 50ms\n    scrape_timeout: \
             40ms\n{job_extra}    static_configs:\n      - targets: ['{addr}']\n"
        ))
        .expect("valid config")
    }

    /// Latest value of `name` among non-stale samples, and whether any
    /// staleness marker was sent.
    fn latest(batches: &[Arc<SeriesBatch>], name: &str) -> (Option<f64>, bool) {
        let mut value = None;
        let mut stale = false;
        for series in batches.iter().flat_map(|batch| batch.to_timeseries()) {
            if crate::model::is_stale_nan(series.sample.value) {
                stale = true;
            } else if series
                .labels
                .iter()
                .any(|label| label.name == "__name__" && label.value == name)
            {
                value = Some(series.sample.value);
            }
        }
        (value, stale)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reloads_keep_unchanged_jobs_and_hand_series_state_to_changed_ones() {
        let (addr, hits) = serve_metrics("m 1\n").await;
        let (remote_write, mut captured) = crate::remote_write::capture_handle();
        let mut manager = ScrapeManager::new(watch::channel(remote_write).1, true);
        let wait_for_scrapes = |n: usize| {
            let hits = Arc::clone(&hits);
            async move {
                let target = hits.load(std::sync::atomic::Ordering::SeqCst) + n;
                tokio::time::timeout(Duration::from_secs(5), async {
                    while hits.load(std::sync::atomic::Ordering::SeqCst) < target {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("target scraped");
            }
        };

        let config = manager_config(&addr, "");
        manager
            .apply(prepare_jobs(&config).expect("prepare"), || {})
            .await;
        wait_for_scrapes(2).await;
        let first = manager.jobs["a"].handle.id();
        assert_eq!(latest(&captured.drain(), "m"), (Some(1.0), false));

        // Unchanged: the job keeps running.
        manager
            .apply(prepare_jobs(&config).expect("prepare"), || {})
            .await;
        assert_eq!(manager.jobs["a"].handle.id(), first);

        // Changed: restarted, and the target takes over its series state, so
        // nothing counts as added and nothing goes stale.
        let changed = manager_config(&addr, "    sample_limit: 1000\n");
        manager
            .apply(prepare_jobs(&changed).expect("prepare"), || {})
            .await;
        assert_ne!(manager.jobs["a"].handle.id(), first);
        wait_for_scrapes(3).await;
        let batches = captured.drain();
        let added: Vec<f64> = batches
            .iter()
            .flat_map(|batch| batch.to_timeseries())
            .filter(|series| {
                series
                    .labels
                    .iter()
                    .any(|label| label.name == "__name__" && label.value == "scrape_series_added")
            })
            .map(|series| series.sample.value)
            .collect();
        assert!(
            !added.is_empty() && added.iter().all(|&value| value == 0.0),
            "{added:?}"
        );
        assert!(!latest(&batches, "m").1, "no staleness markers");
        assert_eq!(manager.parking.len(), 0);

        // Removed: markers once the end-of-run delay has passed.
        let empty: crate::config::Config = serde_saphyr::from_str("{}").expect("valid config");
        manager
            .apply(prepare_jobs(&empty).expect("prepare"), || {})
            .await;
        assert!(manager.jobs.is_empty());
        assert_eq!(manager.parking.len(), 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        // A scrape that finished just before the stop may be in here too.
        assert!(marker_names(&captured.drain()).contains(&"m".to_owned()));
        assert_eq!(manager.parking.len(), 0);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn a_successor_waits_for_markers_that_are_being_sent() {
        let lot = Arc::new(ParkingLot::default());
        let job: Arc<str> = Arc::from("job");
        let ticket = lot.ticket();
        let timer = tokio::spawn(async {}).abort_handle();
        lot.park(&job, 7, ticket, ParkedLoop::new(true), timer);
        let (_state, done) = lot.expire(&job, 7, ticket).expect("still parked");

        let claim = tokio::spawn({
            let lot = Arc::clone(&lot);
            let job = Arc::clone(&job);
            async move { lot.claim(&job, 7).await.is_some() }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !claim.is_finished(),
            "the successor must wait for the markers"
        );
        lot.finish(&job, 7, ticket, &done);
        assert!(
            !claim.await.expect("claim task"),
            "the expired state is gone"
        );
        assert_eq!(lot.len(), 0);
    }

    #[test]
    fn closing_the_parking_lot_stops_marker_sends() {
        let lot = ParkingLot::default();
        let (remote_write, mut captured) = crate::remote_write::capture_handle();
        let remote_write = watch::channel(remote_write).1;
        let markers = || SeriesBatch::from_timeseries(&[crate::model::TimeSeries::default()]);
        lot.send_unless_closed(&remote_write, 1, markers());
        lot.close();
        lot.send_unless_closed(&remote_write, 1, markers());
        assert_eq!(captured.drain().len(), 1);

        let job: Arc<str> = Arc::from("job");
        lot.park_with_timer(&job, 1, ParkedLoop::new(true), |_| {
            panic!("timer must not be spawned after close");
        });
        assert_eq!(lot.len(), 0);
    }

    #[test]
    fn report_series_of_a_predecessor_with_other_labels_go_stale() {
        let old = Arc::new(test_target());
        let mut renamed = test_target();
        renamed.external_labels = Arc::new([Label::new("origin", "renamed")]);
        let (report_labels, report_name_pos) =
            build_report_labels(&renamed.labels, &renamed.external_labels);
        renamed.report_labels = report_labels;
        renamed.report_name_pos = report_name_pos;
        let renamed = Arc::new(renamed);

        let mut state = ParkedLoop::new(true);
        state.reported_by = Some(Arc::clone(&old));
        let mut scratch = ScrapeScratch::default();
        let mut batch = SeriesBatch::default();
        // Same labels: nothing to retire.
        track_report_series(&mut state, &old, &mut batch, 1_000, &mut scratch);
        assert!(batch.is_empty());

        track_report_series(&mut state, &renamed, &mut batch, 2_000, &mut scratch);
        let markers = batch.to_timeseries();
        assert_eq!(markers.len(), 5);
        assert!(markers.iter().all(|series| {
            crate::model::is_stale_nan(series.sample.value)
                && series
                    .labels
                    .iter()
                    .any(|label| label.name == "origin" && label.value == "tracker-test")
        }));
        assert!(
            state
                .reported_by
                .is_some_and(|by| Arc::ptr_eq(&by, &renamed))
        );
    }

    #[tokio::test]
    async fn a_job_whose_discovery_ended_is_restarted_by_an_identical_reload() {
        let config: ScrapeConfig = serde_saphyr::from_str(
            "job_name: files\nfile_sd_configs:\n  - files: ['/nonexistent/*.json']\n",
        )
        .expect("valid config");
        let global: GlobalConfig = serde_saphyr::from_str("{}").expect("valid config");
        let (groups_tx, groups) = watch::channel(Arc::from([]));
        let running = RunningJob {
            config: Arc::new(config.clone()),
            global: global.clone(),
            discovery: groups,
            stop_tx: watch::channel(false).0,
            handle: tokio::spawn(async { crate::sd::watch(&ScrapeConfig::default()) }),
        };
        assert!(running.keeps(&config, &global));
        drop(groups_tx);
        assert!(!running.keeps(&config, &global));
    }

    #[test]
    fn staleness_rederivation_respects_metric_relabeling() {
        // Series dropped by metric relabeling never entered the sent batch;
        // re-derivation applies the same rules, so they get no markers.
        let mut target = test_target();
        target.metric_relabel_configs = serde_saphyr::from_str(
            "- source_labels: [__name__]\n  regex: \"kept_.*\"\n  action: keep\n",
        )
        .expect("valid config");
        let mut tracker = SeriesTracker::default();
        let empty = SeriesBatch::default();

        let body1 = "kept_a 1\ndropped_b 2\n";
        let batch1 = simulate_scrape(&target, body1, 1_000);
        assert_eq!(batch1.len(), 1);
        tracker.advance(&target, &batch1, Some(retained(body1)), 1_000);
        assert_eq!(tracker.tracked_len(), 1);

        // Everything vanishes; only kept_a may produce a marker.
        let markers = tracker
            .advance(&target, &empty, None, 2_000)
            .to_timeseries();
        assert_eq!(markers.len(), 1);
        assert_eq!(get_label(&markers[0].labels, METRIC_NAME_LABEL), "kept_a");
    }

    #[test]
    fn report_series_stale_markers_carry_marker_bits() {
        let target = test_target();
        let mut batch = SeriesBatch::default();
        let mut interner = StringInterner::default();
        let mut line_labels = Vec::new();
        append_report_series(
            &mut batch,
            &target,
            1,
            ScrapeReport::stale(),
            &mut interner,
            &mut line_labels,
        );
        let series = batch.to_timeseries();
        assert_eq!(series.len(), 5);
        for item in &series {
            assert!(crate::model::is_stale_nan(item.sample.value));
            assert_eq!(item.sample.timestamp, 1);
            assert_eq!(item.identity_hash, 0, "markers are never tracked");
            assert!(
                item.labels.windows(2).all(|w| w[0].name < w[1].name),
                "report labels must be sorted"
            );
        }
    }

    #[test]
    fn blackbox_style_url_targets_are_relabeled_and_urls_left_in_address_are_skipped()
    -> anyhow::Result<()> {
        let job: ScrapeConfig = serde_saphyr::from_str(
            r"
job_name: blackbox
relabel_configs:
  - source_labels: [__address__]
    target_label: __param_target
  - target_label: __address__
    replacement: 127.0.0.1:9115
",
        )?;
        let global: GlobalConfig = serde_saphyr::from_str("{}")?;
        let external: Arc<[Label]> = Arc::new([]);
        let groups = [TargetGroup {
            targets: vec!["https://example.com/health".into()],
            labels: std::collections::BTreeMap::new(),
        }];
        let targets = build_targets(&job, &global, &groups, &external, false);
        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets[0].request_url.as_ref().map(reqwest::Url::as_str),
            Some("http://127.0.0.1:9115/metrics?target=https%3A%2F%2Fexample.com%2Fhealth")
        );

        // Discovered (or relabeled) addresses that still hold a URL are not
        // targets, as in Prometheus' `CheckTargetAddress`.
        let job: ScrapeConfig = serde_saphyr::from_str("job_name: files\n")?;
        let groups = [TargetGroup {
            targets: vec!["http://host:9100".into(), "ok:9100".into()],
            labels: std::collections::BTreeMap::new(),
        }];
        let targets = build_targets(&job, &global, &groups, &external, false);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url, "http://ok:9100/metrics");
        Ok(())
    }

    #[test]
    fn build_targets_applies_relabeling() -> anyhow::Result<()> {
        let yaml = r#"
job_name: test
metrics_path: /custom
params:
  module: [http_2xx]
relabel_configs:
  - source_labels: [__address__]
    regex: "drop-me.*"
    action: drop
  - source_labels: [env]
    target_label: environment
"#;
        let job: ScrapeConfig = serde_saphyr::from_str(yaml)?;
        let global: GlobalConfig = serde_saphyr::from_str("{}")?;
        let external: Arc<[Label]> = Arc::new([]);
        let groups = [TargetGroup {
            targets: vec!["a:8080".into(), "drop-me:8080".into()],
            labels: [("env".to_owned(), "prod".to_owned())].into(),
        }];
        let targets = build_targets(&job, &global, &groups, &external, false);
        assert_eq!(targets.len(), 1);
        let target = &targets[0];
        assert_eq!(target.url, "http://a:8080/custom");
        assert_eq!(
            target.request_url.as_ref().map(reqwest::Url::as_str),
            Some("http://a:8080/custom?module=http_2xx")
        );
        assert_eq!(
            target.params,
            vec![("module".to_owned(), "http_2xx".to_owned())]
        );
        assert_eq!(get_label(&target.labels, "job"), "test");
        assert_eq!(get_label(&target.labels, "instance"), "a:8080");
        assert_eq!(get_label(&target.labels, "environment"), "prod");
        assert!(!target.labels.iter().any(|l| l.name.starts_with("__")));
        assert!(
            !target.track_staleness,
            "staleness tracking is opt-in per --staleness.enable-tracking"
        );
        Ok(())
    }

    #[test]
    fn accept_header_matches_prometheus() {
        // The default lists with the headers Prometheus' scrape tests expect
        // for them (`TestAcceptHeader`).
        let config: crate::config::Config =
            serde_saphyr::from_str("scrape_configs:\n  - job_name: a\n").expect("must parse");
        let global = &config.global;
        let text = config.scrape_configs[0].protocols(global);
        let native: crate::config::Config = serde_saphyr::from_str(
            "global:\n  scrape_native_histograms: true\nscrape_configs:\n  - job_name: a\n",
        )
        .expect("must parse");
        let proto_first = native.scrape_configs[0].protocols(&native.global);
        for (protocols, escaping, expected) in [
            (
                &text,
                NameEscapingScheme::Underscores,
                "application/openmetrics-text;version=1.0.0;escaping=underscores;q=0.8,\
                 application/openmetrics-text;version=0.0.1;q=0.7,text/plain;version=1.0.0;\
                 escaping=underscores;q=0.6,text/plain;version=0.0.4;q=0.5,*/*;q=0.4",
            ),
            (
                &proto_first,
                NameEscapingScheme::Dots,
                "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;\
                 encoding=delimited;q=0.8,application/openmetrics-text;version=1.0.0;\
                 escaping=dots;q=0.7,application/openmetrics-text;version=0.0.1;q=0.6,text/plain;\
                 version=1.0.0;escaping=dots;q=0.5,text/plain;version=0.0.4;q=0.4,*/*;q=0.3",
            ),
            (
                &text,
                NameEscapingScheme::AllowUtf8,
                "application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.8,\
                 application/openmetrics-text;version=0.0.1;q=0.7,text/plain;version=1.0.0;\
                 escaping=allow-utf-8;q=0.6,text/plain;version=0.0.4;q=0.5,*/*;q=0.4",
            ),
            (
                &proto_first,
                NameEscapingScheme::AllowUtf8,
                "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;\
                 encoding=delimited;q=0.8,application/openmetrics-text;version=1.0.0;\
                 escaping=allow-utf-8;q=0.7,application/openmetrics-text;version=0.0.1;q=0.6,text/\
                 plain;version=1.0.0;escaping=allow-utf-8;q=0.5,text/plain;version=0.0.4;q=0.4,*/*\
                 ;q=0.3",
            ),
        ] {
            assert_eq!(accept_header(protocols, escaping), expected);
        }
        assert_eq!(
            accept_header(
                &[ScrapeProtocol::PrometheusText0_0_4],
                NameEscapingScheme::AllowUtf8
            ),
            "text/plain;version=0.0.4;q=0.8,*/*;q=0.7"
        );
    }

    /// An `OpenMetrics` response is parsed as such: seconds timestamps, and
    /// a missing `# EOF` fails the scrape.
    #[test]
    fn openmetrics_bodies_use_openmetrics_rules() {
        let target = test_target();
        let parse = |text: &str, format| {
            parse_body(
                &target,
                text.as_bytes(),
                format,
                1_000,
                &mut StringInterner::default(),
                Vec::new(),
            )
            .map(|batch| batch.to_timeseries())
        };
        let body = "m 1 1520879607.5\n# EOF\n";
        let series = parse(body, BodyFormat::OpenMetrics).expect("parses");
        assert_eq!(series[0].sample.timestamp, 1_520_879_607_500);
        let err = parse("m 1\n", BodyFormat::OpenMetrics).expect_err("no # EOF");
        assert!(err.contains("# EOF"), "{err}");
        // The same lines as Prometheus text keep millisecond timestamps.
        let series = parse("m 1 1520879607\n", BodyFormat::Text).expect("parses");
        assert_eq!(series[0].sample.timestamp, 1_520_879_607);
    }

    #[test]
    fn body_format_follows_content_type() {
        for (content_type, expected) in [
            (None, BodyFormat::Text),
            (
                Some("text/plain; version=0.0.4; charset=utf-8"),
                BodyFormat::Text,
            ),
            (
                Some("application/openmetrics-text"),
                BodyFormat::OpenMetrics,
            ),
            (
                Some("Application/OpenMetrics-Text; version=1.0.0; charset=utf-8"),
                BodyFormat::OpenMetrics,
            ),
            (
                Some(
                    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; \
                     encoding=delimited",
                ),
                BodyFormat::Protobuf,
            ),
            (
                Some(
                    "Application/Vnd.Google.Protobuf;Encoding=delimited;proto=\"io.prometheus.\
                     client.MetricFamily\"",
                ),
                BodyFormat::Protobuf,
            ),
        ] {
            assert_eq!(
                BodyFormat::from_content_type(content_type),
                expected,
                "{content_type:?}"
            );
        }
        // Prometheus ignores the protobuf parameters.
        for bare in [
            "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; \
             encoding=text",
            "application/vnd.google.protobuf; proto=other.Message; encoding=delimited",
            "application/vnd.google.protobuf",
        ] {
            assert_eq!(
                BodyFormat::from_content_type(Some(bare)),
                BodyFormat::Protobuf,
                "{bare}"
            );
        }
    }

    /// A protobuf body: one counter and one native histogram per entry of
    /// `histograms`.
    fn protobuf_body(histograms: &[&str]) -> ScrapeBody {
        use prost::Message as _;

        use crate::protobuf::dto;

        let native = |name: &str| dto::MetricFamily {
            name: Some(name.to_owned()),
            help: None,
            r#type: Some(dto::MetricType::Histogram as i32),
            metric: vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    sample_count: Some(1),
                    schema: Some(0),
                    positive_span: vec![dto::BucketSpan {
                        offset: Some(0),
                        length: Some(1),
                    }],
                    positive_delta: vec![1],
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        };
        let mut families = vec![dto::MetricFamily {
            name: Some("requests_total".to_owned()),
            help: None,
            r#type: Some(dto::MetricType::Counter as i32),
            metric: vec![dto::Metric {
                counter: Some(dto::Counter { value: Some(1.0) }),
                ..dto::Metric::default()
            }],
        }];
        families.extend(histograms.iter().map(|name| native(name)));
        let mut bytes = Vec::new();
        for family in families {
            family
                .encode_length_delimited(&mut bytes)
                .expect("Vec grows as needed");
        }
        ScrapeBody {
            bytes: PooledBodyBuf::from_vec(bytes),
            format: BodyFormat::Protobuf,
        }
    }

    /// Like Prometheus, where `Histogram.Validate` and the bucket limit run
    /// in the appender: a native histogram that metric relabeling drops
    /// cannot fail the scrape, and one that survives is checked (and fit
    /// into the bucket limit) afterwards.
    #[test]
    fn native_histograms_are_validated_after_metric_relabeling() {
        use prost::Message as _;

        use crate::protobuf::dto;

        let native = |name: &str, schema: i32, buckets: u32| dto::MetricFamily {
            name: Some(name.to_owned()),
            help: None,
            r#type: Some(dto::MetricType::Histogram as i32),
            metric: vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    sample_count: Some(u64::from(buckets)),
                    schema: Some(schema),
                    // Indices from 1: 2k-1 and 2k merge one schema down.
                    positive_span: vec![dto::BucketSpan {
                        offset: Some(1),
                        length: Some(buckets),
                    }],
                    positive_delta: std::iter::once(1)
                        .chain(std::iter::repeat_n(0, buckets as usize - 1))
                        .collect(),
                    ..dto::Histogram::default()
                }),
                ..dto::Metric::default()
            }],
        };
        let body_of = |families: &[dto::MetricFamily]| {
            let mut bytes = Vec::new();
            for family in families {
                family
                    .encode_length_delimited(&mut bytes)
                    .expect("Vec grows as needed");
            }
            ScrapeBody {
                bytes: PooledBodyBuf::from_vec(bytes),
                format: BodyFormat::Protobuf,
            }
        };
        let check = |target: &Target, body: &ScrapeBody| {
            let mut scratch = ScrapeScratch::default();
            let mut parsed = parse_body(
                target,
                &body.bytes,
                body.format,
                1_000,
                &mut scratch.interner,
                Vec::new(),
            )
            .expect("only the span/bucket consistency is checked at parse time");
            let status = finalize_batch(&mut parsed, target, &mut scratch)?;
            post_relabel_error(&mut parsed, target, status).map_or(Ok(parsed), Err)
        };
        let drop_bad: Vec<RelabelConfig> = serde_saphyr::from_str(
            "- source_labels: [__name__]\n  regex: bad_.*\n  action: drop\n",
        )
        .expect("rules parse");

        // Schema 9 fails Prometheus' `Validate`.
        let invalid_schema = body_of(&[native("ok_seconds", 0, 1), native("bad_seconds", 9, 1)]);
        let err = check(&test_target(), &invalid_schema).expect_err("schema 9 fails");
        assert!(
            err.contains("bad_seconds") && err.contains("schema 9"),
            "{err}"
        );
        let dropped = Target {
            metric_relabel_configs: drop_bad.clone(),
            ..test_target()
        };
        let batch = check(&dropped, &invalid_schema).expect("the bad histogram is dropped");
        assert_eq!(batch.histogram_count(0..batch.len()), 1);

        // The bucket limit, too, applies only to surviving histograms, and
        // reduces their resolution in place.
        let mut limited = test_target();
        limited.protobuf.bucket_limit = 1;
        let over_limit = body_of(&[native("ok_seconds", 0, 1), native("bad_seconds", -4, 3)]);
        let err = check(&limited, &over_limit).expect_err("3 buckets at schema -4 exceed 1");
        assert!(err.contains("native_histogram_bucket_limit"), "{err}");
        limited.metric_relabel_configs = drop_bad;
        assert!(check(&limited, &over_limit).is_ok());
        let reducible = body_of(&[native("ok_seconds", 2, 2)]);
        let batch = check(&limited, &reducible).expect("reduced to fit");
        let histogram = batch
            .series
            .iter()
            .find_map(|entry| batch.entry_histogram(entry))
            .expect("native histogram");
        assert_eq!(histogram.schema, 1);
        assert_eq!(histogram.positive_deltas, [2]);
    }

    fn simulate_body(target: &Target, body: &ScrapeBody, start_ms: i64) -> SeriesBatch {
        let mut scratch = ScrapeScratch::default();
        let mut parsed = parse_body(
            target,
            &body.bytes,
            body.format,
            start_ms,
            &mut scratch.interner,
            Vec::new(),
        )
        .expect("body parses");
        finalize_batch(&mut parsed, target, &mut scratch).expect("finalize succeeds");
        parsed
    }

    /// A vanished native histogram gets a (float) staleness marker, like in
    /// Prometheus, re-derived from the retained protobuf body.
    #[test]
    fn native_histogram_staleness_from_protobuf_body() {
        let target = test_target();
        let mut tracker = SeriesTracker::default();

        let body1 = protobuf_body(&["latency_seconds", "size_bytes"]);
        let batch1 = simulate_body(&target, &body1, 1_000);
        assert_eq!(batch1.histogram_count(0..batch1.len()), 2);
        assert!(
            tracker
                .advance(&target, &batch1, Some(body1), 1_000)
                .is_empty()
        );
        assert_eq!(tracker.tracked_len(), 3);

        let body2 = protobuf_body(&["latency_seconds"]);
        let batch2 = simulate_body(&target, &body2, 2_000);
        let markers = tracker
            .advance(&target, &batch2, Some(body2), 2_000)
            .to_timeseries();
        assert_eq!(markers.len(), 1);
        assert_eq!(
            get_label(&markers[0].labels, METRIC_NAME_LABEL),
            "size_bytes"
        );
        assert_eq!(get_label(&markers[0].labels, "job"), "test");
        assert!(crate::model::is_stale_nan(markers[0].sample.value));
        assert!(markers[0].histogram.is_none());
    }

    #[test]
    fn series_tracker_fast_path_handles_reordered_added_vanished_duplicates_and_failures() {
        let target = test_target();
        let mut tracker = SeriesTracker::default();
        let text_body = |s: &str| ScrapeBody {
            bytes: PooledBodyBuf::from_vec(s.as_bytes().to_vec()),
            format: BodyFormat::Text,
        };

        // Scrape 1: initial 3 series.
        let body1 = text_body("m_a 1\nm_b 2\nm_c 3\n");
        let batch1 = simulate_body(&target, &body1, 1_000);
        assert!(
            tracker
                .advance(&target, &batch1, Some(body1), 1_000)
                .is_empty()
        );
        assert_eq!(tracker.tracked_len(), 3);
        let retained_start_1 = tracker.retained().expect("retained").start_ms;
        assert_eq!(retained_start_1, 1_000);

        // Scrape 2: identical set in reversed order -> hits O(N) fast path,
        // keeps retained body from scrape 1 without recompression.
        let body2 = text_body("m_c 30\nm_a 10\nm_b 20\n");
        let batch2 = simulate_body(&target, &body2, 2_000);
        assert!(
            tracker
                .advance(&target, &batch2, Some(body2), 2_000)
                .is_empty()
        );
        assert_eq!(
            tracker.retained().expect("retained").start_ms,
            1_000,
            "reordered steady state should keep prior retained body"
        );

        // Scrape 3: added series m_d -> no vanished markers, updates retained
        // body.
        let body3 = text_body("m_a 11\nm_b 21\nm_c 31\nm_d 41\n");
        let batch3 = simulate_body(&target, &body3, 3_000);
        assert!(
            tracker
                .advance(&target, &batch3, Some(body3), 3_000)
                .is_empty()
        );
        assert_eq!(tracker.tracked_len(), 4);
        assert_eq!(tracker.retained().expect("retained").start_ms, 3_000);

        // Scrape 4: duplicate series in input (count 5, unique 4) -> slow path
        // deduplicates, detects unchanged set, keeps retained body from 3_000.
        let body4 = text_body("m_a 12\nm_a 12\nm_b 22\nm_c 32\nm_d 42\n");
        let batch4 = simulate_body(&target, &body4, 4_000);
        assert!(
            tracker
                .advance(&target, &batch4, Some(body4), 4_000)
                .is_empty()
        );
        assert_eq!(tracker.retained().expect("retained").start_ms, 3_000);

        // Scrape 5: m_b vanishes -> emits 1 staleness marker for m_b.
        let body5 = text_body("m_a 13\nm_c 33\nm_d 43\n");
        let batch5 = simulate_body(&target, &body5, 5_000);
        let markers5 = tracker
            .advance(&target, &batch5, Some(body5), 5_000)
            .to_timeseries();
        assert_eq!(markers5.len(), 1);
        assert_eq!(get_label(&markers5[0].labels, METRIC_NAME_LABEL), "m_b");
        assert!(crate::model::is_stale_nan(markers5[0].sample.value));
        assert_eq!(tracker.tracked_len(), 3);

        // Scrape 6: failed scrape -> emits markers for all 3 remaining series.
        let markers6 = tracker
            .advance(&target, &SeriesBatch::default(), None, 6_000)
            .to_timeseries();
        assert_eq!(markers6.len(), 3);
        assert_eq!(tracker.tracked_len(), 0);
        assert!(tracker.retained().is_none());

        // Scrape 7: second consecutive failed scrape -> 0 markers.
        assert!(
            tracker
                .advance(&target, &SeriesBatch::default(), None, 7_000)
                .is_empty()
        );

        // Scrape 8: recovery -> tracks series again cleanly.
        let body8 = text_body("m_a 1\n");
        let batch8 = simulate_body(&target, &body8, 8_000);
        assert!(
            tracker
                .advance(&target, &batch8, Some(body8), 8_000)
                .is_empty()
        );
        assert_eq!(tracker.tracked_len(), 1);
        assert_eq!(tracker.retained().expect("retained").start_ms, 8_000);

        // drain_all clears fingerprint and tracked state.
        let mut scratch = ScrapeScratch::default();
        let drained = tracker
            .drain_all(&target, 9_000, &mut scratch)
            .to_timeseries();
        assert_eq!(drained.len(), 1);
        assert!(tracker.cache.fingerprint.is_none());
    }

    #[test]
    fn build_targets_prefilter_matches_full_relabel_semantics() {
        use std::collections::BTreeMap;

        let global = GlobalConfig::default();
        let external: Arc<[Label]> = Arc::from([]);
        let relabel_configs: Vec<RelabelConfig> = serde_saphyr::from_str(
            r#"
- source_labels: [__meta_kubernetes_service_label_app]
  regex: web
  action: keep
- source_labels: [__meta_kubernetes_namespace, __scheme__]
  separator: "/"
  regex: "prod/http"
  action: keep
- source_labels: [__address__]
  regex: "10\\.0\\.0\\.2:.*"
  action: drop
- source_labels: [__meta_kubernetes_pod_name]
  target_label: pod
"#,
        )
        .expect("valid yaml");

        let job = ScrapeConfig {
            job_name: "web-sm".to_owned(),
            relabel_configs,
            ..ScrapeConfig::default()
        };

        let mk_group = |addrs: &[&str], labels: &[(&str, &str)]| TargetGroup {
            targets: addrs.iter().map(|s| (*s).to_owned()).collect(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
        };

        let groups = vec![
            // Survives all filters except 10.0.0.2:8080 dropped by __address__
            // rule.
            mk_group(
                &["10.0.0.1:8080", "10.0.0.2:8080"],
                &[
                    ("__meta_kubernetes_service_label_app", "web"),
                    ("__meta_kubernetes_namespace", "prod"),
                    ("__meta_kubernetes_pod_name", "web-0"),
                    ("empty_label", ""),
                ],
            ),
            // Dropped at group-level filter #1.
            mk_group(
                &["10.0.0.3:8080"],
                &[
                    ("__meta_kubernetes_service_label_app", "db"),
                    ("__meta_kubernetes_namespace", "prod"),
                ],
            ),
            // Dropped at group-level filter #2 (__scheme__ overridden to
            // https).
            mk_group(
                &["10.0.0.4:8443"],
                &[
                    ("__meta_kubernetes_service_label_app", "web"),
                    ("__meta_kubernetes_namespace", "prod"),
                    ("__scheme__", "https"),
                ],
            ),
        ];

        let targets = build_targets(&job, &global, &groups, &external, false);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url, "http://10.0.0.1:8080/metrics");
        assert_eq!(get_label(&targets[0].labels, "pod"), "web-0");
        assert_eq!(get_label(&targets[0].labels, "job"), "web-sm");
        assert_eq!(get_label(&targets[0].labels, "instance"), "10.0.0.1:8080");
        assert!(
            !targets[0].labels.iter().any(|l| l.name == "empty_label"),
            "empty-valued labels must still be stripped"
        );
    }

    #[test]
    fn body_buffer_pool_reuses_caps_count_and_drops_oversized() {
        let pool = Arc::new(BodyBufferPool::default());

        // Checkout + drop returns buffer to pool and subsequent checkout reuses
        // it.
        let ptr_first = {
            let mut b = pool.checkout(64 * 1024);
            b.extend_from_slice(b"hello");
            b.buf.as_ptr()
        };
        assert_eq!(pool.buffers.lock().expect("lock").len(), 1);
        let b2 = pool.checkout(32 * 1024);
        assert_eq!(b2.len(), 0);
        assert_eq!(b2.buf.as_ptr(), ptr_first);
        drop(b2);

        // Oversized buffer (> BODY_POOL_MAX_BUFFER_CAPACITY) is not retained.
        let oversized = pool.checkout(BODY_POOL_MAX_BUFFER_CAPACITY + 1024);
        drop(oversized);
        assert_eq!(pool.buffers.lock().expect("lock").len(), 0);

        // Pool count is capped at BODY_POOL_MAX_BUFFERS.
        let held: Vec<_> = (0..BODY_POOL_MAX_BUFFERS + 5)
            .map(|_| pool.checkout(1024))
            .collect();
        drop(held);
        assert_eq!(
            pool.buffers.lock().expect("lock").len(),
            BODY_POOL_MAX_BUFFERS
        );
    }

    #[test]
    fn external_exported_label_never_duplicates_synthesized_exported_label() {
        let mut scratch = ScrapeScratch::default();
        let mut parsed = crate::parser::parse_batch_with_options(
            "m{job=\"scraped-job\"} 1\n",
            1_700_000_000_000,
            true,
            false,
            &mut scratch.interner,
        )
        .expect("parse");

        let external: Arc<[Label]> = Arc::from([Label::new("exported_job", "ext-exported")]);
        let target_labels = vec![Label::new("job", "target-job")];
        let (report_labels, report_name_pos) = build_report_labels(&target_labels, &external);
        let target = Target {
            url: "http://127.0.0.1:9090/metrics".to_owned(),
            params: Vec::new(),
            request_url: None,
            labels: target_labels,
            report_labels,
            report_name_pos,
            interval: Duration::from_secs(15),
            timeout: Duration::from_secs(10),
            timeout_header: reqwest::header::HeaderValue::from_static("10"),
            honor_labels: false,
            honor_timestamps: true,
            sample_limit: 0,
            body_size_limit: 0,
            protobuf: crate::protobuf::Options::default(),
            metric_relabel_configs: Vec::new(),
            external_labels: external,
            name_validation: NameValidationScheme::default(),
            track_staleness: false,
        };

        finalize_batch(&mut parsed, &target, &mut scratch).expect("finalize succeeds");
        let series = parsed.to_timeseries();
        assert_eq!(series.len(), 1);
        let exported_count = series[0]
            .labels
            .iter()
            .filter(|l| l.name == "exported_job")
            .count();
        assert_eq!(
            exported_count, 1,
            "must not emit duplicate exported_job: {:?}",
            series[0].labels
        );
        assert_eq!(get_label(&series[0].labels, "exported_job"), "scraped-job");
        assert_eq!(get_label(&series[0].labels, "job"), "target-job");
    }

    #[test]
    fn build_targets_preserves_multi_params_and_brackets_ipv6() {
        let mut params = std::collections::HashMap::new();
        params.insert(
            "collect[]".to_owned(),
            vec!["cpu".to_owned(), "meminfo".to_owned()],
        );
        let job = ScrapeConfig {
            job_name: "ipv6-node".to_owned(),
            params,
            ..Default::default()
        };
        let global = GlobalConfig::default();
        let groups = vec![TargetGroup {
            targets: vec!["fd00::1".to_owned()],
            labels: std::collections::BTreeMap::new(),
        }];
        let targets = build_targets(&job, &global, &groups, &Arc::from([]), false);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url, "http://[fd00::1]/metrics");
        assert!(targets[0].request_url.is_some());
        let query = targets[0]
            .request_url
            .as_ref()
            .expect("valid ipv6 url")
            .query()
            .expect("query");
        assert!(
            query.contains("cpu") && query.contains("meminfo"),
            "{query}"
        );
    }

    #[test]
    fn staleness_handles_label_reorder_relabel_collapse_explicit_ts_and_added_count() {
        let drop_tmp: Vec<RelabelConfig> = serde_saphyr::from_str(
            r"
- action: labeldrop
  regex: tmp
",
        )
        .expect("valid yaml");
        let steps = run_staleness_sequence_for_test(
            &[
                // Scrape 1: 2 scrape-timestamped series + 1 explicit ts ==
                // start_ms (1000).
                (
                    "m{a=\"1\",b=\"2\",tmp=\"x\"} 1\nkeep_me 10\nexplicit_eq 5 1000\n",
                    1_000,
                ),
                // Scrape 2: `m` has reordered labels AND changed `tmp`,
                // `explicit_eq` gone, `new_one` added.
                (
                    "m{b=\"2\",a=\"1\",tmp=\"y\"} 2\nkeep_me 11\nnew_one 9\n",
                    2_000,
                ),
                // Scrape 3: identical series set -> 0 markers, 0 added.
                (
                    "m{a=\"1\",b=\"2\",tmp=\"z\"} 3\nkeep_me 12\nnew_one 10\n",
                    3_000,
                ),
                // Scrape 4: `m` actually vanishes -> exactly 1 stale marker for
                // `m`.
                ("keep_me 13\nnew_one 11\n", 4_000),
            ],
            drop_tmp,
        );
        // Scrape 1: all 3 series added (explicitly timestamped ones count
        // too, like Prometheus' scrape cache), 0 markers.
        assert_eq!(steps[0].1.len(), 0);
        assert_eq!(steps[0].2, 3);
        // Scrape 2: NO false StaleNaN for `m` or `explicit_eq`; 1 newly added
        // (`new_one`).
        assert_eq!(
            steps[1].1.len(),
            0,
            "unexpected stale markers: {:?}",
            steps[1].1
        );
        assert_eq!(steps[1].2, 1);
        // Scrape 3: steady state -> 0 markers, 0 added.
        assert_eq!(steps[2].1.len(), 0);
        assert_eq!(steps[2].2, 0);
        // Scrape 4: `m` vanished -> 1 StaleNaN marker for `m`, 0 added.
        assert_eq!(steps[3].1.len(), 1);
        assert_eq!(get_label(&steps[3].1[0].labels, "__name__"), "m");
        assert!(crate::model::is_stale_nan(steps[3].1[0].sample.value));
        assert_eq!(steps[3].2, 0);
    }

    #[test]
    fn empty_scraped_labels_do_not_clobber_target_or_exported_labels() {
        let target_labels = vec![Label::new("job", "node")];

        // honor_labels: true — an empty scraped `job=""` keeps the target's
        // `job="node"` out, and the series ends up without a `job`. The
        // Pushgateway and `/federate` rely on this for `instance`.
        let honored = finalize_for_test(
            "foo{job=\"\",env=\"prod\"} 1\n",
            target_labels.clone(),
            Vec::new(),
            true,
            Vec::new(),
        );
        assert_eq!(honored.len(), 1);
        assert!(honored[0].labels.iter().all(|label| label.name != "job"));
        assert_eq!(get_label(&honored[0].labels, "env"), "prod");

        // honor_labels: false — empty scraped `job=""` must not clobber an
        // existing `exported_job="real"` label or synthesize `exported_job=""`.
        let unhonored = finalize_for_test(
            "foo{job=\"\",exported_job=\"real\"} 1\n",
            target_labels,
            Vec::new(),
            false,
            Vec::new(),
        );
        assert_eq!(unhonored.len(), 1);
        assert_eq!(get_label(&unhonored[0].labels, "job"), "node");
        assert_eq!(get_label(&unhonored[0].labels, "exported_job"), "real");
    }

    #[test]
    fn build_targets_empty_group_labels_fall_back_to_job_defaults() {
        let job = ScrapeConfig {
            job_name: "app".to_owned(),
            metrics_path: "/custom".to_owned(),
            scheme: "https".to_owned(),
            ..Default::default()
        };
        let global = GlobalConfig::default();
        let mut labels = std::collections::BTreeMap::new();
        labels.insert("job".to_owned(), String::new());
        labels.insert("__scheme__".to_owned(), String::new());
        labels.insert("__metrics_path__".to_owned(), String::new());
        let groups = vec![TargetGroup {
            targets: vec!["127.0.0.1:9100".to_owned()],
            labels,
        }];
        let targets = build_targets(&job, &global, &groups, &Arc::from([]), false);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url, "https://127.0.0.1:9100/custom");
        assert_eq!(get_label(&targets[0].labels, "job"), "app");
    }

    #[test]
    fn metric_relabel_empty_labelset_drops_series_and_missing_name_flags_error() {
        let drop_all: Vec<RelabelConfig> = serde_saphyr::from_str(
            r#"
- action: labeldrop
  regex: ".*"
"#,
        )
        .expect("valid yaml");
        let mut target = test_target();
        target.metric_relabel_configs = drop_all;
        let mut scratch = ScrapeScratch::default();
        let mut batch = parse_body(
            &target,
            b"foo{a=\"1\"} 1\n",
            BodyFormat::Text,
            1_000,
            &mut scratch.interner,
            Vec::new(),
        )
        .expect("parse");
        let status = finalize_batch(&mut batch, &target, &mut scratch).expect("finalize succeeds");
        assert!(batch.is_empty(), "0-label series must be dropped");
        assert!(!status.missing_metric_name);

        let drop_name: Vec<RelabelConfig> = serde_saphyr::from_str(
            r#"
- action: labeldrop
  regex: "__name__"
"#,
        )
        .expect("valid yaml");
        target.metric_relabel_configs = drop_name;
        scratch.interner.clear();
        let mut batch = parse_body(
            &target,
            b"foo{a=\"1\"} 1\n",
            BodyFormat::Text,
            1_000,
            &mut scratch.interner,
            Vec::new(),
        )
        .expect("parse");
        let status = finalize_batch(&mut batch, &target, &mut scratch).expect("finalize succeeds");
        assert!(
            status.missing_metric_name,
            "removing __name__ while other labels remain must flag missing_metric_name"
        );
    }

    fn test_http() -> JobHttpConfig {
        JobHttpConfig {
            accept: reqwest::header::HeaderValue::from_static("text/plain"),
            credentials: Credentials::default(),
        }
    }

    /// A scrape loop environment sending to `remote_write`; the returned
    /// sender is the process shutdown signal.
    fn test_env(
        remote_write: RemoteWriteHandle,
        http: Arc<JobHttpConfig>,
    ) -> (LoopEnv, watch::Sender<bool>) {
        crate::auth::ensure_crypto_provider();
        let (shutdown_tx, shutdown) = watch::channel(false);
        let env = LoopEnv {
            job: Arc::from("test"),
            client: reqwest::Client::new().into(),
            http,
            body_pool: Arc::new(BodyBufferPool::default()),
            remote_write: watch::channel(remote_write).1,
            parking: Arc::new(ParkingLot::default()),
            shutdown,
        };
        (env, shutdown_tx)
    }

    #[tokio::test]
    async fn scrape_loop_cancels_inflight_scrape_on_target_removal() {
        // nextest runs each test in its own process, so no other test has
        // installed the rustls provider that `reqwest::Client::new()` needs.
        crate::auth::ensure_crypto_provider();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");

        let mut target = test_target();
        target.url = format!("http://{addr}/metrics");
        target.request_url = None;
        target.interval = Duration::from_millis(10);
        target.track_staleness = true;

        let http = Arc::new(JobHttpConfig {
            accept: reqwest::header::HeaderValue::from_static("text/plain"),
            credentials: Credentials::default(),
        });
        let (remote_write, _captured) = crate::remote_write::capture_handle();
        let (env, _shutdown_tx) = test_env(remote_write, http);
        let (_stop_tx, stop_rx) = watch::channel(false);
        let (removed_tx, removed_rx) = watch::channel(false);

        let handle = tokio::spawn(scrape_loop(Arc::new(target), env, stop_rx, removed_rx));

        // Wait until the scrape loop actually connects and hangs waiting for a
        // response body (keeping `_conn` alive so the server never closes it).
        let (_conn, _peer) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("scrape should connect promptly")
            .expect("accept");

        // Removing the target must abort the in-flight scrape immediately
        // instead of waiting for the 30s scrape_timeout.
        let _ = removed_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("scrape_loop should cancel in-flight fetch on removal")
            .expect("scrape_loop task panicked");
    }

    #[test]
    fn target_identity_distinguishes_params_from_labels() {
        let mut a = test_target();
        a.params = vec![("env".to_owned(), "prod".to_owned())];
        a.labels = label_vec(&[("instance", "127.0.0.1:9100"), ("job", "app")]);

        let mut b = test_target();
        b.params = Vec::new();
        b.labels = label_vec(&[
            ("env", "prod"),
            ("instance", "127.0.0.1:9100"),
            ("job", "app"),
        ]);

        assert_ne!(a.identity(), b.identity());

        // A changed `__scrape_interval__` / `__scrape_timeout__` is a new
        // target, as in Prometheus' target hash.
        let before = a.identity();
        let key = a.delivery_key();
        a.interval *= 2;
        let slower = a.identity();
        assert_ne!(slower, before);
        a.timeout /= 2;
        assert_ne!(a.identity(), slower);
        // ... but its samples stay on the same remote-write shard, behind
        // the old loop's.
        assert_eq!(a.delivery_key(), key);
        assert_ne!(a.delivery_key(), b.delivery_key());
    }

    #[test]
    fn merge_target_labels_resolves_exported_collisions_like_prometheus() {
        // Case 1: target has both `exported_job` and `job`; scraped has `job`.
        // Neither target label may be overwritten; scraped `job` becomes
        // `exported_exported_job`.
        let target = label_vec(&[("exported_job", "target_exp"), ("job", "target_job")]);
        let merged = merge_labels_for_test(
            &[(METRIC_NAME_LABEL, "m"), ("job", "scraped_job")],
            &target,
            false,
        );
        assert_eq!(get_label(&merged, "job"), "target_job");
        assert_eq!(get_label(&merged, "exported_job"), "target_exp");
        assert_eq!(get_label(&merged, "exported_exported_job"), "scraped_job");

        // Case 2: target has `job`; scraped has both `job` and `exported_job`.
        // Scraped `exported_job` is preserved and conflicting `job` becomes
        // `exported_exported_job`.
        let target = label_vec(&[("job", "target_job")]);
        let merged = merge_labels_for_test(
            &[
                (METRIC_NAME_LABEL, "m"),
                ("job", "scraped_job"),
                ("exported_job", "orig"),
            ],
            &target,
            false,
        );
        assert_eq!(get_label(&merged, "job"), "target_job");
        assert_eq!(get_label(&merged, "exported_job"), "orig");
        assert_eq!(get_label(&merged, "exported_exported_job"), "scraped_job");
    }

    #[test]
    fn targets_take_interval_and_timeout_from_relabeled_labels() {
        // The prometheus-community chart maps a pod annotation onto
        // `__scrape_interval__`; Prometheus then scrapes that pod at it.
        let config = crate::config::parse_yaml(
            r"
scrape_configs:
  - job_name: pods
    scrape_interval: 15s
    relabel_configs:
      - action: keep
        source_labels: [__scrape_interval__]
        regex: 15s
      - source_labels: [__meta_interval]
        regex: (.+)
        target_label: __scrape_interval__
      - source_labels: [__meta_timeout]
        regex: (.+)
        target_label: __scrape_timeout__
",
        )
        .expect("valid config");
        let job = &config.scrape_configs[0];
        let group = |labels: &[(&str, &str)]| TargetGroup {
            targets: vec!["10.0.0.1:8080".to_owned()],
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        };
        let groups = vec![
            group(&[]),
            group(&[("__meta_interval", "1m"), ("__meta_timeout", "30s")]),
            // Invalid: timeout above interval, unparsable, and zero.
            group(&[("__meta_interval", "5s")]),
            group(&[("__meta_interval", "soon")]),
            group(&[("__meta_timeout", "0s")]),
        ];
        let targets = build_targets(job, &config.global, &groups, &Arc::from([]), false);
        let got: Vec<(Duration, Duration)> =
            targets.iter().map(|t| (t.interval, t.timeout)).collect();
        assert_eq!(
            got,
            [
                (Duration::from_secs(15), Duration::from_secs(10)),
                (Duration::from_secs(60), Duration::from_secs(30)),
            ]
        );
        assert_eq!(targets[1].timeout_header, "30");
        assert!(
            targets
                .iter()
                .all(|t| t.labels.iter().all(|l| !l.name.starts_with("__"))),
            "the duration labels are internal"
        );

        // Discovery-provided values win over the job's, and `keep` on the
        // seeded value drops targets discovered with another interval.
        let discovered = vec![group(&[("__scrape_interval__", "30s")])];
        assert!(build_targets(job, &config.global, &discovered, &Arc::from([]), false).is_empty());
    }

    /// Serve one canned HTTP response and return the target URL.
    async fn serve_once(response: &'static str) -> String {
        use tokio::io::{
            AsyncReadExt,
            AsyncWriteExt,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf).await;
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.shutdown().await;
        });
        format!("http://{addr}/metrics")
    }

    /// Scrape a canned 200 text response once with `target`.
    async fn scrape_body_once(mut target: Target, body: &'static str) -> ScrapeOutcome {
        crate::auth::ensure_crypto_provider();
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_boxed_str(),
        );
        target.url = serve_once(response).await;
        target.request_url = None;
        let http = JobHttpConfig {
            accept: reqwest::header::HeaderValue::from_static("text/plain"),
            credentials: Credentials::default(),
        };
        let client: crate::auth::TlsClient = reqwest::Client::new().into();
        let pool = Arc::new(BodyBufferPool::default());
        scrape_once(
            &target,
            &client,
            &http,
            &pool,
            &mut ScrapeScratch::default(),
        )
        .await
    }

    #[tokio::test]
    async fn sample_limit_still_reports_samples_kept_by_relabeling() {
        let mut target = test_target();
        target.sample_limit = 1;
        let outcome = scrape_body_once(target, "a 1\nb 1\nc 1\n").await;
        assert!(outcome.error.is_some());
        assert!(outcome.series.is_empty());
        // up, duration, scraped, post_metric_relabeling: like Prometheus'
        // TestScrapeLoopAppendSampleLimit (total 3, added 3).
        assert_eq!(outcome.report.up, 0.0);
        assert_eq!(outcome.report.samples_scraped, 3.0);
        assert_eq!(outcome.report.samples_post_metric_relabeling, 3.0);
    }

    #[tokio::test]
    async fn fetch_accepts_only_200_and_enforces_the_exact_body_limit() {
        crate::auth::ensure_crypto_provider();
        let http = JobHttpConfig {
            accept: reqwest::header::HeaderValue::from_static("text/plain"),
            credentials: Credentials::default(),
        };
        let pool = Arc::new(BodyBufferPool::default());
        let client = reqwest::Client::new();
        let fetch_from = |response: &'static str, limit: u64| {
            let client = client.clone();
            let pool = Arc::clone(&pool);
            let http = &http;
            async move {
                let mut target = test_target();
                target.url = serve_once(response).await;
                target.request_url = None;
                target.body_size_limit = limit;
                fetch(&target, &client, http, &pool, 0).await
            }
        };

        // Prometheus fails anything but 200: an empty 204 is not a healthy
        // target with zero series.
        let err = fetch_from("HTTP/1.1 204 No Content\r\n\r\n", 0)
            .await
            .expect_err("204 must fail the scrape");
        assert!(err.to_string().contains("204"), "{err}");

        let ok = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nm 1\n";
        assert!(fetch_from(ok, 5).await.is_ok());
        // A body of exactly `body_size_limit` bytes already fails
        // (`n >= bodySizeLimit` upstream).
        assert!(fetch_from(ok, 4).await.is_err());
    }

    #[tokio::test]
    async fn fetch_asks_for_gzip_and_decodes_it() {
        use tokio::io::{
            AsyncReadExt,
            AsyncWriteExt,
        };
        let plain = "metric{a=\"b\"} 1\n".repeat(5_000);
        let zipped = crate::gunzip::gzip(plain.as_bytes()).expect("gzip");
        let http = JobHttpConfig {
            accept: reqwest::header::HeaderValue::from_static("text/plain"),
            credentials: Credentials::default(),
        };
        let pool = Arc::new(BodyBufferPool::default());
        let client = crate::auth::build_scrape_client(&crate::config::TlsConfig::default())
            .expect("scrape client");
        let limit = plain.len() as u64;
        // The limit counts decoded bytes, and a body cut short must fail.
        for (body_len, body_size_limit, ok) in [
            (zipped.len(), 0, true),
            (zipped.len(), limit + 1, true),
            (zipped.len(), limit, false),
            (zipped.len() - 1, 0, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let mut target = test_target();
            target.url = format!("http://{}/metrics", listener.local_addr().expect("addr"));
            target.request_url = None;
            target.body_size_limit = body_size_limit;
            let body = &zipped[..body_len];
            let server = async {
                let (mut conn, _) = listener.accept().await.expect("accept");
                let mut request = vec![0u8; 4096];
                let read = conn.read(&mut request).await.expect("request");
                let request = String::from_utf8_lossy(&request[..read]).to_lowercase();
                assert!(request.contains("accept-encoding: gzip\r\n"), "{request}");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: \
                     {body_len}\r\n\r\n"
                );
                let _ = conn.write_all(head.as_bytes()).await;
                let _ = conn.write_all(body).await;
            };
            let (result, ()) = tokio::join!(fetch(&target, &client, &http, &pool, 0), server);
            assert_eq!(
                result.is_ok(),
                ok,
                "{body_len} bytes, limit {body_size_limit}"
            );
            if let Ok(scraped) = result {
                assert!(&*scraped.bytes == plain.as_bytes());
            }
        }
    }

    #[test]
    fn samples_far_in_the_future_are_dropped() {
        let now = crate::telemetry::unix_timestamp_ms();
        let body = format!(
            "past 1 1\nsoon 2 {}\nfar 3 {}\nplain 4\n",
            now + MAX_AHEAD_MS / 2,
            now + 2 * MAX_AHEAD_MS
        );
        let mut batch = crate::parser::parse_batch(&body, now, true).expect("parse");
        drop_far_future_samples(&mut batch, &test_target());
        let values: Vec<f64> = batch
            .to_timeseries()
            .iter()
            .map(|series| series.sample.value)
            .collect();
        assert_eq!(values, [1.0, 2.0, 4.0]);
    }

    #[test]
    fn prom_duration_formats_like_prometheus() {
        for (ms, expected) in [
            (0, "0s"),
            (500, "500ms"),
            (15_000, "15s"),
            (90_000, "1m30s"),
            (3_600_000, "1h"),
            (86_400_000 * 14, "2w"),
            (86_400_000 * 90, "90d"),
            (86_400_000 * 365, "1y"),
            (86_400_000 + 1, "1d1ms"),
        ] {
            assert_eq!(
                crate::config::PromDuration::from_duration(Duration::from_millis(ms)).to_string(),
                expected
            );
        }
    }

    #[test]
    fn build_targets_drops_empty_label_names_and_validate_jobs_checks_files() {
        let job = ScrapeConfig {
            job_name: "app".to_owned(),
            ..Default::default()
        };
        let global = GlobalConfig::default();
        let mut labels = std::collections::BTreeMap::new();
        labels.insert(String::new(), "broken".to_owned());
        labels.insert("env".to_owned(), "prod".to_owned());
        let groups = vec![TargetGroup {
            targets: vec!["127.0.0.1:9100".to_owned()],
            labels,
        }];
        let targets = build_targets(&job, &global, &groups, &Arc::from([]), false);
        assert_eq!(targets.len(), 1);
        assert!(targets[0].labels.iter().all(|l| !l.name.is_empty()));
        assert!(targets[0].report_labels.iter().all(|l| !l.name.is_empty()));

        let mut bad_cfg = Config::default();
        bad_cfg.scrape_configs.push(ScrapeConfig {
            job_name: "bad-secret".to_owned(),
            bearer_token_file: Some(std::path::PathBuf::from("/nonexistent/secret-token")),
            ..Default::default()
        });
        assert!(prepare_jobs(&bad_cfg).is_err());
    }

    #[test]
    fn build_targets_preserves_empty_first_param_and_skips_invalid_legacy_target_labels() {
        let mut params = std::collections::HashMap::new();
        params.insert("debug".to_owned(), vec![String::new()]);
        params.insert(
            "collect[]".to_owned(),
            vec![String::new(), "cpu".to_owned(), "meminfo".to_owned()],
        );
        let job = ScrapeConfig {
            job_name: "params-job".to_owned(),
            params,
            ..Default::default()
        };
        let global = GlobalConfig::default();
        let groups = vec![TargetGroup {
            targets: vec!["127.0.0.1:9100".to_owned()],
            labels: std::collections::BTreeMap::new(),
        }];
        let targets = build_targets(&job, &global, &groups, &Arc::from([]), false);
        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets[0].params,
            vec![
                ("collect[]".to_owned(), String::new()),
                ("collect[]".to_owned(), "cpu".to_owned()),
                ("collect[]".to_owned(), "meminfo".to_owned()),
                ("debug".to_owned(), String::new()),
            ]
        );

        // Under legacy validation, targets carrying non-legacy labels (e.g.
        // from file_sd) must be skipped so invalid labels are not emitted on
        // synthetic report series (`up`, etc.).
        let legacy_job = ScrapeConfig {
            job_name: "legacy-job".to_owned(),
            metric_name_validation_scheme: Some(NameValidationScheme::Legacy),
            ..Default::default()
        };
        let mut bad_labels = std::collections::BTreeMap::new();
        bad_labels.insert("site.zone".to_owned(), "west".to_owned());
        let bad_groups = vec![TargetGroup {
            targets: vec!["127.0.0.1:9100".to_owned()],
            labels: bad_labels,
        }];
        let targets = build_targets(&legacy_job, &global, &bad_groups, &Arc::from([]), false);
        assert!(targets.is_empty());
    }

    #[test]
    fn staleness_histogram_to_float_transition_does_not_emit_colliding_stale_nan() {
        let mut target = test_target();
        target.protobuf.native_histograms = true;
        let mut tracker = SeriesTracker::default();

        // Scrape 1: protobuf native histogram `http_dur`.
        let body1 = protobuf_body(&["http_dur"]);
        let batch1 = simulate_body(&target, &body1, 1_000);
        assert!(
            tracker
                .advance(&target, &batch1, Some(body1), 1_000)
                .is_empty()
        );

        // Scrape 2: same sorted label set exposed as plain float series.
        // Must NOT emit a conflicting StaleNaN marker for `http_dur` at 2_000.
        let body2_text = "requests_total 2\nhttp_dur 42\n";
        let batch2 = simulate_scrape(&target, body2_text, 2_000);
        let markers = tracker
            .advance(&target, &batch2, Some(retained(body2_text)), 2_000)
            .to_timeseries();
        assert!(
            markers.is_empty(),
            "float/histogram transition for identical labels must not emit StaleNaN: {markers:?}"
        );
    }

    /// One scrape of `body` through the tracker as the scrape loop drives it
    /// (`None`: a failed scrape). Returns `(staleness markers, series added)`.
    fn scrape_series(
        tracker: &mut SeriesTracker,
        target: &Target,
        body: Option<&str>,
        start_ms: i64,
    ) -> (usize, usize) {
        let (markers, added) = match body {
            Some(body) => {
                let mut batch = simulate_scrape(target, body, start_ms);
                let fingerprint = tracker.drop_duplicate_series(&mut batch);
                let retained_body = target.track_staleness.then(|| retained(body));
                tracker.advance_scrape(
                    target,
                    &batch,
                    retained_body,
                    start_ms,
                    !body.is_empty(),
                    Some(fingerprint),
                )
            }
            None => {
                tracker.advance_scrape(target, &SeriesBatch::default(), None, start_ms, false, None)
            }
        };
        (markers.len(), added)
    }

    /// `scrape_series_added` counts series not in the target's scrape cache,
    /// like Prometheus, with staleness tracking on and off: failed and empty
    /// scrapes keep the cache, so recovery does not report churn.
    #[test]
    fn scrape_series_added_follows_the_scrape_cache() {
        for staleness in [false, true] {
            let mut target = test_target();
            target.track_staleness = staleness;
            let mut tracker = SeriesTracker::new(staleness);
            let stale = |count: usize| if staleness { count } else { 0 };
            let mut scrape = |body: Option<&str>, start_ms: i64| {
                scrape_series(&mut tracker, &target, body, start_ms)
            };

            // First scrape: everything is new.
            assert_eq!(
                scrape(Some("a 1\nb 2\nc 3\n"), 1_000),
                (0, 3),
                "{staleness}"
            );
            // Identical series set, new values (and order): nothing added.
            assert_eq!(
                scrape(Some("c 6\na 4\nb 5\n"), 2_000),
                (0, 0),
                "{staleness}"
            );
            // `d` appears, `c` vanishes.
            assert_eq!(
                scrape(Some("a 7\nb 8\nd 9\n"), 3_000),
                (stale(1), 1),
                "{staleness}"
            );
            // A failed scrape marks everything stale and adds nothing ...
            assert_eq!(scrape(None, 4_000), (stale(3), 0), "{staleness}");
            assert_eq!(scrape(None, 5_000), (0, 0), "{staleness}");
            // ... and keeps the cache: recovery with the same set adds 0.
            assert_eq!(
                scrape(Some("a 1\nb 2\nd 3\n"), 6_000),
                (0, 0),
                "{staleness}"
            );
            // After another failure only the genuinely new series counts.
            assert_eq!(scrape(None, 7_000), (stale(3), 0), "{staleness}");
            assert_eq!(
                scrape(Some("a 1\nb 2\nd 3\ne 4\n"), 8_000),
                (0, 1),
                "{staleness}"
            );
            // An empty body is like a failed scrape: no flush.
            assert_eq!(scrape(Some(""), 9_000), (stale(4), 0), "{staleness}");
            assert_eq!(
                scrape(Some("a 1\nb 2\nd 3\ne 4\n"), 10_000),
                (0, 0),
                "{staleness}"
            );
            // Duplicates count once.
            assert_eq!(
                scrape(Some("a 1\nb 2\nd 3\ne 4\nf 5\nf 5\n"), 11_000),
                (0, 1),
                "{staleness}"
            );

            assert_eq!(tracker.tracked_len(), stale(5));
            assert_eq!(tracker.retained().is_some(), staleness);
        }
    }

    /// Series identity is taken on the final labels: a label dropped by
    /// metric relabeling changing value is not a new series, and a series
    /// whose final labels change is.
    #[test]
    fn scrape_series_added_uses_final_labels_after_metric_relabeling() {
        for staleness in [false, true] {
            let mut target = test_target();
            target.track_staleness = staleness;
            target.metric_relabel_configs =
                serde_saphyr::from_str("- action: labeldrop\n  regex: tmp\n")
                    .expect("valid config");
            let mut tracker = SeriesTracker::new(staleness);
            let mut scrape = |body: &str, start_ms: i64| {
                scrape_series(&mut tracker, &target, Some(body), start_ms).1
            };

            assert_eq!(scrape("m{a=\"1\",tmp=\"x\"} 1\n", 1_000), 1, "{staleness}");
            assert_eq!(scrape("m{tmp=\"y\",a=\"1\"} 2\n", 2_000), 0, "{staleness}");
            assert_eq!(scrape("m{a=\"2\",tmp=\"y\"} 3\n", 3_000), 1, "{staleness}");
        }
    }

    /// A non-empty scrape whose series are all dropped by relabeling still
    /// flushes the cache, like Prometheus' `iterDone(len(body) > 0)`: a
    /// series seen before it counts as added again afterwards.
    #[test]
    fn scrape_series_added_flushes_when_relabeling_drops_everything() {
        let relabel: Vec<RelabelConfig> =
            serde_saphyr::from_str("- source_labels: [__name__]\n  regex: m\n  action: keep\n")
                .expect("valid config");
        let steps = run_staleness_sequence_for_test(
            &[("m 1\n", 1_000), ("n 1\n", 2_000), ("m 1\n", 3_000)],
            relabel.clone(),
        );
        let added: Vec<usize> = steps.iter().map(|step| step.2).collect();
        assert_eq!(added, [1, 0, 1]);
        // An empty body keeps the cache.
        let steps = run_staleness_sequence_for_test(
            &[("m 1\n", 1_000), ("", 2_000), ("m 1\n", 3_000)],
            relabel,
        );
        let added: Vec<usize> = steps.iter().map(|step| step.2).collect();
        assert_eq!(added, [1, 0, 0]);
    }

    #[test]
    fn append_report_series_skips_series_colliding_with_scraped_metrics() {
        let target = test_target();
        let mut scratch = ScrapeScratch::default();
        let mut batch = parse_body(
            &target,
            b"up 0\nhttp_requests_total 5\n",
            BodyFormat::Text,
            1_000,
            &mut scratch.interner,
            Vec::new(),
        )
        .expect("parses");
        finalize_batch(&mut batch, &target, &mut scratch).expect("finalizes");
        append_report_series(
            &mut batch,
            &target,
            1_000,
            ScrapeReport {
                up: 1.0,
                duration_seconds: 0.01,
                samples_scraped: 2.0,
                samples_post_metric_relabeling: 2.0,
                series_added: 2.0,
            },
            &mut scratch.interner,
            &mut scratch.line_labels,
        );
        let all = batch.to_timeseries();
        // 2 scraped + 4 non-colliding report series (`up` is not duplicated).
        assert_eq!(all.len(), 6);
        let up_samples: Vec<f64> = all
            .iter()
            .filter(|s| get_label(&s.labels, METRIC_NAME_LABEL) == "up")
            .map(|s| s.sample.value)
            .collect();
        assert_eq!(up_samples, [0.0]);
    }

    #[tokio::test]
    async fn parking_over_expiring_still_waits_for_markers_on_claim() {
        let lot = Arc::new(ParkingLot::default());
        let job: Arc<str> = Arc::from("job");
        let ticket1 = lot.ticket();
        lot.park(
            &job,
            7,
            ticket1,
            ParkedLoop::new(true),
            tokio::spawn(async {}).abort_handle(),
        );
        let (_state1, done1) = lot.expire(&job, 7, ticket1).expect("expiring");

        // Second loop parks over the expiring slot.
        lot.park_with_timer(&job, 7, ParkedLoop::new(true), |_| {
            tokio::spawn(async { tokio::time::sleep(Duration::from_secs(60)).await }).abort_handle()
        });

        let claim = tokio::spawn({
            let lot = Arc::clone(&lot);
            let job = Arc::clone(&job);
            async move { lot.claim(&job, 7).await.is_some() }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !claim.is_finished(),
            "successor must wait for previous expiring slot's markers"
        );
        lot.finish(&job, 7, ticket1, &done1);
        assert!(claim.await.expect("claim task"));
    }
}
