use std::{
    path::PathBuf,
    sync::Arc,
};

use anyhow::Context as _;
use clap::Parser as _;
use tokio::{
    signal::unix::{
        SignalKind,
        signal,
    },
    sync::mpsc,
};
use tracing::{
    error,
    info,
    warn,
};

use prometheus_scrape_rs::{
    config,
    model::Label,
    remote_write::{
        self,
        RemoteWriteHandle,
    },
    scrape,
    telemetry::{
        METRICS,
        unix_timestamp_ms,
    },
    web::{
        self,
        LifecycleCommand,
        LifecycleRequest,
        WebState,
    },
};

/// mimalloc outperforms the system allocator for this allocation pattern
/// (many short-lived label/sample strings) and, unlike musl's malloc, stays
/// fast in fully static musl builds.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// A lightweight Prometheus agent: scrape targets, forward via `remote_write`.
#[derive(Debug, clap::Parser)]
#[command(version, about)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent CLI switches, not a state machine"
)]
struct Args {
    /// Path to the Prometheus configuration file.
    #[arg(long = "config.file", default_value = "prometheus.yml")]
    config_file: PathBuf,

    /// Log filter, e.g. "info" or "`prometheus_scrape_rs=debug`".
    #[arg(long = "log.level", default_value = "info")]
    log_level: String,

    /// Address for the probe/lifecycle HTTP endpoint (no web UI is served).
    #[arg(long = "web.listen-address", default_value = "0.0.0.0:9090")]
    web_listen_address: String,

    /// Enable the /-/reload and /-/quit lifecycle endpoints.
    #[arg(long = "web.enable-lifecycle")]
    web_enable_lifecycle: bool,

    /// Emit staleness markers for series that stop being exposed.
    ///
    /// Off by default: tracking costs one retained (compressed) scrape body
    /// plus one hash per active series per target, and the markers mostly
    /// duplicate what the backend already infers from missing samples.
    #[arg(long = "staleness.enable-tracking")]
    staleness_enable_tracking: bool,

    // Prometheus server flags accepted for drop-in compatibility (e.g. when
    // deployed via prometheus-operator) but without function here. Hidden
    // from --help.
    /// Accepted for Prometheus compatibility; this binary is always an agent.
    #[arg(long = "agent", hide = true)]
    agent: bool,

    /// Accepted for Prometheus compatibility; there is no local storage/WAL.
    #[arg(long = "storage.agent.path", hide = true)]
    storage_agent_path: Option<PathBuf>,

    /// Accepted for Prometheus compatibility; TLS/auth for the web endpoint
    /// is not supported, probes are served over plain HTTP.
    #[arg(long = "web.config.file", hide = true)]
    web_config_file: Option<PathBuf>,

    /// Accepted for Prometheus compatibility; only "/" is supported.
    #[arg(long = "web.route-prefix", hide = true, default_value = "/")]
    web_route_prefix: String,

    /// Run the PGO training workload and exit (container build only).
    #[arg(long = "pgo-training", hide = true)]
    pgo_training: bool,

    /// Directory of *.prom exposition bodies for PGO training.
    #[arg(long = "pgo-corpus", hide = true)]
    pgo_corpus: Option<PathBuf>,
}

impl Args {
    fn warn_ignored(&self) {
        if self.agent {
            info!("--agent: this binary is always an agent; flag accepted for compatibility");
        }
        if let Some(path) = &self.storage_agent_path {
            info!(
                path = %path.display(),
                "--storage.agent.path is ignored: no local storage/WAL"
            );
        }
        if let Some(path) = &self.web_config_file {
            warn!(
                path = %path.display(),
                "--web.config.file is ignored: probe endpoint is plain HTTP without auth"
            );
        }
        if self.web_route_prefix != "/" {
            warn!(
                prefix = self.web_route_prefix,
                "--web.route-prefix is ignored: endpoints are served under /"
            );
        }
    }
}

fn main() -> anyhow::Result<()> {
    prometheus_scrape_rs::auth::ensure_crypto_provider();
    let args = Args::parse();
    if args.pgo_training {
        return prometheus_scrape_rs::pgo::run_training_workload(args.pgo_corpus.as_deref());
    }
    METRICS.mark_started();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
                .parse_lossy(&args.log_level),
        )
        .init();
    args.warn_ignored();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?
        .block_on(run(&args))
}

struct PreparedPipeline {
    config: Arc<config::Config>,
    endpoints: remote_write::PreparedEndpoints,
    jobs: scrape::PreparedJobs,
}

fn load_config(path: &std::path::Path) -> anyhow::Result<PreparedPipeline> {
    let config =
        config::load(path).with_context(|| format!("loading config {}", path.display()))?;
    if config.remote_write.is_empty() {
        anyhow::bail!("no remote_write endpoints configured; scraped data would be discarded");
    }
    // Build and validate all TLS/CA/credential clients up front so reload
    // startup after draining cannot fail on filesystem TOCTOU.
    let endpoints =
        remote_write::prepare(&config.remote_write).context("validating remote-write endpoints")?;
    let jobs = scrape::prepare_jobs(&config).context("validating scrape jobs")?;
    info!(
        config = %path.display(),
        jobs = config.scrape_configs.len(),
        remote_writes = config.remote_write.len(),
        "configuration loaded"
    );
    Ok(PreparedPipeline {
        config: Arc::new(config),
        endpoints,
        jobs,
    })
}

async fn load_config_async(path: PathBuf) -> anyhow::Result<PreparedPipeline> {
    tokio::task::spawn_blocking(move || load_config(&path))
        .await
        .context("config loader task failed")?
}

enum StopReason {
    Shutdown,
    Reload(Box<PreparedPipeline>),
}

async fn run(args: &Args) -> anyhow::Result<()> {
    let state = Arc::new(WebState::default());
    let (lifecycle_tx, mut lifecycle_rx) = if args.web_enable_lifecycle {
        let (tx, rx) = mpsc::channel::<LifecycleRequest>(4);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let (_addr, web_task) =
        web::serve(&args.web_listen_address, Arc::clone(&state), lifecycle_tx).await?;

    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut sighup = signal(SignalKind::hangup()).context("installing SIGHUP handler")?;

    let pipeline = load_config(&args.config_file)?;
    let mut config = pipeline.config;
    // Both managers live across reloads: unchanged remote_write endpoints
    // keep their queues, unchanged scrape jobs keep running, and changed
    // jobs' targets keep their series state.
    let mut remote_writes = remote_write::RemoteWriteManager::default();
    let (remote_tx, remote_rx) =
        tokio::sync::watch::channel(remote_writes.apply(pipeline.endpoints));
    let mut scrapes = scrape::ScrapeManager::new(remote_rx, args.staleness_enable_tracking);
    scrapes.apply(pipeline.jobs, || {}).await;
    loop {
        let (monitor_stop_tx, monitor_stop_rx) = tokio::sync::watch::channel(false);
        let self_monitor = tokio::spawn(self_monitor_loop(
            Arc::clone(&config),
            remote_tx.borrow().clone(),
            monitor_stop_rx,
        ));
        state.set_ready(true);

        let reason = wait_for_stop(
            args,
            &mut lifecycle_rx,
            &mut sigint,
            &mut sigterm,
            &mut sighup,
        )
        .await;
        let _ = monitor_stop_tx.send(true);
        let _ = self_monitor.await;

        let next_pipeline = match reason {
            StopReason::Reload(next_pipeline) => {
                // If SIGINT, SIGTERM, or `POST /-/quit` arrived meanwhile,
                // exit now instead of applying a pipeline only to tear it
                // right back down.
                if drain_shutdown_pending(&mut sigint, &mut sigterm, lifecycle_rx.as_mut()).await {
                    None
                } else {
                    Some(next_pipeline)
                }
            }
            StopReason::Shutdown => None,
        };
        let Some(next_pipeline) = next_pipeline else {
            state.set_ready(false);
            scrapes.shutdown().await;
            // The scrape loops are gone; replacing the handle drops the last
            // queue senders, so the remote-write senders flush and exit.
            remote_tx.send_replace(remote_write::RemoteWriteHandle::default());
            shutdown_remote_writes(remote_writes).await;
            // Stop accepting new connections and let any in-flight
            // `POST /-/quit` response finish flushing before runtime exit.
            web_task.abort();
            state.wait_idle(std::time::Duration::from_secs(1)).await;
            break;
        };
        info!("applying reloaded configuration");
        let next_pipeline = *next_pipeline;
        // Changed and removed jobs stop first, then the handle is swapped:
        // dropping the previous one lets removed or changed endpoints drain
        // while their successors wait for them.
        let endpoints = next_pipeline.endpoints;
        scrapes
            .apply(next_pipeline.jobs, || {
                remote_tx.send_replace(remote_writes.apply(endpoints));
            })
            .await;
        config = next_pipeline.config;
    }
    info!("shutdown complete");
    Ok(())
}

/// Flush and stop every remote-write sender.
async fn shutdown_remote_writes(remote_writes: remote_write::RemoteWriteManager) {
    let dropped = remote_writes.shutdown().await;
    if dropped > 0 {
        info!(
            dropped,
            "series dropped due to full or stalled remote-write queues"
        );
    }
}

/// Non-blockingly check whether a shutdown signal or queued `POST /-/quit`
/// arrived while stopping self-monitoring before applying a reload.
async fn drain_shutdown_pending(
    sigint: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    lifecycle_rx: Option<&mut mpsc::Receiver<LifecycleRequest>>,
) -> bool {
    let signal_pending = tokio::select! {
        biased;
        _ = sigint.recv() => {
            info!("SIGINT received during reload; shutting down");
            true
        }
        _ = sigterm.recv() => {
            info!("SIGTERM received during reload; shutting down");
            true
        }
        () = std::future::ready(()) => false,
    };
    if signal_pending {
        return true;
    }
    if let Some(lifecycle_rx) = lifecycle_rx {
        while let Ok(request) = lifecycle_rx.try_recv() {
            if matches!(request.command, LifecycleCommand::Quit) {
                // Honor termination even if the HTTP caller timed out waiting
                // while the reload was being prepared.
                info!("termination requested via /-/quit during reload");
                let _ = request.respond.send(Ok(()));
                return true;
            }
            if request.respond.is_closed() {
                continue;
            }
            let _ = request
                .respond
                .send(Err("reload already in progress".to_owned()));
        }
    }
    false
}

/// Push the agent's own metrics through the remote-write pipeline every
/// scrape interval, labeled job="prometheus-scrape-rs" plus external
/// labels — self-monitoring works without any discovery finding this pod.
/// The same registry is also served on GET /metrics for normal scraping.
async fn self_monitor_loop(
    config: Arc<config::Config>,
    remote_write: RemoteWriteHandle,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let hostname = std::env::var("HOSTNAME")
        .ok()
        .filter(|host| !host.is_empty())
        .unwrap_or_else(|| "localhost".to_owned());
    let mut labels = vec![
        Label::new("job", "prometheus-scrape-rs"),
        Label::new("instance", hostname),
    ];
    for (name, value) in &config.global.external_labels {
        if !labels.iter().any(|label| label.name == name) {
            labels.push(Label::new(name.clone(), value.clone()));
        }
    }
    let mut ticker = tokio::time::interval(config.global.scrape_interval.as_duration());
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        remote_write.send(METRICS.series(&labels, unix_timestamp_ms()));
    }
}

async fn recv_lifecycle(
    lifecycle_rx: &mut Option<mpsc::Receiver<LifecycleRequest>>,
) -> Option<LifecycleRequest> {
    match lifecycle_rx.as_mut() {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Wait for a signal or lifecycle request; on reload, the new configuration
/// is validated first — a broken config keeps the current one running,
/// matching Prometheus.
async fn wait_for_stop(
    args: &Args,
    lifecycle_rx: &mut Option<mpsc::Receiver<LifecycleRequest>>,
    sigint: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    sighup: &mut tokio::signal::unix::Signal,
) -> StopReason {
    loop {
        tokio::select! {
            _ = sigint.recv() => {
                info!("SIGINT received; stopping scrapes and flushing");
                return StopReason::Shutdown;
            }
            _ = sigterm.recv() => {
                info!("SIGTERM received; stopping scrapes and flushing");
                return StopReason::Shutdown;
            }
            _ = sighup.recv() => {
                info!("SIGHUP received; reloading configuration");
                match load_config_async(args.config_file.clone()).await {
                    Ok(new_pipeline) => {
                        return StopReason::Reload(Box::new(new_pipeline));
                    }
                    Err(err) => error!(%err, "config reload failed; keeping current configuration"),
                }
            }
            request = recv_lifecycle(lifecycle_rx) => {
                let Some(request) = request else {
                    *lifecycle_rx = None;
                    continue;
                };
                match request.command {
                    LifecycleCommand::Quit => {
                        // Honor termination even if the HTTP caller timed out
                        // waiting while a previous reload was in flight.
                        info!("termination requested via /-/quit");
                        let _ = request.respond.send(Ok(()));
                        return StopReason::Shutdown;
                    }
                    LifecycleCommand::Reload => {
                        if request.respond.is_closed() {
                            continue;
                        }
                        match load_config_async(args.config_file.clone()).await {
                            Ok(new_pipeline) => {
                                info!("configuration reloaded via /-/reload");
                                let _ = request.respond.send(Ok(()));
                                return StopReason::Reload(Box::new(new_pipeline));
                            }
                            Err(err) => {
                                error!(%err, "config reload failed; keeping current configuration");
                                let _ = request.respond.send(Err(format!("{err:#}")));
                            }
                        }
                    }
                }
            }
        }
    }
}
