//! Target discovery: `static_configs`, `file_sd_configs`, and
//! `kubernetes_sd_configs`.

use std::{
    collections::{
        BTreeMap,
        BTreeSet,
        HashMap,
        HashSet,
    },
    path::{
        Path,
        PathBuf,
    },
    sync::Arc,
    time::Duration,
};

use serde::Deserialize;
use tokio::{
    sync::watch,
    task::JoinHandle,
};
use tracing::{
    debug,
    warn,
};

use crate::config::ScrapeConfig;

/// A group of targets sharing a label set, as produced by discovery.
///
/// This is also the on-disk format of `file_sd` files (a list of groups,
/// JSON or YAML — JSON parses as YAML).
///
/// Unknown keys are rejected, as Prometheus does for `file_sd` files.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetGroup {
    #[serde(default, deserialize_with = "crate::config::null_as_default")]
    pub targets: Vec<String>,
    #[serde(default, deserialize_with = "crate::config::null_as_default")]
    pub labels: BTreeMap<String, String>,
}

/// Guard owning the background tasks spawned by [`watch()`]; dropping it aborts
/// all discovery tasks so config reloads never leak pollers or K8s watches.
#[derive(Debug)]
pub struct DiscoveryGuard {
    tasks: Vec<JoinHandle<()>>,
    synced: watch::Receiver<bool>,
}

impl DiscoveryGuard {
    /// Resolves once every discovery source has reported at least once (a
    /// Kubernetes source then holds its shared watch), or once discovery
    /// ended. Immediate for static-only discovery. Independent of the guard.
    pub fn synced_signal(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut synced = self.synced.clone();
        async move {
            let _ = synced.wait_for(|synced| *synced).await;
        }
    }
}

impl Drop for DiscoveryGuard {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Start discovery for one scrape config.
///
/// The receiver always holds the current full set of target groups as a shared
/// `Arc<[TargetGroup]>`: static groups first, then one slot per dynamic source
/// (`file_sd`, one per `kubernetes_sd_configs` entry). Each source pushes
/// complete snapshots to a merger task which publishes only on change.
#[must_use]
pub fn watch(config: &ScrapeConfig) -> (watch::Receiver<Arc<[TargetGroup]>>, DiscoveryGuard) {
    let static_groups: Vec<TargetGroup> = config
        .static_configs
        .iter()
        .map(|sc| TargetGroup {
            targets: sc.targets.clone(),
            labels: sc.labels.clone(),
        })
        .collect();

    let has_files = !config.file_sd_configs.is_empty();
    let kubernetes_count = config.kubernetes_sd_configs.len();
    if !has_files && kubernetes_count == 0 {
        let (_tx, rx) = watch::channel(Arc::from(static_groups));
        return (
            rx,
            DiscoveryGuard {
                tasks: Vec::new(),
                synced: watch::channel(true).1,
            },
        );
    }

    let job = config.job_name.clone();
    let slot_count = usize::from(has_files) + kubernetes_count;
    let (update_tx, update_rx) =
        tokio::sync::mpsc::channel::<(usize, Arc<[TargetGroup]>)>(slot_count * 2);
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    let mut slot = 0;

    if has_files {
        tasks.push(spawn_file_sd_poller(
            config.file_sd_configs.clone(),
            job.clone(),
            slot,
            update_tx.clone(),
        ));
        slot += 1;
    }
    for kubernetes_sd in &config.kubernetes_sd_configs {
        tasks.push(tokio::spawn(crate::sd_k8s::run(
            job.clone(),
            kubernetes_sd.clone(),
            slot,
            update_tx.clone(),
        )));
        slot += 1;
    }
    drop(update_tx);

    let (tx, rx) = watch::channel(Arc::from(static_groups.clone()));
    let (synced_tx, synced) = watch::channel(false);
    tasks.push(tokio::spawn(run_merger(
        job,
        static_groups,
        slot_count,
        update_rx,
        tx,
        synced_tx,
    )));
    (rx, DiscoveryGuard { tasks, synced })
}

fn publish_if_changed(
    tx: &watch::Sender<Arc<[TargetGroup]>>,
    job: &str,
    groups: Arc<[TargetGroup]>,
) {
    tx.send_if_modified(|current| {
        if Arc::ptr_eq(current, &groups) || **current == *groups {
            false
        } else {
            debug!(job, groups = groups.len(), "discovered targets changed");
            *current = groups;
            true
        }
    });
}

async fn run_merger(
    job: String,
    static_groups: Vec<TargetGroup>,
    slot_count: usize,
    mut update_rx: tokio::sync::mpsc::Receiver<(usize, Arc<[TargetGroup]>)>,
    tx: watch::Sender<Arc<[TargetGroup]>>,
    synced_tx: watch::Sender<bool>,
) {
    let single_dynamic_only = static_groups.is_empty() && slot_count == 1;
    let mut slots: Vec<Arc<[TargetGroup]>> = if single_dynamic_only {
        Vec::new()
    } else {
        vec![Arc::from([]); slot_count]
    };
    let mut reported = if single_dynamic_only {
        Vec::new()
    } else {
        vec![false; slot_count]
    };
    loop {
        let next = tokio::select! {
            () = tx.closed() => return,
            msg = update_rx.recv() => msg,
        };
        let Some((index, groups)) = next else { return };
        if single_dynamic_only {
            // Fast path for single-source discovery (every ServiceMonitor /
            // PodMonitor job): forward the shared `Arc<[TargetGroup]>` with
            // zero cloning.
            synced_tx.send_if_modified(|synced| !std::mem::replace(synced, true));
            publish_if_changed(&tx, &job, groups);
            continue;
        }
        slots[index] = groups;
        reported[index] = true;
        if reported.iter().all(|&seen| seen) {
            synced_tx.send_if_modified(|synced| !std::mem::replace(synced, true));
        }
        let mut merged = static_groups.clone();
        for source in &slots {
            merged.extend(source.iter().cloned());
        }
        publish_if_changed(&tx, &job, Arc::from(merged));
    }
}

/// How long to wait after a filesystem event before re-reading, so a burst of
/// events (write, chmod, rename of a temp file) triggers a single refresh.
const FILE_SD_DEBOUNCE: Duration = Duration::from_millis(200);

/// Runs `file_sd` discovery: refreshes on filesystem events in the watched
/// directories (debounced) and every `refresh_interval` as a fallback, like
/// Prometheus' file discovery. The directory watcher lives inside the task, so
/// aborting it via [`DiscoveryGuard`] also tears down the inotify watches.
fn spawn_file_sd_poller(
    file_sd_configs: Vec<crate::config::FileSdConfig>,
    job: String,
    file_slot: usize,
    update: tokio::sync::mpsc::Sender<(usize, Arc<[TargetGroup]>)>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let refresh = file_sd_configs
            .iter()
            .map(|c| c.refresh_interval.as_duration())
            .min()
            .unwrap_or(Duration::from_mins(5))
            .max(Duration::from_millis(1));
        let mut ticker = tokio::time::interval(refresh);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut dir_watcher = DirWatcher::new(&file_sd_configs, &job);
        let file_sd_configs = Arc::new(file_sd_configs);
        let mut file_cache: HashMap<PathBuf, Vec<TargetGroup>> = HashMap::new();
        // The first tick completes immediately: the initial read.
        ticker.tick().await;
        loop {
            let configs_for_read = Arc::clone(&file_sd_configs);
            let job_for_read = job.clone();
            let Ok((groups, returned_cache)) = tokio::task::spawn_blocking(move || {
                let groups = read_file_sd(&configs_for_read, &job_for_read, &mut file_cache);
                (Arc::<[TargetGroup]>::from(groups), file_cache)
            })
            .await
            else {
                return;
            };
            file_cache = returned_cache;
            if update.send((file_slot, groups)).await.is_err() {
                return;
            }
            tokio::select! {
                _ = ticker.tick() => {}
                () = dir_watcher.changed() => {
                    tokio::time::sleep(FILE_SD_DEBOUNCE).await;
                    dir_watcher.drain();
                    debug!(job, "file_sd directory changed, refreshing");
                }
            }
            // A watched directory may have been deleted (dropping its watch)
            // or replaced: register every directory again.
            dir_watcher.rewatch(&job);
        }
    })
}

#[derive(Debug)]
struct WatchedDir {
    path: PathBuf,
    failing: bool,
}

/// Watches the parent directory of every `file_sd` glob pattern.
///
/// Directories rather than files are watched so atomic rename-replace (and
/// Kubernetes `ConfigMap` symlink swaps) is seen, matching Prometheus, which
/// watches `filepath.Dir(pattern)`. Every failure is non-fatal: discovery falls
/// back to polling every `refresh_interval`.
struct DirWatcher {
    /// `None` if the watcher could not be created (polling only).
    watcher: Option<notify::RecommendedWatcher>,
    /// Woken (coalesced, capacity 1) on any non-access event.
    events: tokio::sync::mpsc::Receiver<()>,
    /// Every directory to watch, and whether watching it last failed (it is
    /// missing, say). All are registered again after every refresh.
    dirs: Vec<WatchedDir>,
}

impl DirWatcher {
    fn new(configs: &[crate::config::FileSdConfig], job: &str) -> Self {
        let (tx, events) = tokio::sync::mpsc::channel(1);
        let event_job = job.to_owned();
        let watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
            match event {
                // Our own reads of the files must not trigger refreshes.
                Ok(event) if event.kind.is_access() => return,
                Ok(_) => {}
                Err(err) => warn!(job = event_job, %err, "file_sd watcher error"),
            }
            // A full channel means a refresh is already pending.
            let _ = tx.try_send(());
        });
        let mut this = Self {
            watcher: None,
            events,
            dirs: watch_dirs(configs)
                .into_iter()
                .map(|path| WatchedDir {
                    path,
                    failing: false,
                })
                .collect(),
        };
        match watcher {
            Ok(watcher) => {
                this.watcher = Some(watcher);
                this.rewatch(job);
            }
            Err(err) => {
                warn!(job, %err, "creating file_sd watcher failed, using refresh_interval polling only");
            }
        }
        this
    }

    /// Registers every directory. Watching an already watched directory is
    /// one cheap syscall that keeps its watch, or replaces it if the path now
    /// names another directory; a directory that was deleted (and its watch
    /// with it) is watched again once it exists.
    fn rewatch(&mut self, job: &str) {
        let Some(watcher) = self.watcher.as_mut() else {
            return;
        };
        for dir in &mut self.dirs {
            match notify::Watcher::watch(watcher, &dir.path, notify::RecursiveMode::NonRecursive) {
                Ok(()) => {
                    if std::mem::take(&mut dir.failing) {
                        debug!(job, dir = %dir.path.display(), "watching file_sd directory");
                    }
                }
                Err(err) => {
                    if std::mem::replace(&mut dir.failing, true) {
                        debug!(job, dir = %dir.path.display(), %err, "watching file_sd directory still failing");
                    } else {
                        warn!(job, dir = %dir.path.display(), %err, "watching file_sd directory failed, relying on refresh_interval polling until it succeeds");
                    }
                }
            }
        }
    }

    /// Completes when a watched directory changed; never completes without a
    /// watcher. Cancel safe.
    async fn changed(&mut self) {
        if self.events.recv().await.is_none() {
            // The sender was dropped along with the watcher that failed to
            // start.
            std::future::pending::<()>().await;
        }
    }

    /// Discards events that arrived while debouncing; the refresh that follows
    /// covers them.
    fn drain(&mut self) {
        while self.events.try_recv().is_ok() {}
    }
}

impl std::fmt::Debug for DirWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirWatcher")
            .field("active", &self.watcher.is_some())
            .field("dirs", &self.dirs)
            .finish_non_exhaustive()
    }
}

/// Reverse `glob::Pattern::escape`'s literal metacharacter escapes (`[[]`,
/// `[]]`, `[*]`, `[?]`) applied to the config directory prefix by
/// [`crate::config::Config::resolve_paths`], so `notify::Watcher` watches the
/// real filesystem directory.
fn unescape_glob_literals(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(idx) = rest.find('[') {
        out.push_str(&rest[..idx]);
        rest = &rest[idx..];
        let bytes = rest.as_bytes();
        if bytes.len() >= 3 && matches!(bytes[1], b'[' | b']' | b'*' | b'?') && bytes[2] == b']' {
            out.push(char::from(bytes[1]));
            rest = &rest[3..];
        } else {
            out.push('[');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

/// The parent directory of each `file_sd` pattern, deduplicated (`.` for a
/// bare file name).
fn watch_dirs(configs: &[crate::config::FileSdConfig]) -> Vec<PathBuf> {
    let dirs: BTreeSet<PathBuf> = configs
        .iter()
        .flat_map(|config| &config.files)
        .map(|pattern| {
            let parent = Path::new(pattern)
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            PathBuf::from(unescape_glob_literals(&parent.to_string_lossy()))
        })
        .collect();
    dirs.into_iter().collect()
}

/// Read and parse all `file_sd` files, populating `__meta_filepath` on each
/// discovered group and retaining the last valid target groups per file on
/// transient read/parse errors (matching Prometheus so a non-atomic write does
/// not wipe targets and emit bogus staleness markers).
fn read_file_sd(
    configs: &[crate::config::FileSdConfig],
    job: &str,
    cache: &mut HashMap<PathBuf, Vec<TargetGroup>>,
) -> Vec<TargetGroup> {
    let mut groups = Vec::new();
    let mut seen_paths = HashSet::new();
    for config in configs {
        for pattern in &config.files {
            let paths = match glob::glob(&go_glob_pattern(pattern)) {
                Ok(paths) => paths,
                Err(err) => {
                    warn!(job, pattern, %err, "invalid file_sd glob pattern");
                    continue;
                }
            };
            for path in paths {
                let path = match path {
                    Ok(path) => path,
                    Err(err) => {
                        warn!(job, pattern, %err, "file_sd glob error");
                        continue;
                    }
                };
                if !seen_paths.insert(path.clone()) {
                    continue;
                }
                match load_file_sd_file(&path) {
                    Ok(parsed) => {
                        cache.insert(path, parsed.clone());
                        groups.extend(parsed);
                    }
                    Err(err) => {
                        warn!(job, path = %path.display(), err = %format!("{err:#}"), "loading file_sd file");
                        if let Some(prev) = cache.get(&path) {
                            groups.extend(prev.iter().cloned());
                        }
                    }
                }
            }
        }
    }
    cache.retain(|path, _| seen_paths.contains(path));
    groups
}

fn load_file_sd_file(path: &Path) -> anyhow::Result<Vec<TargetGroup>> {
    use anyhow::Context as _;

    let contents = std::fs::read_to_string(path).context("reading file_sd file")?;
    let mut parsed = parse_file_sd(&contents).context("parsing file_sd file")?;
    let filepath = path.display().to_string();
    for group in &mut parsed {
        group
            .labels
            .insert("__meta_filepath".to_owned(), filepath.clone());
    }
    Ok(parsed)
}

/// Adapt a `file_sd` pattern for the `glob` crate: Go's `filepath.Glob`
/// treats a run of `*` within a name like a single `*`, while `glob` rejects
/// a `**` that is not a whole path component. Config validation already
/// limits the `*`s to the file name.
fn go_glob_pattern(pattern: &str) -> std::borrow::Cow<'_, str> {
    if !pattern.contains("**") {
        return std::borrow::Cow::Borrowed(pattern);
    }
    let (dir, name) = pattern
        .rfind('/')
        .map_or(("", pattern), |slash| pattern.split_at(slash + 1));
    let mut collapsed = String::with_capacity(pattern.len());
    collapsed.push_str(dir);
    for ch in name.chars() {
        if !(ch == '*' && collapsed.ends_with('*') && collapsed.len() > dir.len()) {
            collapsed.push(ch);
        }
    }
    std::borrow::Cow::Owned(collapsed)
}

/// Parse a `file_sd` file (JSON parses as YAML). An empty file has no groups;
/// a `null` list item is an error, as in Prometheus.
fn parse_file_sd(contents: &str) -> anyhow::Result<Vec<TargetGroup>> {
    serde_saphyr::from_str::<Option<Vec<Option<TargetGroup>>>>(contents)?
        .unwrap_or_default()
        .into_iter()
        .map(|group| group.ok_or_else(|| anyhow::anyhow!("nil target group item found")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn discovery_is_synced_once_every_source_reported() {
        let dir = std::env::temp_dir().join(format!("prom-scrape-sd-sync-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join("targets.json");
        std::fs::write(&file, r#"[{"targets": ["a:9100"]}]"#).expect("write");

        let static_only: ScrapeConfig =
            serde_saphyr::from_str("job_name: s\nstatic_configs:\n  - targets: ['a:1']\n")
                .expect("valid config");
        let (_groups, guard) = watch(&static_only);
        tokio::time::timeout(Duration::from_millis(100), guard.synced_signal())
            .await
            .expect("static discovery is synced at once");

        let files: ScrapeConfig = serde_saphyr::from_str(&format!(
            "job_name: f\nfile_sd_configs:\n  - files: ['{}']\n",
            file.display()
        ))
        .expect("valid config");
        let (groups, guard) = watch(&files);
        tokio::time::timeout(Duration::from_secs(5), guard.synced_signal())
            .await
            .expect("file discovery syncs after its first read");
        assert_eq!(groups.borrow().len(), 1);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn adjacent_stars_in_file_sd_names_glob_like_go() {
        assert_eq!(
            go_glob_pattern("/etc/sd/targets**.json"),
            "/etc/sd/targets*.json"
        );
        assert_eq!(go_glob_pattern("a***b*.yml"), "a*b*.yml");
        assert_eq!(go_glob_pattern("/etc/sd/*.json"), "/etc/sd/*.json");
        assert!(glob::Pattern::new(&go_glob_pattern("/etc/sd/targets**.json")).is_ok());
    }

    #[test]
    fn file_sd_rejects_unknown_keys_and_null_items() {
        assert_eq!(parse_file_sd("").expect("empty"), Vec::new());
        assert_eq!(parse_file_sd("[]").expect("empty list"), Vec::new());
        let err = parse_file_sd(r#"[{"targets": ["a:9100"], "lables": {"env": "prod"}}]"#)
            .expect_err("a misspelt key must be rejected")
            .to_string();
        assert!(err.contains("lables"), "unexpected error: {err}");
        let err = parse_file_sd("- targets: ['a:9100']\n- null\n")
            .expect_err("a null item must be rejected")
            .to_string();
        assert!(err.contains("nil target group"), "unexpected error: {err}");
    }

    #[test]
    fn target_group_parses_json_and_yaml() -> anyhow::Result<()> {
        let json = r#"[{"targets": ["a:9100", "b:9100"], "labels": {"env": "prod"}}]"#;
        let yaml = "- targets: ['a:9100', 'b:9100']\n  labels:\n    env: prod\n";
        let from_json: Vec<TargetGroup> = serde_saphyr::from_str(json)?;
        let from_yaml: Vec<TargetGroup> = serde_saphyr::from_str(yaml)?;
        assert_eq!(from_json, from_yaml);
        assert_eq!(from_json[0].targets.len(), 2);
        assert_eq!(from_json[0].labels["env"], "prod");
        Ok(())
    }

    #[test]
    fn file_sd_handles_nulls_empty_yaml_meta_filepath_and_retains_cache_on_error()
    -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("prom-scrape-sd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("targets.yml");
        let empty_path = dir.join("empty.yml");

        // Null labels/targets and empty YAML file all parse cleanly.
        std::fs::write(
            &path,
            r#"[{"targets": ["127.0.0.1:9100"], "labels": null}, {"targets": null, "labels": {"a": "1"}}]"#,
        )?;
        std::fs::write(&empty_path, "# just a comment\n")?;

        let configs = vec![crate::config::FileSdConfig {
            files: vec![dir.join("*.yml").display().to_string()],
            refresh_interval: crate::config::PromDuration::from_secs(60),
        }];
        let mut cache = HashMap::new();
        let groups = read_file_sd(&configs, "test-job", &mut cache);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].targets, vec!["127.0.0.1:9100"]);
        assert_eq!(
            groups[0].labels.get("__meta_filepath").map(String::as_str),
            Some(path.to_string_lossy().as_ref())
        );

        // Transient malformed write must retain the previous valid targets.
        std::fs::write(&path, "[{broken yaml")?;
        let retained = read_file_sd(&configs, "test-job", &mut cache);
        assert_eq!(retained, groups);

        // Removing the file evicts it from the cache.
        std::fs::remove_file(&path)?;
        let after_delete = read_file_sd(&configs, "test-job", &mut cache);
        assert_eq!(after_delete, [] as [TargetGroup; 0]);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A fresh, empty directory per test run (process id plus a counter, so
    /// parallel tests and repeated runs never share state).
    fn unique_temp_dir(name: &str) -> anyhow::Result<PathBuf> {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("prom-scrape-sd-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn file_sd_job(pattern: &Path, refresh: crate::config::PromDuration) -> ScrapeConfig {
        ScrapeConfig {
            job_name: "file-sd-watch-test".to_owned(),
            file_sd_configs: vec![crate::config::FileSdConfig {
                files: vec![pattern.display().to_string()],
                refresh_interval: refresh,
            }],
            ..ScrapeConfig::default()
        }
    }

    /// Waits (generously) until the discovered targets are exactly `expected`.
    async fn wait_for_targets(
        rx: &mut watch::Receiver<Arc<[TargetGroup]>>,
        expected: &[&str],
    ) -> anyhow::Result<()> {
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            rx.wait_for(|groups| {
                groups
                    .iter()
                    .flat_map(|group| &group.targets)
                    .map(String::as_str)
                    .eq(expected.iter().copied())
            }),
        )
        .await
        .map(|found| found.map(drop));
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => anyhow::bail!("discovery stopped waiting for {expected:?}: {err}"),
            Err(_) => anyhow::bail!("timed out waiting for {expected:?}, have {:?}", rx.borrow()),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_sd_watcher_applies_changes_before_refresh_interval() -> anyhow::Result<()> {
        let dir = unique_temp_dir("watch")?;
        let path = dir.join("targets.json");
        std::fs::write(&path, r#"[{"targets": ["a:9100"]}]"#)?;

        // An hour-long refresh_interval: only the watcher can deliver the
        // updates below in time.
        let config = file_sd_job(
            &dir.join("*.json"),
            crate::config::PromDuration::from_secs(3600),
        );
        let (mut rx, guard) = watch(&config);
        wait_for_targets(&mut rx, &["a:9100"]).await?;

        // In-place write.
        std::fs::write(&path, r#"[{"targets": ["b:9100"]}]"#)?;
        wait_for_targets(&mut rx, &["b:9100"]).await?;

        // Atomic replace: write a temp file (not matching the glob), rename it
        // over the target file.
        let tmp = dir.join(".targets.json.tmp");
        std::fs::write(&tmp, r#"[{"targets": ["c:9100"]}]"#)?;
        std::fs::rename(&tmp, &path)?;
        wait_for_targets(&mut rx, &["c:9100"]).await?;

        // A transient parse error keeps the last good targets. Files are
        // read in sorted order, so a refresh that sees `a-extra.json`
        // (written after the broken file) also read the broken file.
        std::fs::write(&path, "[{broken")?;
        std::fs::write(dir.join("a-extra.json"), r#"[{"targets": ["e:9100"]}]"#)?;
        wait_for_targets(&mut rx, &["e:9100", "c:9100"]).await?;
        // The fix that follows is picked up.
        std::fs::write(&path, r#"[{"targets": ["d:9100"]}]"#)?;
        wait_for_targets(&mut rx, &["e:9100", "d:9100"]).await?;

        // Dropping the guard stops discovery (and with it the watcher).
        drop(guard);
        let closed = tokio::time::timeout(Duration::from_secs(10), async {
            while rx.changed().await.is_ok() {}
        })
        .await;
        assert!(closed.is_ok(), "discovery still running after guard drop");

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    async fn watcher_changed(watcher: &mut DirWatcher) -> anyhow::Result<()> {
        tokio::time::timeout(Duration::from_secs(10), watcher.changed())
            .await
            .map_err(|_| anyhow::anyhow!("no file_sd event"))
    }

    /// Deleting a watched directory drops its watch; once the directory is
    /// back, the next refresh watches it again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_sd_watch_survives_directory_recreation() -> anyhow::Result<()> {
        let parent = unique_temp_dir("recreate")?;
        let dir = parent.join("targets");
        std::fs::create_dir_all(&dir)?;
        let config = file_sd_job(
            &dir.join("*.json"),
            crate::config::PromDuration::from_secs(3600),
        );
        let mut watcher = DirWatcher::new(&config.file_sd_configs, "test");

        std::fs::remove_dir(&dir)?;
        watcher_changed(&mut watcher).await?;
        tokio::time::sleep(FILE_SD_DEBOUNCE).await;
        watcher.drain();
        // Still missing: the watch fails and is retried later.
        watcher.rewatch("test");
        assert!(watcher.dirs[0].failing);

        std::fs::create_dir_all(&dir)?;
        watcher.rewatch("test");
        assert!(!watcher.dirs[0].failing);
        std::fs::write(dir.join("targets.json"), r#"[{"targets": ["a:9100"]}]"#)?;
        watcher_changed(&mut watcher).await?;

        let _ = std::fs::remove_dir_all(&parent);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_sd_missing_directory_falls_back_to_polling() -> anyhow::Result<()> {
        let parent = unique_temp_dir("missing")?;
        let present = parent.join("present");
        let missing = parent.join("not-yet");
        std::fs::create_dir_all(&present)?;
        std::fs::write(present.join("targets.json"), r#"[{"targets": ["a:9100"]}]"#)?;
        // `missing` does not exist, so watching it fails; discovery must keep
        // working, picking it up through refresh_interval polling.
        let mut config = file_sd_job(
            &present.join("*.json"),
            crate::config::PromDuration::from_secs(1),
        );
        config.file_sd_configs[0]
            .files
            .push(missing.join("*.json").display().to_string());
        let (mut rx, _guard) = watch(&config);
        // Seeing the present file proves the initial read (and the failed
        // watch) happened before the directory is created.
        wait_for_targets(&mut rx, &["a:9100"]).await?;

        // Neither directory event is watched: only the periodic refresh can
        // find this file.
        std::fs::create_dir_all(&missing)?;
        std::fs::write(missing.join("targets.json"), r#"[{"targets": ["b:9100"]}]"#)?;
        wait_for_targets(&mut rx, &["a:9100", "b:9100"]).await?;

        let _ = std::fs::remove_dir_all(&parent);
        Ok(())
    }

    #[test]
    fn watch_dirs_are_pattern_parents_deduplicated() {
        let configs = vec![
            crate::config::FileSdConfig {
                files: vec![
                    "/etc/sd/*.json".to_owned(),
                    "/etc/sd/static.yml".to_owned(),
                    "targets.json".to_owned(),
                ],
                ..crate::config::FileSdConfig::default()
            },
            crate::config::FileSdConfig {
                files: vec!["/srv/sd/*.yaml".to_owned()],
                ..crate::config::FileSdConfig::default()
            },
        ];
        assert_eq!(
            watch_dirs(&configs),
            [
                PathBuf::from("/etc/sd"),
                PathBuf::from("/srv/sd"),
                PathBuf::from("."),
            ]
        );
    }

    #[test]
    fn watch_dirs_unescapes_resolved_config_dir_metacharacters() {
        let configs = vec![crate::config::FileSdConfig {
            files: vec!["/tmp/agent[[]prod[]]/targets/*.json".to_owned()],
            ..crate::config::FileSdConfig::default()
        }];
        assert_eq!(
            watch_dirs(&configs),
            [PathBuf::from("/tmp/agent[prod]/targets")]
        );
    }
}
