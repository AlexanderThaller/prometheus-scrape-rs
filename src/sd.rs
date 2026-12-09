//! Target discovery: `static_configs` and `file_sd_configs`.

use std::{
    collections::{
        BTreeMap,
        HashMap,
        HashSet,
    },
    path::PathBuf,
    sync::Arc,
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
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TargetGroup {
    #[serde(default, deserialize_with = "crate::config::null_as_default")]
    pub targets: Vec<String>,
    #[serde(default, deserialize_with = "crate::config::null_as_default")]
    pub labels: BTreeMap<String, String>,
}

/// Guard owning the background tasks spawned by [`watch`]; dropping it aborts
/// all discovery tasks so config reloads never leak pollers or K8s watches.
#[derive(Debug)]
pub struct DiscoveryGuard(Vec<JoinHandle<()>>);

impl Drop for DiscoveryGuard {
    fn drop(&mut self) {
        for task in &self.0 {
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
        return (rx, DiscoveryGuard(Vec::new()));
    }

    let job = config.job_name.clone();
    let slot_count = usize::from(has_files) + kubernetes_count;
    let (update_tx, mut update_rx) =
        tokio::sync::mpsc::channel::<(usize, Arc<[TargetGroup]>)>(slot_count.max(1) * 2);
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

    let single_dynamic_only = static_groups.is_empty() && slot_count == 1;
    let (tx, rx) = watch::channel(Arc::from(static_groups.clone()));
    tasks.push(tokio::spawn(async move {
        if single_dynamic_only {
            // Fast path for single-source discovery (every ServiceMonitor /
            // PodMonitor job): forward the shared `Arc<[TargetGroup]>` with
            // zero cloning.
            loop {
                let next = tokio::select! {
                    () = tx.closed() => return,
                    msg = update_rx.recv() => msg,
                };
                let Some((_, groups)) = next else { return };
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
        }
        let mut slots: Vec<Arc<[TargetGroup]>> = vec![Arc::from([]); slot_count];
        loop {
            let next = tokio::select! {
                () = tx.closed() => return,
                msg = update_rx.recv() => msg,
            };
            let Some((index, groups)) = next else { return };
            slots[index] = groups;
            let mut merged = static_groups.clone();
            for source in &slots {
                merged.extend(source.iter().cloned());
            }
            let merged: Arc<[TargetGroup]> = Arc::from(merged);
            tx.send_if_modified(|current| {
                if **current == *merged {
                    false
                } else {
                    debug!(job, groups = merged.len(), "discovered targets changed");
                    *current = merged;
                    true
                }
            });
        }
    }));
    (rx, DiscoveryGuard(tasks))
}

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
            .unwrap_or(std::time::Duration::from_mins(5))
            .max(std::time::Duration::from_millis(1));
        let mut ticker = tokio::time::interval(refresh);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut file_cache: HashMap<PathBuf, Vec<TargetGroup>> = HashMap::new();
        loop {
            ticker.tick().await;
            let groups: Arc<[TargetGroup]> =
                Arc::from(read_file_sd(&file_sd_configs, &job, &mut file_cache));
            if update.send((file_slot, groups)).await.is_err() {
                return;
            }
        }
    })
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
            let paths = match glob::glob(pattern) {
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
                let contents = match std::fs::read_to_string(&path) {
                    Ok(contents) => contents,
                    Err(err) => {
                        warn!(job, path = %path.display(), %err, "reading file_sd file");
                        if let Some(prev) = cache.get(&path) {
                            groups.extend(prev.iter().cloned());
                        }
                        continue;
                    }
                };
                match serde_saphyr::from_str::<Option<Vec<TargetGroup>>>(&contents) {
                    Ok(parsed) => {
                        let mut parsed = parsed.unwrap_or_default();
                        let filepath = path.display().to_string();
                        for group in &mut parsed {
                            group
                                .labels
                                .insert("__meta_filepath".to_owned(), filepath.clone());
                        }
                        cache.insert(path, parsed.clone());
                        groups.extend(parsed);
                    }
                    Err(err) => {
                        warn!(job, path = %path.display(), %err, "parsing file_sd file");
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
