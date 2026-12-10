//! Kubernetes service discovery (`kubernetes_sd_configs`).
//!
//! Watches the API server with kube-rs reflectors and rebuilds target
//! groups (debounced) whenever a watched object changes. Supported roles:
//! `pod` and `endpointslice` — the two prometheus-operator generates for
//! podMonitors and serviceMonitors.
//!
//! Client configuration comes from the environment (in-cluster service
//! account or `KUBECONFIG`); one client is shared by all discoverers.

pub mod targets;

use std::{
    collections::HashMap,
    fmt::Debug,
    hash::BuildHasherDefault,
    sync::{
        Arc,
        LazyLock,
        Mutex,
        Weak,
    },
    time::Duration,
};

use futures::StreamExt as _;
use k8s_openapi::api::{
    core::v1::{
        Container,
        ContainerStatus,
        Node,
        Pod,
        PodCondition,
        PodSpec,
        PodStatus,
        Service,
        ServiceSpec,
    },
    discovery::v1::EndpointSlice,
};
use kube::{
    api::Api,
    runtime::{
        WatchStreamExt as _,
        reflector::{
            self,
            Store,
        },
        watcher,
    },
};
use serde::de::DeserializeOwned;
use tokio::{
    sync::{
        mpsc,
        watch,
    },
    task::JoinHandle,
};
use tracing::{
    debug,
    info,
    warn,
};

use crate::{
    config::{
        KubernetesRole,
        KubernetesSdConfig,
    },
    hash::FxHasher,
    sd::TargetGroup,
};

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

/// Quiet period after a watch event before target groups are rebuilt, so
/// bursts (initial sync, rollouts) collapse into one update.
const DEBOUNCE: Duration = Duration::from_millis(500);

const SERVICE_ACCOUNT_NAMESPACE_FILE: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/namespace";

static CLIENT: tokio::sync::OnceCell<kube::Client> = tokio::sync::OnceCell::const_new();

/// A single running Kubernetes reflector shared by all `kubernetes_sd_configs`
/// watching the same `(Kind, Namespace)`.
///
/// When the last subscribing job stops and drops its `Arc`, `Drop` aborts the
/// background watch task automatically so reloads and shutdowns never leak
/// watches.
struct SharedReflector<K: kube::Resource + 'static>
where
    K::DynamicType: Eq + std::hash::Hash,
{
    store: Store<K>,
    revision: watch::Receiver<u64>,
    task: JoinHandle<()>,
}

impl<K: kube::Resource + 'static> Drop for SharedReflector<K>
where
    K::DynamicType: Eq + std::hash::Hash,
{
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Weak-referenced registry of active reflectors for one Kubernetes resource
/// kind, keyed by namespace (`None` = cluster-wide / all namespaces).
struct ReflectorCache<K: kube::Resource + 'static>
where
    K::DynamicType: Eq + std::hash::Hash,
{
    entries: Mutex<HashMap<Option<String>, Weak<SharedReflector<K>>>>,
}

impl<K: kube::Resource + 'static> Default for ReflectorCache<K>
where
    K::DynamicType: Eq + std::hash::Hash,
{
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<K: kube::Resource + 'static> ReflectorCache<K>
where
    K::DynamicType: Eq + std::hash::Hash,
{
    fn get_or_spawn(
        &self,
        namespace: Option<&str>,
        spawn_fn: impl FnOnce() -> SharedReflector<K>,
    ) -> Arc<SharedReflector<K>> {
        let key = namespace.map(str::to_owned);
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        guard.retain(|_, weak| weak.strong_count() > 0);
        let shared = Arc::new(spawn_fn());
        guard.insert(key, Arc::downgrade(&shared));
        shared
    }
}

#[derive(Default)]
struct ReflectorRegistry {
    pods: ReflectorCache<Pod>,
    slices: ReflectorCache<EndpointSlice>,
    services: ReflectorCache<Service>,
    nodes: ReflectorCache<Node>,
}

static REFLECTORS: LazyLock<ReflectorRegistry> = LazyLock::new(ReflectorRegistry::default);

/// Key identifying an identical Kubernetes target-group snapshot producer.
///
/// Multiple scrape jobs sharing `(role, namespaces, attach_node)` — e.g. 50
/// prometheus-operator `ServiceMonitor` jobs all watching cluster-wide
/// `EndpointSlice`s — share a single debounced `build()` producer and receive
/// the same `Arc<[TargetGroup]>` snapshot with O(1) cloning.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DiscoveryKey {
    role: KubernetesRole,
    namespaces: Vec<Option<String>>,
    attach_node: bool,
}

struct SharedDiscovery {
    groups: watch::Receiver<Option<Arc<[TargetGroup]>>>,
    task: JoinHandle<()>,
}

impl Drop for SharedDiscovery {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct DiscoveryCache {
    entries: Mutex<HashMap<DiscoveryKey, Weak<SharedDiscovery>>>,
}

impl DiscoveryCache {
    fn get_or_spawn(
        &self,
        key: DiscoveryKey,
        spawn_fn: impl FnOnce(&DiscoveryKey) -> SharedDiscovery,
    ) -> Arc<SharedDiscovery> {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        guard.retain(|_, weak| weak.strong_count() > 0);
        let shared = Arc::new(spawn_fn(&key));
        guard.insert(key, Arc::downgrade(&shared));
        shared
    }
}

static DISCOVERIES: LazyLock<DiscoveryCache> = LazyLock::new(DiscoveryCache::default);

fn spawn_discovery(client: kube::Client, key: &DiscoveryKey) -> SharedDiscovery {
    let role = key.role;
    let namespaces = key.namespaces.clone();
    let attach_node = key.attach_node;

    let mut pod_reflectors: Vec<Arc<SharedReflector<Pod>>> = Vec::with_capacity(namespaces.len());
    let mut slice_reflectors: Vec<Arc<SharedReflector<EndpointSlice>>> = Vec::new();
    let mut service_reflectors: Vec<Arc<SharedReflector<Service>>> = Vec::new();
    let mut revisions: Vec<watch::Receiver<u64>> = Vec::new();

    for namespace in &namespaces {
        let ns = namespace.as_deref();
        let pod_ref = REFLECTORS
            .pods
            .get_or_spawn(ns, || watch_resource(scoped_api::<Pod>(&client, ns)));
        revisions.push(pod_ref.revision.clone());
        pod_reflectors.push(pod_ref);

        if role == KubernetesRole::Endpointslice {
            let slice_ref = REFLECTORS.slices.get_or_spawn(ns, || {
                watch_resource(scoped_api::<EndpointSlice>(&client, ns))
            });
            revisions.push(slice_ref.revision.clone());
            slice_reflectors.push(slice_ref);

            let svc_ref = REFLECTORS
                .services
                .get_or_spawn(ns, || watch_resource(scoped_api::<Service>(&client, ns)));
            revisions.push(svc_ref.revision.clone());
            service_reflectors.push(svc_ref);
        }
    }
    let node_reflector: Option<Arc<SharedReflector<Node>>> = if attach_node {
        let node_ref = REFLECTORS
            .nodes
            .get_or_spawn(None, || watch_resource(Api::<Node>::all(client)));
        revisions.push(node_ref.revision.clone());
        Some(node_ref)
    } else {
        None
    };

    let (tx, groups) = watch::channel(None);
    let task = tokio::spawn(async move {
        let ready = wait_initial_sync(
            &pod_reflectors,
            &slice_reflectors,
            &service_reflectors,
            node_reflector.as_ref(),
        )
        .await;
        if ready {
            info!(
                ?role,
                namespaces = namespaces.len(),
                attach_node,
                "kubernetes_sd synced"
            );
        } else {
            warn!(
                ?role,
                namespaces = namespaces.len(),
                attach_node,
                "kubernetes_sd initial sync timed out; proceeding with synced stores"
            );
        }

        let pod_stores: Vec<Store<Pod>> = pod_reflectors.iter().map(|r| r.store.clone()).collect();
        let slice_stores: Vec<Store<EndpointSlice>> =
            slice_reflectors.iter().map(|r| r.store.clone()).collect();
        let service_stores: Vec<Store<Service>> =
            service_reflectors.iter().map(|r| r.store.clone()).collect();
        let node_store: Option<Store<Node>> = node_reflector.as_ref().map(|r| r.store.clone());

        loop {
            // Snapshot every revision before building so updates arriving
            // during `build` are not missed.
            for rx in &mut revisions {
                let _ = rx.borrow_and_update();
            }
            let built: Arc<[TargetGroup]> = Arc::from(build(
                role,
                &pod_stores,
                &slice_stores,
                &service_stores,
                node_store.as_ref(),
            ));
            debug!(?role, groups = built.len(), "kubernetes_sd targets rebuilt");
            tx.send_if_modified(|current| {
                if current.as_deref() == Some(built.as_ref()) {
                    false
                } else {
                    *current = Some(built);
                    true
                }
            });

            // Wait for any subscribed reflector to advance, then absorb the
            // burst up to a hard maximum deadline so busy clusters cannot
            // starve discovery rebuilds indefinitely.
            if !wait_debounced(&mut revisions).await {
                break;
            }
        }
    });

    SharedDiscovery { groups, task }
}

const MAX_DEBOUNCE: Duration = Duration::from_secs(5);
const INITIAL_SYNC_TIMEOUT: Duration = Duration::from_secs(30);

/// Wait concurrently for all reflectors' initial LIST+WATCH sync up to
/// [`INITIAL_SYNC_TIMEOUT`], so an RBAC 403 on a single namespace or auxiliary
/// resource cannot permanently starve all healthy stores.
async fn wait_initial_sync(
    pod_reflectors: &[Arc<SharedReflector<Pod>>],
    slice_reflectors: &[Arc<SharedReflector<EndpointSlice>>],
    service_reflectors: &[Arc<SharedReflector<Service>>],
    node_reflector: Option<&Arc<SharedReflector<Node>>>,
) -> bool {
    let wait_all = async {
        futures::future::join4(
            futures::future::join_all(pod_reflectors.iter().map(|r| r.store.wait_until_ready())),
            futures::future::join_all(slice_reflectors.iter().map(|r| r.store.wait_until_ready())),
            futures::future::join_all(
                service_reflectors
                    .iter()
                    .map(|r| r.store.wait_until_ready()),
            ),
            async {
                if let Some(r) = node_reflector {
                    let _ = r.store.wait_until_ready().await;
                }
            },
        )
        .await;
    };
    tokio::time::timeout(INITIAL_SYNC_TIMEOUT, wait_all)
        .await
        .is_ok()
}

async fn wait_debounced(revisions: &mut Vec<watch::Receiver<u64>>) -> bool {
    if !wait_any_changed(revisions).await {
        return false;
    }
    let max_deadline = tokio::time::Instant::now() + MAX_DEBOUNCE;
    loop {
        let now = tokio::time::Instant::now();
        if now >= max_deadline {
            return true;
        }
        let remaining = (max_deadline - now).min(DEBOUNCE);
        if !matches!(
            tokio::time::timeout(remaining, wait_any_changed(revisions)).await,
            Ok(true)
        ) {
            return true;
        }
    }
}

async fn shared_client() -> Result<kube::Client, kube::Error> {
    CLIENT
        .get_or_try_init(|| async {
            let client = kube::Client::try_default().await?;
            info!(cluster = %client.default_namespace(), "kubernetes client initialized");
            Ok(client)
        })
        .await
        .cloned()
}

/// Run discovery for one `kubernetes_sd_configs` entry, publishing shared
/// `Arc<[TargetGroup]>` snapshots as `(slot, groups)` updates.
pub async fn run(
    job: String,
    config: KubernetesSdConfig,
    slot: usize,
    update: mpsc::Sender<(usize, Arc<[TargetGroup]>)>,
) {
    let client = match shared_client().await {
        Ok(client) => client,
        Err(err) => {
            warn!(job, %err, "kubernetes client unavailable; kubernetes_sd disabled for this job");
            return;
        }
    };
    let namespaces = match namespaces(&config) {
        Ok(namespaces) => namespaces,
        Err(err) => {
            warn!(job, %err, "cannot resolve namespaces; kubernetes_sd disabled for this job");
            return;
        }
    };

    let key = DiscoveryKey {
        role: config.role,
        namespaces,
        attach_node: config.attach_metadata.node,
    };
    let shared = DISCOVERIES.get_or_spawn(key, |key| spawn_discovery(client, key));
    let mut rx = shared.groups.clone();

    // Wait for the shared producer's initial sync, then forward every snapshot
    // with an O(1) `Arc::clone`.
    let initial = {
        let Ok(guard) = rx.wait_for(Option::is_some).await else {
            return;
        };
        guard.as_ref().map(Arc::clone)
    };
    if let Some(groups) = initial
        && update.send((slot, groups)).await.is_err()
    {
        return;
    }

    while rx.changed().await.is_ok() {
        let snapshot = rx.borrow_and_update().as_ref().map(Arc::clone);
        if let Some(groups) = snapshot
            && update.send((slot, groups)).await.is_err()
        {
            break;
        }
    }
    drop(shared);
}

/// Wait until at least one subscribed reflector increments its revision.
/// Drops closed receivers and returns `false` only once all senders have
/// closed.
async fn wait_any_changed(revisions: &mut Vec<watch::Receiver<u64>>) -> bool {
    loop {
        if revisions.is_empty() {
            return false;
        }
        let (res, idx) = {
            let futs = revisions.iter_mut().map(|rx| Box::pin(rx.changed()));
            let (res, idx, _) = futures::future::select_all(futs).await;
            (res, idx)
        };
        if res.is_ok() {
            return true;
        }
        revisions.swap_remove(idx);
    }
}

fn build(
    role: KubernetesRole,
    pod_stores: &[Store<Pod>],
    slice_stores: &[Store<EndpointSlice>],
    service_stores: &[Store<Service>],
    node_store: Option<&Store<Node>>,
) -> Vec<TargetGroup> {
    let nodes_vec: Option<Vec<Arc<Node>>> = node_store.map(Store::state);
    let nodes_map: Option<FxHashMap<&str, &Arc<Node>>> = nodes_vec.as_ref().map(|nodes| {
        let mut map =
            FxHashMap::with_capacity_and_hasher(nodes.len(), BuildHasherDefault::default());
        for node in nodes {
            if let Some(name) = node.metadata.name.as_deref() {
                map.insert(name, node);
            }
        }
        map
    });
    let pods: Vec<Arc<Pod>> = pod_stores.iter().flat_map(Store::state).collect();
    match role {
        KubernetesRole::Pod => targets::pod_target_groups(&pods, nodes_map.as_ref()),
        KubernetesRole::Endpointslice => {
            let slices: Vec<Arc<EndpointSlice>> =
                slice_stores.iter().flat_map(Store::state).collect();
            let services_vec: Vec<Arc<Service>> =
                service_stores.iter().flat_map(Store::state).collect();
            let mut services: FxHashMap<(&str, &str), &Arc<Service>> =
                FxHashMap::with_capacity_and_hasher(
                    services_vec.len(),
                    BuildHasherDefault::default(),
                );
            for service in &services_vec {
                if let (Some(ns), Some(name)) = (
                    service.metadata.namespace.as_deref(),
                    service.metadata.name.as_deref(),
                ) {
                    services.insert((ns, name), service);
                }
            }
            let mut pods_by_name: FxHashMap<(&str, &str), &Arc<Pod>> =
                FxHashMap::with_capacity_and_hasher(pods.len(), BuildHasherDefault::default());
            for pod in &pods {
                if let (Some(ns), Some(name)) = (
                    pod.metadata.namespace.as_deref(),
                    pod.metadata.name.as_deref(),
                ) {
                    pods_by_name.insert((ns, name), pod);
                }
            }
            targets::endpointslice_target_groups(
                &slices,
                &services,
                &pods_by_name,
                nodes_map.as_ref(),
            )
        }
        // Rejected at config validation.
        _ => Vec::new(),
    }
}

/// Resolve the namespaces to watch; `None` means all namespaces.
///
/// Mirrors upstream Prometheus `discovery/kubernetes`: `own_namespace` is
/// combined with any explicit `namespaces.names`; an explicit empty string
/// `""` represents all namespaces (`None`).
fn namespaces(config: &KubernetesSdConfig) -> anyhow::Result<Vec<Option<String>>> {
    namespaces_with(config, || {
        std::fs::read_to_string(SERVICE_ACCOUNT_NAMESPACE_FILE)
            .map_err(|err| anyhow::anyhow!("reading {SERVICE_ACCOUNT_NAMESPACE_FILE}: {err}"))
    })
}

fn namespaces_with(
    config: &KubernetesSdConfig,
    read_own: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<Vec<Option<String>>> {
    if config.namespaces.names.is_empty() && !config.namespaces.own_namespace {
        return Ok(vec![None]);
    }
    let mut names: Vec<Option<String>> = config
        .namespaces
        .names
        .iter()
        .map(|n| (!n.is_empty()).then(|| n.clone()))
        .collect();
    if config.namespaces.own_namespace {
        let own = read_own()?;
        let trimmed = own.trim();
        if trimmed.is_empty() {
            return Err(anyhow::anyhow!("{SERVICE_ACCOUNT_NAMESPACE_FILE} is empty"));
        }
        names.push(Some(trimmed.to_owned()));
    }
    if names.iter().any(Option::is_none) {
        return Ok(vec![None]);
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Build an `Api` for a namespace-scoped resource; `None` means all
/// namespaces.
fn scoped_api<K>(client: &kube::Client, namespace: Option<&str>) -> Api<K>
where
    K: kube::Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>,
{
    match namespace {
        Some(namespace) => Api::namespaced(client.clone(), namespace),
        None => Api::all(client.clone()),
    }
}

/// Discard fields that neither `kube::runtime::reflector` nor
/// [`targets`] ever reads before objects enter the long-lived reflector
/// stores.
///
/// Kubernetes objects carry large subtrees we never inspect: `managedFields`
/// on every object, `Node.status.images` (hundreds of image digests per
/// node), `Service.spec`/`status`, and `Pod.spec` (`volumes`, `env`, `args`,
/// `volumeMounts`, probes, affinity, tolerations) / `Pod.status` (`state`,
/// non-`Ready` conditions, `podIPs`). Dropping them before the reflector
/// store cuts long-lived discovery RSS across every watching job.
trait StripForDiscovery {
    fn strip_for_discovery(&mut self);
}

fn slim_container(container: Container) -> Container {
    Container {
        name: container.name,
        image: container.image,
        ports: container.ports,
        ..Container::default()
    }
}

fn slim_container_status(status: ContainerStatus) -> ContainerStatus {
    ContainerStatus {
        name: status.name,
        container_id: status.container_id,
        ..ContainerStatus::default()
    }
}

impl StripForDiscovery for Pod {
    fn strip_for_discovery(&mut self) {
        self.metadata.managed_fields = None;
        self.metadata.finalizers = None;
        if let Some(spec) = &mut self.spec {
            let node_name = spec.node_name.take();
            let containers = std::mem::take(&mut spec.containers)
                .into_iter()
                .map(slim_container)
                .collect();
            let init_containers = spec
                .init_containers
                .take()
                .map(|list| list.into_iter().map(slim_container).collect());
            *spec = PodSpec {
                node_name,
                containers,
                init_containers,
                ..PodSpec::default()
            };
        }
        if let Some(status) = &mut self.status {
            let pod_ip = status.pod_ip.take();
            let host_ip = status.host_ip.take();
            let phase = status.phase.take();
            let conditions = status.conditions.take().map(|list| {
                list.into_iter()
                    .filter(|cond| cond.type_ == "Ready")
                    .map(|cond| PodCondition {
                        type_: cond.type_,
                        status: cond.status,
                        ..PodCondition::default()
                    })
                    .collect()
            });
            let container_statuses = status
                .container_statuses
                .take()
                .map(|list| list.into_iter().map(slim_container_status).collect());
            let init_container_statuses = status
                .init_container_statuses
                .take()
                .map(|list| list.into_iter().map(slim_container_status).collect());
            *status = PodStatus {
                pod_ip,
                host_ip,
                phase,
                conditions,
                container_statuses,
                init_container_statuses,
                ..PodStatus::default()
            };
        }
    }
}

impl StripForDiscovery for Node {
    fn strip_for_discovery(&mut self) {
        self.metadata.managed_fields = None;
        self.metadata.finalizers = None;
        self.spec = None;
        self.status = None;
    }
}

impl StripForDiscovery for Service {
    fn strip_for_discovery(&mut self) {
        self.metadata.managed_fields = None;
        self.metadata.finalizers = None;
        // Only the IP family fields are read: the endpointslice role skips
        // the secondary slice of a dual-stack service.
        self.spec = self.spec.take().map(|spec| ServiceSpec {
            ip_family_policy: spec.ip_family_policy,
            ip_families: spec.ip_families,
            ..ServiceSpec::default()
        });
        self.status = None;
    }
}

impl StripForDiscovery for EndpointSlice {
    fn strip_for_discovery(&mut self) {
        self.metadata.managed_fields = None;
        self.metadata.finalizers = None;
        if let Some(endpoints) = &mut self.endpoints {
            for endpoint in endpoints {
                endpoint.hints = None;
            }
        }
    }
}

/// Start a shared reflector for one resource kind. Watch errors (RBAC,
/// connectivity) are logged and retried with a fixed pause.
fn watch_resource<K>(api: Api<K>) -> SharedReflector<K>
where
    K: kube::Resource<DynamicType = ()>
        + StripForDiscovery
        + Clone
        + DeserializeOwned
        + Debug
        + Send
        + Sync
        + 'static,
{
    let kind = K::kind(&()).to_string();
    let (store, writer) = reflector::store();
    let (revision_tx, revision) = watch::channel(0u64);
    let stream = reflector::reflector(
        writer,
        watcher(api, watcher::Config::default()).modify(|obj| {
            obj.strip_for_discovery();
        }),
    );
    let task = tokio::spawn(async move {
        let mut stream = std::pin::pin!(stream);
        while let Some(event) = stream.next().await {
            match event {
                Ok(_) => {
                    revision_tx.send_modify(|rev| *rev = rev.wrapping_add(1));
                }
                Err(err) => {
                    warn!(kind, %err, "kubernetes watch error; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
    SharedReflector {
        store,
        revision,
        task,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use k8s_openapi::{
        api::{
            core::v1::{
                ContainerImage,
                ContainerPort,
                EnvVar,
                NodeSpec,
                NodeStatus,
                ObjectReference,
                ServiceSpec,
                Volume,
                VolumeMount,
            },
            discovery::v1::{
                Endpoint,
                EndpointConditions,
                EndpointHints,
                EndpointPort,
            },
        },
        apimachinery::pkg::apis::meta::v1::{
            ManagedFieldsEntry,
            ObjectMeta,
            OwnerReference,
        },
    };

    use super::*;

    fn heavy_pod() -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some("web-0".to_owned()),
                namespace: Some("default".to_owned()),
                uid: Some("uid-1".to_owned()),
                resource_version: Some("42".to_owned()),
                labels: Some(BTreeMap::from([("app".to_owned(), "web".to_owned())])),
                annotations: Some(BTreeMap::from([(
                    "prometheus.io/scrape".to_owned(),
                    "true".to_owned(),
                )])),
                owner_references: Some(vec![OwnerReference {
                    kind: "ReplicaSet".to_owned(),
                    name: "web".to_owned(),
                    controller: Some(true),
                    ..Default::default()
                }]),
                managed_fields: Some(vec![ManagedFieldsEntry::default()]),
                finalizers: Some(vec!["example.com/finalizer".to_owned()]),
                ..Default::default()
            },
            spec: Some(PodSpec {
                node_name: Some("node-a".to_owned()),
                volumes: Some(vec![Volume {
                    name: "big-vol".to_owned(),
                    ..Default::default()
                }]),
                containers: vec![Container {
                    name: "app".to_owned(),
                    image: Some("app:1".to_owned()),
                    ports: Some(vec![ContainerPort {
                        name: Some("http".to_owned()),
                        container_port: 8080,
                        protocol: Some("TCP".to_owned()),
                        ..Default::default()
                    }]),
                    env: Some(vec![EnvVar {
                        name: "SECRET_STUFF".to_owned(),
                        value: Some("x".repeat(4096)),
                        ..Default::default()
                    }]),
                    volume_mounts: Some(vec![VolumeMount {
                        name: "big-vol".to_owned(),
                        mount_path: "/var/run".to_owned(),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            status: Some(PodStatus {
                pod_ip: Some("10.0.0.5".to_owned()),
                host_ip: Some("192.168.1.1".to_owned()),
                phase: Some("Running".to_owned()),
                conditions: Some(vec![
                    PodCondition {
                        type_: "Initialized".to_owned(),
                        status: "True".to_owned(),
                        ..Default::default()
                    },
                    PodCondition {
                        type_: "Ready".to_owned(),
                        status: "True".to_owned(),
                        message: Some("detailed message".to_owned()),
                        ..Default::default()
                    },
                ]),
                container_statuses: Some(vec![ContainerStatus {
                    name: "app".to_owned(),
                    container_id: Some("containerd://abc".to_owned()),
                    image: "app:1".to_owned(),
                    image_id: "sha256:deadbeef".to_owned(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
        }
    }

    fn heavy_node_service_slice() -> (Node, Service, EndpointSlice) {
        let node = Node {
            metadata: ObjectMeta {
                name: Some("node-a".to_owned()),
                labels: Some(BTreeMap::from([("zone".to_owned(), "eu-1".to_owned())])),
                managed_fields: Some(vec![ManagedFieldsEntry::default()]),
                ..Default::default()
            },
            spec: Some(NodeSpec::default()),
            status: Some(NodeStatus {
                images: Some(vec![ContainerImage {
                    names: Some(vec!["ghcr.io/example/huge:latest".to_owned()]),
                    size_bytes: Some(500_000_000),
                }]),
                ..Default::default()
            }),
        };
        let service = Service {
            metadata: ObjectMeta {
                name: Some("web-svc".to_owned()),
                namespace: Some("default".to_owned()),
                labels: Some(BTreeMap::from([("svc".to_owned(), "yes".to_owned())])),
                managed_fields: Some(vec![ManagedFieldsEntry::default()]),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                cluster_ip: Some("10.96.0.1".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let slice = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("web-svc-abc".to_owned()),
                namespace: Some("default".to_owned()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".to_owned(),
                    "web-svc".to_owned(),
                )])),
                managed_fields: Some(vec![ManagedFieldsEntry::default()]),
                ..Default::default()
            },
            address_type: "IPv4".to_owned(),
            ports: Some(vec![EndpointPort {
                name: Some("http".to_owned()),
                port: Some(8080),
                protocol: Some("TCP".to_owned()),
                ..Default::default()
            }]),
            endpoints: Some(vec![Endpoint {
                addresses: vec!["10.0.0.5".to_owned()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    ..Default::default()
                }),
                node_name: Some("node-a".to_owned()),
                target_ref: Some(ObjectReference {
                    kind: Some("Pod".to_owned()),
                    namespace: Some("default".to_owned()),
                    name: Some("web-0".to_owned()),
                    ..Default::default()
                }),
                hints: Some(EndpointHints::default()),
                ..Default::default()
            }]),
        };
        (node, service, slice)
    }

    #[test]
    fn strip_for_discovery_preserves_target_groups_and_drops_heavy_fields() {
        let mut pod = heavy_pod();
        let (mut node, mut service, mut slice) = heavy_node_service_slice();

        // Target groups before stripping.
        let before_pod_arc = Arc::new(pod.clone());
        let before_node_arc = Arc::new(node.clone());
        let before_service_arc = Arc::new(service.clone());
        let before_nodes = HashMap::from([("node-a", &before_node_arc)]);
        let before_services = HashMap::from([(("default", "web-svc"), &before_service_arc)]);
        let before_pods_map = HashMap::from([(("default", "web-0"), &before_pod_arc)]);
        let before_pod_groups =
            targets::pod_target_groups(std::slice::from_ref(&before_pod_arc), Some(&before_nodes));
        let before_es_groups = targets::endpointslice_target_groups(
            &[Arc::new(slice.clone())],
            &before_services,
            &before_pods_map,
            Some(&before_nodes),
        );

        // Strip all four objects.
        pod.strip_for_discovery();
        node.strip_for_discovery();
        service.strip_for_discovery();
        slice.strip_for_discovery();

        // Heavy unused subtrees are gone.
        assert!(pod.metadata.managed_fields.is_none());
        assert!(pod.spec.as_ref().expect("spec").volumes.is_none());
        assert!(pod.spec.as_ref().expect("spec").containers[0].env.is_none());
        assert!(node.spec.is_none());
        assert!(node.status.is_none());
        let spec = service.spec.as_ref().expect("spec");
        assert!(spec.ports.is_none());
        assert!(spec.selector.is_none());
        assert!(
            slice.endpoints.as_ref().expect("endpoints")[0]
                .hints
                .is_none()
        );

        // Target groups after stripping are byte-for-byte identical.
        let after_pod_arc = Arc::new(pod);
        let after_node_arc = Arc::new(node);
        let after_service_arc = Arc::new(service);
        let after_nodes = HashMap::from([("node-a", &after_node_arc)]);
        let after_services = HashMap::from([(("default", "web-svc"), &after_service_arc)]);
        let after_pods_map = HashMap::from([(("default", "web-0"), &after_pod_arc)]);
        let after_pod_groups =
            targets::pod_target_groups(std::slice::from_ref(&after_pod_arc), Some(&after_nodes));
        let after_es_groups = targets::endpointslice_target_groups(
            &[Arc::new(slice)],
            &after_services,
            &after_pods_map,
            Some(&after_nodes),
        );

        assert_eq!(before_pod_groups, after_pod_groups);
        assert_eq!(before_es_groups, after_es_groups);
    }

    #[tokio::test]
    async fn reflector_cache_shares_live_entries_and_aborts_on_last_drop() {
        use std::sync::atomic::{
            AtomicUsize,
            Ordering,
        };

        let cache: ReflectorCache<Pod> = ReflectorCache::default();
        let spawns = Arc::new(AtomicUsize::new(0));
        let make_reflector = |spawns: Arc<AtomicUsize>| {
            spawns.fetch_add(1, Ordering::SeqCst);
            let (store, _writer) = reflector::store::<Pod>();
            let (tx, revision) = watch::channel(0u64);
            let task = tokio::spawn(async move {
                let _keep_tx = tx;
                std::future::pending::<()>().await;
            });
            SharedReflector {
                store,
                revision,
                task,
            }
        };

        let r1 = cache.get_or_spawn(None, || make_reflector(Arc::clone(&spawns)));
        let r2 = cache.get_or_spawn(None, || make_reflector(Arc::clone(&spawns)));
        let r_ns = cache.get_or_spawn(Some("kube-system"), || make_reflector(Arc::clone(&spawns)));
        assert!(
            Arc::ptr_eq(&r1, &r2),
            "same namespace should share reflector"
        );
        assert!(
            !Arc::ptr_eq(&r1, &r_ns),
            "different namespaces should use distinct reflectors"
        );
        assert_eq!(spawns.load(Ordering::SeqCst), 2);

        // Dropping the last strong reference aborts the task so a subsequent
        // subscription spawns a fresh reflector cleanly.
        let mut rx = r1.revision.clone();
        drop(r1);
        drop(r2);
        // Once the task is aborted, its watch sender drops and `changed()`
        // errs.
        assert!(rx.changed().await.is_err());

        let _r3 = cache.get_or_spawn(None, || make_reflector(Arc::clone(&spawns)));
        assert_eq!(spawns.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn discovery_cache_shares_snapshots_and_aborts_on_last_drop() {
        use std::sync::atomic::{
            AtomicUsize,
            Ordering,
        };

        let cache = DiscoveryCache::default();
        let spawns = Arc::new(AtomicUsize::new(0));
        let make = |spawns: Arc<AtomicUsize>| {
            spawns.fetch_add(1, Ordering::SeqCst);
            let (tx, groups) = watch::channel(Some(Arc::<[TargetGroup]>::from([])));
            let task = tokio::spawn(async move {
                let _keep = tx;
                std::future::pending::<()>().await;
            });
            SharedDiscovery { groups, task }
        };

        let key_a = DiscoveryKey {
            role: KubernetesRole::Endpointslice,
            namespaces: vec![None],
            attach_node: false,
        };
        let key_b = DiscoveryKey {
            role: KubernetesRole::Pod,
            namespaces: vec![None],
            attach_node: false,
        };

        let d1 = cache.get_or_spawn(key_a.clone(), |_| make(Arc::clone(&spawns)));
        let d2 = cache.get_or_spawn(key_a.clone(), |_| make(Arc::clone(&spawns)));
        let d_other = cache.get_or_spawn(key_b, |_| make(Arc::clone(&spawns)));
        assert!(Arc::ptr_eq(&d1, &d2));
        assert!(!Arc::ptr_eq(&d1, &d_other));
        assert_eq!(spawns.load(Ordering::SeqCst), 2);

        let mut rx = d1.groups.clone();
        drop(d1);
        drop(d2);
        assert!(rx.changed().await.is_err());

        let _d3 = cache.get_or_spawn(key_a, |_| make(Arc::clone(&spawns)));
        assert_eq!(spawns.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn namespaces_combines_explicit_names_with_own_namespace_and_validates_file() {
        use crate::config::NamespaceDiscovery;

        // `own_namespace` is resolved independently of explicit `names`,
        // combined, sorted, and deduplicated.
        let cfg = KubernetesSdConfig {
            role: KubernetesRole::Pod,
            namespaces: NamespaceDiscovery {
                own_namespace: true,
                names: vec!["prod".to_owned(), "staging".to_owned(), "prod".to_owned()],
            },
            ..Default::default()
        };
        assert_eq!(
            namespaces_with(&cfg, || Ok("monitoring\n".to_owned()))
                .expect("combines explicit names and own_namespace"),
            vec![
                Some("monitoring".to_owned()),
                Some("prod".to_owned()),
                Some("staging".to_owned()),
            ]
        );
        assert_eq!(
            namespaces_with(&cfg, || Ok("prod\n".to_owned()))
                .expect("deduplicates own_namespace matching explicit name"),
            vec![Some("prod".to_owned()), Some("staging".to_owned())]
        );

        // An empty or whitespace-only service-account namespace file errors
        // instead of silently widening to all namespaces.
        let cfg_own_only = KubernetesSdConfig {
            role: KubernetesRole::Pod,
            namespaces: NamespaceDiscovery {
                own_namespace: true,
                names: Vec::new(),
            },
            ..Default::default()
        };
        assert!(namespaces_with(&cfg_own_only, || Ok("  \n\t ".to_owned())).is_err());

        // Explicit empty string `""` in `names` still means all namespaces
        // (`None`).
        let cfg_all = KubernetesSdConfig {
            role: KubernetesRole::Pod,
            namespaces: NamespaceDiscovery {
                own_namespace: false,
                names: vec!["prod".to_owned(), String::new()],
            },
            ..Default::default()
        };
        assert_eq!(namespaces(&cfg_all).expect("empty -> all"), vec![None]);
    }
}
