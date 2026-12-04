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
    sync::Arc,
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
    sync::mpsc,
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
    sd::TargetGroup,
};

/// Quiet period after a watch event before target groups are rebuilt, so
/// bursts (initial sync, rollouts) collapse into one update.
const DEBOUNCE: Duration = Duration::from_millis(500);

const SERVICE_ACCOUNT_NAMESPACE_FILE: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/namespace";

static CLIENT: tokio::sync::OnceCell<kube::Client> = tokio::sync::OnceCell::const_new();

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

/// Run discovery for one `kubernetes_sd_configs` entry, publishing complete
/// target-group sets as `(slot, groups)` updates.
pub async fn run(
    job: String,
    config: KubernetesSdConfig,
    slot: usize,
    update: mpsc::Sender<(usize, Vec<TargetGroup>)>,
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

    let (notify_tx, mut notify_rx) = mpsc::channel::<()>(64);
    let mut watch_tasks: Vec<JoinHandle<()>> = Vec::new();

    let mut pod_stores: Vec<Store<Pod>> = Vec::new();
    let mut slice_stores: Vec<Store<EndpointSlice>> = Vec::new();
    let mut service_stores: Vec<Store<Service>> = Vec::new();
    for namespace in &namespaces {
        let (store, task) = watch_resource(
            scoped_api::<Pod>(&client, namespace.as_deref()),
            &job,
            &notify_tx,
        );
        pod_stores.push(store);
        watch_tasks.push(task);
        if config.role == KubernetesRole::Endpointslice {
            let (store, task) = watch_resource(
                scoped_api::<EndpointSlice>(&client, namespace.as_deref()),
                &job,
                &notify_tx,
            );
            slice_stores.push(store);
            watch_tasks.push(task);
            let (store, task) = watch_resource(
                scoped_api::<Service>(&client, namespace.as_deref()),
                &job,
                &notify_tx,
            );
            service_stores.push(store);
            watch_tasks.push(task);
        }
    }
    let node_store: Option<Store<Node>> = if config.attach_metadata.node {
        let (store, task) = watch_resource(Api::<Node>::all(client.clone()), &job, &notify_tx);
        watch_tasks.push(task);
        Some(store)
    } else {
        None
    };
    drop(notify_tx);

    for store in &pod_stores {
        store.wait_until_ready().await.ok();
    }
    for store in &slice_stores {
        store.wait_until_ready().await.ok();
    }
    for store in &service_stores {
        store.wait_until_ready().await.ok();
    }
    if let Some(store) = &node_store {
        store.wait_until_ready().await.ok();
    }
    info!(job, role = ?config.role, namespaces = namespaces.len(), "kubernetes_sd synced");

    loop {
        let groups = build(
            config.role,
            &pod_stores,
            &slice_stores,
            &service_stores,
            node_store.as_ref(),
        );
        debug!(job, groups = groups.len(), "kubernetes_sd targets rebuilt");
        if update.send((slot, groups)).await.is_err() {
            break; // merger is gone; shutting down
        }

        // Wait for a change, then absorb the burst.
        if notify_rx.recv().await.is_none() {
            break;
        }
        while let Ok(Some(())) = tokio::time::timeout(DEBOUNCE, notify_rx.recv()).await {}
    }
    for task in watch_tasks {
        task.abort();
    }
}

fn build(
    role: KubernetesRole,
    pod_stores: &[Store<Pod>],
    slice_stores: &[Store<EndpointSlice>],
    service_stores: &[Store<Service>],
    node_store: Option<&Store<Node>>,
) -> Vec<TargetGroup> {
    let nodes: Option<HashMap<String, Arc<Node>>> = node_store.map(|store| {
        store
            .state()
            .into_iter()
            .filter_map(|node| Some((node.metadata.name.clone()?, node)))
            .collect()
    });
    let pods: Vec<Arc<Pod>> = pod_stores.iter().flat_map(Store::state).collect();
    match role {
        KubernetesRole::Pod => targets::pod_target_groups(&pods, nodes.as_ref()),
        KubernetesRole::Endpointslice => {
            let slices: Vec<Arc<EndpointSlice>> =
                slice_stores.iter().flat_map(Store::state).collect();
            let services: HashMap<(String, String), Arc<Service>> = service_stores
                .iter()
                .flat_map(Store::state)
                .filter_map(|service| {
                    let key = (
                        service.metadata.namespace.clone()?,
                        service.metadata.name.clone()?,
                    );
                    Some((key, service))
                })
                .collect();
            let pods_by_name: HashMap<(String, String), Arc<Pod>> = pods
                .into_iter()
                .filter_map(|pod| {
                    let key = (pod.metadata.namespace.clone()?, pod.metadata.name.clone()?);
                    Some((key, pod))
                })
                .collect();
            targets::endpointslice_target_groups(&slices, &services, &pods_by_name, nodes.as_ref())
        }
        // Rejected at config validation.
        _ => Vec::new(),
    }
}

/// Resolve the namespaces to watch; `None` means all namespaces.
fn namespaces(config: &KubernetesSdConfig) -> anyhow::Result<Vec<Option<String>>> {
    let mut names: Vec<Option<String>> =
        config.namespaces.names.iter().cloned().map(Some).collect();
    if config.namespaces.own_namespace {
        let own = std::fs::read_to_string(SERVICE_ACCOUNT_NAMESPACE_FILE)
            .map_err(|err| anyhow::anyhow!("reading {SERVICE_ACCOUNT_NAMESPACE_FILE}: {err}"))?;
        names.push(Some(own.trim().to_owned()));
    }
    if names.is_empty() {
        names.push(None);
    }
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
        self.spec = None;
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

/// Start a reflector for one resource kind. Watch errors (RBAC,
/// connectivity) are logged and retried with a fixed pause.
fn watch_resource<K>(
    api: Api<K>,
    job: &str,
    notify: &mpsc::Sender<()>,
) -> (Store<K>, JoinHandle<()>)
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
    let job = job.to_owned();
    let notify = notify.clone();
    let (store, writer) = reflector::store();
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
                    let _ = notify.try_send(());
                }
                Err(err) => {
                    warn!(job, kind, %err, "kubernetes watch error; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
    (store, task)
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
        let before_nodes = HashMap::from([("node-a".to_owned(), Arc::new(node.clone()))]);
        let before_services = HashMap::from([(
            ("default".to_owned(), "web-svc".to_owned()),
            Arc::new(service.clone()),
        )]);
        let before_pods_map = HashMap::from([(
            ("default".to_owned(), "web-0".to_owned()),
            Arc::new(pod.clone()),
        )]);
        let before_pod_groups =
            targets::pod_target_groups(&[Arc::new(pod.clone())], Some(&before_nodes));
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
        assert!(service.spec.is_none());
        assert!(
            slice.endpoints.as_ref().expect("endpoints")[0]
                .hints
                .is_none()
        );

        // Target groups after stripping are byte-for-byte identical.
        let after_nodes = HashMap::from([("node-a".to_owned(), Arc::new(node))]);
        let after_services = HashMap::from([(
            ("default".to_owned(), "web-svc".to_owned()),
            Arc::new(service),
        )]);
        let after_pods_map = HashMap::from([(
            ("default".to_owned(), "web-0".to_owned()),
            Arc::new(pod.clone()),
        )]);
        let after_pod_groups = targets::pod_target_groups(&[Arc::new(pod)], Some(&after_nodes));
        let after_es_groups = targets::endpointslice_target_groups(
            &[Arc::new(slice)],
            &after_services,
            &after_pods_map,
            Some(&after_nodes),
        );

        assert_eq!(before_pod_groups, after_pod_groups);
        assert_eq!(before_es_groups, after_es_groups);
    }
}
