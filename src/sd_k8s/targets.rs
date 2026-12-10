//! Target-group builders: Kubernetes objects in, Prometheus target groups
//! with `__meta_kubernetes_*` labels out.
//!
//! These are direct ports of Prometheus' `discovery/kubernetes` package —
//! `pod.go` (`buildPod`/`podLabels`) and `endpointslice.go`
//! (`buildEndpointSlice`) — with the shared helpers `addObjectMetaLabels`,
//! `addNodeLabels` and `serviceLabels` from `kubernetes.go`/`endpoints.go`.
//! Label names and construction logic are kept faithful to the Go source so
//! that relabel configs written against upstream Prometheus behave
//! identically.
//!
//! Our pipeline merges a group's labels into each of its targets, so per
//! target label sets are expressed as one [`TargetGroup`] per target with a
//! single-element `targets` vector.

use std::{
    borrow::Cow,
    collections::{
        BTreeMap,
        HashMap,
    },
    hash::BuildHasher,
    sync::Arc,
};

use k8s_openapi::{
    api::{
        core::v1::{
            Container,
            Node,
            Pod,
            Service,
        },
        discovery::v1::{
            Endpoint,
            EndpointPort,
            EndpointSlice,
        },
    },
    apimachinery::pkg::apis::meta::v1::ObjectMeta,
};

use crate::sd::TargetGroup;

/// Common prefix for every discovery meta label (`model.MetaLabelPrefix +
/// "kubernetes_"` in the Go source).
const META_PREFIX: &str = "__meta_kubernetes_";

/// Slice label set by the `EndpointSlice` controller that names the owning
/// service.
const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

const LBL_NAMESPACE: &str = "__meta_kubernetes_namespace";
const LBL_POD_IP: &str = "__meta_kubernetes_pod_ip";
const LBL_POD_READY: &str = "__meta_kubernetes_pod_ready";
const LBL_POD_PHASE: &str = "__meta_kubernetes_pod_phase";
const LBL_POD_NODE_NAME: &str = "__meta_kubernetes_pod_node_name";
const LBL_POD_HOST_IP: &str = "__meta_kubernetes_pod_host_ip";
const LBL_POD_UID: &str = "__meta_kubernetes_pod_uid";
const LBL_POD_CONTROLLER_KIND: &str = "__meta_kubernetes_pod_controller_kind";
const LBL_POD_CONTROLLER_NAME: &str = "__meta_kubernetes_pod_controller_name";
const LBL_POD_CONTAINER_NAME: &str = "__meta_kubernetes_pod_container_name";
const LBL_POD_CONTAINER_ID: &str = "__meta_kubernetes_pod_container_id";
const LBL_POD_CONTAINER_IMAGE: &str = "__meta_kubernetes_pod_container_image";
const LBL_POD_CONTAINER_INIT: &str = "__meta_kubernetes_pod_container_init";
const LBL_POD_CONTAINER_PORT_NUMBER: &str = "__meta_kubernetes_pod_container_port_number";
const LBL_POD_CONTAINER_PORT_NAME: &str = "__meta_kubernetes_pod_container_port_name";
const LBL_POD_CONTAINER_PORT_PROTOCOL: &str = "__meta_kubernetes_pod_container_port_protocol";
const LBL_ES_ADDRESS_TYPE: &str = "__meta_kubernetes_endpointslice_address_type";
const LBL_ES_PORT_NAME: &str = "__meta_kubernetes_endpointslice_port_name";
const LBL_ES_PORT_PROTOCOL: &str = "__meta_kubernetes_endpointslice_port_protocol";
const LBL_ES_PORT: &str = "__meta_kubernetes_endpointslice_port";
const LBL_ES_PORT_APP_PROTOCOL: &str = "__meta_kubernetes_endpointslice_port_app_protocol";
const LBL_ES_COND_READY: &str = "__meta_kubernetes_endpointslice_endpoint_conditions_ready";
const LBL_ES_COND_SERVING: &str = "__meta_kubernetes_endpointslice_endpoint_conditions_serving";
const LBL_ES_COND_TERMINATING: &str =
    "__meta_kubernetes_endpointslice_endpoint_conditions_terminating";
const LBL_ES_HOSTNAME: &str = "__meta_kubernetes_endpointslice_endpoint_hostname";
const LBL_ES_TARGET_KIND: &str = "__meta_kubernetes_endpointslice_address_target_kind";
const LBL_ES_TARGET_NAME: &str = "__meta_kubernetes_endpointslice_address_target_name";
const LBL_ES_NODE_NAME: &str = "__meta_kubernetes_endpointslice_endpoint_node_name";
const LBL_ES_ZONE: &str = "__meta_kubernetes_endpointslice_endpoint_zone";

#[inline]
fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// Port `SanitizeLabelName`: every character outside `[a-zA-Z0-9_]` becomes
/// `_`. Returns `Cow::Borrowed` when `name` is already clean (ASCII fast path),
/// avoiding an allocation.
#[inline]
fn sanitize_label_name(name: &str) -> Cow<'_, str> {
    if name
        .as_bytes()
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Cow::Borrowed(name);
    }
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        out.push(if c.is_ascii_alphanumeric() || c == '_' {
            c
        } else {
            '_'
        });
    }
    Cow::Owned(out)
}

#[inline]
fn prefixed_key(prefix: &str, role: &str, middle: &str, suffix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + role.len() + middle.len() + suffix.len());
    out.push_str(prefix);
    out.push_str(role);
    out.push_str(middle);
    out.push_str(suffix);
    out
}

/// Format `host:port`, bracketing IPv6 hosts, mirroring Go's
/// `net.JoinHostPort`.
fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        let mut out = String::with_capacity(host.len() + port.len() + 3);
        out.push('[');
        out.push_str(host);
        out.push_str("]:");
        out.push_str(port);
        out
    } else {
        let mut out = String::with_capacity(host.len() + port.len() + 1);
        out.push_str(host);
        out.push(':');
        out.push_str(port);
        out
    }
}

#[inline]
fn insert_label(
    labels: &mut BTreeMap<String, String>,
    key: String,
    value: String,
    overwrite: bool,
) {
    if overwrite {
        labels.insert(key, value);
    } else {
        labels.entry(key).or_insert(value);
    }
}

/// Append `<role>_label_*` / `<role>_labelpresent_*` and the annotation
/// equivalents from an object's metadata. Port of
/// `addObjectAnnotationsAndLabels`.
fn add_object_annotations_and_labels(
    labels: &mut BTreeMap<String, String>,
    meta: &ObjectMeta,
    role: &str,
    overwrite: bool,
) {
    if let Some(object_labels) = &meta.labels {
        for (key, value) in object_labels {
            let sanitized = sanitize_label_name(key);
            insert_label(
                labels,
                prefixed_key(META_PREFIX, role, "_label_", &sanitized),
                value.clone(),
                overwrite,
            );
            insert_label(
                labels,
                prefixed_key(META_PREFIX, role, "_labelpresent_", &sanitized),
                "true".to_owned(),
                overwrite,
            );
        }
    }
    if let Some(annotations) = &meta.annotations {
        for (key, value) in annotations {
            let sanitized = sanitize_label_name(key);
            insert_label(
                labels,
                prefixed_key(META_PREFIX, role, "_annotation_", &sanitized),
                value.clone(),
                overwrite,
            );
            insert_label(
                labels,
                prefixed_key(META_PREFIX, role, "_annotationpresent_", &sanitized),
                "true".to_owned(),
                overwrite,
            );
        }
    }
}

/// Add `<role>_name` plus the label/annotation set. Port of
/// `addObjectMetaLabels`.
fn add_object_meta_labels(
    labels: &mut BTreeMap<String, String>,
    meta: &ObjectMeta,
    role: &str,
    overwrite: bool,
) {
    insert_label(
        labels,
        prefixed_key(META_PREFIX, role, "_name", ""),
        meta.name.clone().unwrap_or_default(),
        overwrite,
    );
    add_object_annotations_and_labels(labels, meta, role, overwrite);
}

/// Merge the node's `RoleNode` object-meta labels into `labels`, if the node
/// is present in the store. Port of `addNodeLabels` (which only emits the
/// object-meta set for attach-metadata, not conditions/provider id).
fn add_node_labels<S: BuildHasher>(
    labels: &mut BTreeMap<String, String>,
    nodes: Option<&HashMap<&str, &Arc<Node>, S>>,
    node_name: Option<&str>,
) {
    let (Some(nodes), Some(node_name)) = (nodes, node_name) else {
        return;
    };
    if node_name.is_empty() {
        return;
    }
    if let Some(node) = nodes.get(node_name) {
        add_object_meta_labels(labels, &node.metadata, "node", true);
    }
}

/// `__meta_kubernetes_pod_ready`: lower-cased status of the `Ready`
/// condition, or `unknown` when absent. Port of `podReady`.
fn pod_ready(pod: &Pod) -> String {
    if let Some(status) = &pod.status
        && let Some(conditions) = &status.conditions
    {
        for cond in conditions {
            if cond.type_ == "Ready" {
                return match cond.status.as_str() {
                    "True" | "true" => "true".to_owned(),
                    "False" | "false" => "false".to_owned(),
                    "Unknown" | "unknown" => "unknown".to_owned(),
                    other => other.to_lowercase(),
                };
            }
        }
    }
    "unknown".to_owned()
}

/// The controlling owner reference (the one with `controller: true`), if any.
/// Port of `GetControllerOf`.
fn controller_of(
    meta: &ObjectMeta,
) -> Option<&k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference> {
    meta.owner_references
        .as_ref()?
        .iter()
        .find(|owner| owner.controller == Some(true))
}

/// Insert the group-level pod label set directly into `labels`. When
/// `overwrite` is `false`, existing entries win (matching `target.Merge`).
fn insert_pod_labels(labels: &mut BTreeMap<String, String>, pod: &Pod, overwrite: bool) {
    let status = pod.status.as_ref();

    insert_label(
        labels,
        LBL_POD_IP.to_owned(),
        status.and_then(|s| s.pod_ip.clone()).unwrap_or_default(),
        overwrite,
    );
    insert_label(labels, LBL_POD_READY.to_owned(), pod_ready(pod), overwrite);
    insert_label(
        labels,
        LBL_POD_PHASE.to_owned(),
        status.and_then(|s| s.phase.clone()).unwrap_or_default(),
        overwrite,
    );
    insert_label(
        labels,
        LBL_POD_NODE_NAME.to_owned(),
        pod.spec
            .as_ref()
            .and_then(|s| s.node_name.clone())
            .unwrap_or_default(),
        overwrite,
    );
    insert_label(
        labels,
        LBL_POD_HOST_IP.to_owned(),
        status.and_then(|s| s.host_ip.clone()).unwrap_or_default(),
        overwrite,
    );
    insert_label(
        labels,
        LBL_POD_UID.to_owned(),
        pod.metadata.uid.clone().unwrap_or_default(),
        overwrite,
    );

    add_object_meta_labels(labels, &pod.metadata, "pod", overwrite);

    if let Some(owner) = controller_of(&pod.metadata) {
        if !owner.kind.is_empty() {
            insert_label(
                labels,
                LBL_POD_CONTROLLER_KIND.to_owned(),
                owner.kind.clone(),
                overwrite,
            );
        }
        if !owner.name.is_empty() {
            insert_label(
                labels,
                LBL_POD_CONTROLLER_NAME.to_owned(),
                owner.name.clone(),
                overwrite,
            );
        }
    }
}

/// Build the group-level pod label set. Port of `podLabels` (without the
/// deployment/job/cronjob metadata, which our config does not enable).
fn pod_labels(pod: &Pod) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    insert_pod_labels(&mut labels, pod, true);
    labels
}

/// Container id from the matching status entry, empty when not found. Port of
/// `findPodContainerID`.
fn find_container_id<'a>(
    statuses: Option<&'a [k8s_openapi::api::core::v1::ContainerStatus]>,
    name: &str,
) -> &'a str {
    statuses
        .into_iter()
        .flatten()
        .find(|status| status.name == name)
        .and_then(|status| status.container_id.as_deref())
        .unwrap_or("")
}

/// Regular containers followed by init containers, paired with whether each
/// is an init container. Mirrors `append(pod.Spec.Containers,
/// pod.Spec.InitContainers...)` plus the `i >= len(Containers)` init check.
fn all_containers(pod: &Pod) -> impl Iterator<Item = (&Container, bool)> {
    let spec = pod.spec.as_ref();
    let regular = spec.map_or_default(|s| s.containers.as_slice());
    let init = spec
        .and_then(|s| s.init_containers.as_deref())
        .unwrap_or_default();
    regular
        .iter()
        .map(|c| (c, false))
        .chain(init.iter().map(|c| (c, true)))
}

/// One target group per container/port of every pod with an IP. Port of
/// `buildPod`.
#[must_use]
pub fn pod_target_groups<S: BuildHasher>(
    pods: &[Arc<Pod>],
    nodes: Option<&HashMap<&str, &Arc<Node>, S>>,
) -> Vec<TargetGroup> {
    let mut groups = Vec::with_capacity(pods.len());

    for pod in pods {
        let pod_ip = pod
            .status
            .as_ref()
            .and_then(|s| s.pod_ip.as_deref())
            .unwrap_or("");
        // PodIP can be empty when a pod is starting or has been evicted.
        if pod_ip.is_empty() {
            continue;
        }

        let node_name = pod.spec.as_ref().and_then(|s| s.node_name.as_deref());
        // With attach_metadata=node, pods on nodes filtered out of the store
        // (by node selectors) are dropped entirely.
        if let Some(nodes) = nodes {
            match node_name {
                Some(name) if nodes.contains_key(name) => {}
                _ => continue,
            }
        }

        let mut base = pod_labels(pod);
        base.insert(
            LBL_NAMESPACE.to_owned(),
            pod.metadata.namespace.clone().unwrap_or_default(),
        );
        add_node_labels(&mut base, nodes, node_name);

        let status = pod.status.as_ref();
        for (container, is_init) in all_containers(pod) {
            let statuses = if is_init {
                status.and_then(|s| s.init_container_statuses.as_deref())
            } else {
                status.and_then(|s| s.container_statuses.as_deref())
            };
            let container_id = find_container_id(statuses, &container.name);
            let image = container.image.as_deref().unwrap_or("");

            let ports = container.ports.as_deref().unwrap_or_default();
            if ports.is_empty() {
                // No port: anonymous target at the pod IP, no port labels.
                let mut labels = base.clone();
                labels.insert(LBL_POD_CONTAINER_NAME.to_owned(), container.name.clone());
                labels.insert(LBL_POD_CONTAINER_ID.to_owned(), container_id.to_owned());
                labels.insert(LBL_POD_CONTAINER_IMAGE.to_owned(), image.to_owned());
                labels.insert(
                    LBL_POD_CONTAINER_INIT.to_owned(),
                    bool_str(is_init).to_owned(),
                );
                groups.push(TargetGroup {
                    targets: vec![pod_ip.to_owned()],
                    labels,
                });
                continue;
            }

            for port in ports {
                let port_number = port.container_port.to_string();
                let addr = join_host_port(pod_ip, &port_number);

                let mut labels = base.clone();
                labels.insert(LBL_POD_CONTAINER_NAME.to_owned(), container.name.clone());
                labels.insert(LBL_POD_CONTAINER_ID.to_owned(), container_id.to_owned());
                labels.insert(LBL_POD_CONTAINER_IMAGE.to_owned(), image.to_owned());
                labels.insert(LBL_POD_CONTAINER_PORT_NUMBER.to_owned(), port_number);
                labels.insert(
                    LBL_POD_CONTAINER_PORT_NAME.to_owned(),
                    port.name.clone().unwrap_or_default(),
                );
                labels.insert(
                    LBL_POD_CONTAINER_PORT_PROTOCOL.to_owned(),
                    port.protocol.clone().unwrap_or_default(),
                );
                labels.insert(
                    LBL_POD_CONTAINER_INIT.to_owned(),
                    bool_str(is_init).to_owned(),
                );
                groups.push(TargetGroup {
                    targets: vec![addr],
                    labels,
                });
            }
        }
    }

    groups.sort_by(|a, b| {
        a.targets
            .cmp(&b.targets)
            .then_with(|| a.labels.cmp(&b.labels))
    });
    groups
}

/// One target group per endpoint/port pair of every slice, joined with the
/// owning service and the backing pods. Port of `buildEndpointSlice`.
#[must_use]
pub fn endpointslice_target_groups<S1: BuildHasher, S2: BuildHasher, S3: BuildHasher>(
    slices: &[Arc<EndpointSlice>],
    services: &HashMap<(&str, &str), &Arc<Service>, S1>,
    pods: &HashMap<(&str, &str), &Arc<Pod>, S2>,
    nodes: Option<&HashMap<&str, &Arc<Node>, S3>>,
) -> Vec<TargetGroup> {
    let mut groups = Vec::with_capacity(slices.len());

    for slice in slices {
        let namespace = slice.metadata.namespace.as_deref().unwrap_or("");

        let mut slice_labels = BTreeMap::new();
        slice_labels.insert(LBL_NAMESPACE.to_owned(), namespace.to_owned());
        slice_labels.insert(LBL_ES_ADDRESS_TYPE.to_owned(), slice.address_type.clone());
        add_object_meta_labels(&mut slice_labels, &slice.metadata, "endpointslice", true);

        // Owning service via the service-name slice label.
        let service = slice
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(SERVICE_NAME_LABEL))
            .and_then(|service_name| services.get(&(namespace, service_name.as_str())));
        if let Some(service) = service {
            slice_labels.insert(
                LBL_NAMESPACE.to_owned(),
                service.metadata.namespace.clone().unwrap_or_default(),
            );
            add_object_meta_labels(&mut slice_labels, &service.metadata, "service", true);
        }

        // The secondary slice of a dual-stack service would duplicate the
        // primary slice's targets; like Prometheus, it yields an empty group.
        if service.is_some_and(|service| non_primary_ip_family_slice(service, slice)) {
            continue;
        }

        // Tracks, per referenced pod, the container ports already emitted so
        // additional pod ports can be added afterwards. Borrowed keys avoid
        // cloning (namespace, name) on every endpoint × port.
        let mut seen_pods: HashMap<(&str, &str), Vec<i32>, _> =
            HashMap::with_hasher(std::hash::BuildHasherDefault::<crate::hash::FxHasher>::default());

        let ports = slice.ports.as_deref().unwrap_or_default();
        for endpoint in slice.endpoints.as_deref().unwrap_or_default() {
            for port in ports {
                for addr in &endpoint.addresses {
                    let mut labels = slice_labels.clone();
                    let address = build_endpoint_target(
                        &mut labels,
                        addr,
                        endpoint,
                        port,
                        pods,
                        nodes,
                        &mut seen_pods,
                    );
                    groups.push(TargetGroup {
                        targets: vec![address],
                        labels,
                    });
                }
            }
        }

        // Additional targets for pod container ports the slice did not cover.
        for (&pod_key, service_ports) in &seen_pods {
            let Some(pod) = pods.get(&pod_key) else {
                continue;
            };
            let pod_ip = pod
                .status
                .as_ref()
                .and_then(|s| s.pod_ip.as_deref())
                .unwrap_or("");
            if pod_ip.is_empty() {
                continue;
            }

            // Build `slice_labels + full_pod_labels` once per pod that actually
            // has at least one uncovered container port.
            let mut merged_base: Option<BTreeMap<String, String>> = None;
            for (container, is_init) in all_containers(pod) {
                for cport in container.ports.as_deref().unwrap_or_default() {
                    if service_ports.contains(&cport.container_port) {
                        continue;
                    }
                    let base = merged_base.get_or_insert_with(|| {
                        let mut base = slice_labels.clone();
                        insert_pod_labels(&mut base, pod, true);
                        base
                    });
                    let port_number = cport.container_port.to_string();
                    let addr = join_host_port(pod_ip, &port_number);

                    let mut labels = base.clone();
                    insert_container_port_labels(
                        &mut labels,
                        container,
                        is_init,
                        cport,
                        port_number,
                    );
                    groups.push(TargetGroup {
                        targets: vec![addr],
                        labels,
                    });
                }
            }
        }
    }

    groups.sort_by(|a, b| {
        a.targets
            .cmp(&b.targets)
            .then_with(|| a.labels.cmp(&b.labels))
    });
    groups
}

/// Whether `slice` is the secondary slice of a dual-stack service: its
/// address type is not the service's primary IP family. Port of
/// `nonPrimaryIPFamilySlice` in Prometheus' endpointslice discovery.
fn non_primary_ip_family_slice(service: &Service, slice: &EndpointSlice) -> bool {
    let Some(spec) = &service.spec else {
        return false;
    };
    if !matches!(
        spec.ip_family_policy.as_deref(),
        Some("PreferDualStack" | "RequireDualStack")
    ) {
        return false;
    }
    spec.ip_families
        .as_deref()
        .and_then(<[String]>::first)
        .is_some_and(|primary| *primary != slice.address_type)
}

fn insert_container_port_labels(
    labels: &mut BTreeMap<String, String>,
    container: &Container,
    is_init: bool,
    cport: &k8s_openapi::api::core::v1::ContainerPort,
    port_number: String,
) {
    labels.insert(LBL_POD_CONTAINER_NAME.to_owned(), container.name.clone());
    labels.insert(
        LBL_POD_CONTAINER_IMAGE.to_owned(),
        container.image.clone().unwrap_or_default(),
    );
    labels.insert(
        LBL_POD_CONTAINER_PORT_NAME.to_owned(),
        cport.name.clone().unwrap_or_default(),
    );
    labels.insert(LBL_POD_CONTAINER_PORT_NUMBER.to_owned(), port_number);
    labels.insert(
        LBL_POD_CONTAINER_PORT_PROTOCOL.to_owned(),
        cport.protocol.clone().unwrap_or_default(),
    );
    labels.insert(
        LBL_POD_CONTAINER_INIT.to_owned(),
        bool_str(is_init).to_owned(),
    );
}

/// Fill in one endpoint/port target's endpoint, node and (for `Pod`
/// targetRefs) pod/container labels; records the port against the pod in
/// `seen_pods` and returns the resolved target address. Port of the `add`
/// closure in `buildEndpointSlice`.
#[expect(
    clippy::too_many_lines,
    reason = "faithful port of the Go `add` closure; splitting it would obscure the mapping"
)]
fn build_endpoint_target<'a, S1: BuildHasher, S2: BuildHasher, S3: BuildHasher>(
    labels: &mut BTreeMap<String, String>,
    addr: &str,
    endpoint: &Endpoint,
    port: &EndpointPort,
    pods: &HashMap<(&'a str, &'a str), &'a Arc<Pod>, S1>,
    nodes: Option<&HashMap<&str, &Arc<Node>, S2>>,
    seen_pods: &mut HashMap<(&'a str, &'a str), Vec<i32>, S3>,
) -> String {
    let port_str = port.port.map(|number| number.to_string());
    let address = match &port_str {
        Some(number) => join_host_port(addr, number),
        None => addr.to_owned(),
    };

    if let Some(name) = &port.name {
        labels.insert(LBL_ES_PORT_NAME.to_owned(), name.clone());
    }
    if let Some(protocol) = &port.protocol {
        labels.insert(LBL_ES_PORT_PROTOCOL.to_owned(), protocol.clone());
    }
    if let Some(number) = &port_str {
        labels.insert(LBL_ES_PORT.to_owned(), number.clone());
    }
    if let Some(app_protocol) = &port.app_protocol {
        labels.insert(LBL_ES_PORT_APP_PROTOCOL.to_owned(), app_protocol.clone());
    }

    if let Some(conditions) = &endpoint.conditions {
        if let Some(ready) = conditions.ready {
            labels.insert(LBL_ES_COND_READY.to_owned(), bool_str(ready).to_owned());
        }
        if let Some(serving) = conditions.serving {
            labels.insert(LBL_ES_COND_SERVING.to_owned(), bool_str(serving).to_owned());
        }
        if let Some(terminating) = conditions.terminating {
            labels.insert(
                LBL_ES_COND_TERMINATING.to_owned(),
                bool_str(terminating).to_owned(),
            );
        }
    }

    if let Some(hostname) = &endpoint.hostname {
        labels.insert(LBL_ES_HOSTNAME.to_owned(), hostname.clone());
    }

    if let Some(target_ref) = &endpoint.target_ref {
        labels.insert(
            LBL_ES_TARGET_KIND.to_owned(),
            target_ref.kind.clone().unwrap_or_default(),
        );
        labels.insert(
            LBL_ES_TARGET_NAME.to_owned(),
            target_ref.name.clone().unwrap_or_default(),
        );
    }

    if let Some(node_name) = &endpoint.node_name {
        labels.insert(LBL_ES_NODE_NAME.to_owned(), node_name.clone());
    }
    if let Some(zone) = &endpoint.zone {
        labels.insert(LBL_ES_ZONE.to_owned(), zone.clone());
    }

    if let Some(topology) = &endpoint.deprecated_topology {
        for (key, value) in topology {
            let sanitized = sanitize_label_name(key);
            labels.insert(
                prefixed_key(
                    META_PREFIX,
                    "endpointslice_endpoint_topology_",
                    "",
                    &sanitized,
                ),
                value.clone(),
            );
            labels.insert(
                prefixed_key(
                    META_PREFIX,
                    "endpointslice_endpoint_topology_present_",
                    "",
                    &sanitized,
                ),
                "true".to_owned(),
            );
        }
    }

    // Node metadata: from the targetRef when it is a Node, otherwise from the
    // endpoint's node name.
    if nodes.is_some() {
        match &endpoint.target_ref {
            Some(target_ref) if target_ref.kind.as_deref() == Some("Node") => {
                add_node_labels(labels, nodes, target_ref.name.as_deref());
            }
            _ => add_node_labels(labels, nodes, endpoint.node_name.as_deref()),
        }
    }

    // Pod join: only for Pod targetRefs found in the store, keyed by
    // (namespace, name) as `resolvePodRef` does via `namespacedName`.
    let pod = endpoint.target_ref.as_ref().and_then(|target_ref| {
        if target_ref.kind.as_deref() != Some("Pod") {
            return None;
        }
        let ns = target_ref.namespace.as_deref()?;
        let name = target_ref.name.as_deref()?;
        pods.get(&(ns, name)).copied()
    });

    let Some(pod) = pod else {
        return address;
    };
    let ns = pod.metadata.namespace.as_deref().unwrap_or("");
    let name = pod.metadata.name.as_deref().unwrap_or("");

    // Merge the full pod label set (target labels win on conflict, matching
    // `target.Merge(podLabels(...))` where the receiver takes precedence).
    insert_pod_labels(labels, pod, false);

    // Container/port labels: the container whose port matches this endpoint
    // port number. Like Prometheus, the last matching container wins (init
    // containers come last). Unlike the pod role, no container ID is set.
    let matched = port.port.and_then(|port_number| {
        all_containers(pod)
            .filter_map(|(container, is_init)| {
                container
                    .ports
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .find(|cport| cport.container_port == port_number)
                    .map(|cport| (container, is_init, cport))
            })
            .last()
    });
    if let Some((container, is_init, cport)) = matched {
        labels.insert(LBL_POD_CONTAINER_NAME.to_owned(), container.name.clone());
        labels.insert(
            LBL_POD_CONTAINER_IMAGE.to_owned(),
            container.image.clone().unwrap_or_default(),
        );
        labels.insert(
            LBL_POD_CONTAINER_PORT_NAME.to_owned(),
            cport.name.clone().unwrap_or_default(),
        );
        if let Some(number) = &port_str {
            labels.insert(LBL_POD_CONTAINER_PORT_NUMBER.to_owned(), number.clone());
        }
        labels.insert(
            LBL_POD_CONTAINER_PORT_PROTOCOL.to_owned(),
            cport.protocol.clone().unwrap_or_default(),
        );
        labels.insert(
            LBL_POD_CONTAINER_INIT.to_owned(),
            bool_str(is_init).to_owned(),
        );
    }

    // Record the port so additional (uncovered) ports can be added later.
    seen_pods.entry((ns, name)).or_default().extend(port.port);
    address
}

#[cfg(test)]
mod tests {
    use k8s_openapi::{
        api::{
            core::v1::{
                ContainerPort,
                ContainerStatus,
                ObjectReference,
                PodCondition,
                PodSpec,
                PodStatus,
                ServiceSpec,
            },
            discovery::v1::EndpointConditions,
        },
        apimachinery::pkg::apis::meta::v1::OwnerReference,
    };

    use super::*;

    fn container(name: &str, image: &str, ports: Vec<ContainerPort>) -> Container {
        Container {
            name: name.to_owned(),
            image: Some(image.to_owned()),
            ports: if ports.is_empty() { None } else { Some(ports) },
            ..Default::default()
        }
    }

    fn port(name: &str, number: i32, protocol: &str) -> ContainerPort {
        ContainerPort {
            name: Some(name.to_owned()),
            container_port: number,
            protocol: Some(protocol.to_owned()),
            ..Default::default()
        }
    }

    fn labels_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// Pod: 2 labels (one dotted key), 1 annotation, a controller owner ref,
    /// ready condition, a regular container with two ports, a portless
    /// container, and an init container with a port.
    fn sample_pod() -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some("web-0".to_owned()),
                namespace: Some("default".to_owned()),
                uid: Some("uid-123".to_owned()),
                labels: Some(labels_map(&[
                    ("app.kubernetes.io/name", "web"),
                    ("tier", "frontend"),
                ])),
                annotations: Some(labels_map(&[("prometheus.io/scrape", "true")])),
                owner_references: Some(vec![OwnerReference {
                    kind: "ReplicaSet".to_owned(),
                    name: "web".to_owned(),
                    controller: Some(true),
                    ..Default::default()
                }]),
                ..Default::default()
            },
            spec: Some(PodSpec {
                node_name: Some("node-a".to_owned()),
                containers: vec![
                    container(
                        "app",
                        "app:1",
                        vec![port("http", 8080, "TCP"), port("metrics", 9090, "TCP")],
                    ),
                    container("sidecar", "side:1", vec![]),
                ],
                init_containers: Some(vec![container(
                    "init",
                    "init:1",
                    vec![port("boot", 7000, "TCP")],
                )]),
                ..Default::default()
            }),
            status: Some(PodStatus {
                pod_ip: Some("10.0.0.5".to_owned()),
                host_ip: Some("192.168.1.1".to_owned()),
                phase: Some("Running".to_owned()),
                conditions: Some(vec![PodCondition {
                    type_: "Ready".to_owned(),
                    status: "True".to_owned(),
                    ..Default::default()
                }]),
                container_statuses: Some(vec![ContainerStatus {
                    name: "app".to_owned(),
                    container_id: Some("containerd://abc".to_owned()),
                    image: "app:1".to_owned(),
                    image_id: String::new(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
        }
    }

    const NO_NODES: Option<&HashMap<&str, &Arc<Node>>> = None;

    fn find<'a>(groups: &'a [TargetGroup], address: &str) -> &'a TargetGroup {
        groups
            .iter()
            .find(|g| g.targets == [address.to_owned()])
            .unwrap_or_else(|| panic!("no target group for {address}"))
    }

    #[test]
    fn pod_group_and_container_labels() {
        let pod = Arc::new(sample_pod());
        let groups = pod_target_groups(&[pod], NO_NODES);

        // 2 ports on app + 1 portless sidecar + 1 init port = 4 targets.
        assert_eq!(groups.len(), 4);

        let http = find(&groups, "10.0.0.5:8080");
        let l = &http.labels;
        assert_eq!(l[&format!("{META_PREFIX}namespace")], "default");
        assert_eq!(l[&format!("{META_PREFIX}pod_name")], "web-0");
        assert_eq!(l[&format!("{META_PREFIX}pod_ip")], "10.0.0.5");
        assert_eq!(l[&format!("{META_PREFIX}pod_ready")], "true");
        assert_eq!(l[&format!("{META_PREFIX}pod_phase")], "Running");
        assert_eq!(l[&format!("{META_PREFIX}pod_node_name")], "node-a");
        assert_eq!(l[&format!("{META_PREFIX}pod_host_ip")], "192.168.1.1");
        assert_eq!(l[&format!("{META_PREFIX}pod_uid")], "uid-123");
        assert_eq!(
            l[&format!("{META_PREFIX}pod_controller_kind")],
            "ReplicaSet"
        );
        assert_eq!(l[&format!("{META_PREFIX}pod_controller_name")], "web");
        assert_eq!(l[&format!("{META_PREFIX}pod_container_name")], "app");
        assert_eq!(
            l[&format!("{META_PREFIX}pod_container_id")],
            "containerd://abc"
        );
        assert_eq!(l[&format!("{META_PREFIX}pod_container_image")], "app:1");
        assert_eq!(l[&format!("{META_PREFIX}pod_container_port_name")], "http");
        assert_eq!(
            l[&format!("{META_PREFIX}pod_container_port_number")],
            "8080"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}pod_container_port_protocol")],
            "TCP"
        );
        assert_eq!(l[&format!("{META_PREFIX}pod_container_init")], "false");
    }

    #[test]
    fn dotted_label_keys_are_sanitized() {
        let pod = Arc::new(sample_pod());
        let groups = pod_target_groups(&[pod], NO_NODES);
        let l = &find(&groups, "10.0.0.5:8080").labels;
        assert_eq!(
            l[&format!("{META_PREFIX}pod_label_app_kubernetes_io_name")],
            "web"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}pod_labelpresent_app_kubernetes_io_name")],
            "true"
        );
        assert_eq!(l[&format!("{META_PREFIX}pod_label_tier")], "frontend");
        assert_eq!(
            l[&format!("{META_PREFIX}pod_annotation_prometheus_io_scrape")],
            "true"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}pod_annotationpresent_prometheus_io_scrape")],
            "true"
        );
    }

    #[test]
    fn portless_container_uses_pod_ip_without_port() {
        let pod = Arc::new(sample_pod());
        let groups = pod_target_groups(&[pod], NO_NODES);
        let g = find(&groups, "10.0.0.5");
        assert_eq!(
            g.labels[&format!("{META_PREFIX}pod_container_name")],
            "sidecar"
        );
        // No port labels for a portless container.
        assert!(
            !g.labels
                .contains_key(&format!("{META_PREFIX}pod_container_port_number"))
        );
    }

    #[test]
    fn init_container_flagged_and_addressed() {
        let pod = Arc::new(sample_pod());
        let groups = pod_target_groups(&[pod], NO_NODES);
        let g = find(&groups, "10.0.0.5:7000");
        assert_eq!(
            g.labels[&format!("{META_PREFIX}pod_container_name")],
            "init"
        );
        assert_eq!(
            g.labels[&format!("{META_PREFIX}pod_container_init")],
            "true"
        );
        // Init container has no status entry, so container id is empty.
        assert_eq!(g.labels[&format!("{META_PREFIX}pod_container_id")], "");
    }

    #[test]
    fn pods_without_ip_are_skipped() {
        let mut pod = sample_pod();
        pod.status.as_mut().unwrap().pod_ip = None;
        let groups = pod_target_groups(&[Arc::new(pod)], NO_NODES);
        assert_eq!(groups, Vec::<TargetGroup>::new());
    }

    #[test]
    fn ipv6_pod_ip_is_bracketed() {
        let mut pod = sample_pod();
        pod.status.as_mut().unwrap().pod_ip = Some("fd00::1".to_owned());
        let groups = pod_target_groups(&[Arc::new(pod)], NO_NODES);
        assert!(
            groups
                .iter()
                .any(|g| g.targets == ["[fd00::1]:8080".to_owned()])
        );
    }

    #[test]
    fn node_metadata_attached_and_filters_missing_nodes() {
        let pod = Arc::new(sample_pod());
        let node = Arc::new(Node {
            metadata: ObjectMeta {
                name: Some("node-a".to_owned()),
                labels: Some(labels_map(&[("topology.kubernetes.io/zone", "eu-1")])),
                ..Default::default()
            },
            ..Default::default()
        });
        let nodes: HashMap<&str, &Arc<Node>> = [("node-a", &node)].into_iter().collect();

        let groups = pod_target_groups(std::slice::from_ref(&pod), Some(&nodes));
        let l = &find(&groups, "10.0.0.5:8080").labels;
        assert_eq!(l[&format!("{META_PREFIX}node_name")], "node-a");
        assert_eq!(
            l[&format!("{META_PREFIX}node_label_topology_kubernetes_io_zone")],
            "eu-1"
        );

        // A pod on a node absent from the store is dropped entirely.
        let empty: HashMap<&str, &Arc<Node>> = HashMap::new();
        assert_eq!(
            pod_target_groups(&[pod], Some(&empty)),
            Vec::<TargetGroup>::new()
        );
    }

    fn endpoint_port(name: &str, number: i32) -> EndpointPort {
        EndpointPort {
            name: Some(name.to_owned()),
            port: Some(number),
            protocol: Some("TCP".to_owned()),
            ..Default::default()
        }
    }

    fn sample_service() -> Service {
        Service {
            metadata: ObjectMeta {
                name: Some("web".to_owned()),
                namespace: Some("default".to_owned()),
                labels: Some(labels_map(&[("team", "core")])),
                ..Default::default()
            },
            spec: Some(ServiceSpec::default()),
            ..Default::default()
        }
    }

    fn sample_slice() -> EndpointSlice {
        EndpointSlice {
            metadata: ObjectMeta {
                name: Some("web-abcde".to_owned()),
                namespace: Some("default".to_owned()),
                labels: Some(labels_map(&[(SERVICE_NAME_LABEL, "web")])),
                ..Default::default()
            },
            address_type: "IPv4".to_owned(),
            endpoints: Some(vec![
                Endpoint {
                    addresses: vec!["10.0.0.5".to_owned()],
                    conditions: Some(EndpointConditions {
                        ready: Some(true),
                        serving: Some(true),
                        terminating: None,
                    }),
                    hostname: Some("web-0".to_owned()),
                    node_name: Some("node-a".to_owned()),
                    zone: Some("eu-1".to_owned()),
                    target_ref: Some(ObjectReference {
                        kind: Some("Pod".to_owned()),
                        name: Some("web-0".to_owned()),
                        namespace: Some("default".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Endpoint {
                    addresses: vec!["10.0.0.6".to_owned()],
                    conditions: Some(EndpointConditions {
                        ready: Some(false),
                        serving: None,
                        terminating: None,
                    }),
                    ..Default::default()
                },
            ]),
            ports: Some(vec![endpoint_port("http", 8080)]),
        }
    }

    fn slice_groups_with(include_service: bool, include_pod: bool) -> Vec<TargetGroup> {
        let service = Arc::new(sample_service());
        let pod = Arc::new(sample_pod());
        let mut services: HashMap<(&str, &str), &Arc<Service>> = HashMap::new();
        if include_service {
            services.insert(("default", "web"), &service);
        }
        let mut pods: HashMap<(&str, &str), &Arc<Pod>> = HashMap::new();
        if include_pod {
            pods.insert(("default", "web-0"), &pod);
        }
        endpointslice_target_groups(&[Arc::new(sample_slice())], &services, &pods, NO_NODES)
    }

    #[test]
    fn endpointslice_core_labels() {
        let groups = slice_groups_with(true, true);

        let g = find(&groups, "10.0.0.5:8080");
        let l = &g.labels;
        assert_eq!(l[&format!("{META_PREFIX}namespace")], "default");
        assert_eq!(l[&format!("{META_PREFIX}endpointslice_name")], "web-abcde");
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_address_type")],
            "IPv4"
        );
        assert_eq!(l[&format!("{META_PREFIX}endpointslice_port_name")], "http");
        assert_eq!(l[&format!("{META_PREFIX}endpointslice_port")], "8080");
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_port_protocol")],
            "TCP"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_endpoint_conditions_ready")],
            "true"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_endpoint_conditions_serving")],
            "true"
        );
        // Terminating condition was nil, so its label is absent.
        assert!(!l.contains_key(&format!(
            "{META_PREFIX}endpointslice_endpoint_conditions_terminating"
        )));
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_endpoint_hostname")],
            "web-0"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_endpoint_node_name")],
            "node-a"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_endpoint_zone")],
            "eu-1"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_address_target_kind")],
            "Pod"
        );
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_address_target_name")],
            "web-0"
        );
    }

    #[test]
    fn endpointslice_service_labels() {
        let groups = slice_groups_with(true, true);
        let l = &find(&groups, "10.0.0.5:8080").labels;
        assert_eq!(l[&format!("{META_PREFIX}service_name")], "web");
        assert_eq!(l[&format!("{META_PREFIX}service_label_team")], "core");
        assert_eq!(
            l[&format!("{META_PREFIX}service_labelpresent_team")],
            "true"
        );
    }

    #[test]
    fn endpointslice_pod_join_and_container_port() {
        let groups = slice_groups_with(true, true);
        let l = &find(&groups, "10.0.0.5:8080").labels;
        // Full pod label set is merged in.
        assert_eq!(l[&format!("{META_PREFIX}pod_name")], "web-0");
        assert_eq!(l[&format!("{META_PREFIX}pod_phase")], "Running");
        assert_eq!(l[&format!("{META_PREFIX}pod_label_tier")], "frontend");
        // Container matched by port number 8080.
        assert_eq!(l[&format!("{META_PREFIX}pod_container_name")], "app");
        assert_eq!(l[&format!("{META_PREFIX}pod_container_port_name")], "http");
        assert_eq!(
            l[&format!("{META_PREFIX}pod_container_port_number")],
            "8080"
        );
        assert_eq!(l[&format!("{META_PREFIX}pod_container_init")], "false");
    }

    #[test]
    fn endpointslice_adds_additional_pod_ports() {
        let groups = slice_groups_with(true, true);
        // Slice only covered 8080; the pod's 9090 and init 7000 are added.
        let extra = find(&groups, "10.0.0.5:9090");
        assert_eq!(
            extra.labels[&format!("{META_PREFIX}pod_container_port_name")],
            "metrics"
        );
        // Additional ports carry no endpoint labels.
        assert!(!extra.labels.contains_key(&format!(
            "{META_PREFIX}endpointslice_endpoint_conditions_ready"
        )));
        assert!(
            groups
                .iter()
                .any(|g| g.targets == ["10.0.0.5:7000".to_owned()])
        );
    }

    #[test]
    fn endpointslice_targets_carry_no_container_id_and_extra_ports_no_node_labels() {
        let service = Arc::new(sample_service());
        let pod = Arc::new(sample_pod());
        let node = Arc::new(Node {
            metadata: ObjectMeta {
                name: Some("node-a".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        });
        let services = HashMap::from([(("default", "web"), &service)]);
        let pods = HashMap::from([(("default", "web-0"), &pod)]);
        let nodes: HashMap<&str, &Arc<Node>> = HashMap::from([("node-a", &node)]);
        let groups = endpointslice_target_groups(
            &[Arc::new(sample_slice())],
            &services,
            &pods,
            Some(&nodes),
        );

        // The container ID is a pod-role label only.
        let endpoint = &find(&groups, "10.0.0.5:8080").labels;
        assert!(!endpoint.contains_key(&format!("{META_PREFIX}pod_container_id")));
        assert_eq!(endpoint[&format!("{META_PREFIX}node_name")], "node-a");

        // Extra pod-port targets get pod labels but no node metadata.
        let extra = &find(&groups, "10.0.0.5:9090").labels;
        assert!(!extra.contains_key(&format!("{META_PREFIX}pod_container_id")));
        assert!(!extra.contains_key(&format!("{META_PREFIX}node_name")));
        assert_eq!(extra[&format!("{META_PREFIX}pod_name")], "web-0");
    }

    #[test]
    fn endpointslice_port_matches_the_last_declaring_container() {
        let service = Arc::new(sample_service());
        let mut pod = sample_pod();
        // A native sidecar (init container) declares the same port as `app`.
        pod.spec.as_mut().expect("spec").init_containers = Some(vec![container(
            "proxy",
            "proxy:1",
            vec![port("proxy-http", 8080, "TCP")],
        )]);
        let pod = Arc::new(pod);
        let services = HashMap::from([(("default", "web"), &service)]);
        let pods = HashMap::from([(("default", "web-0"), &pod)]);
        let groups =
            endpointslice_target_groups(&[Arc::new(sample_slice())], &services, &pods, NO_NODES);
        let l = &find(&groups, "10.0.0.5:8080").labels;
        assert_eq!(l[&format!("{META_PREFIX}pod_container_name")], "proxy");
        assert_eq!(
            l[&format!("{META_PREFIX}pod_container_port_name")],
            "proxy-http"
        );
        assert_eq!(l[&format!("{META_PREFIX}pod_container_init")], "true");
    }

    #[test]
    fn secondary_slice_of_a_dual_stack_service_has_no_targets() {
        let mut service = sample_service();
        service.spec = Some(ServiceSpec {
            ip_family_policy: Some("PreferDualStack".to_owned()),
            ip_families: Some(vec!["IPv4".to_owned(), "IPv6".to_owned()]),
            ..ServiceSpec::default()
        });
        let service = Arc::new(service);
        let services = HashMap::from([(("default", "web"), &service)]);
        let pod = Arc::new(sample_pod());
        let pods = HashMap::from([(("default", "web-0"), &pod)]);

        let mut v6 = sample_slice();
        v6.metadata.name = Some("web-v6".to_owned());
        v6.address_type = "IPv6".to_owned();
        for endpoint in v6.endpoints.as_mut().expect("endpoints") {
            endpoint.addresses = vec!["fd00::5".to_owned()];
        }
        let groups = endpointslice_target_groups(
            &[Arc::new(sample_slice()), Arc::new(v6.clone())],
            &services,
            &pods,
            NO_NODES,
        );
        assert!(
            groups
                .iter()
                .any(|g| g.targets == ["10.0.0.5:8080".to_owned()])
        );
        assert!(groups.iter().all(|g| !g.targets[0].starts_with("[fd00")));
        // The extra pod-port target is not duplicated by the IPv6 slice.
        assert_eq!(
            groups
                .iter()
                .filter(|g| g.targets == ["10.0.0.5:9090".to_owned()])
                .count(),
            1
        );

        // Single-stack services keep every slice.
        let single = Arc::new(sample_service());
        let services = HashMap::from([(("default", "web"), &single)]);
        let groups = endpointslice_target_groups(&[Arc::new(v6)], &services, &pods, NO_NODES);
        assert!(
            groups
                .iter()
                .any(|g| g.targets == ["[fd00::5]:8080".to_owned()])
        );
    }

    #[test]
    fn endpointslice_missing_service_degrades_gracefully() {
        let groups = slice_groups_with(false, true);
        let l = &find(&groups, "10.0.0.5:8080").labels;
        assert!(!l.contains_key(&format!("{META_PREFIX}service_name")));
        // Endpoint and pod labels are still present.
        assert_eq!(l[&format!("{META_PREFIX}endpointslice_port_name")], "http");
        assert_eq!(l[&format!("{META_PREFIX}pod_name")], "web-0");
    }

    #[test]
    fn endpointslice_missing_pod_degrades_gracefully() {
        let groups = slice_groups_with(true, false);
        let l = &find(&groups, "10.0.0.5:8080").labels;
        // Endpoint/service labels present, pod labels absent.
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_address_target_name")],
            "web-0"
        );
        assert_eq!(l[&format!("{META_PREFIX}service_name")], "web");
        assert!(!l.contains_key(&format!("{META_PREFIX}pod_name")));
    }

    #[test]
    fn endpointslice_second_endpoint_condition_only_when_present() {
        let groups = slice_groups_with(true, true);
        let l = &find(&groups, "10.0.0.6:8080").labels;
        assert_eq!(
            l[&format!("{META_PREFIX}endpointslice_endpoint_conditions_ready")],
            "false"
        );
        assert!(!l.contains_key(&format!(
            "{META_PREFIX}endpointslice_endpoint_conditions_serving"
        )));
        // No targetRef on this endpoint, so no pod labels.
        assert!(!l.contains_key(&format!("{META_PREFIX}pod_name")));
    }
}
