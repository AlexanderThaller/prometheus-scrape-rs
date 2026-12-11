#!/usr/bin/env bash
# Local integration suite: a single-node k3s cluster in a container, Mimir and
# ClickHouse as remote-write receivers, a handful of real exporters, and four
# agents scraping the same targets:
#
#   rs-rw1    prometheus-scrape-rs, remote-write 1.0 -> Mimir + ClickHouse
#   rs-rw2    prometheus-scrape-rs, remote-write 2.0 -> Mimir
#   prom-rw1  Prometheus --agent,   remote-write 1.0 -> Mimir + ClickHouse
#   prom-rw2  Prometheus --agent,   remote-write 2.0 -> Mimir
#
# Every agent writes to its own Mimir tenant (and ClickHouse table), so the
# tests in integration/tests/ can compare what each one stored.
#
#   integration/run.sh up      create the cluster, build + load the image, deploy
#   integration/run.sh test    run the comparison tests against a running cluster
#   integration/run.sh all     up, test, and down unless KEEP=1
#   integration/run.sh usage [seconds]
#                              measure each agent's CPU and memory (default 1800s)
#   integration/run.sh reload  rebuild + reload only the agent image
#   integration/run.sh down    delete the cluster container
#   integration/run.sh kubectl ...   kubectl against the test cluster
#
# Environment:
#   CONTAINER_RUNTIME  podman (default) or docker
#   PRS_IMAGE          use this agent image instead of building one with Bazel
#                      (must be pullable by the cluster, or present locally)
#   KEEP=1             `all` leaves the cluster running afterwards
#   WARMUP             seconds of data to collect before testing, and of agent
#                      uptime before `usage` starts measuring (default 180)
#   USAGE=<seconds>    `all` also measures CPU and memory for that long,
#                      after the tests
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
state="$here/.state"
mkdir -p "$state"

runtime=${CONTAINER_RUNTIME:-podman}
name=prs-integration
k3s_image=docker.io/rancher/k3s:v1.37.1-k3s1
local_image=localhost/prometheus-scrape-rs:integration

# Host ports. The cluster API and the two receivers are published on
# localhost only; the tests read Mimir and ClickHouse through them.
api_port=${API_PORT:-26443}
mimir_port=${MIMIR_PORT:-29009}
clickhouse_port=${CLICKHOUSE_PORT:-28123}

export KUBECONFIG="$state/kubeconfig"

log() { printf '\033[1m==> %s\033[0m\n' "$*" >&2; }

kc() { kubectl --kubeconfig "$KUBECONFIG" "$@"; }

cluster_up() {
  if "$runtime" container exists "$name" 2>/dev/null \
    || "$runtime" inspect "$name" >/dev/null 2>&1; then
    log "cluster container $name already exists, reusing it"
    "$runtime" start "$name" >/dev/null
  else
    log "starting k3s ($k3s_image)"
    # The cgroup dance moves the container's init into a child cgroup so k3s
    # can enable controllers on the root one (cgroup v2, rootless podman).
    # pgo-corpus is mounted for the fixtures exporter, which serves the
    # committed scrape bodies unchanged.
    "$runtime" run -d --name "$name" --hostname "$name" --privileged \
      --tmpfs /run --tmpfs /var/run \
      -v /var/lib/kubelet -v /var/lib/cni -v /var/log \
      -v "$repo/pgo-corpus:/fixtures:ro" \
      -p "127.0.0.1:$api_port:6443" \
      -p "127.0.0.1:$mimir_port:30009" \
      -p "127.0.0.1:$clickhouse_port:30123" \
      --entrypoint /bin/sh "$k3s_image" -c '
        mkdir -p /sys/fs/cgroup/init &&
          xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs || :
        sed -e "s/ / +/g" -e "s/^/+/" < /sys/fs/cgroup/cgroup.controllers \
          > /sys/fs/cgroup/cgroup.subtree_control
        exec /bin/k3s "$@"' k3s server \
      --disable=traefik --disable=metrics-server --disable=servicelb \
      --disable=gateway-api-crd \
      --kubelet-arg=local-storage-capacity-isolation=false \
      '--kubelet-arg=eviction-hard=imagefs.available<1%,nodefs.available<1%' \
      --tls-san=127.0.0.1 >/dev/null
  fi

  log "waiting for the API server"
  for _ in $(seq 120); do
    if "$runtime" exec "$name" test -s /etc/rancher/k3s/k3s.yaml 2>/dev/null; then
      "$runtime" exec "$name" cat /etc/rancher/k3s/k3s.yaml \
        | sed "s#https://127.0.0.1:6443#https://127.0.0.1:$api_port#" > "$KUBECONFIG"
      # The API answers before the node has registered; wait for both.
      if [[ -n "$(kc get nodes -o name 2>/dev/null)" ]]; then break; fi
    fi
    sleep 1
  done
  kc wait --for=condition=Ready node --all --timeout=180s >/dev/null
}

image_up() {
  if [[ -n "${PRS_IMAGE:-}" ]]; then
    log "using agent image $PRS_IMAGE"
    if "$runtime" image exists "$PRS_IMAGE" 2>/dev/null; then
      "$runtime" tag "$PRS_IMAGE" "$local_image"
    else
      "$runtime" pull "$PRS_IMAGE"
      "$runtime" tag "$PRS_IMAGE" "$local_image"
    fi
  else
    log "building the agent image (bazel --config=image, no PGO)"
    if [[ "$runtime" == docker ]]; then
      # oci_load drives docker directly and tags prometheus-scrape-rs:latest.
      (cd "$repo" && bazel run --config=image //image:load)
      docker tag prometheus-scrape-rs:latest "$local_image"
    else
      (cd "$repo" && bazel build --config=image //image:image)
      oci_dir=$(cd "$repo" && readlink -f "$(bazel cquery --config=image \
        --output=files //image:image 2>/dev/null)")
      id=$(podman pull -q "oci:$oci_dir")
      podman tag "$id" "$local_image"
    fi
  fi

  log "importing $local_image into the cluster"
  "$runtime" save "$local_image" \
    | "$runtime" exec -i "$name" ctr -n k8s.io images import - >/dev/null
}

render_configs() {
  # Every agent gets the same global section and scrape_configs; only
  # remote_write differs. Concatenate per agent instead of keeping four
  # copies of the scrape config in sync.
  local out="$state/configs"
  rm -rf "$out"
  mkdir -p "$out"
  for agent in rs-rw1 rs-rw2 prom-rw1 prom-rw2; do
    cat "$here/config/scrape.yml" "$here/config/remote-write/$agent.yml" \
      > "$out/$agent.yml"
  done
  kc -n integration create configmap agent-configs --from-file="$out" \
    --dry-run=client -o yaml | kc apply -f - >/dev/null
}

deploy() {
  log "deploying receivers, exporters and agents"
  kc apply -f "$here/k8s/namespace.yaml" >/dev/null
  kc apply -f "$here/k8s/mimir.yaml" -f "$here/k8s/clickhouse.yaml" >/dev/null
  kc apply -f "$here/k8s/exporters.yaml" >/dev/null
  render_configs
  kc apply -f "$here/k8s/agents.yaml" >/dev/null

  log "waiting for rollouts"
  kc -n integration rollout status deploy/mimir --timeout=300s
  kc -n integration rollout status deploy/clickhouse --timeout=300s
  for d in fixtures kube-state-metrics rs-rw1 rs-rw2 prom-rw1 prom-rw2; do
    kc -n integration rollout status "deploy/$d" --timeout=300s
  done
  kc -n integration rollout status ds/node-exporter --timeout=300s
}

reload_agents() {
  render_configs
  kc -n integration rollout restart deploy/rs-rw1 deploy/rs-rw2 \
    deploy/prom-rw1 deploy/prom-rw2 >/dev/null
  for d in rs-rw1 rs-rw2 prom-rw1 prom-rw2; do
    kc -n integration rollout status "deploy/$d" --timeout=300s
  done
}

run_tests() {
  log "running comparison tests (they first wait for ${WARMUP:-180}s of data)"
  MIMIR_URL="http://127.0.0.1:$mimir_port" \
    CLICKHOUSE_URL="http://127.0.0.1:$clickhouse_port" \
    WARMUP="${WARMUP:-180}" \
    cargo test --manifest-path "$here/Cargo.toml" --no-fail-fast -- --test-threads=4 "$@"
}

measure_usage() {
  log "measuring agent CPU and memory for ${1:-1800}s"
  DURATION="${1:-1800}" \
    cargo run --quiet --manifest-path "$here/Cargo.toml" --bin usage
}

cluster_down() {
  log "removing $name"
  "$runtime" rm -f -v "$name" >/dev/null 2>&1 || :
  rm -rf "$state"
}

cmd=${1:-}
shift || :
case "$cmd" in
  up)
    cluster_up
    image_up
    deploy
    log "cluster is up; KUBECONFIG=$KUBECONFIG"
    ;;
  reload)
    image_up
    reload_agents
    ;;
  test) run_tests "$@" ;;
  usage) measure_usage "$@" ;;
  all)
    cluster_up
    image_up
    deploy
    status=0
    run_tests "$@" || status=$?
    if [[ -n "${USAGE:-}" ]]; then measure_usage "$USAGE" || status=$?; fi
    if [[ "${KEEP:-0}" != 1 ]]; then cluster_down; fi
    exit "$status"
    ;;
  down) cluster_down ;;
  kubectl) kc "$@" ;;
  *)
    sed -n '2,31p' "$0" >&2
    exit 2
    ;;
esac
