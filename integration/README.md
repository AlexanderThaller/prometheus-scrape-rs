# Integration suite

A local, run-it-when-you-want test suite (not part of CI): prometheus-scrape-rs
and Prometheus in agent mode scrape the same real exporters inside a k3s
cluster, write to Mimir and ClickHouse, and the tests compare what each
stored. Prometheus is the reference.

```sh
integration/run.sh all             # up, test, tear down
KEEP=1 integration/run.sh all      # ... and leave the cluster running

integration/run.sh up              # cluster + image + deploy (idempotent)
integration/run.sh test            # run the tests against it
integration/run.sh test series_match   # one test (cargo test filter)
integration/run.sh reload          # rebuild the agent image, restart agents
integration/run.sh kubectl -n integration get pods
integration/run.sh down
```

Needs `podman` (or `CONTAINER_RUNTIME=docker`), `kubectl`, `bazel` and
`cargo`. The cluster is a single privileged `rancher/k3s` container named
`prs-integration`; nothing touches your normal kubeconfig. The tests wait
until every agent has `WARMUP` seconds (default 180) of data for every job, so
a fresh `all` takes about five minutes after the images are pulled.

The agent image is built from the working tree with
`bazel build --config=image //image:image` (no PGO). `PRS_IMAGE=<ref>` uses a
prebuilt image instead.

## Layout

| Agent      | Implementation       | Writes to                                  |
| ---------- | -------------------- | ------------------------------------------ |
| `rs-rw1`   | prometheus-scrape-rs | Mimir (remote-write 1.0), ClickHouse        |
| `rs-rw2`   | prometheus-scrape-rs | Mimir (remote-write 2.0)                    |
| `prom-rw1` | Prometheus `--agent` | Mimir (remote-write 1.0), ClickHouse        |
| `prom-rw2` | Prometheus `--agent` | Mimir (remote-write 2.0)                    |

Each agent writes to the Mimir tenant named after it and to its own ClickHouse
`TimeSeries` table (`metrics.rs_rw1`, `metrics.prom_rw1`, via ClickHouse's
built-in remote-write handler, basic auth). All four share
[`config/scrape.yml`](config/scrape.yml); only
[`config/remote-write/`](config/remote-write) differs.

Scrape jobs, and what each exercises:

| Job                  | Source                                   | Covers                                                    |
| -------------------- | ---------------------------------------- | --------------------------------------------------------- |
| `fixtures`           | `pgo-corpus/*.prom` served by nginx      | static values (compared exactly), text parser, `__metrics_path__` |
| `node-exporter`      | DaemonSet                                | OpenMetrics negotiation, pod SD, metric relabel drop      |
| `kube-state-metrics` | Deployment                               | EndpointSlice SD, `honor_labels`, `labelmap`              |
| `apiserver`          | k3s API server                           | HTTPS, CA file, bearer token file                         |
| `coredns`            | k3s CoreDNS                              | pod SD in another namespace                               |
| `mimir`              | Mimir's `/metrics`                       | protobuf scraping, native + classic histograms            |
| `agents`             | all four agents' `/metrics`              | native histograms only (Prometheus), agent self-metrics   |
| `clickhouse`         | ClickHouse's `/metrics`                  | another text exporter                                     |

## Tests

`tests/mimir.rs`:

- `targets_up` – every target is up for every agent, and all see the same targets.
- `series_match` – per job, both agents of a pair stored the same series
  (pairs: rs vs Prometheus on RW1, rs vs Prometheus on RW2, rs RW1 vs rs RW2).
- `native_histograms_match` – a series is a native histogram for both or neither.
- `sample_counts_match` – per series, sample counts differ by at most one.
- `fixture_values_match` – every fixture series has the same value in every tenant.
- `no_remote_write_failures` – the agents' own failure/drop counters are zero
  over their whole lifetime, start-up included.

`tests/clickhouse.rs`:

- `clickhouse_matches_mimir` – an agent's ClickHouse table and Mimir tenant
  hold exactly the same float samples.
- `clickhouse_rs_matches_prometheus` – the two ClickHouse tables hold the same series.

All comparisons look at the same two-minute window ending 20s before the
tests start. Scrape phases differ between agents, so a series only counts as
missing if one side has it at least two scrape intervals inside the window.

Failures list up to 15 examples per problem. To dig further, Mimir and
ClickHouse are published on the host while the cluster runs:

```sh
curl -H 'X-Scope-OrgID: rs-rw1' 'http://127.0.0.1:29009/prometheus/api/v1/query?query=up'
curl -u default:integration http://127.0.0.1:28123/ \
  --data-binary 'SELECT count() FROM timeSeriesTags(metrics.rs_rw1)'
```

Ports are configurable with `API_PORT`, `MIMIR_PORT` and `CLICKHOUSE_PORT`
(set them for `up` and `test` alike).
