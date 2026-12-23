# prometheus-scrape-rs

A lightweight Prometheus scraping agent in Rust: scrapes Prometheus
exposition endpoints (text format, or protobuf for native histograms) and
forwards all samples to durable remote storage via
the [remote-write 1.0 protocol](https://prometheus.io/docs/specs/prw/remote_write_spec/).
It reads a standard `prometheus.yml` and aims to be a cheap drop-in
replacement for Prometheus in agent mode.

## Usage

```sh
prometheus-scrape-rs --config.file prometheus.yml [--log.level info]
```

See [`example/prometheus.yml`](example/prometheus.yml) for a full example.

## Web endpoint

A minimal HTTP endpoint (default `0.0.0.0:9090`, `--web.listen-address`)
serves Kubernetes-style probes — there is deliberately no web UI:

- `GET /-/healthy` — liveness
- `GET /-/ready` — readiness (200 once scraping runs)
- `POST /-/reload`, `POST /-/quit` — lifecycle API, enabled with
  `--web.enable-lifecycle`; a failed reload keeps the current config
  running and returns 500, like Prometheus. SIGHUP also reloads.
  `remote_write` endpoints whose configuration is unchanged keep running
  through a reload, with everything they have queued. Likewise, scrape
  jobs whose configuration (and the `global` section) is unchanged keep
  running untouched; a changed job restarts, and each of its targets takes
  over its predecessor's series state, so `scrape_series_added` and
  staleness carry on as in Prometheus.

For drop-in use in existing Prometheus deployments (e.g. via
prometheus-operator), the server-only flags `--agent`,
`--storage.agent.path`, `--web.config.file` and `--web.route-prefix` are
accepted and ignored (hidden from `--help`).

## Supported configuration

The agent-mode subset of the Prometheus configuration format:

- `global`: `scrape_interval`, `scrape_timeout`, `external_labels`,
  `scrape_protocols`, `scrape_native_histograms`,
  `always_scrape_classic_histograms`, `metric_name_validation_scheme`,
  `metric_name_escaping_scheme`
- `scrape_configs`: `job_name`, `metrics_path`, `scheme`, `params`,
  `scrape_interval`/`scrape_timeout` overrides, `honor_labels`,
  `honor_timestamps`, `sample_limit`, `body_size_limit`, `scrape_protocols`,
  `scrape_native_histograms`, `always_scrape_classic_histograms`,
  `native_histogram_bucket_limit`, `metric_name_validation_scheme`,
  `metric_name_escaping_scheme`, `basic_auth`, `authorization`,
  `bearer_token(_file)`, `tls_config` (`insecure_skip_verify`, `ca_file`;
  no `proxy_url`: like Prometheus without it, scrapes and remote writes
  connect directly and ignore `HTTP(S)_PROXY`),
  `static_configs`, `file_sd_configs`, `kubernetes_sd_configs`,
  `relabel_configs`, `metric_relabel_configs`
- `remote_write`: `url`, `name`, `remote_timeout`, `headers`, auth as above,
  `write_relabel_configs`, `queue_config` (`capacity`, `max_shards`,
  `max_samples_per_send`, `batch_send_deadline`, `min_backoff`,
  `max_backoff`, `retry_on_http_429` (default `false`)), `protobuf_message` (`prometheus.WriteRequest` default,
  or `io.prometheus.write.v2.Request` for remote-write 2.0 with its
  symbol table — ~40-60% smaller payloads, supported by Mimir >= 2.17),
  `send_native_histograms` (default `false`)

Each endpoint queues up to `capacity * max_shards` series, the same
budget as Prometheus' per-shard buffers; scrapes arriving at a full queue
are dropped and counted in `remote_write_dropped_series_total`. A single
scrape larger than the whole budget is still accepted while the queue is
empty, so a big target is never dropped outright. Targets are
spread over `max_shards` shards, and a target's next scrape is only sent once
every request of its previous one finished, so samples of a series always
arrive in order; the requests of one large scrape still go out in parallel.

Secret files (`password_file`, `credentials_file`, `bearer_token_file`) and
`ca_file` are re-read when they change, checked at most every 5 seconds, so
rotated tokens and CA bundles take effect without a reload. A file that
becomes unreadable, or a token or CA file that becomes empty or invalid,
keeps the last good value and logs a warning; an empty `password_file` is a
valid empty Basic-auth password and is applied. Files are re-read off the
request path: a stalled read delays the rotation, never a scrape.

`body_size_limit` (`100MB`, `64MiB`, `1048576B`, or `0` to disable; as in
Prometheus, any other number needs a unit)
caps the decoded response a target may return; the body is streamed and the
scrape fails once the cap is passed. Unlike Prometheus, which defaults to no
limit, the default here is 128MiB, so a compromised or broken target cannot
push the agent out of memory.

`file_sd_configs` watch the parent directory of every `files` pattern (inotify
on Linux), as Prometheus does, so target changes apply within a fraction of a
second, including atomic rename-replace and Kubernetes ConfigMap updates.
`refresh_interval` (default `5m`) remains a periodic re-read as a fallback; if
a directory cannot be watched (it does not exist yet, inotify limits), a
warning is logged and discovery relies on that polling, retrying the watch on
each refresh.

### Native histograms and protobuf scraping

Native histograms are only exposed in the protobuf exposition format
(`application/vnd.google.protobuf;
proto=io.prometheus.client.MetricFamily; encoding=delimited`). Scrape them with
`scrape_native_histograms: true`, globally or per job, and send them with
`send_native_histograms: true` on each `remote_write` endpoint that should
receive them:

```yaml
global:
  scrape_native_histograms: true
remote_write:
  - url: http://mimir:9009/api/v1/push
    send_native_histograms: true
```

The agent then offers protobuf first in the `Accept` header (falling back to
text for targets that do not speak it) and forwards native histograms as
remote-write histogram samples, over both remote-write 1.0 and 2.0, to every
`remote_write` endpoint with `send_native_histograms: true`. As in
Prometheus, that setting defaults to `false` and an endpoint without it
drops native histograms; set both to ship them. Also as in Prometheus:

- A histogram with native buckets becomes one native histogram series; with
  `always_scrape_classic_histograms: true` its classic `_bucket`/`_sum`/
  `_count` series are kept as well. Histograms without native buckets
  (classic-only) are always ingested as classic series.
- With native histograms off, protobuf bodies are still parsed and every
  histogram is converted to its classic series.
- Native histograms are validated like Prometheus' `Histogram.Validate`
  after `metric_relabel_configs`, so a histogram that relabeling drops does
  not fail the scrape over its schema, counts or bucket limit; an invalid one
  that is kept does. As in Prometheus' parser, only the span/bucket
  consistency check (span lengths must add up to the bucket count) runs
  while parsing, before relabeling. That includes the
  schema: only exponential schemas -4 to 8 are accepted. Finer schemas (9
  to 52, which Prometheus reserves) are only reduced by Prometheus when
  `native_histogram_min_bucket_factor` is set, which is not supported here,
  so like Prometheus with the default configuration they fail the scrape.
  `native_histogram_bucket_limit` (default `0`, unlimited) reduces
  resolution until a histogram fits, and fails the scrape if it cannot.
- Staleness markers for vanished native histograms are float stale-NaN
  samples, as in Prometheus.

`scrape_protocols` accepts `PrometheusProto`, `OpenMetricsText1.0.0`,
`OpenMetricsText0.0.1`, `PrometheusText1.0.0` and `PrometheusText0.0.4`
(not Prometheus' feature-flagged `OpenMetricsText2.0.0`). The default is
Prometheus': `OpenMetricsText1.0.0`, `OpenMetricsText0.0.1`,
`PrometheusText1.0.0`, `PrometheusText0.0.4`, with `PrometheusProto` first
when native histograms are on. The response's `Content-Type` decides which
parser runs; a missing or unknown type is parsed as Prometheus text, as
before. As in Prometheus, only the media type counts: the protobuf `proto`
and `encoding` parameters are not checked. There is no
`fallback_scrape_protocol`.

OpenMetrics bodies follow Prometheus' OpenMetrics parser where it changes
the samples: timestamps are seconds (milliseconds truncated), a body must end
with `# EOF`, and `_created` lines are kept as ordinary series, which is
Prometheus' default without `created-timestamp-zero-ingestion`. Exemplars are
checked as Prometheus checks them (a malformed one fails the scrape) and then
dropped, as in every format here. Targets that offer OpenMetrics, as many
client libraries do, now answer in it instead of Prometheus text; put the
Prometheus text formats first in `scrape_protocols` to keep the previous
behaviour, `_created` series included.

In both text formats, classic histogram `le` and summary `quantile` values
are rewritten in Prometheus' canonical float form, as Prometheus 3 does:
`le="1"` becomes `le="1.0"`, `quantile="1e-5"` becomes `quantile="1e-05"`.
A series then has the same labels whichever format it was scraped in (the
protobuf parser always formatted them this way). Like Prometheus, the parser
goes by the last `# TYPE` line: `le` after `histogram`, `quantile` after
`summary`.

### UTF-8 metric and label names

As in Prometheus 3, `metric_name_validation_scheme` defaults to `utf8`: any
non-empty UTF-8 metric or label name is valid. Text format 1.0.0 spells such
names as quoted strings (`{"http.server.duration", "url.scheme"="https"}`),
as does OpenMetrics as Prometheus parses it, and the `Accept` header asks
targets for them on both 1.0.0 formats with `escaping=allow-utf-8` (`metric_name_escaping_scheme`; `underscores`, `dots`
and `values` ask the target to escape instead). Both settings exist globally
and per job and resolve like Prometheus' (a job that only sets `legacy`
validation escapes with `underscores`).

With `metric_name_validation_scheme: legacy`, names must match
`[a-zA-Z_:][a-zA-Z0-9_:]*` (metrics) and `[a-zA-Z_][a-zA-Z0-9_]*` (labels):
relabel rules writing other names fail at startup, and a scrape whose series
still carry such a name after `metric_relabel_configs` is discarded. That
check covers names from the body (text or protobuf) and target labels, so a
metric relabel rule can repair them first. `external_labels` follow the
global scheme only, as Prometheus adds them at remote write. Use it when a remote-write
receiver only accepts legacy names. Parsing UTF-8 names costs nothing for
bodies without them; a body where every line quotes its names parses about
10% slower than the same body with legacy names.

Relabeling implements the full Prometheus action set: `replace`, `keep`,
`drop`, `keepequal`, `dropequal`, `hashmod` (MD5, bit-compatible with
Prometheus), `labelmap`, `labeldrop`, `labelkeep`, `lowercase`, `uppercase`.
Unknown configuration fields are rejected at startup so unsupported setups
(e.g. `kubernetes_sd_configs`) fail loudly instead of silently not scraping.

Per-target synthetic series (`up`, `scrape_duration_seconds`,
`scrape_samples_scraped`, `scrape_samples_post_metric_relabeling`,
`scrape_series_added`) are emitted like Prometheus does. For
`scrape_series_added` every target keeps the identities of its last
successful scrape's series (one 64-bit hash per series), so the metric counts
only series new since then; failed scrapes do not reset it.

Staleness markers are **off by default** and enabled with
`--staleness.enable-tracking`. Tracking reuses those series hashes and adds
one retained (snappy compressed) scrape body per target; for most backends
the markers only duplicate what missing samples already imply. With the flag
unset no body is retained and `prometheus_scrape_rs_tracked_series` stays at
zero.

When a target disappears (or its job is removed), its markers follow
Prometheus' end-of-run staleness: they are written about two scrape
intervals later, timestamped at the first scrape that did not happen, and
skipped if the target came back meanwhile (a readiness blip or endpoint
flap). On shutdown no markers are written, so a restarted agent continues
the series.

The agent also
exposes its own self-monitoring metrics on `GET /metrics` and pushes them
via remote-write; see [docs/metrics.md](docs/metrics.md) for the full list.
A Grafana dashboard for them is in [dashboards/](dashboards/README.md).

### Kubernetes service discovery

`kubernetes_sd_configs` supports the `pod` and `endpointslice` roles — the
two prometheus-operator generates for podMonitors and serviceMonitors —
with `namespaces` (`names`, `own_namespace`) and `attach_metadata.node`.
Targets carry the standard `__meta_kubernetes_*` labels so operator
generated relabel rules work unchanged. Client configuration comes from
the environment (in-cluster service account or `KUBECONFIG`); `api_server`,
`kubeconfig_file` and `selectors` are not supported.

Required RBAC: `get`/`list`/`watch` on `pods`, `services`,
`endpointslices` (API group `discovery.k8s.io`), and `nodes` when
`attach_metadata.node` is used — the same rules the prometheus-operator
ships for Prometheus itself.

## Design notes

- **Wire format without middlemen**: the remote-write protobuf messages are
  hand-written `prost` structs with hand-rolled encoders (`src/model.rs`);
  the exposition parsers emit series directly, so a sample goes scrape body → `TimeSeries` → snappy
  compressed `WriteRequest` with no intermediate metric model.
- **Parser** (`src/parser.rs`): single-pass, byte-level, regex-free parser
  for the text exposition formats 0.0.4 and 1.0.0 (quoted UTF-8 names)
  and OpenMetrics 1.0 (timestamps in seconds, `# EOF` required); OpenMetrics
  exemplars are validated and dropped, and `le`/`quantile` values
  normalized. It accepts
  and rejects what Prometheus' text parser does: in the Prometheus format the
  comma between labels is optional, a timestamp is integer milliseconds with
  nothing after it, and a malformed `# HELP`/`# TYPE` line fails the scrape.
  `tests/upstream_parse.rs` checks it against Prometheus' own parser.
- **Protobuf parser** (`src/protobuf.rs`): decodes delimited
  `MetricFamily` messages with `prost` and converts them like Prometheus'
  protobuf parser (summaries and classic histograms expanded, native
  histograms validated and passed through).
- **Scraping** (`src/scrape.rs`): one tokio task per target with a
  deterministic per-target offset spreading scrapes over the interval. Like
  Prometheus, the offset is pinned to the wall clock, so a target restarted
  by a reload keeps its schedule. A stopped loop parks its series state for
  a successor with the same target (see `ParkingLot`).
- **Sending** (`src/remote_write.rs`): per-endpoint batching queues honoring
  `queue_config`; retries forever with exponential backoff on 5xx and
  transport errors, drops the batch on 4xx. Like Prometheus, a 429 is
  retried (honouring `Retry-After`) only with
  `queue_config.retry_on_http_429: true`; by default it drops the batch. Backpressure is
  a bounded queue; when an endpoint is down long enough that the queue
  fills, new samples for it are dropped and counted.
- **YAML** via [`serde_saphyr`](https://docs.rs/serde_saphyr) (`serde_yaml`
  is unmaintained).
- **Static glibc, not musl**: musl's `memcpy` and `memcmp` are plain scalar
  code, and parsing and encoding call them constantly. Linking glibc instead,
  which picks vectorized versions for the CPU at startup, cut the CPU time of
  the image's training workload by 34%. Linked statically it needs no base
  image either. Static glibc's usual catch is DNS, but scraping and
  remote-write resolve names with hickory, and the Kubernetes client's lookups
  need only the DNS and hosts-file support that is built into glibc.
- **mimalloc** as the allocator, for many short-lived strings on several
  threads.

## Resource usage

Measured with the [integration suite](integration/README.md#resource-usage).
Four agents scrape the same 17 targets in one k3s cluster: about 35,900
series at a 15s interval, roughly 2,400 samples/s. Each container's cgroup
was sampled every 30s for 30 minutes, starting after the agents had run for
35 minutes. The `rw1` agents send remote-write 1.0 to Mimir and to
ClickHouse; the `rw2` agents send remote-write 2.0 to Mimir only. Compare
each rs agent against the Prometheus agent with the same suffix.

| Agent | CPU avg (millicores) | CPU peak (millicores) | Working set avg (MiB) | Working set max (MiB) | RSS max (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| rs-rw1 | 4 | 7 | 99.7 | 110.1 | 106.4 |
| rs-rw2 | 3 | 5 | 55.7 | 63.6 | 61.0 |
| prom-rw1 (Prometheus v3.16.0 `--agent`) | 12 | 17 | 265.8 | 277.3 | 272.1 |
| prom-rw2 (Prometheus v3.16.0 `--agent`) | 9 | 14 | 214.9 | 221.3 | 218.1 |

The rs agents ran the PGO image CI published for commit `9d9bf1b`
(`ghcr.io/alexanderthaller/prometheus-scrape-rs:main`). Every agent's memory
rises over the first 20 minutes or so and then holds steady. For
Prometheus, the working set includes the WAL's page cache.

How usage grows from 10k to 1M series, with many small or few huge targets,
series churn and faster intervals, is in [docs/scaling.adoc](docs/scaling.adoc).

## Known gaps vs. Prometheus agent mode

- No WAL: samples buffered in memory only; a long remote-storage outage
  drops data that Prometheus agent would have kept on disk.
- Service discovery: `static_configs`, `file_sd_configs` and
  `kubernetes_sd_configs` (`pod`/`endpointslice` roles); other roles and
  SD mechanisms are rejected at startup.
- No client TLS certificates (`cert_file`/`key_file`) yet.

## Container image

Built by Bazel, in the same setup CI uses for the tests:

```sh
image/bazel.sh run //image:load        # build and load into docker/podman
image/bazel.sh build //image:image     # just build the OCI layout
```

The binary is a fully static `x86_64-unknown-linux-gnu` build (mimalloc
allocator, ring-only TLS, glibc from a pinned Debian package) compiled with the hermetic `@llvm` clang, the LTO
`deploy` profile and `-C target-cpu=x86-64-v3`. The image contains only that
binary and Mozilla's CA bundle, runs as UID 65534 and is 4.4 MB compressed. The
layer is zstd-compressed, which needs containerd 1.5, Docker 23 or newer.
Kubernetes probes are served on `:9090` (see the web endpoint section); no
shell, no UI, no writable filesystem needed.

The build is profile-guided: an instrumented binary runs a deterministic
training workload (parse → relabel → encode → compress) over the committed
`pgo-corpus/` (see [`pgo-corpus/README.md`](pgo-corpus/README.md)) and the
final binary is rebuilt with the collected profile — measured 1.08x faster on
the hot path. rules_rust cannot feed a generated profile to every crate, so
`image/bazel.sh` runs that as two Bazel invocations; `image/pgo.bzl` explains
why. `bazel run --config=image //image:load` builds the same image without PGO.

Bazel caches the profile and trains again only if the instrumented binary (code,
dependencies, toolchain, flags) or the corpus changes. Training is
deterministic, so building the same commit again gives the same image digest,
even from another directory.

CI builds the image on every pull request and pushes and cosign-signs it to
`ghcr.io` on pushes to `main`, tags, releases and nightly.

## Development

```sh
cargo test           # unit tests + end-to-end pipeline test
cargo bench          # criterion benchmarks: parser, relabel, encoding
cargo clippy --all-targets
```

There is also a Bazel build, which is what CI runs. Clippy and rustfmt are
ordinary targets rather than separate invocations, so one `bazel test //...`
covers tests, lints and formatting:

```sh
bazel test //...                 # build + tests + clippy + rustfmt
bazel run //:benchmarks          # the same criterion benchmarks
bazel build //:clippy            # lints on their own
bazel test //:rustfmt            # format check on its own
```

The dependency list, edition and lint configuration are read out of
`Cargo.toml`, so adding a crate there needs no `BUILD.bazel` change. `Cargo.lock`
is the source of truth for versions; `MODULE.bazel.lock` records the resolved
set and is committed.

CI also runs three checks outside Bazel (`.github/workflows/tests.yml`): the
fuzz targets in `fuzz/`, `cargo audit`, and a comparison with a real Prometheus
agent, described in [differential/README.md](differential/README.md):

```sh
cargo +nightly fuzz run fuzz_text_parser
cargo audit
python3 differential/agents.py target/release/prometheus-scrape-rs PROMETHEUS_BINARY
```

Release builds mirror the Cargo profiles of the same name:

```sh
bazel build --config=deploy //:prometheus-scrape-rs     # lto, 1 CGU, panic=abort
bazel build --config=profiling //:prometheus-scrape-rs  # deploy + debug symbols
```

`--config=deploy` has to name the binary rather than `//...`: rustc requires a
single panic strategy across the whole crate graph and libtest needs unwinding,
so the test target cannot build under `panic=abort`. `cargo test --profile
deploy` fails the same way. The container image adds static glibc, x86-64-v3 and
PGO on top of the profile; see above.

## License

MIT, see [`LICENSE`](LICENSE). The upstream Prometheus test fixtures vendored
under [`tests/upstream/`](tests/upstream/) are Apache-2.0; see the `LICENSE`
and `NOTICE` files there.
