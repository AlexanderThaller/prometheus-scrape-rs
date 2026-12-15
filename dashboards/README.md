# Grafana dashboard

[`prometheus-scrape-rs.json`](prometheus-scrape-rs.json) shows scraping,
remote write and resource usage of prometheus-scrape-rs agents. Import it in
Grafana (Dashboards → New → Import) or provision it from a file; it needs a
Prometheus-compatible data source (Prometheus, Mimir, Thanos, ...) that holds
the agents' metrics.

The agents' metrics get there in one of two ways (see
[docs/metrics.md](../docs/metrics.md)):

- **Scraped**: something scrapes each agent's `/metrics`. The job and
  instance are whatever that scrape config gives them.
- **Pushed**: every agent remote-writes its own metrics with
  `job="prometheus-scrape-rs"` and `instance=$HOSTNAME`, plus its
  `external_labels`. No extra config needed.

Pick the job under **Agent job**. If an agent's metrics arrive both ways, pick
one job, or that agent is counted twice.

## Rows

| Row | Shows |
| --- | --- |
| Overview | version, agent count, uptime, restarts, scrape rate and failure ratio, samples/s, remote-write throughput, lost data, CPU, memory, tracked series, targets up/down, CPU per 1k samples/s |
| Scraping | scrapes and failures, samples scraped and per scrape, staleness markers and tracked series |
| Remote write | sent bytes, batches, bytes per batch, retries, failed batches and dropped series |
| Process | CPU and resident memory per agent |
| Targets | targets up/down by job, down targets, scrape durations, samples per scrape, samples dropped by metric relabeling, series added per scrape |

The Targets row uses the `up` and `scrape_*` series written for every scraped
target. They carry the target's labels, not the agent's, so the row shows
every writer of such series in the data source, Prometheus servers included.
Narrow it with **Target job**.

"Lost data" counts batches rejected with a non-retryable status and series
dropped because an endpoint queue was full. prometheus-scrape-rs has no WAL,
so anything counted there is gone. Restarts are marked as annotations.

For reference values for CPU and memory per workload, see
[docs/scaling.adoc](../docs/scaling.adoc).
