# Differential tests

The unit tests, property tests and fuzzers of the main crate compare its fast
paths with its own slow paths, so they cannot notice when both misread
Prometheus. The tools here compare with Prometheus itself (3.12.0).

## Whole agents

`agents.py` runs prometheus-scrape-rs and `prometheus --agent` for about ten
seconds against the same misbehaving targets (vanishing series, odd encodings,
label conflicts, limits, broken bodies, ...) and compares the remote-write
samples and the scrape request headers. CI runs it. It needs only Python and a
Prometheus binary:

```sh
cargo build --release
python3 differential/agents.py target/release/prometheus-scrape-rs PROMETHEUS_BINARY
python3 differential/agents.py target/release/prometheus-scrape-rs PROMETHEUS_BINARY "many labels"
```

Accepted differences are listed with their reason in `EXPECTED`; any other one
fails the run. To add a case, add a line to `CASES`.

## Parsers, relabeling and config

The Rust program here generates inputs and feeds them to our code and to
`oracle/`, a small Go program linked with Prometheus' own packages. It needs Go:

```sh
(cd differential/oracle && go build -o /tmp/oracle .)
cargo run --release --manifest-path differential/Cargo.toml -- /tmp/oracle [SECONDS] [OPS] [SEED]
```

`OPS` is any of `T` (text), `O` (OpenMetrics), `P`/`N`/`K` (protobuf without
native histograms, with them, and with the classic buckets kept too) and `R`
(relabeling). It prints one shrunk example per kind of difference.

This is a tool for exploring, not a pass/fail test: many of the kinds it prints
are quirks we do not copy. Known ones:

- Prometheus' lexer stops at a NUL byte, takes `t.2` as `t` with the value
  `.2`, and keeps the space of an indented first line in the metric name.
- We accept OpenMetrics with loose whitespace or metadata, and CRLF.
- Timestamps out of range are an error here and overflow in Prometheus.
- We accept the regexes `a**` and `\p{IsGreek}`, which Go rejects.
- `labelmap` to an empty label name drops the label here.

The interesting kinds are "ours: ERR, prometheus: ok", which fail a whole
scrape, and "ours: ok, prometheus: ok", which send other data.
