# Upstream Prometheus fixtures

Files under this directory are copied **verbatim** from Prometheus projects:
`config/` from [prometheus/prometheus](https://github.com/prometheus/prometheus)
at commit `62fa922` (2026-12-08), `scrape-rs/` from prometheus/scrape.rs (see
[below](#parser-differential-fixtures-scrape-rs-testsupstream_parsers)). They are licensed under the Apache License 2.0, not
under this repository's MIT license; see [`LICENSE`](LICENSE) and
[`NOTICE`](NOTICE) in this directory.

## `config/`

A subset of upstream's `config/testdata`, run by `tests/upstream_config.rs`:

* `*.bad.yml` — configs Prometheus rejects. Each one is listed in that test
  with the error we must produce, so a fixture rejected for an incidental
  reason fails the test.
* everything else — configs Prometheus accepts, which must load here too.

Only fixtures in scope for this agent are vendored. Left out are those that
exercise features we do not implement (alerting, rule files, remote read,
OTLP, TSDB storage, `scrape_config_files`, service discovery other than
static/file/Kubernetes, Kubernetes `api_server`/`selectors`/`kubeconfig_file`,
…): they fail on an unknown field, which says nothing about our validation.
The `scrape_config_*_validation_mode` and `*_infer_escaping` fixtures also
check the resolved name schemes against upstream's expectations, and the
`*_scrape_native_hist*` fixtures the resolved `scrape_protocols`.

To update, copy the files again from a newer upstream commit, bump the commit
above, and keep the edits out: if a fixture does not fit, leave it out rather
than changing it.

## Relabeling table (`tests/upstream_relabel.rs`)

Not a file here but covered by the same license: the 34 cases of upstream's
`TestRelabel` (`model/relabel/relabel_test.go`, same commit), translated
mechanically into Rust with each rule written as `relabel_configs` YAML. Every
case records its upstream line number and runs through both `relabel::process`
and `BatchRelabeler`. Upstream runs the table under UTF-8 name validation, which
is this agent's default too.

## Parser differential fixtures (`scrape-rs/`, `tests/upstream_parse.rs`)

Copied **verbatim** from
[prometheus/scrape.rs](https://github.com/prometheus/scrape.rs) at commit
`084c121` (2026-12-09), also Apache-2.0 (same license text as above; scrape.rs
ships no NOTICE). scrape.rs runs Prometheus' Go parsers (`model/textparse`,
pinned to `github.com/prometheus/prometheus v0.315.1`) over upstream's parser
fixtures and commits what they return, one line per entry:

* `input/` — the fixtures: Prometheus text, OpenMetrics (`*.om.txt`, including
  scrape.rs' hand-written `omerrors/`), and delimited protobuf (`*.pb`,
  `expfmt/protobuf*`, marshalled by scrape.rs from upstream's Go test cases).
* `expected/{promparse,omparse,protobufparse}/` — the parser output for the
  input at the same relative path.

`tests/upstream_parse.rs` parses every input with our parsers and compares
series, values (bit for bit), timestamps and native histograms. It explains
where the harness' parser options differ from ours, and lists the fixtures
where we knowingly differ, with the reason, in `KNOWN_DIFFERENCES`.

To update, copy `testdata/{promparse,omparse,protobufparse}/` and the inputs
they name from a newer scrape.rs commit, and bump the commit above. The
OpenMetrics 2.0 fixtures (`om2parse/`) are left out: this agent does not
implement OpenMetrics 2.0.
