# CLAUDE

## Rust

Run all three of these before committing, and fix anything they report. CI runs
the equivalent checks through Bazel (`bazel test --lockfile_mode=error //...`)
with the toolchain pinned in `MODULE.bazel`, so a green local run can still fail
there if your toolchain differs or `MODULE.bazel.lock` is stale:

```sh
cargo clippy --all-targets --all-features -- -D warnings
cargo +nightly fmt --all
cargo nextest run --all-targets --all-features
```

Notes:

* Clippy runs with `-D warnings` in CI — a warning fails the build, so there is
  no such thing as an acceptable leftover warning. Fix the cause; reach for
  `#[expect(..., reason = "...")]` only when the lint is genuinely wrong, never
  `#[allow]`.
* CI checks formatting with the **nightly** rustfmt pinned as `rustfmt_version`
  in `MODULE.bazel`. Stable `cargo fmt` can format differently, so use
  `+nightly`; a nightly other than the pinned one can differ too.
* Use `--all-targets --all-features`, not `--all`. `--all` means all *packages*
  and misses benches, examples and integration tests — which is where several
  real failures have hidden.

## Scrape corpus

`pgo-corpus/*.prom` are committed, pseudonymized scrape bodies. They feed PGO
training in the container build and are parsed by the remote-write tests. Do not
hand-edit them and do not commit raw captures — see `pgo-corpus/README.md`.
