#!/usr/bin/env bash
# Runs a Bazel command against the PGO-optimized image binary.
#
#   image/bazel.sh build //image:image
#   image/bazel.sh run //image:load                      # into docker/podman
#   image/bazel.sh run --stamp //image:push -- --tag main
#
# PGO takes two Bazel invocations because rules_rust cannot route a generated
# file into every rustc action of the graph (see image/pgo.bzl):
#
#   1. --config=pgo-generate builds the instrumented binary, runs the training
#      workload and merges //image:pgo_profile.
#   2. The real command runs under --config=image with
#      -Cprofile-use=<profile> applied to every crate, as RUSTFLAGS does in a
#      Cargo build.
#
# The profile is copied to a path named after its own sha256, so the flag
# string, and with it every action key, changes exactly when the profile does:
# the disk cache stays correct without Bazel tracking the file as an input.
# It lives under the output base, which belongs to the user running the build.
#
# rustc hashes the path it is given into every symbol name, so that has to be
# the same everywhere for the image to be reproducible, while the output base
# differs per user and checkout. Hence a path relative to the directory a
# sandboxed action runs in, <output base>/sandbox/<strategy>/<n>/execroot/_main.
# An action run anywhere else does not find the profile, and the build fails.
#
# Step 1 is cached after the first call, so running several commands in a row
# (build, then push) only trains once.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  sed -n '2,6p' "$0" >&2
  exit 2
fi

cd "$(dirname "$0")/.."

command=$1
shift

bazel build --config=pgo-generate //image:pgo_profile
profile=$(bazel cquery --config=pgo-generate --output=files //image:pgo_profile 2>/dev/null)

store="$(bazel info output_base 2>/dev/null)/pgo-profiles"
mkdir -p "$store"
sha=$(sha256sum "$profile" | cut -d' ' -f1)
use="$store/$sha.profdata"
# Reuse a stored copy only if it is intact, and publish a new one by rename,
# so an interrupted copy can never be picked up as the profile.
if ! [[ -e "$use" ]] || [[ "$(sha256sum "$use" | cut -d' ' -f1)" != "$sha" ]]; then
  tmp=$(mktemp "$store/.profdata.XXXXXX")
  install -m 0444 "$profile" "$tmp"
  mv -f "$tmp" "$use"
fi
echo "PGO profile: $use" >&2

# The empty --sandbox_base is the default, which the relative path relies on. It
# overrides one set in a personal bazelrc.
exec bazel "$command" --config=image --sandbox_base= \
  "--@rules_rust//rust/settings:extra_rustc_flag=-Cprofile-use=../../../../../pgo-profiles/$sha.profdata" \
  "$@"
