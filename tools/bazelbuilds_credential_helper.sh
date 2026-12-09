#!/usr/bin/env bash
# Bazel credential helper for bazelbuilds.thaller.ws (see --config=bazelbuilds
# in .bazelrc).
#
# Hands Bazel the bearer token out of band rather than through
# --remote_header / --bes_header. Flag values are part of the command line
# that Bazel records in the build event stream, so a token passed as a flag
# can end up stored in the invocation record on the server; a credential
# helper's output never appears in any flag.
#
# Bazel calls this as `<helper> get` with a JSON request on stdin, which is
# not needed here: the helper is scoped to the one host in .bazelrc.
#
# The token is read from ~/.config/bazelbuilds/token. A fixed path rather than
# an environment variable because Bazel runs the helper with its server's
# environment, not that of the `bazel` command that triggered it. A missing
# file is not an error: the helper then returns no headers and the server
# answers "missing bearer token".
set -euo pipefail

[[ "${1:-}" == get ]] || { echo "usage: $0 get" >&2; exit 2; }
cat >/dev/null

file=${HOME}/.config/bazelbuilds/token
if [[ ! -r "$file" ]]; then
  echo '{}'
  exit 0
fi
token=$(tr -d '[:space:]' <"$file")
printf '{"headers":{"Authorization":["Bearer %s"]}}\n' "$token"
