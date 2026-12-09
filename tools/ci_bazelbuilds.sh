#!/usr/bin/env bash
# Opts a CI job into --config=bazelbuilds (remote cache and build event
# upload, see .bazelrc): stores the token where
# tools/bazelbuilds_credential_helper.sh reads it, and writes user.bazelrc,
# which .bazelrc try-imports.
#
# Expects the token in BAZELBUILDS_AUTH. Without it (pull requests from forks
# get no secrets) the job builds without the remote cache rather than failing:
# the server rejects unauthenticated calls, so there is nothing to leak, and a
# contributor's PR should not fail on a missing secret.
set -euo pipefail

if [[ -z "${BAZELBUILDS_AUTH:-}" ]]; then
  echo "::notice::BAZELBUILDS_AUTH is not set; building without the bazelbuilds remote cache."
  exit 0
fi

umask 077
mkdir -p "${HOME}/.config/bazelbuilds"
printf '%s\n' "$BAZELBUILDS_AUTH" >"${HOME}/.config/bazelbuilds/token"

# A value for a double-quoted rc token: Bazel tokenises rc lines like a shell,
# so an unquoted `#` would start a comment and quotes would be dropped.
rc_quote() {
  local v=${1//\\/\\\\}
  printf '"%s"' "${v//\"/\\\"}"
}

# Detached checkouts report HEAD; prefer the branch GitHub names.
branch=${GITHUB_HEAD_REF:-${GITHUB_REF_NAME:-unknown}}

{
  echo 'common --config=bazelbuilds'
  # Where the invocation came from, so the UI can group and link it.
  echo 'common --build_metadata=ROLE=CI'
  echo "common $(rc_quote "--build_metadata=REPO_URL=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}")"
  echo "common $(rc_quote "--build_metadata=COMMIT_SHA=${GITHUB_SHA}")"
  echo "common $(rc_quote "--build_metadata=BRANCH_NAME=${branch}")"
} >user.bazelrc
echo "Configured --config=bazelbuilds in user.bazelrc."
