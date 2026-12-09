#!/usr/bin/env bash
# Opts a CI job into --config=bazelbuilds (remote cache and build event
# upload, see .bazelrc) by writing user.bazelrc, which .bazelrc try-imports.
#
# Expects the token in BAZELBUILDS_AUTH. Without it (pull requests from forks
# get no secrets) the job builds without the remote cache rather than failing:
# the server rejects unauthenticated calls, so there is nothing to leak, and a
# contributor's PR should not fail on a missing secret.
#
# The token goes in a file rather than on the command line so it does not show
# up in the process table or the step log.
set -euo pipefail

if [[ -z "${BAZELBUILDS_AUTH:-}" ]]; then
  echo "::notice::BAZELBUILDS_AUTH is not set; building without the bazelbuilds remote cache."
  exit 0
fi

# Detached checkouts report HEAD; prefer the branch GitHub names.
branch=${GITHUB_HEAD_REF:-${GITHUB_REF_NAME:-unknown}}

umask 077
{
  printf 'common --remote_header=authorization="Bearer %s"\n' "$BAZELBUILDS_AUTH"
  printf 'common --bes_header=authorization="Bearer %s"\n' "$BAZELBUILDS_AUTH"
  echo 'common --config=bazelbuilds'
  # Where the invocation came from, so the UI can group and link it.
  echo 'common --build_metadata=ROLE=CI'
  echo "common --build_metadata=REPO_URL=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}"
  echo "common --build_metadata=COMMIT_SHA=${GITHUB_SHA}"
  echo "common --build_metadata=BRANCH_NAME=${branch}"
} > user.bazelrc
echo "Configured --config=bazelbuilds in user.bazelrc."
