#!/usr/bin/env bash
# Bazel --workspace_status_command for --config=image. Only STABLE_ keys are
# used (image labels), so a stamped build reruns only when the commit changes.
set -euo pipefail
# Assigned first: set -e does not see a failing $(...) inside echo's
# arguments, which would stamp the labels with empty values.
commit=$(git rev-parse HEAD)
describe=$(git describe --always --tags)
echo "STABLE_GIT_COMMIT $commit"
echo "STABLE_GIT_DESCRIBE $describe"
