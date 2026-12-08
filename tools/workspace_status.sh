#!/usr/bin/env bash
# Bazel --workspace_status_command for --config=image. Only STABLE_ keys are
# used (image labels), so a stamped build reruns only when the commit changes.
set -euo pipefail
echo "STABLE_GIT_COMMIT $(git rev-parse HEAD)"
echo "STABLE_GIT_DESCRIBE $(git describe --always --tags)"
