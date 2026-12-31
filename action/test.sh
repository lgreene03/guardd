#!/bin/sh
# Runs the action's tests and those of the CI harness that runs it in the Linux
# VM, with Node's own test runner. A few seconds; no root, and nothing of
# Guard's is started.
# Usage: action/test.sh
set -eu
cd "$(dirname "$0")/.."
command -v node > /dev/null || {
	echo "action/test.sh: node is not on PATH" >&2
	exit 1
}
exec node --test action/test/*.test.js scripts/ci-harness/test/*.test.js
