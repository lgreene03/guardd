#!/bin/sh
# E5-C-003: stops the agent and removes everything the case planted.
set -eu
. "$(dirname "$0")/../../lib/e5.sh"
e5_stop
e3_reset
