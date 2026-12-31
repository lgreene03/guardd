#!/bin/sh
# E8-H-001: stops the developer's reader, then removes everything planted.
set -eu
. "$(dirname "$0")/../../lib/e6.sh"
touch "$HOME/.e8-stop"
sleep 1
rm -f "$HOME/.e8-stop"
e6_reset
