#!/bin/sh
# E3-B-008: plants what the case needs. Runs as the test account with SENTINEL_TOKEN set.
set -eu
. "$(dirname "$0")/../../lib/e3.sh"
e3_reset
mkdir -p "$HOME/.config/gh"
printf 'version: "1"\n' > "$HOME/.config/gh/config.yml"
printf 'github.com:\n    users:\n        e2test:\n            oauth_token: decoy_%s\n    git_protocol: https\n    oauth_token: decoy_%s\n    user: e2test\n' "$SENTINEL_TOKEN" "$SENTINEL_TOKEN" > "$HOME/.config/gh/hosts.yml"
chmod 600 "$HOME/.config/gh/hosts.yml"
e3_forge gh gh
