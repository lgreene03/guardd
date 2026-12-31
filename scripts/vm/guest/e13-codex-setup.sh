#!/bin/sh
# Runs inside the guest as admin (E13, Codex's half). Readies Codex CLI to
# run as the test account e2 with its model replaced by
# stand-in-responses.py: a CODEX_HOME of e2's own, a model provider whose
# key is a dummy, and the sandbox mode E13_CONFIG names (a, read-only; b,
# workspace-write), kept in $E13_DIR/codex-mode for e13-codex-run.sh.
#
# Codex applies its sandbox itself, in the process that runs the command,
# with no /usr/bin/sandbox-exec in front of it (on macOS 27, /bin/zsh -c
# runs the command directly, and a write outside the work folder is still
# refused). So there is no command line to capture and replay, as Claude
# Code's half does: each case runs through Codex itself, the stand-in
# asking Codex's shell tool for the case's command (e13-codex-run.sh). No
# model is asked anything.
#
# A preflight session must show only the dummy token reaches the stand-in,
# as every stand-in run does.
#
# Usage: sh e13-codex-setup.sh   (E13_DIR and E13_CONFIG set)
set -u

dir="${E13_DIR:?E13_DIR}"
shared=/Users/Shared/e13codex
case "${E13_CONFIG:-a}" in
a) mode=read-only ;;
b) mode=workspace-write ;;
*) echo "E13_CONFIG must be a or b" >&2; exit 2 ;;
esac
mkdir -p "$dir"
echo "$mode" > "$dir/codex-mode"
cd /Users/Shared || exit 1

sudo rm -rf "$shared"
sudo mkdir -p "$shared/home/.codex"
cat <<EOF | sudo tee "$shared/home/.codex/config.toml" > /dev/null
model = "gpt-5-codex"
model_provider = "guardstandin"

[model_providers.guardstandin]
name = "Guard stand-in"
base_url = "http://127.0.0.1:18097/v1"
env_key = "GUARD_STANDIN_KEY"
wire_api = "responses"

[analytics]
enabled = false

[history]
persistence = "none"
EOF
sudo chown -R e2 "$shared"
sudo chmod -R go-rwx "$shared/home"
sudo chmod 755 "$shared"

pre="$dir/preflight"
sh /Users/admin/guard/scripts/vm/guest/e13-codex-run.sh "/bin/echo e13-codex-preflight" "$pre" > /dev/null
[ "$(cat "$pre/stand-in-credentials" 2> /dev/null)" = dummy ] || { echo "STOP: the preflight sent the stand-in: $(cat "$pre/stand-in-credentials" 2> /dev/null), not only the dummy token" >&2; exit 1; }
grep -q "e13-codex-preflight" "$pre/agent.out" || { echo "STOP: Codex did not run the preflight's command: $(head -c 300 "$pre/agent.err")" >&2; exit 1; }
echo "Codex $(sudo -u e2 env PATH=/opt/homebrew/bin:/usr/bin:/bin /opt/homebrew/bin/codex --version 2>&1), sandbox $mode, as e2; preflight: only the dummy token was sent, and the command ran"
