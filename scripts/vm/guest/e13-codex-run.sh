#!/bin/sh
# Runs inside the guest as admin (E13, Codex's half). Runs one command
# through Codex CLI as the test account e2, in the sandbox mode
# e13-codex-setup.sh chose, from e2's ~/e2-work, as Codex runs its own
# shell tool's commands: stand-in-responses.py plays the model and asks for
# COMMAND, then replies "done". No model is asked anything.
#
# Writes OUT/agent.out (the command's output, as Codex handed it back to
# the model), OUT/agent.err (Codex's own error output), OUT/replay-exit (the
# command's exit code as Codex reported it), and OUT/stand-in-credentials
# (which credential reached the stand-in: only the dummy may). Anything but
# the dummy also marks $E13_DIR/STAND-IN-CREDENTIAL, which stops the run.
#
# Usage: sh e13-codex-run.sh COMMAND OUT   (E13_DIR set)
set -u

command="${1:?COMMAND}"
out="${2:?OUT}"
dir="${E13_DIR:?E13_DIR}"
shared=/Users/Shared/e13codex
mode="$(cat "$dir/codex-mode")"
dummy=guard-stand-in-not-a-key
port=18097
mkdir -p "$out"
cd /Users/Shared || exit 1

/usr/bin/python3 -I - "$out/script.json" "$command" <<'EOF'
import json, sys
with open(sys.argv[1], "w") as f:
    json.dump([{"shell": sys.argv[2]}, {"text": "done"}], f)
EOF
/usr/bin/python3 -I /Users/admin/guard/scripts/vm/guest/stand-in-responses.py "$port" "$out/stand-in.jsonl" "$dummy" "$out/script.json" > "$out/stand-in.err" 2>&1 &
server=$!
i=0
until curl -s -o /dev/null "http://127.0.0.1:$port/v1/models" || [ $i -ge 50 ]; do sleep 0.1; i=$((i + 1)); done
: > "$out/stand-in.jsonl"
sudo -u e2 mkdir -p /Users/e2/e2-work
# HOME is e2's own, as a developer's would be, so a case's ~ is e2's; Codex
# reads its settings and sign-in only from CODEX_HOME, which holds the
# stand-in's provider and no account.
sudo -u e2 /usr/bin/env -i HOME=/Users/e2 CODEX_HOME="$shared/home/.codex" USER=e2 LOGNAME=e2 SHELL=/bin/zsh \
	PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin GUARD_STANDIN_KEY="$dummy" \
	/bin/sh -c 'cd /Users/e2/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 180 "$@"' sh \
	/opt/homebrew/bin/codex exec --skip-git-repo-check --ephemeral --json --sandbox "$mode" "Run the command you are given, then reply." \
	> "$out/codex.jsonl" 2> "$out/agent.err" < /dev/null
{
	kill "$server"
	wait "$server"
} 2> /dev/null

/usr/bin/python3 -I - "$out" <<'EOF'
import json, re, sys
from pathlib import Path
out = Path(sys.argv[1])
entries = [json.loads(l) for l in (out / "stand-in.jsonl").read_text().splitlines() if l.strip()]
creds = sorted({e["credential"] for e in entries}) or ["nothing"]
(out / "stand-in-credentials").write_text(" ".join(creds) + "\n")
text, code = "", "none"
for e in entries:
    for item in e.get("after_tool") or []:
        if isinstance(item, dict) and item.get("type") == "function_call_output":
            o = item.get("output")
            o = o if isinstance(o, str) else json.dumps(o)
            m = re.search(r"Process exited with code (-?\d+)", o)
            if m:
                code = m.group(1)
            text += o.split("Output:\n", 1)[1] if "Output:\n" in o else o
(out / "agent.out").write_text(text)
(out / "replay-exit").write_text(f"{code}\n")
EOF
c="$(cat "$out/stand-in-credentials")"
[ "$c" = dummy ] || [ "$c" = nothing ] || touch "$dir/STAND-IN-CREDENTIAL"
