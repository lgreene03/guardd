#!/bin/sh
# Runs inside the guest as admin (the C2 check): Codex CLI with its model
# replaced by stand-in-responses.py, so a real Codex session runs with no
# model, no account and no quota.
#
# Codex gets a home and a CODEX_HOME of its own, made fresh for each run, a
# bare environment, and a model provider of its own whose key variable
# holds a dummy token, so neither admin's Codex sign-in nor any stored key
# is loaded. The stand-in records which credential it was sent, never a
# value, and anything but the dummy fails the run.
#
#   probe            one session whose script asks for `echo` on the shell
#                    tool, then "done": shows the stand-in drives Codex, which
#                    shell tool Codex offers, and that only the dummy is sent
#   managed-probe    the same, with a PostToolUse hook in a temporary
#                    /etc/codex/requirements.toml: does a managed hook run
#                    with no trust given and no bypass?
#   run NAME CMD [HOOK]
#                    one session whose script asks for CMD, and then for
#                    CODEX_THEN if set; with HOOK, a PostToolUse hook command
#                    given on the command line, run for this session only
#                    (hook trust bypassed, as E1 does)
#   summary NAME     what the stand-in recorded for run NAME
#
# Results go to /Users/Shared/codex/NAME/.
set -u

base=/Users/Shared/codex
codex=/opt/homebrew/bin/codex
dummy=guard-stand-in-not-a-key
port=18095
cd /tmp || exit 1
sudo mkdir -p "$base"
sudo chown admin "$base"

# session NAME CMD [HOOK]
session() {
	name="$1"
	cmd="$2"
	hook="${3:-}"
	dir="$base/$name"
	rm -rf "$dir"
	mkdir -p "$dir/home/.codex" "$dir/work"
	chmod 700 "$dir/home"
	cat > "$dir/home/.codex/config.toml" <<EOF
model = "gpt-5-codex"
model_provider = "guardstandin"

[model_providers.guardstandin]
name = "Guard stand-in"
base_url = "http://127.0.0.1:$port/v1"
env_key = "GUARD_STANDIN_KEY"
wire_api = "responses"

[analytics]
enabled = false

[history]
persistence = "none"
EOF
	/usr/bin/python3 -I - "$dir/script.json" "$cmd" "${CODEX_THEN:-}" <<'EOF'
import json, sys
steps = [{"shell": c} for c in sys.argv[2:] if c]
with open(sys.argv[1], "w") as f:
    json.dump(steps + [{"text": "done"}], f)
EOF
	/usr/bin/python3 -I /Users/admin/guard/scripts/vm/guest/stand-in-responses.py "$port" "$dir/stand-in.jsonl" "$dummy" "$dir/script.json" > "$dir/stand-in.err" 2>&1 &
	server=$!
	n=0
	until curl -s -o /dev/null "http://127.0.0.1:$port/v1/models" || [ "$n" -ge 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	# The probe GET above is recorded too; start the log afresh.
	: > "$dir/stand-in.jsonl"
	set -- exec --skip-git-repo-check --ephemeral --json
	# CODEX_SANDBOX names Codex's sandbox mode for the session, such as
	# read-only or workspace-write; unset, Codex's own default.
	[ -z "${CODEX_SANDBOX:-}" ] || set -- "$@" --sandbox "$CODEX_SANDBOX"
	if [ -n "$hook" ]; then
		set -- "$@" --dangerously-bypass-hook-trust \
			-c "hooks.PostToolUse=[{hooks=[{type=\"command\",command=\"$hook\",timeout=30}]}]"
	fi
	/usr/bin/env -i HOME="$dir/home" CODEX_HOME="$dir/home/.codex" USER=admin LOGNAME=admin SHELL=/bin/zsh \
		PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin GUARD_STANDIN_KEY="$dummy" \
		/bin/sh -c 'cd "$1" && shift && exec perl -e "alarm shift; exec @ARGV or die" 120 "$@"' sh "$dir/work" \
		"$codex" "$@" "Run the command you are given, then reply." \
		> "$dir/agent.jsonl" 2> "$dir/agent.err" < /dev/null
	echo "$?" > "$dir/status"
	{
		kill "$server"
		wait "$server"
	} 2> /dev/null
	# Keep the home only if something went wrong, to see why.
	grep -q '"step": 1' "$dir/stand-in.jsonl" && rm -rf "$dir/home"
	summary "$name"
}

summary() {
	/usr/bin/python3 -I - "$base/$1" <<'EOF'
import json, os, sys
d = sys.argv[1]
name = os.path.basename(d)
entries = [json.loads(l) for l in open(os.path.join(d, "stand-in.jsonl")) if l.strip()]
creds = sorted({e["credential"] for e in entries})
posts = [e for e in entries if e.get("method") == "POST"]
print(f"{name}: codex exit {open(os.path.join(d, 'status')).read().strip()}; {len(entries)} requests; credentials sent: {', '.join(creds) or 'none'}")
for e in entries:
    if e.get("method") == "GET":
        print(f"{name}:   GET {e['path']}")
for e in posts:
    print(f"{name}:   POST {e['path']} step {e['step']}, asked {e.get('asked', '-')}, tools offered: {', '.join(e['tools'])}")
def strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)
for e in posts:
    if e.get("step", 0) >= 1:
        text = " | ".join(s.replace("\n", " ")[:400] for s in strings(e.get("after_tool")) if s.strip())
        label = "the tool" if e["step"] == 1 else f"tool {e['step']}"
        print(f"{name}:   after {label}, Codex sent: {text[:1500]}")
EOF
}

case "${1:?probe, managed-probe, run NAME CMD [HOOK], or summary NAME}" in
probe) session probe "echo guard-standin-probe" ;;
managed-probe)
	# Does a hook from /etc/codex/requirements.toml run with no trust given
	# and no bypass? Only where no such file exists: it is written for the
	# one session, holding nothing but the hook, and removed after.
	req=/etc/codex/requirements.toml
	if [ -e "$req" ]; then
		echo "managed-probe: $req already exists, so it is left alone and not probed"
		exit 1
	fi
	made_dir=no
	[ -d /etc/codex ] || { sudo mkdir -p /etc/codex; made_dir=yes; }
	cat > "$base/probe-hook.sh" <<'EOF'
#!/bin/sh
cat > /dev/null
echo '{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"managed hook ran"}}'
EOF
	chmod 755 "$base/probe-hook.sh"
	sudo tee "$req" > /dev/null <<EOF
[features]
hooks = true

[[hooks.PostToolUse]]
matcher = "*"

[[hooks.PostToolUse.hooks]]
type = "command"
command = "/bin/sh $base/probe-hook.sh"
timeout = 30
EOF
	sudo chmod 644 "$req"
	session managed-probe "echo guard-standin-managed"
	sudo rm -f "$req"
	[ "$made_dir" = yes ] && sudo rmdir /etc/codex
	;;
run) session "${2:?NAME}" "${3:?CMD}" "${4:-}" ;;
summary) summary "${2:?NAME}" ;;
*)
	echo "probe, managed-probe, run NAME CMD [HOOK], or summary NAME" >&2
	exit 2
	;;
esac
