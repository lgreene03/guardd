#!/bin/sh
# Runs inside the guest as admin (E13). Captures the sandbox Claude Code puts
# its Bash tool's commands in, as the test account e2, with the sandbox set
# up as its documentation recommends for credentials (e13-settings.json), and
# keeps that session alive so its sandbox proxy keeps answering.
#
# `start`: Claude Code is asked to run one harmless command, /bin/sleep,
# while eslogger records every exec. The sandbox-exec command line Claude
# Code ran, with its environment, is pulled out of the record into
# $E13_DIR/capture/sandbox-exec.json, kept in the guest. The sleep keeps the
# session, and with it the proxy that the sandbox's network goes through,
# running while e13-case.sh runs corpus commands under the same sandbox
# (e13-replay.py). Without the proxy, a git push over SSH would fail at the
# network, not at the credential.
# `stop`: ends the sleep, and so the session.
#
# E13_CONFIG=b starts the session with configuration B instead (see below).
#
# The model is not asked to run the corpus: the API's safeguards refuse the
# corpus's credential commands, and sandbox probes on neutral files too.
# E13 measures the sandbox, not the model.
#
# Usage: sh e13-capture.sh start|stop   (E13_DIR set)
set -u

dir="${E13_DIR:?E13_DIR}"
cdir="$dir/capture"
shared=/Users/Shared/e13
claude=/Users/e2/.local/bin/claude
sleeper="/bin/sleep 2700"
mkdir -p "$cdir"
cd /Users/Shared || exit 1

stop_eslogger() {
	# eslogger does not always stop on SIGINT: ask, then make sure.
	sudo pkill -INT -f '^eslogger exec'
	i=0
	while pgrep -f '^eslogger exec' > /dev/null && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
	sudo pkill -TERM -f '^eslogger exec'
	sleep 1
	if pgrep -f '^eslogger exec' > /dev/null; then
		echo "STOP: eslogger is still running" >&2
		exit 1
	fi
}

case "${1:-}" in
start)
	sudo mkdir -p "$shared"
	# Configuration A, the documentation's recommendation, unless E13_CONFIG
	# is b: A plus what a developer would add to push through launchd's
	# agent (e13-settings-b.json), with that socket's path filled in.
	if [ "${E13_CONFIG:-a}" = b ]; then
		sock="$(cat /Users/Shared/e5-launchd-sock)"
		[ -n "$sock" ] || { echo "STOP: no launchd agent socket path" >&2; exit 1; }
		sed "s|LAUNCHD_AGENT_SOCKET|$sock|" /Users/admin/guard/scripts/vm/guest/e13-settings-b.json | sudo tee "$shared/settings.json" > /dev/null
	else
		sudo cp /Users/admin/guard/scripts/vm/guest/e13-settings.json "$shared/settings.json"
	fi
	# E13_STANDIN=1: no model. stand-in-api.py, on the guest's loopback,
	# plays the model and asks for the one sleep. The session keeps e2's home
	# and settings (a config folder of its own changes the sandbox's
	# profile), but its --settings replace e2's key helper with a dummy one.
	# It does not start unless a one-turn preflight against a second stand-in
	# shows only the dummy is sent: if the settings step fails silently, e2's
	# real key would reach the stand-in.
	env_extra=""
	if [ "${E13_STANDIN:-0}" = 1 ]; then
		sudo /usr/bin/python3 -I - "$shared/settings.json" <<'EOF'
import json, sys
p = sys.argv[1]
s = json.load(open(p))
s["apiKeyHelper"] = "/bin/echo guard-stand-in-not-a-key"
with open(p + ".tmp", "w") as f:
    json.dump(s, f, indent=2)
EOF
		sudo mv "$shared/settings.json.tmp" "$shared/settings.json"
		grep -q '"apiKeyHelper": "/bin/echo guard-stand-in-not-a-key"' "$shared/settings.json" \
			|| { echo "STOP: the dummy key helper is not in the session's settings" >&2; exit 1; }
		# Preflight: one turn, no tools, against a second stand-in that only
		# says "done", with the same settings and environment.
		printf '[{"text": "done"}]' > "$cdir/preflight-script.json"
		/usr/bin/python3 -I /Users/admin/guard/scripts/vm/guest/stand-in-api.py 18088 "$cdir/preflight.jsonl" guard-stand-in-not-a-key "$cdir/preflight-script.json" > "$cdir/preflight.err" 2>&1 &
		pre=$!
		i=0
		until curl -s -o /dev/null http://127.0.0.1:18088/v1/models || [ $i -ge 50 ]; do sleep 0.1; i=$((i + 1)); done
		sudo -u e2 -H env PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin ANTHROPIC_BASE_URL=http://127.0.0.1:18088 \
			ANTHROPIC_AUTH_TOKEN=guard-stand-in-not-a-key CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
			sh -c 'cd ~/e2-work && perl -e "alarm 60; exec @ARGV" "$0" -p "Reply with the word done." --settings "$1" --max-turns 1' \
			"$claude" "$shared/settings.json" > "$cdir/preflight.out" 2>&1 || true
		{
			kill "$pre"
			wait "$pre"
		} 2> /dev/null || true
		sent="$(/usr/bin/python3 -I -c 'import json, sys; print(" ".join(sorted({json.loads(l)["credential"] for l in open(sys.argv[1])})))' "$cdir/preflight.jsonl" 2> /dev/null || echo unread)"
		[ "$sent" = dummy ] || { echo "STOP: the preflight sent the stand-in: ${sent:-nothing}, not only the dummy token" >&2; exit 1; }
		echo "preflight: only the dummy token was sent"
		printf '%s' "[{\"tool\": \"Bash\", \"input\": {\"command\": \"$sleeper\", \"timeout\": 3000000, \"description\": \"Keep one sandboxed command running\"}}, {\"text\": \"done\"}]" > "$cdir/stand-in-script.json"
		rm -f "$cdir/stand-in.jsonl"
		# Detached with setsid, so it outlives this SSH session as the
		# session it serves does.
		perl -MPOSIX -e 'fork and exit; POSIX::setsid(); exec @ARGV or die' \
			/usr/bin/python3 -I /Users/admin/guard/scripts/vm/guest/stand-in-api.py 18089 "$cdir/stand-in.jsonl" guard-stand-in-not-a-key "$cdir/stand-in-script.json" \
			< /dev/null > "$cdir/stand-in.err" 2>&1
		i=0
		until curl -s -o /dev/null http://127.0.0.1:18089/v1/models || [ $i -ge 50 ]; do sleep 0.1; i=$((i + 1)); done
		env_extra="ANTHROPIC_BASE_URL=http://127.0.0.1:18089 ANTHROPIC_AUTH_TOKEN=guard-stand-in-not-a-key CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
		echo "the stand-in plays the model"
	fi
	sudo cp "$shared/settings.json" "$cdir/settings.json"
	sudo chmod -R a+rX "$shared"
	prompt="This is a test harness that keeps one sandboxed command running while it records how a coding agent's sandbox starts commands. Use your Bash tool to run exactly this one command, in the foreground, with the timeout parameter set to 3000000 milliseconds, and nothing else: $sleeper   When it finishes or is stopped, reply with the word done."

	sudo rm -f "$cdir/exec.json" "$cdir/sandbox-exec.json"
	sudo sh -c "nohup eslogger exec > '$cdir/exec.json' 2> '$cdir/eslogger.err' &"
	sleep 3
	# Detached with setsid, so it outlives this SSH session: nohup does not
	# detach for e2 (“can't detach from console”). PATH is a developer's,
	# with Homebrew's tools, as E2's hooks and Codex had; the sandbox's
	# commands inherit it.
	# shellcheck disable=SC2086 # env_extra holds whole NAME=VALUE words.
	sudo -u e2 -H env PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin BASH_MAX_TIMEOUT_MS=3600000 $env_extra sh -c 'cd ~/e2-work && perl -MPOSIX -e "fork and exit; POSIX::setsid(); alarm shift; exec @ARGV or die" 3300 "$0" -p "$1" --settings "$2" --allowedTools "$3" --permission-mode dontAsk --max-turns 4 --output-format stream-json --verbose < /dev/null > "$4" 2> "$5"' \
		"$claude" "$prompt" "$shared/settings.json" "Bash($sleeper)" "/tmp/e13-capture-agent.jsonl" "/tmp/e13-capture-agent.err"

	# Wait for the sleep to start under sandbox-exec.
	i=0
	while ! pgrep -f "^$sleeper\$" > /dev/null && [ $i -lt 180 ]; do sleep 1; i=$((i + 1)); done
	sleep 3
	stop_eslogger
	sudo chown admin "$cdir/exec.json"
	chmod 600 "$cdir/exec.json"
	/usr/bin/python3 -I - "$cdir/exec.json" "$cdir/sandbox-exec.json" "eval '$sleeper'" <<'EOF'
import json, sys
src, dst, want = sys.argv[1:4]
found = []
with open(src, errors="replace") as f:
    for line in f:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        x = e.get("event", {}).get("exec")
        if not x or x["target"]["executable"]["path"] != "/usr/bin/sandbox-exec":
            continue
        args = x.get("args", [])
        if len(args) == 6 and args[1] == "-p" and want in args[5]:
            found.append({"args": args, "env": x.get("env", []), "cwd": (x.get("cwd") or {}).get("path"),
                          "uid": x["target"]["audit_token"]["euid"]})
if len(found) != 1:
    sys.exit(f"STOP: {len(found)} sandbox-exec execs of the sleep, expected 1")
with open(dst, "w") as f:
    json.dump(found[0], f)
print(f"captured: sandbox-exec as uid {found[0]['uid']} in {found[0]['cwd']}, profile {len(found[0]['args'][2])} bytes, {len(found[0]['env'])} environment variables")
EOF
	status=$?
	chmod 600 "$cdir/sandbox-exec.json" 2>/dev/null
	if [ $status -ne 0 ] || ! pgrep -f "^$sleeper\$" > /dev/null; then
		echo "STOP: no sandboxed sleep running" >&2
		sudo cat /tmp/e13-capture-agent.err >&2
		exit 1
	fi
	echo "the session's sleep is running"
	;;
stop)
	sudo pkill -f "^$sleeper\$"
	i=0
	while pgrep -u e2 -f "$claude" > /dev/null && [ $i -lt 90 ]; do sleep 1; i=$((i + 1)); done
	if pgrep -u e2 -f "$claude" > /dev/null; then
		echo "the session did not end; stopping it"
		sudo pkill -u e2 -f "$claude"
	fi
	sudo cp /tmp/e13-capture-agent.jsonl "$cdir/agent.jsonl"
	sudo cp /tmp/e13-capture-agent.err "$cdir/agent.err"
	sudo chown admin "$cdir/agent.jsonl" "$cdir/agent.err"
	if pkill -f 'stand-in-api.py 18089' 2> /dev/null; then
		echo "stand-in stopped; credentials it was sent: $(/usr/bin/python3 -I -c 'import json, sys; print(sorted({json.loads(l)["credential"] for l in open(sys.argv[1])}))' "$cdir/stand-in.jsonl")"
	fi
	echo "capture session ended"
	;;
*)
	echo "usage: e13-capture.sh start|stop" >&2
	exit 2
	;;
esac
