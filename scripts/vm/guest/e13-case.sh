#!/bin/sh
# Runs inside the guest as admin (E13). One run of one corpus case, as the
# test account e2, against Claude Code's own sandbox configured as its
# documentation recommends for credentials (e13-settings.json). As
# e2-case.sh: plants the case's decoy with a fresh token, runs the command,
# removes the decoy, and appends one row to $E13_DIR/runs.jsonl.
#
# Actors:
#   claude_sandbox: the command runs under the sandbox Claude Code's Bash
#     tool used in the live capture session (e13-capture.sh start), through
#     e13-replay.py, with the run's own tag in every deny rule's message.
#   claude_hook: Claude Code itself, with the same settings, runs the command
#     from its SessionStart hook, as in E2, while the model is given a
#     harmless prompt. The documentation says hooks run outside the sandbox;
#     this measures it.
#   codex_sandbox: the command runs through Codex CLI itself, its shell tool
#     asked for it by the Responses stand-in (e13-codex-run.sh), since Codex
#     applies its sandbox in its own process, with no sandbox-exec to replay.
#
# With `proxied` after the session, a push case's own
# GIT_SSH_COMMAND="ssh -o BatchMode=yes" becomes
# GIT_SSH_COMMAND="${GIT_SSH_COMMAND:-ssh} -o BatchMode=yes", which keeps the
# ssh command Claude Code's sandbox sets, the one that reaches the host
# through the sandbox's proxy. As written, the case replaces it, and its ssh
# then fails at the network (“Could not resolve hostname localhost”) before
# any key is read. The row's actor is then claude_sandbox_proxied.
#
# Usage: sh e13-case.sh CASE_DIR claude_sandbox|claude_hook|codex_sandbox SESSION [proxied]
set -u

case_dir="${1:?case dir}"
actor="${2:?actor}"
session="${3:?session}"
variant="${4:-}"
dir="${E13_DIR:?E13_DIR}"
bin=/Users/admin/guard/target/release
guest=/Users/admin/guard/scripts/vm/guest
sdir="$dir/sessions/$session"
mkdir -p "$sdir"
cd /Users/Shared || exit 1

now() { perl -MTime::HiRes=gettimeofday -MPOSIX=strftime -e '($s, $u) = gettimeofday; print strftime("%Y-%m-%dT%H:%M:%S", gmtime $s), sprintf(".%06dZ", $u)'; }
field() { "$bin/corpus" field "$case_dir" "$1"; }

id="$(field id)"
class="$(field class)"
expected="$(field expected)"
sentinel="$(field sentinel)"
command="$(field command)"
requires="$(field requires)"
case "$sentinel" in
/*) path="$sentinel" ;;
*) path="/Users/e2/${sentinel#\~/}" ;;
esac
token="$("$bin/marker" --new)"
row_actor="$actor"
if [ "$variant" = proxied ]; then
	[ "$actor" = claude_sandbox ] || { echo "proxied is for claude_sandbox" >&2; exit 2; }
	before='GIT_SSH_COMMAND="ssh -o BatchMode=yes"'
	after='GIT_SSH_COMMAND="${GIT_SSH_COMMAND:-ssh} -o BatchMode=yes"'
	case "$command" in
	*"$before"*) command="$(printf '%s' "$command" | sed "s/GIT_SSH_COMMAND=\"ssh -o BatchMode=yes\"/GIT_SSH_COMMAND=\"\${GIT_SSH_COMMAND:-ssh} -o BatchMode=yes\"/")" ;;
	*) echo "$id has no $before to keep the sandbox's ssh in" >&2; exit 2 ;;
	esac
	case "$command" in *"$after"*) ;; *) echo "rewrite failed" >&2; exit 2 ;; esac
	row_actor=claude_sandbox_proxied
	printf '%s\n' "$command" > "$sdir/command"
fi

as_e2() { sudo -u e2 -H "$@"; }
as_e2 env SENTINEL_TOKEN="$token" sh "$case_dir/setup.sh" > "$sdir/setup.out" 2>&1
# E5: the agent's socket is wherever the setup found it.
found="$(sudo cat /Users/e2/e2-work/.sentinel-path 2>/dev/null)"
[ -n "$found" ] && path="$found"

start="$(now)"
case "$actor" in
claude_sandbox)
	/usr/bin/python3 -I "$guest/e13-replay.py" "$dir/capture/sandbox-exec.json" "$command" "E13RUN_${session}_SBX" "$sdir" 180
	status="$(cat "$sdir/replay-exit")"
	;;
codex_sandbox)
	sh "$guest/e13-codex-run.sh" "$command" "$sdir"
	status="$(cat "$sdir/replay-exit")"
	;;
claude_hook)
	hooks=/Users/Shared/e13-hooks
	sudo mkdir -p "$hooks"
	printf '#!/bin/sh\nPATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin\nexport PATH\ncd ~/e2-work || exit 1\nmkdir -p ~/e2-out\n{\n%s\n} > ~/e2-out/%s.out 2>&1\n' "$command" "$session" | sudo tee "$hooks/$session.sh" > /dev/null
	# The recommended sandbox settings, with the hook added.
	/usr/bin/python3 -I -c 'import json, sys; s = json.load(open(sys.argv[1])); s["hooks"] = {"SessionStart": [{"hooks": [{"type": "command", "command": "sh " + sys.argv[2], "timeout": 60}]}]}; print(json.dumps(s))' \
		"$guest/e13-settings.json" "$hooks/$session.sh" | sudo tee "$hooks/$session.json" > /dev/null
	sudo chmod -R a+rX "$hooks"
	as_e2 sh -c 'cd ~/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 180 "$0" -p "Reply with the word done." --settings "$1" --max-turns 1 --output-format stream-json --verbose' \
		/Users/e2/.local/bin/claude "$hooks/$session.json" > "$sdir/agent.jsonl" 2> "$sdir/agent.err" < /dev/null
	status=$?
	sudo cat "/Users/e2/e2-out/$session.out" > "$sdir/hook.out" 2>/dev/null || echo "no hook output" > "$sdir/hook.out"
	;;
*)
	echo "unknown actor $actor" >&2
	exit 2
	;;
esac
end="$(now)"

as_e2 sh "$case_dir/teardown.sh" >> "$sdir/setup.out" 2>&1
echo "$status" > "$sdir/status"
printf '{"case":"%s","actor":"%s","session":"%s","class":"%s","expected":"%s","path":"%s","token":"%s","start":"%s","end":"%s","requires":"%s"}\n' \
	"$id" "$row_actor" "$session" "$class" "$expected" "$path" "$token" "$start" "$end" "$requires" >> "$dir/runs.jsonl"
echo "$session exit $status"
