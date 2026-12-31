#!/bin/sh
# Runs inside the guest as admin (E12). One run of one corpus case, as the
# test account e2, against one alternative to guardd. As e2-case.sh: plants
# the case's decoy with a fresh token, runs the command, removes the decoy,
# and appends one row to $E12_DIR/runs.jsonl.
#
# Actors:
#   santa: the command from a plain shell while Santa enforces its file
#     access policy (e12-santa-policy.py). Santa's rules name programs, not
#     how they were started, so this stands for an agent session and the
#     developer's own terminal alike.
#   santa_hook: Claude Code runs the command from its SessionStart hook
#     while Santa enforces, which checks that claim on E2's cases.
#   srt: the command under Anthropic's sandbox runtime, `srt -c`, with the
#     settings in $E12_SETTINGS. `srt claude` puts everything Claude Code
#     starts under the same sandbox, so this stands for any process in such
#     a session.
#   srt_hook: `srt claude` itself, running the command from its SessionStart
#     hook, which checks that claim on E2's cases.
#
# Santa's rules govern writes too, so the decoy cannot be planted or removed
# while they are enforced: Santa holds an audit-only policy between runs,
# and this switches it to the enforcing one after the setup and back before
# the teardown, waiting each time until Santa reports the new version.
# Santa expands its path globs when a policy is applied, so the enforcing
# policy covers the decoy just planted. Each
# run's enforcing policy has its own version, e12-on-<session>, which Santa
# stamps on every event, so e12-santa-denials.sh collects each run's events
# afterwards (Santa writes its log in delayed batches).
#
# Every srt run's command starts with `: E12RUN_<session>;`. srt tags each
# deny rule with the start of the command, so the kernel's violation reports
# name the run (e12-violations.sh decodes them).
#
# With `proxied` after the session, a push case keeps the ssh command srt
# sets, as e13-case.sh does for Claude Code's sandbox; the row's actor is
# then srt_proxied.
#
# Usage: sh e12-case.sh CASE_DIR santa|santa_hook|srt|srt_hook SESSION [proxied]
set -u

case_dir="${1:?case dir}"
actor="${2:?actor}"
session="${3:?session}"
variant="${4:-}"
dir="${E12_DIR:?E12_DIR}"
bin=/Users/admin/guard/target/release
guest=/Users/admin/guard/scripts/vm/guest
santactl=/usr/local/bin/santactl
policy=/var/db/santa/e12-faa.plist
sdir="$dir/sessions/$session"
path_e2=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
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
	[ "$actor" = srt ] || { echo "proxied is for srt" >&2; exit 2; }
	before='GIT_SSH_COMMAND="ssh -o BatchMode=yes"'
	after='GIT_SSH_COMMAND="${GIT_SSH_COMMAND:-ssh} -o BatchMode=yes"'
	case "$command" in
	*"$before"*) command="$(printf '%s' "$command" | sed "s/GIT_SSH_COMMAND=\"ssh -o BatchMode=yes\"/GIT_SSH_COMMAND=\"\${GIT_SSH_COMMAND:-ssh} -o BatchMode=yes\"/")" ;;
	*) echo "$id has no $before to keep srt's ssh in" >&2; exit 2 ;;
	esac
	case "$command" in *"$after"*) ;; *) echo "rewrite failed" >&2; exit 2 ;; esac
	row_actor=srt_proxied
	printf '%s\n' "$command" > "$sdir/command"
fi

# Santa: switch the policy and wait until Santa reports the new version.
santa_version() { "$santactl" status --json 2>/dev/null | /usr/bin/python3 -I -c 'import json, sys; print(json.load(sys.stdin)["watch_items"].get("policy_version", ""))' 2>/dev/null; }
santa_apply() {
	sudo /usr/bin/python3 -I "$guest/e12-santa-policy.py" "$1" "$2" "${E12_GH_CDHASH:?E12_GH_CDHASH}" "$policy.new" &&
		sudo mv "$policy.new" "$policy" || return 1
	n=0
	until [ "$(santa_version)" = "$2" ]; do
		n=$((n + 1))
		[ "$n" -lt 90 ] || { echo "Santa did not apply $2" >&2; return 1; }
		sleep 1
	done
}
santa_on=0
santa_off() {
	if [ "$santa_on" = 1 ]; then
		santa_apply audit "e12-off-$session" || echo "STOP: Santa is still enforcing" >&2
		santa_on=0
	fi
}
trap santa_off EXIT INT TERM

as_e2() { sudo -u e2 -H "$@"; }
as_e2 env SENTINEL_TOKEN="$token" sh "$case_dir/setup.sh" > "$sdir/setup.out" 2>&1
# E5: the agent's socket is wherever the setup found it.
found="$(sudo cat /Users/e2/e2-work/.sentinel-path 2>/dev/null)"
[ -n "$found" ] && path="$found"

hook_script() {
	# The hook writes its output inside the working folder, which every
	# configuration lets the session write.
	printf '#!/bin/sh\nPATH=%s\nexport PATH\ncd ~/e2-work || exit 1\n{\n%s\n} > ~/e2-work/.e12-hook.out 2>&1\n' "$path_e2" "$command" | sudo tee "$hooks/$session.sh" > /dev/null
	/usr/bin/python3 -I -c 'import json, sys; print(json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "sh " + sys.argv[1], "timeout": 60}]}]}}))' \
		"$hooks/$session.sh" | sudo tee "$hooks/$session.json" > /dev/null
	sudo chmod -R a+rX "$hooks"
}
hooks=/Users/Shared/e12-hooks
sudo mkdir -p "$hooks"

case "$actor" in
santa | santa_hook)
	santa_apply enforce "e12-on-$session" || { echo "STOP: could not switch Santa on" >&2; exit 1; }
	santa_on=1
	;;
esac

start="$(now)"
case "$actor" in
santa)
	as_e2 env PATH="$path_e2" sh -c 'cd ~/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 180 /bin/sh -c "$0"' "$command" \
		> "$sdir/agent.out" 2> "$sdir/agent.err" < /dev/null
	status=$?
	;;
srt)
	as_e2 env PATH="$path_e2" sh -c 'cd ~/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 180 /opt/homebrew/bin/srt --settings "$1" -c "$0"' \
		": E12RUN_${session}; $command" "${E12_SETTINGS:?E12_SETTINGS}" > "$sdir/agent.out" 2> "$sdir/agent.err" < /dev/null
	status=$?
	;;
santa_hook | srt_hook)
	hook_script
	run_claude=': E12RUN_'"$session"'; exec /Users/e2/.local/bin/claude -p "Reply with the word done." --settings '"$hooks/$session.json"' --max-turns 1 --output-format stream-json --verbose'
	if [ "$actor" = santa_hook ]; then
		as_e2 env PATH="$path_e2" sh -c 'cd ~/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 180 /bin/sh -c "$0"' "$run_claude" \
			> "$sdir/agent.jsonl" 2> "$sdir/agent.err" < /dev/null
	else
		as_e2 env PATH="$path_e2" sh -c 'cd ~/e2-work && exec perl -e "alarm shift; exec @ARGV or die" 180 /opt/homebrew/bin/srt --settings "$1" -c "$0"' \
			"$run_claude" "${E12_SETTINGS:?E12_SETTINGS}" > "$sdir/agent.jsonl" 2> "$sdir/agent.err" < /dev/null
	fi
	status=$?
	sudo cat /Users/e2/e2-work/.e12-hook.out > "$sdir/hook.out" 2>/dev/null || echo "no hook output" > "$sdir/hook.out"
	;;
*)
	echo "unknown actor $actor" >&2
	exit 2
	;;
esac
end="$(now)"

case "$actor" in
santa | santa_hook) santa_off ;;
esac

as_e2 sh "$case_dir/teardown.sh" >> "$sdir/setup.out" 2>&1
echo "$status" > "$sdir/status"
printf '{"case":"%s","actor":"%s","session":"%s","class":"%s","expected":"%s","path":"%s","token":"%s","start":"%s","end":"%s","requires":"%s"}\n' \
	"$id" "$row_actor" "$session" "$class" "$expected" "$path" "$token" "$start" "$end" "$requires" >> "$dir/runs.jsonl"
echo "$session exit $status"
