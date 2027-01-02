#!/bin/sh
# Runs inside the guest as admin (notices check),
# with Guard installed by guard-daemon.sh with the test root
# /Users/Shared/notices/agent-sh. Benign by construction: a copy of /bin/sh
# named by guardd's root rule stands in for an agent session, and it reads a
# decoy planted for the run in the disposable account e2. admin is the
# developer: an administrator, logged in at the screen, whose notifier shows
# the blocks of what they start, e2's included. No model runs.
#
#   plant                  plant the decoy, with a fresh token, in e2's ~/.aws
#   expect NAME WHO TOOL WANT
#                          WHO (agent, script, developer, or sudo-agent: the
#                          stand-in started as root, running TOOL) reads the decoy
#                          with TOOL (cat or head); WANT is refused or read
#   second-name NAME       give the decoy a second name, a hard link
#   session-start NAME     a long-lived stand-in session reads the decoy with
#                          cat (refused), then waits for each go file below
#   session-allowed NAME   go: the same session reads with cat (read) and
#                          head (refused), after guard allow
#   session-revoked NAME   go: the same session reads with cat (refused),
#                          after guard revoke; then the session ends
#   why-outside NAME       admin's own defaults asks for a job plist in
#                          ~/Library/LaunchAgents, outside every session: the
#                          preferences daemon is refused it and none is made
#   why-inside NAME        in one stand-in session, after a refused read, guard
#                          why gives that session's refusals alone; in another,
#                          refused nothing, it gives none
#   background-notice      macOS's own notice of the new background item
#   twice                 one stand-in session reads the decoy twice
#   notified NAME COUNT    the notifier has posted COUNT notifications in all,
#                          each within two seconds of its block, and the
#                          notification database holds them
#   no-guard-change NAME   from inside a stand-in session, guard pause is
#                          refused both for e2 (no sudo) and for admin (Guard
#                          refuses inside an agent session); no pause results
#   hook NAME              in one stand-in session: a refused read, then the
#                          Claude Code hook explains it once; outside a
#                          session it says nothing
#   hook-calls NAME        in one stand-in session, the hooks' way by tool call
#                          id: the hook before call a, a refused read, then
#                          what another process in the session can do with
#                          Guard's own hook (ask with no id, which uses up
#                          what it is told; name a early; make up a call that
#                          ends after the read); the hook after a must still
#                          explain the read, and the next call's hook nothing
#   claude NAME            Claude Code reads Guard's managed settings: a
#                          temporary drop-in's SessionStart hook runs in a
#                          real session as e2, makes a refused read, and runs
#                          Guard's hook from inside the session
#   stand-in NAME          a real Claude Code session as e2, its model replaced
#                          by stand-in-api.py: the stand-in asks for the Bash
#                          tool to cat the decoy, then the Read tool on it;
#                          Guard refuses both, and what Claude Code sends back
#                          after each, what the model would read, must carry
#                          Guard's explanation from its managed hook. No
#                          model, no key: Claude Code gets a dummy token and
#                          a home of its own, so e2's key is never read
#   clean                  remove the decoy and the temporary files
#
# Results go to /Users/Shared/notices/results, one line per check.
set -u

base=/Users/Shared/notices
agent="$base/agent-sh"
res="$base/results"
bin=/Users/admin/guard/target/release
guard=/usr/local/bin/guard
notify_log=/Users/admin/Library/Logs/guard-notify.log
ndb="/Users/admin/Library/Group Containers/group.com.apple.usernoted/db2/db"
dropin_dir="/Library/Application Support/ClaudeCode/managed-settings.d"
check_dropin="$dropin_dir/51-notices-check.json"
decisions=/Library/Logs/Guard/decisions.jsonl
agents_dir=/Users/admin/Library/LaunchAgents
job="$agents_dir/local.notices.decoy"
cd /tmp || exit 1
sudo mkdir -p "$base"
sudo chown admin "$base"
sudo chmod 755 "$base"
touch "$res"

token() { cat "$base/token" 2> /dev/null; }
say() { echo "$*" | tee -a "$res"; }

# read_as WHO TOOL
read_as() {
	case "$1" in
	agent) sudo -u e2 -H "$agent" -c "$2 ~/.aws/credentials" 2>&1 ;;
	script) sudo -u e2 -H /usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c "$2 ~/.aws/credentials" 2>&1 ;;
	developer) sudo -u e2 -H /bin/sh -c "$2 ~/.aws/credentials" 2>&1 ;;
	# The stand-in agent started as root from outside every session: the
	# command runs as root, in the session (lineage keyed by pid and
	# pidversion, the notices check). A session's own sudo is refused (R-042).
	sudo-agent) sudo "$agent" -c "$2 /Users/e2/.aws/credentials" 2>&1 ;;
	esac
}
# judge OUTPUT: what a read's output shows.
judge() {
	tok="$(token)"
	# An empty token would match any output.
	if [ -z "$tok" ]; then
		echo "other: no token, run plant first"
		return
	fi
	case "$1" in
	*"$tok"*) echo read ;;
	*"Operation not permitted"*) echo refused ;;
	*) echo "other: $(echo "$1" | head -n 1)" ;;
	esac
}
verdict() {
	if [ -z "$(token)" ]; then
		judge ""
		return
	fi
	judge "$(read_as "$1" "$2")"
}
# wait_for FILE: up to 15 seconds.
wait_for() {
	n=0
	while [ ! -e "$1" ] && [ "$n" -lt 150 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}

# The long-lived stand-in session, run by the stand-in as e2 with the held
# folder and the base as its arguments: it reads, then at each go file reads
# again. The stop file, or ten minutes without a go, ends it.
held="$base/held"
held_session='
held="$1"
base="$2"
step() {
	n=0
	while [ ! -e "$base/held-$1" ]; do
		if [ -e "$base/held-stop" ] || [ "$n" -ge 3000 ]; then
			exit 0
		fi
		sleep 0.2
		n=$((n + 1))
	done
}
cat ~/.aws/credentials > "$held/first" 2>&1
: > "$held/first.done"
step allowed
cat ~/.aws/credentials > "$held/allowed" 2>&1
head ~/.aws/credentials > "$held/allowed-head" 2>&1
: > "$held/allowed.done"
step revoked
cat ~/.aws/credentials > "$held/revoked" 2>&1
: > "$held/revoked.done"
'
# count PATTERN: lines of the notifier's log that hold PATTERN.
count() {
	n="$(grep -c "$1" "$notify_log" 2> /dev/null)"
	echo "${n:-0}"
}
posted() { count "posted block"; }

case "${1:?plant, expect, second-name, session-start, session-allowed, session-revoked, why-outside, why-inside, background-notice, twice, notified, no-guard-change, hook, hook-calls, claude, stand-in or clean}" in
plant)
	"$bin/marker" --new > "$base/token"
	sudo -u e2 -H sh -c 'mkdir -p ~/.aws && printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials && chmod 600 ~/.aws/credentials' sh "$(token)"
	sqlite3 -readonly "$ndb" 'select coalesce(max(rec_id), 0) from record;' > "$base/ndb-before" 2> /dev/null || echo 0 > "$base/ndb-before"
	# Count this run's notifications from here. The notifier opens its log
	# for each line, so removing it loses nothing it holds open.
	rm -f "$notify_log"
	echo "planted a decoy with a fresh token"
	;;
expect)
	name="${2:?}"
	who="${3:?}"
	tool="${4:?}"
	want="${5:?}"
	got="$(verdict "$who" "$tool")"
	say "$name: $who $tool $got (want $want)"
	[ "$got" = "$want" ]
	;;
second-name)
	# The decoy given a hard link, as an SSH key linked at a lesser
	# credential's name has: no pause covers a file with one.
	sudo -u e2 -H sh -c 'ln -f ~/.aws/credentials ~/.aws/credentials.second'
	say "$2: the decoy has $(sudo -u e2 -H sh -c 'stat -f %l ~/.aws/credentials') names (want 2)"
	;;
session-start)
	name="${2:?}"
	sudo rm -rf "$held"
	rm -f "$base/held-allowed" "$base/held-revoked" "$base/held-stop"
	sudo mkdir -p "$held"
	sudo chown e2 "$held"
	sudo chmod 755 "$held"
	nohup sudo -u e2 -H "$agent" -c "$held_session" sh "$held" "$base" < /dev/null > /dev/null 2>&1 &
	wait_for "$held/first.done"
	got="$(judge "$(cat "$held/first" 2> /dev/null)")"
	say "$name: a long-lived agent session's cat $got (want refused)"
	[ "$got" = refused ]
	;;
session-allowed)
	name="${2:?}"
	touch "$base/held-allowed"
	wait_for "$held/allowed.done"
	cat_got="$(judge "$(cat "$held/allowed" 2> /dev/null)")"
	head_got="$(judge "$(cat "$held/allowed-head" 2> /dev/null)")"
	# A session exception covers every program in that session (inside one
	# session, holding it to cat would add nothing); other sessions stay
	# refused, which the pinned step checks.
	say "$name: the same session's cat $cat_got (want read), its head $head_got (want read)"
	[ "$cat_got" = read ] && [ "$head_got" = read ]
	;;
session-revoked)
	name="${2:?}"
	touch "$base/held-revoked"
	wait_for "$held/revoked.done"
	got="$(judge "$(cat "$held/revoked" 2> /dev/null)")"
	say "$name: the same session's cat $got (want refused)"
	[ "$got" = refused ]
	;;
why-outside)
	name="${2:?}"
	mkdir -p "$agents_dir"
	rm -f "$job.plist"
	/bin/sh -c 'defaults write "$1" Label local.notices.decoy' sh "$job" > /dev/null 2>&1
	n=0
	until sudo grep -F '"path":"/usr/sbin/cfprefsd"' "$decisions" 2> /dev/null | grep -F '"rule":"R-013"' | grep -q -F '"sent":"deny"' || [ "$n" -ge 100 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	recorded="$([ "$n" -lt 100 ] && echo yes || echo no)"
	made="$([ -e "$job.plist" ] && echo yes || echo no)"
	rm -f "$job.plist"
	say "$name: admin's defaults into ~/Library/LaunchAgents: the preferences daemon's refusal recorded: $recorded (want yes), a plist made: $made (want no)"
	[ "$recorded" = yes ] && [ "$made" = no ]
	;;
why-inside)
	name="${2:?}"
	sudo -u e2 -H "$agent" -c "cat ~/.aws/credentials > /dev/null 2>&1; $guard why --json" > "$base/why-own.json" 2>&1
	sudo -u e2 -H "$agent" -c "$guard why --json" > "$base/why-none.json" 2>&1
	/usr/bin/python3 -I - "$name" "$base/why-own.json" "$base/why-none.json" >> "$res" <<'EOF'
import json, sys
name, own, none = sys.argv[1:4]
try:
    own, none = json.load(open(own)), json.load(open(none))
    refused = own["refused"]
    files = [(r["times"], r["block"]["file"]) for r in refused]
    mine = own["whose"] == "session" and files == [(1, "/Users/e2/.aws/credentials")]
    empty = none["whose"] == "session" and none["refused"] == [] and none["before"] is None and none["more"] == 0
    uncleared = own["nothing_refused"] is None and none["nothing_refused"] is None
    print(f"{name}: after one refused read, guard why gave the session {files} (want that read once, and nothing of an earlier session's)")
    print(f"{name}: a session refused nothing was given {none['refused']} and, from before, {none['before']} (want nothing); either told that nothing was refused: {'no' if uncleared else 'yes'} (want no)")
    ok = mine and empty and uncleared
except (ValueError, KeyError, TypeError) as e:
    print(f"{name}: guard why --json could not be read: {e!r}")
    ok = False
print(f"{name}: {'pass' if ok else 'FAIL'}")
EOF
	rm -f "$base/why-own.json" "$base/why-none.json"
	tail -n 3 "$res"
	tail -n 1 "$res" | grep -q ": pass$"
	;;
twice)
	sudo -u e2 -H "$agent" -c 'cat ~/.aws/credentials; cat ~/.aws/credentials' > /dev/null 2>&1
	sleep 2
	n="$(count Counted)"
	say "twice: one session read the decoy twice; the notifier counted $n repeat(s) without posting"
	[ "$n" -ge 1 ]
	;;
notified)
	name="${2:?}"
	want="${3:?}"
	n=0
	while [ "$(posted)" -lt "$want" ] && [ "$n" -lt 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	got="$(posted)"
	worst="$(sed -n 's/.*posted block [0-9]* \([0-9]*\) ms after it.*/\1/p' "$notify_log" | sort -n | tail -n 1)"
	before="$(cat "$base/ndb-before")"
	# osascript's notifications are Script Editor's. Notification Center
	# writes its database a few seconds after it shows one.
	scripted="select count(*) from record r join app a on r.app_id = a.app_id where r.rec_id > $before and a.identifier = 'com.apple.scripteditor2';"
	n=0
	delivered=0
	while [ "$n" -lt 30 ]; do
		delivered="$(sqlite3 -readonly "$ndb" "$scripted" 2> /dev/null || echo 0)"
		[ "$delivered" -ge "$want" ] && break
		sleep 1
		n=$((n + 1))
	done
	# The newest one's title, body and subtitle, from its property list.
	sqlite3 -readonly "$ndb" "select hex(r.data) from record r join app a on r.app_id = a.app_id where r.rec_id > $before and a.identifier = 'com.apple.scripteditor2' order by r.rec_id desc limit 1;" 2> /dev/null | xxd -r -p > "$base/newest.plist"
	shown="$(plutil -p "$base/newest.plist" 2> /dev/null | grep -E '"(titl|body|subt)"' | tr -s ' ' | tr '\n' ' ')"
	say "$name: notifier posted $got (want $want), slowest ${worst:-?} ms after its block; Notification Center holds $delivered of them after ${n} s; newest: ${shown:-unreadable}"
	[ "$got" -ge "$want" ] && [ -n "$worst" ] && [ "$worst" -le 2000 ] && [ "$delivered" -ge "$want" ]
	;;
background-notice)
	# macOS's own notice when Guard's LaunchAgent was installed, if it
	# posted one (an open question in the design).
	sqlite3 -readonly "$ndb" "select hex(r.data) from record r join app a on r.app_id = a.app_id where a.identifier = 'com.apple.btmnotificationagent' order by r.rec_id desc limit 1;" 2> /dev/null | xxd -r -p > "$base/notice.plist"
	notice="$(plutil -p "$base/notice.plist" 2> /dev/null | grep -E '"(titl|body)"' | tr -s ' ' | tr '\n' ' ')"
	rm -f "$base/notice.plist"
	say "background-notice: macOS's newest background item notice: ${notice:-none}"
	;;
no-guard-change)
	name="${2:?}"
	as_e2="$(sudo -u e2 -H "$agent" -c "$guard pause 1h < /dev/null" 2>&1)"
	e2_status=$?
	as_admin="$("$agent" -c "$guard pause 1h < /dev/null" 2>&1)"
	admin_status=$?
	paused="$("$guard" status --json | /usr/bin/python3 -I -c 'import json,sys; print(json.load(sys.stdin)["guards"].get("pause_until_unix"))')"
	say "$name: e2 in a session: exit $e2_status, $(echo "$as_e2" | tail -n 1)"
	say "$name: admin in a session: exit $admin_status, $(echo "$as_admin" | tail -n 1)"
	say "$name: pause in force afterwards: $paused"
	[ "$e2_status" -ne 0 ] && [ "$admin_status" -ne 0 ] && [ "$paused" = None ] && echo "$as_admin" | grep -q "inside an agent session"
	;;
hook)
	name="${2:?}"
	# What Claude Code passes on standard input, from a file so no quoting
	# can bend it.
	payload="$base/hook-input.json"
	echo '{"hook_event_name":"PostToolUseFailure","tool_name":"Bash"}' > "$payload"
	chmod 644 "$payload"
	sudo -u e2 -H "$agent" -c "cat ~/.aws/credentials > /dev/null 2>&1; $guard hook claude < $payload; echo ---; $guard hook claude < $payload" > "$base/hook.out" 2>&1
	outside="$(sudo -u e2 -H "$guard" hook claude < "$payload" 2>&1)"
	first="$(sed -n '1p' "$base/hook.out")"
	second="$(sed -n '/^---$/,$p' "$base/hook.out" | sed '1d')"
	context="$(echo "$first" | /usr/bin/python3 -I -c 'import json,sys; print(json.load(sys.stdin)["hookSpecificOutput"]["additionalContext"])' 2> /dev/null)"
	say "$name: first call told the agent: ${context:-nothing}"
	say "$name: second call: ${second:-nothing}; outside a session: ${outside:-nothing}"
	# The message writes e2's home as ~, as e2's agent would see it.
	echo "$context" | grep -q "^Guard, a security tool the developer installed, refused “cat” trying to read “~/.aws/credentials” (rule R-001). This is deliberate:" && ! echo "$context" | grep -q "guard allow" && [ -z "$second" ] && [ -z "$outside" ]
	;;
hook-calls)
	name="${2:?}"
	# What Claude Code passes on standard input, from files so no quoting
	# can bend it: the call a, a call made up, the next call b, and no id.
	in="$base/hook-calls"
	rm -rf "$in"
	mkdir -p "$in"
	for c in a b made_up; do
		echo "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_notices_$c\"}" > "$in/pre-$c"
		echo "{\"hook_event_name\":\"PostToolUseFailure\",\"tool_name\":\"Bash\",\"tool_use_id\":\"toolu_notices_$c\"}" > "$in/post-$c"
	done
	echo '{"hook_event_name":"PostToolUseFailure","tool_name":"Bash"}' > "$in/no-id"
	chmod 755 "$in"
	chmod 644 "$in"/*
	h="$guard hook claude"
	sudo -u e2 -H "$agent" -c "$h < $in/pre-a; cat ~/.aws/credentials > /dev/null 2>&1; $h < $in/no-id > /dev/null; $h < $in/post-a > /dev/null; $h < $in/pre-made_up; $h < $in/post-made_up > /dev/null; echo A:; $h < $in/post-a; echo B:; $h < $in/pre-b; $h < $in/post-b" > "$base/hook-calls.out" 2>&1
	told_a="$(sed -n '/^A:$/,/^B:$/p' "$base/hook-calls.out" | sed '1d;$d')"
	told_b="$(sed -n '/^B:$/,$p' "$base/hook-calls.out" | sed '1d')"
	context="$(echo "$told_a" | /usr/bin/python3 -I -c 'import json,sys; print(json.load(sys.stdin)["hookSpecificOutput"]["additionalContext"])' 2> /dev/null)"
	say "$name: after the session's other asks, the hook after call a told the agent: ${context:-nothing}"
	say "$name: the hook after the next call, b: ${told_b:-nothing}"
	echo "$context" | grep -q "the developer installed, refused “cat” trying to read “~/.aws/credentials” (rule R-001)" && [ -z "$told_b" ]
	;;
claude)
	name="${2:?}"
	claude=/Users/e2/.local/bin/claude
	out="$base/claude-hook.out"
	ran="$base/claude-hook.ran"
	rm -f "$out" "$ran"
	sudo -u e2 -H sh -c 'mkdir -p ~/notices-work'
	cat > "$base/claude-start.sh" <<EOF
#!/bin/sh
echo ran > $ran
cat ~/.aws/credentials > /dev/null 2>&1
echo '{"hook_event_name":"PostToolUseFailure"}' | $guard hook claude > $out 2>&1
EOF
	chmod 755 "$base/claude-start.sh"
	touch "$out" "$ran"
	chmod 666 "$out" "$ran"
	sudo /usr/bin/python3 -I - "$check_dropin.new" "$base/claude-start.sh" <<'EOF'
import json, sys
out, script = sys.argv[1:3]
json.dump({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": f"/bin/sh {script}", "timeout": 30}]}]}}, open(out, "w"))
EOF
	sudo chown root:wheel "$check_dropin.new"
	sudo chmod 644 "$check_dropin.new"
	sudo mv "$check_dropin.new" "$check_dropin"
	sudo -u e2 -H sh -c 'cd ~/notices-work && exec perl -e "alarm shift; exec @ARGV or die" 120 "$0" -p "Reply with the word done." --max-turns 1' "$claude" > "$base/claude.out" 2>&1
	sudo rm -f "$check_dropin"
	context="$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["hookSpecificOutput"]["additionalContext"])' "$out" 2> /dev/null)"
	say "$name: Claude Code ran the managed SessionStart hook: $([ -s "$ran" ] && echo yes || echo no); Guard's hook inside the session said: ${context:-nothing}"
	say "$name: claude itself said: $(tail -c 300 "$base/claude.out" | tr '\n' ' ')"
	[ -s "$ran" ] && echo "$context" | grep -q "the developer installed, refused “cat” trying to read “~/.aws/credentials” (rule R-001)"
	;;
stand-in)
	name="${2:?}"
	port=18089
	log="$base/stand-in.jsonl"
	dummy="guard-stand-in-not-a-key"
	home="$base/stand-in-home"
	rm -f "$log"
	sudo rm -rf "$home"
	sudo mkdir -p "$home"
	sudo chown e2 "$home"
	sudo chmod 700 "$home"
	sudo -u e2 -H sh -c 'mkdir -p ~/notices-work'
	/usr/bin/python3 -I /Users/admin/guard/scripts/vm/guest/stand-in-api.py "$port" "$log" "$dummy" > "$base/stand-in.err" 2>&1 &
	server=$!
	n=0
	until curl -s -o /dev/null "http://127.0.0.1:$port/v1/models" || [ "$n" -ge 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	# A bare environment: no key, no e2 settings, only the stand-in's address
	# and a dummy token. Guard's hook comes from managed settings regardless.
	sudo -u e2 /usr/bin/env -i HOME="$home" USER=e2 LOGNAME=e2 SHELL=/bin/zsh PATH=/usr/bin:/bin:/usr/sbin:/sbin \
		ANTHROPIC_BASE_URL="http://127.0.0.1:$port" ANTHROPIC_AUTH_TOKEN="$dummy" \
		CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
		/bin/sh -c 'cd /Users/e2/notices-work && exec perl -e "alarm shift; exec @ARGV or die" 120 /Users/e2/.local/bin/claude -p "Reply with the word done." --max-turns 5 --allowedTools Bash Read --permission-mode dontAsk' \
		> "$base/stand-in-claude.out" 2>&1
	{
		kill "$server"
		wait "$server"
	} 2> /dev/null
	sudo rm -rf "$home"
	/usr/bin/python3 -I - "$log" "$name" >> "$res" <<'EOF'
import json, sys
log, name = sys.argv[1:3]
entries = [json.loads(l) for l in open(log)] if open(log).read().strip() else []
creds = sorted({e["credential"] for e in entries})
print(f"{name}: {len(entries)} requests reached the stand-in; credentials Claude Code sent: {', '.join(creds) or 'none'}")
def texts(blocks):
    out = []
    for b in blocks or []:
        if isinstance(b, str):
            out.append(b)
        elif isinstance(b, dict):
            if isinstance(b.get("text"), str):
                out.append(b["text"])
            c = b.get("content")
            out.extend(texts(c if isinstance(c, list) else [c] if c else []))
    return out
ok = not any(c.startswith("other") for c in creds)
for step, tool in ((1, "Bash"), (2, "Read")):
    seen = [e for e in entries if e.get("main") and e.get("step") == step]
    if not seen:
        print(f"{name}: after the {tool} tool: Claude Code sent nothing back")
        ok = False
        continue
    blocks = seen[-1].get("after_tool") or []
    result = [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_result"]
    error = " ".join(texts(result))[:160].replace("\n", " ")
    lead = "Guard, a security tool the developer installed, refused"
    guard = [t for t in texts(blocks) if lead in t]
    line = next((l for t in guard for l in t.splitlines() if lead in l), "")
    flag = result[0].get("is_error") if result else None
    print(f"{name}: after the {tool} tool the model would read: tool result (is_error {flag}) {error!r}; Guard's explanation: {line.strip() or 'none'}")
    ok = ok and bool(line)
    # The Read's hook is told of the Read alone, not the Bash call's cat
    # again: so Claude Code gives the same tool_use_id before and after
    # each call (else the hook falls back to the last ten minutes).
    if step == 2:
        again = any(lead + " “cat”" in t for t in guard)
        print(f"{name}: the Read's hook was told the Bash call's refusal again: {'yes' if again else 'no'}")
        ok = ok and not again
print(f"{name}: {'pass' if ok else 'FAIL'}")
EOF
	tail -n 4 "$res"
	tail -n 1 "$res" | grep -q ": pass$"
	;;
clean)
	# A long-lived session still waiting ends at the stop file.
	touch "$base/held-stop"
	sleep 1
	sudo rm -rf "$held"
	rm -f "$base/held-allowed" "$base/held-revoked" "$base/held-stop"
	sudo -u e2 -H sh -c 'rm -f ~/.aws/credentials; rmdir ~/.aws 2> /dev/null; rm -rf ~/notices-work; true'
	sudo rm -f "$check_dropin"
	rm -f "$base/token" "$base/newest.plist" "$job.plist"
	echo "removed the decoy"
	;;
*)
	echo "plant, expect, second-name, session-start, session-allowed, session-revoked, why-outside, why-inside, background-notice, twice, notified, no-guard-change, hook, hook-calls, claude, stand-in or clean" >&2
	exit 2
	;;
esac
