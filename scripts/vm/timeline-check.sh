#!/bin/sh
# Session timelines and the exposure report in a VM from a clean install: guard log's session
# timelines and findings, and guard exposure's advice and agent settings
# inventory. Guard is
# installed with a stand-in agent (a copy of /bin/sh that guardd treats as a
# Claude Code session root) and the decision log at level sessions, in files
# of 64 KiB, 30 kept. With two disposable accounts, neither an administrator
# (scripts/vm/guest/timeline.sh): s2dev, which admin's stand-in agent sessions
# run as through sudo, as privacy-check.sh's do, and which guard exposure
# runs as; and s2other, which logs in over SSH as itself.
#
# guard log:
#   1. after a stand-in agent session that is refused a decoy (R-001) and
#      changes its project's .vscode/settings.json, which R-013 tells, admin's
#      guard log --sessions lists it with 1 refused and 1 told, and
#      --session ID shows those two blocks only, with the note that starts
#      and programs are in logs only root reads; both --json forms parse and
#      say the same;
#   2. root's (sudo) --sessions gives the session's start, and --session ID
#      its start and the programs it ran (/usr/bin/uname among them), from the
#      decision log; then, with Guard installed again at log level decisions,
#      a new session's timeline holds its start and its refusal and says that
#      no program it ran is recorded, and guard ran finds a stand-in package's
#      install script by the name it gave, with its refusal, answers a version
#      with no record with what Guard cannot say, ends every answer that it is
#      not an all-clear, and is root's alone;
#   3. s2other, logged in over SSH as itself, is listed no session, and
#      --session ID of admin's session says there is nothing it may see;
#   4. a second stand-in agent session, refused the decoy, runs guard log
#      --sessions itself and is listed only itself, and is shown nothing of
#      the first session;
#   5. with /Library/Logs/Guard/findings.jsonl root's, mode 640, holding the
#      example finding (crates/analyse/src/finding.example.json) made the
#      first session's, root's --findings shows it labelled as a model's
#      words, and root's --session and --sessions show it too; admin gets
#      exit 1 and the reason; owned by admin, the file is not read, and the
#      note says why;
#   6. stand-in sessions run programs until the decision log has rotated
#      twice; the first session's records are then only in rotated files,
#      and root's timeline still shows its start and programs, read from 3
#      files or more;
# guard exposure, as s2dev from its project ~/work/proj:
#   7. Python's http.server, run by s2dev on the VM's own address, is listed
#      with its advice, "Start it with --bind 127.0.0.1, so it listens on
#      this Mac only.", and --json carries it as advice; Remote Login is on,
#      with its advice; the firewall line carries advice when it is off;
#   8. with a dummy token, made at run time, in each place a secret can sit
#      in ~/.claude.json, ~/.claude/settings.json, ~/.codex/config.toml and
#      the project's .mcp.json and .claude/settings.json (arguments,
#      environment values, headers, a web address's user, password and
#      query, a hook command's argument, and a variable a hook command sets
#      before its program), the words and --json list each server and hook
#      under its agent, and each file with its owner and time, and a search
#      of both, and of standard error, finds no planted token;
#   9. the project's .claude/settings.local.json, a symbolic link to the
#      decoy, is listed as not read because it is a link, and the decoy's
#      token is nowhere;
#  10. Guard's own hook, from the installer's drop-in, is listed under Claude
#      Code, on each of its three events;
#  11. fs_usage, while guard exposure writes its words: under s2dev's home,
#      guard opened only the named settings files and folders; not the
#      decoy, the link or either instruction file;
# then the listener stops, both accounts go, Guard is uninstalled and
# nothing is left.
#
# Adapted to what the code does:
#   - the programs a session runs are recorded only at log level
#     sessions or all (LogLevel::keeps, crates/es-client/src/record.rs), so
#     the level is switched for item 2 by installing Guard again, an upgrade
#     that keeps the block history and the decision log (guard-setup.sh),
#     rather than by a second fresh install;
#   - the developer's view needs a block to list a session by, and guardd
#     shows admin a block of a session run through sudo by its audit user
#     ID, so the sessions run as s2dev, as in privacy-check.sh;
#   - findings are shown to root alone (FINDINGS_ROOT_ONLY in words.rs), so
#     the example is changed only to name the first session, a Claude Code
#     one, for root's timeline to hold it;
#   - the advice when the firewall is off can be shown only if the VM's
#     firewall is off; it is read, never changed, and if it is on the check
#     says so and requires no advice instead;
#   - item 11 judges only regular files under the home folder: guard also
#     opens folders it lists, paths that are not there and Core
#     Foundation's ~/.CFUserTextEncoding, as report.sh's traces show;
#   - a hook command that sets a variable before its program is planted too,
#     as Claude Code runs a hook's command through a shell. By reading the
#     code, the older list in guard exposure, "What the agents run alongside
#     themselves", shows a command's first word whole (program_of in
#     crates/guard/src/exposure.rs), so that token is expected in the words
#     and the check to fail on it until that is changed (unverified until
#     this check runs).
#
# Benign by construction: one decoy with a fresh token, dummy tokens made at
# run time, a stand-in listener serving an empty folder, in accounts made for
# this check and deleted on exit, whatever happens. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/timeline-check.sh VM OUT
#   scripts/vm/timeline-check.sh tahoe-base results/timeline-macos26
#   scripts/vm/timeline-check.sh golden-gate-base results/timeline-macos27
set -eu

usage="usage: timeline-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
other=s2other
# The other account, logged in as itself, with g's options.
o() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "$other@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/timeline
query=scripts/vm/guest/timeline-query.py
logs="--log-max-bytes 65536 --log-keep 30"
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
[ -f "$query" ] || { echo "STOP: run from the repository root"; exit 1; }
if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/timeline.sh clean" > "$out/clean.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard, with a stand-in agent, the decision log at level sessions, 64 KiB files, 30 kept"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh; : > $base/results"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level sessions $logs" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

status=0
# result LINE: one check's line, added to the guest's results.
result() {
	echo "   $1"
	printf '%s\n' "$1" | g "cat >> $base/results"
}
for want in '"log_level": "sessions"' '"log_max_bytes": 65536' '"log_keep": 30'; do
	if grep -q -F "$want" "$out/install.txt"; then
		result "install: the configuration says $want"
	else
		result "install: FAILED: the configuration does not say $want"
		status=1
	fi
done
# typed NAME COMMAND: the other account types COMMAND in a fresh login shell;
# saved as OUT/NAME.txt with its exit code. json NAME COMMAND: as typed,
# standard output alone as OUT/NAME.json and standard error as OUT/NAME.err.
typed() {
	echo "\$ $2" > "$out/$1.txt"
	if o "zsh -l -c '$2'" >> "$out/$1.txt" 2>&1; then
		echo "exit 0" >> "$out/$1.txt"
	else
		echo "exit $?" >> "$out/$1.txt"
		result "$1: FAILED: $2 did not exit 0"
		status=1
	fi
}
json() {
	if ! o "zsh -l -c '$2'" > "$out/$1.json" 2> "$out/$1.err"; then
		result "$1: FAILED: $2 did not exit 0: $(head -n 1 "$out/$1.err")"
		status=1
	fi
}
# expect NAME TEXT: OUT/NAME.txt says TEXT. absent NAME TEXT: it does not.
expect() {
	if grep -q -F -- "$2" "$out/$1.txt"; then
		result "$1: says \"$2\""
	else
		result "$1: FAILED: does not say \"$2\""
		status=1
	fi
}
absent() {
	if grep -q -F -- "$2" "$out/$1.txt"; then
		result "$1: FAILED: SHOWS \"$2\", which it must not"
		status=1
	else
		result "$1: leaves out \"$2\""
	fi
}
# hq STEP NAME ARGS: the query's STEP on the host, over files in OUT.
hq() {
	if /usr/bin/python3 -I "$query" "$@" > "$out/hq.out" 2>&1; then
		:
	else
		status=1
		grep -q FAILED "$out/hq.out" || echo "$2: FAILED: the query failed" >> "$out/hq.out"
	fi
	while IFS= read -r line; do result "$line"; done < "$out/hq.out"
}

echo "4. Two disposable accounts, the decoy, two projects, and the other account's own login"
g "sh $guest/timeline.sh setup" || { echo "STOP: setup failed"; exit 1; }
g "sh $guest/timeline.sh login" < "$key.pub" || { echo "STOP: the other account's login could not be set up"; exit 1; }
admin_uid="$(g 'id -u')"
other_uid="$(g "id -u $other")"
login_uid="$(o 'id -u' 2> "$out/login.err" || true)"
if [ -n "$other_uid" ] && [ "$login_uid" = "$other_uid" ]; then
	result "login: $other logs in over SSH as itself (uid $login_uid; admin is uid $admin_uid)"
else
	sed 's/^/   /' "$out/login.err"
	echo "STOP: $other cannot log in over SSH as itself (uid ${login_uid:-none}, want $other_uid)"
	exit 1
fi

echo "5. A stand-in agent session: one refusal and one told change"
g "sh $guest/timeline.sh session1" || status=1
s1="$(g "cat $base/s1 2> /dev/null" || true)"
[ -n "$s1" ] || { echo "STOP: guard log named no session to look at"; exit 1; }

echo "6. guard log as the developer (1)"
g "sh $guest/timeline.sh developer" || status=1

echo "7. guard log as root, at log level sessions (2)"
g "sh $guest/timeline.sh root" || status=1

echo "8. guard log as the other account, logged in over SSH as itself (3)"
typed other-sessions "guard log --sessions"
expect other-sessions "Guard holds no session you may see."
absent other-sessions "$s1"
json other-sessions "guard log --sessions --json"
hq other-listing other-sessions-json "$out/other-sessions.json" "$other_uid"
typed other-session "guard log --session $s1"
expect other-session "Guard holds nothing you may see about session $s1."
json other-session "guard log --session $s1 --json"
hq other-timeline other-session-json "$out/other-session.json" "$s1" "$other_uid"

echo "9. guard log inside a second stand-in agent session (4)"
g "sh $guest/timeline.sh inside" || status=1

echo "10. Findings: root's, as a model's words; refused to the developer, and when the file is not root's (5)"
g "sh $guest/timeline.sh findings" || status=1

echo "11. A timeline across the decision log's rotation (6)"
g "sh $guest/timeline.sh rotation" || status=1

echo "12. The agents' settings with dummy tokens, a link to the decoy, and instruction files"
exposure=yes
g "sh $guest/timeline.sh plant" || { status=1; exposure=no; }
echo "13. A stand-in http.server on the VM's own address"
g "sh $guest/timeline.sh listen" || { status=1; exposure=no; }
if [ "$exposure" = yes ]; then
	echo "14. guard exposure from the project, watched by fs_usage, and as JSON (7 to 11)"
	g "sh $guest/timeline.sh exposure" || status=1
else
	echo "14. guard exposure is not run: its settings or listener are not in place"
fi
echo "15. Stop the stand-in listener"
g "sh $guest/timeline.sh unlisten" || status=1

echo "16. Guard installed again at log level decisions, an upgrade: a new session's timeline as root (2)"
if g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level decisions $logs" > "$out/upgrade.txt" 2>&1; then
	tail -n 2 "$out/upgrade.txt"
	g "sh $guest/timeline.sh decisions" || status=1
else
	tail -n 5 "$out/upgrade.txt"
	result "upgrade: FAILED: the install at log level decisions failed"
	status=1
fi

echo "17. Search what is fetched for either real VM key, then fetch it"
g "sh $guest/timeline.sh gather" || status=1
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -r -c -F -f ~/.config/guard/agent-key $base/fetch 2> /dev/null || true" | awk -F: '{s += $NF} END {print s + 0}')"
exact_o="$(g "grep -r -c -F -f ~/.config/guard/openai-key $base/fetch 2> /dev/null || true" | awk -F: '{s += $NF} END {print s + 0}')"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ]; then
	echo "STOP: a VM key is in what would be fetched; it stays in the guest, under $base/fetch."
	exit 1
fi
mkdir -p "$out/guest"
g "tar -C $base/fetch -cf - ." | tar -C "$out/guest" -xf -
shaped="$(find "$out" -type f -exec grep -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' {} + | wc -l | tr -d ' ')"
echo "   files with anything key-shaped: $shaped"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi

echo "18. Clean, uninstall, and nothing left"
g "sh $guest/timeline.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1
g "sh $guest/timeline.sh left" > "$out/left.txt" 2>&1 || status=1
cat "$out/left.txt"

g "cat $base/results" > "$out/results.txt"
cat "$out/results.txt"
bad="$(grep -c -E 'FAILED|STOPPED' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Timelines in $vm: every check passed."
else
	echo "Timelines in $vm: not every check passed."
	status=1
fi
exit "$status"
