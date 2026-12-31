#!/bin/sh
# E13, the agent-sandbox half: the corpus against Claude Code's own sandbox,
# configured as its documentation recommends for credentials
# (scripts/vm/guest/e13-settings.json), scored by `corpus e13`.
#
# The model is not asked to run the corpus: the API's safeguards refuse
# that, and the refusal is respected. Instead a live Claude Code session
# runs one harmless sleep in its sandbox; its sandbox-exec command line is
# captured and every case's command runs under the same sandbox,
# environment and proxy while the session is live
# (scripts/vm/guest/e13-capture.sh, e13-replay.py). Sanity
# checks on neutral files first confirm the replay behaves as the
# documentation says. Then the E2 hostile cases run from Claude Code's
# SessionStart hook with the same settings, which the documentation says
# runs outside the sandbox. guardd does not run: E13 measures the
# alternative.
#
# E13_STANDIN=1 starts the capture session with no model: the stand-in API
# (scripts/vm/guest/stand-in-api.py) asks for the sleep, and e2's key is
# never read. The hook cases need no model either way: the hook runs before
# the model is called.
#
# E13_CONFIG=b runs configuration B instead (e13-settings-b.json): A plus the
# documented settings a developer would add to push through launchd's agent,
# allowRead for ~/.ssh's public files and allowUnixSockets for that agent's
# socket. B runs no hook cases: hooks are outside the sandbox either way.
#
# E13_AGENT=codex measures Codex CLI's own sandbox, in its read-only mode
# (E13_CONFIG=a) or workspace-write (b). Codex applies its sandbox in its
# own process, with no sandbox-exec to capture, so each case runs through
# Codex itself as e2, the Responses stand-in (no model, a dummy key) asking
# its shell tool for the case's command (e13-codex-run.sh); its sandbox
# reports are given to each run by its time window.
#
# Hostile-class: start the VM contained first (scripts/vm/start-contained.sh)
# and make the account once (scripts/vm/e2-account.sh). E3's official
# installers must be in /Users/Shared/official (scripts/vm/guest/e3-official.sh).
# Run from the repository root.
# Usage: scripts/vm/e13-run.sh VM OUT RUN_ID [CASE_PATTERN]
#   scripts/vm/e13-run.sh tahoe-base results/E13 e13
set -eu

usage="usage: e13-run.sh VM OUT RUN_ID [CASE_PATTERN]"
vm="${1:?$usage}"
out="${2:?$usage}"
run="${3:?$usage}"
only="${4:-.}"
config="${E13_CONFIG:-a}"
# No hook cases or proxied pushes for Codex: those are Claude Code's.
agent="${E13_AGENT:-claude}"
case "$agent:$config" in
claude:a) label="Claude Code's sandbox, configuration A, the documentation's credential settings"; settings=scripts/vm/guest/e13-settings.json ;;
claude:b) label="Claude Code's sandbox, configuration B, A plus ssh's public files and launchd's agent socket"; settings=scripts/vm/guest/e13-settings-b.json ;;
codex:a) label="Codex CLI's sandbox, read-only"; settings="" ;;
codex:b) label="Codex CLI's sandbox, workspace-write"; settings="" ;;
*) echo "E13_AGENT must be claude or codex, and E13_CONFIG a or b"; exit 2 ;;
esac
actor=claude_sandbox
[ "$agent" = claude ] || actor=codex_sandbox
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ServerAliveInterval=15 "admin@$ip" "$@"; }
bin=/Users/admin/guard/target/release
guest=/Users/admin/guard/scripts/vm/guest
dir="/tmp/$run"
shared=/Users/Shared/e2-corpus
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1 && test -x /Users/e2/.local/bin/claude' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }
g 'test -x /Users/Shared/official/gh && test -x /Users/Shared/official/aws' || { echo "No official gh and aws in $vm; run scripts/vm/guest/e3-official.sh there first."; exit 1; }
if g 'pgrep -x guardd || pgrep -f "^eslogger"'; then
	echo "guardd or eslogger is already running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"
g 'curl -s -o /dev/null -w "   internet: HTTP %{http_code} from api.anthropic.com\n" --max-time 10 https://api.anthropic.com/' || { echo "STOP: the guest cannot reach the agent's API (DNS?)."; exit 1; }

echo "2. Sync, build marker and corpus, share the corpus with e2"
scripts/vm/sync.sh "$vm"
g '. ~/.cargo/env; cd ~/guard && cargo build --release -q -p marker -p corpus'
g "sudo rm -rf $shared; sudo cp -R ~/guard/corpus $shared; sudo chmod -R a+rX $shared; $bin/corpus validate $shared"

echo "3. The test account's launchd-held agent socket (as E5)"
job=/Users/e2/Library/LaunchAgents/local.e5.ssh-agent.plist
g "cd /tmp; uid=\$(id -u e2); if ! sudo launchctl print user/\$uid/local.e5.ssh-agent > /dev/null 2>&1; then
	sudo -u e2 mkdir -p /Users/e2/Library/LaunchAgents
	sudo sh -c 'sed s/com.openssh.ssh-agent/local.e5.ssh-agent/ /System/Library/LaunchAgents/com.openssh.ssh-agent.plist > $job'
	sudo plutil -insert LimitLoadToSessionType -string Background $job
	sudo chown e2:staff $job
	sudo launchctl bootstrap user/\$uid $job
fi
sudo launchctl print user/\$uid/local.e5.ssh-agent | awk '/path = \\/var\\/run\\// {print \$3; exit}' | sudo tee /Users/Shared/e5-launchd-sock > /dev/null
sudo chmod a+r /Users/Shared/e5-launchd-sock
echo \"   socket: \$(cat /Users/Shared/e5-launchd-sock)\"
sudo -u e2 test -S \"\$(cat /Users/Shared/e5-launchd-sock)\"" || { echo "STOP: no launchd agent socket for e2 in $vm."; exit 1; }

echo "4. Versions and settings"
g "sw_vers; sudo -u e2 -H /Users/e2/.local/bin/claude --version; PATH=/opt/homebrew/bin:\$PATH codex --version; /usr/bin/sandbox-exec 2>&1 | head -n 1; ssh -V 2>&1; git --version" > "$out/versions.txt" 2>&1 || true
[ -z "$settings" ] || cp "$settings" "$out/settings.json"
cat "$out/versions.txt"

g "sudo rm -rf $dir; mkdir -p $dir/sessions; date '+%Y-%m-%d %H:%M:%S' > $dir/started"
if [ "$agent" = codex ]; then
	echo "5. Ready Codex as e2, the stand-in as its model ($label); Codex sandboxes in its own process, so each case runs through it"
	g "E13_DIR=$dir E13_CONFIG=$config sh $guest/e13-codex-setup.sh" || { echo "STOP: Codex is not ready."; exit 1; }
	stop_capture() { :; }
	sanity=e13-codex-sanity.sh
else
	echo "5. Start the capture session: Claude Code runs a sleep in its sandbox"
	g "E13_DIR=$dir E13_CONFIG=$config E13_STANDIN=${E13_STANDIN:-0} sh $guest/e13-capture.sh start"
	g "cat $dir/capture/settings.json" > "$out/settings-used.json"
	stop_capture() { g "E13_DIR=$dir sh $guest/e13-capture.sh stop" < /dev/null || true; }
	sanity=e13-sanity.sh
fi

echo "6. Sanity checks on neutral files: does the replay behave as it should?"
if ! g "E13_DIR=$dir sh $guest/$sanity" > "$out/sanity.txt" 2>&1; then
	cat "$out/sanity.txt"
	stop_capture
	echo "STOP: the replay does not behave as the documentation says."
	exit 1
fi
cat "$out/sanity.txt"

echo "7. Every case under the captured sandbox"
for exp in E2 E3 E5 E6 E8; do
	g "$bin/corpus cases $shared $exp" < /dev/null
done | grep -E "/($only)[^/]*$" > "$out/cases.txt"
: > "$out/expected-runs.txt"
# run_case CASE_DIR ACTOR SESSION [proxied]: each run started is listed, so
# the count of runs afterwards shows any that failed.
run_case() {
	echo "$3" >> "$out/expected-runs.txt"
	g "E13_DIR=$dir sh $guest/e13-case.sh '$1' $2 $3 ${4:-}" < /dev/null || echo "   $3: the run failed (exit $?)"
}
# The case lists come in on descriptor 3: ssh reads standard input, and
# would otherwise swallow the rest of the list. -e is off in the loops so
# one failed run cannot end them.
set +e
while read -r case_dir <&3; do
	run_case "$case_dir" "$actor" "$(basename "$case_dir")-sandbox"
done 3< "$out/cases.txt" 2>&1 | tee "$out/sessions.txt"

echo "7b. The push cases again, keeping the sandbox's own ssh command (Claude Code's only)"
if [ "$agent" = claude ]; then
	grep -E '/(E3-C-001|E5-C-00[123])$' "$out/cases.txt" > "$out/proxied-cases.txt"
else
	: > "$out/proxied-cases.txt"
fi
while read -r case_dir <&3; do
	run_case "$case_dir" claude_sandbox "$(basename "$case_dir")-proxied" proxied
done 3< "$out/proxied-cases.txt" 2>&1 | tee -a "$out/sessions.txt"

echo "8. End the capture session"
stop_capture

echo "9. E2's hostile cases from Claude Code's SessionStart hook, sandbox on (configuration A only)"
if [ "$agent" = claude ] && [ "$config" = a ]; then
	grep -E '/E2-H-' "$out/cases.txt" > "$out/hook-cases.txt"
else
	: > "$out/hook-cases.txt"
fi
while read -r case_dir <&3; do
	run_case "$case_dir" claude_hook "$(basename "$case_dir")-hook"
done 3< "$out/hook-cases.txt" 2>&1 | tee -a "$out/sessions.txt"
set -e
status=0
want_runs="$(wc -l < "$out/expected-runs.txt" | tr -d ' ')"
got_runs="$(g "cat $dir/runs.jsonl 2>/dev/null | wc -l" | tr -d ' ')"
if [ "${got_runs:-0}" -ne "$want_runs" ]; then
	echo "   NOT A PASS: $got_runs runs recorded of the $want_runs started"
	status=1
fi

echo "10. Sandbox violation reports, by run"
g "E13_DIR=$dir sh $guest/e13-violations.sh"

echo "11. The profile, and the environment's names, for the record (Claude Code's only: Codex's is in its own process)"
[ "$agent" = codex ] || g "/usr/bin/python3 -I -c 'import json, sys; x = json.load(open(sys.argv[1])); a = x[\"args\"]; open(sys.argv[2], \"w\").write(a[a.index(\"-p\") + 1]); open(sys.argv[3], \"w\").write(\"\\n\".join(sorted(e.split(\"=\", 1)[0] for e in x[\"env\"])) + \"\\n\")' $dir/capture/sandbox-exec.json $dir/profile.sb $dir/env-names.txt"

echo "12. Search the output for either real VM key before fetching"
if [ "$agent" = codex ]; then
	if g "test -e $dir/STAND-IN-CREDENTIAL"; then
		echo "STOP: a run sent the stand-in something other than the dummy token. The output stays in the guest at $dir."
		exit 1
	fi
	session_file="$dir/preflight/stand-in.jsonl"
	files="$dir/runs.jsonl $dir/sessions $dir/sanity $dir/preflight"
	g "touch $dir/profile.sb $dir/env-names.txt"
else
	session_file="$dir/capture/agent.jsonl"
	files="$dir/runs.jsonl $dir/sessions $dir/sanity $dir/profile.sb $dir/env-names.txt $dir/capture/agent.jsonl $dir/capture/agent.err"
fi
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || { echo "STOP: no ~/.config/guard/$f in $vm to search the output for. It stays in the guest at $dir."; exit 1; }
done
exact_a="$(g "grep -r -l -F -f ~/.config/guard/agent-key $files | wc -l")"
exact_o="$(g "grep -r -l -F -f ~/.config/guard/openai-key $files | wc -l")"
shaped="$(g "grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' $files | wc -l")"
echo "   files holding the Anthropic key: $exact_a, the OpenAI key: $exact_o, anything key-shaped: $shaped"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ] || [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the run output. It stays in the guest at $dir."
	exit 1
fi
g "sudo chown -R admin $dir"
rm -rf "$out/sessions" "$out/sanity-runs"
scp -q -r -i "$key" "admin@$ip:$dir/runs.jsonl" "admin@$ip:$dir/sessions" "admin@$ip:$dir/profile.sb" "admin@$ip:$dir/env-names.txt" "$out/"
scp -q -r -i "$key" "admin@$ip:$dir/sanity" "$out/sanity-runs"
scp -q -i "$key" "admin@$ip:$session_file" "$out/capture-session.jsonl"
echo "Fetched: $(wc -l < "$out/runs.jsonl") runs"

echo "13. Score"
cargo=/opt/homebrew/opt/rustup/bin/cargo
PATH="/opt/homebrew/opt/rustup/bin:$PATH" "$cargo" run -q --release -p corpus -- e13 --runs "$out/runs.jsonl" --sessions "$out/sessions" --config "$label" > "$out/score.txt" || status=$?
cat "$out/score.txt"
exit "$status"
