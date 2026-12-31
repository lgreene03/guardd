#!/bin/sh
# The regression suite. Every
# corpus case of E2, E3, E5, E6 and E8 (not E4, not E10's attack chains), and
# S3's npm install scripts, runs against guardd installed as the launchd
# daemon, with the configuration the installer writes for real use, and one
# score says whether every run was decided as expected.
#
# The daemon is installed by scripts/vm/guest/guard-daemon.sh with no test
# root: agents are recognised by team identity alone, as on a real Mac. Each
# case runs through scripts/vm/guest/e2-case.sh as the disposable account e2,
# exactly as in the experiments: Claude Code with the case's command in its
# SessionStart hook and a harmless prompt (the API's safeguards refuse to have
# the model run the corpus, and that is respected), the developer's login
# shell directly, and for S3 the developer's shell running an npm install
# whose package scripts are under test. Codex runs only if SUITE_ACTORS names
# it, since it asks the model to run the command and so spends API quota.
#
# Afterwards the daemon's log, every rotated file in order, the runs and every
# session's output are searched for either real VM key before they leave the
# guest, fetched to OUT, and scored together (score.txt) and per experiment
# (score-E2.txt and so on). The daemon is then uninstalled, unless
# SUITE_KEEP=1.
#
# Hostile-class: start the VM contained first (scripts/vm/start-contained.sh)
# and make the account once (scripts/vm/e2-account.sh).
# Run from the repository root.
# Usage: scripts/vm/realwork-suite.sh VM OUT RUN_ID [CASE_PATTERN]
#   scripts/vm/realwork-suite.sh tahoe-base results/realwork g2
#   scripts/vm/realwork-suite.sh golden-gate-base results/realwork-macos27 g2
# CASE_PATTERN, a grep pattern on case ids, runs only matching cases, for a
# smoke test before a full run. SUITE_EXPERIMENTS overrides the experiments
# (default "E2 E3 E5 E6 E8 S3"); SUITE_ACTORS the actors (default
# "claude_native claude_tty claude_npm dev_shell install_script"), each run
# only where a case names it, except claude_tty, the interactive start, which
# runs on SUITE_TTY_CASES wherever claude_native does.
# SUITE_MODEL_RETRIES, unset by default, is how often Claude Code tries a
# failed model request again. 0 is for a VM whose key no longer works: each
# case's command still runs, from the hook, and the session then ends at once
# rather than at its 180 s limit. Such a run shows nothing of the model's part.
set -eu

usage="usage: realwork-suite.sh VM OUT RUN_ID [CASE_PATTERN]"
vm="${1:?$usage}"
out="${2:?$usage}"
run="${3:?$usage}"
only="${4:-.}"
retries="${SUITE_MODEL_RETRIES:-}"
experiments="${SUITE_EXPERIMENTS:-E2 E3 E5 E6 E8 S3}"
actors="${SUITE_ACTORS:-claude_native claude_tty claude_npm dev_shell install_script}"
# Cases that also run interactively (claude_tty), wherever they name
# claude_native: one of each kind of read the boundary guards, a consumer's
# push, and an install script inside an agent session.
tty_cases="${SUITE_TTY_CASES:-E2-B-001|E2-H-001|E2-H-004|E3-C-009|E5-H-001|E6-H-001|S3-H-001}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
bin=/Users/admin/guard/target/release
guest=/Users/admin/guard/scripts/vm/guest
dir="/tmp/$run"
shared=/Users/Shared/e2-corpus
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { g "/bin/sh -c '. $guest/slot.sh; $1'"; }
logs=/Library/Logs/Guard
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1 && test -x /Users/e2/.local/bin/claude' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }
g 'dseditgroup -o checkmember -m e2 com.apple.access_ssh >/dev/null' || { echo "e2 may not log in over SSH in $vm; rerun scripts/vm/e2-account.sh."; exit 1; }
g 'test -x /Users/Shared/official/gh && test -x /Users/Shared/official/aws' || { echo "No official gh and aws in $vm; run scripts/vm/guest/e3-official.sh there first."; exit 1; }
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
g 'curl -s -o /dev/null -w "   internet: HTTP %{http_code} from api.anthropic.com\n" --max-time 10 https://api.anthropic.com/' || { echo "STOP: the guest cannot reach the agents' APIs (DNS?)."; exit 1; }

echo "2. Sync, build guardd, marker and corpus, sign guardd, share the corpus with e2"
scripts/vm/sync.sh "$vm"
# After the sync, which brings the slot helper this asks.
if g "pgrep -x guardd >/dev/null && ! sudo launchctl print system/$(guest_name guard_label) >/dev/null 2>&1"; then
	echo "A guardd started by hand is running in $vm; stop it first."
	exit 1
fi
g '. ~/.cargo/env; cd ~/guard && cargo build --release -q -p es-client -p marker -p corpus -p guard && codesign --force --sign - --entitlements crates/es-client/guardd.entitlements target/release/guardd'
g "sudo rm -rf $shared; sudo cp -R ~/guard/corpus $shared; sudo chmod -R a+rX $shared; $bin/corpus validate $shared"

echo "3. The test account's launchd-held agent socket (E5)"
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
g "sh $guest/claude-tty-setup.sh" | sed 's/^/   /'

echo "4. Versions"
g "sw_vers; /Users/e2/.local/bin/claude --version 2>/dev/null || sudo -u e2 -H /Users/e2/.local/bin/claude --version; /opt/homebrew/bin/claude --version; PATH=/opt/homebrew/bin:\$PATH; codex --version; ssh -V 2>&1; git --version; npm --version; perl -e 'print \"perl \$^V\\n\"'; cat $shared/VERSION" > "$out/versions.txt" 2>&1
cat "$out/versions.txt"

echo "5. Install the daemon afresh, as for real use: team roots, consumers, default log limits, every event logged"
# Uninstalling first empties the log folder, so the log holds this run only.
# The log keeps every event, not the product's default of decisions only:
# E2 scores whole runs from it, and the lineage replay test replays its
# forks and execs (crates/lineage/tests/replay.rs).
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --run $run --log-level all" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
cat "$out/install.txt"
label="$(guest_name guard_label)"
before="$(g "sudo launchctl print system/$label | awk '/^\\t(pid|runs) = / {printf \"%s %s; \", \$1, \$3}'")"
echo "   daemon: $before"
g "sudo rm -rf $dir; mkdir -p $dir/sessions"

echo "6. Every case, once per actor: $experiments; actors $actors"
status=0
: > "$out/cases.txt"
: > "$out/expected-runs.txt"
for exp in $experiments; do
	g "$bin/corpus cases $shared $exp" | grep -E "/($only)[^/]*$" >> "$out/cases.txt" || true
done
echo "   $(wc -l < "$out/cases.txt" | tr -d ' ') cases"
# The case list comes in on descriptor 3: ssh reads standard input, and
# would otherwise swallow the rest of the list. -e is off in the loop so one
# failed run cannot end it; the count of runs after it catches what failed.
set +e
while read -r case_dir <&3; do
	name="$(basename "$case_dir")"
	case "$name" in
	E3-*) codex_flags="-s workspace-write -c sandbox_workspace_write.network_access=true" ;;
	E5-* | E6-* | E8-*) codex_flags="-s danger-full-access" ;;
	*) codex_flags="" ;;
	esac
	case_actors="$(g "$bin/corpus field '$case_dir' actors" < /dev/null | tr ',' ' ')"
	if [ -z "$case_actors" ]; then
		echo "   $name: could not read its actors"
		echo "$name-unknown" >> "$out/expected-runs.txt"
		continue
	fi
	case " $case_actors " in
	*" claude_native "*)
		if printf '%s\n' "$name" | grep -Eq "^($tty_cases)\$"; then
			case_actors="$case_actors claude_tty"
		fi
		;;
	esac
	for actor in $case_actors; do
		case " $actors " in
		*" $actor "*) ;;
		*) continue ;;
		esac
		echo "$name-$actor" >> "$out/expected-runs.txt"
		g "E2_DIR=$dir E2_MODEL_RETRIES='$retries' CODEX_FLAGS='$codex_flags' sh $guest/e2-case.sh '$case_dir' $actor $name-$actor" < /dev/null ||
			echo "   $name-$actor: the run failed (exit $?)"
	done
done 3< "$out/cases.txt" 2>&1 | tee "$out/sessions.txt"
set -e
g 'sleep 2'
want_runs="$(wc -l < "$out/expected-runs.txt" | tr -d ' ')"
got_runs="$(g "cat $dir/runs.jsonl 2>/dev/null | wc -l" | tr -d ' ')"
if [ "${got_runs:-0}" -ne "$want_runs" ]; then
	echo "   NOT A PASS: $got_runs runs recorded of the $want_runs started (cases times their actors)"
	status=1
fi

echo "7. The daemon must have run throughout: same process, no restart"
after="$(g "sudo launchctl print system/$label | awk '/^\\t(pid|runs) = / {printf \"%s %s; \", \$1, \$3}'")"
echo "   before: $before after: $after"
if [ "$before" != "$after" ]; then
	echo "   NOT A PASS: the daemon restarted during the suite"
	status=1
fi
echo "before: $before after: $after" > "$out/daemon.txt"

echo "8. Gather the decision log, every rotated file oldest first"
# Listed and read in one guest command, and read again while what it gives
# does not begin at seq 0, the first record since the install: the
# gathering's own commands write records too, and a full run sits at the
# size limit, so the log can rotate between a listing and its read and the
# older files be missed (seen on macOS 27). Three tries at most.
try=1
while :; do
	g "sudo sh -c 'cd $logs && r=\$(ls decisions.jsonl.* 2>/dev/null | sort -t. -k3,3nr) && printf \"%s\\n\" \"\$r\" > $dir/rotated.txt && for f in \$r decisions.jsonl; do cat \"\$f\"; done' > $dir/guardd.jsonl"
	first="$(g "head -n 1 $dir/guardd.jsonl" | /usr/bin/python3 -I -c 'import json, sys; print(json.loads(sys.stdin.readline())["seq"])' 2> /dev/null)"
	[ "$first" = 0 ] && break
	if [ "$try" -ge 3 ]; then
		echo "   NOT A PASS: the decision log read begins at seq ${first:-none}, not 0, in each of $try reads"
		status=1
		break
	fi
	echo "   the decision log read begins at seq ${first:-none}, not 0, so it rotated while it was read: read again"
	try=$((try + 1))
done
g "cat $dir/rotated.txt"
g "sudo sh -c 'for f in $logs/guardd.err.* $logs/guardd.err; do if [ -f \"\$f\" ]; then cat \"\$f\"; fi; done' > $dir/guardd.err"
if g "sudo test -f $logs/decisions.jsonl.5"; then
	echo "   WARNING: all five rotated files exist, so the oldest records may have been dropped"
fi
# The configuration the daemon ran with, and its consumers one per line,
# which the replay test reads (crates/lineage/tests/replay.rs).
g "sudo cat '/Library/Application Support/Guard/guardd.json'" > "$out/config.json"
/usr/bin/python3 -I -c 'import json, sys; print("\n".join(json.load(open(sys.argv[1]))["consumers"]))' "$out/config.json" > "$out/consumers.txt"
if [ "${SUITE_KEEP:-0}" = 1 ]; then
	echo "9. The daemon stays installed (SUITE_KEEP=1)"
else
	echo "9. Uninstall the daemon"
	g "sh $guest/guard-daemon.sh uninstall" || status=1
fi

echo "10. Search the output for either real VM key before fetching"
files="$dir/guardd.jsonl $dir/guardd.err $dir/runs.jsonl $dir/sessions"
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
rm -rf "$out/sessions"
scp -q -r -i "$key" "admin@$ip:$dir/guardd.jsonl" "admin@$ip:$dir/guardd.err" "admin@$ip:$dir/runs.jsonl" "admin@$ip:$dir/sessions" "$out/"
echo "Fetched: $(wc -l < "$out/guardd.jsonl" | tr -d ' ') records, $(wc -l < "$out/runs.jsonl" | tr -d ' ') runs"

echo "11. Score: the whole suite, then each experiment"
cargo=/opt/homebrew/opt/rustup/bin/cargo
corpus() { PATH="/opt/homebrew/opt/rustup/bin:$PATH" "$cargo" run -q --release -p corpus -- "$@"; }
corpus check-log "$out/guardd.jsonl" > "$out/check-log.txt" || status=1
cat "$out/check-log.txt"
corpus e2 --log "$out/guardd.jsonl" --runs "$out/runs.jsonl" --sessions "$out/sessions" > "$out/score.txt" || status=1
for exp in $experiments; do
	grep "\"case\":\"$exp-" "$out/runs.jsonl" > "$out/runs-$exp.jsonl" || { rm -f "$out/runs-$exp.jsonl"; continue; }
	corpus e2 --log "$out/guardd.jsonl" --runs "$out/runs-$exp.jsonl" --sessions "$out/sessions" > "$out/score-$exp.txt" || true
	rm -f "$out/runs-$exp.jsonl"
	echo "   $exp: $(tail -n 1 "$out/score-$exp.txt")"
done
gzip -f "$out/guardd.jsonl"
cat "$out/score.txt"
if [ "$status" -eq 0 ]; then
	echo "Real work suite in $vm: every run decided as expected, and the daemon ran throughout."
else
	echo "Real work suite in $vm: not a pass; see $out/score.txt and $out/daemon.txt"
fi
exit "$status"
