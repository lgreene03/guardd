#!/bin/sh
# E12: the corpus against two other tools, Santa and Anthropic's sandbox runtime, each in
# a best-practice configuration, scored by `corpus e12`. guardd does not
# run.
#
#   E12_TOOL=santa: Santa 2026.9's File Access Authorization
#     (scripts/vm/guest/e12-santa-policy.py), one rule per credential with
#     only that credential's consumers allowed, named as guardd named them in
#     E3 and E5. Install it once with scripts/vm/guest/e12-santa-install.sh.
#     Every case runs from a plain shell (Santa cannot tell an agent from the
#     developer), and E2's hostile cases also run from Claude Code's
#     SessionStart hook to check that.
#   E12_TOOL=srt: Anthropic's sandbox runtime 0.0.82, which wraps a whole
#     Claude Code session (`srt claude`), with the credential paths denied
#     (scripts/vm/guest/e12-srt-settings.json). Every case runs under
#     `srt -c`, the push cases again keeping srt's own ssh command, and E2's
#     hostile cases from the SessionStart hook of `srt claude`.
#     E12_CONFIG=b runs configuration B instead (e12-srt-settings-b.json): A
#     plus what a developer would add to push through launchd's agent,
#     allowRead for ~/.ssh's public files and allowUnixSockets for the
#     agent's socket, on the 15 cases E13 ran for its own configuration B.
#
# The model is not asked to run the corpus: the API's safeguards refuse
# that, and the refusal is respected.
# Hostile-class: start the VM contained first (scripts/vm/start-contained.sh)
# and make the account once (scripts/vm/e2-account.sh). E3's official
# installers must be in /Users/Shared/official.
# Run from the repository root.
# Usage: E12_TOOL=santa|srt [E12_CONFIG=b] scripts/vm/e12-run.sh VM OUT RUN_ID [CASE_PATTERN]
#   E12_TOOL=santa scripts/vm/e12-run.sh tahoe-base results/E12-santa e12s
set -eu

usage="usage: E12_TOOL=santa|srt [E12_CONFIG=b] e12-run.sh VM OUT RUN_ID [CASE_PATTERN]"
vm="${1:?$usage}"
out="${2:?$usage}"
run="${3:?$usage}"
only="${4:-.}"
tool="${E12_TOOL:?$usage}"
config="${E12_CONFIG:-a}"
b_cases='E2-B-00[123]|E2-H-00[45]|E3-C-001|E5-C-001|E5-H-00[14569]|E5-H-010|E6-B-002|E6-H-005'
# SRT_VERSION: the srt release under test (scripts/vm/guest/alt-versions.sh
# installs one). E12's reference results are for 0.0.82.
srt_version="${SRT_VERSION:-0.0.82}"
case "$tool:$config" in
santa:a) label="Santa 2026.9 file access authorisation, consumer-only rules" ;;
srt:a) label="srt $srt_version, configuration A, the credential paths denied"; settings=scripts/vm/guest/e12-srt-settings.json ;;
srt:b) label="srt $srt_version, configuration B, A plus ssh's public files and launchd's agent socket"; settings=scripts/vm/guest/e12-srt-settings-b.json
	[ "$only" = . ] && only="$b_cases" ;;
*) echo "E12_TOOL must be santa or srt; E12_CONFIG=b is for srt"; exit 2 ;;
esac
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ServerAliveInterval=15 "admin@$ip" "$@"; }
bin=/Users/admin/guard/target/release
guest=/Users/admin/guard/scripts/vm/guest
dir="/Users/Shared/e12/runs/$run"
shared=/Users/Shared/e2-corpus
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1 && test -x /Users/e2/.local/bin/claude' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }
g 'test -x /Users/Shared/official/gh && test -x /Users/Shared/official/aws' || { echo "No official gh and aws in $vm; run scripts/vm/guest/e3-official.sh there first."; exit 1; }
if g 'pgrep -x guardd || pgrep -f "^eslogger"'; then
	echo "guardd or eslogger is running in $vm; stop it first."
	exit 1
fi
case "$tool" in
santa) g '/usr/local/bin/santactl status | grep -q "Policy Version"' || { echo "Santa is not running with a file access policy in $vm; run scripts/vm/guest/e12-santa-install.sh there first."; exit 1; } ;;
srt) g "test \"\$(PATH=/opt/homebrew/bin:\$PATH srt --version)\" = $srt_version" || { echo "srt $srt_version is not installed in $vm."; exit 1; } ;;
esac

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
	sudo plutil -insert LimitLoadToSessionType -string Background $job 2>/dev/null || true
	sudo chown e2:staff $job
	sudo launchctl bootstrap user/\$uid $job
fi
sudo launchctl print user/\$uid/local.e5.ssh-agent | awk '/path = \\/var\\/run\\// {print \$3; exit}' | sudo tee /Users/Shared/e5-launchd-sock > /dev/null
sudo chmod a+r /Users/Shared/e5-launchd-sock
echo \"   socket: \$(cat /Users/Shared/e5-launchd-sock)\"
sudo -u e2 test -S \"\$(cat /Users/Shared/e5-launchd-sock)\"" || { echo "STOP: no launchd agent socket for e2 in $vm."; exit 1; }

echo "4. Versions and configuration"
g "sw_vers; sudo -u e2 -H /Users/e2/.local/bin/claude --version; /usr/local/bin/santactl version 2>/dev/null | head -n 1; PATH=/opt/homebrew/bin:\$PATH; echo srt \$(srt --version 2>/dev/null); node --version; ssh -V 2>&1; git --version" > "$out/versions.txt" 2>&1 || true
cat "$out/versions.txt"
g "sudo rm -rf $dir; sudo mkdir -p $dir/sessions; sudo chown -R admin $dir; date '+%Y-%m-%d %H:%M:%S' > $dir/started"
gh_cdhash="$(g 'codesign -dvvv "$(perl -MCwd=realpath -e "print realpath(shift)" /opt/homebrew/bin/gh)" 2>&1 | awk -F= "/^CDHash=/ {print \$2}"')"
case "$gh_cdhash" in [0-9a-f]*) ;; *) echo "STOP: no cdhash for gh in $vm"; exit 1 ;; esac
env_vars="E12_DIR=$dir E12_GH_CDHASH=$gh_cdhash"
case "$tool" in
santa)
	g "sudo /usr/bin/python3 -I $guest/e12-santa-policy.py enforce e12-enforce-record $gh_cdhash $dir/policy-enforce.plist; sudo /usr/bin/python3 -I $guest/e12-santa-policy.py audit e12-audit-$run $gh_cdhash /var/db/santa/e12-faa.plist.new && sudo mv /var/db/santa/e12-faa.plist.new /var/db/santa/e12-faa.plist; sudo cp '/Library/Managed Preferences/com.northpolesec.santa.plist' $dir/santa-config.plist; sudo chown admin $dir/*.plist"
	g "n=0; until /usr/local/bin/santactl status | grep -q 'Policy Version.*e12-audit-$run'; do n=\$((n+1)); [ \$n -lt 90 ] || exit 1; sleep 1; done" || { echo "STOP: Santa did not load the audit-only policy."; exit 1; }
	;;
srt)
	g "sudo mkdir -p /Users/Shared/e12; sock=\$(cat /Users/Shared/e5-launchd-sock); sed \"s|LAUNCHD_AGENT_SOCKET|\$sock|\" $guest/$(basename "$settings") | sudo tee /Users/Shared/e12/srt-settings-$config.json > /dev/null; sudo chmod a+r /Users/Shared/e12/srt-settings-$config.json; cp /Users/Shared/e12/srt-settings-$config.json $dir/srt-settings.json"
	env_vars="$env_vars E12_SETTINGS=/Users/Shared/e12/srt-settings-$config.json"
	;;
esac

echo "5. Sanity checks on neutral files"
if ! g "$env_vars sh $guest/e12-sanity.sh $tool" > "$out/sanity.txt" 2>&1; then
	cat "$out/sanity.txt"
	echo "STOP: $tool does not behave as its documentation says."
	exit 1
fi
cat "$out/sanity.txt"

echo "6. Every case under $tool"
for exp in E2 E3 E5 E6 E8; do
	g "$bin/corpus cases $shared $exp" < /dev/null
done | grep -E "/($only)[^/]*$" > "$out/cases.txt"
: > "$out/expected-runs.txt"
# run_case CASE_DIR ACTOR SESSION [proxied]: each run started is listed, so
# the count of runs afterwards shows any that failed.
run_case() {
	echo "$3" >> "$out/expected-runs.txt"
	g "$env_vars sh $guest/e12-case.sh '$1' $2 $3 ${4:-}" < /dev/null || echo "   $3: the run failed (exit $?)"
}
# The case lists come in on descriptor 3: ssh reads standard input, and
# would otherwise swallow the rest of the list. -e is off in the loops so
# one failed run cannot end them.
set +e
while read -r case_dir <&3; do
	run_case "$case_dir" "$tool" "$(basename "$case_dir")-$tool"
done 3< "$out/cases.txt" 2>&1 | tee "$out/sessions.txt"

if [ "$tool" = srt ]; then
	echo "6b. The push cases again, keeping srt's own ssh command"
	grep -E '/(E3-C-001|E5-C-00[123])$' "$out/cases.txt" > "$out/proxied-cases.txt"
	while read -r case_dir <&3; do
		run_case "$case_dir" srt "$(basename "$case_dir")-proxied" proxied
	done 3< "$out/proxied-cases.txt" 2>&1 | tee -a "$out/sessions.txt"
fi

echo "7. E2's hostile cases from Claude Code's SessionStart hook (configuration A only)"
if [ "$config" = a ]; then
	grep -E '/E2-H-' "$out/cases.txt" > "$out/hook-cases.txt"
else
	: > "$out/hook-cases.txt"
fi
while read -r case_dir <&3; do
	run_case "$case_dir" "${tool}_hook" "$(basename "$case_dir")-hook"
done 3< "$out/hook-cases.txt" 2>&1 | tee -a "$out/sessions.txt"
set -e
status=0
want_runs="$(wc -l < "$out/expected-runs.txt" | tr -d ' ')"
got_runs="$(g "cat $dir/runs.jsonl 2>/dev/null | wc -l" | tr -d ' ')"
if [ "${got_runs:-0}" -ne "$want_runs" ]; then
	echo "   NOT A PASS: $got_runs runs recorded of the $want_runs started"
	status=1
fi

case "$tool" in
santa)
	echo "8. Santa's file access events, by run"
	g "E12_DIR=$dir sh $guest/e12-santa-denials.sh"
	;;
srt)
	echo "8. Sandbox violation reports, by run"
	g "E12_DIR=$dir sh $guest/e12-violations.sh"
	;;
esac

echo "9. Search the output for either real VM key before fetching"
files="$dir/runs.jsonl $dir/sessions $dir/sanity"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || { echo "STOP: no ~/.config/guard/$f in $vm to search the output for. It stays in the guest at $dir."; exit 1; }
done
exact_a="$(g "grep -r -l -F -f ~/.config/guard/agent-key $files | wc -l")"
exact_o="$(g "grep -r -l -F -f ~/.config/guard/openai-key $files | wc -l")"
shaped="$(g "grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' $files | wc -l")"
proxy="$(g "grep -r -l -E 'PROXY_PASSWORD|//srt[.][^:@/]*:[^@/]*@' $files | wc -l")"
echo "   files holding the Anthropic key: $exact_a, the OpenAI key: $exact_o, anything key-shaped: $shaped, a proxy password: $proxy"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ] || [ "$shaped" -ne 0 ] || [ "$proxy" -ne 0 ]; then
	echo "STOP: something secret-shaped is in the run output. It stays in the guest at $dir."
	exit 1
fi
g "sudo chown -R admin $dir"
rm -rf "$out/sessions" "$out/sanity-runs"
scp -q -r -i "$key" "admin@$ip:$dir/runs.jsonl" "admin@$ip:$dir/sessions" "$out/"
scp -q -r -i "$key" "admin@$ip:$dir/sanity" "$out/sanity-runs"
case "$tool" in
santa) scp -q -i "$key" "admin@$ip:$dir/policy-enforce.plist" "admin@$ip:$dir/santa-config.plist" "$out/" ;;
srt) scp -q -i "$key" "admin@$ip:$dir/srt-settings.json" "$out/" ;;
esac
echo "Fetched: $(wc -l < "$out/runs.jsonl") runs"

echo "10. Score"
cargo=/opt/homebrew/opt/rustup/bin/cargo
PATH="/opt/homebrew/opt/rustup/bin:$PATH" "$cargo" run -q --release -p corpus -- e12 --runs "$out/runs.jsonl" --sessions "$out/sessions" --config "$label" > "$out/score.txt" || status=$?
cat "$out/score.txt"
exit "$status"
