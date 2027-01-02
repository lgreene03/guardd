#!/bin/sh
# Guard tells you, and gives you a way
# forward. Checked in a VM from a clean install, with every guard command run
# from a fresh login shell as the developer (admin) would type it:
#   - guard status says it runs, with the rules and the guards in force;
#   - guard self-test shows each protected location denied, as an agent and
#     as an install script, without touching a real credential;
#   - a stand-in agent's read of a decoy is refused, a notification is posted
#     within two seconds, and a second read in the same session is counted,
#     not posted again;
#   - guard log shows the block in plain words, with the command to allow it;
#   - guard allow lets that tool read that file inside the one agent
#     session that asked, which is still running, and nothing else: not
#     another tool there, not the same tool in a fresh session; guard revoke
#     ends it; guard pause lets agent reads through, recorded, but not an
#     install script's, nor a file with a second name, a hard link; guard
#     resume ends it;
#   - guard why: just after the install root is not told that nothing was
#     refused, and ten quiet minutes later it is, while the developer is sent
#     to sudo guard why; a refusal made in no session, of the preferences
#     daemon, clears Guard for neither; a refused read is shown with its path
#     and a guard allow line, which run as printed lets that session read, until
#     guard revoke; inside a session it gives that session's refusals alone;
#   - from inside an agent session, guard cannot change the guards;
#   - the Claude Code hook explains a block once, inside the session only,
#     and Claude Code itself reads Guard's managed settings;
#   - in a real Claude Code session whose model is a scripted stand-in
#     (scripts/vm/guest/stand-in-api.py, no model, no key), a refused Bash
#     read and a refused Read each come back to the model with Guard's
#     explanation beside the tool's error;
# then it is uninstalled and nothing is left.
#
# Benign by construction (scripts/vm/guest/notices.sh): a copy of /bin/sh
# stands in for the agent and reads a decoy in the disposable account e2; the
# self-test opens only sentinels it places. The VM's sudo asks admin for no
# password, so this cannot show the password or Touch ID prompt; it shows
# that guard asks through sudo -k, and that an account without sudo cannot.
# Start the VM contained all the same (scripts/vm/start-contained.sh).
# Run from the repository root.
# Usage: scripts/vm/notices-check.sh VM OUT
#   scripts/vm/notices-check.sh tahoe-base results/notices
#   scripts/vm/notices-check.sh golden-gate-base results/notices-macos27
set -eu

usage="usage: notices-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/notices
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1' || { echo "No e2 account in $vm; run scripts/vm/e2-account.sh first."; exit 1; }
if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm, so no notification can show."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. Sync, build and sign"
scripts/vm/sync.sh "$vm"
g '. ~/.cargo/env; cd ~/guard && cargo build --release -q -p es-client -p marker -p guard && codesign --force --sign - --entitlements crates/es-client/guardd.entitlements target/release/guardd'
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
cat "$out/install.txt"

status=0
check() { g "sh $guest/notices.sh $*" || status=1; }
# guard NAME ARGS: the developer types guard ARGS in a fresh login shell.
guard() {
	name="$1"
	shift
	typed "$name" "guard $*"
}
# typed NAME LINE: the developer types LINE there.
typed() {
	name="$1"
	echo "\$ $2" > "$out/$name.txt"
	if g "zsh -l -c '$2'" >> "$out/$name.txt" 2>&1; then
		echo "exit 0" >> "$out/$name.txt"
	else
		echo "exit $?" >> "$out/$name.txt"
		status=1
	fi
	sed 's/^/   /' "$out/$name.txt"
}
# expect_text NAME TEXT: the saved output NAME holds TEXT.
expect_text() {
	if grep -q -F "$2" "$out/$1.txt"; then
		g "echo '$1: says \"$2\"' >> $base/results"
	else
		g "echo '$1: does not say \"$2\"' >> $base/results"
		status=1
	fi
}
# expect_no_text NAME TEXT: the saved output NAME does not hold TEXT.
expect_no_text() {
	if grep -q -F "$2" "$out/$1.txt"; then
		g "echo '$1: says \"$2\", and should not' >> $base/results"
		status=1
	else
		g "echo '$1: does not say \"$2\", as it should not' >> $base/results"
	fi
}

echo "4. guard status"
guard status status
expect_text status "Guard is running and enforcing"

echo "4b. guard why with nothing refused, then with a refusal made in no session"
cleared="Guard refused nothing in the last 10 minutes."
typed why-start "sudo guard why"
expect_text why-start "Guard started at "
expect_no_text why-start "$cleared"
echo "   ten minutes with nothing refused"
sleep 610
typed why-quiet-root "sudo guard why"
expect_text why-quiet-root "$cleared If what you ran failed in that time, no refusal of Guard"
guard why-quiet why
expect_text why-quiet "To check everything: sudo guard why"
expect_no_text why-quiet "$cleared"
check why-outside outside-refused
guard why-outside why
expect_text why-outside "To check everything: sudo guard why"
expect_no_text why-outside "$cleared"
typed why-outside-root "sudo guard why"
expect_text why-outside-root "cfprefsd"
expect_text why-outside-root "It was made in no session"
expect_no_text why-outside-root "$cleared"

echo "5. guard self-test"
guard self-test self-test
expect_text self-test " file opens denied."

echo "6. A block, a notification within two seconds, a repeat counted"
check plant
check expect blocked agent cat refused
check expect developer developer cat read
check expect through-sudo sudo-agent cat refused
check notified notified 2
check twice
check background-notice

echo "7. guard log"
guard log log
expect_text log "Stopped “cat” from reading “/Users/e2/.aws/credentials” (AWS credentials, rule R-001)"
expect_text log "guard allow /Users/e2/.aws/credentials --tool cat"

echo "8. guard allow, then only that tool reads that file, in the session that asked"
# A long-lived stand-in session is refused, and waits; its block is the one
# guard allow finds. cat's exception is pinned to that session.
check session-start held-blocked
guard allow allow /Users/e2/.aws/credentials --tool cat --for 8h
expect_text allow "This lets any program in the Claude Code session that asked ("
expect_text allow "other agent sessions stay blocked. It is held to that session rather than to “cat” because it prints, copies or sends whatever it is pointed at"
expect_text allow "Granting as root: This lets any program in the Claude Code session that asked ("
expect_text allow "Done. Any program in the Claude Code session "
session="$(sed -n 's/.*any program in the Claude Code session that asked (\([0-9]*\.[0-9]*\)).*/\1/p' "$out/allow.txt" | head -n 1)"
guard status-exception status
expect_text status-exception "Exception: agent session ${session:-unknown} only may read /Users/e2/.aws/credentials until"
check session-allowed allowed
check expect pinned agent cat refused

echo "9. guard revoke"
guard revoke revoke /Users/e2/.aws/credentials
check session-revoked held-revoked
check expect revoked agent cat refused

echo "9b. guard why, and the guard allow line it prints, run as printed"
check session-start why-blocked
guard why-fresh why
expect_text why-fresh "Stopped “cat” from reading “/Users/e2/.aws/credentials” (AWS credentials, rule R-001)"
line="$(sed -n 's/^To let it through for [^:]*: \(guard allow [A-Za-z0-9~/._ -]*\)$/\1/p' "$out/why-fresh.txt" | head -n 1)"
expect_text why-fresh "${line:-a guard allow line}"
if [ -n "$line" ]; then
	typed why-allow "$line"
	expect_text why-allow "Done. Any program in the Claude Code session "
fi
check session-allowed why-allowed
guard why-revoke revoke /Users/e2/.aws/credentials
check session-revoked why-revoked
check why-inside why-inside

echo "10. guard pause, which does not cover an install script, then guard resume"
guard pause pause 15m
check expect paused agent cat read
check expect paused-script script cat refused
check second-name second-name
check expect paused-second-name agent cat refused
guard log-paused log
expect_text log-paused "while Guard was paused"
guard resume resume
expect_text resume "Guard is enforcing again."
check expect resumed agent cat refused

echo "11. No change to the guards from inside an agent session"
check no-guard-change inside

echo "12. The Claude Code hook"
check hook hook
check hook-calls hook-calls
check claude claude
g "cat $base/claude.out" > "$out/claude.txt" 2>&1 || true
check stand-in stand-in
g "cat $base/stand-in.jsonl" > "$out/stand-in.jsonl" 2>&1 || true
g "cat $base/stand-in-claude.out" > "$out/stand-in-claude.txt" 2>&1 || true

echo "13. The state at the end"
guard status-end status
guard log-end log -n 100
g "cat /Users/admin/Library/Logs/guard-notify.log" > "$out/notify.log" 2>&1 || true
g "cat $base/hook.out" > "$out/hook.txt" 2>&1 || true

echo "14. Uninstall; nothing may be left"
check clean
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
cat "$out/uninstall.txt"

echo "15. Search the results for either real VM key before keeping them"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -c -F -f ~/.config/guard/agent-key $base/results $base/claude.out $base/hook.out $base/stand-in.jsonl $base/stand-in-claude.out || true" | awk -F: '{s += $NF} END {print s + 0}')"
exact_o="$(g "grep -c -F -f ~/.config/guard/openai-key $base/results $base/claude.out $base/hook.out $base/stand-in.jsonl $base/stand-in-claude.out || true" | awk -F: '{s += $NF} END {print s + 0}')"
shaped="$(grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out" | wc -l | tr -d ' ')"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o, files with anything key-shaped: $shaped"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ] || [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi
g "cat $base/results" > "$out/results.txt"
cat "$out/results.txt"
if [ "$status" -eq 0 ]; then
	echo "Notices check in $vm: every check passed."
else
	echo "Notices check in $vm: not every check passed."
fi
exit "$status"
