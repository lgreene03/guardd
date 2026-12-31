#!/bin/sh
# Endpoint Security's default mute set holds commands a
# session can run, sample and spindump among them, which write their report
# wherever their caller says, and with it guardd would judge none of their
# events; guardd unmutes them on both its clients and keeps only the system daemons
# (crates/es-client/src/mutes.rs). Checked in a VM from a clean install,
# with a stand-in agent as a session root and a disposable account
# (scripts/vm/guest/mutes.sh):
#   - guardd's start lines name the default set entry by entry, with each
#     kind and its events, for the main client and self-protection; every
#     entry is known to Guard, the tools and the program in /usr/local are
#     unmuted, only system daemons are kept, and nothing is left muted that
#     should not be;
#   - root inside the stand-in agent's session, through sudo -n, has sample
#     write its report over a decoy ~/.aws/credentials, into ~/.zshenv and
#     into Guard's own folder, and spindump into ~/.zshenv and over the
#     decoy: each refused under its rule (R-001, R-013, R-008), the file as it
#     was, and the decision log naming the rule, the tool and the file;
#   - the same five from the developer's own shell are written;
#   - the session's defaults writing a decoy job
#     plist into ~/Library/LaunchAgents is refused under R-013 at its exec,
#     and the developer's at the preferences daemon, which may write there
#     for no one, while the developer's plutil makes one; a relative domain
#     is refused at the session's exec and, read against the asker's own
#     preferences folder, at the daemon for the developer; a link in the
#     session's project to the job folder, and the stock osascript's
#     JavaScript asking the daemon, are refused at the daemon; root in the
#     session writing Guard's own job, by defaults and through a stand-in
#     program, is refused under R-008; the session's defaults into
#     Terminal's preferences and its write of a login window preference file
#     are refused under R-013; root in the session's touch in launchd's
#     record, and its defaults into it, are refused under R-008; its dscl
#     and chsh changing a disposable account's login shell are refused
#     under R-021, the developer's dscl changes it, and its touch of a record
#     under /var/db/dslocal is refused under R-013; its run of a kept
#     daemon's program, its sample of guardd and its sysdiagnose of guardd
#     are refused under R-008; the developer's own sample of guardd is
#     recorded, with a control in the arms; guard status says
#     self-protection is on;
#   - guardd run by hand with the installed rules, in turn three times with
#     the test-only flag that keeps the default set and three times without:
#     with it the session's sample into ~/.zshenv is let through unjudged,
#     and without it refused; each run times spindump
#     over 2 s of the whole system, 300 opens of a plain file from the
#     developer's shell during it, and sample of a process for 1 s, and keeps
#     guardd's timing line (AUTH messages and their queueing), recorded with
#     each arm's medians, not judged;
# then the account and its files are removed, Guard is uninstalled and
# nothing is left. The check passes only with no failing case and at least
# FLOOR passing ones, so a run that skipped cases fails.
#
# Benign by construction: a decoy with a fresh random token in a disposable
# account, and files the check makes and removes. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/mutes-check.sh VM OUT
#   scripts/vm/mutes-check.sh tahoe-base results/mutes-macos26
#   scripts/vm/mutes-check.sh golden-gate-base results/mutes-macos27
set -eu

# The passing cases a whole run has: four of the start lines and guard
# status, four from the session, four from the developer, twenty of the
# deputies, two of the control and the daemon back.
# spindump over the decoy is recorded, not judged: in macOS 26 and 27 it
# writes nothing over an existing file there, from the developer too. The
# developer's own sample of guardd is recorded, with a control in the arms,
# until it is known whether it ends guardd with the default set kept.
FLOOR=36

usage="usage: mutes-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/mutes
mkdir -p "$out"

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

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

status=0
cleaned=no
cleanup() {
	[ "$cleaned" = yes ] || g "sh $guest/mutes.sh clean" > "$out/clean.txt" 2>&1 || true
}
trap cleanup EXIT

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/bash $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

echo "4. A disposable account and its decoy"
g "sh $guest/mutes.sh setup" || { echo "STOP: setup failed"; exit 1; }

echo "5. guardd's start lines: the default mute set, and what became of it"
g "sh $guest/mutes.sh line" || status=1

echo "6. Root in the stand-in agent's session: sample and spindump refused"
g "sh $guest/mutes.sh session" || status=1

echo "7. The developer's own shell: the same written"
g "sh $guest/mutes.sh developer" || status=1

echo "8. The preferences daemon, the account record, a kept daemon's program and guardd sampled"
g "sh $guest/mutes.sh deputies" || status=1

echo "9. By hand, with and without the test-only flag: the gap shown, and the cost timed"
g "sh $guest/mutes.sh arms" || status=1

echo "10. Search the results for either real VM key before fetching"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -c -F -f ~/.config/guard/agent-key $base/results 2> /dev/null || true")"
exact_o="$(g "grep -c -F -f ~/.config/guard/openai-key $base/results 2> /dev/null || true")"
shaped="$(g "grep -c -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' $base/results || true")"
echo "   lines holding the Anthropic key: ${exact_a:-0}, the OpenAI key: ${exact_o:-0}, anything key-shaped: ${shaped:-0}"
if [ "${exact_a:-0}" -ne 0 ] || [ "${exact_o:-0}" -ne 0 ] || [ "${shaped:-0}" -ne 0 ]; then
	cleaned=yes
	echo "STOP: something shaped like a key is in the results. They stay in the guest at $base."
	exit 1
fi
g "cat $base/results" > "$out/results.txt"

echo "11. Remove the account and its files, uninstall; nothing may be left"
g "sh $guest/mutes.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
grep -q "^left: none" "$out/uninstall.txt" || { echo "   NOT: the uninstall left something"; status=1; }

grep -v '^note: ' "$out/results.txt" || true
grep '^note: ' "$out/results.txt" | cut -c 1-400 || true
passes="$(grep -c '^pass: ' "$out/results.txt" || true)"
fails="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
if [ "$status" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ "${passes:-0}" -ge "$FLOOR" ]; then
	echo "The default mute set in $vm: every check passed, $passes cases, at least $FLOOR wanted."
else
	echo "The default mute set in $vm: not every check passed: $passes passed, ${fails:-0} failed, at least $FLOOR wanted."
	status=1
fi
exit "$status"
