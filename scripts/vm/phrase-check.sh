#!/bin/sh
# The phrase (T1685.003): four words of Guard's own list, one set for each
# account, which guardd tells only a caller outside every agent session and
# every genuine Guard confirmation starts with. Checked in a macOS VM from a
# clean install, with a stand-in agent (a copy of /bin/bash that guardd treats
# as a Claude Code session root) and a small Python helper that makes the raw
# request the app and `guard` make (scripts/vm/guest/phrase.sh,
# scripts/vm/guest/phrase-query.py):
#   - the developer outside every session is told the phrase by `guard
#     phrase`, by a raw request on the control socket (known by the connection's
#     audit token, never by the request) and by `guard status`, and is refused
#     it by the control service over XPC; four words of the product's own list, the same at
#     every ask; the file is root's, mode 600, in a folder of root's, with the
#     account's line; a request that carries a field naming an account, a
#     session or a limit is refused; no log, status or listing holds the words;
#   - a stand-in session, an install script's, a script the agent starts, a
#     child of the agent's shell and root inside the session are each refused
#     with no words, by `guard phrase` and by the raw request; root inside the
#     session cannot read the phrase file (R-008) and the refusal is recorded
#     without a word of it; root outside every session still reads the file;
#   - a service's account (_www) and nobody, outside every session, are
#     refused, and no line is made for them;
#   - guardd run by hand with the control socket and the worker held by an
#     open (the late path): a developer's process already running that asks in
#     the hold is given its own words or an error, never other words; a
#     process started in the hold, which lineage has no record of, is told to
#     ask again and given no words; a session's request in the hold is
#     refused; root inside a session reading the file in the hold is refused;
#     the file is byte for byte as it was afterwards and the same phrase is
#     served, so nothing was made again on a refusal;
#   - `sudo -k guard phrase --rotate` as the developer: the phrase first, new
#     words of the list that differ, the file's line for the account changed
#     and no other, the next ask given them with no restart, the control
#     service too; refused inside a session and as root inside one, with the
#     file as it was;
#   - the installer: its output says every confirmation starts with the phrase
#     and how to see it; an upgrade leaves the file byte for byte as it was
#     and the same phrase is served; uninstall removes the file and Guard's
#     folder;
#   - the app's --dump and --snapshot: with guardd running the confirmations
#     start with the phrase and are drawn; with guardd stopped none is offered
#     or drawn and no word is shown;
# then the stand-ins are removed, Guard is uninstalled and nothing is left.
# The check passes only with no failing case and at least FLOOR passing ones,
# so a run that skipped cases fails.
#
# Each case fails against the build before: that build has no phrase request,
# no `guard phrase`, no file and no `--test-control-socket`, so the first ask
# of each is an error or does not run, and the late arm's guardd by hand is
# refused its flag and stops the check. Nothing here has been run in a VM.
# Benign by construction: the phrase of this guest's own account, which holds
# no credential; guardd run by hand is the installed one with one test flag.
# Start the VM contained (scripts/vm/start-contained.sh). Run from the
# repository root.
# Usage: scripts/vm/phrase-check.sh VM OUT
#   scripts/vm/phrase-check.sh tahoe-base results/phrase-macos26
#   scripts/vm/phrase-check.sh golden-gate-base results/phrase-macos27
set -eu

# The passing cases a whole run has, at least: the cases written, counted from
# the guest script and this one, with a margin for those that are a note where
# a run shows nothing. Set to the passes of the first run in each VM that passes.
FLOOR=60

usage="usage: phrase-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15"
# shellcheck disable=SC2086 # opts holds whole options, none with a space.
g() { ssh $opts "admin@$ip" "$@"; }
t() { tart exec "$vm" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/phrase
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

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		t sh "$guest/phrase.sh" clean > "$out/clean-on-exit.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
{
	echo "commit $(git -C "$repo" rev-parse HEAD 2> /dev/null || echo unknown)"
	echo "uncommitted $(git -C "$repo" status --porcelain 2> /dev/null | wc -l | tr -d ' ')"
} > "$out/tree.txt"

# install TAG OPTION...: Guard installed by `tart exec`, the developer at the
# Mac, with the stand-in agent.
install() {
	tag=$1
	shift
	if ! t sh "$guest/guard-daemon.sh" install --test-root "$base/agent-sh" "$@" > "$out/install-$tag.txt" 2>&1; then
		cat "$out/install-$tag.txt"
		echo "STOP: the $tag install failed"
		exit 1
	fi
	installed=yes
	tail -n 3 "$out/install-$tag.txt"
}
# result LINE: a case of the host's own, in the guest's results. tart exec
# passes its input on only with -i.
result() {
	echo "   $1"
	printf '%s\n' "$1" | tart exec -i "$vm" sh -c "cat >> $base/results"
}
step() { t sh "$guest/phrase.sh" "$@" || status=1; }

echo "3. Install Guard with its defaults and a stand-in agent"
t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
t sh -c "sudo rm -r -f $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/bash $base/agent-sh; sudo chmod 755 $base/agent-sh"
install default
if grep -q -F "every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's" "$out/install-default.txt"; then
	phrase_said=yes
else
	phrase_said=no
fi

echo "4. The stand-ins, and the word list"
t sh "$guest/phrase.sh" setup || {
	echo "STOP: setup failed"
	exit 1
}
if [ "$phrase_said" = yes ]; then
	result "pass: the installer says every confirmation starts with the phrase, and how to see it"
else
	result "FAIL: the installer's output does not say every confirmation starts with the phrase"
fi

echo "5. The developer outside every session"
step developer
echo "6. A stand-in session, a script, a child, root inside the session"
step session
echo "7. A service's account, and nobody"
step service
echo "8. sudo -k guard phrase --rotate"
step rotate
echo "9. The app, with guardd running and stopped"
step app
echo "10. guardd by hand with the control socket, the worker held"
step late

echo "11. An upgrade keeps the file"
step installer-before
install upgrade
step installer-after

echo "12. Fetch the results, clean, uninstall; nothing may be left"
t sh -c "cat $base/results" > "$out/results.txt"
mkdir -p "$out/work"
t sh -c "sudo tar -C $base/work -cf - ." | tar -xf - -C "$out/work" 2> /dev/null || true
t sh -c "sudo gzip -c /Library/Logs/Guard/decisions.jsonl" > "$out/decisions.jsonl.gz" 2> /dev/null || true
t sh -c "sudo cat /Library/Logs/Guard/guardd.err" > "$out/guardd.err" 2> /dev/null || true
t sh "$guest/phrase.sh" clean > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || {
	echo "   NOT: the uninstall left something"
	status=1
}
# The file goes with Guard's folder, which the guest says in its own results.
t sh "$guest/phrase.sh" gone > "$out/gone.txt" 2>&1 || status=1
t sh -c "cat $base/results" > "$out/results.txt"
t sh -c "sudo rm -r -f $base" || true

grep -v '^note: ' "$out/results.txt" || true
grep '^note: ' "$out/results.txt" | cut -c 1-400 || true
passes="$(grep -c '^pass: ' "$out/results.txt" || true)"
fails="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
if [ "$status" -eq 0 ] && [ "${fails:-0}" -eq 0 ] && [ "${passes:-0}" -ge "$FLOOR" ]; then
	echo "The phrase in $vm: every check passed, $passes cases, at least $FLOOR wanted."
else
	echo "The phrase in $vm: not every check passed: $passes passed, ${fails:-0} failed, at least $FLOOR wanted."
	status=1
fi
exit "$status"
