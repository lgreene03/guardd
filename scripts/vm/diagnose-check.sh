#!/bin/sh
# guard diagnose: the folder it writes for a bug report holds what it
# should and no secret. Checked in a VM from a clean install, with a stand-in
# agent as a session root and a disposable account
# (scripts/vm/guest/diagnose.sh):
#   - three decoys with a fresh token in the account's home; the stand-in
#     agent session's cat of each is refused, so the decision log holds
#     blocks;
#   - after guard self-test, the developer runs sudo guard diagnose --out a
#     new folder (sudo, since only root reads the decision log; the folder
#     is still written as the developer);
#   - the folder holds the versions, the configuration, guard status
#     --json, guard coverage --json, the self-test's result and the decision
#     log's counts, with whether it is missing records, and nothing beyond
#     the eight files guard diagnose writes;
#   - grep -r finds the decoy token nowhere in it, though the same search
#     finds it in each decoy; no file in it is a copy of a decoy, another
#     name for one, or holds a decoy's text;
#   - the folder is the developer's, mode 700, and each file the
#     developer's, mode 600;
#   - guard diagnose, with and without sudo, refuses an --out folder another
#     user can write (a folder of mode 777, and /tmp), and makes nothing;
# then the account, its decoys and the bundles are deleted, after the bundle
# is searched for the VM's keys and copied to OUT/bundle. Guard is left
# installed, as the history and terminal checks leave it.
#
# Benign by construction: decoys with a fresh random token, in a disposable
# account. Start the VM contained (scripts/vm/start-contained.sh). Run from
# the repository root.
# Usage: scripts/vm/diagnose-check.sh VM OUT
#   scripts/vm/diagnose-check.sh tahoe-base results/diagnose
#   scripts/vm/diagnose-check.sh golden-gate-base results/diagnose-macos27
set -eu

usage="usage: diagnose-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/diagnose
bundle=/Users/admin/diagnose-check/bundle
files="coverage.json decisions.txt guardd.err.txt guardd.json launchd.txt self-test.json status.json versions.txt"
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
# Left undone when a key is found, so the output stays in the guest.
cleaned=no
cleanup() {
	[ "$cleaned" = yes ] || g "sh $guest/diagnose.sh clean" > "$out/clean.txt" 2>&1 || true
}
trap cleanup EXIT

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

echo "4. A disposable account and its decoys"
g "sh $guest/diagnose.sh setup" || { echo "STOP: setup failed"; exit 1; }

echo "5. Blocks in a stand-in agent session"
g "sh $guest/diagnose.sh block" || status=1

echo "6. guard self-test, then sudo guard diagnose --out a new folder, as the developer"
g "sh $guest/diagnose.sh run" || status=1

echo "7. What the bundle holds, and what it must not"
g "sh $guest/diagnose.sh bundle" || status=1

echo "8. A folder another user can write is refused"
g "sh $guest/diagnose.sh refuse" || status=1

echo "9. Search the bundle and the outputs for either real VM key before fetching them"
fetched="$bundle $base/results $base/self-test.txt $base/diagnose.txt"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -r -c -F -f ~/.config/guard/agent-key $fetched || true" | awk -F: '{s += $NF} END {print s + 0}')"
exact_o="$(g "grep -r -c -F -f ~/.config/guard/openai-key $fetched || true" | awk -F: '{s += $NF} END {print s + 0}')"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ]; then
	cleaned=yes
	echo "STOP: a VM key is in the bundle or the outputs; they stay in the guest, under $bundle and $base."
	exit 1
fi
mkdir -p "$out/bundle"
for f in $files; do
	g "cat $bundle/$f" > "$out/bundle/$f" 2>&1 || status=1
done
g "cat $base/self-test.txt" > "$out/self-test.txt" 2>&1 || true
g "cat $base/diagnose.txt" > "$out/diagnose.txt" 2>&1 || true
g "cat $base/results" > "$out/results.txt"
shaped="$(grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out" | wc -l | tr -d ' ')"
echo "   files with anything key-shaped: $shaped"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi

echo "10. Delete the account, its decoys and the bundles; Guard stays installed"
g "sh $guest/diagnose.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"

cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED|FINDS' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "The diagnostic bundle in $vm: every check passed."
else
	echo "The diagnostic bundle in $vm: not every check passed."
	status=1
fi
exit "$status"
