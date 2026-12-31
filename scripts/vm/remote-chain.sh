#!/bin/sh
# The chain of programs from launchd to a remote shell, recorded in a VM
# with guardd's decision log at level all, before the remote kind exists:
#   - an SSH login that runs a command, as admin, and the shell it starts;
#   - the same with a terminal;
#   - an SFTP session, and the sftp-server it runs;
# for each, every image from launchd down to the shell, with its path, its
# code identity and its session (none, since nothing names a remote root),
# and the login records with the process each names. Every record of those
# images is kept in OUT/chain.jsonl, the fixture the replay test reads
# (crates/lineage/tests/replay.rs). Guard is then uninstalled and nothing may
# be left.
#
# Benign by construction: the logins run echo and list a shared folder; no
# credential, decoy or not, is involved. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/remote-chain.sh VM OUT
set -eu

usage="usage: remote-chain.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15"
# shellcheck disable=SC2086 # opts holds whole options, none with a space.
g() { ssh $opts "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/remote-chain
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard, logging every event"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
installed=yes
if ! g "sh $guest/guard-daemon.sh install --log-level all --run remote-chain" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"
g "sudo mkdir -p $base && sudo chown admin $base && sudo chmod 755 $base && cp $guest/remote-chain.py $base/"

echo "4. The logins"
# Each prints its shell's pid and its parent's: the shell is the user's
# login shell, run by sshd with the command.
plain="$(g 'echo "$$ $PPID"; /usr/bin/true')"
echo "   a command: shell and parent $plain"
# shellcheck disable=SC2086
pty="$(ssh -tt $opts "admin@$ip" 'echo "$$ $PPID"; /usr/bin/true' | tr -d '\r')"
echo "   a command with a terminal: shell and parent $pty"
# shellcheck disable=SC2086
printf 'ls /Users/Shared\n' | sftp -b - $opts "admin@$ip" > "$out/sftp.txt" 2>&1 || true
echo "   an SFTP session: $(wc -l < "$out/sftp.txt" | tr -d ' ') lines"
# The decision log's writer runs on a thread of its own.
sleep 3

echo "5. The chains, read as root"
status=0
g "sudo /usr/bin/python3 -I $base/remote-chain.py chain $base/chain.jsonl ${plain%% *} ${pty%% *}" > "$out/chain.txt" 2>&1 || status=1
g "sudo /usr/bin/python3 -I $base/remote-chain.py sftp $base/chain.jsonl" >> "$out/chain.txt" 2>&1 || status=1
cat "$out/chain.txt"

echo "6. Search the chain for either real VM key before fetching"
exact_a="$(g "grep -c -F -f ~/.config/guard/agent-key $base/chain.jsonl 2> /dev/null || true")"
exact_o="$(g "grep -c -F -f ~/.config/guard/openai-key $base/chain.jsonl 2> /dev/null || true")"
shaped="$(g "grep -c -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' $base/chain.jsonl || true")"
echo "   lines holding the Anthropic key: ${exact_a:-0}, the OpenAI key: ${exact_o:-0}, anything key-shaped: ${shaped:-0}"
if [ "${exact_a:-0}" -ne 0 ] || [ "${exact_o:-0}" -ne 0 ] || [ "${shaped:-0}" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the chain. It stays in the guest at $base."
	exit 1
fi
g "cat $base/chain.jsonl" > "$out/chain.jsonl"

echo "7. Uninstall"
g "sudo rm -f $base/chain.jsonl $base/remote-chain.py && sudo rmdir $base" || status=1
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

if [ "$status" -eq 0 ]; then
	echo "The remote chain in $vm: recorded."
else
	echo "The remote chain in $vm: not every step worked."
fi
exit "$status"
