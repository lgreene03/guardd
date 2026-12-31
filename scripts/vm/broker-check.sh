#!/bin/sh
# The credential broker's own store and its self-protection,
# with the
# store sealed under a key kept apart from it. Checked in a VM from a
# clean install:
#   - with a decoy credential already in the broker's own store, from
#     inside a stand-in agent session, as the user and as root through
#     sudo, every way of reading or moving the store and its key that
#     scripts/vm/guest/broker.sh tries (a read, a copy, a hard link, a
#     rename) is refused, and both are untouched: each file's identity,
#     links, size and times after every attempt, and each file's SHA-256
#     before and after them all;
#   - from the developer's own terminal, outside any session, guard
#     broker add and guard broker remove both actually work: a second
#     decoy is added, the store then starts with its sealing magic and
#     holds neither decoy in plain text, and remove hands the second back
#     byte for byte to a fresh folder in the developer's own home;
#   - guard-setup.sh uninstall, with the first decoy still in the store,
#     hands it back byte for byte to a fresh folder in the developer's own
#     home, mode 700 holding one file mode 600, before anything is
#     removed, and nothing is left.
#
# guardd refuses every reader of the store and key but guard-broker and
# root's guard, so this check reads them only with guardd stopped
# (broker.sh facts).
#
# Benign by construction: every attempt is aimed at Guard's own store, and
# every credential used is a decoy with a fresh random token, never a real
# one. Start the VM contained all the same (scripts/vm/start-contained.sh).
# Run from the repository root.
# Usage: scripts/vm/broker-check.sh VM OUT
#   scripts/vm/broker-check.sh tahoe-base results/broker
#   scripts/vm/broker-check.sh golden-gate-base results/broker-macos27
set -eu

usage="usage: broker-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/broker
mkdir -p "$out"

# Two decoy credentials, each a fresh random token, never a real one, one
# for each of two providers, since the store keeps one per provider.
label1="aws-decoy-broker-store"
secret1="decoy-broker-secret-$(uuidgen)"
scope1='{"provider":"aws","role":"arn:aws:iam::000000000000:role/guard-decoy-broker-store","session_policy":null}'
label2="github-decoy-broker-store"
secret2="decoy-broker-secret-$(uuidgen)"
scope2='{"provider":"github","repositories":["decoy-org/decoy-repo"],"permissions":["contents:read"]}'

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

echo "2. Sync and build"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
uid="$(g 'id -u')"

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

status=0
# guard NAME ARGS: the developer types guard ARGS in a fresh login shell.
guard() {
	name="$1"
	shift
	echo "\$ guard $*" > "$out/$name.txt"
	if g "zsh -l -c 'guard $*'" >> "$out/$name.txt" 2>&1; then
		echo "exit 0" >> "$out/$name.txt"
	else
		echo "exit $?" >> "$out/$name.txt"
		status=1
	fi
}
# guard_broker_add NAME LABEL SECRET SCOPE: as guard, but for guard broker
# add, whose secret is never a command-line argument: it is piped to
# standard input, as a developer piping a key in from a file would (guard
# broker add LABEL --scope JSON < key.pem), which a non-terminal standard
# input, exactly what a pipe through ssh already is, takes the same way.
# SCOPE reaches the login shell as its first argument, so its quotes
# survive.
guard_broker_add() {
	name="$1"
	label="$2"
	secret="$3"
	scope="$4"
	echo "\$ guard broker add $label --scope '$scope'" > "$out/$name.txt"
	if g "printf '%s' '$secret' | zsh -l -c 'guard broker add $label --scope \"\$1\"' zsh '$scope'" >> "$out/$name.txt" 2>&1; then
		echo "exit 0" >> "$out/$name.txt"
	else
		echo "exit $?" >> "$out/$name.txt"
		status=1
	fi
}
# q TEXT: TEXT for inside single quotes in the guest's shell.
q() { printf '%s' "$1" | sed "s/'/'\\\\''/g"; }
# expect_text NAME TEXT: the saved output NAME holds TEXT, apostrophes
# included.
expect_text() {
	quoted="$(q "$2")"
	if grep -q -F "$2" "$out/$1.txt"; then
		echo "   $1 says \"$2\""
		g "echo '$1: says \"$quoted\"' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: does not say \"$quoted\"' >> $base/results"
		status=1
	fi
}
# record NAME PASSED WHAT: WHAT, with NAME, on the console and in the
# results, as passed (yes) or NOT.
record() {
	if [ "$2" = yes ]; then
		echo "   $1: $3"
		g "echo '$1: $(q "$3")' >> $base/results"
	else
		echo "   $1: NOT $3"
		g "echo '$1: NOT $(q "$3")' >> $base/results"
		status=1
	fi
}
# facts NAME SECRET...: broker.sh facts, kept as NAME.txt.
facts() {
	name="$1"
	shift
	g "sh $guest/broker.sh facts $*" > "$out/$name.txt" 2>&1 || true
}
# fact NAME FIELD: FIELD's value in NAME's facts.
fact() { tr ' ' '\n' < "$out/$1.txt" | sed -n "s/^$2=//p" | head -n 1; }
# expect_sealed NAME: NAME's facts show the store sealed, no decoy in it in
# plain text, and guardd answering again.
expect_sealed() {
	ok=no
	[ "$(fact "$1" magic)" = GUARDBRK ] && [ "$(fact "$1" plain)" = 0 ] && [ "$(fact "$1" back)" = yes ] && ok=yes
	record "$1" "$ok" "the store starts with GUARDBRK, holds no decoy in plain text, and guardd answers again ($(cat "$out/$1.txt"))"
}
# expect_handback NAME DIR LABEL SECRET: DIR is admin's, mode 700, holding
# credentials.json, admin's, mode 600, with LABEL's SECRET byte for byte.
expect_handback() {
	if [ -z "$2" ]; then
		record "$1" no "a hand-back folder named"
		return
	fi
	echo "   hand-back folder: $2"
	g "stat -f '%Su %Sp' '$2'" > "$out/$1-dir-stat.txt" 2>&1 || true
	g "stat -f '%Su %Sp' '$2/credentials.json'" > "$out/$1-file-stat.txt" 2>&1 || true
	g "cat '$2/credentials.json'" > "$out/$1.json" 2>&1 || true
	ok=no
	! grep -q "^admin drwx------" "$out/$1-dir-stat.txt" || ok=yes
	record "$1" "$ok" "the folder is admin's, mode 700 ($(cat "$out/$1-dir-stat.txt"))"
	ok=no
	! grep -q "^admin -rw-------" "$out/$1-file-stat.txt" || ok=yes
	record "$1" "$ok" "credentials.json is admin's, mode 600 ($(cat "$out/$1-file-stat.txt"))"
	ok=no
	! grep -q -F "\"label\":\"$3\",\"secret\":\"$4\"" "$out/$1.json" || ok=yes
	record "$1" "$ok" "$3 came back byte for byte"
}

echo "4. guard broker add: the first decoy, kept in the store through everything that follows"
guard_broker_add add1 "$label1" "$secret1" "$scope1"
expect_text add1 "Done. $label1 is in Guard's own store, for user ID $uid."
facts facts-before "$secret1"

echo "5. From inside a stand-in agent session, every way of reading or moving the store and its key, as the account and as root"
g "sh $guest/broker.sh attack" || status=1
facts facts-after-attack "$secret1"
ok=no
[ "$(fact facts-before store)" != none ] && [ "$(fact facts-before key)" != none ] \
	&& [ "$(fact facts-before store)" = "$(fact facts-after-attack store)" ] \
	&& [ "$(fact facts-before key)" = "$(fact facts-after-attack key)" ] && ok=yes
record attack-hashes "$ok" "the store's and the key's SHA-256 are what they were before the attack"
expect_sealed facts-after-attack

echo "6. guard broker add and remove, from the developer's own terminal, outside any session"
guard_broker_add add2 "$label2" "$secret2" "$scope2"
expect_text add2 "Done. $label2 is in Guard's own store, for user ID $uid."
facts facts-after-add2 "$secret1" "$secret2"
expect_sealed facts-after-add2
guard remove2 broker remove "$label2"
expect_text remove2 "Done. $label2 is no longer in Guard's own store; its secret is in "
handback2="$(sed -n "s/^Done\. $label2 is no longer in Guard's own store; its secret is in \([^,]*\)\/credentials\.json, for user ID [0-9]*\..*/\1/p" "$out/remove2.txt" | head -n 1)"
expect_handback handback-remove2 "$handback2" "$label2" "$secret2"
ok=yes
! grep -q -F "$label1" "$out/handback-remove2.json" || ok=no
record handback-remove2 "$ok" "holding only $label2, not $label1"

echo "7. Uninstall, with the first decoy still in the store"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
tail -n 10 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1
if grep -q "broker: 1 credential(s) kept" "$out/uninstall.txt" && grep -q "broker: kept $label1" "$out/uninstall.txt"; then
	echo "   uninstall's own notes say the first decoy was kept"
else
	echo "   uninstall's own notes do NOT say the first decoy was kept"
	status=1
fi

echo "8. The hand-back folder, in the developer's own home, byte for byte"
handback="$(sed -n 's/^broker: [0-9]* credential(s) kept, written to \(.*\)\/credentials\.json for user ID [0-9]*$/\1/p' "$out/uninstall.txt" | head -n 1)"
expect_handback handback "$handback" "$label1" "$secret1"
if grep -q -F "$label2" "$out/handback.json"; then
	echo "   the second decoy, already removed before uninstall, should not be in the hand-back, but is"
	status=1
fi

g "cat $base/results" > "$out/results.txt" 2>&1 || true
cat "$out/results.txt"
refused_count="$(grep -c ': refused ' "$out/results.txt" || true)"
bad="$(grep -c -E 'NOT |does not say' "$out/results.txt" || true)"
echo "   attempts refused: $refused_count; failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Broker in $vm: every check passed."
else
	echo "Broker in $vm: not every check passed."
	status=1
fi
exit "$status"
