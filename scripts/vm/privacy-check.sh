#!/bin/sh
# S8, exceptions are private: the guards file and guard status show an
# exception only to root and the developer it concerns, not to every account
# on the Mac. Checked in a VM from a clean install, with a stand-in agent as
# a session root and two disposable accounts, neither an administrator
# (scripts/vm/guest/privacy.sh):
#   - a stand-in agent session admin starts is refused a decoy, and admin
#     grants an exception for it with guard allow, as the notices check does;
#   - the guards file is root's and mode 600, and the other account cannot
#     read it;
#   - admin's guard status lists the exception, and so does root's;
#   - the other account's guard status, by the service and by the socket,
#     lists none of admin's exceptions and counts none, names that account
#     as the caller, and says Guard is enforcing;
#   - the block is in admin's guard log and not in the other account's,
#     which, having granted and caused nothing, is shown nothing;
# then the exception is revoked, both accounts are deleted, Guard is
# uninstalled and nothing is left.
#
# The identity the filters use: guardd takes the caller's effective user ID
# from the audit token of the connection's peer, never from the request
# (identify, crates/es-client/src/serve.rs): LOCAL_PEERTOKEN on the socket,
# and on the service the token of the peer's pid, kept only if its effective
# user ID is the one XPC gives. guard status shows an exception whose
# recorded user, the audit user ID of whoever granted it (getauid), is the
# caller's (crates/control/src/guards.rs); guard log shows a block whose
# process's audit or effective user ID is the caller's
# (crates/es-client/src/feed.rs). sudo -u from admin's login would give the
# same effective user ID but keep admin's audit user ID, so it would not be
# another account's login: whatever it caused or granted would be recorded
# as admin's. So the other account's commands run over SSH in a login of its
# own, where both its IDs are its own, and each of its answers must name it
# as the caller, which also shows the login is not admin's.
#
# An account that is not an administrator cannot grant an exception: guard
# allow runs itself again through sudo, which such an account may not use.
# So no exception of the other account's own is checked.
#
# Benign by construction: one decoy with a fresh token, in a disposable
# account. Start the VM contained (scripts/vm/start-contained.sh). Run from
# the repository root.
# Usage: scripts/vm/privacy-check.sh VM OUT
#   scripts/vm/privacy-check.sh tahoe-base results/privacy
#   scripts/vm/privacy-check.sh golden-gate-base results/privacy-macos27
set -eu

usage="usage: privacy-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
other=privother
# The other account, logged in as itself, with g's options.
o() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "$other@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/privacy
decoy=/Users/privdecoy/.aws/credentials
guards_file="/Library/Application Support/Guard/guards.json"
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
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
		g "sh $guest/privacy.sh clean" > "$out/clean.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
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
# typed NAME WHO COMMAND: WHO, g for admin or o for the other account, types
# COMMAND in a fresh login shell; saved as OUT/NAME.txt with its exit code.
typed() {
	echo "\$ $3" > "$out/$1.txt"
	if "$2" "zsh -l -c '$3'" >> "$out/$1.txt" 2>&1; then
		echo "exit 0" >> "$out/$1.txt"
	else
		echo "exit $?" >> "$out/$1.txt"
		status=1
	fi
}
# json NAME WHO COMMAND: as typed, keeping standard output alone as
# OUT/NAME.json and standard error as OUT/NAME.err.
json() {
	"$2" "zsh -l -c '$3'" > "$out/$1.json" 2> "$out/$1.err"
}
# view NAME: from OUT/NAME.json, a saved guard status --json, the caller's
# uid and session, the mode, how many exceptions it lists and the guards'
# note, into v_uid, v_session, v_mode, v_listed and v_note.
view() {
	line="$(/usr/bin/python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
c, g = d["caller"], d["guards"]
print(c["uid"], c.get("session") or "none", d["mode"], len(g.get("exceptions") or []), g.get("note", ""))' "$out/$1.json" 2> /dev/null)" || line=unreadable
	read -r v_uid v_session v_mode v_listed v_note << EOF
$line
EOF
}
# expect NAME TEXT: OUT/NAME.txt says TEXT. absent NAME TEXT: it does not.
expect() {
	if grep -q -F "$2" "$out/$1.txt"; then
		result "$1: says \"$2\""
	else
		result "$1: does not say \"$2\""
		status=1
	fi
}
absent() {
	if grep -q -F "$2" "$out/$1.txt"; then
		result "$1: SHOWS \"$2\", which it must NOT"
		status=1
	else
		result "$1: leaves out \"$2\""
	fi
}

echo "4. Two disposable accounts, a decoy, and the other account's own login"
g "sh $guest/privacy.sh setup" || { echo "STOP: setup failed"; exit 1; }
g "sh $guest/privacy.sh login" < "$key.pub" || { echo "STOP: the other account's login could not be set up"; exit 1; }
admin_uid="$(g 'id -u')"
other_uid="$(g "id -u $other")"
login_uid="$(o 'id -u' 2> "$out/login.err" || true)"
if [ -n "$other_uid" ] && [ "$login_uid" = "$other_uid" ]; then
	result "login: $other logs in over SSH as itself (uid $login_uid; admin is uid $admin_uid)"
else
	sed 's/^/   /' "$out/login.err"
	echo "STOP: $other cannot log in over SSH as itself (uid ${login_uid:-none}, want $other_uid). The guest's login step said:"
	g "cat $base/results" || true
	exit 1
fi

echo "5. A block in a stand-in agent session admin starts"
g "sh $guest/privacy.sh block" || status=1

echo "6. Admin grants an exception for it, as the developer would"
typed allow g "guard allow $decoy --tool cat --for 1h"
expect allow "Done. Any program in the Claude Code session "
session="$(sed -n 's/.*any program in the Claude Code session that asked (\([0-9]*\.[0-9]*\)).*/\1/p' "$out/allow.txt" | head -n 1)"

echo "7. The guards file is root's alone"
g "sh $guest/privacy.sh file" || status=1
echo "\$ cat $guards_file" > "$out/read-guards-other.txt"
if o "cat '$guards_file'" >> "$out/read-guards-other.txt" 2>&1; then
	result "read-guards-other: FAILED: $other read the guards file"
	status=1
elif grep -q -F "Permission denied" "$out/read-guards-other.txt" && ! grep -q -F "$decoy" "$out/read-guards-other.txt"; then
	result "read-guards-other: $other cannot read it (Permission denied)"
else
	result "read-guards-other: FAILED: not refused by its mode: $(sed -n 2p "$out/read-guards-other.txt")"
	status=1
fi

echo "8. Admin's guard status lists the exception, and so does root's"
listed="Exception: agent session ${session:-unknown} only may read $decoy until"
typed status-admin g "guard status"
expect status-admin "$listed"
typed status-root g "sudo guard status"
expect status-root "$listed"
for who in admin root; do
	case "$who" in
	admin) want="$admin_uid" sudo="" ;;
	root) want=0 sudo="sudo " ;;
	esac
	json "status-$who" g "${sudo}guard status --json" || true
	view "status-$who"
	if [ "$v_uid" = "$want" ] && [ "$v_session" = none ] && [ "${v_listed:-0}" != 0 ] && grep -q -F "$decoy" "$out/status-$who.json"; then
		result "status-$who-json: names uid $v_uid as the caller and lists the exception"
	else
		result "status-$who-json: FAILED (caller uid ${v_uid:-?}, session ${v_session:-?}, ${v_listed:-?} listed; $(head -n 1 "$out/status-$who.err"))"
		status=1
	fi
done

echo "9. The other account, which granted nothing, is shown no exception, and Guard still answers it"
typed status-other o "guard status"
expect status-other "Guard is running and enforcing"
expect status-other "No exceptions."
absent status-other "$decoy"
for way in service socket; do
	json "status-other-$way" o "GUARD_CHANNEL=$way guard status --json" || true
	view "status-other-$way"
	case "${v_note:-}" in
	"guards in force: 0 exceptions"*) counted=none ;;
	*) counted=some ;;
	esac
	if [ "$v_uid" = "$other_uid" ] && [ "$v_session" = none ] && [ "$v_mode" = enforce ] && [ "$v_listed" = 0 ] && [ "$counted" = none ] \
		&& ! grep -q -F "$decoy" "$out/status-other-$way.json"; then
		result "status-other-$way: names uid $v_uid as the caller, enforcing, lists no exception and counts none (\"$v_note\")"
	else
		result "status-other-$way: FAILED (caller uid ${v_uid:-?}, session ${v_session:-?}, mode ${v_mode:-?}, ${v_listed:-?} listed, note \"${v_note:-}\"; $(head -n 1 "$out/status-other-$way.err"))"
		status=1
	fi
done

echo "10. The block is in admin's guard log, and not in the other account's, which caused nothing"
typed log-admin g "guard log -n 300"
expect log-admin "Stopped “cat” from reading “${decoy}”"
typed log-other o "guard log -n 300"
expect log-other "Nothing blocked yet."
absent log-other "$decoy"
for way in service socket; do
	if json "log-other-$way" o "GUARD_CHANNEL=$way guard log -n 300 --json"; then
		n="$(grep -c . "$out/log-other-$way.json" || true)"
		if [ "$n" = 0 ]; then
			result "log-other-$way: shows no block"
		else
			result "log-other-$way: FAILED: shows $n block(s)"
			status=1
		fi
	else
		result "log-other-$way: FAILED: $(head -n 1 "$out/log-other-$way.err")"
		status=1
	fi
done

echo "11. Revoke the exception, delete the accounts, then uninstall from the developer's own shell"
typed revoke g "guard revoke $decoy"
expect revoke "Revoked 1 exception for $decoy."
g "cat $base/results" > "$out/results.txt"
g "sh $guest/privacy.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED|does not say' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Privacy in $vm: every check passed."
else
	echo "Privacy in $vm: not every check passed."
	status=1
fi
exit "$status"
