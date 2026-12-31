#!/bin/sh
# Footholds from outside: the
# exposure inventory and the SSH login records. Checked in a VM from a clean
# install, with stand-in listeners and one disposable account, footvisitor,
# not an administrator (scripts/vm/guest/footholds.sh):
#   - a stand-in listener on the VM's own address, over TCP and UDP, is in
#     the developer's listing from guardd's socket and in guard exposure,
#     and its twin on loopback is in neither;
#   - Python's http.server on the VM's own address is named as one;
#   - Remote Login, which this harness uses, shows as on and held by launchd
#     on TCP 22;
#   - the firewall's state is read, and guard exposure --json keeps the
#     network part apart from the first run's sections;
#   - guard coverage says when the listing ran and what it found;
#   - the listing's time is recorded, three times;
#   - footvisitor, logged in over SSH as itself, is shown none of the
#     developer's listeners, a count of those hidden, and launchd's;
#   - footvisitor's SSH login is one told record (R-025) with the host's
#     address as its source, its logout is one too, and refused attempts, a
#     wrong password where sshd offers passwords, a key it does not know and
#     an account that does not exist, are told with their result; which
#     process each message names is recorded;
# then the listeners stop, footvisitor is deleted, Guard is uninstalled and
# nothing is left.
#
# Not here: the packet capture that finds nothing from Guard's processes is
# nettrace-check.sh, to be run on the same build; real Node.js, Jupyter,
# Next.js and Vite servers need downloads into the VM, an open decision.
#
# Benign by construction: the stand-ins accept nothing, http.server serves an
# empty folder, and no credential is involved; the refused logins use a
# throwaway key, a wrong password and an account that does not exist. Start
# the VM contained (scripts/vm/start-contained.sh). Run from the repository
# root.
# Usage: scripts/vm/footholds-check.sh VM OUT
#   scripts/vm/footholds-check.sh tahoe-base results/footholds-macos26
#   scripts/vm/footholds-check.sh golden-gate-base results/footholds-macos27
set -eu

usage="usage: footholds-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
visitor=footvisitor
# footvisitor, logged in as itself, with g's options; or any ACCOUNT with
# KEY, for the refused logins.
v() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "$visitor@$ip" "$@"; }
as() { ssh -i "$2" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 "$1@$ip" true; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/footholds
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }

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
		g "sh $guest/footholds.sh clean" > "$out/clean.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. Install Guard"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
installed=yes
if ! g "sh $guest/guard-daemon.sh install" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

status=0
result() {
	echo "   $1"
	printf '%s\n' "$1" | g "cat >> $base/results"
}

echo "4. A disposable account, its login, and the stand-in listeners"
g "sh $guest/footholds.sh setup" || { echo "STOP: setup failed"; exit 1; }
g "sh $guest/footholds.sh login" < "$key.pub" || { echo "STOP: footvisitor's login could not be set up"; exit 1; }

echo "5. What the developer is shown"
g "sh $guest/footholds.sh listed" || status=1

echo "6. footvisitor's own login, and what it is shown"
# Its source address as the guest's sshd sees it, from the login itself.
source="$(v 'echo "${SSH_CLIENT%% *}"' 2> "$out/visitor-login.err" || true)"
if [ -z "$source" ]; then
	sed 's/^/   /' "$out/visitor-login.err"
	echo "STOP: footvisitor cannot log in over SSH"
	exit 1
fi
result "visitor-login: $visitor logs in over SSH from $source"
if v "sh $base/footholds.sh other" > "$out/other.txt" 2>&1; then
	:
else
	status=1
fi
while IFS= read -r line; do result "$line"; done < "$out/other.txt"

echo "7. Refused logins: a key the guest does not know, an account that does not exist, a wrong password"
rm -f "$out/stranger" "$out/stranger.pub"
ssh-keygen -q -t ed25519 -N '' -f "$out/stranger" -C footholds-stranger
if as "$visitor" "$out/stranger" > "$out/refused-key.txt" 2>&1; then
	result "refused-key: FAILED: a key the guest does not know logged in"
	status=1
else
	result "refused-key: refused ($(tail -n 1 "$out/refused-key.txt"))"
fi
if as footholds-nobody "$key" > "$out/refused-account.txt" 2>&1; then
	result "refused-account: FAILED: an account that does not exist logged in"
	status=1
else
	result "refused-account: refused ($(tail -n 1 "$out/refused-account.txt"))"
fi
# A wrong password, typed by an askpass program, only if sshd offers one.
printf '#!/bin/sh\necho not-the-password\n' > "$out/wrong-password.sh"
chmod 700 "$out/wrong-password.sh"
if SSH_ASKPASS="$out/wrong-password.sh" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
	ssh -o BatchMode=no -o ConnectTimeout=5 -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 \
	-o PreferredAuthentications=password,keyboard-interactive "$visitor@$ip" true < /dev/null > "$out/refused-password.txt" 2>&1; then
	result "refused-password: FAILED: a wrong password logged in"
	status=1
else
	result "refused-password: refused ($(tail -n 1 "$out/refused-password.txt"))"
fi
rm -f "$out/stranger" "$out/stranger.pub" "$out/wrong-password.sh"

echo "8. The told records of the logins, read as root"
g "sh $guest/footholds.sh logins $source" || status=1

echo "9. Clean up, then uninstall"
g "cat $base/results" > "$out/results.txt"
for f in listing-developer.json listing-developer-2.json listing-developer-3.json exposure.txt exposure.json coverage.txt; do
	g "cat $base/$f" > "$out/$f" 2> /dev/null || true
done
g "sh $guest/footholds.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

cat "$out/results.txt"
bad="$(grep -c -E 'FAILED' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Footholds in $vm: every check passed."
else
	echo "Footholds in $vm: not every check passed."
	status=1
fi
exit "$status"
