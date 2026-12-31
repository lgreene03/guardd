#!/bin/sh
# Guard's SSH agent on macOS, in a VM,
# from a clean install, as the developer, admin, logged in at the screen,
# with a stand-in agent session: a copy of /bin/sh that guardd takes for a
# Claude Code session's root (scripts/vm/guest/sshagent.sh):
#   - install: the proxy and the keys' agent loaded into the running login,
#     Apple's job turned off, its old socket refused to a session's ssh and
#     still the developer's; install asks for a fresh login;
#   - after a log out and in: the login's SSH_AUTH_SOCK names the proxy, the
#     keys' agent is there and Apple's job is not;
#   - the developer's ssh-add, sign-in, ssh -A and -R through the proxy work
#     as before; the Keychain options of ssh-add are recorded;
#   - a session's sign-in and git push over SSH work; its ssh -A and
#     -o ForwardAgent=yes sign in and lend nothing, the far side getting no
#     key, each recorded as refused forwarding; its -R of the proxy's socket
#     gives the far side at most one sign-in; its ssh and ssh-add are
#     refused the keys' socket, and its ssh the keys' agent's own socket in
#     ~/.ssh/agent; its ssh-add, ssh-add -D and
#     AddKeysToAgent change no key; it may not unload the proxy's job or
#     signal it;
#   - with 70 connections that send nothing held, the
#     developer's ssh-add -l waits and is answered; with another
#     process holding connections to guardd's answer socket, a session
#     signs in and its forwarding is recorded; with the keys' variable
#     set in the login to a stand-in listener's socket, nothing reaches it
#     the variable then put back;
#   - guardd stopped: the developer still signs in, forwarding and
#     ssh-add -l refused; guardd back, sessions sign in again;
#   - the keys' agent's own socket in ~/.ssh/agent, after guardd started
#     again: refused to a session's ssh, by its name and under a hard link
#     the developer made, while the developer's own ssh-add reaches it;
#     whether it answers, recorded;
#   - guard status, as root and from this SSH login, and with the login's
#     SSH_AUTH_SOCK naming another socket, and Remote Login's warning; guard
#     coverage's words; guard log's;
#   - uninstall: left none, Apple's job back and loaded, admin's list of
#     disabled jobs byte for byte as before, and again after a log out and in.
#
# Benign: stand-in keys made in the VM for this alone, a private sshd of
# admin's on 127.0.0.1 port 2222 whose host key is in the check's folder,
# not /etc/ssh; nothing downloaded; nothing deleted recursively, so the
# check's folder, /Users/Shared/sshagent-check, is left, its private keys
# removed by name. A log out and in is launchd's own logout, after which the
# image's automatic login logs admin in again, as scripts/vm/agent-probe.sh
# does it. Start the VM contained (scripts/vm/start-contained.sh), admin
# logged in at the screen. Run from the repository root.
# Usage: scripts/vm/sshagent-check.sh VM OUT
#   scripts/vm/sshagent-check.sh tahoe-base results/sshagent-macos26
#   scripts/vm/sshagent-check.sh golden-gate-base results/sshagent-macos27
set -eu

usage="usage: sshagent-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/sshagent-check
run="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "SSHAGENT_RUN=$run sh $guest/sshagent.sh clean" > "$out/clean.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

# Waits for the guest to answer over SSH again, admin at the screen with the
# Dock running; then a few seconds for the login to settle.
back() {
	i=0
	until g 'true' 2> /dev/null; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || { echo "STOP: the guest did not answer over SSH"; exit 1; }
		sleep 5
	done
	i=0
	until [ "$(g 'stat -f %Su /dev/console; pgrep -u admin -x Dock > /dev/null && echo dock' 2> /dev/null | tr '\n' ' ')" = "admin dock " ]; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || { echo "STOP: admin is not logged in at the screen again"; exit 1; }
		sleep 5
	done
	sleep 15
}
handle() { g 'launchctl print gui/501 2> /dev/null | awk "/^\thandle = / {print \$3}"' 2> /dev/null || true; }
# A log out and in: launchd's logout of the gui login, after which the
# image's automatic login logs admin in again, a new handle and Dock.
relogin() {
	h0="$(handle)"
	echo "   log out: launchctl reboot logout, in admin's gui login (handle $h0)"
	g 'sudo -n launchctl asuser 501 sudo -n -u admin launchctl reboot logout' || true
	sleep 10
	i=0
	while { [ "$(handle)" = "$h0" ] || [ -z "$(handle)" ]; } && [ "$i" -lt 24 ]; do
		sleep 5
		i=$((i + 1))
	done
	back
	echo "   logged in again: handle $(handle)"
	[ "$(handle)" != "$h0" ] || { echo "STOP: the login did not change"; exit 1; }
}

status=0
step() { g "SSHAGENT_RUN=$run sh $guest/sshagent.sh $1" || status=1; }
expect() { # FILE TEXT: FILE in OUT says TEXT
	if grep -q -F "$2" "$out/$1"; then
		echo "   $1 says \"$2\""
		g "echo '$1: says it' >> $base/results"
	else
		echo "   $1 does NOT say \"$2\""
		g "echo '$1: does NOT say what was expected' >> $base/results"
		status=1
	fi
}

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers; /usr/bin/ssh -V 2>&1; csrutil status" > "$out/versions.txt"

echo "3. The check's folder, the stand-in session, and Guard removed if an earlier run left it"
g "sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-before.txt" 2>&1 || true
step before

echo "4. Install Guard, its SSH agent on by default for admin"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
grep -E "SSH agent|7c\.|NOTE" "$out/install.txt" | sed 's/^/   /' || true
expect install.txt "log out and in once"
expect install.txt "turned off in uid 501's login domain"
step installed

echo "5. A log out and in"
relogin
step new-login

echo "6. The developer's own use"
step developer
echo "7. A session's use"
step session
echo "7b. The developer waits behind idle connections, guardd's answer socket held by another process, the keys' variable pointed elsewhere"
step held
echo "8. guardd stopped and started again"
step guardd-down
echo "9. The keys' agent's own socket"
step keys-own
echo "10. guard status, coverage and log"
step status
g "zsh -l -c 'guard log -n 300'" > "$out/log.txt" 2>&1 || status=1
expect log.txt "Stopped “ssh” trying to forward your SSH agent to another host (SSH agent, rule R-007)."
expect log.txt "Stopped “ssh” trying to use your SSH agent a second time from one ssh process (SSH agent, rule R-007)."
expect log.txt "Stopped “ssh” from using"
g "cat /Users/admin/Library/Logs/guard-ssh-agent.log" > "$out/proxy.log" 2>&1 || true
g "sudo cat '/Library/Logs/Guard/guardd.err'" > "$out/guardd.err" 2>&1 || true
grep -q "refused to forward the SSH agent from pid" "$out/proxy.log" && g "echo 'proxy-log: ok says a session forwarding was refused' >> $base/results" \
	|| { g "echo 'proxy-log: FAILED says no session forwarding was refused' >> $base/results"; status=1; }

echo "11. Uninstall"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
expect uninstall.txt "left: none"
expect uninstall.txt "list of disabled jobs put back as found"
expect uninstall.txt "Apple's own agent loaded into uid 501's login again"
step after
echo "12. A log out and in after uninstall"
relogin
g "SSHAGENT_RUN=$run SSHAGENT_LABEL=after-relogin sh $guest/sshagent.sh after" || status=1

echo "13. Clean, and the results"
g "SSHAGENT_RUN=$run sh $guest/sshagent.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "cat $base/results" > "$out/results.txt"
# The run's own files, but no key: the private keys are gone at clean, and
# every file fetched is searched for one first.
private="$(g "grep -r -l -e 'PRIVATE KEY' $base/run-$run | wc -l" | tr -d ' ')"
if [ "$private" -eq 0 ]; then
	mkdir -p "$out/run"
	g "tar -C $base/run-$run -cf - --exclude repo.git --exclude clone ." | tar -xf - -C "$out/run"
else
	echo "   NOTE: $private file(s) in the run's folder hold a private key, so none is fetched"
	status=1
fi
cat "$out/results.txt"
bad="$(grep -c -E 'NOT|FAILED' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Guard's SSH agent in $vm: every check passed."
else
	echo "Guard's SSH agent in $vm: not every check passed."
	status=1
fi
exit "$status"
