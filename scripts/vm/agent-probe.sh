#!/bin/sh
# Settles in a macOS VM the facts the design for refusing a session's SSH
# agent forwarding marks unverified, from
# what the guest shows. Guard is not exercised and its product code is not
# changed; whatever Guard the VM has installed is left as it is.
#
#   survey     versions, Apple's com.openssh.ssh-agent job, its manual;
#   wire       with a logging proxy (guest/agent-log-proxy.py) in
#              front of a stand-in agent, what Apple's /usr/bin/ssh asks for
#              on a sign-in, with -A and -o ForwardAgent=yes, and how many
#              agent connections a sign-in, git push, ls-remote and clone,
#              scp, ssh -J, a multiplexed connection and -R to the agent's
#              socket make, against a private sshd on 127.0.0.1 port 2222
#              whose host key is in the probe's folder, not /etc/ssh;
#   peertoken  what LOCAL_PEERTOKEN names after a connect, a fork, an
#              exec and an end (guest/peertoken-probe.c, built in the VM);
#   keys       Apple's job started by launchd, and Apple's
#              ssh-agent -l under another label and another variable;
#   jobs       a second LaunchAgent in /Library/LaunchAgents whose
#              socket also carries SSH_AUTH_SOCK, beside Apple's job; which
#              value a new login's processes get (launchctl getenv in the
#              login, a job launchd starts, a new Terminal window, this SSH
#              login, a launchctl asuser process), with both, with a third
#              in ~/Library/LaunchAgents for one login, with Apple's job
#              disabled in gui/501, across a log out and in and a reboot; then
#              Apple's job enabled again and bootstrapped into the running
#              login, the second job removed and the disabled list put back
#              as it was, checked after a last reboot;
#   clean      stops the probe's processes and unloads its jobs.
#
# Benign: stand-in keys made in the VM for this alone, never a real one;
# nothing downloaded. Each run works in a folder of its own under
# /Users/Shared/agent-probe in the guest, and nothing is deleted recursively,
# so that folder is left for removal by hand. A log out and in is launchd's own
# logout (`launchctl reboot logout`), after which the image's automatic login
# logs admin in again, no password typed; a reboot is `shutdown -r now`, as
# service-check.sh does. Start the VM contained
# (scripts/vm/start-contained.sh), admin logged in at the screen. Run from
# the repository root.
#
# Usage: scripts/vm/agent-probe.sh VM OUT [STEP...]
#   STEP is any of survey wire peertoken keys jobs clean; all, in that order,
#   by default.
set -eu

usage="usage: agent-probe.sh VM OUT [STEP...]"
vm="${1:?$usage}"
out="${2:?$usage}"
shift 2
steps="${*:-survey wire peertoken keys jobs clean}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15"
# shellcheck disable=SC2086 # opts holds whole options, none with a space.
g() { ssh $opts "admin@$ip" "$@"; }
G=/Users/Shared/agent-probe
run="$(date -u +%Y%m%dT%H%M%SZ)"
gout="$G/run-$run/out"
p() { g "PROBE_RUN=$run sh $G/src/agent-probe.sh $*"; }
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }

echo "0. Containment check: the guest must not reach the host"
gateway="$(tart exec "$vm" /sbin/route -n get default 2> /dev/null | awk '/gateway/ {print $2}')"
if [ -z "$gateway" ]; then
	echo "STOP: the guest's default gateway, the host, could not be read."
	exit 1
fi
if tart exec "$vm" /sbin/ping -c 2 -t 3 "$gateway" > /dev/null 2>&1; then
	echo "STOP: the guest can reach the host ($gateway). Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host ($gateway) does not answer the guest"
console="$(g 'stat -f %Su /dev/console')"
[ "$console" = admin ] || { echo "STOP: the console is $console's, not admin's"; exit 1; }

echo "   copying the probe's guest files to $G/src"
g "mkdir -p $G/src $gout; chmod 755 $G; chmod 700 $G/run-$run"
tar -C scripts/vm/guest -cf - agent-probe.sh agent-log-proxy.py peertoken-probe.c | g "tar -xf - -C $G/src"

# Waits for the guest to answer over SSH again, admin at the screen with the
# Dock running, and its gui domain up; then a few seconds for login to settle.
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

# The gui login's handle, which a new login changes.
handle() { g 'launchctl print gui/501 2> /dev/null | awk "/^\thandle = / {print \$3}"' 2> /dev/null || true; }

# A log out and in: launchd's logout of the gui login, as from the Apple
# menu but without the apps' dialogs, after which the image's automatic
# login logs admin in again. A new login is one whose gui/501 handle and
# Dock are new.
relogin() {
	h0="$(handle)"
	d0="$(g 'pgrep -u admin -x Dock' || true)"
	echo "   log out: launchctl reboot logout, in admin's gui login (handle $h0, Dock $d0)"
	g 'sudo -n launchctl asuser 501 sudo -n -u admin launchctl reboot logout' || true
	sleep 10
	i=0
	while { [ "$(handle)" = "$h0" ] || [ -z "$(handle)" ]; } && [ "$i" -lt 24 ]; do
		sleep 5
		i=$((i + 1))
	done
	back
	echo "   logged in again: handle $(handle), Dock $(g 'pgrep -u admin -x Dock' || true)"
	[ "$(handle)" != "$h0" ] || { echo "STOP: the login did not change"; exit 1; }
}

reboot_guest() {
	b0="$(g 'sysctl -n kern.boottime' | sed 's/,.*//')"
	echo "   reboot: shutdown -r now ($b0)"
	g 'sudo -n shutdown -r now' > /dev/null 2>&1 || true
	sleep 30
	back
	b1="$(g 'sysctl -n kern.boottime' | sed 's/,.*//')"
	echo "   booted again: $b1, handle $(handle)"
	[ "$b1" != "$b0" ] || { echo "STOP: the guest did not reboot"; exit 1; }
}

for step in $steps; do
	case "$step" in
	survey)
		echo "1. Survey"
		p survey "$gout/survey"
		;;
	wire)
		echo "2. Apple's ssh and the agent"
		p wire "$gout/wire"
		;;
	peertoken)
		echo "3. LOCAL_PEERTOKEN"
		p peertoken "$gout/peertoken"
		;;
	keys)
		echo "4. Apple's ssh-agent -l under another label"
		p keys "$gout/keys"
		;;
	jobs)
		echo "5. Two jobs and SSH_AUTH_SOCK"
		j="$gout/jobs"
		p jobs-baseline "$j"
		p observe "$j" 0-baseline
		p jobs-install "$j"
		p observe "$j" 1-installed-not-loaded
		p jobs-load-now "$j"
		p observe "$j" 2-loaded-into-running-login
		relogin
		p observe "$j" 3-both-jobs-new-login
		relogin
		p observe "$j" 4-both-jobs-new-login-again
		p jobs-user-install "$j"
		relogin
		p observe "$j" 4u-three-jobs-new-login
		p jobs-user-remove "$j"
		p jobs-disable "$j"
		p observe "$j" 5-disabled-same-login
		relogin
		p observe "$j" 6-disabled-new-login
		reboot_guest
		p observe "$j" 7-disabled-after-reboot
		p jobs-enable "$j"
		p jobs-remove "$j"
		p observe "$j" 8-enabled-removed-same-login
		p jobs-reload-apple "$j"
		p observe "$j" 8b-apple-bootstrapped-same-login
		p jobs-restore "$j"
		reboot_guest
		p jobs-baseline "$j/after"
		p observe "$j" 9-put-back-after-reboot
		;;
	clean)
		echo "6. Clean"
		p clean "$gout/clean"
		;;
	*)
		echo "unknown step $step"
		exit 2
		;;
	esac
done

echo "7. Search the results for either real VM key, and for any private key, before fetching them"
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact="$(g "for f in agent-key openai-key; do test -s ~/.config/guard/\$f && grep -r -c -F -f ~/.config/guard/\$f $gout; done; true" | awk -F: '{s += $NF} END {print s + 0}')"
private="$(g "grep -r -l -e 'PRIVATE KEY' $gout | wc -l" | tr -d ' ')"
echo "   lines holding a VM key: $exact; files holding a private key: $private"
if [ "$exact" -ne 0 ] || [ "$private" -ne 0 ]; then
	echo "STOP: a key is in the results; they stay in the guest, under $gout."
	exit 1
fi
g "tar -C $gout -cf - ." | tar -xf - -C "$out"
shaped="$(grep -r -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out" | wc -l | tr -d ' ')"
echo "   files with anything key-shaped: $shaped"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi
echo "   left in the guest, for removal by hand: $G, this run's folder run-$run"
echo "done: results in $out"
