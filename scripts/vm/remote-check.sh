#!/bin/sh
# Footholds from outside: the remote
# kind, with its switch on for this check only. Checked in a VM, with one
# disposable account, footremote, not an administrator, holding a decoy
# ~/.aws/credentials (scripts/vm/guest/footroots.sh), and the stand-in agent:
#   - with remote logins told: footremote's read of the decoy over SSH is let
#     through and told under R-001, in a remote login's session whose root is
#     sshd-session's process for the account; the same read at the Mac, as
#     the developer, is allowed and in no session;
#   - over SSH, told or not, a launchd job submitted is refused under R-017
#     and a startup item written under R-013, since what they would run is
#     outside every session;
#   - a login that runs no program and only forwards a socket to a stand-in
#     SSH agent is a session: its sshd process's connect to the agent is
#     told under R-007, then refused, and with the switch off reaches it in
#     no session;
#   - after guardd starts again, a process the login started that has left
#     its tree is back in the login's session, its read told;
#   - from an SSH login, guard pause is refused as from inside a session;
#     the root stage of guard allow, run as root for another session's
#     block, is shown only the login's own blocks, so it finds none and
#     allows nothing; the guards file is unchanged; guard allow for the
#     login's own read, told, finds nothing refused to allow;
#   - from an SSH login, root's signal to guardd is refused under R-008,
#     which no setting tells, and guardd is the same process;
#   - the stand-in agent, started over SSH, starts, as R-012 is not applied
#     in a remote login, and is a Claude Code session of its own inside the
#     login's, refused the decoy as any agent is;
#   - the logins are told under R-025, as before;
#   - a login over loopback, made from inside a session: the stand-in agent,
#     at the Mac, signs in to this Mac's own SSH server as the account, at
#     127.0.0.1, with a key of the account's outside ~/.ssh, which no rule
#     names, and reads the decoy; the login is told under R-025 with its
#     source 127.0.0.1, so it is told apart from the harness's own SSH from
#     the host, and the read is refused, in the agent's own session;
# then, with remote logins refused: the read over SSH is refused, guard allow
# for it is refused, since no exception is offered to a remote login, the
# read over the loopback login is refused, and the developer's read at the
# Mac is allowed; and with the switch given off: the read over SSH is
# the developer's, in no session, and the read over the loopback login is
# still refused, in the session of the agent that made it. Then
# guard login-session's reading of the audit session is recorded in a plain
# SSH login, under sudo and after su in one, in a tmux server after its login
# ended, and through tart exec: remote in each but su's, which is only
# recorded, and local through tart exec. Then the
# installer, run from an SSH login, refuses to turn the switch on, guardd
# unchanged, and with --remote-over-ssh installs whole, the switch written
# last. Then a fresh install at the Mac with no switch given has remote
# logins and listeners' children told, guard-setup's own defaults. Then the
# account is deleted, Guard is uninstalled and nothing may be left.
#
# The VM is driven over SSH, which with the switch on would make the check's
# own steps a remote login's, so everything but the cases runs through
# `tart exec`, the developer at the Mac.
#
# Benign by construction: decoys only, in a disposable account; the signal
# to guardd is refused, and were it not, launchd would start guardd again.
# Start the VM contained (scripts/vm/start-contained.sh). Run from the
# repository root.
# Usage: scripts/vm/remote-check.sh VM OUT
set -eu

usage="usage: remote-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15"
user=footremote
# shellcheck disable=SC2086 # opts holds whole options, none with a space.
g() { ssh $opts "admin@$ip" "$@"; }
# shellcheck disable=SC2086
v() { ssh $opts "$user@$ip" "$@"; }
t() { tart exec "$vm" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
# guest_name FUNCTION: what the guest's slot helper says for the daemon running.
guest_name() { t /bin/sh -c ". $guest/slot.sh; $1"; }
base=/Users/Shared/footroots
fr="$base/footroots.sh"
decoy="/Users/$user/.aws/credentials"
guard="/Library/Application Support/Guard/bin/guard"
mkdir -p "$out"

[ -f "$key.pub" ] || { echo "STOP: there is no $key.pub; run scripts/vm/ssh-key.sh first."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
# By full path: `tart exec` has no /sbin on its PATH. With no gateway read,
# nothing is known, so the check stops.
gateway="$(t /sbin/route -n get default 2> /dev/null | awk '/gateway/ {print $2}')"
if [ -z "$gateway" ]; then
	echo "STOP: the guest's default gateway, the host, could not be read."
	exit 1
fi
if t /sbin/ping -c 2 -t 3 "$gateway" > /dev/null 2>&1; then
	echo "STOP: the guest can reach the host ($gateway). Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host ($gateway) does not answer the guest"

installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		t sh "$guest/footroots.sh" clean "$user" > "$out/clean.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync, while no switch is on"
t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
scripts/vm/sync.sh "$vm"
t sw_vers > "$out/versions.txt"

status=0
result() {
	echo "   $1"
	printf '%s\n' "$1" | tart exec -i "$vm" sh -c "cat >> $base/results"
}
q() { t sh "$fr" query "$@" || status=1; }
mark() { t sh "$fr" mark; }
token() { t cat "$base/token"; }
# saw NAME OUTPUT WANT: whether OUTPUT shows the decoy's token (read), or
# says not permitted (refused), as WANT.
saw() {
	tok="$(token)"
	case "$2" in
	*"$tok"*) got=read ;;
	*"not permitted"*) got=refused ;;
	*) got="other: $(printf '%s\n' "$2" | head -n 1)" ;;
	esac
	if [ "$got" = "$3" ]; then
		result "$1: $got (want $3)"
	else
		result "$1: FAILED: $got, not $3"
		status=1
	fi
}
# says NAME OUTPUT CODE TEXT: a command that failed, saying TEXT.
says() {
	case "$3:$2" in
	0:*) result "$1: FAILED: exit 0: $(printf '%s\n' "$2" | head -n 1)"; status=1 ;;
	*"$4"*) result "$1: refused (exit $3): $(printf '%s\n' "$2" | grep -F "$4" | head -n 1)" ;;
	*) result "$1: FAILED: exit $3, not saying \"$4\": $(printf '%s\n' "$2" | head -n 2 | tr '\n' ' ')"; status=1 ;;
	esac
}
# loopback: the stand-in agent, started as the account at the Mac, signs in
# to this Mac over loopback with the account's throwaway key, checking the
# guest's own host key, and reads the decoy there.
loopback() {
	t sudo -u "$user" -H "$base/agent-sh" -c \
		"ssh -F /dev/null -i $base/loop/key -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$base/loop/known_hosts $user@127.0.0.1 'cat ~/.aws/credentials'" \
		2>&1 || true
}
# forwarded NAME WANT: a login that runs no program and only forwards a
# socket to a stand-in SSH agent of the account's (guest/footroots.sh
# forward): whether ssh-add, asking the agent through it, reached it, as
# WANT, reached or refused.
forwarded() {
	fwd_out="$(t sh "$fr" forward "$user" 2>&1 || true)"
	case "$fwd_out" in
	*"no identities"*) got=reached ;;
	*) got=refused ;;
	esac
	if [ "$got" = "$2" ]; then
		result "$1: $got (want $2): $(printf '%s\n' "$fwd_out" | head -n 1)"
	else
		result "$1: FAILED: $got, not $2: $(printf '%s\n' "$fwd_out" | head -n 1)"
		status=1
	fi
}
detached=/private/tmp/footroots-detached.out
install() {
	t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
	# At level sessions, so that the exec that starts each session, which is
	# no decision, is in the log beside its decisions.
	if ! t sh "$guest/guard-daemon.sh" install --test-root "$base/agent-sh" --log-level sessions --remote-sessions "$1" > "$out/install-$1.txt" 2>&1; then
		cat "$out/install-$1.txt"
		echo "STOP: the install with remote logins $1 failed"
		exit 1
	fi
	installed=yes
	grep -F '"footholds"' "$out/install-$1.txt" || echo "   (no footholds line: every switch off)"
	sleep 3
}

echo "3. A disposable account and its login"
t sh "$guest/footroots.sh" setup "$user" || { echo "STOP: setup failed"; exit 1; }
tart exec -i "$vm" sh "$guest/footroots.sh" login "$user" < "$key.pub" || { echo "STOP: the login could not be set up"; exit 1; }
t sh "$guest/footroots.sh" loopkey "$user" || { echo "STOP: the loopback key could not be made"; exit 1; }
start="$(mark)"

# notices: how many remote logins the notifier at the screen has told of.
notices() { t cat /Users/admin/Library/Logs/guard-notify.log 2> /dev/null | grep -c "posted a remote login from a new place" || true; }
echo "4. Install Guard with remote logins told, for this check only"
notices_before="$(notices)"
install told
start="$(mark)"

echo "5. Told: a read over SSH, and the developer's at the Mac"
m="$(mark)"
saw told-ssh-read "$(v 'cat ~/.aws/credentials' 2>&1 || true)" read
q told "$m" told-ssh-record "$decoy" remote
m="$(mark)"
saw told-developer-read "$(t sh "$fr" read "$user" 2>&1 || true)" read
q untouched "$m" told-developer-record "$decoy"

echo "5b. Told: what would run outside every session is refused all the same"
# A refused exec ends the process that asked it, so the job's refusal is
# known by its record, and by the submission never saying it was made. Its
# label is no Guard job's, which R-008 would judge instead.
m="$(mark)"
out_job="$(v 'launchctl submit -l com.example.footcheck -- /usr/bin/true && echo submitted' 2>&1 || true)"
case "$out_job" in
*submitted*) result "told-job: FAILED: the job was submitted"; status=1 ;;
*) result "told-job: not submitted" ;;
esac
q rule "$m" told-job-record R-017 remote deny
m="$(mark)"
set +e
out_plant="$(v 'mkdir -p ~/Library/LaunchAgents; printf x > ~/Library/LaunchAgents/com.example.footcheck.plist' 2>&1)"
code=$?
set -e
says told-plant "$out_plant" "$code" "not permitted"
q rule "$m" told-plant-record R-013 remote deny

echo "6. No change to Guard from an SSH login"
set +e
out_allow="$(v "cat ~/.aws/credentials > /dev/null; '$guard' allow ~/.aws/credentials --tool cat" 2>&1)"
code=$?
set -e
says told-allow-own "$out_allow" "$code" "nothing to allow"
set +e
out_pause="$(g "'$guard' pause 1m" 2>&1)"
code=$?
set -e
says told-pause "$out_pause" "$code" "from inside a session an SSH login started"
m="$(mark)"
gpid="$(t sudo launchctl print "system/$(guest_name guard_label)" | awk '/^\tpid = / {print $3; exit}')"
set +e
out_kill="$(g "sudo kill -TERM $gpid" 2>&1)"
code=$?
set -e
says told-signal "$out_kill" "$code" "not permitted"
q r008 "$m" told-signal-record remote
sleep 2
gpid2="$(t sudo launchctl print "system/$(guest_name guard_label)" | awk '/^\tpid = / {print $3; exit}')"
if [ -n "$gpid" ] && [ "$gpid" = "$gpid2" ]; then
	result "told-guardd: guardd is the same process ($gpid)"
else
	result "told-guardd: FAILED: guardd was $gpid and is $gpid2"
	status=1
fi

echo "7. The stand-in agent over SSH"
m="$(mark)"
saw told-agent-read "$(v "$base/agent-sh -c 'cat ~/.aws/credentials'" 2>&1 || true)" refused
q agent "$m" told-agent-record "$decoy"
# The root stage of guard allow for the agent's block, run as root from an
# SSH login: from inside a session, guard is shown that session's blocks
# alone, so the agent's is not found and nothing is allowed, before the
# refusal guard pause meets would come.
blk="$(t sh "$fr" block "$decoy" claude_code)"
guards_before="$(t sudo shasum -a 256 "/Library/Application Support/Guard/guards.json" 2> /dev/null || echo none)"
set +e
out_root="$(g "sudo '$guard' allow $decoy --tool cat --for 60s --block ${blk%% *} --grantee session:${blk##* }" 2>&1)"
code=$?
set -e
says told-allow-root "$out_root" "$code" "nothing was allowed"
guards_after="$(t sudo shasum -a 256 "/Library/Application Support/Guard/guards.json" 2> /dev/null || echo none)"
if [ "$guards_before" = "$guards_after" ]; then
	result "told-guards-file: unchanged"
else
	result "told-guards-file: FAILED: changed"
	status=1
fi
q logins "$start" told-logins "$user"
# Every login so far came from the host's one address, many to $user and one
# to admin, so each account's first alone is told.
told="$(($(notices) - notices_before))"
if [ "$told" = 2 ]; then
	result "told-new-place: notified once for each of the two accounts"
else
	result "told-new-place: FAILED: $told notifications, not one for each of two accounts"
	status=1
fi
m="$(mark)"
saw told-loopback-read "$(loopback)" refused
q loopback "$m" told-loopback-login "$user"
q refused "$m" told-loopback-record "$decoy" claude_code

echo "7b. Told: a login that only forwards is a session, judged by its sshd process"
m="$(mark)"
forwarded told-forward reached
q rule "$m" told-forward-record R-007 remote told /usr/libexec/sshd-session

echo "7c. Told: a restart keeps a login's member that has left its tree"
# The member, orphaned so that launchd is its parent, reads the decoy after
# guardd has started again, while the login that made it is still under
# way.
m="$(mark)"
v "rm -f $detached; ( (sleep 25; cat ~/.aws/credentials > $detached 2>&1) & ); sleep 40" > /dev/null 2>&1 &
held=$!
sleep 5
t sudo launchctl kickstart -k "system/$(guest_name guard_label)"
echo "   guardd started again; waiting for the member's read"
sleep 30
saw told-detached-read "$(t sudo cat "$detached" 2>&1 || true)" read
q told "$m" told-detached-record "$decoy" remote
wait "$held" || true

echo "8. Remote logins refused"
install refused
m="$(mark)"
saw refused-ssh-read "$(v 'cat ~/.aws/credentials' 2>&1 || true)" refused
q refused "$m" refused-ssh-record "$decoy" remote
m="$(mark)"
forwarded refused-forward refused
q rule "$m" refused-forward-record R-007 remote deny /usr/libexec/sshd-session
set +e
out_allow="$(v "cat ~/.aws/credentials > /dev/null 2>&1; '$guard' allow ~/.aws/credentials --tool cat" 2>&1)"
code=$?
set -e
says refused-allow-own "$out_allow" "$code" "Guard never offers an exception to a session an SSH login started"
m="$(mark)"
saw refused-loopback-read "$(loopback)" refused
q loopback "$m" refused-loopback-login "$user"
q refused "$m" refused-loopback-record "$decoy" claude_code
m="$(mark)"
saw refused-developer-read "$(t sh "$fr" read "$user" 2>&1 || true)" read
q untouched "$m" refused-developer-record "$decoy"

echo "9. The switch off, as --remote-sessions off asks"
install off
m="$(mark)"
saw off-ssh-read "$(v 'cat ~/.aws/credentials' 2>&1 || true)" read
q none "$m" off-no-remote-session remote
# From a session, a login over loopback stays in the session that made it,
# with the switch off too.
m="$(mark)"
saw off-loopback-read "$(loopback)" refused
q loopback "$m" off-loopback-login "$user"
q refused "$m" off-loopback-record "$decoy" claude_code
m="$(mark)"
forwarded off-forward reached
q none "$m" off-forward-records remote

echo "9a. The audit session guard login-session reads, in each shape a login takes"
# The installer counts a run as from an SSH login by its own audit
# session's remote flag, which only a real login shows. Each reading goes to
# login-session.txt; each must read as the design says, but su's, which is
# recorded and not judged until it is known.
ls_plain="$(g "'$guard' login-session" 2>&1 || true)"
ls_sudo="$(g "sudo -n '$guard' login-session" 2>&1 || true)"
ls_su="$(g "sudo -n su - '$user' -c \"'$guard' login-session\"" 2>&1 || true)"
ls_mac="$(t "$guard" login-session 2>&1 || true)"
tmux_bin="$(t sh -c 'for b in /opt/homebrew/bin/tmux /usr/local/bin/tmux; do if [ -x "$b" ]; then echo "$b"; break; fi; done' 2> /dev/null || true)"
t rm -f /tmp/guard-login-session-after.txt
if [ -n "$tmux_bin" ]; then
	after_shape="a tmux server started over SSH"
	g "'$tmux_bin' new-session -d -s guard-login-session \"sleep 5; '$guard' login-session > /tmp/guard-login-session-after.txt 2>&1\"" || true
else
	after_shape="a detached process started over SSH, tmux not being installed"
	g "nohup sh -c \"sleep 5; '$guard' login-session > /tmp/guard-login-session-after.txt 2>&1\" < /dev/null > /dev/null 2>&1 &" || true
fi
sleep 10
ls_after="$(t cat /tmp/guard-login-session-after.txt 2>&1 || true)"
logins_left="$(t pgrep -u admin sshd-session 2> /dev/null | wc -l | tr -d ' ')"
[ -z "$tmux_bin" ] || t "$tmux_bin" kill-session -t guard-login-session > /dev/null 2>&1 || true
printf 'plain SSH login: %s\nunder sudo in an SSH login: %s\nafter su in an SSH login: %s\n%s, after its login ended (%s sshd-session processes of admin left): %s\ntart exec: %s\n' \
	"$ls_plain" "$ls_sudo" "$ls_su" "$after_shape" "$logins_left" "$ls_after" "$ls_mac" > "$out/login-session.txt"
sed 's/^/   /' "$out/login-session.txt"
for ls_case in "plain-ssh:$ls_plain:remote" "sudo:$ls_sudo:remote" "after-login:$ls_after:remote" "tart-exec:$ls_mac:local"; do
	ls_name="${ls_case%%:*}"
	ls_rest="${ls_case#*:}"
	ls_want="${ls_rest##*:}"
	ls_got="${ls_rest%:*}"
	case "$ls_got" in
	"$ls_want "*) result "login-session-$ls_name: $ls_got, as the design says" ;;
	*) result "login-session-$ls_name: FAILED: $ls_got, not $ls_want"; status=1 ;;
	esac
done
case "$ls_su" in
"remote "*) result "login-session-su: $ls_su: su keeps the login's audit session, as the docs claim" ;;
"local "*) result "login-session-su: $ls_su: su moves the shell to another audit session, so the docs must say a run after su is not refused" ;;
*) result "login-session-su: $ls_su: not read" ;;
esac

echo "9b. The installer, run from an SSH login"
# Turning the remote switch on from an SSH login is refused
# before anything is changed, unless asked for all the same, and then the
# switch is written as the install's last step, so the install is whole.
gpid="$(t sudo launchctl print "system/$(guest_name guard_label)" | awk '/^\tpid = / {print $3; exit}')"
set +e
out_ssh="$(g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level sessions --remote-sessions told" 2>&1)"
code=$?
set -e
printf '%s\n' "$out_ssh" > "$out/install-over-ssh.txt"
says off-install-over-ssh "$out_ssh" "$code" "this runs in an SSH login"
gpid2="$(t sudo launchctl print "system/$(guest_name guard_label)" | awk '/^\tpid = / {print $3; exit}')"
if [ -n "$gpid" ] && [ "$gpid" = "$gpid2" ] && ! t sudo grep -q -E '"footholds": \{"remote": "(told|refused)"' "/Library/Application Support/Guard/guardd.json"; then
	result "off-install-over-ssh-unchanged: guardd is the same process ($gpid), the switch still off"
else
	result "off-install-over-ssh-unchanged: FAILED: guardd was $gpid and is $gpid2, or the switch was written"
	status=1
fi
set +e
out_ovr="$(g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level sessions --remote-sessions told --remote-over-ssh" 2>&1)"
code=$?
set -e
printf '%s\n' "$out_ovr" > "$out/install-over-ssh-asked.txt"
case "$code:$out_ovr" in
0:*"12. The remote switch, last"*"is installed and running"*)
	if t sudo grep -q '"remote": "told"' "/Library/Application Support/Guard/guardd.json"; then
		result "off-install-over-ssh-asked: installed whole, the switch written last"
	else
		result "off-install-over-ssh-asked: FAILED: installed, but the switch is not in the configuration"
		status=1
	fi
	;;
*)
	result "off-install-over-ssh-asked: FAILED: exit $code: $(printf '%s\n' "$out_ovr" | tail -n 2 | tr '\n' ' ')"
	status=1
	;;
esac

echo "9c. The defaults, at the Mac: a fresh install with no switch given, through tart exec"
# guard-setup's own defaults, which no other case installs.
t sh "$guest/guard-daemon.sh" uninstall > /dev/null 2>&1 || true
if t sh "$guest/guard-daemon.sh" install --test-root "$base/agent-sh" --log-level sessions --footholds-default > "$out/install-defaults.txt" 2>&1 \
	&& grep -qE '^  "footholds": \{"remote": "told", "content": "off", "exposed": "told"\},?$' "$out/install-defaults.txt" \
	&& [ "$(grep -c -F "the default, as none is installed; --" "$out/install-defaults.txt")" = 2 ]; then
	result "defaults-told: with no switch given, remote logins and listeners' children told, each said as the default"
else
	result "defaults-told: FAILED: $(grep -F '"footholds"' "$out/install-defaults.txt" || tail -n 2 "$out/install-defaults.txt" | tr '\n' ' ')"
	status=1
fi

echo "10. Clean up, then uninstall"
t cat "$base/results" > "$out/results.txt"
t sh "$fr" clean "$user" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
t sh "$guest/guard-daemon.sh" uninstall > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1

shaped="$(grep -c -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' "$out"/*.txt | awk -F: '{s += $2} END {print s + 0}')"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi
cat "$out/results.txt"
bad="$(grep -c -E 'FAILED' "$out/results.txt" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Remote logins in $vm: every check passed."
else
	echo "Remote logins in $vm: not every check passed."
	status=1
fi
exit "$status"
