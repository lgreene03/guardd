#!/bin/sh
# Checks Guard's SSH agent in packaging/linux/guard-setup.sh, in the Ubuntu
# VM linux-spike, as root, never on a physical machine (on by default
# wherever an account can be named). It makes a disposable account, gsetup,
# for the developer, and removes it with everything else at the end:
#
#   unnamed     install with no SUDO_UID, as under an unattended apt, and
#               with SUDO_UID root's: everything else installed, no agent,
#               the choice recorded as on with none named, and said, with how
#               to make one; status names the state
#   refusals    ssh-agent enable for root's account, for no account, and
#               with no --user, each refused
#   enable      ssh-agent enable --user gsetup: the account guard-ssh-UID,
#               its unit running, its socket the agent account's, guardd-linux
#               answering it, ssh recorded, a login shell of gsetup's naming
#               it in SSH_AUTH_SOCK, gsetup's own ssh-add answered through it;
#               status names it, and warns, where an SSH server listens here,
#               once a key gsetup loaded is in gsetup's authorized_keys, and
#               not before nor after; enable again changes nothing
#   protection  ssh's protection, made with the agent, with no agent first
#               not made: the group
#               guard-ssh-client, which no account holds, dpkg's override
#               making /usr/bin/ssh root's, set-group-ID to it, mode 2755,
#               its SHA-256 and dpkg's MD5 record unchanged, fs.suid_dumpable
#               0, guardd-linux given --agent-client-setgid and saying so,
#               status saying it holds; gsetup's own ssh, set-group-ID now,
#               signing in to this machine through the agent and forwarding
#               it; openssh-client installed again by apt keeping the
#               override; --no-ssh-protection making none, and putting back
#               what was made, and kept until --ssh-protection
#   disable     ssh-agent disable: every part and the account removed, ssh's
#               protection put back, ssh as found, the choice recorded as
#               off; an upgrade and an install from gsetup keep it off. The
#               group guard-ssh-client is kept throughout, and after
#               uninstall, with no member, so its number is never reused
#   again       an upgrade through sudo from gsetup, over the install with
#               none named, makes gsetup's agent; after disable, install
#               --ssh-agent with none named makes it again; install through
#               sudo from gsetup then changes nothing, and nor does an
#               install with none named
#   uninstall   left: none, the account and its runtime folder gone
#
# Each case prints "pass:" or "FAIL:"; the last line counts the failures.
# Usage, as root: sshagent-install-check.sh; SRC names the repository,
# default /home/admin/guard-src, with linux-client and guard built in
# release, since the setup script needs the guard command too.
set -u
SRC=${SRC:-/home/admin/guard-src}
P=/opt/guard-sshcheck-programs
SETUP=$P/guard-setup.sh
# This check measures Guard's SSH agent, not footholds or the network layer,
# whose programs folder here holds no guard-dns.
FOOTHOLDS_OFF="--remote-sessions off --exposed-sessions off --network off"
BIN_SETUP=/opt/guard/bin/guard-setup
CONF=/etc/guard-linux/setup.conf
ACCOUNT=gsetup
fails=0

pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
# judge STATUS DESCRIPTION
judge() { if [ "$1" = 0 ]; then pass "$2"; else fail "$2: $(printf '%s' "$out" | tail -n 5 | tr '\n' ' ')"; fi; }
# says TEXT...: the last output holds every TEXT.
says() {
	for s_t in "$@"; do
		printf '%s\n' "$out" | grep -q -F -- "$s_t" || return 1
	done
}
conf_agent() { sed -n 's/^ssh_agent=//p' "$CONF" 2> /dev/null; }
SSH=/usr/bin/ssh
SSH_GROUP=guard-ssh-client
ssh_mode() { stat -c '%U %G %a' "$SSH"; }
ssh_sha() { sha256sum < "$SSH" | cut -d' ' -f1; }
ssh_override() { dpkg-statoverride --list "$SSH"; }
# ssh as found: its owner, group and mode, no override, its
# SHA-256 the one taken before anything ran.
ssh_as_found() { [ "$(ssh_mode)" = "$found_mode" ] && [ -z "$(ssh_override)" ] && [ "$(ssh_sha)" = "$found_sha" ]; }
exec_start() { systemctl show -p ExecStart --value guardd-linux.service 2> /dev/null; }
agent_accounts() { getent passwd | cut -d: -f1 | grep -c '^guard-ssh-'; }

[ "$(id -u)" = 0 ] || { echo "sshagent-install-check: run as root"; exit 2; }
if pgrep -x guardd-linux > /dev/null || [ -e /opt/guard ] || [ -e /etc/guard-linux ] || [ -e /etc/systemd/system/guardd-linux.service ]; then
	echo "sshagent-install-check: a guardd-linux, /opt/guard, /etc/guard-linux or its unit is already here; remove it first"
	exit 2
fi
for f in guardd-linux guard guard-ssh-agent; do
	[ -x "$SRC/target/release/$f" ] || { echo "sshagent-install-check: build $f first"; exit 2; }
done
for t in useradd userdel runuser ssh-add ssh-agent ssh-keygen getent systemctl ss dpkg-statoverride; do
	command -v "$t" > /dev/null || { echo "sshagent-install-check: $t is not here"; exit 2; }
done
found_mode=$(ssh_mode)
found_sha=$(ssh_sha)
found_suid=$(cat /proc/sys/fs/suid_dumpable)
[ -z "$(ssh_override)" ] || { echo "sshagent-install-check: dpkg keeps an override of $SSH; remove it first"; exit 2; }
echo "ssh as found: $found_mode, SHA-256 $found_sha; fs.suid_dumpable $found_suid"

cleanup() {
	[ -x "$BIN_SETUP" ] && "$BIN_SETUP" uninstall > /dev/null 2>&1
	# runuser -l starts the account's systemd user manager, which outlives
	# its session by about ten seconds, and userdel refuses an account while
	# any of its processes runs.
	if id "$ACCOUNT" > /dev/null 2>&1; then
		loginctl terminate-user "$ACCOUNT" 2> /dev/null
		systemctl stop "user@$(id -u "$ACCOUNT").service" 2> /dev/null
		c_i=0
		while pgrep -u "$ACCOUNT" > /dev/null && [ $c_i -lt 150 ]; do
			sleep 0.1
			c_i=$((c_i + 1))
		done
		userdel -r "$ACCOUNT" 2> /dev/null || echo "sshagent-install-check: $ACCOUNT could not be removed; still running as it: $(pgrep -a -u "$ACCOUNT" | head -n 3 | tr '\n' ' ')"
	fi
	rm -rf "${P:?}"
}
trap cleanup EXIT

install -d -m 0755 -o root -g root "$P"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$SRC/target/release/guard" "$SRC/target/release/guard-ssh-agent" "$SRC/packaging/linux/guard-setup.sh" "$P/"
id "$ACCOUNT" > /dev/null 2>&1 || useradd -m -s /bin/sh "$ACCOUNT" || exit 2
guid=$(id -u "$ACCOUNT")
sock=/run/guard-ssh-$guid/agent.sock

echo "== install with no developer's account named"
out=$(env -u SUDO_UID -u SUDO_USER sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper 2>&1)
rc=$?
[ $rc = 0 ] && says "no SSH agent made: no developer's account can be named" "ssh-agent enable --user NAME" "installed"
judge $? "with no SUDO_UID, as under an unattended apt: installed, no agent, and said, with how to make one"
[ "$(conf_agent)" = unnamed ] && [ "$(agent_accounts)" = 0 ] && ! ls /etc/systemd/system/guard-ssh-agent-*.service > /dev/null 2>&1
judge $? "the choice recorded as on by default with none named; no agent account, no agent unit"
systemctl is-active --quiet guardd-linux.service && ! exec_start | grep -q -e '--agent-socket' && [ -x /opt/guard/bin/guard-ssh-agent ]
judge $? "guardd-linux runs, with no answer socket for an agent; guard-ssh-agent kept in the programs for later"
out=$(sh "$BIN_SETUP" status 2>&1)
says "SSH agent: on by default, but none made" "ssh-agent enable --user NAME"
judge $? "status names the state, and how to make one"
out=$(env SUDO_UID=0 sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper 2>&1)
rc=$?
[ $rc = 0 ] && says "no SSH agent made" && [ "$(conf_agent)" = unnamed ] && [ "$(agent_accounts)" = 0 ]
judge $? "with SUDO_UID root's, as through sudo from a root shell: installed, no agent"
ssh_as_found && ! exec_start | grep -q -e '--agent-client-setgid'
judge $? "with no agent, ssh's protection is not made: ssh as found, no override, and guardd-linux not told"
out=$(sh "$BIN_SETUP" status 2>&1)
says "ssh's protection: on, but made only once Guard's SSH agent is"
judge $? "status says ssh's protection waits for the agent"

echo "== an upgrade makes the default agent once an account is named"
out=$(env SUDO_UID="$guid" sh "$SETUP" upgrade --programs "$P" 2>&1)
[ $? = 0 ] && [ "$(conf_agent)" = "$guid" ] && systemctl is-active --quiet "guard-ssh-agent-$guid.service"
judge $? "an upgrade through sudo from $ACCOUNT makes $ACCOUNT's agent"
# The refusals below start with no agent made, and fail if this leaves one.
"$BIN_SETUP" uninstall > /dev/null 2>&1
env -u SUDO_UID -u SUDO_USER sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper > /dev/null 2>&1

echo "== ssh-agent enable refused"
out=$("$BIN_SETUP" ssh-agent enable --user root 2>&1)
[ $? = 1 ] && says "root's account"
judge $? "for root's account"
out=$("$BIN_SETUP" ssh-agent enable --user guard-no-such-account 2>&1)
[ $? = 1 ] && says "no account guard-no-such-account"
judge $? "for an account that is not there"
out=$("$BIN_SETUP" ssh-agent enable 2>&1)
[ $? = 2 ] && says "needs --user NAME"
judge $? "with no --user"
[ "$(agent_accounts)" = 0 ] && [ "$(conf_agent)" = unnamed ]
judge $? "nothing made by any refusal"

echo "== ssh-agent enable --user $ACCOUNT"
out=$("$BIN_SETUP" ssh-agent enable --user "$ACCOUNT" 2>&1)
rc=$?
enable_out=$out
[ $rc = 0 ] && says "made the account guard-ssh-$guid" "runs as guard-ssh-$guid in guard-ssh-agent-$guid.service"
judge $? "made, as the account guard-ssh-$guid"
[ "$(conf_agent)" = "$guid" ] && systemctl is-active --quiet "guard-ssh-agent-$guid.service" && [ -S "$sock" ] && [ "$(stat -c '%U %a' "$sock")" = "guard-ssh-$guid 666" ]
judge $? "recorded for uid $guid, its unit running, its socket the agent account's, mode 666"
exec_start | grep -q -e "--agent-proxy guard-ssh-$guid:$guid" && grep -q '^ssh:file:/usr/bin/ssh:sha256:' /etc/guard-linux/agent-clients
judge $? "guardd-linux answers the proxy for uid $guid, and ssh is recorded for the agent alone"
said=$(runuser -l "$ACCOUNT" -c 'printf "%s\n" "$SSH_AUTH_SOCK"' 2> /dev/null | tail -n 1)
[ "$said" = "$sock" ]
out=$said
judge $? "a login shell of $ACCOUNT's names the agent in SSH_AUTH_SOCK"
out=$(runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$sock" ssh-add -l 2>&1)
says "The agent has no identities."
judge $? "$ACCOUNT's own ssh-add is answered by the agent through the proxy"
out=$(sh "$BIN_SETUP" status 2>&1)
says "SSH agent: on for uid $guid" "guard-ssh-agent-$guid.service: active"
judge $? "status names the agent and its unit"

echo "== ssh's protection, made with the agent"
out=$enable_out
{ says "made the group $SSH_GROUP" || says "using the group $SSH_GROUP"; } && says "made $SSH root's, set-group-ID to $SSH_GROUP, mode 2755, by dpkg-statoverride" "its SHA-256 $found_sha"
judge $? "enable says it made the group and dpkg's override, and that no byte of ssh changed"
sg_line=$(getent group "$SSH_GROUP")
sg_gid=$(printf '%s\n' "$sg_line" | cut -d: -f3)
out="$(ssh_mode) / $(ssh_override) / $sg_line"
[ "$(ssh_mode)" = "root $SSH_GROUP 2755" ] && [ "$(ssh_override)" = "root $SSH_GROUP 2755 $SSH" ] && [ -n "$sg_line" ] && [ -z "$(printf '%s\n' "$sg_line" | cut -d: -f4)" ] && [ -z "$(getent passwd | awk -F: -v g="$sg_gid" '$4 == g')" ]
judge $? "$SSH root's, set-group-ID to $SSH_GROUP, mode 2755, by dpkg's override; the group, gid $sg_gid, with no member and no account's own: $out"
out=$(dpkg --verify openssh-client 2>&1; grep "^ssh:file:$SSH:" /etc/guard-linux/agent-clients)
[ "$(ssh_sha)" = "$found_sha" ] && grep -q -x -F "ssh:file:$SSH:sha256:$found_sha" /etc/guard-linux/agent-clients && [ -z "$(dpkg --verify openssh-client 2>&1)" ]
judge $? "ssh's content unchanged: its SHA-256 the one found and the one recorded for the agent, and dpkg --verify finds nothing changed: $out"
out=$(exec_start; cat /proc/sys/fs/suid_dumpable)
exec_start | grep -q -e '--agent-client-setgid' && [ "$(cat /proc/sys/fs/suid_dumpable)" = 0 ] && [ -f /etc/sysctl.d/zz-guard-linux-dumps.conf ] && [ -f /etc/systemd/system/apport.service.d/zz-guard-linux.conf ]
judge $? "guardd-linux given --agent-client-setgid; fs.suid_dumpable 0, its sysctl file and apport's drop-in, with the git helper off"
out=$(journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value guardd-linux.service)")
says "agent client ssh: $SSH is root's alone, set-group-ID to group $sg_gid, and its SHA-256 is the one recorded: a session's ssh uses the agent only while its process holds that group"
judge $? "guardd-linux says ssh is set-group-ID, recorded, and used from a session only while it holds the group"
out=$(sh "$BIN_SETUP" status 2>&1)
says "ssh's protection: on: $SSH is root $SSH_GROUP 2755, dpkg's override root $SSH_GROUP 2755 $SSH, as found $found_mode" "ssh's protection: holds now"
judge $? "status says ssh's protection is on, what was found, and that it holds"
echo "== a key in $ACCOUNT's agent that would sign in to this machine"
kf=/home/$ACCOUNT/sshd-check-key
ak=/home/$ACCOUNT/.ssh/authorized_keys
rm -f "$kf" "$kf.pub" "$ak"
runuser -u "$ACCOUNT" -- ssh-keygen -q -t ed25519 -N '' -C guard-sshd-check -f "$kf" > /dev/null 2>&1
out=$(runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$sock" ssh-add "$kf" 2>&1)
says "Identity added"
judge $? "$ACCOUNT loads a stand-in key into the agent"
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "/home/$ACCOUNT/.ssh"
out=$(sh "$BIN_SETUP" status 2>&1)
! says "held by Guard's SSH agent"
judge $? "status: no warning while the key is in no authorised keys"
install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$kf.pub" "$ak"
out=$(sh "$BIN_SETUP" status 2>&1)
if systemctl is-active --quiet ssh.socket || ss -Hltnp | grep -q '"sshd"'; then
	says "guard-sshd-check, held by Guard's SSH agent, is in $ak" "a session able to steer its own ssh could sign in here" "a shell outside the session" "removing that key from $ak, closes it"
	judge $? "an SSH server listening and the agent's key in $ACCOUNT's authorized_keys: status warns, and says how to close it"
	# A locked password keeps sshd from signing the account in at all; a
	# star is no password, but not locked.
	usermod -p '*' "$ACCOUNT"
	sso="-n -o BatchMode=yes -o IdentitiesOnly=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
	# shellcheck disable=SC2086
	out=$(runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$sock" "$SSH" $sso "$ACCOUNT@127.0.0.1" 'echo signed-in' 2>&1)
	says "signed-in"
	judge $? "$ACCOUNT's own ssh, set-group-ID to $SSH_GROUP, signs in to this machine through the agent, outside any session: $(printf '%s' "$out" | tr '\n' ' ')"
	# shellcheck disable=SC2086
	out=$(runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$sock" "$SSH" -A $sso "$ACCOUNT@127.0.0.1" 'ssh-add -l' 2>&1)
	says "guard-sshd-check"
	judge $? "$ACCOUNT's own ssh -A, set-group-ID, forwards the agent through the proxy, and the far side lists the key: $(printf '%s' "$out" | tr '\n' ' ')"
	rm -f "/home/$ACCOUNT/.ssh/known_hosts"
	runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$sock" "$SSH" -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR "$ACCOUNT@127.0.0.1" true > /dev/null 2>&1
	echo "NOTE: the known_hosts a set-group-ID ssh made is $(stat -c '%U %G %a' "/home/$ACCOUNT/.ssh/known_hosts" 2>&1), as the file system group an exec leaves it gives a new file"
else
	echo "NOTE: no SSH server listens here, so the warning cannot show; it is checked that none is given"
	! says "held by Guard's SSH agent"
	judge $? "no SSH server listening: no warning, the key authorised all the same"
fi
rm -f "$ak"
out=$(sh "$BIN_SETUP" status 2>&1)
! says "held by Guard's SSH agent"
judge $? "the key removed from authorized_keys: no warning"
runuser -u "$ACCOUNT" -- env SSH_AUTH_SOCK="$sock" ssh-add -D > /dev/null 2>&1
rm -f "$kf" "$kf.pub"
pid1=$(systemctl show -p MainPID --value "guard-ssh-agent-$guid.service")
out=$("$BIN_SETUP" ssh-agent enable --user "$ACCOUNT" 2>&1)
rc=$?
pid2=$(systemctl show -p MainPID --value "guard-ssh-agent-$guid.service")
[ $rc = 0 ] && [ "$pid1" = "$pid2" ] && says "unchanged account guard-ssh-$guid"
judge $? "enable again changes nothing: the same agent runs, keys loaded into it kept"

echo "== openssh-client installed again by apt, as an upgrade of it would be"
dl=$(mktemp -d)
chmod 0755 "$dl"
ver=$(dpkg-query -W -f='${Version}' openssh-client)
(cd "$dl" && apt-get download "openssh-client=$ver") > /dev/null 2>&1
deb=$(ls "$dl"/openssh-client_*.deb 2> /dev/null | head -n 1)
if [ -n "$deb" ]; then
	out=$(apt-get install -y --reinstall "$deb" 2>&1)
	rc=$?
	[ $rc = 0 ] && [ "$(ssh_mode)" = "root $SSH_GROUP 2755" ] && [ "$(ssh_override)" = "root $SSH_GROUP 2755 $SSH" ] && [ "$(ssh_sha)" = "$found_sha" ] && ! says "ssh's protection is on, but it does not hold now"
	judge $? "openssh-client $ver unpacked again by apt: dpkg applied its override again, ssh $(ssh_mode), its SHA-256 unchanged, and the apt hook warns of nothing"
else
	echo "NOTE: openssh-client $ver could not be downloaded, so its unpacking again was not tried"
fi
rm -rf "${dl:?}"

echo "== --no-ssh-protection"
out=$(env SUDO_UID="$guid" sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper --no-ssh-protection 2>&1)
rc=$?
[ $rc = 0 ] && says "ssh's protection is off, so what an earlier install changed for it is put back" "removed dpkg's override of $SSH" "put $SSH back to $found_mode, as found" "kept the group $SSH_GROUP" "removed /etc/guard-linux/restore-ssh-client"
judge $? "install --no-ssh-protection says it put back the override, ssh's mode, the group and its record"
out="$(ssh_mode) / $(ssh_override) / $(cat /proc/sys/fs/suid_dumpable)"
ssh_as_found && ! exec_start | grep -q -e '--agent-client-setgid' && [ "$(cat /proc/sys/fs/suid_dumpable)" = "$found_suid" ] && [ ! -e /etc/sysctl.d/zz-guard-linux-dumps.conf ] && systemctl is-active --quiet "guard-ssh-agent-$guid.service"
judge $? "ssh as found, no override, the group kept, guardd-linux not told, fs.suid_dumpable $found_suid again with no sysctl file, the agent kept: $out"
out=$(sh "$BIN_SETUP" status 2>&1)
says "ssh's protection: off (--no-ssh-protection)"
judge $? "status says ssh's protection is off"
out=$(env SUDO_UID="$guid" sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" 2>&1)
rc=$?
[ $rc = 0 ] && ssh_as_found && ! exec_start | grep -q -e '--agent-client-setgid' && says "Kept from before, and not the usual setting: " "--no-ssh-protection"
judge $? "an install that does not name it keeps ssh's protection off, and says so"
out=$(env SUDO_UID="$guid" sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper --ssh-protection 2>&1)
rc=$?
[ $rc = 0 ] && [ "$(ssh_mode)" = "root $SSH_GROUP 2755" ] && exec_start | grep -q -e '--agent-client-setgid' && [ "$(cat /proc/sys/fs/suid_dumpable)" = 0 ]
judge $? "install --ssh-protection makes ssh's protection again"

echo "== ssh-agent disable"
out=$("$BIN_SETUP" ssh-agent disable 2>&1)
rc=$?
[ $rc = 0 ] && says "removed the account guard-ssh-$guid"
judge $? "disabled, the account removed"
says "Guard's SSH agent is not made, so what an earlier install changed to protect ssh is put back until it is" "removed dpkg's override of $SSH" "put $SSH back to $found_mode, as found"
judge $? "ssh's protection put back with the agent, and said"
out="$(ssh_mode) / $(ssh_override) / $(cat /proc/sys/fs/suid_dumpable)"
ssh_as_found && ! exec_start | grep -q -e '--agent-client-setgid' && [ "$(cat /proc/sys/fs/suid_dumpable)" = "$found_suid" ]
judge $? "ssh as found, no override, the group kept, fs.suid_dumpable $found_suid: $out"
[ "$(conf_agent)" = no ] && [ "$(agent_accounts)" = 0 ] && [ ! -e "/etc/systemd/system/guard-ssh-agent-$guid.service" ] && [ ! -e /etc/profile.d/guard-ssh-agent.sh ] && [ ! -e /etc/guard-linux/agent-clients ] && [ ! -e "/run/guard-ssh-$guid" ]
judge $? "recorded as off; no unit, start file, agent clients file or runtime folder left"
! exec_start | grep -q -e '--agent-socket'
judge $? "guardd-linux no longer offers the answer socket"
out=$(sh "$BIN_SETUP" status 2>&1)
says "SSH agent: off"
judge $? "status names it off"
out=$(env SUDO_UID="$guid" sh "$SETUP" upgrade --programs "$P" 2>&1)
[ $? = 0 ] && [ "$(conf_agent)" = no ] && [ "$(agent_accounts)" = 0 ]
judge $? "an upgrade through sudo from $ACCOUNT keeps it off"
out=$(env SUDO_UID="$guid" sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" 2>&1)
[ $? = 0 ] && [ "$(conf_agent)" = no ] && [ "$(agent_accounts)" = 0 ]
judge $? "and so does an install through sudo from $ACCOUNT that does not name it"

echo "== --ssh-agent turns it on again, for the developer recorded"
out=$(env -u SUDO_UID -u SUDO_USER sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper --ssh-agent 2>&1)
[ $? = 0 ] && [ "$(conf_agent)" = "$guid" ] && systemctl is-active --quiet "guard-ssh-agent-$guid.service"
judge $? "install --ssh-agent with none named: $ACCOUNT's agent again, as the install was for $ACCOUNT"
pid1=$(systemctl show -p MainPID --value "guard-ssh-agent-$guid.service")
out=$(env SUDO_UID="$guid" sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper 2>&1)
rc=$?
pid2=$(systemctl show -p MainPID --value "guard-ssh-agent-$guid.service")
[ $rc = 0 ] && [ "$pid1" = "$pid2" ] && [ "$(conf_agent)" = "$guid" ]
judge $? "install through sudo from $ACCOUNT then changes nothing of the agent"
out=$(env -u SUDO_UID -u SUDO_USER sh "$SETUP" install $FOOTHOLDS_OFF --programs "$P" --no-git-helper 2>&1)
rc=$?
pid2=$(systemctl show -p MainPID --value "guard-ssh-agent-$guid.service")
[ $rc = 0 ] && [ "$pid1" = "$pid2" ] && [ "$(conf_agent)" = "$guid" ] && ! says "no SSH agent made"
judge $? "install again with none named, as under an unattended apt: $ACCOUNT's agent kept, the same one running"

echo "== uninstall"
out=$("$BIN_SETUP" uninstall 2>&1)
rc=$?
[ $rc = 0 ] && says "left: none" && [ "$(agent_accounts)" = 0 ] && [ ! -e "/run/guard-ssh-$guid" ] && ! ls /etc/systemd/system/guard-ssh-agent-*.service > /dev/null 2>&1 && [ ! -e /opt/guard ]
judge $? "left: none, the agent account and its runtime folder gone"
out="$out / $(ssh_mode) / $(ssh_override) / $(cat /proc/sys/fs/suid_dumpable)"
says "removed dpkg's override of $SSH" && ssh_as_found && [ "$(cat /proc/sys/fs/suid_dumpable)" = "$found_suid" ]
judge $? "uninstall put ssh back as found, its override gone, its SHA-256 unchanged, fs.suid_dumpable $found_suid"
sg_line=$(getent group "$SSH_GROUP")
[ -n "$sg_line" ] && [ -z "$(printf '%s\n' "$sg_line" | cut -d: -f4)" ] && says "kept the group $SSH_GROUP"
judge $? "uninstall kept the group $SSH_GROUP, with no member, and said so, so its number is never given to another group: $sg_line"
[ ! -e /run/guard-linux-agent ] && says "removed /run/guard-linux-agent"
judge $? "the answer socket's folder removed, and said"
out=$(GUARD_SETUP_LIB=1 sh "$SETUP" status 2>&1)
[ $? = 1 ] && says "nothing was done"
judge $? "GUARD_SETUP_LIB in root's environment: refused, exit 1, nothing done"

echo "sshagent-install-check: $fails failed"
[ "$fails" = 0 ]
