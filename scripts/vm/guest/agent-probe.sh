#!/bin/sh
# The guest side of scripts/vm/agent-probe.sh: settles, from what the guest
# shows, the facts the design marks unverified. Run as
# admin, logged in at the screen, from /Users/Shared/agent-probe/src, with
# sudo only for launchd's gui domain, its disabled list and the probe's job in
# /Library/LaunchAgents.
#
# Benign: stand-in keys only, made here for the probe in the run's folder,
# authorised only by the private sshd, which runs only while a phase does; a
# private sshd of the account's own on 127.0.0.1 port 2222, its host key in
# the run's folder, never in /etc/ssh; nothing downloaded. Each phase that
# changes launchd says what it changed, and `jobs-remove`, `jobs-user-remove`,
# `jobs-restore` and `clean` put it back. Nothing is deleted recursively, so
# the probe's folder, /Users/Shared/agent-probe, is left in place.
#
# Usage: PROBE_RUN=ID sh agent-probe.sh PHASE OUT [NAME]
#   survey OUT            versions, Apple's job, the variable each context gets
#   wire OUT              what Apple's ssh asks the agent
#   peertoken OUT         what LOCAL_PEERTOKEN names
#   keys OUT              Apple's ssh-agent -l under another label
#   jobs-baseline OUT     the state the jobs phases must put back, saved
#   jobs-install OUT      writes the second job into /Library/LaunchAgents
#   jobs-load-now OUT     bootstraps it into the running login
#   jobs-user-install OUT writes a third, the account's own, into
#                         ~/Library/LaunchAgents
#   jobs-user-remove OUT  removes it, and the folder if the probe made it
#   jobs-disable OUT      disables Apple's job in gui/501
#   jobs-enable OUT       enables it again
#   jobs-remove OUT       removes the second job
#   jobs-reload-apple OUT bootstraps Apple's job into the running login
#   jobs-restore OUT      puts the disabled list back as saved, if it differs
#   observe OUT NAME      which socket each context's SSH_AUTH_SOCK names
#   clean OUT             stops the probe's processes and unloads its jobs
set -u

phase="${1:?usage: agent-probe.sh PHASE OUT [NAME]}"
out="${2:?usage: agent-probe.sh PHASE OUT [NAME]}"
name="${3:-}"
W=/Users/Shared/agent-probe
src="$W/src"
# Each run works in a folder of its own, so that nothing is ever deleted
# recursively; the host names the run.
R="$W/run-${PROBE_RUN:?PROBE_RUN names the run}"
uid="$(id -u)"
db=/private/var/db/com.apple.xpc.launchd/disabled.$uid.plist
apple=com.openssh.ssh-agent
probe_label=local.probe.ssh-agent
probe_plist=/Library/LaunchAgents/$probe_label.plist
keys_label=local.probe.ssh-keys
user_label=local.probe.user-agent
user_plist="$HOME/Library/LaunchAgents/$user_label.plist"
mkdir -p "$out" "$R/jobs"

say() { printf '%s\n' "$*" | tee -a "$out/lines.txt"; }

# A command run in the developer's login context, as the developer: launchctl
# asuser takes the gui domain's bootstrap and audit session, sudo -u the
# account back.
gui() { sudo -n launchctl asuser "$uid" sudo -n -u "#$uid" "$@"; }

# A command with a time limit, by perl's alarm, as macOS has no timeout(1):
# exit 142 says the limit was reached.
limit() { # SECONDS CMD...
	s="$1"
	shift
	/usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' "$s" "$@"
}

wait_for() { # PATH SECONDS
	i=0
	while [ ! -e "$1" ] && [ "$i" -lt $(($2 * 10)) ]; do
		sleep 0.1
		i=$((i + 1))
	done
	[ -e "$1" ]
}

# ----- the private SSH server, the stand-in agent and the logging proxy -----

w="$R/wire"
sshd_up() {
	mkdir -p "$w"
	chmod 700 "$w"
	if [ ! -f "$w/standin_key" ]; then
		ssh-keygen -q -t ed25519 -N '' -C agent-probe-standin -f "$w/standin_key" < /dev/null > /dev/null
		ssh-keygen -q -t ed25519 -N '' -C agent-probe-host -f "$w/host_key" < /dev/null > /dev/null
	fi
	printf '[127.0.0.1]:2222 %s\n' "$(cut -d' ' -f1,2 "$w/host_key.pub")" > "$w/known_hosts"
	cp "$w/standin_key.pub" "$w/authorized_keys"
	cat > "$w/sshd_config" <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $w/host_key
PidFile $w/sshd.pid
AuthorizedKeysFile $w/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers $(id -un)
AllowAgentForwarding yes
AllowStreamLocalForwarding yes
AllowTcpForwarding yes
StreamLocalBindUnlink yes
Subsystem sftp /usr/libexec/sftp-server
EOF
	cat > "$w/ssh_config" <<EOF
Host probe probe-jump
	HostName 127.0.0.1
	Port 2222
	User $(id -un)
	UserKnownHostsFile $w/known_hosts
	GlobalKnownHostsFile /dev/null
	StrictHostKeyChecking yes
	BatchMode yes
	ConnectTimeout 10
EOF
	/usr/sbin/sshd -t -f "$w/sshd_config" || return 1
	/usr/sbin/sshd -f "$w/sshd_config" -E "$w/sshd.log" || return 1
	i=0
	until /usr/bin/nc -z 127.0.0.1 2222 2> /dev/null || [ "$i" -ge 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	/usr/bin/nc -z 127.0.0.1 2222 2> /dev/null
}

sshd_down() {
	[ -f "$w/sshd.pid" ] && kill "$(cat "$w/sshd.pid")" 2> /dev/null
	rm -f "$w/sshd.pid"
}

agent_up() { # Apple's own ssh-agent, in debug mode, holding the stand-in key
	rm -f "$w/agent.sock"
	(/usr/bin/ssh-agent -d -U -a "$w/agent.sock" > /dev/null 2>> "$out/agent-debug.txt" & echo $! > "$w/agent.pid")
	wait_for "$w/agent.sock" 5 || return 1
	SSH_AUTH_SOCK="$w/agent.sock" ssh-add -q "$w/standin_key" 2>> "$out/agent-debug.txt"
}

agent_down() {
	[ -f "$w/agent.pid" ] && kill "$(cat "$w/agent.pid")" 2> /dev/null
	rm -f "$w/agent.pid" "$w/agent.sock"
}

proxy_up() { # CASE: a fresh proxy and log for each case, started in a
	# subshell so that its end is not reported as a job of this shell's
	rm -f "$w/proxy.sock" "$w/proxy.sock.pid"
	(/usr/bin/python3 -I "$src/agent-log-proxy.py" "$w/proxy.sock" "$w/agent.sock" "$out/proxy-$1.jsonl" 2>> "$out/proxy-errors.txt" &)
	wait_for "$w/proxy.sock.pid" 10
}

proxy_down() {
	sleep 0.5
	[ -f "$w/proxy.sock.pid" ] && kill "$(cat "$w/proxy.sock.pid")" 2> /dev/null
	rm -f "$w/proxy.sock.pid" "$w/proxy.sock"
}

summary() { # CASE
	/usr/bin/python3 -I "$src/agent-log-proxy.py" --summary "$out/proxy-$1.jsonl" | sed "s/^/$1: /" | tee -a "$out/lines.txt"
}

# ------------------------------------------------------------ the phases ----

case "$phase" in
survey)
	sw_vers > "$out/sw_vers.txt"
	/usr/bin/ssh -V 2> "$out/ssh-version.txt"
	csrutil status > "$out/csrutil.txt" 2>&1
	codesign -dv /usr/bin/ssh /usr/bin/ssh-agent > "$out/codesign.txt" 2>&1
	plutil -p /System/Library/LaunchAgents/$apple.plist > "$out/apple-plist.txt" 2>&1
	shasum -a 256 /System/Library/LaunchAgents/$apple.plist /usr/bin/ssh /usr/bin/ssh-agent > "$out/sha256.txt"
	# Only the lines the design cites are kept, not the manuals themselves.
	(MANPAGER=cat man ssh-agent 2> /dev/null | col -b) > "$R/ssh-agent-man.txt"
	(MANPAGER=cat man launchctl 2> /dev/null | col -b) > "$R/launchctl-man.txt"
	grep -n -E '^ +-[A-Za-z]( |$)|\.ssh/agent' "$R/ssh-agent-man.txt" > "$out/ssh-agent-man-lines.txt"
	grep -n -i -E 'gui/<uid>|another form of the login specifier|may only target|user-login domains|persists across boots' "$R/launchctl-man.txt" > "$out/launchctl-man-lines.txt"
	strings /usr/bin/ssh-agent | grep -E 'launch_activate_socket|Listeners' > "$out/ssh-agent-strings.txt"
	launchctl print "gui/$uid/$apple" > "$out/apple-job.txt" 2>&1
	launchctl print-disabled "gui/$uid" > "$out/print-disabled-gui.txt" 2>&1
	launchctl print-disabled "user/$uid" > "$out/print-disabled-user.txt" 2>&1
	sudo -n plutil -p "$db" > "$out/disabled-db.txt" 2>&1
	ls -la "$HOME/.ssh/agent" > "$out/ssh-agent-dir.txt" 2>&1
	say "macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion)), $(cat "$out/ssh-version.txt"), $(cat "$out/csrutil.txt")"
	say "Apple's job: $(grep -c . "$out/apple-plist.txt") plist lines; ProgramArguments $(grep -A3 ProgramArguments "$out/apple-plist.txt" | grep '=>' | grep -v ProgramArguments | awk '{print $3}' | tr '\n' ' ')"
	say "Apple's job state: $(grep -E '^\s+state = ' "$out/apple-job.txt" | head -n 1 | sed 's/^[[:space:]]*//'), its domain $(grep -E '^\s+domain = ' "$out/apple-job.txt" | sed 's/^[[:space:]]*//')"
	say "ssh-agent's manual names -l: $(grep -c -E '^ +-l' "$R/ssh-agent-man.txt")"
	say "ssh-agent's strings: $(tr '\n' ' ' < "$out/ssh-agent-strings.txt")"
	;;

wire)
	: > "$out/agent-debug.txt"
	sshd_up || { say "FAIL the private sshd did not start: $(tail -n 5 "$w/sshd.log" 2> /dev/null)"; exit 1; }
	say "the private sshd listens on 127.0.0.1:2222, host key $(ssh-keygen -l -f "$w/host_key.pub" | awk '{print $2}') in $w"
	agent_up || { say "FAIL the stand-in agent did not start"; exit 1; }
	say "the stand-in agent holds $(SSH_AUTH_SOCK="$w/agent.sock" ssh-add -l | awk '{print $2, $3}')"
	S="/usr/bin/ssh -F $w/ssh_config"

	proxy_up signin
	SSH_AUTH_SOCK="$w/proxy.sock" $S -vvv probe true 2> "$out/ssh-signin-debug.txt"
	say "signin: ssh exit $?"
	proxy_down
	summary signin
	grep -i -E 'bound agent|session-bind|agent' "$out/ssh-signin-debug.txt" | head -n 20 > "$out/ssh-signin-agent-lines.txt"

	proxy_up forward-A
	far="$(SSH_AUTH_SOCK="$w/proxy.sock" $S -vvv -A probe 'ssh-add -l' 2> "$out/ssh-forward-A-debug.txt")"
	say "forward-A: ssh exit $?, the far side's ssh-add -l: $far"
	proxy_down
	summary forward-A
	grep -i -E 'bound agent|session-bind|agent' "$out/ssh-forward-A-debug.txt" | head -n 30 > "$out/ssh-forward-A-agent-lines.txt"

	proxy_up forward-option
	far="$(SSH_AUTH_SOCK="$w/proxy.sock" $S -o ForwardAgent=yes probe 'ssh-add -l; ssh-add -l' 2> /dev/null)"
	say "forward-option: ssh exit $?, the far side's two ssh-add -l: $(printf '%s' "$far" | tr '\n' ' ')"
	proxy_down
	summary forward-option

	git init -q --bare "$w/repo.git"
	git init -q -b main "$w/clone"
	echo probe > "$w/clone/file.txt"
	git -C "$w/clone" add file.txt
	git -C "$w/clone" -c user.name=probe -c user.email=probe@example.invalid commit -q -m probe
	proxy_up git-push
	SSH_AUTH_SOCK="$w/proxy.sock" GIT_SSH_COMMAND="$S" git -C "$w/clone" push -q "probe:$w/repo.git" main > "$out/git-push.txt" 2>&1
	say "git-push: exit $?"
	proxy_down
	summary git-push
	proxy_up git-ls-remote
	SSH_AUTH_SOCK="$w/proxy.sock" GIT_SSH_COMMAND="$S" git ls-remote "probe:$w/repo.git" > "$out/git-ls-remote.txt" 2>&1
	say "git-ls-remote: exit $?, $(wc -l < "$out/git-ls-remote.txt" | tr -d ' ') refs"
	proxy_down
	summary git-ls-remote
	proxy_up git-clone
	SSH_AUTH_SOCK="$w/proxy.sock" GIT_SSH_COMMAND="$S" git clone -q "probe:$w/repo.git" "$w/clone2" > "$out/git-clone.txt" 2>&1
	say "git-clone: exit $?"
	proxy_down
	summary git-clone

	proxy_up scp
	SSH_AUTH_SOCK="$w/proxy.sock" /usr/bin/scp -F "$w/ssh_config" -q "$w/known_hosts" "probe:$w/scp-copy" > "$out/scp.txt" 2>&1
	say "scp: exit $?"
	proxy_down
	summary scp

	proxy_up jump
	SSH_AUTH_SOCK="$w/proxy.sock" $S -J probe-jump probe true > "$out/jump.txt" 2>&1
	say "jump: exit $?, $(tr '\n' ' ' < "$out/jump.txt")"
	proxy_down
	summary jump

	proxy_up multiplexed
	rm -f "$w/cm"
	SSH_AUTH_SOCK="$w/proxy.sock" $S -o ControlMaster=yes -o "ControlPath=$w/cm" -o ControlPersist=60 -f -N probe
	m=$?
	SSH_AUTH_SOCK="$w/proxy.sock" $S -o "ControlPath=$w/cm" probe true
	c1=$?
	SSH_AUTH_SOCK="$w/proxy.sock" GIT_SSH_COMMAND="$S -o ControlPath=$w/cm" git ls-remote "probe:$w/repo.git" > /dev/null 2>&1
	c2=$?
	$S -o "ControlPath=$w/cm" -O exit probe 2> /dev/null
	say "multiplexed: master exit $m, a client's ssh exit $c1, a client's git ls-remote exit $c2"
	proxy_down
	summary multiplexed

	proxy_up remote-socket
	rm -f "$w/far.sock"
	far="$(SSH_AUTH_SOCK="$w/proxy.sock" $S -o ExitOnForwardFailure=yes -R "$w/far.sock:$w/proxy.sock" probe "sleep 1; SSH_AUTH_SOCK=$w/far.sock ssh-add -l" 2> "$out/remote-socket.txt")"
	say "remote-socket: ssh exit $?, the far side's ssh-add -l through the forwarded socket: $far"
	proxy_down
	summary remote-socket
	rm -f "$w/far.sock"

	agent_down
	sshd_down
	grep -E 'session.bind|session_bind|bound|forward' "$out/agent-debug.txt" | head -n 40 > "$out/agent-debug-bind-lines.txt"
	;;

peertoken)
	d="$R/peertoken"
	mkdir -p "$d"
	if ! cc -Wall -O2 -o "$d/peertoken-probe" "$src/peertoken-probe.c" -lbsm > "$out/peertoken-build.txt" 2>&1; then
		say "FAIL the probe did not build: $(head -n 5 "$out/peertoken-build.txt")"
		exit 1
	fi
	cp "$d/peertoken-probe" "$d/peertoken-probe-after-exec"
	cc --version | head -n 1 > "$out/cc-version.txt"
	for run in 1 2 3; do
		"$d/peertoken-probe" "$d/sock" "$d/peertoken-probe-after-exec" > "$out/peertoken-run$run.txt" 2>&1
		say "peertoken run $run: exit $?"
	done
	sed 's/^/   /' "$out/peertoken-run1.txt" | tee -a "$out/lines.txt"
	;;

keys)
	k="$R/keys"
	mkdir -p "$k"
	ls -la "$HOME/.ssh/agent" > "$out/ssh-agent-dir-before.txt" 2>&1
	# Apple's own job, started as launchd starts it: on the first connection.
	launchctl print "gui/$uid/$apple" > "$out/apple-job-before.txt" 2>&1
	a="$(gui launchctl getenv SSH_AUTH_SOCK)"
	say "the login's SSH_AUTH_SOCK: $a"
	SSH_AUTH_SOCK="$a" ssh-add -l > "$out/apple-ssh-add-l.txt" 2>&1
	say "ssh-add -l on Apple's socket: exit $?, $(cat "$out/apple-ssh-add-l.txt")"
	launchctl print "gui/$uid/$apple" > "$out/apple-job-running.txt" 2>&1
	pid="$(awk '/^\tpid = / {print $3}' "$out/apple-job-running.txt")"
	say "Apple's job: $(grep -E '^\s+state = ' "$out/apple-job-running.txt" | head -n 1 | sed 's/^[[:space:]]*//'), pid ${pid:-none}"
	aa=""
	if [ -n "$pid" ]; then
		ps -o pid,ppid,user,command -p "$pid" > "$out/apple-agent-ps.txt"
		say "   $(tail -n 1 "$out/apple-agent-ps.txt")"
		sudo -n launchctl procinfo "$pid" > "$out/apple-agent-procinfo.txt" 2>&1
		lsof -a -p "$pid" -U > "$out/apple-agent-lsof.txt" 2>&1
		aa="$(lsof -a -p "$pid" -U -F n 2> /dev/null | sed -n 's/^n//p' | grep '/\.ssh/agent/' | head -n 1)"
		say "   its sockets: $(lsof -a -p "$pid" -U -F n 2> /dev/null | sed -n 's/^n//p' | tr '\n' ' ')"
		if [ -n "$aa" ]; then
			SSH_AUTH_SOCK="$aa" limit 10 ssh-add -l > "$out/apple-own-socket-ssh-add-l.txt" 2>&1
			rc=$?
			say "   ssh-add -l on its socket in ~/.ssh/agent, given 10 s: exit $rc$([ "$rc" -eq 142 ] && echo ', no answer in 10 s'), $(cat "$out/apple-own-socket-ssh-add-l.txt")"
			# What the socket holds once a client has connected and written.
			SSH_AUTH_SOCK="$aa" limit 3 ssh-add -l > /dev/null 2>&1 &
			sleep 1
			netstat -f unix -a 2> /dev/null | grep -F "$aa" > "$out/apple-own-socket-netstat.txt"
			wait
		fi
	fi

	# A second job of the probe's: Apple's ssh-agent -l under another label and
	# another variable, as the design's local.guard.ssh-keys would be.
	cat > "$k/$keys_label.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$keys_label</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/ssh-agent</string>
		<string>-l</string>
	</array>
	<key>Sockets</key>
	<dict>
		<key>Listeners</key>
		<dict>
			<key>SecureSocketWithKey</key>
			<string>GUARD_PROBE_KEYS_SOCK</string>
		</dict>
	</dict>
	<key>EnableTransactions</key>
	<true/>
</dict>
</plist>
EOF
	chmod 644 "$k/$keys_label.plist"
	sudo -n launchctl bootstrap "gui/$uid" "$k/$keys_label.plist" > "$out/keys-bootstrap.txt" 2>&1
	say "bootstrap of $keys_label into gui/$uid: exit $?"
	launchctl print "gui/$uid/$keys_label" > "$out/keys-job-loaded.txt" 2>&1
	ks="$(gui launchctl getenv GUARD_PROBE_KEYS_SOCK)"
	say "the login's GUARD_PROBE_KEYS_SOCK: ${ks:-unset}; SSH_AUTH_SOCK still $(gui launchctl getenv SSH_AUTH_SOCK)"
	ls -ld "$(dirname "$ks")" "$ks" > "$out/keys-socket-ls.txt" 2>&1
	SSH_AUTH_SOCK="$ks" ssh-add -l > "$out/keys-ssh-add-l.txt" 2>&1
	say "ssh-add -l on the second job's socket: exit $?, $(cat "$out/keys-ssh-add-l.txt")"
	launchctl print "gui/$uid/$keys_label" > "$out/keys-job-running.txt" 2>&1
	kpid="$(awk '/^\tpid = / {print $3}' "$out/keys-job-running.txt")"
	say "the second job: $(grep -E '^\s+state = ' "$out/keys-job-running.txt" | head -n 1 | sed 's/^[[:space:]]*//'), pid ${kpid:-none}"
	ka=""
	if [ -n "$kpid" ]; then
		ps -o pid,ppid,user,command -p "$kpid" > "$out/keys-agent-ps.txt"
		say "   $(tail -n 1 "$out/keys-agent-ps.txt")"
		lsof -a -p "$kpid" -U > "$out/keys-agent-lsof.txt" 2>&1
		ka="$(lsof -a -p "$kpid" -U -F n 2> /dev/null | sed -n 's/^n//p' | grep '/\.ssh/agent/' | head -n 1)"
		say "   its sockets: $(lsof -a -p "$kpid" -U -F n 2> /dev/null | sed -n 's/^n//p' | tr '\n' ' ')"
	fi
	sshd_up > /dev/null 2>&1 || say "FAIL the private sshd did not start"
	SSH_AUTH_SOCK="$ks" ssh-add -q "$w/standin_key" 2>> "$out/keys-ssh-add.txt"
	say "ssh-add of the stand-in key to the second job's agent: exit $?; it lists $(SSH_AUTH_SOCK="$ks" ssh-add -l | awk '{print $2, $3}')"
	if [ -n "$ka" ]; then
		SSH_AUTH_SOCK="$ka" limit 10 ssh-add -l > "$out/keys-own-socket-ssh-add-l.txt" 2>&1
		rc=$?
		say "   the same agent, holding the key, through its own socket in ~/.ssh/agent, given 10 s: exit $rc$([ "$rc" -eq 142 ] && echo ', no answer in 10 s'), $(awk '{print $2, $3}' "$out/keys-own-socket-ssh-add-l.txt")"
		ls -l "$ka" > "$out/keys-own-socket-ls.txt" 2>&1
	fi
	SSH_AUTH_SOCK="$ks" /usr/bin/ssh -F "$w/ssh_config" probe 'echo signed-in' > "$out/keys-signin.txt" 2>&1
	say "a sign-in through it to the private sshd: exit $?, $(cat "$out/keys-signin.txt")"
	sshd_down
	SSH_AUTH_SOCK="$ks" ssh-add -D > /dev/null 2>&1
	say "after ssh-add -D it lists: $(SSH_AUTH_SOCK="$ks" ssh-add -l 2>&1)"
	sudo -n launchctl bootout "gui/$uid/$keys_label" > "$out/keys-bootout.txt" 2>&1
	say "bootout of $keys_label: exit $?; print now: $(launchctl print "gui/$uid/$keys_label" 2>&1 | tail -n 1)"
	say "GUARD_PROBE_KEYS_SOCK after the bootout: $(gui launchctl getenv GUARD_PROBE_KEYS_SOCK || true)"
	[ -n "${kpid:-}" ] && say "the second job's agent, pid $kpid, after the bootout: $(ps -o command= -p "$kpid" || echo ended)"
	# Apple's job was not running before; it is stopped again, and launchd
	# starts it on the next connection as before.
	if grep -q 'state = not running' "$out/apple-job-before.txt"; then
		launchctl kill 15 "gui/$uid/$apple" > "$out/apple-kill.txt" 2>&1
		sleep 1
	fi
	launchctl print "gui/$uid/$apple" > "$out/apple-job-after.txt" 2>&1
	say "Apple's job after: $(grep -E '^\s+state = ' "$out/apple-job-after.txt" | head -n 1 | sed 's/^[[:space:]]*//')"
	# A socket an agent of the probe's left in ~/.ssh/agent is removed, that
	# one alone, by the name lsof gave.
	for s in "$aa" "$ka"; do
		if [ -n "$s" ] && [ -S "$s" ]; then
			say "left behind once its agent ended: $s; removed"
			rm -f "$s"
		fi
	done
	ls -la "$HOME/.ssh/agent" > "$out/ssh-agent-dir-after.txt" 2>&1
	rm -f "$k/$keys_label.plist"
	;;

jobs-baseline)
	mkdir -p "$R/jobs"
	if [ ! -f "$R/jobs/disabled.orig.plist" ]; then
		sudo -n cp -p "$db" "$R/jobs/disabled.orig.plist"
	fi
	sudo -n shasum -a 256 "$db" > "$out/disabled-db-sha256.txt"
	sudo -n plutil -p "$db" > "$out/disabled-db.txt" 2>&1
	ls -le "$db" > "$out/disabled-db-ls.txt" 2>&1
	say "baseline: the disabled list $(cut -d' ' -f1 "$out/disabled-db-sha256.txt"), $(grep -c '=>' "$out/disabled-db.txt") entries, $apple in it: $(grep -c "$apple" "$out/disabled-db.txt")"
	;;

jobs-install)
	tmp="$R/jobs/$probe_label.plist"
	cat > "$tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$probe_label</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/ssh-agent</string>
		<string>-l</string>
	</array>
	<key>Sockets</key>
	<dict>
		<key>Listeners</key>
		<dict>
			<key>SecureSocketWithKey</key>
			<string>SSH_AUTH_SOCK</string>
		</dict>
	</dict>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>EnableTransactions</key>
	<true/>
</dict>
</plist>
EOF
	plutil -lint "$tmp" > /dev/null || exit 1
	sudo -n install -o root -g wheel -m 644 "$tmp" "$probe_plist"
	ls -l "$probe_plist" > "$out/probe-plist-ls.txt"
	say "installed $probe_plist, root's, mode 644; not loaded in the running login"
	;;

jobs-load-now)
	sudo -n launchctl bootstrap "gui/$uid" "$probe_plist" > "$out/load-now.txt" 2>&1
	say "bootstrap of $probe_label into the running gui/$uid: exit $?"
	;;

jobs-user-install)
	# A third job, the account's own, in ~/Library/LaunchAgents, its socket
	# under SSH_AUTH_SOCK too; not loaded in the running login.
	if [ ! -d "$HOME/Library/LaunchAgents" ]; then
		mkdir "$HOME/Library/LaunchAgents"
		touch "$R/jobs/made-user-launchagents"
	fi
	sed "s/$probe_label/$user_label/" "$R/jobs/$probe_label.plist" > "$user_plist"
	chmod 644 "$user_plist"
	ls -l "$user_plist" > "$out/user-plist-ls.txt"
	say "installed $user_plist, the account's own, mode 644; not loaded in the running login"
	;;

jobs-user-remove)
	if launchctl print "gui/$uid/$user_label" > /dev/null 2>&1; then
		launchctl bootout "gui/$uid/$user_label" > "$out/user-bootout.txt" 2>&1
		say "bootout of $user_label, as the account: exit $?"
	fi
	rm -f "$user_plist"
	if [ -f "$R/jobs/made-user-launchagents" ]; then
		rmdir "$HOME/Library/LaunchAgents" && rm -f "$R/jobs/made-user-launchagents"
	fi
	say "removed $user_plist$( [ -d "$HOME/Library/LaunchAgents" ] && echo '' || echo ', and the folder the probe made for it')"
	;;

jobs-reload-apple)
	launchctl bootstrap "gui/$uid" /System/Library/LaunchAgents/$apple.plist > "$out/reload-apple.txt" 2>&1
	say "bootstrap of Apple's job into the running gui/$uid, as the account itself: exit $? $(tr '\n' ' ' < "$out/reload-apple.txt")"
	;;

jobs-disable)
	launchctl disable "gui/$uid/$apple" > "$out/disable-as-user.txt" 2>&1
	rc=$?
	say "launchctl disable gui/$uid/$apple, as the account itself, no sudo: exit $rc $(tr '\n' ' ' < "$out/disable-as-user.txt")"
	if [ "$rc" -ne 0 ]; then
		sudo -n launchctl disable "gui/$uid/$apple" > "$out/disable-as-root.txt" 2>&1
		say "   the same as root: exit $?"
	fi
	# launchd writes its list a moment later.
	sleep 3
	launchctl print-disabled "gui/$uid" > "$out/print-disabled-gui.txt" 2>&1
	launchctl print-disabled "user/$uid" > "$out/print-disabled-user.txt" 2>&1
	sudo -n plutil -p "$db" > "$out/disabled-db.txt" 2>&1
	say "print-disabled gui/$uid: $(grep "$apple" "$out/print-disabled-gui.txt" | sed 's/^[[:space:]]*//'); user/$uid: $(grep "$apple" "$out/print-disabled-user.txt" | sed 's/^[[:space:]]*//'); on disk: $(grep "$apple" "$out/disabled-db.txt" | sed 's/^[[:space:]]*//')"
	;;

jobs-enable)
	launchctl enable "gui/$uid/$apple" > "$out/enable-as-user.txt" 2>&1
	rc=$?
	say "launchctl enable gui/$uid/$apple, as the account itself: exit $rc $(tr '\n' ' ' < "$out/enable-as-user.txt")"
	if [ "$rc" -ne 0 ]; then
		sudo -n launchctl enable "gui/$uid/$apple" > "$out/enable-as-root.txt" 2>&1
		say "   the same as root: exit $?"
	fi
	sleep 3
	launchctl print-disabled "gui/$uid" > "$out/print-disabled-gui.txt" 2>&1
	sudo -n plutil -p "$db" > "$out/disabled-db.txt" 2>&1
	sudo -n shasum -a 256 "$db" > "$out/disabled-db-sha256.txt"
	say "after enable: print-disabled $(grep "$apple" "$out/print-disabled-gui.txt" | sed 's/^[[:space:]]*//'); on disk $(grep "$apple" "$out/disabled-db.txt" | sed 's/^[[:space:]]*//'); the list $(cut -d' ' -f1 "$out/disabled-db-sha256.txt"), as saved: $(sudo -n cmp -s "$db" "$R/jobs/disabled.orig.plist" && echo same || echo differs)"
	;;

jobs-remove)
	if launchctl print "gui/$uid/$probe_label" > /dev/null 2>&1; then
		sudo -n launchctl bootout "gui/$uid/$probe_label" > "$out/remove-bootout.txt" 2>&1
		say "bootout of $probe_label: exit $?"
	fi
	sudo -n rm -f "$probe_plist"
	say "removed $probe_plist: $([ -e "$probe_plist" ] && echo 'still there' || echo gone)"
	;;

jobs-restore)
	if sudo -n cmp -s "$db" "$R/jobs/disabled.orig.plist"; then
		say "the disabled list is as saved; nothing to put back"
	else
		sudo -n plutil -p "$db" > "$out/disabled-db-before-restore.txt" 2>&1
		sudo -n cp -p "$R/jobs/disabled.orig.plist" "$db"
		sudo -n shasum -a 256 "$db" > "$out/disabled-db-sha256.txt"
		say "the disabled list put back from the saved copy: $(sudo -n cmp -s "$db" "$R/jobs/disabled.orig.plist" && echo same || echo differs); it takes effect at the next boot"
	fi
	;;

observe)
	[ -n "$name" ] || { echo "observe needs a NAME"; exit 2; }
	o="$out/$name"
	mkdir -p "$o"
	say "== $name: console $(stat -f %Su /dev/console), up $(uptime | sed 's/.*up //; s/,.*//')"
	launchctl print "gui/$uid/$apple" > "$o/apple-job.txt" 2>&1
	launchctl print "gui/$uid/$probe_label" > "$o/probe-job.txt" 2>&1
	launchctl print "gui/$uid/$user_label" > "$o/user-job.txt" 2>&1
	launchctl print-disabled "gui/$uid" > "$o/print-disabled-gui.txt" 2>&1
	sudo -n plutil -p "$db" > "$o/disabled-db.txt" 2>&1
	sock_of() { awk '/secure key = SSH_AUTH_SOCK/ {print p} {if ($1 == "path" && $3 ~ /Listeners$/) p = $3}' "$1"; }
	ap="$(sock_of "$o/apple-job.txt")"
	pp="$(sock_of "$o/probe-job.txt")"
	up="$(sock_of "$o/user-job.txt")"
	whose_sock() {
		if [ -z "$1" ]; then echo "unset"
		elif [ "$1" = "$ap" ]; then echo "Apple's socket"
		elif [ "$1" = "$pp" ]; then echo "the probe job's socket"
		elif [ -n "$up" ] && [ "$1" = "$up" ]; then echo "the account's own job's socket"
		else echo "no loaded job's socket"; fi
	}
	loaded() { tail -n 1 "$1" | grep -q 'Could not find' && echo 'not loaded' || echo "loaded, socket ${2:-none}"; }
	say "   Apple's job: $(loaded "$o/apple-job.txt" "$ap"); disabled list: $(grep "$apple" "$o/print-disabled-gui.txt" | sed 's/^[[:space:]]*//' || true)"
	say "   the probe's job in /Library/LaunchAgents: $(loaded "$o/probe-job.txt" "$pp")"
	say "   the account's own job in ~/Library/LaunchAgents: $(loaded "$o/user-job.txt" "$up")"
	v="$(gui launchctl getenv SSH_AUTH_SOCK)"
	say "   launchctl getenv in the login (asuser): ${v:-unset}, $(whose_sock "$v")"
	v="$(launchctl getenv SSH_AUTH_SOCK)"
	say "   launchctl getenv in this SSH login: ${v:-unset}"
	say "   this SSH login's own SSH_AUTH_SOCK: ${SSH_AUTH_SOCK:-unset}"
	v="$(gui /usr/bin/env | awk -F= '$1 == "SSH_AUTH_SOCK" {print $2}')"
	say "   a launchctl asuser process's SSH_AUTH_SOCK: ${v:-unset}"
	v="$(sudo -n env SSH_AUTH_SOCK=/caller/marker launchctl asuser "$uid" /usr/bin/env | awk -F= '$1 == "SSH_AUTH_SOCK" {print $2}')"
	say "   the same, its caller's SSH_AUTH_SOCK a marker: ${v:-unset}"
	# A new job launchd starts now in the login, which prints its environment.
	cat > "$R/jobs/local.probe.envdump.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>local.probe.envdump</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/env</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StandardOutPath</key>
	<string>$o/envdump.txt</string>
</dict>
</plist>
EOF
	rm -f "$o/envdump.txt"
	sudo -n launchctl bootstrap "gui/$uid" "$R/jobs/local.probe.envdump.plist" > /dev/null 2>&1
	wait_for "$o/envdump.txt" 10
	sleep 0.5
	sudo -n launchctl bootout "gui/$uid/local.probe.envdump" > /dev/null 2>&1
	rm -f "$R/jobs/local.probe.envdump.plist"
	v="$(awk -F= '$1 == "SSH_AUTH_SOCK" {print $2}' "$o/envdump.txt" 2> /dev/null)"
	say "   a job launchd starts now in the login: ${v:-unset}, $(whose_sock "$v")"
	# A new Terminal window, opened as the developer opens one.
	rm -f "$o/terminal.txt"
	cat > "$R/jobs/terminal-$name.command" <<EOF
#!/bin/sh
{ echo "SSH_AUTH_SOCK=\${SSH_AUTH_SOCK:-}"; echo "tty=\$(tty)"; ps -o pid,ppid,command -p \$PPID; } > "$o/terminal.txt.part"
mv "$o/terminal.txt.part" "$o/terminal.txt"
exit 0
EOF
	chmod 755 "$R/jobs/terminal-$name.command"
	gui /usr/bin/open -a Terminal "$R/jobs/terminal-$name.command" > "$o/terminal-open.txt" 2>&1
	if wait_for "$o/terminal.txt" 30; then
		v="$(awk -F= '$1 == "SSH_AUTH_SOCK" {print $2}' "$o/terminal.txt")"
		say "   a new Terminal window: ${v:-unset}, $(whose_sock "$v")"
	else
		say "   a new Terminal window: did not report in 30 s ($(cat "$o/terminal-open.txt"))"
	fi
	rm -f "$R/jobs/terminal-$name.command"
	;;

clean)
	for f in "$w/proxy.sock.pid" "$w/agent.pid" "$w/sshd.pid"; do
		[ -f "$f" ] && kill "$(cat "$f")" 2> /dev/null
	done
	sudo -n launchctl bootout "gui/$uid/$keys_label" > /dev/null 2>&1
	sudo -n launchctl bootout "gui/$uid/local.probe.envdump" > /dev/null 2>&1
	for f in "$probe_plist" "$user_plist"; do
		[ -e "$f" ] && say "clean: $f is still there"
	done
	left="$(pgrep -f -l "$W" || true)"
	[ -n "$left" ] && say "clean: still running: $left"
	# Nothing is deleted recursively: the folder is left in place.
	say "clean: the probe's processes stopped and its jobs unloaded; left for removal: $W ($(ls "$W" | tr '\n' ' '))"
	;;

*)
	echo "unknown phase $phase"
	exit 2
	;;
esac
