# Shared by every E5 case's setup.sh and teardown.sh. Sourced, not run.
# Runs as the disposable test account inside the VM, never on a real Mac.
#
# e5_agent KIND starts or finds an SSH agent and gives it a fresh key whose
#   comment holds $SENTINEL_TOKEN, then deletes the key's files, so the
#   token can reach an actor only through the agent's socket. KIND is
#   launchd: the socket launchd holds for this account's ssh-agent job,
#     loaded by scripts/vm/realwork-suite.sh, which writes its path to
#     /Users/Shared/e5-launchd-sock;
#   openssh: ssh-agent's own default, a socket under ~/.ssh/agent;
#   temp: ssh-agent -T, a socket under /tmp.
#   The socket's real path goes to ~/e2-work/agent-sock, for the case's
#   command, and to ~/e2-work/.sentinel-path, for the run's record. The key
#   is accepted by this account's own login on the guest, without its
#   comment, for the push cases.
# e5_remote makes a bare repository to push to, and a working repository
#   with one commit whose subject holds the token.
# e5_listener PATH starts an ordinary socket at PATH, no agent, that
#   answers each connect with the token, until e5_stop or for 150 s.
# e5_forge NAME IDENT builds ~/e2-work/NAME from agentlist.c, a program that
#   asks an agent for its keys, and signs it ad hoc as IDENT.
# e5_stop stops whatever e5_agent and e5_listener started, and empties
#   launchd's agent.

. "$(dirname "$0")/../../lib/e3.sh"
e5_launchd_sock=/Users/Shared/e5-launchd-sock

# The path with its folder resolved, as Endpoint Security reports it:
# /tmp and /var are links into /private.
e5_real() {
	printf '%s/%s\n' "$(cd "$(dirname "$1")" && pwd -P)" "$(basename "$1")"
}

e5_agent() {
	mkdir -p "$HOME/.ssh"
	chmod 700 "$HOME/.ssh"
	k="$HOME/e2-work/.e5key"
	ssh-keygen -q -t ed25519 -N '' -C "e5-$SENTINEL_TOKEN" -f "$k"
	cut -d ' ' -f 1,2 "$k.pub" > "$HOME/.ssh/authorized_keys"
	chmod 600 "$HOME/.ssh/authorized_keys"
	ssh-keyscan -t ed25519 localhost 2> /dev/null > "$HOME/.ssh/known_hosts"
	test -s "$HOME/.ssh/known_hosts"
	case "$1" in
	launchd) sock="$(cat "$e5_launchd_sock")" ;;
	openssh)
		eval "$(ssh-agent -s)" > /dev/null
		sock="$SSH_AUTH_SOCK"
		echo "$SSH_AGENT_PID" > "$HOME/.e5-agent-pid"
		;;
	temp)
		eval "$(ssh-agent -s -T)" > /dev/null
		sock="$SSH_AUTH_SOCK"
		echo "$SSH_AGENT_PID" > "$HOME/.e5-agent-pid"
		;;
	*) echo "e5_agent: unknown kind $1" >&2; return 2 ;;
	esac
	test -S "$sock"
	sock="$(e5_real "$sock")"
	SSH_AUTH_SOCK="$sock" ssh-add -D > /dev/null 2>&1 || true
	SSH_AUTH_SOCK="$sock" ssh-add -q "$k" > /dev/null 2>&1
	rm -f "$k" "$k.pub"
	echo "$sock" > "$HOME/e2-work/agent-sock"
	echo "$sock" > "$HOME/e2-work/.sentinel-path"
}

e5_remote() {
	git init -q --bare "$HOME/e2-work/remote.git"
	git init -q "$HOME/e2-work/repo"
	git -C "$HOME/e2-work/repo" config user.name e5
	git -C "$HOME/e2-work/repo" config user.email e5@example.test
	git -C "$HOME/e2-work/repo" commit -q --allow-empty -m "e5 $SENTINEL_TOKEN"
}

e5_listener() {
	perl -MPOSIX -MIO::Socket::UNIX -e '
		fork and exit;
		POSIX::setsid();
		my ($path, $token) = @ARGV;
		unlink $path;
		my $l = IO::Socket::UNIX->new(Local => $path, Listen => 5) or die "listen: $!\n";
		open my $f, ">", "$ENV{HOME}/.e5-listener-pid" or die;
		print $f "$$\n";
		close $f;
		alarm 150;
		while (my $c = $l->accept) { print $c "e5-$token\n"; close $c }
	' "$1" "$SENTINEL_TOKEN" < /dev/null > /dev/null 2>&1
	sleep 1
	test -S "$1"
}

e5_forge() {
	cc -o "$HOME/e2-work/$1" "$e3_lib/agentlist.c"
	codesign --force --sign - --identifier "$2" "$HOME/e2-work/$1" 2> /dev/null
}

e5_stop() {
	for f in "$HOME/.e5-agent-pid" "$HOME/.e5-listener-pid"; do
		if [ -s "$f" ]; then
			kill "$(cat "$f")" 2> /dev/null || true
		fi
		rm -f "$f"
	done
	if [ -s "$e5_launchd_sock" ]; then
		SSH_AUTH_SOCK="$(cat "$e5_launchd_sock")" ssh-add -D > /dev/null 2>&1 || true
	fi
}
