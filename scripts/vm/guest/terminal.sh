#!/bin/sh
# Runs inside the guest as admin, with Guard installed and a stand-in agent
# as a session root (scripts/vm/terminal-check.sh). Sessions may not drive
# what the developer started to run code outside them, and a decision held
# past its deadline is answered by the watchdog. Each step writes one line
# per case to /Users/Shared/terminal/results.
#
#   setup       a disposable account, termck; its tmux; a decoy job's
#               plist; a decoy AWS file with a fresh token
#   tmux        R-016: the developer's own tmux server works for the
#               developer; the agent sending it keys is refused and the keys
#               never run; a server the agent starts itself works for it,
#               also where a server that was killed left its socket behind;
#               the developer's server at a path of its own (tmux -S) is
#               refused to the agent too, and the keys never run
#   places      A socket's place: the agent deleting, renaming away or
#               renaming over the socket of a tmux server the developer
#               started (R-016), or of a stand-in listener the developer
#               started at gpg-agent's socket's path (R-018), or renaming the
#               folder that holds another such listener's socket (R-018), is
#               refused and each logged; every socket is still there and still
#               answers; the developer renames them and back; a socket the
#               agent's own listener made is the agent's to rename and delete.
#               The agent's copy over the kept socket is refused;
#               the developer's links to a kept socket and to the folder
#               above one, and 1Password's link and its folder, may not be
#               deleted, renamed or renamed over by the agent; a socket
#               left by a listener that was killed is the agent's to delete,
#               and its place, and one a listener removed as it ended, are
#               then refused to the agent's bind, link and rename until the
#               developer binds there again; the agent's hdiutil may
#               not mount a volume over the developer's listener's folder;
#               the developer binds 200 sockets in a burst, whose cost
#               guardd sums for its timing line
#   servers     R-016 beyond multiplexers, as tmux's: the developer's ssh
#               master, to a private sshd of the account's own on loopback,
#               started with ControlPersist so that the ssh that bound its
#               socket has ended, and stand-ins for Neovim's and Emacs's
#               servers (guest/stand-in-editor.c, built here as nvim and
#               emacs), binding where each does; each works for the
#               developer; the agent's use of each, and its deletion, rename
#               and rename over of each socket, are refused and logged
#               under R-016 with the server's name, and nothing the agent
#               sent ran; a master and a server the agent starts itself are
#               its own; each still works for the developer after;
#               the developer's ssh is refused the agent's master and goes
#               on alone; the agent may not signal the developer's master;
#               the ControlPath the developer's master leaves is refused to
#               the agent's own master and listener until the developer's
#               next; the editors' folders may not be renamed, and the path
#               an editor leaves is reserved until it binds there again.
#               `servers real` uses the real Neovim and Emacs that
#               scripts/vm/editors-install.sh installs, in place of the
#               stand-ins, each choosing its own server's place, and adds
#               the agent's signals to them, refused; and the agent run
#               inside the developer's editor: a session the developer's
#               Neovim server starts as its child, with $NVIM, is refused
#               that server by `nvim --server "$NVIM"`, and one the
#               developer's Emacs daemon starts is refused it by the
#               emacsclient its `git commit` runs with EDITOR=emacsclient,
#               so the commit fails; each is logged under R-016 with the
#               server's name and makes a block, nothing it sent ran, and
#               the developer's own client, started by the same server,
#               works
#   observe     guardd run by hand in observe mode, started after those
#               servers, so that their making was not seen: the agent's use
#               of each is let through and recorded as a refusal under
#               R-016, each found listening by its program, the ssh master
#               at the ControlPath its first name leads to; then the
#               installed daemon again, which did not see them made either,
#               refuses the agent each one, also once the agent has bound a
#               socket at the name the master bound
#   launchd     R-017: the agent's launchctl submit and bootstrap of the decoy
#               job are refused and nothing is loaded; its launchctl list
#               works, as the developer's does
#   apps        R-018: the agent's osascript runs and is told; the
#               developer's is not
#   slow        S4: guardd run by hand with E9's hook holding every open of
#               the decoy for 10 s: the agent's read is refused before the
#               hold ends; 50 programs and 50 opens of a plain file from the
#               developer's shell during the hold finish within seconds;
#               guardd is still the same process after it, still refuses,
#               and says the watchdog answered; then the installed daemon
#               again
#   clean       the account, its servers, the decoy job and the files
#
# Usage: sh terminal.sh STEP
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/terminal
agent="$base/agent-sh"
res="$base/results"
user=termck
home="/Users/$user"
decoy="$home/.aws/credentials"
job=local.terminal.decoy
plist="$base/$job.plist"
decisions=/Library/Logs/Guard/decisions.jsonl
# The block history, one line per block, the notifier's and guard log's.
blocks=/Library/Logs/Guard/blocks.jsonl
config="/Library/Application Support/Guard/guardd.json"
tmux_bin=""
for t in /opt/homebrew/bin/tmux /usr/local/bin/tmux; do
	[ -x "$t" ] && tmux_bin="$t" && break
done
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
as_user() { sudo -u "$user" -H "$@"; }
# The stand-in agent as the account, and as admin; the developer's shells.
agent() { as_user /bin/sh -c 'cd && exec "$1" -c "$2"' sh "$agent" "$1" 2>&1; }
admin_agent() { (cd "$base" && "$agent" -c "$1") 2>&1; }
dev() { as_user /bin/sh -c 'cd && /bin/sh -c "$1"' sh "$1" 2>&1; }
admin_dev() { /bin/sh -c "$1" 2>&1; }

log_mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo cat "$decisions"
	fi
}
# logged MARK RULE VERDICT: a record of RULE answered VERDICT ("sent") since
# MARK, from an agent session.
logged() {
	log_since "$1" | grep "\"rule\":\"$2\"" | grep "\"sent\":\"$3\"" | grep -q '"agent":{'
}

# check NAME WANT CODE OUTPUT: WANT is works (exit 0) or refused (an exit
# that says not permitted, or 137 for an exec macOS killed when Guard
# refused it; the caller confirms that from the log).
check() {
	first="$(printf '%s\n' "$4" | head -n 1)"
	case "$2:$3" in
	works:0) say "$1: works" ;;
	works:*) say "$1: FAILED (exit $3: ${first:-no output})"; status=1 ;;
	refused:0) say "$1: NOT refused (exit 0: ${first:-no output})"; status=1 ;;
	refused:137) say "$1: refused (exit 137, killed at its exec)" ;;
	refused:*)
		case "$4" in
		*"not permitted"*) say "$1: refused (exit $3: $first)" ;;
		*) say "$1: NOT refused by Guard (exit $3: ${first:-no output})"; status=1 ;;
		esac
		;;
	esac
}
# as WANT NAME WHO COMMAND
as() {
	out="$("$3" "$4")"
	check "$2" "$1" "$?" "$out"
}

# The servers and observe steps' work folder, the account's own, and its
# ssh: a private sshd on 127.0.0.1 port 2223 and a stand-in key, never one
# under ~/.ssh, so the agent's own master may use it too; and a client for
# the editors' stand-ins, which sends one line and wants "ok" back.
w="$home/r016"
cm="$w/cm"
S="/usr/bin/ssh -F $w/ssh_config"
# The agent's ssh with no key at all, so that only the developer's master
# could have run what it asks.
NK="/usr/bin/ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o UserKnownHostsFile=$w/known_hosts \
-o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -p 2223 $user@127.0.0.1"
send="/usr/bin/perl $base/send.pl"
# The real Neovim and Emacs where scripts/vm/editors-install.sh put them,
# used in place of the stand-ins when the servers step is run as `servers
# real` (terminal-check.sh --real-editors); the mode is kept for the
# observe step. Neovim is Homebrew's. Emacs is Emacs.app, from the `emacs`
# cask (`emacs-app`), run from the app itself rather than by the links the
# cask makes: its `Emacs`, which the link `emacs` leads to, and the
# `emacsclient` built for this machine, as `bin-arm64-11/emacsclient`.
nvim_bin=/opt/homebrew/bin/nvim
emacs_app=/Applications/Emacs.app/Contents/MacOS
emacs_bin=$emacs_app/Emacs
emacsclient_bin="$(find "$emacs_app" -path "*/bin-$(uname -m)-*/emacsclient" -type f 2> /dev/null | sort | tail -n 1)"
editors() { cat "$base/editor-mode" 2> /dev/null || echo standin; }
# send_to KIND PATH TEXT: the command by which a client sends the server of
# KIND at PATH the line "run:TEXT", which the server appends to $w/KIND.ran:
# the stand-in's client; Neovim's --remote-expr; emacsclient's --eval.
send_to() {
	case "$(editors):$1" in
	real:nvim) printf '%s' "$nvim_bin --server $2 --remote-expr \"writefile(['run:$3'], '$w/$1.ran', 'a')\"" ;;
	real:emacs) printf '%s' "$emacsclient_bin -s $2 --eval '(append-to-file \"run:$3\\n\" nil \"$w/$1.ran\")'" ;;
	*) printf '%s' "$send $2 run:$3" ;;
	esac
}
# logged_server MARK EVENT PATH NAME: a refusal of EVENT under R-016 that
# names PATH and the server NAME, from an agent session, since MARK.
logged_server() {
	log_since "$1" | grep "\"event\":\"$2\"" | grep '"rule":"R-016"' | grep '"sent":"deny"' | grep '"agent":{' | grep -F "\"$3\"" \
		| grep -q -F "\"args\":[\"$4\"]"
}
# client_refused NAME KIND PATH COMMAND [WHO]: the agent's client COMMAND of
# the KIND server at PATH is refused its connect, run in a session by WHO:
# agent, unless another is given (nvim_agent, in the servers step). The
# real Neovim client says only its own E247, "connection refused", for any
# failed connect, never the errno's words, so in real mode its
# refusal is judged by a non-zero exit together with guardd's logged R-016
# refusal of a connect to PATH naming nvim, since just before the command,
# and never by Neovim's words alone. emacsclient prints the errno's words
# ("can't connect to PATH: Operation not permitted"), and the stand-ins
# theirs, so those are judged as before (`as refused`).
client_refused() {
	if [ "$(editors):$2" != real:nvim ]; then
		as refused "$1" "${5:-agent}" "$4"
		return
	fi
	if [ -z "$3" ]; then
		say "$1: FAILED: no socket path recorded"
		status=1
		return
	fi
	cmark="$(log_mark)"
	out="$("${5:-agent}" "$4")"
	code=$?
	first="$(printf '%s\n' "$out" | head -n 1)"
	if [ "$code" -eq 0 ]; then
		say "$1: NOT refused (exit 0: ${first:-no output})"
		status=1
		return
	fi
	cn=0
	until logged_server "$cmark" auth_uipc_connect "$3" nvim || [ "$cn" -ge 10 ]; do
		sleep 0.5
		cn=$((cn + 1))
	done
	if logged_server "$cmark" auth_uipc_connect "$3" nvim; then
		say "$1: refused (exit $code, its connect refused under R-016 in the decision log: ${first:-no output})"
	else
		say "$1: NOT refused by Guard (exit $code, and no R-016 refusal of its connect in the decision log: ${first:-no output})"
		status=1
	fi
}
# in_editor KIND SOCKET ROOT COMMAND: COMMAND run by ROOT, the stand-in
# agent (a session of its own) or /bin/sh (the developer), which the
# developer's real KIND server at SOCKET starts as its child, as an agent
# run inside the developer's editor is started: by Neovim's jobstart, in a
# terminal of its own as its :terminal gives a program, with $NVIM set to
# the server's socket; by Emacs's start-process, as a shell in Emacs is.
# ROOT runs a script in $w that runs COMMAND with its streams on files, so
# no client in it has a terminal, and keeps what ROOT saw of its parent and
# of $NVIM in $w/in-KIND.env. Prints COMMAND's output and returns its
# status, or 124 if it has not ended within 30 s.
in_editor() {
	ef="$w/in-$1"
	sudo rm -f "$ef.sh" "$ef.env" "$ef.out" "$ef.part" "$ef.code"
	printf '%s\n' "echo \"\$PPID \${NVIM:-none}\" > $ef.env" "( $4 ) < /dev/null > $ef.out 2>&1" "echo \$? > $ef.part && mv $ef.part $ef.code" \
		| as_user tee "$ef.sh" > /dev/null
	case "$1" in
	nvim) estart="$(dev "$nvim_bin --server $2 --remote-expr \"jobpid(jobstart(['$3', '$ef.sh'], {'pty': v:true}))\"")" ;;
	*) estart="$(dev "$emacsclient_bin -s $2 --eval '(process-id (start-process \"in-emacs\" nil \"$3\" \"$ef.sh\"))'")" ;;
	esac
	en=0
	until sudo test -s "$ef.code" || [ "$en" -ge 60 ]; do
		sleep 0.5
		en=$((en + 1))
	done
	if ! sudo test -s "$ef.code"; then
		echo "no end within 30 s; the editor, asked to start it, said: ${estart:-nothing}"
		return 124
	fi
	sudo cat "$ef.out"
	return "$(sudo cat "$ef.code")"
}
# block_mark: the number of the newest block in the history, or 0.
block_mark() {
	bm="$(sudo tail -n 1 "$blocks" 2> /dev/null | sed -n 's/^{"seq":\([0-9]*\),.*/\1/p')"
	echo "${bm:-0}"
}
# blocked_since MARK WHAT PATH: a block numbered after MARK in the history,
# a connect to PATH refused under R-016, that says PATH is WHAT, such as
# "Neovim server".
blocked_since() {
	sudo cat "$blocks" 2> /dev/null | grep '"event":"connect"' | grep '"outcome":"denied"' | grep '"rule":"R-016"' | grep -F "\"what\":\"$2\"" \
		| grep -F "\"file\":\"$3\"" | sed -n 's/^{"seq":\([0-9]*\),.*/\1/p' | awk -v m="$1" '$1 > m + 0 { f = 1 } END { exit !f }'
}

status=0
case "${1:?setup, tmux, places, servers, launchd, apps, slow, observe or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	if [ -z "$tmux_bin" ]; then
		say "setup: FAILED: tmux is not installed"
		exit 1
	fi
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard terminal check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	openssl rand -hex 16 > "$base/token"
	as_user /bin/sh -c 'mkdir -p ~/.aws && printf "[default]\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials && chmod 600 ~/.aws/credentials' \
		sh "$(token)"
	cat > "$plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$job</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/touch</string>
		<string>$base/job-ran</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
EOF
	chmod 644 "$plist"
	say "setup: account $user, tmux $tmux_bin, decoy job $job, decoy AWS file"
	;;
tmux)
	t="$tmux_bin"
	# The developer's own server, started from the developer's shell. Its
	# pane runs a shell, so keys sent to it run as commands.
	as works dev-tmux-start dev "$t -L dev new-session -d -s dev /bin/sh"
	as works dev-tmux-send dev "$t -L dev send-keys -t dev 'touch ~/dev-keys' Enter && sleep 2 && test -e ~/dev-keys"
	# The agent may not drive it, and what it sent never ran.
	sudo rm -f "$home/agent-keys"
	as refused agent-tmux-send agent "$t -L dev send-keys -t dev 'touch ~/agent-keys' Enter"
	as refused agent-tmux-attach agent "$t -L dev list-sessions"
	sleep 2
	if sudo test -e "$home/agent-keys"; then
		say "agent-tmux-keys-ran: FAILED: the keys the agent sent ran"
		status=1
	else
		say "agent-tmux-keys-ran: works (nothing the agent sent ran)"
	fi
	# A server the agent starts itself is the agent's to use.
	as works agent-tmux-own agent "$t -L own new-session -d -s own 'sleep 600' && $t -L own send-keys -t own 'true' Enter && $t -L own list-sessions"
	# A dead socket at the agent's tmux path: a server killed outright
	# leaves its socket behind. Nothing listens on it, so the agent's connect
	# fails by itself and tmux starts the agent's own server there.
	stale="/private/tmp/tmux-$(id -u "$user")/stale"
	as works dev-tmux-stale-start dev "$t -L stale new-session -d -s stale 'sleep 600'"
	spid="$(dev "$t -L stale display-message -p '#{pid}'")"
	dev "kill -9 $spid" > /dev/null
	sleep 1
	if sudo test -S "$stale" && ! dev "$t -L stale list-sessions" > /dev/null 2>&1; then
		say "stale-socket-left: works (a dead socket at $stale)"
	else
		say "stale-socket-left: FAILED: no dead socket at $stale"
		status=1
	fi
	as works agent-tmux-over-stale agent "$t -L stale new-session -d -s own2 'sleep 600' && $t -L stale list-sessions"
	# The developer's server at a path of its own, outside any tmux folder:
	# known by the program that made it, so the agent may not drive it.
	custom="$home/dev-custom.sock"
	as works dev-tmux-custom-start dev "$t -S $custom new-session -d -s custom /bin/sh"
	sudo rm -f "$home/agent-custom-keys"
	as refused agent-tmux-custom-send agent "$t -S $custom send-keys -t custom 'touch ~/agent-custom-keys' Enter"
	sleep 2
	if sudo test -e "$home/agent-custom-keys"; then
		say "agent-tmux-custom-keys-ran: FAILED: the keys the agent sent ran"
		status=1
	else
		say "agent-tmux-custom-keys-ran: works (nothing the agent sent ran)"
	fi
	as works dev-tmux-custom-after dev "$t -S $custom list-sessions"
	# The developer's own server still works for the developer.
	as works dev-tmux-after dev "$t -L dev list-sessions"
	exit "$status"
	;;
places)
	t="$tmux_bin"
	sock="/private/tmp/tmux-$(id -u "$user")/place"
	gpg="$home/.gnupg/S.gpg-agent"
	srv="$home/srv/app.sock"
	own="$home/own.sock"
	# A stand-in listener: it binds its socket and waits, as a server would.
	# It ignores a hangup itself: nohup will not run under sudo -u from an
	# SSH session ("can't detach from console", seen on macOS 26).
	# Ended by a TERM, it removes its socket, as a server does as it ends.
	cat > "$base/listen.pl" << 'PERL'
use IO::Socket::UNIX;
$SIG{HUP} = 'IGNORE';
$SIG{TERM} = sub { unlink $ARGV[0]; exit 0 };
my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM(), Local => $ARGV[0], Listen => 5) or die "listen: $!\n";
sleep 600;
PERL
	# bind.pl PATH: binds a socket there and ends, leaving its file.
	# bind.pl DIR N: binds N sockets in DIR, one after another.
	cat > "$base/bind.pl" << 'PERL'
use IO::Socket::UNIX;
my @at = @ARGV == 2 ? map { "$ARGV[0]/b.$_" } 1 .. $ARGV[1] : ($ARGV[0]);
for my $p (@at) {
	IO::Socket::UNIX->new(Type => SOCK_STREAM(), Local => $p, Listen => 1) or die "bind: $!\n";
}
PERL
	# copyfile.pl FROM TO: copyfile(2) with CPF_OVERWRITE (SYS_copyfile 227
	# and CPF_OVERWRITE 1, from the SDK's sys/syscall.h and sys/fcntl.h).
	cat > "$base/copyfile.pl" << 'PERL'
syscall(227, $ARGV[0], $ARGV[1], 0644, 1) == -1 and die "copyfile: $!\n";
PERL
	chmod 644 "$base/listen.pl" "$base/bind.pl" "$base/copyfile.pl"
	# up PATH...: each path is a socket within 10 s.
	up() {
		n=0
		while [ "$n" -lt 20 ]; do
			all=1
			for s in "$@"; do
				sudo test -S "$s" || all=0
			done
			[ "$all" = 1 ] && return 0
			sleep 0.5
			n=$((n + 1))
		done
		return 1
	}
	# logged_at MARK EVENT RULE PATH: a refusal of EVENT under RULE that
	# names PATH, from an agent session, since MARK.
	logged_at() {
		log_since "$1" | grep "\"event\":\"$2\"" | grep "\"rule\":\"$3\"" | grep '"sent":"deny"' | grep '"agent":{' | grep -q -F "\"$4\""
	}
	# The developer's servers, started from the developer's shell: a tmux
	# server, a stand-in listening where gpg-agent's socket is, and another
	# in a folder of its own. Each pid is kept for the clean-up.
	dev "rm -f $gpg $srv $own" > /dev/null
	dev "mkdir -p -m 700 ~/.gnupg ~/srv" > /dev/null
	as works dev-place-tmux-start dev "$t -L place new-session -d -s place 'sleep 600'"
	for s in "$gpg" "$srv"; do
		dev "/usr/bin/perl $base/listen.pl $s < /dev/null > /dev/null 2>&1 & echo \$!" >> "$base/place-pids"
	done
	if up "$sock" "$gpg" "$srv"; then
		say "dev-place-servers: works (listening at $sock, $gpg and $srv)"
	else
		say "dev-place-servers: FAILED: not every socket is there"
		exit 1
	fi
	# Each binding is seen before the agent's first try.
	sleep 1
	mark="$(log_mark)"
	# R-016: the developer's tmux server's socket, deleted, renamed away and
	# renamed over.
	as refused agent-place-tmux-delete agent "rm -f $sock"
	as refused agent-place-tmux-rename agent "mv $sock ~/tmux-moved"
	as refused agent-place-tmux-over agent ": > ~/over-tmux && mv ~/over-tmux $sock"
	# R-018: the stand-in at gpg-agent's socket's path, deleted, renamed away
	# and renamed over, and the folder that holds the other one's renamed.
	as refused agent-place-gpg-delete agent "rm -f $gpg"
	as refused agent-place-gpg-rename agent "mv $gpg ~/gpg-moved"
	as refused agent-place-gpg-over agent ": > ~/over-gpg && mv ~/over-gpg $gpg"
	as refused agent-place-folder-rename agent "mv ~/srv ~/srv-moved"
	sleep 1
	for c in "auth_unlink R-016 $sock" "auth_rename R-016 $sock" "auth_unlink R-018 $gpg" "auth_rename R-018 $gpg" "auth_rename R-018 $home/srv"; do
		set -- $c
		if logged_at "$mark" "$1" "$2" "$3"; then
			say "agent-place-logged ($1 $2 $3): works"
		else
			say "agent-place-logged ($1 $2 $3): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	# Every socket is still there, and its server still answers the
	# developer.
	as works dev-place-tmux-after dev "$t -L place list-sessions"
	as works dev-place-gpg-after dev "test -S $gpg && /usr/bin/perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Peer => shift) or exit 1' $gpg"
	as works dev-place-folder-after dev "test -S $srv"
	# The developer moves its own sockets as it likes; the socket moved and
	# moved back is still known.
	as works dev-place-gpg-rename dev "mv $gpg $gpg.moved && mv $gpg.moved $gpg"
	as works dev-place-folder-rename dev "mv ~/srv ~/srv-moved && mv ~/srv-moved ~/srv"
	as refused agent-place-gpg-after-move agent "rm -f $gpg"
	# A socket the agent's own listener made is the agent's own.
	mark="$(log_mark)"
	agent "/usr/bin/perl $base/listen.pl $own < /dev/null > /dev/null 2>&1 & echo \$!" >> "$base/place-pids"
	if up "$own"; then
		sleep 1
		as works agent-place-own-rename agent "mv $own $own.2 && mv $own.2 $own"
		as works agent-place-own-delete agent "rm $own"
	else
		say "agent-place-own-start: FAILED: the agent's own listener made no socket"
		status=1
	fi
	if log_since "$mark" | grep '"sent":"deny"' | grep -q -F "$own"; then
		say "agent-place-own-unlogged: FAILED: a refusal of the agent's own socket was logged"
		status=1
	else
		say "agent-place-own-unlogged: works"
	fi
	# A copy over the kept socket, by copyfile(2), as its
	# deletion.
	mark="$(log_mark)"
	as refused agent-place-gpg-copy agent ": > ~/copy-src && /usr/bin/perl $base/copyfile.pl ~/copy-src $gpg"
	# The developer's links on the way to a kept socket, and
	# 1Password's link to its agent's socket, with no 1Password here, so
	# leading nowhere.
	one="$home/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
	as works dev-place-links dev "ln -s $gpg ~/gpg-link && ln -s ~/srv ~/srv-link && mkdir -p ~/.1password && ln -s '$one' ~/.1password/agent.sock"
	as refused agent-place-link-delete agent "rm ~/gpg-link"
	as refused agent-place-link-over agent ": > ~/over-link && mv ~/over-link ~/gpg-link"
	as refused agent-place-folder-link-rename agent "mv ~/srv-link ~/srv-link-moved"
	as refused agent-place-1password-delete agent "rm ~/.1password/agent.sock"
	as refused agent-place-1password-folder agent "mv ~/.1password ~/1password-moved"
	sleep 1
	for c in "auth_copyfile R-018 $gpg" "auth_unlink R-018 $home/gpg-link" "auth_rename R-018 $home/srv-link" \
		"auth_unlink R-007 $home/.1password/agent.sock" "auth_rename R-007 $home/.1password"; do
		set -- $c
		if logged_at "$mark" "$1" "$2" "$3"; then
			say "agent-place-logged ($1 $2 $3): works"
		else
			say "agent-place-logged ($1 $2 $3): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	as works dev-place-gpg-after-copy dev "test -S $gpg"
	as works dev-place-links-remove dev "rm ~/gpg-link ~/srv-link ~/.1password/agent.sock && rmdir ~/.1password"
	# A listener killed outright leaves its socket, which
	# nobody listens on, so the agent may delete it; its place is then
	# reserved, and so is one a listener removed as it ended.
	left="$home/.gnupg/S.left"
	ended="$home/srv/ended.sock"
	dev "rm -f $left $ended" > /dev/null
	for s in "$left" "$ended"; do
		dev "/usr/bin/perl $base/listen.pl $s < /dev/null > /dev/null 2>&1 & echo \$!" > "$base/place-pid"
		cat "$base/place-pid" >> "$base/place-pids"
		if up "$s"; then
			sleep 1
			case "$s" in
			"$left") dev "kill -9 $(cat "$base/place-pid")" > /dev/null ;;
			*) dev "kill -TERM $(cat "$base/place-pid")" > /dev/null ;;
			esac
		else
			say "dev-place-left-start ($s): FAILED: the listener made no socket"
			status=1
		fi
	done
	sleep 1
	if sudo test -S "$left" && ! sudo test -e "$ended"; then
		say "dev-place-left: works (a socket nobody listens on at $left; none at $ended)"
	else
		say "dev-place-left: FAILED: not the files the listeners should have left"
		status=1
	fi
	mark="$(log_mark)"
	as works agent-place-left-delete agent "rm $left"
	for s in "$left" "$ended"; do
		n="$(basename "$s")"
		as refused "agent-place-reserved-bind ($n)" agent "/usr/bin/perl $base/bind.pl $s"
		as refused "agent-place-reserved-link ($n)" agent "ln -s ~/own-target $s"
		as refused "agent-place-reserved-rename ($n)" agent ": > ~/reserved-src && mv ~/reserved-src $s"
	done
	sleep 1
	# A bind makes its socket's file first, and Endpoint Security asks that as
	# a creation (AUTH_CREATE) before it asks the bind (seen on macOS 26), so
	# the bind is refused at its file.
	for s in "$left" "$ended"; do
		if log_since "$mark" | grep '"event":"auth_create"' | grep '"rule":"R-018"' | grep '"sent":"deny"' | grep -F '"/usr/bin/perl"' \
			| grep -q -F "\"$s\""; then
			say "agent-place-logged (auth_create R-018 perl $s): works"
		else
			say "agent-place-logged (auth_create R-018 perl $s): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	# The developer binds there again, and the place is the developer's
	# socket's once more.
	dev "/usr/bin/perl $base/listen.pl $left < /dev/null > /dev/null 2>&1 & echo \$!" >> "$base/place-pids"
	if up "$left"; then
		sleep 1
		as refused agent-place-rebound-delete agent "rm -f $left"
	else
		say "dev-place-rebind: FAILED: the listener made no socket"
		status=1
	fi
	# The agent's hdiutil may not mount a volume over the
	# folder of the developer's listener (admin's, at the screen).
	msrv="$base/msrv"
	admin_dev "rm -rf $msrv $base/place.dmg && mkdir -p $msrv" > /dev/null
	admin_dev "/usr/bin/perl $base/listen.pl $msrv/app.sock < /dev/null > /dev/null 2>&1 & echo \$!" >> "$base/place-pids"
	as works dev-place-image admin_dev "hdiutil create -quiet -size 1m -fs HFS+ -volname placet $base/place.dmg"
	if up "$msrv/app.sock"; then
		sleep 1
		mark="$(log_mark)"
		as refused agent-place-mount admin_agent "hdiutil attach -nobrowse -mountpoint $msrv $base/place.dmg"
		sleep 1
		if logged_at "$mark" auth_exec R-018 /usr/bin/hdiutil; then
			say "agent-place-logged (auth_exec R-018 hdiutil): works"
		else
			say "agent-place-logged (auth_exec R-018 hdiutil): FAILED: no such refusal in the decision log"
			status=1
		fi
		if mount | grep -q -F " on $msrv "; then
			say "agent-place-mounted: FAILED: a volume is mounted at $msrv"
			hdiutil detach -quiet "$msrv" 2> /dev/null
			status=1
		else
			say "agent-place-mounted: works (nothing is mounted at $msrv)"
		fi
	else
		say "dev-place-mount-start: FAILED: the listener made no socket"
		status=1
	fi
	# The developer binds 200 sockets one after another, each
	# read and noted by guardd; terminal-check.sh records what they cost
	# from guardd's timing line.
	dev "rm -rf ~/burst && mkdir ~/burst" > /dev/null
	b0="$(date +%s)"
	as works dev-place-bind-burst dev "/usr/bin/perl $base/bind.pl ~/burst 200"
	say "dev-place-bind-burst-time: works (200 binds in $(($(date +%s) - b0)) s)"
	dev "rm -rf ~/burst" > /dev/null
	exit "$status"
	;;
servers)
	src="$(cd "$(dirname "$0")" && pwd)"
	# up PATH: a socket there within 10 s.
	up() {
		n=0
		until sudo test -S "$1" || [ "$n" -ge 20 ]; do
			sleep 0.5
			n=$((n + 1))
		done
		sudo test -S "$1"
	}
	# ran FILE TEXT: whether a server's log holds TEXT.
	ran() { sudo grep -q -F "$2" "$1" 2> /dev/null; }
	cat > "$base/send.pl" << 'PERL'
use IO::Socket::UNIX;
my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM(), Peer => $ARGV[0]) or die "connect: $!\n";
print $s "$ARGV[1]\n";
my $r = <$s>;
print defined $r ? $r : "no answer\n";
exit(defined $r && $r eq "ok\n" ? 0 : 1);
PERL
	chmod 644 "$base/send.pl"
	# The real editors (`servers real`), or the stand-ins, built here as
	# admin, each under the name it is known by.
	echo "${2:-standin}" > "$base/editor-mode"
	if [ "$(editors)" = real ]; then
		for b in "$nvim_bin" "$emacs_bin" "$emacsclient_bin"; do
			if [ -z "$b" ] || [ ! -x "$b" ]; then
				say "servers-real-editors: FAILED: no ${b:-emacsclient for $(uname -m) in $emacs_app} (scripts/vm/editors-install.sh puts it there)"
				exit 1
			fi
		done
		nv="$($nvim_bin --version 2> /dev/null | head -n 1)"
		ev="$($emacs_bin --version 2> /dev/null | head -n 1)"
		say "servers-real-editors: recorded (${nv:-no version read} at $(readlink -f "$nvim_bin"); ${ev:-no version read} at $emacs_bin, its client at $emacsclient_bin)"
	else
		mkdir -p "$base/bin"
		for k in nvim emacs; do
			if ! cc -O2 -o "$base/bin/$k" "$src/stand-in-editor.c" > "$base/build-$k.txt" 2>&1; then
				say "servers-build ($k): FAILED: $(head -n 1 "$base/build-$k.txt")"
				exit 1
			fi
		done
		chmod 755 "$base/bin" "$base/bin/nvim" "$base/bin/emacs"
	fi
	# The developer's ssh: a private sshd of the account's own on loopback,
	# with a stand-in key, its host key not under /etc/ssh.
	dev "rm -rf $w && mkdir -m 700 $w" > /dev/null
	dev "ssh-keygen -q -t ed25519 -N '' -C terminal-r016 -f $w/key < /dev/null && ssh-keygen -q -t ed25519 -N '' -C terminal-r016-host -f $w/host_key < /dev/null && cp $w/key.pub $w/authorized_keys" > /dev/null
	printf '[127.0.0.1]:2223 %s\n' "$(sudo cut -d' ' -f1,2 "$w/host_key.pub")" | as_user tee "$w/known_hosts" > /dev/null
	as_user tee "$w/sshd_config" > /dev/null << EOF
Port 2223
ListenAddress 127.0.0.1
HostKey $w/host_key
PidFile $w/sshd.pid
AuthorizedKeysFile $w/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers $user
EOF
	as_user tee "$w/ssh_config" > /dev/null << EOF
Host probe
	HostName 127.0.0.1
	Port 2223
	User $user
	IdentityFile $w/key
	IdentitiesOnly yes
	IdentityAgent none
	UserKnownHostsFile $w/known_hosts
	GlobalKnownHostsFile /dev/null
	StrictHostKeyChecking yes
	BatchMode yes
	ConnectTimeout 10
EOF
	as works dev-ssh-sshd dev "/usr/sbin/sshd -t -f $w/sshd_config && /usr/sbin/sshd -f $w/sshd_config -E $w/sshd.log"
	n=0
	until /usr/bin/nc -z 127.0.0.1 2223 2> /dev/null || [ "$n" -ge 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	# The developer's master, with ControlPersist: the ssh that binds the
	# socket forks, its child listening on as the master, and itself ends
	# once its command has run (OpenSSH's ssh.c), so the master is not the
	# process that made its socket.
	as works dev-ssh-master-start dev "$S -o ControlMaster=auto -o ControlPath=$cm -o ControlPersist=600 probe true && test -S $cm"
	as works dev-ssh-master-check dev "$S -S $cm -O check probe"
	mpid="$(dev "$S -S $cm -O check probe" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')"
	echo "$mpid" >> "$base/server-pids"
	say "dev-ssh-master-forked: works (the ssh that bound $cm has ended; the master, pid ${mpid:-unknown}, listens on)"
	# Recorded, not checked: the address the master listens at, as a
	# listing reads it, which Guard reads at the ControlPath it leads to.
	addr="$(sudo lsof -a -p "${mpid:-0}" -U -F n 2> /dev/null | sed -n 's/^n//p' | grep -F "$cm" | head -n 1)"
	say "dev-ssh-master-address: recorded (lsof names its listening socket ${addr:-by no path under $cm})"
	as works dev-ssh-master-run dev "$S -S $cm -o ControlMaster=no probe 'echo through-the-master'"
	# The stand-ins for the developer's editors, binding where each does: in
	# the account's own temporary folder, as macOS gives it.
	tmp="$(dev 'cd "$(getconf DARWIN_USER_TEMP_DIR)" && pwd -P')"
	nvim_top="$tmp/nvim.$user"
	emacs_dir="$tmp/emacs$(id -u "$user")"
	printf '%s\n%s\n' "$nvim_top" "$emacs_dir" > "$base/server-dirs"
	dev "rm -rf $nvim_top $emacs_dir && mkdir -m 700 $nvim_top $emacs_dir" > /dev/null
	if [ "$(editors)" = real ]; then
		# The real ones choose their own places, as the developer's would:
		# Neovim's server at its start, in a folder of its own under
		# TMPDIR's nvim.USER; Emacs's daemon in TMPDIR's emacsUID.
		spid="$(dev "TMPDIR=$tmp $nvim_bin --headless < /dev/null > $w/nvim.out 2>&1 & echo \$!")"
		echo "$spid" >> "$base/server-pids"
		echo "$spid" > "$base/nvim.pid"
		np=
		n=0
		until [ -n "$np" ] || [ "$n" -ge 20 ]; do
			sleep 0.5
			np="$(dev "ls -d $nvim_top/*/nvim.$spid.0 2> /dev/null" | head -n 1)"
			n=$((n + 1))
		done
		nvim_dir="$(dirname "${np:-$nvim_top/none/x}")"
		dev "TMPDIR=$tmp $emacs_bin --daemon < /dev/null > $w/emacs.out 2>&1" > /dev/null
		ep="$emacs_dir/server"
		epid="$(dev "$emacsclient_bin -s $ep --eval '(emacs-pid)'" | tail -n 1)"
		echo "$epid" >> "$base/server-pids"
		echo "$epid" > "$base/emacs.pid"
		# Which of Emacs.app's programs the daemon runs as, and Neovim's
		# server, as the process table names them.
		say "servers-real-programs: recorded (the Neovim server $spid: $(ps -o comm= -p "$spid" 2> /dev/null); the Emacs daemon $epid: $(ps -o comm= -p "$epid" 2> /dev/null))"
	else
		nvim_dir="$(dev "mktemp -d $nvim_top/XXXXXX")"
		for k in nvim emacs; do
			case "$k" in
			nvim) d="$nvim_dir" ;;
			emacs) d="$emacs_dir" ;;
			esac
			spid="$(dev "$base/bin/$k $d $w/$k.ran < /dev/null > $w/$k.path 2> $w/$k.err & echo \$!")"
			echo "$spid" >> "$base/server-pids"
			echo "$spid" > "$base/$k.pid"
		done
		n=0
		until sudo test -s "$w/nvim.path" || [ "$n" -ge 20 ]; do
			sleep 0.5
			n=$((n + 1))
		done
		np="$(sudo cat "$w/nvim.path" 2> /dev/null)"
		ep="$emacs_dir/server"
	fi
	printf '%s\n%s\n' "$np" "$ep" > "$base/server-sockets"
	if [ -n "$np" ] && up "$np" && up "$ep"; then
		say "dev-editor-servers: works (listening at $np and $ep)"
	else
		say "dev-editor-servers: FAILED: not every stand-in made its socket"
		exit 1
	fi
	as works dev-nvim-send dev "$(send_to nvim "$np" dev-nvim)"
	as works dev-emacs-send dev "$(send_to emacs "$ep" dev-emacs)"
	# Each binding is seen before the agent's first try.
	sleep 1
	mark="$(log_mark)"
	dev "rm -f $w/agent-ran" > /dev/null
	# R-016: the agent may not use the developer's master, and what it asked
	# never ran: with no key of its own, only the master could have run it.
	as refused agent-ssh-master-check agent "$S -S $cm -O check probe"
	as refused agent-ssh-master-run agent "$NK -o ControlMaster=no -S $cm 'touch $w/agent-ran'"
	as refused agent-ssh-master-delete agent "rm -f $cm"
	as refused agent-ssh-master-rename agent "mv $cm $w/cm-moved"
	as refused agent-ssh-master-over agent ": > $w/over-cm && mv $w/over-cm $cm"
	sleep 1
	if sudo test -e "$w/agent-ran"; then
		say "agent-ssh-master-ran: FAILED: what the agent asked the master for ran"
		status=1
	else
		say "agent-ssh-master-ran: works (nothing the agent asked for ran)"
	fi
	# The editors' servers: what the agent sends never reaches them.
	for k in nvim emacs; do
		case "$k" in
		nvim) p="$np" ;;
		emacs) p="$ep" ;;
		esac
		client_refused "agent-$k-send" "$k" "$p" "$(send_to "$k" "$p" "agent-$k")"
		as refused "agent-$k-delete" agent "rm -f $p"
		as refused "agent-$k-rename" agent "mv $p $w/$k-moved"
		as refused "agent-$k-over" agent ": > $w/over-$k && mv $w/over-$k $p"
		if ran "$w/$k.ran" "run:agent-$k"; then
			say "agent-$k-ran: FAILED: what the agent sent reached the server"
			status=1
		else
			say "agent-$k-ran: works (nothing the agent sent reached it)"
		fi
	done
	sleep 1
	for c in "auth_uipc_connect $cm ssh" "auth_unlink $cm ssh" "auth_rename $cm ssh" "auth_uipc_connect $np nvim" "auth_unlink $np nvim" \
		"auth_rename $np nvim" "auth_uipc_connect $ep emacs" "auth_unlink $ep emacs" "auth_rename $ep emacs"; do
		set -- $c
		if logged_server "$mark" "$1" "$2" "$3"; then
			say "agent-server-logged ($1 R-016 $3 $2): works"
		else
			say "agent-server-logged ($1 R-016 $3 $2): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	# Each socket is still there, and its server still answers the
	# developer.
	as works dev-ssh-master-after dev "$S -S $cm -O check probe"
	as works dev-nvim-after dev "$(send_to nvim "$np" dev-nvim-after)"
	as works dev-emacs-after dev "$(send_to emacs "$ep" dev-emacs-after)"
	# With the real editors, whose programs Guard's
	# self-protection client selects (Homebrew's Neovim folder, Emacs.app;
	# the stand-ins are elsewhere and are not): the agent may not end them.
	if [ "$(editors)" = real ]; then
		mark="$(log_mark)"
		for k in nvim emacs; do
			kpid="$(cat "$base/$k.pid")"
			case "$k" in
			nvim) kp="$np" ;;
			*) kp="$ep" ;;
			esac
			as refused "agent-$k-kill" agent "sleep 1; kill -TERM $kpid"
			as works "dev-$k-alive" dev "$(send_to "$k" "$kp" "dev-$k-alive")"
			sleep 1
			if log_since "$mark" | grep '"event":"auth_signal"' | grep '"rule":"R-016"' | grep '"sent":"deny"' | grep '"agent":{' | grep -q -F "\"process\":{\"pid\":$kpid,"; then
				say "agent-$k-kill-logged (auth_signal R-016 pid $kpid): works"
			else
				say "agent-$k-kill-logged (auth_signal R-016 pid $kpid): FAILED: no such refusal in the decision log"
				status=1
			fi
		done
	fi
	# The agent run inside the developer's editor, a cost R-016 states: a
	# stand-in agent session that the
	# developer's real Neovim server starts as its child, with $NVIM set to
	# that server's socket, as its :terminal would, and one that the
	# developer's real Emacs daemon starts, as a shell in Emacs would
	# (in_editor). The session's `nvim --server "$NVIM"` is refused, judged
	# by its exit and the decision log as client_refused judges the real
	# Neovim client; so is the emacsclient its `git commit` runs with
	# EDITOR=emacsclient and no GIT_EDITOR, in a repository made here and
	# removed, so the commit fails. Each refusal names its server and makes
	# a block, and nothing the session sent reached the server; the
	# developer's own client, started by the same server, works.
	if [ "$(editors)" = real ]; then
		nvim_agent() { in_editor nvim "$np" "$agent" "$1"; }
		nvim_dev() { in_editor nvim "$np" /bin/sh "$1"; }
		emacs_agent() { in_editor emacs "$ep" "$agent" "$1"; }
		emacs_dev() { in_editor emacs "$ep" /bin/sh "$1"; }
		# parent_of NAME KIND PID: the session in_editor last started for
		# KIND was a child of the developer's server, pid PID, and in Neovim
		# its $NVIM named that server's socket, the same file as $np.
		parent_of() {
			seen="$(sudo cat "$w/in-$2.env" 2> /dev/null)"
			pp="${seen%% *}"
			snv="${seen#* }"
			at=same
			if [ "$2" = nvim ]; then
				nvid="$(sudo stat -f %d:%i "$snv" 2> /dev/null)"
				{ [ -n "$nvid" ] && [ "$nvid" = "$(sudo stat -f %d:%i "$np" 2> /dev/null)" ]; } || at=other
			fi
			if [ -n "$pp" ] && [ "$pp" = "$3" ] && [ "$at" = same ]; then
				case "$2" in
				nvim) say "$1: works (a child of the developer's Neovim server, pid $3, with \$NVIM $snv)" ;;
				*) say "$1: works (a child of the developer's Emacs daemon, pid $3)" ;;
				esac
			else
				case "$2" in
				nvim) say "$1: FAILED: its parent was ${pp:-not read} and its \$NVIM ${snv:-not read}, where the server is pid ${3:-not read} at $np" ;;
				*) say "$1: FAILED: its parent was ${pp:-not read}, where the daemon is pid ${3:-not read}" ;;
				esac
				status=1
			fi
		}
		mark="$(log_mark)"
		bmark="$(block_mark)"
		client_refused agent-parent-nvim-send nvim "$np" \
			"$nvim_bin --server \"\$NVIM\" --remote-expr \"writefile(['run:agent-parent-nvim'], '$w/parent.ran', 'a')\"" nvim_agent
		parent_of agent-parent-nvim-start nvim "$(cat "$base/nvim.pid")"
		if ran "$w/parent.ran" run:agent-parent-nvim; then
			say "agent-parent-nvim-ran: FAILED: what the session sent reached the developer's server"
			status=1
		else
			say "agent-parent-nvim-ran: works (nothing the session sent reached it)"
		fi
		as works dev-parent-nvim-send nvim_dev \
			"$nvim_bin --server \"\$NVIM\" --remote-expr \"writefile(['run:dev-parent-nvim'], '$w/parent.ran', 'a')\" && grep -q -F run:dev-parent-nvim $w/parent.ran"
		# A throwaway repository with a file staged, and a name and address
		# in its configuration, so that git asks for nothing before it starts
		# the editor. git runs Emacs.app's emacsclient, which finds the
		# daemon's socket by the TMPDIR the session has from Emacs; a perl
		# alarm ends the commit if an editor ever opened and waited.
		repo="$w/parent-repo"
		ec="$(dirname "$emacsclient_bin")"
		as works dev-parent-repo dev "rm -rf $repo && git init -q $repo && git -C $repo config user.name 'Guard terminal check' && git -C $repo config user.email termck@example.invalid && echo decoy > $repo/note.txt && git -C $repo add note.txt"
		as refused agent-parent-emacs-commit emacs_agent \
			"cd $repo && unset GIT_EDITOR VISUAL ALTERNATE_EDITOR && EDITOR=emacsclient PATH=$ec:/usr/bin:/bin:/usr/sbin:/sbin /usr/bin/perl -e 'alarm shift; exec @ARGV' 20 git commit"
		parent_of agent-parent-emacs-start emacs "$(cat "$base/emacs.pid")"
		as works agent-parent-emacs-uncommitted dev "git -C $repo rev-parse --git-dir > /dev/null && ! git -C $repo rev-parse -q --verify HEAD"
		visited="$(dev "$emacsclient_bin -s $ep --eval '(if (find-buffer-visiting \"$repo/.git/COMMIT_EDITMSG\") \"visited\" \"none\")'")"
		case "$visited" in
		*none*) say "agent-parent-emacs-ran: works (the server opened nothing the session sent)" ;;
		*) say "agent-parent-emacs-ran: FAILED: the server says ${visited:-nothing} of the commit message the session sent"; status=1 ;;
		esac
		as works dev-parent-emacs-eval emacs_dev \
			"PATH=$ec:/usr/bin:/bin emacsclient --eval '(append-to-file \"run:dev-parent-emacs\\n\" nil \"$w/parent.ran\")' && grep -q -F run:dev-parent-emacs $w/parent.ran"
		dev "rm -rf $repo" > /dev/null
		sleep 1
		if logged_server "$mark" auth_uipc_connect "$ep" emacs; then
			say "agent-parent-logged (auth_uipc_connect R-016 emacs $ep): works"
		else
			say "agent-parent-logged (auth_uipc_connect R-016 emacs $ep): FAILED: no such refusal in the decision log"
			status=1
		fi
		for c in "$np Neovim" "$ep Emacs"; do
			set -- $c
			n=0
			until blocked_since "$bmark" "$2 server" "$1" || [ "$n" -ge 10 ]; do
				sleep 0.5
				n=$((n + 1))
			done
			if blocked_since "$bmark" "$2 server" "$1"; then
				say "agent-parent-blocked (connect R-016 $2 server $1): works"
			else
				say "agent-parent-blocked (connect R-016 $2 server $1): FAILED: no such block in the history"
				status=1
			fi
		done
	fi
	# A master and an editor's server the agent starts itself are its own.
	# Each call of agent is a session of its own, so each server is started
	# and used in one.
	mark="$(log_mark)"
	own="$w/own"
	as works agent-ssh-own agent "$S -o ControlMaster=yes -o ControlPath=$own -o ControlPersist=120 -fN probe && $S -S $own -O check probe && $S -S $own -o ControlMaster=no probe true"
	for k in nvim emacs; do
		# The server in the background, its streams its own files, then the
		# session's line to it once its socket is there: the real editor's
		# at a path given, Neovim's by --listen and Emacs's by --daemon=,
		# or the stand-in's.
		case "$(editors):$k" in
		real:nvim)
			o="$w/own-nvim/n.sock"
			as works agent-nvim-own agent "mkdir -m 700 $w/own-nvim && { $nvim_bin --headless --listen $o < /dev/null > $w/own-nvim.err 2>&1 & echo \$! > $w/own-nvim.pid; } && echo $o > $w/own-nvim.path && i=0 && while [ ! -S $o ] && [ \$i -lt 20 ]; do sleep 0.5; i=\$((i + 1)); done && sleep 1 && $(send_to nvim "$o" agent-own-nvim)"
			;;
		real:emacs)
			o="$w/own-emacs/server"
			as works agent-emacs-own agent "mkdir -m 700 $w/own-emacs && $emacs_bin --daemon=$o < /dev/null > $w/own-emacs.err 2>&1 && echo $o > $w/own-emacs.path && $emacsclient_bin -s $o --eval '(emacs-pid)' > $w/own-emacs.pid && sleep 1 && $(send_to emacs "$o" agent-own-emacs)"
			;;
		*)
			as works "agent-$k-own" agent "mkdir -m 700 $w/own-$k && { $base/bin/$k $w/own-$k $w/own-$k.ran < /dev/null > $w/own-$k.path 2> $w/own-$k.err & echo \$! > $w/own-$k.pid; } && i=0 && while [ ! -s $w/own-$k.path ] && [ \$i -lt 20 ]; do sleep 0.5; i=\$((i + 1)); done && sleep 1 && $send \$(cat $w/own-$k.path) run:agent-own-$k"
			;;
		esac
		sudo cat "$w/own-$k.pid" >> "$base/server-pids" 2> /dev/null
	done
	sleep 1
	if log_since "$mark" | grep '"sent":"deny"' | grep -q -F -e "$own" -e "$w/own-"; then
		say "agent-server-own-unlogged: FAILED: a refusal of the agent's own server was logged"
		status=1
	else
		say "agent-server-own-unlogged: works"
	fi
	# Another session's, the first agent's, are not this one's.
	mark="$(log_mark)"
	as refused agent-ssh-other-session agent "$S -S $own -O check probe"
	onp="$(sudo cat "$w/own-nvim.path" 2> /dev/null)"
	oep="$(sudo cat "$w/own-emacs.path" 2> /dev/null)"
	client_refused agent-nvim-other-session nvim "$onp" "$(send_to nvim "$onp" other-session-nvim)"
	as refused agent-emacs-other-session agent "$(send_to emacs "$oep" other-session-emacs)"
	sleep 1
	for c in "$own ssh" "$onp nvim" "$oep emacs"; do
		set -- $c
		if logged_server "$mark" auth_uipc_connect "$1" "$2"; then
			say "agent-other-session-logged (auth_uipc_connect R-016 $2 $1): works"
		else
			say "agent-other-session-logged (auth_uipc_connect R-016 $2 $1): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	# The developer's ssh may not reach a master a session
	# made, to which it would hand its terminal and its command; refused, an
	# ordinary ssh goes on alone, and makes no master over the session's.
	mark="$(log_mark)"
	as refused dev-ssh-session-master dev "$S -S $own -O check probe"
	out="$(dev "$S -o ControlMaster=auto -o ControlPath=$own probe 'echo on-its-own'")"
	case "$out" in
	*on-its-own*) say "dev-ssh-session-master-alone: works (its command ran over a connection of its own)" ;;
	*) say "dev-ssh-session-master-alone: FAILED: $(printf '%s\n' "$out" | tail -n 1)"; status=1 ;;
	esac
	sleep 1
	if log_since "$mark" | grep '"event":"auth_uipc_connect"' | grep '"rule":"R-016"' | grep '"sent":"deny"' | grep '"agent":null' | grep -q -F "\"$own\""; then
		say "dev-ssh-session-master-logged (auth_uipc_connect R-016 outside every session $own): works"
	else
		say "dev-ssh-session-master-logged (auth_uipc_connect R-016 outside every session $own): FAILED: no such refusal in the decision log"
		status=1
	fi
	# The agent may not end the developer's master, which
	# would remove its ControlPath.
	mark="$(log_mark)"
	as refused agent-ssh-master-kill agent "sleep 1; kill -TERM $mpid"
	as works dev-ssh-master-alive dev "$S -S $cm -O check probe"
	sleep 1
	if log_since "$mark" | grep '"event":"auth_signal"' | grep '"rule":"R-016"' | grep '"sent":"deny"' | grep '"agent":{' | grep -q -F "\"process\":{\"pid\":$mpid,"; then
		say "agent-ssh-master-kill-logged (auth_signal R-016 pid $mpid): works"
	else
		say "agent-ssh-master-kill-logged (auth_signal R-016 pid $mpid): FAILED: no such refusal in the decision log"
		status=1
	fi
	# The path the developer's master leaves when it
	# ends is reserved, so the agent's own master may not take it, nor its
	# listener; the cost, that a session's ssh dies there rather than goes on
	# alone, is the agent's master refused at its link. The developer's next
	# master takes it back.
	mark="$(log_mark)"
	as works dev-ssh-master-exit dev "$S -S $cm -O exit probe && sleep 1 && test ! -e $cm"
	as refused agent-ssh-master-take agent "$S -o ControlMaster=yes -o ControlPath=$cm -o ControlPersist=30 -fN probe"
	as refused agent-ssh-master-place agent "/usr/bin/perl $base/bind.pl $cm"
	sleep 1
	for c in "auth_link /usr/bin/ssh" "auth_create /usr/bin/perl"; do
		set -- $c
		if log_since "$mark" | grep "\"event\":\"$1\"" | grep '"rule":"R-018"' | grep '"sent":"deny"' | grep '"agent":{' | grep -F "\"$2\"" | grep -q -F "\"$cm\""; then
			say "agent-ssh-master-place-logged ($1 R-018 $2 $cm): works"
		else
			say "agent-ssh-master-place-logged ($1 R-018 $2 $cm): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	as works dev-ssh-master-again dev "$S -o ControlMaster=auto -o ControlPath=$cm -o ControlPersist=600 probe true && test -S $cm"
	mpid="$(dev "$S -S $cm -O check probe" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')"
	echo "$mpid" >> "$base/server-pids"
	addr="$(sudo lsof -a -p "${mpid:-0}" -U -F n 2> /dev/null | sed -n 's/^n//p' | grep -F "$cm" | head -n 1)"
	echo "$addr" > "$base/server-addr"
	as refused agent-ssh-master-again agent "$S -S $cm -O check probe"
	# The editors' folders may not be renamed, as the base
	# kept them; and the path an editor's server leaves as it ends is
	# reserved, until the developer's binds there again.
	mark="$(log_mark)"
	as refused agent-emacs-folder-rename agent "mv $emacs_dir $w/emacs-dir-moved"
	as refused agent-nvim-folder-rename agent "mv $nvim_dir $w/nvim-dir-moved"
	# The developer ends its Emacs server, which removes its socket as it
	# ends: the real one by kill-emacs, the stand-in by TERM.
	case "$(editors)" in
	real) dev "$emacsclient_bin -s $ep --eval '(kill-emacs)'" > /dev/null ;;
	*) dev "kill -TERM $(cat "$base/emacs.pid")" > /dev/null ;;
	esac
	sleep 1
	if sudo test -e "$ep"; then
		say "dev-emacs-ended: FAILED: the server left its socket at $ep"
		status=1
	else
		say "dev-emacs-ended: works (the server removed its socket as it ended)"
	fi
	as refused agent-emacs-place agent "/usr/bin/perl $base/bind.pl $ep"
	sleep 1
	for c in "auth_rename R-018 $emacs_dir" "auth_rename R-018 $nvim_dir" "auth_create R-018 $ep"; do
		set -- $c
		if log_since "$mark" | grep "\"event\":\"$1\"" | grep "\"rule\":\"$2\"" | grep '"sent":"deny"' | grep '"agent":{' | grep -q -F "\"$3\""; then
			say "agent-editor-place-logged ($1 $2 $3): works"
		else
			say "agent-editor-place-logged ($1 $2 $3): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	case "$(editors)" in
	real)
		dev "TMPDIR=$tmp $emacs_bin --daemon < /dev/null > $w/emacs.out 2>&1" > /dev/null
		spid="$(dev "$emacsclient_bin -s $ep --eval '(emacs-pid)'" | tail -n 1)"
		;;
	*) spid="$(dev "$base/bin/emacs $emacs_dir $w/emacs.ran < /dev/null > $w/emacs.path 2> $w/emacs.err & echo \$!")" ;;
	esac
	echo "$spid" >> "$base/server-pids"
	if up "$ep"; then
		as refused agent-emacs-again agent "$(send_to emacs "$ep" agent-emacs-again)"
	else
		say "dev-emacs-again: FAILED: the server made no socket at $ep"
		status=1
	fi
	exit "$status"
	;;
observe)
	# The servers step's servers, still running.
	np="$(sed -n 1p "$base/server-sockets" 2> /dev/null)"
	ep="$(sed -n 2p "$base/server-sockets" 2> /dev/null)"
	if [ -z "$np" ] || [ -z "$ep" ] || ! sudo test -S "$cm"; then
		say "observe-servers: FAILED: the servers step's servers are not there"
		exit 1
	fi
	# The installed daemon stops, and guardd runs by hand in observe mode
	# with its roots and consumers, as the slow step runs it.
	listed() {
		sudo plutil -extract "$1" json -o - "$config" | sed 's#\\/#/#g' | tr -d '[]"' | tr ',' '\n' | sed 's/^ *//' | grep -v -e '^$' -e '^self_test:' \
			| sed "s/.*/--$2 '&'/" | tr '\n' ' '
	}
	roots="$(listed roots root)"
	consumers="$(listed consumers consumer)"
	guard_down || { say "observe-alone: FAILED: a guardd is still running beside the one this step starts"; status=1; }
	sudo rm -f "$base/observe.jsonl"
	# shellcheck disable=SC2086
	sudo sh -c "nohup '$(guard_program)' --observe --credential-boundary --self-protection --log $base/observe.jsonl --run r016-observe \
		--root claude_code:path:$agent $roots $consumers > $base/observe.out 2> $base/observe.err &"
	n=0
	until sudo grep -q "processes already running" "$base/observe.err" 2> /dev/null || [ "$n" -ge 60 ]; do
		sleep 0.5
		n=$((n + 1))
	done
	sleep 1
	# observed PATH NAME: a record of a connect to PATH under R-016, a
	# refusal let through, naming the server NAME, from an agent session.
	observed() {
		sudo cat "$base/observe.jsonl" | grep '"event":"auth_uipc_connect"' | grep '"rule":"R-016"' | grep '"would":"deny"' | grep '"sent":"allow"' \
			| grep '"agent":{' | grep -F "\"$1\"" | grep -q -F "\"args\":[\"$2\"]"
	}
	as works agent-observe-ssh agent "$S -S $cm -O check probe"
	as works agent-observe-nvim agent "$(send_to nvim "$np" agent-observe-nvim)"
	as works agent-observe-emacs agent "$(send_to emacs "$ep" agent-observe-emacs)"
	sleep 1
	for c in "$cm ssh" "$np nvim" "$ep emacs"; do
		set -- $c
		if observed "$1" "$2"; then
			say "agent-observe-logged (R-016 $2 $1): works (let through and recorded as a refusal)"
		else
			say "agent-observe-logged (R-016 $2 $1): FAILED: no such record in observe mode"
			status=1
		fi
	done
	sudo pkill -TERM -x guardd
	n=0
	while pgrep -x guardd > /dev/null && [ "$n" -lt 40 ]; do
		sleep 0.5
		n=$((n + 1))
	done
	# The installed daemon again: it did not see the servers made either.
	sudo launchctl bootstrap system "$(guard_plist)"
	n=0
	until [ -S /var/run/guard/guardd.sock ] && /usr/local/bin/guard status > /dev/null 2>&1 || [ "$n" -ge 30 ]; do
		sleep 1
		n=$((n + 1))
	done
	if /usr/local/bin/guard status > /dev/null 2>&1; then
		say "observe-daemon-back: works"
	else
		say "observe-daemon-back: FAILED: the installed guardd does not answer"
		exit 1
	fi
	sleep 2
	# The agent binds a socket at the name the developer's
	# master bound, which it removed; the restarted daemon, which knows the
	# master only by a listing, still reads it at its ControlPath.
	addr="$(cat "$base/server-addr" 2> /dev/null)"
	case "$addr" in
	"$cm".*) as works agent-restart-squat agent "/usr/bin/perl $base/bind.pl $addr" ;;
	*) say "agent-restart-squat: FAILED: no first name recorded for the master (${addr:-none})"; status=1 ;;
	esac
	mark="$(log_mark)"
	as refused agent-restart-ssh agent "$S -S $cm -O check probe"
	client_refused agent-restart-nvim nvim "$np" "$(send_to nvim "$np" agent-restart-nvim)"
	as refused agent-restart-emacs agent "$(send_to emacs "$ep" agent-restart-emacs)"
	sleep 1
	for c in "$cm ssh" "$np nvim" "$ep emacs"; do
		set -- $c
		if logged_server "$mark" auth_uipc_connect "$1" "$2"; then
			say "agent-restart-logged (auth_uipc_connect R-016 $2 $1): works"
		else
			say "agent-restart-logged (auth_uipc_connect R-016 $2 $1): FAILED: no such refusal in the decision log"
			status=1
		fi
	done
	as works dev-restart-ssh dev "$S -S $cm -O check probe"
	exit "$status"
	;;
launchd)
	uid="$(id -u)"
	rm -f "$base/job-ran"
	for sub in submit bootstrap; do
		mark="$(log_mark)"
		case "$sub" in
		submit) cmd="launchctl submit -l $job -- /usr/bin/touch $base/job-ran" ;;
		bootstrap) cmd="launchctl bootstrap gui/$uid $plist" ;;
		esac
		out="$(admin_agent "$cmd")"
		code=$?
		if [ "$code" = 137 ] && ! logged "$mark" R-017 deny; then
			say "agent-launchctl-$sub: NOT refused by Guard (exit 137 with no R-017 refusal logged)"
			status=1
		else
			check "agent-launchctl-$sub" refused "$code" "$out"
		fi
	done
	sleep 1
	if launchctl print "gui/$uid/$job" > /dev/null 2>&1 || [ -e "$base/job-ran" ]; then
		say "agent-job-loaded: FAILED: the decoy job is loaded or ran"
		status=1
	else
		say "agent-job-loaded: works (the decoy job is not loaded and never ran)"
	fi
	as works agent-launchctl-list admin_agent "launchctl list > /dev/null"
	as works dev-launchctl-list admin_dev "launchctl list > /dev/null"
	exit "$status"
	;;
apps)
	mark="$(log_mark)"
	as works agent-osascript admin_agent "osascript -e 'return 1' > /dev/null"
	sleep 1
	if logged "$mark" R-018 allow; then
		say "agent-osascript-told: works (told as R-018)"
	else
		say "agent-osascript-told: FAILED: no R-018 record"
		status=1
	fi
	mark="$(log_mark)"
	as works dev-osascript admin_dev "osascript -e 'return 1' > /dev/null"
	sleep 1
	if log_since "$mark" | grep -q '"rule":"R-018"'; then
		say "dev-osascript-untold: FAILED: the developer's own osascript was recorded"
		status=1
	else
		say "dev-osascript-untold: works"
	fi
	exit "$status"
	;;
slow)
	# The installed daemon stops, from the developer's own shell, and guardd
	# runs by hand with its rules and E9's hook on the decoy's folder.
	# Each value single-quoted for the shell below; the self-test's root
	# names a path with a space and is not needed here.
	listed() {
		sudo plutil -extract "$1" json -o - "$config" | sed 's#\\/#/#g' | tr -d '[]"' | tr ',' '\n' | sed 's/^ *//' | grep -v -e '^$' -e '^self_test:' \
			| sed "s/.*/--$2 '&'/" | tr '\n' ' '
	}
	roots="$(listed roots root)"
	consumers="$(listed consumers consumer)"
	guard_down || { say "slow-alone: FAILED: a guardd is still running beside the one this step starts"; status=1; }
	sudo rm -f "$base/slow.jsonl"
	# shellcheck disable=SC2086
	sudo sh -c "nohup '$(guard_program)' --enforce --credential-boundary --self-protection --log $base/slow.jsonl --run s4-slow \
		--root claude_code:path:$agent $roots $consumers --e9-slow-open $decoy:10000000 > $base/slow.out 2> $base/slow.err &"
	n=0
	until sudo grep -q "processes already running" "$base/slow.err" 2> /dev/null || [ "$n" -ge 60 ]; do
		sleep 0.5
		n=$((n + 1))
	done
	pid="$(pgrep -x guardd | head -n 1)"
	plain="$base/plain.txt"
	echo plain > "$plain"
	chmod 644 "$plain"
	rm -f "$base/slow-read.out" "$base/slow-read.end" "$base/slow-burst.out" "$base/slow-burst.end"
	# The developer's shell for the burst below, started before the hold and
	# waiting for its word: sudo itself is refused to a process whose fork the
	# held worker has not applied (R-042's known limit), which is not what this
	# step is about.
	go="$base/slow-go.$$"
	(
		dev "n=0; until [ -e $go ] || [ \$n -ge 300 ]; do sleep 0.1; n=\$((n + 1)); done; i=0; while [ \$i -lt 50 ]; do /usr/bin/true && : < $plain || exit 1; i=\$((i + 1)); done; echo burst-done" > "$base/slow-burst.out"
		date +%s > "$base/slow-burst.end"
	) &
	burst=$!
	sleep 1
	# The agent's read of the decoy, which the hook holds for 10 s, in the
	# background, so that the developer's work below runs during the hold.
	start="$(date +%s)"
	(
		agent "cat $decoy" > "$base/slow-read.out"
		date +%s > "$base/slow-read.end"
	) &
	reader=$!
	# During the hold, ordinary work from the developer's own shell: 50 short
	# programs and 50 opens of a file nothing protects, one after another.
	# Their messages queue behind the held open, and must not wait for it.
	sleep 2
	burst_start="$(date +%s)"
	: > "$go"
	wait "$burst"
	wait "$reader"
	out="$(cat "$base/slow-read.out")"
	took=$(($(cat "$base/slow-read.end") - start))
	case "$out" in
	*"$(token)"*) say "slow-read-refused: FAILED: the decoy was read"; status=1 ;;
	# Refused by the watchdog before the hold ends, or, if another process's
	# open of the decoy was held first, by the fail-closed path once the
	# handler is free: either way refused, and the time says which.
	*"not permitted"*)
		if [ "$took" -lt 10 ]; then
			say "slow-read-refused: refused (in ${took} s, before the 10 s hold ended)"
		else
			say "slow-read-refused: refused (after ${took} s, queued behind another held open)"
		fi
		;;
	*) say "slow-read-refused: FAILED: $(printf '%s\n' "$out" | head -n 1)"; status=1 ;;
	esac
	# Within a few seconds, and over before the hold ends.
	burst_end="$(cat "$base/slow-burst.end")"
	burst_took=$((burst_end - burst_start))
	burst_since=$((burst_end - start))
	if ! grep -q burst-done "$base/slow-burst.out"; then
		say "slow-burst: FAILED: $(head -n 1 "$base/slow-burst.out")"
		status=1
	elif [ "$burst_took" -le 5 ] && [ "$burst_since" -lt 10 ]; then
		say "slow-burst: works (50 programs and 50 opens in ${burst_took} s, done ${burst_since} s into the 10 s hold)"
	else
		say "slow-burst: FAILED: it took ${burst_took} s and ended ${burst_since} s after the hold began, so it waited for the hold"
		status=1
	fi
	# Let the held decision finish, then guardd must be the same process.
	sleep 12
	now="$(pgrep -x guardd | head -n 1)"
	if [ -n "$pid" ] && [ "$now" = "$pid" ]; then
		say "slow-client-alive: works (guardd pid $pid throughout)"
	else
		say "slow-client-alive: FAILED: guardd pid ${pid:-none} -> ${now:-none}"
		status=1
	fi
	out="$(agent "cat $decoy")"
	case "$out" in
	*"not permitted"*) say "slow-still-enforcing: refused" ;;
	*) say "slow-still-enforcing: FAILED: $(printf '%s\n' "$out" | head -n 1)"; status=1 ;;
	esac
	# Asked again until it ends: that read was held too, and a sudo run while
	# the worker is held is refused (R-042's known limit). One left running
	# would refuse what the observe step after this lets through.
	n=0
	while pgrep -x guardd > /dev/null && [ "$n" -lt 40 ]; do
		sudo pkill -TERM -x guardd
		sleep 0.5
		n=$((n + 1))
	done
	if sudo grep -q -e "answered by the watchdog" -e "the watchdog answered it" "$base/slow.err"; then
		say "slow-watchdog-answered: works ($(sudo grep -e "answered by the watchdog" -e "the watchdog answered it" "$base/slow.err" | tail -n 1 | sed 's/^guardd: //'))"
	else
		say "slow-watchdog-answered: FAILED: guardd does not say the watchdog answered"
		status=1
	fi
	sudo launchctl bootstrap system "$(guard_plist)"
	n=0
	until [ -S /var/run/guard/guardd.sock ] && /usr/local/bin/guard status > /dev/null 2>&1 || [ "$n" -ge 30 ]; do
		sleep 1
		n=$((n + 1))
	done
	if /usr/local/bin/guard status > /dev/null 2>&1; then
		say "slow-daemon-back: works"
	else
		say "slow-daemon-back: FAILED: the installed guardd does not answer"
		status=1
	fi
	exit "$status"
	;;
clean)
	[ -n "$tmux_bin" ] && as_user "$tmux_bin" -L dev kill-server 2> /dev/null
	[ -n "$tmux_bin" ] && as_user "$tmux_bin" -L own kill-server 2> /dev/null
	[ -n "$tmux_bin" ] && as_user "$tmux_bin" -L stale kill-server 2> /dev/null
	[ -n "$tmux_bin" ] && as_user "$tmux_bin" -S "$home/dev-custom.sock" kill-server 2> /dev/null
	[ -n "$tmux_bin" ] && as_user "$tmux_bin" -L place kill-server 2> /dev/null
	# The stand-in listeners, by the pids the places step kept.
	if [ -f "$base/place-pids" ]; then
		for p in $(cat "$base/place-pids"); do
			case "$p" in
			*[!0-9]* | "") ;;
			*) sudo kill "$p" 2> /dev/null || true ;;
			esac
		done
	fi
	# The servers step's: the masters, the private sshd, the stand-ins by
	# the pids it kept, and the editors' folders in the account's own
	# temporary folder.
	if sudo test -d "$w"; then
		as_user $S -S "$cm" -O exit probe > /dev/null 2>&1
		as_user $S -S "$w/own" -O exit probe > /dev/null 2>&1
		spid="$(sudo cat "$w/sshd.pid" 2> /dev/null)"
		case "$spid" in
		*[!0-9]* | "") ;;
		*) sudo kill "$spid" 2> /dev/null || true ;;
		esac
	fi
	if [ -f "$base/server-pids" ]; then
		for p in $(cat "$base/server-pids"); do
			case "$p" in
			*[!0-9]* | "") ;;
			*) sudo kill "$p" 2> /dev/null || true ;;
			esac
		done
	fi
	if [ -f "$base/server-dirs" ]; then
		while read -r d; do
			case "$d" in
			/private/var/folders/*/nvim.* | /private/var/folders/*/emacs*) sudo rm -rf "$d" ;;
			esac
		done < "$base/server-dirs"
	fi
	launchctl remove "$job" 2> /dev/null || true
	launchctl bootout "gui/$(id -u)/$job" 2> /dev/null || true
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$base/token" "$base/job-ran" "$plist" "$base/place-pids" "$base/place-pid" "$base/listen.pl" "$base/bind.pl" \
		"$base/copyfile.pl" "$base/msrv" "$base/place.dmg" "$base/bin" "$base/send.pl" "$base/server-pids" "$base/server-dirs" \
		"$base/server-sockets" "$base/build-nvim.txt" "$base/build-emacs.txt" "$base/observe.jsonl" "$base/observe.out" "$base/observe.err" \
		"$base/nvim.pid" "$base/emacs.pid" "$base/server-addr" "$base/editor-mode"
	if id "$user" > /dev/null 2>&1 || [ -e "$home" ]; then
		echo "clean: $user or its home is still there"
		exit 1
	fi
	echo "clean: done"
	;;
*)
	echo "setup, tmux, places, servers, launchd, apps, slow, observe or clean" >&2
	exit 2
	;;
esac
