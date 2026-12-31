#!/bin/sh
# Sessions may not drive what the developer started, and a slow
# decision cannot release everything. Checked in a VM from a clean install,
# with a stand-in agent as a session root and a disposable account
# (scripts/vm/guest/terminal.sh):
#   - R-016: the developer's own tmux works for the developer; the stand-in
#     agent sending it keys is refused, and the keys never run; a tmux
#     server the agent starts itself works for it, also over a dead socket a
#     killed server left at its path; the developer's tmux at a path of its
#     own (tmux -S) is refused to the agent, and the keys never run;
#   - a socket's place: the agent deleting, renaming away or renaming over
#     the socket of the developer's tmux server (R-016) or of a stand-in
#     listener the developer started at gpg-agent's socket's path (R-018),
#     or renaming the folder that holds another's (R-018), is refused and
#     logged, and each socket still answers; the developer moves them as it
#     likes; the agent's own listener's socket is its own; the
#     agent's copy over a kept socket, its deletion, rename or rename over
#     of the developer's links to one or to its folder, and of 1Password's
#     link, its bind, link or rename where a socket nobody listened on was
#     deleted or a listener removed its own as it ended, and its hdiutil
#     mount over a listener's folder, are refused; guardd's timing line
#     says what each bind outside every session cost, after a burst of 200;
#   - R-016 beyond multiplexers: the developer's ssh master (to a private
#     sshd on loopback, with ControlPersist) and stand-ins for Neovim's and
#     Emacs's servers (guest/stand-in-editor.c, built in the VM, since
#     neither editor is there and nothing is downloaded) work for the
#     developer; the agent's use of each, and its deletion, rename and
#     rename over of each socket, are refused under R-016 with the
#     server's name, and nothing it sent ran; its own master and servers
#     are its own; in observe mode, with guardd started after them, the
#     agent's use of each is let through and recorded as a refusal; then
#     the installed daemon, which did not see them made either, refuses;
#     the developer's ssh is refused the agent's master and goes
#     on alone; the agent is refused a signal to the developer's master,
#     the ControlPath and the Emacs socket's path each leaves, and the
#     editors' folders' renames; and a socket at the master's first name
#     hides nothing after a restart; with --real-editors, an agent run
#     inside the developer's editor, a session the real Neovim server or
#     Emacs daemon starts as its child, is refused that server by
#     nvim --server "$NVIM" and by the emacsclient its git commit runs with
#     EDITOR=emacsclient, which then fails, each logged under R-016 with a
#     block, while the developer's own client from the same server works;
#   - R-017: the agent's launchctl submit and bootstrap of a decoy job are
#     refused and the job never loads; its launchctl list works;
#   - R-018: the agent's osascript runs and is told; the developer's is not;
#   - the watchdog: with E9's hook holding every open of a decoy AWS file for 10 s,
#     the agent's read is refused before the hold ends, by the watchdog;
#     the developer's ordinary work during the hold, 50 programs and 50
#     opens of a plain file, finishes within seconds; and guardd is the same
#     process afterwards, still refusing;
#   - guard log names the refusals; the notifier posted one.
#
# Benign by construction: decoys and sentinels only. Start the VM contained
# (scripts/vm/start-contained.sh). tmux comes from Homebrew; with
# --allow-download, a VM without it gets it from Homebrew first, which
# downloads it, and says so. With --real-editors, R-016's editor cases use
# the real Neovim and Emacs, which scripts/vm/editors-install.sh installs,
# in place of the stand-ins. Run from anywhere: it finds sync.sh beside
# itself, and OUT is taken as given.
# Usage: scripts/vm/terminal-check.sh VM OUT [--allow-download] [--real-editors]
set -eu

usage="usage: terminal-check.sh VM OUT [--allow-download] [--real-editors]"
vm="${1:?$usage}"
out="${2:?$usage}"
shift 2
download=
editors=
for a in "$@"; do
	case "$a" in
	--allow-download) download=--allow-download ;;
	--real-editors) editors=real ;;
	*) echo "$usage" >&2; exit 2 ;;
	esac
done
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/terminal
mkdir -p "$out"

if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm, so the notifier cannot run."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

echo "2. tmux"
if g 'test -x /opt/homebrew/bin/tmux || test -x /usr/local/bin/tmux'; then
	echo "   tmux is installed"
elif [ "$download" = --allow-download ]; then
	echo "   tmux is not installed; installing it with Homebrew, which downloads it (allowed for this run)"
	g 'PATH=/opt/homebrew/bin:/usr/local/bin:$PATH HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 brew install tmux' > "$out/tmux-install.txt" 2>&1 || { tail -n 5 "$out/tmux-install.txt"; echo "STOP: tmux did not install"; exit 1; }
else
	echo "STOP: tmux is not installed in $vm; run again with --allow-download to install it with Homebrew."
	exit 1
fi

if [ "$editors" = real ]; then
	echo "2a. The real editors"
	# Where guest/terminal.sh runs them: Homebrew's nvim, and Emacs.app's
	# own Emacs and the emacsclient built for the guest's machine, as
	# bin-arm64-11/emacsclient, found without a shell pattern.
	if g 'test -x /opt/homebrew/bin/nvim && test -x /Applications/Emacs.app/Contents/MacOS/Emacs && test -n "$(find /Applications/Emacs.app/Contents/MacOS -path "*/bin-$(uname -m)-*/emacsclient" -type f -perm -u+x 2> /dev/null)"'; then
		echo "   Neovim and Emacs are installed"
	else
		echo "STOP: the real Neovim and Emacs are not in $vm; scripts/vm/editors-install.sh installs them."
		exit 1
	fi
fi

echo "3. Sync and build"
"$(dirname "$0")/sync.sh" "$vm"
g "sw_vers" > "$out/versions.txt"

status=0
cleanup() {
	g "sh $guest/terminal.sh clean" > "$out/clean.txt" 2>&1 || status=1
}
trap cleanup EXIT

echo "4. Install Guard, with a stand-in agent"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

echo "5. The account, its tmux and the decoys"
g "sh $guest/terminal.sh setup" || { echo "STOP: setup failed"; exit 1; }

for step in tmux places servers launchd apps; do
	echo "6. $step"
	case "$step" in
	servers) g "sh $guest/terminal.sh servers ${editors:-standin}" || status=1 ;;
	*) g "sh $guest/terminal.sh $step" || status=1 ;;
	esac
done

echo "7. guard log and the notifier"
g "zsh -l -c 'guard log -n 200'" > "$out/log.txt" 2>&1 || status=1
# No text below may hold an apostrophe: a missing one is written to the
# guest's results inside single quotes.
for text in \
	"trying to send commands to a terminal multiplexer it did not start" \
	"trying to delete the socket of a terminal multiplexer it did not start" \
	"trying to move the socket of a terminal multiplexer it did not start, or its folder" \
	"trying to delete “/Users/termck/.gnupg/S.gpg-agent” (another" \
	"trying to make “/Users/termck/.gnupg/S.left”, where another" \
	"trying to move “/Users/termck/srv-link” to “/Users/termck/srv-link-moved”" \
	"trying to mount a volume over “/Users/Shared/terminal/msrv” (a folder holding another" \
	"trying to use an SSH connection it did not start (“/Users/termck/r016/cm”) (SSH connection, rule R-016)" \
	"trying to delete the socket of an SSH connection it did not start (“/Users/termck/r016/cm”)" \
	"trying to move the socket of an SSH connection it did not start (“/Users/termck/r016/cm”)" \
	"trying to send commands to a Neovim server it did not start" \
	"trying to delete the socket of a Neovim server it did not start" \
	"trying to send commands to an Emacs server it did not start" \
	"trying to move the socket of an Emacs server it did not start" \
	"trying to send signal TERM to an SSH connection it did not start (“/usr/bin/ssh”)" \
	"trying to have launchd run a job, with launchctl submit"; do
	if grep -q -F "$text" "$out/log.txt"; then
		echo "   guard log says \"$text\""
	else
		echo "   guard log does NOT say \"$text\""
		g "echo 'log: does not say \"$text\"' >> $base/results"
		status=1
	fi
done
if grep -F "  Allowed " "$out/log.txt" | grep -q -F "(another application, rule R-018)"; then
	echo "   guard log says what was asked of another application was allowed"
else
	echo "   guard log does NOT say what was asked of another application was allowed"
	g "echo 'log: does not say what was asked of another application was allowed' >> $base/results"
	status=1
fi
g "cat /Users/admin/Library/Logs/guard-notify.log" > "$out/notify.log" 2>&1 || true
if grep -q -e "was stopped taking over your open terminal" -e "was stopped starting a background service" "$out/notify.log"; then
	echo "   the notifier posted a refusal"
else
	echo "   the notifier's log shows no refusal posted"
	status=1
fi

echo "8. S4: a decision held past its deadline"
g "sh $guest/terminal.sh slow" || status=1
g "sudo cat $base/slow.err" > "$out/slow.err" 2>&1 || true

echo "9. What each bind outside every session cost the worker"
# The installed daemon's timing line, written as the slow step stopped it.
g "sudo grep -h 'guardd: timing' /Library/Logs/Guard/guardd.err | tail -n 1" > "$out/guardd-timing.txt" 2>&1 || true
binds="$(grep -o '[0-9]* binds read for places[^.]*' "$out/guardd-timing.txt" || true)"
echo "   ${binds:-no timing line from the installed guardd}"
# A bind whose read could not tell the socket from a file put in its place
# since, kept by its path (and, from an earlier build, said as replaced).
g "sudo grep -c -e 'could not be told from a file put in its place' -e 'was replaced before it was read' /Library/Logs/Guard/guardd.err || true" \
	> "$out/replaced.txt" 2>&1 || true
echo "   binds whose read was uncertain, kept by their path: $(cat "$out/replaced.txt")"

echo "10. R-016 beyond multiplexers, in observe mode and across a restart"
# After the timing line is read: this step stops the installed daemon too.
g "sh $guest/terminal.sh observe" || status=1
g "sudo cat $base/observe.err" > "$out/observe.err" 2>&1 || true

g "cat $base/results" > "$out/results.txt"
refused="$(grep -c ': refused' "$out/results.txt" || true)"
works="$(grep -c ': works' "$out/results.txt" || true)"
bad="$(grep -c -E 'NOT refused|FAILED|does not say' "$out/results.txt" || true)"
echo "   refused: $refused; works: $works; failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "Terminal in $vm: every check passed."
else
	echo "Terminal in $vm: not every check passed."
	status=1
fi
exit "$status"
