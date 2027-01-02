#!/bin/sh
# Host checks of guard-setup.sh's pure parts, run on any system without
# root, installing nothing: which SSH agent an install or an upgrade makes
# (on by default wherever an account can be named, and
# an install never fails because none can be), how status names each
# state, and status's warning of a key in Guard's agent that would sign in to
# an SSH server here, with what it asks of the machine stood in for.
# guard-setup.sh is read as a library, GUARD_SETUP_LIB=1, so that it
# runs no command. Each case prints "pass:" or "FAIL:"; the exit status is
# the failures' count, capped at 1.
set -u
here=$(dirname "$0")
GUARD_SETUP_LIB=1
# shellcheck source=packaging/linux/guard-setup.sh
. "$here/guard-setup.sh"
fails=0

# want GOT WANTED DESCRIPTION
want() {
	if [ "$1" = "$2" ]; then
		printf 'pass: %s\n' "$3"
	else
		printf 'FAIL: %s: want %s, got %s\n' "$3" "$2" "$1"
		fails=$((fails + 1))
	fi
}

# has TEXT WORDS DESCRIPTION: TEXT holds WORDS.
has() {
	case $1 in
	*"$2"*) printf 'pass: %s\n' "$3" ;;
	*)
		printf 'FAIL: %s: %s does not hold %s\n' "$3" "$1" "$2"
		fails=$((fails + 1))
		;;
	esac
}

# bad WORDS: a fault found, said and counted.
bad() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

echo "== which SSH agent an install makes"
want "$(agent_choice install 1000 yes no)" 1000 "through sudo from a developer's account: that account's"
want "$(agent_choice install '' no no)" unnamed "no SUDO_UID, as under an unattended apt: none made, on by default"
want "$(agent_choice install 0 yes no)" unnamed "SUDO_UID root's, as from a root shell through sudo: none made"
want "$(agent_choice install 1000 no no)" unnamed "SUDO_UID naming no account: none made"
want "$(agent_choice install 10x0 yes no)" unnamed "SUDO_UID that is not a number: none made"
want "$(agent_choice install-off 1000 yes 1000)" no "--no-ssh-agent: off, whatever sudo names"
want "$(agent_choice install 1001 yes 1000)" 1001 "install again from another account: that account's, the choice given now"
want "$(agent_choice install '' no 1000)" 1000 "install again with none named, as under an unattended apt: the agent recorded kept, its keys with it"
want "$(agent_choice install 0 yes 1000)" 1000 "install again from a root shell through sudo: the agent recorded kept"

echo "== which SSH agent an upgrade keeps"
want "$(agent_choice upgrade 1001 yes 1000)" 1000 "an agent recorded for an account: kept for it, whoever runs the upgrade"
want "$(agent_choice upgrade 1001 yes no)" no "turned off: kept off"
want "$(agent_choice upgrade 1001 yes unnamed)" 1001 "on by default with none named, now through sudo from an account: that account's"
want "$(agent_choice upgrade '' no unnamed)" unnamed "on by default with none named, and still none: none made"

echo "== the state status names"
has "$(agent_state_text 1000)" "uid 1000" "on: names the account"
has "$(agent_state_text no)" "--no-ssh-agent" "off: says how it was turned off"
has "$(agent_state_text unnamed)" "ssh-agent enable --user" "none named: says how to turn it on for an account"
has "$(agent_state_text unnamed)" "not protected" "none named: says that keys are not protected meanwhile"

echo "== a key in Guard's agent that would sign in to this machine"
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
k1=AAAAC3NzaC1lZDI1NTE5AAAAIK1stand1nKeyOneForTheHostTestOnly0000000
k2=AAAAC3NzaC1lZDI1NTE5AAAAIK2stand1nKeyTwoForTheHostTestOnly0000000
keys=$(printf 'ssh-ed25519 %s dev@laptop\nssh-ed25519 %s\n' "$k1" "$k2")
printf 'from="10.0.0.0/8",no-pty ssh-ed25519 %s someone\n' "$k1" > "$tmp/with-options"
printf '# ssh-ed25519 %s dev@laptop\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther other\n' "$k1" > "$tmp/commented"
printf 'ssh-ed25519 %sX longer\n' "$k1" > "$tmp/longer"
printf 'ssh-ed25519 %s\n' "$k2" > "$tmp/no-comment"
want "$(authorized_matches "$keys" "$tmp/with-options")" "$(printf 'dev@laptop\t%s' "$tmp/with-options")" "a key the agent holds, behind options: named by its comment, with the file"
want "$(authorized_matches "$keys" "$tmp/commented")" "" "a key only in a comment line, and another key: no match"
want "$(authorized_matches "$keys" "$tmp/longer")" "" "a blob that only begins with the agent's key: no match"
want "$(authorized_matches "$keys" "$tmp/no-comment")" "$(printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...\t%s' "$tmp/no-comment")" "a key with no comment: named by its type and the start of its blob"
want "$(authorized_matches "The agent has no identities." "$tmp/with-options")" "" "an agent with no keys: no match"
want "$(authorized_matches "$keys" "$tmp/not-there")" "" "no such file: no match, and no error"
want "$(authorized_files_of dev /home/dev 1000 .ssh/authorized_keys .ssh/authorized_keys2)" "$(printf '/home/dev/.ssh/authorized_keys\n/home/dev/.ssh/authorized_keys2')" "sshd's default files, under the home"
want "$(authorized_files_of dev /home/dev 1000 '%h/.ssh/keys' '/etc/ssh/keys/%u' '/srv/%U/k%%' none)" "$(printf '/home/dev/.ssh/keys\n/etc/ssh/keys/dev\n/srv/1000/k%%')" "sshd's tokens %h, %u, %U and %%, and none"
w=$(local_sign_in_text "dev@laptop" /home/dev/.ssh/authorized_keys)
has "$w" "dev@laptop" "the warning names the key"
has "$w" "/home/dev/.ssh/authorized_keys" "the warning names the file"
has "$w" "a session able to steer its own ssh could sign in here" "the warning says what a session could do"
has "$w" "a shell outside the session" "the warning says where that leads"
has "$w" "Turning off the SSH server, or removing that key from /home/dev/.ssh/authorized_keys, closes it" "the warning says how to close it"

# The whole check, with what it asks of the machine stood in for: a server
# listening or not, the accounts, and the agent's answer through ssh-add.
mkdir -p "$tmp/bin" "$tmp/home/.ssh" "$tmp/other"
printf '#!/bin/sh\ncat "%s/agent-says"\nexit "$(cat "%s/agent-rc")"\n' "$tmp" "$tmp" > "$tmp/bin/ssh-add"
chmod 0755 "$tmp/bin/ssh-add"
PATH="$tmp/bin:$PATH"
SSHD=/nonexistent
timeout() {
	shift
	"$@"
}
getent() { printf 'dev:x:1000:1000::%s:/bin/sh\nnobody:x:65534:65534::/nonexistent:/bin/false\nother:x:1001:1001::%s:/bin/sh\n' "$tmp/home" "$tmp/other"; }
listening=yes
ssh_server_listening() { [ "$listening" = yes ]; }
printf '%s\n' "$keys" > "$tmp/agent-says"
echo 0 > "$tmp/agent-rc"
printf 'ssh-ed25519 %s dev@laptop\n' "$k1" > "$tmp/home/.ssh/authorized_keys"
w=$(local_sign_in_warnings 1000)
has "$w" "dev@laptop, held by Guard's SSH agent, is in $tmp/home/.ssh/authorized_keys" "a server listening and a key the agent holds authorised for an account: warned, naming both"
want "$(printf '%s\n' "$w" | grep -c .)" 1 "one warning, for the one key authorised"
listening=no
want "$(local_sign_in_warnings 1000)" "" "no server listening: no warning, the key authorised all the same"
listening=yes
rm "$tmp/home/.ssh/authorized_keys"
want "$(local_sign_in_warnings 1000)" "" "a server listening and no key the agent holds authorised: no warning"
echo "The agent has no identities." > "$tmp/agent-says"
echo 1 > "$tmp/agent-rc"
want "$(local_sign_in_warnings 1000)" "" "an agent with no keys: no warning"
: > "$tmp/agent-says"
has "$(local_sign_in_warnings 1000)" "could not be listed" "an agent that cannot be asked: said, not taken for no keys"

echo "== the work folder: every file a run writes there, cleanup removes"
# Each name the script writes in its work folder, as it spells it there;
# one left out of WORK_FILES keeps the folder in /run after every run, and
# uninstall then names it as left by a run cut short.
written=$(grep -o '\$work/[a-z][a-z.-]*' "$here/guard-setup.sh" | sed 's|.*/||' | sort -u)
missing=""
for wf_n in $written; do
	case " $WORK_FILES " in *" $wf_n "*) ;; *) missing="$missing $wf_n" ;; esac
done
want "${missing# }" "" "every name written in the work folder is in WORK_FILES"
work=$(mktemp -d "$tmp/work.XXXXXX")
wf_dir=$work
for wf_n in $written; do
	: > "$work/$wf_n"
done
cleanup
want "$([ -e "$wf_dir" ] && echo "still there, holding: $(ls -A "$wf_dir" | tr '\n' ' ')")" "" "a work folder holding every one of them is removed whole"

echo "== one developer: --developer names the SSH agent's account too, else sudo's caller for both"
want "$(agent_developer "gdev:x:1001:1001::/home/gdev:/bin/sh" 1000 yes)" "1001 yes" "--developer gdev, run through sudo from uid 1000: the agent is gdev's"
want "$(agent_developer "gdev:x:1001:1001::/home/gdev:/bin/sh" "" no)" "1001 yes" "--developer gdev from a root shell: the agent is gdev's"
want "$(agent_developer "root:x:0:0::/root:/bin/sh" 1000 yes)" "0 no" "--developer root: no developer's account, so no agent made"
want "$(agent_developer "" 1000 yes)" "1000 yes" "no --developer: sudo's caller, as before"
want "$(agent_developer "" "" no)" " no" "no --developer, from a root shell: none named, as before"
want "$(set -- $(agent_developer "gdev:x:1001:1001::/home/gdev:/bin/sh" 1000 yes); agent_choice install "$1" "$2" "")" 1001 "install with --developer gdev makes gdev's agent"
want "$(set -- $(agent_developer "gdev:x:1001:1001::/home/gdev:/bin/sh" 1000 yes); agent_choice upgrade "$1" "$2" unnamed)" 1001 "upgrade with --developer gdev makes gdev's agent where none was named"
has "$(developer_text gdev --developer)" "gdev, by --developer, for the git helper and the SSH agent" "install says whose account both are, and how it was named"
has "$(developer_text gdev "sudo's caller")" "gdev, by sudo's caller, for the git helper and the SSH agent" "or that it is sudo's caller"
has "$(developer_text "" "")" "no developer's account" "and when none is known"
want "$(developers_status gdev gdev)" "developer: gdev, for the SSH agent and the git helper" "status: one developer for both"
want "$(developers_status gdev "")" "developer: gdev for the SSH agent, none for the git helper" "status: each said where they differ"

echo "== repair-holds: the record of held files alone, the decision log beside it left in place"
d=/var/lib/guard-linux
want "$(held_dir_repair "")" keep "a folder of root's alone: kept as it is"
want "$(held_dir_repair "$d is owned by gdev, not root")" fix "a folder another account owns: put right in place, root's, mode 700, so the decision log in it stays"
want "$(held_dir_repair "$d may be written by others than root (mode 777)")" fix "a folder others may write: put right in place, the decision log in it kept"
want "$(held_dir_repair "$d is a symbolic link")" aside "a symbolic link: moved aside, what it names left as it is"
want "$(held_dir_repair "$d is not a folder")" aside "not a folder: moved aside, holding no decision log"
want "$HELD_FILES" "held held.new held.failed" "what is moved aside or removed is the record of held files and its two companions, never decisions.jsonl"

echo "== node-flag: the folders it makes in the developer's home, removed at uninstall only if it made them and they are empty"
nh=$(mktemp -d "${TMPDIR:-/tmp}/test-guard-setup-home.XXXXXX")
want "$(node_missing_folders "$nh")" ".config .config/environment.d" "a home with neither: both are made, outer first"
mkdir "$nh/.config"
want "$(node_missing_folders "$nh")" ".config/environment.d" "a home with ~/.config: environment.d alone"
mkdir "$nh/.config/environment.d"
want "$(node_missing_folders "$nh")" "" "a home with both: none"
want "$(node_made_union ".config/environment.d" ".config .config/environment.d")" ".config .config/environment.d" "made by an earlier run and now: each once, outer first"
want "$(node_made_union "" "")" "" "made by none: none"
# Uninstall: innermost first, each only if empty and no link; the runner is
# env here, runuser as the developer in the product.
node_unmake "$nh" ".config .config/environment.d" env > /dev/null
want "$([ -e "$nh/.config" ] && echo there)" "" "both made by node-flag and empty: both removed"
mkdir -p "$nh/.config/environment.d"
: > "$nh/.config/user-dirs.dirs"
node_unmake "$nh" ".config .config/environment.d" env > /dev/null
want "$([ -d "$nh/.config" ] && [ ! -e "$nh/.config/environment.d" ] && echo kept)" kept "~/.config holding the developer's own file: kept, environment.d removed"
mkdir "$nh/.config/environment.d"
node_unmake "$nh" "" env > /dev/null
want "$([ -d "$nh/.config/environment.d" ] && echo kept)" kept "folders node-flag did not make: kept, even empty"
rm -f "$nh/.config/user-dirs.dirs"
rmdir "$nh/.config/environment.d" "$nh/.config" "$nh"

echo "== Guard's BPF programs: what status says of them, and their pins removed at uninstall"
said_on=$(printf '%s\n' "guardd-linux: starts outside the session refused by Guard's BPF programs (stream, datagram, tcp, listen), pinned under /sys/fs/bpf/guard-linux; the session bus told to sessions; the bus proxy off" \
	"guardd-linux: stats held_by=cgroup outside=refusing events=1 | x")
has "$(outside_status "$said_on")" "starts outside the session: refused by Guard's BPF programs" "the stats line says refusing: refused"
has "$(outside_status "$said_on")" "the session bus told, so a session can still have the user manager start programs outside it" "and that the bus, told, is a way round them"
want "$(outside_status "$said_on" | grep -c "no session can leave")" 0 "never that no session can leave by another way"
said_bus=$(printf '%s\n' "guardd-linux: starts outside the session refused by Guard's BPF programs (stream), pinned under /x; the session bus refused to sessions; the bus proxy off" \
	"guardd-linux: stats held_by=cgroup outside=refusing events=1 | x")
has "$(outside_status "$said_bus")" "the session bus refused to sessions too" "the bus refused: said so"
# With Guard's bus proxy, the bus is refused to sessions, and they reach it
# through the proxy, which status says by the path the daemon names.
said_proxy=$(printf '%s\n' "guardd-linux: starts outside the session refused by Guard's BPF programs (stream, mark, rewrite), pinned under /x; the session bus refused to sessions; the bus proxy at /run/user/%U/guard-bus" \
	"guardd-linux: stats held_by=cgroup outside=refusing events=1 | x")
has "$(outside_status "$said_proxy")" "the session bus refused to sessions, which reach it through Guard's bus proxy at /run/user/UID/guard-bus" "the proxy in place: the bus refused, sessions sent to the proxy"
want "$(outside_status "$said_proxy" | grep -c "refused to sessions too")" 0 "and not said as the bus refused with no way to it"
want "$(outside_status "$said_bus" | grep -c "Guard's bus proxy at")" 0 "no proxy: none named"
said_signin=$(printf '%s\n' "$said_on" "guardd-linux: warning: A SESSION CAN SIGN IN TO THIS MACHINE: its connections ...: the kernel would not load the program send")
has "$(outside_status "$said_signin")" "sign-ins to this machine: NOT REFUSED; guardd-linux says: A SESSION CAN SIGN IN TO THIS MACHINE" "a group that did not load: named"
has "$(outside_status "$(printf '%s\n' "$said_on" "guardd-linux: warning: THE WAY TO GUARD'S BUS PROXY IS NOT IN PLACE: x: y")")" "the way to the bus proxy: NOT IN PLACE" "the proxy's group: named"
has "$(outside_status "$(printf '%s\n' "$said_on" "guardd-linux: warning: A SESSION'S RECEIPT OF A SOCKET ALREADY CONNECTED OR BOUND TO ANYTHING THE NAMES MAP NAMES IS NOT CAUGHT: x: y")")" "a received socket already connected to one of the names map's own entries: NOT CAUGHT" "the received group: named, never silently dropped from status"
has "$(outside_status "$(printf '%s\n' "$said_on" "guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT FREES A RECEIVED SOCKET'S MARK: x: y since last said")")" "a received socket's own mark: THE KERNEL HAS SKIPPED RUNS THAT FREE IT; guardd-linux says: THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT FREES A RECEIVED SOCKET'S MARK" "a leaked-mark skip: named, not left to the raw journal line alone"
has "$(outside_status "$(printf '%s\n' "$said_on" "guardd-linux: warning: A RECEIVED SOCKET'S MARK FOR ITS OWN LATER RE-CHECK COULD NOT BE MADE: x: y marks since the start")")" "a received socket's own later re-check: OFF for some sockets, unixrecvd already full; guardd-linux says: A RECEIVED SOCKET'S MARK FOR ITS OWN LATER RE-CHECK COULD NOT BE MADE" "a full unixrecvd: named too, the group having loaded fine regardless"
want "$(outside_status "$said_on" | grep -c "unixrecvd")" 0 "neither line said where the map never leaked or filled"
said_off=$(printf '%s\n' "guardd-linux: warning: STARTS OUTSIDE THE SESSION ARE NOT REFUSED: a session can ...: this kernel gives no BTF" \
	"guardd-linux: stats held_by=cgroup outside=NOT-REFUSED events=1 | x")
has "$(outside_status "$said_off")" "NOT REFUSED; guardd-linux says: STARTS OUTSIDE THE SESSION ARE NOT REFUSED" "the start said they are not: NOT REFUSED, with its words"
has "$(outside_status "$said_off")" "this kernel gives no BTF" "and why"
has "$(outside_status "guardd-linux: starts outside the session refused by Guard's BPF programs (stream), pinned under /x; the session bus told")" "refused" "no stats line yet: by the start's line"
has "$(outside_status "guardd-linux: started in 3 ms")" "has not said" "an older guardd-linux that says nothing of them: said so"
has "$(outside_status "pid 7 ran /tmp/guardd-linux: stats held_by=cgroup outside=refusing x")" "has not said" "a line that does not start as the daemon's own: not taken for one"
places_on="guardd-linux: starts outside the session refused by Guard's BPF programs (stream, made), pinned under /x; the session bus told to sessions; the bus proxy off; a session's removal and renaming of a socket made outside it refused"
has "$(places_status "$places_on")" "sockets' places: kept from a session's removal and renaming" "the start's line says the place programs run: kept"
places_off=$(printf '%s\n' "guardd-linux: starts outside the session refused by Guard's BPF programs (stream), pinned under /x; the session bus told to sessions; the bus proxy off; a session's removal and renaming of a socket made outside it NOT refused" \
	"guardd-linux: warning: A SESSION CAN TAKE THE PLACE OF A SOCKET MADE OUTSIDE IT: its removal ...: the kernel would not load the program unlink")
has "$(places_status "$places_off")" "sockets' places: NOT KEPT; guardd-linux says: A SESSION CAN TAKE THE PLACE OF A SOCKET MADE OUTSIDE IT" "the start said they are not: NOT KEPT, with its words"
has "$(places_status "$places_off")" "would not load the program unlink" "and why"
want "$(places_status "$said_on")" "" "a guardd-linux whose start says nothing of places: nothing said"
places_before=$(printf '%s\n' "guardd-linux: starts outside the session refused by Guard's BPF programs (made), pinned under /x; the session bus told to sessions; the bus proxy off; a session's removal and renaming of a socket made outside it refused, but NOT for those made before the start" \
	"guardd-linux: warning: SOCKET FILES MADE BEFORE THE START ARE NOT KEPT: a session can ...: cannot open sock_diag")
has "$(places_status "$places_before")" "NOT those made before guardd-linux started" "the survey failed: said so, not kept"
has "$(places_status "$places_before")" "cannot open sock_diag" "and why"
places_full=$(printf '%s\n' "$places_on" "guardd-linux: warning: A SOCKET'S PLACE COULD NOT BE KEPT: the place maps are full ...: 3 files or folders since the start")
has "$(places_status "$places_full")" "sockets' places: SOME NOT KEPT, the place maps full; guardd-linux says: A SOCKET'S PLACE COULD NOT BE KEPT" "a full map: said in status"
want "$(places_status "pid 7 ran /tmp/guardd-linux: warning: A SESSION CAN TAKE THE PLACE OF A SOCKET MADE OUTSIDE IT")" "" "a line that does not start as the daemon's own: not taken for one"
# R-022's rename and link programs, a group of their own: refused, or the
# group that did not load named with the daemon's words.
reads_on="guardd-linux: a script's renames, links and exchanges of the files R-022 names refused by Guard's BPF programs (readsmove, readslink), so a script's opens wait for no notes for R-022"
has "$(reads_status "$reads_on")" "scripts' renames and links of the files R-022 names: refused by Guard's BPF programs" "the start says R-022's programs run: refused"
reads_off="guardd-linux: warning: A SCRIPT CAN RENAME OR LINK THE FILES IT MAY NOT READ: an install or build script's renames ...: the kernel would not load the program readsmove"
has "$(reads_status "$reads_off")" "scripts' renames and links of the files R-022 names: NOT REFUSED; guardd-linux says: A SCRIPT CAN RENAME OR LINK THE FILES IT MAY NOT READ" "R-022's group did not load: NOT REFUSED, with its words"
has "$(reads_status "$reads_off")" "would not load the program readsmove" "and why"
want "$(reads_status "$said_on")" "" "a guardd-linux that says nothing of them: nothing said"
want "$(reads_status "pid 7 ran /tmp/guardd-linux: warning: A SCRIPT CAN RENAME OR LINK THE FILES IT MAY NOT READ")" "" "a line that does not start as the daemon's own: not taken for one"
# The same programs' test of what no session may move, which a kernel may
# refuse alone.
kept_on="guardd-linux: a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, refused by Guard's BPF programs (R-006 and each credential's rule)"
want "$(kept_status "$kept_on")" "sessions' moves of folders that hold credentials: refused by Guard's BPF programs" "the start says a session's moves of them are refused"
kept_off="guardd-linux: warning: A SESSION CAN MOVE A FOLDER THAT HOLDS CREDENTIALS: its renames ...: the kernel would not load the program readsmove"
has "$(kept_status "$kept_off")" "sessions' moves of folders that hold credentials: NOT REFUSED; guardd-linux says: A SESSION CAN MOVE A FOLDER THAT HOLDS CREDENTIALS" "the kernel would not take the test: NOT REFUSED, with its words"
has "$(kept_status "$kept_off")" "would not load the program readsmove" "and why"
kept_full=$(printf '%s\n' "$kept_on" "guardd-linux: warning: THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL: 9 names past the 16384 it holds are not kept")
has "$(kept_status "$kept_full")" "SOME NAMES NOT KEPT; guardd-linux says: THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL: 9 names" "a full map: said"
kept_room="guardd-linux: warning: THE MAP OF FOLDERS NO SESSION MAY MOVE HAS ROOM AGAIN: every name is kept"
want "$(kept_status "$(printf '%s\n' "$kept_full" "$kept_room")")" "$(kept_status "$kept_on")" "room again: no longer said"
has "$(kept_status "$(printf '%s\n' "$kept_full" "$kept_room" "guardd-linux: warning: THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL: 2 names past the 16384 it holds are not kept")")" "IS FULL: 2 names" "full once more: the last word said"
kept_unput=$(printf '%s\n' "$kept_on" "guardd-linux: warning: A FOLDER THAT HOLDS CREDENTIALS MAY BE MOVED BY A SESSION: the map of those kept could not be written whole, and is tried again: no memory")
has "$(kept_status "$kept_unput")" "SOME NOT REFUSED; guardd-linux says: A FOLDER THAT HOLDS CREDENTIALS MAY BE MOVED BY A SESSION" "a map not written whole: said"
want "$(kept_status "$(printf '%s\n' "$kept_unput" "guardd-linux: warning: THE MAP OF FOLDERS NO SESSION MAY MOVE IS WRITTEN WHOLE AGAIN")")" "$(kept_status "$kept_on")" "written whole since: no longer said"
kept_observed="guardd-linux: a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, would be refused by Guard's BPF programs, which in observe mode let it through and tell it (R-006 and each credential's rule)"
want "$(kept_status "$kept_observed")" "sessions' moves of folders that hold credentials: observed only: told, not refused" "observe mode: not said to be refused"
want "$(sed -n '/^cmd_status() {$/,/^}$/p' "$here/guard-setup.sh" | grep -c -F -x '		kept_status "$st_said"')" 1 "status asks it of the running daemon's lines"
want "$(kept_status "$reads_on")" "" "an older guardd-linux, which says nothing of them: nothing said"
want "$(kept_status "pid 7 ran /tmp/guardd-linux: warning: A SESSION CAN MOVE A FOLDER THAT HOLDS CREDENTIALS")" "" "a line that does not start as the daemon's own: not taken for one"
# How the programs run, as BPF LSM programs or as tracing programs whose
# skipped runs are counted, and any skip said.
forms_lsm="guardd-linux: Guard's BPF programs run stream, readsmove as BPF LSM programs, which the kernel runs for every call; made, gone as tracing programs, which the kernel skips ...; this kernel preempts by the lazy model"
has "$(forms_status "$forms_lsm")" "BPF programs: run stream, readsmove as BPF LSM programs" "the start's line on their forms: given"
forms_tracing="guardd-linux: Guard's BPF programs run none as BPF LSM programs, since this kernel does not run the bpf LSM; stream, made as tracing programs, which ...; this kernel preempts by the voluntary model"
has "$(forms_status "$forms_tracing")" "since this kernel does not run the bpf LSM" "no bpf LSM: said"
want "$(forms_status "$forms_tracing" | grep -c SKIPPED)" 0 "no skip said: none shown"
forms_skipped=$(printf '%s\n' "$forms_tracing" "guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT REFUSE: a tracing program's ...: stream 1 since last said" \
	"guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT REFUSE: a tracing program's ...: stream 3, rename 1 since last said")
has "$(forms_status "$forms_skipped")" "BPF programs: RUNS SKIPPED by the kernel, so calls they judge may have gone through unjudged; guardd-linux says: THE KERNEL SKIPPED GUARD'S BPF PROGRAMS THAT REFUSE" "a skip: said in status"
has "$(forms_status "$forms_skipped")" "stream 3, rename 1 since last said" "the newest count"
# made's skips apart, since they leave a socket file unkept, not a call
# let through; and --test-tracing flagged.
forms_made=$(printf '%s\n' "$forms_lsm" "guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT KEEPS SOCKET FILES: a socket file ...: made 2 since last said")
has "$(forms_status "$forms_made")" "BPF programs: made SKIPPED by the kernel, so a socket file made then may not be kept; guardd-linux says: THE KERNEL SKIPPED GUARD'S BPF PROGRAM THAT KEEPS SOCKET FILES" "made's skip: said in status"
want "$(forms_status "$forms_made" | grep -c 'RUNS SKIPPED')" 0 "and not as a refusal skipped"
forms_kept="guardd-linux: Guard's BPF programs run none as BPF LSM programs, kept as tracing programs by --test-tracing, which is for checks alone; stream as tracing programs, which ..."
has "$(forms_status "$forms_kept")" "BPF programs: KEPT AS TRACING PROGRAMS BY --test-tracing, which is for checks alone" "--test-tracing given: flagged"
want "$(forms_status "$forms_lsm" | grep -c 'test-tracing')" 0 "not given: not flagged"
# The other test-only flags flagged too.
forms_test=$(printf '%s\n' "$forms_lsm" "guardd-linux: warning: TEST ONLY: --test-connector-buffer 4096: the process events connector's buffer is 4096 bytes, so ..., which is for checks alone")
has "$(forms_status "$forms_test")" "BPF programs: GIVEN A TEST-ONLY FLAG; guardd-linux says: TEST ONLY: --test-connector-buffer 4096" "--test-connector-buffer given: flagged"
want "$(forms_status "$forms_lsm" | grep -c 'TEST-ONLY')" 0 "none given: none flagged"
forms_notlsm=$(printf '%s\n' "$forms_lsm" "guardd-linux: warning: the kernel would not take these programs as BPF LSM programs, so they run as tracing programs, whose skipped runs are counted and said (script renames): x")
has "$(forms_status "$forms_notlsm")" "BPF programs: some NOT TAKEN AS BPF LSM PROGRAMS; guardd-linux says: the kernel would not take these programs as BPF LSM programs" "a group refused as LSM programs: said"
want "$(forms_status "$said_on")" "" "a guardd-linux that says nothing of forms: nothing said"
want "$(forms_status "pid 7 ran /tmp/guardd-linux: warning: THE KERNEL SKIPPED GUARD'S BPF PROGRAMS: x")" "" "a line that does not start as the daemon's own: not taken for one"
# The session bus's choice, recorded at install and kept at upgrade, given
# to guardd-linux in its unit only when refused.
want "$(outside_flags refused)" " --session-bus refused" "--session-bus refused: given to guardd-linux"
want "$(outside_flags told)" "" "told, the default: nothing given"
want "$(outside_flags "")" "" "an install from before the choice: told"
want "$(outside_flags refused no)" " --session-bus refused" "no bus proxy installed: the choice as before"
want "$(outside_flags told no)" "" "no bus proxy installed: told, as decided"
# With Guard's bus proxy installed, guardd-linux is given its socket in each
# account's runtime folder, whatever the choice, so sessions are sent there
# and the real bus is refused to them; written %%U, since systemd reads %U
# in a unit as its own manager's uid, 0 in root's, and hands on %% as one %
# (systemd.unit(5), "Specifiers").
want "$(outside_flags told yes)" " --bus-proxy /run/user/%%U/guard-bus" "the proxy installed: guardd-linux sends sessions there, %U kept from systemd"
want "$(outside_flags "" yes)" " --bus-proxy /run/user/%%U/guard-bus" "the proxy installed, an install from before the choice: the same"
want "$(outside_flags refused yes)" " --session-bus refused --bus-proxy /run/user/%%U/guard-bus" "the proxy installed with the bus refused: both given"
BPF_PINS=$tmp/bpf/guard-linux
want "$(pins_status)" "BPF programs pinned: none" "no pins: none"
mkdir -p "$BPF_PINS"
for pf in link-stream link-datagram link-tcp link-listen map-names map-events link-tcp-new; do
	: > "$BPF_PINS/$pf"
done
has "$(pins_status)" "datagram listen stream tcp" "each program whose link is pinned, by name"
has "$(pins_status)" "go on refusing while guardd-linux is stopped" "and that they refuse with no daemon"
remove_pins > /dev/null
want "$([ -e "$BPF_PINS" ] && echo "still there: $(ls -A "$BPF_PINS" | tr '\n' ' ')")" "" "uninstall's removal: every link and map, a half-made pin among them, and the folder"
mkdir -p "$BPF_PINS"
: > "$BPF_PINS/link-stream"
: > "$BPF_PINS/notes"
remove_pins > /dev/null
rp_rc=$?
want "$(ls -A "$BPF_PINS" | tr '\n' ' ')" "notes " "a file that is no pin of Guard's: kept, the pins removed"
want "$rp_rc" 1 "and the removal fails, so uninstall names the folder as left"
rm -rf "$tmp/bpf"
ln -s "$tmp" "$tmp/link-folder"
BPF_PINS=$tmp/link-folder
remove_pins > /dev/null
want "$([ -L "$tmp/link-folder" ] && [ -e "$tmp/agent-rc" ] && echo kept)" kept "a symbolic link for the folder: followed into nothing, kept"
rm "$tmp/link-folder"

echo "== the bus proxy's units and its mapping"
bp_socket=$(bus_proxy_socket_text)
want "$(printf '%s\n' "$bp_socket" | head -n 1)" "# $MARK_TEXT" "the proxy's socket unit is marked as this installer's"
has "$bp_socket" "ListenStream=%t/guard-bus" "its socket is in each account's runtime folder, where the BPF programs send a session"
has "$bp_socket" "SocketMode=0600" "its socket is the account's alone"
has "$bp_socket" "RemoveOnStop=yes" "its socket is gone once stopped, so uninstall leaves none"
has "$bp_socket" "WantedBy=sockets.target" "it listens from each login, enabled for every account"
bp_unit=$(bus_proxy_unit_text)
want "$(printf '%s\n' "$bp_unit" | head -n 1)" "# $MARK_TEXT" "the proxy's service unit is marked as this installer's"
has "$bp_unit" "ExecStart=/opt/guard/bin/guard-bus-proxy" "the proxy runs as the account, from Guard's programs"
has "$bp_unit" "Restart=on-failure" "a proxy that fails starts again, and its socket starts it at the next connection besides"
# What a user unit may hold to narrow the proxy, which parses
# what sessions send; AF_NETLINK for sock_diag, which names a client's end.
for bp_line in NoNewPrivileges=yes "RestrictAddressFamilies=AF_UNIX AF_NETLINK" LockPersonality=yes MemoryDenyWriteExecute=yes SystemCallFilter=@system-service SystemCallArchitectures=native RestrictRealtime=yes RestrictSUIDSGID=yes RestrictNamespaces=yes; do
	has "$bp_unit" "$bp_line" "the proxy's unit narrows it: $bp_line"
done
bp_items=$(secret_items_text)
want "$(printf '%s\n' "$bp_items" | head -n 1)" "# $MARK_TEXT" "the mapping is marked as this installer's"
bp_tmp=$(mktemp)
printf '%s\n' "$bp_items" > "$bp_tmp"
want "$(secret_items_count "$bp_tmp")" 0 "the mapping as installed maps nothing, so every session is refused the Secret Service"
printf '%s\n' "gh service=gh:github.com" "  # a comment" "" "git xdg:schema=org.git.Password server=github.com" >> "$bp_tmp"
want "$(secret_items_count "$bp_tmp")" 2 "each line that is no comment counts"
want "$(secret_items_count /nonexistent/secret-items)" 0 "no file maps nothing"
rm -f "$bp_tmp"
has "$(bus_items_text 0)" "every session is refused the Secret Service" "status says plainly that nothing mapped refuses sessions the Secret Service"
has "$(bus_items_text 2)" "2 mappings" "status counts the mappings"
# The mapping as Guard wrote it may go; one root has changed
# is kept.
bp_tmp=$(mktemp)
secret_items_text > "$bp_tmp"
want "$(secret_items_edited "$bp_tmp")" no "the mapping as Guard wrote it is Guard's to remove"
printf '%s\n' "gh service=gh:github.com" >> "$bp_tmp"
want "$(secret_items_edited "$bp_tmp")" yes "a mapping root has added to is kept"
secret_items_text | sed 's/^# /#  /' > "$bp_tmp"
want "$(secret_items_edited "$bp_tmp")" yes "any change at all, a comment's too, is root's"
want "$(secret_items_edited /nonexistent/secret-items)" no "no file is none to keep"
rm -f "$bp_tmp"
# guardd-linux hears the proxy of the developer's account
# alone, the one named now or, at an upgrade with none named, the one
# recorded; root's never; with neither, none.
want "$(bus_account_choice 1000 "")" 1000 "the account named now is heard"
want "$(bus_account_choice 1000 1001)" 1000 "the account named now, over the one recorded"
want "$(bus_account_choice "" 1001)" 1001 "with none named, the one recorded"
want "$(bus_account_choice "" "")" "" "with neither, no account is heard"
want "$(bus_account_choice 0 "")" "" "never root's"
want "$(bus_account_choice "" x)" "" "a recorded value that is no account's number is not taken"
has "$(bus_account_text 1000)" "uid 1000 alone" "install says whose proxy guardd-linux hears"
has "$(bus_account_text "")" "no account's" "and says plainly when it hears none"

echo "== the remote switch"
want "$(remote_flags told)" " --remote-sessions told" "told: given to guardd-linux in its unit"
want "$(remote_flags refused)" " --remote-sessions refused" "refused: given"
want "$(remote_flags off)" "" "off: nothing given, the unit as before"
want "$(remote_flags "")" "" "an install from before the choice: off"
# Each foothold default as install takes it with no switch given, and what
# guardd-linux's unit is then given: remote off, since told keeps R-027 and
# R-028 refused in every SSH login; exposed told; content off.
want "$(CONF=$tmp/none.conf; install_choices --programs /x; echo "$remote $exposed $content")" "off told off" "install with no switch: remote logins off, listeners' children told, content handlers' children off"
want "$(CONF=$tmp/none.conf; install_choices --programs /x; echo "$(remote_flags "$remote")$(exposed_flags "$exposed" "$listing_interval")")" " --exposed-sessions told --listing-interval-s 60" "and the unit given the exposed switch alone"
want "$(CONF=$tmp/none.conf; install_choices --programs /x --remote-sessions told --exposed-sessions off; echo "$remote $exposed")" "told off" "each switch given: taken as given"
# install over an earlier install keeps each foothold switch it
# recorded unless the switch is given, as the macOS installer does.
printf 'remote=refused\nexposed=off\nlisting_interval_s=120\ncontent=told\nhandlers=browser=own:/usr/bin/timeout\n' > "$tmp/kept.conf"
want "$(CONF=$tmp/kept.conf; install_choices --programs /x; echo "$remote $exposed $listing_interval $content $handlers")" "refused off 120 told browser=own:/usr/bin/timeout" "install again with no switch: each foothold switch kept as recorded"
want "$(CONF=$tmp/kept.conf; install_choices --programs /x --remote-sessions off --exposed-sessions told; echo "$remote $exposed $listing_interval $content")" "off told 120 told" "a switch given replaces the recorded one, and the rest are kept"
want "$(CONF=$tmp/kept.conf; install_choices --programs /x --content-sessions off; echo "$content [$handlers]")" "off []" "content given off: the recorded handlers go with it"
printf 'bind_tools=no\n' > "$tmp/before.conf"
want "$(CONF=$tmp/before.conf; install_choices --programs /x; echo "$remote $exposed $content")" "off told off" "over an install from before the switches: install's defaults"
# The network layer (R-023) is told for an install given no switch and
# recorded none, off where --network off is given, and as recorded otherwise,
# as each foothold switch is; an install from before the choice reads as told
# at install and as off at upgrade.
net_choice() { # CONF-FILE ARGS...: network, agents and remote as install settles them
	nc_conf=$1
	shift
	(CONF=$nc_conf; install_choices --programs /x "$@"; echo "$network $network_agents $network_remote")
}
printf 'bind_tools=no\nnetwork=off\nnetwork_agents=told\nnetwork_remote=told\n' > "$tmp/net-off.conf"
printf 'bind_tools=no\nnetwork=on\nnetwork_agents=refused\nnetwork_remote=refused\n' > "$tmp/net-on.conf"
printf 'bind_tools=no\nnetwork=told\nnetwork_agents=told\nnetwork_remote=told\n' > "$tmp/net-told.conf"
printf 'network=sometimes\n' > "$tmp/net-bad.conf"
want "$(net_choice "$tmp/none.conf")" "told told told" "install with no switch and no record: the network layer told"
want "$(net_choice "$tmp/before.conf")" "told told told" "install over a record from before the choice: told"
want "$(net_choice "$tmp/none.conf" --network off)" "off told told" "--network off: off, the old default"
want "$(net_choice "$tmp/none.conf" --network on)" "on told told" "--network on: on"
want "$(net_choice "$tmp/none.conf" --network told)" "told told told" "--network told: told"
want "$(net_choice "$tmp/net-off.conf")" "off told told" "install over a record of off, no switch given: off kept"
want "$(net_choice "$tmp/net-on.conf")" "on refused refused" "install over a record of on, no switch given: on kept"
want "$(net_choice "$tmp/net-told.conf")" "told told told" "install over a record of told, no switch given: told kept"
want "$(net_choice "$tmp/net-off.conf" --network told)" "told told told" "a switch given replaces the recorded off"
want "$(net_choice "$tmp/net-on.conf" --network off)" "off refused refused" "--network off replaces the recorded on, and keeps the other two for when it is on again"
want "$(net_choice "$tmp/none.conf" --network-agents refused)" "told refused told" "--network-agents refused with no --network: valid now, over the default told"
want "$(net_choice "$tmp/none.conf" --network-remote off)" "told told off" "--network-remote off with no --network: valid now, over the default told"
has "$( (net_choice "$tmp/net-off.conf" --network-agents refused) 2>&1 | head -n 1)" "say how the network layer judges agents and remote logins" "--network-agents over a record of off, no --network: refused, as with --network off"
has "$( (net_choice "$tmp/none.conf" --network off --network-remote refused) 2>&1 | head -n 1)" "say how the network layer judges agents and remote logins" "--network off with --network-remote refused: refused"
has "$( (net_choice "$tmp/net-bad.conf") 2>&1 | head -n 1)" "records sometimes for the network layer, neither off, told nor on" "a record that is no switch: refused before anything changes"
# What the unit is given and what is written, from the choice settled.
want "$(CONF=$tmp/none.conf; install_choices --programs /x; network_flags "$network" "$network_agents" "$network_remote" "")" " --network told --network-dns-port 890 --network-dns-socket /run/guard/dns.sock --network-dns-account guard-dns" "the default's flags: told, with guard-dns's account, port and socket"
want "$(CONF=$tmp/none.conf; install_choices --programs /x --network off; network_flags "$network" "$network_agents" "$network_remote" "")" "" "--network off's flags: none, the unit as before"
want "$(CONF=$tmp/net-off.conf; install_choices --programs /x; network_flags "$network" "$network_agents" "$network_remote" "")" "" "a recorded off's flags: none"
want "$(CONF=$tmp/none.conf; install_choices --programs /x --network-agents refused; network_flags "$network" "$network_agents" "$network_remote" "")" " --network told --network-agents refused --network-dns-port 890 --network-dns-socket /run/guard/dns.sock --network-dns-account guard-dns" "agents refused with the default: told, agents refused"
mkdir -p "$tmp/work-conf"
conf_after() { # CONF-FILE ARGS...: the network lines setup.conf is written with after install_choices
	ca_conf=$1
	shift
	(
		CONF=$ca_conf
		install_choices --programs /x "$@"
		work=$tmp/work-conf
		CONF=$tmp/written.conf
		rm -f "$CONF"
		put() { cp "$1" "$2"; put_changed=yes; }
		write_conf no unnamed no > /dev/null 2>&1
		sed -n 's/^network=//p' "$CONF"
	)
}
want "$(conf_after "$tmp/none.conf")" told "a fresh install records network=told"
want "$(conf_after "$tmp/none.conf" --network off)" off "--network off records network=off"
want "$(conf_after "$tmp/net-off.conf")" off "install over off records off again"
want "$(conf_after "$tmp/net-on.conf")" on "install over on records on again"
# An upgrade reads each recorded choice and an install from before the choice
# as off, so what an upgrade keeps is never turned on by the new default.
want "$(CONF=$tmp/before.conf; reconcile_recorded; echo "$network")" off "upgrade over a record from before the choice: off"
want "$(CONF=$tmp/net-told.conf; reconcile_recorded; echo "$network")" told "upgrade over told: told"
want "$(CONF=$tmp/net-off.conf; reconcile_recorded; echo "$network")" off "upgrade over off: off"
want "$(CONF=$tmp/net-on.conf; reconcile_recorded; echo "$network")" on "upgrade over on: on"
# What install needs of --programs for the layer: guard-dns and a guardd-linux
# that takes --network-dns-socket whenever the layer is told or on, and
# nothing of either with --network off, so that an install never fails for a
# forwarder it was told not to make.
cp_dir=$tmp/programs
mkdir -p "$cp_dir"
printf '#!/bin/sh\necho "--report-socket --decision-log --consumers-file --starts-file --network-dns-socket"\n' > "$cp_dir/guardd-linux"
printf '#!/bin/sh\necho "guard notify runs the notifier"\n' > "$cp_dir/guard"
: > "$cp_dir/guard-setup.sh"
printf '#!/bin/sh\necho "[--network told|on]"\n' > "$cp_dir/guard-dns"
chmod 755 "$cp_dir/guardd-linux" "$cp_dir/guard" "$cp_dir/guard-setup.sh" "$cp_dir/guard-dns"
programs_check() { # NETWORK: check_programs as install runs it, the folder's ownership and the script's own copy stood in for
	(
		network=$1
		programs=$cp_dir
		git_helper=no
		ssh_agent=no
		ssh_protection=no
		unsafe_folder() { :; }
		unsafe_file() { :; }
		realpath() { printf '%s\n' "$3"; }
		cmp() { return 0; }
		check_programs
		echo "passed"
	) 2>&1 | tail -n 1
}
want "$(programs_check off)" passed "--network off, guard-dns here: passes"
mv "$cp_dir/guard-dns" "$cp_dir/guard-dns.held"
want "$(programs_check off)" passed "--network off with no guard-dns: passes, the forwarder is not asked for"
want "$(programs_check "")" passed "no choice settled, as for an install from before it: passes with no guard-dns"
has "$(programs_check told)" "no guard-dns in $cp_dir, which --network told or on needs, and told is the default" "told with no guard-dns: refused, saying told is the default"
has "$(programs_check told)" "or give --network off" "and naming what to give"
has "$(programs_check on)" "or give --network off" "on with no guard-dns: refused too"
mv "$cp_dir/guard-dns.held" "$cp_dir/guard-dns"
want "$(programs_check told)" passed "told with guard-dns here: passes"
cp "$cp_dir/guard-dns" "$cp_dir/guard-dns.held"
printf '#!/bin/sh\necho "[--daemon-socket /abs/SOCKET]"\n' > "$cp_dir/guard-dns"
has "$(programs_check told)" "guard-dns takes no --network" "told with a guard-dns from before it could let a lookup through: refused before anything changes"
want "$(programs_check off)" passed "--network off with that guard-dns: passes"
mv "$cp_dir/guard-dns.held" "$cp_dir/guard-dns"
mv "$cp_dir/guardd-linux" "$cp_dir/guardd-linux.held"
printf '#!/bin/sh\necho "--report-socket --decision-log --consumers-file"\n' > "$cp_dir/guardd-linux"
chmod 755 "$cp_dir/guardd-linux"
has "$(programs_check off)" "takes no --starts-file" "a guardd-linux from before its unit counted its starts: refused before anything changes"
printf '#!/bin/sh\necho "--report-socket --decision-log --consumers-file --starts-file"\n' > "$cp_dir/guardd-linux"
has "$(programs_check told)" "takes no --network-dns-socket" "told with a guardd-linux that cannot name the forwarder's socket: refused"
has "$(programs_check told)" "or give --network off" "naming what to give"
want "$(programs_check off)" passed "--network off with that guardd-linux: passes"
mv "$cp_dir/guardd-linux.held" "$cp_dir/guardd-linux"
# The usage line says what the default is and how to keep the old one.
has "$( (usage) 2>&1)" "told unless given or recorded; off keeps the old default" "the usage text says the default"
# From an SSH login, as an apt install over SSH runs the package's
# postinst, the defaults refuse nothing; and the package's record is written
# only once every check has passed, so a refusal leaves none.
want "$(CONF=$tmp/none.conf; install_choices --programs /x; remote_refusal "$remote" yes no "sshd's file is among this run's own ancestors")" "" "from an SSH login with no switch given: nothing refused"
want "$(PACKAGE_RECORD=$tmp/pkg/package-install; package_record; [ -e "$PACKAGE_RECORD" ] && echo made || echo none)" none "the package's record: none unless postinst asks"
want "$(PACKAGE_RECORD=$tmp/pkg/package-install; GUARD_PACKAGE_RECORD=yes package_record; head -n 1 "$PACKAGE_RECORD" | cut -c 1-26)" "# Written by the package g" "postinst asks: the record written"
# record_steps CMD: in CMD's body, its last checks, the record and its first
# change, in the order they run.
record_steps() {
	sed -n '/^'"$1"'() {$/,/^}$/p' "$here/guard-setup.sh" | grep -E '(check_places|find_developer|package_record|install_all)$' | awk '{print $NF}' | tr '\n' ' '
}
for pr_cmd in cmd_install cmd_upgrade; do
	want "$(record_steps "$pr_cmd")" "check_places find_developer package_record install_all " "$pr_cmd: the record after its last check and before its first change"
done
# Whether this run comes from an SSH login: sshd's file among its own
# ancestors, by each one's /proc/PID/exe, never by the SSH_ variables nor by
# a program's name.
PROC=$tmp/proc
fake_proc() {
	mkdir -p "$PROC/$1"
	printf 'Name:\tx\nPPid:\t%s\n' "$2" > "$PROC/$1/status"
	ln -sfn "$3" "$PROC/$1/exe"
}
fake_proc 1 0 /usr/lib/systemd/systemd
fake_proc 200 1 /usr/sbin/sshd
fake_proc 210 200 /usr/sbin/sshd
fake_proc 300 210 /usr/bin/bash
fake_proc 400 300 /usr/bin/sudo
fake_proc 500 400 /usr/bin/dash
fake_proc 600 1 /usr/bin/tart-guest-agent
fake_proc 610 600 /usr/bin/sudo
fake_proc 620 610 /usr/bin/dash
fake_proc 700 1 /home/dev/bin/sshd
fake_proc 710 700 /usr/bin/dash
fake_proc 800 1 "/usr/sbin/sshd (deleted)"
fake_proc 810 800 /usr/bin/dash
fake_proc 900 900 /usr/bin/dash
fake_proc 920 1 /usr/lib/openssh/sshd-session
fake_proc 930 920 /usr/bin/dash
want "$(from_ssh 500 && echo yes)" yes "below a login's sshd, through sudo: from an SSH login"
want "$(from_ssh 620 || echo no)" no "below tart's guest agent, as the checks run: not from one"
want "$(SSH_CONNECTION='10.0.0.1 1 10.0.0.2 22' SSH_TTY=/dev/pts/0 from_ssh 620 || echo no)" no "the SSH_ variables say nothing"
want "$(from_ssh 710 || echo no)" no "a program named sshd that is not sshd's file: not taken for it"
want "$(from_ssh 810 && echo yes)" yes "sshd's file replaced by an upgrade since its process started: still sshd's"
want "$(from_ssh 900 || echo no)" no "a loop in the parents: ended, not from one"
want "$(from_ssh 930 && echo yes)" yes "OpenSSH 9.8's sshd-session"
# Refused from an SSH login unless --remote-over-ssh; off is never refused.
want "$(remote_refusal off yes no)" "" "off from an SSH login: nothing refused"
has "$(remote_refusal told yes no)" "--remote-over-ssh" "told from an SSH login: refused, naming --remote-over-ssh"
has "$(remote_refusal refused yes no)" "only at its console, or from a login as root with guardd-linux stopped first" "and saying plainly what follows"
want "$(remote_refusal told yes yes)" "" "with --remote-over-ssh: not refused"
want "$(remote_refusal told no no)" "" "at the console: not refused"
# sshd's forwarding settings, said when the switch is turned on.
sshd_t=$(printf 'port 22\nallowtcpforwarding yes\nallowagentforwarding yes\nallowstreamlocalforwarding yes\ndisableforwarding no\ngatewayports no\npermitrootlogin without-password\n')
want "$(sshd_forwarding_text "$sshd_t")" "disableforwarding no, allowtcpforwarding yes, allowstreamlocalforwarding yes, allowagentforwarding yes, gatewayports no, permitrootlogin without-password" "sshd's forwarding settings, from sshd -T"
has "$(sshd_forwarding_text "")" "could not be read" "none read: said so"
# status: the switch as guardd-linux's unit gives it, beside the record.
unit_told='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --remote-sessions told'
has "$(remote_status "$unit_told" told)" "remote logins: told" "status: told, by the unit"
want "$(remote_status "$unit_told" told | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(remote_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "remote logins: off" "off: said"
has "$(remote_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "cut short" "the record says told, the unit off: an install cut short, said"
has "$(remote_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "remote logins: off, the default," "status: off, said as the default"
want "$(remote_status "$unit_told" told | grep -c 'the default')" 0 "status: told, not said as the default"

# Should guardd-linux not start with the switch written last, it
# is started again without it, setup.conf records no choice for it, and the
# install says so and fails, rather than leaving Guard stopped.
l6_run() {
	(
		CONF=$tmp/l6.conf
		UNIT_FILE=$tmp/l6.unit
		work=$tmp/l6work
		mkdir -p "$work"
		printf 'bind_tools=no\nremote=told\nexposed=told\n' > "$CONF"
		: > "$tmp/l6.starts"
		remote=told
		ia_cores=""
		put() { cp "$1" "$2"; put_changed=yes; }
		daemon_unit_text() { printf 'ExecStart=/opt/guard/bin/guardd-linux --enforce%s\n' "$1"; }
		systemctl() { :; }
		journalctl() { :; }
		wait_started() {
			echo x >> "$tmp/l6.starts"
			[ "$(wc -l < "$tmp/l6.starts")" -gt "${l6_fails:-1}" ]
		}
		remote_last
	) 2>&1
	echo "rc=$?"
}
l6_out=$(l6_run)
has "$l6_out" "rc=1" "guardd-linux not starting with the remote switch: the install fails"
has "$l6_out" "so it runs without it" "and says guardd-linux runs without the switch"
want "$(grep -c -e '--remote-sessions' "$tmp/l6.unit")" 0 "the unit written again without the switch"
want "$(grep -x 'remote=.*' "$tmp/l6.conf")" "remote=" "setup.conf records no choice for remote logins, not a choice of off"
want "$(grep -x 'exposed=.*' "$tmp/l6.conf")" "exposed=told" "and keeps every other choice"
want "$(wc -l < "$tmp/l6.starts" | tr -d ' ')" 2 "guardd-linux started twice, the second time without the switch"
has "$l6_out" "an install again with --remote-sessions told" "and the option to give again is named"
has "$(l6_fails=2; l6_run)" "nor without it; setup.conf records no choice for remote logins, so give --remote-sessions told again" "and so where it starts neither way"

echo "== the remote switch: when it is written, and what counts as an SSH login"
# An upgrade, or an install again, whose unit gives the switch already
# keeps it from the first write; one that turns it on writes it last.
want "$(remote_first "$unit_told" told)" " --remote-sessions told" "the unit gives told, told kept: from the first write"
# A change between told and refused keeps the unit's
# setting from the first write, and writes the new one last.
want "$(remote_first "$unit_told" refused)" " --remote-sessions told" "told in the unit, refused asked: told kept from the first write"
want "$(remote_first 'ExecStart=/opt/guard/bin/guardd-linux --enforce --remote-sessions refused' told)" " --remote-sessions refused" "refused in the unit, told asked: refused kept"
want "$(remote_first 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "" "turned on now: written last"
want "$(remote_first "$unit_told" off)" "" "turned off: never written"
# A run counts as from an SSH login by its own logind session, which a
# multiplexer's server started from a login keeps, or by an open remote
# login of the account that ran sudo, each said; and by its ancestors, said.
loginctl() {
	case "$*" in
	"show-session 142 -p Remote --value") echo yes ;;
	"show-session 7 -p Remote --value") echo no ;;
	"show-session 150 -p Remote --value") echo yes ;;
	"show-session 150 -p State --value") echo active ;;
	"show-session 160 -p Remote --value") echo yes ;;
	"show-session 160 -p State --value") echo closing ;;
	"list-sessions --no-legend") printf ' 7 1000 dev seat0 tty2\n150 1001 other - pts/1\n160 1002 left - pts/2\n' ;;
	*) return 1 ;;
	esac
}
fake_proc 940 1 /usr/bin/tmux
printf '12:name=systemd:/\n0::/user.slice/user-1000.slice/session-142.scope\n' > "$PROC/940/cgroup"
fake_proc 950 940 /usr/bin/dash
printf '0::/user.slice/user-1000.slice/session-142.scope\n' > "$PROC/950/cgroup"
has "$(from_ssh_why 950)" "this run's own login session, 142, is a remote login" "from tmux started in a login: its session, as logind says"
has "$(from_ssh_why 500)" "sshd's file is among this run's own ancestors" "below a login's sshd: its ancestors, said"
printf '0::/user.slice/user-1000.slice/session-7.scope\n' > "$PROC/620/cgroup"
want "$(from_ssh_why 620)" "" "a console session, no SUDO_UID: not from SSH"
has "$(SUDO_UID=1001 from_ssh_why 620)" "a remote login of uid 1001, logind's session 150, is open" "an open remote login of sudo's caller: said"
want "$(SUDO_UID=1000 from_ssh_why 620)" "" "sudo's caller with no remote login open: not from SSH"
want "$(SUDO_UID=1002 from_ssh_why 620)" "" "a remote login of sudo's caller that has ended but lingers, closing: not counted"
unset -f loginctl
# An upgrade keeping the switch says so.
has "$(remote_refusal told yes no "sshd's file is among this run's own ancestors" upgrade)" "keeps --remote-sessions told" "upgrade: says it keeps the switch"
has "$(remote_refusal told yes no "this run's own login session, 142, is a remote login")" "this run's own login session, 142, is a remote login" "the refusal says which test fired"

echo "== the remote switch: where remote logins are not sessions on this machine"
# Where guardd-linux's start says remote logins are not sessions on
# this machine, status and the install's last word say so, not that every
# SSH login is a session.
word="REMOTE LOGINS ARE NOT SESSIONS HERE: sshd runs without PAM (UsePAM is not yes)"
has "$(remote_status "$unit_told" told "$word")" "NOT sessions on this machine" "status: guardd-linux's word, said"
has "$(remote_status "$unit_told" told "$word")" "UsePAM is not yes" "and why"
want "$(remote_status "$unit_told" told "$word" | grep -c 'every SSH login is a session')" 0 "and not that every login is a session"
has "$(remote_on_text told "$word")" "NOT sessions on this machine" "the install's last word: said"
has "$(remote_on_text told "")" "every SSH login is a session of its own now" "with no such word: every login a session"
systemctl() {
	case "$*" in
	"show -p InvocationID --value guardd-linux.service") echo inv42 ;;
	*) return 1 ;;
	esac
}
journalctl() {
	case "$*" in
	*"_SYSTEMD_INVOCATION_ID=inv42"*) printf 'guardd-linux: something\n%s\nguardd-linux: started in 9 ms\n' "$word" ;;
	*) return 1 ;;
	esac
}
want "$(remote_not_sessions)" "$word" "the word read from guardd-linux's journal since its last start"
journalctl() { printf 'guardd-linux: started in 9 ms\n'; }
want "$(remote_not_sessions)" "" "none said: nothing"
unset -f systemctl journalctl
# The texts that name a login as root say guardd-linux is stopped
# first, and a run's own login is named only as the test that fired.
has "$(remote_status "$unit_told" told)" "from a login as root with guardd-linux stopped first" "status: root's login, with guardd-linux stopped first"
has "$(remote_on_text told "")" "from a login as root with guardd-linux stopped first" "the last word: the same"
has "$(remote_over_text "a remote login of uid 1001, logind's session 150, is open")" "counts as from an SSH login, since a remote login of uid 1001, logind's session 150, is open" "--remote-over-ssh: the test that fired, named"

echo "== the exposed switch"
want "$(exposed_flags told 60)" " --exposed-sessions told --listing-interval-s 60" "told: given to guardd-linux in its unit, with the listing's interval"
want "$(exposed_flags refused 3600)" " --exposed-sessions refused --listing-interval-s 3600" "refused: given, the interval recorded"
want "$(exposed_flags off 60)" "" "off: nothing given, the unit as before"
want "$(exposed_flags "" "")" "" "an install from before the choice: off"
want "$(exposed_flags told "")" " --exposed-sessions told --listing-interval-s 60" "told with no interval recorded: a minute"
want "$(listing_interval_ok 60)" yes "a minute: taken"
want "$(listing_interval_ok 86400)" yes "a day: taken"
for bad in 0 86401 x 1.5 ""; do
	want "$(listing_interval_ok "$bad")" no "--listing-interval-s $bad: refused, as guardd-linux refuses it"
done
unit_exposed='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --exposed-sessions told --listing-interval-s 60'
has "$(exposed_status "$unit_exposed" told)" "listeners' children: told" "status: told, by the unit"
has "$(exposed_status "$unit_exposed" told)" "each listener marked as it listens and by a listing every 60 s" "and how listeners are marked"
want "$(exposed_status "$unit_exposed" told | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(exposed_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "listeners' children: off" "off: said"
has "$(exposed_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "cut short" "the record says told, the unit off: an install cut short, said"
alone="LISTENERS ARE MARKED BY THE LISTING ALONE: no listen is recorded as it is made: Guard's BPF programs are not loaded: --outside off was given"
has "$(exposed_status "$unit_exposed" told "$alone")" "MARKED BY THE LISTING ALONE" "guardd-linux's word that listeners are marked by the listing alone, said"
want "$(exposed_status "$unit_exposed" told "$alone" | grep -c 'marked as it listens')" 0 "and not that each is marked as it listens"
has "$(exposed_status "$unit_exposed" told)" "listeners' children: told, the default," "status: told, said as the default"
has "$(exposed_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "install's default is told" "status: off, beside the default"
has "$(exposed_on_text told 60)" "sudo, polkit's requests and any change to Guard are refused" "the install's last word: what a session there is refused"
has "$(exposed_on_text told 60)" "R-008, R-013, R-016, R-017, R-018, R-027, R-028 and R-038" "and what told keeps refused"
# The probing tripwire: told past 5 within 600 s by
# default, which gives the unit nothing; any other setting given in full.
want "$(tripwire_flags told 5 600)" "" "told, its default: nothing given, the unit as before"
want "$(tripwire_flags "" "" "")" "" "an install from before the tripwire: its default"
want "$(tripwire_flags off 5 600)" " --tripwire off" "off: said alone"
want "$(tripwire_flags paused 3 60)" " --tripwire paused --tripwire-threshold 3 --tripwire-window-s 60" "paused: given with its threshold and window"
want "$(tripwire_flags told 7 600)" " --tripwire told --tripwire-threshold 7 --tripwire-window-s 600" "told with another threshold: given"
want "$(tripwire_threshold_ok 1)" yes "a threshold of 1: taken"
want "$(tripwire_threshold_ok 64)" yes "64: taken"
for bad in 0 65 x 1.5 "" 100; do
	want "$(tripwire_threshold_ok "$bad")" no "--tripwire-threshold $bad: refused, as guardd-linux refuses it"
done
unit_trip='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --tripwire paused --tripwire-threshold 3 --tripwire-window-s 60'
has "$(tripwire_status "$unit_trip" paused)" "tripwire: paused, past 3 different refusals of a session within 60 s" "status: paused, by the unit"
has "$(tripwire_status "$unit_trip" paused)" "; sudo guard tripwire resume SESSION continues one paused" "and how to resume one"
want "$(tripwire_status "$unit_trip" paused | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(tripwire_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "tripwire: told, past 5 different refusals of a session within 600 s" "no flag: told, the default"
has "$(tripwire_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "tripwire: told" "an install from before it: told"
want "$(tripwire_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(tripwire_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --tripwire off' off)" "tripwire: off" "off: said"
has "$(tripwire_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' paused)" "cut short" "the record says paused, the unit told: an install cut short, said"
echo "== R-035's setting, --input"
# Told by default, which gives the unit nothing; off and refused given alone.
want "$(input_flags told)" "" "told, its default: nothing given, the unit as before"
want "$(input_flags "")" "" "an install from before the choice: its default"
want "$(input_flags off)" " --input off" "off: said alone"
want "$(input_flags refused)" " --input refused" "refused: said alone"
want "$(input_flags Refused)" "" "a word that is none of them gives nothing, never a flag the daemon would refuse"
has "$(input_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --input refused' refused)" "input: refused, so a session's connection to a display, audio or accessibility server is refused" "status: refused, by the unit"
want "$(input_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --input refused' refused | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(input_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "input: told, so a session's connection to a display, audio or accessibility server is let through and told" "no flag: told, the default"
has "$(input_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "input: told" "an install from before it: told"
want "$(input_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(input_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --input off' off)" "input: off, so a session's connection to a display, audio or accessibility server is not judged" "off: said"
has "$(input_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' refused)" "cut short" "the record says refused, the unit told: an install cut short, said"
# The choice is recorded in setup.conf, kept by a caller that sets none,
# and told where none was ever recorded.
in_conf() {
	(
		CONF=$tmp/input.conf
		work=$tmp/inputwork
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		case ${1:-} in
		unset) unset input ;;
		*) input=$1 ;;
		esac
		write_conf no unnamed yes
		grep -x 'input=.*' "$CONF"
	)
}
printf 'input=refused\n' > "$tmp/input.conf"
want "$(in_conf off)" "input=off" "an install given --input off: recorded"
want "$(in_conf refused)" "input=refused" "given refused: recorded"
want "$(in_conf unset)" "input=refused" "a caller that sets none, as ssh-agent enable: the recorded choice kept, not reset"
rm -f "$tmp/input.conf"
want "$(in_conf unset)" "input=told" "no record at all: told"
want "$(grep -c 'input_flags "${input:-$(conf_value input 2> /dev/null)}"' "$here/guard-setup.sh")" 1 "the unit is given the choice, falling back to setup.conf"
upgrade_refuses=$(grep 'usage "upgrade keeps the recorded choices' "$here/guard-setup.sh")
upgrade_refuses_sw() {
	case $upgrade_refuses in
	*"| $1 |"*) return 0 ;;
	*"| $1)"*) return 0 ;;
	esac
	return 1
}
want "$(upgrade_refuses_sw --input && echo yes || echo no)" yes "an upgrade refuses --input, as it refuses each choice"
echo "== R-100's setting, --history"
# Told by default, which gives the unit nothing; off given alone, and refused
# no setting at all.
want "$(history_flags told)" "" "told, its default: nothing given, the unit as before"
want "$(history_flags "")" "" "an install from before the choice: its default"
want "$(history_flags off)" " --history off" "off: said alone"
want "$(history_flags refused)" "" "refused is no setting: never a flag the daemon would refuse"
want "$(history_flags Off)" "" "a word that is none of them gives nothing, never a flag the daemon would refuse"
# R-044 judges a history in /home or /root before R-100's tell is reached (the
# daemon's open chain, pinned by decide.rs's test of the order), so with its
# default, refused, or told the tell for each file is made only for a history in
# another home, and only with --traces off for each: what status says follows.
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "history: told, but traces (R-044) is refused, so a session's write to the history a shell or a command keeps in /home or /root is refused by it, and this tell is made only for a history in another home" "no flag: told, and traces refused, the default, decides first"
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "history: told, but traces (R-044) is refused" "an install from before it: told, beside traces refused"
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --traces told' told)" "history: told, but traces (R-044) is told, so a session's write to the history a shell or a command keeps in /home or /root is let through and told by it, and this tell is made only for a history in another home" "traces told: it tells first"
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --traces off' told)" "history: told, so a session's write to the history a shell or a command keeps is let through and told once for each file" "traces off: R-100's tell is made for each file"
want "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --traces off' told | grep -c 'R-044')" 0 "and the line then names no other rule"
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --history off' told)" "history: off, so a session's write to the history a shell or a command keeps is not told" "history off beside traces refused: off, the other rule left out"
want "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --history off' off | grep -c 'R-044')" 0 "history off says nothing of traces"
want "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --history off --traces told' off | grep -c 'cut short')" 0 "a unit giving both flags, in either order, is read for each"
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --traces told --history off' off)" "history: off" "the flags in the other order"
want "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --history off' off)" "history: off, so a session's write to the history a shell or a command keeps is not told" "off: said"
want "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --history off' off | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(history_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "cut short" "the record says off, the unit told: an install cut short, said"
hist_conf() {
	(
		CONF=$tmp/history.conf
		work=$tmp/historywork
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		case ${1:-} in
		unset) unset history ;;
		*) history=$1 ;;
		esac
		write_conf no unnamed yes
		grep -x 'history=.*' "$CONF"
	)
}
printf 'history=off\n' > "$tmp/history.conf"
want "$(hist_conf told)" "history=told" "an install given --history told: recorded"
want "$(hist_conf off)" "history=off" "given off: recorded"
want "$(hist_conf unset)" "history=off" "a caller that sets none, as ssh-agent enable: the recorded choice kept, not reset"
rm -f "$tmp/history.conf"
want "$(hist_conf unset)" "history=told" "no record at all: told"
want "$(grep -c 'history_flags "${history:-$(conf_value history 2> /dev/null)}"' "$here/guard-setup.sh")" 1 "the unit is given the choice, falling back to setup.conf"
want "$(upgrade_refuses_sw --history && echo yes || echo no)" yes "an upgrade refuses --history, as it refuses each choice"
want "$(grep -c -- '--history) *$' "$here/guard-setup.sh")" 1 "install takes --history"
want "$(grep -c 'case $2 in off | told) history=$2 ;; refused) usage "--history is off or told, not refused' "$here/guard-setup.sh")" 1 "and takes off and told alone, and says why refused is none"
echo "== R-101's setting, --system-secrets"
# Refused by default, which gives the unit nothing; off and told given alone.
want "$(system_secrets_flags refused)" "" "refused, its default: nothing given, the unit as before"
want "$(system_secrets_flags "")" "" "an install from before the choice: its default"
want "$(system_secrets_flags off)" " --system-secrets off" "off: said alone"
want "$(system_secrets_flags told)" " --system-secrets told" "told: said alone"
want "$(system_secrets_flags Told)" "" "a word that is none of them gives nothing, never a flag the daemon would refuse"
has "$(system_secrets_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --system-secrets told' told)" "system secrets: told, so a session's open of a file that holds the machine's own secrets is let through and told" "status: told, by the unit"
want "$(system_secrets_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --system-secrets told' told | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(system_secrets_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' refused)" "system secrets: refused, so a session's open of a key the machine keeps is refused, and of a password file told" "no flag: refused, the default"
has "$(system_secrets_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "system secrets: refused" "an install from before it: refused"
want "$(system_secrets_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(system_secrets_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --system-secrets off' off)" "system secrets: off, so a session's open of a file that holds the machine's own secrets is not judged" "off: said"
has "$(system_secrets_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "cut short" "the record says told, the unit refused: an install cut short, said"
# The choice is recorded in setup.conf, kept by a caller that sets none,
# and refused where none was ever recorded.
ss_conf() {
	(
		CONF=$tmp/system-secrets.conf
		work=$tmp/system-secrets-work
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		case ${1:-} in
		unset) unset system_secrets ;;
		*) system_secrets=$1 ;;
		esac
		write_conf no unnamed yes
		grep -x 'system_secrets=.*' "$CONF"
	)
}
printf 'system_secrets=told\n' > "$tmp/system-secrets.conf"
want "$(ss_conf off)" "system_secrets=off" "an install given --system-secrets off: recorded"
want "$(ss_conf told)" "system_secrets=told" "given told: recorded"
want "$(ss_conf unset)" "system_secrets=told" "a caller that sets none, as ssh-agent enable: the recorded choice kept, not reset"
rm -f "$tmp/system-secrets.conf"
want "$(ss_conf unset)" "system_secrets=refused" "no record at all: refused"
want "$(grep -c 'system_secrets_flags "${system_secrets:-$(conf_value system_secrets 2> /dev/null)}"' "$here/guard-setup.sh")" 1 "the unit is given the choice, falling back to setup.conf"
want "$(upgrade_refuses_sw --system-secrets && echo yes || echo no)" yes "an upgrade refuses --system-secrets, as it refuses each choice"
want "$(grep -c -- '--system-secrets off|told|refused' "$here/guard-setup.sh")" 2 "the usage says it in the header and in usage()"

echo "== R-103's setting, --session-tools"
# Told by default, which gives the unit nothing; only off is given, and
# refused is no setting.
want "$(tools_flags told)" "" "told, its default: nothing given, the unit as before"
want "$(tools_flags "")" "" "an install from before the choice: its default"
want "$(tools_flags off)" " --session-tools off" "off: said alone"
want "$(tools_flags refused)" "" "refused is no setting: never a flag the daemon would refuse"
want "$(tools_flags Off)" "" "a word that is none of them gives nothing, never a flag the daemon would refuse"
has "$(tools_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --session-tools off' off)" "session-tools: off, so a session's run of a program named by its file is not told" "status: off, by the unit"
want "$(tools_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --session-tools off' off | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(tools_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "session-tools: told, so a session's first run of each program of a named kind is let through and told, never refused" "no flag: told, the default"
has "$(tools_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "session-tools: told" "an install from before it: told"
want "$(tools_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(tools_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "cut short" "the record says off, the unit told: an install cut short, said"
tools_conf() {
	(
		CONF=$tmp/tools.conf
		work=$tmp/toolswork
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		case ${1:-} in
		unset) unset session_tools ;;
		*) session_tools=$1 ;;
		esac
		write_conf no unnamed yes
		grep -x 'session_tools=.*' "$CONF"
	)
}
printf 'session_tools=off\n' > "$tmp/tools.conf"
want "$(tools_conf told)" "session_tools=told" "an install given --session-tools told: recorded"
want "$(tools_conf off)" "session_tools=off" "given off: recorded"
want "$(tools_conf unset)" "session_tools=off" "a caller that sets none, as ssh-agent enable: the recorded choice kept, not reset"
rm -f "$tmp/tools.conf"
want "$(tools_conf unset)" "session_tools=told" "no record at all: told"
want "$(grep -c 'tools_flags "${session_tools:-$(conf_value session_tools 2> /dev/null)}"' "$here/guard-setup.sh")" 1 "the unit is given the choice, falling back to setup.conf"
want "$(upgrade_refuses_sw --session-tools && echo yes || echo no)" yes "an upgrade refuses --session-tools, as it refuses each choice"
want "$(grep -c -- '--session-tools off|told' "$here/guard-setup.sh")" 2 "the choice is in the header's usage and the usage text"
echo "== R-102's settings, --device-capture and --device-raw"
# Capture told and raw refused by default, which give the unit nothing; each
# is said only where it is not that default.
want "$(devices_flags told refused)" "" "both as the daemon's own: nothing given, the unit as before"
want "$(devices_flags "" "")" "" "an install from before the choice: the defaults"
want "$(devices_flags off refused)" " --device-capture off" "capture off: said alone"
want "$(devices_flags refused refused)" " --device-capture refused" "capture refused: said alone"
want "$(devices_flags told off)" " --device-raw off" "raw off: said alone"
want "$(devices_flags told told)" " --device-raw told" "raw told: said alone"
want "$(devices_flags refused told)" " --device-capture refused --device-raw told" "both: each said"
want "$(devices_flags Off Told)" "" "a word that is none of them gives nothing, never a flag the daemon would refuse"
dev_unit='ExecStart=/opt/guard/bin/guardd-linux --enforce --device-capture refused --device-raw told'
has "$(devices_status "$dev_unit" refused told)" "a session's open of an input, video, sound or framebuffer device is refused, and of a disk device or kernel memory told" "status: each, by the unit"
want "$(devices_status "$dev_unit" refused told | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(devices_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" "")" "is told, and of a disk device or kernel memory refused" "no flag: capture told and raw refused, the defaults"
want "$(devices_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(devices_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' refused refused)" "setup.conf records refused for capture" "the record says capture refused, the unit told: an install cut short, said"
has "$(devices_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told off)" "setup.conf records off for raw" "the record says raw off, the unit refused: an install cut short, said"
dev_conf() {
	(
		CONF=$tmp/devices.conf
		work=$tmp/deviceswork
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		case ${1:-} in
		unset) unset device_capture device_raw ;;
		*) device_capture=$1 device_raw=$2 ;;
		esac
		write_conf no unnamed yes
		grep -x 'device_[a-z]*=.*' "$CONF"
	)
}
printf 'device_capture=refused\ndevice_raw=off\n' > "$tmp/devices.conf"
want "$(dev_conf told told | tr '\n' ' ')" "device_capture=told device_raw=told " "an install given both: recorded"
want "$(dev_conf refused off | tr '\n' ' ')" "device_capture=refused device_raw=off " "given refused and off: recorded"
want "$(dev_conf unset | tr '\n' ' ')" "device_capture=refused device_raw=off " "a caller that sets none, as ssh-agent enable: the recorded choices kept, not reset"
rm -f "$tmp/devices.conf"
want "$(dev_conf unset | tr '\n' ' ')" "device_capture=told device_raw=refused " "no record at all: capture told, raw refused"
want "$(grep -c 'devices_flags "${device_capture:-$(conf_value device_capture 2> /dev/null)}" "${device_raw:-$(conf_value device_raw 2> /dev/null)}"' "$here/guard-setup.sh")" 1 "the unit is given both choices, falling back to setup.conf"
for sw in --device-capture --device-raw; do
	want "$(upgrade_refuses_sw $sw && echo yes || echo no)" yes "an upgrade refuses $sw, as it refuses each choice"
done
want "$(grep -c -- '--device-capture off|told|refused' "$here/guard-setup.sh")" 2 "the choices are in the header's usage and the usage text"
echo "== R-036's setting, --volumes, --volume and --volume-own"
# Off is said, since the daemon's own default is told.
want "$(volumes_flags off)" " --volumes off" "off: said, as the daemon's own is told"
want "$(volumes_flags "")" " --volumes off" "an install from before the choice: off"
want "$(volumes_flags Told)" " --volumes off" "a word that is none of them gives off, never a flag the daemon would refuse"
want "$(volumes_flags refused)" " --volumes off" "refused is no setting here: off, never a flag the daemon refuses"
want "$(volumes_flags told)" " --volumes told" "told, with no list: said alone"
want "$(volumes_flags told "/mnt/a /mnt/b" "/mnt/own")" " --volumes told --volume /mnt/a --volume /mnt/b --volume-own /mnt/own" "told with lists: each mount point given"
want "$(volumes_flags off "/mnt/a" "/mnt/own")" " --volumes off" "off gives no list, which the daemon would refuse with it"
for good in /mnt/a /media/dev/usb /mnt/a.b_c-d+e@f:g,h=i /a/b/c; do
	want "$(volume_mount_ok "$good")" yes "a mount point $good: taken"
done
for bad in "" a mnt/a / /mnt/a/ /mnt//a /mnt/./a /mnt/../a /mnt/a/. /mnt/a/.. "/mnt/my disk" '/mnt/a$b' '/mnt/a%b' '/mnt/a"b' "/mnt/a'b" '/mnt/a\b' '/mnt/a;b' '/mnt/a*b'; do
	want "$(volume_mount_ok "$bad")" no "a mount point '$bad': refused, since a unit's command line or setup.conf would read it otherwise"
done
want "$(volume_mount_ok "$(printf '/mnt/a\nb')")" no "a mount point with a newline in it: refused"
long=/$(printf 'a%.0s' $(seq 1 4095))
want "$(volume_mount_ok "$long")" no "a mount point of 4096 bytes: refused, as the daemon refuses it"
long=/$(printf 'a%.0s' $(seq 1 4094))
want "$(volume_mount_ok "$long")" yes "of 4095 bytes: taken, the kernel's longest path"
want "$(volume_list_ok "/a /b")" yes "a list of two"
want "$(volume_list_ok "")" yes "an empty list"
want "$(volume_list_ok "/a /a")" no "a mount point twice: refused"
want "$(volume_list_ok "/a b")" no "a relative one: refused"
many=$(for i in $(seq 1 64); do printf '/m%s ' "$i"; done)
want "$(volume_list_ok "$many")" yes "64 mount points: taken"
want "$(volume_list_ok "$many /m65")" no "65: refused"
want "$(volume_overlap "/a /b" "/c /b")" /b "a mount point in both lists: found"
want "$(volume_overlap "/a" "/c")" "" "none in both: nothing"
# status says each setting, the lists, and a unit that gives none as the
# daemon's own default.
u='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem'
has "$(volumes_status "$u --volumes off" off)" "volumes: off, so a session's use of a removable disk or a share is not judged" "off: said"
want "$(volumes_status "$u --volumes off" off | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(volumes_status "$u --volumes told --volume /mnt/a --volume /mnt/b --volume-own /mnt/own" told)" "volumes: told, so a session's first write to, and first open of a file on, a removable disk or a share outside its project is let through and told, never refused; named removable: /mnt/a /mnt/b; named as the developer's own, never judged: /mnt/own" "told: said, with the lists"
want "$(volumes_status "$u --volumes told" told | grep -c 'named')" 0 "told with no list: none named"
has "$(volumes_status "$u" "")" "volumes: told, guardd-linux's own default, since this unit gives no --volumes" "a unit from before the choice: the daemon's own default, said"
has "$(volumes_status "$u" "")" "upgrade writes off" "and what an upgrade does about it"
want "$(volumes_status "$u" "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(volumes_status "$u --volumes off" told)" "cut short" "the record says told, the unit off: an install cut short, said"
has "$(volumes_status "$u" off)" "cut short" "the record says off, the unit gives none: an install cut short, said"
# What install takes with no switch, and each switch given.
# The home's file system, by stand-ins for the account and for stat.
vol_first() {
	(
		CONF=$tmp/none.conf
		SUDO_USER=dev
		user_home() { echo "/home/$1"; }
		stat() { [ "$*" = "-L -c %m -- /home/dev" ] && echo "$vf_mount"; }
		vf_mount=$1
		shift
		install_choices --programs /x "$@"
		echo "$volumes [$volume_list] [$volume_own]"
	)
}
want "$(vol_first /)" "told [] []" "a first install with no switch: told, nothing named"
want "$(vol_first /home/dev)" "told [] [/home/dev]" "the home on a file system of its own: named as the developer's own"
want "$(vol_first "/mnt/my disk")" "told [] []" "a mount point no list can hold: not named"
want "$(vol_first /home/dev --volume /home/dev)" "told [/home/dev] []" "the home's named as removable: as given"
want "$(vol_first /home/dev --volume-own /mnt/own)" "told [] [/mnt/own]" "an own list given: as given"
want "$(vol_first /home/dev --no-volume-own)" "told [] []" "the own list cleared: nothing named"
want "$(vol_first /home/dev --volumes told)" "told [] [/home/dev]" "told given on a first install: the home's named all the same"
want "$(vol_first /home/dev --volumes off)" "off [] []" "off given: off"
want "$(CONF=$tmp/none.conf; SUDO_USER=""; install_choices --programs /x; echo "$volumes [$volume_list] [$volume_own]")" "told [] []" "no account known: told, nothing named"
want "$(CONF=$tmp/none.conf; install_choices --programs /x --volumes told --volume /mnt/a --volume /mnt/b --volume-own /mnt/own; echo "$volumes [$volume_list] [$volume_own]")" "told [/mnt/a /mnt/b] [/mnt/own]" "each given: taken as given"
printf 'volumes=told\nvolume_list=/mnt/a /mnt/b\nvolume_own=/mnt/own\n' > "$tmp/volkept.conf"
want "$(CONF=$tmp/volkept.conf; install_choices --programs /x; echo "$volumes [$volume_list] [$volume_own]")" "told [/mnt/a /mnt/b] [/mnt/own]" "install again with none given: the recorded setting and lists kept"
want "$(CONF=$tmp/volkept.conf; install_choices --programs /x --volume /mnt/c; echo "$volumes [$volume_list] [$volume_own]")" "told [/mnt/c] [/mnt/own]" "a list given replaces the recorded one, and the other is kept"
want "$(CONF=$tmp/volkept.conf; install_choices --programs /x --no-volume; echo "$volumes [$volume_list] [$volume_own]")" "told [] [/mnt/own]" "--no-volume clears its list, and the other is kept"
want "$(CONF=$tmp/volkept.conf; install_choices --programs /x --no-volume --no-volume-own; echo "$volumes [$volume_list] [$volume_own]")" "told [] []" "both cleared"
want "$(CONF=$tmp/volkept.conf; install_choices --programs /x --volumes off; echo "$volumes [$volume_list] [$volume_own]")" "off [/mnt/a /mnt/b] [/mnt/own]" "off given: the recorded lists are kept, as the header says, and the unit gives none with off"
want "$(CONF=$tmp/volkept.conf; install_choices --programs /x --volumes off --no-volume; echo "$volumes [$volume_list] [$volume_own]")" "off [] [/mnt/own]" "off with one list cleared: the other kept"
want "$(CONF=$tmp/volkept.conf; install_choices --programs /x --volumes off --no-volume --no-volume-own; echo "$volumes [$volume_list] [$volume_own]")" "off [] []" "off with both cleared: taken"
printf 'bind_tools=no\n' > "$tmp/volold.conf"
want "$(CONF=$tmp/volold.conf; install_choices --programs /x; echo "$volumes")" "off" "over an install from before the choice: off"
# What it refuses, as usage does, with its words.
refused_for() { (CONF=$tmp/none.conf; install_choices --programs /x "$@") 2>&1 >/dev/null | head -n 1; }
has "$(refused_for --volumes refused)" "--volumes is off or told, not refused" "refused: not a setting, with why"
has "$(refused_for --volumes on)" "--volumes is off or told, not on" "another word"
has "$(refused_for --volumes)" "--volumes needs off or told" "no word"
has "$(refused_for --volumes off --volume /mnt/a)" "give --volumes told too" "a list with the setting off: asked to say told"
has "$(refused_for --volumes off --volume-own /mnt/a)" "give --volumes told too" "the own list with it off"
has "$(refused_for --volumes told --volume "/mnt/my disk")" "--volume is a mount point" "a mount point with a space"
has "$(refused_for --volumes told --volume-own 'mnt/own')" "--volume-own is a mount point" "a relative one"
has "$(refused_for --volumes told --volume /mnt/a --volume /mnt/a)" "at most 64 different mount points" "the same twice"
has "$(refused_for --volumes told --volume /mnt/a --volume-own /mnt/a)" "both name /mnt/a" "in both lists"
has "$(refused_for --volumes told --volume /mnt/a --no-volume)" "--no-volume clears the list, so --volume may not be given with it" "a list and its clearing"
has "$(refused_for --volumes told --no-volume --volume /mnt/a)" "--no-volume clears the list, so --volume may not be given with it" "its clearing and a list"
has "$(refused_for --volumes told --volume-own /mnt/a --no-volume-own)" "--no-volume-own clears the list" "the own list and its clearing"
has "$(refused_for --volume)" "--volume needs a mount point" "no mount point"
# The choice is recorded, kept by a caller that sets none, and off where
# none was ever recorded; a list is cleared by an empty one.
vol_conf() {
	(
		CONF=$tmp/vol.conf
		work=$tmp/volwork
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		unset volumes volume_list volume_own
		for kv in "$@"; do
			case $kv in
			volumes=*) volumes=${kv#volumes=} ;;
			volume_list=*) volume_list=${kv#volume_list=} ;;
			volume_own=*) volume_own=${kv#volume_own=} ;;
			esac
		done
		write_conf no unnamed yes
		grep -E '^volume' "$CONF" | tr '\n' ';'
	)
}
printf 'volumes=told\nvolume_list=/mnt/a\nvolume_own=/mnt/own\n' > "$tmp/vol.conf"
want "$(vol_conf volumes=told volume_list="/mnt/x /mnt/y" volume_own=/mnt/z)" "volumes=told;volume_list=/mnt/x /mnt/y;volume_own=/mnt/z;" "an install given them: recorded"
want "$(vol_conf)" "volumes=told;volume_list=/mnt/x /mnt/y;volume_own=/mnt/z;" "a caller that sets none, as ssh-agent enable: the recorded choices kept, not reset"
want "$(vol_conf volume_list= volume_own=)" "volumes=told;volume_list=;volume_own=;" "empty lists given: cleared, the setting kept"
rm -f "$tmp/vol.conf"
want "$(vol_conf)" "volumes=off;volume_list=;volume_own=;" "no record at all: off"
want "$(vol_conf volumes=off volume_list=/mnt/x volume_own=/mnt/z)" "volumes=off;volume_list=/mnt/x;volume_own=/mnt/z;" "off with lists: recorded, not dropped"
# told, then off, then told again, each an install that gives only the
# setting: the lists the first named are the third's.
roundtrip() {
	(
		CONF=$tmp/roundtrip.conf
		work=$tmp/volwork
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		printf 'volumes=told\nvolume_list=/mnt/a /mnt/b\nvolume_own=/mnt/own\n' > "$CONF"
		for sw in off told; do
			volumes="" volume_list="" volume_own="" volume_list_given=no volume_own_given=no
			install_choices --programs /x --volumes "$sw"
			write_conf no unnamed yes
		done
		echo "$volumes [$volume_list] [$volume_own]"
	)
}
want "$(roundtrip)" "told [/mnt/a /mnt/b] [/mnt/own]" "told, then off, then told again: the lists named at first come back"
# The unit is given the choice, falling back to what setup.conf records, and
# an upgrade keeps it, refusing each switch that would change it.
want "$(grep -c 'volumes_flags "${volumes:-$(conf_value volumes 2> /dev/null)}" "${volume_list-$(conf_value volume_list 2> /dev/null)}" "${volume_own-$(conf_value volume_own 2> /dev/null)}"' "$here/guard-setup.sh")" 1 "the unit is given the choice and the lists, falling back to setup.conf"
for sw in --volumes --volume --volume-own --no-volume --no-volume-own; do
	want "$(upgrade_refuses_sw "$sw" && echo yes || echo no)" yes "an upgrade refuses $sw, as it refuses each choice"
done
# What an upgrade reads of what was recorded: off where none is, a list
# checked, and a list recorded with the setting off kept.
recorded_volumes() {
	(
		CONF=$tmp/recorded.conf
		# die ends the shell it is in, so the first read is in one of its own.
		(reconcile_recorded) > /dev/null 2>&1 || { echo "refused"; return; }
		reconcile_recorded > /dev/null 2>&1
		echo "$volumes [$volume_list] [$volume_own]"
	)
}
printf 'bind_tools=no\nvolumes=told\nvolume_list=/mnt/a /mnt/b\nvolume_own=/mnt/own\n' > "$tmp/recorded.conf"
want "$(recorded_volumes)" "told [/mnt/a /mnt/b] [/mnt/own]" "an upgrade reads the recorded setting and lists"
printf 'bind_tools=no\n' > "$tmp/recorded.conf"
want "$(recorded_volumes)" "off [] []" "an install from before the choice: off, which the unit is then written as"
printf 'bind_tools=no\nvolumes=bogus\n' > "$tmp/recorded.conf"
want "$(recorded_volumes)" "refused" "a setting no switch takes: refused"
printf 'bind_tools=no\nvolumes=off\nvolume_list=/mnt/a\n' > "$tmp/recorded.conf"
want "$(recorded_volumes)" "off [/mnt/a] []" "a list recorded with the setting off: read, and kept for a later told"
printf 'bind_tools=no\nvolumes=told\nvolume_list=/mnt/a b\n' > "$tmp/recorded.conf"
want "$(recorded_volumes)" "refused" "a recorded mount point that is none: refused"
# The look-alike rule, R-038: refused by default, which gives the unit
# nothing; told and off are given.
want "$(lookalike_flags refused)" "" "refused, its default: nothing given, the unit as before"
want "$(lookalike_flags "")" "" "an install from before the rule: its default"
want "$(lookalike_flags told)" " --path-lookalike told" "told: given"
want "$(lookalike_flags off)" " --path-lookalike off" "off: given"
unit_pl='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --path-lookalike told'
has "$(path_lookalike_status "$unit_pl" told)" "path lookalike: told, so a file named guard put in a folder on the PATH is let through and told" "status: told, by the unit"
want "$(path_lookalike_status "$unit_pl" told | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(path_lookalike_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' refused)" "path lookalike: refused, so a file named guard put in a folder on the PATH that R-013 names is refused" "no flag: refused, the default"
has "$(path_lookalike_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "path lookalike: refused" "an install from before it: refused"
want "$(path_lookalike_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(path_lookalike_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --path-lookalike off' off)" "path lookalike: off, so a file named guard put in a folder on the PATH is left to R-013 alone" "off: said"
has "$(path_lookalike_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "setup.conf records off, but guardd-linux's unit gives refused, so an install or upgrade was cut short" "the record says off, the unit refused: an install cut short, said"
# Its flag is in the usage, the header and the unit's assembly, and an
# upgrade refuses it as every choice that install alone changes.
want "$(grep -c -e '--path-lookalike off|told|refused' "$here/guard-setup.sh")" 2 "the header and the usage name it"
want "$(grep -c -F 'ia_cores="$ia_cores$(lookalike_flags' "$here/guard-setup.sh")" 1 "the unit is assembled with it"
want "$(grep -c -F -e '| --path-lookalike) usage "upgrade keeps the recorded choices' "$here/guard-setup.sh")" 1 "an upgrade keeps it as recorded"
want "$(CONF=$tmp/none.conf; install_choices --programs /x; echo "$path_lookalike")" refused "an install that is given none and finds none recorded is refused"
want "$(CONF=$tmp/none.conf; install_choices --programs /x --path-lookalike told; echo "$path_lookalike")" told "and one given told is told"
want "$(grep -c -F 'path_lookalike_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value path_lookalike)"' "$here/guard-setup.sh")" 1 "status says it, from the unit and the record"

# The decision log's level: decisions, its default, gives the unit nothing.
want "$(log_level_flags decisions)" "" "decisions, its default: nothing given, the unit as before"
want "$(log_level_flags "")" "" "an install from before the level: its default"
want "$(log_level_flags sessions)" " --log-level sessions" "sessions: given"
want "$(log_level_flags all)" " --log-level all" "all: given"
unit_level='ExecStart=/opt/guard/bin/guardd-linux --enforce --decision-log /var/lib/guard-linux/decisions.jsonl --log-level sessions'
has "$(log_level_status "$unit_level" sessions)" "decision log: sessions, which adds each program a session runs" "status: sessions, by the unit"
want "$(log_level_status "$unit_level" sessions | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(log_level_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --log-level all' all)" "each file it opens under a home folder or in a listed system place, and each file it creates outside build folders" "status: all, by the unit"
has "$(log_level_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' decisions)" "decision log: decisions, each rule's decision and each session's start" "no flag: decisions, the default"
want "$(log_level_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "an install from before it: decisions, none cut short"
has "$(log_level_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' all)" "cut short" "the record says all, the unit decisions: an install cut short, said"
setup_text=$(cat "$here/guard-setup.sh")
has "$setup_text" 'echo "log_level=${wc_level:-decisions}"' "setup.conf records the level"
# The line of upgrade's argument loop that refuses every option only install
# changes, one token at a time: a flag is refused only if it stands by itself
# in that line, never as the start of another's name.
upgrade_refusal=$(sed -n '/^cmd_upgrade() {$/,/^}$/p' "$here/guard-setup.sh" | grep 'usage "upgrade keeps the recorded choices')
# upgrade_refuses FLAG DESCRIPTION
upgrade_refuses() {
	case " $(printf '%s' "$upgrade_refusal" | tr '\t' ' ') " in
	*" $1 "* | *" $1) "*) printf 'pass: %s\n' "$2" ;;
	*)
		printf 'FAIL: %s: upgrade does not refuse %s\n' "$2" "$1"
		fails=$((fails + 1))
		;;
	esac
}
upgrade_refuses --log-level "upgrade refuses it, and keeps the one recorded"
# Every choice install reads, but the five an upgrade takes up or reads for
# itself, is one an upgrade refuses: a choice that is added to install and not
# to the refusal is silently dropped by an upgrade.
upgrade_takes="--canaries --developer --no-canaries --programs --remote-over-ssh"
for choice in $(sed -n '/^install_choices() {$/,/^}$/p' "$here/guard-setup.sh" | grep -o -E '^[[:space:]]+--[a-z0-9-]+\)' | tr -d ' \t)' | sort -u); do
	case " $upgrade_takes " in
	*" $choice "*) continue ;;
	esac
	upgrade_refuses "$choice" "upgrade refuses install's choice $choice, and keeps the one recorded"
done
has "$setup_text" 'log_level=$(conf_value log_level)' "upgrade reads the recorded level"

# The records of what happened (R-044): refused by default, which gives the
# unit nothing; told and off given.
want "$(traces_flags refused)" "" "refused, its default: nothing given, the unit as before"
want "$(traces_flags "")" "" "an install from before the choice: its default"
want "$(traces_flags told)" " --traces told" "told: given"
want "$(traces_flags off)" " --traces off" "off: given"
unit_traces='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --traces told'
has "$(traces_status "$unit_traces" told)" "traces: told, so a session's write of a record of what happened is let through and told" "status: told, by the unit"
want "$(traces_status "$unit_traces" told | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(traces_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' refused)" "traces: refused, so a session's write of a record of what happened" "no flag: refused, the default"
has "$(traces_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "traces: refused" "an install from before it: refused"
want "$(traces_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(traces_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --traces off' off)" "traces: off, so a session's write" "off: said"
has "$(traces_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "cut short" "the record says told, the unit refused: an install cut short, said"
# The recorded setting is read back and checked; an upgrade keeps it.
traces_conf_save=$CONF
CONF=$(mktemp)
printf 'traces=told\n' > "$CONF"
want "$(conf_value traces)" told "setup.conf records the setting"
want "$(traces_flags "${traces:-$(conf_value traces 2> /dev/null)}")" " --traces told" "a caller that sets nothing keeps the recorded setting in the unit"
rm -f "$CONF"
CONF=$traces_conf_save
want "$(grep -c 'echo "traces=${wc_traces:-refused}"' "$here/guard-setup.sh")" 1 "the record is written, refused unless given"
want "$(grep -c -- '--traces)' "$here/guard-setup.sh")" 1 "--traces is a case of install's arguments"
upgrade_refuses --traces "upgrade refuses --traces, keeping the recorded one"
want "$([ "$(grep -c -- '--traces off|told|refused' "$here/guard-setup.sh")" -ge 2 ] && echo yes)" yes "the usage text and its comment both name --traces off|told|refused"
# The sites that give, record, read back and say the setting are each there.
gs_has() { grep -c -F -- "$1" "$here/guard-setup.sh"; }
want "$(gs_has 'case $2 in off | told | refused) traces=$2 ;;')" 1 "install takes the three words"
want "$(gs_has 'ia_cores="$ia_cores$(traces_flags "${traces:-$(conf_value traces 2> /dev/null)}")"')" 1 "the unit is given the setting, as given or recorded"
want "$(gs_has 'traces_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value traces)"')" 1 "status says it, beside the record"
want "$(gs_has "case \$traces in off | told | refused) ;; '') traces=refused ;;")" 1 "an upgrade reads the record back, refused for an install from before it"
want "$(gs_has 'wc_traces=${traces:-$(conf_value traces 2> /dev/null)}')" 1 "the record keeps what is recorded where none is given"

# Disguised names and programs: told by default, which gives the unit
# nothing; off given alone.
want "$(disguise_flags told)" "" "disguise told, its default: nothing given, the unit as before"
want "$(disguise_flags "")" "" "an install from before the setting: its default"
want "$(disguise_flags off)" " --disguise off" "disguise off: said"
unit_disguise='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --disguise off'
has "$(disguise_status "$unit_disguise" off)" "disguise: off, so no disguised name or program is told" "status: off, by the unit"
want "$(disguise_status "$unit_disguise" off | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(disguise_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told)" "disguise: told, never refused" "no flag: told, the default"
has "$(disguise_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "")" "disguise: told" "an install from before it: told"
want "$(disguise_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" | grep -c 'cut short')" 0 "and no install cut short"
has "$(disguise_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off)" "cut short" "the record says off, the unit told: an install cut short, said"
has "$(disguise_status "$unit_disguise" told)" "cut short" "the record says told, the unit off: an install cut short, said"
# A caller that never sets disguise itself, as ssh-agent enable and disable
# never do, keeps what setup.conf records.
unset disguise
dg_conf_save=$CONF
CONF=$(mktemp)
printf 'disguise=off\n' > "$CONF"
want "$(disguise_flags "${disguise:-$(conf_value disguise 2> /dev/null)}")" " --disguise off" "a caller that sets nothing: the recorded off kept"
printf 'disguise=told\n' > "$CONF"
want "$(disguise_flags "${disguise:-$(conf_value disguise 2> /dev/null)}")" "" "the recorded told: nothing given"
rm -f "$CONF"
CONF=/nonexistent/setup.conf
want "$(disguise_flags "${disguise:-$(conf_value disguise 2> /dev/null)}")" "" "no record at all: told"
CONF=$dg_conf_save
# The sites that give it, each once: the unit is given the setting as given or
# recorded, status says it beside the record, an upgrade reads the record back
# (told for an install from before it), and the record keeps what is recorded
# where none is given.
want "$(gs_has 'case $2 in off | told) disguise=$2 ;; *) usage "--disguise is off or told, not $2" ;; esac')" 1 "install takes the two words"
want "$(gs_has 'ia_cores="$ia_cores$(disguise_flags "${disguise:-$(conf_value disguise 2> /dev/null)}")"')" 1 "the unit is given the disguise setting, as given or recorded"
want "$(gs_has 'disguise_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value disguise)"')" 1 "status says the disguise setting, beside the record"
want "$(gs_has "case \$disguise in off | told) ;; '') disguise=told ;;")" 1 "an upgrade reads the disguise record back, told for an install from before it"
want "$(gs_has 'wc_disguise=${disguise:-$(conf_value disguise 2> /dev/null)}')" 1 "the record keeps the disguise setting where none is given"
want "$(gs_has 'echo "disguise=${wc_disguise:-told}"')" 1 "and writes it"
# Each of the settings added with the Linux rules R-040 to R-103, at the three
# sites each has beside its unit flag: setup.conf records it, an upgrade reads
# the record back, and status shows it beside the record.
for opt in history system_secrets session_tools device_capture device_raw traces disguise path_lookalike; do
	want "$(sed -n '/^write_conf() {$/,/^}$/p' "$here/guard-setup.sh" | grep -c -F -- "echo \"$opt=")" 1 "setup.conf records $opt"
	want "$(sed -n '/^reconcile_recorded() {$/,/^}$/p' "$here/guard-setup.sh" | grep -c -E -- "^[[:space:]]+$opt"'=\$\(conf_value '"$opt"'\)$')" 1 "an upgrade reads $opt back from the record"
	want "$(sed -n '/^cmd_status() {$/,/^}$/p' "$here/guard-setup.sh" | grep -c -F -- "\"\$(conf_value $opt)\"")" 1 "status shows $opt beside the record"
done
systemctl() {
	case "$*" in
	"show -p InvocationID --value guardd-linux.service") echo inv43 ;;
	*) return 1 ;;
	esac
}
journalctl() {
	case "$*" in
	*"_SYSTEMD_INVOCATION_ID=inv43"*) printf 'guardd-linux: something\n%s\n' "$alone" ;;
	*) return 1 ;;
	esac
}
want "$(exposed_listing_alone)" "$alone" "the word read from guardd-linux's journal since its last start"
journalctl() { printf 'guardd-linux: started in 9 ms\n'; }
want "$(exposed_listing_alone)" "" "none said: nothing"
unset -f systemctl journalctl

echo "== the content switch"
lines='browser=own:/usr/bin/timeout browser=child:/usr/bin/nice mediator=own:/usr/bin/setsid'
want "$(content_flags told "$lines")" " --content-sessions told --handler browser=own:/usr/bin/timeout --handler browser=child:/usr/bin/nice --handler mediator=own:/usr/bin/setsid" "told: given with each handler's line"
want "$(content_flags refused 'v=own:/usr/bin/md5sum')" " --content-sessions refused --handler v=own:/usr/bin/md5sum" "refused: given"
want "$(content_flags off "")" "" "off, the default: nothing given, the unit as before"
want "$(content_flags "" "")" "" "an install from before the choice: off"
for good in browser=own:/usr/bin/timeout mail.client_2-x=child:/usr/lib/aarch64-linux-gnu/helper+x portal=mediator:/usr/libexec/xdg-desktop-portal; do
	want "$(handler_line_ok "$good")" yes "--handler $good: taken"
done
for bad in "" browser browser=own: "=own:/usr/bin/timeout" "b=mine:/usr/bin/timeout" "b=own:usr/bin/timeout" "b=own:/usr/bin/time out" 'b=own:/usr/bin/$HOME' "b=own:/usr/bin/time%U" "b=own:/usr/bin/a:b" "b=own:/usr/bin/a=b" "b c=own:/usr/bin/timeout"; do
	want "$(handler_line_ok "$bad")" no "--handler '$bad': refused before guardd-linux is asked"
done
# Each line judged by the new guardd-linux, then its file's MD5 by dpkg's
# record, before anything changes.
hprog="$tmp/handler-programs"
mkdir -p "$hprog"
cat > "$hprog/guardd-linux" << 'EOF'
#!/bin/sh
case $2 in
*=own:/usr/bin/bash) echo "guardd-linux: --handler names a shell or an interpreter" >&2; exit 3 ;;
*=own:/usr/bin/false) echo "guardd-linux: --handler \"$2\": /usr/bin/false is not root's alone down every folder" >&2; exit 1 ;;
*) echo "$2: of the package coreutils"; exit 0 ;;
esac
EOF
chmod 755 "$hprog/guardd-linux"
owner_package() { case $1 in /usr/bin/unowned | /bin/unowned | /usr/bin/true) ;; *) echo coreutils ;; esac; }
package_md5() { [ "$2" != /usr/bin/true ] || return 0; echo 0123456789abcdef0123456789abcdef; }
md5sum() { case $(cat) in changed) echo "ffffffffffffffffffffffffffffffff  -" ;; *) echo "0123456789abcdef0123456789abcdef  -" ;; esac; }
printf 'same' > "$tmp/same-file"
printf 'changed' > "$tmp/changed-file"
want "$(handler_md5 "$tmp/same-file")" "" "the MD5 dpkg recorded: nothing said"
has "$(handler_md5 "$tmp/changed-file")" "not the one package coreutils records" "another MD5: refused"
has "$(handler_md5 /usr/bin/unowned)" "owned by no one package" "no package's: refused"
# A package that lists /bin/X under the merged /usr
# owns /usr/bin/X, its MD5 read by the path it lists, as guardd-linux reads
# dpkg's lists.
want "$(merged_paths /usr/bin/true | paste -s -d ' ' -)" "/usr/bin/true /bin/true" "a program under /usr by its path and the one a package may list"
want "$(merged_paths /opt/x/bin/y)" "/opt/x/bin/y" "elsewhere by its path alone"
want "$(handler_md5 /usr/bin/true)" "" "listed as /bin/true: its package's MD5, by the path it lists"
want "$(handler_refusal "$hprog" browser=own:/usr/bin/timeout /dev/null)" "" "a handler guardd-linux takes, whose MD5 is dpkg's: nothing said"
has "$(handler_refusal "$hprog" browser=own:/usr/bin/bash /dev/null)" "line: --handler names a shell or an interpreter" "guardd-linux's refusal of the line, its exit 3, in its own words"
has "$(handler_refusal "$hprog" browser=own:/usr/bin/false /dev/null)" "file: --handler" "guardd-linux's refusal of the file alone, its exit 1, in its own words"
has "$(handler_refusal "$hprog" browser=own:/usr/bin/timeout "$tmp/changed-file")" "file: " "dpkg's MD5 not matched: the file refused"
has "$(handler_refusal "$hprog" browser=own:/usr/bin/timeout "$tmp/changed-file")" "not the one package" "in dpkg's words"
# An install stops on either; an upgrade stops on a line refused whatever
# its file, but keeps one whose file fails, and says so, as guardd-linux
# keeps it, marking by its path alone.
out=$(check_handlers "$hprog" "b=own:/usr/bin/true b=own:/usr/bin/false" 2>&1)
want "$?" 1 "install: a file that fails stops it"
has "$out" "a handler cannot be named, so nothing was changed" "install: said"
out=$(check_handlers "$hprog" "b=own:/usr/bin/true b=own:/usr/bin/false" upgrade 2>&1)
want "$?" 0 "upgrade: a file that fails does not stop it"
has "$out" "keeps its line but marks by its path alone" "upgrade: the line kept, said"
has "$out" "b=own:/usr/bin/false: --handler" "upgrade: the line kept named, in guardd-linux's words"
out=$(check_handlers "$hprog" "b=own:/usr/bin/true b=own:/usr/bin/bash" upgrade 2>&1)
want "$?" 1 "upgrade: a line refused whatever its file stops it"
has "$out" "b=own:/usr/bin/bash: --handler names a shell" "upgrade: the refused line named"
# A mediator's path named by another line, under any
# name, in any order, stops an install and an upgrade before anything else.
want "$(mediator_shared "b=own:/usr/bin/chrt m=mediator:/usr/bin/chrt")" "m=mediator:/usr/bin/chrt" "a mediator's path another handler's own image: found"
want "$(mediator_shared "m=mediator:/usr/bin/chrt b=child:/usr/bin/chrt")" "m=mediator:/usr/bin/chrt" "a mediator's path another's child: found"
want "$(mediator_shared "m=mediator:/usr/bin/chrt b=own:/usr/bin/true")" "" "a mediator's path named once: nothing"
out=$(check_handlers "$hprog" "b=own:/usr/bin/true m=mediator:/usr/bin/true" upgrade 2>&1)
want "$?" 1 "upgrade: a mediator's path named twice stops it"
has "$out" "is a mediator's image, which no other --handler line may name" "and says why"
cat > "$hprog/guardd-linux" << 'EOF'
#!/bin/sh
exit 2
EOF
out=$(check_handlers "$hprog" "b=own:/usr/bin/true" upgrade 2>&1)
want "$?" 1 "upgrade: guardd-linux failing otherwise stops it, as a line refused"
unset -f owner_package package_md5 md5sum
unit_content='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --content-sessions told --handler browser=own:/usr/bin/timeout --handler browser=child:/usr/bin/nice --handler mediator=own:/usr/bin/setsid'
has "$(content_status "$unit_content" told "$lines")" "content handlers' children: told, by the handlers browser, mediator" "status: told, by the unit, with its handlers' names"
want "$(content_status "$unit_content" told "$lines" | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(content_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off "")" "content handlers' children: off, the default," "off: said, as the default"
has "$(content_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told "$lines")" "cut short" "the record says told, the unit off: an install cut short, said"
has "$(content_status "$unit_content" told "browser=own:/usr/bin/timeout")" "cut short" "the record's handlers not the unit's: cut short, said"
left="CONTENT HANDLER mediator HAS NO CONFIRMED IMAGE: it is marked by its path alone"
has "$(content_status "$unit_content" told "$lines" "$left")" "but guardd-linux says $left" "guardd-linux's word that a handler is left out, said"
has "$(content_on_text told "$lines")" "R-008, R-013, R-016, R-017, R-018, R-027, R-028 and R-038" "the install's last word: what told keeps refused"
has "$(content_on_text refused "$lines")" "browser, mediator" "and the handlers by name"
systemctl() {
	case "$*" in
	"show -p InvocationID --value guardd-linux.service") echo inv44 ;;
	*) return 1 ;;
	esac
}
journalctl() {
	case "$*" in
	*"_SYSTEMD_INVOCATION_ID=inv44"*) printf 'guardd-linux: something\ncontent: --handler v=own:/usr/local/bin/v is not confirmed: no package\n%s\n' "$left" ;;
	*) return 1 ;;
	esac
}
has "$(content_left_out)" "is not confirmed" "guardd-linux's first word of what of the content kind it could not confirm, read from its journal since its last start"
journalctl() { printf 'guardd-linux: started in 9 ms\n'; }
want "$(content_left_out)" "" "none said: nothing"
unset -f systemctl journalctl

echo "== the network layer"
for good in anthropic=registry.guard.test npm=registry.npmjs.org pypi=x-y.example.co "crates=a.b.c-d.example"; do
	want "$(network_host_ok "$good")" yes "--network-host $good: taken"
done
for bad in "" npm pip=x.test npm=x..test npm=.x.test npm=x.test. "npm=x test" "npm=$(printf 'a%.0s' $(seq 1 254))" "npm=$(printf 'a%.0s' $(seq 1 64)).b"; do
	want "$(network_host_ok "$bad")" no "--network-host '$bad': refused before guardd-linux is asked"
done
want "$(network_flags told told told "")" " --network told --network-dns-port 890 --network-dns-socket /run/guard/dns.sock --network-dns-account guard-dns" "told, agents told, remote told: --network alone, the unit as before otherwise, and guard-dns's own account, port and socket"
want "$(network_flags on refused refused "npm=x.test anthropic=y.test")" " --network on --network-agents refused --network-remote refused --network-host npm=x.test --network-host anthropic=y.test --network-dns-port 890 --network-dns-socket /run/guard/dns.sock --network-dns-account guard-dns" "on, agents refused, remote refused, two hosts: all given"
want "$(network_flags off told told "")" "" "off, the default: nothing given, the unit as before"
want "$(network_flags "" "" "" "")" "" "an install from before the choice: off"
want "$(network_flags told told off "")" " --network told --network-remote off --network-dns-port 890 --network-dns-socket /run/guard/dns.sock --network-dns-account guard-dns" "remote off, not its own default told: given, even with agents at their default"
unit_network='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --network told --network-agents refused --network-host npm=x.test'
has "$(network_status "$unit_network" told "npm=x.test")" "the network layer: told, agents' other destinations refused, a remote login's told, hosts added: npm=x.test" "status: told, by the unit, with its hosts"
want "$(network_status "$unit_network" told "npm=x.test" | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(network_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off "")" "the network layer: off" "off: said"
has "$(network_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told "npm=x.test")" "cut short" "the record says told, the unit off: an install or upgrade cut short, said"
has "$(network_status "$unit_network" told "anthropic=y.test")" "cut short" "the record's hosts not the unit's: cut short, said"
# A caller of install_all
# that never sets network, network_agents, network_remote or network_hosts
# itself must still reconcile from setup.conf, not crash under set -u (this
# file's own set -u, line 11) nor silently reset to the switches' bare
# defaults. Proven here by calling install_all's own call-site expression
# directly with every one of the four left genuinely unset. This re-types
# the call site rather than exercising cmd_ssh_agent or install_all
# themselves, which this file, a check of guard-setup.sh's pure parts
# alone, cannot run; it would not alone catch remote, exposed and
# the tripwire being dropped the same way, since each read at
# install_all's own call site uses a bare default, not this fallback;
# cmd_ssh_agent calls reconcile_recorded for those, which only a VM can
# really prove.
unset network network_agents network_remote network_hosts
nw_conf_save=$CONF
CONF=$(mktemp)
printf 'network=on\nnetwork_agents=refused\nnetwork_remote=refused\nnetwork_hosts=npm=x.test\n' > "$CONF"
want "$(network_flags "${network:-$(conf_value network 2> /dev/null)}" "${network_agents:-$(conf_value network_agents 2> /dev/null)}" "${network_remote:-$(conf_value network_remote 2> /dev/null)}" "${network_hosts-$(conf_value network_hosts 2> /dev/null)}")" " --network on --network-agents refused --network-remote refused --network-host npm=x.test --network-dns-port 890 --network-dns-socket /run/guard/dns.sock --network-dns-account guard-dns" "a caller that never sets these (ssh-agent enable and disable): reconciled from setup.conf, not reset"
rm -f "$CONF"
CONF=/nonexistent/setup.conf
want "$(network_flags "${network:-$(conf_value network 2> /dev/null)}" "${network_agents:-$(conf_value network_agents 2> /dev/null)}" "${network_remote:-$(conf_value network_remote 2> /dev/null)}" "${network_hosts-$(conf_value network_hosts 2> /dev/null)}")" "" "the same, no setup.conf at all (a fresh install): off, not a crash"
CONF=$nw_conf_save
# Network add and remove were case- and dot-sensitive, while
# guardd-linux's own parse_host (policy::net::canonical) lower-cases a
# host and takes off a trailing dot, so the same host under a different
# case or with one could be added twice, or never matched to remove.
want "$(network_host_canonical "pypi=PyPI.Org.")" "pypi=pypi.org" "a mixed-case host with a trailing dot: lower-cased, the dot taken off"
want "$(network_host_canonical "npm=registry.npmjs.org")" "npm=registry.npmjs.org" "already canonical: unchanged"
want "$(network_host_canonical "crates=X.Review.Test..")" "crates=x.review.test" "more than one trailing dot: all taken off"
# An install's own account and unit for guard-dns (make_dns_account,
# dns_unit_text) should leave guardd-linux's journal silent of this word in
# the ordinary case; these cases prove status still reads it correctly for
# the case that is not ordinary, guard-dns stopped or crashed after a good
# start.
has "$(network_status "$unit_network" told "npm=x.test" "GUARD'S FORWARDER OF NAMES DOES NOT ANSWER: a script's and a content session's lookups are refused, closed, and an agent's go to the address asked")" "but guardd-linux says GUARD'S FORWARDER OF NAMES DOES NOT ANSWER" "status: guardd-linux's own word that its forwarder does not answer, said"
want "$(network_status "$unit_network" told "npm=x.test" "GUARD'S FORWARDER OF NAMES DOES NOT ANSWER: x" | grep -c 'cut short')" 0 "and not read as an install or upgrade cut short"
want "$(network_status "$unit_network" told "npm=x.test" | grep -c 'FORWARDER')" 0 "nothing said where guardd-linux said nothing of it"
systemctl() {
	case "$*" in
	"show -p InvocationID --value guardd-linux.service") echo inv45 ;;
	*) return 1 ;;
	esac
}
journalctl() {
	case "$*" in
	*"_SYSTEMD_INVOCATION_ID=inv45"*) printf 'guardd-linux: something\nguardd-linux: warning: GUARD'"'"'S FORWARDER OF NAMES DOES NOT ANSWER: a script'"'"'s and a content session'"'"'s lookups are refused, closed, and an agent'"'"'s go to the address asked\n' ;;
	*) return 1 ;;
	esac
}
has "$(network_forwarder_down)" "GUARD'S FORWARDER OF NAMES DOES NOT ANSWER" "the word read from guardd-linux's journal since its last start"
journalctl() { printf 'guardd-linux: started in 9 ms\n'; }
want "$(network_forwarder_down)" "" "none said: nothing"
unset -f systemctl journalctl

echo "== the hierarchy's folder, a stand-in's sign left in it"
lineage_left=$(
	mount() { :; }
	umount() { :; }
	sleep() { :; }
	wc() { command wc "$@" | tr -d ' '; }
	LINEAGE=$(mktemp -d "$tmp/lineage.XXXXXX")/at
	mkdir -p "$LINEAGE/mnt" "$LINEAGE/standing-in"
	echo guard-0123456789abcdef0123456789abcdef > "$LINEAGE/name"
	release_lineage 2> /dev/null
	[ -e "$LINEAGE" ] && echo "left there" || echo "gone"
)
has "$lineage_left" "gone" "the folder goes with it"
echo "== guardd-linux's unit"
daemon_unit=$(daemon_unit_text "")
has "$daemon_unit" "CPUWeight=1000" "it has ten times the usual weight among the system's services"
has "$daemon_unit" "Nice=-10" "and a priority over what shares its cgroup or autogroup"
has "$daemon_unit" "KillMode=process" "what it starts before it ends itself for a stall outlives it"
has "$daemon_unit" "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6" "it opens Unix and netlink sockets, the Internet families kept for its account lookups"
has "$daemon_unit" "CapabilityBoundingSet=~CAP_SYS_MODULE CAP_SYS_RAWIO" "capabilities it never uses are out of its bounding set"
has "$daemon_unit" "SystemCallFilter=~@clock @cpu-emulation @module @obsolete @raw-io @reboot @swap" "system calls it never makes are refused"
has "$daemon_unit" "SystemCallErrorNumber=EPERM" "a refused call fails alone, never ending the daemon"
has "$daemon_unit" "SystemCallArchitectures=native" "no other architecture's calls, so the address families hold for every way into a socket"
if printf '%s\n' "$daemon_unit" | grep -q -E '^(ProtectSystem|ReadWritePaths|ReadOnlyPaths|PrivateTmp|ProtectHome|PrivateMounts)='; then
	printf 'FAIL: %s\n' "guardd-linux has no mount namespace"
	fails=$((fails + 1))
else
	printf 'pass: %s\n' "guardd-linux has no mount namespace, which would hide its cgroup hierarchy and keep it from R-013's places"
fi

echo "== guard-dns, Guard's forwarder of names"
dns_unit=$(dns_unit_text)
want "$(printf '%s\n' "$dns_unit" | head -n 1)" "# $MARK_TEXT" "guard-dns's unit is marked as this installer's"
has "$dns_unit" "ExecStart=/opt/guard/bin/guard-dns --daemon-socket /run/guard/dns.sock" "it runs as its own account, asking guardd-linux on DNS_SOCKET for its ports and lists"
for du_case in told:told on:on :on sometimes:on; do
	want "$(dns_unit_text "${du_case%%:*}" | sed -n 's/^ExecStart=.* --network //p')" "${du_case#*:}" "a choice of '${du_case%%:*}': the forwarder is given --network ${du_case#*:}, refusing unless told"
done
want "$(grep -c 'dns_unit_text "$ia_network" > ' "$here/guard-setup.sh")" 1 "install and upgrade give the unit the layer's own choice"
has "$dns_unit" "User=guard-dns" "it runs as the account it was made for"
has "$dns_unit" "After=guardd-linux.service" "it starts after guardd-linux, which makes the socket it asks on"
has "$dns_unit" "CapabilityBoundingSet=CAP_NET_BIND_SERVICE" "it may bind a port below 1024, and nothing more of root's"
has "$dns_unit" "AmbientCapabilities=CAP_NET_BIND_SERVICE" "given by its unit alone, never by a session"
for dn_line in NoNewPrivileges=yes "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" ProtectSystem=strict ProtectHome=yes PrivateTmp=yes LockPersonality=yes MemoryDenyWriteExecute=yes SystemCallFilter=@system-service SystemCallArchitectures=native RestrictRealtime=yes RestrictSUIDSGID=yes RestrictNamespaces=yes Restart=always; do
	has "$dns_unit" "$dn_line" "its unit narrows it: $dn_line"
done
getent() { return 1; }
if our_dns_account guard-dns; then printf 'FAIL: %s\n' "our_dns_account: no such account at all is not ours"; fails=$((fails + 1)); else printf 'pass: %s\n' "our_dns_account: no such account at all is not ours"; fi
getent() { case "$*" in "passwd guard-dns") printf 'guard-dns:x:999:999:%s:/nonexistent:/usr/sbin/nologin\n' "Guard's forwarder of names" ;; *) return 1 ;; esac; }
if our_dns_account guard-dns; then printf 'pass: %s\n' "our_dns_account: the comment this installer writes is recognised"; else printf 'FAIL: %s\n' "our_dns_account: the comment this installer writes is recognised"; fails=$((fails + 1)); fi
getent() { case "$*" in "passwd guard-dns") printf 'guard-dns:x:999:999:some other comment:/nonexistent:/usr/sbin/nologin\n' ;; *) return 1 ;; esac; }
if our_dns_account guard-dns; then printf 'FAIL: %s\n' "our_dns_account: a differently-commented account is not ours"; fails=$((fails + 1)); else printf 'pass: %s\n' "our_dns_account: a differently-commented account is not ours"; fi
unset -f getent

echo "== the groups that make an account as good as root"
want "$ROOT_GROUPS" "docker lxd incus incus-admin libvirt disk" "the list names Incus's full-access group beside its restricted one"
id() { printf '%s' "dev adm incus-admin sudo"; }
want "$(root_groups dev)" "incus-admin" "an account in Incus's full-access group is named"
id() { printf '%s' "dev incus"; }
want "$(root_groups dev)" "incus" "an account in Incus's restricted group is named too"
id() { printf '%s' "dev incus-adminx xincus-admin admin"; }
want "$(root_groups dev)" "" "a group whose name only holds one of the list's is not named"
id() { printf '%s' "dev disk incus-admin docker libvirt lxd incus"; }
want "$(root_groups dev)" "docker lxd incus incus-admin libvirt disk" "every group an account is in, in the list's order"
id() { printf '%s' "dev adm sudo"; }
want "$(root_groups dev)" "" "an account in none of them: none named"
id() { printf '%s' "dev incus-admin"; }
has "$(SUDO_USER=dev tell_root_groups echo)" "warning: dev is in incus-admin, which make an account as good as root" "the developer's account in Incus's full-access group is warned of"
id() { printf '%s' "dev adm"; }
has "$(SUDO_USER=dev tell_root_groups echo)" "dev is in none of the groups that make an account as good as root (docker lxd incus incus-admin libvirt disk)" "an account in none: the list said, with Incus's full-access group in it"
unset -f id

echo "== which sessions are refused the sockets as good as root (--root-sockets)"
want "$ROOT_SOCKETS_DEFAULT" told "the default is told, as before the option"
want "$(root_sockets_flags told)" "" "told: nothing in the unit"
want "$(root_sockets_flags '')" "" "none recorded, as by an install from before the choice: nothing"
want "$(root_sockets_flags scripts)" " --root-sockets scripts" "scripts: the flag"
want "$(root_sockets_flags all)" " --root-sockets all" "all: the flag"
want "$(root_sockets_flags refused)" "" "a word the daemon never takes: nothing"
has "$(root_sockets_text scripts)" "refused to an install or build script's session, wherever it runs" "scripts: says whom it refuses"
has "$(root_sockets_text scripts)" "told, not refused, to every other, a coding agent's among them" "scripts: says whom it tells"
has "$(root_sockets_text all)" "refused to every session, a coding agent's among them, which loses docker, podman, lxc and incus" "all: says its cost"
has "$(root_sockets_text all)" "you, and whatever runs outside every session, are never refused" "all: says the developer is never refused"
has "$(root_sockets_text told)" "told, the default" "told: says it is the default"
has "$(root_sockets_text '')" "told, the default" "none: as told"
unit_all='[Service]
ExecStart=/opt/guard/bin/guardd-linux --enforce --root-sockets all --outside on'
unit_none='[Service]
ExecStart=/opt/guard/bin/guardd-linux --enforce --outside on'
has "$(root_sockets_status "$unit_all" all)" "sockets as good as root: all: " "status reads the unit's setting"
has "$(root_sockets_status "$unit_none" '')" "sockets as good as root: told, the default" "a unit with none: told"
has "$(root_sockets_status "$unit_all" scripts)" "setup.conf records scripts, but guardd-linux's unit gives all, so an install or upgrade was cut short" "a record and a unit that differ: said"
want "$(root_sockets_status "$unit_none" told | grep -c 'cut short')" 0 "a record and a unit that agree: nothing said"
# setup.conf: written as given, kept where not given, told where none, and a
# value no setting takes is refused on reading.
conf=$tmp/root-sockets.conf
CONF=$conf
work=$tmp/root-sockets-work
mkdir -p "$work"
put() { cp "$1" "$2"; }
rm -f "$conf"
(root_sockets=scripts write_conf yes no yes > /dev/null)
want "$(sed -n 's/^root_sockets=//p' "$conf")" scripts "install --root-sockets scripts: written to setup.conf"
(root_sockets="" write_conf yes no yes > /dev/null)
want "$(sed -n 's/^root_sockets=//p' "$conf")" scripts "a run that gives none keeps the recorded one"
(root_sockets=all write_conf yes no yes > /dev/null)
want "$(sed -n 's/^root_sockets=//p' "$conf")" all "install --root-sockets all: written over it"
rm -f "$conf"
(root_sockets="" write_conf yes no yes > /dev/null)
want "$(sed -n 's/^root_sockets=//p' "$conf")" told "none given and none recorded: told"
printf 'root_sockets=scripts\n' > "$conf"
(recorded_footholds; echo "$rf_root") > "$tmp/rf.out" 2>&1
want "$(cat "$tmp/rf.out")" scripts "a recorded setting is read"
printf 'root_sockets=everything\n' > "$conf"
out=$( (recorded_footholds) 2>&1 )
has "$out" "records everything for the sockets as good as root, none of told, scripts and all" "a recorded word no setting takes is refused"
printf 'bind_tools=yes\n' > "$conf"
(recorded_footholds; echo "[$rf_root]") > "$tmp/rf.out" 2>&1
want "$(cat "$tmp/rf.out")" "[]" "an install from before the option records none"
# install's argument: each word, a bad one and a missing one refused.
for w in told scripts all; do
	got=$( (install_choices --root-sockets "$w"; echo "$root_sockets") 2> /dev/null )
	want "$got" "$w" "install --root-sockets $w"
done
rm -f "$conf"
got=$( (install_choices; echo "$root_sockets") 2> /dev/null )
want "$got" told "install with none given and none recorded: told"
printf 'root_sockets=all\n' > "$conf"
got=$( (install_choices; echo "$root_sockets") 2> /dev/null )
want "$got" all "install with none given keeps the recorded one"
got=$( (install_choices --root-sockets told; echo "$root_sockets") 2> /dev/null )
want "$got" told "install --root-sockets told changes the recorded one back"
for bad in refused off yes ALL ""; do
	(install_choices --root-sockets "$bad") > /dev/null 2>&1
	want "$?" 2 "install --root-sockets '$bad': refused"
done
(install_choices --root-sockets) > /dev/null 2>&1
want "$?" 2 "install --root-sockets with no word: refused"
out=$( (cmd_upgrade --root-sockets all) 2>&1 )
rc=$?
want "$rc" 2 "upgrade keeps the recorded choice: --root-sockets is refused there"
has "$out" "upgrade keeps the recorded choices; to change them, run install" "and says why, as for every other choice"
# reconcile_recorded: upgrade, network add and the like keep it.
printf 'bind_tools=yes\nroot_sockets=all\n' > "$conf"
got=$( (reconcile_recorded; echo "$root_sockets") 2> /dev/null )
want "$got" all "upgrade keeps the recorded setting"
printf 'bind_tools=yes\n' > "$conf"
got=$( (reconcile_recorded; echo "$root_sockets") 2> /dev/null )
want "$got" told "an install from before the option: told"
unset -f put
CONF=/etc/guard-linux/setup.conf

echo "== the phrase file is this installer's"
want "$PHRASES" "$ETC/phrases" "the phrase file is in the configuration folder"
ph=$(mktemp -d "${TMPDIR:-/tmp}/guard-phrases-test.XXXXXX")
: > "$ph/phrases"
: > "$ph/.phrases.lock"
: > "$ph/.phrases.4242.0"
if only_ours "$ph"; then printf 'pass: %s\n' "a folder holding only the phrase file, its hold and a temporary file of it is this installer's"; else printf 'FAIL: %s\n' "a folder holding only the phrase file, its hold and a temporary file of it is this installer's"; fails=$((fails + 1)); fi
want "$GUARDS" "$ETC/guards.json" "the guards file is in the configuration folder"
: > "$ph/guards.json"
: > "$ph/hook-folders"
: > "$ph/.guards.lock"
: > "$ph/.guards.json.4242"
if only_ours "$ph"; then printf 'pass: %s\n' "and so is one with the guards file, its lock and a temporary file of it"; else printf 'FAIL: %s\n' "and so is one with the guards file, its lock and a temporary file of it"; fails=$((fails + 1)); fi
: > "$ph/phrases.bak"
if only_ours "$ph"; then printf 'FAIL: %s\n' "a folder that also holds another file of that name is not"; fails=$((fails + 1)); else printf 'pass: %s\n' "a folder that also holds another file of that name is not"; fi
rm -rf "${ph:?}"
echo "== the analyser: its unit, packaging/linux/guard-analyse.service"
an_file=$here/guard-analyse.service
an_unit=$(cat "$an_file")
# has_line TEXT LINE DESCRIPTION: LINE is a whole line of TEXT, not a part of
# one and not a word in a comment.
has_line() {
	if printf '%s\n' "$1" | grep -q -x -F -- "$2"; then
		printf 'pass: %s\n' "$3"
	else
		printf 'FAIL: %s: no line is exactly %s\n' "$3" "$2"
		fails=$((fails + 1))
	fi
}
# lacks_line TEXT PREFIX DESCRIPTION: no line of TEXT starts with PREFIX.
lacks_line() {
	if printf '%s\n' "$1" | grep -q -- "^$2"; then
		printf 'FAIL: %s: a line starts with %s\n' "$3" "$2"
		fails=$((fails + 1))
	else
		printf 'pass: %s\n' "$3"
	fi
}
want "$(head -n 1 "$an_file")" "# $MARK_TEXT" "the unit is marked as this installer's, so that uninstall removes it and removes no unit of another's"
has_line "$an_unit" "ExecStart=$BIN/guard-analyse watch --config $ANALYSE_CONF" "it runs guard-analyse watch on the configuration this installer writes"
has_line "$an_unit" "After=$UNIT" "it starts after guardd-linux, whose decision log it reads"
has_line "$an_unit" "ReadOnlyPaths=$ETC" "its configuration is read-only to it"
has_line "$an_unit" "ReadWritePaths=$ANALYSE_DIR" "it writes in a folder of its own, where its findings are"
want "$(printf '%s\n' "$an_unit" | grep -c '^ReadWritePaths=')" 1 "it may write in one place only"
want "$(printf '%s\n' "$an_unit" | grep -c -x -F "ReadWritePaths=$DECISION_DIR")" 0 "not the daemon's folder, with its decision log, held sessions and signed hosts"
lacks_line "$an_unit" "IPAddressAllow=::1/128" "it lets no ::1 through, which its configuration refuses to name on Linux"
for an_line in Restart=on-failure NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes IPAddressDeny=any IPAddressAllow=127.0.0.0/8 "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" CPUQuota=50% MemoryMax=256M Nice=19 "CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH" SystemCallFilter=@system-service SystemCallArchitectures=native MemoryDenyWriteExecute=yes LockPersonality=yes RestrictNamespaces=yes RestrictRealtime=yes RestrictSUIDSGID=yes PrivateDevices=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectKernelLogs=yes ProtectControlGroups=yes ProtectClock=yes ProtectHostname=yes StandardOutput=journal StandardError=journal WantedBy=multi-user.target; do
	has_line "$an_unit" "$an_line" "its unit holds $an_line"
done
want "$(printf '%s\n' "$an_unit" | grep -c '^IPAddressAllow=')" 1 "it allows one address range, loopback's, and no other"
lacks_line "$an_unit" "User=" "it runs as root: the decision log is in a folder of root's, mode 700, and another account's processes are read to check the model server"
lacks_line "$an_unit" "PrivateNetwork=" "it has no network of its own, which would hide the model server's loopback port"
lacks_line "$an_unit" "ProtectProc=" "no ProtectProc, which would hide the model server's process from its check"
lacks_line "$an_unit" "ProcSubset=" "no ProcSubset, for the same reason"
has "$an_unit" "# Proposals: half of one CPU and 256 MiB" "its ceilings are labelled proposals, chosen before anything was measured on Linux"
has "$an_unit" "# A proposal: to read which process holds the model server's end" "and so is its set of capabilities"
want "$ANALYSE_CONF" "/etc/guard-linux/analyse.json" "the configuration is root's, in Guard's own folder"
want "$FINDINGS_LOG" "/var/lib/guard-linux/analyse/findings.jsonl" "the findings file is in the analyser's own folder, inside the decision log's"
want "$ANALYSE_DIR" "/var/lib/guard-linux/analyse" "which is the one folder its unit lets it write"
want "$ANALYSE_UNIT_FILE" "/etc/systemd/system/guard-analyse.service" "the unit is installed beside guardd-linux's"

echo "== the analyser: what each option takes"
for good in qwen2.5-coder:latest llama3.2 hf.co/user/model:Q4_K_M a@b+c_d-e "$(printf 'a%.0s' $(seq 1 200))"; do
	want "$(analyse_model_ok "$good")" yes "--analyse-model $(printf '%s' "$good" | cut -c1-40): taken"
done
for bad in "" "a b" 'a"b' 'a\b' 'a$b' 'a;b' 'a%b' "a'b" "$(printf 'a\tb')" "$(printf 'a%.0s' $(seq 1 201))"; do
	want "$(analyse_model_ok "$bad")" no "--analyse-model '$(printf '%s' "$bad" | cut -c1-40)': refused, as the configuration's JSON could not hold it plainly"
done
for good in ollama svc-ollama _llm a1 "$(printf 'a%.0s' $(seq 1 32))"; do
	want "$(analyse_account_ok "$good")" yes "--analyse-server-user $good: taken"
done
for bad in "" root Ollama 1abc -x "a b" a:b 'a"b' "$(printf 'a%.0s' $(seq 1 33))"; do
	want "$(analyse_account_ok "$bad")" no "--analyse-server-user '$bad': refused"
done
an_hex=$(printf 'ab%.0s' $(seq 1 32))
want "$(analyse_sha256_ok "$an_hex")" yes "64 lower-case hexadecimal digits: a digest"
for bad in "" "$(printf 'ab%.0s' $(seq 1 31))" "${an_hex}a" "$(printf 'AB%.0s' $(seq 1 32))" "$(printf 'zz%.0s' $(seq 1 32))"; do
	want "$(analyse_sha256_ok "$bad")" no "a digest of '$(printf '%s' "$bad" | cut -c1-12)': refused"
done
choice_out() {
	co_out=$( (
		CONF=$tmp/none.conf
		install_choices --programs /x "$@"
	) 2>&1)
	co_rc=$?
	printf '%s rc=%s' "$co_out" "$co_rc"
}
choices() { (
	CONF=$tmp/none.conf
	install_choices --programs /x "$@"
	echo "$analyse [$analyse_model] [$analyse_server_user] [$analyse_server_file]"
); }
want "$(choices)" "off [] [] []" "install with no switch: the analyser off, and no model"
want "$(choices --analyse on)" "on [] [] []" "--analyse on: on, with no model, so its backend is off"
want "$(choices --analyse off)" "off [] [] []" "--analyse off: off"
level_of() { (
	CONF=$tmp/none.conf
	install_choices --programs /x "$@"
	echo "$log_level"
); }
want "$(level_of)" decisions "no switch: the decision log's level stays decisions"
mkdir "$tmp/with-analyse" "$tmp/half-analyse"
: > "$tmp/with-analyse/guard-analyse"
: > "$tmp/with-analyse/guard-analyse.service"
: > "$tmp/half-analyse/guard-analyse"
mkdir -p "$tmp/unit-only"
default_of() { (
	CONF=$tmp/none.conf
	install_choices --programs "$tmp/with-analyse" "$@"
	echo "$analyse [$analyse_detectors] $log_level"
); }
want "$(default_of)" "on [discovery_burst=told] sessions" "no switch, and a folder that holds the analyser: on, discovery told, and the log at sessions, which holds no file a session opens"
want "$(default_of --programs "$tmp/half-analyse")" "off [] decisions" "a folder that holds no unit for it: off"
want "$(default_of --analyse off)" "off [] decisions" "--analyse off: off, and the log at decisions"
want "$(default_of --log-level decisions)" "off [] decisions" "--log-level decisions: the owner's, so the analyser, which would see nothing, is off"
want "$(default_of --log-level all)" "on [discovery_burst=told] all" "--log-level all: on, at the owner's level"
want "$(default_of --analyse on)" "on [] all" "--analyse on: every detector in shadow and the log at all, as before"
want "$(default_of --analyse on --analyse-detector staging=told)" "on [staging=told] all" "a detector named: those named and no other"
want "$(default_of --analyser-action told --analyser-hold staging)" "on [discovery_burst=told] all" "a pause asked for with no --analyse: on, and the log at all, which the detector held reads"
want "$(default_of --analyser-action told --analyser-hold discovery_burst)" "on [] sessions" "discovery held: held and not told besides, and the log at sessions, all it reads"
want "$(level_of --analyse on)" all "--analyse on: the decision log is raised to all, which the detectors read"
want "$(level_of --analyse on --analyse-model m)" all "--analyse on with a model: all"
want "$(level_of --analyse on --log-level sessions)" sessions "--analyse on with --log-level sessions: the owner's, sessions"
want "$(level_of --analyse on --log-level decisions)" decisions "--analyse on with --log-level decisions: the owner's, decisions"
want "$(level_of --analyse on --log-level all)" all "--analyse on with --log-level all: all"
want "$(level_of --log-level all --analyse on)" all "the options in the other order: all"
want "$(level_of --analyse off)" decisions "--analyse off: decisions"
want "$(level_of --log-level sessions)" sessions "--log-level sessions with no analyser: sessions"
want "$(choices --analyse on --analyse-model qwen2.5-coder:latest)" "on [qwen2.5-coder:latest] [ollama] [/usr/local/bin/ollama]" "--analyse-model: the server's account and file as Ollama's own install puts them, unless given"
want "$(choices --analyse on --analyse-model m --analyse-server-user svc --analyse-server-file /opt/srv/server)" "on [m] [svc] [/opt/srv/server]" "the server's account and file taken as given"
printf 'analyse=on\nanalyse_model=m\nanalyse_server_user=svc\nanalyse_server_sha256=%s\n' "$an_hex" > "$tmp/analyse-on.conf"
want "$(CONF=$tmp/analyse-on.conf; install_choices --programs /x; echo "$analyse [$analyse_model] [$analyse_server_user] [$analyse_server_file] $analyse_server_sha256")" "on [m] [svc] [] $an_hex" "install again with no --analyse: the one recorded is kept, its model and the server's digest with it"
# after RECORD OPTION...: what an install over a record of RECORD's lines comes to.
after() { (
	printf '%b' "$1" > "$tmp/kept.conf"
	shift
	CONF=$tmp/kept.conf
	install_choices --programs "$tmp/with-analyse" "$@"
	echo "$analyse [$analyse_detectors] $log_level $analyser_action [$analyser_hold] $analyser_per_day"
); }
want "$(after 'analyse=off\nlog_level=decisions\n' --network off)" "off [] decisions off [] 3" "recorded off, and an install for another switch: still off, the log at decisions"
want "$(after 'analyse=off\n' --log-level all)" "off [] all off [] 3" "recorded off, and a level given: still off"
want "$(after 'analyse=on\nlog_level=all\n' --network off)" "on [] all off [] 3" "recorded on with every detector in shadow: kept so"
want "$(after 'analyse=on\nanalyse_detectors=staging=told masquerade=off\nlog_level=sessions\n' --bind-tools)" "on [staging=told masquerade=off] sessions off [] 3" "the detectors' states and the level recorded: kept"
want "$(after 'analyse=on\nanalyser_action=told\nanalyser_hold=staging\nanalyser_per_day=5\nlog_level=all\n' --bind-tools)" "on [] all told [staging] 5" "a pause recorded: kept"
want "$(after 'analyse=on\nlog_level=all\n' --log-level decisions)" "on [] decisions off [] 3" "recorded on, and a level given: the level given"
want "$(after 'analyse=on\nanalyse_detectors=discovery_burst=told\nlog_level=sessions\n' --analyse off)" "off [] decisions off [] 3" "recorded on, and --analyse off: off"
want "$(after 'analyse=on\nanalyse_detectors=discovery_burst=told\nlog_level=sessions\n' --analyse on)" "on [discovery_burst=told] sessions off [] 3" "recorded on, and --analyse on: as recorded"
want "$(after 'analyse=off\nlog_level=sessions\n' --bind-tools)" "off [] sessions off [] 3" "the level with the analyser off: kept"
want "$(after 'analyse=off\nlog_level=sessions\n' --analyse on)" "on [] all off [] 3" "the analyser turned on: the level that goes with it"
want "$(after 'analyse=on\nanalyser_action=told\nanalyser_hold=staging\nanalyser_per_day=5\nlog_level=all\n' --analyse off)" "off [] decisions told [staging] 5" "the analyser turned off: guardd-linux's own pause is kept"
want "$(after 'network=told\nlog_level=all\n')" "on [discovery_burst=told] all off [] 3" "an install from before the analyser, its level all: kept"
want "$(after 'network=told\n')" "on [discovery_burst=told] sessions off [] 3" "an install from before the analyser, installed again: the default"
has "$(after 'analyse=maybe\n' 2>&1)" "records maybe for the analyser" "a record that is neither on nor off: refused"
has "$(after 'analyse=on\nanalyse_model=m\nanalyse_server_user=svc\n' 2>&1)" "for the digest of the model server's file" "a model recorded with no digest: refused"
has "$(after 'analyse=on\nanalyse_detectors=discovery_burst=off=told\n' 2>&1)" "not discovery_burst=off=told" "a state with two signs: refused, not read as shadow"
has "$(after 'analyse=on\nanalyse_detectors=discovery_burst=told\tstaging=off\n' 2>&1)" "a character no detector or state has" "states parted by a tab: refused"
want "$(default_of --analyse-model m)" "on [discovery_burst=told] sessions" "a model named with no --analyse: the default, asking it"
want "$(default_of --analyse-detector staging=told)" "on [discovery_burst=told staging=told] all" "a detector named with no --analyse: the default and that one, and the log at all, which it reads"
want "$(default_of --analyse-detector discovery_burst=off)" "on [discovery_burst=off] sessions" "discovery put off: the state given in place of the default"
an_told='analyse=on\nanalyse_detectors=discovery_burst=told\nlog_level=sessions\n'
want "$(after 'analyse=off\nanalyser_action=paused\nanalyser_hold=staging\nanalyser_per_day=5\n' --bind-tools)" "off [] decisions paused [staging] 5" "a pause recorded with the analyser off: kept"
want "$(after "$an_told" --analyser-action told --analyser-hold staging)" "on [discovery_burst=told] all told [staging] 3" "a pause given over an analyser recorded on: both, and the log at all"
want "$(after "$an_told" --analyser-action told --analyser-hold discovery_burst)" "on [] sessions told [discovery_burst] 3" "the detector recorded told, now held: held alone"
want "$(after "$an_told" --analyser-action off)" "on [discovery_burst=told] sessions off [] 3" "the pause put off: the analyser stays as recorded"
want "$(after "${an_told}analyser_action=told\nanalyser_hold=staging\nanalyser_per_day=5\n" --analyser-action off)" "on [discovery_burst=told] sessions off [] 3" "a recorded pause put off: its detector and number go with it"
want "$(after "${an_told}analyser_action=told\nanalyser_hold=staging\nanalyser_per_day=5\n" --analyser-per-day 2)" "on [discovery_burst=told] sessions told [staging] 2" "the number a day given: that alone changes"
want "$(after "$an_told" --analyse-detector masquerade=off)" "on [discovery_burst=told masquerade=off] sessions off [] 3" "a detector put off: added to those recorded, and the log's level as it was"
has "$(after 'analyse=off\n' --analyse-model m 2>&1)" "give --analyse on too" "a model given over an analyser recorded off: refused"
model_after() { (
	CONF=$tmp/analyse-on.conf
	install_choices --programs /x "$@"
	echo "[$analyse_model] [$analyse_server_user] [$analyse_server_file] [$analyse_server_sha256]"
); }
want "$(model_after --analyse-model n)" "[n] [ollama] [/usr/local/bin/ollama] []" "a model given over one recorded: its server the default's, its digest to be read anew"
want "$(model_after --analyse-server-file /opt/srv/server)" "[m] [svc] [/opt/srv/server] []" "the server's file given alone: the model kept, the digest to be read anew"
for an_bad in 'analyse_model=m","push":true,"x":"\nanalyse_server_user=svc' 'analyse_model=m\nanalyse_server_user=501' 'analyse_model=' 'analyser_action=told\nanalyser_hold=staging\tmasquerade'; do
	has "$(after "analyse=on\n$an_bad\nanalyse_server_sha256=$an_hex\n" 2>&1)" "kept.conf records" "a record an upgrade would refuse, $an_bad: refused by install too"
done
has "$(after 'analyse=on\nlog_level=some\n' 2>&1)" "records some for the decision log's level" "a level that is none: refused"
: > "$tmp/unit-only/guard-analyse.service"
want "$(default_of --programs "$tmp/unit-only")" "off [] decisions" "a folder that holds the unit and no program: off"
# The states go from the record to the configuration, through install and upgrade.
ia_body=$(sed -n '/^install_analyse() {$/,/^}$/p' "$here/guard-setup.sh")
has "$ia_body" 'analyse_config_text "$ia_a_model" "$ia_a_user" "$ia_a_sha" "$ia_a_hold" "$ia_a_set" >' "install writes the configuration from the detectors' states too"
has "$(sed -n '/^analyse_recorded() {$/,/^}$/p' "$here/guard-setup.sh")" 'analyse_detectors=$(conf_value analyse_detectors)' "an upgrade reads the detectors' states from the record"
has "$(sed -n '/^cmd_status() {$/,/^}$/p' "$here/guard-setup.sh")" '"$st_a_json" "$st_a_read" "$(conf_value analyse_detectors)"' "status is given the detectors' states"
has "$(choice_out --analyse maybe)" "--analyse is on or off, not maybe" "--analyse maybe: refused, saying what is taken"
has "$(choice_out --analyse maybe)" "rc=2" "and the wrong command line is exit 2"
has "$(choice_out --analyse)" "--analyse needs on or off" "--analyse with no value: refused"
has "$(choice_out --analyse-model m)" "give --analyse on too" "a model with the analyser off: refused"
has "$(choice_out --analyse off --analyse-model m)" "give --analyse on too" "a model with --analyse off: refused"
has "$(choice_out --analyse on --analyse-server-user svc)" "give it too" "a server's account with no model: refused"
has "$(choice_out --analyse on --analyse-server-file /opt/srv/server)" "give it too" "a server's file with no model: refused"
has "$(choice_out --analyse on --analyse-model 'a b')" "--analyse-model is a model's name" "a model's name with a space: refused"
has "$(choice_out --analyse on --analyse-model 'a"b')" "--analyse-model is a model's name" "a model's name with a quotation mark: refused"
has "$(choice_out --analyse on --analyse-model m --analyse-server-user root)" "--analyse-server-user is an account's name" "root as the server's account: refused"
has "$(choice_out --analyse on --analyse-model m --analyse-server-user 'a b')" "--analyse-server-user is an account's name" "an account's name with a space: refused"
has "$(choice_out --analyse on --analyse-model m --analyse-server-file relative/server)" "--analyse-server-file is a program's absolute path" "a relative path for the server's file: refused"
for an_flag in --analyse --analyse-model --analyse-server-user --analyse-server-file; do
	upgrade_refuses "$an_flag" "upgrade refuses $an_flag, an option only install changes"
done
an_up=$( (cmd_upgrade --programs /x --analyse on) 2>&1)
an_rc=$?
has "$an_up" "upgrade keeps the recorded choices; to change them, run install" "upgrade --analyse on, run: refused, saying why"
want "$an_rc" 2 "and the wrong command line is exit 2, before anything is read or changed"
an_up=$( (cmd_upgrade --programs /x --analyse-model m) 2>&1)
has "$an_up" "upgrade keeps the recorded choices" "upgrade --analyse-model m, run: refused"

echo "== the analyser: what an upgrade keeps, from setup.conf"
an_rec() { (
	CONF=$tmp/rec.conf
	printf 'bind_tools=no\ngit_helper=no\nssh_protection=no\n%b' "$1" > "$CONF"
	reconcile_recorded
	echo "$analyse [$analyse_model] [$analyse_server_user] [$analyse_server_sha256]"
) 2>&1; }
want "$(an_rec '')" "off [] [] []" "an install from before the analyser: off, no model"
want "$(an_rec 'analyse=off\nanalyse_model=\nanalyse_server_user=\nanalyse_server_sha256=\n')" "off [] [] []" "recorded off: off"
want "$(an_rec 'analyse=on\nanalyse_model=\nanalyse_server_user=\nanalyse_server_sha256=\n')" "on [] [] []" "recorded on, with no model: kept on, with none"
want "$(an_rec "analyse=on\nanalyse_model=m\nanalyse_server_user=svc\nanalyse_server_sha256=$an_hex\n")" "on [m] [svc] [$an_hex]" "recorded on with a model, its server's account and the digest: all kept, as recorded"
has "$(an_rec 'analyse=maybe\n')" "records maybe for the analyser, neither on nor off" "a value no choice takes: refused, naming it"
has "$(an_rec 'analyse=off\nanalyse_model=m\n')" "a model for the analyser with the analyser off" "a model recorded with the analyser off: refused"
has "$(an_rec "analyse=on\nanalyse_model=a b\nanalyse_server_user=svc\nanalyse_server_sha256=$an_hex\n")" "not a model's name" "a recorded model that is no name: refused"
has "$(an_rec "analyse=on\nanalyse_model=m\nanalyse_server_user=root\nanalyse_server_sha256=$an_hex\n")" "not an account's name" "a recorded account that may not be the server's: refused"
has "$(an_rec 'analyse=on\nanalyse_model=m\nanalyse_server_user=svc\nanalyse_server_sha256=abc\n')" "not 64 hexadecimal digits" "a recorded digest that is none: refused"
has "$(an_rec 'analyse=on\nanalyse_model=\nanalyse_server_user=svc\nanalyse_server_sha256=\n')" "a model server for the analyser with no model" "a server recorded with no model: refused"
# What setup.conf records, as write_conf writes it, put as put does without root.
an_conf() { (
	CONF=$tmp/wc.conf
	work=$tmp/wcwork
	mkdir -p "$work"
	rm -f "$CONF"
	put() { cp "$1" "$2"; put_changed=yes; }
	"$@"
	grep -E '^analyse[=_]' "$CONF" | tr '\n' ' '
); }
an_given() {
	analyse=on
	analyse_model=m
	analyse_server_user=svc
	analyse_server_sha256=$an_hex
	write_conf no no no
}
want "$(an_conf an_given)" "analyse=on analyse_model=m analyse_server_user=svc analyse_server_sha256=$an_hex analyse_detectors= " "install records the analyser, its model, its server's account and the digest of its file"
an_kept() {
	unset analyse analyse_model analyse_server_user analyse_server_sha256
	printf 'analyse=on\nanalyse_model=m\nanalyse_server_user=svc\nanalyse_server_sha256=%s\n' "$an_hex" > "$CONF"
	write_conf no no no
}
want "$(an_conf an_kept)" "analyse=on analyse_model=m analyse_server_user=svc analyse_server_sha256=$an_hex analyse_detectors= " "a caller that sets none, as ssh-agent enable once did: what is recorded is written again, not reset"
an_off() {
	analyse=off
	analyse_model=""
	analyse_server_user=""
	analyse_server_sha256=""
	printf 'analyse=on\nanalyse_model=m\nanalyse_server_user=svc\nanalyse_server_sha256=%s\n' "$an_hex" > "$CONF"
	write_conf no no no
}
want "$(an_conf an_off)" "analyse=off analyse_model= analyse_server_user= analyse_server_sha256= analyse_detectors= " "install with --analyse off over an install that was on: off, and its model and server forgotten"
an_nomodel() {
	analyse=on
	analyse_model=""
	analyse_server_user=""
	analyse_server_sha256=""
	printf 'analyse=on\nanalyse_model=m\nanalyse_server_user=svc\nanalyse_server_sha256=%s\n' "$an_hex" > "$CONF"
	write_conf no no no
}
want "$(an_conf an_nomodel)" "analyse=on analyse_model= analyse_server_user= analyse_server_sha256= analyse_detectors= " "install with --analyse on and no model over one that named a model: no model, not the one recorded"

echo "== the analyser: the configuration, read as the analyser reads it"
cat > "$tmp/reckon.py" << 'PYEOF'
# An independent reckoning of crates/analyse/src/config.rs's from_json: the
# fields and the detectors' names are read from its own sources, and each rule
# is copied from it, so that a configuration this installer writes is judged by
# the analyser's rules and not by the installer's.
import ipaddress, json, os, re, sys

mode, conf_path, config_rs, attack_rs = sys.argv[1:5]
cfg = open(config_rs).read()
atk = open(attack_rs).read()


def fields(struct):
    m = re.search(r"struct " + struct + r" \{(.*?)\n\}", cfg, re.S)
    return set(re.findall(r"^\s+(\w+): ", m.group(1), re.M))


TOP, SERVER, CAPS = fields("ConfigFile"), fields("ServerFile"), fields("CapsFile")
DETECTORS = set(re.findall(r'Detector::\w+ => "(\w+)"', atk))
STATES = {"off", "shadow", "told", "hold"}
# The one of what runs outside every session, by the name both crates share.
OUTSIDE = re.search(r'pub const OUTSIDE_DETECTOR: &str = "(\w+)"', open(os.path.join(os.path.dirname(config_rs), "../../control/src/alert.rs")).read())
LOGS = re.search(r'#\[cfg\(target_os = "linux"\)\]\s*pub const LOGS: &str = "([^"]+)"', cfg).group(1)
HEX = re.compile(r"^[0-9a-fA-F]{64}$")
if mode == "detectors":
    print(" ".join(sorted(DETECTORS)))
    sys.exit(0)


def pairs(items):
    d = {}
    for k, v in items:
        if k in d:
            raise ValueError("duplicate field " + k)
        d[k] = v
    return d


def uint(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def url_problem(url):
    if not url.startswith("http://"):
        return "url %r must start with http://" % url
    rest = url[len("http://"):]
    authority = rest[:-1] if rest.endswith("/") else rest
    if not authority:
        return "url %r names no host" % url
    if any(ch in authority for ch in "/?#@") or any(ch.isspace() or ord(ch) < 32 for ch in authority):
        return "url %r must be only http://HOST:PORT" % url
    if authority.startswith("["):
        host, closed, after = authority[1:].partition("]")
        if not closed:
            return "url %r has an unclosed [" % url
        if after == "":
            port = None
        elif after.startswith(":"):
            port = after[1:]
        else:
            return "url %r: expected :PORT after ]" % url
    elif ":" in authority:
        host, _, port = authority.rpartition(":")
        if ":" in host:
            return "url %r: an IPv6 address goes in brackets" % url
    else:
        host, port = authority, None
    if not host:
        return "url %r names no host" % url
    if port is not None and not (port.isdigit() and 1 <= int(port) <= 65535):
        return "url %r: port %r is not 1 to 65535" % (url, port)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "url %r: %r is not a numeric address" % (url, host)
    if not (ip == ipaddress.IPv6Address("::1") or (ip.version == 4 and ip.packed[0] == 127)):
        return "url %r: %s is not on loopback" % (url, host)
    return None


def model_problems(c):
    out = []
    url = c.get("url")
    if not isinstance(url, str):
        out.append("a model backend needs url, the server on this machine")
    else:
        why = url_problem(url)
        if why:
            out.append(why)
    s = c.get("server")
    if not isinstance(s, dict):
        out.append("a model backend needs server")
    else:
        for k in s:
            if k not in SERVER:
                out.append("unknown server field " + k)
        user = s.get("user")
        if not (isinstance(user, str) and 0 < len(user) <= 255 and all(0x21 <= ord(ch) <= 0x7e for ch in user)):
            out.append("server user %r is not an account name" % (user,))

        def has(k):
            return s.get(k) is not None

        if has("team_id") and has("signing_id") and not has("sha256"):
            pass
        elif has("sha256") and not has("team_id") and not has("signing_id"):
            if not (isinstance(s["sha256"], str) and HEX.match(s["sha256"])):
                out.append("server sha256 %r is not 64 hex digits" % (s["sha256"],))
        else:
            out.append("server names the account and either team_id with signing_id, or sha256")
    m = c.get("model")
    if not isinstance(m, str):
        out.append("a model backend needs model: there is no default model")
    elif not 1 <= len(m) <= 200 or any(ch.isspace() or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in m):
        out.append("model %r is not a model name" % m)
    return out


def problems(c):
    if not isinstance(c, dict):
        return ["not an analyser configuration: not an object"]
    out = ["unknown field " + k for k in c if k not in TOP]
    if "version" not in c:
        out.append("no version")
    elif not uint(c["version"]):
        out.append("version is not an unsigned integer")
    elif c["version"] != 1:
        out.append("configuration version %s is not 1" % c["version"])
    backend = c.get("backend")
    if backend not in (None, "off", "ollama", "openai"):
        out.append("backend is off, ollama or openai, not %r" % (backend,))
    elif backend in (None, "off"):
        if any(k in c for k in ("url", "model", "server")):
            out.append("url, server and model only mean something with backend ollama or openai")
    else:
        out += model_problems(c)
    for k, lo, hi in (("deadline_s", 1, 600), ("max_output_tokens", 16, 8192), ("max_content_bytes", 1024, 65536), ("max_calls_per_hour", 1, 3600), ("queue", 1, 1024), ("report_s", 10, 3600)):
        if k in c and not (uint(c[k]) and lo <= c[k] <= hi):
            out.append("%s %r is not between %d and %d" % (k, c[k], lo, hi))
    for k in ("decisions", "findings"):
        if k in c and not (isinstance(c[k], str) and c[k].startswith("/")):
            out.append("%s needs an absolute path, not %r" % (k, c[k]))
    if "detectors" in c:
        d = c["detectors"]
        if not isinstance(d, dict) or not all(isinstance(s, str) for s in d.values()):
            out.append("detectors is not a map of names to states")
        else:
            for k, s in d.items():
                if OUTSIDE and k == OUTSIDE.group(1):
                    if s not in ("off", "shadow"):
                        out.append("detector %s is off or shadow, not %r" % (k, s))
                    continue
                if k not in DETECTORS:
                    out.append("detectors names %r, which is not a detector" % k)
                if s not in STATES:
                    out.append("detector %s is off, shadow, told or hold, not %r" % (k, s))
    if "alerts" in c:
        a = c["alerts"]
        if not isinstance(a, dict):
            out.append("alerts is not an object")
        else:
            out += ["unknown alerts field " + k for k in a if k not in CAPS]
            for k, v in a.items():
                if not (uint(v) and 1 <= v <= 3600):
                    out.append("alerts %s is not between 1 and 3600" % k)
    if "push" in c and not isinstance(c["push"], bool):
        out.append("push is not a boolean")
    return out


try:
    c = json.loads(open(conf_path).read(), object_pairs_hook=pairs)
except ValueError as e:
    print("problem: not an analyser configuration: %s" % e)
    sys.exit(1)
found = problems(c)
for p in found:
    print("problem: " + p)
# watch reads the file through read_trusted, which also requires the findings
# file to be directly in LOGS (in_guard_logs).
f = c.get("findings") if isinstance(c, dict) else None
if isinstance(f, str) and not found:
    if os.path.dirname(f) == LOGS:
        print("note: in_guard_logs accepts the findings file %s, directly in %s" % (f, LOGS))
    else:
        print("note: watch refuses this configuration: its findings file %s is not directly in %s, the only folder in_guard_logs (config.rs) accepts on Linux" % (f, LOGS))
sys.exit(1 if found else 0)
PYEOF
config_rs=$here/../../crates/analyse/src/config.rs
attack_rs=$here/../../crates/analyse/src/attack.rs
reckon() { python3 -I "$tmp/reckon.py" check "$1" "$config_rs" "$attack_rs" 2>&1; }
if command -v python3 > /dev/null && [ -f "$config_rs" ] && [ -f "$attack_rs" ]; then
	an_det=$(python3 -I "$tmp/reckon.py" detectors /dev/null "$config_rs" "$attack_rs")
	want "$(printf '%s\n' $ANALYSE_DETECTORS | LC_ALL=C sort | paste -s -d ' ' -)" "$an_det" "the detectors this installer names are the analyser's own, twelve, from its attack.rs"
	analyse_config_text "" "" "" > "$tmp/an-off.json"
	analyse_config_text qwen2.5-coder:latest ollama "$an_hex" > "$tmp/an-model.json"
	want "$(reckon "$tmp/an-off.json" | grep -v '^note:')" "" "the configuration with no model parses under the analyser's rules: nothing refused"
	want "$(reckon "$tmp/an-model.json" | grep -v '^note:')" "" "the configuration with a model, its server's account and the digest of its file: nothing refused"
	want "$(python3 -I -c 'import json, sys; c = json.load(open(sys.argv[1])); print(c["version"], c["backend"], c["decisions"], c["findings"], len(c["detectors"]), sorted(set(c["detectors"].values())))' "$tmp/an-off.json")" "1 off /var/lib/guard-linux/decisions.jsonl /var/lib/guard-linux/analyse/findings.jsonl 12 ['shadow']" "with no model: backend off, the Linux logs by name, every one of twelve detectors in shadow"
	want "$(python3 -I -c 'import json, sys; c = json.load(open(sys.argv[1])); print(c["backend"], c["url"], c["server"]["user"], c["server"]["sha256"] == sys.argv[2], sorted(c["server"]), c["model"])' "$tmp/an-model.json" "$an_hex")" "ollama http://127.0.0.1:11434 ollama True ['sha256', 'user'] qwen2.5-coder:latest" "with a model: Ollama on loopback, the server by its account and the digest alone, and the model"
	want "$(reckon "$tmp/an-model.json" | grep -c '^note:')" 1 "the reckoning also says whether watch's own check of the findings file's folder accepts it"
	reckon "$tmp/an-off.json" | grep '^note:'
	# The reckoning itself, held to the analyser's own refusals (config.rs's
	# tests), so that a mistake of the installer's would not pass it.
	bad_cfg() {
		printf '%s\n' "$2" > "$tmp/bad.json"
		has "$(reckon "$tmp/bad.json")" "$3" "the reckoning refuses $1"
	}
	pre='{"version": 1, "backend": "ollama"'
	sv='"server": {"user": "o", "sha256": "'$an_hex'"}'
	bad_cfg "a later version" '{"version": 2}' "version 2 is not 1"
	bad_cfg "an unknown field" '{"version": 1, "extra": true}' "unknown field extra"
	bad_cfg "an unknown backend" '{"version": 1, "backend": "hosted"}' "backend is off, ollama or openai"
	bad_cfg "a url with backend off" '{"version": 1, "backend": "off", "url": "http://127.0.0.1:11434"}' "only mean something"
	bad_cfg "a private address" "$pre, \"url\": \"http://10.0.0.1:11434\", \"model\": \"m\", $sv}" "not on loopback"
	bad_cfg "localhost, a name" "$pre, \"url\": \"http://localhost:11434\", \"model\": \"m\", $sv}" "not a numeric address"
	bad_cfg "a short digest" "$pre, \"url\": \"http://127.0.0.1:11434\", \"model\": \"m\", \"server\": {\"user\": \"o\", \"sha256\": \"abab\"}}" "is not 64 hex digits"
	bad_cfg "a server with both forms of identity" "$pre, \"url\": \"http://127.0.0.1:11434\", \"model\": \"m\", \"server\": {\"user\": \"o\", \"sha256\": \"$an_hex\", \"team_id\": \"T\", \"signing_id\": \"s\"}}" "server names the account and either"
	bad_cfg "a model backend with no server" "$pre, \"url\": \"http://127.0.0.1:11434\", \"model\": \"m\"}" "needs server"
	bad_cfg "a model's name with a space" "$pre, \"url\": \"http://127.0.0.1:11434\", \"model\": \"a b\", $sv}" "is not a model name"
	bad_cfg "a detector that is not one" '{"version": 1, "detectors": {"nothing": "shadow"}}' "which is not a detector"
	bad_cfg "a state that is none" '{"version": 1, "detectors": {"staging": "Shadow"}}' "is off, shadow, told or hold"
	bad_cfg "a relative findings path" '{"version": 1, "findings": "findings.jsonl"}' "needs an absolute path"
	bad_cfg "a field given twice" '{"version": 1, "version": 1}' "duplicate field version"
	bad_cfg "text that is no JSON" 'version: 1' "not an analyser configuration"
else
	printf 'FAIL: %s\n' "python3 and the analyser's sources, crates/analyse/src/config.rs and attack.rs, are needed to read the configuration as the analyser reads it"
	fails=$((fails + 1))
fi

echo "== the analyser's detectors: the states an install gives them"
an_set="discovery_burst=told staging=off"
analyse_config_text "" "" "" "" "$an_set" > "$tmp/an-set.json"
want "$(reckon "$tmp/an-set.json" | grep -v '^note:')" "" "a configuration with a told and an off detector: nothing refused by the analyser's rules"
want "$(python3 -I -c 'import json, sys; c = json.load(open(sys.argv[1])); d = c["detectors"]; print(c.get("push"), d["discovery_burst"], d["staging"], sorted(d.values()).count("shadow"), len(d))' "$tmp/an-set.json")" "True told off 10 12" "a told detector: written told, with push true, the off one off and every other in shadow"
want "$(analyse_config_text "" "" "" "" "staging=off" | grep -c push)" 0 "an off detector alone sends nothing, so no push"
want "$(analyse_config_text "" "" "" "" "")" "$(analyse_config_text "" "" "" "")" "none set: the configuration as it was"
want "$(analyse_states "staging" "discovery_burst=told" | grep -v shadow | tr '\n' ' ')" "discovery_burst told staging hold " "a held detector and a told one: each its own state"
want "$(analyse_set_problem on "" "$an_set")" "" "states of two detectors: taken"
want "$(analyse_set_problem off "" "")" "" "none, with the analyser off: taken"
has "$(analyse_set_problem off "" "$an_set")" "which is off; give --analyse on too" "a state with the analyser off: refused"
has "$(analyse_set_problem on "" "nothing=told")" "nothing is not a detector Guard has" "a detector Guard has not: refused"
has "$(analyse_set_problem on "" "staging=loud")" "DETECTOR=off, shadow or told, not staging=loud" "a state that is none: refused"
has "$(analyse_set_problem on "" "staging=hold")" "--analyser-hold puts a detector in hold" "hold: refused, naming the option that gives it"
has "$(analyse_set_problem on "" "staging=told staging=off")" "staging is given two states" "one detector twice: refused"
has "$(analyse_set_problem on "staging" "staging=told")" "held by --analyser-hold and given a state" "a detector held and told: refused"
# What programs do outside every session is watched by a detector of its own:
# off or in shadow, never told or held, and written only where it is given.
want "$(analyse_set_problem on "" "credential_sweep=off discovery_burst=told")" "" "the detector of what runs outside sessions, off: taken beside the others"
want "$(analyse_set_problem on "" "credential_sweep=shadow")" "" "the same in shadow: taken"
for an_bad in told hold loud; do
	has "$(analyse_set_problem on "" "credential_sweep=$an_bad")" "credential_sweep watches what runs outside every session, so it is off or shadow, not $an_bad" "the same $an_bad: refused, saying why"
done
has "$(analyse_set_problem on "" "credential_sweep=off credential_sweep=shadow")" "credential_sweep is given two states" "the same twice: refused"
has "$(analyser_problem paused credential_sweep 3)" "credential_sweep watches what runs outside every session, so no session can be paused for it" "a pause for it: refused, saying why"
has "$(analyse_set_problem on "" "nothing=told")" "server_component, and credential_sweep, which is off or shadow" "the detectors named in a refusal hold it too"
analyse_config_text "" "" "" "" "credential_sweep=off" > "$tmp/an-outside.json"
want "$(python3 -I -c 'import json, sys; c = json.load(open(sys.argv[1])); d = c["detectors"]; print(c.get("push"), d.pop("credential_sweep"), sorted(set(d.values())), len(d))' "$tmp/an-outside.json")" "None off ['shadow'] 12" "off: written off beside the twelve, with no push"
want "$(reckon "$tmp/an-outside.json" | grep -v '^note:')" "" "the configuration with it off: nothing refused by the analyser's rules"
printf '%s\n' '{"version": 1, "detectors": {"credential_sweep": "told"}}' > "$tmp/an-outside-told.json"
has "$(reckon "$tmp/an-outside-told.json")" "off or shadow" "the reckoning refuses it told, as the analyser does"
want "$(analyse_config_text "" "" "" "" "credential_sweep=shadow" | grep credential_sweep)" '    "credential_sweep": "shadow"' "in shadow, where it is given"
want "$(analyse_config_text "" "" "" | grep -c credential_sweep)" 0 "not given: not written, and the analyser has it in shadow"
want "$(default_of --analyse-detector credential_sweep=off)" "on [discovery_burst=told credential_sweep=off] sessions" "put off with no --analyse: the default, the log's level as it was, and it off"
set_said() { ( usage() { echo "$1"; exit 9; }; install_choices --programs /x "$@"; echo "[$analyse_detectors]" ); }
want "$(set_said --analyse on --analyse-detector discovery_burst=told --analyse-detector staging=off)" "[$an_set]" "install takes the option once for each detector"
has "$(set_said --analyse-detector discovery_burst=told)" "give --analyse on too" "install with a state and no analyser: refused before anything changes"
for an_bad in discovery_burst =told staging= 'staging=told=off' 'Staging=told' 'staging=told x' '*=told'; do
	has "$(set_said --analyse on --analyse-detector "$an_bad")" "DETECTOR=off, shadow or told, not $an_bad" "install --analyse-detector $an_bad: refused"
done
set_conf() { (
	CONF=$tmp/set.conf
	work=$tmp/setwork
	mkdir -p "$work"
	rm -f "$CONF"
	put() { cp "$1" "$2"; put_changed=yes; }
	"$@"
	grep '^analyse_detectors=' "$CONF"
); }
sc_given() { install_choices --programs /x --analyse on --analyse-detector discovery_burst=told; write_conf no no no; }
want "$(set_conf sc_given)" "analyse_detectors=discovery_burst=told" "install records the states"
sc_kept() { unset analyse_detectors; printf 'analyse=on\nanalyse_detectors=%s\n' "$an_set" > "$CONF"; write_conf no no no; }
want "$(set_conf sc_kept)" "analyse_detectors=$an_set" "a caller that sets none: what is recorded is written again"
sc_again() { printf 'analyse=on\nanalyse_detectors=%s\n' "$an_set" > "$CONF"; install_choices --programs /x --analyse on; write_conf no no no; }
want "$(set_conf sc_again)" "analyse_detectors=$an_set" "install again with none given: the states are kept"
# Off lasts: as recorded, or set by hand in the file that install writes anew.
sc_off() {
	printf 'analyse=on\nanalyse_detectors=%s\n' "$1" > "$CONF"
	ANALYSE_CONF=$tmp/set-analyse.json
	printf '{"detectors": {"credential_sweep": "%s"}}\n' "$2" > "$ANALYSE_CONF"
	[ -z "${sc_form:-}" ] || printf "$sc_form" "$2" > "$ANALYSE_CONF"
	shift 2
	if [ "$1" = upgrade ]; then analyse_recorded; else install_choices --programs /x "$@"; fi
	write_conf no no no
}
for sc_from in "credential_sweep=off shadow" "staging=off off" "credential_sweep=shadow off" "credential_sweep=off off"; do
	sc_rec=${sc_from% *} sc_file=${sc_from#* }
	has "$(set_conf sc_off "$sc_rec" "$sc_file" upgrade)" "credential_sweep=off" "what runs outside sessions, off by $sc_rec and $sc_file in the file: off after an upgrade"
	sc_rest=""
	case $sc_rec in credential_sweep=*) ;; *) sc_rest="$sc_rec " ;; esac
	want "$(set_conf sc_off "$sc_rec" "$sc_file" --analyse on --analyse-detector discovery_burst=told | tr ' ' '\n' | sed 's/^analyse_detectors=//' | sort | tr '\n' ' ')" "$(printf '%s\n' credential_sweep=off discovery_burst=told $sc_rest | sort | tr '\n' ' ')" "and after an install that names another"
	want "$(set_conf sc_off "$sc_rec" "$sc_file" --analyse on --analyse-detector credential_sweep=shadow)" "analyse_detectors=${sc_rest}credential_sweep=shadow" "and in shadow again once named"
	has "$(set_conf sc_off "$sc_rec" "$sc_file" --programs /x)" "credential_sweep=off" "off after an install that names none"
	has "$(set_conf sc_off "$sc_rec" "$sc_file" --analyse-detector credential_sweep=shadow)" "credential_sweep=shadow" "and in shadow by naming it alone"
done
sc_form='{"detectors": {\n\t"credential_sweep":\n\t\t"%s"\n}}\n'
want "$(set_conf sc_off credential_sweep=shadow off upgrade)" "analyse_detectors=credential_sweep=off" "off by hand, over two lines of the file: off after an upgrade"
want "$(set_conf sc_off credential_sweep=shadow shadow upgrade)" "analyse_detectors=credential_sweep=shadow" "and shadow over two lines is not off"
for sc_form in '{"detectors": {"credential_sweep" : "%s"}}\n' '{"detectors":{"credential_sweep":"%s"}}\n' '{"detectors": {"credential_sweep"\r\n  :   "%s"}}\r\n'; do
	want "$(set_conf sc_off credential_sweep=shadow off upgrade)" "analyse_detectors=credential_sweep=off" "off by hand, with other white space round the colon: off"
done
# White space inside the quotes makes another word, which the analyser refuses.
for sc_form in '{"detectors": {"credential _sweep": "%s"}}\n' '{"detectors": {"credential_sweep ": "%s"}}\n'; do
	want "$(set_conf sc_off credential_sweep=shadow off upgrade)" "analyse_detectors=credential_sweep=shadow" "white space inside the detector's name: not that detector"
done
sc_form='{"detectors": {"credential_sweep": "%s"}}\n'
want "$(set_conf sc_off credential_sweep=shadow "o ff" upgrade)" "analyse_detectors=credential_sweep=shadow" "white space inside the state: not off"
sc_form=
want "$(set_conf sc_off credential_sweep=shadow off upgrade)" "analyse_detectors=credential_sweep=off" "set off by hand over a recorded shadow: off, and in one state alone"
want "$(set_conf sc_off credential_sweep=shadow shadow upgrade)" "analyse_detectors=credential_sweep=shadow" "in shadow in both: as it was"
want "$(set_conf sc_off staging=off shadow upgrade)" "analyse_detectors=staging=off" "never off: an upgrade does not put it off"
has "$(sed -n '/^analyse_recorded() {$/,/^}$/p' "$here/guard-setup.sh")" 'analyse_set_problem "$analyse" "$analyser_hold" "$analyse_detectors"' "upgrade judges the recorded states by install's own checks"
an_said=$(analyse_on_text "" "" "" all "" "$an_set")
has "$an_said" "told: discovery_burst, so what one of those finds is also sent to guardd-linux, which tells the session's account under R-040 and stops nothing" "install says which detector is told and what that does"
has "$an_said" "off: staging, which write nothing" "and which is off"
want "$(printf '%s\n' "$an_said" | grep -c 'it tells and blocks nothing')" 0 "and no longer that the analyser tells nothing"
an_told_json=$(analyse_config_text "" "" "" "" "$an_set")
an_told_status=$(analyse_status on "" "" "" yes active "" all "" "$an_told_json" yes "$an_set")
has "$an_told_status" "told: discovery_burst" "status names the told detector"
want "$(printf '%s\n' "$an_told_status" | grep -c 'cut short')" 0 "and nothing amiss where the configuration sends it"
has "$(analyse_status on "" "" "" yes active "" all "" '{"version": 1}' yes "$an_set")" "setup.conf records discovery_burst as told, but /etc/guard-linux/analyse.json does not set push to true" "a told detector and no push: an install cut short, said"
want "$(analyse_status on "" "" "" yes active "" all "" '{"version": 1}' yes "staging=off" | grep -c 'cut short')" 0 "an off detector needs no push"

echo "== the analyser: put in place, kept and taken away, in a folder of this run's own"
# GNU's stat -c and readlink -e, which the script uses on Linux, stood in for
# where this host has BSD's.
if ! stat -c %a / > /dev/null 2>&1; then
	stat() {
		st_last=""
		for st_a in "$@"; do st_last=$st_a; done
		case $2 in
		%a) command stat -f %Lp "$st_last" ;;
		%s) command stat -f %z "$st_last" ;;
		*) return 1 ;;
		esac
	}
fi
if ! command -v sha256sum > /dev/null; then
	sha256sum() { shasum -a 256 "$@"; }
fi
if ! readlink -e / > /dev/null 2>&1; then
	readlink() {
		if [ "$1" = -e ]; then
			shift
			[ "${1:-}" != -- ] || shift
			python3 -I -c 'import os, sys
p = os.path.realpath(sys.argv[1])
if not os.path.exists(p):
    sys.exit(1)
print(p)' "$1"
		else
			command readlink "$@"
		fi
	}
fi
# A sandbox for install_analyse and what undoes it: every path in a folder of
# this run's own, put as put does it without root, and every call to the system
# written to a file instead.
an_sandbox() {
	as_dir=$(mktemp -d "$tmp/an.XXXXXX")
	BIN=$as_dir/bin
	ETC=$as_dir/etc
	CONF=$ETC/setup.conf
	DECISION_DIR=$as_dir/lib
	DECISION_LOG=$DECISION_DIR/decisions.jsonl
	ANALYSE_DIR=$DECISION_DIR/analyse
	FINDINGS_LOG=$ANALYSE_DIR/findings.jsonl
	ANALYSE_CONF=$ETC/analyse.json
	ANALYSE_UNIT_FILE=$as_dir/system/guard-analyse.service
	programs=$as_dir/programs
	work=$as_dir/work
	mkdir -p "$BIN" "$ETC" "$DECISION_DIR" "$as_dir/system" "$programs" "$work"
	printf 'a program\n' > "$programs/guard-analyse"
	cp "$an_file" "$programs/guard-analyse.service"
	: > "$as_dir/calls"
	put() {
		put_changed=no
		if [ -f "$2" ] && cmp -s "$1" "$2" && [ "$(stat -c %a -- "$2")" = "$3" ]; then
			say "unchanged $2"
			return
		fi
		cp "$1" "$2" && chmod "$3" "$2" || die "the stand-in put failed"
		put_changed=yes
		say "wrote $2"
	}
	gone() {
		if [ -e "$1" ]; then
			rm -f "$1"
			say "removed $1"
		else
			say "absent $1"
		fi
	}
	unsafe_file() { return 0; }
	unsafe_folder() { return 0; }
	systemctl() { printf 'systemctl %s\n' "$*" >> "$as_dir/calls"; }
	useradd() { printf 'useradd %s\n' "$*" >> "$as_dir/calls"; }
	userdel() { printf 'userdel %s\n' "$*" >> "$as_dir/calls"; }
	groupadd() { printf 'groupadd %s\n' "$*" >> "$as_dir/calls"; }
	groupdel() { printf 'groupdel %s\n' "$*" >> "$as_dir/calls"; }
}
# Each file install_analyse makes, with its mode, or none.
an_state() {
	for st_f in "$BIN/guard-analyse" "$ANALYSE_CONF" "$ANALYSE_UNIT_FILE" "$FINDINGS_LOG"; do
		if [ -e "$st_f" ]; then printf '%s:%s ' "${st_f##*/}" "$(stat -c %a -- "$st_f")"; else printf '%s:none ' "${st_f##*/}"; fi
	done
}
an_on() {
	analyse=on
	analyse_model=$1
	analyse_server_user=$2
	analyse_server_sha256=$3
}
an_run=$(
	an_sandbox
	an_on "" "" ""
	install_analyse > "$as_dir/said"
	printf 'how=%s state=%s unit=%s\n' "$analyse_how" "$(an_state)" "$(cmp -s "$ANALYSE_UNIT_FILE" "$an_file" && echo same || echo differs)"
	printf 'prog=%s\n' "$(cat "$BIN/guard-analyse")"
	printf 'dir=%s\n' "$(stat -c %a -- "$ANALYSE_DIR")"
	printf 'backend=%s\n' "$(grep -c '"backend": "off"' "$ANALYSE_CONF")"
	install_analyse > "$as_dir/said2"
	printf 'again=%s unchanged=%s\n' "$analyse_how" "$(grep -c '^guard-setup: unchanged' "$as_dir/said2")"
)
has "$an_run" "how=restart state=guard-analyse:755 analyse.json:600 guard-analyse.service:644 findings.jsonl:600 " "--analyse on: its program 755, its configuration 600, its unit 644 and its findings file 600, root's alone, and a restart for what is new"
has "$an_run" "unit=same" "its unit is the programs folder's, as it is"
has "$an_run" "prog=a program" "its program is the programs folder's"
has "$an_run" "dir=700" "its own folder, the one place its unit lets it write, is root's alone, mode 700"
has "$an_run" "backend=1" "its configuration, with no model named, has backend off"
has "$an_run" "again=start unchanged=5" "run again: its folder and all four files unchanged, and no restart for them"
an_run=$(
	an_sandbox
	an_on "qwen2.5-coder:latest" ollama "$an_hex"
	install_analyse > /dev/null
	grep -c "\"model\": \"qwen2.5-coder:latest\"" "$ANALYSE_CONF"
	grep -c "\"user\": \"ollama\", \"sha256\": \"$an_hex\"" "$ANALYSE_CONF"
)
want "$an_run" "$(printf '1\n1')" "with a model: its configuration names the model, the server's account and the digest of its file"
an_run=$(
	an_sandbox
	rm -f "$programs/guard-analyse.service"
	printf 'THE INSTALLED UNIT\n' > "$ANALYSE_UNIT_FILE"
	an_on "" "" ""
	install_analyse > /dev/null
	cat "$ANALYSE_UNIT_FILE"
)
want "$an_run" "THE INSTALLED UNIT" "a programs folder with no unit, as ssh-agent enable and disable give the installed copy: the installed unit is kept"
an_run=$(
	an_sandbox
	an_on "" "" ""
	install_analyse > /dev/null
	printf '{}\n' > "$FINDINGS_LOG.1"
	: > "$as_dir/calls"
	analyse=off
	install_analyse > "$as_dir/said"
	printf 'state=%s kept=%s calls=%s\n' "$(an_state)" "$(ls "$ANALYSE_DIR" | tr '\n' ' ')" "$(tr '\n' ',' < "$as_dir/calls")"
)
has "$an_run" "state=guard-analyse:none analyse.json:none guard-analyse.service:none findings.jsonl:600 " "--analyse off over an install that was on: its program, configuration and unit removed, its findings kept"
has "$an_run" "kept=findings.jsonl findings.jsonl.1 " "and its rotated findings kept with them, for uninstall"
has "$an_run" "systemctl disable --now guard-analyse.service,systemctl daemon-reload" "its service stopped and disabled first, then systemd told"
want "$(printf '%s' "$an_run" | grep -c -E 'useradd|userdel|groupadd|groupdel')" 0 "no account made or removed"
an_run=$(
	an_sandbox
	analyse=off
	install_analyse > "$as_dir/said"
	printf 'said=%s state=%s calls=%s\n' "$(wc -c < "$as_dir/said" | tr -d ' ')" "$(an_state)" "$(wc -c < "$as_dir/calls" | tr -d ' ')"
)
want "$an_run" "said=0 state=guard-analyse:none analyse.json:none guard-analyse.service:none findings.jsonl:none  calls=0" "off with nothing there: nothing said, made or called"
an_run=$(
	an_sandbox
	mkdir "$ANALYSE_DIR"
	printf 'wide\n' > "$FINDINGS_LOG"
	chmod 644 "$FINDINGS_LOG"
	analyse_findings_file > /dev/null
	stat -c %a -- "$FINDINGS_LOG"
)
want "$an_run" 600 "a findings file found wider than root's alone is narrowed to 600"
an_run=$(
	an_sandbox
	mkdir "$ANALYSE_DIR"
	chmod 755 "$ANALYSE_DIR"
	analyse_findings_file > "$as_dir/said"
	printf 'mode=%s said=%s\n' "$(stat -c %a -- "$ANALYSE_DIR")" "$(sed 's/^guard-setup: //' "$as_dir/said" | tr '\n' ',' | sed "s|$as_dir|DIR|g")"
)
has "$an_run" "mode=700 said=narrowed DIR/lib/analyse to root's alone, mode 700," "the analyser's folder found wider than root's alone is narrowed to 700"
an_run=$(
	an_sandbox
	analyse_findings_file > "$as_dir/said"
	printf 'mode=%s said=%s\n' "$(stat -c %a -- "$ANALYSE_DIR")" "$(sed 's/^guard-setup: //' "$as_dir/said" | tr '\n' ',' | sed "s|$as_dir|DIR|g")"
)
has "$an_run" "mode=700 said=made DIR/lib/analyse, root's alone, mode 700, the one folder the analyser may write in," "the analyser's folder is made, root's alone, mode 700, where there is none"
an_run=$(
	an_sandbox
	ln -s "$as_dir/elsewhere" "$ANALYSE_DIR"
	(analyse_findings_file) 2>&1
	echo "rc=$?"
)
has "$an_run" "analyse is a symbolic link" "the analyser's folder that is a link is refused, not written through"
an_run=$(
	an_sandbox
	mkdir "$ANALYSE_DIR"
	ln -s "$as_dir/elsewhere" "$FINDINGS_LOG"
	(analyse_findings_file) 2>&1
	echo "rc=$?"
)
has "$an_run" "is a symbolic link" "a findings file that is a link is refused, not written through"

echo "== the analyser: enabled, started and said"
an_start() {
	(
		an_sandbox
		systemctl() {
			printf 'systemctl %s\n' "$*" >> "$as_dir/calls"
			case $1 in
			is-enabled) [ "$an_enabled" = yes ] ;;
			is-active) [ "$an_active" = yes ] ;;
			*) return 0 ;;
			esac
		}
		analyse_settled() { [ "$an_settled" = yes ]; }
		ia_analyse=$1
		analyse_how=$2
		an_enabled=$3
		an_active=$4
		an_settled=$5
		analyse=on
		analyse_model=""
		analyse_server_user=""
		analyse_server_sha256=""
		log_level=sessions
		start_analyse 2>&1
		tr '\n' ',' < "$as_dir/calls"
	)
}
an_out=$(an_start on restart no no yes)
has "$an_out" "systemctl enable guard-analyse.service,systemctl restart guard-analyse.service," "a new analyser: enabled, then started"
has "$an_out" "the analyser: guard-analyse watch runs as root in its own service guard-analyse.service" "and said to run, once it stays running"
has "$an_out" "enabled guard-analyse.service, so it starts at boot" "and said enabled"
an_out=$(an_start on start yes yes yes)
want "$(printf '%s' "$an_out" | grep -c 'systemctl restart')" 0 "an analyser already running and enabled, with nothing new: not restarted"
want "$(printf '%s' "$an_out" | grep -c 'systemctl enable')" 0 "and not enabled again"
an_out=$(an_start on start yes no yes)
has "$an_out" "systemctl restart guard-analyse.service," "an analyser not running, though nothing is new: started"
an_out=$(an_start on restart yes yes yes)
has "$an_out" "systemctl restart guard-analyse.service," "an analyser running, with a new program or file: restarted"
an_out=$(an_start on restart no no no)
has "$an_out" "NOTE: guard-analyse.service did not stay running" "an analyser that does not stay running: said, not said to run"
has "$an_out" "journalctl -u guard-analyse.service says why" "and where to look"
want "$(printf '%s' "$an_out" | grep -c 'runs as root in its own service')" 0 "and never said to run"
an_out=$(an_start off restart no no yes)
want "$an_out" "" "off: nothing enabled, started or said"
systemctl() { return 1; }
want "$(analyse_settled && echo settled || echo not)" not "a service that is not active is not settled, at once"
systemctl() { return 0; }
want "$(analyse_settled && echo settled || echo not)" settled "a service active for two seconds is settled"
unset -f systemctl
want "$(analyse_on_text "" "" "" all)" "the analyser: guard-analyse watch runs as root in its own service guard-analyse.service, narrowed as its unit says, reading /var/lib/guard-linux/decisions.jsonl and writing findings to /var/lib/guard-linux/analyse/findings.jsonl, root's alone, with every detector in shadow, so what it finds is written there and offered to no one; it tells and blocks nothing, and guardd-linux never waits for it; with no model named it asks none, and runs the deterministic detectors alone" "what install says with no model, at the level all, which says nothing of what is unseen"
has "$(analyse_on_text "" "" "" sessions)" "at the decision log's level sessions it sees each program a session runs and no open, create or move of a file, which ten of its twelve detectors read, so give --log-level all for them to see it" "at sessions: what it sees, what it does not, and how to give it more"
has "$(analyse_on_text qwen2.5-coder:latest ollama "$an_hex" sessions)" "it asks the model qwen2.5-coder:latest of the server at http://127.0.0.1:11434, only while that end is held by ollama running a file with the SHA-256 $an_hex" "with a model: which, where, and whose file"
has "$(analyse_on_text "" "" "" decisions)" "at the decision log's level decisions it sees little beyond the blocks, so give --log-level all for every detector to see what it reads" "at decisions: how little it sees, and how to give it more"
has "$(analyse_on_text "" "" "" "")" "sees little beyond the blocks" "a level not recorded is the default"
want "$(analyse_on_text "" "" "" all | grep -c 'sees little')" 0 "at a higher level: not said"

echo "== the analyser: its server's account and file, checked before anything changes"
printf 'the server program' > "$tmp/server-file"
an_digest_want=$(python3 -I -c 'import hashlib; print(hashlib.sha256(b"the server program").hexdigest())')
an_check() {
	(
		getent() {
			case $2 in
			svc) echo 'svc:x:900:900::/nonexistent:/usr/sbin/nologin' ;;
			zero) echo 'zero:x:0:0::/root:/bin/sh' ;;
			dev) echo 'dev:x:1000:1000::/home/dev:/bin/sh' ;;
			*) return 1 ;;
			esac
		}
		unsafe_folder() { return 0; }
		unsafe_file() { return 0; }
		analyse=on
		analyse_model=m
		analyse_server_user=${1:-svc}
		analyse_server_file=${2:-$tmp/server-file}
		developer=${3:-}
		SUDO_USER=${4:-dev}
		check_analyse
		echo "digest=$analyse_server_sha256"
	) 2>&1
}
want "$(an_check)" "digest=$an_digest_want" "an account that is here, no one's but the server's, and a file: the digest of the file is taken"
has "$(an_check nobody)" "the model server's account, nobody, is not here: this installer makes none" "an account that is not here: refused, saying this installer makes none"
has "$(an_check zero)" "is root's" "an account whose number is root's: refused"
has "$(an_check dev)" "is the developer's" "the account sudo's caller is: refused"
has "$(an_check svc "$tmp/server-file" svc)" "is the developer's" "the account --developer names: refused"
has "$(an_check svc "$tmp/not-there")" "is not a file here" "a server's file that is not there: refused"
has "$(an_check svc "$tmp")" "is not a regular file" "a server's file that is a folder: refused"
want "$( (
	analyse=off
	analyse_model=m
	check_analyse
	echo nothing
) 2>&1)" nothing "the analyser off: nothing checked"
want "$( (
	analyse=on
	analyse_model=""
	check_analyse
	echo nothing
) 2>&1)" nothing "no model: no server to check"
an_check_unsafe() {
	(
		getent() { echo 'svc:x:900:900::/nonexistent:/usr/sbin/nologin'; }
		unsafe_folder() { echo "$1 may be written by others than root"; }
		unsafe_file() { return 0; }
		analyse=on
		analyse_model=m
		analyse_server_user=svc
		analyse_server_file=$tmp/server-file
		developer=""
		SUDO_USER=dev
		check_analyse
	) 2>&1
}
has "$(an_check_unsafe)" "is not root's alone down its path" "a server's file in a folder others may write: refused, since a digest recorded then would pin nothing"

echo "== the analyser: what status says"
an_bytes=120
has "$(analyse_status off "" "" "" no inactive "" decisions)" "analyser: off; install with --analyse on" "off: said, with how to turn it on"
want "$(analyse_status off "" "" "" no inactive "" decisions | grep -c 'findings kept')" 0 "off with no findings file: none named as kept"
has "$(analyse_status off "" "" "" no inactive "$an_bytes" decisions)" "findings kept from when it was on: /var/lib/guard-linux/analyse/findings.jsonl, 120 bytes, root's alone, removed at uninstall" "off with a findings file: named, with its size"
has "$(analyse_status "" "" "" "" no inactive "" decisions)" "analyser: off" "an install from before the analyser: off"
has "$(analyse_status off "" "" "" yes inactive "" decisions)" "setup.conf records it off, but /etc/systemd/system/guard-analyse.service is here, so an install or upgrade was cut short" "recorded off with its unit there: cut short, said"
an_on_status=$(analyse_status on "" "" "" yes active "$an_bytes" sessions)
has "$an_on_status" "analyser: on, guard-analyse.service active; guard-analyse watch reads /var/lib/guard-linux/decisions.jsonl and writes findings to /var/lib/guard-linux/analyse/findings.jsonl, 120 bytes, root's alone; every detector in shadow, so what it finds is written there and offered to no one, and it blocks nothing" "on: whether it runs, what it reads, where its findings are, and what shadow means"
has "$an_on_status" "analyser: asks no model, so it runs the deterministic detectors alone" "on with no model: said"
want "$(printf '%s\n' "$an_on_status" | grep -c -e 'cut short' -e 'not running' -e 'sees little')" 0 "on, running, its unit there, at level sessions: nothing amiss said"
has "$(analyse_status on m svc "$an_hex" yes active "" sessions)" "analyser: asks the model m of the server at http://127.0.0.1:11434, only while that end is held by svc running a file with the SHA-256 $an_hex, as setup.conf records them" "on with a model: which, where and whose file"
has "$(analyse_status on "" "" "" yes active "" decisions)" "the decision log's level is decisions, so it sees little beyond the blocks; install with --log-level all" "on at decisions: how little it sees"
has "$(analyse_status on "" "" "" yes active "" sessions)" "the decision log's level is sessions, so it sees each program a session runs and no open, create or move of a file, which ten of its twelve detectors read; install with --log-level all" "on at sessions: what it does not see"
want "$(analyse_status on "" "" "" yes active "" all | grep -c "the decision log's level is")" 0 "on at all: nothing said of what it cannot see"
has "$(analyse_status on "" "" "" no active "" sessions)" "setup.conf records it on, but /etc/systemd/system/guard-analyse.service is not here, so an install or upgrade was cut short" "recorded on with no unit: cut short, said"
has "$(analyse_status on "" "" "" yes failed "" sessions)" "analyser: guard-analyse.service is not running; journalctl -u guard-analyse.service says why, and a configuration it refuses ends it at once" "on but not running: said, with where to look"
has "$(analyse_status on "" "" "" yes activating "" sessions)" "is not running" "starting again after an exit: not running"
st_body=$(sed -n '/^cmd_status() {$/,/^}$/p' "$here/guard-setup.sh")
has "$st_body" 'analyse_status "$(conf_value analyse)" "$(conf_value analyse_model)" "$(conf_value analyse_server_user)" "$(conf_value analyse_server_sha256)"' "status gives it what setup.conf records"
has "$st_body" '"$(systemctl is-active "$ANALYSE_UNIT" 2> /dev/null)"' "and what systemd says of its service"
has "$st_body" '"$st_a_bytes" "$(conf_value log_level)"' "and the findings file's size and the decision log's level"

echo "== the analyser's pause: the flags guardd-linux's unit is given, and what each option takes"
want "$(analyser_flags off "" 3)" "" "off, its default: nothing given, the unit as before"
want "$(analyser_flags "" "" "")" "" "an install from before the pause: nothing given"
want "$(analyser_flags told staging 3)" " --analyser-action told --analyser-hold staging --analyser-per-day 3" "told: the action, the detector and the number a day"
want "$(analyser_flags paused "staging discovery_burst" 2)" " --analyser-action paused --analyser-hold staging --analyser-hold discovery_burst --analyser-per-day 2" "paused with two detectors: each given by a flag of its own, with the number a day"
want "$(analyser_flags paused "masquerade staging" 24)" " --analyser-action paused --analyser-hold masquerade --analyser-hold staging --analyser-per-day 24" "the detectors are given in the order named"
want "$(analyser_flags told staging "")" " --analyser-action told --analyser-hold staging --analyser-per-day 3" "no number recorded: 3 a day, as guardd-linux takes it"
for good in $ANALYSE_DETECTORS; do
	want "$(analyser_detector_ok "$good")" yes "a detector $good: taken"
done
for bad in "" Staging "staging " " staging" "staging masquerade" model_verdict discovery stagin staging2 "staging,masquerade" ../staging; do
	want "$(analyser_detector_ok "$bad")" no "a detector '$bad': refused, since it is none of the twelve"
done
for good in 1 2 3 9 10 23 24; do
	want "$(analyser_per_day_ok "$good")" yes "--analyser-per-day $good: taken"
done
for bad in 0 25 99 100 03 00 x 1.5 "" -1 +3 " 3" "3 " 1e1 99999999999999999999; do
	want "$(analyser_per_day_ok "$bad")" no "--analyser-per-day '$bad': refused, not a whole number from 1 to 24 as this installer takes it"
done
want "$(analyser_problem off "" 3)" "" "the action off and no list: nothing wrong"
want "$(analyser_problem told staging 3)" "" "told with a detector: nothing wrong"
want "$(analyser_problem paused "staging masquerade" 24)" "" "paused with two detectors, 24 a day: nothing wrong"
has "$(analyser_problem told "" 3)" "with the analyser's action told at least one detector must be held" "told with no detector: refused"
has "$(analyser_problem paused "" 3)" "with the analyser's action paused at least one detector must be held" "paused with no detector: refused"
has "$(analyser_problem off staging 3)" "with the analyser's action off no detector is held" "a list with the action off: refused"
has "$(analyser_problem paused "staging staging" 3)" "the detector staging is named twice" "a detector named twice: refused"
has "$(analyser_problem paused "staging masquerade staging" 3)" "the detector staging is named twice" "a detector named again after another: refused"
has "$(analyser_problem paused model_verdict 3)" "model_verdict is not a detector Guard has; they are discovery_burst, log_and_folder_sweep, staging, archive_encode" "a detector Guard has not: refused, the twelve named"
has "$(analyser_problem paused staging 0)" "a whole number from 1 to 24, not 0" "0 a day: refused"
has "$(analyser_problem paused staging 25)" "a whole number from 1 to 24, not 25" "25 a day: refused"
has "$(analyser_problem paused staging "")" "a whole number from 1 to 24" "no number: refused, not made 3"
want "$(analyser_names staging)" staging "one detector: its name"
want "$(analyser_names "staging masquerade")" "staging and masquerade" "two detectors: joined by and"
want "$(analyser_names "discovery_burst staging masquerade")" "discovery_burst, staging and masquerade" "three: a comma, then and"
want "$(analyser_pause_words off "" 3)" off "the pause off: said in a word"
want "$(analyser_pause_words told "staging masquerade" 5)" "told for staging and masquerade, at most 5 a day and 2 in an hour" "told: the detectors and the budget, the hour's too"
hold_choices() {
	hc_out=$( (
		CONF=$tmp/none.conf
		install_choices --programs /x "$@" > /dev/null 2>&1
		echo "$analyser_action [$analyser_hold] $analyser_per_day"
	) 2> /dev/null)
	hc_rc=$?
	printf '%s rc=%s' "$hc_out" "$hc_rc"
}
want "$(hold_choices)" "off [] 3 rc=0" "install with no option: the pause off, no detector held, 3 a day"
want "$(hold_choices --analyser-action off)" "off [] 3 rc=0" "--analyser-action off: off"
want "$(hold_choices --analyser-action told --analyser-hold staging)" "told [staging] 3 rc=0" "told with a detector: taken, 3 a day unless given"
want "$(hold_choices --analyser-action paused --analyser-hold staging --analyser-hold masquerade --analyser-per-day 2)" "paused [staging masquerade] 2 rc=0" "paused with two detectors and 2 a day: taken"
want "$(hold_choices --analyser-hold masquerade --analyser-hold staging --analyser-action paused --analyser-per-day 24)" "paused [masquerade staging] 24 rc=0" "the options in any order: the detectors kept as named, 24 a day taken"
want "$(hold_choices --analyser-action told --analyser-hold staging --analyser-per-day 1)" "told [staging] 1 rc=0" "1 a day: taken"
want "$(hold_choices --analyser-action told --analyser-hold staging --analyser-action told)" " rc=2" "an action named twice, though the same: refused"
has "$(choice_out --analyser-action stopped --analyser-hold staging)" "--analyser-action is off, told or paused, not stopped" "an action that is none of the three: refused, saying what is taken"
has "$(choice_out --analyser-action)" "--analyser-action needs off, told or paused" "--analyser-action with no value: refused"
has "$(choice_out --analyser-hold)" "--analyser-hold needs a detector's name" "--analyser-hold with no value: refused"
has "$(choice_out --analyser-per-day)" "--analyser-per-day needs a number of pauses" "--analyser-per-day with no value: refused"
has "$(choice_out --analyser-action told --analyser-action paused --analyser-hold staging)" "--analyser-action is given once" "two different actions: refused"
has "$(choice_out --analyser-action told --analyser-hold staging --analyser-per-day 2 --analyser-per-day 3)" "--analyser-per-day is given once" "two numbers a day: refused"
has "$(choice_out --analyser-action told --analyser-hold staging --analyser-per-day 2 --analyser-per-day 2)" "--analyser-per-day is given once" "a number a day named twice, though the same: refused"
has "$(choice_out --analyser-action told)" "at least one detector must be held" "told with no detector: refused"
has "$(choice_out --analyser-action paused)" "at least one detector must be held" "paused with no detector: refused"
has "$(choice_out --analyser-hold staging)" "with the action off nothing is paused, so give --analyser-action told or paused too" "a detector with no action, which is off: refused"
has "$(choice_out --analyser-action off --analyser-hold staging)" "with the action off nothing is paused" "a detector with the action off: refused"
has "$(choice_out --analyser-per-day 5)" "with the action off nothing is paused" "a number a day with no action: refused, since the unit would never carry it"
has "$(choice_out --analyser-action off --analyser-per-day 3)" "with the action off nothing is paused" "a number a day with the action off, though 3: refused"
has "$(choice_out --analyser-action told --analyser-hold model_verdict)" "model_verdict is not a detector Guard has" "a detector Guard has not: refused"
has "$(choice_out --analyser-action told --analyser-hold Staging)" "--analyser-hold is the name of one detector, in lower-case letters and _ alone, not Staging" "a detector in capitals: refused"
has "$(choice_out --analyser-action told --analyser-hold "staging masquerade")" "the name of one detector" "two names in one value: refused"
has "$(choice_out --analyser-action told --analyser-hold "")" "the name of one detector" "an empty name: refused"
has "$(choice_out --analyser-action told --analyser-hold staging --analyser-hold staging)" "the detector staging is named twice" "a detector named twice: refused"
has "$(choice_out --analyser-action told --analyser-hold staging --analyser-per-day 0)" "a whole number from 1 to 24, not 0" "0 a day: refused"
has "$(choice_out --analyser-action told --analyser-hold staging --analyser-per-day 25)" "a whole number from 1 to 24, not 25" "25 a day: refused"
has "$(choice_out --analyser-action told --analyser-hold staging --analyser-per-day 03)" "a whole number from 1 to 24, not 03" "03 a day: refused, a leading zero is not one this installer takes"
has "$(choice_out --analyser-action told --analyser-hold staging --analyser-per-day "")" "a whole number from 1 to 24, not " "an empty number a day: refused, not made 3"
want "$(hold_choices --analyser-action told --analyser-hold staging --analyser-per-day "")" " rc=2" "and it is exit 2, before anything changes"
for hold_flag in --analyser-action --analyser-hold --analyser-per-day; do
	upgrade_refuses "$hold_flag" "upgrade refuses $hold_flag, an option only install changes"
done
an_up=$( (cmd_upgrade --programs /x --analyser-action told --analyser-hold staging) 2>&1)
an_rc=$?
has "$an_up" "upgrade keeps the recorded choices; to change them, run install" "upgrade --analyser-action told, run: refused, saying why"
want "$an_rc" 2 "and the wrong command line is exit 2, before anything is read or changed"
usage_text=$(sed -n '/^usage() {$/,/^}$/p' "$here/guard-setup.sh")
has "$usage_text" "[--analyser-action off|told|paused [--analyser-hold DETECTOR]... [--analyser-per-day N]]" "the usage text names the three options"
header_text=$(sed -n '1,/^# install runs guardd-linux/p' "$here/guard-setup.sh")
has "$header_text" "#                          [--analyser-action off|told|paused [--analyser-hold DETECTOR]... [--analyser-per-day N]]" "the header's synopsis names them"
has "$header_text" "# --analyser-action, off by default, says what guardd-linux does with a" "and the header says what they do"

echo "== the analyser's pause: what setup.conf records and an upgrade keeps"
hold_rec() { (
	CONF=$tmp/rec.conf
	printf 'bind_tools=no\ngit_helper=no\nssh_protection=no\n%b' "$1" > "$CONF"
	reconcile_recorded
	echo "$analyser_action [$analyser_hold] $analyser_per_day"
) 2>&1; }
want "$(hold_rec '')" "off [] 3" "an install from before the pause: off, no detector, 3 a day"
want "$(hold_rec 'analyser_action=off\nanalyser_hold=\nanalyser_per_day=3\n')" "off [] 3" "recorded off: off"
want "$(hold_rec 'analyser_action=told\nanalyser_hold=staging\nanalyser_per_day=4\n')" "told [staging] 4" "recorded told with a detector and 4 a day: kept as recorded"
want "$(hold_rec 'analyser_action=paused\nanalyser_hold=masquerade staging\nanalyser_per_day=24\n')" "paused [masquerade staging] 24" "recorded paused with two detectors: kept, in the order recorded"
want "$(hold_rec 'analyser_action=told\nanalyser_hold=staging\nanalyser_per_day=\n')" "told [staging] 3" "recorded with no number a day: 3"
has "$(hold_rec 'analyser_action=maybe\n')" "records maybe for the analyser's action, neither off, told nor paused" "an action no choice takes: refused, naming it"
has "$(hold_rec 'analyser_action=Paused\nanalyser_hold=staging\n')" "records Paused for the analyser's action" "an action in capitals: refused"
has "$(hold_rec 'analyser_action=off\nanalyser_hold=staging\n')" "a pause of the analyser's that guardd-linux would refuse: with the analyser's action off no detector is held" "a list recorded with the action off: refused, as guardd-linux refuses it"
has "$(hold_rec 'analyser_action=told\nanalyser_hold=\n')" "a pause of the analyser's that guardd-linux would refuse: with the analyser's action told at least one detector must be held" "told with no list: refused"
has "$(hold_rec 'analyser_action=paused\nanalyser_hold=\n')" "at least one detector must be held" "paused with no list: refused"
has "$(hold_rec 'analyser_action=told\nanalyser_hold=model_verdict\n')" "model_verdict is not a detector Guard has" "a recorded detector Guard has not: refused"
has "$(hold_rec 'analyser_action=told\nanalyser_hold=staging staging\n')" "the detector staging is named twice" "a recorded detector named twice: refused"
has "$(hold_rec 'analyser_action=told\nanalyser_hold=staging\nanalyser_per_day=0\n')" "a whole number from 1 to 24, not 0" "0 a day recorded: refused"
has "$(hold_rec 'analyser_action=told\nanalyser_hold=staging\nanalyser_per_day=25\n')" "a whole number from 1 to 24, not 25" "25 a day recorded: refused"
has "$(hold_rec 'analyser_action=told\nanalyser_hold=staging\nanalyser_per_day=x\n')" "not x" "a number a day that is none: refused"
# What setup.conf records, as write_conf writes it, put as put does without root.
hold_conf() { (
	CONF=$tmp/wc.conf
	work=$tmp/wcwork
	mkdir -p "$work"
	rm -f "$CONF"
	put() { cp "$1" "$2"; put_changed=yes; }
	"$@"
	grep -E '^analyser_' "$CONF" | tr '\n' ' '
); }
hc_given() {
	analyser_action=paused
	analyser_hold="staging masquerade"
	analyser_per_day=2
	write_conf no no no
}
want "$(hold_conf hc_given)" "analyser_action=paused analyser_hold=staging masquerade analyser_per_day=2 " "install records the action, the detectors held and the number a day"
hc_default() {
	install_choices --programs /x
	write_conf no no no
}
want "$(hold_conf hc_default)" "analyser_action=off analyser_hold= analyser_per_day=3 " "install with no option records the default: off, none held, 3 a day"
hc_kept() {
	unset analyser_action analyser_hold analyser_per_day
	printf 'analyser_action=paused\nanalyser_hold=staging masquerade\nanalyser_per_day=2\n' > "$CONF"
	write_conf no no no
}
want "$(hold_conf hc_kept)" "analyser_action=paused analyser_hold=staging masquerade analyser_per_day=2 " "a caller that sets none, as ssh-agent enable once did: what is recorded is written again, not reset"
hc_replaced() {
	printf 'analyser_action=paused\nanalyser_hold=staging masquerade\nanalyser_per_day=7\n' > "$CONF"
	install_choices --programs /x
	write_conf no no no
}
want "$(hold_conf hc_replaced)" "analyser_action=off analyser_hold= analyser_per_day=3 " "install with no option over one that was paused: off, the list forgotten, 3 a day, not the 7 recorded"
hc_another() {
	printf 'analyser_action=paused\nanalyser_hold=staging masquerade\nanalyser_per_day=7\n' > "$CONF"
	install_choices --programs /x --analyser-action told --analyser-hold archive_encode
	write_conf no no no
}
want "$(hold_conf hc_another)" "analyser_action=told analyser_hold=archive_encode analyser_per_day=3 " "install with another list: that list alone, and 3 a day unless given"
hc_unset() {
	unset analyser_action analyser_hold analyser_per_day
	write_conf no no no
}
want "$(hold_conf hc_unset)" "analyser_action=off analyser_hold= analyser_per_day=3 " "no record and a caller that sets none: off, none held, 3 a day"
setup_text=$(cat "$here/guard-setup.sh")
ia_body=$(sed -n '/^install_all() {$/,/^}$/p' "$here/guard-setup.sh")
has "$ia_body" 'ia_cores="$ia_cores$(analyser_flags "${analyser_action:-off}" "${analyser_hold:-}" "${analyser_per_day:-3}")"' "install and upgrade give guardd-linux's unit the analyser's flags, from what they set or read"
has "$ia_body" 'case ${analyser_action:-off} in told | paused) say "$(analyser_hold_on_text "$analyser_action" "${analyser_hold:-}" "${analyser_per_day:-3}" "${ia_analyse:-off}")" ;; esac' "and say the pause, where it is told or paused"
has "$(sed -n '/^analyse_recorded() {$/,/^}$/p' "$here/guard-setup.sh")" 'analyser_problem "$analyser_action" "$analyser_hold" "$analyser_per_day"' "upgrade, ssh-agent and network judge what is recorded by guardd-linux's own checks"
has "$(sed -n '/^install_choices() {$/,/^}$/p' "$here/guard-setup.sh")" 'choice_why=$(analyser_problem "$analyser_action" "$analyser_hold" "$analyser_per_day")' "install judges the choices given by the same checks before anything changes"
cmd_install_steps=$(sed -n '/^cmd_install() {$/,/^}$/p' "$here/guard-setup.sh" | grep -E '^[[:space:]]+(install_choices "\$@"|preflight)$' | tr -d '\t' | tr '\n' ' ')
want "$cmd_install_steps" 'install_choices "$@" preflight ' "install reads its choices, the analyser's pause among them, before it touches the system"

echo "== the analyser's pause: what status says"
unit_hold='ExecStart=/opt/guard/bin/guardd-linux --enforce --marks filesystem --analyser-action paused --analyser-hold staging --analyser-hold discovery_burst --analyser-per-day 2'
has "$(analyser_hold_status "$unit_hold" paused "staging discovery_burst" 2 on)" "analyser hold: paused for staging and discovery_burst, at most 2 a day and 2 in an hour" "paused: the detectors and the budget, as the unit gives them"
has "$(analyser_hold_status "$unit_hold" paused "staging discovery_burst" 2 on)" "pauses the session, as the probing tripwire does, and sudo guard tripwire resume SESSION continues it" "paused: what a request does and how to resume"
has "$(analyser_hold_status "$unit_hold" paused "staging discovery_burst" 2 on)" "the analyser is installed" "the analyser recorded on: installed"
want "$(analyser_hold_status "$unit_hold" paused "staging discovery_burst" 2 on | grep -c 'cut short')" 0 "the record agreeing: nothing more said"
has "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --analyser-action told --analyser-hold staging --analyser-per-day 3' told staging 3 on)" "analyser hold: told for staging, at most 3 a day and 2 in an hour: a request of the analyser's for one of them is answered as one that would have paused, and nothing is stopped" "told: said, and that nothing is stopped"
has "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off "" 3 on)" "analyser hold: off, so guardd-linux refuses a request of the analyser's that a session be paused" "no flag: off, said"
want "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off "" 3 on | grep -c 'cut short')" 0 "off recorded and in the unit: nothing amiss"
want "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' "" "" "" on | grep -c 'cut short')" 0 "an install from before the pause: off, none cut short"
has "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' off "" 3 off)" "the analyser is not installed, so a request can come only from one made by hand" "the analyser off: said not installed"
has "$(analyser_hold_status "$unit_hold" paused "staging discovery_burst" 2 off)" "the analyser is not installed, so a request can come only from one made by hand" "paused with the analyser off: said not installed, the hold options being allowed"
has "$(analyser_hold_status "$unit_hold" paused "staging discovery_burst" 2 "")" "not installed" "an install from before the analyser: not installed"
has "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce' told staging 3 on)" "setup.conf records told for staging, at most 3 a day and 2 in an hour, but guardd-linux's unit gives off, so an install or upgrade was cut short; run it again" "the record says told, the unit off: an install cut short, said"
has "$(analyser_hold_status "$unit_hold" off "" 3 on)" "setup.conf records off, but guardd-linux's unit gives paused for staging and discovery_burst, at most 2 a day and 2 in an hour, so an install or upgrade was cut short" "the record says off, the unit paused: cut short, said"
has "$(analyser_hold_status "$unit_hold" paused "staging masquerade" 2 on)" "cut short" "the record lists other detectors than the unit: cut short, said"
has "$(analyser_hold_status "$unit_hold" paused "discovery_burst staging" 2 on)" "cut short" "the record lists the same detectors in another order: cut short, said"
has "$(analyser_hold_status "$unit_hold" paused "staging discovery_burst" 3 on)" "cut short" "the record gives another number a day: cut short, said"
has "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --analyser-action Paused --analyser-hold staging' paused staging 3 on)" "analyser hold: NOTE: guardd-linux's unit gives the action Paused, which is not off, told or paused" "an action in the unit that is none of the three: said"
want "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --analyser-action told --analyser-hold staging' told staging 3 on | grep -c 'cut short')" 0 "a unit with no number a day is read as 3, as guardd-linux takes it"
want "$(analyser_hold_status 'ExecStart=/opt/guard/bin/guardd-linux --enforce --analyser-action told --analyser-hold staging
ExecReload=/bin/kill --analyser-hold masquerade' told staging 3 on | grep -c masquerade)" 0 "only the ExecStart line is read"
has "$(analyser_hold_on_text told staging 3 on)" "the analyser's pause: told for staging, at most 3 a day and 2 in an hour: guardd-linux answers a request of the analyser's for one of them as one that would have paused, says so in its own line, and stops nothing" "install says told: what is answered, and that nothing is stopped"
has "$(analyser_hold_on_text paused "staging masquerade" 5 on)" "the analyser's pause: paused for staging and masquerade, at most 5 a day and 2 in an hour: guardd-linux pauses the one session such a request names, as the probing tripwire does, never ends one, and sudo guard tripwire resume SESSION, outside every session, continues it" "install says paused: what is done, that none is ended, and how to resume"
want "$(analyser_hold_on_text paused staging 3 on | grep -c 'not installed')" 0 "the analyser on: nothing said of it"
has "$(analyser_hold_on_text paused staging 3 off)" "the analyser is not installed here, so a request can come only from one made by hand" "the analyser off: said, the options being allowed all the same"
has "$(analyse_on_text "" "" "" sessions "staging masquerade")" "with every detector in shadow but staging and masquerade, in hold, so what one of those finds is written there with a request that the session be paused, which only guardd-linux decides, and what the others find is offered to no one; it blocks nothing itself" "the analyser's install says which detectors are in hold, and what that asks"
has "$(analyse_on_text "" "" "" sessions "staging")" "/etc/guard-linux/analyse.json turns push on, so it sends each of those requests to guardd-linux" "and that its configuration turns push on, so that it sends each request to guardd-linux"
want "$(analyse_on_text "" "" "" sessions "staging" | grep -c 'does not write')" 0 "and no longer that this installer leaves push off"
want "$(analyse_on_text "" "" "" sessions "" | grep -c 'push')" 0 "with none held: nothing of push said"
want "$(analyse_on_text "" "" "" sessions "" | grep -c 'in hold')" 0 "with none held: shadow said as it was"
an_push_json=$(analyse_config_text "" "" "" staging)
an_plain_json=$(analyse_config_text "" "" "" "")
an_held_said="every detector in shadow but staging, in hold, so what one of those finds is written there with a request that the session be paused, which only guardd-linux decides, and what the others find is offered to no one; it blocks nothing itself, and "
an_status_push=$(analyse_status on "" "" "" yes active "" sessions "staging" "$an_push_json")
has "$an_status_push" "${an_held_said}it sends its hold alerts to guardd-linux" "the analyser's status says which detectors are in hold, and that it sends its hold alerts to guardd-linux, as its configuration as installed says"
want "$(printf '%s\n' "$an_status_push" | grep -c -e 'does not send' -e 'cut short')" 0 "and with push true says nothing of sending none, nor of an install cut short"
an_status_nopush=$(analyse_status on "" "" "" yes active "" sessions "staging" "$an_plain_json")
has "$an_status_nopush" "${an_held_said}it does not send alerts to guardd-linux" "a detector recorded in hold and a configuration with no push: it does not send alerts to guardd-linux"
has "$an_status_nopush" "analyser: setup.conf records staging in hold, but /etc/guard-linux/analyse.json does not set push to true, so an install or upgrade was cut short; run it again" "and that an install or upgrade was cut short"
has "$(analyse_status on "" "" "" yes active "" sessions "staging masquerade" "$an_plain_json")" "setup.conf records staging and masquerade in hold, but" "the detectors recorded are named"
has "$(analyse_status on "" "" "" yes active "" sessions "staging")" "it does not send alerts to guardd-linux" "no configuration text given: not sending, and said"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" "")" "does not set push to true, so an install or upgrade was cut short" "a configuration that is not there: cut short"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "push": false}')" "it does not send alerts to guardd-linux" "push false: it does not send alerts"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "push": false}')" "cut short" "and a record of a held detector with push false is an install cut short"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "push": "true"}')" "it does not send alerts to guardd-linux" "push as a string, which the analyser refuses: not sending"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "pushed": true}')" "it does not send alerts to guardd-linux" "a field that only begins with push: not sending"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "model": "push"}')" "it does not send alerts to guardd-linux" "a value that is the word push: not sending"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "push": truex}')" "it does not send alerts to guardd-linux" "push true with letters after it: not sending"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version":1,"push":true,"detectors":{"staging":"hold"}}')" "it sends its hold alerts to guardd-linux" "the same configuration on one line with no spaces: sending"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "push":    true}')" "it sends its hold alerts to guardd-linux" "push true, set last, with spaces: sending"
want "$(analyse_status on "" "" "" yes active "" sessions "staging" '{"version": 1, "push": true}' | grep -c 'cut short')" 0 "a held detector and push true, as it may be written by hand: nothing cut short"
has "$(analyse_status on "" "" "" yes active "" sessions "staging" "" no)" "whether it sends alerts to guardd-linux is not shown, since /etc/guard-linux/analyse.json is root's alone: run status as root" "a configuration status could not read: said, not guessed"
want "$(analyse_status on "" "" "" yes active "" sessions "staging" "" no | grep -c -e 'does not send' -e 'cut short')" 0 "and neither that it sends none nor that an install was cut short"
want "$(analyse_status on "" "" "" yes active "" sessions "" "$an_plain_json" | grep -c 'in hold')" 0 "with none held: nothing of hold said"
want "$(analyse_status on "" "" "" yes active "" sessions "" "$an_plain_json" | grep -c -e 'push' -e 'send' -e 'cut short')" 0 "with none held and no push: nothing of sending, and nothing cut short"
want "$(analyse_status on "" "" "" yes active "" sessions "" '{"version": 1, "push": true}' | grep -c -e 'does not send' -e 'sends its hold' -e 'cut short')" 0 "with none held, though push is true by hand: nothing said of a hold that is not recorded"
want "$(analyse_pushes "$an_push_json")" yes "the configuration this installer writes with a detector held is read as sending"
want "$(analyse_pushes "$an_plain_json")" no "the configuration it writes with none held is read as not sending"
want "$(analyse_pushes '{"push": true}')" yes "push true, the last field: sending"
want "$(analyse_pushes '{"push": true1}')" no "push true with a digit after it: not sending"
want "$(analyse_pushes "")" no "no text: not sending"
st_body=$(sed -n '/^cmd_status() {$/,/^}$/p' "$here/guard-setup.sh")
has "$st_body" 'analyser_hold_status "$(cat "$UNIT_FILE" 2> /dev/null)" "$(conf_value analyser_action)" "$(conf_value analyser_hold)" "$(conf_value analyser_per_day)" "$(conf_value analyse)"' "status gives the pause the unit and what setup.conf records, and whether the analyser is installed"
has "$st_body" '"$st_a_bytes" "$(conf_value log_level)" "$(conf_value analyser_hold)" "$st_a_json" "$st_a_read"' "and the analyser's status the detectors held, the text of its configuration and whether status could read it"
has "$st_body" 'st_a_json=$(cat -- "$ANALYSE_CONF" 2> /dev/null) || st_a_read=no' "status reads the analyser's configuration itself, and says when it cannot"
has "$(sed -n '/^install_analyse() {$/,/^}$/p' "$here/guard-setup.sh")" 'analyse_config_text "$ia_a_model" "$ia_a_user" "$ia_a_sha" "$ia_a_hold"' "the analyser's configuration is written with the detectors held"
has "$(sed -n '/^install_analyse() {$/,/^}$/p' "$here/guard-setup.sh")" 'ia_a_hold=${analyser_hold-$(conf_value analyser_hold 2> /dev/null)}' "from what this run sets, else what is recorded"
has "$(sed -n '/^start_analyse() {$/,/^}$/p' "$here/guard-setup.sh")" '"${analyser_hold-$(conf_value analyser_hold 2> /dev/null)}" "${analyse_detectors-$(conf_value analyse_detectors 2> /dev/null)}")"' "and install says them once the analyser runs"

echo "== the analyser's pause: held to guardd-linux's own checks, and the configuration it asks for a pause by"
alert_rs=$here/../../crates/control/src/alert.rs
hold_rs=$here/../../crates/control/src/hold.rs
linux_config_rs=$here/../../crates/linux-client/src/config.rs
cat > "$tmp/hold-reckon.py" << 'PYEOF'
# An independent reckoning of guardd-linux's checks of the analyser's pause,
# written afresh from its sources: the detectors from crates/control/src/alert.rs,
# the actions and the budget's limits from crates/control/src/hold.rs, and the
# flags from crates/linux-client/src/config.rs. Each rule is copied from those
# and not from the installer, so what the installer writes is judged by the
# daemon's rules and not by its own.
import json
import re
import sys

mode, alert_rs, hold_rs, config_rs = sys.argv[1:5]
alert = open(alert_rs).read()
hold = open(hold_rs).read()
cfg = open(config_rs).read()

DETECTORS = re.findall(r'"([a-z_]+)"', re.search(r"pub const DETECTORS: \[&str; \d+\] = \[(.*?)\];", alert, re.S).group(1))
ACTIONS = re.findall(r'"(\w+)" => Some\(Action::\w+\)', hold)
PER_DAY = int(re.search(r"pub const PER_DAY: u32 = (\d+);", hold).group(1))
PER_DAY_MAX = int(re.search(r"pub const PER_DAY_MAX: u32 = (\d+);", hold).group(1))
PER_HOUR = int(re.search(r"pub const PER_HOUR: usize = (\d+);", hold).group(1))
FLAGS = ("--analyser-action", "--analyser-hold", "--analyser-per-day")
for flag in FLAGS:
    if '"%s" =>' % flag not in cfg:
        print("problem: guardd-linux's parser has no arm for " + flag)
        sys.exit(1)


def judge(tokens):
    """What guardd-linux makes of these arguments: `ok ACTION|HOLD,...|N` or `refused: WHY`."""
    action = None
    holds = []
    per_day = None
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t not in FLAGS:
            i += 1
            continue
        if i + 1 >= len(tokens):
            return "refused: %s has no value" % t
        v = tokens[i + 1]
        i += 2
        if t == "--analyser-action":
            if v not in ACTIONS:
                return "refused: the action %r is not one of %s" % (v, ", ".join(ACTIONS))
            if action is not None:
                return "refused: --analyser-action is given twice"
            action = v
        elif t == "--analyser-hold":
            holds.append(v)
        else:
            if not re.fullmatch(r"\+?[0-9]+", v) or int(v) > 2**32 - 1:
                return "refused: --analyser-per-day %r is not a whole number" % v
            if per_day is not None:
                return "refused: --analyser-per-day is given twice"
            per_day = int(v)
    action = action or "off"
    n = PER_DAY if per_day is None else per_day
    if not 1 <= n <= PER_DAY_MAX:
        return "refused: %d a day is not 1 to %d" % (n, PER_DAY_MAX)
    for k, d in enumerate(holds):
        if d not in DETECTORS:
            return "refused: %r is not a detector" % d
        if d in holds[:k]:
            return "refused: the detector %s is listed twice" % d
    if action == "off" and holds:
        return "refused: a list with the action off"
    if action != "off" and not holds:
        return "refused: the action %s with no detector" % action
    return "ok %s|%s|%d" % (action, ",".join(holds), n)


if mode == "detectors":
    print(" ".join(DETECTORS))
elif mode == "limits":
    print("per_day=%d max=%d per_hour=%d actions=%s" % (PER_DAY, PER_DAY_MAX, PER_HOUR, ",".join(ACTIONS)))
elif mode == "judge":
    for line in sys.stdin.read().split("\n")[:-1]:
        print(judge(["" if t == "<empty>" else t for t in line.split()]))
elif mode == "unit":
    lines = [l for l in sys.stdin.read().splitlines() if l.startswith("ExecStart=")]
    print(judge(lines[0][len("ExecStart="):].split()) if len(lines) == 1 else "refused: %d ExecStart lines" % len(lines))
elif mode == "config":
    held_file, plain_file = sys.argv[5:7]
    a = json.load(open(held_file))
    b = json.load(open(plain_file))
    da = a.pop("detectors")
    db = b.pop("detectors")
    gone = object()
    pa = a.pop("push", gone)
    pb = b.pop("push", gone)
    held = [d for d in DETECTORS if da.get(d) == "hold"]
    shadow = [d for d in DETECTORS if da.get(d) == "shadow"]
    stray = [k for k in da if k not in DETECTORS] + [d for d in DETECTORS if da.get(d) not in ("hold", "shadow")]
    plain = all(db.get(d) == "shadow" for d in DETECTORS) and len(db) == len(DETECTORS)

    def word(p):
        return "absent" if p is gone else ("true" if p is True else "other")

    print("held=%s shadow=%d stray=%d plain_all_shadow=%s rest_same=%s push=%s plain_push=%s" % (",".join(held), len(shadow), len(set(stray)), "yes" if plain else "no", "yes" if a == b else "no", word(pa), word(pb)))
PYEOF
hold_reckon() {
	hr_mode=$1
	shift
	python3 -I "$tmp/hold-reckon.py" "$hr_mode" "$alert_rs" "$hold_rs" "$linux_config_rs" "$@"
}
if command -v python3 > /dev/null && [ -f "$alert_rs" ] && [ -f "$hold_rs" ] && [ -f "$linux_config_rs" ]; then
	want "$(printf '%s\n' $ANALYSE_DETECTORS | LC_ALL=C sort | paste -s -d ' ' -)" "$(hold_reckon detectors | tr ' ' '\n' | LC_ALL=C sort | paste -s -d ' ' -)" "the detectors this installer names are guardd-linux's own twelve reason ids, from control's alert.rs"
	want "$(hold_reckon limits)" "per_day=3 max=24 per_hour=2 actions=off,told,paused" "guardd-linux's own limits: 3 a day unless given, 24 at most, 2 in an hour, and its three actions"
	want "$ANALYSER_PER_HOUR" "$(hold_reckon limits | sed 's/.*per_hour=\([0-9]*\).*/\1/')" "the hour's limit this installer says is guardd-linux's own"
	hold_vectors=$tmp/hold-vectors
	{
		cat << 'VEC'

--analyser-action off
--analyser-action told --analyser-hold staging
--analyser-action paused --analyser-hold staging
--analyser-action paused --analyser-hold staging --analyser-hold discovery_burst --analyser-per-day 2
--analyser-hold masquerade --analyser-per-day 24 --analyser-action told
--analyser-action paused --analyser-hold staging --analyser-per-day 1
--analyser-action paused --analyser-hold staging --analyser-per-day 24
--analyser-action paused --analyser-hold staging --analyser-per-day 0
--analyser-action paused --analyser-hold staging --analyser-per-day 25
--analyser-action paused --analyser-hold staging --analyser-per-day 100
--analyser-action paused --analyser-hold staging --analyser-per-day x
--analyser-action paused --analyser-hold staging --analyser-per-day -1
--analyser-action paused --analyser-hold staging --analyser-per-day 1.5
--analyser-action paused --analyser-hold staging --analyser-per-day <empty>
--analyser-action paused --analyser-hold staging --analyser-per-day 03
--analyser-action paused --analyser-hold staging --analyser-per-day +3
--analyser-action paused --analyser-hold staging --analyser-per-day 2 --analyser-per-day 3
--analyser-action paused --analyser-hold staging --analyser-per-day 2 --analyser-per-day 2
--analyser-action told
--analyser-action paused
--analyser-hold staging
--analyser-action off --analyser-hold staging
--analyser-action Paused --analyser-hold staging
--analyser-action stopped --analyser-hold staging
--analyser-action <empty> --analyser-hold staging
--analyser-action paused --analyser-hold model_verdict
--analyser-action paused --analyser-hold Staging
--analyser-action paused --analyser-hold <empty>
--analyser-action paused --analyser-hold staging --analyser-hold staging
--analyser-action paused --analyser-hold staging --analyser-hold masquerade --analyser-hold staging
--analyser-action paused --analyser-action told --analyser-hold staging
--analyser-action paused --analyser-action paused --analyser-hold staging
--analyser-per-day 5
--analyser-action off --analyser-per-day 5
--analyser-action off --analyser-per-day 3
--analyser-action told --analyser-hold staging --analyser-per-day
--analyser-action told --analyser-hold
--analyser-action
--analyser-hold
--analyser-per-day
VEC
		for hv_d in $(hold_reckon detectors); do
			echo "--analyser-action told --analyser-hold $hv_d"
		done
		echo "--analyser-action paused $(for hv_d in $(hold_reckon detectors); do printf -- '--analyser-hold %s ' "$hv_d"; done)"
		echo "--analyser-action paused $(for hv_d in $(hold_reckon detectors); do printf -- '--analyser-hold %s ' "$hv_d"; done)--analyser-hold archive_encode"
		echo "--analyser-action paused $(for hv_d in $(hold_reckon detectors); do printf -- '--analyser-hold %s ' "$hv_d"; done)--analyser-hold server_components"
	} > "$hold_vectors"
	hold_reckon judge < "$hold_vectors" > "$tmp/hold-verdicts"
	want "$(wc -l < "$tmp/hold-verdicts" | tr -d ' ')" "$(wc -l < "$hold_vectors" | tr -d ' ')" "the reckoning gives one verdict for each option line"
	# What install_choices makes of a line, and the ExecStart guardd-linux's
	# unit would then carry.
	hold_unit() {
		(
			CONF=$tmp/none.conf
			install_choices --programs /x "$@" > /dev/null 2>&1
			daemon_unit_text "$(analyser_flags "$analyser_action" "$analyser_hold" "$analyser_per_day")" | grep '^ExecStart='
		) 2> /dev/null
	}
	# check_vector LINE VERDICT: install judges the line as guardd-linux does,
	# and writes a unit guardd-linux takes as it was meant; it is stricter in
	# two ways only: a number a day with the action off, which no unit would
	# carry, and a number with a leading zero or a plus.
	check_vector() {
		cv_line=$1
		cv_verdict=$2
		set -- $cv_line
		cv_n=$#
		cv_i=0
		while [ "$cv_i" -lt "$cv_n" ]; do
			cv_a=$1
			shift
			[ "$cv_a" != "<empty>" ] || cv_a=""
			set -- "$@" "$cv_a"
			cv_i=$((cv_i + 1))
		done
		cv_got=$(hold_choices "$@")
		cv_name="options '${cv_line:-none}'"
		case $cv_verdict in
		ok*)
			cv_action=${cv_verdict#ok }
			cv_action=${cv_action%%|*}
			cv_rest=${cv_verdict#*|}
			cv_list=${cv_rest%%|*}
			cv_per=${cv_rest##*|}
			cv_strict=no
			case $cv_line in *--analyser-per-day*) [ "$cv_action" != off ] || cv_strict=yes ;; esac
			case $cv_line in *"--analyser-per-day 0"* | *"--analyser-per-day +"*) cv_strict=yes ;; esac
			if [ "$cv_strict" = yes ]; then
				want "$cv_got" " rc=2" "$cv_name: guardd-linux takes them, this installer does not, since no unit would carry the number or the number is not written plainly"
			else
				want "$cv_got" "$cv_action [$(printf '%s' "$cv_list" | tr ',' ' ')] $cv_per rc=0" "$cv_name: guardd-linux takes them, and so does install, as guardd-linux reads them"
				want "$(hold_unit "$@" | hold_reckon unit)" "$cv_verdict" "$cv_name: the unit install writes for them is taken by guardd-linux as the same pause"
			fi
			;;
		*) want "$cv_got" " rc=2" "$cv_name: guardd-linux refuses them ($cv_verdict), and so does install, before anything changes" ;;
		esac
	}
	while IFS='#' read -r hv_line hv_verdict; do
		check_vector "$hv_line" "$hv_verdict"
	done << EOF
$(paste -d '#' "$hold_vectors" "$tmp/hold-verdicts")
EOF
	# The configuration the analyser asks for a pause by: the detectors held
	# in hold, every other in shadow, and nothing else of it changed.
	hold_config() {
		(
			an_sandbox
			analyse=on
			analyse_model=${3:-}
			analyse_server_user=${3:+ollama}
			analyse_server_sha256=${3:+$an_hex}
			analyser_hold=$2
			install_analyse > /dev/null
			sed "s|$as_dir|/sandbox|g" "$ANALYSE_CONF" > "$1"
		)
	}
	hold_config "$tmp/hold-plain.json" ""
	want "$(hold_reckon config "$tmp/hold-plain.json" "$tmp/hold-plain.json")" "held= shadow=12 stray=0 plain_all_shadow=yes rest_same=yes push=absent plain_push=absent" "no detector held: all twelve in shadow and no push, as before"
	hold_config "$tmp/hold-two.json" "staging masquerade"
	want "$(hold_reckon config "$tmp/hold-two.json" "$tmp/hold-plain.json")" "held=staging,masquerade shadow=10 stray=0 plain_all_shadow=yes rest_same=yes push=true plain_push=absent" "two detectors held: those two in hold, the other ten in shadow, push true, and every other field as it was"
	hold_config "$tmp/hold-order.json" "masquerade staging"
	want "$(cmp -s "$tmp/hold-two.json" "$tmp/hold-order.json" && echo same)" same "the detectors are written in their own order, whatever the order they were named in"
	hold_config "$tmp/hold-model.json" "archive_encode" qwen2.5-coder:latest
	hold_config "$tmp/hold-model-plain.json" "" qwen2.5-coder:latest
	want "$(hold_reckon config "$tmp/hold-model.json" "$tmp/hold-model-plain.json")" "held=archive_encode shadow=11 stray=0 plain_all_shadow=yes rest_same=yes push=true plain_push=absent" "with a model named: its backend, server and model are as they were, the detector held, push true"
	want "$(hold_reckon config "$tmp/hold-model-plain.json" "$tmp/hold-model-plain.json")" "held= shadow=12 stray=0 plain_all_shadow=yes rest_same=yes push=absent plain_push=absent" "with a model named and none held: no push either, a model alone does not send the daemon a request"
	for hv_d in $(hold_reckon detectors); do
		hold_config "$tmp/hold-$hv_d.json" "$hv_d"
		want "$(hold_reckon config "$tmp/hold-$hv_d.json" "$tmp/hold-plain.json")" "held=$hv_d shadow=11 stray=0 plain_all_shadow=yes rest_same=yes push=true plain_push=absent" "only $hv_d held: it alone in hold, and push true"
	done
	hold_config "$tmp/hold-all.json" "$(hold_reckon detectors)"
	want "$(hold_reckon config "$tmp/hold-all.json" "$tmp/hold-plain.json")" "held=$(hold_reckon detectors | tr ' ' ',') shadow=0 stray=0 plain_all_shadow=yes rest_same=yes push=true plain_push=absent" "all twelve held: every one in hold, and push true"
	hold_config "$tmp/hold-none-named.json" "nothing"
	want "$(hold_reckon config "$tmp/hold-none-named.json" "$tmp/hold-plain.json")" "held= shadow=12 stray=0 plain_all_shadow=yes rest_same=yes push=absent plain_push=absent" "a name that is no detector: none written hold, so no push, which follows what is written and not the list's length"
	want "$(grep -c '"push"' "$tmp/hold-two.json")" 1 "the configuration with detectors held says push once"
	want "$(grep -c '"push": true,$' "$tmp/hold-two.json")" 1 "and says it as a field of its own, true"
	want "$(grep -c '"push"' "$tmp/hold-plain.json")" 0 "with none held it says nothing of push"
	want "$(reckon "$tmp/hold-all.json" | grep -v '^note:')" "" "the configuration with all twelve held and push true parses under the analyser's rules: nothing refused"
	want "$(python3 -I -c 'import json, sys; c = json.load(open(sys.argv[1])); print(c["push"] is True)' "$tmp/hold-two.json")" "True" "push is the boolean true, not a string"
	want "$(reckon "$tmp/hold-two.json" | grep -v '^note:')" "" "the configuration with two detectors in hold parses under the analyser's rules: nothing refused"
	want "$(reckon "$tmp/hold-model.json" | grep -v '^note:')" "" "and so does one with a model and a detector in hold"
	an_run=$(
		an_sandbox
		analyse=on
		analyse_model=""
		unset analyser_hold
		printf 'analyser_hold=staging\n' > "$CONF"
		install_analyse > /dev/null
		sed "s|$as_dir|/sandbox|g" "$ANALYSE_CONF" > "$tmp/hold-kept.json"
	)
	want "$(hold_reckon config "$tmp/hold-kept.json" "$tmp/hold-plain.json")" "held=staging shadow=11 stray=0 plain_all_shadow=yes rest_same=yes push=true plain_push=absent" "a caller that sets no list: the one recorded is written again, not forgotten, and with it push true"
	an_run=$(
		an_sandbox
		analyse=on
		analyse_model=""
		analyser_hold=""
		printf 'analyser_hold=staging\n' > "$CONF"
		install_analyse > /dev/null
		sed "s|$as_dir|/sandbox|g" "$ANALYSE_CONF" > "$tmp/hold-dropped.json"
	)
	want "$(hold_reckon config "$tmp/hold-dropped.json" "$tmp/hold-plain.json")" "held= shadow=12 stray=0 plain_all_shadow=yes rest_same=yes push=absent plain_push=absent" "an install again that holds none, over one that held staging: no detector in hold, and no push left from before"
	# What an upgrade, ssh-agent or network change writes: the pause recorded
	# in setup.conf, read by reconcile_recorded, then the configuration
	# written from it.
	reconciled_config() {
		(
			an_sandbox
			printf 'bind_tools=no\ngit_helper=no\nssh_protection=no\nanalyse=on\nanalyser_action=%s\nanalyser_hold=%s\nanalyser_per_day=2\n' "$2" "$3" > "$CONF"
			unset analyse analyse_model analyse_server_user analyse_server_sha256 analyser_hold
			reconcile_recorded
			install_analyse > /dev/null
			sed "s|$as_dir|/sandbox|g" "$ANALYSE_CONF" > "$1"
		) 2>&1
	}
	want "$(reconciled_config "$tmp/hold-rec-paused.json" paused "staging masquerade")" "" "a recorded pause is read again with nothing said"
	want "$(hold_reckon config "$tmp/hold-rec-paused.json" "$tmp/hold-plain.json")" "held=staging,masquerade shadow=10 stray=0 plain_all_shadow=yes rest_same=yes push=true plain_push=absent" "an upgrade of a recorded pause: the two detectors in hold and push true, as an install writes them"
	reconciled_config "$tmp/hold-rec-told.json" told archive_encode
	want "$(hold_reckon config "$tmp/hold-rec-told.json" "$tmp/hold-plain.json")" "held=archive_encode shadow=11 stray=0 plain_all_shadow=yes rest_same=yes push=true plain_push=absent" "an upgrade of a recorded told: the detector in hold and push true"
	reconciled_config "$tmp/hold-rec-off.json" off ""
	want "$(hold_reckon config "$tmp/hold-rec-off.json" "$tmp/hold-plain.json")" "held= shadow=12 stray=0 plain_all_shadow=yes rest_same=yes push=absent plain_push=absent" "an upgrade of a pause recorded off: none in hold, and no push"
	an_run=$(
		an_sandbox
		analyse=off
		analyser_hold=staging
		install_analyse > /dev/null
		an_state
	)
	has "$an_run" "analyse.json:none" "the analyser off with a detector held: no configuration is written, and nothing fails"
else
	printf 'FAIL: %s\n' "python3 and guardd-linux's sources, crates/control/src/alert.rs and hold.rs and crates/linux-client/src/config.rs, are needed to judge the pause as guardd-linux does"
	fails=$((fails + 1))
fi

echo "== the analyser: what uninstall removes, and no account"
an_run=$(
	an_sandbox
	an_on "" "" ""
	install_analyse > /dev/null
	for an_n in .1 .2 .3 .4; do printf '{}\n' > "$FINDINGS_LOG$an_n"; done
	printf 'a decision\n' > "$DECISION_LOG"
	printf 'a decision\n' > "$DECISION_LOG.1"
	printf 'held\n' > "$DECISION_DIR/held"
	printf 'not Guard'"'"'s to remove\n' > "$as_dir/precious"
	ln -s "$as_dir/precious" "$FINDINGS_LOG.5"
	: > "$as_dir/calls"
	undo_analyse > "$as_dir/said"
	analyse_findings_gone >> "$as_dir/said"
	printf 'left=%s\n' "$(ls "$DECISION_DIR" | tr '\n' ' ')"
	printf 'dir=%s\n' "$([ -d "$ANALYSE_DIR" ] && echo there || echo gone)"
	printf 'state=%s\n' "$(an_state)"
	printf 'precious=%s\n' "$(cat "$as_dir/precious")"
	printf 'calls=%s\n' "$(tr '\n' ',' < "$as_dir/calls")"
	printf 'said=%s\n' "$(sed 's/^guard-setup: //' "$as_dir/said" | tr '\n' ',' | sed "s|$as_dir|DIR|g")"
)
has "$an_run" "left=decisions.jsonl decisions.jsonl.1 held " "uninstall's removal: the findings file and every rotated file are gone, the decision log, its rotated file and the record of held files are not"
has "$an_run" "state=guard-analyse:755 analyse.json:none guard-analyse.service:none findings.jsonl:none " "the unit and the configuration are gone too, and the program is left for the caller, as guardd-linux's is"
has "$an_run" "precious=not Guard's to remove" "a rotated file that is a link is removed as a link: what it names is left"
has "$an_run" "calls=systemctl disable --now guard-analyse.service,systemctl daemon-reload," "the service is stopped and disabled before its unit is removed"
want "$(printf '%s' "$an_run" | grep -c -E 'useradd|userdel|groupadd|groupdel')" 0 "no account is removed, since none is made for the analyser"
has "$an_run" "removed DIR/system/guard-analyse.service" "the unit is named as removed"
has "$an_run" "removed DIR/etc/analyse.json" "the configuration is named as removed"
has "$an_run" "dir=gone" "and the analyser's own folder, once it is empty"
has "$an_run" "removed DIR/lib/analyse/findings.jsonl," "the findings file is named as removed"
has "$an_run" "removed DIR/lib/analyse/findings.jsonl.1," "and so is each rotated file"
has "$an_run" "removed DIR/lib/analyse/findings.jsonl.5," "up to the fifth, past the two the analyser keeps"
has "$an_run" "removed DIR/lib/analyse," "and so is the folder"
an_run=$(
	an_sandbox
	ln -s "$DECISION_DIR" "$as_dir/linked"
	mkdir "$ANALYSE_DIR"
	printf '{}\n' > "$FINDINGS_LOG"
	DECISION_DIR=$as_dir/linked
	analyse_findings_gone > /dev/null
	ls "$ANALYSE_DIR"
)
want "$an_run" "findings.jsonl" "a decision log's folder that is a link: nothing in it removed"
an_run=$(
	an_sandbox
	printf 'x\n' > "$ANALYSE_UNIT_FILE"
	printf '{}\n' > "$ANALYSE_CONF"
	unsafe_file() { echo "$1 is not this installer's: its first line is not guard-setup.sh's mark"; }
	: > "$as_dir/calls"
	undo_analyse 2>&1 | sed "s|$as_dir|DIR|g"
	printf 'unit=%s calls=%s\n' "$([ -e "$ANALYSE_UNIT_FILE" ] && echo kept || echo gone)" "$(tr '\n' ',' < "$as_dir/calls")"
)
has "$an_run" "kept DIR/system/guard-analyse.service: " "a unit that is not this installer's: kept, and said"
has "$an_run" "unit=kept calls=" "and not stopped, disabled or removed"
un_body=$(sed -n '/^cmd_uninstall() {$/,/^}$/p' "$here/guard-setup.sh")
has "$un_body" 'cu_analyse=$(unsafe_file "$ANALYSE_UNIT_FILE" yes)' "uninstall reads whether the analyser's unit is this installer's before it removes it"
has "$un_body" "$(printf '\tundo_analyse')" "uninstall takes the analyser's service and configuration away"
has "$un_body" '[ -n "$cu_analyse" ] || analyse_findings_gone' "and its findings, unless the unit is kept"
has "$un_body" 'gone "$BIN/guard-analyse"' "and its program"
has "$un_body" 'runs_program "$BIN/guard-analyse"' "and says if it still runs"
has "$un_body" 'systemctl is-active --quiet "$ANALYSE_UNIT"' "and if its service is still active"
has "$un_body" '[ ! -e "$ANALYSE_CONF" ] || cu_left="$cu_left $ANALYSE_CONF"' "and names its configuration if it is left"
has "$un_body" '[ ! -e "$FINDINGS_LOG$cu_s" ] || cu_left="$cu_left $FINDINGS_LOG$cu_s"' "and its findings, each rotated file among them, if they are left"
has "$un_body" '"$BIN/guard-dns" "$BIN/guard-analyse" "$BUS_PROXY"' "and its program among what is left, where it is"
want "$(printf '%s\n' "$un_body" | grep -c -e 'userdel .*ANALYSE' -e 'ANALYSE.*userdel')" 0 "and removes no account for it"
want "$(sed -n '/^undo_analyse() {$/,/^}$/p;/^analyse_findings_gone() {$/,/^}$/p;/^install_analyse() {$/,/^}$/p' "$here/guard-setup.sh" | grep -c -E 'useradd|userdel|groupadd|groupdel')" 0 "nothing the analyser's install or removal runs makes or removes an account"
has "$setup_text" 'analyse_status "$(conf_value analyse)"' "status says whether it is on and where its findings are"
cmd_install_steps=$(sed -n '/^cmd_install() {$/,/^}$/p' "$here/guard-setup.sh" | grep -E '^[[:space:]]+(check_programs|check_analyse|check_places)$' | tr -d '\t' | tr '\n' ' ')
want "$cmd_install_steps" "check_programs check_analyse check_places " "install checks the analyser's server after the programs and before any change"
has "$(sed -n '/^check_programs() {$/,/^}$/p' "$here/guard-setup.sh")" 'for cp_f in guard-analyse guard-analyse.service; do' "install asks the programs folder for the analyser and its unit while it is on"
has "$(sed -n '/^check_programs_installed() {$/,/^}$/p' "$here/guard-setup.sh")" 'case ${analyse:-off} in on) cpi_need="$cpi_need guard-analyse" ;; esac' "ssh-agent enable and disable ask for the installed analyser while it is on"
has "$(sed -n '/^place_faults() {$/,/^}$/p' "$here/guard-setup.sh")" '"$ANALYSE_UNIT_FILE"' "install checks the analyser's unit is none of another's before anything changes"
has "$(sed -n '/^place_faults() {$/,/^}$/p' "$here/guard-setup.sh")" '"$ANALYSE_CONF" "$FINDINGS_LOG"' "and its configuration and findings file are root's"

echo "== the package and its build hold the analyser, and the package check expects what the unit holds"
be_text=$(cat "$here/build-env.sh")
bd_text=$(cat "$here/build-deb.sh")
dc_file=$here/../../scripts/linux/deb-check.sh
dc_text=$(cat "$dc_file")
has "$be_text" '-p linux-client -p guard -p git-credential-guard -p analyse --target-dir' "the release build builds the analyser's package with the rest"
has "$be_text" '"name":"guard-analyse"' "and takes guard-analyse from the path cargo's own output names"
has "$be_text" '"guard-analyse:$built_analyse"' "and refuses a build whose output does not name it, as it refuses one that does not name the rest"
has "$bd_text" '"$built_dns" "$built_analyse" "$built_helper"; do' "the package strips it as it strips the rest"
has "$bd_text" 'install -m 0644 packaging/linux/guard-analyse.service "$stage$LIB/guard-analyse.service"' "and holds its unit, mode 644, beside the programs"
has "$bd_text" '"$stage$LIB/guard-dns" "$stage$LIB/guard-analyse" "$stage$LIB/git-credential-guard"' "and reads the libraries it loads, to name the packages it depends on"
has "$bd_text" 'echo "program guard-analyse $built_analyse' "the build's record names its digest as built"
has "$bd_text" 'guard-dns guard-analyse git-credential-guard; do' "and as packaged"
has "$dc_text" './usr/lib/guard/guard-analyse
./usr/lib/guard/guard-analyse.service' "the package check expects the program and its unit among the package's paths"
has "$dc_text" './usr/lib/guard/*.service) echo -rw-r--r-- ;;' "and the unit mode 644, not 755"
has "$dc_text" '"$1"/guard-dns "$1"/guard-analyse "$1"/git-credential-guard; do' "and the program stripped, as the rest are"
dc_lines=$(sed -n "/^ANALYSE_SANDBOX='/,/'\$/p" "$dc_file" | sed "s/^ANALYSE_SANDBOX='//; s/'\$//")
for dc_line in IPAddressDeny=any IPAddressAllow=127.0.0.0/8 NoNewPrivileges=yes ProtectSystem=strict ReadWritePaths=/var/lib/guard-linux/analyse CPUQuota=50% MemoryMax=256M Nice=19 Restart=on-failure; do
	has_line "$dc_lines" "$dc_line" "the package check looks for $dc_line in the unit"
done
dc_missing=$(printf '%s\n' "$dc_lines" | while IFS= read -r dc_line; do printf '%s\n' "$an_unit" | grep -q -x -F -- "$dc_line" || echo "$dc_line"; done)
want "$dc_missing" "" "and each line it looks for is a whole line of the unit as it is, so the check cannot fail on a line the unit never held"

echo "== the self-hosted runner's installer is read as a script by each shell"
# The shell macOS ships as sh reads an apostrophe in a word of a parameter
# expansion inside double quotes as the start of a quotation, which the
# shells Ubuntu ships do not, so this is checked by whichever sh this runs
# under and by dash where there is one.
sh_install="$here/selfhosted/install.sh"
if sh -n "$sh_install" 2> /dev/null; then printf 'pass: %s\n' "sh reads the self-hosted installer"; else printf 'FAIL: %s\n' "sh reads the self-hosted installer"; fails=$((fails + 1)); fi
if command -v dash > /dev/null; then
	if dash -n "$sh_install" 2> /dev/null; then printf 'pass: %s\n' "dash reads the self-hosted installer"; else printf 'FAIL: %s\n' "dash reads the self-hosted installer"; fails=$((fails + 1)); fi
fi
has "$(cat "$sh_install")" 'removed_hooks=" and Guard'"'"'s hooks in $runner_dir/.env"' "its uninstall says the hooks it took out without an apostrophe inside a parameter expansion"

echo "== the library switch"
out=$(GUARD_SETUP_LIB=1 sh "$here/guard-setup.sh" status 2>&1)
rc=$?
if [ $rc = 1 ] && printf '%s\n' "$out" | grep -q "nothing was done"; then
	printf 'pass: %s\n' "GUARD_SETUP_LIB set for the script run as a program, not read as a library: refused, exit 1, nothing done"
else
	printf 'FAIL: %s: exit %s: %s\n' "GUARD_SETUP_LIB set for the script run as a program" "$rc" "$out"
	fails=$((fails + 1))
fi
out=$(GUARD_SETUP_LIB=yes sh -c '. "$1"; echo "read as a library"' sh "$here/guard-setup.sh" 2>&1)
rc=$?
if [ $rc = 1 ] && ! printf '%s\n' "$out" | grep -q "read as a library"; then
	printf 'pass: %s\n' "GUARD_SETUP_LIB set to anything but 1: refused even when read as a library"
else
	printf 'FAIL: %s: exit %s: %s\n' "GUARD_SETUP_LIB set to anything but 1" "$rc" "$out"
	fails=$((fails + 1))
fi

echo "== the rules' settings an install again keeps as recorded"
# Each of the nine settings after install_choices, in the order of RULE_SETTINGS,
# and what setup.conf is then written with: behaviour, not the text of a line.
rules_after() { # CONF-FILE ARGS...
	(
		CONF=$1
		shift
		install_choices --programs /x "$@"
		echo "$traces $disguise $input $history $session_tools $device_capture $device_raw $system_secrets $path_lookalike"
	)
}
rules_written() { # CONF-FILE ARGS...: what the record is then written with
	rw_conf=$1
	shift
	(
		CONF=$rw_conf
		install_choices --programs /x "$@"
		work=$tmp/work-conf
		CONF=$tmp/written-rules.conf
		rm -f "$CONF"
		put() { cp "$1" "$2"; put_changed=yes; }
		write_conf no unnamed no > /dev/null 2>&1
		for rw_k in traces disguise input history session_tools device_capture device_raw system_secrets path_lookalike; do printf '%s=%s ' "$rw_k" "$(conf_value "$rw_k")"; done
	)
}
want "$RULE_SETTINGS" "traces:refused:off,told,refused disguise:told:off,told input:told:off,told,refused history:told:off,told session_tools:told:off,told device_capture:told:off,told,refused device_raw:refused:off,told,refused system_secrets:refused:off,told,refused path_lookalike:refused:off,told,refused" "the nine settings, each with its default and its words, in one table"
printf 'traces=off\ndisguise=off\ninput=refused\nhistory=off\nsession_tools=off\ndevice_capture=refused\ndevice_raw=off\nsystem_secrets=told\npath_lookalike=told\n' > "$tmp/rules-kept.conf"
want "$(rules_after "$tmp/rules-kept.conf")" "off off refused off off refused off told told" "install again with none given: each rule's recorded setting kept"
want "$(rules_after "$tmp/rules-kept.conf" --history told --traces refused --device-raw refused)" "refused off refused told off refused refused told told" "a setting given replaces its recorded one, and the rest are kept"
want "$(rules_written "$tmp/rules-kept.conf")" "traces=off disguise=off input=refused history=off session_tools=off device_capture=refused device_raw=off system_secrets=told path_lookalike=told " "and the record is written with them, so that the next install and the status read what the unit was given"
want "$(rules_written "$tmp/rules-kept.conf" --system-secrets off)" "traces=off disguise=off input=refused history=off session_tools=off device_capture=refused device_raw=off system_secrets=off path_lookalike=told " "a setting given is recorded and the rest kept"
want "$(rules_after "$tmp/none.conf")" "refused told told told told told refused refused refused" "no record: each its default"
want "$(rules_after "$tmp/before.conf")" "refused told told told told told refused refused refused" "an install from before the settings: each its default"
want "$(rules_after "$tmp/rules-kept.conf" --traces told --disguise told --input told --history told --session-tools told --device-capture told --device-raw told --system-secrets refused --path-lookalike refused)" "told told told told told told told refused refused" "each given: taken as given"
printf 'history=refused\n' > "$tmp/rules-bogus.conf"
has "$( (CONF=$tmp/rules-bogus.conf; install_choices --programs /x) 2>&1 | head -n 1)" "records refused for --history, which takes off told" "a recorded word the setting does not take is refused, saying which"
printf 'device_raw=maybe\n' > "$tmp/rules-bogus2.conf"
has "$( (CONF=$tmp/rules-bogus2.conf; install_choices --programs /x) 2>&1 | head -n 1)" "records maybe for --device-raw, which takes off told refused" "and another"
for kp_o in bind-tools ssh-agent ssh-protection git-helper; do
	has "$( (CONF=$tmp/none.conf; install_choices --programs /x "--$kp_o" "--no-$kp_o") 2>&1 | head -n 1)" "--$kp_o and --no-$kp_o ask for opposite things" "--$kp_o with --no-$kp_o: refused"
	has "$( (CONF=$tmp/none.conf; install_choices --programs /x "--no-$kp_o" "--$kp_o") 2>&1 | head -n 1)" "--$kp_o and --no-$kp_o ask for opposite things" "and in the other order"
done
printf 'bind_tools=no\ntripwire=off\n' > "$tmp/trip-off.conf"
has "$( (CONF=$tmp/trip-off.conf; install_choices --programs /x --tripwire-threshold 9) 2>&1 | head -n 1)" "with --tripwire off nothing is counted" "a threshold given over a tripwire recorded off: refused, saying why"
want "$(CONF=$tmp/trip-off.conf; install_choices --programs /x --tripwire told --tripwire-threshold 9; echo "$tripwire $tripwire_threshold")" "told 9" "and taken with the tripwire"
printf 'bind_tools=no\ntripwire=paused\ntripwire_threshold=many\n' > "$tmp/trip-bad.conf"
has "$( (CONF=$tmp/trip-bad.conf; install_choices --programs /x) 2>&1 | head -n 1)" "records many for the tripwire's threshold" "a recorded threshold that is no number: refused before anything changes"
echo "== the BPF programs asked for, one table: --attach, --signals, --guard-files, --guard-signals, --exec-by-fd, --hidden-attributes, --trace-programs"
want "$BPF_ASKED" "attach signals guard-files guard-signals exec-by-fd hidden-attributes trace-programs" "the seven, in one table, each guardd-linux's own option"
printf 'ExecStart=/usr/local/sbin/guardd-linux --enforce --default-roots\n' > "$tmp/bpfunit"
bpf_unit=$(cat "$tmp/bpfunit")
for n in $BPF_ASKED; do
	k=$(bpf_var "$n")
	want "$(CONF=$tmp/none.conf; install_choices --programs /x; bpf_value "$n")" off "$n: off, as by default, where none is given or recorded"
	for w in off told refused; do
		if [ "$n" = hidden-attributes ] && [ "$w" = refused ]; then
			has "$(refused_for --"$n" refused)" "--$n is off or told, not refused" "$n: refused is no word, with why"
		else
			want "$(CONF=$tmp/none.conf; install_choices --programs /x --"$n" "$w"; bpf_value "$n")" "$w" "$n $w: taken"
		fi
	done
	has "$(refused_for --"$n" on)" "--$n is $(bpf_words_said "$n"), not on" "$n: another word, with the words it takes"
	has "$(refused_for --"$n")" "--$n needs $(bpf_words_said "$n")" "$n: no word"
	printf '%s=told\n' "$k" > "$tmp/bpfkept.conf"
	want "$(CONF=$tmp/bpfkept.conf; install_choices --programs /x; bpf_value "$n")" told "$n: a recorded setting kept by an install that gives none"
	want "$(CONF=$tmp/bpfkept.conf; install_choices --programs /x --"$n" off; bpf_value "$n")" off "$n: cleared by giving off"
	want "$(CONF=$tmp/bpfkept.conf; bpf_init; bpf_settle; bpf_value "$n")" told "$n: an upgrade keeps it as recorded"
	want "$(CONF=$tmp/bpfkept.conf; bpf_init; bpf_settle; bpf_flags | tr ' ' '\n' | grep -c -x -- "--$n")" 1 "$n: the unit is given its flag"
	want "$(CONF=$tmp/none.conf; bpf_init; bpf_settle; bpf_flags | tr ' ' '\n' | grep -c -x -- "--$n")" 0 "$n: the unit is given none while it is off"
	printf '%s=bogus\n' "$k" > "$tmp/bpfbad.conf"
	has "$( (CONF=$tmp/bpfbad.conf; bpf_init; bpf_settle) 2>&1)" "records bogus for --$n" "$n: a word no option takes, recorded: said and stopped"
	has "$(CONF=$tmp/bpfkept.conf; bpf_status "$bpf_unit --$n told")" "BPF program --$n: told: " "$n: status says it as the unit gives it"
	want "$(CONF=$tmp/bpfkept.conf; bpf_status "$bpf_unit --$n told" | grep -c 'cut short')" 0 "$n: the record agreeing: nothing more said"
	has "$(CONF=$tmp/bpfkept.conf; bpf_status "$bpf_unit")" "BPF program --$n: setup.conf records told, but guardd-linux's unit gives off, so an install or upgrade was cut short" "$n: the record says told, the unit off: an install cut short, said"
	has "$(CONF=$tmp/none.conf; bpf_status "$bpf_unit")" "BPF program --$n: off: " "$n: off by default, said"
done
# What each says.
has "$(bpf_text hidden-attributes told)" "set of a user. file attribute of 256 bytes or more (R-046) is let through and told, not refused" "the attribute's words"
has "$(bpf_text exec-by-fd refused)" "run of a program from an open file (R-046) is refused" "the run's words, refused"
has "$(bpf_text attach off)" "is not judged by Guard's BPF program; off, as by default, until the program has run in a test machine" "off says why"
# The record: each line written, kept by a caller that sets none, off where none was ever recorded.
bpf_conf() {
	(
		CONF=$tmp/bpf.conf
		work=$tmp/bpfwork
		mkdir -p "$work"
		put() { cp "$1" "$2"; }
		for kv in "$@"; do
			eval "${kv%%=*}=\${kv#*=}"
		done
		write_conf no unnamed yes
		grep -E '^bpf_' "$CONF" | tr '\n' ';'
	)
}
rm -f "$tmp/bpf.conf"
want "$(bpf_conf)" "bpf_attach=off;bpf_signals=off;bpf_guard_files=off;bpf_guard_signals=off;bpf_exec_by_fd=off;bpf_hidden_attributes=off;bpf_trace_programs=off;" "no record at all: every line, off"
want "$(bpf_conf bpf_exec_by_fd=told bpf_guard_files=refused)" "bpf_attach=off;bpf_signals=off;bpf_guard_files=refused;bpf_guard_signals=off;bpf_exec_by_fd=told;bpf_hidden_attributes=off;bpf_trace_programs=off;" "an install given two: recorded"
want "$(bpf_conf)" "bpf_attach=off;bpf_signals=off;bpf_guard_files=refused;bpf_guard_signals=off;bpf_exec_by_fd=told;bpf_hidden_attributes=off;bpf_trace_programs=off;" "a caller that sets none, as ssh-agent enable: the recorded choices kept, not reset"
# The call sites, held by the script's source.
want "$(grep -c 'ia_cores="$ia_cores$(bpf_flags)"' "$here/guard-setup.sh")" 1 "the unit is given the flags, once"
want "$(grep -c '^	bpf_say$' "$here/guard-setup.sh")" 1 "install says each program that is on, once"
want "$(grep -c 'bpf_status "$(cat "$UNIT_FILE"' "$here/guard-setup.sh")" 1 "status says them, once"
want "$(grep -c '^	bpf_settle$' "$here/guard-setup.sh")" 2 "install and upgrade settle them"
for n in $BPF_ASKED; do
	want "$(grep -- 'upgrade keeps the recorded choices' "$here/guard-setup.sh" | grep -c -- "| --$n |")" 1 "upgrade refuses --$n as a choice it keeps"
done
want "$(grep -c -- '| --attach | --signals | --guard-files | --guard-signals | --exec-by-fd | --hidden-attributes | --trace-programs |' "$here/guard-setup.sh")" 1 "upgrade names each as a choice it keeps"
for n in $BPF_ASKED; do
	want "$(sed -n '1,80p' "$here/guard-setup.sh" | grep -c -- "\[--$n ")" 1 "the usage comment names --$n"
done

echo "== the agents' hooks"
hk_sandbox() {
	an_sandbox
	CLAUDE_HOOKS_DIR=$as_dir/claude-code/managed-settings.d
	CLAUDE_HOOK=$CLAUDE_HOOKS_DIR/50-guard.json
	CODEX_DIR=$as_dir/codex
	CODEX_HOOK=$CODEX_DIR/requirements.toml
	HOOK_FOLDERS=$as_dir/hook-folders
}
want "$(claude_hook_text | python3 -I -c 'import json, sys; h = json.load(sys.stdin)["hooks"]; print(sorted(h), {e[0]["hooks"][0]["command"] for e in h.values()})')" \
	"['PostToolUse', 'PostToolUseFailure', 'PreToolUse'] {'$BIN/guard hook claude'}" "Claude Code's settings are JSON, guard run before and after each call"
want "$(codex_hook_text | head -n 1)" "$CODEX_MARK" "Codex's requirements begin with Guard's mark"
want "$(codex_hook_text | grep -c "^command = \"$BIN/guard hook codex\"$")" 2 "and run guard before and after each call"
hk_run=$(
	hk_sandbox
	put_hooks > /dev/null
	put_hooks
	undo_hooks
	ls -A "$as_dir" | tr '\n' ' '
)
want "$(printf '%s\n' "$hk_run" | tail -n 1 | grep -c hook-folders)" 0 "their record goes too"
want "$(printf '%s\n' "$hk_run" | grep -c "unchanged ")" 2 "a second install changes neither hook"
has "$hk_run" "removed " "uninstall removes them"
want "$(printf '%s\n' "$hk_run" | tail -n 1 | grep -c -e claude-code -e codex)" 0 "and the folders the install made"
hk_run=$(
	hk_sandbox
	mkdir -p "$CLAUDE_HOOKS_DIR" "$CODEX_DIR"
	printf '{}\n' > "$CLAUDE_HOOKS_DIR/10-theirs.json"
	printf 'allowed = 1\n' > "$CODEX_HOOK"
	put_hooks
	undo_hooks > /dev/null
	printf 'theirs=%s codex=%s guards=%s\n' "$(cat "$CLAUDE_HOOKS_DIR/10-theirs.json")" "$(cat "$CODEX_HOOK")" "$(ls "$CLAUDE_HOOKS_DIR")"
)
has "$hk_run" "Codex is not told why Guard refuses something: " "requirements that are not Guard's are left, and it says so"
has "$hk_run" "theirs={} codex=allowed = 1 guards=10-theirs.json" "an organisation's own settings of either are kept through install and uninstall"
hk_run=$(
	hk_sandbox
	mkdir -p "$CODEX_DIR"
	put_hooks > /dev/null
	printf 'allowed = 1\n' >> "$CODEX_HOOK"
	put_hooks
	undo_hooks
	printf 'codex=%s claude=%s\n' "$(tail -n 1 "$CODEX_HOOK")" "$(ls -d "$(dirname "$CLAUDE_HOOKS_DIR")" 2> /dev/null)"
	rm -f "$CODEX_HOOK"
	put_hooks > /dev/null
	undo_hooks > /dev/null
	[ ! -d "$CODEX_DIR" ] || echo "its folder kept"
)
has "$hk_run" "with Guard's hook for Codex in it: " "a file changed since that still holds Guard's hook is said to"
has "$hk_run" "not as this installer writes it" "requirements added to Guard's own are not replaced by an install"
has "$hk_run" "by hand" "and uninstall says what is left of Guard's in them"
has "$hk_run" "codex=allowed = 1 claude=" "and keeps them"
has "$hk_run" "its folder kept" "a folder that was there before the install is kept"
hk_run=$(
	hk_sandbox
	: > "$(dirname "$CLAUDE_HOOKS_DIR")"
	: > "$CODEX_DIR"
	put_hooks
	echo "went on"
)
has "$hk_run" "went on" "a folder that cannot be made stops nothing"
hk_run=$(
	hk_sandbox
	unsafe_folder() { echo "$1 may be written by others"; }
	put_hooks
	[ -e "$CLAUDE_HOOK" ] || [ -e "$CODEX_HOOK" ] || echo "none written"
)
has "$hk_run" "none written" "a folder others can write gets neither hook, and the install goes on"

echo "== what this machine has for Guard"
# A machine with everything Guard needs, in a folder of this run's own, for
# a case to take from: its files, and a program of each name the install uses,
# with systemd-detect-virt saying MK_IN and uname MK_ARCH and MK_KERNEL.
MK_TOOLS="dpkg-query md5sum sha256sum systemctl journalctl apt-config getent runuser groupadd groupdel findmnt"
mk_sandbox() {
	mk_dir=$(mktemp -d "$tmp/mk.XXXXXX")
	MK_ARCH=x86_64
	MK_KERNEL=6.8.0-51-generic
	MK_IN=none
	OS_RELEASE=$mk_dir/os-release
	FIRST_PROCESS=$mk_dir/first
	MOUNTS=$mk_dir/mounts
	KERNEL_BOOT=$mk_dir/boot
	KERNEL_MODULES=$mk_dir/modules
	KERNEL_TYPES=$mk_dir/types
	KERNEL_LSMS=$mk_dir/lsm
	mkdir "$mk_dir/bin" "$KERNEL_BOOT" "$KERNEL_MODULES"
	printf 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n' > "$OS_RELEASE"
	echo systemd > "$FIRST_PROCESS"
	printf 'proc /proc proc rw 0 0\nbpf %s bpf rw,nosuid 0 0\n' "$BPF_FS" > "$MOUNTS"
	printf 'CONFIG_FANOTIFY=y\nCONFIG_FANOTIFY_ACCESS_PERMISSIONS=y\nCONFIG_PROC_EVENTS=y\n' > "$KERNEL_BOOT/config-$MK_KERNEL"
	: > "$KERNEL_TYPES"
	echo lockdown,capability,landlock,yama,apparmor,bpf > "$KERNEL_LSMS"
	# The setup script's two copies that are root's alone, neither there yet.
	BIN=$mk_dir/installed
	PACKAGE_SETUP=$mk_dir/unpacked-setup
	SSH_AGENT_BIN=$mk_dir/bin/ssh-agent
	CONF=$mk_dir/setup.conf
	from_ssh_why() { :; }
	for mk_t in $MK_TOOLS useradd userdel ssh-agent; do printf '#!/bin/sh\n' > "$mk_dir/bin/$mk_t"; done
	printf '#!/bin/sh\ncat "%s/in"\n' "$mk_dir" > "$mk_dir/bin/systemd-detect-virt"
	chmod 755 "$mk_dir"/bin/*
	PATH=$mk_dir/bin:/usr/bin:/bin
	uname() { case ${1:-} in -m) echo "$MK_ARCH" ;; -r) echo "$MK_KERNEL" ;; *) echo Linux ;; esac; }
	id() { echo "dev adm sudo"; }
	# This host's own /opt and /etc say nothing of that machine.
	place_faults() { :; }
	places_unseen() { :; }
	# Those this host has are hidden, so that taking one away is seen.
	command() {
		if [ "$1" = -v ]; then [ -x "$mk_dir/bin/$2" ]; else "$@"; fi
	}
}
# mk COMMAND [RUN]: RUN, machine_look unless given, on that machine after
# COMMAND has changed it, then its exit status.
mk() {
	(
		mk_sandbox
		eval "$1"
		echo "$MK_IN" > "$mk_dir/in"
		(${2:-machine_look}) 2>&1
		echo "exit=$?"
	)
}
mk_not_ok() { mk "$1" | grep -v -e '^ok:' -e '^exit=0$'; }
want "$(mk_not_ok :)" "" "a machine with everything Guard needs: nothing missing is said"
want "$(mk : | grep -c '^ok:')" 8 "and each part of it is said"
mk_run=$(mk : cmd_check)
has "$mk_run" "nothing it needs is missing" "check says so in a line"
has "$mk_run" "  yes   nothing of another's where Guard is kept" "and that no other install is in the way"
has "$mk_run" "  yes   what Guard's SSH agent needs" "and that Guard's SSH agent can be made"
has "$mk_run" "exit=0" "and exits 0"
has "$mk_run" "This changes nothing." "and says it changes nothing"
want "$(mk : preflight_install)" "exit=0" "an install goes on there, saying nothing"
mk_run=$(mk 'printf "ID=debian\nVERSION_ID=\"12\"\n" > "$OS_RELEASE"' cmd_check)
has "$mk_run" "  NO    this is debian 12; Ubuntu 24.04 is the only distribution Guard claims" "Debian: said, with what Guard is for"
has "$mk_run" "Ubuntu 24.04 in a virtual machine" "and what to do instead"
has "$mk_run" "Guard cannot be installed here" "check says an install would stop"
has "$mk_run" "exit=1" "and exits 1"
mk_run=$(mk 'printf "ID=fedora\nVERSION_ID=43\n" > "$OS_RELEASE"; echo init > "$FIRST_PROCESS"; rm "$mk_dir/bin/findmnt" "$mk_dir/bin/getent"' preflight_install)
want "$(printf '%s\n' "$mk_run" | sed -e 's/^guard-setup: //' -e 's/[;,].*//' | tr '\n' ';')" "this is fedora 43;the first process is not systemd;getent is not here;findmnt is not here;nothing was changed;exit=1;" "an install refused says all it lacks at once, and that nothing was changed"
want "$(mk 'rm "$OS_RELEASE"' preflight_install | tail -n 1)" "exit=1" "a system that says nothing of itself is refused"
want "$(mk 'sed -i.was s/24.04/24.10/ "$OS_RELEASE"' preflight_install | tail -n 1)" "exit=1" "so is another Ubuntu"
for mk_t in $MK_TOOLS; do
	want "$(mk "rm \"\$mk_dir/bin/$mk_t\"" preflight_install | tail -n 1)" "exit=1" "so is a machine without $mk_t"
done
# A program that cannot be run is as good as not there.
for mk_t in useradd userdel ssh-agent; do
	mk_change="chmod 644 \"\$mk_dir/bin/$mk_t\""
	mk_run=$(mk "$mk_change" cmd_check | sed "s#$tmp/mk[^/]*/bin/##")
	want "$(printf '%s\n' "$mk_run" | grep '^  NO')" "  NO    $mk_t is not here, which Guard's SSH agent needs; install the package that holds it, or install Guard with --no-ssh-agent" "without $mk_t: check says so, and how to do without it"
	want "$(printf '%s\n' "$mk_run" | grep -c -e "yes   what Guard's SSH agent" -e "nothing it needs is missing" -e "Guard cannot be installed here")" 0 "and says neither that all is here nor that no install can be made"
	has "$mk_run" "An install stops here, having changed nothing, unless it is given --no-ssh-agent." "but that a plain one stops"
	has "$mk_run" "exit=1" "and exits 1"
	want "$(mk "$mk_change" preflight_install)" "exit=0" "an install, which may be given --no-ssh-agent, goes on to read its options"
done
has "$(mk 'chmod 644 "$mk_dir/bin/useradd" "$mk_dir/bin/findmnt"' cmd_check)" "Guard cannot be installed here" "with something else missing too, --no-ssh-agent is not said to be enough"
mk_run=$(mk 'chmod 644 "$mk_dir/bin/useradd"; echo ssh_agent=no > "$CONF"' cmd_check)
has "$mk_run" "  yes   Guard's SSH agent is off in the install here, so nothing is needed for it" "an install that recorded --no-ssh-agent: what the agent needs is not missed"
has "$mk_run" "nothing it needs is missing" "and check says nothing is"
has "$mk_run" "exit=0" "and exits 0"
# Signed in over SSH, as logind says of the account sudo would name.
mk_far='from_ssh_why() { [ "${SUDO_UID:-}" != 1000 ] || echo "a remote login of uid 1000"; }; id() { if [ "$*" = -u ]; then echo 1000; else echo "dev adm sudo"; fi; }'
mk_run=$(mk "$mk_far; echo remote=refused > \"\$CONF\"" cmd_check)
has "$mk_run" "  NO    this runs from an SSH login (a remote login of uid 1000), and an upgrade keeps --remote-sessions refused" "over SSH, where remote logins are refused: check says an install would stop"
has "$mk_run" "give --remote-over-ssh" "and how to go on"
want "$(printf '%s\n' "$mk_run" | grep -c -e "nothing it needs is missing" -e "nothing was changed")" 0 "and not that nothing is missing"
has "$mk_run" "exit=1" "and exits 1"
for mk_c in "$mk_far; echo remote=off > \"\$CONF\"" "$mk_far" 'echo remote=refused > "$CONF"'; do
	has "$(mk "$mk_c" cmd_check)" "nothing it needs is missing" "remote logins off, none recorded, or none open: nothing of it"
done
for mk_s in CONFIG_FANOTIFY_ACCESS_PERMISSIONS CONFIG_PROC_EVENTS; do
	mk_change="sed -i.was 's/^$mk_s=y/# $mk_s is not set/' \"\$KERNEL_BOOT/config-\$MK_KERNEL\""
	has "$(mk_not_ok "$mk_change")" "dead:this kernel was built without $mk_s" "a kernel without $mk_s: said"
	mk_run=$(mk "$mk_change" cmd_check)
	has "$mk_run" "Guard is not expected to run here" "check says Guard would not run"
	has "$mk_run" "exit=1" "and exits 1"
	want "$(mk "$mk_change" preflight_install)" "exit=0" "an install is not refused for it"
	mk_run=$(mk "$mk_change" "eval preflight_install && say_lacks")
	has "$mk_run" "NOTE: this kernel was built without $mk_s" "but says it before it changes anything"
	has "$mk_run" "guardd-linux is not expected to start on this machine" "and what comes of it"
done
want "$(mk_not_ok 'mv "$KERNEL_BOOT/config-$MK_KERNEL" "$mk_dir/x"' | grep -c '^ask:whether this kernel was built with')" 2 "a kernel whose settings are not here: not known, never said to be there"
want "$(mk_not_ok 'mkdir "$KERNEL_MODULES/$MK_KERNEL"; mv "$KERNEL_BOOT/config-$MK_KERNEL" "$KERNEL_MODULES/$MK_KERNEL/config"')" "" "settings kept beside the kernel's modules are read there"
has "$(mk_not_ok 'rm "$KERNEL_TYPES"')" "less:Guard's own programs cannot run in this kernel: $tmp" "a kernel with no BTF: its programs cannot run"
has "$(mk_not_ok ': > "$MOUNTS"')" "no BPF file system is mounted at /sys/fs/bpf" "no BPF file system: said"
has "$(mk_not_ok 'sed -i.was "s/ bpf rw/ tmpfs rw/" "$MOUNTS"')" "no BPF file system is mounted at /sys/fs/bpf" "another file system there: said too"
mk_run=$(mk 'mv "$KERNEL_BOOT/config-$MK_KERNEL" "$KERNEL_BOOT/config-6.5.0"; MK_KERNEL=6.5.0' cmd_check)
has "$mk_run" "  less  Guard's own programs cannot run in this kernel: the kernel is 6.5.0, older than 6.8. Your credential files" "an older kernel: said, with what is still kept"
has "$mk_run" "start something outside its session" "and what is not"
has "$mk_run" "Guard can be installed here. Each line above" "check says it can be installed all the same"
has "$mk_run" "exit=0" "and exits 0"
has "$(mk_not_ok 'echo lockdown,yama,bpfilter > "$KERNEL_LSMS"')" "less:BPF is not among this kernel's security modules" "no BPF security module: said"
has "$(mk_not_ok 'rm "$KERNEL_LSMS"')" "ask:whether BPF is among" "one that cannot be read: not known"
has "$(mk_not_ok MK_ARCH=riscv64)" "dead:this is riscv64" "another processor: said"
want "$(mk_not_ok MK_ARCH=aarch64)" "" "aarch64: nothing said"
has "$(mk_not_ok MK_IN=docker)" "dead:this is a container (docker)" "a container: said"
has "$(mk_not_ok MK_IN=wsl)" "ask:this is WSL" "WSL: never tried, and said so"
mk_run=$(mk 'id() { echo "dev docker sudo"; }; SUDO_USER=dev' cmd_check)
has "$mk_run" "  less  dev is in docker, which makes an account as good as root" "check names a group as good as root"
has "$mk_run" "to leave it: sudo gpasswd --delete dev docker" "and how to leave it"
mk_run=$(mk 'id() { echo "dev docker disk sudo"; }; SUDO_USER=dev' cmd_check)
has "$mk_run" "to leave them: sudo gpasswd --delete dev docker, sudo gpasswd --delete dev disk" "and how to leave every one of several"
mk_run=$(mk 'place_faults() { echo "/x is another program"; echo "/y is a symbolic link"; echo "/x is another program"; }' cmd_check)
want "$(printf '%s\n' "$mk_run" | grep '^  NO' | tr '\n' ';')" "  NO    /x is another program;  NO    /y is a symbolic link;" "check says each thing in the way, once"
has "$mk_run" "Guard cannot be installed here" "and that an install would stop at it"
has "$mk_run" "exit=1" "and exits 1"
mk_run=$(mk 'places_unseen() { echo /etc/sudoers.d; }' cmd_check)
has "$mk_run" "  ?     what is in /etc/sudoers.d, which only root may read" "a place this account may not look in: said"
want "$(printf '%s\n' "$mk_run" | grep -c "nothing of another's")" 0 "and nothing is claimed of what it could not see"
# mk_ask COMMAND: check's line of what only root may read, after COMMAND.
mk_ask() { mk "places_unseen() { echo /etc/sudoers.d; }; $1" cmd_check | sed -n "s#$tmp/mk[^/]*##; s/^  ?     //p"; }
mk_only="what is in /etc/sudoers.d, which only root may read;"
want "$(mk_ask :)" "$mk_only an install looks there before it changes anything" "with no copy of the script that is root's alone, no sudo is offered, which the script would refuse"
want "$(mk_ask ': > "$PACKAGE_SETUP"')" "$mk_only sudo sh /unpacked-setup check looks there too" "with the package unpacked, its copy is the one to run through sudo"
want "$(mk_ask ': > "$PACKAGE_SETUP"; mkdir "$BIN"; : > "$BIN/guard-setup"')" "$mk_only sudo sh /installed/guard-setup check looks there too" "and with Guard installed, the installed one"
has "$(mk 'place_faults() { return 3; }' cmd_check)" "  NO    the places Guard is kept in could not be looked over" "a look that fails is not taken for a clean one"
for mk_id in arch debian; do
	mk_run=$(mk "printf 'ID=$mk_id\\n' > \"\$OS_RELEASE\"" preflight_install)
	has "$mk_run" "this is $mk_id; Ubuntu 24.04 is the only" "$mk_id, which gives no VERSION_ID, is named"
	want "$(printf '%s\n' "$mk_run" | grep -c -e "unbound" -e "parameter not set")" 0 "with no error of the shell's"
done
has "$(mk 'echo NAME=x > "$OS_RELEASE"' preflight_install)" "this is an unnamed system" "and so is a system that gives no ID"
mk_run=$(mk 'getconf() { echo 32; }' cmd_check)
has "$mk_run" "  NO    this is a 32-bit system on a x86_64 kernel" "a 32-bit system on a 64-bit kernel: said"
has "$mk_run" "exit=1" "and check exits 1"
kf_said=""
for kf_v in 6.8 6.8-rc1 6.11+ 6.8.0-51-generic 6.10.1 7.0.0-3-generic 10.0; do kernel_from "$kf_v" 6 8 || kf_said="$kf_said $kf_v"; done
for kf_v in 6.7.12 5.15.0 4.19 6 "" x.y 6.x -6.9; do ! kernel_from "$kf_v" 6 8 || kf_said="$kf_said not:$kf_v"; done
want "$kf_said" "" "a kernel from 6.8 on is told from an older one, and from a name that is no version"

echo "== the coding agents found here"
# ag_put PATH TEXT, ag_link PATH TARGET: a file or a link of the machine ag_dir
# stands for, ~ being its home.
ag_at() { case $1 in '~'*) printf '%s\n' "$ag_dir/home/dev${1#'~'}" ;; *) printf '%s\n' "$ag_dir$1" ;; esac; }
ag_put() {
	mkdir -p "$(dirname "$(ag_at "$1")")"
	printf "$2" > "$(ag_at "$1")"
}
ag_link() {
	mkdir -p "$(dirname "$(ag_at "$1")")"
	ln -s "$(ag_at "$2")" "$(ag_at "$1")"
}
ag_new() {
	ag_dir=$(mktemp -d "$tmp/ag.XXXXXX")
	mkdir -p "$ag_dir/home/dev"
	AGENT_FOLDERS=$(printf '%s' "$ag_folders" | sed "s# /# $ag_dir/#g")
	AGENT_PLACES=$(printf '%s' "$ag_places" | sed "s#:/#:$ag_dir/#g")
}
ag_folders=$AGENT_FOLDERS
ag_places=$AGENT_PLACES
ag_look() { agents_look "$ag_dir/home/dev"; }
# This host's dd may have no way not to wait.
dd() {
	case " $* " in *" iflag=nonblock "*) echo "does not wait" ;; *) echo waits ;; esac >> "$tmp/dd-waits"
	head -c 128 "${1#if=}"
}
ag_tab=$(printf '\t')
ag_rows=0
ag_wrong=""
while IFS=$ag_tab read -r ag_agent ag_how ag_start ag_is ag_runs ag_by ag_held ag_login ag_named _; do
	case $ag_agent in '#'* | agent) continue ;; esac
	ag_new
	case $ag_by in
	native) ag_put "$ag_runs" '\177ELF' ;;
	by_python) ag_put "$ag_runs" '#!/opt/venv/bin/python\n' ;;
	# Cursor's launcher gives Node.js its script by its name.
	by_node) [ "$ag_agent" = cursor_agent ] && ag_put "$ag_runs" 'import "./agent.js"\n' || ag_put "$ag_runs" '#!/usr/bin/env node\n' ;;
	*) ag_put "$ag_runs" '#!/usr/bin/env bash\n' ;;
	esac
	case $ag_is in
	link) ag_link "$ag_start" "$ag_runs" ;;
	shim) ag_put "$ag_start" '#!/bin/sh\n' ;;
	esac
	# pnpm links each package it installs to its store.
	case $ag_runs in *"/.pnpm/"*) ag_link "${ag_runs%%/.pnpm/*}/$(printf '%s' "${ag_runs#*/.pnpm/}" | cut -d/ -f2-)" "$ag_runs" ;; esac
	[ "$ag_agent" != goose ] || ag_put '~/.config/goose/config.yaml' ''
	case $ag_named:$ag_held:$ag_login in
	no:*) ag_want="" ;;
	*:yes:yes | *:yes:-) ag_want="is held" ;;
	*:yes:*) ag_want="is held, no login" ;;
	*) ag_want="is NOT held" ;;
	esac
	ag_got=$(ag_look)
	ag_rows=$((ag_rows + 1))
	case $ag_want:$ag_got in
	: | "is held:ok:"*" is held" | "is held, no login:less:"*" is held, but refused its own saved login too: "*"install it with its own installer"* | "is NOT held:less:"*" is NOT held: "*) ;;
	*) ag_wrong="$ag_wrong[$ag_agent, $ag_how: $ag_got]" ;;
	esac
done < "$here/agent-installs.tsv"
want "$ag_wrong" "" "each install the table names is found, and said to be held or not as its row says"
want "$([ "$ag_rows" -gt 50 ] && echo many)" many "and the table was read"
ag_new
ag_put /usr/bin/claude '\177ELF'
has "$(unsafe_folder() { :; }; unsafe_file() { :; }; ag_look)" "ok:Claude Code, at $ag_dir/usr/bin/claude, is held" "one that is root's alone is held, its own login with it"
want "$(ag_look | cut -d: -f1)" less "and one other programs can change is said to lose its login"
ag_put '~/.other/extensions/anthropic.claude-code-2.1.358/resources/native-binary/claude' '\177ELF'
has "$(agent_held claude_code "" "$ag_dir/home/dev/.other/extensions/anthropic.claude-code-2.1.358/resources/native-binary/claude")" login "an extension of an editor Guard does not know loses its login"
ag_put '~/.local/bin/gemini' '\177ELF'
has "$(agent_held gemini_cli "" "$ag_dir/home/dev/.local/bin/gemini")" login "a program named as Gemini CLI's command, no script of its own, loses its login"
want "$(sort -u "$tmp/dd-waits")" "does not wait" "no file of a home is opened in a way that waits for a writer"
ag_put '~/bin/codex' '#!/bin/sh\nexec /opt/x "$@"\n'
has "$(ag_look)" "ask:Codex, at $ag_dir/home/dev/bin/codex, is started by a script" "a script of the developer's own: not told, and not said to be held"
ag_link '~/.local/bin/claude' '~/x/claude-linux-x64'
ag_put '~/x/claude-linux-x64' '\177ELF'
has "$(ag_look)" "less:Claude Code, at $ag_dir/home/dev/.local/bin/claude, is NOT held" "a program no root names: said not to be held, beside one that is"
ag_put /usr/local/bin/goose '\177ELF'
ag_put '~/.local/bin/amp' '\177ELF'
ag_put '~/.local/bin/cline' '\177ELF'
want "$(ag_look | grep -c -e Goose -e Amp -e Cline)" 0 "another program named goose, amp or cline is no agent"
ag_put '~/work/kiro-cli' '\177ELF'
has "$(agent_held kiro_cli "" "$ag_dir/home/dev/work/kiro-cli")" login "a program named as Kiro CLI's, where its installer puts none, loses its login"
want "$(agent_held cursor_agent "" "$ag_dir/usr/bin/claude")" no "a program no rule of Cursor's agent names is not said to be held"
want "$(agents_look "")" "" "no home, no look"
ag_new
ag_many=0
while [ "$ag_many" -lt 80 ]; do
	ag_many=$((ag_many + 1))
	ag_put "~/.vscode/extensions/anthropic.claude-code-$ag_many/resources/native-binary/claude" '\177ELF'
done
want "$(agent_held() { echo "$3" >> "$ag_dir/asked"; echo yes; }; ag_look > /dev/null; wc -l < "$ag_dir/asked" | tr -d ' ')" 64 "a home of many is looked at for 64 files"
ag_new
ag_put '~/.amp/bin/amp' '\177ELF'
ag_home="user_home() { echo '$ag_dir/home/dev'; }; id() { echo dev; }"
ag_run=$(mk "$ag_home" cmd_check)
has "$ag_run" "  less  Amp, at $ag_dir/home/dev/.amp/bin/amp, is NOT held: Guard refuses it nothing" "check names an agent Guard does not hold"
want "$(printf '%s\n' "$ag_run" | grep -c "nothing it needs is missing")" 0 "and does not end as if all were well"
has "$ag_run" "exit=0" "and an install may still go on"
AGENT_FOLDERS=$ag_folders
AGENT_PLACES=$ag_places

echo "== the last screen"
# sc_run SAID COMMAND: install_screen given SAID after COMMAND, over what a
# first install records.
sc_sandbox() {
	CONF=$(mktemp "$tmp/sc.XXXXXX")
	PACKAGE_RECORD=$CONF.package
	CHANGES=$CONF.changes
	printf 'network=told\nnetwork_agents=told\nremote=off\nssh_agent=1000\n' > "$CONF"
	UNIT_FILE=$CONF.unit
	echo "ExecStart=$BIN/guardd-linux --bus-proxy $BUS_PROXY_AT --quiet" > "$UNIT_FILE"
	SUDO_USER=dev
	user_home() { :; }
	id() { echo "dev adm sudo"; }
}
sc_run() {
	(
		sc_sandbox
		eval "$2"
		install_screen "$1"
	)
}
sc_first=$(sc_run "" :)
for sc_w in "Guard is on, and starts with this machine." "reading your credentials: SSH keys" "planting code that runs later" "anything you run yourself" \
	"connections over the network, which are told, not refused" "what runs in a login over SSH" "guard self-test" "run ssh-add" "  guard status " "  guard log " "  guard pause 15m " \
	"To take Guard off again: sudo $BIN/guard-setup uninstall"; do
	has "$sc_first" "$sc_w" "a first install's last screen says: $sc_w"
done
want "$([ "$(printf '%s\n' "$sc_first" | wc -l)" -le 32 ] && echo short)" short "and fits a terminal"
want "$(printf '%s\n' "$sc_first" | grep -c -e "as good as root" -e "did not take Guard's own programs" -e "SSH agent, since" -e "over the session bus")" 0 "and says nothing of what is not so here"
has "$sc_first" "changes as before, but for many outside its project at once" "that changing many files at once is refused, where Guard's programs for it loaded"
want "$(printf '%s\n' "$sc_first" | grep -c "Coding agents found here")" 0 "and names no agent where none is found"
has "$(sc_run "" 'user_home() { echo "'"$ag_dir"'/home/dev"; }')" "Coding agents found here, for dev:
  - Amp, at $ag_dir/home/dev/.amp/bin/amp, is NOT held" "an agent found that Guard does not hold: named"
has "$(sc_run "" ': > "$PACKAGE_RECORD"')" "To take Guard off again: sudo apt remove guard" "the package's install names apt"
has "$(sc_run "guardd-linux: warning: STARTS OUTSIDE THE SESSION ARE NOT REFUSED: no BTF" :)" "this kernel did not take Guard's own programs" "programs the kernel did not take: said"
sc_told='echo "ExecStart=$BIN/guardd-linux" > "$UNIT_FILE"'
has "$(sc_run "" "$sc_told" | sed '1,/^Not refused/d')" "having your user manager start something outside the session, over the session bus, which is told, not refused" "no bus proxy: said among what is not refused"
want "$(sc_run "" "$(printf '%s' "$sc_told" | sed 's/guardd-linux"/guardd-linux --session-bus refused"/')" | grep -c "over the session bus")" 0 "but not where --session-bus refused was given"
want "$(sc_run "guardd-linux: warning: STARTS OUTSIDE THE SESSION ARE NOT REFUSED: no BTF" "$sc_told" | grep -c "outside the session")" 1 "and with no program loaded either, one line says it"
sc_bulk="A SESSION'S REMOVALS, RENAMES, TRUNCATIONS AND HARD LINKS OF YOUR FILES ARE NOT COUNTED"
want "$(grep -c "pub const NOT_COUNTED: &str = \"$sc_bulk: " "$here/../../crates/linux-client/src/outside/bulk.rs")" 1 "what guardd-linux says of programs for bulk changes that did not load"
sc_other=$(sc_run "guardd-linux: warning: $sc_bulk: Guard's BPF programs for bulk changes are not loaded: no BTF" :)
has "$sc_other" "writing in them is refused, but not removing, renaming or emptying them" "such programs not loaded: said"
want "$(printf '%s\n' "$sc_other" | grep -c "but for many outside its project at once")" 0 "and not that many changes at once are refused"
has "$(sc_run "" 'id() { echo "dev docker"; }')" "becoming root through docker, which dev is in" "a group as good as root: said"
want "$(sc_run "" 'id() { echo "dev docker"; }; echo "root_sockets=all" >> "$CONF"' | grep -c "becoming root through")" 0 "and not where its sockets are refused to every session"
has "$(sc_run "" 'id() { echo "dev docker disk"; }; echo "root_sockets=all" >> "$CONF"')" "becoming root through disk, which dev is in, so an agent can too; to leave it: sudo gpasswd --delete dev disk" "but disk, which is no socket, is still said there"
has "$(sc_run "" 'id() { echo "dev docker disk"; }')" "to leave them: sudo gpasswd --delete dev docker, sudo gpasswd --delete dev disk" "and how to leave each group of several"
has "$(sc_run "" 'developer=eve; id() { case "$*" in (*eve*) echo "eve docker" ;; (*) echo "dev sudo" ;; esac; }')" "becoming root through docker, which eve is in" "the account --developer names is looked at, not the one that ran sudo"
sc_other=$(sc_run "" 'sed -i.was s/remote=off/remote=refused/ "$CONF"')
has "$(printf '%s\n' "$sc_other" | sed '/^Not refused/,$d')" "a login over SSH too, sudo among it" "logins refused: said among what is"
want "$(printf '%s\n' "$sc_other" | sed '1,/^Not refused/d' | grep -c "a login over SSH")" 0 "and not among what is not"
sc_other=$(
	sc_sandbox
	before_conf=""
	systemctl() { [ "$*" != "show -p InvocationID --value $UNIT" ] || echo abc; }
	journalctl() { case $* in (*_SYSTEMD_INVOCATION_ID=abc) echo "guardd-linux: warning: STARTS OUTSIDE THE SESSION ARE NOT REFUSED: no BTF" ;; esac; }
	last_screen
)
has "$sc_other" "this kernel did not take Guard's own programs" "what this start of guardd-linux wrote in the journal reaches the screen"
sc_other=$(sc_run "" 'printf "network=off\nremote=told\nssh_agent=no\n" > "$CONF"')
has "$sc_other" "signing with the keys in your SSH agent" "Guard's SSH agent off: said"
has "$sc_other" "which Guard does not look at here" "the network layer off: said"
want "$(printf '%s\n' "$sc_other" | grep -c "run ssh-add")" 0 "with no ssh-add asked for"
has "$(printf '%s\n' "$sc_other" | sed '1,/^Not refused/d')" "a login over SSH, which is told, but for sudo, planting code that runs later and changing Guard" "logins told: said among what is not refused, with what is"
has "$(sc_run "" 'printf "network=on\nnetwork_agents=told\n" > "$CONF"')" "a script's to anywhere but its package registry are refused" "the network layer on: what is refused is not said to be told"
want "$(sc_run "" 'printf "network=on\nnetwork_agents=refused\n" > "$CONF"' | grep -c "over the network")" 0 "and with an agent's refused too, nothing is said not to be"

# sc_over COMMAND: the last screen after COMMAND has changed what note_before
# found, over an install whose guardd-linux ran unless SC_RAN is no.
sc_over() {
	(
		sc_sandbox
		BIN=$CONF.bin
		mkdir "$BIN"
		for sc_f in guard guardd-linux; do echo "one $sc_f" > "$BIN/$sc_f"; done
		systemctl() { [ "$1" != is-active ] || [ "${SC_RAN:-yes}" = yes ]; }
		restart=no
		note_before
		eval "$1"
		last_screen
	)
}
sc_said=$(sc_over :)
has "$sc_said" "  - no program: each is byte for byte the one that was here" "an upgrade to the same programs says so"
has "$sc_said" "  - no setting: each is as you had it" "and that each setting is as it was"
want "$(printf '%s\n' "$sc_said" | grep -c -e "started again" -e "What is new")" 0 "and tells of no restart, nor of a list of changes that is not there"
sc_said=$(sc_over 'echo "two" > "$BIN/guardd-linux"; echo "a new one" > "$BIN/guard-dns"; restart=yes; agent_unit_changed=yes; : > "$CHANGES"')
has "$sc_said" "  - programs replaced: guard-dns guardd-linux" "each program replaced or new is named, and no other"
has "$sc_said" "each exception given with guard allow has ended" "a restart: exceptions end, said"
has "$sc_said" "run ssh-add to load your keys into it" "the SSH agent's restart: its keys are gone, said"
has "$sc_said" "zless $tmp" "and where to read what is new"
sc_said=$(sc_over 'printf "network=told\nnetwork_agents=told\nremote=told\nssh_agent=1000\ntraces=refused\nhandlers=\n" > "$CONF"')
want "$(printf '%s\n' "$sc_said" | grep '^      ' | tr '\n' ';')" "      remote=told, which was off;      traces=refused, new in this version;" "a setting changed is named with what it was, a new one as new"
has "$(SC_RAN=no sc_over :)" "Guard is on, and starts with this machine." "after an install cut short, the screen is a first install's"
for sc_c in cmd_install cmd_upgrade; do
	want "$(sed -n '/^'"$sc_c"'() {$/,/^}$/p' "$here/guard-setup.sh" | grep -E '^	(preflight_install|say_lacks|check_places|note_before|package_record|install_all|last_screen)$' | tr -d '\t' | tr '\n' ' ')" \
		"preflight_install say_lacks check_places note_before package_record install_all last_screen " "$sc_c: what the machine lacks said before any change, what was here noted before it, the screen last"
done

echo "== apt's hook says what changed, and is quiet otherwise"
# ah_run COMMAND: apt's hook as apt runs it, twice over the stand-in tools
# git and gh and ssh for the SSH agent, COMMAND between the two, and what the
# second said. AH_ARG takes the place of the word the hook gives.
ah_run() {
	(
		CONF=$(mktemp "$tmp/ah.XXXXXX")
		CONSUMERS=$CONF.consumers
		AGENT_CLIENTS=$CONF.clients
		SSH_RESTORE=$CONF.ssh
		work=$(mktemp -d "$tmp/ahw.XXXXXX")
		TOOLS="git:/usr/bin/git gh:/usr/bin/gh"
		printf 'bind_tools=no\ngit_helper=no\nssh_agent=1000\n' > "$CONF"
		ah_git=1
		ah_ssh=1
		preflight() { :; }
		unsafe_folder() { :; }
		unsafe_file() { :; }
		check_tool() {
			case $1 in
			git) ah_sum=$ah_git ;;
			ssh) ah_sum=$ah_ssh ;;
			*) ah_sum="" ;;
			esac
			tool_line=""
			tool_note="$2 is not installed"
			[ -z "$ah_sum" ] || { tool_line="$1:file:$2:sha256:$ah_sum" && tool_note="$2, checked"; }
		}
		put() { cat "$1" > "$2" && say "replaced ${2##*/}"; }
		systemctl() { return 0; }
		logger() { :; }
		reload_daemon() { echo "read again"; }
		(cmd_apt_hook) > /dev/null
		eval "$1"
		(cmd_apt_hook ${AH_ARG-quiet}) 2>&1
	)
}
want "$(ah_run :)" "" "nothing changed: nothing said"
want "$(AH_ARG="" ah_run : | grep -c -e "git: unchanged" -e "gh: not recorded" -e "ssh, for the SSH agent: unchanged")" 3 "run by hand it names every tool all the same"
ah_said=$(ah_run ah_git=2)
has "$ah_said" "git: recorded again: /usr/bin/git, checked" "a tool dpkg replaced is named"
has "$ah_said" "read again" "and guardd-linux reads the tools again"
want "$(printf '%s\n' "$ah_said" | grep -c unchanged)" 0 "and one that is as it was is not"
has "$(ah_run 'ah_git=""')" "git: no longer recorded" "a tool that no longer passes its checks is named"
has "$(ah_run 'ah_ssh=""')" "ssh, for the SSH agent: not recorded, so no session's ssh uses the agent" "and so is ssh"
# Every tool failing its checks before the quiet run as well as in it.
ah_said=$(ah_run 'check_tool() { tool_line=""; tool_note="$2 may be written by others"; }; (cmd_apt_hook) > /dev/null')
want "$ah_said" "guard-setup: git: not recorded, so it binds nothing: /usr/bin/git may be written by others
guard-setup: gh: not recorded, so it binds nothing: /usr/bin/gh may be written by others
guard-setup: ssh, for the SSH agent: not recorded, so no session's ssh uses the agent: /usr/bin/ssh may be written by others" "tools that fail their checks are named each time, though nothing recorded changed, and nothing else is said"
has "$(ah_run 'unsafe_file() { echo "$1 is a link"; }')" "nothing recorded again: " "a fault is still said"
has "$(ah_run ': > "$SSH_RESTORE"; ssh_blocked() { echo "its mode is 755"; }')" "warning: ssh's protection is on, but it does not hold now" "and so is each warning"
ah_said=$(ah_run 'record_tools() { trap cleanup EXIT; say "git: recorded again"; die "gh: cannot be read"; }')
has "$ah_said" "gh: cannot be read" "an end inside a quiet run says why"
has "$ah_said" "git: recorded again" "and what was said before it is not lost"
want "$(ah_run 'preflight() { trap cleanup EXIT; }')" "" "while a quiet run that ends as it should says nothing at its end either"
want "$(grep -c 'guard-setup apt-hook quiet || true; fi' "$here/guard-setup.sh")" 1 "apt's own hook asks for quiet, and never fails apt"
has "$(AH_ARG=loud ah_run : 2>&1)" "apt-hook takes quiet or nothing" "another word is refused"

echo "== a hook in a comment is no hook"
# What put_hooks says of the Codex requirements holding TEXT, and what
# undo_hooks says and leaves for the list, in that order.
hk_codex() {
	hk_bin=$BIN
	hk_sandbox
	BIN=$hk_bin
	mkdir -p "$CODEX_DIR"
	printf '%s\n' "$1" > "$CODEX_HOOK"
	put_hooks | grep Codex
	undo_hooks > "$as_dir/undone"
	grep requirements "$as_dir/undone"
	printf 'listed=%s\n' "${kept_hooks##*/}" | head -n 1
}
hk_whole="command = \"$BIN/guard hook codex\""
hk_run=$(hk_codex "# $hk_whole")
has "$hk_run" "Codex is not told why Guard refuses something: " "Guard's hook line in a comment: Codex is not told"
want "$(printf '%s\n' "$hk_run" | grep -c "with Guard's hook for Codex in it")" 0 "and the file is not said to hold the hook"
has "$hk_run" "it runs nothing of Guard's now" "the uninstall says the file runs nothing of Guard's"
want "$(printf '%s\n' "$hk_run" | grep -c "out of it by hand")" 0 "and asks for nothing to be taken out of it"
want "$(printf '%s\n' "$hk_run" | tail -n 1)" "listed=" "and does not count it among what is left"
hk_run=$(hk_codex "$(codex_hook_text | sed 's/^command/#command/')")
has "$hk_run" "Codex is not told why Guard refuses something: " "every hook line of Guard's own text made a comment: Codex is not told"
hk_run=$(hk_codex "	$hk_whole  ")
has "$hk_run" "with Guard's hook for Codex in it: " "the line with space round it is the hook"
has "$hk_run" "out of it by hand" "and the uninstall says what to take out"
has "$hk_run" "listed=requirements.toml" "and counts the file among what is left"
hk_run=$(hk_codex "note = \"$BIN/guard hook codex\"")
has "$hk_run" "so whether Codex is told why Guard refuses something is not known: " "the words on a line that is no command: not known, and said so"
has "$hk_run" "listed=requirements.toml" "and counted among what is left, as it may run"
hk_run=$(hk_codex "allowed = 1")
want "$(printf '%s\n' "$hk_run" | sed -n '2,$p')" "listed=" "requirements with nothing of Guard's in them: the uninstall says and lists nothing"
hk_run=$(
	hk_sandbox
	mkdir -p "$CLAUDE_HOOKS_DIR"
	claude_hook_text | sed 's/^  }$/  }, "theirs": 1/' > "$CLAUDE_HOOK"
	put_hooks | grep Claude
	claude_hook_text | sed 's|^    "|    // "|' > "$CLAUDE_HOOK"
	put_hooks | grep Claude
)
has "$(printf '%s\n' "$hk_run" | head -n 1)" "with Guard's hook for Claude Code in it: " "Claude Code's settings with a line added still hold the hook"
has "$(printf '%s\n' "$hk_run" | tail -n 1)" "Claude Code is not told why Guard refuses something: " "and with each of its lines in a comment they do not"
hs_file=$(mktemp "$tmp/hs.XXXXXX")
hs_n=0
hs_wrong=""
# A locale in which a byte that is not UTF-8 is no character, which is what
# stops a tr that is not told to go byte by byte.
hs_utf8=$(locale -a 2> /dev/null | grep -i 'utf-*8$' | head -n 1)
want "$([ -n "$hs_utf8" ] && echo found)" found "a UTF-8 locale to read the shared cases in"
while IFS='	' read -r hs_agent hs_want hs_text; do
	case $hs_agent in '#'*) continue ;; esac
	hs_n=$((hs_n + 1))
	printf '%s\n' "$hs_text" | LC_ALL=C tr '|~' '\n\377' | LC_ALL=C sed "s#@#$BIN/guard#g" > "$hs_file"
	hs_got=$(LC_ALL=$hs_utf8 && export LC_ALL && hook_state "$hs_file" "$hs_agent" 2> /dev/null)
	[ "$hs_got" = "$hs_want" ] || hs_wrong="$hs_wrong$hs_text: want $hs_want, got $hs_got$NEWLINE"
done < "$here/../hook-cases.tsv"
want "$hs_wrong" "" "each hook file of the shared cases reads as they say"
want "$([ "$hs_n" -ge 66 ] && echo all)" all "and every case was read"
awk 'BEGIN { for (i = 0; i <= 1048576; i++) printf "x" }' > "$hs_file"
want "$(hook_state "$hs_file" codex)" unclear "a hook file too long to read is not judged"

echo "== an uninstall names each file it kept"
# guard-setup.sh with every path it names below a folder of this run's own,
# so that its own uninstall runs whole, without root; root owns every file but
# the one a case names in un_notroot.
un_script=$tmp/uninstall-lib.sh
un_sandbox() {
	un_dir=$(cd "$(mktemp -d "$tmp/un.XXXXXX")" && pwd -P)
	sed -E -e 's#^([A-Z_]+)=/(etc|opt|run|sys|usr|var|proc)/#\1=$un_dir/\2/#' \
		-e 's#"/(opt/guard|etc/systemd|run/user|run/guard)#"$un_dir/\1#g' \
		-e 's# /(opt/guard|etc/systemd|run/user|run/guard|run -)# "$un_dir"/\1#g' "$here/guard-setup.sh" > "$un_script"
	. "$un_script"
	trap - EXIT HUP INT PIPE TERM
	case $BIN:$CONF:$UNIT_FILE:$CODEX_HOOK:$HELD in "$un_dir"/*:"$un_dir"/*:"$un_dir"/*:"$un_dir"/*:"$un_dir"/*) ;; *) echo "the paths were not moved" && exit 1 ;; esac
	mktemp() {
		[ "$1" != "--suffix=~" ] || shift
		command mktemp "$@"
	}
	put() { cat "$1" > "$2"; }
	make_work() { work=$un_dir/run; }
	un_notroot=none
	stat() {
		st_last=""
		for st_a in "$@"; do st_last=$st_a; done
		case $2 in
		%u) if [ "$st_last" = "$un_notroot" ]; then echo 501; else echo 0; fi ;;
		%a) command stat -f %Lp "$st_last" 2> /dev/null || command stat -c %a "$st_last" ;;
		%h) command stat -f %l "$st_last" 2> /dev/null || command stat -c %h "$st_last" ;;
		*) return 1 ;;
		esac
	}
	id() { echo 0; }
	uname() { echo Linux; }
	for un_c in systemctl pgrep userdel groupdel mount umount logger; do eval "$un_c() { return 1; }"; done
	getent() { return 1; }
	ssh_override() { :; }
	unsafe_folder() { return 0; }
	runs_program() { return 1; }
	mkdir -p "$BIN" "$ETC" "$DECISION_DIR" "$un_dir/run" "$USER_UNITS" "${APT_HOOK%/*}" "${POLKIT_RULE%/*}" "${UNIT_FILE%/*}" "$CODEX_DIR"
	for un_f in guardd-linux guard-setup guard-ssh-agent guard-dns; do echo "a program" > "$BIN/$un_f"; done
	make_work
	write_conf no no no
	for un_f in "$APT_HOOK" "$POLKIT_RULE" "$UNIT_FILE" "$NOTIFY_FILE"; do printf '# %s\n' "$MARK_TEXT" > "$un_f"; done
	codex_hook_text > "$CODEX_HOOK"
}
# un_case COMMAND: COMMAND in the sandbox, then the uninstall: what it said,
# with the sandbox's folder taken off each path, and its exit status.
un_case() {
	(
		un_sandbox
		eval "$1"
		(cmd_uninstall) > "$un_dir/said" 2>&1
		un_rc=$?
		sed "s#$un_dir##g" "$un_dir/said"
		echo "exit=$un_rc"
	)
}
un_said=$(un_case 'mkdir -p "$PACKAGE_COPY"; getent() { [ "$1 $2" = "group $SSH_GROUP" ]; }')
has "$un_said" "Guard is off this machine: it refuses nothing any more" "an uninstall ends by saying what is so"
has "$un_said" "sudo groupdel guard-ssh-client removes it" "the group kept is named, with how to clear it"
has "$un_said" "sudo rm -r /var/lib/guard-package removes it" "and the package's copy, where there is one"
want "$(printf '%s\n' "$un_said" | sed '$d' | tail -n 1)" "guard-setup: left: none" "and the line of what is left stays the last"
un_said=$(un_case 'echo "// mine now" > "$APT_HOOK"')
has "$un_said" "Not all of Guard is off this machine." "an uninstall that leaves something says so"
want "$(printf '%s\n' "$un_said" | grep -c -e "groupdel" -e "guard-package" -e "A shell that is open" -e "refuses nothing any more")" 0 "and names nothing that is not there"
has "$(un_case 'agent_uids() { [ -e "$un_dir/asked" ] || { : > "$un_dir/asked" && echo 1000; }; }')" "A shell that is open still names Guard's SSH agent, which is gone: log out and in again" "with Guard's SSH agent gone, open shells are told of"
un_left() { printf '%s\n' "$1" | sed -n 's/^guard-setup: left: //p'; }
un_run=$(un_case :)
want "$(un_left "$un_run")" none "an install as it was made: left: none"
has "$un_run" "exit=0" "and exit 0"
want "$(un_left "$(un_case 'echo "// mine now" > "$APT_HOOK"')")" /etc/apt/apt.conf.d/80guard-linux "an apt hook root changed is kept and named as left"
un_run=$(un_case 'echo "allowed = 1" >> "$CODEX_HOOK"')
want "$(un_left "$un_run")" /etc/codex/requirements.toml "Codex requirements changed since, Guard's hook in them: named as left"
has "$un_run" "exit=1" "and exit 1, as for anything left"
has "$un_run" "Left for you to do: open /etc/codex/requirements.toml and take the lines that run $BIN/guard hook out by hand" "and the screen says what to do about it"
has "$un_run" "Guard is off this machine: it refuses nothing any more" "and that Guard itself is off"
un_run=$(un_case 'codex_hook_text | sed "s/^command/#command/" > "$CODEX_HOOK"; mkdir -p "$CLAUDE_HOOKS_DIR"; echo "// $BIN/guard hook claude" > "$CLAUDE_HOOK"')
want "$(un_left "$un_run")" none "agents' settings that run nothing of Guard's now are not left to do"
has "$un_run" "exit=0" "and exit 0"
want "$(printf '%s\n' "$un_run" | grep -c "NOTE: kept .*runs nothing of Guard's now")" 2 "but each is named in a note"
want "$(printf '%s\n' "$un_run" | grep -c -e "Left for you to do" -e "Not all of Guard")" 0 "with nothing asked of the reader"
has "$(un_case :)" "Guard is off this machine: it refuses nothing any more, and its log and records went with it." "with its records gone, the screen says so"
un_run=$(un_case 'echo x > "$DECISION_DIR/mine"')
has "$un_run" "Its log went with it, but what /var/lib/guard-linux still holds is kept." "with something kept beside them, it says that"
want "$(printf '%s\n' "$un_run" | grep -c "log and records went with it")" 0 "and not that they went"
un_run=$(un_case 'mkdir -p "${PACKAGE_RECORD%/*}"; : > "$PACKAGE_RECORD"; echo mine > "$APT_HOOK"')
has "$un_run" "a line above says why each was kept: remove by hand what you do not want." "after the package's install, a file kept is the reader's to remove"
want "$(printf '%s\n' "$un_run" | grep -c "purge")" 0 "and purge, which would not remove it, is not named"
# us_run COMMAND: the screen after the package's own uninstall left something,
# with setup.conf and the setup script gone, once COMMAND has put there what
# is left.
us_run() {
	(
		un_sandbox
		mkdir -p "${PACKAGE_RECORD%/*}"
		: > "$PACKAGE_RECORD"
		mv "$CONF" "$un_dir/was-conf"
		mv "$BIN/guard-setup" "$un_dir/was-setup"
		eval "$1"
		uninstall_screen something no "" | sed "s#$un_dir##g"
	)
}
has "$(us_run ': > "$RESTORE"; : > "$ETC/secret-items"')" "Of those, sudo apt purge guard removes /etc/guard-linux/restore and no other." "a record purge removes is named, and the file beside it is not"
has "$(us_run ': > "$RESTORE"; : > "$CONSUMERS"; mkdir -p "$BPF_PINS"')" "purge guard removes /etc/guard-linux/consumers, /etc/guard-linux/restore, /sys/fs/bpf/guard-linux and no other." "and so is each of the three it removes"
want "$(us_run ': > "$ETC/secret-items"' | grep -c "purge")" 0 "with none of them left, purge is not named"
want "$(us_run ': > "$RESTORE"; : > "$CONF"' | grep -c "purge")" 0 "nor with setup.conf there, where a purge leaves everything"
want "$(us_run ': > "$RESTORE"; : > "$BIN/guard-setup"' | grep -c "purge")" 0 "nor with the setup script there"
has "$(un_case 'echo mine > "$APT_HOOK"')" "run this uninstall again, from the folder you installed Guard from" "after any other, how to go on"
want "$(un_left "$(un_case 'echo "allowed = 1" > "$CODEX_HOOK"')")" none "requirements with nothing of Guard's in them: not named"
un_run=$(un_case 'echo mine > "$UNIT_FILE"')
want "$(un_left "$un_run")" "/opt/guard/bin/guardd-linux /opt/guard /etc/systemd/system/guardd-linux.service" "a unit root changed is named beside the program it runs"
want "$(un_left "$(un_case 'echo mine > "$BUS_PROXY_FILE"')")" /etc/systemd/user/guard-bus-proxy.service "a bus proxy's unit root changed is named"
want "$(un_left "$(un_case 'echo mine > "$NOTIFY_FILE"')")" /etc/systemd/user/guard-notify.service "so is the notifier's"
want "$(un_left "$(un_case 'echo mine > "$DNS_UNIT_FILE"')")" "/opt/guard/bin/guard-dns /opt/guard /etc/systemd/system/guard-dns.service" "the DNS forwarder's, beside the program it runs"
want "$(un_left "$(un_case 'echo mine > "$ANALYSE_UNIT_FILE"')")" /etc/systemd/system/guard-analyse.service "the analyser's"
want "$(un_left "$(un_case 'agent_uids() { [ -e "$un_dir/asked" ] || { : > "$un_dir/asked" && echo 1000; }; }; echo mine > "$(agent_unit_file_of 1000)"')")" /etc/systemd/system/guard-ssh-agent-1000.service "and an SSH agent's"
want "$(un_left "$(un_case 'un_notroot=$BIN/guard-dns')")" "/opt/guard/bin/guard-dns /opt/guard" "a program kept is named once, though it is still there too"
want "$(un_left "$(un_case 'rm -f "$CONF"; echo x > "$ETC/other"; echo mine > "$UNIT_FILE"')")" none "a unit and folders that are another installer's: none is named"
# gh_case COMMAND: the uninstall of a git helper that dev's ~/.gitconfig
# names, put there by the install, after COMMAND. gh_mend runs the command an
# uninstall printed, with no sed of GNU's.
gh_dev='
	as_developer() { shift 2 && env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null "$@"; }
	getent() { case "$*" in "passwd dev" | "passwd 1000") echo "dev:x:1000:1000::$un_dir/home:/bin/sh" ;; *) return 1 ;; esac; }
	gh_file=$un_dir/home/.gitconfig
	mkdir -p "$un_dir/home/.config/git" "$GITCONF_SAVED"
	echo "a program" > "$GIT_HELPER"
	printf "[credential]\n\thelper = %s\n[credential \"https://a.example\"]\n\thelper = %s\n[core]\n\teditor = vi\n" "$GIT_HELPER" "$GIT_HELPER" > "$gh_file"
	sed "s|= .*guard\$|= store|" "$gh_file" > "$GITCONF_SAVED/1"
	printf "gitconfig_1_%s\n" "file=$gh_file" user=dev mode=644 "keys=credential.helper credential.https://a.example.helper" after=x > "$HELPER_RESTORE"
	gh_mend() {
		gh_do=$(sed -n "s/^.*: as dev, run sed -i --follow-symlinks //p" "$un_dir/first" | tail -n 1)
		eval "sed $gh_do" > "$un_dir/mended" && cat "$un_dir/mended" > "${gh_do##* }"
	}'
gh_case() { un_case "$gh_dev; $1"; }
gh_link='mv "$gh_file" "$un_dir/home/dotfile" && ln -s dotfile "$gh_file"'
gh_kept="/opt/guard/bin/git-credential-guard /etc/guard-linux/restore-git-helper /etc/guard-linux/git-config"
want "$(un_left "$(gh_case :)")" none "the git helper's lines put back: nothing left"
for gh_how in "$gh_link" 'as_developer() { shift 2; case "$*" in *--replace-all*) return 1 ;; esac; env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null "$@"; }'; do
	case $gh_how in "$gh_link") gh_what="a link since the install" ;; *) gh_what="a file that cannot be written" ;; esac
	gh_run=$(gh_case "$gh_how")
	for gh_f in $gh_kept; do has "$(un_left "$gh_run") " "$gh_f " "$gh_what, which names the helper still: $gh_f is kept"; done
	has "$gh_run" "
Left for you to do: /home/.gitconfig still names Guard's git helper, so /opt/guard/bin/git-credential-guard is kept, and a copy of the file as it was in /etc/guard-linux/git-config/1: as dev, run sed -i --follow-symlinks 's|/opt/guard/bin/git-credential-guard|store|' /home/.gitconfig" "and the last screen gives the command that mends it"
	has "$gh_run" "exit=1" "and exit 1"
done
gh_run=$(gh_case "$gh_link"'; (cmd_uninstall) > "$un_dir/first" 2>&1; gh_mend; ! cmp -s "$gh_file" "$GITCONF_SAVED/1" || echo "mended: as it was"')
has "$gh_run" "mended: as it was" "that command, run, puts every line back"
want "$(un_left "$gh_run")" none "and the uninstall after it leaves nothing"
gh_run=$(gh_case 'sed "s|= .*guard\$|= cache|" "$gh_file" > "$un_dir/home/dotfile"; rm "$gh_file"; ln -s dotfile "$gh_file"')
want "$(un_left "$gh_run")" none "a link that names the helper no more keeps nothing"
gh_group='echo group_made=yes >> "$HELPER_RESTORE"
	getent() { case "$*" in "group guard-git-helper") echo "guard-git-helper:x:990:" ;; "passwd dev" | "passwd 1000") echo "dev:x:1000:1000::$un_dir/home:/bin/sh" ;; *) return 1 ;; esac; }
	groupdel() { echo "groupdel: $1"; }'
has "$(gh_case "$gh_group")" "groupdel: guard-git-helper" "the helper's group, which the install made, goes with it"
gh_run=$(gh_case "$gh_group; $gh_link")
want "$(printf '%s\n' "$gh_run" | grep -c "^groupdel")" 0 "but not while a file names the helper"
has "$(un_left "$gh_run")" "(the group guard-git-helper)" "and it is named as left"
gh_package='mkdir -p "${PACKAGE_RECORD%/*}"; : > "$PACKAGE_RECORD"'
gh_again="install Guard's package again, with sudo dpkg --install and its .deb file, and run sudo apt remove guard"
has "$(gh_case "$gh_package; $gh_link")" "Left for you to do: then, to take the rest away, $gh_again" "after the package's removal: how to take away the helper kept"
want "$(gh_case "$gh_link" | grep -c "package again")" 0 "which an install without the package is not told"
want "$(gh_case "$gh_package" | grep -c "package again")" 0 "nor where the helper went"
# An install with --no-git-helper over that, by install_all's own lines, then
# again once the command it printed is run.
gh_lines=$(sed -n '/^install_all() {$/,/^}$/p' "$here/guard-setup.sh" | sed -n '/^	if \[ "$git_helper" = yes \]; then$/,/^	fi$/{p;/^	fi$/q;}')
gh_run=$(gh_case "$gh_link"'
	gh_off() { (git_helper=no; ia_ssh=no; eval "$gh_lines"; echo "goes on") > "$un_dir/first" 2>&1; echo "$1: exit $?, $(grep -c "goes on" "$un_dir/first") on, helper $(ls "$BIN" | grep -c git-credential-guard)"; }
	gh_off first; sed "s#$un_dir##g" "$un_dir/first"; gh_mend; gh_off second; ! cmp -s "$gh_file" "$un_dir/mended" || echo "left as mended"')
has "$gh_run" "first: exit 1, 0 on, helper 1" "--no-git-helper, a link naming the helper: the install stops, and the helper stays"
has "$gh_run" "as dev, run sed -i --follow-symlinks 's|/opt/guard/bin/git-credential-guard|store|' /home/.gitconfig" "with the command that mends it"
has "$gh_run" "second: exit 0, 1 on, helper 0" "and once that is run, the install goes on and the helper goes"
has "$gh_run" "left as mended" "with the file as the command left it"
# A line dev added, as the installer said to: none of it is Guard's record.
gh_own='rm "$HELPER_RESTORE" "$GITCONF_SAVED/1"; rmdir "$GITCONF_SAVED"; bus_account=1000; write_conf no no no; SUDO_USER=eve'
gh_run=$(gh_case "$gh_own")
want "$(un_left "$gh_run")" none "a line the developer added keeps nothing"
has "$gh_run" "
Left for you to do: /home/.gitconfig names Guard's git helper, by a line Guard did not write, so git would look for a program that is gone: as dev, run sed -i --follow-symlinks '\\|/opt/guard/bin/git-credential-guard|d' /home/.gitconfig" "but the last screen gives the command that takes it out, whoever runs the uninstall"
gh_run=$(gh_case "$gh_own"'; cp "$gh_file" "$un_dir/before"; (cmd_uninstall) > "$un_dir/first" 2>&1; ! cmp -s "$gh_file" "$un_dir/before" || echo "not edited"; gh_mend; echo "names it: $(grep -c git-credential-guard "$gh_file"), lines: $(grep -c . "$gh_file")"')
has "$gh_run" "not edited" "the uninstall edits nothing"
has "$gh_run" "names it: 0, lines: 4" "and that command, run, takes out those lines alone"
want "$(gh_case "$gh_own"'; rm "$gh_file"' | grep -c "Left for you to do")" 0 "nor where no file names it"

echo "== what is in the way of an install"
# pl_case COMMAND [RUN]: what RUN, place_faults unless given, says after
# COMMAND in the uninstall's sandbox, where Guard is installed; a link is the
# one fault a folder can have there.
pl_case() {
	(
		un_sandbox
		unsafe_folder() { case $1 in "$un_dir"/*) [ ! -L "$1" ] || echo "$1 is a symbolic link" ;; esac; }
		ssh_agent=1000
		mkdir -p "${GUARD_LINK%/*}"
		eval "$1"
		(${2:-place_faults}) > "$un_dir/said" 2>&1
		un_rc=$?
		chmod 755 "$ETC"
		sed "s#$un_dir##g" "$un_dir/said"
		[ "$un_rc" = 0 ] || echo "exit=$un_rc"
	)
}
# pl_bare: that machine with no Guard on it.
pl_bare() {
	for pl_p in "$APT_HOOK" "$POLKIT_RULE" "$UNIT_FILE" "$NOTIFY_FILE" "$CONF"; do
		case $pl_p in "$un_dir"/*) rm -f "$pl_p" ;; *) echo "$pl_p was not moved" ;; esac
	done
	mv "$un_dir/opt/guard" "$un_dir/moved"
}
want "$(pl_case :)" "" "an install of Guard's own is in no one's way"
want "$(pl_case pl_bare)" "" "nor is anything on a machine without it"
want "$(pl_case : check_places)" "" "and an install goes on"
want "$(pl_case 'pl_bare; echo mine > "$GUARD_LINK"')" "/usr/local/bin/guard is another program, not a link to /opt/guard/bin/guard; remove it first" "a guard of another's on the PATH: said"
has "$(pl_case 'pl_bare; ln -s /bin/ls "$GUARD_LINK"')" "/usr/local/bin/guard is another program" "and a link to another program"
want "$(pl_case 'ln -s "$BIN/guard" "$GUARD_LINK"')" "" "but not Guard's own link"
want "$(pl_case 'pl_bare; mkdir "$un_dir/opt/guard"')" "/opt/guard is here, but not from this installer, as a self-hosted runner's would be; remove it first" "another install's folder: said"
want "$(pl_case 'pl_bare; mkdir "$un_dir/opt/guard"; : > "$HELPER_RESTORE"')" "" "but not one that an uninstall left the git helper in"
for pl_f in UNIT_FILE ANALYSE_UNIT_FILE NOTIFY_FILE BUS_PROXY_FILE APT_HOOK POLKIT_RULE; do
	has "$(pl_case "pl_bare; echo mine > \"\$$pl_f\"")" "is not this installer's: its first line is not guard-setup.sh's mark: another install of guardd-linux" "a file of another's at $pl_f: said"
done
has "$(pl_case 'pl_bare; echo mine > "$(agent_unit_file_of 1000)"')" "guard-ssh-agent-1000.service is not this installer's" "and at the unit of the SSH agent this account would have"
want "$(pl_case 'rmdir "$DECISION_DIR"; ln -s "$un_dir/run" "$DECISION_DIR"')" "/var/lib/guard-linux is a symbolic link" "a link in place of a folder Guard writes in: said"
pl_run=$(pl_case 'pl_bare; echo mine > "$UNIT_FILE"; echo mine > "$GUARD_LINK"')
want "$(printf '%s\n' "$pl_run" | wc -l | tr -d ' ')" 2 "of two things in the way, check is given both"
pl_run=$(pl_case 'pl_bare; echo mine > "$UNIT_FILE"; echo mine > "$GUARD_LINK"' check_places)
has "$pl_run" "guard-setup: /etc/systemd/system/guardd-linux.service is not this installer's" "an install stops, naming the first"
has "$pl_run" "guard-setup: /usr/local/bin/guard is another program" "and the second"
want "$(printf '%s\n' "$pl_run" | tail -n 2 | tr '\n' ';')" "guard-setup: nothing was changed;exit=1;" "says last that nothing was changed, and exits 1"
want "$(pl_case 'place_faults() { echo "/x is a symbolic link"; echo "/y is a symbolic link"; echo "/x is a symbolic link"; }' check_places | grep -c "/x is")" 1 "and says each thing once"
has "$(pl_case 'unsafe_file() { exit 3; }' check_places)" "could not be looked over; nothing was changed" "a look that fails stops an install"
want "$(pl_case 'chmod 0 "$UNIT_FILE" "$ETC"' places_unseen)" "" "root sees every place"
if [ "$(id -u)" != 0 ]; then
	pl_run=$(pl_case 'id() { echo 1000; }; chmod 0 "$UNIT_FILE" "$ETC"' places_unseen)
	want "$(printf '%s\n' "$pl_run" | tr '\n' ' ')" "/etc/guard-linux /etc/systemd/system/guardd-linux.service " "another account is told which it cannot see"
	want "$(pl_case 'id() { echo 1000; }; chmod 0 "$UNIT_FILE" "$ETC"')" "" "and those are not called faults"
fi

echo "== the package's removal says what is left to do"
# pr_case LEFT [STATUS [FILE...]]: the package's prerm on a remove, over an
# uninstall that says LEFT and ends with STATUS, 1 unless given, with each
# FILE there; what it said, with this run's folder taken off each path. The
# uninstall says pr_says first.
pr_says=""
pr_case() {
	(
		pr_dir=$(mktemp -d "$tmp/pr.XXXXXX")
		: > "$pr_dir/package-install"
		printf '%s\n' "$pr_says" > "$pr_dir/says"
		printf 'cat "%s"\necho "guard-setup: left: %s"\nexit %s\n' "$pr_dir/says" "$1" "${2:-1}" > "$pr_dir/setup.sh"
		sed -e "s#^STATE=.*#STATE='$pr_dir'#" -e "s#^ETC=.*#ETC='$pr_dir/etc/guard-linux'#" -e "s#^PINS=.*#PINS='$pr_dir/sys/fs/bpf/guard-linux'#" \
			-e "s#^GUARD_BIN=.*#GUARD_BIN='$pr_dir/opt/guard/bin'#" -e "s#/usr/lib/guard/guard-setup.sh#'$pr_dir/setup.sh'#" "$here/deb/prerm" > "$pr_dir/prerm"
		for pr_l in "STATE='$pr_dir'" "ETC='$pr_dir/etc/guard-linux'" "PINS='$pr_dir/sys/fs/bpf/guard-linux'" "GUARD_BIN='$pr_dir/opt/guard/bin'"; do
			grep -q -x -F "$pr_l" "$pr_dir/prerm" || {
				echo "the paths were not moved"
				exit 1
			}
		done
		grep -q -F "'$pr_dir/setup.sh' uninstall" "$pr_dir/prerm" || {
			echo "the paths were not moved"
			exit 1
		}
		if [ $# -gt 2 ]; then shift 2; else set --; fi
		for pr_f in "$@"; do
			mkdir -p "$pr_dir${pr_f%/*}"
			: > "$pr_dir$pr_f"
		done
		sh "$pr_dir/prerm" remove > "$pr_dir/said" 2>&1
		pr_rc=$?
		sed "s#$pr_dir##g" "$pr_dir/said"
		echo "exit=$pr_rc"
		[ ! -e "$pr_dir/package-install" ] || echo "record kept"
	)
}
want "$(pr_case none 0 | tail -n 2 | tr '\n' ';')" "guard prerm: the uninstall left: none;exit=0;" "nothing left: said last, and the package's record goes"
pr_run=$(pr_case /etc/codex/requirements.toml)
has "$pr_run" "guard prerm: open /etc/codex/requirements.toml and take the lines that run /opt/guard/bin/guard hook out by hand" "a hook left: how to take it out"
want "$(printf '%s\n' "$pr_run" | grep -c -e "apt purge" -e "record kept")" 0 "purge, which would leave it, is not offered, and the record goes"
# pr_said: prerm's line of what the uninstall left, from the word all on.
pr_said() { printf '%s\n' "$pr_run" | sed -n 's/^guard prerm: the uninstall left: .*; the package is removed //p'; }
pr_run=$(pr_case "/etc/guard-linux/secret-items /etc/guard-linux" 1 /etc/guard-linux/secret-items)
want "$(pr_said)" "all the same" "a file purge does not remove: purge is not offered"
pr_run=$(pr_case "/etc/guard-linux/restore" 1 /etc/guard-linux/consumers /etc/guard-linux/restore /etc/guard-linux/secret-items /sys/fs/bpf/guard-linux/link-core)
want "$(pr_said)" "all the same, and apt purge guard then removes /etc/guard-linux/consumers /etc/guard-linux/restore /sys/fs/bpf/guard-linux" "each of the three purge removes is named, and nothing beside them"
for pr_f in /etc/guard-linux/setup.conf /opt/guard/bin/guard-setup; do
	pr_run=$(pr_case "/etc/guard-linux/restore $pr_f" 1 /etc/guard-linux/restore "$pr_f")
	want "$(pr_said)" "all the same" "with $pr_f there, a purge leaves everything, so it is not offered"
done
pr_run=$(pr_case "/etc/guard-linux/restore /etc/claude-code/managed-settings.d/50-guard.json" 1 /etc/guard-linux/restore)
want "$(pr_said)" "all the same, and apt purge guard then removes /etc/guard-linux/restore" "a setting left: purge is offered, for that file"
has "$pr_run" "open /etc/claude-code/managed-settings.d/50-guard.json" "and the hook is told of too"
has "$pr_run" "record kept" "and the record stays for purge"
pr_run=$(pr_case "")
has "$pr_run" "the uninstall left: what it names above" "an uninstall that ends before it says what is left: said"
has "$pr_run" "record kept" "and the record stays then too"
pr_says="Left for you to do: open /etc/codex/requirements.toml and take the lines out
Left for you to do: /home/dev/.gitconfig names Guard's git helper: as dev, run sed -i --follow-symlinks '\\|/opt/guard/bin/git-credential-guard|d' /home/dev/.gitconfig"
want "$(pr_case none 0 | tail -n 3)" "guard prerm: the uninstall left: none
guard prerm: left for you to do: ${pr_says##*to do: }
exit=0" "a git configuration to mend: its command is said again, last, with nothing else left"
want "$(pr_case /etc/codex/requirements.toml | grep -c "^guard prerm: .*requirements.toml and take")" 1 "and a hook's once"
pr_says=""

echo "== the stand-in for a restart"
si_sandbox() {
	an_sandbox
	UNIT_FILE=$as_dir/system/guardd-linux.service
	STAND_IN_FILE=$as_dir/system/$STAND_IN
	STARTS=$as_dir/starts
	daemon_unit_text "" > "$UNIT_FILE"
	printf '#!/bin/sh\necho "  --stand-in"\n' > "$BIN/guardd-linux"
	chmod 755 "$BIN/guardd-linux"
	standing=no
	si_ready=yes
	si_alive=no
	si_on=yes
	systemctl() {
		echo "systemctl $*" >> "$as_dir/calls"
		case "$1 $*" in
		start*"$STAND_IN") si_alive=yes ;;
		is-active*"$STAND_IN") [ "$si_alive" = yes ] ;;
		is-active*"$UNIT") [ "$si_on" = yes ] ;;
		restart*"$UNIT") echo started=an-invocation > "$STARTS" ;;
		show*) echo an-invocation ;;
		esac
	}
	journalctl() {
		[ "$si_ready" != yes ] || echo "guardd-linux: standing in for a restart: 3 paths"
	}
	# Seconds and tenths slept, so that no test waits by the real clock.
	: > "$as_dir/slept"
	sleep() { echo >> "$as_dir/slept"; }
	uptime_s() { echo $(($(wc -l < "$as_dir/slept") / 10)); }
}
si_calls() { grep -v -e is-active -e show -e daemon-reload "$as_dir/calls" | sed 's/^systemctl //' | tr '\n' ';'; }
si_run=$(
	si_sandbox
	restart_daemon
	cp "$STAND_IN_FILE" "$as_dir/kept"
	wait_started > /dev/null
	si_calls
	[ -e "$STAND_IN_FILE" ] || echo " unit gone"
	grep -c -e ' --stand-in$' "$as_dir/kept"
	grep -e '^Restart' -e '^ExecReload' -e '^ExecStartPost' "$as_dir/kept"
)
has "$si_run" "start guard-stand-in.service;restart guardd-linux.service;stop guard-stand-in.service; unit gone" "one is started before the restart and ended once the daemon says it started"
want "$(printf '%s\n' "$si_run" | tail -n 2 | tr '\n' ' ')" "1 Restart=no " "its unit is the daemon's with the flag, and never started again"
si_run=$(
	si_sandbox
	printf '#!/bin/sh\necho usage\n' > "$BIN/guardd-linux"
	restart_daemon
	si_calls
)
want "$si_run" "restart guardd-linux.service;" "an older program without the flag is restarted with none"
si_run=$(
	si_sandbox
	si_ready=no
	restart_daemon
	si_calls
)
has "$si_run" "NOTE: nothing could stand in" "one that never says it stands in is said"
has "$si_run" "stop guard-stand-in.service;restart guardd-linux.service;" "and ended, and the restart goes on"
si_run=$(
	si_sandbox
	: > "$STAND_IN_FILE"
	stand_in_end
	work=""
	cleanup
	si_calls
	[ -e "$STAND_IN_FILE" ] && echo "left alone"
)
want "$si_run" "left alone" "a run that started none ends no other run's"
si_run=$(
	si_sandbox
	stand_in_start
	work=""
	cleanup
	si_calls
)
has "$si_run" "stop guard-stand-in.service;" "a run cut short ends its own"
si_run=$(
	si_sandbox
	restart_daemon
	si_alive=no
	wait_started 2>&1
)
has "$si_run" "ended before guardd-linux said it started" "one that ended early is said"
si_run=$(
	si_sandbox
	START_WAIT=1
	start_state() { echo starting; }
	restart_daemon
	wait_started > /dev/null
	: > "$as_dir/calls"
	# guardd-linux ended meanwhile, and what stands in is still there.
	si_on=no
	start_state() { echo started; }
	restart_daemon
	wait_started > /dev/null
	si_calls
)
want "$si_run" "restart guardd-linux.service;stop guard-stand-in.service;" "one left standing by a start that failed covers the next, and ends with it"
si_run=$(
	si_sandbox
	START_WAIT=1
	start_state() { echo starting; }
	restart_daemon
	wait_started > /dev/null
	: > "$as_dir/calls"
	start_state() { echo started; }
	mending=back
	mend > /dev/null
	si_calls
)
want "$si_run" "stop guard-stand-in.service;" "one left standing by a slow start ends once the run ends with guardd-linux started"
# si_left: an uninstall with one left standing by a start that failed.
si_left() {
	un_sandbox
	: > "$un_dir/standing"
	systemctl() {
		case "$*" in
		"is-active --quiet $STAND_IN") [ -e "$un_dir/standing" ] ;;
		"stop $STAND_IN")
			rm "$un_dir/standing"
			[ ! -e "$UNIT_FILE" ] || [ ! -e "$POLKIT_RULE" ] || [ ! -e "$NOTIFY_FILE" ] || echo "stopped with all else in place"
			;;
		*) return 1 ;;
		esac
	}
	runs_program() { [ "$1" = "$BIN/guardd-linux" ] && [ -e "$un_dir/standing" ]; }
	(cmd_uninstall) 2>&1
}
si_run=$(si_left)
has "$si_run" "stopped with all else in place" "an uninstall stops one left standing before it takes anything away"
has "$si_run" "Guard is off this machine: it refuses nothing any more" "and only then says that nothing is refused"
si_longest=$(sed -n 's/^const LONGEST: Duration = Duration::from_secs(\([0-9]*\));$/\1/p' "$here/../../crates/linux-client/src/daemon/stand_in.rs")
want "$([ "$si_longest" -ge $((START_WAIT + 40)) ] && echo longer)" longer "it lasts longer than a start is waited for, with time for the one before to come back"
want "$(grep -c "for $si_longest s at most" "$here/../../crates/linux-client/src/config.rs")" 1 "and guardd-linux's help gives the same time"

si_run=$(
	si_sandbox
	si_ready=no
	START_WAIT=40
	uptime_s() { echo $(($(wc -l < "$as_dir/slept") * 7)); }
	start_state() { echo starting; }
	wait_started
	echo "rc=$?"
	wc -l < "$as_dir/slept" | tr -d ' '
)
want "$(printf '%s\n' "$si_run" | tr '\n' ' ')" "guard-setup: guardd-linux is still starting; it is waited for up to 40 s rc=2 6 " "the wait goes by the clock, however long each look takes"

echo "== repair-holds says what the start came to"
rh_said() {
	(
		un_sandbox
		systemctl() { :; }
		restart_daemon() { :; }
		eval "wait_started() { return $1; }"
		install() { :; }
		cmd_repair_holds 2>&1
	)
}
has "$(rh_said 0)" "started again with no record of held files, so none is held" "started"
has "$(rh_said 2)" "has not said within 120 s that it started" "still starting, by the time it was waited for"
has "$(rh_said 1)" "IT DID NOT START: journalctl" "ended"

echo "== an install or upgrade that ends part way"
# md_case BEFORE STEPS: STEPS as install_all's, in the uninstall's sandbox,
# ended by die, with BEFORE run first; then what was said, each call that
# stopped a service, and what runs. guardd-linux is its program's one word:
# broken ends before it guards, slow never says it started, silent is one from
# before the starts file. It says so in its
# starts file alone: its journal says nothing, unless a case has it speak.
md_case() {
	(
		un_sandbox
		md_calls=$un_dir/calls
		: > "$md_calls"
		mkdir -p "$un_dir/on" "$un_dir/enabled" "$un_dir/accounts" "$BPF_PINS" "${STARTS%/*}" "${PROFILE%/*}"
		: > "$BPF_PINS/link-one"
		START_WAIT=1
		mend_agent=1000
		ran=" install --some-choice"
		programs=$un_dir/programs
		md_mute=no
		md_kill=no
		md_dead=none
		mkdir -p "${NOTIFY_WANTS%/*}" "${BUS_PROXY_WANTS%/*}"
		md_wants() { case $1 in "$NOTIFY_UNIT") echo "$NOTIFY_WANTS" ;; "$BUS_PROXY_SOCKET_UNIT") echo "$BUS_PROXY_WANTS" ;; esac; }
		md_word() { sed -n 's/^guardd-linux //p' "$BIN/guardd-linux"; }
		# The process that starts, and what it does to the starts file.
		md_run_it() {
			echo $(($(cat "$un_dir/last") + 1)) > "$un_dir/last"
			cat "$un_dir/last" > "$un_dir/pid"
			case $(md_word) in
			broken) echo begun=9 > "$STARTS" ;;
			silent) ;;
			slow) echo begun=1 > "$STARTS" ;;
			*) printf 'begun=0\nwhy=\nstarted=%s\n' "$(cat "$un_dir/pid")" > "$STARTS" ;;
			esac
		}
		systemctl() {
			for md_u in "$@"; do :; done
			[ "$md_mute" = no ] || return 1
			# Each account's own systemd: what it runs is a line in own.
			case "$*" in
			"--user "*is-active*)
				! grep -q -x -F -- "$3 $md_u" "$un_dir/own" 2> /dev/null || { echo active && return 0; }
				! grep -q -x -F -- "$3 $md_u restarting" "$un_dir/own" 2> /dev/null || echo activating
				return 3
				;;
			"--user "*) echo "$*" >> "$md_calls" && return 0 ;;
			esac
			case "$*" in
			is-active*--quiet*) grep -q -x active "$un_dir/on/$md_u" 2> /dev/null ;;
			is-enabled*--quiet*) [ -e "$un_dir/enabled/$md_u" ] ;;
			is-active*) if [ -e "$un_dir/on/$md_u" ]; then cat "$un_dir/on/$md_u"; else echo inactive && return 3; fi ;;
			is-enabled*) if [ -e "$un_dir/enabled/$md_u" ]; then echo enabled; else echo disabled && return 1; fi ;;
			*MainPID*)
				if [ ! -e "$un_dir/on/$md_u" ]; then
					echo 0
				elif [ "$md_u" = "$UNIT" ]; then
					cat "$un_dir/pid"
				else
					cat "$un_dir/pid-$md_u" 2> /dev/null || echo 7
				fi
				;;
			*InvocationID*) echo an-invocation ;;
			"restart "* | "start "*)
				echo "$*" >> "$md_calls"
				[ "$md_u" != "$md_dead" ] || { rm -f "$un_dir/on/$md_u" && return 1; }
				echo active > "$un_dir/on/$md_u"
				if [ "$md_u" = "$UNIT" ]; then md_run_it; else echo 8 > "$un_dir/pid-$md_u"; fi
				[ "$md_kill" != yes ] || [ "$(md_word)" != old ] || command sh -c 'kill -TERM $PPID'
				;;
			"stop "*)
				echo "$*" >> "$md_calls"
				rm -f "$un_dir/on/$md_u"
				;;
			"enable "*) : > "$un_dir/enabled/$md_u" ;;
			"disable --now "*)
				echo "$*" >> "$md_calls"
				rm -f "$un_dir/on/$md_u" "$un_dir/enabled/$md_u"
				;;
			"disable "*) rm -f "$un_dir/enabled/$md_u" ;;
			"--global enable "*) mkdir -p "$(dirname "$(md_wants "$md_u")")" && ln -s x "$(md_wants "$md_u")" ;;
			"--global disable "*)
				echo "$*" >> "$md_calls"
				rm -f "$(md_wants "$md_u")"
				;;
			esac
		}
		journalctl() { :; }
		: > "$un_dir/slept"
		sleep() { echo >> "$un_dir/slept"; }
		uptime_s() { echo $(($(wc -l < "$un_dir/slept") / 10)); }
		stand_in_start() { :; }
		user_managers() { :; }
		getent() {
			case "$*" in
			passwd) for md_a in "$un_dir"/accounts/*; do echo "${md_a##*/}:x:990:990:$(cat "$md_a"):/:/"; done ;;
			"passwd 1000" | "passwd dev") [ -e "$un_dir/accounts/1000" ] && echo "dev:x:1000:1000::/home/dev:/bin/sh" ;;
			"passwd "*) [ -e "$un_dir/accounts/$2" ] && echo "$2:x:990:990:$(cat "$un_dir/accounts/$2"):/:/" ;;
			*) return 1 ;;
			esac
		}
		useradd() {
			while [ $# -gt 1 ]; do
				[ "$1" != --comment ] || md_say=$2
				shift
			done
			echo "$md_say" > "$un_dir/accounts/$1"
		}
		userdel() { rm "$un_dir/accounts/$1"; }
		echo "$DNS_COMMENT" > "$un_dir/accounts/$DNS_ACCOUNT"
		echo "$AGENT_COMMENT 1000" > "$un_dir/accounts/guard-ssh-1000"
		# md_write WORD: every file an install writes, of the version WORD.
		md_write() {
			for md_n in $MEND_FILES; do
				case $md_n in
				guardd-linux) echo "guardd-linux $1" ;;
				unit) printf '# %s\nExecStart=guardd-linux --starts-file x\n# %s\n' "$MARK_TEXT" "$1" ;;
				*) printf '# %s\n# %s\n' "$MARK_TEXT" "$1" ;;
				esac > "$(mend_path "$md_n")"
			done
		}
		md_conf() { sed "s/^$1=.*/$1=$2/" "$CONF" > "$un_dir/conf-now" && cat "$un_dir/conf-now" > "$CONF"; }
		# What an install does to setup.conf, and its files of a program so.
		md_new() {
			md_write "$1"
			md_conf traces off
		}
		md_snap() {
			for md_n in $MEND_FILES; do
				md_p=$(mend_path "$md_n")
				if [ -f "$md_p" ]; then echo "$md_n $(cat "$md_p")"; else echo "$md_n absent"; fi
			done
			sort "$CONF"
			for md_p in "$un_dir"/on/* "$un_dir"/enabled/* "$un_dir"/accounts/*; do echo "${md_p#"$un_dir/"}"; done
			[ ! -e "$BPF_PINS" ] || echo "pins"
			for md_p in "$NOTIFY_WANTS" "$BUS_PROXY_WANTS"; do [ ! -L "$md_p" ] || echo "at each login: ${md_p##*/}"; done
		}
		mkdir -p "${CLAUDE_HOOK%/*}"
		md_write old
		md_conf ssh_agent 1000
		echo 100 > "$un_dir/pid"
		echo 100 > "$un_dir/last"
		eval "$1"
		md_snap > "$un_dir/before"
		(
			trap 'cleanup; exit 143' TERM
			trap cleanup EXIT
			eval "$2"
			die "a step failed"
		) > "$un_dir/said" 2>&1
		sed "s#$un_dir##g" "$un_dir/said"
		cat "$md_calls"
		for md_u in "$un_dir"/on/*; do [ ! -e "$md_u" ] || echo "runs: ${md_u##*/}"; done
		echo "pid $(cat "$un_dir/pid"); version $(md_word)"
		md_snap > "$un_dir/after"
		if cmp -s "$un_dir/before" "$un_dir/after"; then echo "all as it was"; else diff "$un_dir/before" "$un_dir/after" | sed -n 's/^[<>] /differs: /p'; fi
		[ ! -d "$un_dir/run" ] || find "$un_dir/run" -maxdepth 1 -name 'was-*'
	)
}
# Guard on, with every service; and as an install goes on.
md_ran='ln -s x "$NOTIFY_WANTS"; [ ! -e "$BUS_PROXY_SOCKET_FILE" ] || ln -s x "$BUS_PROXY_WANTS"; for md_u in "$UNIT" "$DNS_UNIT" "$ANALYSE_UNIT" "$(agent_unit_of 1000)"; do echo active > "$un_dir/on/$md_u"; : > "$un_dir/enabled/$md_u"; done'
md_start='restart_daemon; wait_started > /dev/null || die "guardd-linux did not start"'
md_go='restart_daemon; wait_started > /dev/null'
md_no() { want "$(printf '%s\n' "$1" | grep -c -e "$2")" 0 "$3"; }
md_run=$(md_case : "mend_begin; md_new good; $md_start; echo active > \"\$un_dir/on/\$DNS_UNIT\"")
has "$md_run" "GUARD IS OFF: its services are stopped and disabled" "a first install that ends part way says that Guard is off"
has "$md_run" "sudo /opt/guard/bin/guard-setup uninstall takes away what was put in place" "and how to take away the rest"
md_no "$md_run" '^runs: ' "with none of its services running, though guardd-linux had started"
for md_u in guardd-linux.service guard-dns.service guard-analyse.service guard-ssh-agent-1000.service; do
	has "$md_run" "disable --now $md_u" "$md_u is stopped and disabled"
done
has "$md_run" "--global disable guard-bus-proxy.socket" "and the bus proxy no longer starts at a login"
has "$md_run" "--global disable guard-notify.service" "nor the notifier"
has "$md_run" "differs: polkit absent" "polkit's rule, which could refuse everyone, goes"
has "$md_run" "differs: pins" "and Guard's programs in the kernel end"
md_run=$(md_case : 'mend_begin; md_new good; md_mute=yes')
has "$md_run" "whether Guard is off IS NOT KNOWN" "a systemd that does not answer: Guard is not said to be off"
has "$md_run" "guardd-linux.service: systemctl is-active says" "and each service is named, with what it said"
md_no "$md_run" 'GUARD IS OFF' "never that it is"
md_no "$md_run" 'differs: pins\|differs: polkit absent' "and polkit's rule and Guard's programs in the kernel stay, as a guardd-linux that may run needs them"
has "$(md_case : 'GUARD_PACKAGE_RECORD=yes; mend_begin; md_new broken')" "sudo dpkg --configure guard turns it on" "in the package's own install, the package's command is named"
has "$(md_case : 'mend_begin; md_new broken')" " install --some-choice turns it on; " "else the command that failed"

md_run=$(md_case "$md_ran" "mend_begin; md_new good")
has "$md_run" "the Guard that ran before is put back, and runs. Its programs, services and settings are as they were" "an upgrade that ends before its restart says that the old one runs"
has "$md_run" "pid 100; version old
all as it was" "never stopped, each of its files put back, no service or account changed"
md_no "$md_run" 'disable --now' "and nothing is turned off"
md_no "$md_run" '/was-' "the copies kept for it are removed"
md_run=$(md_case "$md_ran" "mend_begin; md_new broken; $md_start")
has "$md_run" "the Guard that ran before is put back, and runs. Its programs" "an upgrade whose guardd-linux does not start puts the old one back, and starts it"
has "$md_run" "pid 102; version old
all as it was" "with all of its files"
# Every part an upgrade may take away, or put in where there was none.
md_undo='undo_dns; gone "$BIN/guard-dns"; undo_analyse; gone "$BIN/guard-analyse"; undo_agent_of 1000; undo_bus_proxy; gone "$BUS_PROXY_FILE"; gone "$PROFILE"; md_conf network off; md_conf ssh_agent no'
md_run=$(md_case "$md_ran" "mend_begin; $md_undo; echo 'guardd-linux broken' > \"\$BIN/guardd-linux\"; $md_start")
want "$(printf '%s\n' "$md_run" | grep '^guard-setup:   - ')" "guard-setup:   - the keys loaded into Guard's SSH agent, which started again: ssh-add, from your own terminal" "one that turned the forwarder, the analyser, the SSH agent and the bus proxy off"
has "$md_run" "all as it was" "has them back, with their accounts, and each runs and is enabled"
md_run=$(md_case "$md_undo; : > \"\$md_calls\"; $md_ran; rm \"\$un_dir/on/\"guard-[das]* \"\$un_dir/enabled/\"guard-[das]*" "mend_begin; (make_dns_account && make_agent_account 1000); mend_agent=1000; md_new broken; mend_agent=no; $md_ran; $md_start")
has "$md_run" "all as it was" "one that put them in has them taken away again"
has "$md_run" "--global disable guard-bus-proxy.socket" "the bus proxy's start at a login too"
md_run=$(md_case "$md_ran; rm \"\$un_dir/enabled/\$DNS_UNIT\"" "mend_begin; systemctl enable \"\$DNS_UNIT\"; md_new broken; $md_start")
has "$md_run" "all as it was" "one that turned on a service root had turned off turns it off again"
md_run=$(md_case "$md_ran; rm \"\$NOTIFY_WANTS\" \"\$BUS_PROXY_WANTS\"" "mend_begin; systemctl --global enable \"\$NOTIFY_UNIT\"; systemctl --global enable \"\$BUS_PROXY_SOCKET_UNIT\"; md_new broken; $md_start")
has "$md_run" "all as it was" "and so with the notifier and the bus proxy, off for every account"
md_run=$(md_case "$md_ran; rm \"\$NOTIFY_WANTS\" \"\$BUS_PROXY_WANTS\"" "mend_begin; md_new broken; $md_start")
has "$md_run" "all as it was" "which a run that had not turned them on leaves off"
md_run=$(md_case "$md_ran; md_conf git_helper yes" "mend_begin; mend_choosing=yes; git_helper=yes; echo gitconfig_1_file=/home/dev/.gitconfig > \"\$HELPER_RESTORE\"; md_new broken; $md_start")
has "$md_run" "  - /home/dev/.gitconfig, which names the git helper now: an uninstall puts it back" "the git configuration of an account that had none changed before is named"
has "$(md_case "$md_ran; md_conf git_helper yes" "mend_begin; mend_choosing=yes; git_helper=yes; printf 'gitconfig_1_file=/a\ngitconfig_2_file=/home/dev/.config/git/config\n' > \"\$HELPER_RESTORE\"; md_new broken; $md_start")" "  - /home/dev/.config/git/config, which names the git helper now" "and its second file"
md_run=$(md_case "$md_ran; sed /^git_helper=/d \"\$CONF\" > \"\$un_dir/none\"; cat \"\$un_dir/none\" > \"\$CONF\"" "mend_begin; mend_choosing=yes; git_helper=yes; md_new broken; $md_start")
has "$md_run" "what the git helper changes of this machine, which this run turned on, or began to, as any upgrade does where no choice was recorded" "a protection that was not refused before is said to be on"
md_no "$md_run" 'to put back what\|no-git-helper' "with no command that would turn it off"
# Off for every account, and run by ann's own choice.
md_own='rm "$NOTIFY_WANTS" "$BUS_PROXY_WANTS"; user_managers() { echo ann; echo ben; }; printf "ann@ %s\n" "$NOTIFY_UNIT" "$BUS_PROXY_SOCKET_UNIT" > "$un_dir/own"'
md_run=$(md_case "$md_ran; $md_own" "mend_begin; for md_a in ann ben; do printf '%s@ %s\n' \$md_a \"\$NOTIFY_UNIT\"; done > \"\$un_dir/own\"; systemctl --global enable \"\$NOTIFY_UNIT\"; systemctl --global enable \"\$BUS_PROXY_SOCKET_UNIT\"; md_new broken; $md_start")
has "$md_run" "--user -M ben@ stop guard-notify.service" "the notifier this run started for an account is stopped"
has "$md_run" "--user -M ben@ stop guard-bus-proxy.socket guard-bus-proxy.service" "and the bus proxy"
md_no "$md_run" '--user -M ann@ stop' "but neither where the account ran it before"
md_own2='printf "ann@ %s restarting\n" "$NOTIFY_UNIT" "$BUS_PROXY_SOCKET_UNIT" > "$un_dir/own"'
md_no "$(md_case "$md_ran; $md_own; $md_own2" "mend_begin; for md_a in ann ben; do printf '%s@ %s\n' \$md_a \"\$NOTIFY_UNIT\"; done > \"\$un_dir/own\"; systemctl --global enable \"\$NOTIFY_UNIT\"; md_new broken; $md_start")" '--user -M ann@ stop' "nor where it was between two restarts"
has "$md_run" "--user -M ann@ try-restart guard-notify.service" "whose notifier runs the program put back"
has "$md_run" "--user -M ann@ try-restart guard-bus-proxy.service" "and whose bus proxy does"
md_run=$(md_case "$md_ran; md_conf git_helper yes; echo gitconfig_1_file=/home/dev/.gitconfig > \"\$HELPER_RESTORE\"" "mend_begin; mend_choosing=yes; git_helper=yes; md_new broken; $md_start")
md_no "$md_run" '.gitconfig' "and one changed by an earlier install is not"
md_run=$(md_case "$md_ran; put() { case \$2 in */guard-dns) die no room ;; *) cat \"\$1\" > \"\$2\" ;; esac; }; useradd() { return 1; }" "mend_begin; $md_undo; md_new broken; $md_start")
has "$md_run" "and runs. NOT put back:" "what cannot be put back is said"
has "$md_run" "  - /opt/guard/bin/guard-dns, which is the new one or none" "a file by its path"
has "$md_run" "  - the account guard-dns, which guard-dns.service runs as" "an account by its name"
md_no "$md_run" 'as they were' "and nothing says that all is as it was"
md_run=$(md_case "$md_ran; put() { case \$2 in */guardd-linux) die no room ;; *) cat \"\$1\" > \"\$2\" ;; esac; }" "mend_begin; md_new good")
has "$md_run" "the Guard that ran before is ONLY PARTLY put back, and runs. NOT put back:" "with guardd-linux itself not back, it is not said that the Guard before is"
has "$md_run" "  - /opt/guard/bin/guardd-linux, which is the new one or none; the one before is kept until the machine restarts: /run/was-guardd-linux" "its copy is named"
want "$(printf '%s\n' "$md_run" | grep -c '/run/was-guardd-linux$')" 2 "and is still there, as the case finds it"
md_run=$(md_case "$md_ran; md_dead=\$DNS_UNIT" "mend_begin; md_new broken; $md_go; for md_u in \"\$DNS_UNIT\" \"\$(agent_unit_of 1000)\"; do systemctl restart \"\$md_u\"; done")
has "$md_run" "  - guard-dns.service, which does not run: sudo systemctl restart guard-dns.service" "a service that does not start again is named, with the command"
has "$md_run" "  - the keys loaded into Guard's SSH agent, which started again: ssh-add" "and the keys an agent started again has lost"
md_no "$md_run" 'ONLY PARTLY\|/was-' "with every file back, it is not called partly back, and no copy stays"
md_run=$(md_case "$md_ran" "mend_begin; md_new good; mend_choosing=yes; bind_tools=yes; md_conf bind_tools yes; session_bus=told")
has "$md_run" "  - what --bind-tools changes of this machine, which this run turned from no to yes, or began to" "a choice whose changes are not undone is named"
has "$md_run" "with FOLDER the one Guard was installed from, sudo sed -i -e 's|^bind_tools=.*|bind_tools=no|' /etc/guard-linux/setup.conf && sudo sh FOLDER/guard-setup.sh upgrade --programs FOLDER" "with the commands that make the old choices again, from a folder that upgrade takes"
has "$md_run" "differs: bind_tools=yes" "and setup.conf says what the machine is set for"
md_no "$md_run" 'differs: traces' "but keeps every other choice"
md_choice="mend_begin; md_new good; mend_choosing=yes; bind_tools=yes; md_conf bind_tools yes"
has "$(md_case "$md_ran; mkdir -p \"\$programs\"; : > \"\$programs/guard-setup.sh\"" "$md_choice")" "/setup.conf && sudo sh /programs/guard-setup.sh upgrade --programs /programs" "the folder of this run, where its setup script is there"
md_pkg='mkdir -p "${PACKAGE_RECORD%/*}" "${PACKAGE_SETUP%/*}"; : > "$PACKAGE_RECORD"; : > "$PACKAGE_SETUP"'
has "$(md_case "$md_ran; $md_pkg" "$md_choice")" "/setup.conf && sudo sh /usr/lib/guard/guard-setup.sh upgrade --programs /usr/lib/guard" "or the package's"
md_run=$(md_case "$md_ran" "mend_begin; md_new good; $md_start")
has "$md_run" "The guardd-linux it put in place runs and guards" "one that fails after its restart leaves the new one, which guards"
has "$md_run" "pid 101; version good" "as it was put"
md_run=$(md_case "$md_ran" "mend_begin; md_new slow; $md_start")
has "$md_run" "is alive and STILL STARTING, so it is left to go on" "a new guardd-linux that is slow is left to start"
has "$md_run" "pid 101; version slow" "and never taken back, since a session could have made it slow"
has "$md_run" "Should it never start: sudo sh FOLDER/guard-setup.sh upgrade --programs FOLDER, with the folder of the version before, goes back to that one, and sudo systemctl disable --now guardd-linux turns Guard off" "but how to go back is said"
has "$(md_case "$md_ran; $md_pkg" "mend_begin; md_new slow; $md_start")" "Should it never start: sudo dpkg --install FILE, with the package file of the version before," "by the package where that installed it"
has "$(md_case "$md_ran; echo 'guardd-linux slow' > \"\$BIN/guardd-linux\"" "mend_begin; md_new slow; $md_start")" "Should it never start: with FOLDER the one Guard was installed from, sudo sed -i " "by the choices of before where the program is the same"
md_run=$(md_case "$md_ran; echo 'guardd-linux slow' > \"\$BIN/guardd-linux\"; echo begun=1 > \"\$STARTS\"" "mend_begin; md_new slow; $md_start")
has "$md_run" "with the folder of the last version that started, goes back to that one" "a second run over one that hangs does not call that one the way back"
md_no "$md_run" "the choices of before\|the version before" "nor its choices"
has "$(md_case "$md_ran; echo 'guardd-linux slow' > \"\$BIN/guardd-linux\"; md_conf traces off" "mend_begin; md_new slow; $md_start")" "Should it never start: sudo systemctl disable --now guardd-linux turns Guard off" "with the same program and the same choices, only how to turn it off"
has "$(md_case : "mend_begin; md_new slow; $md_go; mend_kept=no; mending=new")" "Should it never start: sudo systemctl disable --now guardd-linux turns Guard off" "and with none before, only how to turn it off"
has "$(md_case "$md_ran" "mend_begin; md_new slow; $md_go; echo begun=2 > \"\$STARTS\"")" "pid 102; version old" "one that has begun again since is taken back"
has "$(md_case "$md_ran" "mend_begin; md_new good; $md_start; echo 300 > \"\$un_dir/pid\"")" "the Guard that ran before is put back, and runs" "and so is one another process runs in place of"
md_run=$(md_case "$md_ran; echo 'guardd-linux broken' > \"\$BIN/guardd-linux\"" "mend_begin; md_new broken; $md_start")
has "$md_run" "HAS NOT STARTED AGAIN, so nothing holds an agent" "where the old one does not start either, that is said"
md_no "$md_run" "^disable\|GUARD IS OFF" "and it is not turned off"
has "$(md_case "$md_ran; echo 'guardd-linux slow' > \"\$BIN/guardd-linux\"" "mend_begin; md_new broken; $md_start")" "is put back and IS STILL STARTING" "nor called on while it starts"
has "$(md_case "$md_ran" "mend_begin; md_new broken; $md_go; md_mute=yes")" "whether it runs IS NOT KNOWN" "nor anything where systemd does not answer"
has "$(md_case "$md_ran; echo 'guardd-linux silent' > \"\$BIN/guardd-linux\"; echo ExecStart=x > \"\$UNIT_FILE\"; journalctl() { echo 'guardd-linux: started in 5 ms'; }" "mend_begin; md_new broken; $md_start")" "is put back, and runs. Its" "one from before the starts file is known by its journal"
has "$(md_case "$md_ran; echo begun=7 > \"\$STARTS\"" "mend_begin; md_new good")" "pid 101; version old" "one whose starts were failing is put back and started again"
md_run=$(md_case "$md_ran; echo begun=1 > \"\$STARTS\"" "mend_begin; md_new good")
has "$md_run" "IS STILL STARTING" "one still starting"
has "$md_run" "pid 100; version old" "is let go on"
md_run=$(md_case "$md_ran; echo activating | tee \"\$un_dir/on/\$UNIT\" > \"\$un_dir/on/\$DNS_UNIT\"; rm \"\$BIN/guard\" \"\$BIN/guard-setup\" \"\$un_dir/enabled/\$UNIT\"" "mend_begin; md_new broken; $md_start")
has "$md_run" "the Guard that ran before is put back, and runs" "one that systemd was starting, with a program missing, counts as one"
has "$md_run" "all as it was" "and the program stays missing, and a service that was starting is started"
md_run=$(md_case "$md_ran; rm \"\$un_dir/on/\$UNIT\"" "mend_begin; md_new broken; $md_start")
has "$md_run" "is put back, not running, as it was before this run" "one stopped by hand, but on at the next start of the machine, is put back so"
has "$md_run" "all as it was" "stopped, and enabled"
md_run=$(md_case "$md_ran; md_kill=yes" "mend_begin; md_new broken; $md_start")
has "$md_run" "the Guard that ran before is put back, and runs" "a signal while the old one is put back does not stop that"
has "$md_run" "all as it was" "nor leave it half done"
md_run=$(md_case "$md_ran" "mend_begin; md_new good; $md_start; mending=no")
md_no "$md_run" 'this run ended' "a fault after the last step undoes nothing"
md_run=$(md_case "$md_ran" 'cat() { case $1 in */bin/*) return 1 ;; *) command cat "$@" ;; esac; }; mend_begin')
has "$md_run" "so nothing is changed" "with no room for the copies, nothing is changed"
md_no "$md_run" "this run ended\|disable" "and Guard runs on"
want "$(as_typed 'a b' --x=1 '')" " 'a b' --x=1 ''" "the command to run again is quoted as it has to be typed"
# Where install_all takes each state, whose steps no host can run.
md_at() { sed -n '/^install_all() {$/,/^}$/p' "$here/guard-setup.sh" | grep -n -e "$1" | head -n 1 | cut -d: -f1; }
md_order=$(for md_w in '^	mend_begin$' 'write_conf ' 'mend_choosing=yes' 'apply_bind_tools' 'restart_daemon ' 'start_analyse' '^	mending=new$' '^	remote_last$' '^	mending=no$' '^}$'; do md_at "$md_w"; done | tr '\n' ' ')
want "$(printf '%s\n' $md_order | sort -n | tr '\n' ' ')$(printf '%s\n' $md_order | wc -l | tr -d ' ')" "${md_order}10" "install_all keeps what worked before it writes anything, and says it is done only after its last step"

echo "== the commands that make the choices of before again, run"
# wb_case WAS NOW: a machine whose setup.conf holds the lines WAS, ~ between
# them, and a run that records the lines NOW and leaves a guardd-linux that
# hangs; then the printed commands, run by a shell. What each says is the
# lines of setup.conf that differ from an upgrade of that machine with no such
# run between. An upgrade's work on the machine itself is left out.
wb_case() {
	(
		un_sandbox
		sudo() { "$@"; }
		sed() {
			[ "$1" = -i ] || { command sed "$@"; return; }
			shift
			for wb_f in "$@"; do :; done
			case $wb_f in "$un_dir"/*) ;; *) echo "sed -i outside the stand-in: $wb_f" && return 1 ;; esac
			command sed "$@" > "$un_dir/edited" && cat "$un_dir/edited" > "$wb_f"
		}
		sh() {
			[ "$1 $2" = "$programs/guard-setup.sh upgrade" ] || return 1
			shift 2
			(cmd_upgrade "$@")
		}
		for wb_f in preflight_install say_lacks from_ssh_why check_programs check_places check_handlers find_developer say_developer note_before package_record last_screen; do eval "$wb_f() { :; }"; done
		install_all() {
			ssh_protection_rec=$ssh_protection
			bus_account=$(conf_value bus_account)
			write_conf "$bind_tools" "$ssh_agent" "$git_helper"
		}
		wb_lines() {
			printf '%s\n' "$1" | tr '~' '\n' > "$un_dir/lines"
			while IFS= read -r wb_l; do
				wb_k=${wb_l%%=*}
				grep -v "^${wb_k#-}=" "$CONF" > "$un_dir/edited"
				[ "$wb_k" != "${wb_k#-}" ] || printf '%s\n' "$wb_l" >> "$un_dir/edited"
				cat "$un_dir/edited" > "$CONF"
			done < "$un_dir/lines"
		}
		programs=$un_dir/programs
		mkdir -p "$programs"
		: > "$programs/guard-setup.sh"
		mend_kept=yes
		mend_started=yes
		(cmd_upgrade --programs "$programs") > /dev/null
		wb_lines "$1"
		cat "$CONF" > "$(was_file conf)"
		cat "$BIN/guardd-linux" > "$(was_file guardd-linux)"
		(cmd_upgrade --programs "$programs") > "$un_dir/said" 2>&1 || cat "$un_dir/said"
		sort "$CONF" > "$un_dir/want"
		cat "$(was_file conf)" > "$CONF"
		wb_lines "$2"
		wb_text=$(way_back)
		wb_do=${wb_text%% makes the choices of before again, and *}
		[ "$wb_do" != "$wb_text" ] || { echo "no command: $wb_text" && return; }
		eval "$wb_do" > "$un_dir/said" 2>&1 || cat "$un_dir/said"
		sort "$CONF" | diff "$un_dir/want" - && echo "as before"
	)
}
wb_seen=""
while IFS='#' read -r wb_was wb_now; do
	want "$(wb_case "$wb_was" "$wb_now")" "as before" "$wb_now goes back to $wb_was"
	wb_seen="$wb_seen~$wb_was"
done << 'EOF'
network=off~remote=off~network_agents=told#network=on~remote=refused~network_agents=refused
network=off~network_agents=refused#network=on~network_agents=told
network=told~network_agents=refused~network_remote=off#network=off~network_agents=told~network_remote=told
network=on~network_hosts=npm=a.example pypi=b.example#network=on~network_hosts=npm=c.example
network=off~network_hosts=#network=on~network_hosts=npm=c.example
bind_tools=yes#bind_tools=no
bind_tools=no#bind_tools=yes
ssh_agent=no#ssh_agent=1000
ssh_agent=1000#ssh_agent=no
ssh_agent=unnamed#ssh_agent=no
git_helper=no~ssh_protection=no#git_helper=yes~ssh_protection=yes
git_helper=yes~ssh_protection=yes#git_helper=no~ssh_protection=no
-git_helper=~-ssh_protection=#git_helper=no~ssh_protection=no
session_bus=refused#session_bus=told
remote=told#remote=off
exposed=refused~listing_interval_s=30#exposed=off~listing_interval_s=60
exposed=off#exposed=told
root_sockets=all#root_sockets=told
content=told~handlers=a-b=own:/usr/bin/a c=child:/opt/c+d#content=off~handlers=
content=off~handlers=#content=refused~handlers=a=own:/usr/bin/a
tripwire=paused~tripwire_threshold=7~tripwire_window_s=60#tripwire=off~tripwire_threshold=5~tripwire_window_s=600
path_lookalike=told#path_lookalike=refused
log_level=all#log_level=decisions
analyse=on~analyse_model=a/b:7b~analyse_server_user=ollama~analyse_server_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#analyse=off~analyse_model=~analyse_server_user=~analyse_server_sha256=
analyse=on~analyse_detectors=discovery_burst=told#analyse=on~analyse_detectors=discovery_burst=off
analyse=on~analyser_action=told~analyser_hold=staging~analyser_per_day=5#analyse=on~analyser_action=off~analyser_hold=~analyser_per_day=3
analyse=off#analyse=on
traces=off#traces=refused
disguise=off#disguise=told
input=refused#input=told
history=off#history=told
session_tools=off#session_tools=told
device_capture=refused~device_raw=told#device_capture=told~device_raw=refused
volumes=told~volume_list=/media/a /mnt/b,c~volume_own=/mnt/own#volumes=off~volume_list=~volume_own=
volumes=off~volume_list=#volumes=told~volume_list=/media/a
bpf_attach=refused~bpf_signals=refused~bpf_guard_files=refused~bpf_guard_signals=refused#bpf_attach=off~bpf_signals=off~bpf_guard_files=off~bpf_guard_signals=off
bpf_exec_by_fd=told~bpf_hidden_attributes=told~bpf_trace_programs=told#bpf_exec_by_fd=off~bpf_hidden_attributes=off~bpf_trace_programs=off
system_secrets=told#system_secrets=refused
bus_account=1000#bus_account=1001
EOF
for wb_k in $(un_sandbox && sed -n 's/^\([a-z0-9_]*\)=.*/\1/p' "$CONF"); do
	[ "$wb_k" != decision_dir_made ] || continue
	case $wb_seen in *"~$wb_k="*) ;; *) bad "no case takes $wb_k back" ;; esac
done
has "$(wb_case "log_level=it's" "log_level=all")" "no command: no command can put back every choice; in /" "a value no command can carry: none is printed"
for wb_v in 'a|b' 'a&b' 'a\b' 'a"b' 'a$b'; do
	has "$(wb_case "log_level=$wb_v" "log_level=all")" "no command: no command can put back every choice; in /" "nor for $wb_v, which sed or a shell would read"
done
has "$(wb_case "log_level=it's~history=off" "log_level=all~history=told")" "/setup.conf, before this run: log_level was it's, history was off; and sudo systemctl disable --now" "but each setting is named, with what it was"

echo "== an install again keeps every setting it is not given"
# ki_run ARGS...: an install in the stand-in machine, as dev runs it by sudo,
# its work on the machine itself left out; what it said is in said, and the
# record after it is printed.
ki_run() {
	(cmd_install --programs "$programs" "$@") > "$un_dir/said" 2>&1 || cat "$un_dir/said"
	cat "$CONF" 2> /dev/null
}
# ki_diff BEFORE: the record's lines now that are not among BEFORE's.
ki_diff() { printf '%s\n' "$1" | diff - "$CONF" | sed -n 's/^> //p' | tr '\n' '~'; }
ki_box() {
	un_sandbox
	rm "$CONF"
	getent() { case "$2" in dev | 1000) echo "dev:x:1000:1000::/home/dev:/bin/sh" ;; eve | 1001) echo "eve:x:1001:1001::/home/eve:/bin/sh" ;; *) return 1 ;; esac; }
	for ki_f in preflight_install say_lacks check_programs check_analyse check_places check_handlers find_developer note_before package_record last_screen; do eval "$ki_f() { :; }"; done
	from_ssh_why() { :; }
	home_volume() { echo /home; }
	install_all() {
		ssh_protection_rec=$ssh_protection
		bus_account=$(conf_value bus_account)
		[ "${dev_named:-no}" != yes ] || bus_account=$dev_uid
		[ -z "$analyse_server_file" ] || analyse_server_sha256=$an_hex
		write_conf "$bind_tools" "$ssh_agent" "$git_helper"
	}
	programs=$un_dir/programs
	mkdir -p "$programs"
	: > "$programs/guard-analyse"
	: > "$programs/guard-analyse.service"
	SUDO_USER=dev
	SUDO_UID=1000
}
# ki_case SET HAS OTHER: an install with the options SET records the lines HAS,
# ~ between them; then one with OTHER changes its own line alone; one with
# nothing, run by eve, changes none; and the two say what they kept.
ki_case() {
	(
		ki_box
		ki_run $1 > "$un_dir/first"
		printf '%s\n' "$2" | tr '~' '\n' > "$un_dir/lines"
		grep -v -x -F -f "$un_dir/first" "$un_dir/lines" && echo "is not recorded by $1"
		ki_was=$(cat "$CONF")
		ki_run $3 > /dev/null
		ki_got=$(ki_diff "$ki_was")
		[ "$ki_got" = "$4~" ] || echo "$3 changed: $ki_got"
		ki_was=$(cat "$CONF")
		SUDO_USER=eve SUDO_UID=1001
		ki_run > /dev/null
		ki_got=$(ki_diff "$ki_was")
		[ -z "$ki_got" ] || echo "an install with no option changed: $ki_got"
		case " $1 " in " --developer "*) return ;; esac
		ki_said=$(grep "^Kept from before, and not the usual setting: " "$un_dir/said")
		case $ki_said in *" ${5:-$1}"[,.]*) ;; *) echo "said: $ki_said" ;; esac
	)
}
ki_seen="~" ki_opts=" "
while IFS='#' read -r ki_set ki_has ki_words; do
	ki_other="--disguise off" ki_line=disguise=off
	case $ki_set in *--disguise*) ki_other="--history off" ki_line=history=off ;; esac
	want "$(ki_case "$ki_set" "$ki_has" "$ki_other" "$ki_line" "$ki_words")" "" "$ki_set is kept by an install that gives $ki_other, and by one that gives nothing"
	ki_seen="$ki_seen$ki_has~"
	ki_opts="$ki_opts$ki_set "
done << 'EOF'
--bind-tools#bind_tools=yes
--no-ssh-agent#ssh_agent=no
--no-ssh-protection#ssh_protection=no
--no-git-helper#git_helper=no
--session-bus refused#session_bus=refused
--remote-sessions refused#remote=refused
--exposed-sessions refused --listing-interval-s 30#exposed=refused~listing_interval_s=30#--exposed-sessions refused, --listing-interval-s 30
--root-sockets all#root_sockets=all
--content-sessions told --handler a=own:/usr/bin/a --handler b=child:/usr/bin/b#content=told~handlers=a=own:/usr/bin/a b=child:/usr/bin/b#--content-sessions told, --handler a=own:/usr/bin/a, --handler b=child:/usr/bin/b
--tripwire paused --tripwire-threshold 7 --tripwire-window-s 60#tripwire=paused~tripwire_threshold=7~tripwire_window_s=60#--tripwire-threshold 7, --tripwire-window-s 60
--tripwire off#tripwire=off
--path-lookalike told#path_lookalike=told
--log-level all#log_level=all
--log-level decisions --analyse off#log_level=decisions~analyse=off#--analyse off
--log-level sessions --analyse off#log_level=sessions~analyse=off#--log-level sessions
--analyse on --analyse-model m --analyse-server-user svc --analyse-server-file /opt/m#analyse=on~analyse_model=m~analyse_server_user=svc~analyse_server_sha256=abababababababababababababababababababababababababababababababab#--analyse-model m
--analyse-detector staging=told#analyse_detectors=discovery_burst=told staging=told#--analyse-detector discovery_burst=told, --analyse-detector staging=told
--analyser-action told --analyser-hold staging --analyser-per-day 5#analyser_action=told~analyser_hold=staging~analyser_per_day=5#--analyser-action told, --analyser-hold staging, --analyser-per-day 5
--network off#network=off
--network-agents refused --network-remote off#network_agents=refused~network_remote=off#--network-agents refused, --network-remote off
--input refused#input=refused
--history off#history=off
--session-tools off#session_tools=off
--device-capture refused#device_capture=refused
--device-raw off#device_raw=off
--system-secrets told#system_secrets=told
--traces off#traces=off
--disguise off#disguise=off
--volume /media/a --volume /mnt/b --volume-own /mnt/own#volume_list=/media/a /mnt/b~volume_own=/mnt/own#--volume /media/a, --volume /mnt/b, --volume-own /mnt/own
--volumes off#volumes=off
--attach told#bpf_attach=told
--signals told#bpf_signals=told
--guard-files told#bpf_guard_files=told
--guard-signals told#bpf_guard_signals=told
--exec-by-fd told#bpf_exec_by_fd=told
--hidden-attributes told#bpf_hidden_attributes=told
--trace-programs told#bpf_trace_programs=told
--developer eve#bus_account=1001~ssh_agent=1001
EOF
# No setting recorded and no option install takes is without a case, but what
# is no setting, and what turns one back.
ki_found=$(un_sandbox && sed -n 's/^\([a-z0-9_]*\)=.*/\1/p' "$CONF")
has "$ki_found" bind_tools "the settings recorded are found"
for ki_k in $ki_found; do
	case $ki_k in decision_dir_made | network_hosts) continue ;; esac
	case $ki_seen in *"~$ki_k="*) ;; *) bad "no case keeps $ki_k" ;; esac
done
ki_found=$(sed -n '/^install_choices() {$/,/^}$/p' "$here/guard-setup.sh" | sed -n 's/^		\(--[a-z|  -]*\)).*/\1/p' | tr -d '|')
has "$ki_found" --tripwire "the options install takes are found"
for ki_k in $ki_found; do
	case $ki_k in --programs | --remote-over-ssh | --canaries | --no-canaries | --no-volume | --no-volume-own | --no-bind-tools | --ssh-agent | --ssh-protection | --git-helper) continue ;; esac
	case $ki_opts in *" $ki_k "*) ;; *) bad "no case keeps what $ki_k sets" ;; esac
done
# Each opposite turns its setting back, and no other.
while IFS='#' read -r ki_set ki_back ki_has; do
	want "$(ki_box; ki_run $ki_set --traces off > /dev/null; ki_was=$(cat "$CONF"); ki_run $ki_back > /dev/null; ki_diff "$ki_was")" "$ki_has~" "$ki_back after $ki_set"
done << 'EOF'
--bind-tools#--no-bind-tools#bind_tools=no
--no-ssh-agent#--ssh-agent#ssh_agent=1000
--no-ssh-protection#--ssh-protection#ssh_protection=yes
--no-git-helper#--git-helper#git_helper=yes
EOF
# The table guard get is built with: each option records what it says, and an
# install with none records each usual value.
st_usual=$(ki_box; ki_run) st_n=0
while IFS=$(printf '\t') read -r st_on st_name st_value st_is st_key st_stored st_opt st_says; do
	[ "$st_on" = linux ] || continue
	st_n=$((st_n + 1))
	[ "$st_stored" != UID ] || st_stored=1000
	want "$(ki_box; ki_run $st_opt | grep "^$st_key=")" "$st_key=$st_stored" "guard get's $st_name $st_value: $st_opt records it"
	[ "$st_is" != usual ] || want "$(printf '%s\n' "$st_usual" | grep "^$st_key=")" "$st_key=$st_stored" "and an install with no option does"
done < "$here/../../crates/guard/src/settings.tsv"
want "$st_n" 24 "every value of the table on Linux was tried"
want "$(ki_box; ki_run --analyse off | grep "^log_level=")" "log_level=decisions" "with the analyser off, the usual detail of the log is as the table says"
want "$(ki_box; ki_run > /dev/null; grep "^Kept" "$un_dir/said"; ki_run > /dev/null; grep "^Kept" "$un_dir/said")" "" "usual settings alone: nothing is said of what was kept"
want "$(ki_box; ki_run --traces told > /dev/null; grep "^Kept" "$un_dir/said"; ki_run --traces off > /dev/null; grep "^Kept" "$un_dir/said")" "" "nor of a setting the install itself is given"
has "$(ki_box; ki_run --traces told > /dev/null; ki_run > /dev/null; cat "$un_dir/said")" "For the usual settings throughout, take Guard off, which deletes its logs and exceptions, then install it again." "and how to have the usual ones is said, with what it costs"
want "$(ki_box; ki_run --traces told > /dev/null; (cmd_upgrade --programs "$programs") 2>&1 | grep "^Kept")" "Kept from before, and not the usual setting: --traces told." "an upgrade names what it kept too"
want "$(ki_box; network_hosts="npm=a.example npm=b.example"; ki_run > /dev/null; unset network_hosts; ki_run > /dev/null; grep "^Kept" "$un_dir/said")" "Kept from before, and not the usual setting: network add npm=a.example, network add npm=b.example." "the hosts network add gave are named"
want "$(ki_box; ki_run > /dev/null; for ki_v in true false; do printf '{\n  "on": %s,\n}\n' "$ki_v" > "$REGISTER"; ki_run > /dev/null; grep "^Kept" "$un_dir/said"; done)" "Kept from before, and not the usual setting: --canaries." "decoys are named while they are on"
want "$(ki_box; ki_run > /dev/null; ki_was=$(cat "$CONF"); ki_run --traces off --no-ssh-agent --tripwire off > /dev/null; rm "$CONF"; ki_run > /dev/null; ki_diff "$ki_was")" "" "an install after an uninstall: every default"
want "$(ki_box; ki_run > /dev/null; sed 's/^ssh_agent=.*/ssh_agent=1001/' "$CONF" > "$un_dir/edited"; cat "$un_dir/edited" > "$CONF"; ki_was=$(cat "$CONF"); ki_run --developer dev > /dev/null; ki_diff "$ki_was")" "ssh_agent=1000~" "--developer names whose agent it is"
want "$(ki_box; ki_run > /dev/null; sed 's/^ssh_agent=.*/ssh_agent=1001/' "$CONF" > "$un_dir/edited"; cat "$un_dir/edited" > "$CONF"; ki_was=$(cat "$CONF"); ki_run > /dev/null; ki_diff "$ki_was")" "" "an agent made for another account than the developer's: kept"
ki_cut=$(ki_box; ki_run --traces off > /dev/null; grep -v '^bind_tools=' "$CONF" > "$un_dir/edited"; cat "$un_dir/edited" > "$CONF"; ki_was=$(cat "$CONF"); ki_run > "$un_dir/out"; head -n 1 "$un_dir/said"; ki_diff "$ki_was")
has "$ki_cut" "is damaged: it records no choice for --bind-tools" "a record cut short stops the install"
want "$(printf '%s\n' "$ki_cut" | wc -l | tr -d ' ')" 1 "and nothing is written"

echo "== set changes one setting and keeps every other"
want "$SETTINGS" "$(awk -F '\t' '$1 == "linux" { print $2, $3, $5, $6, $7 }' "$here/../../crates/guard/src/settings.tsv")" "the settings set knows are those of the table on Linux"
# se_ready: this script as the installed copy, and a guard that answers what
# answer holds while guardd-linux runs.
se_ready() {
	cp "$0" "$BIN/guard-setup"
	echo '{"observing":false,"settings":[]}' > "$un_dir/answer"
	printf '#!/bin/sh\n[ "$1 $2" = "get --json" ] && { [ ! -e "%s" ] || grep -q ^started= "%s"; } && cat "%s"\n' "$STARTS" "$STARTS" "$un_dir/answer" > "$BIN/guard"
	chmod 755 "$BIN/guard"
	flock() { return 0; }
	check_programs_installed() { :; }
}
# se_set NAME VALUE: set, as dev runs it by sudo; what it said is in said, and
# the lines of the record that changed are printed, with how it ended if not 0.
se_set() {
	se_conf=$(cat "$CONF")
	(cmd_set "$@") > "$un_dir/said" 2>&1 || echo "exit $?"
	ki_diff "$se_conf"
}
se_said() { sed "s#$un_dir##g" "$un_dir/said"; }
se_box() {
	ki_box
	ki_run > /dev/null
	se_ready
	# Every run here writes in the one folder.
	work_gone() { :; }
}
# Every value in the table's order, twice, so that each is set from another
# with every other setting at its last value.
se_got=$(
	se_box
	printf '%s\n%s\n' "$SETTINGS" "$SETTINGS" | while read -r se_n se_v se_rest; do echo "$se_n $se_v: $(se_set "$se_n" "$se_v")"; done
)
want "$se_got" "ssh-agent guard: 
ssh-agent own: ssh_agent=no~
git-login guard: 
git-login own: git_helper=no~
connections told: 
connections scripts: network=on~
connections off: network=off~
docker told: 
docker scripts: root_sockets=scripts~
docker all: root_sockets=all~
drives told: 
drives off: volumes=off~
records refused: 
records told: traces=told~
records off: traces=off~
searching told: 
searching paused: tripwire=paused~
searching stopped: tripwire=stopped~
searching off: tripwire=off~
analyser on: 
analyser off: analyse=off~analyse_detectors=~
log-detail sessions: 
log-detail decisions: log_level=decisions~
log-detail all: log_level=all~
ssh-agent guard: ssh_agent=1000~
ssh-agent own: ssh_agent=no~
git-login guard: git_helper=yes~
git-login own: git_helper=no~
connections told: network=told~
connections scripts: network=on~
connections off: network=off~
docker told: root_sockets=told~
docker scripts: root_sockets=scripts~
docker all: root_sockets=all~
drives told: volumes=told~
drives off: volumes=off~
records refused: traces=refused~
records told: traces=told~
records off: traces=off~
searching told: tripwire=told~
searching paused: tripwire=paused~
searching stopped: tripwire=stopped~
searching off: tripwire=off~
analyser on: analyse=on~analyse_detectors=discovery_burst=told~
analyser off: analyse=off~analyse_detectors=~
log-detail sessions: log_level=sessions~
log-detail decisions: log_level=decisions~
log-detail all: log_level=all~" "each setting to each of its values: its own line alone changes"
want "$(se_box; se_set records told; echo; cat "$un_dir/said")" "traces=told~
guard-setup: records is told now, and every other setting is kept" "and one line says so"
want "$(se_box; ki_run --tripwire paused > /dev/null; se_set searching paused; cat "$un_dir/said")" "guard-setup: searching was recorded as paused already. Guard runs with it, and no setting has changed" "one recorded already is put in place all the same, and said"
se_write() { write_conf "$bind_tools" "$ssh_agent" "$git_helper"; }
want "$(se_box; install_all() { say "made a thing"; say "NOTE: one thing more"; se_write; }; se_set records told > /dev/null; cat "$un_dir/said")" "guard-setup: NOTE: one thing more
guard-setup: records is told now, and every other setting is kept" "what the install notes is shown, and not each step of it"
want "$(se_box; install_all() { command sh -c 'kill -TERM $PPID'; bus_account=1000; se_write; }; se_set records told)" "traces=told~" "a signal does not cut it short"
want "$(se_box; install_all() { echo "${SUDO_USER:-no one} ${SUDO_UID:-}" > "$un_dir/asked"; bus_account=1000; se_write; }; SUDO_USER=eve SUDO_UID=1001; se_set records told > /dev/null; cat "$un_dir/asked")" "no one " "a change that needs no account is told none"
# se_git KEY: whether an install with git's login helper on looks at the
# developer's git settings, where set changes KEY, or with none, by itself.
se_git() {
	un_sandbox
	for se_f in keep_dumps_found groupadd helper_set group_unheld set_no_setid_dumps remove_old_lock; do eval "$se_f() { :; }"; done
	put() { put_changed=no; }
	change_gitconfig() { echo "looked at"; }
	SYSTEMD_SYSCTL=/bin/sh
	programs=$BIN
	echo "the helper" > "$GIT_HELPER"
	[ -z "$1" ] || setting=yes cs_key=$1
	apply_git_helper | grep -x "looked at"
}
want "$(se_git traces)" "" "a change to another setting leaves the developer's git settings alone"
want "$(se_git git_helper)" "looked at" "one to git-login does not"
want "$(se_git "")" "looked at" "nor does an install"
se_late() {
	install_all() { [ -e "$un_dir/late" ] || { : > "$un_dir/late" && die "a late step failed"; }; bus_account=1000; se_write; }
	cleanup() { say "NOTE: one thing more" && say "this run ended before its last step" && echo "a word of systemctl's"; } >&2
}
want "$(se_box; se_late; se_set records told; se_said)" "exit 1
guard-setup: NOTE: one thing more
guard-setup: NOTE: one thing more
guard-setup: records was not changed: a late step failed. What it was before is back, and Guard runs" "after one that failed, what each run noted as it ended is shown, and nothing else of it"
has "$(se_box; install_all() { :; }; se_set records told; se_said)" "exit 1
guard-setup: records is NOT told: /etc/guard-linux/setup.conf records refused" "a value the install did not record is not said to be so"
want "$(se_box; grep -v "^tripwire=" "$CONF" > "$un_dir/edited"; cat "$un_dir/edited" > "$CONF"; se_set records told; cat "$un_dir/said")" "exit 1
guard-setup: this Guard was installed by an earlier version, which recorded no tripwire, so changing one setting would settle others too. Nothing was changed: upgrade Guard first" "a record that lacks a setting: nothing is changed"

# se_as SSH_AGENT BUS_ACCOUNT: a record that names these accounts.
se_as() {
	sed -e "s/^ssh_agent=.*/ssh_agent=$1/" -e "s/^bus_account=.*/bus_account=$2/" "$CONF" > "$un_dir/edited"
	cat "$un_dir/edited" > "$CONF"
}
want "$(se_box; se_as unnamed ""; printf '%s\n' "$SETTINGS" | grep -v '^ssh-agent' | while read -r se_n se_v se_rest; do se_set "$se_n" "$se_v"; cat "$un_dir/said"; done | grep -e ssh_agent -e bus_account -e "NOT\b")" "" "where the install recorded no account, no other setting names one"
want "$(se_box; se_as unnamed ""; se_set ssh-agent own)" "ssh_agent=no~" "an SSH agent not made yet is turned off for good"
want "$(se_box; se_as unnamed ""; se_set ssh-agent guard)" "ssh_agent=1000~" "one is made for the account that asks, and nothing else is its"
want "$(se_box; se_as no 1000; SUDO_USER=eve SUDO_UID=1001; se_set ssh-agent guard)" "ssh_agent=1001~" "another account that asks has its own made, not the developer's"
for se_u in 0 "" 1002; do
	has "$(se_box; se_as no 1000; SUDO_USER="" SUDO_UID=$se_u; se_set ssh-agent guard; se_said)" "exit 1
guard-setup: no account of yours is known here, so no SSH agent was made and nothing was changed. Run this with sudo from your own account, or name one: sudo /opt/guard/bin/guard-setup ssh-agent enable --user NAME" "asked by uid ${se_u:-none}, no agent is made or said to be"
done
want "$(se_box; ki_run --no-git-helper > /dev/null; SUDO_USER=eve SUDO_UID=1001; se_set git-login guard; echo; se_said)" "git_helper=yes~
guard-setup: git-login is guard now for dev, and every other setting is kept
guard-setup: for the git of eve, from that account: git config --global credential.helper /opt/guard/bin/git-credential-guard" "git's login helper is said to be for the account it was set up for"
has "$(se_box; ki_run --no-git-helper > /dev/null; install_all() { se_write; say "warning: the git helper cannot bind yet:"; echo "guard-setup:   why"; say "made a thing"; }; se_set git-login guard; cat "$un_dir/said")" "guard-setup: warning: the git helper cannot bind yet:
guard-setup:   why
guard-setup: git-login is guard now" "a helper that cannot work yet is said, and why"
has "$(grep -n -A 1 "Node.js's flag, for an agent" "$here/guard-setup.sh")" '[ "${setting:-no}" = yes ] || {' "no setting's change touches Node.js's settings or the decoys"
want "$(se_box; ki_run --analyse off --log-level decisions > /dev/null; se_set analyser on)" "log_level=sessions~analyse=on~analyse_detectors=discovery_burst=told~" "the analyser turned on has the log keep what it reads"
want "$(se_box; ki_run --log-level all --tripwire paused > /dev/null; se_set analyser off)" "analyse=off~analyse_detectors=~" "and turned off leaves the log as it was"
# se_no ANSWER NAME VALUE: what set says where guard get answers ANSWER, and
# whether the record is as it was.
se_no() {
	(
		se_box
		printf '%s\n' "$1" > "$un_dir/answer"
		shift
		se_set "$@"
		sed "s#$un_dir##g" "$un_dir/said"
	)
}
for se_a in '{"hidden":"This runs inside a session, where the settings of Guard are not shown.","settings":[]}' ''; do
	for se_v in "records off" "x y"; do
		want "$(se_no "$se_a" $se_v)" "exit 1
guard-setup: Guard changes no setting from inside a session, nor while it is not running, so nothing was changed. Run this from your own terminal" "root in a session, or what may be one, changes nothing: $se_v, answered ${se_a:-nothing}"
	done
done
se_open='{"observing":false}'
want "$(id() { echo 1000; }; se_box; id() { echo 1000; }; se_set records off; cat "$un_dir/said")" "exit 1
guard-setup: run as root, through sudo" "an account that is not root changes nothing"
has "$(se_no "$se_open" records on)" "records takes no value on" "a value it does not take is refused, with nothing changed"
has "$(se_no "$se_open" trace off)" "trace takes no value off" "and a name it does not know"
has "$(se_no "$se_open" records)" "set takes a NAME and a VALUE" "and one with no value"
has "$(se_box; echo x >> "$BIN/guard-setup"; se_set records off; cat "$un_dir/said")" "run the installed copy" "another copy than the installed one changes nothing"
has "$(se_box; flock() { return 1; }; se_set records off; cat "$un_dir/said")" "another setting is being changed, so nothing was changed" "two changes at once: the second is refused"
want "$(se_box; flock() { command ls -l "$SET_LOCK" | cut -c1-10 > "$un_dir/lock"; }; se_set records off > /dev/null; cat "$un_dir/lock")" "-rw-------" "what is locked is a file only root can open, so no one else holds the lock"
# se_from: the folder set takes the programs from.
se_from() {
	cmd_install() { echo "$2" > "$un_dir/from"; }
	se_set records off > /dev/null
	sed "s#$un_dir##g" "$un_dir/from"
}
want "$(se_box; se_from)" /opt/guard/bin "the programs are those installed"
want "$(se_box; mkdir -p "${PACKAGE_RECORD%/*}" "${PACKAGE_SETUP%/*}"; : > "$PACKAGE_RECORD"; cp "$0" "$PACKAGE_SETUP"; se_from)" /usr/lib/guard "or the package's, which hold what a part turned off took away"
want "$(se_box; mkdir -p "${PACKAGE_RECORD%/*}" "${PACKAGE_SETUP%/*}"; : > "$PACKAGE_RECORD"; echo x > "$PACKAGE_SETUP"; se_from)" /opt/guard/bin "but not those of another version"
want "$(un_sandbox; programs=$BIN; check_programs_installed() { echo "the installed ones'"; }; check_programs)" "the installed ones'" "which are checked as installed, not as built"

echo "== set, with a guardd-linux that does not start, or with nothing to stand in for it"
# se_md: an install over the stand-in machine of md_case, whose guardd-linux
# does not start with the tripwire paused.
se_md() {
	for se_f in preflight_install say_lacks check_programs check_analyse check_places check_handlers find_developer note_before package_record last_screen; do eval "$se_f() { :; }"; done
	from_ssh_why() { :; }
	se_ready
	# The developer's account, whose SSH agent the record names.
	: > "$un_dir/accounts/1000"
	se_bad=broken
	md_word() { if [ -e "$un_dir/stuck" ] || grep -q "tripwire paused" "$UNIT_FILE"; then echo "$se_bad"; else echo old; fi; }
	# With the file late there, one that fails once its guardd-linux runs.
	install_all() {
		bus_account=$(conf_value bus_account)
		[ "${dev_named:-no}" != yes ] || bus_account=$dev_uid
		make_work
		mend_begin
		mend_choosing=yes
		write_conf "$bind_tools" "$ssh_agent" "$git_helper"
		if [ "$git_helper" = no ]; then
			rm -f "$GIT_HELPER"
		else
			[ "$(cat "$programs/git-credential-guard")" = "the helper" ] || die "no git-credential-guard in $programs"
		fi
		printf '# %s\nExecStart=guardd-linux --starts-file x\n# tripwire %s\n' "$MARK_TEXT" "$tripwire" > "$work/unit"
		cmp -s "$work/unit" "$UNIT_FILE" || {
			put "$work/unit" "$UNIT_FILE"
			restart_daemon || die "cannot start $UNIT"
			wait_started
			case $? in
			0) ;;
			2) die "guardd-linux is alive, but has not said within $START_WAIT s that it started" ;;
			*) die "guardd-linux did not start; its last words are above. And more" ;;
			esac
		}
		[ ! -e "$un_dir/late" ] || { rm "$un_dir/late" && die "a late step failed"; }
		mending=no
	}
	SUDO_USER=dev SUDO_UID=1000
	(cmd_install --programs "$BIN") > "$un_dir/first" 2>&1 || cat "$un_dir/first"
	: > "$md_calls"
}
se_run=$(md_case "$md_ran; se_md" "cmd_set searching stopped; exit 0")
has "$se_run" "guard-setup: searching is stopped now, and every other setting is kept
restart guardd-linux.service
runs: " "a value it starts with: one restart, and it runs"
se_run=$(md_case "$md_ran; se_md" "cmd_set searching paused")
has "$se_run" "guard-setup: searching was not changed: Guard did not start with it. What it was before is back, and Guard runs. journalctl -u guardd-linux has its last words
restart guardd-linux.service
restart guardd-linux.service
runs: " "a value it does not start with: the one before is back, and said"
has "$se_run" "all as it was" "with every file and service as it was"
se_run=$(md_case "$md_ran; se_md" "se_bad=slow; cmd_set searching paused")
has "$se_run" "guard-setup: searching was not changed: Guard did not start with it. What it was before is back, and Guard runs" "one that hangs with it is not left to hang"
has "$se_run" "all as it was" "and every file and service is as it was"
se_run=$(md_case "$md_ran; se_md; (undo_agent_of 1000) > /dev/null; md_conf ssh_agent unnamed; md_conf bus_account ''; : > \"\$md_calls\"" "cmd_set searching paused")
has "$se_run" "What it was before is back, and Guard runs" "with no account recorded the value before is back, and no false alarm given"
has "$se_run" "all as it was" "and no account is recorded"
se_run=$(md_case "$md_ran; se_md" ": > \"\$un_dir/late\"; cmd_set searching stopped")
has "$se_run" "guard-setup: searching was not changed: a late step failed. What it was before is back, and Guard runs" "a step that fails once Guard runs with the new value: the one before is back too"
has "$se_run" "all as it was" "recorded, and in guardd-linux's unit"
se_model='md_conf analyse on; md_conf analyse_model m; md_conf analyse_server_user llm; md_conf analyse_server_sha256 $(printf %064d 0); md_conf analyse_detectors staging=told'
has "$(md_case "$md_ran; se_md; $se_model" ": > \"\$un_dir/late\"; cmd_set analyser off")" "all as it was" "the analyser put back has its model and its detectors' states again"
se_run=$(md_case "$md_ran; se_md; md_conf git_helper yes; echo \"the helper\" > \"\$GIT_HELPER\"" ": > \"\$un_dir/late\"; (cmd_set git-login own); cat \"\$GIT_HELPER\"; exit 0")
has "$se_run" "What it was before is back, and Guard runs
the helper" "git's login helper, whose program a folder's install has nowhere else, is back after a change that failed"
has "$se_run" "all as it was" "and recorded as it was"
se_gone='printf "#!/bin/sh\necho --stand-in\n" > "$BIN/guardd-linux"; chmod 755 "$BIN/guardd-linux"; stand_in_start() { standing=yes; }'
has "$(md_case "$md_ran; se_md; $se_gone" "cmd_set searching paused")" "guard-setup: NOTE: what stood in for guardd-linux ended before guardd-linux said it started, so a session's reads may have been let through for a moment
guard-setup: searching was not changed: Guard did not start with it. What it was before is back" "a moment that went unguarded while the one before came back is said"
se_run=$(md_case "$md_ran; se_md" ": > \"\$un_dir/stuck\"; cmd_set searching paused")
has "$se_run" "HAS NOT STARTED AGAIN" "one that does not start with the one before either: what was said is shown"
has "$se_run" "guard-setup: searching MAY NOT BE AS IT WAS, AND GUARD MAY BE OFF: what was tried is above, and guard status says what runs" "and nothing says that it is back"
se_alone='printf "#!/bin/sh\necho --stand-in\n" > "$BIN/guardd-linux"; chmod 755 "$BIN/guardd-linux"; stand_in_start() { return 1; }; stand_in_end() { :; }'
se_run=$(md_case "$md_ran; se_md; $se_alone" "cmd_set searching stopped")
has "$se_run" "guard-setup: searching was not changed: Guard could not keep your files protected while it restarts, so it did not restart. What it was before is back, and Guard runs. To change it all the same, install Guard again with --tripwire stopped" "with nothing to stand in for it, nothing is restarted"
md_no "$se_run" '^restart' "so that no moment goes unguarded"
has "$se_run" "all as it was" "and every file is as it was"
has "$(md_case "$md_ran; se_md; $se_alone" "cmd_install --programs \"\$BIN\" --tripwire stopped; exit 0")" "NOTE: nothing could stand in for guardd-linux" "where an install goes on, and says so"

echo "== whose settings an upgrade keeps"
# ud_case UID ARGS...: an upgrade that eve, 1001, runs by sudo of an install
# that recorded UID, dev's being 1000: whom it names as the developer, whose
# bus proxy is heard and whose Node.js is set, by install_all's own lines for
# the last two.
ud_lines=$(sed -n '/^install_all() {$/,/^}$/p' "$here/guard-setup.sh" | grep -e 'ia_bus_' -e '^	*node_flag ')
ud_case() {
	(
		un_sandbox
		getent() { case "$2" in dev | 1000) echo "dev:x:1000:1000::/home/dev:/bin/sh" ;; eve | 1001) echo "eve:x:1001:1001::/home/eve:/bin/sh" ;; *) return 1 ;; esac; }
		for ud_f in preflight_install say_lacks from_ssh_why check_programs check_places check_handlers find_developer note_before package_record last_screen; do eval "$ud_f() { :; }"; done
		node_flag() { echo "node: $1"; }
		install_all() { eval "$ud_lines" && echo "bus: $bus_account"; }
		SUDO_USER=eve
		SUDO_UID=1001
		bus_account=$1
		write_conf no no no
		shift
		cmd_upgrade --programs /x "$@" | sed -n -e 's/^guard-setup: the \(developer: [^,]*, by [^,]*\).*/\1/p' -e '/^node: /p' -e '/^bus: /p' | tr '\n' ';'
	)
}
want "$(ud_case 1000)" "developer: dev, by the install's record;node: dev;bus: 1000;" "an upgrade another sudo user runs keeps the settings of the account that installed"
want "$(ud_case 1000 --developer eve)" "developer: eve, by --developer;node: eve;bus: 1001;" "unless --developer names another"
want "$(ud_case "")" "developer: eve, by sudo's caller;node: eve;bus: 1001;" "with none recorded, they are sudo's caller's"
want "$(ud_case 1002)" "developer: eve, by sudo's caller;node: eve;bus: 1001;" "and so where the one recorded is gone"
# Node.js's settings stay the account's they were made for, whoever setup.conf
# records.
nd_case() {
	(
		NODE_RECORD=$tmp/node-record
		[ -z "$1" ] || echo "user=$1" > "$NODE_RECORD"
		[ -n "$1" ] || NODE_RECORD=$tmp/none
		getent() { case "$2" in dev | eve) ;; *) return 1 ;; esac; }
		developer=$2 developer_by=$3 SUDO_USER=eve
		node_developer
	)
}
want "$(nd_case dev "" --developer) $(nd_case dev eve "the install's record") $(nd_case dev eve --developer)" "dev dev eve" "Node.js's settings stay dev's, run by eve, unless --developer names another"
want "$(nd_case gone "" --developer) $(nd_case "" "" --developer) $(nd_case "" dev "the install's record")" "eve eve dev" "and with the account gone or none recorded, they are the developer's, or sudo's caller's"

echo "== guardd-linux's restarts"
has "$daemon_unit" "Restart=always
RestartSec=0" "it is started again at once, however it ends"
has "$daemon_unit" "StartLimitIntervalSec=0" "and never given up on"
has "$daemon_unit" "ConditionFileIsExecutable=/opt/guard/bin/guardd-linux" "a program that is not there is passed over"
# post_run PROGRAM: what the unit runs beside the daemon does, with sleep said.
post_run() {
	(
		sleep() { echo "sleeps $*"; }
		eval "$(printf '%s\n' "$daemon_unit" | sed -n "s#^ExecStartPost=-/bin/sh -c '\(.*\)'\$#\1#p" | sed -e "s#/opt/guard/bin/guardd-linux#$1#" -e 's/exec sleep/sleep/')"
		echo "ends"
	)
}
want "$(post_run /bin/sh)" "ends" "with its program there, nothing holds up its next start"
want "$(post_run /no/such/program | tr '\n' ' ')" "sleeps 60 ends " "with none, systemd waits a minute before it tries again"
has "$daemon_unit" " --starts-file /run/guard/starts" "it counts the starts that guarded nothing"
has "$daemon_unit" "LogRateLimitIntervalSec=30s
LogRateLimitBurst=10000" "a fault said over and over does not fill the journal"
want "$(grep -h -c -e '^Wants=.*guardd-linux' -e '^Wants=\$UNIT' "$here/guard-setup.sh" "$here/guard-analyse.service" | tr '\n' ' ')" "0 0 " "no other service starts a guardd-linux that was turned off"
st_file=$tmp/starts
for st_none in "" "begun=1" "begun=x" "begun=99999999999"; do
	printf '%s\n' "$st_none" > "$st_file"
	want "$(starts_status "$st_file" active)" "" "status: a count of '$st_none' is no fault"
done
want "$(starts_status "$tmp/no-such-file" active)" "" "nor is none"
printf 'begun=8\nwhy=no \033[31mfanotify\n' > "$st_file"
has "$(starts_status "$st_file" activating)" "It tries again by itself" "one that is being started is said to try again"
has "$(starts_status "$st_file" activating)" "DOES NOT GUARD: starts that ended before they guarded anything, in a row: 7." "status: failed starts are said, the one under way not counted"
has "$(starts_status "$st_file" active)" "It tries again by itself, at most 60 s after each; the last reason it gave: no [31mfanotify. sudo /opt/guard/bin/guard-setup restart tries at once" "with the reason, no control character in it"
for st_state in inactive failed ""; do
	has "$(starts_status "$st_file" "$st_state")" "in a row: 7. It is stopped now, so it does not try again; the last" "one that is '$st_state' is not said to try again"
done
want "$(
	an_sandbox
	STARTS=$as_dir/starts
	echo begun=9 > "$STARTS"
	restart_daemon
	ls "$STARTS" 2> /dev/null
)" "" "a restart asked for waits for no earlier failure"

echo "== the recovery page"
# Someone whose machine misbehaves types these as they stand.
rp_page=$here/../../docs/guide/recovery-linux.md
rp_known=$(for rp_v in BIN ETC DECISION_DIR APT_HOOK POLKIT_RULE PROFILE CLAUDE_HOOK CODEX_HOOK SSH_CLIENT SYSCTL DUMPS_SYSCTL GIT_HELPER; do eval "echo \"\$$rp_v\""; done; echo "$BIN/guard-setup"; echo "$BIN/guard"; echo "${BIN%/bin}"; echo "${UNIT_FILE%/*}")
rp_unknown=$(grep -o -E '/(etc|opt|run|usr|var|sys)/[a-zA-Z0-9_./-]+' "$rp_page" | sort -u | while IFS= read -r rp_f; do printf '%s\n' "$rp_known" | grep -q -x -F -e "$rp_f" || printf '%s ' "$rp_f"; done)
want "$rp_unknown" "" "every path it names is one the installer writes"
rp_units=$(grep -o -E 'guard[a-z-]*(-\$\(id -u\))?\.(service|socket)' "$rp_page" | sort -u | tr '\n' ' ')
want "$rp_units" "$(printf '%s\n' "$UNIT" "$DNS_UNIT" "$ANALYSE_UNIT" "$(agent_unit_of '$(id -u)')" "$NOTIFY_UNIT" "$BUS_PROXY_SOCKET_UNIT" | sort | tr '\n' ' ')" "and every service it turns off is one, none left out"
rp_order=$(grep -n -e '^   sudo rm .*00-guard-linux.rules' -e '^What is left does nothing by itself: the programs' "$rp_page" | cut -d: -f1 | tr '\n' ' ')
want "$(printf '%s\n' $rp_order | wc -l | tr -d ' ')$(printf '%s\n' $rp_order | sort -n | tr '\n' ' ')" "2$rp_order" "polkit's rule goes before the programs it runs"

echo "test-guard-setup: $fails failed"
[ "$fails" = 0 ]
