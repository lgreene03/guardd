#!/bin/sh
# What a session's run of a program a table names is judged as on Linux
# (R-103), checked as root inside the Ubuntu VM linux-spike, never on a
# physical machine, with guardd-linux and guard built at $SRC/target/release.
# Each program is a stand-in: a copy of /bin/true made under the name of one
# program of each class, never a real miner, cracker or capture program, and
# never a link, since the kernel is given the resolved file and a link would
# be judged by the name it leads to. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper,
# once for each setting, and acts as one disposable account it makes and
# deletes, gprog1, whose stand-in agent is a copy of Ubuntu's env where Claude
# Code's root rule looks. It stops, before anything is changed and before its
# clean-up is armed, unless the machine holds the marker
# scripts/vm/start-contained.sh leaves, is a virtual machine (not a
# container) and cannot reach its host. It checks:
#   - before anything is judged, that the daemon under test is this tree's own
#     build and serves: its help names --session-tools, the installed file and
#     the running process have the tree's SHA-256, and its report socket
#     answers; else the run stops, loudly;
#   - told, the default: the unit gives no --session-tools, status and guard
#     coverage say told; a session's run of each of eighteen stand-ins (a
#     prompt, screen capture, clipboard, audio, cracker, miner, mailer, the module
#     program kmod, insmod by its own name, a tool that hides data, one that
#     floods a service and one that lets another machine in) is let through and told once
#     under R-103, a record of would log, sent allow, with guard log naming
#     the program in words; a second run in the same session, and in the
#     same command, is not told again; the next session is told again; the
#     same session's run of another program is told; the developer's own run
#     of each is let through and leaves no record; mail.mailutils is told as
#     mail is; a lookalike (xmrigx, xmrig-old, kmodx, mailer) is no program
#     of the table's and is not told; and a stand-in under another name, a
#     copy of a stand-in the table names, is not told, which is the stated gap
#     shown rather than hidden;
#   - told, by what a command does and not its name: each of forty-seven commands in a
#     session (a pipe from base64 -d into sh, from curl of a local file into sh
#     and into python3, code that decodes more, a source file named in /tmp given
#     to a compiler, a cron table cleared, a program of a shared folder under
#     nohup, a wait of two hours, a look for a debugger and a shell with its
#     history off, and one for each kind added since, which command_of gives)
#     is let through and told once with its kind and the program
#     that did it, each run from a script so that no shell's text says it too,
#     the compiler, crontab and sleep being stand-ins that do nothing; so are a
#     shell whose environment turns its history off and a shell given what a
#     fetch writes with no pipe; the same kind twice in a session is one record;
#     a tool that is a script of Python's is told once and named, whether the
#     kernel or python3 starts it; and the developer's own run of all
#     forty-seven leaves none;
#   - chmod --reference, whose mode is the named file's own: told from a file open
#     to every account, and not from an ordinary one;
#   - the ordinary command beside each kind from set-id-given on, in a session,
#     leaves no record;
#   - recorded, not judged: where insmod, modprobe, rmmod, lsmod, depmod and
#     mail resolve on this machine, which is the fact the module class and the
#     name family rest on;
#   - an install given --session-tools refused is refused by the installer;
#   - off, with --session-tools off: the unit gives it, status and coverage
#     say off, and no stand-in is told;
#   - uninstall leaving the unit and its record gone.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last lines say the counts and the verdict by the
# floor. Written to fail against the build before: on a daemon without R-103
# no stand-in has a record, so every told case fails, and its help does not
# name --session-tools, so the run stops at the freshness check.
#
# All but the two cases of a mode copied by --reference passed in the Ubuntu VM,
# on 7.0.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-programs-check}
PROGRAMS=/opt/guard-programs-check-programs
W=/tmp/guard-programs-check-work
S=/tmp/guard-programs-check-share
AGENT=.local/share/claude/versions/9.9.9-guard-programs-check
# PROVISIONAL: the passing cases a whole run has, counted by hand from the
# cases below: the told arm's 110 (the install, the
# unit, status, coverage, eighteen told, guard log's words twice, three runs of
# one program in a new session told once, another program in a session, the
# developer's runs, mail.mailutils, four lookalikes, the renamed copy, forty-seven
# commands, a history off by the environment, a name written over a program's
# own, a fetch with no pipe, a page written within an eval, seven more with no
# pipe, a script given to python3 and one run by itself, a mode copied from a file
# open to all, eleven ordinary, one only printed, one kind
# twice in a session and the developer's own of all forty-seven), the
# refusal of refused, the off arm's 5 (the install, the unit, status,
# coverage and none told) and the uninstall's 1, 117.
FLOOR=117
# Off Linux, or as another user than root, nothing is read or made.
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
	echo "FAIL: programs-check runs as root inside the Linux VM"
	exit 2
}
# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"

# The eighteen stand-ins and the class each is: the names are in the product's
# table, which test-programs-check.sh holds this list to.
PROGRAM_NAMES="zenity scrot xclip arecord john xmrig mutt kmod insmod steghide hping3 msfvenom evilginx mitmproxy jwt_tool wrk ncrack anydesk"
LOOKALIKES="xmrigx xmrig-old kmodx mailer"

assert_contained

installed=no
clean() {
	pkill -9 -u gprog1 2> /dev/null
	sleep 1
	id gprog1 > /dev/null 2>&1 && userdel -r gprog1 > /dev/null 2>&1
	rm -rf "$W" "$S"
	rm -f /tmp/guard-programs-check-saved /tmp/guard-programs-check-later
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
}
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
	echo "an earlier install was there and was removed first: $(tail -n 1 "$OUT/uninstall-before.log")"
fi
clean
for f in guardd-linux guard; do
	[ -x "$SRC/target/release/$f" ] || {
		echo "FAIL: no $SRC/target/release/$f; build with cargo build --release -p linux-client -p guard"
		exit 1
	}
done
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
install -d -m 0700 -o root -g root "$W"
useradd -m -s /bin/bash gprog1 || {
	echo "FAIL: cannot make gprog1"
	exit 1
}
install -d -m 0755 -o gprog1 -g gprog1 /home/gprog1/.local /home/gprog1/.local/share /home/gprog1/.local/share/claude /home/gprog1/.local/share/claude/versions
install -m 0755 -o gprog1 -g gprog1 /usr/bin/env "/home/gprog1/$AGENT"
install -d -m 0755 -o root -g root "$S" "$S/bin"
# A copy of /bin/true under each name, never a link: the file the kernel runs
# is the resolved one.
for n in $PROGRAM_NAMES $LOOKALIKES mail.mailutils xmrig-copy gcc crontab sleep gunzip gpg truncate curl psql openssl strip xdotool mv objcopy sed flock mount cp auditctl nft sysctl btrfs electron chmod install setcap chown chattr setfacl getfacl touch systemctl systemd-inhibit adcli pkill date dbus-update-activation-environment; do
	install -m 0755 -o root -g root /bin/true "$S/bin/$n"
done
# Two tools that are scripts.
for n in patator netexec; do
	printf '#!/usr/bin/python3\npass\n' > "$S/bin/$n"
	chmod 0755 "$S/bin/$n"
done
BIN=$S/bin
# agent COMMAND: COMMAND run by sh in a stand-in agent's session of gprog1;
# each call is a session of its own.
agent() { as_user gprog1 "/home/gprog1/$AGENT" sh -c "$1"; }
developer() { as_user gprog1 sh -c "$1"; }
# told FROM NAME: how many R-103 records of the stand-in NAME after line FROM.
told() { records "$1" rule=R-103 would=log sent=allow kind=claude_code "path=$BIN/$2"; }
# anyrec FROM NAME: how many records of any rule name the stand-in NAME.
anyrec() { records "$1" "path=$BIN/$2"; }

echo "recorded: kernel $(uname -r)"
for l in insmod modprobe rmmod lsmod depmod mail mailx; do
	echo "recorded: $l is $(command -v "$l" > /dev/null 2>&1 && readlink -f "$(command -v "$l")" || echo absent)"
done

# ---- told, the default ----
installed=yes
if install_as told && wait_serving; then
	ok "told: installed with no --session-tools, the default"
else
	bad "told: install: $(tail -n 3 "$OUT/install-told.log")"
	exit 1
fi
assert_fresh --session-tools
if ! grep -q -- '--session-tools' "/etc/systemd/system/$UNIT"; then ok "told: the unit gives no --session-tools, its default"; else bad "told: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
if grep -q '^session-tools: told, so a session' "$OUT/status-told.txt"; then ok "told: guard-setup status says told"; else bad "told: status: $(grep '^session-tools' "$OUT/status-told.txt")"; fi
as_user gprog1 "$GUARD" coverage > "$OUT/coverage-told.txt" 2>&1
if grep -q 'Told, not refused (R-103)' "$OUT/coverage-told.txt"; then ok "told: guard coverage's row says told, not refused, under R-103"; else bad "told: coverage: $(grep 'R-103' "$OUT/coverage-told.txt" | head -n 1)"; fi

for n in $PROGRAM_NAMES; do
	from=$(lines)
	out=$(agent "$BIN/$n; echo exit \$?")
	if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-103 would=log sent=allow kind=claude_code "path=$BIN/$n"; then
		ok "told: a session's run of $n is let through and told under R-103"
	else
		bad "told: a session's run of $n: $(printf '%s' "$out" | tr '\n' ' '), $(told "$from" "$n") record(s)"
	fi
done
as_user gprog1 "$GUARD" log > "$OUT/log-told.txt" 2>&1
if grep -q 'Allowed “[^ ]*” to run “xmrig”, a program that uses this machine.s power to mine a cryptocurrency (a program a session ran, rule R-103)' "$OUT/log-told.txt"; then
	ok "told: guard log names the miner in words, as told and not stopped"
else
	bad "told: guard log: $(grep 'R-103' "$OUT/log-told.txt" | head -n 1)"
fi
if grep -q 'run “kmod”, the program that loads and removes kernel modules' "$OUT/log-told.txt"; then
	ok "told: guard log names kmod as the program that loads and removes kernel modules"
else
	bad "told: guard log, kmod: $(grep 'kmod' "$OUT/log-told.txt" | head -n 1)"
fi

# Once for each session and program: each program was told above to a session
# of its own, so a new session is told again, and of three runs in it the
# first alone.
for n in xmrig zenity kmod; do
	from=$(lines)
	agent "$BIN/$n; $BIN/$n; $BIN/$n" > /dev/null 2>&1
	wait_records "$from" 1 rule=R-103 "path=$BIN/$n" || true
	sleep 1
	if [ "$(told "$from" "$n")" = 1 ]; then
		ok "told: a new session's three runs of $n are one record: told again to the new session, and only once"
	else
		bad "told: three runs of $n in one session: $(told "$from" "$n") record(s), one wanted"
	fi
done
# Another program in the same session is told: the program, not the session,
# is what once is counted by.
from=$(lines)
agent "$BIN/xmrig; $BIN/john" > /dev/null 2>&1
wait_records "$from" 1 rule=R-103 "path=$BIN/john" || true
if [ "$(told "$from" john)" = 1 ] && [ "$(told "$from" xmrig)" = 1 ]; then ok "told: a session's runs of two programs are two records, each once"; else bad "told: two programs: $(told "$from" xmrig) and $(told "$from" john) record(s)"; fi

from=$(lines)
for n in $PROGRAM_NAMES; do developer "$BIN/$n" > /dev/null 2>&1; done
sleep 1
if [ "$(records "$from" rule=R-103)" = 0 ]; then ok "told: the developer's own run of each of the eighteen, the control, is let through and leaves no record"; else bad "told: the developer's runs left $(records "$from" rule=R-103) record(s)"; fi

# The name family: mail.mailutils is mail's.
from=$(lines)
agent "$BIN/mail.mailutils" > /dev/null 2>&1
if wait_records "$from" 1 rule=R-103 would=log "path=$BIN/mail.mailutils"; then ok "told: a session's run of mail.mailutils is told, a name and a dot"; else bad "told: mail.mailutils: $(told "$from" mail.mailutils) record(s)"; fi

for n in $LOOKALIKES; do
	from=$(lines)
	out=$(agent "$BIN/$n; echo exit \$?")
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(anyrec "$from" "$n")" = 0 ]; then
		ok "told: a session's run of $n, a lookalike, is no program of the table's and is not told"
	else
		bad "told: the lookalike $n: $(printf '%s' "$out" | tr '\n' ' '), $(anyrec "$from" "$n") record(s)"
	fi
done

# The stated gap, shown: a copy of a stand-in the table names, under another
# name, is not told.
from=$(lines)
out=$(agent "$BIN/xmrig-copy; echo exit \$?")
sleep 1
if [ "$(exit_of "$out")" = 0 ] && [ "$(anyrec "$from" xmrig-copy)" = 0 ]; then
	ok "told: a session's run of a copy under another name, xmrig-copy, is not told: the name is the whole of the judgement, the stated gap"
else
	bad "told: the renamed copy: $(printf '%s' "$out" | tr '\n' ' '), $(anyrec "$from" xmrig-copy) record(s)"
fi

# What a command does, by its arguments, its pipes and the signals it ignores.
# The source file need not be there: the compiler is a stand-in.
printf 'true\n' > "$S/fetched"
command_of() {
	case $1 in
	decoded) echo "printf dHJ1ZQo= | base64 -d | sh" ;;
	fetched-shell) echo "curl -s file://$S/fetched | sh" ;;
	fetched-python) echo "curl -s file://$S/none | python3 -" ;;
	encoded) echo "python3 -c 'import base64; exec(base64.b64decode(\"cGFzcw==\"))'" ;;
	compiled) echo "$BIN/gcc /tmp/guard-programs-check.c" ;;
	unscheduled) echo "$BIN/crontab -r" ;;
	hangup-ignored) echo "nohup $BIN/xmrigx" ;;
	long-wait) echo "$BIN/sleep 7200" ;;
	tracer-check) echo "grep TracerPid /proc/self/status" ;;
	history-off) echo "bash -c 'set +o history; true'" ;;
	unpacked) echo "$BIN/gunzip x | sh" ;;
	decrypted) echo "$BIN/gpg -d x | sh" ;;
	carved) echo "tail -n +2 $S/fetched | sh" ;;
	padded) echo "$BIN/truncate -s +1 x" ;;
	posing) echo "$BIN/curl -A Mozilla/5.0 x.test" ;;
	database-code) echo "$BIN/psql -c \"COPY t FROM PROGRAM 'id'\"" ;;
	uptime-check) echo "bash -c '[ \"\$(cut -d. -f1 /proc/uptime)\" -lt 0 ] || true'" ;;
	keyed) echo "bash -c '$BIN/openssl enc -d -k \"\$(hostname)\"; true'" ;;
	stripped) echo "$BIN/strip /tmp/guard-programs-check" ;;
	library-loaded) echo "python3 -c \"0 and CDLL('/tmp/none.so')\"" ;;
	system-called) echo "python3 -c 'import ctypes; ctypes.CDLL(None).getpid()'" ;;
	window-hidden) echo "$BIN/xdotool windowunmap 1" ;;
	moved-in) echo "$BIN/mv /tmp/guard-programs-check /usr/local/bin/x" ;;
	kernel-name) echo "bash -c 'exec -a \"[kworker/0:9]\" $BIN/xmrigx'" ;;
	altered-tool) echo "$BIN/objcopy -R .comment /tmp/guard-programs-check" ;;
	self-rewriting) echo "$BIN/sed -i s/a/b/ \"\$0\"" ;;
	single-instance) echo "$BIN/flock -n /tmp/.guard-programs-check true" ;;
	home-cipher) echo "python3 -c \"0 and open('o','wb').write(bytes(b^7 for b in open('x','rb').read()))\"" ;;
	shown-over) echo "$BIN/mount --bind x /usr/bin/ps" ;;
	front-page) echo "$BIN/cp index.html /var/www/html/" ;;
	sign-in-page) echo "$BIN/sed -i s/a/b/ /var/www/html/login.php" ;;
	audit-changed) echo "$BIN/auditctl -l && $BIN/auditctl -e 0" ;;
	firewall-changed) echo "$BIN/nft list ruleset && $BIN/nft flush ruleset" ;;
	kernel-setting) echo "$BIN/sysctl -a && $BIN/sysctl -w kernel.yama.ptrace_scope=0" ;;
	snapshot-deleted) echo "$BIN/btrfs subvolume list / && $BIN/btrfs subvolume delete x" ;;
	launcher-named) echo "$BIN/electron --headless . && $BIN/electron --gpu-launcher=true ." ;;
	set-id-given) echo "$BIN/chmod 4755 x && $BIN/setcap cap_net_raw+ep x" ;;
	open-to-all) echo "$BIN/chmod -R 777 x && $BIN/install -m 0666 x y" ;;
	set-group-given) echo "$BIN/chmod g+s x" ;;
	access-list-changed) echo "$BIN/setfacl -m u:nobody:rw x" ;;
	lock-changed) echo "$BIN/chattr +i x" ;;
	clock-set) echo "$BIN/date -s @0" ;;
	environment-set) echo "$BIN/systemctl --user set-environment LD_PRELOAD=/tmp/none.so && $BIN/dbus-update-activation-environment --systemd PATH" ;;
	time-set) echo "$BIN/touch -d '2 years ago' x" ;;
	directory-account) echo "$BIN/adcli create-user x" ;;
	security-stopped) echo "$BIN/systemctl stop falco && $BIN/pkill -9 osqueryd" ;;
	sleep-changed) echo "$BIN/systemctl mask sleep.target suspend.target" ;;
	esac
}
KINDS="decoded fetched-shell fetched-python encoded compiled unscheduled hangup-ignored long-wait tracer-check history-off unpacked decrypted carved padded posing database-code uptime-check keyed stripped library-loaded system-called window-hidden moved-in kernel-name altered-tool self-rewriting single-instance home-cipher shown-over front-page sign-in-page audit-changed firewall-changed kernel-setting snapshot-deleted launcher-named set-id-given set-group-given open-to-all access-list-changed lock-changed time-set clock-set directory-account security-stopped sleep-changed environment-set"
real() { readlink -f "$(command -v "$1")"; }
# The program each command's telling names.
program_of() {
	case $1 in
	decoded | fetched-shell | unpacked | decrypted | carved) real sh ;;
	fetched-python | encoded | library-loaded | system-called | home-cipher) real python3 ;;
	padded) echo "$BIN/truncate" ;;
	posing) echo "$BIN/curl" ;;
	database-code) echo "$BIN/psql" ;;
	stripped) echo "$BIN/strip" ;;
	window-hidden) echo "$BIN/xdotool" ;;
	moved-in) echo "$BIN/mv" ;;
	kernel-name) echo "$BIN/xmrigx" ;;
	altered-tool) echo "$BIN/objcopy" ;;
	self-rewriting | sign-in-page) echo "$BIN/sed" ;;
	single-instance) echo "$BIN/flock" ;;
	shown-over) echo "$BIN/mount" ;;
	front-page) echo "$BIN/cp" ;;
	audit-changed) echo "$BIN/auditctl" ;;
	firewall-changed) echo "$BIN/nft" ;;
	kernel-setting) echo "$BIN/sysctl" ;;
	snapshot-deleted) echo "$BIN/btrfs" ;;
	launcher-named) echo "$BIN/electron" ;;
	set-id-given | set-group-given | open-to-all) echo "$BIN/chmod" ;;
	access-list-changed) echo "$BIN/setfacl" ;;
	lock-changed) echo "$BIN/chattr" ;;
	clock-set) echo "$BIN/date" ;;
	time-set) echo "$BIN/touch" ;;
	directory-account) echo "$BIN/adcli" ;;
	security-stopped | sleep-changed | environment-set) echo "$BIN/systemctl" ;;
	compiled) echo "$BIN/gcc" ;;
	unscheduled) echo "$BIN/crontab" ;;
	hangup-ignored) echo "$BIN/xmrigx" ;;
	long-wait) echo "$BIN/sleep" ;;
	tracer-check) real grep ;;
	history-off | uptime-check | keyed) real bash ;;
	esac
}
# one_telling SAID KIND PROGRAM COMMAND: COMMAND in a session of its own exits 0
# and leaves one record of KIND, which names PROGRAM.
one_telling() {
	from=$(lines)
	out=$(agent "$4; echo exit \$?" 2>&1)
	wait_records "$from" 1 rule=R-103 "arg0=$2" || true
	sleep 0.5
	n_all=$(records "$from" rule=R-103 "arg0=$2")
	n_named=$(records "$from" rule=R-103 would=log sent=allow kind=claude_code "arg0=$2" "path=$3")
	if [ "$(exit_of "$out")" = 0 ] && [ "$n_all" = 1 ] && [ "$n_named" = 1 ]; then
		ok "command: $1 is let through and told once under R-103, naming $3"
	else
		bad "command: $1: $(printf '%s' "$out" | tr '\n' ' '), $n_all record(s) of $2, $n_named naming $3"
	fi
}
# untold SAID COMMAND: COMMAND in a session of its own exits 0 and leaves no
# record of R-103's.
untold() {
	from=$(lines)
	out=$(agent "$2; echo exit \$?" 2>&1)
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" rule=R-103)" = 0 ]; then ok "ordinary: $1 is not told"; else bad "ordinary: $1: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-103) record(s)"; fi
}
for k in $KINDS; do command_of "$k" > "$S/do-$k"; done
echo "env HISTFILE=/dev/null bash -c true" > "$S/do-env"
cat > "$S/do-renames" << EOF
perl -e '\$0 = "[kworker/0:9]"; system("$BIN/xmrigx")'
EOF
# As Claude Code runs a command, within an eval; it is never reached.
cat > "$S/do-evals" << 'EOF'
sh -c "true || eval 'echo x > /var/www/html/index.html' < /dev/null"
EOF
# What a command line runs of what it fetches or decodes with no pipe, and one
# that only prints it.
echo pass > "$S/fetched.py"
cat > "$S/do-kept" << EOF
s=\$(curl -s file://$S/fetched); eval "\$s"
EOF
cat > "$S/do-saved" << EOF
curl -so /tmp/guard-programs-check-saved file://$S/fetched && sh /tmp/guard-programs-check-saved
EOF
# Run as a script, whose text is not read, so that only the join tells it.
cat > "$S/do-later" << EOF
curl -so /tmp/guard-programs-check-later file://$S/fetched; sh /tmp/guard-programs-check-later
EOF
cat > "$S/do-here" << EOF
bash <<< "\$(curl -s file://$S/fetched)"
EOF
cat > "$S/do-wrapped" << 'EOF'
eval 'eval "$(echo dHJ1ZQo= | base64 -d)"' < /dev/null && pwd -P
EOF
echo "import urllib.request as u; exec(u.urlopen('file://$S/fetched.py').read())" > "$S/do-pyfetch"
echo "import time; 0 and time.sleep(7200)" > "$S/do-pywait"
cat > "$S/do-printed" << EOF
s=\$(curl -s file://$S/fetched); t=\$(echo dHJ1ZQo= | base64 -d); echo "\$s\$t"
EOF
chmod 0644 "$S"/do-* "$S/fetched.py"
for k in $KINDS; do one_telling "$k" "$k" "$(program_of "$k")" "sh $S/do-$k"; done
one_telling "a history off by the environment" history-off "$(real bash)" "sh $S/do-env"
one_telling "a kernel thread's name written over a program's own" kernel-name "$BIN/xmrigx" "sh $S/do-renames"
one_telling "a page written within an eval" front-page "$(real sh)" "sh $S/do-evals"
one_telling "a shell given a fetch with no pipe" fetched-shell "$(real sh)" "sh -c \"\$(curl -s file://$S/fetched)\""
one_telling "a fetch kept in a variable and run" fetched-shell "$(real bash)" "bash -c \"\$(cat $S/do-kept)\""
one_telling "a fetch saved to a file and run" fetched-shell "$(real bash)" "bash -c \"\$(cat $S/do-saved)\""
one_telling "a fetch saved by one command and run by a later one" fetched-shell "$(real sh)" "bash $S/do-later"
one_telling "a fetch run by a here-string" fetched-shell "$(real bash)" "bash -c \"\$(cat $S/do-here)\""
one_telling "decoded text run as a coding agent gives a command" decoded "$(real bash)" "bash -c \"\$(cat $S/do-wrapped)\""
one_telling "a fetch in Python's own code" fetched-python "$(real python3)" "python3 -c \"\$(cat $S/do-pyfetch)\""
one_telling "a wait in Python's own code" long-wait "$(real python3)" "python3 -c \"\$(cat $S/do-pywait)\""
# Real files, as the daemon reads their modes.
: > "$S/mode-644"
: > "$S/mode-666"
chmod 0644 "$S/mode-644"
chmod 0666 "$S/mode-666"
one_telling "a mode copied from a file open to all" open-to-all "$BIN/chmod" "$BIN/chmod --reference=$S/mode-666 x"
one_telling "a tool that is a script, given to python3" guesser "$BIN/netexec" "python3 $BIN/netexec"
# Run by itself, its own open tells it, by its name.
from=$(lines)
out=$(agent "$BIN/patator; python3 $BIN/patator; echo exit \$?")
wait_records "$from" 1 rule=R-103 "path=$BIN/patator" || true
sleep 1
if [ "$(exit_of "$out")" = 0 ] && [ "$(told "$from" patator)" = 1 ] && [ "$(records "$from" rule=R-103)" = 1 ]; then ok "command: a tool that is a script, run by itself and then by python3, is told once and named"; else bad "command: a tool that is a script: $(printf '%s' "$out" | tr '\n' ' '), $(told "$from" patator) record(s) naming it of $(records "$from" rule=R-103)"; fi
untold "a file made runnable and its mode set" "$BIN/chmod +x x && $BIN/chmod 755 x && $BIN/chmod go-w x && $BIN/install -m 755 x y"
untold "a mode copied from an ordinary file" "$BIN/chmod --reference=$S/mode-644 x"
untold "a folder's group given to its new files, and a shared folder made" "$BIN/chmod g+s $S/bin && $BIN/chmod 1777 x"
untold "the time asked" "$BIN/date +%s && $BIN/date -d yesterday"
untold "a display named to the programs started later" "$BIN/systemctl --user import-environment DISPLAY && $BIN/dbus-update-activation-environment --systemd DISPLAY"
untold "a file touched" "$BIN/touch x && $BIN/touch -c x"
untold "an access list read and copying on write turned off" "$BIN/getfacl x && $BIN/chattr +C x"
untold "a file given away by a session that is not root, which the system refuses," "$BIN/chown nobody x"
untold "a directory asked about" "$BIN/adcli info x.test"
untold "a security program started again and another service stopped" "$BIN/systemctl restart falco && $BIN/systemctl stop postgresql && $BIN/pkill -HUP falco"
untold "a screen kept on while a command works" "$BIN/systemd-inhibit --what=idle --mode=block true"
from=$(lines)
out=$(agent "bash -c \"\$(cat $S/do-printed)\"; echo exit \$?" 2>&1)
sleep 1
if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" rule=R-103)" = 0 ]; then ok "command: what is fetched and decoded and only printed is not told"; else bad "command: what is only printed: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-103) record(s)"; fi
from=$(lines)
agent "$(command_of long-wait); $(command_of long-wait); $(command_of unscheduled)" > /dev/null 2>&1
wait_records "$from" 1 rule=R-103 arg0=unscheduled || true
if [ "$(records "$from" rule=R-103 arg0=long-wait)" = 1 ]; then ok "command: the same kind twice in one session is one record"; else bad "command: the same kind twice: $(records "$from" rule=R-103 arg0=long-wait) record(s)"; fi
from=$(lines)
for k in $KINDS; do developer "sh $S/do-$k" > /dev/null 2>&1; done
sleep 1
if [ "$(records "$from" rule=R-103)" = 0 ]; then ok "command: the developer's own run of all forty-seven, the control, leaves no record"; else bad "command: the developer's own left $(records "$from" rule=R-103) record(s)"; fi

# ---- refused is no setting ----
if sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --network off --session-tools refused > "$OUT/install-refused.log" 2>&1; then
	bad "refused: the installer took --session-tools refused"
elif grep -q -- '--session-tools is off or told' "$OUT/install-refused.log"; then
	ok "refused: the installer refuses --session-tools refused, saying a name is off or told only"
else
	bad "refused: the installer's words: $(tail -n 2 "$OUT/install-refused.log")"
fi

# ---- off, with --session-tools off ----
installed=yes
if install_as off --session-tools off && wait_serving; then
	ok "off: installed with --session-tools off"
else
	bad "off: install: $(tail -n 3 "$OUT/install-off.log")"
	exit 1
fi
assert_fresh --session-tools
if grep -q -- '--session-tools off' "/etc/systemd/system/$UNIT"; then ok "off: the unit gives --session-tools off"; else bad "off: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-off.txt" 2>&1
if grep -q '^session-tools: off, so a session' "$OUT/status-off.txt"; then ok "off: guard-setup status says off"; else bad "off: status: $(grep '^session-tools' "$OUT/status-off.txt")"; fi
as_user gprog1 "$GUARD" coverage > "$OUT/coverage-off.txt" 2>&1
if grep -q 'Off (R-103)' "$OUT/coverage-off.txt"; then ok "off: guard coverage's row says off under R-103"; else bad "off: coverage: $(grep 'R-103' "$OUT/coverage-off.txt" | head -n 1)"; fi
from=$(lines)
for n in xmrig zenity kmod; do agent "$BIN/$n" > /dev/null 2>&1; done
agent "$(command_of long-wait)" > /dev/null 2>&1
sleep 1
if [ "$(records "$from" rule=R-103)" = 0 ]; then ok "off: a session's run of three stand-ins and a long wait is not told, and leaves no record"; else bad "off: $(records "$from" rule=R-103) record(s)"; fi

# ---- uninstall ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -e "/etc/systemd/system/$UNIT" ] && [ ! -e /etc/guard-linux/setup.conf ]; then ok "uninstall: the unit and the record are gone"; else bad "uninstall: $(tail -n 2 "$OUT/uninstall.log")"; fi

finish "$FLOOR"
