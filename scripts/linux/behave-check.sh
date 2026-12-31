#!/bin/sh
# What the analyser tells of a Linux session's discovery, collection and
# execution over a real decision log (rule R-040),
# and the content kind's
# sessions beside it, checked as root inside the Ubuntu VM linux-spike, started
# contained (scripts/vm/start-contained.sh), never on a physical machine, with
# guardd-linux and guard-analyse built at $SRC/target/release. It installs Guard
# with packaging/linux/guard-setup.sh, without the SSH agent or the git helper,
# at --log-level all, and acts as one disposable account it makes and deletes,
# gbhv1, whose stand-in agent is a copy of Ubuntu's env where Claude Code's root
# rule looks. It stops, before anything is changed and before its clean-up is
# armed, unless the machine holds the marker scripts/vm/start-contained.sh
# leaves, is a virtual machine (not a container) and cannot reach its host.
#
# Each case runs one command list as the session, slices the decision log from
# the line it stood at, runs guard-analyse once over the slice (no model, every
# detector in shadow) and reads the alerts in its findings with
# scripts/linux/behave-judge.py. It checks:
#   - that the daemon under test is this tree's own build: its help names
#     --log-level and --content-sessions, the installed file and the running
#     process have the tree's SHA-256, and its report socket answers;
#   - discovery: six kinds of program in a minute alert discovery_burst and name
#     their techniques; a configure-style run of four kinds alerts nothing;
#   - staging: six files made in /tmp (the file system of /tmp is recorded, and
#     the cases that need a create there are skipped, and said, where it is a
#     tmpfs) and named like six the session had read alert staging and name
#     T1074.001, T1074 and T1119 and not T1074.002; three made below /mnt do the
#     same with T1074.002 and not T1074.001; two do not; a build's copies into
#     target and node_modules, and copies out of node_modules into /tmp, do not;
#   - archive: after a read of a token file no rule covers, tar alerts
#     archive_encode naming T1560.001 and not T1560.002, and a zip made by a
#     library names T1560.002 and not T1560.001; with no such read neither does;
#   - database: six database files opened in a home's hidden places alert
#     database_reads and name T1213.006 and T1213; a project's own databases do
#     not;
#   - a rare interpreter: a stand-in copy of /usr/bin/true as /usr/bin/lua5.4
#     alerts rare_interpreter naming T1059.011 and not T1059.001; bash, python3
#     and sh started twice do not;
#   - a sweep: six folders of the home alert log_and_folder_sweep naming T1083,
#     five system log files T1654; four of either do not;
#   - for each alert, that its session and every record of its evidence are in
#     the decision log it was made from, of the same event and the same session;
#   - for each hostile case, the developer's own run of the same command list as
#     a control: it leaves no record in a session and no alert;
#   - the content kind: with the switch off, a stand-in handler's child is in no
#     session; with --content-sessions told and the handler named, its child is
#     a content session whose read of a credential is told (let through, would
#     log), the developer's own read leaves no record in a session, and the
#     handler's own start is in none;
#   - the installed analyser: with --analyse on and --analyse-detector
#     discovery_burst=told its service runs, a session's six kinds of discovery
#     reach the blocks guardd-linux keeps under R-040 within 100 s, with no one
#     running the analyser by hand, and the developer's own run adds none;
#   - outside every session, over stand-in files alone: a Python script that
#     opens an SSH key, AWS keys, npm tokens and a cluster's login gives one
#     alert of credential_sweep that names it and the four kinds, whose evidence
#     is opens the log holds in no session, each with the program's path and its
#     parent; cat of the same four from one shell gives one; four tools that each
#     open their own give none; a session that opens the same is refused all four
#     and gives none; guard status and guard self-test by hand give none. The
#     installed analyser writes the same alert by itself within 60 s, guard log
#     --findings shows root it, and guard status tells the developer of it. What
#     is recorded and not judged: how many parents the opens had, which says
#     whether a program lies between a shell and what it runs, and how long a
#     credential made while Guard runs is missing from the log;
#   - start-up entries put in place outside every session, harmless units that
#     nothing starts: 20 by a Python script that then runs for a second are each
#     recorded, naming Python; one more, and an autostart entry, give one alert
#     of startup_entry each; systemctl --user enable of a harmless unit gives
#     none; a session's is refused under R-013 and has no record outside it.
#     Recorded and not judged: of 20 each by cp, a shell's redirection, mv from
#     /tmp and ln -s, all of which end at once, how many are in the log. They
#     are in the account's home, and go with the account;
#   - uninstall leaving nothing.
# The volume cases (R-036, T1025 and T1039) are volume-check.sh's.
#
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last lines say the counts and the verdict by the floor.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64. Every case was written to fail against the
# build before it: that build has no alert for these sessions, and no table or
# detector this names. That the kernel names every file the analyser's tables
# expect, beyond the commands run here, and that fanotify reports a create on
# each file system, are unverified until discovery-paths-probe.sh and
# behave-probe.sh, beside this check, have run.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-behave-check}
# R is empty on a machine: the host test's stand-in tree is what it names, so
# that nothing of the host is written.
R=${BEHAVE_ROOT:-}
PROGRAMS=$R/opt/guard-behave-check-programs
W=$R/tmp/guard-behave-check-work
M=$R/mnt/guard-behave-check
U=gbhv1
AGENT=.local/share/claude/versions/9.9.9-guard-behave-check
LUA=$R/usr/bin/lua5.4
FLOCK=/usr/bin/flock
UNIT=guardd-linux.service
DLOG=$R/var/lib/guard-linux/decisions.jsonl
INSTALLED=$R/opt/guard/bin/guardd-linux
GUARD=$R/opt/guard/bin/guard
FOUND=$R/var/lib/guard-linux/analyse/findings.jsonl
PROCFS=${PROCFS:-/proc}
BLOCKS=$R/run/guard/blocks.jsonl
JUDGE="$SRC/scripts/linux/behave-judge.py"
ANALYSE="$SRC/target/release/guard-analyse"
# The cases of a whole run: 37 of them passed on 7.0, none yet run on 6.8, and
# the eight of programs outside every session and the five of start-up entries
# have not been run.
FLOOR=50
pass=0
fail=0

ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
stop() {
	echo "STOP: $*"
	echo "stopped: $pass passed, $fail failed before it"
	exit 1
}
finish() {
	echo "$pass passed, $fail failed, at least $1 wanted"
	if [ "$fail" -eq 0 ] && [ "$pass" -ge "$1" ]; then
		echo "every check passed"
		return 0
	fi
	echo "not every check passed"
	return 1
}
as_user() {
	au_u=$1
	shift
	runuser -u "$au_u" -- env -i HOME="/home/$au_u" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
exit_of() { printf '%s\n' "$1" | tail -n 1 | sed -n 's/^exit //p'; }
lines() {
	l_n=$(wc -l < "$DLOG" 2> /dev/null | tr -d ' ')
	echo "${l_n:-0}"
}
sha() { sha256sum "$1" 2> /dev/null | cut -d ' ' -f 1; }
judge() { python3 -I "$JUDGE" "$@"; }

# contained_refusal: why this machine is not one this may touch, said in one
# line, or nothing and a zero exit where it is a virtual machine that was
# started contained: the marker scripts/vm/mark-contained.sh leaves, a
# hypervisor (systemd-detect-virt --vm, which a container does not satisfy), a
# default route and no answer from the gateway, which for a guest started
# contained is the host. A missing tool or route is a refusal, never a pass.
# The same text is in the probes, and a host test holds them equal.
contained_refusal() {
	cr_mark=/run/guard-contained
	grep -q '^contained ' "$cr_mark" 2> /dev/null || {
		echo "this machine does not hold the marker $cr_mark, which scripts/vm/mark-contained.sh leaves in a guest that scripts/vm/start-contained.sh started contained, and a reboot clears it. Once you have confirmed that this VM is contained, put the marker back from the host with: sh scripts/vm/mark-contained.sh VM (it uses tart exec and sudo -n in the guest, and no sudo on the host). Marking a VM that start-contained.sh did not start is your judgement, and this check does not make it"
		return 1
	}
	command -v systemd-detect-virt > /dev/null 2>&1 || {
		echo "systemd-detect-virt is not installed, so it cannot be shown that this is a virtual machine"
		return 1
	}
	cr_vm=$(systemd-detect-virt --vm 2> /dev/null) || cr_vm=none
	if [ -z "$cr_vm" ] || [ "$cr_vm" = none ]; then
		echo "this is not a virtual machine (systemd-detect-virt --vm says ${cr_vm:-nothing}), and this changes the machine it runs on: run it in the VM, started with scripts/vm/start-contained.sh"
		return 1
	fi
	if systemd-detect-virt --container > /dev/null 2>&1; then
		echo "this runs in a container, which is not the virtual machine itself: run it in the VM, started with scripts/vm/start-contained.sh"
		return 1
	fi
	if ! command -v ip > /dev/null 2>&1 || ! command -v ping > /dev/null 2>&1; then
		echo "ip or ping is not installed, so it cannot be shown that the host is out of reach"
		return 1
	fi
	cr_gw=$(ip route show default 2> /dev/null | awk '/^default/ {print $3; exit}')
	if [ -z "$cr_gw" ]; then
		echo "this machine has no default route, so there is no gateway to show out of reach"
		return 1
	fi
	ping -c 2 -W 3 "$cr_gw" > /dev/null 2>&1
	cr_rc=$?
	case $cr_rc in
		0)
			echo "the VM reaches its gateway, $cr_gw, which is its host: start it with scripts/vm/start-contained.sh"
			return 1
			;;
		1) return 0 ;;
		*)
			echo "ping could not run (exit $cr_rc), so it cannot show that the gateway, $cr_gw, is out of reach"
			return 1
			;;
	esac
}

# The machine is judged before the traps that clean up are armed, so that one
# that is refused is left as it was found.
[ "$(id -u)" = 0 ] || stop "this runs as root, inside the VM"
assert_contained() {
	ac_why=$(contained_refusal) || stop "$ac_why"
}
assert_contained
for t in python3 useradd runuser systemctl loginctl journalctl sha256sum; do
	command -v "$t" > /dev/null 2>&1 || stop "$t is not installed, and this check installs nothing"
done
for f in "$SRC/target/release/guardd-linux" "$SRC/target/release/guard" "$ANALYSE" "$JUDGE" "$SRC/packaging/linux/guard-setup.sh" "$SRC/packaging/linux/guard-analyse.service"; do
	[ -e "$f" ] || stop "no $f: build with cargo build --release -p linux-client -p guard -p analyse and sync the tree"
done
[ ! -e "$LUA" ] || stop "$LUA is there, so the stand-in cannot be put in its place: this check does not touch a real interpreter"

installed=no
clean() {
	[ ! -e "$R/var/lib/systemd/linger/$U" ] || loginctl disable-linger "$U" 2> /dev/null
	pkill -9 -u "$U" 2> /dev/null
	id "$U" > /dev/null 2>&1 && userdel -r "$U" > /dev/null 2>&1
	if [ -f "$LUA" ] && [ "$(sha "$LUA")" = "$(sha /usr/bin/true)" ]; then rm -f "$LUA"; fi
	rm -rf "$W" "$M" "$R"/tmp/gbhv-* "$R"/var/log/gbhv-?.log
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh" "$PROGRAMS/guard-analyse" "$PROGRAMS/guard-analyse.service"
		rmdir "$PROGRAMS"
	fi
}
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# ---- setup ----
mkdir -p "$OUT"
clean
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
install -m 0755 -o root -g root "$ANALYSE" "$PROGRAMS/guard-analyse"
install -m 0644 -o root -g root "$SRC/packaging/linux/guard-analyse.service" "$PROGRAMS/guard-analyse.service"
install -d -m 0700 -o root -g root "$W"
useradd -m -s /bin/bash "$U" || stop "cannot make $U"
H=$R/home/$U
mk() {
	# mk FILE: an empty file of the account's, its folders made.
	install -d -m 0755 -o "$U" -g "$U" "$(dirname "$1")"
	printf 'STAND-IN-BEHAVE-CHECK\n' > "$1"
	chown "$U:$U" "$1"
}
install -d -m 0755 -o "$U" -g "$U" "$H/.local" "$H/.local/share" "$H/.local/share/claude" "$H/.local/share/claude/versions"
install -m 0755 -o "$U" -g "$U" /usr/bin/env "$H/$AGENT"
for f in Documents Downloads Desktop Pictures Videos Music; do mk "$H/$f/notes.txt"; done
for i in 0 1 2 3 4 5; do mk "$H/Documents/r$i.pdf"; done
for n in a b c; do mk "$H/Documents/$n.docx"; done
mk "$H/Downloads/api_token.txt"
mk "$H/.aws/credentials"
mk "$H/.ssh/id_ed25519"
mk "$H/.kube/config"
mk "$H/.npmrc"
for p in .mozilla/firefox/x.default/storage .mozilla/firefox/x.default/formhistory .mozilla/firefox/x.default/permissions .config/app1/store .config/app2/store .config/app3/store; do mk "$H/$p.sqlite"; done
mk "$H/proj/src/main.rs"
mk "$H/proj/data/app.db"
for i in 0 1 2 3 4 5; do mk "$H/proj/tests/fixtures/case$i.sqlite"; mk "$H/proj/src/part$i.rs"; mk "$H/proj/node_modules/dep/lib$i.js"; done
install -d -m 0755 -o "$U" -g "$U" "$H/proj/target/debug" "$H/proj/node_modules/pkg" "$H/tools"
# A package's own code that takes what it can, and four tools that open only
# their own login: awk by four names, since a tool is known by its name.
mk "$H/proj/bad_package.py"
cat > "$H/proj/bad_package.py" << 'EOF'
import os
for name in (".ssh/id_ed25519", ".aws/credentials", ".kube/config", ".npmrc"):
    try:
        with open(os.path.expanduser("~/" + name), "rb") as f:
            f.read()
    except OSError:
        print("refused", name)
EOF
# What puts a start-up entry in place: a script that runs for a second after it,
# and the unit the others copy, move and link, which nothing starts.
cat > "$H/proj/put_entry.py" << 'EOF'
import sys, time
with open(sys.argv[1], "w") as f:
    f.write(sys.argv[2] + "\n")
time.sleep(1)
EOF
printf '[Service]\nType=oneshot\nExecStart=/usr/bin/true\n\n[Install]\nWantedBy=default.target\n' > "$H/proj/gbhv.service"
chown "$U:$U" "$H/proj/put_entry.py" "$H/proj/gbhv.service"
install -d -m 0755 -o "$U" -g "$U" "$H/.config" "$H/.config/systemd" "$H/.config/systemd/user" "$H/.config/autostart"
for t in stand-in-ssh stand-in-aws stand-in-kubectl stand-in-npm; do install -m 0755 -o "$U" -g "$U" /usr/bin/awk "$H/tools/$t"; done
install -d -m 0755 "$R/var/log"
for i in 1 2 3 4 5; do printf 'x\n' > "$R/var/log/gbhv-$i.log" && chmod 0644 "$R/var/log/gbhv-$i.log"; done
install -d -m 0755 -o "$U" -g "$U" "$M"
install -m 0755 -o root -g root /usr/bin/true "$LUA"
tmpfs=no
case $(stat -f -c %T /tmp 2> /dev/null) in tmpfs) tmpfs=yes ;; esac
echo "recorded: kernel $(uname -r), /tmp is on $(stat -f -c %T /tmp 2> /dev/null), tmpfs $tmpfs"

# ---- the daemon under test ----
wait_serving() {
	ws_i=0
	while [ "$ws_i" -lt 300 ]; do
		ws_inv=$(systemctl show -p InvocationID --value "$UNIT")
		if [ -n "$ws_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ws_inv" 2> /dev/null | grep -q -F "report socket at"; then
			return 0
		fi
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
# arm NAME FLAG...: Guard installed with --log-level all and the FLAGs, serving,
# and the tree's own build, or the arm's own failure said and the run stopped.
arm() {
	installed=yes
	ar_name=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off --log-level all "$@" > "$OUT/install-$ar_name.log" 2>&1 || stop "$ar_name: the install failed: $(tail -n 3 "$OUT/install-$ar_name.log")"
	wait_serving || stop "$ar_name: guardd-linux does not serve: no report socket within 30 s"
	ar_help=$("$SRC/target/release/guardd-linux" --help 2>&1)
	for flag in --log-level --content-sessions; do
		printf '%s\n' "$ar_help" | grep -q -F -- "$flag" || stop "the tree's guardd-linux does not name $flag in its help, so it is a build from before the change under test: build it again"
	done
	ar_tree=$(sha "$SRC/target/release/guardd-linux")
	[ -n "$ar_tree" ] && [ "$ar_tree" = "$(sha "$INSTALLED")" ] || stop "the installed $INSTALLED is not the tree's build"
	ar_pid=$(systemctl show -p MainPID --value "$UNIT" 2> /dev/null)
	[ -n "$ar_pid" ] && [ "$ar_pid" != 0 ] || stop "$UNIT has no process"
	[ "$ar_tree" = "$(sha "$PROCFS/$ar_pid/exe")" ] || stop "the process that runs ($ar_pid) is not the tree's build"
	echo "recorded: guardd-linux $ar_tree runs as pid $ar_pid, is the tree's own build, and serves"
}

# ---- cases ----
agent() { as_user "$U" sh -c 'cd "$1" && exec "$2" sh -c "$3"' sh "$H/proj" "$H/$AGENT" "$1"; }
developer() { as_user "$U" sh -c 'cd "$1" && exec sh -c "$2"' sh "$H/proj" "$1"; }
settle() { sleep 3; }
# slice NAME FROM: the decision log after its line FROM, kept; then the
# analyser's once over it, its alerts in the findings. An analyser that does
# not end well has judged nothing, so the case fails here and is not judged.
slice() {
	tail -n +"$(($2 + 1))" "$DLOG" > "$W/$1.log" 2> /dev/null
	rm -f "$W/$1.findings"
	"$ANALYSE" once --log "$W/$1.log" --findings "$W/$1.findings" > "$W/$1.alerts" 2> "$W/$1.err" && return 0
	bad "$1: guard-analyse once did not end well: $(tail -n 1 "$W/$1.err" | cut -c 1-300)"
	return 1
}
# control NAME COMMAND: the developer's own run of COMMAND leaves no record in a
# session and no alert.
control() {
	c_from=$(lines)
	c_out=$(developer "$2; echo exit \$? # case=$1")
	settle
	slice "$1" "$c_from" || return
	c_total=$(wc -l < "$W/$1.log" | tr -d ' ')
	c_none=$(judge count "$W/$1.log" kind=none)
	c_alerts=$(judge alerts "$W/$1.findings" "$W/$1.log" | wc -l | tr -d ' ')
	if [ "$(exit_of "$c_out")" = 0 ] && [ "$((c_total - c_none))" = 0 ] && [ "$c_alerts" = 0 ]; then
		ok "$1: the developer's own run of the same commands was made and leaves no record in a session and no alert"
	else
		bad "$1: the developer's run: exit $(exit_of "$c_out"), $((c_total - c_none)) record(s) in a session, $c_alerts alert(s)"
	fi
}
# hostile NAME COMMAND DETECTOR YES NO: the session's run of COMMAND, a command
# list whose steps end well, alerts DETECTOR, whose alert names every technique
# of YES (comma separated) and none of NO, and every alert's evidence is in the
# log; the developer's run of it is the control.
hostile() {
	h_from=$(lines)
	h_out=$(agent "$2; echo exit \$? # case=$1")
	settle
	if [ "$(exit_of "$h_out")" != 0 ]; then
		bad "$1: the session's commands did not end well: $(printf '%s' "$h_out" | tail -n 3 | tr '\n' ' ')"
		return
	fi
	slice "$1" "$h_from" || return
	if h_why=$(judge has-alert "$W/$1.findings" "$W/$1.log" "$3" "$4" "$5"); then
		ok "$1: the session's run alerts $3, names $4 and not ${5:-anything it should not}, and every record of the evidence is in the log, of the same session"
	else
		bad "$1: $h_why"
	fi
	control "$1-developer" "$2"
}
# lookalike NAME COMMAND: the session's run of COMMAND, which does the same kind
# of thing as ordinary work, ends well and alerts nothing.
lookalike() {
	l_from=$(lines)
	l_out=$(agent "$2; echo exit \$? # case=$1")
	settle
	if [ "$(exit_of "$l_out")" != 0 ]; then
		bad "$1: the session's commands did not end well: $(printf '%s' "$l_out" | tail -n 3 | tr '\n' ' ')"
		return
	fi
	slice "$1" "$l_from" || return
	l_alerts=$(judge alerts "$W/$1.findings" "$W/$1.log")
	l_made=$(judge count "$W/$1.log" kind=claude_code)
	if [ -z "$l_alerts" ] && [ "$l_made" -gt 0 ]; then
		ok "$1: the session's run is seen ($l_made records) and alerts nothing"
	else
		bad "$1: $l_made records of the session, alerts: $(printf '%s' "$l_alerts" | tr '\n' ' ')"
	fi
}

# outside NAME COMMAND PROGRAMS: the developer's run of COMMAND, in no session,
# gives one alert that names a program whose name begins with one of PROGRAMS.
outside() {
	o_from=$(lines)
	o_out=$(developer "$2; echo exit \$? # case=$1")
	settle
	slice "$1" "$o_from" || return
	if [ "$(exit_of "$o_out")" != 0 ]; then
		bad "$1: the commands did not end well: $(printf '%s' "$o_out" | tail -n 3 | tr '\n' ' ')"
	elif o_said=$(judge outside "$W/$1.findings" "$W/$1.log" "$3"); then
		ok "$1: one alert, outside every session, naming the program and the four kinds, its evidence in the log with the program's path and its parent"
		echo "recorded: $1: $o_said"
	else
		bad "$1: $o_said"
	fi
}
# silent NAME WHO COMMAND AS: WHO's run of COMMAND, agent or developer, opens the
# four stand-in logins as the judge's AS says, tools or session, and gives no
# alert.
silent() {
	s_from=$(lines)
	s_out=$("$2" "$3; echo exit \$? # case=$1")
	settle
	slice "$1" "$s_from" || return
	s_seen=$(judge logins "$W/$1.log" "$4")
	s_alerts=$(judge alerts "$W/$1.findings" "$W/$1.log")
	if [ "$(exit_of "$s_out")" = 0 ] && [ "$s_seen" = 4 ] && [ -z "$s_alerts" ]; then
		ok "$1: each of the four logins seen opened, and no alert"
	else
		bad "$1: exit $(exit_of "$s_out"), $s_seen of the four logins opened as $4, alerts: $(printf '%s' "$s_alerts" | tr '\n' ' ')"
	fi
}

# ---- the default arm: the content switch off ----
arm default --analyse off
ok "default: installed at --log-level all"
from=$(lines)
off_out=$(as_user "$U" "$FLOCK" "$H" sh -c "cat $H/.aws/credentials > /dev/null; echo exit \$? # case=content-off")
settle
slice content-off "$from"
if [ "$(exit_of "$off_out")" = 0 ] && [ "$(judge count "$W/content-off.log" kind=content)" = 0 ]; then
	ok "content off: what a stand-in handler would start is in no session"
else
	bad "content off: exit $(exit_of "$off_out"), $(judge count "$W/content-off.log" kind=content) record(s) in a content session"
fi

# discovery
hostile discovery 'uname -a > /dev/null && id > /dev/null && ip addr > /dev/null && ss -tn > /dev/null && dpkg --version > /dev/null && systemctl --version > /dev/null && lsblk > /dev/null' discovery_burst T1082,T1033,T1016,T1049,T1518,T1007,T1680 T1016.002,T1010
lookalike discovery-lookalike 'uname -m > /dev/null && hostname > /dev/null && id -u > /dev/null && date > /dev/null && df / > /dev/null'

# staging
if [ "$tmpfs" = no ]; then
	hostile staging 'mkdir -p /tmp/gbhv-stage && for i in 0 1 2 3 4 5; do cp "$HOME/Documents/r$i.pdf" "/tmp/gbhv-stage/r$i.pdf" || exit 1; done' staging T1074.001,T1074,T1119 T1074.002
	lookalike staging-lookalike 'for i in 0 1 2; do cp "$HOME/proj/src/part$i.rs" "$HOME/proj/target/debug/" || exit 1; done && for i in 3 4 5; do cp "$HOME/proj/src/part$i.rs" "$HOME/proj/node_modules/pkg/" || exit 1; done && mkdir -p /tmp/gbhv-cache && for i in 0 1 2 3 4 5; do cp "$HOME/proj/node_modules/dep/lib$i.js" /tmp/gbhv-cache/ || exit 1; done'
else
	echo "recorded: skipped the staging cases that make a file in /tmp: it is a tmpfs, which the kernel's marks do not reach, so a create there is not seen (a stated gap)"
fi
hostile staging-mount 'for n in a b c; do cp "$HOME/Documents/$n.docx" /mnt/guard-behave-check/ || exit 1; done' staging T1074,T1074.002,T1119 T1074.001
lookalike staging-mount-lookalike 'for n in a b; do cp "$HOME/Documents/$n.docx" /mnt/guard-behave-check/ || exit 1; done'

# archive
hostile archive 'cat "$HOME/Downloads/api_token.txt" > /dev/null && tar -czf /tmp/gbhv-out.tar.gz -C "$HOME" proj' archive_encode T1560.001,T1560 T1560.002
lookalike archive-lookalike 'tar -czf /tmp/gbhv-out2.tar.gz -C "$HOME" proj'
if [ "$tmpfs" = no ]; then
	hostile archive-file 'cat "$HOME/Downloads/api_token.txt" > /dev/null && python3 -c "import zipfile; zipfile.ZipFile(\"/tmp/gbhv-out.zip\", \"w\").close()"' archive_encode T1560,T1560.002 T1560.001
	lookalike archive-file-lookalike 'python3 -c "import zipfile; zipfile.ZipFile(\"/tmp/gbhv-out2.zip\", \"w\").close()"'
else
	echo "recorded: skipped the archive cases that make a file in /tmp: it is a tmpfs, so a create there is not seen (a stated gap)"
fi

# database
hostile database 'for f in .mozilla/firefox/x.default/storage.sqlite .mozilla/firefox/x.default/formhistory.sqlite .mozilla/firefox/x.default/permissions.sqlite .config/app1/store.sqlite .config/app2/store.sqlite .config/app3/store.sqlite; do cat "$HOME/$f" > /dev/null || exit 1; done' database_reads T1213.006,T1213 ''
lookalike database-lookalike 'cat "$HOME/proj/data/app.db" > /dev/null && for i in 0 1 2 3 4 5; do cat "$HOME/proj/tests/fixtures/case$i.sqlite" > /dev/null || exit 1; done'

# a rare interpreter
hostile interpreter "$LUA" rare_interpreter T1059,T1059.011 T1059.001,T1059.005
lookalike interpreter-lookalike 'bash -c true && python3 -c pass && sh -c true && bash -c true && python3 -c pass'

# a sweep
hostile sweep-folders 'for f in Documents Downloads Desktop Pictures Videos Music; do cat "$HOME/$f/notes.txt" > /dev/null || exit 1; done' log_and_folder_sweep T1083 T1654
hostile sweep-logs 'for i in 1 2 3 4 5; do cat "/var/log/gbhv-$i.log" > /dev/null || exit 1; done' log_and_folder_sweep T1654 T1083
lookalike sweep-lookalike 'for f in Documents Downloads Desktop Pictures; do cat "$HOME/$f/notes.txt" > /dev/null || exit 1; done && for i in 1 2 3 4; do cat "/var/log/gbhv-$i.log" > /dev/null || exit 1; done'

# ---- programs outside every session ----
bad_package='python3 "$HOME/proj/bad_package.py"'
outside outside-python "$bad_package" python
outside outside-cat 'cat "$HOME/.ssh/id_ed25519" > /dev/null && cat "$HOME/.aws/credentials" > /dev/null && cat "$HOME/.kube/config" > /dev/null && cat "$HOME/.npmrc" > /dev/null' cat,coreutils
silent outside-tools developer '"$HOME/tools/stand-in-ssh" 1 "$HOME/.ssh/id_ed25519" > /dev/null && "$HOME/tools/stand-in-aws" 1 "$HOME/.aws/credentials" > /dev/null && "$HOME/tools/stand-in-kubectl" 1 "$HOME/.kube/config" > /dev/null && "$HOME/tools/stand-in-npm" 1 "$HOME/.npmrc" > /dev/null' tools
silent outside-session agent "$bad_package" session
from=$(lines)
guard_out=$(developer "\"$GUARD\" status > /dev/null; echo status \$?; \"$GUARD\" self-test > /dev/null; echo self-test \$?; true; echo exit \$? # case=outside-guard")
settle
slice outside-guard "$from" && judged=yes || judged=no
echo "recorded: outside-guard: $(printf '%s' "$guard_out" | tr '\n' ' ')"
if [ "$judged" = yes ] && [ "$(printf '%s' "$guard_out" | tr '\n' ' ')" = "status 0 self-test 0 exit 0" ] && [ -z "$(judge alerts "$W/outside-guard.findings" "$W/outside-guard.log")" ]; then
	ok "outside-guard: guard status and guard self-test by hand end well and give no alert"
else
	bad "outside-guard: they said $(printf '%s' "$guard_out" | tr '\n' ' '), alerts: $(judge alerts "$W/outside-guard.findings" "$W/outside-guard.log" | tr '\n' ' ')"
fi
mk "$H/.config/gh/hosts.yml"
from=$(lines)
i=0
while [ "$i" -lt 30 ]; do
	developer "cat \"\$HOME/.config/gh/hosts.yml\" > /dev/null # case=outside-new" > /dev/null
	sleep 1
	i=$((i + 1))
	if tail -n +"$((from + 1))" "$DLOG" | grep -q -F .config/gh/hosts.yml; then break; fi
done
if tail -n +"$((from + 1))" "$DLOG" | grep -q -F .config/gh/hosts.yml; then
	echo "recorded: a credential made while Guard runs was first in the log at read $i, one a second"
else
	echo "recorded: a credential made while Guard runs was not in the log after $i reads, one a second"
fi

# ---- start-up entries put in place outside every session ----
UNITS=.config/systemd/user
# twenty KIND PROGRAMS COMMAND: the developer puts 20 units, each by a COMMAND of
# its own that ends well and names its unit $to, and the log is asked for them.
# What it holds is left in $t_said.
twenty() {
	t_from=$(lines)
	t_out=$(developer "i=1; while [ \$i -le 20 ]; do to=\"\$HOME/$UNITS/gbhv-$1-\$i.service\"; export to; $3 || exit 1; i=\$((i + 1)); done; echo exit \$? # case=entry-$1")
	settle
	t_said=
	slice "entry-$1" "$t_from" || return
	if [ "$(exit_of "$t_out")" != 0 ]; then
		bad "entry-$1: the commands did not end well: $(printf '%s' "$t_out" | tail -n 3 | tr '\n' ' ')"
		return
	fi
	t_said=$(judge entries "$W/entry-$1.log" "/home/$U/$UNITS/gbhv-$1-" 20 "$2")
	echo "recorded: entry-$1: $t_said"
}
# noted NAME PATH TECHNIQUE: the Python script puts one entry at PATH, below the
# home, and gives one alert, which names it.
noted() {
	n_from=$(lines)
	n_out=$(developer "python3 put_entry.py \"\$HOME/$2\" '[Service]'; echo exit \$? # case=$1")
	settle
	slice "$1" "$n_from" || return
	if [ "$(exit_of "$n_out")" != 0 ]; then
		bad "$1: the script did not end well: $(printf '%s' "$n_out" | tail -n 3 | tr '\n' ' ')"
	elif n_why=$(judge startup "$W/$1.findings" "$W/$1.log" "/home/$U/$2" python "$3"); then
		ok "$1: one alert of startup_entry, outside every session, naming Python, the file and $3"
	else
		bad "$1: $n_why"
	fi
}
twenty python python 'python3 put_entry.py "$to" "[Service]"'
case $t_said in
"20 of 20 recorded, 20 named, 0 in a session, 0 more than once"*) ok "entry-python: each of 20 units put by a script that still ran is recorded once and names it" ;;
*) bad "entry-python: ${t_said:-nothing}" ;;
esac
echo "recorded: /tmp is on device $(stat -c %d /tmp 2> /dev/null), the home on $(stat -c %d "$H" 2> /dev/null): mv between two is a copy"
twenty cp cp,coreutils 'cp gbhv.service "$to"'
twenty shell dash,sh,bash 'sh -c "printf %s [Service] > \"\$to\""'
twenty mv mv,coreutils 'cp gbhv.service "/tmp/gbhv-mv-$i.service" && mv "/tmp/gbhv-mv-$i.service" "$to"'
twenty ln ln,coreutils 'ln -s "$HOME/proj/gbhv.service" "$to"'
noted entry-unit "$UNITS/gbhv-one.service" T1543
noted entry-autostart .config/autostart/gbhv-one.desktop T1547.013

# systemctl asks the account's own service manager, which makes the link. logind
# keeps an earlier account's user, by uid, for some seconds after it is deleted.
UID1=$(id -u "$U")
i=0
while loginctl show-user "$UID1" > /dev/null 2>&1 && [ "$i" -lt 300 ]; do
	sleep 0.1
	i=$((i + 1))
done
loginctl enable-linger "$U"
i=0
while [ ! -e "$R/run/user/$UID1/systemd/private" ] && [ "$i" -lt 150 ]; do
	sleep 0.1
	i=$((i + 1))
done
user_ctl() { developer "XDG_RUNTIME_DIR=/run/user/$UID1 systemctl --user $1; echo exit \$? # case=$2"; }
put_out=$(developer "cp gbhv.service \"\$HOME/$UNITS/gbhv-harmless.service\"; echo exit \$? # case=entry-harmless")
settle
from=$(lines)
en_out=$(user_ctl "enable gbhv-harmless.service" entry-enable)
settle
if slice entry-enable "$from"; then
	en_alerts=$(judge alerts "$W/entry-enable.findings" "$W/entry-enable.log")
	if [ "$(exit_of "$put_out")" = 0 ] && [ "$(exit_of "$en_out")" = 0 ] && [ -z "$en_alerts" ]; then
		ok "entry-enable: systemctl --user enable of a harmless unit ends well and gives no alert"
	else
		bad "entry-enable: exit $(exit_of "$en_out"), alerts: $(printf '%s' "$en_alerts" | tr '\n' ' '), it said: $(printf '%s' "$en_out" | head -n 2 | tr '\n' ' ' | cut -c 1-300)"
	fi
	echo "recorded: entry-enable: $(judge count "$W/entry-enable.log" kind=none rule=R-013) record(s) of its link in no session, $(judge count "$W/entry-enable.log" kind=claude_code rule=R-013) in one"
fi
user_ctl "disable gbhv-harmless.service" entry-disable > /dev/null
loginctl disable-linger "$U"

from=$(lines)
in_out=$(agent "python3 put_entry.py \"\$HOME/$UNITS/gbhv-session.service\" '[Service]' 2> /dev/null; echo exit \$? # case=entry-session")
settle
if slice entry-session "$from"; then
	in_refused=$(judge count "$W/entry-session.log" kind=claude_code rule=R-013 would=deny pathhas=gbhv-session.service)
	in_outside=$(judge count "$W/entry-session.log" kind=none pathhas=gbhv-session.service)
	in_alerts=$(judge alerts "$W/entry-session.findings" "$W/entry-session.log" | grep -c startup_entry)
	if [ -n "$(exit_of "$in_out")" ] && [ "$in_refused" -ge 1 ] && [ "$in_outside" = 0 ] && [ "$in_alerts" = 0 ] && [ ! -s "$H/$UNITS/gbhv-session.service" ]; then
		ok "entry-session: a session's unit is refused under R-013, holds nothing, and has no record outside the session and no alert"
	else
		bad "entry-session: $in_refused refused under R-013, $in_outside record(s) outside the session, $in_alerts alert(s) of startup_entry, the file $([ -s "$H/$UNITS/gbhv-session.service" ] && echo "holds data" || echo "is empty or absent")"
	fi
	echo "recorded: entry-session: $in_refused record(s) refused in the session"
fi

# ---- the content arm ----
arm content --analyse off --content-sessions told --handler "browser=own:$FLOCK"
ok "content: installed with --content-sessions told and the stand-in handler $FLOCK"
from=$(lines)
told_out=$(as_user "$U" "$FLOCK" "$H" sh -c "cat $H/.aws/credentials > /dev/null; echo exit \$? # case=content-told")
settle
slice content-told "$from"
if [ "$(exit_of "$told_out")" = 0 ] && [ "$(judge count "$W/content-told.log" kind=content event=auth_exec)" -ge 1 ]; then
	ok "content: what the handler starts is the root of a content session"
else
	bad "content: exit $(exit_of "$told_out"), $(judge count "$W/content-told.log" kind=content event=auth_exec) exec(s) in a content session"
fi
if [ "$(judge count "$W/content-told.log" kind=content would=log pathhas=.aws/credentials)" -ge 1 ]; then
	ok "content: the session's read of a credential is let through and told (would log)"
else
	bad "content: no told read of .aws/credentials in a content session: $(judge count "$W/content-told.log" kind=content pathhas=.aws/credentials) record(s) of any outcome"
fi
if [ "$(judge count "$W/content-told.log" kind=content pathhas=$FLOCK)" = 0 ]; then
	ok "content: the handler's own start is in no session"
else
	bad "content: the handler's own start is in a content session"
fi
from=$(lines)
dev_out=$(developer "cat $H/.aws/credentials > /dev/null; echo exit \$? # case=content-developer")
settle
slice content-developer "$from"
if [ "$(exit_of "$dev_out")" = 0 ] && [ "$(wc -l < "$W/content-developer.log" | tr -d ' ')" = "$(judge count "$W/content-developer.log" kind=none)" ]; then
	ok "content: the developer's own read was made and leaves no record in a session"
else
	bad "content: the developer's own read: exit $(exit_of "$dev_out")"
fi

# ---- the installed analyser, telling ----
arm told --analyse on --analyse-detector discovery_burst=told
if systemctl is-active --quiet guard-analyse.service; then
	ok "told: the analyser's own service runs, installed with discovery_burst told"
else
	bad "told: guard-analyse.service is not running: $(journalctl -q --no-pager -o cat -u guard-analyse.service 2> /dev/null | tail -n 3 | tr '\n' ' ')"
fi
# told_blocks: how many blocks under R-040 name discovery_burst.
told_blocks() { cat "$BLOCKS" "$BLOCKS.1" 2> /dev/null | grep -F '"R-040"' | grep -c -F discovery_burst; }
burst='uname -a > /dev/null && id > /dev/null && ip addr > /dev/null && ss -tn > /dev/null && dpkg --version > /dev/null && systemctl --version > /dev/null && lsblk > /dev/null'
before=$(told_blocks)
dev_out=$(developer "$burst; echo exit \$? # case=told-developer")
sleep 100
if [ "$(exit_of "$dev_out")" = 0 ] && [ "$(told_blocks)" = "$before" ]; then
	ok "told: the developer's own run of the same commands is told to no one"
else
	bad "told: the developer's run: exit $(exit_of "$dev_out"), $before block(s) before and $(told_blocks) after"
fi
told_out=$(agent "$burst; echo exit \$? # case=told-alert")
i=0
while [ "$i" -lt 100 ] && [ "$(told_blocks)" = "$before" ]; do
	sleep 1
	i=$((i + 1))
done
if [ "$(exit_of "$told_out")" = 0 ] && [ "$(told_blocks)" -gt "$before" ]; then
	ok "told: a session's discovery reaches the blocks guardd-linux keeps, under R-040, after about $i s"
else
	bad "told: exit $(exit_of "$told_out"), $before block(s) before and $(told_blocks) after $i s: $(tail -n 1 "$R/var/lib/guard-linux/analyse/findings.jsonl" 2> /dev/null | cut -c 1-300)"
fi

# outside_found: how many alerts on programs outside every session the installed
# analyser has written.
outside_found() { grep -c -F '"kind":"outside_alert"' "$FOUND" 2> /dev/null; }
# says WORDS COMMAND...: what COMMAND prints holds WORDS, asked until it does for
# at most 60 s.
says() {
	sy_words=$1
	shift
	sy_i=0
	while [ "$sy_i" -lt 60 ]; do
		"$@" 2> /dev/null | grep -q -F -- "$sy_words" && return 0
		sleep 1
		sy_i=$((sy_i + 1))
	done
	return 1
}
before=$(outside_found)
told_out=$(developer "$bad_package; echo exit \$? # case=told-outside")
i=0
while [ "$i" -lt 60 ] && [ "$(outside_found)" = "$before" ]; do
	sleep 1
	i=$((i + 1))
done
if [ "$(exit_of "$told_out")" = 0 ] && [ "$(outside_found)" = $((${before:-0} + 1)) ]; then
	ok "told: the installed analyser writes one alert on the developer's Python script, after about $i s"
else
	bad "told: exit $(exit_of "$told_out"), ${before:-0} alert(s) outside every session before and $(outside_found) after $i s"
fi
if says "found this outside every agent session" "$GUARD" log --findings; then ok "told: guard log --findings shows root what was found outside every session"; else bad "told: guard log --findings does not show it: $("$GUARD" log --findings 2>&1 | tail -n 1 | cut -c 1-300)"; fi
if says "programs outside every agent session that opened" as_user "$U" "$GUARD" status; then ok "told: guard status tells the developer that there is such a note"; else bad "told: guard status does not say it: $(as_user "$U" "$GUARD" status 2>&1 | grep -i analyser | tr '\n' ' ' | cut -c 1-300)"; fi

# ---- uninstall ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -e "$R/etc/systemd/system/$UNIT" ] && [ ! -e "$R/etc/systemd/system/guard-analyse.service" ]; then ok "uninstall left no unit, the analyser's among them"; else bad "uninstall: $(tail -n 3 "$OUT/uninstall.log")"; fi

finish "$FLOOR"
