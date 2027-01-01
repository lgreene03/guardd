#!/bin/sh
# What a session's use of a removable disk or a share is told as on Linux
# (R-036), checked as root inside the Ubuntu VM linux-spike, started contained
# (scripts/vm/start-contained.sh), never on a physical machine, with
# guardd-linux and guard built at $SRC/target/release. The VM's disks are
# virtio, so no real removable volume is there: a loopback ext4 image stands
# in, made removable by --volume, which the disk's own attribute would not (a
# loop device says 0, which the check shows by a third image left unlisted).
# It installs Guard with packaging/linux/guard-setup.sh, without the SSH agent
# or the git helper, once for each setting, and acts as one disposable account
# it makes and deletes, gvol1, whose stand-in agent is a copy of Ubuntu's env
# where Claude Code's root rule looks. It stops, before anything is changed
# and before its clean-up is armed, unless the machine holds the marker
# scripts/vm/start-contained.sh leaves, is a virtual machine (not a
# container) and cannot reach its host. It checks:
#   - before anything is judged, in each arm, that the daemon under test is
#     this tree's own build and serves: its help names --volumes, the
#     installed file and the running process have the tree's SHA-256, and its
#     report socket answers; else the run stops, loudly;
#   - the installer's default: the unit gives --volumes told and status says
#     so; a real NFS share, this machine's own on its loopback
#     (loopback-nfs.py), is marked, a session's writes to it told once and a
#     read told, and the developer's own write, and a session whose project is
#     on it, not told;
#   - with --volumes told and --volume for two mount points, one of them
#     mounted before the daemon starts: the start line names it and not the
#     other; guard coverage's row names it as marked; a session's write to it
#     is told under R-036 (a record of would log, arg write) and let through,
#     told once for the session however many writes it makes; a session's
#     read of a file on it is told as an open; the developer's own write
#     leaves no record; a session whose project is on the volume is not told
#     of it, the volume being its own;
#   - the second mounted after the daemon started: marked within seconds, a
#     session's write to it told; unmounted, forgotten, said in the journal
#     and gone from coverage's row; mounted again, marked again and told
#     again to a new session;
#   - a third image mounted and not listed, which its disk calls fixed: not
#     judged;
#   - --volume-own, as a pair: a volume named by --volume alone, through a
#     bind mount of it, is told, which shows it would be judged; named
#     --volume-own by its other mount point as well it is not, nor is its bind
#     mount, and coverage's row leaves both out, while the first volume is
#     still told;
#   - --volumes off: nothing told, coverage's row off;
#   - --volumes refused refused at the start, with its reason: a write is seen
#     after it is made, so Linux can tell it and cannot refuse it;
#   - uninstall leaving the unit and its record gone.
# Each case that says a use is not told shows first that the use was made: its
# command ended well and left what it wrote. Every result line starts pass: or
# FAIL:; what is recorded and not judged starts recorded:; the last lines say
# the counts and the verdict by the floor.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64. The volumes are ext4 images and one NFS
# share. No real removable disk has been tried.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-volume-check}
PROGRAMS=/opt/guard-volume-check-programs
W=/tmp/guard-volume-check-work
M=/mnt/guard-volume-check
AGENT=.local/share/claude/versions/9.9.9-guard-volume-check
# PROVISIONAL: the passing cases a whole run has, counted by hand from the
# cases below and confirmed on kernel 7.0 alone: the installer's default arm's 15 (the
# install, the unit, status, coverage, the share's writes told once, its read
# told, the developer's own write, the project on it, files replaced just
# after they are written, one thread, the unmount, the thread's end, a leased file refused, others
# opened meanwhile, the daemon going on), the told arm's 13 (the install, the
# start line, coverage, a write told, told once, a read told, the developer's
# own write, the project's volume, the second volume marked after the mount,
# its write told, forgotten, marked and told again, the unlisted image), the
# own arm's 4 (the volume named by --volume alone told, the volume and its
# bind mount not told once named own, coverage, the first volume still told),
# the off arm's 2, the refusal of --volumes refused 1 and the uninstall's 1,
# 36.
FLOOR=36
# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"

# The machine is judged before the traps that clean up are armed, so that one
# that is refused is left as it was found.
[ "$(id -u)" = 0 ] || {
	echo "FAIL: this runs as root, inside the VM"
	exit 1
}
assert_contained

installed=no
share() { timeout 60 python3 -I "$SRC/scripts/linux/loopback-nfs.py" "$@"; }
unmount_all() {
	mountpoint -q "$M/nfs" 2> /dev/null && share stop "$M/nfs"
	for d in bb a b plain; do
		mountpoint -q "$M/$d" 2> /dev/null && { umount "$M/$d" 2> /dev/null || umount -l "$M/$d" 2> /dev/null; }
	done
	for d in a b plain; do
		for l in $(losetup -j "$W/$d.img" 2> /dev/null | cut -d: -f1); do
			losetup -d "$l" 2> /dev/null
		done
	done
}
clean() {
	pkill -9 -u gvol1 2> /dev/null
	sleep 1
	unmount_all
	id gvol1 > /dev/null 2>&1 && userdel -r gvol1 > /dev/null 2>&1
	rm -rf "$W" "$M"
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
for t in mkfs.ext4 losetup mount umount mountpoint python3; do
	command -v "$t" > /dev/null || {
		echo "FAIL: $t is not installed, and this check installs nothing"
		exit 1
	}
done
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
install -d -m 0700 -o root -g root "$W"
install -d -m 0755 -o root -g root "$M" "$M/a" "$M/b" "$M/bb" "$M/plain" "$M/nfs"
useradd -m -s /bin/bash gvol1 || {
	echo "FAIL: cannot make gvol1"
	exit 1
}
install -d -m 0755 -o gvol1 -g gvol1 /home/gvol1/.local /home/gvol1/.local/share /home/gvol1/.local/share/claude /home/gvol1/.local/share/claude/versions
install -m 0755 -o gvol1 -g gvol1 /usr/bin/env "/home/gvol1/$AGENT"
for d in a b plain; do
	truncate -s 48M "$W/$d.img" && mkfs.ext4 -q -F "$W/$d.img" > /dev/null 2>&1 || {
		echo "FAIL: the image $d could not be made"
		exit 1
	}
done
# mount_image NAME: the image mounted at $M/NAME, its top folder gvol1's, and
# a project folder in it.
mount_image() {
	mount -o loop "$W/$1.img" "$M/$1" || return 1
	chown gvol1:gvol1 "$M/$1"
	install -d -m 0755 -o gvol1 -g gvol1 "$M/$1/proj"
}
agent() { as_user gvol1 "/home/gvol1/$AGENT" sh -c "$1"; }
# agent_in DIR COMMAND: the agent started with DIR its working folder, so
# that DIR is its session's project.
agent_in() { as_user gvol1 sh -c 'cd "$1" && exec "$2" sh -c "$3"' sh "$1" "/home/gvol1/$AGENT" "$2"; }
# wrote WHO FILE WORD: WHO, the agent or the developer, writes WORD into
# FILE and it is there: the exit status and the file say the use was made, so
# that a use not told is not one that never happened.
wrote() {
	case $1 in
	agent) w_out=$(agent "echo $3 > $2; echo exit \$?") ;;
	*) w_out=$(as_user gvol1 sh -c "echo $3 > $2; echo exit \$?") ;;
	esac
	[ "$(exit_of "$w_out")" = 0 ] && [ "$(cat "$2" 2> /dev/null)" = "$3" ]
}
coverage() { as_user gvol1 "$GUARD" coverage --json 2> /dev/null; }
# row_text: R-036's row, as coverage says it, its read text.
row_text() {
	coverage | python3 -I -c 'import json, sys
d = json.load(sys.stdin)
for r in d.get("rows", []):
    if r.get("rule") == "R-036":
        print(r.get("read", ""))'
}
# marks_listed POINT: whether the row's list of what is marked, the words
# after "): marked: " up to its semicolon, holds POINT as one of its items.
marks_listed() {
	row_text | python3 -I -c 'import re, sys
text = sys.stdin.read()
m = re.search(r"\): marked: ([^;]*)", text)
items = [i.strip() for i in m.group(1).split(", ")] if m else []
sys.exit(0 if sys.argv[1] in items else 1)' "$1"
}
# wait_listed POINT YES|NO: within 15 s coverage's row names POINT among
# what is marked (or does not).
wait_listed() {
	wl_i=0
	while [ "$wl_i" -lt 150 ]; do
		if marks_listed "$1"; then
			[ "$2" = YES ] && return 0
		else
			[ "$2" = NO ] && return 0
		fi
		sleep 0.1
		wl_i=$((wl_i + 1))
	done
	return 1
}
# arm NAME FLAG...: Guard installed again with FLAGs, serving, and the tree's
# own build, or the arm's own failure said and the run stopped.
arm() {
	installed=yes
	ar_name=$1
	shift
	if install_as "$ar_name" "$@" && wait_serving; then
		assert_fresh --volumes
		return 0
	fi
	bad "$ar_name: install or start: $(tail -n 3 "$OUT/install-$ar_name.log")"
	exit 1
}

echo "recorded: kernel $(uname -r)"
mount_image a || {
	echo "FAIL: the first image would not mount"
	exit 1
}
mount_image plain || {
	echo "FAIL: the unlisted image would not mount"
	exit 1
}
install -d -m 0755 -o gvol1 -g gvol1 "$W/share" "$W/share/proj"
share start "$W/share" "$M/nfs" || {
	echo "FAIL: the NFS share would not be served and mounted"
	exit 1
}

# ---- the installer's default, with a real NFS share ----
arm default
ok "default: installed with no --volumes"
if grep -q -- ' --volumes told' "/etc/systemd/system/$UNIT"; then ok "default: the unit gives --volumes told"; else bad "default: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-default.txt" 2>&1
if grep -q '^volumes: told, so' "$OUT/status-default.txt"; then ok "default: guard-setup status says told"; else bad "default: status: $(grep '^volumes' "$OUT/status-default.txt")"; fi
if wait_listed "$M/nfs" YES && ! marks_listed "$M/a" && ! marks_listed "$M/plain"; then ok "default: coverage's row names the share as marked, and neither image"; else bad "default: coverage's row: $(row_text | cut -c 1-300)"; fi
from=$(lines)
out=$(agent "echo one > $M/nfs/f1; echo two > $M/nfs/f2; echo exit \$?")
if [ "$(exit_of "$out")" = 0 ] && [ "$(cat "$W/share/f2" 2> /dev/null)" = two ] && wait_records "$from" 1 rule=R-036 would=log kind=claude_code arg0=write "path=$M/nfs"; then
	sleep 2
	n=$(records "$from" rule=R-036 arg0=write "path=$M/nfs")
	if [ "$n" = 1 ]; then ok "default: a session's two writes to the share reach it and are told once"; else bad "default: two writes of one session to the share were told $n times"; fi
else
	bad "default: a session's write to the share: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-036 "path=$M/nfs") record(s)"
fi
from=$(lines)
out=$(agent "cat $M/nfs/f1 > /dev/null; echo exit \$?")
if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-036 would=log arg0=open "path=$M/nfs"; then
	ok "default: a session's read of a file on the share is told as an open"
else
	bad "default: a session's read of the share: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-036 "path=$M/nfs") record(s)"
fi
from=$(lines)
dev_ok=no
wrote developer "$M/nfs/f3" dev && dev_ok=yes
sleep 2
if [ "$dev_ok" = yes ] && [ "$(records "$from" rule=R-036)" = 0 ]; then ok "default: the developer's own write to the share leaves no record"; else bad "default: the developer's own write to the share (made: $dev_ok) left $(records "$from" rule=R-036) record(s)"; fi
from=$(lines)
out=$(agent_in "$M/nfs/proj" "echo mine > $M/nfs/proj/f; echo exit \$?")
sleep 2
if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" rule=R-036)" = 0 ]; then ok "default: a session whose project is on the share is not told of it"; else bad "default: the session whose project is on the share (exit $(exit_of "$out")) was told $(records "$from" rule=R-036) time(s)"; fi
# NFS keeps a replaced file under another name while anyone holds it open, and
# its folder then cannot be deleted, so a watch that held files would break a
# build's own clean-up.
kept=$(as_user gvol1 sh -c 'cd "$1" && i=0 && while [ "$i" -lt 1000 ]; do echo old > "o$i"; echo new > n; mv -f n "o$i"; i=$((i + 1)); done; ls -A | grep -c "^[.]nfs"' sh "$M/nfs/proj" 2> "$OUT/replace.err")
if [ "$kept" = 0 ] && [ "$(cat "$M/nfs/proj/o999" 2> /dev/null)" = new ]; then ok "default: 1,000 files just written to the share are replaced, and none is left held"; else bad "default: 1,000 files replaced on the share left ${kept:-no count of} held: $(head -n 1 "$OUT/replace.err")"; fi
share_threads() { cat "/proc/$(systemctl show -p MainPID --value "$UNIT")"/task/*/comm 2> /dev/null | grep -c '^share$'; }
if [ "$(share_threads)" = 1 ]; then ok "default: one thread watches the share"; else bad "default: $(share_threads) threads watch the share"; fi
as_user gvol1 sh -c "echo last > $M/nfs/f4"
if share stop "$M/nfs" 2> "$OUT/share-stop.err"; then ok "default: the share is unmounted just after its last use"; else bad "default: the share could not be unmounted: $(tail -n 1 "$OUT/share-stop.err")"; fi
i=0
while [ "$(share_threads)" != 0 ] && [ "$i" -lt 20 ]; do
	sleep 1
	i=$((i + 1))
done
if [ "$(share_threads)" = 0 ]; then ok "default: its thread ends once it is unmounted"; else bad "default: $(share_threads) threads still watch a share unmounted 20 s ago"; fi

# A file server takes a lease on each file it hands out, and so may any
# account on a file of its own. A daemon that waited for a lease's holder
# would answer no open on the machine meanwhile.
leased=/home/gvol1/guard-volume-check-leased
as_user gvol1 sh -c "echo leased > $leased"
as_user gvol1 python3 -I -c 'import fcntl, signal, sys, time
signal.signal(signal.SIGIO, signal.SIG_IGN)
f = open(sys.argv[1])
for n in range(20):
    try:
        fcntl.fcntl(f, fcntl.F_SETLEASE, fcntl.F_WRLCK)
        break
    except OSError:
        time.sleep(0.1)
else:
    sys.exit("no lease")
print("held", flush=True)
time.sleep(60)' "$leased" > "$OUT/lease.out" 2>&1 &
holder=$!
i=0
while ! grep -q held "$OUT/lease.out" && [ "$i" -lt 50 ]; do
	sleep 0.2
	i=$((i + 1))
done
pid_before=$(systemctl show -p MainPID --value "$UNIT")
at=$(date +%s%N)
timeout 20 cat "$leased" > /dev/null 2> "$OUT/leased.err" &
asker=$!
timeout 20 cat /etc/hostname > /dev/null
wait "$asker"
rc=$?
took=$((($(date +%s%N) - at) / 1000000))
if grep -q held "$OUT/lease.out" && [ "$rc" = 1 ] && grep -q 'not permitted' "$OUT/leased.err"; then ok "default: a file another program holds a lease on is refused, not waited for"; else bad "default: the leased file: exit $rc, $(cat "$OUT/lease.out" "$OUT/leased.err" 2> /dev/null | tr '\n' ' ')"; fi
if [ "$took" -lt 2000 ]; then ok "default: and other files are opened meanwhile ($took ms)"; else bad "default: an open of the leased file and one of another took $took ms"; fi
# Asked for alone: the kernel says nothing of a file it could not open among
# others.
i=0
while [ "$i" -lt 5 ]; do
	timeout 20 cat "$leased" > /dev/null 2>&1
	sleep 0.3
	i=$((i + 1))
done
if [ "$(systemctl show -p MainPID --value "$UNIT")" = "$pid_before" ] && wait_said "refused an open of a file the kernel would not open for Guard to look at, as when another program holds a lease on it: Resource temporarily unavailable"; then ok "default: the same daemon goes on, and says so"; else bad "default: the daemon was $pid_before and is $(systemctl show -p MainPID --value "$UNIT")"; fi
pkill -u gvol1 -f guard-volume-check-leased
wait "$holder" 2> /dev/null
rm -f "$leased"

# ---- told, with --volume for two mount points ----
arm told --volumes told --volume "$M/a" --volume "$M/b"
ok "told: installed with --volumes told and --volume for $M/a and $M/b"
if wait_said "volumes judged under R-036, a session's use of one told: $M/a (removable, named by --volume)" && ! daemon_said "$M/b (removable"; then
	ok "told: the start line names $M/a, mounted, and not $M/b, which is not"
else
	bad "told: the start line: $(journalctl -q --no-pager -o cat -u "$UNIT" 2> /dev/null | grep 'volumes' | tail -n 3 | tr '\n' ' ')"
fi
if wait_listed "$M/a" YES && ! marks_listed "$M/b" && ! marks_listed "$M/plain"; then
	ok "told: guard coverage's row names $M/a as marked, and neither $M/b nor the unlisted image"
else
	bad "told: coverage's row: $(row_text | cut -c 1-300)"
fi
from=$(lines)
out=$(agent "echo one > $M/a/f1; echo two > $M/a/f2; echo three >> $M/a/f1; echo exit \$?")
if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-036 would=log kind=claude_code arg0=write "path=$M/a"; then
	ok "told: a session's write to $M/a is let through and told under R-036"
else
	bad "told: a session's write: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-036 arg0=write "path=$M/a") record(s), the journal: $(journalctl -q --no-pager -o cat -u "$UNIT" 2> /dev/null | grep -c 'R-036') lines of R-036"
fi
sleep 2
if [ "$(records "$from" rule=R-036 arg0=write "path=$M/a")" = 1 ]; then
	ok "told: three writes of one session to one volume are told once"
else
	bad "told: the writes of one session were told $(records "$from" rule=R-036 arg0=write "path=$M/a") times"
fi
from=$(lines)
out=$(agent "cat $M/a/f1 > /dev/null; echo exit \$?")
if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-036 would=log arg0=open "path=$M/a" && [ "$(records "$from" rule=R-036 arg0=write)" = 0 ]; then
	ok "told: a session's read of a file on $M/a is told as an open, and as no write"
else
	bad "told: a session's read: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-036 arg0=open) open(s), $(records "$from" rule=R-036 arg0=write) write(s)"
fi
from=$(lines)
dev_ok=no
wrote developer "$M/a/f3" dev && as_user gvol1 sh -c "cat $M/a/f1 > /dev/null" && dev_ok=yes
sleep 2
if [ "$dev_ok" = yes ] && [ "$(records "$from" rule=R-036)" = 0 ]; then ok "told: the developer's own write and read were made and leave no record"; else bad "told: the developer's own use (made: $dev_ok) left $(records "$from" rule=R-036) record(s)"; fi
from=$(lines)
out=$(agent_in "$M/a/proj" "echo mine > $M/a/proj/f; cat $M/a/proj/f > /dev/null; echo exit \$?")
sleep 2
if [ "$(exit_of "$out")" = 0 ] && [ "$(cat "$M/a/proj/f" 2> /dev/null)" = mine ] && [ "$(records "$from" rule=R-036 "path=$M/a")" = 0 ]; then
	ok "told: a session whose project is on $M/a, which wrote there, is not told of it: the volume is its own"
else
	bad "told: the session whose project is on the volume (exit $(exit_of "$out"), wrote: $(cat "$M/a/proj/f" 2> /dev/null)) was told $(records "$from" rule=R-036 "path=$M/a") time(s)"
fi
# The second volume, mounted after the daemon started.
mount_image b || {
	echo "FAIL: the second image would not mount"
	exit 1
}
if wait_listed "$M/b" YES; then ok "told: $M/b, mounted after the daemon started, is marked"; else bad "told: $M/b was not named as marked within 15 s: $(row_text | cut -c 1-300)"; fi
from=$(lines)
out=$(agent "echo b > $M/b/f1; echo exit \$?")
if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-036 would=log arg0=write "path=$M/b"; then
	ok "told: a session's write to $M/b is told"
else
	bad "told: a session's write to $M/b: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-036 "path=$M/b") record(s)"
fi
umount "$M/b" 2> "$OUT/umount.err"
if wait_listed "$M/b" NO && wait_said "volumes: $M/b is no longer mounted, so it is forgotten (R-036)"; then
	ok "told: $M/b unmounted is forgotten, said in the journal and gone from coverage's row"
else
	bad "told: $M/b after its unmount: $(cat "$OUT/umount.err") $(row_text | cut -c 1-300)"
fi
if mount_image b && wait_listed "$M/b" YES; then
	from=$(lines)
	out=$(agent "echo again > $M/b/f2; echo exit \$?")
	if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-036 would=log arg0=write "path=$M/b"; then
		ok "told: $M/b mounted again is marked again, and a new session's write to it is told again"
	else
		bad "told: $M/b after its mount again: exit $(exit_of "$out"), $(records "$from" rule=R-036 "path=$M/b") record(s)"
	fi
else
	bad "told: $M/b mounted again was not mounted, or not marked within 15 s: $(row_text | cut -c 1-300)"
fi
from=$(lines)
if wrote agent "$M/plain/f1" p; then
	sleep 3
	if [ "$(records "$from" rule=R-036 "path=$M/plain")" = 0 ] && ! marks_listed "$M/plain"; then
		ok "told: an image its disk calls fixed and no --volume names, written to, is not judged"
	else
		bad "told: the unlisted image: $(records "$from" rule=R-036 "path=$M/plain") record(s), coverage: $(row_text | cut -c 1-200)"
	fi
else
	bad "told: the session's write to the unlisted image was not made"
fi

# ---- --volume-own, as a pair: told without it, not told with it ----
mount --bind "$M/b" "$M/bb" || {
	echo "FAIL: the bind mount of $M/b would not be made"
	exit 1
}
arm ownctl --volumes told --volume "$M/a" --volume "$M/bb"
if wait_listed "$M/b" YES; then
	from=$(lines)
	out=$(agent "echo c1 > $M/b/ctl1; echo exit \$?")
	if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-036 would=log arg0=write "path=$M/b"; then
		ok "own: with --volume alone, through its bind mount, a session's write to $M/b is told, so the volume is judged"
	else
		bad "own: the control, a write to $M/b named by --volume alone: exit $(exit_of "$out"), $(records "$from" rule=R-036 "path=$M/b") record(s)"
	fi
else
	bad "own: the control's volume was not marked: $(row_text | cut -c 1-300)"
fi
arm own --volumes told --volume "$M/a" --volume "$M/bb" --volume-own "$M/b"
wait_listed "$M/a" YES
from=$(lines)
if wrote agent "$M/b/o1" o1 && wrote agent "$M/bb/o2" o2; then
	sleep 3
	if [ "$(records "$from" rule=R-036 "path=$M/b")" = 0 ] && [ "$(records "$from" rule=R-036 "path=$M/bb")" = 0 ]; then
		ok "own: with --volume-own $M/b as well, a session's writes to the volume and its bind mount are made and not told"
	else
		bad "own: the volume named own was told $(records "$from" rule=R-036 "path=$M/b") and $(records "$from" rule=R-036 "path=$M/bb") time(s)"
	fi
else
	bad "own: a session's write to the volume named own was not made"
fi
if ! marks_listed "$M/b" && ! marks_listed "$M/bb" && marks_listed "$M/a"; then ok "own: coverage's row names $M/a and leaves the volume and its bind mount out"; else bad "own: coverage's row: $(row_text | cut -c 1-300)"; fi
from=$(lines)
out=$(agent "echo a4 > $M/a/f4; echo exit \$?")
if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-036 would=log arg0=write "path=$M/a"; then ok "own: the first volume is still told"; else bad "own: $M/a is no longer told: exit $(exit_of "$out")"; fi
umount "$M/bb" 2> /dev/null

# ---- --volumes off ----
arm off --volumes off
from=$(lines)
if wrote agent "$M/a/f5" off; then
	sleep 3
	if [ "$(records "$from" rule=R-036)" = 0 ]; then ok "off: a session's write, made, is not told"; else bad "off: $(records "$from" rule=R-036) record(s)"; fi
else
	bad "off: the session's write was not made"
fi
if row_text | grep -q 'Off (R-036): --volumes off was given'; then ok "off: coverage's row says off under R-036"; else bad "off: coverage's row: $(row_text | cut -c 1-200)"; fi

# ---- --volumes refused is refused ----
timeout 5 "$SRC/target/release/guardd-linux" --enforce --volumes refused > "$OUT/refused.out" 2>&1
refused_rc=$?
if [ "$refused_rc" = 2 ] && grep -q 'not refused' "$OUT/refused.out" && grep -q 'cannot refuse' "$OUT/refused.out"; then
	ok "refused: --volumes refused is refused at the start, with its reason"
else
	bad "refused: --volumes refused: exit $refused_rc, $(head -n 2 "$OUT/refused.out" | tr '\n' ' ')"
fi

# ---- uninstall ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -f /etc/guard-linux/setup.conf ] && [ ! -e "/etc/systemd/system/$UNIT" ]; then ok "uninstall left no record and no unit"; else bad "uninstall: $(tail -n 3 "$OUT/uninstall.log")"; fi

finish "$FLOOR"
