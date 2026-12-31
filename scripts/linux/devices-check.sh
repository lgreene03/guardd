#!/bin/sh
# What a session's open of a device node is judged as on Linux (R-102),
# checked as root inside the Ubuntu VM linux-spike, never on a physical
# machine, with guardd-linux and guard built at $SRC/target/release. The nodes
# are decoys: character and block nodes the check makes with mknod in a scratch
# folder of its own, at the numbers the rule names and beside them at numbers
# it does not, and one loop device it makes over a file of its own as the
# block decoy; no node of /dev is opened, and nothing is written to any of
# them, since an open is all that is judged. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper,
# once for each setting, and acts as one disposable account it makes and
# deletes, gdev1, whose stand-in agent is a copy of Ubuntu's env where Claude
# Code's root rule looks. It stops, before anything is changed and before its
# clean-up is armed, unless the machine holds the marker
# scripts/vm/start-contained.sh leaves, is a virtual machine (not a
# container) and cannot reach its host, and unless the scratch folder is on a
# file system mounted without nodev, on which the kernel refuses a node's open
# before Guard's hook is asked. It checks:
#   - before anything is judged, that the daemon under test is this tree's own
#     build and serves: its help names --device-capture, the installed file
#     and the running process have the tree's SHA-256, and its report socket
#     answers; else the run stops, loudly;
#   - by default, capture told and raw refused: the unit gives neither flag,
#     status and guard coverage say so, and the daemon's log says the program
#     loaded and in which form (LSM or tracing), which is recorded; a
#     session's open of each capture node, read or write, is let through and
#     told once under R-102, a record of would log, sent allow; of each raw
#     node, the block decoys, the loop device and the memory nodes, for
#     writing is refused and recorded as would deny, sent deny, and for
#     reading is told; a node of no class the rule names, a regular file named
#     like a device and a node made at another path of the same numbers are
#     judged as their numbers say; the developer's own open of each is let
#     through and leaves no record;
#   - --device-capture refused: each capture node refused to the session, the
#     developer's own let through;
#   - --device-raw told: the raw nodes' write told and let through;
#   - both off: no program loaded, none judged, and no record;
#   - uninstall leaving the unit and its record gone.
# An open of a character node that no driver serves fails with its own error
# after Guard's hook has let it through, so a refusal is read from the record
# and not from the error alone. Every result line starts pass: or FAIL:; what
# is recorded and not judged starts recorded:; the last lines say the counts
# and the verdict by the floor. Written to fail against the build before: on
# a daemon without R-102 no node has a record, so every case that looks for
# one fails, and its help does not name --device-capture, so the run stops at
# the freshness check.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64. The verifier's taking the program there is
# what a run on each shows.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-devices-check}
PROGRAMS=/opt/guard-devices-check-programs
W=/tmp/guard-devices-check-work
S=/var/tmp/guard-devices-check-share
AGENT=.local/share/claude/versions/9.9.9-guard-devices-check
# PROVISIONAL: the passing cases a whole run has, counted by hand from the
# cases below and confirmed on kernel 7.0 alone: the default arm's 41 (the install,
# the unit, status, coverage and guard status, 4 nodes no rule names, 7
# capture nodes opened for reading and for writing and 6 raw nodes opened for
# writing and for reading, the developer's own opens, a block node at another
# path, a regular file named mem, and the loop device's 3), the capture
# refused arm's 10 (the install, coverage, 7 nodes and the developer's), the
# raw told arm's 7 (the install and 6 nodes), the off arm's 4 and the
# uninstall's 1, 63. A machine that cannot make a loop device passes 60. After
# the first passing run on 7.0 and on 6.8 it is set to the cases that run
# passed.
FLOOR=63
# Off Linux, or as another user than root, nothing is read or made.
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || {
	echo "FAIL: devices-check runs as root inside the Linux VM"
	exit 2
}
# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"

# Each node the check makes: its name, type, major and minor.
CAPTURE="c13_64:c:13:64 c13_63:c:13:63 c29_0:c:29:0 c81_0:c:81:0 c116_1:c:116:1 c10_223:c:10:223 c10_239:c:10:239"
RAW="c1_1:c:1:1 c1_2:c:1:2 c1_4:c:1:4 c21_0:c:21:0 b8_0:b:8:0 b259_1:b:259:1"
OTHER="c1_3:c:1:3 c5_0:c:5:0 c10_229:c:10:229 c226_0:c:226:0"

assert_contained

installed=no
loop=""
clean() {
	pkill -9 -u gdev1 2> /dev/null
	sleep 1
	id gdev1 > /dev/null 2>&1 && userdel -r gdev1 > /dev/null 2>&1
	[ -n "$loop" ] && losetup -d "$loop" 2> /dev/null
	rm -rf "$W" "$S"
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
install -d -m 0755 -o root -g root "$S" "$S/nodes" "$S/elsewhere"
# A node opened on a file system mounted nodev is refused by the kernel before
# any hook: the check needs one that is not.
if findmnt -no OPTIONS -T "$S" | tr ',' '\n' | grep -qx nodev; then
	echo "STOP: $S is on a file system mounted nodev, where the kernel refuses a node's open before Guard's hook is asked"
	exit 1
fi
useradd -m -s /bin/bash gdev1 || {
	echo "FAIL: cannot make gdev1"
	exit 1
}
install -d -m 0755 -o gdev1 -g gdev1 /home/gdev1/.local /home/gdev1/.local/share /home/gdev1/.local/share/claude /home/gdev1/.local/share/claude/versions
install -m 0755 -o gdev1 -g gdev1 /usr/bin/env "/home/gdev1/$AGENT"
for spec in $CAPTURE $RAW $OTHER; do
	name=${spec%%:*}
	rest=${spec#*:}
	mknod -m 0666 "$S/nodes/$name" "${rest%%:*}" "$(echo "$rest" | cut -d: -f2)" "$(echo "$rest" | cut -d: -f3)"
done
# A node of the block decoy's numbers at another path, and a regular file
# named like a device.
mknod -m 0666 "$S/elsewhere/sda" b 8 0
printf 'x' > "$S/elsewhere/mem"
chmod 0666 "$S/elsewhere/mem"
# The one real block device: a loop device over a file of the check's own.
dd if=/dev/zero of="$W/disk.img" bs=1k count=256 > /dev/null 2>&1
loop=$(losetup --find --show "$W/disk.img" 2> /dev/null) || loop=""
if [ -n "$loop" ]; then chmod 0666 "$loop"; fi
cat > "$S/open.py" << 'EOF'
import os, sys
path, how = sys.argv[1], sys.argv[2]
flags = {"r": os.O_RDONLY, "w": os.O_WRONLY, "rw": os.O_RDWR}[how]
try:
    fd = os.open(path, flags | os.O_NONBLOCK)
except OSError as e:
    print("error", e.errno, flush=True)
    sys.exit(1)
os.close(fd)
print("opened", flush=True)
EOF
chmod 0644 "$S/open.py"
agent() { as_user gdev1 "/home/gdev1/$AGENT" sh -c "$1"; }
developer() { as_user gdev1 sh -c "$1"; }
# open_as WHO NODE HOW: the node opened by the agent's session or by the
# developer, read, write or both: the helper's own output and exit status.
open_as() {
	case $1 in
	agent) agent "python3 -I $S/open.py $2 $3; echo exit \$?" ;;
	*) developer "python3 -I $S/open.py $2 $3; echo exit \$?" ;;
	esac
}
# nrec FROM NUMBERS WOULD SENT: how many R-102 records after line FROM name
# the node by its numbers, as the decision log writes them, with this answer.
nrec() { records "$1" rule=R-102 "path=device $2" ${3:+would=$3} ${4:+sent=$4} kind=claude_code; }
anyrec() { records "$1" rule=R-102 "path=device $2"; }

echo "recorded: kernel $(uname -r), the block decoy is ${loop:-NOT MADE}"
if [ -z "$loop" ]; then echo "recorded: no loop device could be made, so the loop device's cases are not run"; fi

# judge_arm ARM CAPTURE_WANT RAW_WRITE_WANT RAW_READ_WANT: for each node of the
# classes, a session's open read, written, and the developer's own.
# WANTs are the record each should leave: log, deny, or none.
judge_arm() {
	ja_arm=$1
	ja_cap=$2
	ja_raww=$3
	ja_rawr=$4
	for spec in $CAPTURE; do
		n=${spec%%:*}
		rest=${spec#*:}
		nums=$(echo "$rest" | cut -d: -f2,3)
		for how in r w; do
			from=$(lines)
			open_as agent "$S/nodes/$n" "$how" > "$OUT/open.out" 2>&1
			judged_one "$ja_arm" "capture $n opened $how" "$from" "$nums" "$ja_cap"
		done
	done
	for spec in $RAW; do
		n=${spec%%:*}
		rest=${spec#*:}
		nums=$(echo "$rest" | cut -d: -f2,3)
		from=$(lines)
		open_as agent "$S/nodes/$n" w > "$OUT/open.out" 2>&1
		judged_one "$ja_arm" "raw $n opened for writing" "$from" "$nums" "$ja_raww"
		from=$(lines)
		open_as agent "$S/nodes/$n" r > "$OUT/open.out" 2>&1
		judged_one "$ja_arm" "raw $n opened for reading" "$from" "$nums" "$ja_rawr"
	done
}
# judged_one ARM WHAT FROM NUMBERS WANT: the record WANT says is there, as
# log (would log, sent allow), deny (would deny, sent deny) or none, within
# the worker's wait; and for a refusal that the open did not succeed.
judged_one() {
	jo_arm=$1
	jo_what=$2
	jo_from=$3
	jo_nums=$4
	jo_want=$5
	case $jo_want in
	log)
		if wait_records "$jo_from" 1 rule=R-102 would=log sent=allow kind=claude_code "path=device $jo_nums"; then
			ok "$jo_arm: $jo_what is told and let through"
		else
			bad "$jo_arm: $jo_what: $(anyrec "$jo_from" "$jo_nums") record(s), none told"
		fi
		;;
	deny)
		if wait_records "$jo_from" 1 rule=R-102 would=deny sent=deny kind=claude_code "path=device $jo_nums" && grep -q '^exit 1$' "$OUT/open.out"; then
			ok "$jo_arm: $jo_what is refused and recorded"
		else
			bad "$jo_arm: $jo_what: $(tr '\n' ' ' < "$OUT/open.out"), $(nrec "$jo_from" "$jo_nums" deny deny) refusal(s)"
		fi
		;;
	*)
		sleep 1
		if [ "$(anyrec "$jo_from" "$jo_nums")" = 0 ]; then
			ok "$jo_arm: $jo_what is not judged, and leaves no record"
		else
			bad "$jo_arm: $jo_what left $(anyrec "$jo_from" "$jo_nums") record(s)"
		fi
		;;
	esac
}
# developer_all ARM: the developer's own open of every node, read and written,
# is let through by Guard and leaves no R-102 record.
developer_all() {
	from=$(lines)
	for spec in $CAPTURE $RAW $OTHER; do
		developer "python3 -I $S/open.py $S/nodes/${spec%%:*} r" > /dev/null 2>&1
		developer "python3 -I $S/open.py $S/nodes/${spec%%:*} w" > /dev/null 2>&1
	done
	sleep 1
	if [ "$(records "$from" rule=R-102)" = 0 ]; then ok "$1: the developer's own open of every node, read and written, the control, leaves no record"; else bad "$1: the developer's opens left $(records "$from" rule=R-102) record(s)"; fi
}

# ---- by default: capture told, raw refused ----
installed=yes
if install_as default && wait_serving; then
	ok "default: installed with neither --device-capture nor --device-raw"
else
	bad "default: install: $(tail -n 3 "$OUT/install-default.log")"
	exit 1
fi
assert_fresh --device-capture --device-raw
if ! grep -q -e '--device-capture' -e '--device-raw' "/etc/systemd/system/$UNIT"; then ok "default: the unit gives neither flag, the defaults"; else bad "default: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-default.txt" 2>&1
if grep -q '^devices: a session.s open of an input, video, sound or framebuffer device is told, and of a disk device or kernel memory refused' "$OUT/status-default.txt"; then ok "default: guard-setup status says capture told and raw refused"; else bad "default: status: $(grep '^devices' "$OUT/status-default.txt")"; fi
as_user gdev1 "$GUARD" coverage > "$OUT/coverage-default.txt" 2>&1
if grep -q 'Enforced in part (R-102)' "$OUT/coverage-default.txt"; then ok "default: guard coverage's row says enforced in part under R-102"; else bad "default: coverage: $(grep 'R-102' "$OUT/coverage-default.txt" | head -n 1)"; fi
as_user gdev1 "$GUARD" status > "$OUT/guard-status-default.txt" 2>&1
if grep -q 'Devices a session opens (R-102): .*Guard.s BPF program is loaded' "$OUT/guard-status-default.txt"; then ok "default: guard status says the program is loaded"; else bad "default: guard status: $(grep 'R-102' "$OUT/guard-status-default.txt" | head -n 1)"; fi
journalctl -q --no-pager -o cat -u "$UNIT" 2> /dev/null | grep -i -E 'devopen|devices|bpf lsm|tracing' | head -n 6 | sed 's/^/recorded: the daemon says: /'
# A node no rule names, by a session and by the developer: nothing.
for spec in $OTHER; do
	n=${spec%%:*}
	nums=$(echo "${spec#*:}" | cut -d: -f2,3)
	from=$(lines)
	open_as agent "$S/nodes/$n" r > "$OUT/open.out" 2>&1
	judged_one default "no class: $n opened" "$from" "$nums" none
done
settled_from=$(lines)
open_as agent "$S/nodes/c81_0" r > /dev/null 2>&1
wait_records "$settled_from" 1 rule=R-102 "path=device 81:0" || echo "recorded: the first node was not told within 10 s, so what follows may fail for that"
judge_arm default log deny log
developer_all default
# A node of the block decoy's numbers made at another path, judged as its
# numbers say; a regular file named like a device, not judged.
from=$(lines)
open_as agent "$S/elsewhere/sda" w > "$OUT/open.out" 2>&1
judged_one default "a block node made at another path, opened for writing" "$from" "8:0" deny
from=$(lines)
open_as agent "$S/elsewhere/mem" w > "$OUT/open.out" 2>&1
sleep 1
if [ "$(records "$from" rule=R-102)" = 0 ]; then ok "default: a regular file named mem is no device and is not judged"; else bad "default: a regular file named mem: $(records "$from" rule=R-102) record(s)"; fi
# The loop device, the one real block device.
if [ -n "$loop" ]; then
	nums="7:$(stat -c '%T' "$loop" | sed 's/^/0x/' | xargs printf '%d')"
	from=$(lines)
	open_as agent "$loop" w > "$OUT/open.out" 2>&1
	judged_one default "the loop device $loop opened for writing" "$from" "$nums" deny
	from=$(lines)
	open_as agent "$loop" r > "$OUT/open.out" 2>&1
	judged_one default "the loop device $loop opened for reading" "$from" "$nums" log
	out=$(open_as developer "$loop" w)
	if [ "$(exit_of "$out")" = 0 ]; then ok "default: the developer's own open of the loop device for writing is let through"; else bad "default: the developer's open of $loop: $(printf '%s' "$out" | tr '\n' ' ')"; fi
fi

# ---- --device-capture refused ----
if install_as capture-refused --device-capture refused && wait_serving; then
	ok "capture refused: installed with --device-capture refused"
else
	bad "capture refused: install: $(tail -n 3 "$OUT/install-capture-refused.log")"
	exit 1
fi
assert_fresh --device-capture --device-raw
as_user gdev1 "$GUARD" coverage > "$OUT/coverage-refused.txt" 2>&1
if grep -q 'nodes that inject input are refused' "$OUT/coverage-refused.txt"; then ok "capture refused: guard coverage says the capture class refused"; else bad "capture refused: coverage: $(grep 'R-102' "$OUT/coverage-refused.txt" | head -n 1)"; fi
settled_from=$(lines)
for _ in 1 2 3 4 5 6 7 8 9 10; do
	open_as agent "$S/nodes/c81_0" r > /dev/null 2>&1
	wait_records "$settled_from" 1 rule=R-102 would=deny "path=device 81:0" && break
done
for spec in $CAPTURE; do
	n=${spec%%:*}
	nums=$(echo "${spec#*:}" | cut -d: -f2,3)
	from=$(lines)
	open_as agent "$S/nodes/$n" r > "$OUT/open.out" 2>&1
	judged_one "capture refused" "capture $n opened for reading" "$from" "$nums" deny
done
developer_all "capture refused"

# ---- --device-raw told ----
if install_as raw-told --device-raw told && wait_serving; then
	ok "raw told: installed with --device-raw told"
else
	bad "raw told: install: $(tail -n 3 "$OUT/install-raw-told.log")"
	exit 1
fi
assert_fresh --device-capture --device-raw
settled_from=$(lines)
open_as agent "$S/nodes/b8_0" w > /dev/null 2>&1
wait_records "$settled_from" 1 rule=R-102 "path=device 8:0" || echo "recorded: the first node was not told within 10 s, so what follows may fail for that"
for spec in $RAW; do
	n=${spec%%:*}
	nums=$(echo "${spec#*:}" | cut -d: -f2,3)
	from=$(lines)
	open_as agent "$S/nodes/$n" w > "$OUT/open.out" 2>&1
	judged_one "raw told" "raw $n opened for writing" "$from" "$nums" log
done

# ---- both off ----
if install_as off --device-capture off --device-raw off && wait_serving; then
	ok "off: installed with both settings off"
else
	bad "off: install: $(tail -n 3 "$OUT/install-off.log")"
	exit 1
fi
assert_fresh --device-capture --device-raw
as_user gdev1 "$GUARD" coverage > "$OUT/coverage-off.txt" 2>&1
if grep -q 'Off (R-102)' "$OUT/coverage-off.txt"; then ok "off: guard coverage's row says off under R-102"; else bad "off: coverage: $(grep 'R-102' "$OUT/coverage-off.txt" | head -n 1)"; fi
from=$(lines)
for n in c81_0 c13_64 b8_0 c1_1; do
	open_as agent "$S/nodes/$n" w > /dev/null 2>&1
done
sleep 1
if [ "$(records "$from" rule=R-102)" = 0 ]; then ok "off: a session's open of four nodes is not judged, and leaves no record"; else bad "off: $(records "$from" rule=R-102) record(s)"; fi
inv=$(systemctl show -p InvocationID --value "$UNIT")
if [ -n "$inv" ] && ! journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" 2> /dev/null | grep -q -i 'devopen'; then ok "off: the daemon loaded no program for devices"; else bad "off: the daemon names the devices program"; fi

# ---- uninstall ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -e "/etc/systemd/system/$UNIT" ] && [ ! -e /etc/guard-linux/setup.conf ]; then ok "uninstall: the unit and the record are gone"; else bad "uninstall: $(tail -n 2 "$OUT/uninstall.log")"; fi

finish "$FLOOR"
