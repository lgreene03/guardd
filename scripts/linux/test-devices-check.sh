#!/bin/sh
# Host test of scripts/linux/devices-check.sh. Runs on the host, with no
# VM and no root, installs nothing, makes no node and starts no guardd-linux:
# the check refuses to run off Linux or as another user than root, which is
# tested; the nodes it makes are held to the product's own classes, each
# capture node one the rule names as a capture class, each raw node one it
# names as raw, and each node of no class one it names as neither; its floor
# is recomputed from the cases it holds; it opens no node of /dev but the loop
# device it makes; and the words it looks for are in the product's own source.
#
# Usage: sh scripts/linux/test-devices-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/devices-check.sh
devices=$root/crates/policy/src/devices.rs
fails=0
passes=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

[ -f "$script" ] || {
	fail "devices-check.sh is not beside this test, at $script"
	echo "test-devices-check: $passes passed, $fails failed"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/dtc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-devices-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n devices-check.sh" || fail "sh -n devices-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n devices-check.sh" || fail "dash -n devices-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	OUT=$T/out SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e "$T/out" ] && [ ! -e /tmp/guard-devices-check ] && [ ! -e /var/tmp/guard-devices-check-share ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The nodes the check makes, by the classes the product names. The lists
# are read from the check, the numbers from the product's own source.
listed() { sed -n "s/^$1=\"\\(.*\\)\"\$/\\1/p" "$script" | head -n 1; }
capture=$(listed CAPTURE)
raw=$(listed RAW)
other=$(listed OTHER)
[ -n "$capture" ] && [ -n "$raw" ] && [ -n "$other" ] || fail "the check lists no nodes of one of its classes"
majors=$(sed -n 's/^pub const CAPTURE_MAJORS: \[u32; 4\] = \[\(.*\)\];$/\1/p' "$devices" | tr -d ' ' | tr ',' ' ')
mem_minors=$(sed -n 's/^pub const MEM_MINORS: \[u32; 3\] = \[\(.*\)\];$/\1/p' "$devices" | tr -d ' ' | tr ',' ' ')
misc=$(sed -n 's/^pub const MISC_MAJOR: u32 = \(.*\);$/\1/p' "$devices")
uinput=$(sed -n 's/^pub const UINPUT_MINOR: u32 = \(.*\);$/\1/p' "$devices")
uhid=$(sed -n 's/^pub const UHID_MINOR: u32 = \(.*\);$/\1/p' "$devices")
mem_major=$(sed -n 's/^pub const MEM_MAJOR: u32 = \(.*\);$/\1/p' "$devices")
sg_major=$(sed -n 's/^pub const SG_MAJOR: u32 = \(.*\);$/\1/p' "$devices")
[ -n "$majors" ] && [ -n "$mem_minors" ] && [ -n "$misc" ] && [ -n "$uinput" ] && [ -n "$uhid" ] && [ -n "$mem_major" ] && [ -n "$sg_major" ] || fail "a class's numbers are not read from devices.rs"
has_word() {
	for w in $2; do [ "$w" = "$1" ] && return 0; done
	return 1
}
# class_of TYPE MAJOR MINOR: capture, raw or none, as devices::class_of says.
class_of() {
	case $1 in
	b) echo raw ;;
	c)
		if has_word "$2" "$majors" || { [ "$2" = "$misc" ] && { [ "$3" = "$uinput" ] || [ "$3" = "$uhid" ]; }; }; then
			echo capture
		elif { [ "$2" = "$mem_major" ] && has_word "$3" "$mem_minors"; } || [ "$2" = "$sg_major" ]; then
			echo raw
		else
			echo none
		fi
		;;
	*) echo none ;;
	esac
}
check_list() {
	# check_list NODES, with the class wanted in WANT
	cl_bad=""
	cl_n=0
	for spec in $1; do
		cl_n=$((cl_n + 1))
		oldifs=$IFS
		IFS=:
		set -- $spec
		IFS=$oldifs
		[ "$(class_of "$2" "$3" "$4")" = "$WANT" ] || cl_bad="$cl_bad $spec"
	done
	if [ -z "$cl_bad" ] && [ "$cl_n" -gt 0 ]; then pass "every one of the $cl_n nodes the check makes as $WANT is of that class by the product's numbers"; else fail "not of the class $WANT:$cl_bad"; fi
}
WANT=capture check_list "$capture"
WANT=raw check_list "$raw"
WANT=none check_list "$other"
# Each capture major, and both miscellaneous nodes, and each raw node of the
# memory major and a block node at each of the two numbers, is among the nodes.
for m in $majors; do
	case " $capture " in *":c:$m:"*) pass "a capture node at character major $m" ;; *) fail "no capture node at major $m" ;; esac
done
for m in $uinput $uhid; do
	case " $capture " in *":c:$misc:$m "* | *":c:$misc:$m") pass "a capture node at the miscellaneous major's minor $m" ;; *) fail "no capture node at $misc:$m" ;; esac
done
for m in $mem_minors; do
	case " $raw " in *":c:$mem_major:$m "* | *":c:$mem_major:$m") pass "a raw node at the memory major's minor $m" ;; *) fail "no raw node at $mem_major:$m" ;; esac
done
case " $raw " in *":c:$sg_major:"*) pass "a raw node at SCSI generic's major $sg_major" ;; *) fail "no raw node at SCSI generic's major $sg_major" ;; esac
case " $raw " in *":b:"*) pass "the raw nodes include a block node" ;; *) fail "no block node among the raw" ;; esac

# 4. The floor is recomputed from the cases it holds.
n_cap=$(printf '%s\n' "$capture" | wc -w | tr -d ' ')
n_raw=$(printf '%s\n' "$raw" | wc -w | tr -d ' ')
n_other=$(printf '%s\n' "$other" | wc -w | tr -d ' ')
want=$((5 + n_other + 2 * n_cap + 2 * n_raw + 1 + 2 + 3 + 2 + n_cap + 1 + 1 + n_raw + 4 + 1))
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$script")
if [ "$floor" = "$want" ]; then pass "the floor, $floor, is the cases the check holds"; else fail "the floor is ${floor:-none}, the cases make $want"; fi
if grep -q -F "uninstall's 1, $floor." "$script"; then pass "the header says the same floor"; else fail "the header's count is not $floor"; fi

# 5. It opens no node of /dev but the loop device it makes, and writes to none.
dev_lines=$(grep -n '/dev/' "$script" | grep -v '^[0-9]*:[[:space:]]*#' | grep -v '/dev/null' | grep -v '/dev/zero')
if [ -z "$dev_lines" ]; then pass "no line of the check names a node of /dev beyond /dev/null and /dev/zero"; else fail "the check names /dev: $dev_lines"; fi
if grep -q 'losetup --find --show "$W/disk.img"' "$script" && grep -q 'open.py' "$script" && ! grep -q -E '>[[:space:]]*"?\$loop|of="?\$loop|dd .*of=/dev' "$script"; then pass "the loop device is made over a file of the check's own, and nothing is written to it"; else fail "the loop device's use"; fi
if grep -q 'O_NONBLOCK' "$script" && grep -q 'os.close(fd)' "$script" && ! grep -q 'os.write' "$script"; then pass "the helper opens a node and closes it, writing nothing"; else fail "the opening helper writes, or blocks"; fi
if grep -q 'findmnt -no OPTIONS -T "$S"' "$script" && grep -q 'nodev' "$script"; then pass "the check stops on a file system mounted nodev, where no hook is asked"; else fail "no stop for nodev"; fi

# 6. What each arm is, and what it is written against.
if grep -q -F -e 'Written to fail against the build before' "$script" && grep -q -e '^# RUN on Ubuntu 24.04, kernel 7.0, arm64' "$script"; then pass "the check says it is written to fail against the build before, and where it has run"; else fail "the check does not say so"; fi
for arm in "default: installed with neither --device-capture nor --device-raw" "capture refused: installed with --device-capture refused" "raw told: installed with --device-raw told" "off: installed with both settings off" "uninstall: the unit and the record are gone"; do
	if grep -q -F -- "$arm" "$script"; then pass "a case: $arm"; else fail "no case: $arm"; fi
done
if grep -q -F 'rule=R-102 would=log sent=allow kind=claude_code' "$script" && grep -q -F 'rule=R-102 would=deny sent=deny kind=claude_code' "$script"; then pass "a told open is looked for as would log, sent allow, and a refusal as would deny, sent deny"; else fail "the records looked for"; fi

# 7. The words the check looks for are in the product's own source, and in the
# check: a change of either shows here.
words() {
	w_file=$root/$1
	shift
	for phrase in "$@"; do
		if grep -q -F -- "$phrase" "$w_file" && grep -q -F -- "$phrase" "$script"; then
			pass "in the check and in $(basename "$w_file"): $phrase"
		else
			fail "not in both the check and $(basename "$w_file"): $phrase"
		fi
	done
}
words crates/guard/src/linux.rs "Enforced in part (R-102)" "Off (R-102)"
if grep -q -F "Devices a session opens (R-102): " "$root/crates/guard/src/linux.rs" && grep -q -F "Devices a session opens (R-102): " "$script"; then pass "guard status's line is the check's"; else fail "guard status's line differs"; fi
if grep -q -F "devices: a session's open of an input, video, sound or framebuffer device is " "$root/packaging/linux/guard-setup.sh" && grep -q -F "devices: a session.s open of an input, video, sound or framebuffer device is told, and of a disk device or kernel memory refused" "$script"; then pass "the installer's status line is the check's, the settings filled in"; else fail "the installer's status line differs"; fi
for flag in --device-capture --device-raw; do
	if grep -q -F -e "$flag" "$root/crates/linux-client/src/config.rs" && grep -q -F -e "$flag" "$root/packaging/linux/guard-setup.sh"; then pass "$flag is the daemon's and the installer's option"; else fail "$flag is not both's"; fi
done

# 8. No em or en dash, in the check or in this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$script" "$here/test-devices-check.sh"; then fail "a dash in the check or its test"; else pass "no em or en dash in the check or its test"; fi

echo "test-devices-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
