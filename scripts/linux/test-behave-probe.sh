#!/bin/sh
# Host test of the Linux probe for the decision log's records of opens and
# creates (behave-probe.sh and behave-probe.py): their syntax, the prober's own
# check of its parts and three mutants of it, that each refuses what it is not
# asked before it touches anything, that the probe refuses an unknown step
# before any step runs and stops unless it runs in a virtual machine started
# contained (the marker the start script leaves, a hypervisor and no
# container, a default route and no answer from the gateway, over stand-ins
# for every command that says so, with mutants), that the read-only steps run
# on this host and write facts and no failure, that the mount table is read as
# a fixture says it is (with mutants), that a permission mark is made only on
# /proc, /sys and a file system the probe made, and that neither file installs,
# downloads or changes the machine's packages. Nothing here starts a server,
# marks a file system or mounts anything.
#
# Written to fail against the build before it: that build has no probe, so
# every case below fails there for want of a file to run, and the mutants show
# each case failing against a probe that lacks the part it checks.
#
# Usage: sh scripts/linux/test-behave-probe.sh
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
probe=$here/behave-probe.sh
prober=$here/behave-probe.py
repo=$(cd "$here/../.." && pwd -P)
T=$(mktemp -d /tmp/test-behave-probe.XXXXXX) || exit 1
trap 'rm -r -f -- "${T:?}"' EXIT
passes=0
fails=0
pass() {
	echo "pass: $*"
	passes=$((passes + 1))
}
fail() {
	echo "FAIL: $*"
	fails=$((fails + 1))
}
done_with() {
	echo "test-behave-probe: $passes passed, $fails failed"
	[ "$fails" = 0 ]
	exit $?
}
# mutate FILE OUT: OUT is FILE with the text before the line "===" on stdin
# replaced by the text after it; true only where that text is in FILE once.
mutate() {
	python3 -I -c '
import sys
src = open(sys.argv[1], encoding="utf-8").read()
old, _, new = sys.stdin.read().partition("\n===\n")
new = new[:-1] if new.endswith("\n") else new
if src.count(old) != 1:
    sys.exit(1)
open(sys.argv[2], "w", encoding="utf-8").write(src.replace(old, new))
' "$1" "$2"
}

for f in "$probe" "$prober"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
sh -n "$probe" && pass "behave-probe.sh: its syntax is sound" || fail "behave-probe.sh does not parse"
python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$prober" && pass "behave-probe.py: it parses" || fail "behave-probe.py does not parse"

python3 -I "$prober" --self-test > "$T/self.out" 2>&1 && pass "behave-probe.py: its own check of its parts passes" || fail "behave-probe.py's own check failed: $(cat "$T/self.out")"
caught() {
	c_name=$1
	if mutate "$prober" "$T/mutant-prober.py"; then
		if python3 -I "$T/mutant-prober.py" --self-test > /dev/null 2>&1; then
			fail "behave-probe.py mutant $c_name: not caught by its own check"
		else
			pass "behave-probe.py mutant $c_name: caught by its own check"
		fi
	else
		fail "behave-probe.py mutant $c_name: its text is not in the prober exactly once"
	fi
}
caught "the metadata version is not checked" << 'EOF'
        if length < METADATA_LEN or at + length > len(buf) or vers != 3:
===
        if length < METADATA_LEN or at + length > len(buf):
EOF
caught "an open is answered with something other than allow" << 'EOF'
FAN_ALLOW = 0x1
===
FAN_ALLOW = 0x2
EOF
caught "the folder mask is another bit" << 'EOF'
    "ondir": 0x40000000,
===
    "ondir": 0x4000000,
EOF
caught "an overflow is not counted" << 'EOF'
    if mask & OVERFLOW:
===
    if False:
EOF

# What the prober refuses before it makes a group: no arguments, an unknown
# class, an unknown mask, a count of runs out of range, no command.
for args in "" "/tmp notify open 1" "/tmp sideways open 1 -- true" "/tmp notify nonsense 1 -- true" "/tmp notify open 0 -- true" "/tmp notify open 6 -- true" "/tmp notify open many -- true" "/tmp notify open 1 --"; do
	# shellcheck disable=SC2086 # the words are the arguments
	python3 -I "$prober" $args > "$T/refused.out" 2>&1
	[ "$?" != 0 ] && ! grep -q '^fact: ' "$T/refused.out" && pass "behave-probe.py: '$args' is refused before any group is made" || fail "behave-probe.py took '$args'"
done

# An unknown step is refused before any step runs, with or without a good one.
sh "$probe" nonsense > "$T/bad.out" 2>&1
[ "$?" = 2 ] && grep -q '^FAIL: no step nonsense' "$T/bad.out" && pass "behave-probe.sh: an unknown step is exit 2 with its reason" || fail "behave-probe.sh: an unknown step: $(tail -n 2 "$T/bad.out")"
sh "$probe" tmp nonsense > "$T/bad2.out" 2>&1
[ "$?" = 2 ] && ! grep -q '^fact: tmp\.' "$T/bad2.out" && pass "behave-probe.sh: an unknown step after a good one is refused before the good one runs" || fail "behave-probe.sh: tmp nonsense: $(tail -n 2 "$T/bad2.out")"

# The stand-ins for what says this is a contained virtual machine: the marker
# the start script leaves, a hypervisor and no container, a default route and no
# answer from the gateway. The marker is this test's own file, named in a copy
# of the probe; the probe itself reads a fixed one.
mkdir -p "$T/stubs"
stub() {
	# stub NAME EXIT [OUTPUT]
	printf '#!/bin/sh\n[ -z "%s" ] || echo "%s"\nexit %s\n' "${3:-}" "${3:-}" "$2" > "$T/stubs/$1"
	chmod 755 "$T/stubs/$1"
}
pingstub() {
	# pingstub EXIT: ping, which answers by what it is asked: the gateway the stand-in ip names gets EXIT, any other address answers
	printf '#!/bin/sh\nfor a in "$@"; do last=$a; done\n[ "$last" = 192.168.64.1 ] || exit 0\nexit %s\n' "$1" > "$T/stubs/ping"
	chmod 755 "$T/stubs/ping"
}
vmstub() {
	# vmstub NAME VM_EXIT CONTAINER_EXIT: systemd-detect-virt, which says each kind by its option
	printf '#!/bin/sh\ncase $1 in\n--vm) echo %s; exit %s ;;\n--container) echo none; exit %s ;;\nesac\nexit 2\n' "$1" "$2" "$3" > "$T/stubs/systemd-detect-virt"
	chmod 755 "$T/stubs/systemd-detect-virt"
}
contained_stubs() {
	printf 'contained vm=test at=1\n' > "$T/marker"
	vmstub kvm 0 1
	stub ip 0 "default via 192.168.64.1 dev enp0s1 proto dhcp"
	pingstub 1
	# No daemon runs here: systemctl says every unit is not active.
	stub systemctl 3
}
contained_stubs
sed "s#/run/guard-contained#$T/marker#g" "$probe" > "$T/behave-probe.sh"
cmp -s "$probe" "$T/behave-probe.sh" && fail "behave-probe.sh: no marker path to change in its copy"
grep -q 'GUARD_CONTAINED_MARK' "$probe" && fail "behave-probe.sh has a way to name another marker" || pass "behave-probe.sh: the marker's path is fixed, with no variable to change it"
copy=$T/behave-probe.sh

# The guard stops the probe, before any step, in each way a machine can fail it.
for way in marker container vm reach route; do
	contained_stubs
	case $way in
	marker)
		rm -f "$T/marker"
		want="STOP: this machine does not hold the marker"
		;;
	container)
		vmstub kvm 0 0
		want="STOP: this runs in a container"
		;;
	vm)
		vmstub none 1 1
		want="STOP: this is not a virtual machine"
		;;
	reach)
		pingstub 0
		want="STOP: the VM reaches its gateway, 192.168.64.1, which is its host"
		;;
	route)
		stub ip 0 ""
		want="STOP: this machine has no default route"
		;;
	esac
	PATH="$T/stubs:$PATH" sh "$copy" tmp > "$T/way.out" 2>&1
	rc=$?
	[ "$rc" = 1 ] && grep -q -F "$want" "$T/way.out" && ! grep -q '^fact: tmp\.' "$T/way.out" && pass "behave-probe.sh: with $way failing, the run stops before any step, saying why" || fail "behave-probe.sh, $way: exit $rc: $(tail -n 2 "$T/way.out")"
done
contained_stubs
grep -q '^contained$' "$probe" && grep -q 'echo "STOP: $c_why"' "$probe" && pass "behave-probe.sh: it calls the guard, which stops the run with STOP and the reason" || fail "behave-probe.sh: the guard is not called, or does not stop"
# The function is written alike where it is written more than once.
for other in "$here/check-lib.sh" "$here/volume-probe.sh" "$here/input-probe.sh"; do
	[ -f "$other" ] || {
		echo "note: $(basename "$other") is not in this tree, so the text of contained_refusal is held equal to it where both are there"
		continue
	}
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$other" > "$T/fn-other.sh"
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$probe" > "$T/fn-this.sh"
	cmp -s "$T/fn-other.sh" "$T/fn-this.sh" && [ -s "$T/fn-this.sh" ] && pass "contained_refusal is one text in behave-probe.sh and $(basename "$other")" || fail "contained_refusal differs between behave-probe.sh and $(basename "$other")"
done

guardwiring() {
	gw_name=$1
	if mutate "$probe" "$T/mutant-probe.sh"; then
		sed "s#/run/guard-contained#$T/marker#g" "$T/mutant-probe.sh" > "$T/mutant-copy.sh"
		contained_stubs
		rm -f "$T/marker"
		PATH="$T/stubs:$PATH" sh "$T/mutant-copy.sh" tmp > "$T/wire.out" 2>&1
		gw_rc=$?
		contained_stubs
		if [ "$gw_rc" = 1 ] && grep -q '^STOP: ' "$T/wire.out" && ! grep -q '^fact: tmp\.' "$T/wire.out"; then
			fail "wiring mutant $gw_name: not caught"
		else
			pass "wiring mutant $gw_name: caught"
		fi
	else
		fail "wiring mutant $gw_name: its text is not in the probe exactly once"
	fi
}
guardwiring "the guard is not called" << 'EOF'
}
contained
prober=
===
}
true
prober=
EOF
guardwiring "the guard does not stop" << 'EOF'
		echo "STOP: $c_why"
		exit 1
===
		echo "STOP: $c_why"
EOF

# The read-only steps, here: facts and no failure, a tool or file that is not
# there said as such, and no daemon, so the volume is skipped with its reason.
contained_stubs
PATH="$T/stubs:$PATH" sh "$copy" tmp volume > "$T/ok.out" 2>&1
rc=$?
[ "$rc" = 0 ] && ! grep -q '^FAIL:' "$T/ok.out" && pass "behave-probe.sh tmp volume: ran here, no failure" || fail "behave-probe.sh tmp volume: exit $rc: $(grep '^FAIL' "$T/ok.out" | head -n 2)"
for k in "fact: kernel = " "fact: tmp./tmp = " "fact: tmp./var/tmp = " "fact: tmp./dev/shm = " "fact: tmp./run = " "fact: tmp.unit = " "fact: volume = skipped: guardd-linux.service is not running"; do
	grep -q -F "$k" "$T/ok.out" && pass "behave-probe.sh says $k" || fail "behave-probe.sh does not say $k"
done
bad=$(grep -v '^fact: \|^== ' "$T/ok.out" | head -n 1)
[ -z "$bad" ] && pass "behave-probe.sh writes facts and headings alone" || fail "behave-probe.sh wrote a line that is no fact: $bad"
PATH="$T/stubs:$PATH" VOLUME_SECONDS=abc sh "$copy" volume > "$T/vol.out" 2>&1
grep -q 'skipped: ' "$T/vol.out" && ! grep -q 'volume.window' "$T/vol.out" && pass "behave-probe.sh volume: with no daemon it measures nothing and says why" || fail "behave-probe.sh volume with no daemon: $(tail -n 2 "$T/vol.out")"
volcaught() {
	vc_name=$1
	if mutate "$probe" "$T/mutant-vol.sh"; then
		sed "s#/run/guard-contained#$T/marker#g" "$T/mutant-vol.sh" > "$T/mutant-vol-copy.sh"
		contained_stubs
		PATH="$T/stubs:$PATH" sh "$T/mutant-vol-copy.sh" volume > "$T/mutant-vol.out" 2>&1
		if grep -q '^fact: volume = skipped: .* is not running' "$T/mutant-vol.out"; then
			fail "volume mutant $vc_name: not caught"
		else
			pass "volume mutant $vc_name: caught"
		fi
	else
		fail "volume mutant $vc_name: its text is not in the probe exactly once"
	fi
}
volcaught "the volume is measured with no daemon running" << 'EOF'
	if ! have systemctl || ! systemctl is-active --quiet "$unit" 2> /dev/null; then
===
	if false; then
EOF

# The mount table is read as a fixture says it is: the longest mount point
# that holds the path, on a whole name, with its type and options.
cat > "$T/mountinfo" << 'EOF'
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw
30 22 0:25 / /tmp rw,nosuid,nodev shared:2 - tmpfs tmpfs rw
31 22 0:26 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw
32 22 0:27 / /run rw,nosuid,nodev - tmpfs tmpfs rw,mode=755
33 22 0:28 / /proc rw,nosuid - proc proc rw
EOF
mounttest() {
	# mounttest FILE: the count of fixture answers that are wrong in the mount_of of FILE, run over the fixture.
	awk '/^mount_of\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$1" | sed "s#/proc/self/mountinfo#$T/mountinfo#g" > "$T/mount-of.sh"
	[ -s "$T/mount-of.sh" ] || {
		echo 99
		return
	}
	(
		bad=0
		# shellcheck disable=SC1091 # the function under test.
		. "$T/mount-of.sh"
		want() {
			[ "$(mount_of "$1")" = "$2" ] || bad=$((bad + 1))
		}
		want /tmp "tmpfs at /tmp with rw,nosuid,nodev"
		want /tmp/x/y "tmpfs at /tmp with rw,nosuid,nodev"
		want /tmpx "ext4 at / with rw,relatime"
		want /var/tmp "ext4 at / with rw,relatime"
		want /dev/shm "tmpfs at /dev/shm with rw,nosuid,nodev"
		want /dev/shmx "ext4 at / with rw,relatime"
		want /run/user/1000 "tmpfs at /run with rw,nosuid,nodev"
		want /proc "proc at /proc with rw,nosuid"
		echo "$bad"
	)
}
[ "$(mounttest "$probe")" = 0 ] && pass "behave-probe.sh: mount_of names the type, mount point and options of the mount a path is on, by whole names and the longest" || fail "behave-probe.sh: mount_of is wrong for $(mounttest "$probe") of the fixture's paths"
mountcaught() {
	mc_name=$1
	if mutate "$probe" "$T/mutant-mount.sh"; then
		[ "$(mounttest "$T/mutant-mount.sh")" != 0 ] && pass "mount mutant $mc_name: caught" || fail "mount mutant $mc_name: not caught"
	else
		fail "mount mutant $mc_name: its text is not in the probe exactly once"
	fi
}
mountcaught "a path that only starts like a mount point is taken to be on it" << 'EOF'
			if ((p == mp || index(p, (mp == "/" ? "/" : mp "/")) == 1) && length(mp) >= best) { best = length(mp); res = t " at " mp " with " $6 }
===
			if ((p == mp || index(p, mp) == 1) && length(mp) >= best) { best = length(mp); res = t " at " mp " with " $6 }
EOF
mountcaught "the first mount that holds the path is taken, not the longest" << 'EOF'
 && length(mp) >= best) { best = length(mp);
===
 && best == 0) { best = length(mp);
EOF

# A permission mark is made only where it holds up nothing the probe does not
# make: /proc and /sys for one command each, and a file system the probe made.
grep 'python3 -I "\$prober" ' "$probe" | grep -v '^[[:space:]]*#' > "$T/marks.txt"
[ "$(wc -l < "$T/marks.txt" | tr -d ' ')" -ge 12 ] && pass "behave-probe.sh makes its marks by one prober: $(wc -l < "$T/marks.txt" | tr -d ' ') of them" || fail "behave-probe.sh: too few marks to judge"
permcheck() {
	# permcheck FILE: how many permission marks in FILE are on a file system the probe did not make.
	grep 'python3 -I "\$prober" ' "$1" | grep -v '^[[:space:]]*#' | grep ' content ' | grep -v -E 'prober" (/proc|/sys|"\$d") content ' | wc -l | tr -d ' '
}
[ "$(permcheck "$probe")" = 0 ] && pass "behave-probe.sh: a permission mark is made on /proc, /sys and a file system the probe made, and nowhere else" || fail "behave-probe.sh: a permission mark on another file system"
permcaught() {
	pc_name=$1
	if mutate "$probe" "$T/mutant-perm.sh"; then
		[ "$(permcheck "$T/mutant-perm.sh")" != 0 ] && pass "permission mutant $pc_name: caught" || fail "permission mutant $pc_name: not caught"
	else
		fail "permission mutant $pc_name: its text is not in the probe exactly once"
	fi
}
permcaught "a permission mark on the root file system" << 'EOF'
		python3 -I "$prober" /proc content open_perm 1 -- cat /proc/cpuinfo
===
		python3 -I "$prober" / content open_perm 1 -- cat /proc/cpuinfo
EOF
permcaught "a permission mark on the probe's own folder, which holds its own files" << 'EOF'
		python3 -I "$prober" "$d" content open_perm 3 -- ls "$d"
===
		python3 -I "$prober" "$tmp" content open_perm 3 -- ls "$d"
EOF
# The probe's own folder is marked with a group that only tells.
[ "$(grep 'python3 -I "\$prober" "\$tmp" ' "$probe" | grep -c -v ' fid ')" = 0 ] && pass "behave-probe.sh: the folder of its own is marked with a notification group of file handles alone" || fail "behave-probe.sh: its own folder is marked with another group"
# Each command the prober runs is an ordinary one of the base system.
sed -n 's/.*python3 -I "\$prober" [^ ]* [a-z]* [a-z_,]* [0-9] -- \([a-z]*\) .*/\1/p' "$probe" | sort -u | tr '\n' ' ' > "$T/commands.txt"
[ "$(cat "$T/commands.txt")" = "cat cp find ls sh " ] && pass "behave-probe.sh runs only cat, cp, find, ls and sh under a mark" || fail "behave-probe.sh runs under a mark: $(cat "$T/commands.txt")"

# Neither file installs, downloads or changes the machine's packages.
for f in "$probe" "$prober"; do
	if grep -n -E '(^|[^a-z-])(apt|apt-get|dpkg|snap|pip|pip3|curl|wget|git clone|npm|cargo install|brew|dnf|yum|pacman) ' "$f" | grep -v '^[0-9]*:[[:space:]]*#' | grep -v 'fact ' > "$T/forbidden.txt"; then
		fail "$(basename "$f") names a command that installs or downloads: $(head -n 1 "$T/forbidden.txt")"
	else
		pass "$(basename "$f") installs and downloads nothing"
	fi
done
# No script of the release checks names it: registering it is the integrator's.
if grep -q 'behave-probe' "$repo/scripts/linux/release-check.sh" "$repo/scripts/affected-checks.sh" 2> /dev/null; then
	fail "a release check names behave-probe: registering it is the integrator's"
else
	pass "no release check names the probe"
fi
done_with
