#!/bin/sh
# Host test of the Linux probe for where the analyser's discovery programs are
# (discovery-paths-probe.sh): its syntax, that it stops unless it runs in a
# virtual machine started contained (the marker the start script leaves, a
# hypervisor and no container, a default route and no answer from the
# gateway, over stand-ins for every command that says so, with mutants), what
# it says of a stand-in tree with a file, a link, a missing path and two names
# of one program, that it reads the Linux table and not the Mac's, that it
# reads the real table whole and says every entry missing of an empty tree, and
# that it installs and downloads nothing. Nothing here touches the machine it
# runs on.
#
# Written to fail against the build before it: that build has no probe, so
# every case below fails there for want of a file to run, and the mutants show
# each case failing against a probe that lacks the part it checks.
#
# Usage: sh scripts/linux/test-discovery-paths-probe.sh
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
probe=$here/discovery-paths-probe.sh
repo=$(cd "$here/../.." && pwd -P)
T=$(mktemp -d /tmp/test-discovery-paths-probe.XXXXXX) || exit 1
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
	echo "test-discovery-paths-probe: $passes passed, $fails failed"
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

[ -f "$probe" ] || {
	fail "$probe is not there"
	done_with
}
sh -n "$probe" && pass "discovery-paths-probe.sh: its syntax is sound" || fail "discovery-paths-probe.sh does not parse"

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
}
contained_stubs
sed "s#/run/guard-contained#$T/marker#g" "$probe" > "$T/discovery-paths-probe.sh"
cmp -s "$probe" "$T/discovery-paths-probe.sh" && fail "discovery-paths-probe.sh: no marker path to change in its copy"
grep -q 'GUARD_CONTAINED_MARK' "$probe" && fail "discovery-paths-probe.sh has a way to name another marker" || pass "discovery-paths-probe.sh: the marker's path is fixed, with no variable to change it"
copy=$T/discovery-paths-probe.sh

# A tree of the probe's own to read, so that it is held to what a fixture says.
mkdir -p "$T/src/crates/analyse/src"
cat > "$T/src/crates/analyse/src/tools.rs" << 'EOF'
pub const MAC_DISCOVERY: &[(&str, Discovery)] = &[
    ("/usr/bin/whoami", Identity),
    ("/usr/sbin/system_profiler", Hardware),
];

pub const LINUX_DISCOVERY: &[(&str, Discovery, &[&str])] = &[
    ("/usr/bin/ss", Network, &["T1049"]),
    ("/usr/bin/lsmod", Drivers, &["T1652"]),
    ("/usr/sbin/lsmod", Drivers, &["T1652"]),
    ("/usr/bin/modinfo", Drivers, &["T1652"]),
    ("/usr/bin/kmod", Drivers, &["T1652"]),
    ("/usr/sbin/killall5", Processes, &["T1057"]),
    ("/usr/sbin/pidof", Processes, &["T1057"]),
    ("/usr/bin/nope", Processes, &["T1057"]),
];

pub const DISCOVERY_FILES: &[(&str, Discovery, &[&str])] = &[
    ("/etc/fstab", Storage, &["T1680"]),
    ("/etc/issue", Hardware, &["T1082"]),
];

pub const DISCOVERY_FOLDERS: &[(&str, Discovery, &[&str])] = &[
    ("/etc/netplan/", Network, &["T1016"]),
    ("/etc/audit/", Security, &["T1518.001"]),
];
EOF
mkdir -p "$T/root/usr/bin" "$T/root/usr/sbin" "$T/root/etc/netplan"
: > "$T/root/usr/bin/ss"
: > "$T/root/usr/bin/kmod"
ln -s kmod "$T/root/usr/bin/lsmod"
ln -s kmod "$T/root/usr/bin/modinfo"
: > "$T/root/usr/sbin/killall5"
ln -s killall5 "$T/root/usr/sbin/pidof"
: > "$T/root/etc/fstab"

# The guard stops the probe, before any fact, in each way a machine can fail it.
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
	GUARD_SRC=$T/src DISCOVERY_ROOT=$T/root PATH="$T/stubs:$PATH" sh "$copy" > "$T/way.out" 2>&1
	rc=$?
	[ "$rc" = 1 ] && grep -q -F "$want" "$T/way.out" && ! grep -q '^fact: ' "$T/way.out" && pass "discovery-paths-probe.sh: with $way failing, the run stops before any fact, saying why" || fail "discovery-paths-probe.sh, $way: exit $rc: $(tail -n 2 "$T/way.out")"
done
contained_stubs
grep -q '^contained$' "$probe" && grep -q 'echo "STOP: $c_why"' "$probe" && pass "discovery-paths-probe.sh: it calls the guard, which stops the run with STOP and the reason" || fail "discovery-paths-probe.sh: the guard is not called, or does not stop"
# The function is written alike where it is written more than once.
for other in "$here/check-lib.sh" "$here/volume-probe.sh" "$here/input-probe.sh" "$here/behave-probe.sh"; do
	[ -f "$other" ] || {
		echo "note: $(basename "$other") is not in this tree, so the text of contained_refusal is held equal to it where both are there"
		continue
	}
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$other" > "$T/fn-other.sh"
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$probe" > "$T/fn-this.sh"
	cmp -s "$T/fn-other.sh" "$T/fn-this.sh" && [ -s "$T/fn-this.sh" ] && pass "contained_refusal is one text in discovery-paths-probe.sh and $(basename "$other")" || fail "contained_refusal differs between discovery-paths-probe.sh and $(basename "$other")"
done

guardwiring() {
	gw_name=$1
	if mutate "$probe" "$T/mutant-probe.sh"; then
		sed "s#/run/guard-contained#$T/marker#g" "$T/mutant-probe.sh" > "$T/mutant-copy.sh"
		contained_stubs
		rm -f "$T/marker"
		GUARD_SRC=$T/src DISCOVERY_ROOT=$T/root PATH="$T/stubs:$PATH" sh "$T/mutant-copy.sh" > "$T/wire.out" 2>&1
		gw_rc=$?
		contained_stubs
		if [ "$gw_rc" = 1 ] && grep -q '^STOP: ' "$T/wire.out" && ! grep -q '^fact: ' "$T/wire.out"; then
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
fact kernel
===
}
true
fact kernel
EOF
guardwiring "the guard does not stop" << 'EOF'
		echo "STOP: $c_why"
		exit 1
===
		echo "STOP: $c_why"
EOF

# What it says of the stand-in tree: a file, two links to one program, a link
# to a program of its own, a path that is not there, and each file and folder.
contained_stubs
GUARD_SRC=$T/src DISCOVERY_ROOT=$T/root PATH="$T/stubs:$PATH" sh "$copy" > "$T/ok.out" 2>&1
rc=$?
[ "$rc" = 0 ] && ! grep -q '^FAIL:' "$T/ok.out" && pass "discovery-paths-probe.sh over the stand-in tree: ran, no failure" || fail "discovery-paths-probe.sh over the stand-in tree: exit $rc: $(grep '^FAIL' "$T/ok.out" | head -n 2)"
cat > "$T/want.txt" << 'EOF'
fact: /usr/bin/ss = /usr/bin/ss
fact: /usr/bin/lsmod = link-to /usr/bin/kmod
fact: /usr/sbin/lsmod = missing
fact: /usr/bin/modinfo = link-to /usr/bin/kmod
fact: /usr/bin/kmod = /usr/bin/kmod
fact: /usr/sbin/killall5 = /usr/sbin/killall5
fact: /usr/sbin/pidof = link-to /usr/sbin/killall5
fact: /usr/bin/nope = missing
fact: programs.entries = 8
fact: programs.present = 6
fact: programs.missing = 2
fact: programs.links = 3
fact: shared./usr/bin/kmod = /usr/bin/kmod /usr/bin/lsmod /usr/bin/modinfo
fact: shared./usr/sbin/killall5 = /usr/sbin/killall5 /usr/sbin/pidof
fact: programs.shared = 2
fact: file./etc/fstab = present
fact: file./etc/issue = missing
fact: folder./etc/netplan/ = present
fact: folder./etc/audit/ = missing
EOF
standin_wrong() {
	# standin_wrong OUT: how many of the lines the stand-in tree must give are not in OUT, each whole.
	sw_bad=0
	while IFS= read -r sw_line; do
		grep -q -x -F "$sw_line" "$1" || sw_bad=$((sw_bad + 1))
	done < "$T/want.txt"
	echo "$sw_bad"
}
[ "$(standin_wrong "$T/ok.out")" = 0 ] && pass "discovery-paths-probe.sh: each path is its own file, a link says link-to and the file, a path not there says missing, and the names of one program are listed together" || fail "discovery-paths-probe.sh: $(standin_wrong "$T/ok.out") of the stand-in's lines are wrong or not there"
grep -q 'whoami\|system_profiler' "$T/ok.out" && fail "discovery-paths-probe.sh reads the Mac's table" || pass "discovery-paths-probe.sh: it reads the Linux table and not the Mac's"
bad=$(grep -v '^fact: \|^== ' "$T/ok.out" | head -n 1)
[ -z "$bad" ] && pass "discovery-paths-probe.sh writes facts and headings alone" || fail "discovery-paths-probe.sh wrote a line that is no fact: $bad"
for k in "fact: kernel = " "fact: os = "; do
	grep -q -F "$k" "$T/ok.out" && pass "discovery-paths-probe.sh says $k" || fail "discovery-paths-probe.sh does not say $k"
done

caught() {
	c_name=$1
	if mutate "$probe" "$T/mutant-probe.sh"; then
		sed "s#/run/guard-contained#$T/marker#g" "$T/mutant-probe.sh" > "$T/mutant-copy.sh"
		contained_stubs
		GUARD_SRC=$T/src DISCOVERY_ROOT=$T/root PATH="$T/stubs:$PATH" sh "$T/mutant-copy.sh" > "$T/mutant.out" 2>&1
		if [ "$(standin_wrong "$T/mutant.out")" = 0 ]; then
			fail "probe mutant $c_name: not caught by the stand-in tree"
		else
			pass "probe mutant $c_name: caught by the stand-in tree"
		fi
	else
		fail "probe mutant $c_name: its text is not in the probe exactly once"
	fi
}
caught "a link is said to be the file it is a link to" << 'EOF'
		fact "$p" "link-to $r"
===
		fact "$p" "$r"
EOF
caught "a path that is not there is said to be there" << 'EOF'
		fact "$p" missing
===
		fact "$p" "$p"
EOF
caught "the names of one program are not listed together" << 'EOF'
	END { for (r in n) if (n[r] > 1) print r "\t" names[r] }
===
	END { for (r in n) if (n[r] > 9) print r "\t" names[r] }
EOF
caught "the Mac's table is read" << 'EOF'
table_of LINUX_DISCOVERY > "$tmp/programs"
===
table_of MAC_DISCOVERY > "$tmp/programs"
EOF
caught "a link is not followed" << 'EOF'
		realpath "$1" 2> /dev/null
===
		echo "$1"
EOF
caught "a folder is taken to be a file" << 'EOF'
	if [ -d "$root$p" ]; then fact "folder.$p" present; else fact "folder.$p" missing; fi
===
	if [ -f "$root$p" ]; then fact "folder.$p" present; else fact "folder.$p" missing; fi
EOF

# The real table, whole, over a tree with nothing in it: every entry is said
# missing, and the count is the table's own, counted another way.
mkdir -p "$T/empty"
contained_stubs
GUARD_SRC=$repo DISCOVERY_ROOT=$T/empty PATH="$T/stubs:$PATH" sh "$copy" > "$T/real.out" 2>&1
rc=$?
want_n=$(sed -n '/^pub const LINUX_DISCOVERY/,/^];/p' "$repo/crates/analyse/src/tools.rs" | grep -c '^    ("/')
got_n=$(sed -n 's/^fact: programs.entries = //p' "$T/real.out")
[ "$rc" = 0 ] && [ "$want_n" -ge 100 ] && [ "$got_n" = "$want_n" ] && pass "discovery-paths-probe.sh reads all $want_n entries of the real table" || fail "discovery-paths-probe.sh over the real table: exit $rc, $got_n entries where the table has $want_n"
[ "$(sed -n 's/^fact: programs.missing = //p' "$T/real.out")" = "$want_n" ] && [ "$(sed -n 's/^fact: programs.present = //p' "$T/real.out")" = 0 ] && [ "$(sed -n 's/^fact: programs.links = //p' "$T/real.out")" = 0 ] && pass "discovery-paths-probe.sh: over an empty tree every entry is missing, none is a link" || fail "discovery-paths-probe.sh over an empty tree: $(grep '^fact: programs\.' "$T/real.out" | tr '\n' ' ')"
for k in "fact: /usr/bin/kmod = missing" "fact: /usr/sbin/killall5 = missing" "fact: file./etc/fstab = missing" "fact: folder./etc/netplan/ = missing"; do
	grep -q -x -F "$k" "$T/real.out" && pass "discovery-paths-probe.sh over the real table says $k" || fail "discovery-paths-probe.sh over the real table does not say $k"
done
# A tree with no table is refused, with its reason, before any fact of a path.
contained_stubs
GUARD_SRC=$T/nowhere PATH="$T/stubs:$PATH" sh "$copy" > "$T/none.out" 2>&1
rc=$?
[ "$rc" = 1 ] && grep -q '^FAIL: no ' "$T/none.out" && ! grep -q '^fact: /' "$T/none.out" && pass "discovery-paths-probe.sh: with no table to read it says so and stops" || fail "discovery-paths-probe.sh with no table: exit $rc: $(tail -n 2 "$T/none.out")"

# The probe installs and downloads nothing.
if grep -n -E '(^|[^a-z-])(apt|apt-get|dpkg|snap|pip|pip3|curl|wget|git clone|npm|cargo install|brew|dnf|yum|pacman) ' "$probe" | grep -v '^[0-9]*:[[:space:]]*#' | grep -v 'fact ' > "$T/forbidden.txt"; then
	fail "discovery-paths-probe.sh names a command that installs or downloads: $(head -n 1 "$T/forbidden.txt")"
else
	pass "discovery-paths-probe.sh installs and downloads nothing"
fi
# No script of the release checks names it: registering it is the integrator's.
if grep -q 'discovery-paths-probe' "$repo/scripts/linux/release-check.sh" "$repo/scripts/affected-checks.sh" 2> /dev/null; then
	fail "a release check names discovery-paths-probe: registering it is the integrator's"
else
	pass "no release check names the probe"
fi
done_with
