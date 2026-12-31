#!/bin/sh
# Host test of the Linux probes for R-035 and R-036 (input-probe.sh,
# volume-probe.sh and marks-probe.py): their syntax, marks-probe.py's own check
# of its parts and three mutants of it, that each refuses an unknown step
# before it touches anything, that each stops unless it runs in a virtual
# machine started contained (the marker the start script leaves, a hypervisor
# and no container, a default route, and no answer from the gateway, over
# stand-ins for every command that says so, thirteen machines for each of the
# three places the guard is written, and mutants), that the read-only steps run on this host
# and write facts and no failure, that neither script installs, downloads or
# changes the machine's packages, and that the volume probe writes only in a
# folder it makes in a mount it made and removes, and nothing in a share it did
# not make (with a stand-in for the prober, and three mutants). Nothing here
# starts a server, marks a file system or mounts anything.
#
# Usage: sh scripts/linux/test-probes.sh
set -u
name=test-probes
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # the library of the host tests, beside the Mac's.
. "$here/../vm/test-lib.sh"
# shellcheck disable=SC1091 # the guard's cases, beside this one.
. "$here/test-guard-lib.sh"
input=$here/input-probe.sh
volume=$here/volume-probe.sh
marks=$here/marks-probe.py
lib=$here/check-lib.sh

for f in "$input" "$volume" "$marks"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$input" "$volume"

"$PY" -I "$marks" --self-test > "$T/self.out" 2>&1 && pass "marks-probe.py: its own check of its parts passes" || fail "marks-probe.py's own check failed: $(cat "$T/self.out")"
"$PY" -I "$marks" > /dev/null 2>&1
[ "$?" != 0 ] && pass "marks-probe.py: no arguments is a usage, not a mark" || fail "marks-probe.py with no arguments ran"
"$PY" -I "$marks" /tmp sideways open open:/tmp/x > /dev/null 2>&1
[ "$?" != 0 ] && pass "marks-probe.py: an unknown kind of group is refused before any group is made" || fail "marks-probe.py took an unknown kind"
"$PY" -I "$marks" /tmp plain nonsense open:/tmp/x > /dev/null 2>&1
[ "$?" != 0 ] && pass "marks-probe.py: an unknown mask is refused" || fail "marks-probe.py took an unknown mask"

caught() {
	c_name=$1
	if mutate "$marks" "$T/mutant-marks.py"; then
		if "$PY" -I "$T/mutant-marks.py" --self-test > /dev/null 2>&1; then
			fail "marks-probe.py mutant $c_name: not caught by its own check"
		else
			pass "marks-probe.py mutant $c_name: caught by its own check"
		fi
	else
		fail "marks-probe.py mutant $c_name: its text is not in the probe exactly once"
	fi
}
caught "the metadata version is not checked" << 'EOF'
        if length < METADATA_LEN or at + length > len(buf) or vers != 3:
===
        if length < METADATA_LEN or at + length > len(buf):
EOF
caught "an event's records are not walked" << 'EOF'
            infos.append(INFO.get(kind, f"type{kind}"))
===
            pass
EOF
caught "close_write is read as another bit" << 'EOF'
    "close_write": 0x8,
===
    "close_write": 0x4,
EOF

# An unknown step is refused before the machine is touched, by each script.
sh "$input" nonsense > "$T/in-bad.out" 2>&1
[ "$?" = 2 ] && grep -q '^FAIL: no step nonsense' "$T/in-bad.out" && pass "input-probe.sh: an unknown step is exit 2 with its reason" || fail "input-probe.sh: an unknown step: $(tail -n 2 "$T/in-bad.out")"
sh "$volume" nonsense > "$T/vol-bad.out" 2>&1
[ "$?" = 2 ] && grep -q '^FAIL: no step nonsense' "$T/vol-bad.out" && pass "volume-probe.sh: an unknown step is exit 2 with its reason" || fail "volume-probe.sh: an unknown step: $(tail -n 2 "$T/vol-bad.out")"

# The stand-ins for what says this is a contained virtual machine: the marker
# the start script leaves, a hypervisor and no container, a default route and no
# answer from the gateway. The marker is this test's own file, named in copies
# of the scripts and of the function; the scripts themselves read a fixed one.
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
# The function itself, over thirteen machines, in each of the three places it
# is written, and the three written alike.
for f in "$volume" "$input" "$lib"; do
	[ "$(guardbad "$f")" = 0 ] && pass "$(basename "$f"): contained_refusal passes a virtual machine started contained, and refuses one with no marker, a bare file for a marker, no hypervisor, a container, a tool missing, no route, a reached host and a ping that could not run, with why" || fail "$(basename "$f"): contained_refusal answered $(guardbad "$f") of its thirteen machines wrongly"
done
for f in "$volume" "$input" "$lib"; do
	awk '/^contained_refusal\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$f" > "$T/fn-$(basename "$f")"
done
cmp -s "$T/fn-volume-probe.sh" "$T/fn-input-probe.sh" && cmp -s "$T/fn-volume-probe.sh" "$T/fn-check-lib.sh" && [ -s "$T/fn-check-lib.sh" ] && pass "contained_refusal is one text in the volume probe, the input probe and the checks' library" || fail "contained_refusal differs between the volume probe, the input probe and the checks' library"
for f in "$input" "$volume" "$lib"; do
	grep -q 'GUARD_CONTAINED_MARK' "$f" && fail "$(basename "$f") has a way to name another marker" || pass "$(basename "$f"): the marker's path is fixed, with no variable to change it"
done
# The probes read a fixed marker: the runs below are of copies that read this
# test's own, each checked to differ from its original.
for n in input-probe volume-probe; do
	sed "s#/run/guard-contained#$T/marker#g" "$here/$n.sh" > "$T/$n.sh"
	cmp -s "$here/$n.sh" "$T/$n.sh" && fail "$n.sh: no marker path to change in its copy"
done
input=$T/input-probe.sh
volume=$T/volume-probe.sh
# The guard stops each probe, before any step, in each way a machine can fail it.
for probe in "$input" "$volume"; do
	b=$(basename "$probe")
	case $b in input-probe.sh) first=who ;; *) first=disks ;; esac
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
		PATH="$T/stubs:$PATH" sh "$probe" $first > "$T/way.out" 2>&1
		rc=$?
		[ "$rc" = 1 ] && grep -q -F "$want" "$T/way.out" && ! grep -q "^fact: $first" "$T/way.out" && pass "$b: with $way failing, the run stops before any step, saying why" || fail "$b, $way: exit $rc: $(tail -n 2 "$T/way.out")"
	done
	contained_stubs
	PATH="$T/stubs:$PATH" sh "$probe" nonsense > "$T/nostep.out" 2>&1
	[ "$?" = 2 ] && pass "$b: an unknown step is refused before the guard, exit 2" || fail "$b, unknown step: $(tail -n 1 "$T/nostep.out")"
done
guardcaught() {
	# guardcaught NAME FILE: a mutant of the function in FILE that one of the thirteen machines shows.
	gc_name=$1
	if mutate "$2" "$T/mutant-probe.sh"; then
		gc_bad=$(guardbad "$T/mutant-probe.sh")
		[ "$gc_bad" != 0 ] && pass "guard mutant $gc_name: caught by $gc_bad of the thirteen machines" || fail "guard mutant $gc_name: not caught"
	else
		fail "guard mutant $gc_name: its text is not in $(basename "$2") exactly once"
	fi
}
guardcaught "the marker is not asked for" "$volume" << 'EOF'
	grep -q '^contained ' "$cr_mark" 2> /dev/null || {
===
	true || {
EOF
guardcaught "any file is a marker" "$input" << 'EOF'
	grep -q '^contained ' "$cr_mark" 2> /dev/null || {
===
	grep -q '' "$cr_mark" 2> /dev/null || {
EOF
guardcaught "this being a virtual machine is not asked" "$volume" << 'EOF'
	if [ -z "$cr_vm" ] || [ "$cr_vm" = none ]; then
===
	if false; then
EOF
guardcaught "a container is taken for the virtual machine" "$input" << 'EOF'
	if systemd-detect-virt --container > /dev/null 2>&1; then
===
	if false; then
EOF
guardcaught "systemd-detect-virt is asked bare, not for a virtual machine" "$volume" << 'EOF'
	cr_vm=$(systemd-detect-virt --vm 2> /dev/null) || cr_vm=none
===
	cr_vm=$(systemd-detect-virt 2> /dev/null) || cr_vm=none
EOF
guardcaught "a missing tool is let through" "$input" << 'EOF'
	if ! command -v ip > /dev/null 2>&1 || ! command -v ping > /dev/null 2>&1; then
===
	if false; then
EOF
guardcaught "no default route is taken for contained" "$volume" << 'EOF'
	if [ -z "$cr_gw" ]; then
===
	if false; then
EOF
guardcaught "the gateway's answer is not heeded" "$input" << 'EOF'
		0)
			echo "the VM reaches its gateway
===
		255)
			echo "the VM reaches its gateway
EOF
guardcaught "a ping that could not run is taken for an unreachable gateway" "$volume" << 'EOF'
		*)
			echo "ping could not run
===
		255)
			echo "ping could not run
EOF
guardcaught "a gateway that does not answer is refused" "$input" << 'EOF'
		1) return 0 ;;
===
		1) return 1 ;;
EOF
# The probes call it before any step, and stop on it.
for probe in "$input" "$volume"; do
	b=$(basename "$probe")
	grep -q '^contained$' "$probe" && grep -q 'echo "STOP: $c_why"' "$probe" && pass "$b: it calls the guard, which stops the run with STOP and the reason" || fail "$b: the guard is not called, or does not stop"
done
guardwiring() {
	gw_name=$1
	case $2 in *input-probe.sh) gw_first=who ;; *) gw_first=disks ;; esac
	if mutate "$2" "$T/mutant-probe.sh"; then
		contained_stubs
		rm -f "$T/marker"
		PATH="$T/stubs:$PATH" sh "$T/mutant-probe.sh" $gw_first > "$T/wire.out" 2>&1
		gw_rc=$?
		contained_stubs
		if [ "$gw_rc" = 1 ] && grep -q '^STOP: ' "$T/wire.out" && ! grep -q "^fact: $gw_first" "$T/wire.out"; then
			fail "wiring mutant $gw_name: not caught"
		else
			pass "wiring mutant $gw_name: caught"
		fi
	else
		fail "wiring mutant $gw_name: its text is not in $(basename "$2") exactly once"
	fi
}
guardwiring "the volume probe's guard does not stop" "$volume" << 'EOF'
		echo "STOP: $c_why"
		exit 1
===
		echo "STOP: $c_why"
EOF
guardwiring "the input probe's guard is not called" "$input" << 'EOF'
}
contained
# unix_names:
===
}
true
# unix_names:
EOF

# The read-only steps of the input probe, here: facts and no failure, a tool
# or group that is not there said as such.
PATH="$T/stubs:$PATH" sh "$input" who tools > "$T/in-ok.out" 2>&1
rc=$?
[ "$rc" = 0 ] && ! grep -q '^FAIL:' "$T/in-ok.out" && pass "input-probe.sh who tools: ran here, no failure" || fail "input-probe.sh who tools: exit $rc: $(grep '^FAIL' "$T/in-ok.out" | head -n 2)"
for k in "fact: who.groups = " "fact: who.group.input = " "fact: who.node./dev/uinput = " "fact: tools.Xvfb = " "fact: tools.ydotool = " "fact: tools.wtype = "; do
	grep -q -F "$k" "$T/in-ok.out" && pass "input-probe.sh says $k" || fail "input-probe.sh does not say $k"
done
grep -q 'not installed\|installed at' "$T/in-ok.out" && pass "input-probe.sh says of each tool whether it is installed" || fail "input-probe.sh says nothing of the tools"
[ "$(grep -c '^fact: ' "$T/in-ok.out")" -ge 20 ] && pass "input-probe.sh gave at least 20 facts" || fail "input-probe.sh gave $(grep -c '^fact: ' "$T/in-ok.out") facts"
# Every line is a fact or a heading or a failure, never a judgement.
bad=$(grep -v '^fact: \|^== \|^FAIL: ' "$T/in-ok.out" | head -n 1)
[ -z "$bad" ] && pass "input-probe.sh writes facts and headings alone" || fail "input-probe.sh wrote a line that is no fact: $bad"
PATH="$T/stubs:$PATH" GUARD_SRC=$(cd "$here/../.." && pwd -P) sh "$volume" types > "$T/vol-ok.out" 2>&1
rc=$?
[ "$rc" = 0 ] && grep -q '^fact: types.shares = ' "$T/vol-ok.out" && pass "volume-probe.sh types: ran here and said what the mount table holds" || fail "volume-probe.sh types: exit $rc: $(tail -n 3 "$T/vol-ok.out")"

# The volume probe writes only where it made the mount, in a folder of its
# own that it removes, and in a share it did not make it writes nothing: only
# whether the marks are accepted. Its two functions, run with a stand-in for
# the prober that says what it was asked.
awk '/^tried\(\) \{/ {f = 1} /^marked_only\(\) \{/ {f = 1} f {print} f && /^}/ {f = 0}' "$volume" > "$T/tried.sh"
mkdir -p "$T/stubs2"
cat > "$T/stubs2/python3" << 'EOF'
#!/bin/sh
echo "$*" >> "$STUB_LOG"
EOF
chmod 755 "$T/stubs2/python3"
triedtest() {
	# triedtest FILE: the count of expectations unmet, over a mount of this test's own.
	(
		mnt="$T/mnt-$$"
		mkdir -p "$mnt"
		export STUB_LOG="$T/tried.log"
		: > "$STUB_LOG"
		fact() { :; }
		marks=/stub/marks-probe.py
		PATH="$T/stubs2:$PATH"
		# shellcheck disable=SC1090 # the functions under test.
		. "$1"
		bad=0
		tried "$mnt"
		[ -z "$(ls -A "$mnt")" ] || bad=$((bad + 1))
		[ "$(wc -l < "$STUB_LOG" | tr -d ' ')" = 3 ] || bad=$((bad + 1))
		# every file the prober was told to use is inside one folder of the probe's own
		for f in $(tr ',' '\n' < "$STUB_LOG" | grep -o "$mnt/[^ ]*"); do
			case $f in "$mnt"/guard-volume-probe.*/probe-file | "$mnt"/guard-volume-probe.*/probe-new) ;; *) bad=$((bad + 1)) ;; esac
		done
		: > "$STUB_LOG"
		marked_only "$mnt"
		[ -z "$(ls -A "$mnt")" ] || bad=$((bad + 1))
		[ "$(wc -l < "$STUB_LOG" | tr -d ' ')" = 3 ] || bad=$((bad + 1))
		# no operation is named: each call's last argument is empty
		[ "$(grep -c "^-I /stub/marks-probe.py $mnt [a-z]* [a-z_,]*  *$" "$STUB_LOG")" = 3 ] && bad=$((bad + 0)) || [ "$(grep -c -e " $" "$STUB_LOG")" = 3 ] || bad=$((bad + 1))
		grep -q "write:\|read:\|open:\|create:" "$STUB_LOG" && bad=$((bad + 1))
		rm -r -f -- "${mnt:?}"
		echo "$bad"
	)
}
[ -s "$T/tried.sh" ] && [ "$(triedtest "$T/tried.sh")" = 0 ] && pass "volume-probe.sh: tried writes only in a folder it makes and removes, and marked_only makes nothing and names no operation" || fail "volume-probe.sh's tried and marked_only: $(triedtest "$T/tried.sh")"
triedcaught() {
	tc_name=$1
	if mutate "$T/tried.sh" "$T/mutant-tried.sh"; then
		tc_bad=$(triedtest "$T/mutant-tried.sh")
		[ "$tc_bad" != 0 ] && pass "volume-probe.sh mutant $tc_name: caught" || fail "volume-probe.sh mutant $tc_name: not caught"
	else
		fail "volume-probe.sh mutant $tc_name: its text is not in the functions exactly once"
	fi
}
triedcaught "its folder is left behind" << 'EOF'
	rm -r -f -- "${d:?}"
===
	true
EOF
triedcaught "a file is written in the mount's own root" << 'EOF'
		python3 -I "$marks" "$1" "$kind" modify,close_write,open "write:$d/probe-file,read:$d/probe-file,open:$d/probe-file"
===
		python3 -I "$marks" "$1" "$kind" modify,close_write,open "write:$1/probe-file,read:$1/probe-file,open:$1/probe-file"
EOF
triedcaught "a mark of a mount that is not its own is given an operation" << 'EOF'
		python3 -I "$marks" "$1" "$kind" modify,close_write,open ""
===
		python3 -I "$marks" "$1" "$kind" modify,close_write,open "write:$1/x"
EOF
# What each step does to which mount: only the three mounts the probe makes
# are tried, and every share the machine has is marked only.
[ "$(grep -c 'tried "$mnt"\|tried "$tmp/tmpfs"\|tried "$tmp/nfs"' "$volume")" = 3 ] && grep -q 'marked_only "$m"' "$volume" && ! grep -q 'tried "$m"' "$volume" && pass "volume-probe.sh: only the three mounts it makes are tried, and every share it finds is marked only" || fail "volume-probe.sh: the step for shares tries a mount it did not make"

# Neither installs, downloads or changes the machine's packages, and neither
# makes a server where none is installed.
for f in "$input" "$volume"; do
	if grep -n -E '(^|[^a-z-])(apt|apt-get|dpkg|snap|pip|pip3|curl|wget|git clone|npm|cargo install|brew|dnf|yum|pacman) ' "$f" | grep -v '^[0-9]*:[[:space:]]*#' | grep -v 'fact ' > "$T/forbidden.txt"; then
		fail "$(basename "$f") names a command that installs or downloads: $(head -n 1 "$T/forbidden.txt")"
	else
		pass "$(basename "$f") installs and downloads nothing"
	fi
done
grep -q 'not installed, so no X socket was seen' "$input" && grep -q 'not installed, so no PipeWire socket was seen' "$input" && grep -q 'not installed, so no PulseAudio socket was seen' "$input" && pass "input-probe.sh says 'not installed' for each server it does not find, and goes on" || fail "input-probe.sh has no 'not installed' fact for a server"
# A server is only started under `have`, so never where it is not installed.
for s in Xvfb pipewire pulseaudio; do
	grep -q "if have $s; then" "$input" && pass "input-probe.sh starts $s only where it is installed" || fail "input-probe.sh does not guard $s with have"
done

done_with
