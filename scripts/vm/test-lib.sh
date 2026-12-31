#!/bin/sh
# What the host tests of the input, volume and system settings probes and
# checks share (test-input-probe.sh, test-volume-probe.sh,
# test-system-settings-probe.sh, test-input-check.sh, test-volume-check.sh,
# test-system-settings-check.sh): to be sourced, not run. Nothing here starts
# a VM, runs eslogger, runs guardd or makes an Endpoint Security client: the
# stand-in tart and ssh answer for them and keep a log of what they were asked.
#
# The caller sets `name` (its own name, for messages) and `here` (this
# folder), then sources this file, then uses: pass, fail, `$T` (a folder of its
# own, removed at the end), `$PY`, mkfake (the stand-in tart, ssh and sync),
# drive (the driver run with them), and done_with (the counts, the exit).

: "${name:?the caller sets name}"
: "${here:?the caller sets here}"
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
T=$(mktemp -d "${TMPDIR:-/tmp}/$name.XXXXXX") || exit 1
case $T in /*) ;; *) echo "$name: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	pkill -f "$T/" 2> /dev/null
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}

# syntax FILE...: each under sh, and under dash where it is there.
syntax() {
	for f in "$@"; do
		sh -n "$f" && pass "sh -n $(basename "$f")" || fail "sh -n $(basename "$f")"
		if command -v dash > /dev/null; then
			dash -n "$f" && pass "dash -n $(basename "$f")" || fail "dash -n $(basename "$f")"
		fi
	done
}

# mkfake: a tree at $T/tree with the stand-in scripts/vm/sync.sh, and stand-in
# tart and ssh in $T/bin that answer as a guest would and log each call to
# $T/calls. The stand-in ssh answers by what it is asked. A command about the
# daemon is run, by the shell, as the guest would, against stand-in pgrep,
# strings, shasum, ps and guard in $T/guestbin that answer from the environment,
# so a check's own pipes and tests judge what the stand-ins say:
#   pgrep -x eslogger     as FAKE_ESLOGGER (the exit status, 1: not running)
#   pgrep -x guardd       as FAKE_GUARDD (0: running, with a process number)
#   strings FILE          the rule names FAKE_RULES holds, or nothing where
#                         FAKE_STRINGS is not 0
#   shasum -a 256 FILE    FAKE_BUILT for the tree's payload and FAKE_INSTALLED
#                         for any other file (each aaaa)
#   ps -p PID -o comm=    FAKE_RUN, the path the daemon runs from, the slot
#                         program's by default
#   guard_program         the slot helper's answer, FAKE_PROGRAM, the slot
#                         program's path by default
#   guard status --json   {"mode": "enforce"}, or nothing and exit 1 where
#                         FAKE_NOSERVE is set
#   guard-daemon.sh uninstall   prints "left: " and FAKE_LEFT (none)
#   a ping                as FAKE_PING (1: the guest cannot reach the host)
#   cat .../facts         the file FAKE_FACTS; cat .../results, FAKE_RESULTS
#   sh .../NAME.sh STEP   exit 1 if STEP is FAKE_FAIL_STEP, else 0; the same
#                         with words set before the sh
#   anything else         exit 0
mkfake() {
	mkdir -p "$T/tree/scripts/vm" "$T/bin" "$T/home"
	cat > "$T/tree/scripts/vm/sync.sh" << 'EOF'
#!/bin/sh
echo "sync $*" >> "${FAKE_CALLS:?}"
EOF
	cat > "$T/bin/tart" << 'EOF'
#!/bin/sh
echo "tart $*" >> "${FAKE_CALLS:?}"
case $1 in ip) echo 192.0.2.7 ;; esac
EOF
	mkdir -p "$T/guestbin"
	cat > "$T/guestbin/pgrep" << 'EOF'
#!/bin/sh
case "$*" in
"-x guardd")
	[ "${FAKE_GUARDD:-0}" = 0 ] && echo 4242
	exit "${FAKE_GUARDD:-0}"
	;;
"-x eslogger") exit "${FAKE_ESLOGGER:-1}" ;;
esac
exit 1
EOF
	cat > "$T/guestbin/strings" << 'EOF'
#!/bin/sh
[ "${FAKE_STRINGS:-0}" = 0 ] && echo "${FAKE_RULES:-R-018 R-021 R-035 R-036 R-037}"
exit 0
EOF
	cat > "$T/guestbin/shasum" << 'EOF'
#!/bin/sh
case "$*" in
*payload*) echo "${FAKE_BUILT:-aaaa}  $3" ;;
*) echo "${FAKE_INSTALLED:-aaaa}  $3" ;;
esac
EOF
	cat > "$T/guestbin/ps" << 'EOF'
#!/bin/sh
echo "${FAKE_RUN:-/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd}"
EOF
	cat > "$T/guestbin/guard" << 'EOF'
#!/bin/sh
[ -z "${FAKE_NOSERVE:-}" ] || exit 1
echo '{"mode": "enforce", "run": "stand-in"}'
EOF
	chmod 755 "$T/guestbin/pgrep" "$T/guestbin/strings" "$T/guestbin/shasum" "$T/guestbin/ps" "$T/guestbin/guard"
	cat > "$T/bin/ssh" << 'EOF'
#!/bin/sh
# The remote command is the last argument.
for last; do :; done
echo "ssh $last" >> "${FAKE_CALLS:?}"
guestbin="${FAKE_GUESTBIN:?}"
case $last in
*"pgrep -x eslogger"*) exit "${FAKE_ESLOGGER:-1}" ;;
*"guard_program"*) echo "${FAKE_PROGRAM:-/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd}" ;;
*"pgrep -x guardd"* | *"strings "* | *"shasum -a 256"* | *"ps -p"* | *"/usr/local/bin/guard status"*)
	cmd=$(printf '%s' "$last" | sed "s#/usr/local/bin/guard#$guestbin/guard#g")
	PATH="$guestbin:$PATH" exec sh -c "$cmd"
	;;
*"guard-daemon.sh uninstall"*) echo "left: ${FAKE_LEFT:-none}" ;;
*"ping -c"*) exit "${FAKE_PING:-1}" ;;
*"cat "*"/facts"*) cat "${FAKE_FACTS:-/dev/null}" ;;
*"cat "*"/results"*) cat "${FAKE_RESULTS:-/dev/null}" ;;
"sw_vers") echo "ProductVersion: 26.0" ;;
"sh "*".sh "* | *" sh "*".sh "*)
	step=${last##* }
	# What a step prints, from the file FAKE_OUT_STEP names, where one is given.
	eval "fo=\${FAKE_OUT_$step:-}"
	[ -z "$fo" ] || cat "$fo"
	[ "$step" != "${FAKE_FAIL_STEP:-none}" ] || exit 1
	;;
esac
exit 0
EOF
	chmod 755 "$T/tree/scripts/vm/sync.sh" "$T/bin/tart" "$T/bin/ssh"
	: > "$T/calls"
}

# drive "NAME=VALUE..." DRIVER ARG...: the driver run from the stand-in tree
# with the stand-ins first on the path and the words in the first argument
# (whole NAME=VALUE words, none with a space, or nothing) in its environment,
# its output in $T/out, its status in $rc. The environment is given here, not
# before the call, since a shell may keep an assignment made before a function.
drive() {
	d_env=$1
	d_driver=$2
	shift 2
	# shellcheck disable=SC2086 # d_env is a list of whole words.
	(cd "$T/tree" && env PATH="$T/bin:$PATH" HOME="$T/home" FAKE_CALLS="$T/calls" FAKE_GUESTBIN="$T/guestbin" $d_env sh "$d_driver" "$@") > "$T/out" 2>&1
	rc=$?
}

# mutate SRC DST: DST is SRC with the text above a line "===" on standard
# input replaced, once, by the text below it, a final newline of each not
# counted. Fails where the text is not in SRC exactly once, so a mutant that
# no longer applies is said and never taken for one that is caught.
mutate() {
	"$PY" -I -c '
import sys
src, dst = sys.argv[1:3]
old, sep, new = sys.stdin.read().partition("\n===\n")
if not sep:
    sys.exit("no === line")
new = new[:-1] if new.endswith("\n") else new
text = open(src).read()
if text.count(old) != 1:
    sys.exit("the mutant text is in the file %d times" % text.count(old))
open(dst, "w").write(text.replace(old, new))
' "$1" "$2"
}

# trapsmet DRIVER: how many of the clean-ups a driver's own lines should do,
# when a signal ends it in the middle of its run, they did not, for each of TERM,
# INT and HUP: its guest's clean step, and where Guard was installed the
# guest's uninstall. Its lines, from the one that says nothing is installed to
# the first step's heading, run under dash where the host has it (Ubuntu's sh does
# not run an exit trap on a signal it has no trap for), the guest's calls
# stood in for by a function that logs them.
trapsmet() {
	if [ -x /bin/dash ]; then tm_sh=/bin/dash; else tm_sh=sh; fi
	tm_bad=0
	awk '/^echo "2\. / {exit} /^(installed|cleaned)=no$/ {f = 1} f {print}' "$1" > "$T/trap-body.sh"
	for tm_sig in TERM INT HUP; do
		: > "$T/trap.log"
		cat > "$T/trap-harness.sh" << EOF
LOG="$T/trap.log"
guest=/g
out="$T/trap-out"
vm=stand-in
mkdir -p "\$out"
g() { echo "g \$*" >> "\$LOG"; }
. "$T/trap-body.sh"
installed=yes
kill -$tm_sig \$\$
echo "survived the signal" >> "\$LOG"
EOF
		$tm_sh "$T/trap-harness.sh" > /dev/null 2>&1
		grep -q 'g sh /g/.*clean' "$T/trap.log" || tm_bad=$((tm_bad + 1))
		if grep -q '^installed=no$' "$T/trap-body.sh"; then
			grep -q 'guard-daemon.sh uninstall' "$T/trap.log" || tm_bad=$((tm_bad + 1))
		fi
		! grep -q survived "$T/trap.log" || tm_bad=$((tm_bad + 1))
	done
	echo "$tm_bad"
}
# trapcaught DRIVER NAME: with the text on standard input applied to DRIVER,
# the traps' own test finds a clean-up undone.
trapcaught() {
	if mutate "$1" "$T/mutant-driver-traps.sh"; then
		if [ "$(trapsmet "$T/mutant-driver-traps.sh")" != 0 ]; then pass "traps mutant $2: caught"; else fail "traps mutant $2: not caught"; fi
	else
		fail "traps mutant $2: its text is not in the driver exactly once"
	fi
}

# nfsd_clean SCRIPT WAS OURS: the clean step of a guest script run over
# stand-in commands, in a folder of this test's own, with what nfsd said when
# the script found it (WAS, as `nfsd status` words it) and whether the export
# in place is the script's own (ours) or another's (other); it prints what the
# script asked of nfsd and of the export. The step's own text is run, with
# functions for sudo, nfsd, umount, hdiutil and pkill, so nothing of the host
# is asked.
nfsd_clean() {
	nc_dir="$T/nfsdtest"
	rm -r -f -- "${nc_dir:?}" "$T/nfsd-exports"
	mkdir -p "$nc_dir/work" "$nc_dir/mnt/a" "$nc_dir/mnt/nfs"
	printf '%s\n' "$nc_dir/export -network 127.0.0.1" > "$nc_dir/work/exports.new"
	if [ "$3" = ours ]; then cp "$nc_dir/work/exports.new" "$T/nfsd-exports"; else echo "another's" > "$T/nfsd-exports"; fi
	[ -z "$2" ] || printf '%b\n' "$2" > "$nc_dir/nfsd.was"
	: > "$T/nfsd.log"
	awk '/^clean\)$/ {f = 1; next} f && /^\t;;$/ {exit} f {print}' "$1" > "$nc_dir/clean-arm.sh"
	(
		base="$nc_dir"
		work="$nc_dir/work"
		mnt="$nc_dir/mnt"
		exports="$T/nfsd-exports"
		# The script names the tools by their paths; those reach the stand-ins and
		# never the real ones.
		sudo() {
			case $1 in
			/sbin/nfsd)
				shift
				nfsd "$@"
				;;
			/sbin/umount | /sbin/mount_nfs) : ;;
			*) "$@" ;;
			esac
		}
		nfsd() { echo "nfsd $*" >> "$T/nfsd.log"; }
		umount() { :; }
		hdiutil() { :; }
		pkill() { :; }
		detach_all() { :; }
		# The step may remove the folder it is in, and the log and the export are outside it.
		# shellcheck disable=SC1091 # the step's own text.
		. "$nc_dir/clean-arm.sh"
	) > /dev/null 2>&1
	{
		cat "$T/nfsd.log" 2> /dev/null
		[ -e "$T/nfsd-exports" ] && echo "export kept" || echo "export removed"
	} | tr '\n' ';'
}
# nfsd_unmet SCRIPT: how many of the five cases of nfsd_clean go wrong.
nfsd_unmet() {
	nu_bad=0
	[ "$(nfsd_clean "$1" 'nfsd service is disabled\nnfsd is not running' ours)" = 'nfsd stop;nfsd disable;export removed;' ] || nu_bad=$((nu_bad + 1))
	[ "$(nfsd_clean "$1" 'nfsd service is enabled\nnfsd is running' ours)" = 'export removed;' ] || nu_bad=$((nu_bad + 1))
	[ "$(nfsd_clean "$1" 'nfsd service is enabled\nnfsd is not running' ours)" = 'nfsd stop;export removed;' ] || nu_bad=$((nu_bad + 1))
	[ "$(nfsd_clean "$1" 'nfsd service is disabled\nnfsd is not running' other)" = 'export kept;' ] || nu_bad=$((nu_bad + 1))
	[ "$(nfsd_clean "$1" '' ours)" = 'export removed;' ] || nu_bad=$((nu_bad + 1))
	echo "$nu_bad"
}
# nfsd_caught SCRIPT NAME: with the text on standard input applied to a copy
# of SCRIPT's clean step, nfsd_unmet finds a case gone wrong.
nfsd_caught() {
	if mutate "$1" "$T/mutant-nfsd.sh"; then
		if [ "$(nfsd_unmet "$T/mutant-nfsd.sh")" != 0 ]; then pass "nfsd mutant $2: caught"; else fail "nfsd mutant $2: not caught"; fi
	else
		fail "nfsd mutant $2: its text is not in the script exactly once"
	fi
}

# called TEXT: whether the stand-ins were called with TEXT in the command.
called() { grep -q -F -- "$1" "$T/calls"; }

done_with() {
	echo "$name: $passes passed, $fails failed"
	[ "$fails" -eq 0 ]
	exit $?
}
