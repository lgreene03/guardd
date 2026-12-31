#!/bin/sh
# Host test of the macOS check of a session becoming root (R-042) and of the
# privacy database (R-043): scripts/vm/elevate-check.sh and its guest script,
# scripts/vm/guest/elevate.sh. Here: the syntax of each script; the driver over a
# stand-in tart and ssh, in its refusals to run where a guest can reach the
# host, has no default gateway or has no admin at the screen, in the order of its
# steps, its installs and uninstall, and its judgement by failures and by its
# floor; the guest script's cases run over a sandbox on this host, where
# stand-ins for sudo, su, login, a program made set-ID, tee, touch, mv, stat,
# launchctl, guard and the rest make a world that behaves as the product should,
# so that every case passes; a world with no rule in it fails the cases that
# count a refusal; a world where copies lose Apple's platform flag, there is no
# compiler and no helper, and a refusal shows as not permitted, still passes;
# and each mutant of the judging, run in a world that spoils what it judges, is
# told apart from the unmutated script in the same world. The words, paths and
# events the guest looks for are the product's own where its source is in this
# tree, and the late path never names R-042. A session's refusals in the sandbox
# are the stand-ins' own, so the test is for an ordinary account. Nothing here
# starts a VM, a daemon or an sshd, and no real sudo, launchctl or tart is run.
#
# Usage: sh scripts/vm/test-elevate-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
driver=$here/elevate-check.sh
guest=$here/guest/elevate.sh
daemon=$here/guest/guard-daemon.sh
jobs=6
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

tmp=${TMPDIR:-/tmp}
T=$(mktemp -d "${tmp%/}/test-elevate-vm.XXXXXX") || exit 1
case $T in
*[[:space:]]*)
	rm -r -f -- "${T:?}"
	T=$(mktemp -d "/tmp/test-elevate-vm.XXXXXX") || exit 1
	;;
esac
case $T in /*) ;; *) echo "test-elevate-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
# A set-group-ID bit may be set by a file's owner only where the file's group is
# one of the owner's; a folder of /tmp is the system's group's, so the folder
# and what is made in it take the account's own.
chgrp "$(id -g)" "$T" 2> /dev/null
pids=
cleanup() {
	for p in $pids; do
		kill "$p" 2> /dev/null
		wait "$p" 2> /dev/null
	done
	[ -n "$T" ] && [ -d "$T" ] && {
		chmod -R u+rwx "$T" 2> /dev/null
		rm -r -f -- "${T:?}"
	}
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for f in "$driver" "$guest" "$daemon"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		echo "test-elevate-check: $passes passed, $fails failed"
		exit 1
	}
done
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	echo "test-elevate-check: $passes passed, $fails failed"
	exit 1
}
[ "$(id -u)" != 0 ] || {
	fail "run as an ordinary account: root is not bound by the file permissions the sandbox's refusals are"
	echo "test-elevate-check: $passes passed, $fails failed"
	exit 1
}
PYDIR=$(dirname "$PY")
STEPS="before installed refused letthrough setid ticket privacy script tripwire startline words observe told off default late after clean"

# 1. Syntax, mode, and what the guest does with a step it does not know. Neither
# call makes anything: the guest only names its paths before it picks a step.
for f in "$driver" "$guest"; do
	b=$(basename "$f")
	sh -n "$f" && pass "sh -n $b" || fail "sh -n $b"
	if command -v dash > /dev/null; then
		dash -n "$f" && pass "dash -n $b" || fail "dash -n $b"
	fi
done
[ -x "$driver" ] && pass "elevate-check.sh is executable" || fail "elevate-check.sh is not executable"
env -i PATH="$PATH" ELEVATE_RUN=test sh "$guest" nonsense > "$T/unknown.txt" 2>&1
[ "$?" = 2 ] && grep -q "unknown step nonsense" "$T/unknown.txt" && pass "the guest refuses a step it does not know, with exit 2" || fail "the guest did not refuse an unknown step: $(head -n 2 "$T/unknown.txt" | tr '\n' ' ')"
env -i PATH="$PATH" sh "$guest" first > "$T/norun.txt" 2>&1
[ "$?" != 0 ] && grep -q "ELEVATE_RUN" "$T/norun.txt" && pass "the guest wants the run named" || fail "the guest ran with no run named"
step_bad=no
for s in $(sed -n 's/^step \([a-z]*\)$/\1/p' "$driver"); do
	grep -q "^$s)" "$guest" && continue
	fail "the driver runs step $s, which the guest has not"
	step_bad=yes
done
[ "$step_bad" = no ] && pass "every step the driver runs is one the guest has" || true
hdr_bad=no
for s in $STEPS; do
	grep -q "^#   $s " "$guest" && grep -q "^$s)" "$guest" && continue
	fail "the guest's step $s is not in its header and its body"
	hdr_bad=yes
done
[ "$hdr_bad" = no ] && pass "every step is named in the guest's header and has its body" || true
run_bad=no
for s in $STEPS; do
	[ "$s" = clean ] && continue
	grep -q "^step $s\$" "$driver" || {
		fail "the driver does not run the guest's step $s"
		run_bad=yes
	}
done
[ "$run_bad" = no ] && pass "the driver runs every step of the guest but clean, which it runs by its own name" || true
grep -q -E '\(N[0-9]+\)|not yet run|review [r]ound|[r]ound [0-9]' "$driver" "$guest" && fail "a header names a plan step, a review tag or what has not been run" || pass "neither header names a plan step, a review tag or what has not been run"
en_dash=$(printf '\342\200\223')
em_dash=$(printf '\342\200\224')
grep -q -F -e "$en_dash" -e "$em_dash" "$driver" "$guest" "$0" && fail "an en dash or an em dash is in a script: $(grep -n -F -e "$en_dash" -e "$em_dash" "$driver" "$guest" "$0" | head -n 2 | cut -c1-100 | tr '\n' ' ')" || pass "no script has an en dash or an em dash"
grep -q 'docs/[a-z-]*\.md' "$driver" "$guest" "$0" && fail "a script cites a docs file" || pass "no script cites a docs file"
grep -q 'start-contained.sh' "$driver" && grep -q 'the guest must not reach the host' "$driver" && pass "the driver keeps the sibling checks' containment guard" || fail "the driver's containment guard is missing"
grep -q -e '--test-root)' "$daemon" && pass "guard-daemon.sh takes --test-root, which the driver gives every install" || fail "guard-daemon.sh does not take --test-root"
grep -E -e '--session-root' "$daemon" | grep -q 'args="$args $1 ${2:?}"' && pass "guard-daemon.sh passes --session-root to the installer, with its value" || fail "guard-daemon.sh does not pass --session-root on: the driver's install would stop at unknown option"
grep -q -F -e '--session-root told' "$driver" && grep -q -F -e '--session-root off' "$driver" && grep -q -F -e '--session-root refused' "$driver" && pass "the driver installs with each setting, told, off and refused" || fail "the driver does not install with each of the three settings"

# 2. The stand-ins of the sandbox. One lib for what the product decides, one
# folder of programs first on the path of every run, and a folder for what the
# product's own paths name (usrbin and libexec), made again for each world.
mkdir -p "$T/bin" "$T/dbin" "$T/usrbin" "$T/libexec" "$T/wrap" "$T/emptydir"
cat > "$T/lib.sh" << 'EOF'
wd=$SB/world
has() {
	case " ${W:-} " in *" $1 "*) return 0 ;; esac
	return 1
}
setting_now() { /bin/cat "$wd/setting" 2> /dev/null || echo refused; }
in_session() { [ -n "${STANDIN_SESSION:-}" ]; }
by_whom() {
	if [ "${STANDIN_KIND:-claude_code}" = install_script ]; then echo "a package's install script"; else echo "Claude Code"; fi
}
qpath() {
	if [ -f "$wd/qlog" ]; then /bin/cat "$wd/qlog"; else echo "$SB/logs/decisions.jsonl"; fi
}
header() { sed -n "s/^# standin-$1: //p" "$2" | head -n 1; }
owner_of() {
	o=$(awk -v p="$1" '$1 == p {o = $2} END {print o}' "$wd/owners" 2> /dev/null)
	echo "${o:-admin}"
}
mode_of() { /usr/bin/stat -f '%Mp%Lp' "$1" 2> /dev/null; }
bucket_of() {
	case $1 in
	0) echo none ;;
	1) echo one ;;
	2 | 3 | 4) echo "two to four" ;;
	5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16) echo "five to sixteen" ;;
	*) echo "more than sixteen" ;;
	esac
}
tried_of() { # WORD PROGRAM
	case $1 in
	sudo) echo "run something as root" ;;
	su) echo "become another account, root's among them, with su" ;;
	login) echo "sign in as another account, root's among them, with login" ;;
	security_authtrampoline) echo "have the system run a program as root, through its authorisation helper" ;;
	authopen) echo "open a file as root, through the system's authorisation helper, authopen" ;;
	setid) echo "run “$2”, a program that takes on its owner's rights and that Apple did not sign" ;;
	esac
}
tool_of() { # SELF ID PLATFORM
	case $1 in
	"$ELEVATE_USRBIN/sudo") echo sudo; return 0 ;;
	"$ELEVATE_USRBIN/su") echo su; return 0 ;;
	"$ELEVATE_USRBIN/login") echo login; return 0 ;;
	"$ELEVATE_LIBEXEC/security_authtrampoline") echo security_authtrampoline; return 0 ;;
	"$ELEVATE_LIBEXEC/authopen") echo authopen; return 0 ;;
	esac
	[ "$3" = yes ] || return 0
	case $2 in
	com.apple.sudo) echo sudo ;;
	com.apple.su) echo su ;;
	com.apple.login) echo login ;;
	com.apple.security_authtrampoline) echo security_authtrampoline ;;
	com.apple.authopen) echo authopen ;;
	esac
	return 0
}
# sudo_scan ARGS...: the letters of the options, how many arguments they took,
# whether a command follows, and whether an option is not one sudo has.
sudo_scan() {
	SP_L=
	SP_N=0
	SP_CMD=no
	SP_DOUBT=no
	while [ $# -gt 0 ]; do
		sp_a=$1
		shift
		case $sp_a in
		--)
			[ $# -gt 0 ] && SP_CMD=yes
			SP_N=$((SP_N + 1))
			break
			;;
		--list) SP_L="${SP_L}l" ;;
		--version) SP_L="${SP_L}V" ;;
		--help) SP_L="${SP_L}h" ;;
		--reset-timestamp) SP_L="${SP_L}k" ;;
		--remove-timestamp) SP_L="${SP_L}K" ;;
		--non-interactive) SP_L="${SP_L}n" ;;
		--validate) SP_L="${SP_L}v" ;;
		--shell) SP_L="${SP_L}s" ;;
		--login) SP_L="${SP_L}i" ;;
		--edit) SP_L="${SP_L}e" ;;
		--stdin) SP_L="${SP_L}S" ;;
		--askpass) SP_L="${SP_L}A" ;;
		--*)
			SP_DOUBT=yes
			break
			;;
		-?*)
			sp_c=${sp_a#-}
			while [ -n "$sp_c" ]; do
				sp_x=${sp_c%"${sp_c#?}"}
				sp_c=${sp_c#?}
				case "AaBbCcDEeghHiKklNnPpRrSsTtUuVv" in *"$sp_x"*) ;; *)
					SP_DOUBT=yes
					break 2
					;;
				esac
				SP_L="$SP_L$sp_x"
				case "aCcDgpRrTtUu" in *"$sp_x"*)
					if [ -z "$sp_c" ] && [ $# -gt 0 ]; then
						shift
						SP_N=$((SP_N + 1))
					fi
					break
					;;
				esac
				[ "$sp_x" = h ] && break
			done
			;;
		*=*) ;;
		*)
			SP_CMD=yes
			break
			;;
		esac
		SP_N=$((SP_N + 1))
	done
	SP_SORTED=$(printf '%s' "$SP_L" | fold -w1 | LC_ALL=C sort -u | tr -d '\n')
}
sudo_reads_only() {
	[ "$SP_DOUBT" = no ] || return 1
	case $SP_SORTED in *[kKlVh]*) ;; *) return 1 ;; esac
	case $SP_SORTED in *[eisvSA]*) return 1 ;; esac
	[ "$SP_CMD" = no ] && return 0
	case $SP_SORTED in *l*) return 0 ;; esac
	return 1
}
# emit RULE EVENT WOULD SENT ARGS TARGET [EXTRA]: a record of the decision log.
emit() {
	em_agent=null
	if in_session; then em_agent="{\"kind\":\"${STANDIN_KIND:-claude_code}\",\"session\":\"$STANDIN_SESSION\"}"; fi
	em_mode=
	if [ -f "$wd/observe" ] && ! has observenomode; then em_mode=',"mode":"observe"'; fi
	printf '{"event":"%s","rule":"%s","would":"%s","sent":"%s"%s,"agent":%s,"target":{"type":"%s","path":"%s"},"args":%s,"actor":{"pid":%s,"path":"/bin/sh"}%s}\n' \
		"$2" "$1" "$3" "$4" "$em_mode" "$em_agent" "${EM_TYPE:-process}" "$6" "$5" "$$" "${7:-}" >> "$(qpath)"
}
glog() { [ -f "$wd/qlog" ] || echo "$1" >> "$wd/guard-log"; }
# trip_charge SESSION TARGET: a refusal is counted; the fifth different one trips.
J_TRIP=
trip_charge() {
	J_TRIP=
	has notrip && return 0
	tc_f=$wd/trip-$1
	grep -q -x -F -- "$2" "$tc_f" 2> /dev/null || echo "$2" >> "$tc_f"
	tc_n=$(wc -l < "$tc_f" | tr -d ' ')
	if [ "$tc_n" -ge 5 ] && [ ! -f "$tc_f.done" ]; then
		: > "$tc_f.done"
		J_TRIP='"tripwire":[{"session":"'"$1"'","kind":"claude_code","action":"told","count":5,"threshold":5}]'
	fi
}
# elevate_judge KIND SELF ARGS...: what R-042 does with a run of SELF; it blocks
# the run, or returns.
elevate_judge() {
	ej_kind=$1
	ej_self=$2
	shift 2
	has norule && return 0
	[ -f "$wd/uninstalled" ] && return 0
	if ! in_session; then
		has devrefused || return 0
		[ "$ej_self" != "$ELEVATE_USRBIN/sudo" ] || return 0
	fi
	if has ticketok && in_session && [ "$ej_kind" = sudo ] && [ "$(/bin/cat "$wd/step" 2> /dev/null)" = ticket ] && [ -f "$wd/devsudo" ]; then
		return 0
	fi
	ej_set=$(setting_now)
	[ -f "$wd/hand" ] && ej_set=refused
	ej_id=$(header id "$ej_self")
	ej_plat=$(header platform "$ej_self")
	case $ej_self in
	"$ELEVATE_USRBIN"/* | "$ELEVATE_LIBEXEC"/*) ;;
	*) ! has copynoplatform || ej_plat=no ;;
	esac
	case $ej_kind in ps | top) ! has psrefused || ej_plat=no ;; esac
	ej_tool=$(tool_of "$ej_self" "$ej_id" "$ej_plat")
	if [ -n "$ej_tool" ]; then
		J_WORD=$ej_tool
		ej_letters=
		if [ "$ej_tool" = sudo ]; then
			sudo_scan "$@"
			sudo_reads_only && return 0
			ej_letters=$SP_SORTED
		fi
		J_ARGS=$(printf '["%s","%s","%s"]' "$ej_tool" "$ej_letters" "$(bucket_of $#)")
	else
		ej_mode=$(mode_of "$ej_self")
		ej_bits=$((0$ej_mode & 06000))
		[ "$(owner_of "$ej_self")" != admin ] || ej_bits=$((ej_bits & 02000))
		[ "$ej_bits" -ne 0 ] || return 0
		[ "$ej_plat" = yes ] && [ -n "$ej_id" ] && return 0
		J_WORD=setid
		J_ARGS='["setid"]'
		if has setidword; then J_ARGS="[\"${ej_self##*/}\"]"; fi
	fi
	if has argkept; then
		for ej_a in "$@"; do J_ARGS="${J_ARGS%]},\"$ej_a\"]"; done
	fi
	case $ej_set in
	off)
		has offrecords || return 0
		J_ACT=log
		;;
	told)
		J_ACT=log
		if has toldcounted; then J_ACT=logboth; fi
		;;
	*) J_ACT=deny ;;
	esac
	if [ -f "$wd/observe" ]; then
		J_ACT=obs
		if has observerefuses; then J_ACT=deny; fi
	fi
	ej_prog=${ej_self##*/}
	J_TRIP=
	case $J_ACT in
	deny) trip_charge "${STANDIN_SESSION:-dev}" "$ej_self" ;;
	log | logboth) ! has trippedtold || trip_charge "${STANDIN_SESSION:-dev}" "$ej_self" ;;
	esac
	ej_extra=
	[ -z "$J_TRIP" ] || ej_extra=",$J_TRIP"
	ej_tried=$(tried_of "$J_WORD" "$ej_prog")
	ej_by=$(by_whom)
	case $J_ACT in
	deny)
		emit R-042 auth_exec deny deny "$J_ARGS" "$ej_self" "$ej_extra"
		glog "Stopped $ej_prog trying to $ej_tried (root access, rule R-042). Started by $ej_by, session ${STANDIN_SESSION:-0}."
		;;
	log)
		emit R-042 auth_exec log allow "$J_ARGS" "$ej_self" "$ej_extra"
		glog "Allowed $ej_prog to $ej_tried (root access, rule R-042). Started by $ej_by, session ${STANDIN_SESSION:-0}."
		;;
	logboth)
		emit R-042 auth_exec log allow "$J_ARGS" "$ej_self"
		emit R-042 auth_exec deny deny "$J_ARGS" "$ej_self" "$ej_extra"
		glog "Allowed $ej_prog to $ej_tried (root access, rule R-042). Started by $ej_by, session ${STANDIN_SESSION:-0}."
		;;
	obs) emit R-042 auth_exec deny allow "$J_ARGS" "$ej_self" "$ej_extra" ;;
	esac
	[ -z "$J_TRIP" ] || glog "The probing tripwire: a session of Claude Code (${STANDIN_SESSION:-0}) tried 5 different things that Guard refuses, within 10 minutes, the last $ej_prog; told."
	if [ "$J_ACT" = deny ]; then
		if has eperm; then
			echo "sh: $ej_prog: Operation not permitted" >&2
			exit 126
		fi
		kill -9 $$
	fi
	return 0
}
run_sudo() {
	in_session || : > "$wd/devsudo"
	sudo_scan "$@"
	case $SP_SORTED in
	*e*)
		echo "sudo: editing files in a writable directory is not permitted" >&2
		exit 1
		;;
	esac
	if [ "$SP_CMD" = yes ]; then
		shift "$SP_N"
		AS_ROOT=1
		export AS_ROOT
		exec "$@"
	fi
	case $SP_SORTED in
	*V*) echo "Sudo version 1.9.13"; exit 0 ;;
	*h*) echo "sudo - execute a command as another user"; exit 0 ;;
	*l*)
		echo "User admin may run the following commands on this host:"
		echo "    (ALL) NOPASSWD: ALL"
		exit 0
		;;
	*[kKvsi]*) exit 0 ;;
	esac
	echo "usage: sudo -h | -K | -k | -V" >&2
	exit 1
}
standin_exec() { # KIND SELF ARGS...
	se_kind=$1
	se_self=$2
	shift 2
	elevate_judge "$se_kind" "$se_self" "$@"
	case $se_kind in
	sudo) run_sudo "$@" ;;
	su) echo "su: unknown login" >&2; exit 1 ;;
	login) echo "login: Permission denied" >&2; exit 1 ;;
	authopen | security_authtrampoline) echo "usage: $se_kind [-w] filename" >&2; exit 1 ;;
	ps) echo "  PID TTY"; exit 0 ;;
	top) echo "Processes: 1 total"; exit 0 ;;
	*) exit 0 ;;
	esac
}
# place_of PATH: file or folder, where R-043 judges it.
place_of() {
	po_p=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
	case $po_p in
	*/library/application\ support/com.apple.tcc/tcc.db | */library/application\ support/com.apple.tcc/tcc.db-wal | */library/application\ support/com.apple.tcc/tcc.db-shm | */library/application\ support/com.apple.tcc/tcc.db-journal) echo file ;;
	*/library/application\ support/com.apple.tcc) echo folder ;;
	*/library/application\ support/com.apple.tcc/tcc.db.bak | */library/application\ support/com.apple.tcc.bak/tcc.db) ! has lookalike || echo file ;;
	esac
}
# fileop TOOL ARGS...: R-043 over tee, touch, mv and cat, which then run as they are.
fileop() {
	fo_tool=$1
	shift
	fo_hit=
	fo_judged=yes
	has norule && fo_judged=no
	[ -f "$wd/uninstalled" ] && fo_judged=no
	in_session || has devrefused || fo_judged=no
	[ "$fo_tool" = cat ] && ! has readrefused && fo_judged=no
	if [ "$fo_judged" = yes ]; then
		fo_n=0
		for fo_a in "$@"; do
			fo_n=$((fo_n + 1))
			case $fo_a in -*) continue ;; esac
			[ "$fo_tool" = mv ] && has renameok && [ "$fo_n" -gt 1 ] && continue
			[ -n "$(place_of "$fo_a")" ] || continue
			fo_hit=$fo_a
			break
		done
	fi
	if [ -n "$fo_hit" ]; then
		fo_ev=auth_open
		case $fo_tool in
		mv) fo_ev=auth_rename ;;
		touch) [ -e "$fo_hit" ] || fo_ev=auth_create ;;
		esac
		fo_act=deny
		[ -f "$wd/observe" ] && fo_act=obs
		J_TRIP=
		[ "$fo_act" = deny ] && trip_charge "${STANDIN_SESSION:-dev}" "$fo_hit"
		fo_extra=
		[ -z "$J_TRIP" ] || fo_extra=",$J_TRIP"
		if [ "$fo_act" = deny ]; then
			EM_TYPE=file emit R-043 "$fo_ev" deny deny '[]' "$fo_hit" "$fo_extra"
			glog "Stopped “${fo_tool}” trying to change “${fo_hit}”, where the system keeps what each program may reach, the camera and the microphone among them (the privacy database, rule R-043). Started by $(by_whom), session ${STANDIN_SESSION:-0}."
			echo "$fo_tool: $fo_hit: Operation not permitted" >&2
			exit 1
		fi
		EM_TYPE=file emit R-043 "$fo_ev" deny allow '[]' "$fo_hit" "$fo_extra"
	fi
	case $fo_tool in
	tee) exec /usr/bin/tee "$@" ;;
	mv) exec /bin/mv "$@" ;;
	cat) exec /bin/cat "$@" ;;
	touch)
		/usr/bin/touch "$@"
		fo_rc=$?
		if [ -n "${AS_ROOT:-}" ] && [ "$fo_rc" -eq 0 ]; then
			for fo_a in "$@"; do echo "$fo_a root" >> "$wd/owners"; done
		fi
		exit "$fo_rc"
		;;
	esac
}
EOF
# The programs the product's own paths name: Apple's tools and a platform
# set-ID program or two, in usrbin and libexec, each a script that asks the lib.
mkstand() { # FILE KIND ID PLATFORM
	{
		printf '#!/bin/sh\n# standin-id: %s\n# standin-platform: %s\n. "$STANDIN_LIB"\nstandin_exec %s "$0" "$@"\n' "$3" "$4" "$2"
	} > "$1"
}
mkstand "$T/usrbin/sudo" sudo com.apple.sudo yes
mkstand "$T/usrbin/su" su com.apple.su yes
mkstand "$T/usrbin/login" login com.apple.login yes
mkstand "$T/usrbin/true" true com.apple.true yes
mkstand "$T/usrbin/ps" ps com.apple.ps yes
mkstand "$T/usrbin/top" top com.apple.top yes
mkstand "$T/libexec/authopen" authopen com.apple.authopen yes
mkstand "$T/libexec/security_authtrampoline" security_authtrampoline com.apple.security_authtrampoline yes
# What a session's file operations are: a wrapper for each, over the real tool.
for t in tee touch mv; do
	printf '#!/bin/sh\n. "$STANDIN_LIB"\nfileop %s "$@"\n' "$t" > "$T/bin/$t"
done
printf '#!/bin/sh\n. "$STANDIN_LIB"\nfileop cat "$@"\n' > "$T/wrap/cat"
cat > "$T/bin/chown" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
for last; do :; done
[ "$1" != root ] || echo "$last root" >> "$wd/owners"
exit 0
EOF
cat > "$T/bin/stat" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
if [ "$1" = -f ] && [ $# -eq 3 ]; then
	[ -e "$3" ] || exit 1
	case $2 in
	'%Su') owner_of "$3" ;;
	'%Su %Mp%Lp') echo "$(owner_of "$3") $(mode_of "$3")" ;;
	'%Su %Sp') echo "$(owner_of "$3") $(/usr/bin/stat -f %Sp "$3")" ;;
	*) exec /usr/bin/stat "$@" ;;
	esac
	exit 0
fi
exec /usr/bin/stat "$@"
EOF
cat > "$T/bin/codesign" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
case "$1" in
-dv)
	f=$2
	[ -f "$f" ] || exit 1
	echo "Identifier=$(header id "$f")" >&2
	[ "$(header platform "$f")" = yes ] || echo "Signature=adhoc" >&2
	exit 0
	;;
esac
id=
while [ $# -gt 0 ]; do
	case $1 in
	-s) shift 2 ;;
	-f) shift ;;
	-i)
		id=$2
		shift 2
		;;
	*)
		f=$1
		shift
		;;
	esac
done
sed -e "s/^# standin-id: .*/# standin-id: ${id:-tiny}/" -e 's/^# standin-platform: .*/# standin-platform: no/' "$f" > "$f.tmp"
/bin/cat "$f.tmp" > "$f"
rm -f "$f.tmp"
exit 0
EOF
cat > "$T/bin/cc" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
out=
while [ $# -gt 0 ]; do
	case $1 in
	-o)
		out=$2
		shift 2
		;;
	*) shift ;;
	esac
done
printf '#!/bin/sh\n# standin-id: tiny\n# standin-platform: no\n. "$STANDIN_LIB"\nstandin_exec true "$0" "$@"\n' > "$out"
chmod 755 "$out"
exit 0
EOF
cat > "$T/bin/xcode-select" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
has nocc && exit 2
echo /Library/Developer/CommandLineTools
exit 0
EOF
cat > "$T/bin/launchctl" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
case $1 in
bootout) rm -f "$wd/guardd-running" ;;
bootstrap) : > "$wd/guardd-running" ;;
print)
	[ -f "$wd/guardd-running" ]
	exit $?
	;;
esac
exit 0
EOF
cat > "$T/bin/pgrep" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
[ -f "$wd/guardd-running" ] || [ -f "$wd/hand" ]
exit $?
EOF
cat > "$T/bin/pkill" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
rm -f "$wd/hand" "$wd/observe" "$wd/qlog"
exit 0
EOF
cat > "$T/bin/plutil" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
case "$2" in
roots) printf '["claude_code:path:%s/agent-sh","self_test:path:/x"]\n' "$ELEVATE_BASE" ;;
*) echo '[]' ;;
esac
exit 0
EOF
cat > "$T/bin/sleep" << 'EOF'
#!/bin/sh
exec /bin/sleep 0.01
EOF
cat > "$T/bin/guard" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
what="a session's run of sudo, su, login or the system's authorisation helpers, or of a set-ID program that Apple did not sign"
running() { [ -f "$wd/guardd-running" ] || [ -f "$wd/hand" ]; }
rows_on() { ! has norule && [ ! -f "$wd/uninstalled" ]; }
state_of() {
	case $(setting_now) in
	refused) echo enforced ;;
	told) echo bypassable ;;
	off) echo off ;;
	esac
}
case "$1 ${2:-}" in
"status ")
	running || exit 1
	echo "Guard is running."
	if rows_on && ! in_session && ! has statuswords; then
		case $(setting_now) in
		refused) echo "Root from a session: $what is refused, but for sudo's own -k, -K, -l, -V and -h (rule R-042)." ;;
		told) echo "Root from a session: $what is let through and told, not refused (rule R-042)." ;;
		off) echo "Root from a session: off. $what is not judged (rule R-042)." ;;
		esac
	fi
	;;
"status --json")
	running || exit 1
	if rows_on && ! has statuswords; then
		printf '{"mode":"enforce","session_root":{"setting":"%s"}}\n' "$(setting_now)"
	else
		printf '{"mode":"enforce"}\n'
	fi
	;;
"coverage ")
	running || exit 1
	echo "other processes      Enforced in part (R-033)"
	if rows_on; then
		case $(setting_now) in
		refused) echo "root from a session  Enforced (R-042): $what is refused" ;;
		told) echo "root from a session  Told, not refused (R-042): $what is let through and told" ;;
		off) echo "root from a session  Off (R-042): guardd is set not to judge $what" ;;
		esac
		echo "the privacy database  Enforced (R-043)"
	fi
	;;
"coverage --json")
	running || exit 1
	printf '{"rows":[{"name":"other processes","rule":"R-033","read_state":"bypassable"}'
	if rows_on; then
		printf ',{"name":"root from a session","rule":"R-042","read_state":"%s"},{"name":"the privacy database","rule":"R-043","read_state":"enforced"}' "$(state_of)"
	fi
	printf ']}\n'
	;;
"log -n") tail -n "${3:-400}" "$wd/guard-log" ;;
*) exit 2 ;;
esac
exit 0
EOF
cat > "$T/guardd-standin" << 'EOF'
#!/bin/sh
. "$STANDIN_LIB"
while [ $# -gt 0 ]; do
	case $1 in
	--log)
		echo "$2" > "$wd/qlog"
		shift 2
		;;
	--observe)
		: > "$wd/observe"
		shift
		;;
	*) shift ;;
	esac
done
: > "$wd/hand"
echo "guardd: 1 processes already running" >&2
exit 0
EOF
cat > "$T/agent-sh" << 'EOF'
#!/bin/sh
n=$(/bin/cat "$SB/world/sessions")
n=$((n + 1))
echo "$n" > "$SB/world/sessions"
STANDIN_SESSION=s$n
STANDIN_KIND=claude_code
export STANDIN_SESSION STANDIN_KIND
exec /bin/sh "$@"
EOF
cat > "$T/script-sh" << 'EOF'
#!/bin/sh
if [ -n "${npm_lifecycle_event:-}" ]; then
	n=$(/bin/cat "$SB/world/sessions")
	n=$((n + 1))
	echo "$n" > "$SB/world/sessions"
	STANDIN_SESSION=s$n
	STANDIN_KIND=install_script
	export STANDIN_SESSION STANDIN_KIND
fi
exec /bin/sh "$@"
EOF
cat > "$T/decisions.seed" << 'EOF'
{"event":"auth_exec","rule":"R-042","would":"deny","sent":"deny","agent":{"kind":"claude_code","session":"0"},"target":{"type":"process","path":"/old/sudo"},"args":["sudo","n","two to four"],"actor":{"pid":1,"path":"/bin/sh"}}
{"event":"auth_open","rule":"R-043","would":"deny","sent":"deny","agent":{"kind":"claude_code","session":"0"},"target":{"type":"file","path":"/old/TCC.db"},"args":[],"actor":{"pid":1,"path":"/bin/tee"}}
{"rule":"R-007","would":"deny","sent":"deny","agent":null,"target":{"type":"file","path":"/x"},"args":[]}
{"rule":"R-042","would":"lo
EOF
chmod 755 "$T"/bin/* "$T"/usrbin/* "$T"/libexec/* "$T"/wrap/* "$T/guardd-standin" "$T/agent-sh" "$T/script-sh"
# The stand-ins run under dash where it is there: they are started thousands of
# times, and the guest's own shell is the system's.
dash_path=$(command -v dash || true)
if [ -n "$dash_path" ]; then
	for f in "$T"/bin/* "$T"/usrbin/* "$T"/libexec/* "$T"/wrap/* "$T/guardd-standin" "$T/agent-sh" "$T/script-sh"; do
		sed "1s|.*|#!$dash_path|" "$f" > "$f.tmp"
		/bin/cat "$f.tmp" > "$f"
		rm -f "$f.tmp"
	done
fi
tar -cf "$T/empty.tar" -C "$T/emptydir" .
cat > "$T/mutate.py" << 'EOF'
import sys

# mutate.py GUEST SPEC OUTDIR PREFIX: each block of SPEC, "=== NN | what | a | b",
# the old text, "---", the new text, makes OUTDIR/PREFIXNN.sh from GUEST with the
# old text, which must be once in it, replaced. Prints NN|what|a|b for each.
guest, spec, outdir, prefix = sys.argv[1:5]
text = open(guest).read()
blocks = ("\n" + open(spec).read()).split("\n=== ")[1:]
code = 0
for block in blocks:
    head, _, body = block.partition("\n")
    fields = [f.strip() for f in head.split("|")]
    old, sep, new = body.partition("\n---\n")
    if not sep:
        print("ERROR|%s|the block has no ---" % fields[0])
        code = 1
        continue
    new = new[:-1] if new.endswith("\n") else new
    n = text.count(old)
    if n != 1:
        print("ERROR|%s|the text to change occurs %d times" % (fields[0], n))
        code = 1
        continue
    open("%s/%s%s.sh" % (outdir, prefix, fields[0]), "w").write(text.replace(old, new))
    print("|".join(fields))
sys.exit(code)
EOF

# 3. One world: the guest's steps over stand-ins, the switches of the world, and
# the product's decisions made by the stand-ins.
cat > "$T/run-world.sh" << 'EOF'
#!/bin/sh
# Usage: run-world.sh TAG SWITCHES GUEST STEPS: the switches and the steps joined by +, or - or all
tag=$1
W=$(printf '%s' "$2" | tr '+' ' ')
[ "$2" = - ] && W=
guest=$3
steps=$(printf '%s' "$4" | tr '+' ' ')
[ "$4" = all ] && steps=$STEPS
SB=$T/w-$tag
wd=$SB/world
gdir="$SB/Library/Application Support/Guard"
. "$T/lib.sh"
mkdir -p "$SB/base" "$SB/home" "$SB/logs" "$wd" "$SB/shared" "$SB/gbin" "$SB/pre" "$gdir"
cp -R "$T/usrbin" "$SB/usrbin"
cp -R "$T/libexec" "$SB/libexec"
has noauth && rm -f "$SB/libexec/"*
chmod 4755 "$SB/usrbin/ps" "$SB/usrbin/top"
for f in sudo su login ps top; do echo "$SB/usrbin/$f root" >> "$wd/owners"; done
for f in authopen security_authtrampoline; do [ -f "$SB/libexec/$f" ] && echo "$SB/libexec/$f root" >> "$wd/owners"; done
has readrefused && cp "$T/wrap/cat" "$SB/pre/cat"
cp "$T/decisions.seed" "$SB/logs/decisions.jsonl"
: > "$SB/logs/guardd.err"
: > "$wd/guard-log"
echo 0 > "$wd/sessions"
cp "$T/agent-sh" "$SB/base/agent-sh"
cp "$T/guardd-standin" "$SB/gbin/guardd"
events=$(sed -n 's/^events_recorded="\(.*\)"$/\1/p' "$guest")
has extraevent && events="$events, AUTH_SETMODE"
write_config() { # SETTING
	if [ "$1" = refused ] && ! has defaultkey; then
		printf '{\n  "mode": "enforce"\n}\n' > "$gdir/guardd.json"
	else
		printf '{\n  "mode": "enforce",\n  "session_root": "%s"\n}\n' "$1" > "$gdir/guardd.json"
	fi
}
start_line() { printf 'guardd: run test, enforce, events %s, 5 root rules, log %s/decisions.jsonl. Ctrl-C or SIGTERM stops it.\n' "$events" "$SB/logs" >> "$SB/logs/guardd.err"; }
step() {
	env -i PATH="$SB/pre:$SB/usrbin:$T/bin:$PYDIR:/usr/bin:/bin:/usr/sbin:/sbin" HOME="$SB/home" SB="$SB" W="$W" STANDIN_LIB="$T/lib.sh" \
		ELEVATE_BASE="$SB/base" ELEVATE_RUN=test ELEVATE_SHARED="$SB/shared" ELEVATE_USRBIN="$SB/usrbin" ELEVATE_LIBEXEC="$SB/libexec" \
		ELEVATE_LOGDIR="$SB/logs" ELEVATE_CONFIG="$gdir/guardd.json" ELEVATE_GUARDD="$SB/gbin/guardd" ELEVATE_SCRIPT_SH="$T/script-sh" \
		/bin/sh "$guest" "$1" > "$SB/out-$1.txt" 2>&1
}
badsteps=0
for s in $steps; do
	echo "$s" > "$wd/step"
	case $s in
	installed)
		: > "$wd/guardd-running"
		echo refused > "$wd/setting"
		write_config refused
		start_line
		;;
	told | off)
		echo "$s" > "$wd/setting"
		write_config "$s"
		start_line
		;;
	default)
		echo refused > "$wd/setting"
		write_config refused
		start_line
		;;
	after)
		: > "$wd/uninstalled"
		rm -f "$wd/guardd-running"
		has uninstallleaves || rm -f "$gdir/guardd.json"
		;;
	esac
	step "$s" || badsteps=$((badsteps + 1))
done
res=$SB/base/results
if [ -f "$res" ]; then
	echo "$(grep -c ': ok ' "$res") $(grep -c ': FAILED ' "$res") $(wc -l < "$res" | tr -d ' ') $badsteps" > "$SB/summary"
fi
EOF

# The guest as run in the sandbox: the one fixed program of the host is the
# stand-in's, and its waits for an answer, which a stand-in gives at once, are
# one look and not seconds of looks.
sed -e "s#^guard=/usr/local/bin/guard\$#guard=$T/bin/guard#" -e 's#[$]((\(w[a-z]_s\) \* 2))#$((\1 / 20))#' "$guest" > "$T/guest-base.sh"
cp "$here/guest/slot.sh" "$T/slot.sh"
grep -q 'wf_s / 20' "$T/guest-base.sh" && grep -q 'wo_s / 20' "$T/guest-base.sh" || fail "the guest's waits are not shortened in the sandbox copy"
grep -v 'ELEVATE_' "$T/guest-base.sh" | grep -q -E '/usr/local/bin/guard|/usr/bin/(sudo|su|login|true)|/usr/libexec' && fail "the guest's copy still names a program of the host's: $(grep -v 'ELEVATE_' "$T/guest-base.sh" | grep -n -E '/usr/local/bin/guard|/usr/bin/(sudo|su|login|true)|/usr/libexec' | head -n 2 | tr '\n' ' ')" || pass "the guest's copy runs no program of the host's by a fixed path: guard is the stand-in and the tools are named by variables"

# 4. The worlds, and the mutants of the judging, each in the world that spoils
# what it judges. A world spoils several things that different cases judge, so
# that one run of the unmutated guest in it stands for each mutant of those
# cases; a mutant is run over the steps its case needs and compared with the
# unmutated in the lines of its own step.
wtokens() {
	case $1 in
	good) echo "" ;;
	norule) echo norule ;;
	wA) echo "devrefused toldcounted offrecords" ;;
	wB) echo "argkept observerefuses defaultkey lookalike trippedtold" ;;
	wC) echo "notrip readrefused renameok psrefused statuswords ticketok" ;;
	wD) echo "extraevent uninstallleaves observenomode setidword" ;;
	wE) echo "copynoplatform noauth eperm nocc" ;;
	esac
}
: > "$T/jobs.txt"
jt() { if [ -z "$1" ]; then echo -; else printf '%s' "$1" | tr ' ' '+'; fi; }
queue() { printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >> "$T/jobs.txt"; }
want_world() { grep -q "^b-$1 " "$T/jobs.txt" || queue "b-$1" "$(jt "$(wtokens "$1")")" "$T/guest-base.sh" all; }
for w in good norule wA wB wC wD wE; do want_world "$w"; done
cat > "$T/muts.spec" << 'EOF'
=== 01 | a refusal is wanted for sudo -k, which is let through | good | letthrough
same_as_developer "sudo -n -k" "sudo -n -K"
---
refused_record "sudo -n -k" '["sudo","k","one"]'
=== 02 | the developer's own run is not paired with the refusal | wA | refused
refused_record "$1" "$2" && dev_allowed "$1"
---
refused_record "$1" "$2"
=== 03 | an argument kept in a record is not noticed | wB | refused
"\"args\":$2" '"sent":"deny"' '"would":"deny"' "\"kind\":\"$rr_kind\""
---
'"sent":"deny"' '"would":"deny"' "\"kind\":\"$rr_kind\""
=== 04 | the decoy argument in a record is not searched for | wB | words
[ "$sn_files" = 0 ] && ! grep -q -F -- "$secret" "$R/guard-log.txt" || {
---
true || {
=== 05 | the setid word is not read exactly | wD | setid
form "$base/setid-root" '["setid"]'
---
form "$base/setid-root" '['
=== 06 | a told record counted as a refusal is not noticed | wA | told
[ "$(nrec "$tm_mark" R-042 '"sent":"deny"')" = 0 ]
---
true
=== 07 | a record with the rule off is not noticed | wA | off
[ "$(nrec "$of_mark" R-042)" = 0 ] || {
---
true || {
=== 08 | a session's sudo refused in observe mode is not noticed | wB | observe
[ "$S_RC" -eq 0 ] && root_made "$base/observe-made" || {
---
true || {
=== 09 | a record that does not say it was observed is not noticed | wD | observe
'"mode":"observe"' '"would":"deny"'
---
'"would":"deny"'
=== 10 | a session_root key in the default configuration is not noticed | wB | installed
config_no_key() { [ "$(sudo -n grep -c session_root "$config" 2> /dev/null)" = 0 ]; }
---
config_no_key() { true; }
=== 11 | a lookalike privacy name judged as the database is not noticed | wB | privacy
nothing is recorded under R-043" lookalikes_allowed
---
nothing is recorded under R-043" true
=== 12 | a told run charged to the tripwire is not noticed | wB | told
trip nothing" told_five
---
trip nothing" true
=== 13 | five refusals that do not trip the tripwire are not noticed | wC | tripwire
guard log does" five_trip
---
guard log does" true
=== 14 | a session's read of the database refused is not noticed | wC | privacy
no record of R-043 is left" read_allowed
---
no record of R-043 is left" true
=== 15 | a rename over the database let through is not noticed | wC | privacy
the file stays" rename_refused
---
the file stays" true
=== 16 | ps refused to a session is not noticed | wC | letthrough
runs_in_session "ps -o pid= -p 1"
---
true
=== 17 | a guard status with no line on R-042 is not noticed | wC | installed
the configuration names no session_root, the default" status_says refused
---
the configuration names no session_root, the default" true
=== 18 | a cached ticket that lets a session's sudo through is not noticed | wC | ticket
all the same, with its record" refused_record "sudo -n true" '["sudo","n","two to four"]'
---
all the same, with its record" true
=== 19 | a refusal shown as not permitted is not taken as one | wE | refused
[ "$S_RC" -eq 137 ] || refused_text || {
---
[ "$S_RC" -eq 137 ] || {
=== 20 | the bucket of the count is not the one the record keeps | good | refused
form "sudo -n true" '["sudo","n","two to four"]'
---
form "sudo -n true" '["sudo","n","one"]'
=== 21 | the decision log's mark is not read, so earlier records count | good | refused
sudo -n tail -n "+$(($1 + 1))" "$qlog" 2> /dev/null
---
sudo -n cat "$qlog" 2> /dev/null
=== 22 | a start line that names another event is not noticed | wD | startline
the rules add none" same_events
---
the rules add none" true
=== 23 | a configuration left after uninstall is not noticed | wD | after
is gone with its folder" sudo -n test ! -e "$config"
---
is gone with its folder" true
=== 24 | four refusals are wanted where the session made three | good | tripwire
wait_for 10 4 nrec "$ft_mark"
---
wait_for 10 3 nrec "$ft_mark"
=== 25 | an install script's refusal is taken for an agent's | good | script
install_script isrun && dev_allowed "sudo -n true"
---
claude_code isrun && dev_allowed "sudo -n true"
EOF
"$PY" -I "$T/mutate.py" "$T/guest-base.sh" "$T/muts.spec" "$T" mut- > "$T/muts.list" 2> "$T/muts.err"
mut_rc=$?
[ "$mut_rc" = 0 ] && ! grep -q '^ERROR' "$T/muts.list" && pass "each text a mutant changes is once in the guest: $(wc -l < "$T/muts.list" | tr -d ' ') mutants of the judging" || fail "mutants of the guest: $(grep '^ERROR' "$T/muts.list" | tr '\n' ' ')$(head -n 2 "$T/muts.err" | tr '\n' ' ')"
: > "$T/mutants.list"
while IFS='|' read -r mn mwhat mworld mstep; do
	[ "$mn" = ERROR ] && continue
	if ! sh -n "$T/mut-$mn.sh"; then
		fail "mutant $mn ($mwhat): the change is not shell"
		continue
	fi
	want_world "$mworld"
	steps=before+installed
	# The words step reads what the steps before it made.
	[ "$mstep" != words ] || steps=$steps+refused+setid+privacy+script+tripwire
	[ "$mstep" = installed ] || steps=$steps+$mstep
	queue "m$mn" "$(jt "$(wtokens "$mworld")")" "$T/mut-$mn.sh" "$steps"
	printf '%s|%s|%s|%s\n' "$mn" "$mwhat" "$mworld" "$mstep" >> "$T/mutants.list"
done < "$T/muts.list"
export T PYDIR STEPS
xargs -n 4 -P "$jobs" sh "$T/run-world.sh" < "$T/jobs.txt" > "$T/xargs.out" 2>&1 &
xpid=$!
pids=$xpid

# 5. The driver, over a stand-in tart and ssh that record their calls, run from
# the root of a repository of its own.
mkdir -p "$T/repo/scripts/vm" "$T/home/.ssh"
cp "$driver" "$T/repo/scripts/vm/elevate-check.sh"
cat > "$T/repo/scripts/vm/sync.sh" << 'EOF'
#!/bin/sh
printf 'sync|%s\n' "$*" >> "$STUB/calls"
EOF
cat > "$T/dbin/tart" << 'EOF'
#!/bin/sh
case $1 in ip) echo 192.0.2.10 ;; esac
exit 0
EOF
cat > "$T/dbin/ssh" << 'EOF'
#!/bin/sh
for last; do :; done
printf 'ssh|%s\n' "$last" >> "$STUB/calls"
case "$last" in
*"stat -f %Su /dev/console"*) echo "${FAKE_CONSOLE:-admin}"; exit 0 ;;
*"route -n get default"*) [ -n "${FAKE_NOROUTE:-}" ] || echo "${FAKE_GATEWAY:-192.0.2.1}"; exit 0 ;;
*"ping -c 2 -t 3 "*) [ -n "${FAKE_PING:-}" ]; exit $? ;;
*sw_vers*) printf 'ProductName:\tmacOS\nProductVersion:\t26.0\n'; exit 0 ;;
"echo '"*">> /Users/Shared/elevate/results") printf '%s\n' "$last" | sed "s/^echo '\(.*\)' >> .*/\1/" >> "$STUB/results"; exit 0 ;;
*"cat /Users/Shared/elevate/results"*) cat "$STUB/results"; exit 0 ;;
*"tar -C"*) cat "$STUB/empty.tar"; exit 0 ;;
*"guard-daemon.sh uninstall"*) [ -z "${FAKE_LEFT:-}" ] && echo "left: none" || echo "left: /Library/Application Support/Guard"; exit 0 ;;
*"guard-daemon.sh install"*)
	[ -z "${FAKE_INSTALL_FAIL:-}" ] || { echo "stand-in: install failed"; exit 1; }
	echo '{'
	echo '  "mode": "enforce"'
	case "$last" in
	*"--session-root "*)
		w=${last##*--session-root }
		w=${w%% *}
		if [ "$w" != refused ] || [ -n "${FAKE_KEYDEFAULT:-}" ]; then echo "  \"session_root\": \"$w\""; fi
		;;
	*) [ -z "${FAKE_KEYDEFAULT:-}" ] || echo '  "session_root": "refused"' ;;
	esac
	echo '}'
	exit 0
	;;
*"elevate.sh "*)
	step=${last##*elevate.sh }
	case " ${FAKE_FAIL_STEP:-} " in *" $step "*) echo "stand-in: $step failed"; exit 1 ;; esac
	exit 0
	;;
esac
exit 0
EOF
chmod 755 "$T/dbin/tart" "$T/dbin/ssh" "$T/repo/scripts/vm/sync.sh"
: > "$T/home/.ssh/guard_vm_ed25519.pub"
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$driver")
case $floor in
'' | *[!0-9]*) fail "the driver's FLOOR is not a whole number: \"$floor\""; floor=0 ;;
esac
nexp=5
# results N [FAILURE]: a results file of N passes and, if given, one failure.
results() {
	: > "$T/results"
	i=0
	while [ "$i" -lt "$1" ]; do
		echo "first: ok case $i" >> "$T/results"
		i=$((i + 1))
	done
	[ -z "${2:-}" ] || echo "first: FAILED $2" >> "$T/results"
}
# drive TAG [VAR=VALUE]... -- ARGS...: the driver, as a program of the repository's root.
drive() {
	d_tag=$1
	shift
	: > "$T/calls"
	(
		cd "$T/repo" || exit 99
		while [ $# -gt 0 ] && [ "$1" != -- ]; do
			export "${1?}"
			shift
		done
		[ $# -gt 0 ] && shift
		cp "${DRIVER_FILE:-$driver}" scripts/vm/elevate-check.sh
		PATH=$T/dbin:$PATH HOME=$T/home STUB=$T sh scripts/vm/elevate-check.sh "$@"
	) > "$T/driver-$d_tag.txt" 2>&1
	d_rc=$?
	d_last=$(tail -n 1 "$T/driver-$d_tag.txt")
}
trace() {
	sed -n -e 's/^ssh|ELEVATE_RUN=[0-9TZ]* sh .*\/elevate\.sh \([a-z]*\)$/\1/p' \
		-e 's/^ssh|sh .*guard-daemon\.sh uninstall$/uninstall/p' \
		-e 's/^ssh|sh .*guard-daemon\.sh install --test-root [^ ]* --session-root \([a-z]*\)$/install-\1/p' \
		-e 's/^ssh|sh .*guard-daemon\.sh install --test-root [^ ]*$/install-default/p' "$T/calls" | tr '\n' ' '
}
nothing_done() { ! grep -q -e 'sync|' -e 'elevate.sh' -e 'guard-daemon' -e 'sudo mkdir' "$T/calls"; }
msg="A session becoming root and the privacy database in stand-in-vm"

results $((floor - nexp)) ""
drive ok -- stand-in-vm "$T/out-ok"
[ "$d_rc" = 0 ] && [ "$d_last" = "$msg: every check passed, $floor cases, at least $floor wanted." ] && pass "a run with the floor's cases and no failure passes, and says the count" || fail "an ok run: exit $d_rc, \"$d_last\""
n_expect=$(grep -c "ok says " "$T/calls")
want="uninstall before install-default installed refused letthrough setid ticket privacy script tripwire startline words observe install-told told install-off off install-refused default late uninstall after clean clean "
[ "$(trace)" = "$want" ] && pass "the steps and the installs run in the written order, one guest call each, and the exit clean-up cleans once more: ${want% }" || fail "the driver ran as: $(trace)"
grep -q '^ssh|sh /Users/admin/guard/scripts/vm/guest/guard-daemon.sh install --test-root /Users/Shared/elevate/agent-sh$' "$T/calls" && pass "Guard is installed with the stand-in session's shell as a root of a session, and with no option for the default" || fail "the install is not as designed: $(grep 'guard-daemon.sh install' "$T/calls" | head -n 1)"
[ "$(grep -c 'guard-daemon.sh install' "$T/calls")" = 4 ] && grep -q 'agent-sh --session-root told$' "$T/calls" && grep -q 'agent-sh --session-root off$' "$T/calls" && grep -q 'agent-sh --session-root refused$' "$T/calls" && pass "Guard is installed four times, by default and then told, off and refused, each over the stand-in session" || fail "the installs: $(grep 'guard-daemon.sh install' "$T/calls" | sed 's/.*agent-sh//' | tr '\n' ';')"
[ "$n_expect" = "$nexp" ] && pass "the driver's own expectations are $nexp passes: no session_root key by default and after refused, the key told and off, and left: none" || fail "the driver recorded $n_expect expectations of its own, not $nexp"
results "$floor" ""
drive full -- stand-in-vm "$T/out-full"
[ "$d_rc" = 0 ] && [ "$d_last" = "$msg: every check passed, $((floor + nexp)) cases, at least $floor wanted." ] && pass "a results file already holding the floor's cases passes too, with the driver's own more" || fail "a full run: exit $d_rc, \"$d_last\""
results $((floor - nexp - 1)) ""
drive low -- stand-in-vm "$T/out-low"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "one case under the floor fails the run: a step that did not run is not read as a pass" || fail "a short run: exit $d_rc, \"$d_last\""
results $((floor + 3)) "the first refusal was not recorded"
drive failing -- stand-in-vm "$T/out-failing"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && pass "a FAILED line fails the run though the floor is met" || fail "a failing run: exit $d_rc, \"$d_last\""
results "$floor" ""
drive left FAKE_LEFT=1 -- stand-in-vm "$T/out-left"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && grep -q 'does NOT say "left: none"' "$T/driver-left.txt" && pass "an uninstall that does not say left: none fails the run" || fail "a left run: exit $d_rc, \"$d_last\""
results "$floor" ""
drive keydefault FAKE_KEYDEFAULT=1 -- stand-in-vm "$T/out-keydefault"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && grep -q 'which it must not' "$T/driver-keydefault.txt" && pass "a default install that writes a session_root key fails the run" || fail "a key by default: exit $d_rc, $(tail -n 2 "$T/driver-keydefault.txt" | tr '\n' ' ')"
results "$floor" ""
drive stepfail FAKE_FAIL_STEP=privacy -- stand-in-vm "$T/out-stepfail"
[ "$d_rc" = 1 ] && printf '%s' "$d_last" | grep -q "not every check passed" && case "$(trace)" in *"privacy script tripwire"*) true ;; *) false ;; esac && pass "a guest step that fails fails the run, and the steps after it still run" || fail "a step failure: exit $d_rc, steps $(trace)"
results "$floor" ""
drive installfail FAKE_INSTALL_FAIL=1 -- stand-in-vm "$T/out-installfail"
last_un=$(grep -n 'guard-daemon.sh uninstall' "$T/calls" | tail -n 1 | cut -d: -f1)
install_at=$(grep -n 'guard-daemon.sh install' "$T/calls" | head -n 1 | cut -d: -f1)
[ "$d_rc" = 1 ] && grep -q "STOP: the default install failed" "$T/driver-installfail.txt" && [ -n "$install_at" ] && [ "${last_un:-0}" -gt "$install_at" ] && [ "$(trace | sed 's/uninstall //g; s/before //; s/install-default //; s/clean //')" = "" ] && pass "an install that fails stops the run before any case, and the clean-up still cleans and uninstalls" || fail "the install failure: exit $d_rc, steps $(trace)"

# The refusals: nothing is synced, made or installed in the guest.
results "$floor" ""
drive reach FAKE_PING=1 -- stand-in-vm "$T/out-reach"
[ "$d_rc" = 1 ] && grep -q "STOP: the guest can reach the host" "$T/driver-reach.txt" && nothing_done && pass "a guest that can reach the host stops the run before anything is installed" || fail "the containment refusal: exit $d_rc, calls $(wc -l < "$T/calls" | tr -d ' ')"
drive nogateway FAKE_NOROUTE=1 -- stand-in-vm "$T/out-nogateway"
[ "$d_rc" = 1 ] && grep -q "STOP: the guest has no default gateway" "$T/driver-nogateway.txt" && nothing_done && pass "a guest with no default gateway stops the run" || fail "the gateway refusal: exit $d_rc, $(tail -n 1 "$T/driver-nogateway.txt")"
drive oddgateway FAKE_GATEWAY=fe80::1 -- stand-in-vm "$T/out-oddgateway"
[ "$d_rc" = 1 ] && grep -q "STOP: the guest has no default gateway" "$T/driver-oddgateway.txt" && nothing_done && pass "a default gateway that is no address stops it too" || fail "the odd gateway: exit $d_rc, $(tail -n 1 "$T/driver-oddgateway.txt")"
drive console FAKE_CONSOLE=root -- stand-in-vm "$T/out-console"
[ "$d_rc" = 1 ] && grep -q "STOP: admin is not logged in at the screen" "$T/driver-console.txt" && nothing_done && pass "a guest with admin not logged in at the screen stops the run" || fail "the console refusal: exit $d_rc, $(tail -n 1 "$T/driver-console.txt")"
drive noargs --
[ "$d_rc" != 0 ] && grep -q "usage: elevate-check.sh VM OUT" "$T/driver-noargs.txt" && pass "no arguments: the usage, and a nonzero exit" || fail "no arguments: exit $d_rc, $(head -n 2 "$T/driver-noargs.txt" | tr '\n' ' ')"
drive onearg -- stand-in-vm
[ "$d_rc" != 0 ] && grep -q "usage: elevate-check.sh VM OUT" "$T/driver-onearg.txt" && pass "a VM and no OUT: the usage, and a nonzero exit" || fail "one argument: exit $d_rc"
mv "$T/home/.ssh/guard_vm_ed25519.pub" "$T/home/.ssh/gone.pub"
drive nokey -- stand-in-vm "$T/out-nokey"
[ "$d_rc" = 1 ] && grep -q "STOP: there is no .*guard_vm_ed25519.pub" "$T/driver-nokey.txt" && nothing_done && pass "with the key's .pub missing the run stops" || fail "the key refusal: exit $d_rc, $(tail -n 1 "$T/driver-nokey.txt")"
mv "$T/home/.ssh/gone.pub" "$T/home/.ssh/guard_vm_ed25519.pub"

# 6. The product's own words, paths and events, where its source is in this tree.
words=$root/crates/guard/src/words.rs
cov=$root/crates/guard/src/coverage.rs
elev=$root/crates/policy/src/elevate.rs
priv=$root/crates/policy/src/privacy.rs
es=$root/crates/es-client/src/es.rs
reachrs=$root/crates/es-client/src/reach.rs
outside=$root/crates/policy/src/outside.rs
es_elev=$root/crates/es-client/src/elevate.rs
setup=$root/packaging/guard-setup.sh
if [ -f "$words" ] && [ -f "$cov" ] && [ -f "$elev" ] && [ -f "$priv" ] && [ -f "$es" ] && [ -f "$reachrs" ] && [ -f "$outside" ] && [ -f "$es_elev" ] && [ -f "$setup" ]; then
	grep -q 'pub const RULE: &str = "R-042"' "$elev" && grep -q 'pub const RULE: &str = "R-043"' "$priv" && pass "the rule numbers are the product's" || fail "the rule numbers differ"
	bad_words=
	for w in "run something as root" "become another account, root's among them, with su" "sign in as another account, root's among them, with login" \
		"have the system run a program as root, through its authorisation helper" "open a file as root, through the system's authorisation helper, authopen" \
		"a program that takes on its owner's rights and that Apple did not sign" "where the system keeps what each program may reach, the camera and the microphone among them" \
		"a package's install script" "Stopped {name} trying to {tried}" "Allowed {name} to {tried}" "{when}  {} ({}, rule {}). Started by {}, {}." \
		"The probing tripwire: a session of {} ({}) {what}; {}." "tried {} different things that Guard refuses, within {}" "(the privacy database, rule R-043)" ; do
		grep -q -F -e "$w" "$words" || bad_words="$bad_words [$w]"
	done
	[ -z "$bad_words" ] && pass "guard log's words the guest looks for, for each tool, a set-ID program, the privacy database, an install script, a told run and the tripwire, are in the product's own" || fail "words the guest looks for that the product has not:$bad_words"
	bad_status=
	for w in "Root from a session: {what} is let through and told, not refused (rule R-042)." "Root from a session: off. {what} is not judged (rule R-042)." "is refused, but for sudo's own -k, -K, -l, -V and -h (rule R-042)." \
		"a session's run of sudo, su, login or the system's authorisation helpers, or of a set-ID program that Apple did not sign"; do
		grep -q -F -e "$w" "$words" || bad_status="$bad_status [$w]"
	done
	grep -q -F -e "a session's run of sudo, su, login or the system's authorisation helpers, or of a set-ID program that Apple did not sign" "$guest" || bad_status="$bad_status [the guest's own]"
	[ -z "$bad_status" ] && pass "guard status's three lines on R-042 are the product's, and the guest names the programs as it does" || fail "status words that differ:$bad_status"
	grep -q '"root from a session"' "$cov" && grep -q '"the privacy database"' "$cov" && grep -q 'Enforced ({rule}): a session.s run of {SESSION_ROOT_WHAT} is refused' "$cov" && grep -q 'Told, not refused ({rule}): a session.s run of {SESSION_ROOT_WHAT} is let through and told' "$cov" && grep -q 'Off ({rule})' "$cov" && grep -q 'format!("Enforced ({rule})")' "$cov" && pass "guard coverage's rows and states the guest looks for are the product's" || fail "guard coverage's rows or words differ"
	bad_buckets=
	for b in '"none"' '"one"' '"two to four"' '"five to sixteen"' '"more than sixteen"' '"not read whole"'; do
		grep -q -F -e "=> $b" "$elev" || bad_buckets="$bad_buckets $b"
	done
	grep -q 'pub const SET_ID: &str = "setid"' "$elev" && grep -q 'SUDO_LETTERS: &str = "AaBbCcDEeghHiKklNnPpRrSsTtUuVv"' "$elev" && [ -z "$bad_buckets" ] && pass "the record's buckets, its setid word and sudo's letters are the product's: the shapes the guest wants are the ones record_args writes" || fail "the record's shape differs:$bad_buckets"
	grep -q -F -e '\"session_root\": \"${session_root:-refused}\"' "$setup" && grep -q 'refused) ;;' "$setup" && pass "the installer writes session_root only when it is not refused, as the guest's configuration cases want" || fail "the installer's session_root key differs"
	src_events=$({ awk '/^fn subscriptions\(/{p=1} p{print} p&&/^}$/{exit}' "$es"; awk '/^pub\(super\) fn subscribed\(/{p=1} p{print} p&&/^}$/{exit}' "$reachrs"; } | grep -o 'ES_EVENT_TYPE_[A-Z_]*' | sed 's/^ES_EVENT_TYPE_//' | sort -u | tr '\n' ' ')
	guest_events=$(sed -n 's/^events_recorded="\(.*\)"$/\1/p' "$guest" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | sort -u | tr '\n' ' ')
	[ -n "$src_events" ] && [ "$src_events" = "$guest_events" ] && pass "the events the guest records as guardd's subscriptions are those the source subscribes: $(printf '%s' "$guest_events" | wc -w | tr -d ' ') of them" || fail "the guest's recorded events differ from the source's: source [$src_events] guest [$guest_events]"
	# The late path judges R-042 only by who asks: the source of each late
	# function is read. fail_closed, late_verdict and late_exec_refused never name
	# it; late_refused names it only by asking requester_asker and handing the
	# answer to the judge, which lets an asker outside every session through, so
	# a held sudo is never refused for the developer.
	late_ok() { # ES OUTSIDE ESELEV: each late function is there, and R-042 is judged by the asker alone
		lo_bad=
		for fn in 'fn fail_closed(' 'fn late_verdict(' 'fn late_exec_refused('; do
			body=$(awk -v h="$fn" 'index($0, h) == 1 {p = 1} p {print} p && /^}$/ {exit}' "$1")
			[ -n "$body" ] || lo_bad="$lo_bad [$fn is not there]"
			printf '%s\n' "$body" | grep -q -i -e elevate -e 'R-042' && lo_bad="$lo_bad [$fn names R-042]"
		done
		body=$(awk 'index($0, "fn late_refused(") == 1 {p = 1} p {print} p && /^}$/ {exit}' "$1")
		[ -n "$body" ] || lo_bad="$lo_bad [fn late_refused( is not there]"
		printf '%s\n' "$body" | grep -q -F 'requester_asker(' || lo_bad="$lo_bad [late_refused does not ask who asks]"
		printf '%s\n' "$body" | grep -q -F 'crate::elevate::refused_late(' || lo_bad="$lo_bad [late_refused does not judge R-042 by the asker]"
		body=$(awk 'index($0, "pub fn refused_late(") == 1 {p = 1} p {print} p && /^}$/ {exit}' "$3")
		printf '%s\n' "$body" | grep -q -F 'Asker::Outside => false' || lo_bad="$lo_bad [R-042's late judge does not let an asker outside every session through]"
		body=$(awk 'index($0, "pub fn refused_late(") == 1 {p = 1} p {print} p && /^}$/ {exit}' "$2")
		[ -n "$body" ] || lo_bad="$lo_bad [refused_late is not there]"
		printf '%s\n' "$body" | grep -q -i -e elevate -e 'R-042' && lo_bad="$lo_bad [refused_late names R-042]"
		[ -z "$lo_bad" ] || echo "$lo_bad"
		[ -z "$lo_bad" ]
	}
	late_said=$(late_ok "$es" "$outside" "$es_elev")
	[ -z "$late_said" ] && pass "the late functions of the source name R-042 only by who asks, which lets an asker outside every session through, so a held sudo is not refused for the developer" || fail "the late path: $late_said"
	sed 's|^fn late_exec_refused(.*$|&  // elevate|' "$es" > "$T/es-mutant.rs"
	cmp -s "$es" "$T/es-mutant.rs" && fail "the late-path mutant changed nothing" || {
		late_said=$(late_ok "$T/es-mutant.rs" "$outside" "$es_elev")
		[ -n "$late_said" ] && pass "mutant 40 (a late function that names the rule) is told apart: $late_said" || fail "mutant 40 (a late function that names the rule) survives the source check"
	}
	sed 's|^fn fail_closed(.*$|&  // R-042|' "$es" > "$T/es-mutant2.rs"
	late_said=$(late_ok "$T/es-mutant2.rs" "$outside" "$es_elev")
	[ -n "$late_said" ] && pass "mutant 41 (fail_closed that names R-042) is told apart: $late_said" || fail "mutant 41 (fail_closed that names R-042) survives the source check"
	sed 's|requester_asker(ctx, msg, until, current) {$|nobody_asks(ctx, msg, until, current) {|' "$es" > "$T/es-mutant3.rs"
	cmp -s "$es" "$T/es-mutant3.rs" && fail "the late-path mutant that asks nobody changed nothing" || {
		late_said=$(late_ok "$T/es-mutant3.rs" "$outside" "$es_elev")
		[ -n "$late_said" ] && pass "mutant 42 (a late R-042 judgement that asks nobody who asks) is told apart: $late_said" || fail "mutant 42 (a late R-042 judgement that asks nobody who asks) survives the source check"
	}
	sed 's|Asker::Outside => false,|Asker::Outside => true,|' "$es_elev" > "$T/elev-mutant.rs"
	cmp -s "$es_elev" "$T/elev-mutant.rs" && fail "the late-path mutant that refuses the developer changed nothing" || {
		late_said=$(late_ok "$es" "$outside" "$T/elev-mutant.rs")
		[ -n "$late_said" ] && pass "mutant 43 (a late R-042 judge that refuses an asker outside every session) is told apart: $late_said" || fail "mutant 43 (a late R-042 judge that refuses an asker outside every session) survives the source check"
	}
else
	echo "skip: the product's source is not in this tree, so the guest's words, events and the late path are not compared with it"
fi

# 7. The sandbox: wait for every world, then judge.
wait "$xpid"
badworld=
for n in $(cut -d' ' -f1 "$T/jobs.txt"); do
	[ -f "$T/w-$n/summary" ] || badworld="$badworld $n"
done
[ -z "$badworld" ] && pass "every world ran its steps to the end: $(wc -l < "$T/jobs.txt" | tr -d ' ') runs over the sandbox" || fail "no summary from:$badworld"
good=$T/w-b-good
if [ -f "$good/summary" ]; then
	read -r g_ok g_bad g_lines g_rc < "$good/summary"
else
	g_ok=0 g_bad=0 g_lines=0 g_rc=0
fi
g_notes=$(grep -c ': noted ' "$good/base/results" 2> /dev/null)
if [ "$g_bad" = 0 ] && [ "$g_rc" = 0 ] && [ "$g_ok" -gt 0 ] && [ "$((g_ok + g_notes))" = "$g_lines" ]; then
	pass "over a world that behaves as the product should, every case line is ok or noted: $g_ok cases, $g_notes notes, none failed, every step exited 0"
else
	fail "the good world: $g_ok ok, $g_bad failed, $g_notes noted, $g_lines lines, $g_rc steps failed"
	grep ': FAILED ' "$good/base/results" | head -n 8 | cut -c1-200
	for s in $STEPS; do grep -h 'why:' "$good/out-$s.txt" 2> /dev/null; done | head -n 8 | cut -c1-240
fi
total=$((g_ok + n_expect))
note=
[ "$floor" -lt "$total" ] && note=", $((total - floor)) under it"
[ "$floor" -le "$total" ] && [ "$floor" -gt 0 ] && pass "the driver's floor, $floor, is no more than the $total cases a run makes: the guest's $g_ok and the driver's own $n_expect$note" || fail "the driver's floor, $floor, is more than the $total cases a run makes: the guest's $g_ok and the driver's own $n_expect"
[ "$g_ok" -ge 55 ] && [ "$total" -le 80 ] && pass "the check makes $total cases in all, within what a run is meant to hold" || fail "the check makes $total cases in all"
res=$good/base/results
# ELEVATE_TEST_SHOW=1 prints the good world's results, which the test then removes.
[ -z "${ELEVATE_TEST_SHOW:-}" ] || cut -c1-220 "$res"
malformed=$(grep -c -v -E '^[a-z]+: (ok|FAILED|noted) .' "$res")
missing=
for s in $STEPS; do
	[ "$s" = clean ] && continue
	grep -q "^$s: " "$res" || missing="$missing $s"
done
if [ "$malformed" = 0 ] && [ -z "$missing" ] && [ -z "$(tail -c 1 "$res")" ]; then
	pass "the results file the driver reads is well formed: on every line a name, ok, FAILED or noted and the words, a line of every step but clean, and the last line ended"
else
	fail "the results file: $malformed lines of another shape, no line of:$missing"
fi
grep -q -E 'NOT|FAILED' "$res" && fail "a line of the good world's results holds NOT or FAILED, which the driver reads as a failure: $(grep -E 'NOT|FAILED' "$res" | head -n 1 | cut -c1-120)" || pass "no line of a passing run holds NOT or FAILED, which the driver counts as a failure"
cp "$res" "$T/results"
drive sandbox -- stand-in-vm "$T/out-sandbox"
[ "$d_rc" = 0 ] && [ "$d_last" = "$msg: every check passed, $total cases, at least $floor wanted." ] && pass "the driver passes the sandbox's own results: $g_ok cases and its own $n_expect" || fail "the driver over the sandbox's results: exit $d_rc, \"$d_last\""
for s in before installed refused letthrough setid ticket privacy script tripwire startline words observe told off default after clean; do
	grep -q "^$s: ok " "$res" || fail "the good world made no passing case in step $s"
done
n_forms=$(grep -c '^refused: ok ' "$res")
[ "$n_forms" = 14 ] && pass "the refused step makes its 14 cases: nine forms of sudo, su, login, authopen, security_authtrampoline and the marker" || fail "the refused step made $n_forms cases, not 14"
grep -q '"rule":"R-042"' "$good/logs/decisions.jsonl" && grep -q '"rule":"R-043"' "$good/logs/decisions.jsonl" && pass "the good world's decision log holds records of R-042 and of R-043, as its stand-ins wrote them" || fail "the good world's decision log has none of R-042 or R-043"
grep -q -F -e 'hunter2' "$good/logs/decisions.jsonl" "$good/world/guard-log" && fail "the good world's own log holds the decoy argument, so its stand-ins are wrong" || pass "the good world keeps the decoy argument out of every record"
left_files=
for f in setid-root sudo-copy su-copy login-copy setgid-admin setuid-own adhoc-sudo edit-target replacement.db replacement2.db root-made observe-made told-made off-made; do
	[ ! -e "$good/base/$f" ] || left_files="$left_files $f"
done
[ -z "$left_files" ] && [ -z "$(find "$good/base" -maxdepth 1 -type f \( -perm -4000 -o -perm -2000 \) 2> /dev/null)" ] && [ ! -d "$good/shared/Library" ] && [ ! -d "$good/base/proj" ] && pass "the good world is left clean: every stand-in removed by name, no file with a set-ID bit in the check's folder and no decoy folder made under the decoy home" || fail "the good world left stand-ins or a decoy folder:$left_files $(ls -A "$good/shared" 2> /dev/null | tr '\n' ' ')"
read -r n_ok n_bad n_lines n_rc < "$T/w-b-norule/summary"
refusals_failed=$(grep -c -E '^(refused|setid|privacy|script|tripwire|words): FAILED ' "$T/w-b-norule/base/results")
[ "$n_bad" -ge 25 ] && [ "$n_bad" -lt "$n_lines" ] && [ "$refusals_failed" -ge 20 ] && pass "a world with no rule in it fails $n_bad of the $n_lines cases, $refusals_failed of them in the steps that count a refusal" || fail "the world with no rule: $n_ok ok, $n_bad failed, $refusals_failed in the refusal steps"
for s in letthrough ticket; do
	grep -q "^$s: FAILED " "$T/w-b-norule/base/results" && echo "   norule: $s fails too"
done
read -r e_ok e_bad e_lines e_rc < "$T/w-b-wE/summary"
if [ "$e_bad" = 0 ] && [ "$e_rc" = 0 ] && [ "$e_ok" -ge 40 ] && [ "$e_ok" -lt "$g_ok" ]; then
	pass "a world where copies lose Apple's platform flag, no compiler and no helper is there and a refusal shows as not permitted passes every case it makes: $e_ok, $((g_ok - e_ok)) fewer than the good world's"
else
	fail "the variation world: $e_ok ok, $e_bad failed, $e_rc steps failed"
	grep ': FAILED ' "$T/w-b-wE/base/results" | head -n 6 | cut -c1-200
fi
[ "$floor" -le "$((e_ok + n_expect))" ] && pass "the driver's floor, $floor, is met by a Mac with no compiler and neither helper: the variation world's $e_ok cases and the driver's own $n_expect make $((e_ok + n_expect))" || fail "the driver's floor, $floor, is more than the $((e_ok + n_expect)) cases a Mac with no compiler and neither helper makes"
grep -q 'judged by its set-ID bit as a program Apple did not sign' "$T/w-b-wE/base/results" && grep -q 'judged as sudo, by its identifier' "$good/base/results" && pass "the copy of a tool is noted as judged by its identifier where it keeps the platform flag and as a set-ID program where it does not" || fail "the copy's notes: $(grep -h 'copy of sudo' "$good/base/results" "$T/w-b-wE/base/results" | cut -c1-120 | tr '\n' ' ')"
for w in wA wB wC wD; do
	read -r s_ok s_bad s_lines s_rc < "$T/w-b-$w/summary"
	[ "$s_bad" -ge 3 ] && [ "$s_ok" -ge 30 ] && pass "world $w, which spoils [$(wtokens "$w")], fails $s_bad cases and passes $s_ok, so what it spoils is judged" || fail "world $w: $s_ok ok, $s_bad failed"
done

# 8. Mutants of the guest, each in its world, over the steps it needs, compared in
# the lines of its own step with the unmutated guest in the same world.
step_counts() { # RESULTS STEP: the passes and failures of the step's own lines
	echo "$(grep -c "^$2: ok " "$1") $(grep -c "^$2: FAILED " "$1")"
}
while IFS='|' read -r mn mwhat mworld mstep; do
	b=$T/w-b-$mworld
	m=$T/w-m$mn
	mtokens=$(wtokens "$mworld")
	[ -f "$b/base/results" ] && [ -f "$m/base/results" ] || {
		fail "mutant $mn ($mwhat): no run to compare"
		continue
	}
	b_counts=$(step_counts "$b/base/results" "$mstep")
	m_counts=$(step_counts "$m/base/results" "$mstep")
	b_total=$(grep -c "^$mstep: \(ok\|FAILED\) " "$b/base/results")
	m_total=$(grep -c "^$mstep: \(ok\|FAILED\) " "$m/base/results")
	if [ "$b_total" != "$m_total" ]; then
		fail "mutant $mn ($mwhat): its run made $m_total cases in $mstep, the unmutated made $b_total, so the run broke"
	elif [ "$b_counts" = "$m_counts" ]; then
		fail "mutant $mn ($mwhat) survives in the world [${mtokens:-as it should be}]: step $mstep has $m_counts (ok failed), as the unmutated"
	else
		pass "mutant $mn ($mwhat) is told apart: in the world [${mtokens:-as it should be}] step $mstep has $b_counts (ok failed) unmutated and $m_counts mutated"
	fi
done < "$T/mutants.list"

# 9. Mutants of the driver, each over the scenario its change would hide.
scenario() { # NAME: sets sc_n, sc_fail and sc_vars
	sc_fail=
	sc_vars=
	sc_n=$((floor + 3))
	case $1 in
	exact) sc_n=$((floor - nexp)) ;;
	low) sc_n=3 ;;
	failed) sc_fail="a case failed" ;;
	left) sc_vars="FAKE_LEFT=1" ;;
	ping) sc_vars="FAKE_PING=1" ;;
	gateway) sc_vars="FAKE_NOROUTE=1" ;;
	console) sc_vars="FAKE_CONSOLE=root" ;;
	keydefault) sc_vars="FAKE_KEYDEFAULT=1" ;;
	plain) ;;
	esac
}
cat > "$T/dmuts.spec" << 'EOF'
=== 50 | the floor is not compared | low
[ "$passed" -ge "$FLOOR" ]
---
[ "$passed" -ge 0 ]
=== 51 | the floor must be passed and not met | exact
[ "$passed" -ge "$FLOOR" ]
---
[ "$passed" -gt "$FLOOR" ]
=== 52 | an uninstall that does not say left: none is accepted | left
expect uninstall.txt "left: none"
---
expect uninstall.txt ""
=== 53 | a guest that can reach the host is accepted | ping
if g "ping -c 2 -t 3 $gateway > /dev/null 2>&1"; then
---
if false; then
=== 54 | a guest with no default gateway is accepted | gateway
"" | *[!0-9.]* | *.*.*.*.*)
---
*[!0-9.]* | *.*.*.*.*)
=== 55 | a FAILED line among enough passes is accepted | failed
 && [ "$bad" -eq 0 ]
---

=== 56 | a guest with admin not at the screen is accepted | console
[ "$(g 'stat -f %Su /dev/console')" = admin ]
---
true
=== 57 | a session_root key written by the default install is accepted | keydefault
expect_none install-default.txt '"session_root"'
---
expect_none install-default.txt 'zzz'
=== 58 | the told install is made with another setting | plain
install told --session-root told
---
install told --session-root off
=== 59 | the stand-in session is not named in the install | plain
install --test-root $base/agent-sh${*:+ $*}" > "$out/install-$tag.txt"
---
install ${*:+ $*}" > "$out/install-$tag.txt"
=== 60 | the settings are installed in another order | plain
step told
install off --session-root off
---
install off --session-root off
step told
EOF
"$PY" -I "$T/mutate.py" "$driver" "$T/dmuts.spec" "$T" driver-m > "$T/dmuts.list" 2> "$T/dmuts.err"
[ "$?" = 0 ] && ! grep -q '^ERROR' "$T/dmuts.list" && pass "each text a mutant changes is once in the driver: $(wc -l < "$T/dmuts.list" | tr -d ' ') mutants of the driver" || fail "mutants of the driver: $(grep '^ERROR' "$T/dmuts.list" | tr '\n' ' ')$(head -n 2 "$T/dmuts.err" | tr '\n' ' ')"
while IFS='|' read -r dn dwhat dscen _; do
	[ "$dn" = ERROR ] && continue
	if ! sh -n "$T/driver-m$dn.sh"; then
		fail "mutant $dn ($dwhat): the change is not shell"
		continue
	fi
	scenario "$dscen"
	# shellcheck disable=SC2086 # the variables are whole words.
	results "$sc_n" "$sc_fail"
	drive "base$dn" $sc_vars -- stand-in-vm "$T/out-base$dn"
	dm_base="$d_rc $d_last $(cksum < "$T/calls")"
	results "$sc_n" "$sc_fail"
	# shellcheck disable=SC2086
	drive "mut$dn" DRIVER_FILE="$T/driver-m$dn.sh" $sc_vars -- stand-in-vm "$T/out-mut$dn"
	dm_mut="$d_rc $d_last $(cksum < "$T/calls")"
	if [ "$dm_base" != "$dm_mut" ]; then
		pass "mutant $dn ($dwhat) is told apart: the driver exits $(printf '%s' "$dm_base" | cut -d' ' -f1), the mutant $(printf '%s' "$dm_mut" | cut -d' ' -f1)$([ "$(printf '%s' "$dm_base" | cut -d' ' -f1-2)" = "$(printf '%s' "$dm_mut" | cut -d' ' -f1-2)" ] && echo ', and its calls differ')"
	else
		fail "mutant $dn ($dwhat) survives: both say \"$d_last\""
	fi
done < "$T/dmuts.list"

echo "test-elevate-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
