#!/bin/sh
# Host test of the Linux default-install check
# (scripts/linux/netdefault-check.sh): its syntax; its floor being the
# number of its cases; its refusals to run, with nothing made, outside root,
# outside a virtual machine, in a container, beside a Guard already there,
# without the programs built and without a tool; its layout, the install given
# no network flag, the two with --network off, each install's foothold
# switches pinned, the order of its parts and what each case reads; its
# clean-up, run over stand-ins, stopping what it started, uninstalling,
# removing the namespace and the account and its own folder; and each of
# eighteen mutants of the script being told apart by the audit. Each case of
# the check says in its header that it was written to fail against the
# installer before the default. Nothing here starts a VM, a daemon or a
# service.
#
# Usage: sh scripts/linux/test-netdefault-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
check=$here/netdefault-check.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-netdefault-check.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-netdefault-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() { [ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"; }
trap cleanup EXIT
trap 'exit 130' INT TERM

[ -f "$check" ] || {
	fail "$check is not there"
	echo "test-netdefault-check: $passes passed, $fails failed"
	exit 1
}

# 1. Syntax, and what the header says of each case.
sh -n "$check" && pass "sh -n netdefault-check.sh" || fail "sh -n netdefault-check.sh"
if command -v dash > /dev/null; then
	dash -n "$check" && pass "dash -n netdefault-check.sh" || fail "dash -n netdefault-check.sh"
fi
grep -q '^# Each case fails against the installer before the default' "$check" && pass "the header says each case was written to fail against the installer before the default" || fail "the header does not say each case fails against the installer before"
grep -q -E '\(N[0-9]+\)|review round|round [0-9]' "$check" && fail "the header names a plan step or a round" || pass "the header names no plan step or round"

# 2. The audit of a copy of the script: what a mutant of it must fail. It
# gives the first aspect that is wrong, or nothing.
audit() { # FILE
	a=$1
	# The floor is the cases, each one judge at the start of a line, and it is
	# judged.
	floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$a")
	judges=$(grep -c '^judge ' "$a")
	[ -n "$floor" ] && [ "$floor" = "$judges" ] || {
		echo "the floor is ${floor:-none}, the cases are $judges"
		return
	}
	grep -q -F 'at least $FLOOR wanted' "$a" && grep -q -F '"$pass" -ge "$FLOOR"' "$a" || {
		echo "the count is not judged against the floor"
		return
	}
	# The refusals.
	for need in '[ "$(id -u)" = 0 ] || refuse "run as root"' 'systemd-detect-virt --quiet --container && refuse' 'systemd-detect-virt --quiet --vm || refuse'; do
		grep -q -F -- "$need" "$a" || {
			echo "no refusal: $need"
			return
		}
	done
	# The first install is given no network flag, and the foothold switches
	# every install pins; --network off is the only other flag: given
	# to an install that must fail and to one that must not.
	installs=$(grep -n '^setup install ' "$a")
	first=$(printf '%s\n' "$installs" | sed -n 1p)
	case $first in *--network*) echo "the default install is given a network flag: $first"; return ;; esac
	[ "$(printf '%s\n' "$installs" | wc -l | tr -d ' ')" = 4 ] || {
		echo "the check makes $(printf '%s\n' "$installs" | wc -l | tr -d ' ') installs, not 4"
		return
	}
	printf '%s\n' "$installs" | grep -v -q -e '--remote-sessions off --exposed-sessions off' && {
		echo "an install does not pin the foothold switches"
		return
	}
	for from in ends bin; do
		[ "$(printf '%s\n' "$installs" | grep -e '--network off$' | grep -c -F -- "--programs \"\$W/$from\"")" = 1 ] || {
			echo "not exactly one install from $from gives --network off, last"
			return
		}
	done
	# The one that must fail is judged by its exit, what it says and what it
	# puts back.
	want_line='[ "$rc" = 1 ] && grep -q "the Guard that ran before is put back, and runs" "$W/last.out" && cmp -s "$W/told.conf" "$CONF" && grep -q -e '"'"'--network told'"'"' "$UNIT"'
	[ "$(grep -B1 -F 'judge $? "an install with --network off that fails' "$a" | head -n 1)" = "$want_line" ] || {
		echo "the install that fails is not judged by what it puts back"
		return
	}
	grep -q -F 'cat > "$W/ends/guardd-linux" <<' "$a" || {
		echo "the install that must fail is given a guardd-linux that starts"
		return
	}
	[ "$(printf '%s\n' "$installs" | grep -c -e '--network')" = 2 ] || {
		echo "an install gives a network flag other than --network off"
		return
	}
	# The upgrades and the uninstall.
	[ "$(grep -c '^setup upgrade --programs' "$a")" = 3 ] || {
		echo "the check does not upgrade three times"
		return
	}
	grep -q -F "grep -q '^guard-setup: left: none'" "$a" || {
		echo "the uninstall is not judged to leave none"
		return
	}
	# What each part reads.
	for need in "grep -q '^network=told\$' \"\$CONF\"" "grep -q '^network=off\$' \"\$CONF\"" "'The network layer (R-023): TOLD, not refused'" "'Told, not refused (R-023)'" '"would":"deny"' '"sent":"allow"' 'npm_lifecycle_event=postinstall' '0.0.0-stand-in' 'systemctl is-active --quiet "$DNS_UNIT"'; do
		grep -q -F -- "$need" "$a" || {
			echo "no read of: $need"
			return
		}
	done
	# The record's case reads the record for told, directly above its judge.
	want_line='grep -q '"'"'^network=told$'"'"' "$CONF"'
	[ "$(grep -B1 -F 'judge $? "setup.conf records network=told"' "$a" | head -n 1)" = "$want_line" ] || {
		echo "the record's case does not read network=told"
		return
	}
	# The developer's flows are judged by the count, not by silence alone.
	grep -q -F '[ "$(records "tcp:$STAND_IN:8443")" = 0 ] && [ "$(records '"'"'"rule":"R-023"'"'"')" = "$mid" ]' "$a" || {
		echo "the developer's flows are not judged by the count of records"
		return
	}
	# The order of its parts.
	n_install=$(grep -n '^# ---- the default install' "$a" | cut -d: -f1)
	n_cov=$(grep -n '^# ---- guard status and guard coverage' "$a" | cut -d: -f1)
	n_sess=$(grep -n "^# ---- a session's connections" "$a" | cut -d: -f1)
	n_up=$(grep -n '^# ---- upgrade' "$a" | cut -d: -f1)
	n_un=$(grep -n '^# ---- uninstall' "$a" | cut -d: -f1)
	[ -n "$n_install" ] && [ "$n_install" -lt "${n_cov:-0}" ] && [ "${n_cov:-0}" -lt "${n_sess:-0}" ] && [ "${n_sess:-0}" -lt "${n_up:-0}" ] && [ "${n_up:-0}" -lt "${n_un:-0}" ] || {
		echo "the parts are not in order: $n_install $n_cov $n_sess $n_up $n_un"
		return
	}
	# The clean-up.
	body=$(sed -n '/^cleanup() {$/,/^}$/p' "$a")
	for need in 'kill $sid ' 'guard-setup.sh" uninstall' 'ip netns del "$NS"' 'userdel -r "$ACCOUNT"' 'rm -rf "${W:?}"'; do
		printf '%s\n' "$body" | grep -q -F -- "$need" || {
			echo "the clean-up does not: $need"
			return
		}
	done
}
out=$(audit "$check")
[ -z "$out" ] && pass "the check's layout, floor, installs, parts and clean-up are as designed: $(grep -c '^judge ' "$check") cases, a floor of $(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$check")" || fail "the check: $out"

# 3. The refusals, over stand-ins on a path of their own: nothing is made.
mkdir -p "$T/bin" "$T/src/target/release" "$T/src/packaging/linux" "$T/src/scripts/linux"
for name in useradd userdel runuser python3 ip systemctl journalctl getent dpkg-query install usermod; do
	printf '#!/bin/sh\necho "%s $*" >> "%s/calls"\nexit 0\n' "$name" "$T" > "$T/bin/$name"
	chmod 755 "$T/bin/$name"
done
cat > "$T/bin/id" << 'EOF'
#!/bin/sh
case "$1" in -u) echo "${FAKE_UID:-0}" ;; *) exit 1 ;; esac
EOF
cat > "$T/bin/systemd-detect-virt" << 'EOF'
#!/bin/sh
case "$*" in
*--container*) exit "${FAKE_CONTAINER:-1}" ;;
*) exit "${FAKE_VIRT:-0}" ;;
esac
EOF
cat > "$T/bin/pgrep" << 'EOF'
#!/bin/sh
exit "${FAKE_PGREP:-1}"
EOF
chmod 755 "$T/bin/id" "$T/bin/systemd-detect-virt" "$T/bin/pgrep"
# No account exists, as on a machine with no Guard.
printf '#!/bin/sh\nexit 2\n' > "$T/bin/getent"
chmod 755 "$T/bin/getent"
: > "$T/calls"
run() { # NAME [VAR=VALUE]...
	r_name=$1
	shift
	: > "$T/calls"
	env -i HOME="$T" SRC="$T/src" PATH="$T/bin:/usr/bin:/bin" "$@" /bin/sh "${RUN_SCRIPT:-$check}" > "$T/run-$r_name.txt" 2>&1
	r_rc=$?
	r_text=$(cat "$T/run-$r_name.txt")
	r_calls=$(wc -l < "$T/calls" | tr -d ' ')
}
refused() { # NAME TEXT: exit 2, says TEXT, no stand-in called, nothing made
	[ "$r_rc" = 2 ] && printf '%s' "$r_text" | grep -q -F -- "$2" && [ "$r_calls" = 0 ] && [ ! -e /opt/guard-netdefault-check ] && pass "refuses $1, saying \"$2\", having changed nothing" \
		|| fail "$1: exit $r_rc, said \"$(printf '%s' "$r_text" | head -n 2 | tr '\n' ' ')\", $r_calls calls"
}
run notroot FAKE_UID=1000
refused "outside root" "run as root"
run notvm FAKE_VIRT=1
refused "outside a virtual machine" "this is not a virtual machine"
run incontainer FAKE_CONTAINER=0
refused "in a container" "this is a container"
run already FAKE_PGREP=0
refused "beside a guardd-linux already running" "already here"
run unbuilt
refused "without guardd-linux built" "build guardd-linux first"
for f in guardd-linux guard; do
	printf '#!/bin/sh\n' > "$T/src/target/release/$f"
	chmod 755 "$T/src/target/release/$f"
done
run halfbuilt
refused "without guard-dns built" "build guard-dns first"
cp "$T/src/target/release/guard" "$T/src/target/release/guard-dns"
run nosetup
refused "without the installer" "guard-setup.sh is not here"
printf '#!/bin/sh\n' > "$T/src/packaging/linux/guard-setup.sh"
run nopy
refused "without the stand-in servers' script" "network-check.py is not here"
printf '' > "$T/src/scripts/linux/network-check.py"
rm -f "$T/bin/dpkg-query"
run notool
refused "without a tool it uses" "dpkg-query is not here"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/dpkg-query"
chmod 755 "$T/bin/dpkg-query"
rm -f "$T/bin/systemd-detect-virt"
run novirt
refused "where a virtual machine cannot be told" "virtual machine"

# 4. The clean-up, run over stand-ins: it stops the servers, uninstalls where
# Guard is, removes the namespace and the account and its own folder, and does
# none of that where nothing was made.
mkdir -p "$T/cl/w/bin" "$T/cl/bin"
for name in ip loginctl pkill userdel; do
	printf '#!/bin/sh\necho "%s $*" >> "%s/cl/calls"\nexit 0\n' "$name" "$T" > "$T/cl/bin/$name"
	chmod 755 "$T/cl/bin/$name"
done
printf '#!/bin/sh\necho "setup $*" >> "%s/cl/calls"\nexit 0\n' "$T" > "$T/cl/w/bin/guard-setup.sh"
printf '#!/bin/sh\nexit 0\n' > "$T/cl/bin/id"
chmod 755 "$T/cl/bin/id"
sed -n '/^cleanup() {$/,/^}$/p' "$check" | sed "s#/opt/guard/bin/guard-setup#$T/cl/optguard#; s#/etc/guard-linux#$T/cl/etcguard#" > "$T/cl/fn.sh"
run_cleanup() { # NAME made_ns made_user installed
	: > "$T/cl/calls"
	mkdir -p "$T/cl/w/bin"
	[ -f "$T/cl/w/bin/guard-setup.sh" ] || printf '#!/bin/sh\necho "setup $*" >> "%s/cl/calls"\nexit 0\n' "$T" > "$T/cl/w/bin/guard-setup.sh"
	rm -f "$T/cl/etcguard"
	[ "$4" = yes ] && : > "$T/cl/etcguard"
	(
		PATH="$T/cl/bin:$PATH"
		W="$T/cl/w"
		NS=gnetdef
		VETH=vgnd0
		ACCOUNT=gnetdef
		made_ns=$2
		made_user=$3
		sid=""
		# shellcheck disable=SC1090
		. "$T/cl/fn.sh"
		cleanup
	) > /dev/null 2>&1
	cl_calls=$(cat "$T/cl/calls" 2> /dev/null)
}
run_cleanup full yes yes yes
case $cl_calls in
*"setup uninstall"*"ip netns del gnetdef"*"ip link del vgnd0"*"userdel -r gnetdef"*) pass "the clean-up uninstalls, removes the namespace and the veth, and removes the account" ;;
*) fail "the clean-up's calls: $(printf '%s' "$cl_calls" | tr '\n' ' ')" ;;
esac
[ ! -e "$T/cl/w" ] && pass "and removes its own folder" || fail "the clean-up left its folder"
run_cleanup nothing no no no
[ -z "$cl_calls" ] && pass "where nothing was made or installed, the clean-up calls nothing" || fail "the clean-up of nothing called: $(printf '%s' "$cl_calls" | tr '\n' ' ')"
[ ! -e "$T/cl/w" ] && pass "and still removes its folder" || fail "the clean-up of nothing left its folder"

# 5. Mutants of the script, each told apart by the audit or by a refusal.
mutant() { # NAME OLD NEW
	m_old=$2
	m_new=$3
	m_file=$T/mutant-$1.sh
	"$(command -v python3 || echo python3)" -I - "$check" "$m_file" "$m_old" "$m_new" << 'EOF'
import sys
src, dst, old, new = sys.argv[1:5]
text = open(src).read()
if text.count(old) != 1:
    print("MISSING %d" % text.count(old))
    sys.exit(1)
open(dst, "w").write(text.replace(old, new))
EOF
	[ -f "$m_file" ] || {
		fail "mutant $1 did not apply"
		return
	}
	got=$(audit "$m_file")
	if [ -n "$got" ]; then
		pass "mutant $1 is told apart: $got"
	else
		fail "mutant $1 SURVIVES the audit"
	fi
}
mutant default-given-a-flag 'setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT"
rc=$?' 'setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT" --network told
rc=$?'
mutant off-install-without-the-flag 'setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT" --network off' 'setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT"'
mutant foothold-pin-dropped 'setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT" --network off' 'setup install --programs "$W/bin" --no-ssh-agent --no-git-helper --developer "$ACCOUNT" --network off'
mutant failing-install-without-the-flag 'setup install --programs "$W/ends" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT" --network off' 'setup install --programs "$W/ends" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --developer "$ACCOUNT"'
mutant failing-install-judged-by-its-exit ' && grep -q "the Guard that ran before is put back, and runs" "$W/last.out"' ''
mutant failing-install-not-judged-by-the-unit ' && cmp -s "$W/told.conf" "$CONF" && grep -q -e '"'"'--network told'"'"' "$UNIT"' ' && cmp -s "$W/told.conf" "$CONF"'
mutant failing-install-given-a-good-daemon 'cat > "$W/ends/guardd-linux" <<' 'cat > "$W/other" <<'
mutant floor-one-more 'FLOOR=35' 'FLOOR=36'
mutant floor-not-judged '[ "$fail" = 0 ] && [ "$pass" -ge "$FLOOR" ]' '[ "$fail" = 0 ]'
mutant uninstall-not-judged "grep -q '^guard-setup: left: none' \"\$W/last.out\"" 'true'
mutant root-not-refused '[ "$(id -u)" = 0 ] || refuse "run as root"' 'true'
mutant container-not-refused 'systemd-detect-virt --quiet --container && refuse' 'systemd-detect-virt --quiet --container || refuse'
mutant developer-judged-by-silence '[ "$(records "tcp:$STAND_IN:8443")" = 0 ] && [ "$(records '"'"'"rule":"R-023"'"'"')" = "$mid" ]' '[ "$(records "tcp:$STAND_IN:8443")" = 0 ]'
mutant told-read-as-off "grep -q '^network=told\$' \"\$CONF\"
judge \$? \"setup.conf records network=told\"" "grep -q '^network=off\$' \"\$CONF\"
judge \$? \"setup.conf records network=told\""
mutant script-session-dropped 'npm_lifecycle_event=postinstall' 'npm_config_x=postinstall'
mutant cleanup-without-uninstall '		sh "$W/bin/guard-setup.sh" uninstall > "$W/cleanup-uninstall.out" 2>&1' '		true'
mutant cleanup-keeps-the-namespace '		ip netns del "$NS" 2> /dev/null' '		true'
mutant parts-out-of-order '# ---- upgrade, --network off, an older record ----' '# ---- uninstall (early) ----'

echo "test-netdefault-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
