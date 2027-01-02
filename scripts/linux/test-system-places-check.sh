#!/bin/sh
# Host test of scripts/linux/system-places-check.sh. Runs on the host,
# with no VM and no root, starts no guardd-linux, makes no account and writes
# nothing under /etc: the check refuses to run off Linux or as another user
# than root, which is tested; its stand-in helpers, written inside it, are
# taken out and run here, the timing helper counting, and its decision-log
# query run over a synthetic log, which fails when each of eight mutants of it
# is put in; its cases are counted by section, the refused section refusing a
# session and letting the developer through, the told section letting through
# and recording would-log, the off section recording nothing, the observe
# section recording would-deny, the lock-out guard section looking for an open
# let through late to a process outside every session and one refused late to
# a session, and the place section refusing a write; and the words it
# looks for are in the product's own source.
#
# Usage: sh scripts/linux/test-system-places-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/system-places-check.sh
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
	fail "system-places-check.sh is not beside this test, at $script"
	echo "test-system-places-check: $passes passed, $fails failed"
	exit 1
}
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/spc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-system-places-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n system-places-check.sh" || fail "sh -n system-places-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n system-places-check.sh" || fail "dash -n system-places-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e /tmp/guard-system-places-check ] && [ ! -e /opt/guard-system-places-check ] && [ ! -e /etc/sysctl.d/99-guard-system-places-check.conf ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The helpers, taken out of the check as it writes them.
helper() { sed -n "/^cat > \"\$W\/$1\" << 'EOF'\$/,/^EOF\$/p" "$script" | sed '1d;$d' > "$T/$1"; }
for h in rec.py loop.py; do
	helper "$h"
	if [ -s "$T/$h" ] && "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$T/$h" 2> "$T/ast.err"; then
		pass "$h is taken out of the check and is Python that parses"
	else
		fail "$h: $(head -n 2 "$T/ast.err" 2> /dev/null)"
	fi
done

# 4. The timing helper counts opens of a made-up file.
printf 'one\n' > "$T/a"
"$PY" -I "$T/loop.py" "$T/a" 20 > "$T/loop.out" 2>&1
if grep -q '^open-us=[0-9.]*$' "$T/loop.out"; then pass "the timing helper counts opens and says how long each took"; else fail "the timing helper: $(cat "$T/loop.out")"; fi

# 5. The decision-log query, over a synthetic log, and eight ways to break it.
cat > "$T/log.jsonl" << 'EOF'
{"ts":"t0","event":"auth_open","rule":"R-101","would":"deny","mode":"enforce","agent":{"kind":"claude_code","session":"a.1"},"actor":{"path":"/usr/bin/cat","pid":5},"target":{"File":{"path":"/tmp/d/key","alias_of":null}}}
{"ts":"t1","event":"auth_open","rule":"R-101","would":"log","mode":"enforce","agent":{"kind":"claude_code","session":"b.2"},"actor":{"path":"/usr/bin/cat","pid":6},"target":{"File":{"path":"/tmp/d/account","alias_of":null}}}
{"ts":"t2","event":"auth_open","rule":"R-101","would":"allow","mode":"enforce","agent":null,"actor":{"path":"/usr/bin/cat","pid":7},"target":{"File":{"path":"/tmp/d/key","alias_of":null}}}
not json at all
{"ts":"t3","event":"auth_open","args":["system packages"],"rule":"R-013","would":"deny","mode":"observe","agent":{"kind":"install_script","session":"c.3"},"actor":{"path":"/usr/bin/tee","pid":8},"target":{"File":{"path":"/etc/sysctl.d/x.conf","alias_of":null}}}
EOF
query() {
	q_script=$1
	shift
	"$PY" -I "$q_script" "$T/log.jsonl" "$@" > /dev/null 2>&1
	echo $?
}
cases() {
	c_s=$1
	c_bad=""
	for c in \
		"0 0 rule=R-101 would=deny kind=claude_code target=/tmp/d/key" \
		"1 0 rule=R-101 would=deny kind=codex" \
		"0 0 rule=R-101 would=log kind=claude_code target=/tmp/d/account" \
		"1 2 rule=R-101 would=log" \
		"0 0 rule=R-101 kind=-" \
		"1 0 rule=R-101 would=deny kind=-" \
		"0 0 rule=R-013 would=deny mode=observe kind=install_script" \
		"1 0 rule=R-013 would=deny mode=enforce" \
		"0 0 target=/etc/sysctl.d" \
		"1 0 target=nothing" \
		"0 4 rule=R-013" \
		"1 5 rule=R-101"; do
		# shellcheck disable=SC2086 # each is a few words.
		set -- $c
		c_want=$1
		c_from=$2
		shift 2
		c_got=$(query "$c_s" "$c_from" "$@")
		[ "$c_got" = "$c_want" ] || c_bad="$c_bad [$c_want $c_from $*: got $c_got]"
	done
	printf '%s' "$c_bad"
}
bad=$(cases "$T/rec.py")
if [ -z "$bad" ]; then pass "the query answers each of twelve cases over the synthetic log"; else fail "the query: $bad"; fi
n=0
mutate() {
	n=$((n + 1))
	"$PY" -I - "$T/rec.py" "$T/rec-$n.py" "$2" "$3" << 'PYEOF'
import sys
src, dst, old, new = sys.argv[1:5]
s = open(src).read()
if s.count(old) != 1:
    sys.exit(3)
open(dst, "w").write(s.replace(old, new))
PYEOF
	if [ "$?" != 0 ]; then
		fail "mutant $n ($1): its text is not in the query"
		return
	fi
	m_bad=$(cases "$T/rec-$n.py")
	if [ -n "$m_bad" ]; then pass "mutant $n ($1) is caught"; else fail "mutant $n ($1) is not caught by any case"; fi
}
mutate "the line before FROM is read too" "if i < start" "if i < start - 1"
mutate "FROM is ignored" "if i < start or not line.strip()" "if not line.strip()"
mutate "a line after FROM only is skipped" "if i < start or not line.strip()" "if i <= start or not line.strip()"
mutate "a filter is not all required" "good = good and" "good = good or"
mutate "the absent word is not read" 'got == "" if v == "-"' 'got != "" if v == "-"'
mutate "the target is not searched" "(v in got) if k == \"target\" else" "(v == got) if k == \"target\" else"
mutate "a bad line stops the query" "except ValueError:
            continue" "except ValueError:
            sys.exit(1)"
mutate "the kind is read from the actor" 'return a.get("kind", "")' 'return (r.get("actor") or {}).get("path", "")'

# 6. The cases, counted by section.
section() { awk -v from="$1" -v to="$2" 'index($0, from) == 1 { on = 1; next } index($0, to) == 1 { on = 0 } on' "$script"; }
refused=$(section 'echo "== refused, as by default"' 'echo "== told"')
told=$(section 'echo "== told"' 'echo "== off"')
off=$(section 'echo "== off"' 'echo "== observe"')
observe=$(section 'echo "== observe"' 'echo "== the lock-out guard"')
late=$(section 'echo "== the lock-out guard"' 'echo "== a system place"')
place=$(section 'echo "== a system place"' 'echo "== further start-up files"')
starts=$(section 'echo "== further start-up files"' 'echo "== the boot files"')
boot=$(section 'echo "== the boot files"' 'echo "== the files a package install changes too"')
packaged=$(section 'echo "== the files a package install changes too"' "echo \"== the system's programs\"")
programs=$(section "echo \"== the system's programs\"" 'echo "== the login screen, the security tools and the mail filters"')
screen=$(section 'echo "== the login screen, the security tools and the mail filters"' 'echo "== packages, applications and backups"')
installs=$(section 'echo "== packages, applications and backups"' "echo \"== a browser's profile\"")
profile=$(section "echo \"== a browser's profile\"" 'echo "== ordinary development"')
everyday=$(section 'echo "== ordinary development"' 'echo "== the conflict"')
count() { printf '%s\n' "$1" | grep -c -E -e "$2"; }
if [ "$(count "$refused" '^denied "')" -ge 3 ] && [ "$(count "$refused" 'rule=R-101 would=deny kind=claude_code')" -ge 2 ] && [ "$(count "$refused" 'ln \$G/key \$G/linked')" = 1 ]; then
	pass "the refused section refuses a session the key, as root and as the account, and its link made after the start, and looks for would-deny records"
else
	fail "the refused section's refusals"
fi
if [ "$(count "$refused" '^O "cat')" -ge 2 ] && [ "$(count "$refused" '^OA "cat')" -ge 1 ] && [ "$(count "$refused" 'kind=-')" -ge 2 ]; then
	pass "the refused section opens the key as the developer, as root and as the account, outside every session, and looks for no record"
else
	fail "the refused section's developer cases"
fi
if [ "$(count "$refused" 'rule=R-101 would=log kind=claude_code target="\$G/account"')" = 1 ] && [ "$(count "$refused" 'rule=R-101 would=log kind=claude_code target=/etc/shadow')" = 1 ] && [ "$(count "$refused" 'would=deny target=\"\$G/account\"')" = 1 ]; then
	pass "the refused section tells the password decoy and /etc/shadow, and never refuses the decoy"
else
	fail "the refused section's password decoy cases"
fi
if [ "$(count "$told" 'would=log kind=claude_code')" = 1 ] && [ "$(count "$told" 'kind=-')" = 1 ] && [ "$(count "$told" '^allowed ')" = 1 ] && printf '%s\n' "$told" | grep -q -F -- '--system-secrets told'; then
	pass "the told section lets the key through and looks for a would-log record, and for none of the developer's"
else
	fail "the told section's records"
fi
if [ "$(count "$off" 'no_record')" -ge 1 ] && printf '%s\n' "$off" | grep -q -F -- '--system-secrets off' && [ "$(count "$off" 'R-101 is off')" = 1 ]; then
	pass "the off section lets both decoys through and looks for no R-101 record"
else
	fail "the off section's cases"
fi
if [ "$(count "$observe" 'would=deny mode=observe kind=claude_code')" = 1 ] && printf '%s\n' "$observe" | grep -q -F -- 'MODE=--observe'; then
	pass "the observe section looks for a would-deny record in observe mode"
else
	fail "the observe section's records"
fi
if printf '%s\n' "$late" | grep -q -F -- '--test-hold' && printf '%s\n' "$late" | grep -q -F -- '--deadline-ms' && [ "$(count "$late" '^allowed ')" = 2 ] && [ "$(count "$late" '^denied ')" = 1 ] && [ "$(count "$late" 'mkfifo')" = 1 ] && [ "$(count "$late" 'read go < ')" = 2 ] && printf '%s\n' "$late" | grep -q -F 'the watchdog answered it from the fail-closed path'; then
	pass "the lock-out guard section holds the worker past the deadline, looks for the key let through to two processes started before it outside every session, as root and as the account, and refused to a session"
else
	fail "the lock-out guard section's cases"
fi
if [ "$(count "$place" '^denied ')" = 1 ] && [ "$(count "$place" 'rule=R-013 would=deny kind=claude_code')" = 1 ] && [ "$(count "$place" 'mv \$T/new')" = 1 ] && [ "$(count "$place" 'recorded: the held file')" = 1 ]; then
	pass "the place section refuses a write, finds a rename held or taken out, and records how a hold ends without judging it"
else
	fail "the place section's cases"
fi
if [ "$(count "$starts" 'denied ')" = 2 ] && [ "$(count "$starts" 'rule=R-013 would=deny kind=claude_code')" = 2 ] && [ "$(count "$starts" '^allowed ')" = 1 ]; then
	pass "the start-up files section refuses a session root's and the account's, and lets the developer's write through"
else
	fail "the start-up files section's cases"
fi
if [ "$(count "$boot" '^denied ')" = 1 ] && [ "$(count "$boot" 'rule=R-013 would=deny kind=claude_code')" = 1 ] && [ "$(count "$boot" '^allowed ')" = 1 ]; then
	pass "the boot files section refuses a session root's write, and lets the developer's through"
else
	fail "the boot files section's cases"
fi
if [ "$(count "$packaged" 'rule=R-013 would=log kind=claude_code')" = 2 ] && [ "$(count "$packaged" 'told_times "\$from"')" = 1 ] && [ "$(count "$packaged" '^no_record ')" = 1 ] && [ "$(count "$packaged" 'for made in "\$MODULE" "\$CERT" "\$UNIT" "\$RULE"')" = 1 ]; then
	pass "the packaged files section tells of a session root's changes, of the accounts once, and not of the developer's"
else
	fail "the packaged files section's cases"
fi
if [ "$(count "$programs" 'rule=R-013 would=log kind=claude_code')" = 2 ] && [ "$(count "$programs" 'told_times "\$from"')" = 1 ] && [ "$(count "$programs" 'no_record ')" = 2 ] && [ "$(count "$programs" 'for made in "\$ADMIN" "\$LIBRARY" "\$SERVICE"')" = 1 ] && [ "$(count "$programs" 'for made in "\$DOC" "\$CACHE"')" = 1 ]; then
	pass "the programs section tells of a session root's changes, of the programs once, and not of a page, a Python cache or the developer's"
else
	fail "the programs section's cases"
fi
if [ "$(count "$screen" 'for made in "\$SCREEN" "\$WATCH" "\$FILTER"')" = 1 ] && [ "$(count "$screen" 'denied ')" = 1 ] && [ "$(count "$screen" 'rule=R-013 would=deny kind=claude_code')" = 1 ] && [ "$(count "$screen" '^allowed ')" = 1 ] && [ "$(count "$screen" 'rule=R-013 would=log kind=claude_code')" = 1 ]; then
	pass "the login screen section refuses a session root's writes, lets the developer's through and tells of a removal"
else
	fail "the login screen section's cases"
fi
if [ "$(count "$installs" 'rule=R-013 would=log kind=claude_code')" = 4 ] && [ "$(count "$installs" 'mv \$APP ')" = 1 ] && [ "$(count "$installs" "args=\\['system packages'\\]")" = 1 ] && [ "$(count "$installs" 'told_times "\$from"')" = 1 ] && [ "$(count "$installs" 'for made in "\$SPAM" "\$APP/main"')" = 1 ] && [ "$(count "$installs" '^no_record ')" = 1 ] && [ "$(count "$installs" 'mv \$SNAPSHOTS ')" = 1 ]; then
	pass "the packages section tells of an install once and of the session's own program apart, of a filter's settings, an application changed and moved whole and a folder of snapshots moved, and not of an environment the session made"
else
	fail "the packages section's cases"
fi
if [ "$(count "$profile" 'rule=R-100 would=deny kind=claude_code')" = 1 ] && [ "$(count "$profile" '^denied ')" = 3 ] && [ "$(count "$profile" 'npm_lifecycle_event=postinstall')" = 1 ] && [ "$(count "$profile" 'cat ./main.c')" = 1 ]; then
	pass "the browser section refuses a session of another folder, and a script it starts in ~/Mail, the mail there, and lets that folder's own session read its file"
else
	fail "the browser section's mail cases"
fi
if [ "$(count "$profile" 'rule=R-013 would=log kind=claude_code')" = 2 ] && [ "$(count "$profile" 'told_times "\$from"')" = 1 ] && [ "$(count "$profile" 'no_record ')" = 2 ] && [ "$(count "$profile" 'for folder in \$TESTS')" = 1 ] && [ "$(count "$profile" 'rule=R-044 would=deny kind=claude_code')" = 1 ]; then
	pass "the browser section tells of a profile changed once, not of a test's own, refuses a write into KMail's folder, and tells of ~/Mail but for a session's own"
else
	fail "the browser section's cases"
fi
# The section's own lines are run over a stand-in for the acts' script.
if [ -f "$here/../everyday-acts.sh" ] && [ "$(count "$everyday" 'runuser -u "\$U"')" = 1 ]; then pass "the ordinary development section runs everyday-acts.sh as the account"; else fail "the ordinary development section's run"; fi
printf 'pass: one act\nFAIL: two acts: exit 1\nskip: no pip here\neveryday-acts: 1 passed, 1 failed, 1 skipped\n' > "$T/e1"
{
	printf 'W=%s\nok() { echo "ok $*"; }\nbad() { echo "bad $*"; }\n' "$T"
	printf '%s\n' "$everyday" | sed -n '/^while /,/^done/p'
} > "$T/told.sh"
if [ "$(sh "$T/told.sh")" = "$(printf 'ok one act\nbad two acts: exit 1\nrecorded: skipped, no pip here')" ]; then pass "and counts each act's own pass and failure"; else fail "the acts counted: $(sh "$T/told.sh" 2>&1 | tr '\n' ' ')"; fi
if grep -q -F 'recorded: 3,000 opens of the key outside every session, R-101 refused' "$script" && grep -q -F 'recorded: 3,000 opens of the key outside every session, R-101 off' "$script"; then pass "the timing is recorded with R-101 refused and off, and not judged"; else fail "no recorded timing"; fi
if grep -q -- 'Each case fails against the build before' "$script"; then pass "the check says each case fails against the build before"; else fail "the check does not say each case fails against the build before"; fi
if grep -q -F -e '--test-system-place' "$script" && grep -q -F 'a real file of /etc' "$script"; then pass "the check names its decoys and reads no real file of /etc"; else fail "the check does not say its decoys are no real file"; fi

# 7. The words the check looks for are in the product's own source, and in
# the check: a change of either shows here.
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
words crates/linux-client/src/logging.rs "the watchdog answered it from the fail-closed path"
words crates/linux-client/src/config.rs "--system-secrets" "--test-system-place" "--held-file" "--deadline-ms" "--test-hold"
for text in 'R-101 ({})' 'R-101 is off' 'files known by inode' 'accounts:'; do
	if grep -q -F -- "$text" "$root/crates/linux-client/src/system_secrets.rs"; then pass "in system_secrets.rs: $text"; else fail "not in system_secrets.rs: $text"; fi
done
for text in 'R-101 (refused)' 'R-101 (told)' 'R-101 is off' 'files known by inode'; do
	if grep -q -F -- "$text" "$script"; then pass "in the check: $text"; else fail "not in the check: $text"; fi
done
if grep -q -F 'started in {} ms' "$root/crates/linux-client/src/daemon.rs" && grep -q -F 'guardd-linux: started in' "$script"; then pass "the line the check waits for, the start line, is the daemon's"; else fail "the daemon's start line is not the check's"; fi
if grep -q -F '"sysctl.d"' "$root/crates/policy/src/persist.rs" && grep -q -F '/etc/sysctl.d/' "$script"; then pass "the place the check writes is one the policy names"; else fail "the place the check writes is not the policy's"; fi
if grep -q -F 'Kind::Packages => "system packages"' "$root/crates/policy/src/packaged.rs" && grep -q -F '"spamassassin"' "$root/crates/policy/src/packaged.rs" && grep -q -F "args=['system packages']" "$script" && grep -q -F '/etc/spamassassin/' "$script"; then pass "the words of an install's record, and the filter's folder, are the policy's"; else fail "the words of an install's record, or the filter's folder, are not the policy's"; fi
if [ "$(query "$T/rec.py" 0 "args=['system packages']" rule=R-013)" = 0 ] && [ "$(query "$T/rec.py" 0 "args=['system packages']" rule=R-101)" = 1 ]; then pass "the query finds a record by what its arguments say"; else fail "the query by a record's arguments"; fi
starts_rs=$root/crates/policy/src/persist/starts.rs
if grep -q -F '"accountsservice", "users"' "$starts_rs" && grep -q -F '"etc", "falco"' "$starts_rs" && grep -q -F '"etc", "dovecot"' "$starts_rs" && grep -q -F '/var/lib/AccountsService/users/' "$script" && grep -q -F '/etc/falco/' "$script" && grep -q -F '/etc/dovecot/' "$script"; then pass "the folders the check writes in are ones the policy names"; else fail "a folder the check writes in is not the policy's"; fi
if grep -q -F -e "--test-system-place names a decoy R-101 judges" "$root/crates/linux-client/src/config.rs" && grep -q -F -e "--test-system-place" "$script"; then pass "the conflict the check tries is the daemon's"; else fail "the conflict the check tries is not the daemon's"; fi
# No em or en dash, in the check or in this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$script" "$here/test-system-places-check.sh"; then fail "a dash in the check or its test"; else pass "no em or en dash in the check or its test"; fi

echo "test-system-places-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
