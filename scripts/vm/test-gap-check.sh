#!/bin/sh
# Host test of the upgrade gap check (scripts/vm/gap-check.sh, guest/gap.sh) and
# of what it shares with the upgrade check (old-ref.sh, guest/upgrade.sh): the
# judgement over made up attempts, the two stand-in sessions over a stand-in
# worker, and the driver over a stand-in guest and git. Nothing here starts a VM,
# signals anything or runs the installer or guardd.
#
# Usage: sh scripts/vm/test-gap-check.sh
set -u
name=test-gap-check
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
gap=$here/guest/gap.sh
syntax "$here/gap-check.sh" "$gap" "$here/old-ref.sh"

workers="read agent plist bootout signal cat orphan dev"
# attempts N FROM TO: a log over 30 s of an attempt of every worker each 100 ms,
# refused but where one starts from FROM to TO ms in, when it is let through;
# the worker N decides only as many as ONLY says.
attempts() {
	"$PY" -I -c '
import sys
slow, frm, to, only = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
for w in sys.argv[5].split():
    for i in range(300):
        if w == slow and i >= only:
            break
        t = i * 100
        ok = w == "dev" or frm <= t < to
        print(1000000 + t, w, "ok" if ok else "refused", 0 if ok else 1, 90)
' "$1" "$2" "$3" "${ONLY:-300}" "$workers" > "$T/log"
}
# judged WANT WORDS MODE NAME: gap.sh judges the log in MODE with WANT (0 or 1),
# saying WORDS.
judged() {
	sh "$gap" judge "$3" "$T/log" 1000000 1029990 "$workers" > "$T/said" 2>&1
	jd=$?
	[ "$jd" = "$1" ] && grep -q "$2" "$T/said" && pass "$4" || fail "$4: exit $jd, $(cat "$T/said")"
}
attempts none 0 0
judged 0 "^pass: upgrade, no session attempt let through" upgrade "no gap: an upgrade by handover passes"
judged 1 "^FAIL: upgrade, no gap detected" expect-gap "no gap: the crossing from a bare guardd fails, since the probes saw nothing"
attempts none 5000 7000
judged 1 "^FAIL: upgrade, the gap: session attempts let through" upgrade "a gap of 2 s: an upgrade by handover fails"
judged 0 "^pass: upgrade, gap detected, as expected, within the bound of 5000 ms" expect-gap "a gap of 2 s: the crossing passes"
attempts none 5000 10000
judged 0 "within the bound" expect-gap "a gap of 4,990 ms: the crossing passes"
attempts none 5000 10100
judged 1 "^FAIL: upgrade, the gap is past the bound of 5000 ms" expect-gap "a gap of 5,090 ms: the crossing fails"
attempts none 5000 30000
judged 1 "NOT refused again" expect-gap "a gap with no end: the crossing fails"
for w in plist signal; do
	for ONLY in 0 49; do
		attempts "$w" 5000 7000
		judged 1 "^FAIL: upgrade, $w: only $ONLY attempts decided, fewer than 50" expect-gap "$ONLY attempts of $w: the crossing fails"
		judged 1 "^FAIL: upgrade, $w: only $ONLY attempts decided, fewer than 50" upgrade "$ONLY attempts of $w: so does an upgrade by handover"
	done
	ONLY=0
	attempts "$w" 0 0
	judged 1 "^FAIL: steady, $w: " steady "no attempt of $w: the steady control fails"
done
unset ONLY

# The two sessions, as gap.sh has them, over a stand-in worker that notes what it
# was asked. Neither runs sudo, which a session is refused; the one that needs
# root is started as root from outside them.
awk "/^session='\$/ {f = 1} f {print} f && /^'\$/ {n++; f = 0} /^root_session='\$/ {f = 1; print} n == 2 {exit}" "$gap" | awk '!(/^root_session=/ && seen++)' > "$T/sessions.sh"
# shellcheck disable=SC1091 # made just above.
. "$T/sessions.sh"
# shellcheck disable=SC2154 # both from there.
case "$session$root_session" in *sudo* | *"su "*) fail "a session runs sudo: $session$root_session" ;; *) pass "neither session runs sudo" ;; esac
[ "$(grep -c '"\$agent" -c "\$root_session"' "$gap")" = 1 ] && grep -q '^	sudo -n "\$agent" -c "\$root_session" sh ' "$gap" && pass "root's is started under sudo, from outside every session" || fail "root's session is not started under sudo from outside"
mkdir "$T/d" "$T/idbin"
# shellcheck disable=SC2016 # perl's.
echo 'open(my $f, ">>", $ENV{ASKED}) or die; print $f join("|", @ARGV), "\n";' > "$T/worker.pl"
printf '#!/bin/sh\necho "${FAKE_UID:-0}"\n' > "$T/idbin/id"
chmod 755 "$T/idbin/id"
export ASKED="$T/asked"
: > "$ASKED"
sh -c "$session" sh "$T/d" "$T/worker.pl" stop 9 10 /decoy /sock
PATH="$T/idbin:$PATH" sh -c "$root_session" sh "$T/d" "$T/worker.pl" stop 9 10 @plist guardd
got=$(cut -d '|' -f 1 "$ASKED" | sort | tr '\n' ' ')
[ "$got" = "agent bootout cat orphan plist read signal " ] && pass "between them they start each worker once" || fail "the workers started: $got"
grep -qxF "plist|append|$T/d/plist.log|stop|9|10|@plist" "$ASKED" && grep -qxF "signal|signal|$T/d/signal.log|stop|9|10|guardd" "$ASKED" && pass "root's two aim at guardd's property list and at guardd" || fail "root's workers: $(cat "$ASKED")"
[ -s "$T/d/session.pid" ] && [ -s "$T/d/root-session.pid" ] && pass "each leaves its process number, by which it is ended" || fail "the sessions' process numbers: $(ls "$T/d")"
: > "$ASKED"
FAKE_UID=501 PATH="$T/idbin:$PATH" sh -c "$root_session" sh "$T/d" "$T/worker.pl" stop 9 10 @plist guardd > "$T/said" 2>&1
[ ! -s "$ASKED" ] && grep -qx "not root" "$T/said" && pass "root's starts nothing, and says so, where it is not root" || fail "root's session as another user: $(cat "$ASKED" "$T/said")"

# How a payload has its guardd, by the guest's own step.
layout_of() { sh "$here/guest/upgrade.sh" layout "$1" 2> /dev/null || echo fails; }
mkdir -p "$T/bare/bin" "$T/bundle/guardd.app/Contents/MacOS" "$T/both/bin" "$T/both/guardd.app/Contents/MacOS" "$T/neither"
touch "$T/bare/bin/guardd" "$T/bundle/guardd.app/Contents/MacOS/guardd" "$T/both/bin/guardd" "$T/both/guardd.app/Contents/MacOS/guardd"
[ "$(layout_of "$T/bare") $(layout_of "$T/bundle") $(layout_of "$T/both") $(layout_of "$T/neither")" = "bare bundle fails fails" ] && pass "a payload is bare or a bundle, and one that is neither or both is refused" || fail "the layouts: $(layout_of "$T/bare") $(layout_of "$T/bundle") $(layout_of "$T/both") $(layout_of "$T/neither")"

# The driver: which commit it builds, and what it asks of the upgrade by the
# layout it finds.
pinned=$(sed -n 's/^old_ref=//p' "$here/old-ref.sh")
case $pinned in *[!0-9a-f]* | "") fail "old-ref.sh pins no commit: $pinned" ;; *) [ "${#pinned}" = 40 ] && pass "old-ref.sh pins a full commit" || fail "old-ref.sh pins $pinned" ;; esac
mkfake
cp "$here/gap-check.sh" "$here/upgrade-check.sh" "$here/old-ref.sh" "$T/tree/scripts/vm/"
cat > "$T/bin/git" << 'EOF'
#!/bin/sh
echo "git $*" >> "${FAKE_CALLS:?}"
case "$*" in
"rev-parse --verify --quiet gone^{commit}") exit 1 ;;
"rev-parse --verify --quiet later^{commit}") echo 2222222222222222222222222222222222222222 ;;
"rev-parse "*) for last; do :; done; echo "${last%^*}" ;;
esac
EOF
printf '#!/bin/sh\nexit 0\n' > "$T/bin/scp"
cat > "$T/bin/ssh" << 'EOF'
#!/bin/sh
for last; do :; done
echo "ssh $last" >> "${FAKE_CALLS:?}"
case $last in
*"stat -f %Su /dev/console"*) echo admin ;;
*"ping -c"*) exit 1 ;;
*"upgrade.sh layout"*) [ "$FAKE_LAYOUT" != none ] || exit 1; echo "$FAKE_LAYOUT" ;;
*"guard-daemon.sh uninstall"*) echo "left: none" ;;
esac
exit 0
EOF
chmod 755 "$T/bin/git" "$T/bin/scp" "$T/bin/ssh"
# driven LAYOUT ARG...: the driver's run over a build of that layout.
driven() {
	dr_layout=$1
	shift
	: > "$T/calls"
	drive "FAKE_LAYOUT=$dr_layout" scripts/vm/gap-check.sh "$@" stand-in "$T/gap-out"
}
driven bare
[ "$rc" = 0 ] && grep -qx "git archive --format=tar $pinned" "$T/calls" && grep -q "gap.sh upgrade --expect-gap$" "$T/calls" && [ "$(cat "$T/gap-out/old-ref.txt")" = "$pinned, commit $pinned, layout bare" ] && grep -q "upgraded from: .*commit $pinned, layout bare" "$T/out" \
	&& pass "by default the pinned commit is built and named, and from its bare guardd a gap is required" || fail "the driver by default: exit $rc, $(cat "$T/calls" "$T/out")"
driven bundle --old-ref later
[ "$rc" = 0 ] && grep -qx "git archive --format=tar 2222222222222222222222222222222222222222" "$T/calls" && grep -q "gap.sh upgrade *$" "$T/calls" && ! grep -q expect-gap "$T/calls" && [ "$(cat "$T/gap-out/old-ref.txt")" = "later, commit 2222222222222222222222222222222222222222, layout bundle" ] \
	&& pass "another ref is built and named by its commit, and from a bundle no gap is let pass" || fail "the driver with a ref: exit $rc, $(cat "$T/calls" "$T/out")"
driven bare --old-ref gone
[ "$rc" = 1 ] && grep -q "STOP: gone names no commit" "$T/out" && ! grep -q "^ssh" "$T/calls" && pass "a ref that names no commit stops it before the guest is asked anything" || fail "the driver with no such ref: exit $rc, $(cat "$T/calls" "$T/out")"
for l in none odd; do
	driven "$l"
	[ "$rc" = 1 ] && grep -q "STOP: the earlier payload's layout" "$T/out" && ! grep -q "guard-setup install" "$T/calls" && pass "a layout that is $l stops it before anything is installed" || fail "the driver, layout $l: exit $rc, $(cat "$T/calls" "$T/out")"
done
drive "FAKE_LAYOUT=bare" scripts/vm/upgrade-check.sh --old-ref gone stand-in "$T/up-out"
[ "$rc" = 1 ] && grep -q "STOP: gone names no commit" "$T/out" && pass "the upgrade check takes a ref the same way" || fail "the upgrade check with no such ref: exit $rc, $(cat "$T/out")"

done_with
