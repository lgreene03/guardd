#!/bin/sh
# Upgrades, rollback and the history export, in a
# VM:
#   - install an earlier build, make a block, and grant an exception; the
#     earlier build is the commit old-ref.sh names, unless --old-ref gives
#     another;
#   - over a bare earlier build, install one of this layout whose guardd exits
#     at once: exit 4, the bare guardd back with its job, its recorded hash and
#     its copy in bin, no bundle left, and enforcing;
#   - upgrade to this build: the guards file is unchanged, the exception is
#     still listed and still scoped, the decision log keeps its earlier
#     lines, self-protection is on, the installer says how long nothing
#     was enforcing during the swap, and a staging folder an install that
#     did not finish left in Guard's folder is removed; made by handover,
#     the new guardd's count of records written goes on over its change of
#     log;
#   - install a build whose guardd exits at once: the installer puts the
#     previous version back, which answers and passes its self-test, and
#     exits 4;
#   - install a build whose own installer leaves guardd in observe mode: it
#     starts and answers exactly as a good build does, but refuses nothing,
#     so the self-test's probe is tried and not refused; the installer
#     rolls back to the previous version, which passes its self-test, and
#     exits 4 (a signed release's own sequence staying refused once rolled
#     back for this, never retried, needs no live daemon and is a host
#     test, packaging/test-setup.sh, "a release once rolled back for
#     failing the self-test is not retried");
#   - install a build whose own installer turns the credential boundary
#     itself off, leaving the mode string "enforce": the self-test's own
#     open-probe path, not its mode-string check, is what catches this
#     one. With --handover off its opens succeed, so it is shown not to
#     enforce and the installer rolls back the same way; in a handover the
#     earlier guardd refuses them, so whether it enforces cannot be shown:
#     exit 6, said so, and the earlier guardd never stops being the primary;
#   - install with --developer e2, not admin, who runs sudo here: the
#     self-test runs as e2 and passes, proving the gate asks sudo for
#     e2's own home, not whoever is running the install;
#   - install again with a session's own account, e2, having occupied
#     every one of the self-test's sentinel paths under its home first:
#     the installer reports it could not be shown, rather than silently
#     rolling back a healthy install, though it still cannot confirm
#     enforcement either;
#   - install twice more with a stand-in session watching for the self-test's
#     own probe and SIGKILLing it the instant it appears. A killed probe is
#     no more a confirmed failure than an occupied sentinel. By handover the
#     self-test is run again: with the first run killed the next has all its
#     answers and the upgrade completes, exit 0; with all three killed the
#     earlier guardd goes on, with the same could-not-be-shown status. What the
#     watcher says it did must agree with what the install shows, and neither
#     is claimed where its kills did not land;
#   - the rollback floor: a payload older than the installed version is
#     refused with exit 1, naming both versions, before anything is placed or
#     stopped, and the installed one still enforces; --allow-older installs
#     it all the same and says so; a payload whose version cannot be compared
#     is refused; a payload of the same version in another build is a
#     reinstall;
#   - the clock record: a release signed with TEST keys is in date, and the
#     record of the latest time seen is made in Guard's folder, root's, wheel,
#     mode 600; with the guest's clock set past the release's expiry it is
#     expired, and set back again it stays expired by the record, which has
#     not moved back, while the clock alone would call it in date; with the
#     record removed, root's repair, it is judged again. The guest's clock and
#     network time are put back at the end; a run cut short leaves them to be
#     put right by hand (sudo systemsetup -setusingnetworktime on);
#   - settings that are not the usual ones, then an install with another alone:
#     only that one changes, the install names those it kept, and an install
#     with no option changes none; --ssh-agent undoes --no-ssh-agent;
#   - uninstall with --export-history: the export holds the decision log
#     with the earlier block and the guards file, and nothing of Guard is
#     left.
#
# Benign: a stand-in agent reads a decoy in e2's home (scripts/vm/guest/notices.sh).
# Start the VM contained all the same. Run from the repository root. What the
# access database holds for guardd is read, never changed, before and after the
# upgrade and after one from this build to itself, into OUT/access.txt.
# Usage: scripts/vm/upgrade-check.sh [--old-ref REF] VM OUT
set -eu

usage="usage: upgrade-check.sh [--old-ref REF] VM OUT"
# shellcheck disable=SC1091 # beside this script.
. "$(dirname "$0")/old-ref.sh"
if [ "${1:-}" = --old-ref ]; then
	old_ref="${2:?$usage}"
	shift 2
fi
old_commit="$(old_commit_of "$old_ref")" || exit 1
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/upgrade
agent_base=/Users/Shared/notices
# Installed over SSH, where guard-setup refuses to turn its remote switch on
# unasked, so the switches it makes told by default are given off.
off="--remote-sessions off --exposed-sessions off"
mkdir -p "$out"

g 'id e2 >/dev/null 2>&1' || { echo "No e2 account in $vm."; exit 1; }
[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi

status=0
# The line goes to the guest on standard input, so an apostrophe in it
# (“the previous version's”) cannot break the remote command's quoting.
res() { printf '%s\n' "$*" | g "cat >> $base/results"; echo "   $*"; }
fail() { res "$*"; status=1; }

# What the access database holds for guardd, at WHEN.
access_now() {
	an_rows="$(g "sh $guest/upgrade.sh access" 2>&1)" || { fail "access, $1: $an_rows"; return 0; }
	printf '%s\n' "$an_rows" | while IFS= read -r an_row; do echo "$1: $an_row"; done >> "$out/access.txt"
	grep "^$1: " "$out/access.txt" | while IFS= read -r an_row; do res "access, $an_row"; done
}

echo "1. Sync, and build the payload of $old_ref, commit $old_commit, in the guest"
scripts/vm/sync.sh "$vm"
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base"
tar="$(mktemp -d /tmp/upgrade-check.XXXXXX)/old.tar"
git archive --format=tar "$old_commit" > "$tar"
scp -q -i "$key" -o BatchMode=yes "$tar" "admin@$ip:$base/old.tar"
g "sh $guest/upgrade.sh old-payload $base/old.tar" > "$out/old-payload.txt" 2>&1 || { cat "$out/old-payload.txt"; echo "STOP: the earlier build failed"; exit 1; }
tail -n 1 "$out/old-payload.txt"
layout="$(g "sh $guest/upgrade.sh layout /Users/admin/guard-main/target/payload")" || { echo "STOP: the earlier payload's layout cannot be read"; exit 1; }
: > "$out/access.txt"
res "upgraded from: $old_ref, commit $old_commit, layout $layout"

echo "2. Install the earlier build, make a block, grant an exception"
g "sudo rm -rf $agent_base; sudo mkdir -p $agent_base; sudo chown admin $agent_base; sudo chmod 755 $agent_base; sudo cp /bin/sh $agent_base/agent-sh; sudo chmod 755 $agent_base/agent-sh"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sudo /bin/sh /Users/admin/guard-main/target/payload/bin/guard-setup install --from /Users/admin/guard-main/target/payload --grant-full-disk-access-in-vm --root claude_code:path:$agent_base/agent-sh $off" > "$out/install-old.txt" 2>&1 || { cat "$out/install-old.txt"; echo "STOP: the earlier build's install failed"; exit 1; }
tail -n 1 "$out/install-old.txt"
g "sh $guest/notices.sh plant" > /dev/null
g "sh $guest/notices.sh expect old-blocked agent cat refused" || status=1
g "zsh -l -c 'guard allow /Users/e2/.aws/credentials --tool cat --for 8h'" > "$out/allow.txt" 2>&1 || { cat "$out/allow.txt"; status=1; }
# Whether a fresh session may then read depends on how the build scopes an
# exception for cat (every session in older builds, the asking session in
# newer ones), so the check is that the exception is listed, before and after.
g "zsh -l -c 'guard status'" > "$out/status-old.txt" 2>&1 || status=1
grep -q "Exception: .*may read /Users/e2/.aws/credentials" "$out/status-old.txt" && res "before: the exception is in force" || fail "before: the exception is NOT in force"
g "sh $guest/upgrade.sh state" > "$out/state-old.txt"
cat "$out/state-old.txt"
access_now "before the upgrade"

if [ "$layout" = bare ]; then
	echo "2b. A build of this layout whose guardd does not start, over the bare one: the bare one comes back"
	g "sh $guest/gap.sh new-payload" > "$out/new-payload.txt" 2>&1 || { tail -n 20 "$out/new-payload.txt"; echo "STOP: this tree's build failed"; exit 1; }
	g "sh $guest/upgrade.sh daemon-files" > "$out/bare-before.txt"
	cat "$out/bare-before.txt"
	g "sh $guest/upgrade.sh broken-payload" > /dev/null
	set +e
	g "sudo /bin/sh $base/broken/bin/guard-setup install --from $base/broken --grant-full-disk-access-in-vm --root claude_code:path:$agent_base/agent-sh $off" > "$out/install-broken-over-bare.txt" 2>&1
	code=$?
	set -e
	tail -n 3 "$out/install-broken-over-bare.txt" | sed 's/^/   /'
	[ "$code" -eq 4 ] && res "back to bare: the installer exited 4" || fail "back to bare: the installer exited $code, not 4"
	grep -q "did not enforce, so Guard" "$out/install-broken-over-bare.txt" && res "back to bare: it says the previous version is back" || fail "back to bare: it does NOT say the previous version is back"
	g "sh $guest/upgrade.sh daemon-files" > "$out/bare-after.txt"
	grep -q '/slots/[ab]/guardd$' "$out/bare-before.txt" && grep -q '^bundles 0$' "$out/bare-before.txt" && ! grep -q ' none$' "$out/bare-before.txt" && cmp -s "$out/bare-before.txt" "$out/bare-after.txt" \
		&& res "back to bare: the bare guardd, its job, its recorded hash and its copy in bin are as they were, and no bundle is left" \
		|| fail "back to bare: what is installed of guardd is NOT as it was: $(tr '\n' ';' < "$out/bare-after.txt")"
	g "sh $guest/upgrade.sh state" > "$out/state-back-to-bare.txt"
	[ "$(grep -E '^(manifest|guards) ' "$out/state-old.txt")" = "$(grep -E '^(manifest|guards) ' "$out/state-back-to-bare.txt")" ] && res "back to bare: the manifest and the guards file are the earlier version's" || fail "back to bare: the manifest or the guards file CHANGED"
	g "zsh -l -c 'guard self-test'" > "$out/self-test-back-to-bare.txt" 2>&1 || status=1
	grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-back-to-bare.txt" && res "back to bare: the self-test denies every open" || fail "back to bare: the self-test does NOT deny every open"
	g "sh $guest/notices.sh expect back-to-bare agent head refused" || status=1
	access_now "after going back to bare"
fi

# A staging folder an install that did not finish would leave in Guard's
# folder, named as mktemp names it; the upgrade removes it.
stale="/Library/Application Support/Guard/staging.Stale1"
g "sudo mkdir -m 700 '$stale' && sudo touch '$stale/x'" || fail "before: a stale staging folder could NOT be planted"

echo "3. Upgrade to this build"
if g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh" > "$out/install-new.txt" 2>&1; then
	res "upgrade: installed"
else
	cat "$out/install-new.txt"
	fail "upgrade: the install FAILED"
fi
grep -E "upgrading from|stays as it is|nothing was enforcing|nothing stopped enforcing|handover:|the self-test passed|timing: (the control socket|guardd made)" "$out/install-new.txt" | sed 's/^ */   /'
g "sh $guest/upgrade.sh state" > "$out/state-new.txt"
cat "$out/state-new.txt"
access_now "after the upgrade"
[ "$(grep '^guards ' "$out/state-old.txt")" = "$(grep '^guards ' "$out/state-new.txt")" ] && res "upgrade: the guards file is unchanged" || fail "upgrade: the guards file CHANGED"
[ "$(grep '^log-first ' "$out/state-old.txt")" = "$(grep '^log-first ' "$out/state-new.txt")" ] && res "upgrade: the decision log keeps its earlier lines" || fail "upgrade: the decision log LOST its earlier lines"
# One of two lines says how the swap went: a handover from a daemon that can
# be handed over from says nothing stopped enforcing, and the stop and start,
# which is what an earlier build is upgraded by, says the gap. Which ran is
# recorded, so that a run of this check says which it showed.
if grep -q "nothing stopped enforcing: slot" "$out/install-new.txt"; then
	res "upgrade: handed over, so no gap: $(grep -o 'nothing stopped enforcing: slot . took over after [0-9.]* s' "$out/install-new.txt" | head -n 1)"
	echo "upgrade-path handover" >> "$out/paths.txt"
	grep -q "nothing was enforcing for" "$out/install-new.txt" && fail "upgrade: the output says both that nothing stopped enforcing and that nothing was enforcing"
elif grep -q "nothing was enforcing for" "$out/install-new.txt"; then
	res "upgrade: the gap is reported"
	echo "upgrade-path stop-and-start" >> "$out/paths.txt"
else
	fail "upgrade: neither the gap nor a handover is reported"
fi
# This gap, stopping the earlier guardd until the new one answers, is
# not shortened by staging the programs and the configuration
# first: 73 measurements in macOS VMs
# ranged 1.4 to 3.9 s. A 5 s ceiling leaves a little room
# for a loaded host without the slack a much looser ceiling would hide
# a real regression inside.
gap_s="$(sed -n 's/.*nothing was enforcing for \([0-9.]*\) s.*/\1/p' "$out/install-new.txt" | head -n 1)"
# The second figure is the instant the self-test showed the new guardd
# refusing its probe, said beside the gap and given no ceiling.
enforcing_s="$(sed -n 's/.*the self-test passed \([0-9.]*\) s after.*/\1/p' "$out/install-new.txt" | head -n 1)"
if grep -q "nothing stopped enforcing: slot" "$out/install-new.txt"; then
	res "upgrade: no gap to measure, since the new guardd took over from the old"
elif [ -n "$gap_s" ] && awk -v g="$gap_s" 'BEGIN { exit !(g <= 5) }'; then
	res "upgrade: the gap, ${gap_s}s, is no longer than this project's own measured spread (the self-test passed ${enforcing_s:-unread} s after the earlier guardd was stopped)"
else
	fail "upgrade: the gap is ${gap_s:-unreadable}, longer than the 5 s ceiling this project's own measurements set (the self-test passed ${enforcing_s:-unread} s after the earlier guardd was stopped)"
fi
grep -q "self-test, as uid" "$out/install-new.txt" && res "upgrade: the new guardd's self-test ran before success was counted" \
	|| fail "upgrade: the new guardd's self-test did NOT run"
grep -q -E "All [0-9]+ file opens denied\." "$out/install-new.txt" && res "upgrade: the self-test denied every open before the upgrade counted as done" \
	|| fail "upgrade: the self-test did NOT deny every open"
g "test ! -e '$stale'" && grep -qF "removed $stale, left by an install that did not finish" "$out/install-new.txt" \
	&& res "upgrade: the staging folder an unfinished install left is removed, and said" || fail "upgrade: the staging folder an unfinished install left is NOT removed and said"
[ "$(g "ls '/Library/Application Support/Guard' | grep -c '^staging\.' || true")" = 0 ] \
	&& res "upgrade: no staging folder is left after it" || fail "upgrade: a staging folder is LEFT after it"
g "zsh -l -c 'guard status'" > "$out/status-new.txt" 2>&1 || status=1
g "sudo /usr/local/bin/guard status" > "$out/status-new-root.txt" 2>&1 || status=1
# An older build's exception names no account, so a build with the
# per-account view shows it to root and tells the developer it is there.
grep -q "Exception: .*may read /Users/e2/.aws/credentials" "$out/status-new-root.txt" && res "upgrade: the exception is in force" || fail "upgrade: the exception is NOT in force"
grep -q "Exception: .*may read /Users/e2/.aws/credentials\|1 exception granted by an earlier version of Guard names no account" "$out/status-new.txt" && res "upgrade: the developer is shown the exception, or told it is there" || fail "upgrade: the developer is NOT told of the exception"
grep -q "Self-protection: on" "$out/status-new.txt" && res "upgrade: self-protection is on" || fail "upgrade: self-protection is NOT on"
# The new guardd counts the records it wrote beside the log before it took over
# with those it has written to the log since, so its count is no less than the
# lines of its run in both. One upgraded to by stop and start wrote none before.
if grep -q "nothing stopped enforcing: slot" "$out/install-new.txt"; then
	g "sh $guest/upgrade.sh log-counts" > "$out/log-counts.txt" 2>&1 || true
	# shellcheck disable=SC2046 # six words, or what cannot be read as them.
	set -- $(head -n 1 "$out/log-counts.txt")
	if [ $# -eq 6 ] && [ "$1 $3 $5" = "written lines before" ] && [ "$6" -gt 0 ] 2> /dev/null && [ "$2" -ge "$4" ] 2> /dev/null; then
		res "upgrade: the count of records written went on over the change of log: $2, with $4 lines of its run, $6 of them from before it took over"
	elif grep -q "^not shown" "$out/log-counts.txt"; then
		fail "upgrade: the count of records written is NOT shown to go on over the change of log: $(head -n 1 "$out/log-counts.txt")"
	else
		fail "upgrade: the count of records written did NOT go on over the change of log: $(head -n 1 "$out/log-counts.txt")"
	fi
else
	res "upgrade: by stop and start, so the count of records written had no change of log to go on over"
fi
g "sh $guest/notices.sh expect new-scoped agent head refused" || status=1
# The menu bar app is in place after the upgrade.
app_state() { g "codesign --verify /Applications/Guard.app && launchctl print gui/\$(id -u)/local.guard.menu > /dev/null && echo app-and-job"; }
[ "$(app_state 2> /dev/null)" = app-and-job ] && res "upgrade: the menu bar app is installed and its login job loaded" || fail "upgrade: the menu bar app is NOT installed with its job"

echo "4. A build whose guardd does not start: the previous one comes back"
g "sh $guest/upgrade.sh broken-payload" > /dev/null
set +e
g "sudo /bin/sh $base/broken/bin/guard-setup install --from $base/broken --grant-full-disk-access-in-vm --root claude_code:path:$agent_base/agent-sh $off" > "$out/install-broken.txt" 2>&1
code=$?
set -e
tail -n 3 "$out/install-broken.txt" | sed 's/^/   /'
[ "$code" -eq 4 ] && res "rollback: the installer exited 4" || fail "rollback: the installer exited $code, not 4"
grep -q "did not enforce, so Guard" "$out/install-broken.txt" && res "rollback: it says the previous version is back" || fail "rollback: it does NOT say the previous version is back"
g "sh $guest/upgrade.sh state" > "$out/state-rolled-back.txt"
[ "$(grep '^manifest ' "$out/state-new.txt")" = "$(grep '^manifest ' "$out/state-rolled-back.txt")" ] && res "rollback: the manifest is the previous version's" || fail "rollback: the manifest is NOT the previous version's"
[ "$(grep '^guards ' "$out/state-new.txt")" = "$(grep '^guards ' "$out/state-rolled-back.txt")" ] && res "rollback: the guards file is unchanged" || fail "rollback: the guards file CHANGED"
g "zsh -l -c 'guard self-test'" > "$out/self-test-rolled-back.txt" 2>&1 || status=1
grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-rolled-back.txt" && res "rollback: the self-test denies every open" || fail "rollback: the self-test does NOT deny every open"
g "sh $guest/notices.sh expect rolled-back-scoped agent head refused" || status=1
[ "$(app_state 2> /dev/null)" = app-and-job ] && res "rollback: the previous version's menu bar app is back, with its login job" || fail "rollback: the menu bar app is NOT back with its job"

echo "5. A build whose own installer leaves guardd in observe mode: it answers, but the self-test's probe is not refused, so it is rolled back too"
g "sh $guest/upgrade.sh weak-payload" > /dev/null
set +e
g "sudo /bin/sh $base/weak/bin/guard-setup install --from $base/weak --grant-full-disk-access-in-vm --root claude_code:path:$agent_base/agent-sh $off" > "$out/install-weak.txt" 2>&1
code=$?
set -e
tail -n 6 "$out/install-weak.txt" | sed 's/^/   /'
grep -q "self-test, as uid" "$out/install-weak.txt" && res "weak build: the self-test ran before success was counted" || fail "weak build: the self-test did NOT run"
grep -q -e "did not refuse the self-test's probe" -e "was not shown to enforce: not_enforced" "$out/install-weak.txt" && res "weak build: it is told it answers but does not enforce" || fail "weak build: it is NOT told so"
[ "$code" -eq 4 ] && res "weak build: the installer exited 4" || fail "weak build: the installer exited $code, not 4"
grep -q "did not enforce, so Guard" "$out/install-weak.txt" && res "weak build: it says the previous version is back" || fail "weak build: it does NOT say the previous version is back"
g "sh $guest/upgrade.sh state" > "$out/state-weak-rolled-back.txt"
[ "$(grep '^guards ' "$out/state-new.txt")" = "$(grep '^guards ' "$out/state-weak-rolled-back.txt")" ] && res "weak build: the guards file is unchanged" || fail "weak build: the guards file CHANGED"
g "zsh -l -c 'guard self-test'" > "$out/self-test-weak-rolled-back.txt" 2>&1 || status=1
grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-weak-rolled-back.txt" && res "weak build: the version put back passes its own self-test" || fail "weak build: the version put back does NOT pass its self-test"
g "sh $guest/notices.sh expect weak-rolled-back-scoped agent head refused" || status=1
[ "$(app_state 2> /dev/null)" = app-and-job ] && res "weak build: the menu bar app is back, with its login job" || fail "weak build: the menu bar app is NOT back with its job"

# The active slot, its daemon's pid and the role it says it has, in one line.
serving() {
	sv_slot="$(g "/bin/sh -c '. $guest/slot.sh; guard_slot'" || true)"
	sv_pid="$(g "sudo launchctl print system/local.guard.guardd.$sv_slot" 2> /dev/null | awk '/^\tpid = / {print $3; exit}' || true)"
	sv_role="$(g "sudo /usr/local/bin/guard status --daemon $sv_slot" 2> /dev/null | sed -n 's/^Handover: \([a-z]*\)[,.].*/\1/p' | head -n 1 || true)"
	echo "slot ${sv_slot:-none}, pid ${sv_pid:-none}, ${sv_role:-no role}"
}

echo "5b. A build that genuinely answers enforce but genuinely refuses nothing: caught by the self-test's own open-probe, not its mode-string check"
g "sh $guest/upgrade.sh weak-payload-2" > /dev/null
set +e
g "sudo /bin/sh $base/weak2/bin/guard-setup install --from $base/weak2 --handover off --grant-full-disk-access-in-vm --no-ssh-agent --root claude_code:path:$agent_base/agent-sh $off" > "$out/install-weak2.txt" 2>&1
code=$?
set -e
tail -n 6 "$out/install-weak2.txt" | sed 's/^/   /'
grep -q "self-test, as uid" "$out/install-weak2.txt" && res "weak build 2: the self-test ran before success was counted" || fail "weak build 2: the self-test did NOT run"
# The mode-string check alone would stop at "guardd runs in ... mode",
# as weak-payload's own line 38 (install-weak.txt) does, never reaching
# a single open; "N of M file opens not enforced" is selftest.rs's own
# verdict(), reached only once every one of those opens was genuinely
# tried. That needs --handover off: in a handover the old daemon refuses those
# opens, so there they are ones the new daemon could not confirm it refused.
grep -q -E "self-test, as uid [0-9]+: [0-9]+ of [0-9]+ file opens (not enforced|could not be confirmed denied)\." "$out/install-weak2.txt" \
	&& res "weak build 2: the self-test's own open-probe path found opens it tried not refused" \
	|| fail "weak build 2: no tried-and-not-refused opens are reported; the mode-string check alone may be what caught this"
grep -q -e "did not refuse the self-test's probe" -e "was not shown to enforce: " "$out/install-weak2.txt" && res "weak build 2: it is told it answers but does not enforce" || fail "weak build 2: it is NOT told so"
[ "$code" -eq 4 ] && res "weak build 2: the installer exited 4" || fail "weak build 2: the installer exited $code, not 4"
grep -q "did not enforce, so Guard" "$out/install-weak2.txt" && res "weak build 2: it says the previous version is back" || fail "weak build 2: it does NOT say the previous version is back"
g "sh $guest/upgrade.sh state" > "$out/state-weak2-rolled-back.txt"
[ "$(grep '^guards ' "$out/state-new.txt")" = "$(grep '^guards ' "$out/state-weak2-rolled-back.txt")" ] && res "weak build 2: the guards file is unchanged" || fail "weak build 2: the guards file CHANGED"
g "zsh -l -c 'guard self-test'" > "$out/self-test-weak2-rolled-back.txt" 2>&1 || status=1
grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-weak2-rolled-back.txt" && res "weak build 2: the version put back passes its own self-test" || fail "weak build 2: the version put back does NOT pass its self-test"
g "sh $guest/notices.sh expect weak2-rolled-back-scoped agent head refused" || status=1
[ "$(app_state 2> /dev/null)" = app-and-job ] && res "weak build 2: the menu bar app is back, with its login job" || fail "weak build 2: the menu bar app is NOT back with its job"

echo "   the same build by handover: the earlier guardd refuses the opens, so nothing shows whether this one does, and it must not take over"
weak2_before="$(serving)"
set +e
g "sudo /bin/sh $base/weak2/bin/guard-setup install --from $base/weak2 --grant-full-disk-access-in-vm --no-ssh-agent --root claude_code:path:$agent_base/agent-sh $off" > "$out/install-weak2-handover.txt" 2>&1
code=$?
set -e
tail -n 6 "$out/install-weak2-handover.txt" | sed 's/^/   /'
grep -q "handover: the daemon in slot . is the primary and slot . is free" "$out/install-weak2-handover.txt" && res "weak build 2, handover: a handover was tried" || fail "weak build 2, handover: a handover was NOT tried"
grep -q -E "self-test, as uid [0-9]+: [0-9]+ of [0-9]+ file opens could not be confirmed denied\." "$out/install-weak2-handover.txt" && res "weak build 2, handover: the self-test could not confirm the opens it tried were denied" || fail "weak build 2, handover: no unconfirmed opens are reported"
grep -q "enforces; run again, 3 of 3" "$out/install-weak2-handover.txt" && res "weak build 2, handover: the self-test was run three times" || fail "weak build 2, handover: the self-test was NOT run three times"
[ "$code" -eq 6 ] && res "weak build 2, handover: the installer exited 6" || fail "weak build 2, handover: the installer exited $code, not 6"
grep -q "^guard-setup: Guard 0\.0\.1+weak2 did not take over: whether it enforces could not be shown, so Guard .* is the one running" "$out/install-weak2-handover.txt" && res "weak build 2, handover: it says it could not be shown, and that the earlier version is the one running" || fail "weak build 2, handover: it does NOT say so"
grep -q "did not enforce, so Guard" "$out/install-weak2-handover.txt" && fail "weak build 2, handover: it says the build did not enforce, which was not shown" || res "weak build 2, handover: it does not say the build did not enforce"
weak2_after="$(serving)"
echo "   before: $weak2_before; after: $weak2_after"
case "$weak2_before" in
"slot "[ab]", pid "[0-9]*", primary") weak2_read=yes ;;
*) weak2_read=no ;;
esac
# A daemon that retired never becomes the primary again in the same process,
# so the same pid, still the primary, was the primary throughout.
[ "$weak2_read" = yes ] && [ "$weak2_before" = "$weak2_after" ] && ! grep -q "took over after" "$out/install-weak2-handover.txt" \
	&& res "weak build 2, handover: the earlier guardd was the primary throughout, the same process" || fail "weak build 2, handover: the earlier guardd was NOT shown to be the primary throughout"
g "sh $guest/upgrade.sh state" > "$out/state-weak2-handover.txt"
[ "$(grep '^manifest ' "$out/state-weak2-rolled-back.txt")" = "$(grep '^manifest ' "$out/state-weak2-handover.txt")" ] && [ "$(grep '^guards ' "$out/state-new.txt")" = "$(grep '^guards ' "$out/state-weak2-handover.txt")" ] \
	&& res "weak build 2, handover: the manifest and the guards file are the earlier version's" || fail "weak build 2, handover: the manifest or the guards file CHANGED"
g "zsh -l -c 'guard self-test'" > "$out/self-test-weak2-handover.txt" 2>&1 || status=1
grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-weak2-handover.txt" && res "weak build 2, handover: the earlier version passes its own self-test" || fail "weak build 2, handover: the earlier version does NOT pass its self-test"
g "sh $guest/notices.sh expect weak2-handover-scoped agent head refused" || status=1
[ "$(app_state 2> /dev/null)" = app-and-job ] && res "weak build 2, handover: the menu bar app is back, with its login job" || fail "weak build 2, handover: the menu bar app is NOT back with its job"

echo "5c. --developer e2: the self-test's gate must ask sudo for e2's own home with -H, not whoever ran sudo here (admin); every self-test above ran with the two the same, which would hide this"
e2_uid="$(g 'id -u e2')"
admin_uid="$(g 'id -u admin')"
set +e
g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh --developer e2" > "$out/install-e2.txt" 2>&1
code=$?
set -e
tail -n 6 "$out/install-e2.txt" | sed 's/^/   /'
[ "$code" -eq 0 ] && res "developer e2: the install succeeded" || fail "developer e2: the install FAILED, exit $code"
grep -q -E "self-test, as uid $e2_uid: All [0-9]+ file opens denied\." "$out/install-e2.txt" && res "developer e2: the self-test ran as e2 (uid $e2_uid) and passed" || fail "developer e2: the self-test did NOT run as e2 and pass"
grep -q "self-test, as uid $admin_uid:" "$out/install-e2.txt" && fail "developer e2: the self-test ran as admin (who ran sudo), not e2" || res "developer e2: the self-test did NOT run as admin, who ran sudo"

if grep -q "nothing stopped enforcing: slot" "$out/install-e2.txt"; then
	access_now "after a handover from this build to itself"
else
	res "NOTE: access: the install as e2 was not by handover, so what one leaves is not read"
fi

echo "5d. A session that occupies every sentinel ahead of time must not force a silent rollback of an otherwise healthy install, nor a false Enforcing from the one fixed, always-available sentinel alone"
g "sh $guest/upgrade.sh occupy-sentinels" > /dev/null
set +e
g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh --developer e2" > "$out/install-occupied.txt" 2>&1
code=$?
set -e
g "sh $guest/upgrade.sh clear-sentinels" > /dev/null
tail -n 8 "$out/install-occupied.txt" | sed 's/^/   /'
# Occupying the 9 developer-home sentinels leaves only the one fixed
# sentinel to try, refused by the self-protection rule rather than the
# credential-boundary rule the self-test means to exercise: every open
# of it still denied must not count as Enforcing.
grep -q "none at a credential-specific location" "$out/install-occupied.txt" && res "occupied sentinels: the self-test tried only the fixed sentinel, which does not count as enforcing" \
	|| fail "occupied sentinels: the self-test's own text does not say so"
[ "$code" -eq 6 ] && res "occupied sentinels: the installer reports the distinct could-not-be-shown status, not a rollback" || fail "occupied sentinels: the installer exited $code, not 6"
grep -q "whether it enforces could not be shown" "$out/install-occupied.txt" && res "occupied sentinels: it says so plainly" || fail "occupied sentinels: it does NOT say so"
grep -q "did not enforce, so Guard" "$out/install-occupied.txt" && fail "occupied sentinels: it rolled back a healthy install" || res "occupied sentinels: it did NOT roll back a healthy install"

echo "5e. F1's own live proof: a session that SIGKILLs the self-test's probe mid-run, rather than occupying a sentinel ahead of it, must not be read as a confirmed failure either"
# Two installs: in one the watcher (guest/kill-probe.c) ends the probe of the
# new guardd's first self-test, in the other that of all three. It signals no
# other process, so every self-test it is not meant for must be whole. A probe's
# run is a few milliseconds, so a miss is still possible: it is tried again, and
# then noted, not failed.
#
# What was reached is read from the install's own output, and what the watcher
# says it did must agree with it.
#
# The self-tests of the install in FILE as e2, a letter each, in order: K, its
# probe was ended by SIGKILL; A, every open denied, as many as the install for
# e2 above had; O, anything else. A bar stands where the new guardd took over
# or was given up, so "KA|A" is one run killed, one whole, the takeover, and the
# whole one that follows it. After the bar, U is one that showed nothing either
# way without its probe being killed, which the rollback runs again.
kp_all="$(sed -n 's/.*self-test, as uid [0-9]*: All \([0-9]*\) file opens denied\.$/\1/p' "$out/install-e2.txt" | head -n 1)"
kp_letters() {
	awk -v lead="self-test, as uid $e2_uid: " -v all="All ${kp_all:-no} file opens denied." '
		(at = index($0, lead)) {
			said = substr($0, at + length(lead))
			if (said ~ /guard-probe failed: signal: 9 \(SIGKILL\)$/) printf "K"
			else if (said == all) printf "A"
			else if (bar && said ~ /^[0-9]+ of [0-9]+ file opens could not be confirmed denied\.$|guard-probe did not answer within /) printf "U"
			else printf "O"
		}
		!bar && (/^6\. Rotate / || /handover: stopped: /) { printf "|"; bar = 1 }' "$1"
}
kp_manifest() { g "sh $guest/upgrade.sh state" | grep '^manifest ' || true; }
# Which guardd is the primary after an install: earlier, the same process with
# the same manifest; new, the other slot's with another manifest; or unclear.
# From kp_was and kp_had, read before it, and kp_is and kp_has, read after.
kp_primary() {
	case "$kp_was" in
	"slot a, pid "[0-9]*", primary") kp_other=b ;;
	"slot b, pid "[0-9]*", primary") kp_other=a ;;
	*) echo unclear; return ;;
	esac
	case "$kp_is" in
	"$kp_was") [ -n "$kp_had" ] && [ "$kp_has" = "$kp_had" ] && echo earlier || echo unclear ;;
	"slot $kp_other, pid "[0-9]*", primary") [ -n "$kp_has" ] && [ "$kp_has" != "$kp_had" ] && echo new || echo unclear ;;
	*) echo unclear ;;
	esac
}
# What the watcher says it did, from its report in FILE: how many probes ended
# by its signal, how many it signalled without seeing how they ended, and how
# it ended itself, empty if it did not.
kp_report() {
	kp_landed="$(grep -c '^landed [0-9]* of [0-9]* slot [ab]$' "$1" || true)"
	kp_unseen="$(grep -c '^unseen [0-9]* of [0-9]* slot [ab]$' "$1" || true)"
	kp_ended="$(sed -n 's/^ended: //p' "$1" | tail -n 1)"
}
# True if the install shows as many runs killed, before the takeover or the
# giving up, as the watcher says it ended.
kp_agrees() {
	kp_killed="$(printf '%s' "${kp_runs%%|*}" | tr -cd K | wc -c | tr -d ' ')"
	[ -n "$kp_ended" ] && [ "$kp_killed" -ge "$kp_landed" ] && [ "$kp_killed" -le $((kp_landed + kp_unseen)) ]
}
# What an install showed: none, no kill landed; again, one landed and a later
# run had all its answers; all, all three were killed and the earlier version was
# then shown whole, its self-test run again if it had to be; other, what no right
# build does, a run killed after the takeover or the giving up included, since
# the watcher signals none of those. again and all are judged line by line below.
kp_saw() {
	kp_stopped=no
	grep -q "handover: stopped: " "$1" && kp_stopped=yes
	if ! grep -q "handover: the daemon in slot . is the primary and slot . is free" "$1"; then
		echo other
		return
	fi
	case "$kp_stopped $kp_runs" in
	*K*) ;;
	*) [ "$code" -eq 0 ] && [ "$kp_stopped" = no ] && echo none || echo other; return ;;
	esac
	case "$kp_stopped $kp_runs" in
	"yes KKK|A") echo all ;;
	"yes KKK|UA" | "yes KKK|UUA")
		kp_us="${kp_runs#*|}"
		[ "$(grep -c "enforces was not shown; the self-test is run again, [23] of 3" "$1")" -eq $((${#kp_us} - 1)) ] && echo all || echo other
		;;
	"no "*"A|A") echo again ;;
	*) echo other ;;
	esac
}
# Judge the install of a try by what it showed.
kp_judge() {
	tail -n 8 "$kp_out" | sed 's/^/   /'
	echo "   the watcher: $(grep -v '^watching$' "$kp_said" | tr '\n' ';') (try $kp_tries of 5); self-tests: ${kp_runs:-none}; exit $code; before: $kp_was; after: $kp_is"
	case "$kp_result" in
	again | all)
		res "killed probe: a session's SIGKILL reached the probe"
		grep -q "self-test, as uid" "$kp_out" && res "killed probe: the self-test still ran before success was counted" || fail "killed probe: the self-test did NOT run"
		;;
	esac
	case "$kp_result" in
	again)
		res "killed probe, run again: this was seen: a killed run, then one with all its answers ($kp_runs)"
		grep -q "enforces; run again, 2 of 3" "$kp_out" && res "killed probe, run again: the installer says the self-test was run again" || fail "killed probe, run again: the installer does NOT say the self-test was run again"
		[ "$code" -eq 0 ] && res "killed probe, run again: the installer exited 0" || fail "killed probe, run again: the installer exited $code, not 0"
		grep -q "nothing stopped enforcing: slot . took over after" "$kp_out" && res "killed probe, run again: the handover completed" || fail "killed probe, run again: the handover did NOT complete"
		[ "$(kp_primary)" = new ] && res "killed probe, run again: the new version is the primary" || fail "killed probe, run again: the new version is NOT the primary"
		grep -q "did not enforce" "$kp_out" && fail "killed probe, run again: it says a healthy build did not enforce" || res "killed probe, run again: it does not say the build did not enforce"
		;;
	all)
		res "killed probe, every run: this was seen: all three runs of the new version's self-test killed ($kp_runs)"
		[ "$code" -eq 6 ] && res "killed probe: the installer reports the distinct could-not-be-shown status, not a rollback" || fail "killed probe: the installer exited $code, not 6"
		grep -q "whether it enforces could not be shown" "$kp_out" && res "killed probe: it says so plainly" || fail "killed probe: it does NOT say so"
		grep -q "did not enforce, so Guard" "$kp_out" && fail "killed probe: it rolled back a healthy install" || res "killed probe: it did NOT roll back a healthy install"
		[ "$(kp_primary)" = earlier ] && res "killed probe: the earlier version is the one running, the same process" || fail "killed probe: the earlier version is NOT shown to be the one running"
		;;
	other)
		grep -q "handover: the daemon in slot . is the primary and slot . is free" "$kp_out" || fail "killed probe: no handover was made, so it could not be tested: $(grep -o 'handover: not used: .*' "$kp_out" | head -n 1)"
		fail "killed probe: self-tests ${kp_runs:-none}, exit $code, the $(kp_primary) guardd the primary: NOT what a right build does"
		;;
	esac
	kp_agrees || fail "killed probe: the watcher says it ended $kp_landed probes while they ran, and the install does NOT show the same: self-tests ${kp_runs:-none}"
	case "$kp_result" in
	again | all)
		g "zsh -l -c 'guard self-test'" > "$out/self-test-killed-probe.txt" 2>&1 || status=1
		grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-killed-probe.txt" && res "killed probe: the version left running passes its own self-test" || fail "killed probe: the version left running does NOT pass its self-test"
		;;
	esac
}
# kp_case NAME COUNT WANT: installs with a watcher for the probes of COUNT
# self-tests, until one shows WANT, up to five; each is judged by what it showed.
kp_case() {
	kp_out="$out/install-killed-probe-$1.txt"
	kp_said="$out/kill-probe-$1.txt"
	kp_tries=0
	while [ "$kp_tries" -lt 5 ]; do
		kp_tries=$((kp_tries + 1))
		# An install whose enforcement could not be shown, as 5d's, may leave the
		# version before it kept aside, and the next is then by stop and start, not
		# by handover. A plain install that passes puts it away.
		if g "sudo test -d '/Library/Application Support/Guard/previous'"; then
			echo "   a version is kept aside, which would keep this from testing a handover: a plain install first"
			g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh --developer e2" > "$out/install-before-kill.txt" 2>&1 \
				|| { fail "killed probe: the plain install before it FAILED"; tail -n 3 "$out/install-before-kill.txt" | sed 's/^/   /'; }
		fi
		kp_was="$(serving)"
		kp_had="$(kp_manifest)"
		if ! g "sh $guest/upgrade.sh kill-probe-watch $1-$kp_tries $2" > "$kp_said" 2>&1; then
			fail "killed probe, $1: the watcher could NOT be started: $(tail -n 1 "$kp_said")"
			return 0
		fi
		set +e
		g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh --developer e2" > "$kp_out" 2>&1
		code=$?
		g "sh $guest/upgrade.sh kill-probe-stop $1-$kp_tries" > "$kp_said" 2>&1
		kp_gone=$?
		set -e
		[ "$kp_gone" -eq 0 ] || fail "killed probe, $1: the watcher was NOT shown to have ended"
		kp_is="$(serving)"
		kp_has="$(kp_manifest)"
		kp_runs="$(kp_letters "$kp_out")"
		kp_report "$kp_said"
		kp_result="$(kp_saw "$kp_out")"
		if [ "$kp_result" != none ] || ! kp_agrees; then
			kp_judge
			[ "$kp_result" != "$3" ] && [ "$kp_result" != other ] && kp_agrees && [ "$kp_gone" -eq 0 ] || return 0
		fi
		echo "   try $kp_tries, $1: the watcher: $(grep -v '^watching$' "$kp_said" | tr '\n' ';') self-tests: ${kp_runs:-none}; trying again"
	done
	res "NOTE: killed probe, $1: NOT SHOWN: in 5 tries the watcher did not end the probes of $2 self-tests while they ran. Not read as a failure of the installer's gate, which packaging/test-setup.sh proves on a mocked probe"
}
kp_case once 1 again
kp_case every 3 all

echo "5f. The rollback floor: an older payload is refused, naming both versions, unless root says --allow-older"
g "sh $guest/upgrade.sh state" > "$out/state-floor-before.txt"
floor_version="$(sed -n 's/^manifest Guard \([^,]*\),.*/\1/p' "$out/state-floor-before.txt")"
floor_core="${floor_version%%+*}"
[ -n "$floor_version" ] && res "floor: the installed version is $floor_version" || fail "floor: the installed version could NOT be read from the manifest"
# floor_install NAME [--allow-older]: guard-setup install --from $base/NAME,
# its exit code in $code and its output in $out/install-NAME.txt.
floor_install() {
	set +e
	g "sudo /bin/sh $base/$1/bin/guard-setup install --from $base/$1 ${2:-} --grant-full-disk-access-in-vm --root claude_code:path:$agent_base/agent-sh $off" > "$out/install-$1.txt" 2>&1
	code=$?
	set -e
}
g "sh $guest/upgrade.sh version-payload older 0.0.0+older" > /dev/null
floor_install older
tail -n 2 "$out/install-older.txt" | sed 's/^/   /'
[ "$code" -eq 1 ] && res "floor: an older payload is refused, exit 1" || fail "floor: an older payload exited $code, not 1"
grep -qF "this payload is Guard 0.0.0+older, older than the Guard $floor_version installed here" "$out/install-older.txt" \
	&& res "floor: the refusal names both versions" || fail "floor: the refusal does NOT name both versions"
grep -q "^1\. Programs, root's, in " "$out/install-older.txt" && fail "floor: the programs were placed before the refusal" \
	|| res "floor: the refusal came before anything was placed or stopped"
g "sh $guest/upgrade.sh state" > "$out/state-floor-refused.txt"
[ "$(grep '^manifest ' "$out/state-floor-before.txt")" = "$(grep '^manifest ' "$out/state-floor-refused.txt")" ] \
	&& [ "$(grep '^guards ' "$out/state-floor-before.txt")" = "$(grep '^guards ' "$out/state-floor-refused.txt")" ] \
	&& res "floor: the manifest and the guards file are unchanged" || fail "floor: the manifest or the guards file CHANGED"
g "zsh -l -c 'guard self-test'" > "$out/self-test-floor.txt" 2>&1 || status=1
grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-floor.txt" && res "floor: the installed version still passes its self-test" || fail "floor: the installed version does NOT pass its self-test"

g "sh $guest/upgrade.sh version-payload odd v1" > /dev/null
floor_install odd
[ "$code" -eq 1 ] && grep -qF "cannot be compared with the Guard $floor_version installed here" "$out/install-odd.txt" \
	&& res "floor: a payload whose version cannot be compared is refused" || fail "floor: a payload whose version cannot be compared exited $code, or does not say so"

g "sh $guest/upgrade.sh version-payload rebuilt $floor_core+rebuilt" > /dev/null
floor_install rebuilt
[ "$code" -eq 0 ] && ! grep -q "this payload is Guard" "$out/install-rebuilt.txt" \
	&& g "sh $guest/upgrade.sh state" | grep -q "^manifest Guard $floor_core+rebuilt," \
	&& res "floor: a payload of the same version in another build installs, untold, as a reinstall" \
	|| fail "floor: a payload of the same version in another build exited $code, or was told it is older"

floor_install older --allow-older
mv "$out/install-older.txt" "$out/install-older-allowed.txt"
tail -n 2 "$out/install-older-allowed.txt" | sed 's/^/   /'
[ "$code" -eq 0 ] && res "floor: --allow-older installs the older payload, exit 0" || fail "floor: --allow-older exited $code, not 0"
grep -qF -e "--allow-older was given, so it is installed all the same" "$out/install-older-allowed.txt" \
	&& res "floor: --allow-older says so" || fail "floor: --allow-older does NOT say so"
g "sh $guest/upgrade.sh state" | grep -q "^manifest Guard 0.0.0+older," && res "floor: the older version is the one recorded" || fail "floor: the older version is NOT the one recorded"
g "zsh -l -c 'guard self-test'" > "$out/self-test-floor-allowed.txt" 2>&1 || status=1
grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-floor-allowed.txt" && res "floor: the older version enforces" || fail "floor: the older version does NOT enforce"
# This build again, an upgrade from 0.0.0, for what follows.
if g "sh $guest/guard-daemon.sh install --test-root $agent_base/agent-sh --developer e2" > "$out/install-floor-back.txt" 2>&1; then
	res "floor: this build installs again over the older one"
else
	tail -n 4 "$out/install-floor-back.txt" | sed 's/^/   /'
	fail "floor: this build did NOT install again over the older one"
fi

echo "5g. The clock record: a release the system clock calls expired stays expired once the clock is set back"
# The guest's clock is set forward past the release's expiry, then back, and
# network time is turned off for it; both are put right at the end. A
# forward jump of weeks may expire what Guard holds for a while (an
# exception, a pause), which nothing below this step reads. The record is in
# Guard's own folder, as the installer keeps it.
clock_dir="$base/clock"
mark="/Library/Application Support/Guard/update-clock.json"
clock_verify() { g "sh $guest/update-clock.sh verify $clock_dir '$mark' $*"; }
if g "sh $guest/update-clock.sh fixture $clock_dir" > "$out/clock-fixture.txt" 2>&1; then
	expires="$(sed -n 's/^expires //p' "$out/clock-fixture.txt")"
else
	tail -n 5 "$out/clock-fixture.txt" | sed 's/^/   /'
	expires=""
	fail "clock: the TEST release could NOT be made"
fi
if [ -n "$expires" ]; then
	set +e
	g "sudo rm -f '$mark'"
	clock_verify > "$out/clock-in-date.json" 2> "$out/clock-in-date.err"
	grep -q '"accepted":true' "$out/clock-in-date.json" && res "clock: a release in date is accepted" || fail "clock: a release in date is NOT accepted"
	[ "$(g "sudo stat -f '%Su %Sg %Lp' '$mark'")" = "root wheel 600" ] \
		&& res "clock: the record is made in Guard's folder, root's, group wheel, mode 600" || fail "clock: the record is NOT root:wheel at mode 600"
	host_start="$(date +%s)"
	guest_start="$(g 'date +%s')"
	g "sudo systemsetup -setusingnetworktime off" > "$out/clock-network-off.txt" 2>&1 \
		|| echo "   NOTE: network time could not be turned off ($(head -n 1 "$out/clock-network-off.txt")); the guest's own clock may be corrected under this step"
	g "sudo date -u $(date -u -r $((expires + 86400)) +%m%d%H%M%y)" > /dev/null
	clock_verify > "$out/clock-past.json" 2> "$out/clock-past.err"
	grep -q '"refusal":"expired"' "$out/clock-past.json" && res "clock: with the clock a day past its expiry the release is expired" || fail "clock: the release is NOT expired a day past its expiry"
	record_past="$(g "sudo cat '$mark'")"
	g "sudo date -u $(date -u -r $((guest_start + $(date +%s) - host_start)) +%m%d%H%M%y)" > /dev/null
	clock_verify > "$out/clock-back.json" 2> "$out/clock-back.err"
	grep -q '"refusal":"expired"' "$out/clock-back.json" && res "clock: with the clock set back the release is still expired" || fail "clock: the release is in date again once the clock is set back"
	grep -q "earlier than .*, a time already seen; judging by " "$out/clock-back.err" && res "clock: the check says the clock is behind a time already seen" || fail "clock: the check does NOT say so"
	[ "$(g "sudo cat '$mark'")" = "$record_past" ] && res "clock: the record did not move back" || fail "clock: the record MOVED when the clock was set back"
	g "sh $guest/update-clock.sh verify $clock_dir '$mark' --no-record" > "$out/clock-alone.json" 2> /dev/null
	grep -q '"accepted":true' "$out/clock-alone.json" && res "clock: by the set-back clock alone the release is in date, so the record is what holds it expired" \
		|| fail "clock: the release is not in date by the set-back clock alone either"
	g "sudo rm -f '$mark'"
	clock_verify > "$out/clock-repaired.json" 2> /dev/null
	grep -q '"accepted":true' "$out/clock-repaired.json" && [ "$(g "sudo stat -f '%Su %Sg %Lp' '$mark'")" = "root wheel 600" ] \
		&& res "clock: with the record removed, root's repair, the release is judged again and a new record is made, root:wheel at 600" \
		|| fail "clock: the repair by removal did NOT work"
	g "sudo rm -f '$mark'"
	g "sudo systemsetup -setusingnetworktime on" > /dev/null 2>&1
	g "sudo date -u $(date -u -r $((guest_start + $(date +%s) - host_start)) +%m%d%H%M%y)" > /dev/null
	set -e
fi

echo "5h. An install again keeps every setting it is not given"
# keep_install NAME OPTION...: this build over itself with only those options,
# and guardd's configuration after it in OUT/keep-NAME.json.
keep_install() {
	ki_name="$1"
	shift
	if g "sudo /bin/sh /Users/admin/guard/target/payload/bin/guard-setup install --from /Users/admin/guard/target/payload --grant-full-disk-access-in-vm $*" > "$out/install-keep-$ki_name.txt" 2>&1; then
		res "keep: the $ki_name install ended"
	else
		tail -n 4 "$out/install-keep-$ki_name.txt" | sed 's/^/   /'
		fail "keep: the $ki_name install did NOT end"
	fi
	g "sudo cat '/Library/Application Support/Guard/guardd.json'" > "$out/keep-$ki_name.json" || fail "keep: no configuration after the $ki_name install"
}
keep_install unusual --log-level sessions --log-keep 7 --tripwire stopped --tripwire-threshold 9 --disguise off --no-ssh-agent
for want in '"log_level": "sessions"' '"log_keep": 7' '"tripwire": {"setting": "stopped", "threshold": 9, "window_s": 600}' '"disguise": "off"' '"ssh_agent": {"off": true}'; do
	grep -qF -e "$want" "$out/keep-unusual.json" && res "keep: the configuration holds $want" || fail "keep: the configuration does NOT hold $want"
done
keep_install changed --disguise told
sed 's/"disguise": "off"/"disguise": "told"/' "$out/keep-unusual.json" > "$out/keep-want.json"
cmp -s "$out/keep-want.json" "$out/keep-changed.json" && res "keep: one setting given changes that one alone" \
	|| fail "keep: one setting given changed others: $(diff "$out/keep-want.json" "$out/keep-changed.json" | grep '^[<>]' | tr -s ' ' | tr '\n' ' ')"
kept="$(grep -F "kept from before, and not the usual setting: " "$out/install-keep-changed.txt" || true)"
for want in "--log-level sessions" "--log-keep 7" "--tripwire stopped" "--tripwire-threshold 9" "--no-ssh-agent"; do
	case "$kept" in *"$want"*) res "keep: the install says it kept $want" ;; *) fail "keep: the install does NOT say it kept $want" ;; esac
done
case "$kept" in *--disguise*) fail "keep: the install names the setting it was given as kept" ;; *) res "keep: the setting it was given is not named as kept" ;; esac
keep_install plain
cmp -s "$out/keep-changed.json" "$out/keep-plain.json" && res "keep: an install with no option changes no setting" || fail "keep: an install with no option CHANGED a setting"
keep_install back --log-level decisions --log-keep 5 --tripwire told --tripwire-threshold 5 --ssh-agent
grep -qF '"ssh_agent": {"accounts": ' "$out/keep-back.json" && res "keep: --ssh-agent turns Guard's SSH agent back on" || fail "keep: --ssh-agent did NOT turn Guard's SSH agent back on"
g "zsh -l -c 'guard self-test'" > "$out/self-test-keep.txt" 2>&1 || status=1
grep -q -E "All [0-9]+ file opens denied\." "$out/self-test-keep.txt" && res "keep: Guard enforces after it all" || fail "keep: Guard does NOT enforce after it all"

echo "6. Uninstall with the history exported"
g "sh $guest/notices.sh clean" > /dev/null || true
g "sudo '/Library/Application Support/Guard/bin/guard-setup' uninstall --receipt-dir /Users/Shared/guard-receipts --export-history $base/export" > "$out/uninstall.txt" 2>&1 || status=1
tail -n 3 "$out/uninstall.txt" | sed 's/^/   /'
grep -q "^left: none" "$out/uninstall.txt" && res "export: nothing of Guard is left" || fail "export: something of Guard is LEFT"
grep -q "^exported history: " "$out/uninstall.txt" && res "export: the receipt says so" || fail "export: the receipt does NOT say so"
g "ls $base/export" > "$out/export-files.txt" 2>&1 || true
blocks="$(g "cat $base/export/decisions.jsonl* 2>/dev/null | grep -c '\"rule\":\"R-001\"' || true")"
[ "${blocks:-0}" -gt 0 ] && res "export: the decision log holds $blocks R-001 records, the earlier block among them" || fail "export: the decision log holds NO R-001 record"
g "test -f $base/export/guards.json" && res "export: the guards file is there" || fail "export: the guards file is NOT there"
g "test -O $base/export/guards.json" && res "export: it belongs to admin, who ran sudo" || fail "export: it does NOT belong to admin"

g "cat $base/results; cat $agent_base/results 2>/dev/null" > "$out/results.txt" || true
if [ "$status" -eq 0 ]; then
	echo "Upgrade and export in $vm: every check passed."
else
	echo "Upgrade and export in $vm: not every check passed."
fi
exit "$status"
