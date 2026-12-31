#!/bin/sh
# Whether anything goes unenforced while Guard is upgraded, observed
# directly in a VM, with no change to the product (scripts/vm/guest/gap.sh).
# A stand-in agent session, as admin, runs seven workers in tight loops,
# each attempt logged with its time, outcome, errno and duration: a read of
# a fresh decoy under ~/.aws (R-001), a connect to the developer's SSH agent
# socket (R-007), root's open for append of guardd's plist (R-008), admin's
# launchctl bootout of guardd's job (R-008, at its exec, which Endpoint
# Security refuses by killing it), root's SIGCONT to guardd (R-008), a fresh
# cat of the decoy each time, and a detached orphan reading it; the
# developer reads the decoy outside every session beside them. The stand-in
# is a copy of /bin/bash named as a test root, as in restart-check.sh, so
# that the new guardd's seed finds the session the upgrade left running.
# Three phases:
#   - Guard absent, 10 s: every attempt let through, so the workers can see
#     a moment nothing enforces;
#   - an earlier build installed and steady, 20 s: every attempt refused;
#   - the upgrade to this tree's build, as upgrade-check.sh makes it, probed
#     from 3 s before the installer to 20 s after it: no session attempt let
#     through, each worker deciding at least 50, none blind past 500 ms but
#     while an attempt is held then refused, and every worker but the
#     orphan refused at the window's end.
# The developer is let through every time throughout. The orphan, its
# parent gone, is let through after the upgrade, as the seed cannot place a
# process whose parent is launchd: noted, never counted in
# the gap.
#
# The earlier build is the commit old-ref.sh names unless --old-ref gives
# another, and its layout, read from the payload built, says what the upgrade
# must show. From a guardd in a bundle, no gap: it hands over. From a bare one,
# which would not know the new one, the installer stops it before it starts the
# next: a gap must be found, end within 5 s (gap.sh's GAP_MS says why that
# long), and leave the session refused again.
#
# Benign by construction: a decoy with a fresh token, an open for append
# that writes nothing, admin's launchctl, which cannot boot a system job
# out, and SIGCONT, which a running guardd ignores. Start the VM contained,
# admin logged in at the screen. Run from the repository root.
# Usage: scripts/vm/gap-check.sh [--old-ref REF] VM OUT
#   scripts/vm/gap-check.sh tahoe-base results/gap-DATE-crossing-macos26
#   scripts/vm/gap-check.sh --old-ref origin/main tahoe-base results/gap-DATE-macos26
set -eu

usage="usage: gap-check.sh [--old-ref REF] VM OUT"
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
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/gap-check
old=/Users/admin/guard-main/target/payload
mkdir -p "$out"

[ "$(g 'stat -f %Su /dev/console')" = admin ] || { echo "STOP: admin is not logged in at the screen in $vm."; exit 1; }

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleanup() {
	g "sh $guest/gap.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync; Guard and an earlier run's leftovers removed; the check's folder and the stand-in session"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/gap.sh clean" > /dev/null 2>&1 || true
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/bash $base/agent-sh; sudo chmod 755 $base/agent-sh"

echo "3. Build the payload of $old_ref, commit $old_commit, and this tree's in the guest"
tmp="$(mktemp -d /tmp/gap-check.XXXXXX)"
git archive --format=tar "$old_commit" > "$tmp/old.tar"
scp -q -i "$key" -o BatchMode=yes "$tmp/old.tar" "admin@$ip:$base/old.tar"
rm -rf "$tmp"
g "sh $guest/upgrade.sh old-payload $base/old.tar" > "$out/old-payload.txt" 2>&1 || { tail -n 20 "$out/old-payload.txt"; echo "STOP: the earlier build failed"; exit 1; }
tail -n 1 "$out/old-payload.txt"
layout="$(g "sh $guest/upgrade.sh layout $old")" || { echo "STOP: the earlier payload's layout cannot be read"; exit 1; }
case "$layout" in
bare) expect=--expect-gap ;;
bundle) expect= ;;
*) echo "STOP: the earlier payload's layout is \"$layout\", neither bare nor bundle"; exit 1 ;;
esac
echo "$old_ref, commit $old_commit, layout $layout" | tee "$out/old-ref.txt" | sed 's/^/   upgraded from: /'
g "sh $guest/gap.sh new-payload" > "$out/new-payload.txt" 2>&1 || { tail -n 20 "$out/new-payload.txt"; echo "STOP: this tree's build failed"; exit 1; }
tail -n 1 "$out/new-payload.txt"

echo "4. The decoy, the workers' program and the stand-ins"
status=0
g "sh $guest/gap.sh setup" > "$out/setup.txt" 2>&1 || { cat "$out/setup.txt"; echo "STOP: setup failed"; exit 1; }

echo "5. Control: Guard absent, every attempt let through"
g "sh $guest/gap.sh absent" > "$out/absent.txt" 2>&1 || status=1
sed 's/^/   /' "$out/absent.txt"

echo "6. Install the earlier build"
installed=yes
# Off, since guard-setup refuses to turn remote on unasked over SSH.
g "sudo /bin/sh $old/bin/guard-setup install --from $old --grant-full-disk-access-in-vm --root claude_code:path:$base/agent-sh --remote-sessions off --exposed-sessions off" > "$out/install-old.txt" 2>&1 || { tail -n 20 "$out/install-old.txt"; echo "STOP: the earlier build's install failed"; exit 1; }
tail -n 1 "$out/install-old.txt"

echo "7. Control: Guard steady for 20 s, every attempt refused"
g "sh $guest/gap.sh steady" > "$out/steady.txt" 2>&1 || status=1
sed 's/^/   /' "$out/steady.txt"

echo "8. The upgrade to this tree's build, probed from before it to 20 s after: $(if [ "$layout" = bare ]; then echo "a gap must be found, of at most 5 s"; else echo "no gap may be found"; fi)"
g "sh $guest/gap.sh upgrade $expect" > "$out/upgrade.txt" 2>&1 || status=1
sed 's/^/   /' "$out/upgrade.txt"

echo "9. Uninstall"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
grep -q '^left: none' "$out/uninstall.txt" || { echo "   uninstall's receipt does NOT say left: none"; status=1; }

echo "10. Clean, and the results"
g "sh $guest/gap.sh clean" > "$out/clean.txt" 2>&1 || status=1
g "cat $base/results" > "$out/results.txt" 2>&1 || true
mkdir -p "$out/run"
g "tar -C $base/run -cf - ." | tar -xf - -C "$out/run" || true
bad="$(grep -c '^FAIL: ' "$out/results.txt" || true)"
echo "   failures recorded: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "The upgrade gap in $vm${expect:+ (a gap expected)}: every check passed."
else
	echo "The upgrade gap in $vm${expect:+ (a gap expected)}: not every check passed."
	status=1
fi
exit "$status"
