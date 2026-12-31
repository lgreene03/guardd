#!/bin/sh
# What a session's use of a volume that is not the Mac's own is judged as
# (R-036), checked in a VM from a clean install with a stand-in agent (a copy
# of /bin/sh that guardd treats as a Claude Code session root) and an install
# script's session made as npm's lifecycle variable makes one
# (scripts/vm/guest/volume.sh), Guard at log level all. A disk image is never
# judged and the VM has no external disk, so the volume the Mac judges that the
# VM can make is a share: a loopback NFS mount of a folder of the check's own.
#   - installed as it is, told: a disk image mounted by the developer is a disk
#     image to the kernel and is not judged, the developer's own use of it and
#     a session's, which is made, both leaving no record;
#   - with --volumes told: a session's first write to the share told under
#     R-036 and let through, paired at once with the developer's own; three
#     writes of one session told once; a new session's read told; a session
#     whose project is on the share, which wrote there, not told of it; and
#     with --volume-own naming the share, the write that was told, made again,
#     not told, so that the own case can fail;
#   - with --volumes refused: an install script's write to the share refused,
#     paired with the developer's own, and an agent's write still told, not
#     refused;
#   - with --volumes off: a session's write to the share, made, not told;
# then the stand-ins are removed, nfsd is as it was found, Guard is uninstalled
# and nothing is left. The share is expected in a test VM: where the guest
# cannot make it, the run fails and the setup's lines say which step did not
# work. Only a caller who knows the VM cannot, with VOLUME_NO_SHARE=yes, has
# the three arms that need it skipped, said, and the run judged without them.
# The check passes only with no failing case and at least the run's floor of
# passing ones, so a run that skipped cases fails; and it stops, loudly, before any case, if
# the installed guardd is not the payload this tree made, does not run, does
# not serve, or does not hold R-036.
#
# RUN on macOS 26 and 27, where every case passed, the shared arms on a
# loopback NFS mount. An arm whose flags the installer does not take fails and
# says so. What a disk image reads as is a fact of volume-probe.sh, beside this
# check.
#
# Benign by construction: a disk image of a few megabytes, files of a word
# each, a loopback export of an empty folder, all removed, and nfsd put back as
# it was found. Start the VM
# contained (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/volume-check.sh VM OUT
#   scripts/vm/volume-check.sh tahoe-base results/volume-macos26
#   scripts/vm/volume-check.sh golden-gate-base results/volume-macos27
set -eu

# PROVISIONAL: the passing cases a whole run has, counted by hand from
# guest/volume.sh and this script, and not confirmed by a run. Those that need
# no share are the default arm's 4 and this script's 2 (the daemon runs as the
# installed payload and holds the rule; the uninstall left nothing), 6: FLOOR.
# Those that need the share are the share made 1, the shared arm's 7 (the
# install, the paired write 2, told once, the read, the project's, the own
# volume's), the refused arm's 4 (the install, the paired script's write 2, the
# agent's write told) and the off arm's 2 (the install, the write not told), 14:
# SHARE_FLOOR. The share is expected to be made in a test VM, so a run counts
# both, and fails where it was not made; only a caller who knows the VM cannot,
# and says so with VOLUME_NO_SHARE=yes, has the run judged by FLOOR alone, the
# three arms said skipped. After the first passing run on each macOS version
# these are set to the cases that run passed, as the other checks' floors are.
FLOOR=6
SHARE_FLOOR=14
VOLUME_NO_SHARE="${VOLUME_NO_SHARE:-no}"

# shellcheck disable=SC1091 # beside this script.
. "$(dirname "$0")/check-lib.sh"
check_init "$@"
base=/Users/Shared/volume
check_contained

status=0
installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/volume.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"
repo="$(cd "$(dirname "$0")/../.." && pwd)"
{
	echo "commit $(git -C "$repo" rev-parse HEAD 2> /dev/null || echo unknown)"
	echo "uncommitted $(git -C "$repo" status --porcelain 2> /dev/null | wc -l | tr -d ' ')"
} > "$out/tree.txt"
result() {
	echo "   $1"
	printf '%s\n' "$1" | g "cat >> $base/results"
}

echo "3. The stand-ins and the two images; Guard removed if an earlier run left it"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "VOLUME_NO_SHARE=$VOLUME_NO_SHARE sh $guest/volume.sh setup" > "$out/setup.txt" 2>&1 || {
	cat "$out/setup.txt"
	echo "STOP: setup failed"
	exit 1
}

echo "4. Install Guard at log level all, with the stand-in agent"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"
echo "5. The daemon under test is this tree's own and serves"
check_fresh R-036
result "pass: guardd runs and holds R-036, so the build under test is this tree's"

for arm in default shared refused off; do
	echo "6. The $arm arm"
	g "sh $guest/volume.sh $arm" > "$out/$arm.txt" 2>&1 || status=1
	grep -E '^(pass|FAIL|note):' "$out/$arm.txt" || true
done

echo "7. The decision log's records, clean, uninstall; nothing may be left"
g "sudo grep -E '\"rule\":\"R-036\"' /Library/Logs/Guard/decisions.jsonl" > "$out/records.jsonl" 2>&1 || true
echo "   $(wc -l < "$out/records.jsonl" | tr -d ' ') records kept in $out/records.jsonl"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
g "sh $guest/volume.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
if grep -q '^left: none' "$out/uninstall.txt"; then
	echo "pass: the uninstall left nothing" >> "$out/results.txt"
else
	echo "FAIL: the uninstall left something: $(grep '^left:' "$out/uninstall.txt" | head -n 1)" >> "$out/results.txt"
	status=1
fi

# The floor of this run: what needs no share, and what does where the share is
# expected, which then must have been made.
run_floor=$FLOOR
if [ "$VOLUME_NO_SHARE" = yes ]; then
	echo "note: VOLUME_NO_SHARE=yes: the shared, refused and off arms are skipped, 3 of 4 arms, and the floor of this run is $run_floor" >> "$out/results.txt"
else
	run_floor=$((FLOOR + SHARE_FLOOR))
	if ! grep -q '^pass: setup: a loopback NFS mount of the check.s own folder is made' "$out/results.txt"; then
		echo "FAIL: the share was expected in this VM and was not made, so the shared, refused and off arms did not run: see the setup's steps above; a caller who knows this VM cannot make one says VOLUME_NO_SHARE=yes" >> "$out/results.txt"
		status=1
	fi
fi
grep -v '^note: ' "$out/results.txt" || true
grep '^note: ' "$out/results.txt" | cut -c 1-400 || true
check_summary "What a session's use of a volume that is not the Mac's own is judged as" "$run_floor"
exit "$status"
