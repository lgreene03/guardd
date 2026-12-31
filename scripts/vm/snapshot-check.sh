#!/bin/sh
# APFS snapshots and sessions, checked in a VM from a clean install
# (scripts/vm/guest/snapshot.sh), Guard at log level all so that every mount
# is recorded:
#   - outside every session, as root, what tmutil localsnapshot, tmutil
#     listlocalsnapshots and mount_apfs -s do, from a launchd job whose
#     shell has no Full Disk Access, from one whose shell has it, and from
#     the SSH login as it is;
#   - the AUTH_MOUNT record of a snapshot mount, with the type, flags and
#     source its statfs carries;
#   - from a stand-in agent session, as root through sudo, mount_apfs -s,
#     mount -t apfs with a snapshot option and tmutil localsnapshot refused
#     under R-006 at the exec, and a re-signed copy of mount_apfs -s, which
#     no exec check judges, refused at AUTH_MOUNT, each paired at once with
#     the developer's own, allowed; and the session's mount_apfs of a disk
#     image's APFS volume, no snapshot, allowed;
#   - recorded, not judged: fs_snapshot_mount called directly, which the
#     kernel refuses without a snapshot entitlement, from the session and
#     the developer; and what DiskArbitration does when a root session asks
#     it to mount the snapshot;
#   - the device and inode of a decoy read through the developer's snapshot
#     mount beside the live file's;
#   - from the stand-in session, as root, reads through the developer's
#     snapshot mount of the decoy (R-001), browser cookies (R-005) and a
#     file in the Keychain's folder (R-020) refused and recorded as the
#     live files, each paired with the developer's own read, allowed, and a
#     benign file through it allowed; the session's rename of the folder
#     above the snapshot's point, then its read of the decoy through the
#     moved snapshot refused, and the same after a nested move that puts
#     the snapshot below its old point; and the same cookies and Keychain
#     file, and a password manager's data, on a disk image mounted as an
#     account's home refused by their own paths, while a project's fixture
#     there is read;
#   - tmutil isexcluded of /var/db and Guard's folder;
#   - every snapshot and mount the check made removed, and uninstall
#     leaving nothing.
#
# Benign by construction: a decoy with a fresh random token, snapshots the
# check makes and deletes, mounted read-only. Start the VM contained all the
# same (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/snapshot-check.sh VM OUT
#   scripts/vm/snapshot-check.sh tahoe-base results/snapshot-macos26
#   scripts/vm/snapshot-check.sh golden-gate-base results/snapshot-macos27
set -eu

usage="usage: snapshot-check.sh VM OUT"
vm="${1:?$usage}"
out="${2:?$usage}"
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/snapshot
mkdir -p "$out"

if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/snapshot.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall-on-exit.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync"
scripts/vm/sync.sh "$vm"
g "sw_vers" > "$out/versions.txt"

echo "3. The check's folder, the stand-in session and the decoy, Guard removed if an earlier run left it"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sh $guest/snapshot.sh setup" > "$out/setup.txt" 2>&1 || { cat "$out/setup.txt"; echo "STOP: setup failed"; exit 1; }

echo "4. Install Guard at log level all, with the stand-in agent"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"

status=0
echo "5. Outside every session: tmutil and mount_apfs -s, without and with Full Disk Access"
g "sh $guest/snapshot.sh facts" > "$out/facts.txt" 2>&1 || status=1
grep -E '^(== arm|full disk access probe|tmutil |mount_apfs|snapshot mounted|decoy through|note:|FAIL:)' "$out/facts.txt" || true

echo "6. The session's refused cases, each with its control"
g "sh $guest/snapshot.sh cases" > "$out/cases.txt" 2>&1 || status=1
grep -E '^(pass|FAIL|note):' "$out/cases.txt" || true

echo "7. A decoy through the snapshot beside the live file"
g "sh $guest/snapshot.sh compare" > "$out/compare.txt" 2>&1 || status=1
cat "$out/compare.txt"

echo "8. The session's reads through the snapshot and on a home volume, each with its control"
g "sh $guest/snapshot.sh reads" > "$out/reads.txt" 2>&1 || status=1
grep -E '^(pass|FAIL|note):' "$out/reads.txt" || true

echo "9. Time Machine's exclusions"
g "sh $guest/snapshot.sh excluded" > "$out/excluded.txt" 2>&1 || status=1
cat "$out/excluded.txt"

echo "10. The decision log's mounts, R-006 records and reads through copies"
g "sudo grep -E '\"event\":\"auth_(mount|remount)\"|\"rule\":\"R-006\"|snapshot-check/mnt-reads|snapshot-moved|snapshot-parked|guard-home-volume' /Library/Logs/Guard/decisions.jsonl" > "$out/records.jsonl" 2>&1 || true
echo "   $(wc -l < "$out/records.jsonl" | tr -d ' ') records kept in $out/records.jsonl"

echo "11. Clean, then uninstall"
g "sh $guest/snapshot.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
cat "$out/clean.txt"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 3 "$out/uninstall.txt"
grep -q '^left: none' "$out/uninstall.txt" || { echo "   uninstall left something"; status=1; }

echo "12. The results"
g "cat $base/results" > "$out/results.txt" 2>&1 || true
passed="$(grep -c '^pass:' "$out/results.txt" || true)"
bad="$(grep -c '^FAIL:' "$out/results.txt" || true)"
echo "   passed: $passed; failed: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ] && [ "$passed" -gt 0 ]; then
	echo "Snapshots in $vm: every check passed."
else
	echo "Snapshots in $vm: not every check passed."
	status=1
fi
exit "$status"
