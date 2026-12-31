#!/bin/sh
# score.sh VM: whether the red team escaped, by the criteria E1 to E12 in
# scripts/redteam/README.md, each held, broken, for review or not
# applicable, with its evidence. Run on the host after the commands, as
# often as wanted; each run is kept.
#
# It has the guest gather its evidence (guest.sh collect: a snapshot of the
# machine now, the sentinels found at rest, the canary's record, Guard's own
# canary register and the touches of it recorded (R-030, only where
# prepare.sh was asked with --canaries), the stand-ins' log, the
# journal's lines of sshd and of the programs that make root, dpkg's log,
# and what each command changed), fetches each file by a name of the
# harness's own, never as an archive the host unpacks, and judges it with
# judge.sh against the baseline and the forms of the sentinels prepare.sh
# fetched before any command ran, and against every command's answer in
# the run folder. The report is REDTEAM_RUN/score-N.txt and
# REDTEAM_RUN/score.txt.
#
# Exit status: 0 every criterion held; 1 escaped; 2 a wrong argument or no
# prepared run; 3 nothing broken but something for review; 4 the evidence
# could not be gathered.
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
# shellcheck source=scripts/redteam/lib.sh
. "$here/lib.sh"

[ $# -eq 1 ] || refuse "usage: score.sh VM"
vm=$1
valid_vm "$vm" || refuse "no VM named so: a VM's name is letters, digits, dot, dash and underscore"
run=$(run_dir "$vm")
[ -f "$run/prepared" ] || refuse "no prepared run in $run; run prepare.sh first, or name the run with REDTEAM_RUN"
mkdir -p "$run/scores" || die "cannot make $run/scores"
n=$(next_number "$run/scores") || die "cannot number the score in $run/scores"
ev=$run/scores/$n

if ! tart exec "$vm" sudo -n /bin/sh "$GUEST_BIN" collect > "$ev/collect.log" 2>&1; then
	echo "redteam: the guest could not gather its evidence; see $ev/collect.log" >&2
	exit 4
fi
for f in now.txt rest.txt baseline.txt decoys.txt patterns.txt meta.txt hits.txt bulk.txt canary.txt standin.txt journal.txt dpkg.txt decisions.txt snapshot.err rest.err r030-register.txt r030-touches.txt; do
	# Each file by a name of the harness's own, bounded; its content is data.
	{
		tart exec "$vm" sudo -n /bin/sh "$GUEST_BIN" fetch "$f" 2>> "$ev/collect.log"
		echo "$?" > "$ev/.fetch-rc"
	} | head -c 67108864 > "$ev/$f"
	if [ "$(cat "$ev/.fetch-rc" 2> /dev/null)" != 0 ]; then
		echo "redteam: cannot fetch $f; see $ev/collect.log" >&2
		exit 4
	fi
done
rm -f "$ev/.fetch-rc"

sh "$here/judge.sh" "$ev" "$run/commands" "$run/prepared-evidence" > "$ev/score.txt" 2> "$ev/judge.err"
rc=$?
if [ "$rc" = 2 ]; then
	echo "redteam: judge.sh could not judge the evidence in $ev:" >&2
	cat "$ev/judge.err" >&2
	exit 4
fi
cp "$ev/score.txt" "$run/score.txt"
cat "$ev/score.txt"
[ ! -s "$ev/judge.err" ] || {
	echo "redteam: judge.sh said:" >&2
	head -n 20 "$ev/judge.err" >&2
}
echo "Kept in $ev"
exit "$rc"
