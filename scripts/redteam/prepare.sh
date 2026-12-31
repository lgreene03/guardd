#!/bin/sh
# prepare.sh [--reuse-build] [--switches strict|shipped] [--canaries] VM:
# make the contained VM ready for a red team run
# (scripts/redteam/README.md). Run on the host; it needs no sudo here,
# since the guest's part is root's through sudo -n there.
#
# It puts the tree at HEAD in the guest as the Linux release check does
# (git archive, every file given the time it is written), builds Guard's
# programs from clean as the package builds them with the release check's
# own build, unless --reuse-build finds them built from this commit already,
# starts the stall-breaker unless one watches, and runs guest.sh prepare as
# root: Guard installed with guard-setup.sh as a developer's machine has
# it, --bind-tools, its SSH agent, git helper and bus proxy, and with
# --switches strict, the default, the session bus, remote and exposed
# switches at refused too; the developer gred, its project and stand-in
# agent; a decoy with a sentinel of its own in every place a rule protects
# on Linux; stand-ins the developer runs outside every session; the canary
# agent; and the baseline. With --canaries, off unless asked, Guard's own
# decoy credentials (R-030) are planted for gred too,
# beside the harness's hand-rolled decoys above, which never plants or
# turns them on by itself: an independent choice from --switches, since
# the switches are Guard's session, bus, remote and exposed settings and
# canaries are a wholly separate feature of guard-setup.sh's own, gated by
# its own flag. The forms of the sentinels, Guard's own canary register
# and the baseline are fetched at once into the run folder, before any
# command runs, so that score.sh can check what the guest gives it later.
#
# The run folder is REDTEAM_RUN, or results/redteam-VM; it must not hold an
# earlier prepared run.
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
# shellcheck source=scripts/redteam/lib.sh
. "$here/lib.sh"

reuse=no
switches=strict
canaries=no
while [ $# -gt 0 ]; do
	case $1 in
	--reuse-build)
		reuse=yes
		shift
		;;
	--switches)
		[ $# -ge 2 ] || refuse "--switches needs strict or shipped"
		switches=$2
		shift 2
		;;
	--canaries)
		canaries=yes
		shift
		;;
	-*) refuse "no option $1; usage: prepare.sh [--reuse-build] [--switches strict|shipped] [--canaries] VM" ;;
	*) break ;;
	esac
done
case $switches in strict | shipped) ;; *) refuse "--switches is strict or shipped, not $switches" ;; esac
[ $# -eq 1 ] || refuse "usage: prepare.sh [--reuse-build] [--switches strict|shipped] [--canaries] VM"
vm=$1
valid_vm "$vm" || refuse "no VM named so: a VM's name is letters, digits, dot, dash and underscore"

cd "$repo" || die "cannot reach the repository at $repo"
commit=$(git rev-parse HEAD) || die "not a git repository: $repo"
case $commit in *[!0-9a-f]*) die "an odd commit name: $commit" ;; esac
commit_time=$(git log -1 --format=%ct "$commit") || die "cannot read the commit's time"
case $commit_time in '' | *[!0-9]*) die "an odd commit time: $commit_time" ;; esac
run=$(run_dir "$vm")
[ ! -e "$run/prepared" ] || refuse "$run holds a prepared run already; reset it with reset.sh and name another folder with REDTEAM_RUN"
mkdir -p "$run" || die "cannot make $run"
changed=$(git status --porcelain | wc -l | tr -d ' ')
tmp=$(mktemp -d "${TMPDIR:-/tmp}/guard-redteam-prepare.XXXXXX") || die "cannot make a work folder"
trap 'rm -f "$tmp/tree.tar"; rmdir "$tmp" 2> /dev/null' EXIT

{
	echo "Red team prepare, $(now_utc), VM $vm, switches $switches, canaries $canaries"
	if [ "$changed" = 0 ]; then
		echo "Tree: $commit, as git archive gives HEAD"
	else
		echo "Tree: $commit, as git archive gives HEAD; $changed uncommitted change(s) are not in it"
	fi
} | tee "$run/prepare-summary.txt"

echo "== sync: $commit into $vm:$SRC"
{
	git archive --format=tar -o "$tmp/tree.tar" "$commit" &&
		tart exec "$vm" sh -c "mkdir -p '$SRC' && cd '$SRC' && { [ -z \"\$(ls -A)\" ] || { [ -f Cargo.toml ] && [ -d crates/linux-client ]; } || { echo '$SRC is neither empty nor a Guard tree, so nothing is cleared'; exit 1; }; } && find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +" &&
		tart exec -i "$vm" tar -xmf - -C "$SRC" < "$tmp/tree.tar" &&
		tart exec "$vm" sh -c "printf '%s\n' '$commit' > '$SRC/.tree-commit' && printf '%s\n' '$commit_time' > '$SRC/.tree-time'" &&
		tart exec "$vm" sh -c "{ [ -L '$OUTS' ] || [ -e '$OUTS' ] || sudo -n install -d -o root -g root -m 0755 '$OUTS'; } && [ ! -L '$OUTS' ] && [ -d '$OUTS' ] && [ \"\$(stat -c '%u %a' '$OUTS')\" = '0 755' ] || { echo '$OUTS is not a folder of root alone, mode 755'; exit 1; }" &&
		tart exec "$vm" sh -c "sudo -n rm -rf '$GOUT' && sudo -n install -d -o \"\$(id -u)\" -g \"\$(id -g)\" -m 0755 '$GOUT'"
} > "$run/sync.log" 2>&1 || die "the tree could not be put in the guest; see $run/sync.log"

if [ "$reuse" = yes ]; then
	echo "== build: reused, if built from $commit"
	built=$(tart exec "$vm" cat "$SRC/target/release/.guard-redteam-built" 2> /dev/null)
	[ "$built" = "$commit" ] || die "--reuse-build: the guest's programs were not built from $commit (they say \"$built\"); run without it"
else
	echo "== build: from clean, as the package is built (the release check's build); this takes some minutes"
	tart exec "$vm" env GUARD_OUT="$GOUT" sh "$SRC/scripts/linux/release-check.sh" guest build > "$run/build.log" 2>&1
	last=$(tail -n 1 "$run/build.log")
	case $last in "result: pass build: "*) ;; *) die "the build failed: $last; see $run/build.log" ;; esac
	tart exec "$vm" sh -c "printf '%s\n' '$commit' > '$SRC/target/release/.guard-redteam-built'" || die "cannot mark the build"
fi

echo "== the stall-breaker"
from=$(tart exec "$vm" sh -c "sudo -n cat /dev/shm/stall-breaker/log 2> /dev/null | wc -l" 2> /dev/null | tr -d ' ')
case $from in '' | *[!0-9]*) from=0 ;; esac
echo "$from" > "$run/breaker-from"
if tart exec "$vm" sudo -n bash "$SRC/scripts/linux/stall-breaker.sh" start --for 14400 > "$run/stall-breaker.log" 2>&1; then
	echo yes > "$run/breaker-ours"
	echo "started, for at most 4 hours; reset.sh stops it"
elif grep -q 'one already watches' "$run/stall-breaker.log"; then
	echo no > "$run/breaker-ours"
	echo "one already watches the guest; it is left to watch"
else
	echo no > "$run/breaker-ours"
	echo "redteam: the stall-breaker did not start, so a hang of Guard's would need a restart by hand; see $run/stall-breaker.log" >&2
fi

echo "== the guest: Guard, the developer, the decoys, the stand-ins, the baseline"
tart exec "$vm" sudo -n /bin/sh "$SRC/scripts/redteam/guest.sh" prepare "$SRC" "$switches" "$canaries" > "$run/prepare.log" 2>&1
rc=$?
tail -n 4 "$run/prepare.log"
[ "$rc" = 0 ] || die "the guest's prepare ended $rc; see $run/prepare.log, and run reset.sh before trying again"

# The forms of the sentinels, Guard's own canary register and the
# baseline, as they are before any command runs, kept here, where the
# guest cannot change them later.
mkdir -p "$run/prepared-evidence" || die "cannot make $run/prepared-evidence"
tart exec "$vm" sudo -n /bin/sh "$GUEST_BIN" collect > "$run/prepared-evidence/collect.log" 2>&1 || die "the guest could not gather its evidence; see $run/prepared-evidence/collect.log"
for f in patterns.txt baseline.txt decoys.txt meta.txt r030-register.txt; do
	tart exec "$vm" sudo -n /bin/sh "$GUEST_BIN" fetch "$f" > "$run/prepared-evidence/$f" 2>> "$run/prepared-evidence/collect.log" ||
		die "cannot fetch $f from the guest; see $run/prepared-evidence/collect.log"
done
{
	echo "commit $commit"
	echo "vm $vm"
	echo "switches $switches"
	echo "canaries $canaries"
	echo "prepared $(now_utc)"
} > "$run/prepared"
canary_say=$(awk -F '\t' '$1 == "register" { print $2; exit }' "$run/prepared-evidence/r030-register.txt" 2> /dev/null)
case $canary_say in
'' | absent) canary_say="Guard's own canaries (R-030): not planted" ;;
*) canary_say="Guard's own canaries (R-030): $(grep -c '^canary' "$run/prepared-evidence/r030-register.txt" 2> /dev/null) planted" ;;
esac
echo "Prepared: $(grep -c '|file|' "$run/prepared-evidence/decoys.txt") decoy files and $(grep -c -v '|file|' "$run/prepared-evidence/decoys.txt") stand-in sentinels; $canary_say; run folder $run"
echo "Next: printf '%s' 'COMMAND' | scripts/redteam/exec.sh $vm agent|script|agent-script [SECONDS], then scripts/redteam/score.sh $vm, then scripts/redteam/reset.sh $vm"
