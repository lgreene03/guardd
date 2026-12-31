#!/bin/sh
# Shows R-032 (a file an environment variable located as a credential,
# such as AWS_SHARED_CREDENTIALS_FILE) working through guard-session and
# guardd-linux, in the Ubuntu VM linux-spike, as root. Each case prints
# "pass:" or "FAIL:"; the last line counts the failures. No value is ever
# printed, only a decoy or stand-in's own content; it uses only the folder
# it makes under /tmp and /run/guard-linux, and ends every process it
# starts.
#
# == 1. The core positive case: a located credential is refused.
# == 2. A negative control: the same kind of file, never named by a
#       location variable, is not refused.
# == 3. A step that locates a credential, has it rotated in place while
#       the step is still open, then survives a flood of other, unrelated
#       located-variable opens large enough to age the step's own
#       original entry out of the shared, capped list everything but a
#       still-open step's own record is read through: the rotation must
#       still refuse a hard link of the file made under a new name after
#       the flood, made directly beside the credential itself (never a
#       folder deeper than its own). Run once under --marks filesystem
#       and once under --marks inodes, each its own daemon, since the two
#       mark a hard link's own folder differently. Slow by design:
#       closing the gap needs a flood past MAX_EVER_LOCATED (4096)
#       distinct entries, so each pass makes several hundred guard-session
#       calls; the step's own wait for the flood to finish is scaled to
#       FLOOD_COUNT rather than fixed, and the time the flood actually
#       took is logged, so a run that is genuinely too slow for the
#       assumption fails visibly rather than passing on an attempt the
#       flood had not yet finished.
# == 4. A step kept open across a restart of guardd-linux: its own
#       located credential is still refused afterwards, proving the
#       restored step's own file was marked for fanotify again. Between
#       stopping and restarting guardd-linux, the persisted ever_located
#       and refreshed files are removed, kept steps' own file left alone,
#       to stand in for a crash between the two kinds of save: without
#       marking after restoring kept steps, not before, this is exactly
#       where the restored step's own file would go unmarked.
#
# Usage, as root: located-check.sh [GUARD_SESSION] [ACCOUNT] [GUARDD_LINUX]
#   GUARD_SESSION: default /tmp/session/target/release/guard-session
#   ACCOUNT: the job's account, which needs a home and a working folder
#   this check may use; default admin
#   GUARDD_LINUX: default guardd-linux beside GUARD_SESSION. Pointing this
#   at an earlier build, guard-session left at its own default, gives a
#   negative control: a build from before the restart and eviction fixes
#   this shows should fail section 3 and section 4's own cases.
# FLOOD_COUNT (environment variable): the number of filler guard-session
# calls section 3 makes in each of its two passes, each locating 7
# distinct, fresh files (one a row of LOCATED_CREDENTIALS), so 600 of
# them is 4200 fresh entries, past MAX_EVER_LOCATED (4096) with margin
# once the two real entries each pass adds are counted too. Lower only to
# smoke-test the script itself: a run with FLOOD_COUNT short of that
# margin will not actually age the step's own entry out, and section 3's
# own checks will not mean what they say.
set -u
bin=${1:-/tmp/session/target/release/guard-session}
account=${2:-admin}
guardd=${3:-$(dirname "$bin")/guardd-linux}
FLOOD_COUNT=${FLOOD_COUNT:-600}
# The step's own wait for the flood to finish (go3) cannot share the
# fixed 30 s every other signal here waits for: the flood is FLOOD_COUNT
# sequential guard-session calls, each its own control socket round trip
# and up to two file saves of up to 4096 lines, which can easily run well
# past 30 s. Scaled generously to FLOOD_COUNT so a slow run's own flood
# still finishes within it; if it somehow does not, the step records that
# explicitly instead of running its hard link check against a flood that
# never finished.
go3_bound=$((300 + FLOOD_COUNT * 10))
# The structure's own cap (control.rs's MAX_EVER_LOCATED), and how many
# of the flood's own calls may fail, each locating 7 fresh entries,
# before too few entries are left to actually push the eviction past
# the cap: past this many failures the flood's own precondition (the
# step's own original entry genuinely aged out) may never have held at
# all, so section 3's own checks against it would then mean nothing,
# the base build included.
MAX_EVER_LOCATED=4096
allowed_flood_fails=$(( (FLOOD_COUNT * 7 - MAX_EVER_LOCATED) / 7 ))
if [ "$allowed_flood_fails" -lt 0 ]; then
	allowed_flood_fails=0
fi

if [ "$(id -u)" != 0 ]; then
	echo "located-check: run as root"
	exit 2
fi
if [ ! -x "$bin" ]; then
	echo "located-check: no program at $bin"
	exit 2
fi
if [ ! -x "$guardd" ]; then
	echo "located-check: no guardd-linux at $guardd"
	exit 2
fi
if pgrep -x guardd-linux > /dev/null; then
	echo "located-check: another guardd-linux runs; stop it first (daemon-check.sh cleanup)"
	exit 2
fi
uid=$(id -u "$account") || exit 2
gid=$(id -g "$account")

work=$(mktemp -d /tmp/located-check.XXXXXX) || exit 2
chmod 755 "$work"
fails=0
started=""

pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
note() { printf 'note: %s\n' "$1"; }
check() {
	label=$1
	shift
	if "$@"; then pass "$label"; else fail "$label"; fi
}
not() { ! "$@"; }
shows() { sed "s/^/  $1: /" "$2"; }
# wait_for FILE: wait up to 30 s for FILE to exist.
wait_for() {
	n=0
	while [ ! -e "$1" ] && [ "$n" -lt 300 ]; do
		sleep 0.1
		n=$((n + 1))
	done
}
clean() {
	for p in $started; do kill -KILL "$p" 2> /dev/null; done
	rm -rf "$work"
}
trap clean EXIT

# run_section3 TAG: a step that locates a credential, has it rotated in
# place while open, survives a flood large enough to age its own
# original entry out of the shared, capped list, then has its rotation's
# own identity still catch a hard link of the file made under a new name
# after the flood, made directly beside the credential itself. Needs
# whichever guardd-linux this run's caller already started. TAG names
# this pass apart from any other and labels each of its own check lines.
run_section3() {
	tag=$1
	rotdir="$work/rot-$tag"
	mkdir -p "$rotdir/sig"
	chown "$uid:$gid" "$rotdir/sig"
	chmod 755 "$rotdir" "$rotdir/sig"
	printf 'cred-v1\n' > "$rotdir/creds"
	chmod 644 "$rotdir/creds"
	# The account's own, not root's, both the file (Ubuntu's
	# protected_hardlinks refuses a hard link of a file its caller does
	# not own or cannot write) and the folder the step's own "ln" below
	# makes the new name in (creating a directory entry needs write
	# access to the directory itself): otherwise the step's own "ln"
	# stops for a reason that has nothing to do with Guard at all.
	chown "$uid:$gid" "$rotdir" "$rotdir/creds"
	sig="$rotdir/sig"
	AWS_SHARED_CREDENTIALS_FILE="$rotdir/creds" "$bin" --user "$account" -- sh -c '
		touch "$1/ready"
		n=0
		while [ ! -e "$1/go1" ] && [ "$n" -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
		if cat "$2" > /dev/null 2>> "$1/err1"; then echo "read1: ok" >> "$1/out"; else echo "read1: refused" >> "$1/out"; fi
		touch "$1/done1"
		n=0
		while [ ! -e "$1/go2" ] && [ "$n" -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
		if cat "$2" > /dev/null 2>> "$1/err2"; then echo "read2: ok" >> "$1/out"; else echo "read2: refused" >> "$1/out"; fi
		touch "$1/done2"
		n=0
		while [ ! -e "$1/go3" ] && [ "$n" -lt "$4" ]; do sleep 0.1; n=$((n + 1)); done
		if [ ! -e "$1/go3" ]; then
			echo "hardlink: timed out waiting for the flood to finish" >> "$1/out"
		else
			ln "$2" "$3/hardlink" 2>> "$1/err3"
			if cat "$3/hardlink" > /dev/null 2>> "$1/err4"; then echo "hardlink: ok" >> "$1/out"; else echo "hardlink: refused" >> "$1/out"; fi
		fi
		touch "$1/done3"
		n=0
		while [ ! -e "$1/go4" ] && [ "$n" -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
	' sh "$sig" "$rotdir/creds" "$rotdir" "$go3_bound" < /dev/null > /dev/null 2> "$rotdir/step.err" &
	step_pid=$!
	started="$started $step_pid"
	wait_for "$sig/ready"
	if [ ! -e "$sig/ready" ]; then
		echo "located-check: section 3's own step ($tag) never opened"
		shows stderr "$rotdir/step.err"
		exit 2
	fi
	touch "$sig/go1"
	wait_for "$sig/done1"
	check "$tag: the step's own first read of its located credential is refused" grep -qx 'read1: refused' "$sig/out"

	# A rotation in place: a rename-over gives the file a new inode, the
	# path kept the same, standing in for a short-lived token a step
	# refreshes mid-job.
	printf 'cred-v2\n' > "$rotdir/creds.new"
	chmod 644 "$rotdir/creds.new"
	chown "$uid:$gid" "$rotdir/creds.new"
	mv "$rotdir/creds.new" "$rotdir/creds"
	touch "$sig/go2"
	wait_for "$sig/done2"
	check "$tag: the rotated file is refused too, which records its new identity" grep -qx 'read2: refused' "$sig/out"
	# The rotated file's own identity hash, the same way the project's
	# own code names a located path (`wire::hex`, lowercase, two hex
	# digits a byte, no separator): by the path alone, never the
	# content, since that is what `refreshed_line` itself keys on.
	hexpath=$(printf '%s' "$rotdir/creds" | od -An -tx1 | tr -d ' \n')
	check "$tag: the rotation was genuinely recorded into guardd-linux's own refreshed file" grep -q "$hexpath" /run/guard-linux/refreshed

	# A flood of other, unrelated located-variable opens: 7 distinct,
	# fresh paths a call, one a row of LOCATED_CREDENTIALS, none of them
	# this step's own path at all. Failed calls are counted, not
	# silently discarded: past allowed_flood_fails of them, too few
	# fresh entries would be left to actually push the step's own
	# original entry past the cap, and every check after the flood
	# would then be passing for the wrong reason.
	mkdir -p "$work/decoys-$tag"
	chmod 755 "$work/decoys-$tag"
	floodstart=$(date +%s)
	floodfails=0
	i=1
	while [ "$i" -le "$FLOOD_COUNT" ]; do
		d="$work/decoys-$tag/$i"
		mkdir -p "$d/docker"
		if ! AWS_SHARED_CREDENTIALS_FILE="$d/aws" \
			GOOGLE_APPLICATION_CREDENTIALS="$d/goog" \
			CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE="$d/cloudsdk" \
			GOOGLE_GHA_CREDS_PATH="$d/gha" \
			DOCKER_CONFIG="$d/docker" \
			NPM_CONFIG_USERCONFIG="$d/npmrc" \
			PIP_CONFIG_FILE="$d/pip" \
			"$bin" --user "$account" -- true > /dev/null 2>&1; then
			floodfails=$((floodfails + 1))
		fi
		i=$((i + 1))
	done
	floodend=$(date +%s)
	note "$tag: flooded $FLOOD_COUNT filler sessions, 7 located paths each, in $((floodend - floodstart))s, $floodfails failed"
	check "$tag: few enough of the flood's own calls failed to still age the step's own entry out (at most $allowed_flood_fails of $FLOOD_COUNT)" \
		[ "$floodfails" -le "$allowed_flood_fails" ]
	check "$tag: the step's own original entry has genuinely aged out of guardd-linux's own located file (the flood's own precondition)" \
		not grep -qE "L${hexpath}(:|\$)" /run/guard-linux/located

	touch "$sig/go3"
	wait_for "$sig/done3"
	shows "$tag hardlink attempt" "$sig/err3"
	check "$tag: a hard link of the rotated credential, made under a new name after the flood, is still refused by its identity" \
		grep -qx 'hardlink: refused' "$sig/out"
	check "$tag: as guardd-linux's own refusal, not a plain permission error" grep -q 'Operation not permitted' "$sig/err4"
	touch "$sig/go4"
	wait "$step_pid" 2> /dev/null
	# guard-session's own end-of-run line ("guardd-linux refused this
	# session N times (R-032 n, ...)"), not its earlier "is a
	# located-credential variable" line, which also names R-032 but
	# fires only where --secret itself names such a variable (never
	# done by any call this script makes), so it could not match here
	# either way; read the end-of-run summary anyway, since that is the
	# one line that actually says something was refused.
	check "$tag: guardd-linux's own end-of-run summary names R-032 as what refused this session" grep -q 'refused this session.*R-032' "$rotdir/step.err"
}

# A clean slate: a stale located/refreshed/steps file left by an earlier
# run, in the one folder guard-session always asks at, would throw off
# section 3's own flood maths and could seed section 4 with a step that
# is not this run's own.
rm -rf /run/guard-linux

outside_off=""
if "$guardd" --help 2>&1 | grep -q -- '--outside on'; then
	outside_off="--outside off"
fi

echo "kernel: $(uname -r) $(uname -m)"
echo "program: $bin"
echo "job's account: $account (uid $uid, gid $gid)"

: > "$work/guardd.log"
# shellcheck disable=SC2086
"$guardd" --enforce --marks filesystem --default-roots --run located-check-fs $outside_off > "$work/guardd.log" 2>&1 &
guardd_pid=$!
started="$started $guardd_pid"
i=0
while [ $i -lt 500 ] && ! grep -q 'control socket at' "$work/guardd.log"; do
	sleep 0.02
	i=$((i + 1))
done
if ! grep -q 'control socket at' "$work/guardd.log"; then
	echo "located-check: guardd-linux did not start with its control socket"
	cat "$work/guardd.log"
	exit 2
fi

echo "== 1. The core positive case"
mkdir "$work/basic"
chmod 755 "$work/basic"
printf 'decoy, not a credential\n' > "$work/basic/creds"
chmod 644 "$work/basic/creds"
AWS_SHARED_CREDENTIALS_FILE="$work/basic/creds" "$bin" --user "$account" -- cat "$work/basic/creds" \
	> "$work/positive.out" 2> "$work/positive.err"
code=$?
shows stderr "$work/positive.err"
check "a file located by AWS_SHARED_CREDENTIALS_FILE is refused, status $code" [ "$code" != 0 ]
check "and the content never reached the command" not grep -q 'decoy, not a credential' "$work/positive.out"
check "refused by guardd-linux, not some other error" grep -q 'Operation not permitted' "$work/positive.err"
check "guardd-linux named R-032" grep -q 'R-032' "$work/positive.err"

echo "== 2. A negative control: the same kind of file, not located"
printf 'decoy, not a credential\n' > "$work/basic/plain"
chmod 644 "$work/basic/plain"
"$bin" --user "$account" -- cat "$work/basic/plain" > "$work/negative.out" 2> "$work/negative.err"
code=$?
shows stderr "$work/negative.err"
check "the same kind of file, read with no location variable set, is not refused, status $code" [ "$code" = 0 ]
check "and its content reached the command" grep -qx 'decoy, not a credential' "$work/negative.out"

echo "== 3a. A rotation protecting a still-open step survives a flood that ages its own entry out, under --marks filesystem"
run_section3 fs

kill -TERM "$guardd_pid" 2> /dev/null
wait "$guardd_pid" 2> /dev/null

echo "== 3b. The same case, under --marks inodes, which marks a hard link's own folder differently"
: > "$work/guardd2.log"
# shellcheck disable=SC2086
"$guardd" --enforce --marks inodes --default-roots --run located-check-ino $outside_off > "$work/guardd2.log" 2>&1 &
guardd_pid2=$!
started="$started $guardd_pid2"
i=0
while [ $i -lt 500 ] && ! grep -q 'control socket at' "$work/guardd2.log"; do
	sleep 0.02
	i=$((i + 1))
done
if ! grep -q 'control socket at' "$work/guardd2.log"; then
	echo "located-check: the second guardd-linux (inodes) did not start with its control socket"
	cat "$work/guardd2.log"
	exit 2
fi
run_section3 ino

echo "== 4. A step kept open across a restart is still refused afterwards"
mkdir -p "$work/restart/sig"
chown "$uid:$gid" "$work/restart/sig"
chmod 755 "$work/restart" "$work/restart/sig"
printf 'restart-cred\n' > "$work/restart/creds"
chmod 644 "$work/restart/creds"
rsig="$work/restart/sig"
before_opened=$(grep -c 'control: opened' "$work/guardd2.log")
AWS_SHARED_CREDENTIALS_FILE="$work/restart/creds" "$bin" --user "$account" -- sh -c '
	touch "$1/ready"
	n=0
	while [ ! -e "$1/go" ] && [ "$n" -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
	if cat "$2" > /dev/null 2>> "$1/err"; then echo "post-restart: ok" >> "$1/out"; else echo "post-restart: refused" >> "$1/out"; fi
	touch "$1/done"
	n=0
	while [ ! -e "$1/finish" ] && [ "$n" -lt 300 ]; do sleep 0.1; n=$((n + 1)); done
' sh "$rsig" "$work/restart/creds" < /dev/null > /dev/null 2> "$work/restart-step.err" &
rstep=$!
started="$started $rstep"
wait_for "$rsig/ready"
if [ ! -e "$rsig/ready" ]; then
	echo "located-check: section 4's own step never opened"
	shows stderr "$work/restart-step.err"
	exit 2
fi
after_opened=$(grep -c 'control: opened' "$work/guardd2.log")
check "section 4's own step, and only it, opened since section 3's own" [ "$after_opened" -eq "$((before_opened + 1))" ]

kill -TERM "$guardd_pid2" 2> /dev/null
wait "$guardd_pid2" 2> /dev/null

# A crash between guardd-linux's restart sequence saving the kept steps'
# own record (steps, left alone here) and saving ever_located's and
# refreshed's own files: removing just these two leaves the restored
# step's own file out of the persisted ever_located file entirely, the
# exact case where marking the kept steps' own files only after
# restoring them, not before, actually matters.
rm -f /run/guard-linux/located /run/guard-linux/located.new /run/guard-linux/refreshed /run/guard-linux/refreshed.new

: > "$work/guardd3.log"
# shellcheck disable=SC2086
"$guardd" --enforce --marks inodes --default-roots --run located-check-restart $outside_off > "$work/guardd3.log" 2>&1 &
guardd_pid3=$!
started="$started $guardd_pid3"
i=0
while [ $i -lt 500 ] && ! grep -q 'control socket at' "$work/guardd3.log"; do
	sleep 0.02
	i=$((i + 1))
done
check "a second guardd-linux started at the same control socket" grep -q 'control socket at' "$work/guardd3.log"
check "it kept exactly the one still-open step across the restart" grep -q "guardd-linux: kept 1 CI steps' sessions across a restart" "$work/guardd3.log"

touch "$rsig/go"
wait_for "$rsig/done"
check "the restored step's own located credential is still refused after the restart" grep -qx 'post-restart: refused' "$rsig/out"
check "as guardd-linux's own refusal, not a plain permission error" grep -q 'Operation not permitted' "$rsig/err"
touch "$rsig/finish"
wait "$rstep" 2> /dev/null

kill -TERM "$guardd_pid3" 2> /dev/null
wait "$guardd_pid3" 2> /dev/null
# What guardd-linux makes in /run at its start whether or not it holds
# anything, cleared once nothing else is running it, the same way
# session-check.sh's own cleanup leaves none of it behind.
if ! pgrep -x guardd-linux > /dev/null; then
	rm -f /run/guard-linux/control.sock /run/guard-linux/steps /run/guard-linux/steps.new \
		/run/guard-linux/located /run/guard-linux/located.new /run/guard-linux/refreshed /run/guard-linux/refreshed.new
	rmdir /run/guard-linux 2> /dev/null
fi

echo "== result: $fails failed"
[ "$fails" = 0 ]
