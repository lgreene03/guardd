#!/bin/sh
# Host test of scripts/linux/hosted-check.sh. Runs anywhere, with no root and
# no machine of GitHub's: a stand-in sudo runs what it is given as this
# account, and a stand-in release-check.sh says what each check is to say.
#
# Usage: sh scripts/linux/test-hosted-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
script=$here/hosted-check.sh
release=$here/release-check.sh
passes=0
fails=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
T=$(mktemp -d "${TMPDIR:-/tmp}/test-hosted-check.XXXXXX") || exit 1
trap '[ -z "$T" ] || rm -r -f -- "${T:?}"' EXIT
trap 'exit 130' INT TERM

all=$(sed -n '/^CHECKS="$/,/^"$/p' "$release" | sed -n 's/^\([a-z0-9][a-z0-9-]*\).*/\1/p')
floor() { sed -n "s/^$1:\([0-9]*\)\$/\1/p" "$release"; }

# Every check is some one job's, or is left out and said to be.
hc() { TMPDIR=$T sh "$script" "$@"; }
hc left-out > "$T/left-out"
{
	for j in $(hc jobs); do hc checks "$j"; done | grep -v -x -e build -e left
	sed 's/:.*//' "$T/left-out"
} | sort > "$T/placed"
printf '%s\n' "$all" | grep -v -x -e build -e left | sort > "$T/wanted"
cmp -s "$T/placed" "$T/wanted" && pass "each of release-check.sh's checks is one job's or is left out, and no other is named" || fail "placed: $(diff "$T/placed" "$T/wanted" | tr '\n' '|')"
bad=""
for j in $(hc jobs); do
	case $j in tests | package) continue ;; esac
	[ "$(hc checks "$j" | head -n 1)" = build ] && [ "$(hc checks "$j" | tail -n 1)" = left ] && [ "$(hc checks "$j" | wc -l)" -gt 2 ] || bad="$bad $j"
done
[ -z "$bad" ] && pass "every job of run's builds first, looks for what is left last, and has a check between" || fail "jobs:$bad"
hc checks nosuch > "$T/o" 2>&1
[ $? = 1 ] && grep -q "no job nosuch" "$T/o" && pass "a job with no such name: said, exit 1" || fail "no such job: $(cat "$T/o")"

# The checks left out are those whose script asks for the containment marker.
asks=""
for c in $all; do
	f=$(sed -n "/^check_$(echo "$c" | tr - _)() {\$/,/^}\$/p" "$release" | sed -n 's/.*there is no scripts\/linux\/\([a-z-]*[.]sh\).*/\1/p' | head -n 1)
	[ -n "$f" ] || continue
	! grep -q -E 'assert_contained|contained_refusal' "$here/$f" || asks="$asks$c
"
done
[ "$(printf '%s' "$asks" | sort)" = "$(sed 's/:.*//' "$T/left-out" | sort)" ] && ! grep -v -q ': .*start-contained[.]sh' "$T/left-out" && pass "left out, with the reason: each check that asks for the containment marker, and no other" || fail "asks: $(echo $asks); left out: $(tr '\n' '|' < "$T/left-out")"
! grep -v '^#' "$script" | grep -q '/run/guard-contained' && pass "the script never makes that marker" || fail "the script names the marker"

# The workflow's jobs are the script's: its own, the one named checks standing
# for those of its matrix.
flow=$here/../../.github/workflows/linux-x86.yml
# job_of NAME: the lines of that job in the workflow.
job_of() { awk -v n="  $1:" '/^jobs:$/ { on = 1; next } on && /^  [a-z]/ { mine = $0 == n; next } on && mine' "$flow"; }
own_jobs=$(sed -n '/^jobs:$/,$p' "$flow" | sed -n 's/^  \([a-z][a-z-]*\):$/\1/p')
matrix=$(job_of checks | sed -n 's/^        job: \[\(.*\)\]$/\1/p' | tr -d ' ' | tr ',' '\n')
[ -n "$matrix" ] && [ "$( (printf '%s\n' "$own_jobs" | grep -v -x checks && printf '%s\n' "$matrix") | sort)" = "$(hc jobs | sort)" ] && pass "the workflow's jobs, its matrix's among them, are hosted-check.sh's" || fail "the workflow's jobs: $(echo $own_jobs), matrix: $(echo $matrix); hosted-check.sh's: $(hc jobs | tr '\n' ' ')"
bad=""
for j in $own_jobs; do
	named=$j
	[ "$j" != checks ] || named='"$JOB"'
	job_of "$j" | grep -q '^    timeout-minutes: [0-9][0-9]*$' || bad="$bad|$j has no time limit"
	[ "$(job_of "$j" | sed '/^ *#/d; /^ *$/d' | tail -n 2)" = "        if: always()
        run: sh scripts/linux/hosted-check.sh summary $named" ] || bad="$bad|$j does not end in its summary"
done
job_of checks | grep -q '^      fail-fast: false$' || bad="$bad|a job's failure cancels the others"
[ -z "$bad" ] && pass "each of its jobs has a time limit and ends in its summary whatever failed, and none cancels another" || fail "the workflow: $bad"
said=$(sed -n '/^# Left out: /,/[.]/p' "$flow" | sed 's/^# //; s/^Left out: //; s/[.].*//' | tr ',' ' ' | tr ' ' '\n' | grep -v -x -e and -e '' | sort)
[ "$said" = "$(sed 's/:.*//' "$T/left-out" | sort)" ] && ! grep -q 'guard-contained' "$flow" && pass "its heading names each check left out, and it marks no machine as contained" || fail "the heading names: $(echo $said)"

# A check added to release-check.sh alone is run.
mkdir "$T/copy"
cp "$script" "$T/copy/hosted-check.sh"
sed 's/^tripwire:[0-9]*$/&\
brandnew:12/' "$release" > "$T/copy/release-check.sh"
TMPDIR=$T sh "$T/copy/hosted-check.sh" checks rest | grep -q -x brandnew && [ "$(sh "$T/copy/hosted-check.sh" least brandnew)" = 12 ] && pass "a check added to release-check.sh is the last job's, held to its floor" || fail "a new check is not run"

# Floors are release-check.sh's, but outside's, by one, where its restart is left out.
bad=""
for c in $all; do
	want=$(floor "$c")
	[ "$(hc least "$c")" = "${want:-1}" ] || bad="$bad $c"
done
[ -z "$bad" ] && [ "$(OUTSIDE_NO_RESTART=1 hc least outside)" = "$(($(floor outside) - 1))" ] && [ "$(OUTSIDE_NO_RESTART=1 hc least install)" = "$(floor install)" ] && pass "every floor is release-check.sh's own, and outside's one less only where its restart is left out" || fail "floors:$bad"

# What changes the machine refuses any that is not GitHub's.
mkdir "$T/bin"
cat > "$T/bin/sudo" << 'EOF'
#!/bin/sh
echo "$*" >> "$STUB/calls"
while [ $# -gt 0 ]; do
	case $1 in
	env) exec "$@" ;;
	bash)
		[ "$3" != status ] || cat "$STUB/breaker"
		exit 0
		;;
	esac
	shift
done
EOF
chmod 755 "$T/bin/sudo"
: > "$T/calls"
bad=""
for how in "GITHUB_ACTIONS= RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=Linux" "GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted RUNNER_OS=Linux" "GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=macOS"; do
	for what in as-shipped ready "run rest"; do
		# shellcheck disable=SC2086
		env $how STUB="$T" PATH="$T/bin:$PATH" RUNNER_TEMP="$T" sh "$script" $what > "$T/o" 2>&1 && bad="$bad|$how $what"
		grep -q "only on GitHub's own" "$T/o" || bad="$bad|$how $what said nothing"
	done
done
[ -z "$bad" ] && [ ! -s "$T/calls" ] && pass "as-shipped, ready and run refuse a machine that is not GitHub's hosted Linux one, before any sudo" || fail "refusals: $bad; $(head -n 3 "$T/calls")"

# run: a stand-in tree whose release-check.sh says what it is told.
mkdir -p "$T/tree/scripts/linux" "$T/said"
cat > "$T/tree/scripts/linux/release-check.sh" << 'EOF'
#!/bin/sh
d=$(dirname "$0")/../../../said
echo "$2 least=$GUARD_LEAST norestart=$OUTSIDE_NO_RESTART secret=${SECRET:-none}" >> "$d/../ran"
if [ -f "$d/$2" ]; then cat "$d/$2"; else echo "result: pass $2: $GUARD_LEAST passed, 0 failed, at least $GUARD_LEAST expected"; fi
[ ! -f "$d/$2.rc" ] || exit "$(cat "$d/$2.rc")"
EOF
printf '0 watch: pid 1\n' > "$T/breaker"
printf 'model name\t: Stand-in Processor\n' > "$T/cpuinfo"
# go TAG JOB [NAME=VALUE...]: run, then summary, with a folder of their own.
go() {
	G=$T/$1
	go_job=$2
	shift 2
	mkdir "$G"
	: > "$T/ran"
	env "$@" SECRET=seen GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=Linux STUB="$T" PATH="$T/bin:$PATH" RUNNER_TEMP="$G" GUARD_SRC="$T/tree" sh "$script" run "$go_job" > "$G/run.txt" 2>&1
	rc=$?
	env "$@" RUNNER_TEMP="$G" GUARD_CPUINFO="$T/cpuinfo" GITHUB_STEP_SUMMARY="$G/page.md" sh "$script" summary "$go_job" > "$G/summary.txt" 2>&1
	src=$?
}
says() { grep -q -- "$1" "$G/summary.txt"; }

go green outside OUTSIDE_NO_RESTART=1
[ "$rc:$src" = 0:0 ] && [ "$(sed 's/ .*//' "$T/ran")" = "$(hc checks outside)" ] && pass "every check passing: each run once, in order, exit 0" || fail "green: $rc $src: $(cat "$G/run.txt" | tail -n 5)"
grep -q "^outside least=$(($(floor outside) - 1)) norestart=1 secret=none$" "$T/ran" && grep -q "^install least=$(floor install) " "$T/ran" && pass "each is given its floor and the restart's word, and nothing else of the job's environment" || fail "given: $(cat "$T/ran")"
says "$(uname -r) $(uname -m), Stand-in Processor" && says "^| outside | pass | $(($(floor outside) - 1)) | 0 | [0-9]* |" && says '^Held to a case fewer .* outside, ' && [ "$(grep -c ': it runs only in a machine' "$G/summary.txt")" = "$(grep -c . "$T/left-out")" ] && cmp -s "$G/summary.txt" "$G/page.md" && pass "the summary has the kernel, the processor, each check's counts and time, the fewer cases and every check left out, and is the job's page" || fail "summary: $(cat "$G/summary.txt")"

echo "FAIL: a case
result: FAIL session: 3 passed, 1 failed, at least 251 expected; exit 1" > "$T/said/session"
echo 1 > "$T/said/session.rc"
go red outside
[ "$rc:$src" = 1:1 ] && says '^| session | FAIL | 3 | 1 |' && says '^| left | pass |' && grep -q '^FAIL: a case$' "$G/run.txt" && pass "a check that fails fails the job, stops none after it, and its failure is shown" || fail "red: $rc $src: $(cat "$G/summary.txt")"
echo "result: pass session: 251 passed, 0 failed, at least 251 expected" > "$T/said/session"
go lying outside
[ "$rc:$src" = 1:1 ] && says '^| session | FAIL |' && pass "a pass said with an exit that is not 0 is a failure" || fail "lying: $rc $src"
echo 0 > "$T/said/session.rc"
echo "pass: and then it stopped" > "$T/said/session"
go cut-short outside
[ "$rc:$src" = 1:1 ] && says 'no result line, exit 0' && pass "no result line is a failure" || fail "cut short: $rc $src"
echo "result: skip session: not here" > "$T/said/session"
go skipped outside
[ "$rc:$src" = 1:1 ] && says '^| session | FAIL |' && pass "a check that skips itself is no pass" || fail "skipped: $rc $src"
echo "result: pass session: 251 passed, 0 failed, at least 251 expected" > "$T/said/session"

echo "result: FAIL build: the release build failed" > "$T/said/build"
go unbuilt outside
[ "$rc:$src" = 1:1 ] && [ "$(sed 's/ .*//' "$T/ran" | tr '\n' ' ')" = "build left " ] && says '^| outside | FAIL .*not run: the build failed' && pass "a failed build: nothing but left runs after it, and each is a failure" || fail "unbuilt: $rc $src: $(cat "$T/ran")"
echo "result: pass build: built" > "$T/said/build"

printf '0 watch: pid 1\n30 STALLED: probe 4 gave no answer in 30s\n' > "$T/breaker"
go stalled outside
[ "$rc:$src" = 1:1 ] && says '^| stall-breaker | FAIL |' && pass "a stall the stall-breaker ended fails the job" || fail "stalled: $rc $src"
: > "$T/breaker"
go unwatched outside
[ "$rc:$src" = 1:1 ] && pass "no stall-breaker watching fails the job" || fail "unwatched: $rc $src"

# watched, which the package job's own steps ask.
asks_watched() {
	env GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=Linux STUB="$T" PATH="$T/bin:$PATH" RUNNER_TEMP="$T" GUARD_SRC="$T/tree" sh "$script" watched > "$T/watched.txt" 2>&1
}
printf '0 watch: pid 1\n' > "$T/breaker"
asks_watched && pass "watched: a stall-breaker with nothing to end" || fail "watched, quiet: $(cat "$T/watched.txt")"
printf '0 watch: pid 1\n30 STALLED: probe 4 gave no answer in 30s\n' > "$T/breaker"
asks_watched && fail "watched: a stall passed" || pass "watched: a stall is a failure"

# The jobs whose own steps run their checks.
mkdir "$T/own"
own() { env RUNNER_TEMP="$T/own" GUARD_CPUINFO="$T/none" sh "$script" "$@"; }
own summary package > "$T/o" 2>&1
[ $? = 1 ] && [ "$(grep -c 'did not run' "$T/o")" = 2 ] && grep -q 'processor not known' "$T/o" && pass "a job that ended before its checks: each said not to have run, exit 1" || fail "own, none: $(cat "$T/o")"
own row deb pass 36 0 9 "a | b"
own row deb-life pass 113 0 346
own summary package > "$T/o" 2>&1
[ $? = 0 ] && grep -q '^| deb | pass | 36 | 0 | 9 | a / b |$' "$T/o" && ! grep -q 'did not run' "$T/o" && pass "rows its steps give are its summary" || fail "own: $(cat "$T/o")"
own nonsense > "$T/o" 2>&1
[ $? = 2 ] && grep -q '^hosted-check.sh run JOB' "$T/o" && pass "a word it does not know: the usage, exit 2" || fail "usage: $(cat "$T/o")"

echo "test-hosted-check: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
