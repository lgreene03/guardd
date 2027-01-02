#!/bin/sh
# Host test of scripts/affected-checks.sh. It builds a small repository of
# its own, with the two release checks copied in and stand-in check
# scripts, helpers, crates and documents, commits one change at a time on a
# branch from a base, and compares what affected-checks.sh prints with what
# the rules say. Then a few cases against a copy of the real scripts, for
# facts that hold of the real tree. It runs only git and the script; nothing
# here starts a VM, runs guardd or makes an Endpoint Security client.
#
# Usage: sh scripts/test-affected-checks.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/.." && pwd -P)
AC=$here/affected-checks.sh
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

T=$(mktemp -d "${TMPDIR:-/tmp}/test-affected-checks.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-affected-checks: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ ! -f "$AC" ]; then
	fail "affected-checks.sh is not beside this test, at $AC"
	echo "test-affected-checks: $passes passed, $fails failed"
	exit 1
fi

g() { git -C "$R" -c user.name=test -c user.email=test@test.invalid -c commit.gpgsign=false "$@"; }
# mk PATH LINE...: PATH in the repository, holding the lines given.
mk() {
	mk_p=$R/$1
	shift
	mkdir -p "$(dirname "$mk_p")"
	printf '%s\n' "$@" > "$mk_p"
}

# The synthetic repository.
R=$T/repo
mkdir -p "$R/scripts/vm" "$R/scripts/linux"
git init -q "$R"
cp "$root/scripts/vm/release-check.sh" "$R/scripts/vm/release-check.sh"
cp "$root/scripts/linux/release-check.sh" "$R/scripts/linux/release-check.sh"
# macOS: check scripts naming guest helpers, a comment that names one and
# does not count, a check that runs another's script, an experiment's
# helper, a helper nothing names, and a top-level script a check runs.
mk scripts/vm/tokens-check.sh 'g "sh $guest/tokens.sh"' 'sh "$here/sync.sh"'
mk scripts/vm/codex-check.sh 'g "sh $guest/tokens.sh codex"'
mk scripts/vm/service-check.sh '# unlike guest/tokens.sh, this one starts the daemon' 'g "sh $guest/service.sh"'
mk scripts/vm/realwork-suite.sh 'g "sh $guest/e2-case.sh"' 'python3 scripts/count-log.py "$out"'
mk scripts/vm/boundary-check.sh '[ -z "${BOUNDARY_SUITE:-}" ] || sh scripts/vm/realwork-suite.sh "$vm" "$out/suite"'
mk scripts/vm/diagnose-check.sh 'g "sh $guest/diagnose.sh"'
mk scripts/vm/attack-check.sh 'g "sh $guest/attack.sh $step"'
mk scripts/vm/sync.sh 'rsync -a . "$dest"'
mk scripts/vm/e12-run.sh 'g "sh $guest/e12-case.sh"'
mk scripts/vm/README.md 'Every script: tokens.sh, orphan.sh, e12-case.sh.'
mk scripts/vm/guest/tokens.sh 'python3 "$here/stand-in-api.py" &'
mk scripts/vm/guest/stand-in-api.py 'print("stand-in")'
mk scripts/vm/guest/service.sh '. "$(dirname "$0")/slot.sh"' 'echo service'
mk scripts/vm/guest/e2-case.sh 'echo case'
mk scripts/vm/guest/diagnose.sh 'echo diagnose'
mk scripts/vm/guest/attack.sh 'echo attack'
mk scripts/vm/guest/e12-case.sh 'echo e12'
mk scripts/vm/guest/orphan.sh 'echo nobody names me'
mk scripts/count-log.py 'print(0)'
mk scripts/docs-site.py 'print(1)'
# Two checks run by hand, one with a helper of its own; the third BY_HAND
# names is not here, as it is not yet in the real tree.
mk scripts/vm/broker-check.sh 'g "sh $guest/broker.sh attack"'
mk scripts/vm/broker-answer-check.sh 'g "sh $guest/broker-answer.sh cases"'
mk scripts/vm/guest/broker.sh 'echo broker'
mk scripts/vm/guest/broker-answer.sh 'echo answer'
# A fourth, the handover check, with a helper of its own and the slot helper
# that it and service.sh source.
mk scripts/vm/handover-check.sh 'g "sh $guest/handover.sh peer"'
mk scripts/vm/guest/handover.sh '. "$(dirname "$0")/slot.sh"' 'echo handover'
mk scripts/vm/guest/slot.sh 'guard_label() { echo local.guard.guardd; }'
# Linux: a check's script, daemon-check.sh's helper, outside-check.sh's
# helper, the stall-breaker and its test, the stand-in npm package the CI
# harness copies and one nothing copies, the CI harness and the action.
mk scripts/linux/cli-check.sh 'echo cli' 'python3 "$SRC/scripts/linux/standin-notes.py" &'
mk scripts/linux/standin-notes.py '"""A stand-in notification service for scripts/linux/cli-check.sh."""' 'print("notes")'
mk scripts/linux/busproxy-check.sh 'python3 "$SRC/scripts/linux/standin-notes.py" &'
mk scripts/linux/daemon-check.sh 'cc -o "$T/cred-guard" "$SRC/scripts/linux/cred-guard.c"'
mk scripts/linux/cred-guard.c 'int main(void) { return 0; }'
mk scripts/linux/outside-check.sh 'python3 "$SRC/scripts/linux/outside-probe.py"'
mk scripts/linux/outside-probe.py 'print("probe")'
mk scripts/linux/stall-breaker.sh 'echo watching'
mk scripts/linux/test-stall-breaker.sh 'python3 "$SRC/scripts/linux/stall-standin.py"'
mk scripts/linux/stall-standin.py 'print("stall")'
mk scripts/linux/standin/npm/package.json '{}'
mk scripts/linux/standin/cargo/Cargo.toml '[package]'
mk scripts/ci-harness/run-job.sh 'cp -R "$SRC/scripts/linux/standin/npm" "$app/standin-npm"' 'node "$STAGE/harness/runner.js"'
mk scripts/ci-harness/runner.js "const job = require('./lib/job')"
mk scripts/ci-harness/lib/job.js 'module.exports = {}'
mk scripts/ci-harness/jobs/ordinary.json '{}'
mk scripts/ci-harness/jobs/self-hosted.json '{}'
mk scripts/ci-harness/test/job.test.js "require('../lib/job')"
mk action/main.js "require('./lib/x')"
mk action/lib/x.js 'module.exports = {}'
mk action/test/x.test.js "require('../lib/x')"
mk action/README.md 'The action.'
mk action/test.sh 'node --test'
# Packaging, the app, the crates, the corpus, documents and the root files.
mk packaging/guard-setup.sh 'echo install'
mk packaging/make-payload.sh 'sh app/build.sh'
mk packaging/test-setup.sh 'echo host test'
mk packaging/test-make-payload.sh 'echo host test'
mk packaging/README.md 'Packaging.'
mk packaging/linux/build-deb.sh 'echo deb'
mk packaging/linux/test-guard-setup.sh 'echo host test'
mk packaging/linux/deb/postinst 'echo postinst'
for c in model dlog lineage policy launcher control sockets guard linux-client git-credential-guard es-client xpc ssh-agent marker corpus analyse broker guard-cred broker-wire handover; do
	mk "crates/$c/src/lib.rs" "// $c"
done
mk crates/control/src/broker.rs '// guardd answer to guard-broker'
mk crates/control/src/slot.rs '// the slots'
mk crates/model/src/slot.rs '// a slot'
mk crates/sockets/src/serve.rs '// the slot folders'
mk crates/es-client/src/shadow.rs '// the handover loop'
mk crates/es-client/src/es.rs '// the daemon'
mk crates/es-client/src/cli.rs '// the flags'
mk crates/es-client/src/worker.rs '// a worker'
mk crates/es-client/src/commands.rs '// what a command does'
mk crates/linux-client/src/commands.rs '// what a command does'
mk crates/policy/src/tools.rs '// the names'
mk crates/policy/src/commands/acts.rs '// the acts'
mk crates/policy/tests/fuzz.rs '// a test'
mk crates/guard/src/words.rs '// one' '// two'
mk crates/guard/src/linux.rs 'let doc = include_str!("../../../docs/linux-bpf-next.md");'
mk corpus/cases/a.json '{}'
mk app/Sources/main.swift '// app'
mk app/Tests/t.swift '// app test'
mk app/test.sh 'echo app test'
mk app/build.sh 'swiftc Sources/main.swift'
mk docs/testing.md 'Testing.'
mk docs/linux-bpf-next.md 'BPF.'
mk results/r/note.md 'A result.'
mk testdata/recorded/r/log.jsonl '{}'
mk proposal/p.txt 'A proposal.'
mk CHANGELOG.md 'Changes.'
mk README.md 'Guard.'
mk Cargo.toml '[workspace]'
mk Cargo.lock '# lock'
mk .github/workflows/linux-x86.yml 'on: push'
mk .github/workflows/ci.yml 'on: workflow_dispatch'
g add -A
g commit -q -m base
g tag base

# The names each release check gives its checks, read here apart from the
# script under test.
MAC_ALL=$(sed -n 's/^run \([a-z0-9]*\) sh scripts\/vm\/.*/\1/p' "$R/scripts/vm/release-check.sh" | tr '\n' ' ' | sed 's/ $//')
LINUX_ALL=$(sed -n '/^CHECKS="$/,/^"$/p' "$R/scripts/linux/release-check.sh" | sed -n 's/^\([a-z0-9][a-z0-9-]*\).*/\1/p' | tr '\n' ' ' | sed 's/ $//')
CI_ALL=$(printf '%s\n' $LINUX_ALL | grep '^ci-' | tr '\n' ' ' | sed 's/ $//')
PROTO="bind closed selfprotect lineage sshagent persist reads attackcred attackpersist rootsession left"
[ -n "$MAC_ALL" ] && [ -n "$LINUX_ALL" ] && [ -n "$CI_ALL" ] || fail "the release checks' names could not be read: mac \"$MAC_ALL\", linux \"$LINUX_ALL\""

# change NAME PATH...: a branch NAME from base on which each PATH gets a
# line more, or is made; LINE says the line.
LINE="# changed"
change() {
	ch_name=$1
	shift
	g checkout -q -b "$ch_name" base
	for ch_p in "$@"; do
		mkdir -p "$(dirname "$R/$ch_p")"
		echo "$LINE" >> "$R/$ch_p"
	done
	g add -A
	g commit -q -m "$ch_name"
	g checkout -q base
}
# affected ARG...: the script, run in the repository; sets rc, and the
# lines it printed for each platform and the notes.
affected() {
	(cd "$R" && sh "$AC" "$@") > "$T/out.txt" 2> "$T/err.txt"
	rc=$?
	linux=$(sed -n 's/^linux: //p' "$T/out.txt")
	macos=$(sed -n 's/^macos: //p' "$T/out.txt")
	x86=$(sed -n 's/^x86: //p' "$T/out.txt")
	hand=$(sed -n 's/^by hand: //p' "$T/out.txt")
	notes=$(grep '^note: ' "$T/out.txt")
}
# expect DESCRIPTION LINUX MACOS X86: the three lines are as given.
expect() {
	if [ "$rc" = 0 ] && [ "$linux" = "$2" ] && [ "$macos" = "$3" ] && [ "$x86" = "$4" ]; then
		pass "$1"
	else
		fail "$1: exit $rc; linux \"$linux\", macos \"$macos\", x86 \"$x86\"; $(cat "$T/out.txt" "$T/err.txt" | tr '\n' '|')"
	fi
}
noted() { printf '%s\n' "$notes" | grep -F -q -- "$1"; }
# expect_hand DESCRIPTION LINUX MACOS X86 HAND: as expect, and the checks
# run by hand as given.
expect_hand() {
	if [ "$hand" = "$5" ]; then
		expect "$@"
	else
		fail "$1: by hand \"$hand\"; $(cat "$T/out.txt" "$T/err.txt" | tr '\n' '|')"
	fi
}
BROKER_ALL="scripts/vm/broker-check.sh scripts/vm/broker-answer-check.sh scripts/vm/broker-serve-check.sh"
HANDOVER=scripts/vm/handover-check.sh
ACTION=action/test.sh

# Usage and a base git does not know: exit 2, said on standard error.
affected
[ "$rc" = 2 ] && grep -q "^usage: " "$T/err.txt" && pass "no BASE: a usage, exit 2" || fail "no BASE: exit $rc: $(cat "$T/err.txt")"
affected no-such-commit
[ "$rc" = 2 ] && grep -q "no-such-commit" "$T/err.txt" && pass "a BASE git does not know: refused by name, exit 2" || fail "bad BASE: exit $rc: $(cat "$T/err.txt")"
affected base HEAD extra
[ "$rc" = 2 ] && pass "three arguments: a usage, exit 2" || fail "three arguments: exit $rc"

# Documents and results reach nothing.
change docs docs/testing.md results/r/note.md testdata/recorded/r/log.jsonl proposal/p.txt CHANGELOG.md README.md scripts/vm/README.md action/README.md packaging/README.md
affected base docs
expect_hand "documents and results only: no check, no x86_64 run, none by hand" none none no none
[ -z "$notes" ] && pass "documents only: no note" || fail "documents only: notes: $notes"
change docread docs/linux-bpf-next.md
affected base docread
expect "a document a crate's tests read: still no check" none none no
noted "docs/linux-bpf-next.md" && noted "crates/guard" && pass "a document a crate reads: a note names the crate" || fail "document read: notes: $notes"

# A check's own script, a guest helper, one helper through another, and a
# check that runs another's script.
change maccheck scripts/vm/diagnose-check.sh
affected base maccheck
expect "scripts/vm/diagnose-check.sh: diagnose alone" none diagnose no
change helper scripts/vm/guest/tokens.sh
affected base helper
expect "guest/tokens.sh: tokens and codex, which run it, and not service, whose comment names it" none "tokens codex" no
change helper2 scripts/vm/guest/stand-in-api.py
affected base helper2
expect "guest/stand-in-api.py, which guest/tokens.sh runs: tokens and codex" none "tokens codex" no
change suite scripts/vm/realwork-suite.sh
affected base suite
expect "realwork-suite.sh, which boundary-check.sh can run: realwork and boundary" none "realwork boundary" no
change toplevel scripts/count-log.py
affected base toplevel
expect "scripts/count-log.py, which realwork-suite.sh runs: realwork and boundary" none "realwork boundary" no
change attackhelper scripts/vm/guest/attack.sh
affected base attackhelper
expect "guest/attack.sh, which attack-check.sh runs for both of its release check names: attackcred and attackpersist" none "attackcred attackpersist" no

# Scripts the release checks never run reach nothing, and say why.
change experiment scripts/vm/guest/e12-case.sh
affected base experiment
expect "an experiment's helper: no check" none none no
noted "scripts/vm/guest/e12-case.sh" && noted "scripts/vm/e12-run.sh" && pass "an experiment's helper: the note names who runs it" || fail "experiment: notes: $notes"
change orphan scripts/vm/guest/orphan.sh scripts/docs-site.py
affected base orphan
expect "helpers nothing names: no check" none none no
noted "scripts/vm/guest/orphan.sh" && noted "scripts/docs-site.py" && pass "helpers nothing names: a note for each" || fail "orphan: notes: $notes"

# Linux: a check's script, a helper daemon-check.sh builds, the CI
# harness, a job, the stand-in npm package, the action, their host tests.
change linuxcheck scripts/linux/cli-check.sh
affected base linuxcheck
expect "scripts/linux/cli-check.sh: cli alone, not busproxy, whose stand-in's docstring names it" cli none yes
change standin scripts/linux/standin-notes.py
affected base standin
expect "a stand-in two checks run: both" "cli busproxy" none yes
change protohelper scripts/linux/cred-guard.c
affected base protohelper
expect "cred-guard.c, which daemon-check.sh builds: its steps and left" "$PROTO" none yes
change outsidehelper scripts/linux/outside-probe.py
affected base outsidehelper
expect "outside-probe.py: outside alone" outside none yes
change cilib scripts/ci-harness/lib/job.js
affected base cilib
expect_hand "the CI harness's lib/job.js: every CI job, and the action's and the harness's own tests by hand" "$CI_ALL" none yes "$ACTION"
change cijob scripts/ci-harness/jobs/ordinary.json
affected base cijob
expect "the job ordinary.json: ci-ordinary alone" ci-ordinary none yes
change npm scripts/linux/standin/npm/package.json
affected base npm
expect "the stand-in npm package run-job.sh copies: every CI job" "$CI_ALL" none yes
change cargostandin scripts/linux/standin/cargo/Cargo.toml
affected base cargostandin
expect "a stand-in package nothing the release check runs names: no check" none none no
change action action/lib/x.js
affected base action
expect_hand "the action's lib/x.js: every CI job, and the action's and the harness's own tests by hand" "$CI_ALL" none yes "$ACTION"
change actiontest action/test/x.test.js
affected base actiontest
expect_hand "a test of the action's: no check, and the tests by hand" none none no "$ACTION"
change actionrunner action/test.sh
affected base actionrunner
expect_hand "action/test.sh itself: no check, and itself by hand" none none no "$ACTION"
change hosttests scripts/ci-harness/test/job.test.js action/test/x.test.js packaging/linux/test-guard-setup.sh packaging/test-setup.sh packaging/test-make-payload.sh app/Tests/t.swift app/test.sh scripts/vm/test-handover-early.sh scripts/vm/test-release-check.sh
affected base hosttests
expect "host tests of the harness, the action, the installers, the payload build and the app: no check" none none no
change payloadtest packaging/test-make-payload.sh
affected base payloadtest
expect "the payload build's own host test alone: no check" none none no
change breakertest scripts/linux/test-stall-breaker.sh scripts/linux/stall-standin.py
affected base breakertest
expect "the stall-breaker's own test and stand-in: no check" none none no

# What every check of a platform runs.
change breaker scripts/linux/stall-breaker.sh
affected base breaker
expect "the stall-breaker, which watches the whole run: every Linux check, and the x86_64 run, which starts it" "$LINUX_ALL" none yes
LINE=true
change drivers scripts/vm/release-check.sh scripts/linux/release-check.sh
LINE="# changed"
affected base drivers
expect "both release checks themselves: every check of each" "$LINUX_ALL" "$MAC_ALL" yes
change deb packaging/linux/build-deb.sh packaging/linux/deb/postinst
affected base deb
expect "packaging/linux, which the package is built from: every Linux check, and the x86_64 run, which builds it" "$LINUX_ALL" none yes
change macpkg packaging/guard-setup.sh
affected base macpkg
expect_hand "packaging/guard-setup.sh: every macOS check, and the broker's and the handover check by hand" none "$MAC_ALL" no "$BROKER_ALL $HANDOVER"
change app app/Sources/main.swift
affected base app
expect "the app: every macOS check" none "$MAC_ALL" no

# The crates, by platform.
change esclient crates/es-client/src/lib.rs
affected base esclient
expect "crates/es-client: every macOS check, no x86_64 run" none "$MAC_ALL" no
change linuxclient crates/linux-client/src/lib.rs
affected base linuxclient
expect "crates/linux-client: every Linux check and the x86_64 run" "$LINUX_ALL" none yes
change shared crates/policy/src/lib.rs
affected base shared
expect "crates/policy, which both build: every check of both, and x86_64" "$LINUX_ALL" "$MAC_ALL" yes
change xpc crates/xpc/src/lib.rs
affected base xpc
expect "crates/xpc, macOS's alone: every macOS check" none "$MAC_ALL" no
change helpercrate crates/git-credential-guard/src/lib.rs
affected base helpercrate
expect "crates/git-credential-guard, Linux's alone: every Linux check and x86_64" "$LINUX_ALL" none yes
change corpus crates/corpus/src/lib.rs corpus/cases/a.json
affected base corpus
expect "crates/corpus and the corpus: realwork alone" none realwork no
change analyse crates/analyse/src/lib.rs
affected base analyse
expect "crates/analyse: Linux's clippy and tests, which build guard's tests, and x86_64" "clippy tests" none yes
noted "crates/analyse" && pass "crates/analyse: a note says why" || fail "analyse: notes: $notes"
# Files that reach less than their crate.
TOLD_L="build clippy tests session cli left programs"
TOLD_M="boundary terminal programs"
sorted() { printf '%s\n' $1 | sort | tr '\n' ' '; }
expect_set() { # what, linux, macos, x86: the same checks, in whatever order
	if [ "$(sorted "$linux")" = "$(sorted "$2")" ] && [ "$(sorted "$macos")" = "$(sorted "$3")" ] && [ "$x86" = "$4" ]; then pass "$1"; else fail "$1: linux \"$linux\", macos \"$macos\", x86 $x86"; fi
}
change toldfiles crates/policy/src/tools.rs crates/policy/src/commands/acts.rs
affected base toldfiles
expect_set "R-103's own files: its check and those of a session" "$TOLD_L" "$TOLD_M" yes
change toldlinux crates/linux-client/src/commands.rs
affected base toldlinux
expect_set "R-103's file in linux-client: Linux's alone" "$TOLD_L" none yes
change toldmac crates/es-client/src/commands.rs
affected base toldmac
expect_set "R-103's file in es-client: macOS's alone" none "$TOLD_M" no
change toldwith crates/policy/src/tools.rs crates/policy/src/lib.rs
affected base toldwith
expect "one of R-103's files with another of its crate's: every check" "$LINUX_ALL" "$MAC_ALL" yes
change cratetest crates/policy/tests/fuzz.rs
affected base cratetest
expect "a crate's own tests: Linux's clippy and tests" "clippy tests" none yes
# rewrite BRANCH PATH EXPRESSION: BRANCH, whose one change is PATH through sed.
rewrite() {
	g checkout -q -b "$1" base
	sed "$3" "$R/$2" > "$T/rewritten"
	cat "$T/rewritten" > "$R/$2"
	g commit -q -a -m "$1"
}
rewrite wordsadded crates/guard/src/words.rs '1a\
// between'
affected base wordsadded
expect_set "words added to words.rs: as R-103's files" "$TOLD_L" "$TOLD_M" yes
rewrite wordschanged crates/guard/src/words.rs 's/two/three/'
affected base wordschanged
expect "a word changed in words.rs: every check" "$LINUX_ALL" "$MAC_ALL" yes
rewrite floor scripts/linux/release-check.sh 's/^programs:[0-9]*$/programs:999/'
affected base floor
expect "one check's floor alone: that check" programs none yes
rewrite floorandmore scripts/linux/release-check.sh 's/^programs:[0-9]*$/programs:999/; $a\
true'
affected base floorandmore
expect "a floor and a line of code: every Linux check" "$LINUX_ALL" none yes
rewrite remark scripts/vm/release-check.sh '2a\
# a remark'
affected base remark
expect "a comment alone in a release check: no check" none none no
change newcrate crates/newcrate/src/lib.rs
affected base newcrate
expect "a crate the table does not know: every check of both, and x86_64" "$LINUX_ALL" "$MAC_ALL" yes
noted "crates/newcrate" && pass "an unknown crate: a note says so" || fail "new crate: notes: $notes"
change rootfiles Cargo.lock
affected base rootfiles
expect "Cargo.lock: every check of both, and x86_64" "$LINUX_ALL" "$MAC_ALL" yes

# The credential broker's checks, run by hand: reached by its crates, the
# broker files of control, the installer and the payload, and by each
# check's own script and helpers; a check not yet at HEAD is named, with a
# note.
change brokercrates crates/broker/src/lib.rs crates/guard-cred/src/lib.rs
affected base brokercrates
expect_hand "crates/broker and guard-cred: no release check, every broker check by hand" none none no "$BROKER_ALL"
noted "scripts/vm/broker-serve-check.sh is reached, but HEAD has no such script yet" && ! noted "crates/broker" \
	&& pass "a check run by hand that HEAD lacks: a note says so; the crates have rows" || fail "brokercrates: notes: $notes"
change brokerwire crates/broker-wire/src/lib.rs
affected base brokerwire
expect_hand "crates/broker-wire, which guardd builds: every macOS check, and every broker check by hand" none "$MAC_ALL" no "$BROKER_ALL"
change controlbroker crates/control/src/broker.rs
affected base controlbroker
expect_hand "control's broker.rs: control's row, and every broker check by hand" "$LINUX_ALL" "$MAC_ALL" yes "$BROKER_ALL"
change controlother crates/control/src/lib.rs
affected base controlother
expect_hand "control's other files: control's row alone" "$LINUX_ALL" "$MAC_ALL" yes none
change brokerhelper scripts/vm/guest/broker.sh
affected base brokerhelper
expect_hand "guest/broker.sh, which broker-check.sh runs: broker-check.sh alone" none none no scripts/vm/broker-check.sh
change brokerscript scripts/vm/broker-answer-check.sh
affected base brokerscript
expect_hand "broker-answer-check.sh itself: it alone" none none no scripts/vm/broker-answer-check.sh

# The handover check, run by hand, which release-check.sh takes only when it
# is named: reached by its crate, the daemon's slot and shadow code, the files
# that name a slot's program, job and sockets, the installer, and its own
# scripts and the slot helper they source; and never by a platform's `all`.
change handovercrate crates/handover/src/lib.rs
affected base handovercrate
expect_hand "crates/handover, which guardd builds: every macOS check, and the handover check by hand" none "$MAC_ALL" no "$HANDOVER"
for hf in shadow es cli; do
	change "hand-$hf" "crates/es-client/src/$hf.rs"
	affected base "hand-$hf"
	expect_hand "es-client's $hf.rs: every macOS check, and the handover check by hand" none "$MAC_ALL" no "$HANDOVER"
done
change hand-plist crates/es-client/guardd-Info.plist
affected base hand-plist
expect_hand "guardd's Info.plist: every macOS check, and the handover check by hand" none "$MAC_ALL" no "$HANDOVER"
change hand-payload packaging/make-payload.sh
affected base hand-payload
expect_hand "packaging/make-payload.sh, which makes guardd's bundle: every macOS check, and the broker's and the handover check by hand" none "$MAC_ALL" no "$BROKER_ALL $HANDOVER"
change esother crates/es-client/src/worker.rs
affected base esother
expect_hand "es-client's other files: es-client's row alone, nothing by hand" none "$MAC_ALL" no none
for hf in control/src/slot model/src/slot sockets/src/serve; do
	change "hand-$(echo "$hf" | tr / -)" "crates/$hf.rs"
	affected base "hand-$(echo "$hf" | tr / -)"
	expect_hand "crates/$hf.rs: its crate's row, and the handover check by hand" "$LINUX_ALL" "$MAC_ALL" yes "$HANDOVER"
done
change handovercheck scripts/vm/handover-check.sh
affected base handovercheck
expect_hand "handover-check.sh itself: it alone, and no release check" none none no "$HANDOVER"
change handoverhelper scripts/vm/guest/handover.sh
affected base handoverhelper
expect_hand "guest/handover.sh, which handover-check.sh runs: it alone, and no release check" none none no "$HANDOVER"
change slothelper scripts/vm/guest/slot.sh
affected base slothelper
expect_hand "guest/slot.sh, which service.sh and handover.sh source: service, and the handover check by hand" none service no "$HANDOVER"
case " $MAC_ALL " in *" handover "*) fail "handover is a release check's check, so a platform's all would take it" ;; *) pass "the handover check is in neither release check's list, so no all reaches it" ;; esac
g checkout -q brokercrates
affected --explain base
grep -q "^explain: crates/broker/src/lib.rs: linux none; macos none; x86 no; by hand $BROKER_ALL$" "$T/out.txt" \
	&& grep -q "^explain: crates/guard-cred/src/lib.rs: linux none; macos none; x86 no; by hand $BROKER_ALL$" "$T/out.txt" \
	&& pass "--explain: a path a check run by hand reaches says so" || fail "explain by hand: $(tr '\n' '|' < "$T/out.txt")"
g checkout -q base

# GitHub's workflows, and a path no rule knows.
change x86flow .github/workflows/linux-x86.yml
affected base x86flow
expect "the x86_64 workflow: the x86_64 run alone" none none yes
change ciflow .github/workflows/ci.yml
affected base ciflow
expect "the host tests' workflow: nothing" none none no
change unknown weird/thing.txt
affected base unknown
expect "a path no rule knows: every check of both, and x86_64" "$LINUX_ALL" "$MAC_ALL" yes
noted "weird/thing.txt" && pass "an unknown path: a note says so" || fail "unknown: notes: $notes"

# A rename is both its paths: the check whose helper moved.
g checkout -q -b rename base
g mv scripts/vm/guest/service.sh scripts/vm/guest/service-steps.sh
mk scripts/vm/service-check.sh 'g "sh $guest/service-steps.sh"'
g add -A
g commit -q -m rename
g checkout -q base
affected base rename
expect "a helper renamed, its check changed with it: that check" none service no

# A mix: the union, in each release check's order.
change mixed docs/testing.md scripts/vm/diagnose-check.sh scripts/vm/guest/tokens.sh scripts/linux/cli-check.sh scripts/ci-harness/jobs/self-hosted.json
affected base mixed
expect "documents, two macOS scripts and two Linux ones: the union, in order" "ci-self-hosted cli" "tokens codex diagnose" yes

# HEAD by default, and --explain, which says what each path reached.
g checkout -q mixed
affected base
expect "HEAD by default" "ci-self-hosted cli" "tokens codex diagnose" yes
affected --explain base
grep -q "^explain: scripts/vm/diagnose-check.sh: linux none; macos diagnose; x86 no$" "$T/out.txt" && grep -q "^explain: docs/testing.md: linux none; macos none; x86 no$" "$T/out.txt" && [ "$linux" = "ci-self-hosted cli" ] && pass "--explain: a line for each path, the summary unchanged" || fail "explain: $(cat "$T/out.txt" | tr '\n' '|')"
g checkout -q base

# The real scripts, copied: facts of the real tree that the rules rest on.
R=$T/real
mkdir -p "$R"
git init -q "$R"
cp -R "$root/scripts" "$root/packaging" "$root/action" "$root/app" "$R/"
g add -A
g commit -q -m base
g tag base
MAC_REAL=$(sed -n 's/^run \([a-z0-9]*\) sh scripts\/vm\/.*/\1/p' "$R/scripts/vm/release-check.sh" | tr '\n' ' ' | sed 's/ $//')
change realdiagnose scripts/vm/diagnose-check.sh
affected base realdiagnose
case " $macos " in *" diagnose "*) [ "$linux" = none ] && [ "$x86" = no ] && pass "real tree: diagnose-check.sh reaches diagnose, and no Linux check" || fail "real diagnose: linux $linux, x86 $x86" ;; *) fail "real diagnose: macos \"$macos\"" ;; esac
change realtokens scripts/vm/guest/tokens.sh
affected base realtokens
ok=yes
for c in tokens codex history; do case " $macos " in *" $c "*) ;; *) ok=no ;; esac; done
[ "$ok" = yes ] && [ "$linux" = none ] && pass "real tree: guest/tokens.sh reaches tokens, codex and history, which run it" || fail "real tokens: macos \"$macos\", linux \"$linux\""
change realdaemon scripts/vm/guest/guard-daemon.sh
affected base realdaemon
ok=yes
for c in service realwork notices cycle tamper reports upgrade nettrace tokens codex history; do case " $macos " in *" $c "*) ;; *) ok=no ;; esac; done
[ "$ok" = yes ] && pass "real tree: guest/guard-daemon.sh reaches every check that installs through it" || fail "real guard-daemon: macos \"$macos\""
change realproto scripts/linux/daemon-check.sh
affected base realproto
ok=yes
for c in $PROTO; do case " $linux " in *" $c "*) ;; *) ok=no ;; esac; done
[ "$ok" = yes ] && [ "$macos" = none ] && pass "real tree: daemon-check.sh reaches its ten steps and left" || fail "real daemon check: linux \"$linux\", macos \"$macos\""
change realattack scripts/vm/guest/attack.sh
affected base realattack
[ "$macos" = "attackcred attackpersist" ] && [ "$linux" = none ] && [ "$x86" = no ] && pass "real tree: guest/attack.sh reaches attackcred and attackpersist alone" || fail "real attack: macos \"$macos\", linux \"$linux\", x86 $x86"
change realasker scripts/vm/guest/broker-asker.c
affected base realasker
case " $hand " in *" scripts/vm/broker-answer-check.sh "*) [ "$macos" = none ] && pass "real tree: guest/broker-asker.c reaches broker-answer-check.sh by hand, through broker-answer.sh" || fail "real asker: macos \"$macos\"" ;; *) fail "real asker: by hand \"$hand\"" ;; esac
change realhandover scripts/vm/guest/handover.sh
affected base realhandover
case " $hand " in *" $HANDOVER "*) [ "$macos" = none ] && pass "real tree: guest/handover.sh reaches handover-check.sh by hand, and no release check" || fail "real handover: macos \"$macos\"" ;; *) fail "real handover: by hand \"$hand\"" ;; esac
# The handover check's early case: its host test reaches no check and is not
# said to be a script nothing runs, as a host test is known; its guest helpers
# reach the handover check by hand and no release check.
change realearlytest scripts/vm/test-handover-early.sh
affected base realearlytest
expect "real tree: the early case's host test reaches no check" none none no
[ -z "$notes" ] && [ "$hand" = none ] && pass "real tree: nor does it say it is a script no check runs, as a host test is known" || fail "real early test: notes: $notes, by hand: $hand"
for realp in scripts/vm/guest/early.sh scripts/vm/guest/wait.sh scripts/vm/guest/signal.pl; do
	change "real-$(basename "$realp")" "$realp"
	affected base "real-$(basename "$realp")"
	case " $hand " in *" $HANDOVER "*) [ "$macos" = none ] && [ "$linux" = none ] && pass "real tree: $realp reaches the handover check by hand, through guest/handover.sh, and no release check" || fail "real $realp: macos \"$macos\", linux \"$linux\"" ;; *) fail "real $realp: by hand \"$hand\"" ;; esac
done
# What the action's tests read of the rest of the tree, by the tests' own words.
ACTION_READS="$(sed -n "s|.*rust('\([^']*\)').*|crates/\1|p" "$root/action/test/tree.test.js") crates/linux-client/Cargo.toml packaging/linux/guardd-linux.service packaging/linux/guard-setup.sh packaging/linux/selfhosted/install.sh"
missed="" count=0
for realp in $ACTION_READS; do
	count=$((count + 1))
	change "realaction$count" "$realp"
	affected base "realaction$count"
	case " $hand " in *" $ACTION "*) ;; *) missed="$missed $realp" ;; esac
done
[ "$count" -ge 10 ] && [ -z "$missed" ] && pass "real tree: each source the action's tests read reaches them by hand" || fail "real action sources: $count read; not reached:$missed"
change realslot scripts/vm/guest/slot.sh
affected base realslot
ok=yes
for c in service tamper reports restart boundary terminal sshagent canary mutes; do case " $macos " in *" $c "*) ;; *) ok=no ;; esac; done
case " $hand " in *" $HANDOVER "*) [ "$ok" = yes ] && pass "real tree: guest/slot.sh reaches the checks whose scripts source it, and the handover check by hand" || fail "real slot: macos \"$macos\"" ;; *) fail "real slot: by hand \"$hand\"" ;; esac
LINE=true
change realdriver scripts/vm/release-check.sh
LINE="# changed"
affected base realdriver
[ "$macos" = "$MAC_REAL" ] && [ "$linux" = none ] && pass "real tree: the Mac's release check reaches every check it runs" || fail "real driver: macos \"$macos\""
# The other-process check (R-033): its script and each helper it runs reach it
# alone, its host test reaches nothing, and the crate it tests reaches every
# macOS check, it among them.
case " $MAC_REAL " in *" reach "*) pass "real tree: the Mac's release check runs reach" ;; *) fail "real tree: no reach among \"$MAC_REAL\"" ;; esac
for realp in scripts/vm/reach-check.sh scripts/vm/guest/reach.sh scripts/vm/guest/reach-query.py scripts/vm/guest/reach-procs.py scripts/vm/guest/reach-probe.c; do
	change "real-$(basename "$realp")" "$realp"
	affected base "real-$(basename "$realp")"
	[ "$macos" = reach ] && [ "$linux" = none ] && [ "$x86" = no ] && pass "real tree: $realp reaches reach alone" || fail "real $realp: macos \"$macos\", linux \"$linux\", x86 \"$x86\""
done
change realreachtest scripts/vm/test-reach-check.sh
affected base realreachtest
expect "real tree: the reach check's host test reaches no check" none none no
[ -z "$notes" ] && pass "real tree: nor does it say it is a script no check runs, as a host test is known" || fail "real reach host test: notes: $notes"
# The commit the upgrade check upgrades from, and the guest's half of it, reach
# that check alone; the gap check, which shares them, is run by hand.
for realp in scripts/vm/old-ref.sh scripts/vm/guest/upgrade.sh; do
	change "real-$(basename "$realp")" "$realp"
	affected base "real-$(basename "$realp")"
	[ "$macos" = upgrade ] && [ "$linux" = none ] && [ "$x86" = no ] && pass "real tree: $realp reaches upgrade alone" || fail "real $realp: macos \"$macos\", linux \"$linux\", x86 \"$x86\""
done
# The probes (deputy-probe.sh) are run by hand and are no release check: their
# files reach none, and say why; a host test reaches nothing; reach-probe.c,
# which the reach check builds too, reaches that check.
probe_n=0
for realp in scripts/vm/deputy-probe.sh scripts/vm/guest/deputy-probe.sh scripts/vm/guest/xpc-stand.c; do
	probe_n=$((probe_n + 1))
	change "real-probe-$probe_n" "$realp"
	affected base "real-probe-$probe_n"
	[ "$macos" = none ] && [ "$linux" = none ] && noted "$realp reaches no release check" && pass "real tree: $realp reaches no release check, and a note says so" || fail "real $realp: macos \"$macos\", linux \"$linux\", notes: $notes"
done
# The probe's query tool is read by the batch checks' shared library, so a
# change to it reaches the four checks that source that library, and nothing
# else; no note, since a check runs it.
change realprobequery scripts/vm/guest/deputy-probe-query.py
affected base realprobequery
[ "$macos" = "volume input programs disguise records connections settings" ] && [ "$linux" = none ] && [ "$x86" = no ] && [ -z "$notes" ] && pass "real tree: deputy-probe-query.py reaches the checks that run it through batch-lib.sh, volume, input, programs, disguise, records, connections and settings" || fail "real deputy-probe-query.py: macos \"$macos\", linux \"$linux\", notes: $notes"
change realprobetest scripts/vm/test-deputy-probe.sh
affected base realprobetest
expect "real tree: the probe's host test reaches no check" none none no
[ -z "$notes" ] && pass "real tree: nor does it say it is a script no check runs" || fail "real probe host test: notes: $notes"
# The input, volume, system settings and netfilter probes are run by hand as
# well, each on its own, and are no release check: the driver of each and its
# guest script reach none, and say why. So are the Linux probes of the input
# and the volume, which the VM is given on standard input, and which no check
# runs.
probe_n=0
for realp in scripts/vm/input-probe.sh scripts/vm/volume-probe.sh scripts/vm/system-settings-probe.sh scripts/vm/netfilter-probe.sh \
	scripts/vm/guest/input-probe.sh scripts/vm/guest/volume-probe.sh scripts/vm/guest/system-settings-probe.sh scripts/vm/guest/netfilter-probe.sh \
	scripts/linux/input-probe.sh scripts/linux/volume-probe.sh; do
	probe_n=$((probe_n + 1))
	change "real-run-by-hand-$probe_n" "$realp"
	affected base "real-run-by-hand-$probe_n"
	[ "$macos" = none ] && [ "$linux" = none ] && [ "$x86" = no ] && [ "$hand" = none ] && noted "$realp reaches no release check" && pass "real tree: $realp, run by hand, reaches no release check, and a note says so" || fail "real $realp: macos \"$macos\", linux \"$linux\", by hand \"$hand\", notes: $notes"
done
# Every host test of the two folders of scripts, whatever it is called, reaches
# nothing and says nothing, as a script no check runs would.
test_n=0
for realp in scripts/vm/test-input-check.sh scripts/vm/test-gap-check.sh scripts/vm/test-programs-check.sh scripts/vm/test-disguise-check.sh scripts/vm/test-records-check.sh scripts/vm/test-connections-check.sh scripts/vm/test-volume-check.sh scripts/vm/test-signin-check.sh scripts/vm/test-phrase-check.sh scripts/vm/test-input-probe.sh \
	scripts/vm/test-volume-probe.sh scripts/vm/test-system-settings-probe.sh scripts/vm/test-netfilter-probe.sh scripts/vm/test-lib.sh \
	scripts/linux/test-checks.sh scripts/linux/test-probes.sh scripts/linux/test-signin-check.sh scripts/linux/test-netdefault-check.sh \
	scripts/linux/test-rootsock-check.sh scripts/linux/test-guardfiles-check.sh scripts/linux/test-phrase-check.sh scripts/linux/test-guard-lib.sh; do
	test_n=$((test_n + 1))
	change "real-host-test-$test_n" "$realp"
	affected base "real-host-test-$test_n"
	[ "$macos" = none ] && [ "$linux" = none ] && [ "$x86" = no ] && [ "$hand" = none ] && [ -z "$notes" ] && pass "real tree: the host test $realp reaches no check, and says nothing" || fail "real $realp: macos \"$macos\", linux \"$linux\", by hand \"$hand\", notes: $notes"
done
# The Linux checks after tripwire: the release check runs them in this order
# between tripwire and deb; each one's script reaches it alone and no macOS
# check; and a helper reaches the checks that run it, whether the check's row
# names it or its script does.
LINUX_REAL=$(sed -n '/^CHECKS="$/,/^"$/p' "$R/scripts/linux/release-check.sh" | sed -n 's/^\([a-z0-9][a-z0-9-]*\).*/\1/p' | tr '\n' ' ' | sed 's/ $//')
case " $LINUX_REAL " in
*" tripwire signin netdefault volume input rootsock guardfiles phrase traces disguise credplaces foldermoves sysplaces evasion traceprogs programs devices behave agentsfound kernelparts deb "*) pass "real tree: the Linux release check runs signin, netdefault, volume, input, rootsock, guardfiles, phrase, traces, disguise, credplaces, foldermoves, sysplaces, evasion, traceprogs, programs, devices, behave, agentsfound and kernelparts between tripwire and deb" ;;
*) fail "real tree: the Linux checks: $LINUX_REAL" ;;
esac
for realc in signin netdefault volume input rootsock guardfiles phrase; do
	change "real-$realc-check" "scripts/linux/$realc-check.sh"
	affected base "real-$realc-check"
	[ "$linux" = "$realc" ] && [ "$macos" = none ] && [ "$x86" = yes ] && [ "$hand" = none ] && pass "real tree: scripts/linux/$realc-check.sh reaches $realc alone, and no macOS check" || fail "real $realc-check.sh: linux \"$linux\", macos \"$macos\", x86 \"$x86\""
done
# The checks written after phrase: each script reaches its check alone, and no
# macOS check; the scripts are not all named for their checks.
for realc in traces:traces-check disguise:disguise-check credplaces:credential-places-check foldermoves:folder-moves-check sysplaces:system-places-check evasion:evasion-check traceprogs:trace-programs-check programs:programs-check devices:devices-check behave:behave-check agentsfound:agents-found-check kernelparts:kernel-parts-check; do
	realn=${realc%%:*}
	reals=${realc#*:}
	change "real-$realn-check" "scripts/linux/$reals.sh"
	affected base "real-$realn-check"
	[ "$linux" = "$realn" ] && [ "$macos" = none ] && [ "$x86" = yes ] && [ "$hand" = none ] && pass "real tree: scripts/linux/$reals.sh reaches $realn alone, and no macOS check" || fail "real $reals.sh: linux \"$linux\", macos \"$macos\", x86 \"$x86\""
done
change reallib scripts/linux/check-lib.sh
affected base reallib
[ "$linux" = "volume input credplaces foldermoves programs devices agentsfound kernelparts" ] && [ "$macos" = none ] && pass "real tree: check-lib.sh, which the volume, input, credplaces, foldermoves, programs, devices, agentsfound and kernelparts checks source, reaches those eight alone" || fail "real check-lib.sh: linux \"$linux\", macos \"$macos\""
change realtracesquery scripts/linux/traces-query.py
affected base realtracesquery
[ "$linux" = traces ] && [ "$macos" = none ] && pass "real tree: traces-query.py reaches traces alone, which reads the decision log by it" || fail "real traces-query.py: linux \"$linux\", macos \"$macos\""
change realbehavejudge scripts/linux/behave-judge.py
affected base realbehavejudge
[ "$linux" = behave ] && [ "$macos" = none ] && pass "real tree: behave-judge.py reaches behave alone, which judges its findings by it" || fail "real behave-judge.py: linux \"$linux\", macos \"$macos\""
change realjournal scripts/linux/journal-wait.sh
affected base realjournal
ok=yes
for c in rootsock guardfiles traces disguise evasion traceprogs; do case " $linux " in *" $c "*) ;; *) ok=no ;; esac; done
[ "$ok" = yes ] && [ "$macos" = none ] && pass "real tree: journal-wait.sh reaches rootsock, guardfiles, traces, disguise, evasion and traceprogs, which source it" || fail "real journal-wait.sh: linux \"$linux\", macos \"$macos\""
change realnetpy scripts/linux/network-check.py
affected base realnetpy
[ "$linux" = "network netdefault" ] && [ "$macos" = none ] && pass "real tree: network-check.py reaches the network check and netdefault, which run it" || fail "real network-check.py: linux \"$linux\", macos \"$macos\""
change realsigninquery scripts/signin-query.py
affected base realsigninquery
case " $linux " in *" signin "*) pass "real tree: scripts/signin-query.py reaches signin, which reads the decision log by it" ;; *) fail "real signin-query.py: linux \"$linux\"" ;; esac
# The phrase check installs the macOS check's query tool in the guest, so that
# file reaches the Linux check too, and no note says it reaches nothing.
change realphrasequery scripts/vm/guest/phrase-query.py
affected base realphrasequery
case " $linux " in *" phrase "*) ! noted "reaches no release check" && pass "real tree: guest/phrase-query.py, which the Linux phrase check installs, reaches phrase on Linux" || fail "real phrase-query.py: notes: $notes" ;; *) fail "real phrase-query.py: linux \"$linux\"" ;; esac
# What the x86_64 run's jobs run, as the workflow names it, what the Linux
# checks run, and what the package is built from or its check reads beside:
# each reaches that run. Host tests and the Mac's own files do not.
x86_job=$(grep -v '^ *#' "$root/.github/workflows/linux-x86.yml" |
	grep -o -E '(scripts/linux|packaging/linux)/[a-z-]+[.]sh' | grep -v '/release-check[.]sh$' | sort -u)
for realp in packaging/linux/build-deb.sh packaging/linux/guard-setup.sh scripts/linux/deb-check.sh scripts/linux/stall-breaker.sh; do
	printf '%s\n' "$x86_job" | grep -q -x -F "$realp" || fail "the x86_64 workflow does not name $realp: $x86_job"
done
x86_n=0
for realp in $x86_job scripts/linux/hosted-check.sh scripts/linux/held-to.sh scripts/linux/outside-check.sh scripts/linux/network-check.sh scripts/linux/daemon-check.sh \
	packaging/linux/guardd-linux.service packaging/linux/selfhosted/install.sh packaging/linux/build-env.sh packaging/linux/guard-analyse.service packaging/hook-cases.tsv scripts/linux/journal-wait.sh \
	packaging/linux/deb/postinst packaging/linux/deb/prerm packaging/linux/deb/postrm packaging/linux/deb/lintian-overrides packaging/linux/deb/README.Debian packaging/linux/deb/copyright; do
	x86_n=$((x86_n + 1))
	change "real-x86-$x86_n" "$realp"
	affected base "real-x86-$x86_n"
	[ "$rc" = 0 ] && [ "$x86" = yes ] && pass "real tree: $realp reaches the x86_64 run, whose jobs run, read or pack it" || fail "real $realp: exit $rc, x86 \"$x86\""
done
for realp in packaging/linux/test-guard-setup.sh packaging/guard-setup.sh scripts/linux/test-hosted-check.sh; do
	x86_n=$((x86_n + 1))
	change "real-x86-$x86_n" "$realp"
	affected base "real-x86-$x86_n"
	[ "$rc" = 0 ] && [ "$x86" = no ] && pass "real tree: $realp, which no Linux check runs, does not reach the x86_64 run" || fail "real $realp: exit $rc, x86 \"$x86\""
done
change realreachcrate crates/es-client/src/reach.rs
affected base realreachcrate
case " $macos " in *" reach "*) [ "$macos" = "$MAC_REAL" ] && pass "real tree: es-client's reach.rs reaches every macOS check, reach among them" || fail "real reach crate: macos \"$macos\"" ;; *) fail "real reach crate: macos \"$macos\"" ;; esac

echo "test-affected-checks: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
