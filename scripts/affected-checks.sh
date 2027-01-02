#!/bin/sh
# Which VM checks a change reaches, so that a branch runs only those.
#
# Usage: scripts/affected-checks.sh [--explain] BASE [HEAD]
#
# Run it inside the repository. The change is what git diff --name-only
# --no-renames BASE...HEAD names: what HEAD changed since it and BASE
# parted, a rename as both its paths. Everything else is read from git at
# HEAD, never the working tree: the checks each release check runs, and what
# HEAD's scripts name. It prints one line for each platform and one for the
# x86_64 run,
#
#   linux: outside lineage cli        or   linux: none
#   macos: boundary terminal          or   macos: none
#   x86: yes                          or   x86: no
#
# then one for the checks outside both release checks that it reaches,
#
#   by hand: scripts/vm/broker-check.sh   or   by hand: none
#
# then a line starting "note: " for each judgement a reader should see. The
# names are the release checks' own, in their own order, so that a line can
# be given to its release check as it stands:
#
#   scripts/linux/release-check.sh --tier branch linux-spike OUT outside lineage cli
#   scripts/vm/release-check.sh --tier branch tahoe-base OUT boundary terminal
#
# A line of none means that release check need not run. Each check run by
# hand is named by its script, in BY_HAND's order, each run as its own
# usage says. --explain first prints a line for each path saying what it
# reached.
#
# The rules, the first that fits a path deciding it:
#
#   documents and results  docs/, results/, testdata/, proposal/, every .md
#                          file, .gitignore and the issue templates reach no
#                          check; a note says when a crate's code or tests
#                          read one, which the host tests then cover
#   GitHub's workflows     no check; .github/workflows/linux-x86.yml, the
#                          x86_64 run itself, x86 yes
#   Cargo.toml, Cargo.lock every check of both platforms, and x86 yes
#   crates/NAME/           its row in files_table below, if it has one; else
#                          its crate's in crates_table; a crate with no
#                          row every check of both and x86 yes, with a note
#   corpus/                realwork, whose suite alone reads the corpus
#   host tests             is_host_test below: no check
#   a count alone          a release check whose every changed line is a
#                          comment or a check's floor, NAME:N, the checks
#                          so named and no other
#   the release checks     scripts/vm/release-check.sh every macOS check;
#                          scripts/linux/release-check.sh and
#                          stall-breaker.sh, which watches the whole run,
#                          every Linux check
#   what checks install    packaging/linux/ every Linux check; the rest of
#                          packaging/, and app/, every macOS check
#   the run on x86_64      x86 yes for whatever reaches a Linux check, since
#                          that run has them all but the few its machine
#                          cannot run, and for what is_x86_run below names
#   the CI harness         scripts/ci-harness/jobs/JOB.json ci-JOB; the rest
#   and the action         of scripts/ci-harness/ and action/ every CI job,
#                          since run-job.sh stages the whole harness and the
#                          action for each job
#   scripts                scripts/vm/ for macOS, scripts/linux/ for
#                          Linux, the rest of scripts/ for both: each check
#                          whose script names the path, on a line that is
#                          not a comment, or names a file that names it,
#                          and so on. Path rules give what such a file
#                          reaches: a check's own script its check
#                          (scripts/vm/release-check.sh's run lines, and
#                          linux_runs below), and the rules above. A file of
#                          scripts/vm that a Linux check's row in linux_runs
#                          names reaches that check as well. A script
#                          none of them names reaches no check, with a note:
#                          the probes run by hand, such as deputy-probe.sh,
#                          input-probe.sh and volume-probe.sh, are no release
#                          check and are in no table, so their files reach
#                          none
#   anything else          every check of both platforms, and x86 yes, with
#                          a note
#
# Besides those, a check run by hand, or action/test.sh, is reached by a path by_hand_table
# names for it, and by its own script and whatever names that, directly or
# not, as the scripts rule above finds them.
#
# A Linux check in its release check's CHECKS with no row in linux_runs is
# taken to be reached whenever any Linux check is, with a note, so that a
# check added there is never missed.
set -u

usage() {
	echo "usage: affected-checks.sh [--explain] BASE [HEAD]" >&2
	exit 2
}
die() {
	echo "affected-checks: $*" >&2
	exit 2
}

# Each crate: the Linux checks it reaches, the macOS checks it reaches, and
# whether the x86_64 run builds it; all is every check of the platform, -
# none, else names joined by commas. From the crates' Cargo.toml files and
# what each release check builds: the Linux one builds linux-client, guard
# and git-credential-guard and tests them with policy, lineage, model and
# control (packaging/linux/build-env.sh, check_clippy, check_tests), which
# the x86_64 run does too (.github/workflows/linux-x86.yml); every macOS
# check installs the payload of es-client, guard, launcher and ssh-agent
# (packaging/make-payload.sh), and some build more for themselves.
crates_table() {
	cat << 'EOF'
model                 all           all    yes  # every other crate depends on it
dlog                  all           all    yes  # linux-client and es-client depend on it
lineage               all           all    yes  # linux-client, es-client and control depend on it
policy                all           all    yes  # both daemons, guard, control and ssh-agent depend on it
launcher              all           all    yes  # both daemons and guard depend on it; guard-launch is in the macOS payload
control               all           all    yes  # both daemons, guard and ssh-agent depend on it
sockets               all           all    yes  # control depends on it, and so does everything that depends on control
guard                 all           all    yes  # the guard command, in both platforms' programs
linux-client          all           -      yes  # guardd-linux, guard-session, guard-ssh-agent and guard-bus-proxy, Linux's alone
git-credential-guard  all           -      yes  # Linux's build and package alone carry it; no macOS check builds it
es-client             -             all    no   # guardd, macOS's alone
xpc                   -             all    no   # guard and es-client depend on it on macOS alone, so Linux never builds it
ssh-agent             -             all    no   # guard-ssh-agent-mac, in the macOS payload alone
marker                -             all    no   # service, realwork, notices and restart build it, and report.sh, tokens.sh and later.sh run that build, so any macOS check may meet it; Linux never builds it
corpus                -             realwork  no   # of the release checks realwork-suite.sh alone builds and runs it, with cargo run -p corpus
analyse               clippy,tests  -      yes  # guard's tests compile in its finding.example.json, so Linux's clippy and tests build part of it; analyse-check.sh, which runs it on macOS, is outside the release check
broker                -             -      no   # guard-broker, in the macOS payload but installed only with --broker, which no release check gives; by_hand_table names the checks that run it
guard-cred            -             -      no   # guard-cred, installed with guard-broker alone
broker-wire           -             all    no   # es-client depends on it for guard-cred's socket path; Linux never builds it
handover              -             all    no   # es-client depends on it for the handover between two slots' guardds; Linux never builds it
windows-client       all           all    yes  # guard depends on it for the Windows words, so both platforms' builds of guard compile it; it holds no program of its own and nothing runs it on Windows yet
EOF
}

# Files that reach less than their crate does: the path, as case matches one,
# what must hold of the change, and the checks as in crates_table. R-103 and R-045 tell
# and never refuse, and these files are theirs alone, so a change to them reaches
# their own check and those that show a session still runs and is still held.
# any is any change; adds is one that takes no line away, so that no word
# another check looks for can have changed. What fails its condition reaches
# what its crate does.
files_table() {
	ft_told="build,clippy,tests,session,cli,programs,left boundary,terminal,programs yes"
	cat << EOF
crates/policy/src/tools.rs            any   $ft_told
crates/policy/src/commands.rs         any   $ft_told
crates/policy/src/commands/*          any   $ft_told
crates/linux-client/src/commands.rs   any   build,clippy,tests,session,cli,programs,left - yes
crates/es-client/src/commands.rs      any   - boundary,terminal,programs no
crates/es-client/src/connections.rs   any   - boundary,terminal,connections no
crates/es-client/src/disguise.rs      any   - boundary,terminal,disguise no
crates/policy/src/disguise/mac.rs     any   build,clippy,tests boundary,terminal,disguise yes
crates/policy/src/traces/mac.rs       any   build,clippy,tests boundary,terminal,records yes
crates/guard/src/words.rs             adds  $ft_told
crates/*/tests/*                      any   clippy,tests - yes
EOF
}

# Checks outside both release checks, which a branch runs by hand where its
# change reaches them: each by its script, in the order printed.
BY_HAND="scripts/vm/broker-check.sh scripts/vm/broker-answer-check.sh scripts/vm/broker-serve-check.sh scripts/vm/handover-check.sh action/test.sh"

# A path, as case matches one, and the checks run by hand it reaches. The
# handover check, which release-check.sh takes only when it is named, is
# reached by its crate, the daemon's slot and shadow code (es.rs holds the
# handover thread and what a promotion switches, cli.rs the slot flags), the
# files that name a slot's program, its bundle, job and sockets, and the
# installer and what makes its payload.
# action/test.sh, a host test that needs no VM, is reached by the action, the CI
# harness, and what the action's tests read of the crates and of packaging: no
# cargo test would say that a change there breaks the action.
by_hand_table() {
	bh_broker="scripts/vm/broker-check.sh scripts/vm/broker-answer-check.sh scripts/vm/broker-serve-check.sh"
	bh_handover=scripts/vm/handover-check.sh
	bh_action=action/test.sh
	cat << EOF
crates/broker/*                     $bh_broker
crates/guard-cred/*                 $bh_broker
crates/broker-wire/*                $bh_broker
crates/control/src/broker.rs        $bh_broker
crates/control/src/broker_store.rs  $bh_broker
crates/handover/*                   $bh_handover
crates/model/src/slot.rs            $bh_handover
crates/control/src/slot.rs          $bh_handover
crates/sockets/src/serve.rs         $bh_handover
crates/es-client/src/shadow.rs      $bh_handover
crates/es-client/src/es.rs          $bh_handover
crates/es-client/src/cli.rs         $bh_handover
crates/es-client/guardd-Info.plist  $bh_handover
packaging/guard-setup.sh            $bh_broker $bh_handover
packaging/make-payload.sh           $bh_broker $bh_handover
action/*                            $bh_action
scripts/ci-harness/*                $bh_action
crates/linux-client/Cargo.toml      $bh_action
crates/linux-client/src/config.rs   $bh_action
crates/linux-client/src/daemon.rs   $bh_action
crates/linux-client/src/logging.rs  $bh_action
crates/linux-client/src/session/*   $bh_action
crates/model/src/lib.rs             $bh_action
packaging/linux/guardd-linux.service       $bh_action
packaging/linux/guard-setup.sh             $bh_action
packaging/linux/selfhosted/install.sh      $bh_action
EOF
}

# Each Linux check and the files of the tree its check_NAME function in
# scripts/linux/release-check.sh runs, besides what build makes; - is
# none but the crates. In ci-*, * is the job.
linux_runs() {
	cat << 'EOF'
build             packaging/linux/build-env.sh                  # check_build sources it for the release build
clippy            -                                             # check_clippy: the crates alone
tests             -                                             # check_tests: the crates alone
bind              scripts/linux/daemon-check.sh        # check_proto: its setup, bind and cleanup
closed            scripts/linux/daemon-check.sh        # check_proto: its setup, closed and cleanup
selfprotect       scripts/linux/daemon-check.sh        # check_proto: its setup, selfprotect and cleanup
lineage           scripts/linux/daemon-check.sh        # check_proto: its setup, lineage and cleanup
sshagent          scripts/linux/daemon-check.sh        # check_proto: its setup, sshagent and cleanup
persist           scripts/linux/daemon-check.sh        # check_proto: its setup, persist and cleanup
reads             scripts/linux/daemon-check.sh        # check_proto: its setup, reads and cleanup
attackcred        scripts/linux/daemon-check.sh        # check_proto: its setup, attackcred and cleanup
attackpersist     scripts/linux/daemon-check.sh        # check_proto: its setup, attackpersist and cleanup
rootsession       scripts/linux/daemon-check.sh        # check_proto: its setup, rootsession and cleanup
outside           scripts/linux/outside-check.sh          # check_outside
install           scripts/linux/install-check.sh          # check_install
session           scripts/linux/session-check.sh          # check_session
ci-*              scripts/ci-harness/run-job.sh scripts/ci-harness/jobs/*.json  # check_ci: run-job.sh with the job's description, then its clean
devinstall        scripts/linux/devinstall-check.sh       # check_devinstall
sshagent-install  scripts/linux/sshagent-install-check.sh # check_sshagent_install
cli               scripts/linux/cli-check.sh              # check_cli
busproxy          scripts/linux/busproxy-check.sh         # check_busproxy
footholds         scripts/linux/footholds-check.sh        # check_footholds
remote            scripts/linux/remote-check.sh           # check_remote
exposed           scripts/linux/exposed-check.sh          # check_exposed
content           scripts/linux/content-check.sh          # check_content
canaries          scripts/linux/canary-check.sh           # check_canaries
network           scripts/linux/network-check.sh scripts/linux/network-check.py  # check_network
tripwire          scripts/linux/tripwire-check.sh         # check_tripwire
signin            scripts/linux/signin-check.sh scripts/linux/keys-agent-standin.py scripts/signin-query.py  # check_signin
netdefault        scripts/linux/netdefault-check.sh scripts/linux/network-check.py  # check_netdefault
volume            scripts/linux/volume-check.sh scripts/linux/check-lib.sh  # check_volume: check-lib.sh is sourced
input             scripts/linux/input-check.sh scripts/linux/check-lib.sh  # check_input: check-lib.sh is sourced
rootsock          scripts/linux/rootsock-check.sh scripts/linux/journal-wait.sh  # check_rootsock
guardfiles        scripts/linux/guardfiles-check.sh scripts/linux/journal-wait.sh  # check_guardfiles
phrase            scripts/linux/phrase-check.sh scripts/vm/guest/phrase-query.py  # check_phrase: the macOS check's query tool, installed in the guest
traces            scripts/linux/traces-check.sh scripts/linux/traces-query.py scripts/linux/journal-wait.sh  # check_traces
disguise          scripts/linux/disguise-check.sh scripts/linux/journal-wait.sh  # check_disguise
credplaces        scripts/linux/credential-places-check.sh scripts/linux/check-lib.sh  # check_credplaces: check-lib.sh is sourced
foldermoves       scripts/linux/folder-moves-check.sh scripts/linux/check-lib.sh  # check_foldermoves: check-lib.sh is sourced
sysplaces         scripts/linux/system-places-check.sh    # check_sysplaces
evasion           scripts/linux/evasion-check.sh scripts/linux/journal-wait.sh  # check_evasion
traceprogs        scripts/linux/trace-programs-check.sh scripts/linux/journal-wait.sh  # check_traceprogs
programs          scripts/linux/programs-check.sh scripts/linux/check-lib.sh  # check_programs: check-lib.sh is sourced
devices           scripts/linux/devices-check.sh scripts/linux/check-lib.sh  # check_devices: check-lib.sh is sourced
behave            scripts/linux/behave-check.sh scripts/linux/behave-judge.py  # check_behave: the judge reads the logs and the findings
agentsfound       scripts/linux/agents-found-check.sh scripts/linux/check-lib.sh  # check_agentsfound: check-lib.sh is sourced
kernelparts       scripts/linux/kernel-parts-check.sh scripts/linux/check-lib.sh  # check_kernelparts: check-lib.sh is sourced
deb               scripts/linux/deb-check.sh packaging/linux/build-deb.sh  # check_deb: build_deb, then deb-check.sh inspect
deb-life          scripts/linux/deb-check.sh packaging/linux/build-deb.sh  # check_deb_life: build_deb, then deb-check.sh life
left              scripts/linux/daemon-check.sh        # check_left: daemon-check.sh release, then its own looking
EOF
}

# Host tests and host tools, which no VM check runs.
is_host_test() {
	case $1 in
	app/Tests/* | app/test.sh | packaging/test-setup.sh | packaging/test-make-payload.sh | packaging/linux/test-* | packaging/linux/test/* | \
		scripts/ci-harness/test/* | action/test/* | action/test.sh | scripts/vm/test-*.sh | scripts/linux/test-*.sh | \
		scripts/affected-checks.sh | scripts/test-affected-checks.sh)
		return 0
		;;
	esac
	return 1
}

# What the x86_64 run (.github/workflows/linux-x86.yml) uses besides the
# Linux checks' own files, and what the package is built from beside the
# crates.
is_x86_run() {
	case $1 in
	packaging/linux/build-deb.sh | packaging/linux/build-env.sh | packaging/linux/guard-setup.sh | packaging/linux/guard-analyse.service | \
		packaging/linux/deb/* | packaging/hook-cases.tsv | scripts/linux/deb-check.sh | scripts/linux/journal-wait.sh | \
		scripts/linux/kernel-facts.sh | scripts/linux/stall-breaker.sh | scripts/linux/held-to.sh | scripts/linux/hosted-check.sh | \
		scripts/linux/outside-check.sh | scripts/linux/network-check.sh | scripts/linux/daemon-check.sh)
		return 0
		;;
	esac
	return 1
}

explain=no
if [ "${1:-}" = --explain ]; then
	explain=yes
	shift
fi
[ $# -ge 1 ] && [ $# -le 2 ] || usage
base=$1
head=${2:-HEAD}
git rev-parse --git-dir > /dev/null 2>&1 || die "run it inside the repository"
git rev-parse --verify -q "$base^{commit}" > /dev/null || die "git knows no commit $base"
git rev-parse --verify -q "$head^{commit}" > /dev/null || die "git knows no commit $head"
rev=$(git rev-parse "$head^{commit}") || die "git knows no commit $head"
paths=$(git -c core.quotePath=false diff --name-only --no-renames "$base...$head") || die "git cannot compare $base with $head"

# The checks each release check runs at HEAD: the Mac's from its run lines,
# NAME and its script in scripts/vm; Linux's from its CHECKS.
MAC_RUNS=$(git show "$rev:scripts/vm/release-check.sh" 2> /dev/null | sed -n 's/^run \([a-z0-9][a-z0-9]*\) sh scripts\/vm\/\([A-Za-z0-9_.-]*\).*/\1 \2/p')
MAC_NAMES=$(printf '%s\n' "$MAC_RUNS" | awk 'NF { print $1 }' | tr '\n' ' ')
LINUX_NAMES=$(git show "$rev:scripts/linux/release-check.sh" 2> /dev/null | sed -n '/^CHECKS="$/,/^"$/p' | sed -n 's/^\([a-z0-9][a-z0-9-]*\).*/\1/p' | tr '\n' ' ')

# linux_entries_of NAME: the files linux_runs gives the check NAME, - for
# none, or nothing when it has no row.
linux_entries_of() {
	le_row=$(linux_runs | sed 's/#.*//' | awk -v n="$1" '$1 == n { $1 = ""; print; exit }')
	if [ -z "$le_row" ]; then
		case $1 in
		ci-?*) le_row=$(linux_runs | sed 's/#.*//' | awk '$1 == "ci-*" { $1 = ""; print; exit }' | sed "s/\*/${1#ci-}/g") ;;
		esac
	fi
	# shellcheck disable=SC2086
	echo $le_row
}
# Each Linux check and a file it runs, a line each; and the checks with no
# row.
LINUX_MAP=""
LINUX_NOROW=""
for ln_n in $LINUX_NAMES; do
	ln_e=$(linux_entries_of "$ln_n")
	if [ -z "$ln_e" ]; then
		LINUX_NOROW="$LINUX_NOROW $ln_n"
		continue
	fi
	for ln_f in $ln_e; do
		[ "$ln_f" = - ] || LINUX_MAP="$LINUX_MAP$ln_n $ln_f
"
	done
done

notes=""
note() {
	notes="$notes$1
"
}

# The checks whose own script is the file given.
mac_checks_naming() { printf '%s\n' "$MAC_RUNS" | awk -v s="${1#scripts/vm/}" '$2 == s { print $1 }' | tr '\n' ' '; }
linux_checks_naming() { printf '%s' "$LINUX_MAP" | awk -v f="$1" '$2 == f { print $1 }' | tr '\n' ' '; }

# anchor PATH: sets an_l and an_m to what PATH reaches by the path rules
# alone, before anything that names it.
anchor() {
	an_l=""
	an_m=""
	is_host_test "$1" && return 0
	case $1 in
	*.md) ;;
	scripts/vm/release-check.sh) an_m=all ;;
	scripts/linux/release-check.sh | scripts/linux/stall-breaker.sh) an_l=all ;;
	packaging/linux/*) an_l=all ;;
	packaging/* | app/*) an_m=all ;;
	scripts/ci-harness/jobs/*.json)
		an_j=${1#scripts/ci-harness/jobs/}
		an_j=ci-${an_j%.json}
		case " $LINUX_NAMES " in
		*" $an_j "*) an_l=$an_j ;;
		*) an_l=ci-all ;;
		esac
		;;
	scripts/ci-harness/* | action/*) an_l=ci-all ;;
	scripts/vm/*) an_m=$(mac_checks_naming "$1") ;;
	scripts/linux/*) an_l=$(linux_checks_naming "$1") ;;
	esac
}

# tokens PATH: the strings a script names PATH by, a line each: its name
# for a file at the top of its folder of scripts or among the guest's
# helpers; else its path below that folder, without .js for JavaScript, and
# each folder above it two deep or more, such as standin/npm.
tokens() {
	case $1 in
	scripts/vm/*) tk_root=scripts/vm ;;
	scripts/linux/*) tk_root=scripts/linux ;;
	scripts/ci-harness/*) tk_root=scripts/ci-harness ;;
	action/*) tk_root=action ;;
	packaging/linux/*) tk_root=packaging/linux ;;
	packaging/*) tk_root=packaging ;;
	app/*) tk_root=app ;;
	*/*) tk_root=${1%/*} ;;
	*) tk_root="" ;;
	esac
	tk_rel=${1#"$tk_root"/}
	case $tk_rel in
	guest/* | */*/*/*/*/*) echo "${1##*/}" ;;
	*/*)
		echo "$tk_rel"
		case $tk_rel in *.js) echo "${tk_rel%.js}" ;; esac
		tk_d=${tk_rel%/*}
		while :; do
			case $tk_d in
			*/*)
				echo "$tk_d"
				tk_d=${tk_d%/*}
				;;
			*) break ;;
			esac
		done
		;;
	*) echo "${1##*/}" ;;
	esac
}

# naming TOKEN PLATFORM: the files of PLATFORM's scripts at HEAD with a line
# naming TOKEN that is not a comment, a line starting #, //, /* or a
# docstring's quotes, since a script's prose names other scripts it does not
# run; not documents, and not the release check itself, which names every
# check's script.
naming() {
	nm_tok=$1
	case $2 in
	macos) set -- scripts/vm packaging app ":(exclude)packaging/linux" ":(exclude)scripts/vm/release-check.sh" ;;
	*) set -- scripts/linux scripts/ci-harness packaging/linux action ":(exclude)scripts/linux/release-check.sh" ;;
	esac
	git grep -n -I -F -e "$nm_tok" "$rev" -- "$@" ":(exclude)*.md" 2> /dev/null |
		awk -v pre="$rev:" 'index($0, pre) == 1 {
			rest = substr($0, length(pre) + 1)
			i = index(rest, ":"); path = substr(rest, 1, i - 1); rest = substr(rest, i + 1)
			j = index(rest, ":"); text = substr(rest, j + 1)
			if (text !~ /^[ \t]*(#|\/\/|\/\*|"""|\047\047\047)/) print path
		}' | sort -u
}

# closure PLATFORM PATH: PATH, every file of PLATFORM's scripts that names
# it, every file that names one of those, and so on; a line each.
closure() {
	cl_plat=$1
	cl_seen=" $2 "
	cl_front=$2
	while [ -n "$cl_front" ]; do
		cl_next=""
		for cl_f in $cl_front; do
			for cl_t in $(tokens "$cl_f"); do
				for cl_r in $(naming "$cl_t" "$cl_plat"); do
					case $cl_seen in
					*" $cl_r "*) ;;
					*)
						cl_seen="$cl_seen$cl_r "
						cl_next="$cl_next $cl_r"
						;;
					esac
				done
			done
		done
		cl_front=$cl_next
	done
	# shellcheck disable=SC2086
	printf '%s\n' $cl_seen
}

# by_names PLATFORMS PATH: what the files that name PATH, directly or not,
# reach on each platform given; a note when that is nothing.
by_names() {
	bn_p=$2
	bn_who=""
	for bn_plat in $1; do
		for bn_f in $(closure "$bn_plat" "$bn_p"); do
			anchor "$bn_f"
			case " $BY_HAND " in *" $bn_f "*) ph="$ph $bn_f" ;; esac
			if [ "$bn_plat" = linux ]; then
				pl="$pl $an_l"
			else
				pm="$pm $an_m"
			fi
			[ "$bn_f" = "$bn_p" ] || bn_who="$bn_who $bn_f"
		done
	done
	# shellcheck disable=SC2086
	set -- $pl $pm
	[ $# -eq 0 ] || return 0
	if [ -z "$bn_who" ]; then
		note "$bn_p reaches no release check: no script names it"
	else
		# shellcheck disable=SC2086
		set -- $(printf '%s\n' $bn_who | sort -u)
		bn_list=$(echo "$*" | sed 's/ /, /g')
		[ $# -le 4 ] || bn_list="$1, $2, $3 and $(($# - 3)) more"
		note "$bn_p reaches no release check: only $bn_list, which no release check runs, name it"
	fi
}

# What the crates compile in with include_str! or include_bytes! at HEAD, a
# line each, the crate and the path with its leading ../ taken off; and the
# paths alone, for a quick look.
INCLUDES=$(git grep -n -E 'include_(str|bytes)!' "$rev" -- crates 2> /dev/null |
	sed -n 's|^[^:]*:crates/\([^/]*\)/[^:]*:[0-9]*:.*include_[a-z]*!("\([^"]*\)").*|\1 \2|p' | sed 's| \(\.\./\)*| |')
INCLUDED=" $(printf '%s\n' "$INCLUDES" | awk 'NF { print $2 }' | tr '\n' ' ') "

# A document a crate's code or tests compile in.
read_by_crates() {
	case $INCLUDED in *" $1 "*) ;; *) return 0 ;; esac
	rb=$(printf '%s\n' "$INCLUDES" | awk -v p="$1" '$2 == p { print "crates/" $1 }' | sort -u | tr '\n' ' ')
	note "$1 is compiled into ${rb% }'s code or tests, so the host tests check it; it reaches no VM check"
}

# changed PATH: the lines the change takes away and adds, each with its mark.
changed() { git diff -U0 --no-renames --no-ext-diff --no-color "$base...$head" -- "$1" | awk '/^@@/ { on = 1; next } on && /^[-+]/'; }

# file_rule PATH: sets pl, pm and px by files_table; false where no row fits.
file_rule() {
	while read -r fr_pat fr_when fr_l fr_m fr_x; do
		# shellcheck disable=SC2254 # a pattern on purpose.
		case $1 in $fr_pat) ;; *) continue ;; esac
		[ "$fr_when" = any ] || ! changed "$1" | grep -q '^-' || return 1
		[ "$fr_l" = - ] || pl=$(printf '%s' "$fr_l" | tr ',' ' ')
		[ "$fr_m" = - ] || pm=$(printf '%s' "$fr_m" | tr ',' ' ')
		px=$fr_x
		note "$1 reaches $(reach_words Linux "$fr_l") and $(reach_words macOS "$fr_m"), by files_table"
		return 0
	done << EOF
$(files_table)
EOF
	return 1
}

# floors_alone PATH: sets fa to the checks whose floors changed, where every
# changed line is a floor or a comment; false where one is not, or none is seen.
floors_alone() {
	fa_all=$(changed "$1")
	[ -n "$fa_all" ] || return 1
	! printf '%s\n' "$fa_all" | grep -q -v -E '^[-+]([a-z0-9-]+:[0-9]+|[[:space:]]*#([^!].*)?)$' || return 1
	fa=$(printf '%s\n' "$fa_all" | sed -n -E 's/^[-+]([a-z0-9-]+):[0-9]+$/\1/p' | sort -u | tr '\n' ' ')
}

crate_rule() {
	file_rule "$1" && return 0
	cr_n=${1#crates/}
	cr_n=${cr_n%%/*}
	cr_row=$(crates_table | awk -v n="$cr_n" '$1 == n { print; exit }')
	if [ -z "$cr_row" ]; then
		pl=all
		pm=all
		px=yes
		note "$1: crates/$cr_n has no row in affected-checks.sh's crates_table, so it reaches every check of both platforms and the x86_64 run"
		return 0
	fi
	cr_why=${cr_row#*# }
	# shellcheck disable=SC2086
	set -- $(printf '%s\n' "$cr_row" | sed 's/#.*//')
	[ "$2" = - ] || pl=$(printf '%s' "$2" | tr ',' ' ')
	[ "$3" = - ] || pm=$(printf '%s' "$3" | tr ',' ' ')
	px=$4
	# A crate that reaches some of a platform's checks says why.
	case "$2 $3" in
	*,* | *[!-al\ ]*) note "crates/$cr_n reaches $(reach_words Linux "$2") and $(reach_words macOS "$3"): $cr_why" ;;
	esac
}
reach_words() {
	case $2 in
	-) echo "no $1 check" ;;
	all) echo "every $1 check" ;;
	*) echo "$1's $(printf '%s' "$2" | tr ',' ' ')" ;;
	esac
}

# classify PATH: sets pl and pm, what PATH reaches on Linux and on macOS,
# and px, whether the x86_64 run must run.
classify() {
	pl=""
	pm=""
	px=no
	case $1 in
	docs/* | results/* | testdata/* | proposal/* | *.md | .gitignore | .github/ISSUE_TEMPLATE/*)
		read_by_crates "$1"
		return 0
		;;
	.github/workflows/linux-x86.yml)
		px=yes
		return 0
		;;
	.github/*) return 0 ;;
	Cargo.toml | Cargo.lock)
		pl=all
		pm=all
		px=yes
		return 0
		;;
	crates/*)
		crate_rule "$1"
		return 0
		;;
	corpus/*)
		pm=realwork
		return 0
		;;
	esac
	is_host_test "$1" && return 0
	is_x86_run "$1" && px=yes
	case $1 in
	scripts/vm/release-check.sh | scripts/linux/release-check.sh)
		if floors_alone "$1"; then
			case $1 in scripts/vm/*) pm=$fa ;; *) pl=$fa ;; esac
			note "$1: only floors and comments changed, so it reaches ${fa:-no check}"
			return 0
		fi
		;;
	esac
	case $1 in
	scripts/vm/release-check.sh | scripts/linux/release-check.sh | scripts/linux/stall-breaker.sh | \
		packaging/* | app/* | scripts/ci-harness/* | action/*)
		anchor "$1"
		pl=$an_l
		pm=$an_m
		;;
	scripts/vm/*)
		# A file a Linux check's row in linux_runs names reaches that check too.
		pl=$(linux_checks_naming "$1")
		by_names macos "$1"
		;;
	scripts/linux/*) by_names linux "$1" ;;
	scripts/*) by_names "macos linux" "$1" ;;
	*)
		pl=all
		pm=all
		px=yes
		note "$1: no rule knows it, so it reaches every check of both platforms and the x86_64 run"
		;;
	esac
}

# by_hand_rule PATH: adds to ph the checks run by hand by_hand_table gives
# PATH; a document reaches none.
by_hand_rule() {
	case $1 in *.md) return 0 ;; esac
	while read -r bh_pat bh_checks; do
		[ -n "$bh_pat" ] || continue
		# shellcheck disable=SC2254
		case $1 in $bh_pat) ph="$ph $bh_checks" ;; esac
	done << EOF
$(by_hand_table)
EOF
}

# expand NAMES TOKENS: the names among NAMES that TOKENS reach, in NAMES'
# order; all is every one, ci-all every CI job.
expand() {
	ex_out=""
	for ex_n in $1; do
		case " $2 " in
		*" all "* | *" $ex_n "*) ex_out="$ex_out $ex_n" ;;
		*" ci-all "*) case $ex_n in ci-*) ex_out="$ex_out $ex_n" ;; esac ;;
		esac
	done
	echo "${ex_out# }"
}
# A name a rule gives that its release check at HEAD does not have: the
# whole platform, with a note, since the rule is out of date.
unknown_names() {
	for un_t in $2; do
		case " all ci-all $1 " in *" $un_t "*) ;; *) echo "$un_t" ;; esac
	done
}

tl=""
tm=""
tx=no
th=""
while IFS= read -r p; do
	[ -n "$p" ] || continue
	ph=""
	classify "$p" < /dev/null
	case $pl in *[!\ ]*) px=yes ;; esac
	by_hand_rule "$p"
	if [ "$explain" = yes ]; then
		# shellcheck disable=SC2086
		set -- $pl
		pl=$*
		# shellcheck disable=SC2086
		set -- $pm
		pm=$*
		# shellcheck disable=SC2086
		set -- $ph
		echo "explain: $p: linux ${pl:-none}; macos ${pm:-none}; x86 $px${1:+; by hand $*}"
	fi
	tl="$tl $pl"
	tm="$tm $pm"
	th="$th $ph"
	[ "$px" = no ] || tx=yes
done << EOF
$paths
EOF

for un_n in $(unknown_names "$LINUX_NAMES" "$tl"); do
	note "the rules give the Linux check $un_n, which scripts/linux/release-check.sh at HEAD does not have, so every Linux check is reached"
	tl="$tl all"
done
for un_n in $(unknown_names "$MAC_NAMES" "$tm"); do
	note "the rules give the macOS check $un_n, which scripts/vm/release-check.sh at HEAD does not have, so every macOS check is reached"
	tm="$tm all"
done
linux=$(expand "$LINUX_NAMES" "$tl")
macos=$(expand "$MAC_NAMES" "$tm")
# A Linux check with no row in linux_runs, whenever Linux is reached at all.
if [ -n "$linux" ]; then
	for nr_n in $LINUX_NOROW; do
		case " $linux " in
		*" $nr_n "*) ;;
		*)
			note "the Linux check $nr_n has no row in affected-checks.sh's linux_runs, so it is taken to be reached with any Linux check"
			tl="$tl $nr_n"
			;;
		esac
	done
	linux=$(expand "$LINUX_NAMES" "$tl")
fi
# shellcheck disable=SC2086
[ -z "$(echo $tl)" ] || [ -n "$LINUX_NAMES" ] || note "Linux checks are reached, but HEAD has no scripts/linux/release-check.sh to name them"
# shellcheck disable=SC2086
[ -z "$(echo $tm)" ] || [ -n "$MAC_NAMES" ] || note "macOS checks are reached, but HEAD has no scripts/vm/release-check.sh to name them"

hand=""
for bh_s in $BY_HAND; do
	case " $th " in *" $bh_s "*) ;; *) continue ;; esac
	hand="$hand $bh_s"
	git cat-file -e "$rev:$bh_s" 2> /dev/null || note "$bh_s is reached, but HEAD has no such script yet"
done
hand=${hand# }

echo "linux: ${linux:-none}"
echo "macos: ${macos:-none}"
echo "x86: $tx"
echo "by hand: ${hand:-none}"
printf '%s' "$notes" | sed -n 's/^./note: &/p'
