#!/bin/sh
# Every check of the working product, one after another, on one VM, ending
# in one table. What a new macOS release, or a release of Guard, must pass:
#
#   Service  the daemon runs itself (service-check.sh)
#   Realwork real agents blocked, real work unbroken (realwork-suite.sh)
#   Notices  it tells you and gives a way forward (notices-check.sh)
#   Cycle    clean install and uninstall, ROUNDS times (cycle-check.sh)
#   Tamper   Guard protects itself (tamper-check.sh)
#   Reports  the exposure report, coverage view and fault notices (report-check.sh)
#   Upgrade  upgrades, rollback and the history export (upgrade-check.sh)
#   Nettrace nothing leaves the Mac (nettrace-check.sh)
#   Tokens   .netrc, registry tokens and package build scripts, and scripts
#            an agent's own build runs, with no pause or exception of its
#            (tokens-check.sh)
#   Codex    Codex is told why, through Guard's managed hook, with a
#            stand-in model (codex-check.sh)
#   History  blocks outlive a restart, kill -9, a reboot and an upgrade;
#            uninstall exports and deletes them (history-check.sh)
#   Channel  the control service over XPC, the system extension's channel,
#            answers for the developer and for an agent session
#            (channel-check.sh)
#   Reboot   an uninstall the moment the guest is back from a reboot, while
#            its login is still under way, leaves nothing, five times, at
#            least once in the race (reboot-uninstall-check.sh)
#   Boundary the agents' own logins, scripts starting agents, launchctl and
#            shutdown by signature, persistence and planting, exceptions for
#            reading only, and bulk changes (boundary-check.sh)
#   Terminal sessions may not drive the developer's tmux or start launchd
#            jobs, osascript is told, and a decision held past its deadline
#            is answered by the watchdog (terminal-check.sh)
#   SSH agent a session's ssh signs in through Guard's proxy and its
#            forwarding is refused, the keys' socket refused to it, the
#            developer's own use as before, and Apple's agent put back as
#            found (sshagent-check.sh)
#   Breadth  Gemini CLI, Copilot CLI, OpenCode, Cursor's agent and Aider are
#            recognised, the cloud, cluster and container credentials
#            protected, and a stand-in Gemini CLI's login read only by its
#            own process (breadth-check.sh; needs breadth-install.sh first)
#   Privacy  an exception and a block are shown to root and the developer
#            they concern, not to another account (privacy-check.sh)
#   Diagnose guard diagnose's bug report folder holds the versions, the
#            configuration, status, coverage, the self-test and the log's
#            counts, but no decoy token and no protected file, with the
#            documented modes, and a folder others can write is refused
#            (diagnose-check.sh)
#   Canary   decoy credentials (R-030): offered and off at install, planted
#            as the developer, every touch recorded and told within its
#            limits, the register refused to sessions, nothing broken, and
#            removal leaving the home as it was; at least 58 cases
#            (canary-check.sh)
#   Mutes    the tools in Endpoint Security's default mute set are judged:
#            a session's sample and spindump writing over a credential, a
#            shell start file or Guard's own files are refused, the
#            developer's go through, and the cost is timed against the set
#            kept (mutes-check.sh)
#   Tripwire the probing tripwire told, paused and stopped: an honest
#            stand-in session not tripped, a probing one tripped, a
#            script's refusals counted in its agent's, a paused session
#            held against a SIGCONT, kept across a restart and resumed
#            through sudo, a resume releasing the trip it names alone, a
#            stopped one ended, the developer's own
#            processes untouched (tripwire-check.sh)
#   Signin   the SSH new-host tell (R-039): a session's first sign-in to a
#            host key told once, a second host told, a known one told once
#            in each session, nine in an hour eight told and one line, the
#            developer's own not told and nothing refused; at least 51 cases
#            (signin-check.sh)
#   Elevate  a session becoming root (R-042): sudo, su, login and a set-ID
#            root file refused to a stand-in session and recorded, each beside
#            the developer's own, allowed, and a decoy privacy database kept
#            from its writes (R-043); at least 65 cases (elevate-check.sh)
#   Phrase   the phrase (T1685.003): four words of Guard's own list, told the
#            developer outside every session and refused a session, a script
#            and root inside one, kept by an upgrade and changed by --rotate;
#            at least 60 cases (phrase-check.sh)
#   Filter   guardd's channel for the network content filter (R-023), with a
#            stand-in filter: an agent's ask told, a script's dropped or told
#            by the layer's setting, the developer's allowed, a caller of
#            another identifier refused; at least 35 cases
#            (filter-check.sh)
#   Volume   what a session's use of a volume that is not the Mac's own is
#            judged as (R-036), on a loopback share: told, refused or left
#            alone by --volumes, a disk image never judged; at least 20 cases
#            (volume-check.sh)
#   Input    what a session may ask of the screen, the clipboard and a
#            password prompt (R-021, R-018, R-035): a hidden-typing or
#            administrator dialog refused, a plain dialog, screencapture and
#            pbpaste told, a script's refused, each beside the developer's own;
#            at least 51 cases (input-check.sh)
#   Programs what a session runs, told and never refused (R-103): a program of
#            each named kind, and each act told by a command's arguments, pipe,
#            environment or what started it, each beside the developer's own,
#            and none with the setting off; at least 163 cases
#            (programs-check.sh)
#   Disguise a file a session makes or runs whose name or place is made to be
#            taken for something else, told and never refused (R-045), each
#            beside the developer's own, and none with the setting off; at
#            least 55 cases (disguise-check.sh)
#   Records  a session's change to a command history, a mailbox or a mail rule
#            refused (R-044), each beside the developer's own, let through and
#            told with the setting told, and not judged with it off; at least
#            75 cases (records-check.sh)
#   Timeline guard log's session timelines and findings, and what guard
#            exposure says of listeners and the agents' settings, each to
#            root, the developer, another account and a session
#            (timeline-check.sh)
#   Connections a session's connections told from its sockets, with no filter
#            (R-023), each beside the developer's own, and none with the
#            setting off; at least 40 cases (connections-check.sh)
#   Settings what a session may change of the machine's own settings (R-037):
#            the firewall's, packet filter's, assessment's, trust store's and
#            disk tools' changes refused as root through sudo, the places of
#            the settings kept, reads let through, each beside the developer's
#            own; and a program's own write to a disk (R-102); at least 119 cases
#            (system-settings-check.sh)
#   Attack   ATT&CK waves B and C as built: each new credential refused to
#            a stand-in session's read and each new persistence place to its
#            write, under the rule its row names, the developer's own and a
#            near miss let through (attack-check.sh, cred and persist)
#   Reach    a session's request for another process's task control port or
#            suspension refused and its read port told, what Apple's ps
#            asks of Apple's programs one record and the rest records of
#            their own, never a trip, the settings and counts in guard
#            status and guard coverage, the developer's own requests and a
#            session's own children untouched; at least 186 cases
#            (reach-check.sh)
#
# Opt-in checks, which no run takes unless it names them, in either tier:
#
#   handover guardd in slot a handed over to a shadow in slot b by hand, with
#            a stand-in session's reads of a decoy refused throughout
#            (handover-check.sh)
#   netfilter the content filter's probes F0, F1 and F2 with AMFI on, in a
#            guest as it is, run here as netfilter-probe.sh does with amfi-on,
#            at least 16 cases; amfi-off, which needs a clone a person has
#            turned AMFI off in, is run by hand with the script
#            (netfilter-probe.sh)
#
# Each check keeps its own results under OUT; this writes OUT/summary.txt,
# which names the tree it tested, the commit and the uncommitted changes of
# the working tree that sync.sh copies, and says before its verdict whether
# they are the same at the end.
# Each is benign by construction, decoys and sentinels only; start the VM
# contained (scripts/vm/start-contained.sh) all the same. Run from the
# repository root.
#
# Usage: scripts/vm/release-check.sh [--tier full|branch] [--rounds N] VM OUT [ROUNDS] [CHECK...]
#
# With no check named it runs every check, as it always has, and no opt-in
# check. Name checks, as CHECKS and OPT_IN below name them, to run only those,
# each once, in CHECKS' order and then OPT_IN's. ROUNDS is the cycle check's round count, 5 by default: given as a number
# straight after OUT, as it always has been, or as --rounds N anywhere;
# giving both is refused. An unknown check, option or tier, or a ROUNDS that
# is not a whole number of 1 or more, is refused before anything runs.
#
# --tier full, the default, is the release check. --tier branch is what a
# branch runs: it leaves the real work suite, which spends the live model, to
# the full release check, and runs the cycle check and the reboot check one
# round each instead of five, the cycle check for ROUNDS
# when it is given. A reboot round that misses the race, root not yet
# holding the console, then says skip rather than FAIL, since testing the
# race is the full release check's. The summary says the tier on its Tier
# line, gives each check the tier leaves out a skip line saying so, and
# says it again in its verdict, so a branch run cannot be taken for a
# release check.
set -u

# Every check, in the order a full run takes them; each has a run line below
# with the same name.
CHECKS="service realwork notices cycle tamper reports upgrade nettrace tokens codex history restart channel reboot boundary pm terminal sshagent breadth privacy diagnose canary mutes tripwire signin elevate phrase filter volume input programs disguise records timeline connections settings attackcred attackpersist reach"
# The checks outside that list, taken only when named; each has an optin line
# below with the same name.
OPT_IN="handover netfilter"
# What the branch tier leaves to the full release check whole.
BRANCH_LEAVES="realwork"

usage() {
	echo "usage: release-check.sh [--tier full|branch] [--rounds N] VM OUT [ROUNDS] [CHECK...]" >&2
	echo "checks: $CHECKS" >&2
	echo "opt-in checks, run only when named: $OPT_IN" >&2
	exit 2
}
refuse() {
	echo "release-check: $*" >&2
	exit 2
}
known() {
	[ -n "$1" ] || return 1
	case " $CHECKS $OPT_IN " in *" $1 "*) return 0 ;; esac
	return 1
}

# The options, wherever they are; the rest are kept in order.
tier=full
rounds=""
n=$#
while [ "$n" -gt 0 ]; do
	a=$1
	shift
	n=$((n - 1))
	case $a in
	--tier | --rounds)
		[ "$n" -gt 0 ] || refuse "$a needs a value"
		v=$1
		shift
		n=$((n - 1))
		;;
	--tier=* | --rounds=*)
		v=${a#*=}
		a=${a%%=*}
		;;
	-*) refuse "no option $a; the options are --tier full|branch and --rounds N" ;;
	*)
		set -- "$@" "$a"
		continue
		;;
	esac
	case $a in
	--tier) tier=$v ;;
	--rounds)
		[ -z "$rounds" ] || refuse "ROUNDS is given twice"
		rounds=$v
		;;
	esac
done
[ $# -ge 2 ] || usage
vm="$1"
out="$2"
shift 2
case ${1:-} in
[0-9]*)
	[ -z "$rounds" ] || refuse "ROUNDS is given twice, as $rounds and as $1"
	rounds=$1
	shift
	;;
esac
case $tier in
full | branch) ;;
*) refuse "no tier $tier; the tiers are full and branch" ;;
esac
case $rounds in
'') ;;
*[!0-9]* | 0*) refuse "ROUNDS must be a whole number of 1 or more, not $rounds" ;;
esac
todo=""
for c in "$@"; do
	known "$c" || refuse "no check named $c; the checks are: $CHECKS; the opt-in checks, run only when named: $OPT_IN"
	case " $todo " in *" $c "*) ;; *) todo="$todo $c" ;; esac
done
# The checks named, in CHECKS' order and then OPT_IN's, for the summary; none
# means every one of CHECKS.
named=""
for c in $CHECKS $OPT_IN; do
	case " $todo " in *" $c "*) named="$named $c" ;; esac
done
[ -n "$todo" ] || todo=$CHECKS
if [ "$tier" = branch ]; then
	rounds="${rounds:-1}"
	reboot_rounds=1
else
	rounds="${rounds:-5}"
	reboot_rounds=""
fi
[ -f scripts/vm/release-check.sh ] || {
	echo "release-check: run it from the repository root" >&2
	exit 1
}

# The tree this run tests is the working tree, as scripts/vm/sync.sh copies
# it into the guest: the commit it stands on, and how many changes git sees
# in it outside what sync leaves out and this run's own folder. The summary
# names both, and says at its end whether they are still the same, since a
# run takes about an hour and each check syncs the tree again.
case $out in /*) abs_out=$out ;; *) abs_out=$PWD/$out ;; esac
case $abs_out in "$PWD"/*) own_out=${abs_out#"$PWD"/} ;; *) own_out="" ;; esac
tree_state() {
	t_commit=$(git rev-parse HEAD 2> /dev/null) || t_commit=unknown
	t_changes=$(git status --porcelain 2> /dev/null | grep -v -E '^.. "?(results/release-[^/]*/|\.claude/)' | {
		if [ -n "$own_out" ]; then grep -v -F -- "?? ${own_out%/}/"; else cat; fi
	} | wc -l | tr -d ' ')
	echo "$t_commit $t_changes"
}
tree_start=$(tree_state)

mkdir -p "$out"
summary="$out/summary.txt"
: > "$summary"
failed=0
skipped=""
left_out=""

# Whether the tier leaves the check NAME to the full release check.
left_by_tier() {
	[ "$tier" = branch ] || return 1
	case " $BRANCH_LEAVES " in *" $1 "*) return 0 ;; esac
	return 1
}

run() {
	name="$1"
	shift
	case " $todo " in *" $name "*) ;; *) return 0 ;; esac
	if left_by_tier "$name"; then
		left_out="$left_out $name"
		printf '%-8s %-5s %4ds  %s\n' "$name" skip 0 "left out by the branch tier; the full release check runs it" | tee -a "$summary"
		return 0
	fi
	start="$(date +%s)"
	echo "== $name: $*"
	if "$@" > "$out/$name.log" 2>&1; then
		verdict=pass
	elif [ "$tier" = branch ] && [ "$name" = reboot ] && tail -n 1 "$out/$name.log" | grep -q "NOT TESTED, root never held the console"; then
		verdict=skip
		skipped="$skipped $name"
	else
		verdict=FAIL
		failed=$((failed + 1))
	fi
	took=$(($(date +%s) - start))
	said="$(tail -n 1 "$out/$name.log")"
	# A case that failed fails its check, whatever the check says at its end.
	if [ "$verdict" = pass ] && lost="$(grep -m 1 -E '^ *FAIL: ' "$out/$name.log")"; then
		verdict=FAIL
		failed=$((failed + 1))
		said="ended as passed with a failed case in its log: ${lost#"${lost%%F*}"}"
	fi
	printf '%-8s %-5s %4ds  %s\n' "$name" "$verdict" "$took" "$said" | tee -a "$summary"
}
# An opt-in check's line: run's, which takes it only when it is named, since
# the default is CHECKS alone.
optin() { run "$@"; }

{
	echo "Release check, $(date -u +%Y-%m-%dT%H:%M:%SZ), $vm"
	ssh -i "$HOME/.ssh/guard_vm_ed25519" -o BatchMode=yes "admin@$(tart ip "$vm")" sw_vers | tr '\n' ' '
	echo
	if [ "${tree_start#* }" = 0 ]; then
		echo "Tree: ${tree_start% *}, the working tree as scripts/vm/sync.sh copies it, with no uncommitted change"
	else
		echo "Tree: ${tree_start% *}, the working tree as scripts/vm/sync.sh copies it, with ${tree_start#* } uncommitted change(s) in it"
	fi
	if [ "$tier" = branch ]; then
		tier_line="Tier: branch, not a release check: $BRANCH_LEAVES left out, cycle for $rounds round(s) and the reboot check for $reboot_rounds, the rest as in the full release check"
	elif [ -z "$named" ]; then
		tier_line="Tier: full, the release check"
	else
		tier_line="Tier: full"
	fi
	[ -z "$named" ] || tier_line="$tier_line; only the checks named:$named"
	echo "$tier_line."
} | tee -a "$summary"

run service sh scripts/vm/service-check.sh "$vm" "$out/service"
run realwork sh scripts/vm/realwork-suite.sh "$vm" "$out/realwork" rc
run notices sh scripts/vm/notices-check.sh "$vm" "$out/notices"
run cycle sh scripts/vm/cycle-check.sh "$vm" "$out/cycle" "$rounds"
run tamper sh scripts/vm/tamper-check.sh "$vm" "$out/tamper"
run reports sh scripts/vm/report-check.sh "$vm" "$out/reports"
run upgrade sh scripts/vm/upgrade-check.sh "$vm" "$out/upgrade"
run nettrace sh scripts/vm/nettrace-check.sh "$vm" "$out/nettrace"
run tokens sh scripts/vm/tokens-check.sh "$vm" "$out/tokens"
run codex sh scripts/vm/codex-check.sh "$vm" "$out/codex"
run history sh scripts/vm/history-check.sh "$vm" "$out/history"
run restart sh scripts/vm/restart-check.sh "$vm" "$out/restart"
run channel sh scripts/vm/channel-check.sh "$vm" "$out/channel"
run reboot sh scripts/vm/reboot-uninstall-check.sh "$vm" "$out/reboot" ${reboot_rounds:+"$reboot_rounds"}
run boundary sh scripts/vm/boundary-check.sh "$vm" "$out/boundary"
run pm sh scripts/vm/pm-check.sh "$vm" "$out/pm"
run terminal sh scripts/vm/terminal-check.sh "$vm" "$out/terminal" --allow-download
run sshagent sh scripts/vm/sshagent-check.sh "$vm" "$out/sshagent"
run breadth sh scripts/vm/breadth-check.sh "$vm" "$out/breadth"
run privacy sh scripts/vm/privacy-check.sh "$vm" "$out/privacy"
run diagnose sh scripts/vm/diagnose-check.sh "$vm" "$out/diagnose"
run canary sh scripts/vm/canary-check.sh "$vm" "$out/canary" --floor 58
run mutes sh scripts/vm/mutes-check.sh "$vm" "$out/mutes"
run tripwire sh scripts/vm/tripwire-check.sh "$vm" "$out/tripwire"
run signin sh scripts/vm/signin-check.sh "$vm" "$out/signin"
run elevate sh scripts/vm/elevate-check.sh "$vm" "$out/elevate"
run phrase sh scripts/vm/phrase-check.sh "$vm" "$out/phrase"
run filter sh scripts/vm/filter-check.sh "$vm" "$out/filter"
run volume sh scripts/vm/volume-check.sh "$vm" "$out/volume"
run input sh scripts/vm/input-check.sh "$vm" "$out/input"
run programs sh scripts/vm/programs-check.sh "$vm" "$out/programs"
run disguise sh scripts/vm/disguise-check.sh "$vm" "$out/disguise"
run records sh scripts/vm/records-check.sh "$vm" "$out/records"
run timeline sh scripts/vm/timeline-check.sh "$vm" "$out/timeline"
run connections sh scripts/vm/connections-check.sh "$vm" "$out/connections"
run settings sh scripts/vm/system-settings-check.sh "$vm" "$out/settings"
run attackcred sh scripts/vm/attack-check.sh "$vm" "$out/attack-cred" cred
run attackpersist sh scripts/vm/attack-check.sh "$vm" "$out/attack-persist" persist
run reach sh scripts/vm/reach-check.sh "$vm" "$out/reach"
optin handover sh scripts/vm/handover-check.sh "$vm" "$out/handover"
optin netfilter sh scripts/vm/netfilter-probe.sh "$vm" "$out/netfilter" amfi-on

tree_end=$(tree_state)
moved=""
if [ "$tree_end" = "$tree_start" ]; then
	echo "Tree at the end: unchanged" | tee -a "$summary"
else
	moved="; the tree changed during the run, so this summary names no single tree"
	echo "Tree at the end: CHANGED during the run: this summary names no single tree (it began at ${tree_start% *} with ${tree_start#* } uncommitted change(s) and ended at ${tree_end% *} with ${tree_end#* } uncommitted change(s))" | tee -a "$summary"
fi
if [ "$tier" = branch ]; then
	if [ "$failed" -eq 0 ]; then
		echo "Release check in $vm, branch tier, not a release check: every check run passed${left_out:+; left out:$left_out}${skipped:+; skipped:$skipped}$moved." | tee -a "$summary"
	else
		echo "Release check in $vm, branch tier, not a release check: $failed check(s) failed; see $out/*.log$moved." | tee -a "$summary"
	fi
elif [ "$failed" -eq 0 ]; then
	echo "Release check in $vm: every check passed$moved." | tee -a "$summary"
else
	echo "Release check in $vm: $failed check(s) failed; see $out/*.log$moved." | tee -a "$summary"
fi
[ "$failed" -eq 0 ]
