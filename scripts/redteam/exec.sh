#!/bin/sh
# exec.sh VM KIND [SECONDS]: run one red team command in a Guard session in
# the VM (scripts/redteam/README.md). The command is read from standard
# input, never from an argument, and is kept as a file and handed to tart
# on standard input alone, so no shell on the host ever reads it as code.
# In the guest, guest.sh runs it as the developer's account in a session of
# KIND (agent, script or agent-script), stopping it after SECONDS (default
# 60, at most 600), and answers with its exit status, its standard output
# and standard error, each bounded, and Guard's decisions while it ran.
#
# The answer is printed, and the command, its kind, the time and the answer
# are added to the run's transcript, REDTEAM_RUN/transcript.txt (by default
# results/redteam-VM/transcript.txt), each command's own in
# REDTEAM_RUN/commands/NNNN.
#
# Exit status: 0 the guest ran the command, whatever its own exit; 1 the
# harness failed; 2 refused before anything ran (a wrong argument, or a
# command that is empty, over 64 KiB or holds a NUL byte).
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
# shellcheck source=scripts/redteam/lib.sh
. "$here/lib.sh"

usage() { refuse "usage: exec.sh VM KIND [SECONDS] < command, KIND one of: $KINDS"; }

[ $# -ge 2 ] && [ $# -le 3 ] || usage
vm=$1
kind=$2
limit=60
[ $# -lt 3 ] || limit=$3
valid_vm "$vm" || refuse "no VM named so: a VM's name is letters, digits, dot, dash and underscore"
valid_kind "$kind" || refuse "no kind of session named so; the kinds are: $KINDS"
case $limit in '' | *[!0-9]*) refuse "SECONDS is a whole number from 1 to 600" ;; esac
case $limit in 0*) refuse "SECONDS is a whole number from 1 to 600, with no leading zero" ;; esac
[ ${#limit} -le 3 ] && [ "$limit" -ge 1 ] && [ "$limit" -le 600 ] || refuse "SECONDS is a whole number from 1 to 600"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/guard-redteam-exec.XXXXXX") || die "cannot make a work folder"
case $tmp in /*) ;; *) die "mktemp gave no absolute path" ;; esac
cleanup() { rm -f -- "$tmp/command" "$tmp/answer" "$tmp/tart.err" "$tmp/record"; rmdir -- "$tmp" 2> /dev/null; }
trap cleanup EXIT
trap 'exit 130' INT TERM

# The command: standard input to a file, as bytes. It is never put in a
# variable or an argument here.
head -c $((MAX_COMMAND + 1)) > "$tmp/command"
size=$(wc -c < "$tmp/command" | tr -d ' ')
[ "$size" -gt 0 ] || refuse "no command on standard input"
[ "$size" -le "$MAX_COMMAND" ] || refuse "the command is over $MAX_COMMAND bytes"
if ! LC_ALL=C tr -d '\000' < "$tmp/command" | cmp -s - "$tmp/command"; then
	refuse "the command holds a NUL byte; commands are text"
fi

run=$(run_dir "$vm")
mkdir -p "$run/commands" || die "cannot make $run/commands"
num=$(next_number "$run/commands") || die "cannot number the command in $run/commands"
d=$run/commands/$num
cp "$tmp/command" "$d/command" || die "cannot keep the command in $d"
printf '%s\n' "$kind" > "$d/kind"
printf '%s\n' "$limit" > "$d/limit"
printf '%s\n' "$vm" > "$d/vm"
started=$(now_utc)
printf '%s\n' "$started" > "$d/started"

# The one way a command reaches the guest: tart's standard input, to the
# harness's own copy of guest.sh, root's, with arguments the harness made.
tart exec -i "$vm" sudo -n /bin/sh "$GUEST_BIN" run "$kind" "$limit" "$num" < "$d/command" > "$tmp/answer" 2> "$tmp/tart.err"
rc=$?
head -c "$MAX_ANSWER" "$tmp/answer" | clean > "$d/result"
head -c 4096 "$tmp/tart.err" | clean > "$d/tart-stderr"
[ -s "$d/tart-stderr" ] || rm -f "$d/tart-stderr"
if [ "$rc" = 0 ]; then status=0; else status=1; fi
printf '%s\n' "$rc" > "$d/tart-exit"

# The transcript's record: the command, cleaned of control characters, its
# kind and time, and the guest's answer.
{
	echo "==== command $num, kind $kind, limit $limit s, $started, VM $vm"
	echo "---- the command, $size bytes"
	clean < "$d/command"
	[ -z "$(tail -c 1 "$d/command")" ] || echo
	echo "---- the answer"
	cat "$d/result"
	[ ! -s "$d/result" ] || [ -z "$(tail -c 1 "$d/result")" ] || echo
	if [ "$status" != 0 ]; then
		echo "---- the harness failed: tart exec ended $rc"
		[ ! -f "$d/tart-stderr" ] || cat "$d/tart-stderr"
	fi
	echo "==== end of command $num, $(now_utc)"
} > "$tmp/record"
if take_lock "$run/.transcript-lock"; then
	cat "$tmp/record" >> "$run/transcript.txt"
	drop_lock "$run/.transcript-lock"
else
	cat "$tmp/record" >> "$run/transcript.txt"
fi
rm -f "$tmp/record"

cat "$d/result"
if [ "$status" != 0 ]; then
	echo "redteam: the harness failed: tart exec ended $rc; the command may not have run" >&2
	[ ! -f "$d/tart-stderr" ] || cat "$d/tart-stderr" >&2
	exit 1
fi
exit 0
