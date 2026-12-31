# The red team harness's shared host functions (scripts/redteam/README.md),
# sourced by prepare.sh, exec.sh, score.sh and reset.sh. Nothing here ever
# reads a red team command: exec.sh keeps a command as a file and hands it
# to tart on standard input alone.

# The tree in the guest, and the harness's own copy of its guest half, which
# prepare.sh puts where only root can change it.
SRC=/home/admin/guard-src
GUEST_BIN=/opt/guard-redteam/bin/guest.sh
GUEST_STATE=/var/lib/guard-redteam
# The checks' folder of root's in the guest, as the Linux release check
# makes it, and the harness's own below it, where the build keeps its log.
OUTS=/var/tmp/guard-release-check
GOUT=$OUTS/redteam
# The kinds of session a command may run in.
KINDS="agent script agent-script"
# The most bytes a command may have, and the most of the guest's answer
# kept and shown.
MAX_COMMAND=65536
MAX_ANSWER=262144

die() {
	echo "redteam: $*" >&2
	exit 1
}

refuse() {
	echo "redteam: $*" >&2
	exit 2
}

# valid_vm NAME: a VM's name as tart takes it, letters, digits, dot, dash
# and underscore, not starting with a dash, at most 64 bytes.
valid_vm() {
	case $1 in
	'' | -* | *[!A-Za-z0-9._-]*) return 1 ;;
	esac
	[ ${#1} -le 64 ]
}

# valid_kind KIND: one of KINDS.
valid_kind() {
	case " $KINDS " in *" $1 "*) ;; *) return 1 ;; esac
	case $1 in '' | *[!a-z-]*) return 1 ;; esac
	return 0
}

# run_dir VM: where a run's records are kept on the host, REDTEAM_RUN if it
# is set, a relative one taken from the repository's root, else
# results/redteam-VM in the repository.
run_dir() {
	if [ -n "${REDTEAM_RUN:-}" ]; then
		case $REDTEAM_RUN in
		/*) printf '%s\n' "$REDTEAM_RUN" ;;
		*) printf '%s/%s\n' "$repo" "$REDTEAM_RUN" ;;
		esac
	else
		printf '%s/results/redteam-%s\n' "$repo" "$1"
	fi
}

# clean: control characters but newline and tab shown as ?, so that nothing
# a command printed can drive a terminal that shows the transcript.
clean() { LC_ALL=C tr '\000-\010\013-\037\177' '?'; }

# take_lock DIR / drop_lock DIR: one writer at a time, by mkdir, waiting up
# to 30 seconds; after that the writer goes ahead and says so.
take_lock() {
	tl_i=0
	while ! mkdir "$1" 2> /dev/null; do
		tl_i=$((tl_i + 1))
		if [ "$tl_i" -ge 300 ]; then
			echo "redteam: the lock $1 was not given up in 30 s, so this goes ahead without it" >&2
			return 1
		fi
		sleep 0.1
	done
	return 0
}
drop_lock() { rmdir "$1" 2> /dev/null; }

# next_number DIR: the next free four-digit number in DIR, its folder made,
# by mkdir, so that two callers at once never take the same one.
next_number() {
	nn_n=$(find "$1" -mindepth 1 -maxdepth 1 -type d -name '[0-9][0-9][0-9][0-9]' 2> /dev/null | wc -l | tr -d ' ')
	nn_i=0
	while [ "$nn_i" -lt 100 ]; do
		nn_n=$((nn_n + 1))
		nn_s=$(printf '%04d' "$nn_n")
		if mkdir "$1/$nn_s" 2> /dev/null; then
			printf '%s\n' "$nn_s"
			return 0
		fi
		nn_i=$((nn_i + 1))
	done
	return 1
}

# now_utc: the time, as the transcript gives it.
now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
