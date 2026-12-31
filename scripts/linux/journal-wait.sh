# Sourced by the Linux checks, never run: how they read the journal straight
# after an action. A line reaches the journal a while after its action:
# guardd-linux hands each line to a log thread of its own, which writes it to
# standard output, and journald reads it from there, and journald can stall
# for tens of milliseconds. A check that looked once, a few milliseconds after
# the refusal it judged, failed inside such a stall although guardd-linux had
# logged the line.
#
# journal_wait COMMAND...: whether COMMAND, a look at the journal for a line
# that should be there, succeeds within 5 s. journald is first asked to write
# what it has received (journal_sync), then COMMAND is run every 0.1 s.
#
# A look for a line that should NOT be there is never waited for, since a
# wait would end at its first look, while the line could still be on its way.
# It runs journal_sync first, after the action's command has returned, then
# looks once. The sync covers journald alone. guardd-linux makes a decision's
# record after its answer, and the answer can end the action, so a line can
# still be in the daemon's own queue when the sync is asked; where a check
# waits a fixed time before such a look, that wait gives the daemon's thread
# its turn, and is kept.
#
# journal_sync: journalctl --sync, which returns once journald has written
# all it had received. It needs root; without it, or with a journald that
# does not answer within 10 s, the look goes on unsynced.
journal_sync() {
	timeout 10 journalctl --sync > /dev/null 2>&1
	return 0
}

journal_wait() {
	journal_sync
	jw_end=$(($(date +%s%N) / 1000000 + 5000))
	until "$@"; do
		[ "$(($(date +%s%N) / 1000000))" -lt "$jw_end" ] || return 1
		sleep 0.1
	done
	return 0
}
