#!/bin/sh
# What the handover check asks of the owner and mode of guardd's decision logs,
# kept apart so that a host test can run it (scripts/vm/test-handover-early.sh).
# Sourced, not run: it defines modes_ok and nothing else.

# modes_ok OWNER MODE FILE...: each FILE, read as root through sudo, is OWNER's
# with MODE. modes_bad says which are not, and how they are.
modes_ok() {
	mo_owner="$1"
	mo_mode="$2"
	shift 2
	modes_bad=""
	for mo_file in "$@"; do
		mo_got="$(sudo -n stat -f '%Su %Lp' "$mo_file" 2> /dev/null)"
		[ "$mo_got" = "$mo_owner $mo_mode" ] || modes_bad="$modes_bad ${mo_file##*/}: ${mo_got:-not there};"
	done
	[ -z "$modes_bad" ]
}
