#!/bin/sh
# The names of the guardd that is running, from the slot the installer wrote
# to active-slot. Function definitions only, nothing run at the top level, so
# this is sourced, never run: `. "$(dirname "$0")/slot.sh"`. A script on the
# host asks the guest the same way: ssh ... "/bin/sh -c '. PATH/slot.sh; guard_label'".
#
# Each function reads the file again, so a name asked after an install or an
# upgrade is the new one; hold none of them in a variable across either.
#
# Before slots the one job was local.guard.guardd and there was no
# active-slot, so each name falls back to that layout's. A script that asks
# these works on an install of either layout, and with Guard absent gets the
# old layout's names.

# a or b, or nothing where active-slot is not a plain file naming one.
guard_slot() {
	gs_file="/Library/Application Support/Guard/active-slot"
	[ -f "$gs_file" ] && [ ! -L "$gs_file" ] || return 0
	gs_word="$(cat "$gs_file" 2> /dev/null)"
	case "$gs_word" in
	a | b) printf '%s' "$gs_word" ;;
	esac
}

# The daemon's launchd job: local.guard.guardd.SLOT.
guard_label() {
	gl_slot="$(guard_slot)"
	if [ -n "$gl_slot" ]; then
		printf 'local.guard.guardd.%s' "$gl_slot"
	else
		printf 'local.guard.guardd'
	fi
}

# The program the job runs: the one in the active slot's bundle, the slot's bare
# program where the install is of the layout before the bundle, or bin/guardd
# before slots (slot_program and slot_bare in guard-setup.sh).
guard_program() {
	gp_slot="$(guard_slot)"
	gp_dir="/Library/Application Support/Guard/slots/$gp_slot"
	if [ -n "$gp_slot" ] && [ -e "$gp_dir/guardd" ]; then
		printf '%s/guardd' "$gp_dir"
	elif [ -n "$gp_slot" ]; then
		printf '%s/guardd.app/Contents/MacOS/guardd' "$gp_dir"
	else
		printf '/Library/Application Support/Guard/bin/guardd'
	fi
}

# The job's property list.
guard_plist() { printf '/Library/LaunchDaemons/%s.plist' "$(guard_label)"; }

# The control service the daemon registers: local.guard.control.SLOT.
guard_service() {
	gv_slot="$(guard_slot)"
	if [ -n "$gv_slot" ]; then
		printf 'local.guard.control.%s' "$gv_slot"
	else
		printf 'local.guard.control'
	fi
}

# Stops the daemon's job and waits, twenty seconds at most, for guardd to end:
# bootout returns before it has, which can take over two seconds. Fails when a
# guardd still runs.
guard_down() {
	sudo -n launchctl bootout "system/$(guard_label)" 2> /dev/null || true
	gd_n=0
	while pgrep -x guardd > /dev/null; do
		[ "$gd_n" -lt 40 ] || return 1
		sleep 0.5
		gd_n=$((gd_n + 1))
	done
}
