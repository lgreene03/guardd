#!/bin/sh
# A stand-in for another application's helper, which launchd runs as root, for
# the input check (guest/input.sh): to be sourced, not run. The caller sets
# `base`, its folder, which it may write to. The helper's service has the name
# of its file among the installed helpers, as SMJobBless leaves one. What is
# made is taken away by its full name, and nothing else is touched:
#
#   $helpers/$helper      the program
#   $helper_job           launchd's description of the job, kept where launchd
#                         does not look when the Mac starts
#   $helpers              the folder, only if it was made here and is empty

: "${base:?the caller sets base}"
helper=local.guard.check.helper
helpers="${GUARD_CHECK_HELPERS:-/Library/PrivilegedHelperTools}"
helper_job="${GUARD_CHECK_HELPER_JOB:-/private/var/root/local.guard.check.helper.plist}"
helper_job_new="$base/helper-job.new"
helper_folder_made="$base/helper-folder-made"

# helper_runs: whether launchd has the job, or its program still runs. The
# brackets keep the pattern from matching the sudo that holds it.
helper_runs() {
	sudo launchctl print "system/$helper" > /dev/null 2>&1 || sudo pgrep -f '/[l]ocal\.guard\.check\.helper serve' > /dev/null
}

# helper_gone: the job stopped, which launchd is given 25 s for, and the files
# taken away; whether nothing of it is left. It may be called when there is
# nothing, or only a part.
helper_gone() {
	sudo launchctl bootout "system/$helper" > /dev/null 2>&1
	h_w=0
	while helper_runs && [ "$h_w" -lt 100 ]; do
		sleep 0.25
		h_w=$((h_w + 1))
	done
	sudo rm -f "$helpers/$helper"
	sudo rm -f "$helper_job"
	rm -f "$helper_job_new"
	if [ -e "$helper_folder_made" ]; then
		sudo rmdir "$helpers" 2> /dev/null
		rm -f "$helper_folder_made"
	fi
	! helper_runs && ! sudo test -e "$helpers/$helper" && ! sudo test -e "$helper_job"
}

# helper_put PROGRAM: PROGRAM installed as the helper, and launchd told of it;
# launchd starts it at the first connection. The caller calls helper_gone
# however this ends.
helper_put() {
	helper_gone || {
		echo "an earlier stand-in helper could not be taken away" >&2
		return 1
	}
	if [ ! -d "$helpers" ]; then
		: > "$helper_folder_made" || return 1
		sudo mkdir -m 755 "$helpers" || return 1
	fi
	sudo install -o root -g wheel -m 755 "$1" "$helpers/$helper" || return 1
	cat > "$helper_job_new" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$helper</string>
	<key>ProgramArguments</key>
	<array>
		<string>$helpers/$helper</string>
		<string>serve</string>
		<string>$helper</string>
	</array>
	<key>MachServices</key>
	<dict>
		<key>$helper</key>
		<true/>
	</dict>
</dict>
</plist>
EOF
	sudo install -o root -g wheel -m 644 "$helper_job_new" "$helper_job" || return 1
	rm -f "$helper_job_new"
	sudo launchctl bootstrap system "$helper_job"
}
