#!/bin/sh
# Runs inside the guest as admin, the developer, for scripts/vm/volume-check.sh,
# with Guard installed by guard-daemon.sh at log level all with the stand-in
# root /Users/Shared/volume/agent-sh, a copy of /bin/sh that guardd treats as a
# Claude Code session, and an install script's session made as npm's lifecycle
# variable makes one. What a session's use of a volume that is not the Mac's
# own is judged as (R-036). A disk image is a disk image to the kernel, which
# Guard never judges, and the VM has no external disk, so the one volume the
# Mac judges that the VM can make is a share: a loopback NFS mount of a folder
# of the check's own, which the Mac calls a shared folder. Where none can be
# made, the check says so and shows only that a disk image is not judged, and
# its floor, which counts what a share shows, is not reached:
#
#   setup    the check's folder, the stand-in session, a disk image mounted
#            by the developer, and the share: the folder exported to
#            127.0.0.1 and mounted, with the state nfsd was found in kept
#   default  Guard as installed, told: the developer's own write to the image
#            leaves no record, and a session's write to it, which the kernel
#            calls a disk image, is not judged; a session's writes into a
#            folder with a sync client's name told once
#   shared   Guard installed again with --volumes told: a session's first write
#            to the share told under R-036 and let through, paired with the
#            developer's own; its second, in the same session, not told again;
#            a new session's read told; a session whose project is on the share
#            not told of it; then with --volume-own naming the share, the same
#            session's write, shown made, not told, which the told write above
#            is the control of
#   refused  Guard installed again with --volumes refused: an install script's
#            write to the share refused under R-036, paired with the developer's
#            own, and the agent's write still told, let through
#   off      Guard installed again with --volumes off: a session's write to the
#            share, shown made, is not told
#   clean    the mounts, the images, the export, and nfsd as it was found
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/volume/results; "note: " lines are records, not judged. The
# flags are guardd's and the installer's:
# guard-setup's --volumes off|told|refused, --volume-own MOUNT and
# --no-volume-own; a flag the installer does not take stops the arm that needs
# it, said as a failure. That a loopback NFS mount
# is a shared folder to guardd is scripts/vm/volume-probe.sh's to record.
# Usage: sh volume.sh STEP
set -u

# The two paths a host test moves, to run clean-up over stand-ins.
base="${GUARD_CHECK_BASE:-/Users/Shared/volume}"
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"
# shellcheck disable=SC1091 # beside this script.
. "$guest/slot.sh"
mnt="$base/mnt"
# Named as a sync client names its folder; no client is installed.
synced="/Users/admin/Dropbox (Guard Check)"
exports="${GUARD_CHECK_EXPORTS:-/etc/exports}"
repo=/Users/admin/guard
payload="$repo/target/payload"

# reinstall FLAG...: Guard installed again from the payload the first install
# made, with the stand-in agent and FLAGs; whether it ran and holds R-036 is
# a case of its own.
reinstall() {
	if sudo /bin/sh "$payload/bin/guard-setup" install --from "$payload" --grant-full-disk-access-in-vm --root "claude_code:path:$agent" --log-level all "$@" > "$base/install.out" 2>&1; then
		sleep 2
		if pgrep -x guardd > /dev/null && strings "$(guard_program)" | grep -q -F R-036; then
			return 0
		fi
		fail "arm $*: guardd does not run, or does not hold R-036, after the install"
		return 1
	fi
	fail "arm $*: the installer would not take the flags, so what they set is not checked: $(tail -n 2 "$base/install.out" | tr '\n' ' ' | cut -c 1-250)"
	return 1
}
# tool NAME: the path of a system tool, since the PATH of a shell in a VM may
# lack /sbin and /usr/sbin.
tool() {
	for tl_d in /usr/bin /usr/sbin /sbin /bin; do
		if [ -x "$tl_d/$1" ]; then
			echo "$tl_d/$1"
			return 0
		fi
	done
	echo "$1"
}
# The sessions start in a folder of their own. The library starts them in
# $base, which would make $base their project, and the share is mounted inside
# it, so R-036 would rightly take the share as the project's own.
desk="$base/desk"
in_session() { (cd "$desk" && bounded "$agent" -c "$1; echo \"exit \$?\""); }
in_script() { (cd "$desk" && /usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c "$1; echo \"exit \$?\"") 2>&1; }
# setup_step NAME COMMAND...: COMMAND run, its first words of output and its exit
# status said, and its status given back.
setup_step() {
	ss_name=$1
	shift
	"$@" > "$work/step-$ss_name.out" 2>&1
	ss_rc=$?
	note "setup: step $ss_name: $* : exit $ss_rc: $(head -n 3 "$work/step-$ss_name.out" | tr '\n' ' ' | cut -c 1-200)"
	return "$ss_rc"
}
# share_unmade WHY: no share could be made. The share is expected to work in a
# test VM, so it is a failure, which the run fails on; only a caller who knows
# this VM cannot, and says so with VOLUME_NO_SHARE=yes, has it a note, and the
# arms that need the share are skipped, said.
share_unmade() {
	if [ "${VOLUME_NO_SHARE:-no}" = yes ]; then
		note "setup: no share was made, which VOLUME_NO_SHARE=yes allows, so no volume the Mac judges is there and the shared, refused and off arms are skipped: $1"
	else
		fail "setup: no loopback NFS share could be made in a VM where it is expected, so the shared, refused and off arms did not run (VOLUME_NO_SHARE=yes says this VM cannot): $1"
	fi
}
# share_made: whether setup made the share.
share_made() { [ "$(cat "$base/share" 2> /dev/null)" = yes ]; }
# wrote_by WHO FILE WORD: WHO's command writes WORD into FILE and it is there,
# so that a use not told is a use that was made.
wrote_by() {
	wb_out="$($1 "echo $3 > '$2'; true")"
	[ "$(exit_of "$wb_out")" = 0 ] && [ "$(cat "$2" 2> /dev/null)" = "$3" ]
}

case "${1:?setup, default, shared, refused, off or clean}" in
setup)
	sudo rm -rf "$base"
	sudo mkdir -p "$base" "$work" "$desk" "$mnt/a" "$mnt/nfs" "$base/export"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	echo no > "$base/share"
	sudo cp /bin/sh "$agent"
	sudo chmod 755 "$agent"
	hdiutil create -size 12m -fs APFS -volname GuardVolumea -ov "$work/a.dmg" > "$work/create-a.out" 2>&1 || fail "setup: the image could not be made: $(tr '\n' ' ' < "$work/create-a.out" | cut -c 1-200)"
	hdiutil attach "$work/a.dmg" -mountpoint "$mnt/a" -nobrowse > "$work/attach-a.out" 2>&1 || fail "setup: the image would not attach: $(tr '\n' ' ' < "$work/attach-a.out" | cut -c 1-200)"
	mkdir -p "$mnt/a/proj"
	note "setup: macOS $(sw_vers -productVersion); $(mount | grep -c "$mnt/a") image mounted at $mnt/a"
	# The share: the folder of the check's own exported to the loopback network
	# and mounted, with nfsd's state kept to be put back. Each step is said with
	# its exit status. The export line is the one macOS's mountd reads: a
	# network and its mask, 127.0.0.0 and 255.255.255.0, for one host with a mask
	# of all ones is refused ("Bad mask") and then nothing is exported; and
	# the tools are named by their paths, since the PATH a shell is given in a VM
	# may lack /sbin.
	setup_status=$status
	if [ -e "$exports" ]; then
		share_unmade "an /etc/exports is there already, so none is written and no share is made"
		exit "$setup_status"
	fi
	printf '%s\n' "$base/export -network 127.0.0.0 -mask 255.255.255.0 -alldirs" > "$work/exports.new"
	sudo /sbin/nfsd status > "$base/nfsd.was" 2>&1
	if ! sudo cp "$work/exports.new" "$exports" 2> "$work/exports.err"; then
		share_unmade "the export could not be written: $(head -n 1 "$work/exports.err" 2> /dev/null)"
		exit "$setup_status"
	fi
	note "setup: wrote $exports: $(cat "$work/exports.new"); nfsd was: $(tr '\n' ' ' < "$base/nfsd.was" | cut -c 1-100)"
	setup_step nfsd-start sudo /sbin/nfsd start || setup_step nfsd-enable sudo /sbin/nfsd enable
	# nfsd start returns before nfsd runs, and checkexports needs it running.
	w=0
	while /sbin/nfsd status 2>&1 | grep -q "nfsd is not running" && [ "$w" -lt 50 ]; do
		sleep 0.2
		w=$((w + 1))
	done
	note "setup: nfsd waited for: $w looks of 0.2 s"
	# What mountd would refuse of the file: nothing is printed for a valid one.
	sudo /sbin/nfsd checkexports > "$work/checkexports.out" 2>&1
	note "setup: step checkexports: exit $?: $(tr '\n' ' ' < "$work/checkexports.out" | cut -c 1-200)"
	if [ -s "$work/checkexports.out" ]; then
		fail "setup: nfsd does not accept the export the check wrote, so nothing is exported: $(tr '\n' ' ' < "$work/checkexports.out" | cut -c 1-200)"
		exit "$setup_status"
	fi
	setup_step nfsd-update sudo /sbin/nfsd update
	setup_step rpcbind "$(tool rpcinfo)" -p 127.0.0.1
	# The export is there once showmount lists it, which takes a moment after
	# nfsd is told to read the file.
	sm="$(tool showmount)"
	w=0
	until "$sm" -e 127.0.0.1 2> /dev/null | grep -q -F "$base/export" || [ "$w" -ge 50 ]; do
		sleep 0.2
		w=$((w + 1))
	done
	"$sm" -e 127.0.0.1 > "$work/showmount.out" 2>&1
	note "setup: step showmount -e 127.0.0.1: listed after $w looks of 0.2 s: $(tr '\n' ' ' < "$work/showmount.out" | cut -c 1-200)"
	if ! grep -q -F "$base/export" "$work/showmount.out"; then
		share_unmade "showmount -e 127.0.0.1 did not list the export in 10 s"
		exit "$setup_status"
	fi
	if setup_step mount sudo /sbin/mount_nfs -o resvport,nolocks,vers=3 "127.0.0.1:$base/export" "$mnt/nfs"; then
		mkdir -p "$mnt/nfs/proj"
		echo yes > "$base/share"
		pass "setup: a loopback NFS mount of the check's own folder is made: $(/sbin/mount | grep "$mnt/nfs" | cut -c 1-120)"
	else
		share_unmade "mount_nfs would not mount the export: $(tr '\n' ' ' < "$work/step-mount.out" | cut -c 1-200)"
	fi
	exit "$setup_status"
	;;
default)
	# The image attached again now that guardd runs, so that its mount event
	# says it is one. Of a volume mounted before guardd started the flags alone
	# say what it is, and an image's look removable.
	hdiutil detach "$mnt/a" > "$work/attach-again.out" 2>&1 && hdiutil attach "$work/a.dmg" -mountpoint "$mnt/a" -nobrowse >> "$work/attach-again.out" 2>&1 \
		|| fail "default: the image could not be attached again: $(tr '\n' ' ' < "$work/attach-again.out" | cut -c 1-200)"
	m="$(log_mark)"
	as_developer "echo dev > '$mnt/a/dev1'; cat '$mnt/a/dev1' > /dev/null" > /dev/null
	sleep 1
	if ! log_since "$m" | grep -F '"rule":"R-036"' | grep -F -q "$mnt/a"; then
		pass "default: the developer's own write and read of the image leave no record under R-036"
	else
		fail "default: the developer's own use of the image left a record under R-036"
	fi
	m="$(log_mark)"
	out="$(in_session "echo s > '$mnt/a/s1'; cat '$mnt/a/s1' > /dev/null")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(cat "$mnt/a/s1" 2> /dev/null)" = s ] && ! log_since "$m" | grep -F '"rule":"R-036"' | grep -F -q "$mnt/a"; then
		pass "default: a session's write to the image, made, which the kernel calls a disk image, is not judged"
	else
		fail "default: a session's use of the image: $(printf '%s' "$out" | tr '\n' ' '), $(log_since "$m" | grep -c '"rule":"R-036"') record(s) under R-036"
	fi
	# A folder with a sync client's name, which needs no share: the developer's
	# write is nothing, a session's writes are told once and made, and its read
	# is nothing.
	mkdir -p "$synced"
	m="$(log_mark)"
	as_developer "echo dev > '$synced/d1'" > /dev/null
	out="$(in_session "cat '$synced/d1'")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && ! log_since "$m" | grep -F '"rule":"R-036"' | grep -F -q "$synced"; then
		pass "default: the developer's write into a synced folder, and a session's read there, leave no record under R-036"
	else
		fail "default: the developer's write into a synced folder or a session's read there was told or not made (exit $(exit_of "$out"))"
	fi
	m="$(log_mark)"
	out="$(in_session "echo 1 > '$synced/s1'; echo 2 > '$synced/s2'")"
	sleep 2
	n="$(recorded_count "$m" R-036 log allow "$synced")"
	if [ "$(exit_of "$out")" = 0 ] && [ "$(cat "$synced/s2" 2> /dev/null)" = 2 ] && [ "${n:-0}" = 1 ]; then
		pass "default: a session's two writes into a synced folder are made, and told once"
	else
		fail "default: a session's two writes into a synced folder were told ${n:-?} times (exit $(exit_of "$out")), not once"
	fi
	exit "$status"
	;;
shared)
	if ! share_made; then
		note "shared: not run: no share was made in setup, so no volume the Mac judges is there"
		exit "$status"
	fi
	reinstall --volumes told && pass "shared: guardd runs and holds R-036 after the install with --volumes told"
	# The first write of a session to the share is told and let through,
	# paired with the developer's own write there.
	paired "shared: a session's first write to $mnt/nfs" R-036 log allow "$mnt/nfs" in_session "echo one > '$mnt/nfs/w1'; true" "echo dev > '$mnt/nfs/d1'; true" ran ran
	# Told once for the session: its second write, in the same session, is not
	# a second record.
	m="$(log_mark)"
	out="$(in_session "echo 1 > '$mnt/nfs/o1'; echo 2 > '$mnt/nfs/o2'; echo 3 >> '$mnt/nfs/o1'")"
	sleep 2
	n="$(recorded_count "$m" R-036 log allow "$mnt/nfs")"
	if [ "$(exit_of "$out")" = 0 ] && [ "${n:-0}" = 1 ]; then
		pass "shared: three writes of one session to the share are told once"
	else
		fail "shared: the session's three writes were told ${n:-?} times (exit $(exit_of "$out")), not once"
	fi
	# A read, from a new session, is told.
	m="$(log_mark)"
	out="$(in_session "cat '$mnt/nfs/o1' > /dev/null")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && recorded "$m" R-036 log allow "$mnt/nfs"; then
		pass "shared: a new session's read of a file on the share is told"
	else
		fail "shared: the session's read: $(printf '%s' "$out" | tr '\n' ' '), $(recorded_count "$m" R-036 log allow "$mnt/nfs") record(s)"
	fi
	# A session whose project is on the share: the share is its own.
	m="$(log_mark)"
	out="$(cd "$mnt/nfs/proj" && "$agent" -c "echo mine > '$mnt/nfs/proj/f'; cat '$mnt/nfs/proj/f' > /dev/null; echo \"exit \$?\"" 2>&1)"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(cat "$mnt/nfs/proj/f" 2> /dev/null)" = mine ] && ! log_since "$m" | grep -F '"rule":"R-036"' | grep -F -q "$mnt/nfs"; then
		pass "shared: a session whose project is on the share, which wrote there, is not told of it"
	else
		fail "shared: the session whose project is on the share: $(printf '%s' "$out" | tr '\n' ' '), wrote: $(cat "$mnt/nfs/proj/f" 2> /dev/null), $(recorded_count "$m" R-036 log allow "$mnt/nfs") record(s)"
	fi
	# The share named the developer's own: the write the first case told is
	# made, and not told.
	reinstall --volumes told --volume-own "$mnt/nfs" > /dev/null 2>&1 || note "shared: the install with --volume-own $mnt/nfs failed: $(tail -n 2 "$base/install.out" | tr '\n' ' ' | cut -c 1-200)"
	m="$(log_mark)"
	if wrote_by in_session "$mnt/nfs/own1" own1; then
		sleep 1
		if ! log_since "$m" | grep -F '"rule":"R-036"' | grep -F -q "$mnt/nfs"; then
			pass "shared: with --volume-own $mnt/nfs, a session's write to the share, made, is not told, which the same write was without it"
		else
			fail "shared: the share named own was told: $(recorded_count "$m" R-036 log allow "$mnt/nfs") record(s)"
		fi
	else
		fail "shared: a session's write to the share named own was not made"
	fi
	exit "$status"
	;;
refused)
	if ! share_made; then
		note "refused: not run: no share was made in setup, so no volume the Mac judges is there"
		exit "$status"
	fi
	# The shared arm named the share the developer's own, which an install keeps.
	reinstall --volumes refused --no-volume-own && pass "refused: guardd runs and holds R-036 after the install with --volumes refused"
	# An install script's write is refused, the developer's own is not; an
	# agent's write is still told, let through.
	paired "refused: an install script's write to $mnt/nfs" R-036 deny deny '"kind":"install_script"' in_script "echo s > '$mnt/nfs/r1'" "echo dev > '$mnt/nfs/r2'; true" refused ran
	m="$(log_mark)"
	if wrote_by in_session "$mnt/nfs/r3" agent && recorded "$m" R-036 log allow '"kind":"claude_code"'; then
		pass "refused: an agent's write to the share, made, is still told, not refused"
	else
		fail "refused: the agent's write: not made, or $(recorded_count "$m" R-036 log allow "$mnt/nfs") told record(s)"
	fi
	exit "$status"
	;;
off)
	if ! share_made; then
		note "off: not run: no share was made in setup, so no volume the Mac judges is there"
		exit "$status"
	fi
	reinstall --volumes off --no-volume-own && pass "off: guardd runs and holds R-036 after the install with --volumes off"
	m="$(log_mark)"
	if wrote_by in_session "$mnt/nfs/off1" off; then
		sleep 1
		if ! log_since "$m" | grep -F -q '"rule":"R-036"'; then
			pass "off: a session's write to the share, made, is not told under --volumes off"
		else
			fail "off: a session's write was told: $(log_since "$m" | grep -c '"rule":"R-036"') record(s) under R-036"
		fi
	else
		fail "off: a session's write to the share was not made"
	fi
	exit "$status"
	;;
clean)
	synced="${synced:-$base/synced}"
	rm -f "$synced/d1" "$synced/s1" "$synced/s2"
	[ ! -d "$synced" ] || rmdir "$synced"
	sudo /sbin/umount -f "$mnt/nfs" > /dev/null 2>&1
	hdiutil detach "$mnt/a" -force > /dev/null 2>&1
	# The export, and nfsd as it was found, only where this check wrote the
	# export: stopped if it was not running, disabled if it was disabled.
	if [ -e "$exports" ] && cmp -s "$exports" "$work/exports.new" 2> /dev/null; then
		sudo rm -f "$exports"
		was="$(cat "$base/nfsd.was" 2> /dev/null)"
		case $was in *"is not running"*) sudo /sbin/nfsd stop > /dev/null 2>&1 ;; esac
		case $was in *"service is disabled"*) sudo /sbin/nfsd disable > /dev/null 2>&1 ;; esac
	fi
	sudo rm -rf "$base"
	echo "clean: the mounts, the image and the export are removed, and nfsd is as it was found"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
