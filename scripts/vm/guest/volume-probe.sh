#!/bin/sh
# Runs inside the guest as admin, with Guard not installed (scripts/vm/
# volume-probe.sh). Records what the kernel, `diskutil` and `eslogger` say of a
# disk image mounted as a volume, and of a loopback network mount where one can
# be made, as lines "fact: KEY = VALUE" in /Users/Shared/volumeprobe/facts: no
# product code, no judgement, and a fact it could not read is said as such. A
# failure is of the harness only ("FAIL: ..."), such as an eslogger that would
# not start or an image that could not be made.
#
#   setup    the folders, the reader of mounts (statfs-flags.c), the events
#            this eslogger knows, and the mounts the guest has before any is made
#   images   a disk image of each kind the guest can make, HFS+ and APFS,
#            attached and mounted: the mount's flags, whether MNT_REMOVABLE and
#            MNT_LOCAL are among them, its type and source, what `diskutil` says
#            of its location, media and ejectability, and what the mount and
#            unmount events carry, whole, with the field that names a mount's
#            kind (disposition) said where it is and as absent where it is not
#   network  a mount of this machine's own NFS export on 127.0.0.1, where the
#            guest's NFS server and mount program let one be made; each step's
#            failure said as the system says it
#   facts    print the facts
#   clean    every mount, image and export the probe made
#
# Benign by construction: images of a few megabytes with nothing in them, and an
# export of an empty folder to the loopback address alone, removed. The VMs
# have no route to the host or the local network; whether a loopback network
# mount can be made at all is one of the facts.
# Usage: sh volume-probe.sh STEP
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

# The two paths a host test moves, to run clean-up over stand-ins.
base="${GUARD_PROBE_BASE:-/Users/Shared/volumeprobe}"
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"
flags="$base/bin/statfs-flags"
mnt="$base/mnt"
exports="${GUARD_PROBE_EXPORTS:-/etc/exports}"

# detach_all: every image this probe attached, and every mount it made.
detach_all() {
	for d in a b; do
		[ -d "$mnt/$d" ] && hdiutil detach "$mnt/$d" -force > /dev/null 2>&1
	done
	sudo umount -f "$mnt/nfs" > /dev/null 2>&1
}

case "${1:?setup, images, network, facts or clean}" in
setup)
	sudo mkdir -p "$base" "$base/bin" "$work" "$mnt/a" "$mnt/b" "$mnt/nfs" "$base/export"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base" "$base/bin" "$work"
	: > "$facts"
	if cc -Wall -Wextra -Werror -o "$flags" "$guest/statfs-flags.c" 2> "$work/cc.txt"; then
		fact setup.reader "built"
	else
		harness_fail "setup: statfs-flags.c did not build: $(head -n 3 "$work/cc.txt" | tr '\n' ' ')"
		exit 1
	fi
	eslogger --list-events > "$work/events.txt" 2> "$work/events.err" || harness_fail "setup: eslogger --list-events failed: $(head -n 2 "$work/events.err" | tr '\n' ' ')"
	fact setup.macos "$(sw_vers -productVersion) ($(sw_vers -buildVersion))"
	fact setup.eslogger.knows "mount: $(grep -c -x mount "$work/events.txt"), unmount: $(grep -c -x unmount "$work/events.txt")"
	if pgrep -x guardd > /dev/null; then
		harness_fail "setup: guardd is running, so what the probes read would be Guard's doing"
	fi
	fact setup.mounts "$("$flags" | wc -l | tr -d ' ') before any is made"
	for m in / /System/Volumes/Data; do
		fact "setup.mount.$m" "$("$flags" "$m" | cut -c 1-200)"
	done
	exit "$status"
	;;
images)
	cap_start images mount unmount
	for kind in a:HFS+ b:APFS; do
		d=${kind%%:*}
		fs=${kind#*:}
		img="$work/$d.dmg"
		rm -f "$img"
		if ! hdiutil create -size 12m -fs "$fs" -volname "GuardVolume$d" -ov "$img" > "$work/create-$d.out" 2>&1; then
			fact "images.$fs.create" "failed: $(tr '\n' ' ' < "$work/create-$d.out" | cut -c 1-200)"
			continue
		fi
		if hdiutil attach "$img" -mountpoint "$mnt/$d" -nobrowse > "$work/attach-$d.out" 2>&1; then
			fact "images.$fs.attach" "mounted at $mnt/$d"
		else
			fact "images.$fs.attach" "failed: $(tr '\n' ' ' < "$work/attach-$d.out" | cut -c 1-200)"
			continue
		fi
		fact "images.$fs.statfs" "$("$flags" "$mnt/$d" | cut -c 1-300)"
		dev="$(sed -n 's|^\(/dev/disk[0-9]*s[0-9]*\).*|\1|p' "$work/attach-$d.out" | head -n 1)"
		[ -n "$dev" ] || dev="$(diskutil info "$mnt/$d" 2> /dev/null | sed -n 's/^ *Device Node: *//p' | head -n 1)"
		info="$(diskutil info "${dev:-$mnt/$d}" 2> /dev/null)"
		for field in "Device Location" "Removable Media" "Ejectable" "Protocol" "Media Type" "Solid State" "Virtual" "Whole"; do
			fact "images.$fs.diskutil.$field" "$(printf '%s\n' "$info" | sed -n "s/^ *$field: *//p" | head -n 1)"
		done
		hdiutil detach "$mnt/$d" > "$work/detach-$d.out" 2>&1 || fact "images.$fs.detach" "failed: $(tr '\n' ' ' < "$work/detach-$d.out" | cut -c 1-200)"
		sleep 2
	done
	cap_stop images
	cap="$work/images.scrubbed.jsonl"
	qf flat "$cap" images mount 4
	qf flat "$cap" images unmount 2
	qf fields "$cap" images mount disposition statfs.f_fstypename statfs.f_flags statfs.f_mntonname statfs.f_mntfromname
	q shape "$cap" images mount
	fact images.version "the message version eslogger wrote: $(head -n 1 "$cap" | sed -n 's/.*"version": *\([0-9]*\).*/\1/p')"
	exit "$status"
	;;
network)
	printf '%s\n' "$base/export -network 127.0.0.0 -mask 255.255.255.0 -alldirs" > "$work/exports.new"
	if [ -e "$exports" ]; then
		fact network.exports "an /etc/exports is there already, so none is written and no mount is tried"
		exit "$status"
	fi
	if sudo cp "$work/exports.new" "$exports" 2> "$work/exports.err"; then
		fact network.exports "written for $base/export to 127.0.0.1"
	else
		fact network.exports "not written: $(head -n 1 "$work/exports.err")"
		exit "$status"
	fi
	# nfsd as it is found, so that clean puts it back as it was.
	sudo nfsd status > "$base/nfsd.was" 2>&1
	fact network.nfsd.was "$(tr '\n' ';' < "$base/nfsd.was" | cut -c 1-120)"
	if sudo nfsd start > "$work/nfsd.out" 2>&1 || sudo nfsd enable > "$work/nfsd.out" 2>&1; then
		fact network.nfsd "started"
	else
		fact network.nfsd "did not start: $(tr '\n' ' ' < "$work/nfsd.out" | cut -c 1-200)"
	fi
	sleep 3
	fact network.showmount "$(showmount -e 127.0.0.1 2>&1 | tr '\n' ' ' | cut -c 1-200)"
	cap_start network mount unmount
	if sudo mount_nfs -o resvport,nolocks,vers=3 "127.0.0.1:$base/export" "$mnt/nfs" > "$work/nfs.out" 2>&1; then
		fact network.mount "mounted at $mnt/nfs"
		fact network.statfs "$("$flags" "$mnt/nfs" | cut -c 1-300)"
		sudo umount "$mnt/nfs" > /dev/null 2>&1
	else
		fact network.mount "failed: $(tr '\n' ' ' < "$work/nfs.out" | cut -c 1-200)"
	fi
	sleep 2
	cap_stop network
	qf flat "$work/network.scrubbed.jsonl" network mount 3
	qf fields "$work/network.scrubbed.jsonl" network mount disposition statfs.f_fstypename statfs.f_flags
	exit "$status"
	;;
facts)
	cat "$facts"
	;;
clean)
	pkill -f "$base/" 2> /dev/null
	detach_all
	# The export it wrote, and nfsd as it was found: stopped if it was not
	# running, disabled if it was disabled, and as it was if either was on.
	if [ -e "$exports" ] && cmp -s "$exports" "$work/exports.new" 2> /dev/null; then
		sudo rm -f "$exports"
		was="$(cat "$base/nfsd.was" 2> /dev/null)"
		case $was in *"is not running"*) sudo nfsd stop > /dev/null 2>&1 ;; esac
		case $was in *"service is disabled"*) sudo nfsd disable > /dev/null 2>&1 ;; esac
	fi
	echo "clean: every image and mount the probe made is detached, any export it wrote is removed and nfsd is as it was found; the facts are in $facts"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
