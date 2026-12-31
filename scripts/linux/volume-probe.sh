#!/bin/sh
# A probe, with no product code and no judgement, in the Ubuntu VM
# linux-spike with Guard not running: what R-036 on Linux stands on, so that
# `guardd-linux --volumes` is held to what was seen. Every line it writes is
# "fact: KEY = VALUE"; a thing it could not read, or a tool or a mount that
# is not there, is said as such, and nothing is installed or downloaded: a
# share is tried only where the machine already mounts one or has the server
# for a loopback one.
#
#   disks     each disk's and partition's `removable` attribute in sysfs, its
#             bus and type, and whether a partition has an attribute of its own
#   types     the shares and fuse mounts the machine has, as mountinfo names
#             their file system types
#   loopback  a loopback ext4 image mounted in a scratch folder: whether a
#             filesystem mark accepts modify, close_write and open with each
#             kind of group, and what each operation raised; the image's own
#             `removable` attribute (a loop device says 0)
#   tmpfs     the same on a tmpfs, which holds no disk
#   shares    on each share the machine has mounted, only whether the marks
#             are accepted, nothing written there, and the same as loopback
#             on a loopback NFS export the probe makes, where its server is
#             installed
#
# Run as root, from the tree synced to /home/admin/guard-src (GUARD_SRC
# changes it), saving the output:
#   tart exec -i linux-spike sh -s < scripts/linux/volume-probe.sh
# Usage: sh scripts/linux/volume-probe.sh [STEP...]
set -u
src="${GUARD_SRC:-/home/admin/guard-src}"
steps="${*:-disks types loopback tmpfs shares}"
tmp=$(mktemp -d /tmp/guard-volume-probe.XXXXXX) || exit 1
fact() { echo "fact: $1 = $2"; }
have() { command -v "$1" > /dev/null 2>&1; }
mounted=""
loop=""
exported=""
cleanup() {
	for m in $mounted; do
		umount "$m" 2> /dev/null
	done
	[ -z "$loop" ] || losetup -d "$loop" 2> /dev/null
	[ -z "$exported" ] || exportfs -u "127.0.0.1:$exported" 2> /dev/null
	rm -r -f -- "${tmp:?}"
}
# Armed before the guard: a machine that is refused is left with nothing but
# this fresh folder, which the trap removes.
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
echo "== volume-probe.sh"
fact kernel "$(uname -srm)"
fact os "$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2> /dev/null | tr -d '"')"
for s in $steps; do
	case " disks types loopback tmpfs shares " in *" $s "*) ;; *)
		echo "FAIL: no step $s; the steps are disks, types, loopback, tmpfs and shares"
		exit 2
		;;
	esac
done
# contained_refusal: why this machine is not one this may touch, said in one
# line, or nothing and a zero exit where it is a virtual machine that was
# started contained: the marker scripts/vm/start-contained.sh leaves, a
# hypervisor (systemd-detect-virt --vm, which a container does not satisfy), a
# default route and no answer from the gateway, which for a guest started
# contained is the host. A missing tool or route is a refusal, never a pass.
# The same text is in check-lib.sh and the other probe; a host test holds them
# equal. the test reads a marker of its own from copies with the path changed.
contained_refusal() {
	cr_mark=/run/guard-contained
	grep -q '^contained ' "$cr_mark" 2> /dev/null || {
		echo "this machine does not hold the marker $cr_mark, which scripts/vm/mark-contained.sh leaves in a guest that scripts/vm/start-contained.sh started contained, and a reboot clears it. Once you have confirmed that this VM is contained, put the marker back from the host with: sh scripts/vm/mark-contained.sh VM (it uses tart exec and sudo -n in the guest, and no sudo on the host). Marking a VM that start-contained.sh did not start is your judgement, and this check does not make it"
		return 1
	}
	command -v systemd-detect-virt > /dev/null 2>&1 || {
		echo "systemd-detect-virt is not installed, so it cannot be shown that this is a virtual machine"
		return 1
	}
	cr_vm=$(systemd-detect-virt --vm 2> /dev/null) || cr_vm=none
	if [ -z "$cr_vm" ] || [ "$cr_vm" = none ]; then
		echo "this is not a virtual machine (systemd-detect-virt --vm says ${cr_vm:-nothing}), and this changes the machine it runs on: run it in the VM, started with scripts/vm/start-contained.sh"
		return 1
	fi
	if systemd-detect-virt --container > /dev/null 2>&1; then
		echo "this runs in a container, which is not the virtual machine itself: run it in the VM, started with scripts/vm/start-contained.sh"
		return 1
	fi
	if ! command -v ip > /dev/null 2>&1 || ! command -v ping > /dev/null 2>&1; then
		echo "ip or ping is not installed, so it cannot be shown that the host is out of reach"
		return 1
	fi
	cr_gw=$(ip route show default 2> /dev/null | awk '/^default/ {print $3; exit}')
	if [ -z "$cr_gw" ]; then
		echo "this machine has no default route, so there is no gateway to show out of reach"
		return 1
	fi
	ping -c 2 -W 3 "$cr_gw" > /dev/null 2>&1
	cr_rc=$?
	case $cr_rc in
		0)
			echo "the VM reaches its gateway, $cr_gw, which is its host: start it with scripts/vm/start-contained.sh"
			return 1
			;;
		1) return 0 ;;
		*)
			echo "ping could not run (exit $cr_rc), so it cannot show that the gateway, $cr_gw, is out of reach"
			return 1
			;;
	esac
}
contained() {
	c_why=$(contained_refusal) || {
		echo "STOP: $c_why"
		exit 1
	}
}
contained
marks="$src/scripts/linux/marks-probe.py"
# need_marks: the marks probe is there and its own check passes, else the run
# stops: a step that marks a file system cannot go on without it.
need_marks() {
	if ! have python3 || [ ! -r "$marks" ]; then
		echo "FAIL: no python3, or no $marks (sync the tree first)"
		exit 1
	fi
	python3 -I "$marks" --self-test > /dev/null || {
		echo "FAIL: marks-probe.py's own check failed"
		exit 1
	}
}
# tried MOUNT: for a mount the probe made, the marks of each kind on its file
# system, with the writes and reads a session's use of a volume is: write a
# file, read it, open it, in a folder the probe makes in MOUNT and removes,
# nothing else of MOUNT touched.
tried() {
	d=$(mktemp -d "$1/guard-volume-probe.XXXXXX") || {
		fact "tried.$1" "not tried: no folder could be made there"
		return
	}
	for kind in plain fid; do
		python3 -I "$marks" "$1" "$kind" modify,close_write,open "write:$d/probe-file,read:$d/probe-file,open:$d/probe-file"
	done
	python3 -I "$marks" "$1" fid create,moved_to "create:$d/probe-new"
	rm -r -f -- "${d:?}"
}
# marked_only MOUNT: for a mount the probe did not make, only whether each
# kind of group's mark is accepted: no file is made, written or opened there.
marked_only() {
	for kind in plain fid; do
		python3 -I "$marks" "$1" "$kind" modify,close_write,open ""
	done
	python3 -I "$marks" "$1" fid create,moved_to ""
}

for step in $steps; do
	case $step in
	disks)
		if have lsblk; then
			fact disks.lsblk "$(lsblk -n -o NAME,RM,TRAN,TYPE,FSTYPE,MOUNTPOINT 2> /dev/null | tr -s ' ' | tr '\n' ';')"
		else
			fact disks.lsblk "not installed"
		fi
		for d in /sys/block/*; do
			[ -e "$d/removable" ] || continue
			n=${d##*/}
			fact "disks.$n.removable" "$(cat "$d/removable") (device $(cat "$d/dev" 2> /dev/null))"
			fact "disks.$n.bus" "$(readlink -f "$d/device/subsystem" 2> /dev/null | sed 's|.*/||') $(cat "$d/device/vendor" 2> /dev/null | tr -d '\n')"
			for part in "$d/$n"*; do
				[ -d "$part" ] || continue
				p=${part##*/}
				own=no
				[ -e "$part/removable" ] && own=yes
				fact "disks.$p.partition" "its own removable attribute: $own; /sys/dev/block/$(cat "$part/dev")/../removable reads $(cat "/sys/dev/block/$(cat "$part/dev")/../removable" 2> /dev/null || echo none)"
			done
		done
		;;
	types)
		fact types.shares "$(awk '{for (i = 1; i <= NF; i++) if ($i == "-") print $(i + 1), $5}' /proc/self/mountinfo | grep -E '^(nfs|nfs4|cifs|smb3|9p|virtiofs|vboxsf|fuse[^ ]*|ceph|glusterfs) ' | tr '\n' ';')"
		for t in nfs nfs4 cifs smb3 9p virtiofs fuse.sshfs; do
			grep -q -w "$t" /proc/filesystems 2> /dev/null && fact "types.kernel.$t" "in /proc/filesystems" || fact "types.kernel.$t" "not in /proc/filesystems"
		done
		;;
	loopback)
		need_marks
		if ! have mkfs.ext4 || ! have losetup; then
			fact loopback "not tried: mkfs.ext4 or losetup is not installed"
			continue
		fi
		img="$tmp/disk.img"
		mnt="$tmp/mnt"
		mkdir -p "$mnt"
		truncate -s 64M "$img" && mkfs.ext4 -q -F "$img" > /dev/null 2>&1
		loop=$(losetup -f --show "$img" 2> /dev/null)
		if [ -z "$loop" ]; then
			fact loopback "not tried: no loop device could be had"
			continue
		fi
		if mount "$loop" "$mnt" 2> "$tmp/mount.err"; then
			mounted="$mounted $mnt"
			fact loopback.removable "$(cat "/sys/block/${loop##*/}/removable" 2> /dev/null || echo unreadable) for $loop"
			tried "$mnt"
		else
			fact loopback "not tried: the image would not mount: $(head -n 1 "$tmp/mount.err")"
		fi
		;;
	tmpfs)
		need_marks
		mkdir -p "$tmp/tmpfs"
		if mount -t tmpfs tmpfs "$tmp/tmpfs" 2> "$tmp/mount2.err"; then
			mounted="$mounted $tmp/tmpfs"
			tried "$tmp/tmpfs"
		else
			fact tmpfs "not tried: $(head -n 1 "$tmp/mount2.err")"
		fi
		;;
	shares)
		need_marks
		found=0
		for m in $(awk '{for (i = 1; i <= NF; i++) if ($i == "-" && $(i + 1) ~ /^(nfs|nfs4|cifs|smb3|9p|virtiofs|vboxsf|fuse\.sshfs)$/) print $5}' /proc/self/mountinfo | sort -u); do
			found=$((found + 1))
			fact "shares.$m" "mounted: $(awk -v m="$m" '$5 == m {for (i = 1; i <= NF; i++) if ($i == "-") print $(i + 1)}' /proc/self/mountinfo | head -n 1); marked only, since it is not the probe's: nothing is written there"
			marked_only "$m"
		done
		[ "$found" -gt 0 ] || fact shares.mounted "none: no share is mounted on this machine"
		if have exportfs && have mount.nfs; then
			mkdir -p "$tmp/export" "$tmp/nfs"
			if exportfs -o rw,no_root_squash "127.0.0.1:$tmp/export" 2> "$tmp/export.err"; then
				exported="$tmp/export"
				if mount -t nfs4 "127.0.0.1:$tmp/export" "$tmp/nfs" 2> "$tmp/nfs.err" || mount -t nfs "127.0.0.1:$tmp/export" "$tmp/nfs" 2>> "$tmp/nfs.err"; then
					mounted="$mounted $tmp/nfs"
					tried "$tmp/nfs"
				else
					fact shares.loopback-nfs "exported but would not mount: $(head -n 1 "$tmp/nfs.err")"
				fi
			else
				fact shares.loopback-nfs "would not export: $(head -n 1 "$tmp/export.err")"
			fi
		else
			fact shares.loopback-nfs "not tried: exportfs or mount.nfs is not installed"
		fi
		fact shares.note "SMB and sshfs are not tried here: their servers are not installed and nothing is installed by this probe (unverified)"
		;;
	esac
done
echo "== volume-probe.sh ended"
