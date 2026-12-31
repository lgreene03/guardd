#!/bin/sh
# Probe P-LIN-D1, with no product code and no judgement, in the Ubuntu VM
# linux-spike: what the Linux decision log's records of opens and creates stand
# on, so that `guardd-linux --log-level all` is held to what was seen. Every
# line it writes is "fact: KEY = VALUE"; a thing it could not read, or a tool
# or a mount that is not there, is said as such, and nothing is installed or
# downloaded.
#
#   tmp       the file system type and mount options of /tmp, /var/tmp,
#             /dev/shm and /run, and whether systemd's tmp.mount is enabled:
#             whether a session's staging there is seen at all (a tmpfs is
#             marked only where a home or the root lies on it)
#   procsys   whether fanotify accepts a mark on /proc and on /sys with the
#             permission mask of `guardd-linux`'s group and with a plain
#             notification mask, and whether `cat /proc/cpuinfo` and
#             `cat /sys/class/dmi/id/product_name` raise an event
#   dirs      on a tmpfs the probe makes, holding a tree of a thousand
#             folders: whether a permission mark raises an event for a folder
#             opened by `ls` and by `find -maxdepth 2` with the folder mask
#             and without it, the events a second, and how long the same find
#             takes with no event to answer, which is the cost of asking
#   creates   the creates a notification group of file handles reports for a
#             loop that makes 10,000 files and for a copy of
#             /usr/share/zoneinfo, in the file system of the probe's own
#             folder, and whether the group accepts a tmpfs the probe makes
#   volume    the bytes and records a minute the decision log of a running
#             `guardd-linux --decision-log` takes while a scripted ordinary
#             workload runs for VOLUME_SECONDS (60 unless given), at the level
#             the daemon was given: run it once at each of decisions, sessions
#             and all. The workload runs in the session that GUARD_SESSION_SHELL
#             names, a copy of a shell that the daemon takes for a session's
#             root, or outside every session where none is named, which the
#             facts say. Skipped, with its reason, where the daemon is not
#             running
#
# A mark of the permission class holds up every open on its file system until
# behave-probe.py answers it, which it does at once, giving up on its own after
# 15 seconds; the probe makes its own file system for each mark but /proc and
# /sys, which it marks for one command alone.
#
# Run as root, from the tree synced to /home/admin/guard-src (GUARD_SRC
# changes it), saving the output:
#   tart exec -i linux-spike sh -s < scripts/linux/behave-probe.sh
# Usage: sh scripts/linux/behave-probe.sh [STEP...]
set -u
src="${GUARD_SRC:-/home/admin/guard-src}"
steps="${*:-tmp procsys dirs creates volume}"
tmp=$(mktemp -d /tmp/guard-behave-probe.XXXXXX) || exit 1
fact() { echo "fact: $1 = $2"; }
have() { command -v "$1" > /dev/null 2>&1; }
mounted=""
cleanup() {
	for m in $mounted; do
		umount "$m" 2> /dev/null
	done
	rm -r -f -- "${tmp:?}"
}
# Armed before the guard: a machine that is refused is left with nothing but
# this fresh folder, which the trap removes.
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
echo "== behave-probe.sh"
fact kernel "$(uname -srm)"
fact os "$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2> /dev/null | tr -d '"')"
for s in $steps; do
	case " tmp procsys dirs creates volume " in *" $s "*) ;; *)
		echo "FAIL: no step $s; the steps are tmp, procsys, dirs, creates and volume"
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
# The same text is in check-lib.sh and the other probes; a host test holds
# them equal. the test reads a marker of its own from copies with the path changed.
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
prober="$src/scripts/linux/behave-probe.py"
# need_prober: the prober is there and its own check passes, else the run
# stops: a step that marks a file system cannot go on without it.
need_prober() {
	if ! have python3 || [ ! -r "$prober" ]; then
		echo "FAIL: no python3, or no $prober (sync the tree first)"
		exit 1
	fi
	python3 -I "$prober" --self-test > /dev/null || {
		echo "FAIL: behave-probe.py's own check failed"
		exit 1
	}
}
# mount_of PATH: the file system type, mount point and options of the mount
# PATH is on, from the mount table, or why not.
mount_of() {
	if [ ! -r /proc/self/mountinfo ]; then
		echo "not read: there is no /proc/self/mountinfo here"
		return
	fi
	awk -v p="$1" '
		{
			for (i = 1; i <= NF; i++) if ($i == "-") { t = $(i + 1); break }
			mp = $5
			if ((p == mp || index(p, (mp == "/" ? "/" : mp "/")) == 1) && length(mp) >= best) { best = length(mp); res = t " at " mp " with " $6 }
		}
		END { print (res == "" ? "not found in the mount table" : res) }' /proc/self/mountinfo
}
# scratch_tmpfs NAME FACT: a tmpfs of the probe's own at $tmp/NAME, or the
# reason it could not be made said as FACT, and a failure status.
scratch_tmpfs() {
	mkdir -p "$tmp/$1"
	if mount -t tmpfs tmpfs "$tmp/$1" 2> "$tmp/$1.err"; then
		mounted="$mounted $tmp/$1"
		return 0
	fi
	fact "$2" "not tried: no tmpfs could be mounted: $(head -n 1 "$tmp/$1.err")"
	return 1
}
# workload: an ordinary use of a machine for SECONDS seconds in the folder
# DIR: programs run, files read, files made and removed.
workload() {
	cat > "$tmp/workload.sh" << 'EOF'
end=$(( $(date +%s) + $1 ))
w="$2"
mkdir -p "$w"
while [ "$(date +%s)" -lt "$end" ]; do
	ls -R /usr/share/doc > /dev/null 2>&1
	cat /etc/os-release /etc/passwd /etc/hosts > /dev/null 2>&1
	find /usr/lib -maxdepth 3 -name '*.so*' > /dev/null 2>&1
	python3 -c 'import json, os; print(len(json.dumps(list(os.environ))))' > /dev/null 2>&1
	i=0
	while [ "$i" -lt 50 ]; do
		echo "line $i" > "$w/f$i"
		i=$((i + 1))
	done
	tar -cf "$w/a.tar" -C "$w" . > /dev/null 2>&1
	rm -f "$w"/f* "$w/a.tar"
done
EOF
	if [ -n "${GUARD_SESSION_SHELL:-}" ] && [ -x "$GUARD_SESSION_SHELL" ]; then
		"$GUARD_SESSION_SHELL" "$tmp/workload.sh" "$1" "$2"
	else
		sh "$tmp/workload.sh" "$1" "$2"
	fi
}

for step in $steps; do
	case $step in
	tmp)
		for p in /tmp /var/tmp /dev/shm /run; do
			fact "tmp.$p" "$(mount_of "$p")"
		done
		if have systemctl; then
			fact tmp.unit "$(systemctl is-enabled tmp.mount 2> /dev/null || echo 'tmp.mount is not enabled, or has no unit')"
		else
			fact tmp.unit "not read: systemctl is not installed"
		fi
		;;
	procsys)
		need_prober
		fact procsys.proc.mount "$(mount_of /proc)"
		fact procsys.sys.mount "$(mount_of /sys)"
		python3 -I "$prober" /proc content open_perm 1 -- cat /proc/cpuinfo
		python3 -I "$prober" /proc notify open 1 -- cat /proc/cpuinfo
		python3 -I "$prober" /sys content open_perm 1 -- cat /sys/class/dmi/id/product_name
		python3 -I "$prober" /sys notify open 1 -- cat /sys/class/dmi/id/product_name
		;;
	dirs)
		need_prober
		scratch_tmpfs dirs dirs || continue
		d="$tmp/dirs"
		i=0
		while [ "$i" -lt 40 ]; do
			j=0
			while [ "$j" -lt 25 ]; do
				mkdir -p "$d/d$i/e$j"
				: > "$d/d$i/e$j/f"
				j=$((j + 1))
			done
			i=$((i + 1))
		done
		fact dirs.tree "$(find "$d" -type d | wc -l | tr -d ' ') folders, $(find "$d" -type f | wc -l | tr -d ' ') files, on a tmpfs the probe made"
		# The same find with a mark that raises nothing for it, the cost of an
		# event nobody answers being nothing: what asking adds is the difference.
		python3 -I "$prober" "$d" notify create 3 -- find "$d" -maxdepth 2
		python3 -I "$prober" "$d" content open_perm 3 -- ls "$d"
		python3 -I "$prober" "$d" content open_perm,ondir 3 -- ls "$d"
		python3 -I "$prober" "$d" content open_perm 3 -- find "$d" -maxdepth 2
		python3 -I "$prober" "$d" content open_perm,ondir 3 -- find "$d" -maxdepth 2
		;;
	creates)
		need_prober
		d="$tmp/creates"
		mkdir -p "$d"
		fact creates.fs "$(mount_of "$tmp")"
		python3 -I "$prober" "$tmp" fid create,moved_to 1 -- sh -c 'i=0; while [ "$i" -lt 10000 ]; do : > "$1/f$i"; i=$((i + 1)); done' sh "$d"
		rm -r -f -- "${d:?}"
		mkdir -p "$d"
		if [ -d /usr/share/zoneinfo ]; then
			python3 -I "$prober" "$tmp" fid create,moved_to 1 -- cp -r /usr/share/zoneinfo "$d/zoneinfo"
		else
			fact creates.zoneinfo "not tried: /usr/share/zoneinfo is not there"
		fi
		if scratch_tmpfs tfs creates.tmpfs; then
			python3 -I "$prober" "$tmp/tfs" fid create,moved_to 1 -- sh -c 'i=0; while [ "$i" -lt 1000 ]; do : > "$1/f$i"; i=$((i + 1)); done' sh "$tmp/tfs"
		fi
		;;
	volume)
		unit=guardd-linux.service
		dlog=/var/lib/guard-linux/decisions.jsonl
		if ! have systemctl || ! systemctl is-active --quiet "$unit" 2> /dev/null; then
			fact volume "skipped: $unit is not running, and the volume is read from the decision log of a daemon that is; install Guard with --decision-log and --log-level LEVEL, and run this step at each level"
			continue
		fi
		if [ ! -r "$dlog" ]; then
			fact volume "skipped: $dlog cannot be read, so Guard has no decision log"
			continue
		fi
		level=$(systemctl show -p ExecStart --value "$unit" 2> /dev/null | sed -n 's/.*--log-level \([a-z]*\).*/\1/p' | head -n 1)
		fact volume.level "${level:-decisions} (from the unit's own command line; decisions where it gives none)"
		secs=${VOLUME_SECONDS:-60}
		case $secs in '' | *[!0-9]* | 0*)
			fact volume "skipped: VOLUME_SECONDS is a whole number of seconds, not $secs"
			continue
			;;
		esac
		if [ -n "${GUARD_SESSION_SHELL:-}" ] && [ -x "$GUARD_SESSION_SHELL" ]; then
			fact volume.session "the workload runs in the session whose root is $GUARD_SESSION_SHELL"
		else
			fact volume.session "none: GUARD_SESSION_SHELL names no program, so the workload runs outside every session and the log grows by decisions and session starts alone"
		fi
		before=$(wc -c < "$dlog" | tr -d ' ')
		lines=$(wc -l < "$dlog" | tr -d ' ')
		workload "$secs" "$tmp/work"
		after=$(wc -c < "$dlog" | tr -d ' ')
		fact volume.window "$secs seconds"
		fact volume.bytes "$((after - before)) bytes, $(($(wc -l < "$dlog" | tr -d ' ') - lines)) records"
		fact volume.per_minute "$(awk -v b="$((after - before))" -v n="$(($(wc -l < "$dlog" | tr -d ' ') - lines))" -v s="$secs" 'BEGIN { printf "%.0f bytes and %.1f records a minute", b * 60 / s, n * 60 / s }')"
		if have python3; then
			fact volume.events "$(tail -c "+$((before + 1))" "$dlog" | python3 -I -c '
import json, sys
kinds = {}
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    key = "%s (%s)" % (r.get("event"), r.get("rule") or "no rule")
    kinds[key] = kinds.get(key, 0) + 1
print("; ".join("%s %d" % (k, v) for k, v in sorted(kinds.items())) or "none")
')"
		fi
		;;
	esac
done
echo "== behave-probe.sh ended"
