#!/bin/sh
# A probe, with no product code and no judgement, in the Ubuntu VM
# linux-spike with Guard not running: what a display, audio and accessibility
# server binds, and what fanotify says of device nodes, so that the names
# `guardd-linux --input` judges (R-035) are held to something seen, not only
# to their makers' documents. Every line it writes is "fact: KEY = VALUE"; a
# thing it could not read, or a tool that is not installed, is said as such,
# and nothing is installed or downloaded to make a server there: the
# headless VM has no desktop, so a server is started only where its package
# is already on the machine, as a program of a scratch folder's own, and
# stopped again.
#
#   who     the account's groups and the device nodes it could use to watch the
#           screen or the keyboard, the camera or the microphone
#   tools   which servers and which clipboard and input tools are installed
#   binds   for each server installed, what it binds, as `ss` shows each
#           name, abstract names included, and a stand-in listener's two
#           kinds of name beside them, for how `tables::listening` reads them
#   devices whether fanotify accepts a mark on /dev's file system and reports
#           an open of a device node there, with the two kinds of group
#
# Run as root, from the tree synced to /home/admin/guard-src (GUARD_SRC
# changes it), saving the output:
#   tart exec -i linux-spike sh -s < scripts/linux/input-probe.sh
# Usage: sh scripts/linux/input-probe.sh [STEP...]
set -u
src="${GUARD_SRC:-/home/admin/guard-src}"
steps="${*:-who tools binds devices}"
tmp=$(mktemp -d /tmp/guard-input-probe.XXXXXX) || exit 1
started=""
fact() { echo "fact: $1 = $2"; }
cleanup() {
	for p in $started; do
		pkill -P "$p" 2> /dev/null
		kill "$p" 2> /dev/null
	done
	sleep 1
	rm -r -f -- "${tmp:?}"
}
# Armed before the guard: a machine that is refused is left with nothing but
# this fresh folder, which the trap removes.
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
echo "== input-probe.sh"
fact kernel "$(uname -srm)"
fact os "$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2> /dev/null | tr -d '"')"
fact user "$(id -un) ($(id -u))"
for s in $steps; do
	case " who tools binds devices " in *" $s "*) ;; *)
		echo "FAIL: no step $s; the steps are who, tools, binds and devices"
		exit 2
		;;
	esac
done
have() { command -v "$1" > /dev/null 2>&1; }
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
# unix_names: the names of the sockets listening, as `ss` shows them, one a
# line, from the kernel's own list.
unix_names() { ss -xlnH 2> /dev/null | awk '{print $5}' | sort -u; }
# wait_for_name TEXT: whether a listening socket whose name holds TEXT shows
# within 6 s.
wait_for_name() {
	i=0
	while [ "$i" -lt 30 ]; do
		unix_names | grep -q -F -- "$1" && return 0
		sleep 0.2
		i=$((i + 1))
	done
	return 1
}
# said NAME: what `ss` shows of the names holding NAME, as one fact's value.
said() {
	r=$(unix_names | grep -F -- "$1" | tr '\n' ' ')
	echo "${r:-none}"
}

for step in $steps; do
	case $step in
	who)
		fact who.groups "$(id -Gn)"
		for g in input uinput video audio render; do
			if getent group "$g" > /dev/null 2>&1; then
				members=$(getent group "$g" | cut -d: -f4)
				fact "who.group.$g" "exists; members: ${members:-none}; this account is in it: $(id -Gn | tr ' ' '\n' | grep -c -x "$g")"
			else
				fact "who.group.$g" "no such group"
			fi
		done
		for d in /dev/input /dev/uinput /dev/video0 /dev/snd /dev/dri; do
			if [ -e "$d" ]; then
				fact "who.node.$d" "$(ls -ld "$d" | awk '{print $1, $3, $4}')"
			else
				fact "who.node.$d" "absent"
			fi
		done
		fact who.video-nodes "$(ls /dev/video* 2> /dev/null | wc -l | tr -d ' ') found"
		fact who.sound-nodes "$(ls /dev/snd 2> /dev/null | wc -l | tr -d ' ') found"
		fact who.session "XDG_SESSION_TYPE=${XDG_SESSION_TYPE:-unset} DISPLAY=${DISPLAY:-unset} WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-unset}"
		;;
	tools)
		for t in Xvfb Xorg Xwayland weston sway pipewire pipewire-pulse wireplumber pulseaudio at-spi-bus-launcher dbus-run-session xclip xsel xdotool ydotool ydotoold wtype wl-paste; do
			if p=$(command -v "$t" 2> /dev/null); then
				fact "tools.$t" "installed at $p"
			else
				fact "tools.$t" "not installed"
			fi
		done
		for f in /usr/libexec/at-spi-bus-launcher /usr/lib/at-spi2-core/at-spi-bus-launcher; do
			[ -x "$f" ] && fact "tools.at-spi-bus-launcher.file" "installed at $f"
		done
		;;
	binds)
		# A stand-in listener's two kinds of name: a path, and an abstract name
		# of the same words, for what `ss` and `sock_diag` show of each.
		if have python3; then
			mkdir -p "$tmp/.X11-unix"
			python3 -I - "$tmp/.X11-unix/X97" << 'EOF' &
import socket, sys, time
path = sys.argv[1]
a = socket.socket(socket.AF_UNIX); a.bind(path); a.listen(1)
b = socket.socket(socket.AF_UNIX); b.bind("\0" + path + "-abstract"); b.listen(1)
time.sleep(8)
EOF
			started="$started $!"
			if wait_for_name "$tmp/.X11-unix/X97"; then
				fact binds.stand-in.path "ss shows: $(said "$tmp/.X11-unix/X97")"
				fact binds.stand-in.abstract "ss shows: $(unix_names | grep -F -- "-abstract" | tr '\n' ' ')"
			else
				fact binds.stand-in "the stand-in's names did not show in ss within 6 s"
			fi
			if [ -r "$src/crates/linux-client/src/outside/tables.rs" ]; then
				fact binds.tables-listening "names are taken only if they start with '/': $(grep -c "b.name.first() == Some(&b'/')" "$src/crates/linux-client/src/outside/tables.rs") such test in tables.rs, so an abstract name is not named"
			else
				fact binds.tables-listening "the tree is not at $src, so tables.rs was not read"
			fi
		else
			fact binds.stand-in "no python3"
		fi
		run="$tmp/run"
		mkdir -p "$run"
		chmod 700 "$run"
		if have Xvfb; then
			Xvfb :97 -nolisten tcp > "$tmp/xvfb.out" 2>&1 &
			started="$started $!"
			if wait_for_name ".X11-unix/X97"; then
				fact binds.Xvfb "ss shows: $(said ".X11-unix/X97")"
			else
				fact binds.Xvfb "started, but no .X11-unix/X97 name showed in 6 s: $(head -n 2 "$tmp/xvfb.out" | tr '\n' ' ')"
			fi
			fact binds.Xvfb.files "$(ls -l /tmp/.X11-unix 2> /dev/null | tail -n +2 | awk '{print $1, $9}' | tr '\n' ';')"
		else
			fact binds.Xvfb "not installed, so no X socket was seen"
		fi
		if have pipewire; then
			XDG_RUNTIME_DIR="$run" pipewire > "$tmp/pipewire.out" 2>&1 &
			started="$started $!"
			sleep 3
			fact binds.pipewire "in its runtime folder: $(ls "$run" 2> /dev/null | tr '\n' ' ')"
			fact binds.pipewire.ss "$(said "$run")"
		else
			fact binds.pipewire "not installed, so no PipeWire socket was seen"
		fi
		if have pulseaudio; then
			XDG_RUNTIME_DIR="$run" HOME="$tmp" pulseaudio --start --exit-idle-time=-1 --daemonize=no -n > "$tmp/pulse.out" 2>&1 &
			started="$started $!"
			sleep 3
			fact binds.pulseaudio "in its runtime folder: $(ls -R "$run" 2> /dev/null | tr '\n' ' ')"
			fact binds.pulseaudio.ss "$(said "$run")"
		else
			fact binds.pulseaudio "not installed, so no PulseAudio socket was seen"
		fi
		launcher=""
		for f in /usr/libexec/at-spi-bus-launcher /usr/lib/at-spi2-core/at-spi-bus-launcher; do
			[ -x "$f" ] && launcher=$f && break
		done
		if [ -n "$launcher" ] && have dbus-run-session; then
			XDG_RUNTIME_DIR="$run" HOME="$tmp" dbus-run-session -- "$launcher" --launch-immediately > "$tmp/atspi.out" 2>&1 &
			started="$started $!"
			sleep 3
			fact binds.at-spi "in its runtime folder: $(ls -R "$run" 2> /dev/null | tr '\n' ' ')"
			fact binds.at-spi.ss "$(said "$run")"
		else
			fact binds.at-spi "not started: the launcher is ${launcher:-not installed} and dbus-run-session is $(have dbus-run-session && echo installed || echo not installed)"
		fi
		;;
	devices)
		marks="$src/scripts/linux/marks-probe.py"
		if ! have python3 || [ ! -r "$marks" ]; then
			echo "FAIL: devices: no python3, or no $marks (sync the tree first)"
			exit 1
		fi
		python3 -I "$marks" --self-test > /dev/null || {
			echo "FAIL: devices: marks-probe.py's own check failed"
			exit 1
		}
		fact devices.filesystem "/dev is a $(stat -f -c %T /dev 2> /dev/null || echo unknown) file system"
		for kind in plain fid; do
			python3 -I "$marks" /dev "$kind" open,access open:/dev/null,read:/dev/zero
		done
		for kind in plain fid; do
			python3 -I "$marks" /dev "$kind" modify,close_write,open write:/dev/null
		done
		fact devices.note "an open of /dev/null stands in for an open of a camera, a sound or an input node, which the VM does not have (unverified for those)"
		;;
	esac
done
echo "== input-probe.sh ended"
