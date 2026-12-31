#!/bin/sh
# What the Linux checks of R-035 and R-036 share (input-check.sh and
# volume-check.sh): to be sourced, not run, as root, in the Ubuntu VM
# linux-spike, never on a physical machine. Each sets SRC (the synced tree,
# with guardd-linux and guard built at $SRC/target/release), OUT (where it
# writes) and PROGRAMS (where it stages the programs the installer takes),
# then sources this file. Nothing runs until a function is called.
#
#   ok, bad MESSAGE        a result line, `pass: ` or `FAIL: `, and its count
#   as_user USER CMD...    CMD as USER, with a clean environment
#   assert_fresh FLAG...   the daemon under test is this tree's own build and
#                          serves, or the run stops, loudly: each FLAG is one
#                          the tree's guardd-linux names in its help, which a
#                          build from before the change does not; the file the
#                          installer put, and the process that runs, are the
#                          tree's file by their SHA-256; and the report socket
#                          answers
#   assert_contained       the machine is a virtual machine that cannot reach
#                          its host, or the run stops before it changes
#                          anything
#   install_as N FLAG...   Guard installed from $PROGRAMS, without the SSH
#                          agent or the git helper, every foothold switch off
#   records FROM FILTER... how many records the decision log holds after its
#                          line FROM that FILTERs, KEY=VALUE, say: rule,
#                          would, sent, kind (the session's), arg0, arg1,
#                          path (the target's, whole) and pathhas (a part of
#                          it, for a name whose first byte is a NUL)
#   finish FLOOR           the counts, and the verdict by the floor: a run
#                          with fewer passes than FLOOR fails though none
#                          failed, since one that skipped cases shows less
#                          than it says
#
# Every result line starts `pass: ` or `FAIL: `; what is recorded and not
# judged starts `recorded: `.

pass=0
fail=0
UNIT=guardd-linux.service
DLOG=/var/lib/guard-linux/decisions.jsonl
SOCKET=/run/guard/guardd.sock
GUARD=/opt/guard/bin/guard
INSTALLED=/opt/guard/bin/guardd-linux

ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
as_user() {
	au_u=$1
	shift
	runuser -u "$au_u" -- env -i HOME="/home/$au_u" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }

wait_serving() {
	ws_i=0
	while [ "$ws_i" -lt "${SERVING_TRIES:-300}" ]; do
		ws_inv=$(systemctl show -p InvocationID --value "$UNIT")
		if [ -n "$ws_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ws_inv" 2> /dev/null | grep -q -F "report socket at $SOCKET"; then
			return 0
		fi
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
exit_of() { printf '%s\n' "$1" | tail -n 1 | sed -n 's/^exit //p'; }

# contained_refusal: why this machine is not one these checks may change,
# said in one line, or nothing and a zero exit where it is a virtual machine
# that was started contained. All four must hold: the marker that
# scripts/vm/start-contained.sh leaves in the guest, a hypervisor
# (systemd-detect-virt --vm, which a container does not satisfy), a default
# route, and no answer from the gateway, which for a guest started contained
# is the host. A tool that is missing or cannot run, or a route that is not
# there, is a refusal and never a pass. The same text is in the two probes,
# which run from a pipe and cannot source this file, and a host test holds the
# three equal. the test reads a marker of its own from copies with the path changed.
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

# assert_contained: stops the run, before it changes anything, unless
# contained_refusal has nothing to say.
assert_contained() {
	ac_why=$(contained_refusal) || stop "$ac_why"
}

daemon_said() {
	ds_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null | grep -q -F -- "$1"
}

# wait_said TEXT: whether the daemon says TEXT, in this run's journal,
# within 10 s: a line the thread that follows the volumes says comes a moment
# after the daemon serves.
wait_said() {
	wd_i=0
	while [ "$wd_i" -lt 100 ]; do
		daemon_said "$1" && return 0
		sleep 0.1
		wd_i=$((wd_i + 1))
	done
	return 1
}

# stop MESSAGE: the run cannot go on, said loudly, with its count so far.
stop() {
	echo "STOP: $*"
	echo "stopped: $pass passed, $fail failed before it"
	exit 1
}

assert_fresh() {
	[ -x "$SRC/target/release/guardd-linux" ] || stop "there is no $SRC/target/release/guardd-linux: build it with cargo build --release -p linux-client -p guard before the check"
	af_help=$("$SRC/target/release/guardd-linux" --help 2>&1)
	for flag in "$@"; do
		printf '%s\n' "$af_help" | grep -q -F -- "$flag" || stop "the tree's guardd-linux does not name $flag in its help, so it is a build from before the change under test: build it again"
	done
	af_tree=$(sha256sum "$SRC/target/release/guardd-linux" | cut -d ' ' -f 1)
	af_put=$(sha256sum "$INSTALLED" 2> /dev/null | cut -d ' ' -f 1)
	[ "$af_tree" = "$af_put" ] || stop "the installed $INSTALLED (sha256 ${af_put:-none}) is not the tree's build (sha256 $af_tree)"
	af_pid=$(systemctl show -p MainPID --value "$UNIT" 2> /dev/null)
	[ -n "$af_pid" ] && [ "$af_pid" != 0 ] || stop "$UNIT has no process: guardd-linux is not running"
	af_run=$(sha256sum "/proc/$af_pid/exe" 2> /dev/null | cut -d ' ' -f 1)
	[ "$af_tree" = "$af_run" ] || stop "the process that runs ($af_pid, sha256 ${af_run:-unreadable}) is not the tree's build ($af_tree): a copy of an older build still runs"
	wait_serving || stop "guardd-linux runs but does not serve: no report socket at $SOCKET within 30 s"
	echo "recorded: guardd-linux $af_tree runs as pid $af_pid, is the tree's own build, names $*, and serves"
}

install_as() {
	ia_n=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off "$@" > "$OUT/install-$ia_n.log" 2>&1
}

# records FROM KEY=VALUE...: the count, by a query of the log read as JSON.
records() {
	rc_from=$1
	shift
	python3 -I - "$DLOG" "$rc_from" "$@" << 'EOF'
import json, sys

path, start = sys.argv[1], int(sys.argv[2])
want = dict(a.split("=", 1) for a in sys.argv[3:])
n = 0
try:
    fh = open(path, errors="replace")
except OSError:
    print(0)
    sys.exit(0)
with fh:
    for i, line in enumerate(fh):
        if i < start:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        agent = r.get("agent") or {}
        args = r.get("args") or []
        have = {
            "rule": r.get("rule") or "",
            "would": r.get("would") or "",
            "sent": r.get("sent") or "",
            "kind": agent.get("kind", "") if agent else "none",
            "arg0": args[0] if len(args) > 0 else "",
            "arg1": args[1] if len(args) > 1 else "",
            "path": (r.get("target") or {}).get("path", ""),
        }
        if all(have["path"].find(v) >= 0 if k == "pathhas" else have.get(k) == v for k, v in want.items()):
            n += 1
print(n)
EOF
}
# wait_records FROM N FILTER...: whether at least N such records are there
# within 10 s, the worker writing them a moment after the event.
wait_records() {
	wr_from=$1
	wr_n=$2
	shift 2
	wr_i=0
	while [ "$wr_i" -lt 100 ]; do
		[ "$(records "$wr_from" "$@")" -ge "$wr_n" ] && return 0
		sleep 0.1
		wr_i=$((wr_i + 1))
	done
	return 1
}

finish() {
	echo "$pass passed, $fail failed, at least $1 wanted"
	if [ "$fail" -eq 0 ] && [ "$pass" -ge "$1" ]; then
		echo "every check passed"
		return 0
	fi
	echo "not every check passed"
	return 1
}
