#!/bin/sh
# The probe, in linux-spike:
# whether this kernel lets root refuse a chosen process's connection to a
# chosen Unix socket, how a session's processes could be told by such a
# hook, and what systemctl --user, busctl, dbus-send, gdbus, tmux, screen,
# socat and ssh say when refused. It downloads nothing and installs
# nothing; a tool that is absent is said and its case skipped. Every BPF
# program it loads refuses only processes in a test cgroup of its own and
# is gone when the probe ends. It does not touch guardd-linux, and needs no
# tracer. Run it from the tree synced to /home/admin/guard-src, in the
# background, saving its output:
#   tart exec -i linux-spike sh -s < scripts/linux/outside-probe.sh
# GUARD_SRC and GUARD_PROBE_ACCOUNT change the tree's place and the
# account whose user manager, session bus and servers are used.
set -u
src="${GUARD_SRC:-/home/admin/guard-src}"
account="${GUARD_PROBE_ACCOUNT:-admin}"
echo "== outside-probe.sh"
date -u
uname -srm
[ -r /etc/os-release ] && sed -n 's/^PRETTY_NAME=//p' /etc/os-release
if ! sudo -n true 2> /dev/null; then
	echo "no passwordless sudo: the probe needs root"
	exit 1
fi
if [ ! -r "$src/scripts/linux/outside-probe.py" ]; then
	echo "no probe at $src/scripts/linux/outside-probe.py: sync the tree first"
	exit 1
fi
echo "== guardd-linux, for the record only"
systemctl is-active guardd-linux.service 2> /dev/null || true
echo "== the probe's own check of its parts"
python3 -I "$src/scripts/linux/outside-probe.py" --self-test
echo "== the probe"
sudo -n timeout 900 python3 -I "$src/scripts/linux/outside-probe.py" "$account"
echo "== outside-probe.sh ended: exit $?"
