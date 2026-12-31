#!/bin/sh
# Runs inside the guest as admin (the D2 and T3 check): does any of Guard's
# processes send or receive a packet? tcpdump on the pktap pseudo-interface
# names the process behind every packet, on every interface, loopback
# included. Benign.
#
#   start   start the capture
#   sample  one line, while it runs: packets so far, and Guard's
#   stop    stop it, and count packets by process: Guard's must be none,
#           and a ping on loopback, sent here as a control, must be seen
#           and named, or the capture cannot witness anything
#
# Guard's processes are its programs and the menu bar app, whose process
# is named Guard (pktap gives each packet's process by its name).
set -u
base=/Users/Shared/nettrace
ours_re='proc (guardd|guard|guard-probe|guard-launch|guard-setup|Guard)[:,)]'
cd /tmp || exit 1

case "${1:?start, sample or stop}" in
start)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo sh -c "tcpdump -i pktap,all -k NP -n -q -l > '$base/trace.txt' 2> '$base/tcpdump.err' &"
	sleep 3
	pgrep -x tcpdump > /dev/null && echo "capture started" || { echo "tcpdump did not start: $(cat "$base/tcpdump.err")"; exit 1; }
	;;
sample)
	running=no
	pgrep -x tcpdump > /dev/null && running=yes
	total="$(sudo wc -l < "$base/trace.txt" | tr -d ' ')"
	ours="$(sudo grep -c -E "$ours_re" "$base/trace.txt" || true)"
	echo "capture running: $running; packets so far: $total; Guard's processes: $ours"
	[ "$running" = yes ] && [ "$ours" -eq 0 ]
	;;
stop)
	ping -c 3 -i 0.2 127.0.0.1 > /dev/null 2>&1
	sleep 2
	sudo pkill -INT -x tcpdump
	sleep 2
	sudo pkill -TERM -x tcpdump 2> /dev/null || true
	sudo chown admin "$base/trace.txt"
	total="$(wc -l < "$base/trace.txt" | tr -d ' ')"
	# Each line carries "proc NAME:PID" when the packet's process is known.
	grep -o 'proc [^:,)]*' "$base/trace.txt" | sort | uniq -c | sort -rn > "$base/by-process.txt"
	pings="$(grep -c 'proc ping' "$base/trace.txt" || true)"
	ours="$(grep -c -E "$ours_re" "$base/trace.txt" || true)"
	echo "packets: $total in all; the loopback ping control: $pings; Guard's processes: $ours"
	echo "by process:"
	sed 's/^/  /' "$base/by-process.txt" | head -n 15
	[ "$pings" -gt 0 ] || { echo "the control ping was not named, so this capture cannot witness"; exit 1; }
	[ "$ours" -eq 0 ]
	;;
*)
	echo "start, sample or stop" >&2
	exit 2
	;;
esac
