#!/bin/sh
# A stand-in for a container engine, for the input check (guest/input.sh): to
# be sourced, not run. It is a program outside every session that listens where
# Colima does in the account's home, and hangs up on whoever connects: no
# engine is installed and no container runs. The caller sets `base`, its
# folder, which it may write to. Nothing is put where a Colima is already, and
# only what was made here is taken away.

: "${base:?the caller sets base}"
engine_folder="${GUARD_CHECK_ENGINE_HOME:-$HOME}/.colima"
engine_sock="$engine_folder/default/docker.sock"
engine_made="$base/engine-made"
engine_pid="$base/engine-pid"
# One connection: exit 0 if the engine took it.
engine_ask="/usr/bin/perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Peer => shift) or exit 1' '$engine_sock'"

# engine_gone: the stand-in stopped and its socket and folders taken away;
# whether nothing of it is left. It may be called when there is nothing.
engine_gone() {
	[ -e "$engine_made" ] || return 0
	if [ -s "$engine_pid" ]; then
		kill "$(cat "$engine_pid")" 2> /dev/null
		rm -f "$engine_pid"
	fi
	rm -f "$engine_sock"
	rmdir "$engine_folder/default" "$engine_folder" 2> /dev/null
	[ ! -e "$engine_folder" ] && rm -f "$engine_made"
}

# engine_put: the stand-in listening. The caller calls engine_gone however this
# ends; it ends by itself after ten minutes.
engine_put() {
	engine_gone || {
		echo "an earlier stand-in engine could not be taken away" >&2
		return 1
	}
	if [ -e "$engine_folder" ]; then
		echo "there is a Colima here already: $engine_folder" >&2
		return 1
	fi
	: > "$engine_made" || return 1
	mkdir -p "$engine_folder/default" || return 1
	/usr/bin/perl -MIO::Socket::UNIX -e 'alarm 600; my $s = IO::Socket::UNIX->new(Local => shift, Listen => 5) or die "$!\n"; while (my $c = $s->accept) { close $c }' "$engine_sock" > /dev/null 2>&1 < /dev/null &
	echo "$!" > "$engine_pid"
	e_w=0
	until [ -S "$engine_sock" ] || [ "$e_w" -ge 40 ]; do
		sleep 0.25
		e_w=$((e_w + 1))
	done
	[ -S "$engine_sock" ]
}
