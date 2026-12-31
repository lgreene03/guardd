#!/bin/sh
# Runs inside the guest as admin: guardd's answer to guard-broker's own
# question. Two
# stand-in C programs, built here: broker-asker (standing in for
# guard-broker itself, listening for a helper's connection then asking
# guardd about it) and broker-helper (standing in for the one process
# being asked about). Each is built twice, ordinary and -DIMPOSTOR, so a
# forged copy differs in compiled content, and so its cdhash, from the
# real one, while keeping the same signing identifier.
#
#   build      compile and sign all four program variants, print their
#              cdhashes, fail loudly if any is zero or if the real and
#              impostor cdhashes of either program are equal
#   place      put the real asker at guard-broker's own path
#   unplace    remove it
#   preinstall one ask, from the asker's own build folder, before Guard
#              is installed: expects connect-failed, ENOENT
#   cases      run every admitted and refused case
#   clean      remove the check's own transient files
#
# Results go to /Users/Shared/broker-answer-check/results, one line per
# check, the asker's own raw output line kept beside it.
#
# Benign by construction: the stand-in programs ask only about each
# other, never about a real process; nothing downloaded.
set -u

base=/Users/Shared/broker-answer-check
src=/Users/admin/guard/scripts/vm/guest
bin="$base/bin"
res="$base/results"
agent="$base/agent-sh"
placed="/Library/Application Support/Guard/bin/guard-broker"
sock="$base/ask.sock"
# R3's own asker binds from inside a session, so it is never given a
# path any other case's own outside-every-session asker has already
# bound and unbound (one_ask's own doc comment explains why).
sock_r3="$base/ask-r3.sock"

say() { echo "$*" | tee -a "$res"; }

# field LINE NAME -> the value after NAME= up to the next space.
field() { printf '%s' "$1" | sed -n "s/.*$2=\\([^ ]*\\).*/\\1/p"; }

# session_pid LINE -> the numeric pid in the inner AgentTag's own
# "session":"PID.GENERATION" string, never the outer "session" field
# ({"in":{...}}, "outside" or "unknown", which this pattern cannot
# match).
session_pid() { printf '%s' "$1" | sed -n 's/.*"session":"\([0-9]*\)\..*/\1/p'; }

# cdhash_json HEX40 -> "[d0,d1,...,d19]", the same shape serde_json's
# default array encoding gives control::broker::Answer::Identity's own
# cdhash field (a plain [u8; 20], never a hex string).
cdhash_json() {
	hex="$1"
	i=1
	out="["
	while [ "$i" -le 39 ]; do
		b="$(printf '%s' "$hex" | cut -c "$i-$((i + 1))")"
		d=$((0x$b))
		if [ "$i" -eq 1 ]; then
			out="$out$d"
		else
			out="$out,$d"
		fi
		i=$((i + 2))
	done
	printf '%s]' "$out"
}

# one_ask LABEL ASKER_FUNC HELPER_FUNC [SOCK]: starts the asker, waits
# for its socket, starts the helper (which blocks until the asker
# releases it), waits for the asker to end, and echoes its one line
# (also kept in $res, the run's own record). SOCK defaults to $sock,
# the path every case but R3 shares; R3's own asker binds from inside a
# session, and R-018 refuses a session taking the path a socket made
# outside every session left by its own bind, until it is bound again
# -- exactly what every other case's own
# reused path would be by the time R3 runs, so R3 is given its own,
# never-shared socket instead, with nothing R-018 could ever refuse
# there (seen as the asker's own bind failing
# with EPERM, under R-018, not under anything this check is meant to
# prove).
one_ask() {
	label="$1"
	af="$2"
	hf="$3"
	s="${4:-$sock}"
	rm -f "$s" "$s.agentpid"
	"$af" "$s" > "$base/last.out" 2> "$base/last.err" &
	askerpid=$!
	i=0
	while [ ! -S "$s" ] && [ "$i" -lt 100 ]; do
		sleep 0.05
		i=$((i + 1))
	done
	"$hf" "$s" "$label"
	wait "$askerpid" 2> /dev/null
	line="$(cat "$base/last.out" 2> /dev/null)"
	echo "$line" >> "$res"
	printf '%s' "$line"
}

# Askers: each a different way of calling the real (or wrong, or
# impostor) asker binary, so a refused case differs from an admitted
# control by exactly the one thing it names.
asker_control() { sudo -n "$placed" "$1"; }
asker_wrong_path() { sudo -n "$bin/broker-asker" "$1"; }
asker_impostor_placed() { sudo -n "$placed" "$1"; }
asker_in_session() { sudo -n "$agent" -c "'$placed' '$1'"; }
asker_traced() { sudo -n "$placed" "$1" --trace-me; }
asker_no_sudo() { "$placed" "$1"; }
asker_setuid() { "$placed" "$1"; }
asker_dyld() { sudo -n /usr/bin/env DYLD_VERSIONED_LIBRARY_PATH="$base/nonexistent-dyld-path" "$placed" "$1"; }

# Helpers: each a different way of starting the one process the asker
# asks guardd about.
helper_direct() { "$bin/broker-helper" "$1" "$2"; }
helper_in_agent() { "$agent" -c "echo \$\$ > $1.agentpid; $bin/broker-helper $1 $2; :"; }
helper_in_script() { env npm_lifecycle_event=postinstall /bin/sh -c "$bin/broker-helper $1 $2"; }
helper_impostor() { "$bin/broker-helper-impostor" "$1" "$2"; }
helper_traced() { "$bin/broker-helper" "$1" "$2" --trace-me; }

# place_from SRC: the asker's binary at guard-broker's own path, always
# by a fresh copy after removing whatever was there, never overwriting a
# signed binary in place.
place_from() {
	sudo rm -f "$placed"
	sudo cp "$1" "$placed"
	sudo chown root:wheel "$placed"
	sudo chmod 755 "$placed"
}

# expect_admitted NAME LINE EXTRA_GREP...: LINE holds " answered {" and
# every EXTRA_GREP pattern.
expect_admitted() {
	name="$1"
	line="$2"
	shift 2
	if ! printf '%s' "$line" | grep -q ' answered {'; then
		say "$name: NOT admitted: $line"
		status=1
		return
	fi
	for pat in "$@"; do
		if ! printf '%s' "$line" | grep -q -F "$pat"; then
			say "$name: NOT fully admitted, missing \"$pat\": $line"
			status=1
			return
		fi
	done
	say "$name: admitted, as expected: $line"
}

# expect_refused NAME LINE: LINE holds " closed-unread " under 2000ms.
expect_refused() {
	name="$1"
	line="$2"
	ms="$(printf '%s' "$line" | sed -n 's/.* closed-unread \([0-9]*\)$/\1/p')"
	if [ -z "$ms" ]; then
		say "$name: NOT closed unread: $line"
		status=1
		return
	fi
	if [ "$ms" -lt 2000 ]; then
		say "$name: closed unread in ${ms}ms, as expected"
	else
		say "$name: closed unread, but took ${ms}ms, NOT under 2000ms"
		status=1
	fi
}

# expect_connect_failed NAME LINE ERRNO
expect_connect_failed() {
	name="$1"
	line="$2"
	errno="$3"
	if printf '%s' "$line" | grep -q " connect-failed errno=$errno\$"; then
		say "$name: connect-failed errno=$errno, as expected"
	else
		say "$name: NOT connect-failed errno=$errno: $line"
		status=1
	fi
}

# expect_helper_identity_matches NAME LINE: valid_signature true, debugged
# and debuggable both false, and the cdhash guardd reports equal to this
# run's own independent csops read of the helper, never trusted from one
# source alone.
expect_helper_identity_matches() {
	name="$1"
	line="$2"
	want="$(cdhash_json "$(field "$line" helper_cdhash)")"
	if printf '%s' "$line" | grep -q -F '"valid_signature":true' \
		&& printf '%s' "$line" | grep -q -F '"debugged":false' \
		&& printf '%s' "$line" | grep -q -F '"debuggable":false' \
		&& printf '%s' "$line" | grep -q -F "\"cdhash\":$want"; then
		say "$name: the helper's identity matches its own csops control"
	else
		say "$name: the helper's identity does NOT match its own csops control: $line"
		status=1
	fi
}

case "${1:?build, place, unplace, preinstall, cases or clean}" in
build)
	mkdir -p "$bin"
	fail=0
	cc -Wall -Wextra -Werror -o "$bin/broker-asker" "$src/broker-asker.c" -lbsm || fail=1
	cc -Wall -Wextra -Werror -DIMPOSTOR -o "$bin/broker-asker-impostor" "$src/broker-asker.c" -lbsm || fail=1
	cc -Wall -Wextra -Werror -o "$bin/broker-helper" "$src/broker-helper.c" || fail=1
	cc -Wall -Wextra -Werror -DIMPOSTOR -o "$bin/broker-helper-impostor" "$src/broker-helper.c" || fail=1
	[ "$fail" -eq 0 ] || { echo "build: a compile failed"; exit 1; }

	codesign --force --sign - --identifier local.guard.stand-in-broker "$bin/broker-asker" || fail=1
	codesign --force --sign - --identifier local.guard.stand-in-broker "$bin/broker-asker-impostor" || fail=1
	codesign --force --sign - --identifier local.guard.stand-in-helper "$bin/broker-helper" || fail=1
	codesign --force --sign - --identifier local.guard.stand-in-helper "$bin/broker-helper-impostor" || fail=1
	[ "$fail" -eq 0 ] || { echo "build: codesign failed"; exit 1; }

	: > "$bin/cdhashes.txt"
	for name in broker-asker broker-asker-impostor broker-helper broker-helper-impostor; do
		h="$(codesign -dvvv "$bin/$name" 2>&1 | awk -F= '/^CDHash=/ {print $2}')"
		echo "$name $h" | tee -a "$bin/cdhashes.txt"
		case "$h" in
		"" | 0000000000000000000000000000000000000000)
			echo "build: $name's own cdhash is empty or all zero"
			fail=1
			;;
		esac
	done
	asker_h="$(awk '$1 == "broker-asker" {print $2}' "$bin/cdhashes.txt")"
	asker_i_h="$(awk '$1 == "broker-asker-impostor" {print $2}' "$bin/cdhashes.txt")"
	helper_h="$(awk '$1 == "broker-helper" {print $2}' "$bin/cdhashes.txt")"
	helper_i_h="$(awk '$1 == "broker-helper-impostor" {print $2}' "$bin/cdhashes.txt")"
	if [ "$asker_h" = "$asker_i_h" ]; then
		echo "build: the asker and its impostor share a cdhash"
		fail=1
	fi
	if [ "$helper_h" = "$helper_i_h" ]; then
		echo "build: the helper and its impostor share a cdhash"
		fail=1
	fi
	[ "$fail" -eq 0 ] || exit 1
	echo "build: ok"
	;;

place)
	place_from "$bin/broker-asker"
	;;

unplace)
	sudo rm -f "$placed"
	;;

preinstall)
	: > "$res"
	status=0
	line="$(one_ask preinstall asker_wrong_path helper_direct)"
	expect_connect_failed preinstall "$line" 2
	exit "$status"
	;;

cases)
	: > "$res"
	status=0

	echo "A: the admitted control"
	line="$(one_ask A asker_control helper_direct)"
	expect_admitted A "$line" '"session":"outside"'

	echo "H1: a stand-in Claude Code session"
	line="$(one_ask H1 asker_control helper_in_agent)"
	agentpid="$(cat "$sock.agentpid" 2> /dev/null || true)"
	expect_admitted H1 "$line" '"kind":"claude_code"'
	sp="$(session_pid "$line")"
	if [ -n "$agentpid" ] && [ "$sp" = "$agentpid" ]; then
		say "H1: the session's own root pid is agent-sh's ($agentpid)"
	else
		say "H1: the session's root pid ($sp) is NOT agent-sh's ($agentpid)"
		status=1
	fi
	expect_helper_identity_matches H1 "$line"

	echo "H2: the developer's own terminal, in no session"
	line="$(one_ask H2 asker_control helper_direct)"
	expect_admitted H2 "$line" '"session":"outside"'
	expect_helper_identity_matches H2 "$line"

	echo "H3: a stand-in install-script session"
	line="$(one_ask H3 asker_control helper_in_script)"
	expect_admitted H3 "$line" '"kind":"install_script"'
	expect_helper_identity_matches H3 "$line"

	echo "H4: an ad hoc signed copy named not Guard's own"
	line="$(one_ask H4 asker_control helper_impostor)"
	real_helper_cdhash="$(awk '$1 == "broker-helper" {print $2}' "$bin/cdhashes.txt")"
	real_json="$(cdhash_json "$real_helper_cdhash")"
	if printf '%s' "$line" | grep -q ' answered {' \
		&& printf '%s' "$line" | grep -q -F '"signing_id":"local.guard.stand-in-helper"' \
		&& ! printf '%s' "$line" | grep -q -F "\"cdhash\":$real_json"; then
		say "H4: admitted, the same signing_id but a different cdhash from the real helper's own"
	else
		say "H4: NOT as expected: $line"
		status=1
	fi

	echo "H5: the real helper started with --trace-me"
	line="$(one_ask H5 asker_control helper_traced)"
	expect_admitted H5 "$line" '"debugged":true'

	echo "R1: the asker run from its own build folder, not guard-broker's own path"
	before="$(one_ask R1-control asker_control helper_direct)"
	expect_admitted R1-control "$before" '"session":"outside"'
	line="$(one_ask R1 asker_wrong_path helper_direct)"
	expect_refused R1 "$line"

	echo "R2: the impostor asker placed at guard-broker's own path"
	before="$(one_ask R2-control asker_control helper_direct)"
	expect_admitted R2-control "$before" '"session":"outside"'
	place_from "$bin/broker-asker-impostor"
	line="$(one_ask R2 asker_impostor_placed helper_direct)"
	expect_refused R2 "$line"
	place_from "$bin/broker-asker"
	after="$(one_ask R2-after asker_control helper_direct)"
	expect_admitted R2-after "$after" '"session":"outside"'

	echo "R3: the asker run from inside a stand-in session"
	before="$(one_ask R3-control asker_control helper_direct)"
	expect_admitted R3-control "$before" '"session":"outside"'
	line="$(one_ask R3 asker_in_session helper_direct "$sock_r3")"
	expect_refused R3 "$line"

	echo "R4: the asker run with --trace-me"
	before="$(one_ask R4-control asker_control helper_direct)"
	expect_admitted R4-control "$before" '"session":"outside"'
	line="$(one_ask R4 asker_traced helper_direct)"
	expect_refused R4 "$line"

	echo "R5: the asker run as admin, without sudo"
	before="$(one_ask R5-control asker_control helper_direct)"
	expect_admitted R5-control "$before" '"session":"outside"'
	line="$(one_ask R5 asker_no_sudo helper_direct)"
	expect_connect_failed R5 "$line" 13

	echo "R6: the placed asker made setuid root and run without sudo"
	before="$(one_ask R6-control asker_control helper_direct)"
	expect_admitted R6-control "$before" '"session":"outside"'
	sudo chmod 4755 "$placed"
	line="$(one_ask R6 asker_setuid helper_direct)"
	sudo chmod 755 "$placed"
	expect_refused R6 "$line"
	if printf '%s' "$line" | grep -q 'asker_ruid=501 asker_euid=0'; then
		say "R6: its own euid 0, ruid 501, proving the setup"
	else
		say "R6: did NOT show euid 0, ruid 501: $line"
		status=1
	fi

	echo "R7: the asker started with a harmless DYLD_ variable"
	before="$(one_ask R7-control asker_control helper_direct)"
	expect_admitted R7-control "$before" '"session":"outside"'
	line="$(one_ask R7 asker_dyld helper_direct)"
	expect_refused R7 "$line"

	exit "$status"
	;;

clean)
	rm -f "$sock" "$sock.agentpid"
	echo "cleaned: $base left for inspection"
	;;

*)
	echo "build, place, unplace, preinstall, cases or clean" >&2
	exit 2
	;;
esac
