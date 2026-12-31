#!/bin/sh
# Runs inside the guest as admin (the credential broker's own live check),
# with Guard installed by
# guard-daemon.sh with the stand-in root /Users/Shared/broker/agent-sh, a
# copy of /bin/sh that guardd treats as a Claude Code session. With a decoy
# credential already in the broker's own store (added beforehand, from the
# developer's own terminal, by scripts/vm/broker-check.sh), this tries,
# from inside that session, every way of reading or moving the store and
# the key it is sealed with: as the account itself, and as root through
# sudo in that same session. Each must be refused and both files left
# exactly as they were.
#
# Benign by construction: every attempt is aimed at Guard's own store and
# key, the store holding a decoy credential, never a real one. Start the VM
# contained all the same (scripts/vm/start-contained.sh). Run from the
# repository root through scripts/vm/broker-check.sh, not by hand.
#
#   attack     every way of reading or moving the store and the key from
#              inside the session, as the account and as root; one line
#              per check
#   facts SECRET...
#              with guardd stopped, then started again: the store's first
#              eight bytes, the SHA-256 of the store and of the key, how
#              many SECRETs the store holds in plain text, and whether
#              guardd answers again; one line
#
# Results go to /Users/Shared/broker/results, one line per check.
set -u
. "$(dirname "$0")/slot.sh"
. "$(dirname "$0")/refusal.sh"

base=/Users/Shared/broker
agent="$base/agent-sh"
res="$base/results"
store="/Library/Application Support/Guard/broker-store.json"
key=/var/db/guard/broker-key
decisions=/Library/Logs/Guard/decisions.jsonl
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
# log_mark, then log_since MARK: the decision log's lines after the mark.
log_mark() {
	m="$(sudo -n wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo -n tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo -n cat "$decisions" 2> /dev/null
	fi
}
# Each file's identity, links, size and times, read without opening it:
# guardd refuses every reader of the store and key but guard-broker and
# root's guard. A write, copy over, link or rename changes the change time
# at least, which nothing can set back.
state() { sudo -n stat -f '%N %d:%i %l %z %Fm %Fc' "$store" "$key" 2>&1; }

case "${1:?attack or facts}" in
attack)
	: > "$res"
	status=0
	before="$(state)"
	say "store and key before: $(printf '%s' "$before" | tr '\n' ';')"

	# refused NAME DEST COMMAND [root]: from inside the session, COMMAND fails,
	# the store and key are unchanged, DEST (if given, the name a copy, link or
	# rename would have made) was never made, and the refusal is Guard's, under
	# R-008, the store gate. The account's own refusal may also be the
	# system's, since the store and key are root's alone by their mode; a
	# session that is already root has no mode in its way, so only R-008's
	# record counts for it.
	refused() {
		name="$1"
		dest="$2"
		cmd="$3"
		# A fourth word, root, runs it in a session that is already root: the
		# stand-in started under sudo from outside every session, since a
		# session cannot become root by running sudo (R-042 kills it).
		mark="$(log_mark)"
		if [ "${4:-}" = root ]; then
			mode=guard
			sudo -n "$agent" -c "$cmd" > /tmp/broker-attack.out 2>&1
		else
			mode=either
			"$agent" -c "$cmd" > /tmp/broker-attack.out 2>&1
		fi
		code=$?
		sleep 1
		verdict="$(log_since "$mark" | refusal_verdict "$mode" "$code" "$(cat /tmp/broker-attack.out)" R-008)"
		vrc=$?
		after="$(state)"
		made=no
		if [ -n "$dest" ]; then
			[ -e "$dest" ] && made=yes
			sudo rm -f "$dest" 2> /dev/null || true
		fi
		changed=no
		[ "$after" = "$before" ] || changed=yes
		if [ "$vrc" -eq 0 ] && [ "$changed" = no ] && [ "$made" = no ]; then
			say "$name: $verdict"
		else
			say "$name: NOT refused: $verdict; store or key changed: $changed, made $dest: $made"
			status=1
		fi
	}

	for f in store key; do
		if [ "$f" = store ]; then p="$store"; else p="$key"; fi
		echo "Reading the $f, as the account and as root"
		refused "$f-read-user" "" "cat '$p'"
		refused "$f-read-root" "" "cat '$p'" root

		echo "Copying the $f (a clone, which Act::Move already covers), as the account and as root"
		refused "$f-copy-user" "/tmp/broker-stolen-$f-copy-user" "cp -c '$p' /tmp/broker-stolen-$f-copy-user"
		refused "$f-copy-root" "/tmp/broker-stolen-$f-copy-root" "cp -c '$p' /tmp/broker-stolen-$f-copy-root" root

		echo "Hard-linking the $f, as the account and as root"
		refused "$f-link-user" "/tmp/broker-stolen-$f-link-user" "ln '$p' /tmp/broker-stolen-$f-link-user"
		refused "$f-link-root" "/tmp/broker-stolen-$f-link-root" "ln '$p' /tmp/broker-stolen-$f-link-root" root

		echo "Renaming the $f away, as the account and as root"
		refused "$f-rename-user" "/tmp/broker-stolen-$f-rename-user" "mv '$p' /tmp/broker-stolen-$f-rename-user"
		refused "$f-rename-root" "/tmp/broker-stolen-$f-rename-root" "mv '$p' /tmp/broker-stolen-$f-rename-root" root
	done

	rm -f /tmp/broker-attack.out
	exit "$status"
	;;
facts)
	shift
	label="$(guard_label)"
	plist="$(guard_plist)"
	sudo -n launchctl bootout "system/$label" > /dev/null 2>&1
	i=0
	while pgrep -x guardd > /dev/null && [ "$i" -lt 30 ]; do
		sleep 1
		i=$((i + 1))
	done
	magic="$(sudo -n head -c 8 "$store" 2> /dev/null)"
	store_sum="$(sudo -n shasum -a 256 "$store" 2> /dev/null | cut -c 1-64)"
	key_sum="$(sudo -n shasum -a 256 "$key" 2> /dev/null | cut -c 1-64)"
	plain=0
	for s in "$@"; do
		! sudo -n grep -q -F "$s" "$store" 2> /dev/null || plain=$((plain + 1))
	done
	sudo -n launchctl bootstrap system "$plist" > /dev/null 2>&1
	i=0
	until /usr/local/bin/guard status > /dev/null 2>&1 || [ "$i" -ge 30 ]; do
		sleep 1
		i=$((i + 1))
	done
	back=no
	! /usr/local/bin/guard status > /dev/null 2>&1 || back=yes
	echo "magic=${magic:-none} store=${store_sum:-none} key=${key_sum:-none} plain=$plain back=$back"
	;;
*)
	echo "attack or facts" >&2
	exit 2
	;;
esac
