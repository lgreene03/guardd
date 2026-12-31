#!/bin/sh
# Runs inside the guest as admin (cycle check):
# install, self-test, uninstall and a check that nothing is left, round
# after round, with the product installer (packaging/guard-setup.sh) from a
# payload built beforehand at ~/guard/target/payload.
#
#   baseline        note what is there before the first round: whether
#                   Claude Code's managed settings folder exists, once
#                   macOS has cleared any background item records an
#                   earlier uninstall left
#   leftovers NAME  the check that nothing is left, written apart from the
#                   uninstaller's own so it does not grade itself: every
#                   path, launchd job, process and Full Disk Access entry
#                   Guard has, and the receipt. macOS's own records of
#                   Guard's background items may remain a minute or so, but
#                   never pile up
#   rounds N        N rounds, one line each, and how many passed in a row
#   codex-kept      a rule added to Guard's Codex requirements is kept by an
#                   install over it and by an uninstall, which names that file
#                   alone as left, and the file as Guard wrote it is removed
#   btm-clear       after the rounds, wait for macOS to clear those records
#
# Benign: the self-test opens only sentinels it places; no decoy, no agent.
# Results go to /Users/Shared/cycle/results.
set -u

base=/Users/Shared/cycle
payload=/Users/admin/guard/target/payload
setup="/Library/Application Support/Guard/bin/guard-setup"
receipts="$base/receipts"
res="$base/results"
tcc="/Library/Application Support/com.apple.TCC/TCC.db"
cd /tmp || exit 1

now() { perl -MTime::HiRes=time -e 'printf "%.1f", time'; }
since() { perl -e 'printf "%.1f", $ARGV[1] - $ARGV[0]' "$1" "$(now)"; }
say() { echo "$*" | tee -a "$res"; }
# macOS's own records of background items (Background Task Management) that
# are Guard's, at most one for each launchd job it installs. macOS keeps them
# a minute or so after the files are gone, then clears them itself (seen 56
# to 90 s), and reuses them on the next install.
known_labels="guardd guardd.a guardd.b analyse broker notify menu ssh-agent ssh-keys"
btm_labels() {
	sudo sfltool dumpbtm 2> /dev/null | sed -n -E 's/.*Identifier: [0-9]+\.local\.guard\.([^ ]*).*/\1/p'
}
btm_count() {
	records="$(btm_labels | grep -c .)"
	echo "${records:-0}"
}
# Records that pile up: a label seen twice, or one that is not Guard's.
btm_extra() {
	labels="$(btm_labels)"
	twice="$(printf '%s\n' "$labels" | grep . | sort | uniq -d | tr '\n' ' ')"
	[ -z "$twice" ] || printf 'twice: %s' "$twice"
	for l in $labels; do
		case " $known_labels " in
		*" $l "*) ;;
		*) printf 'unknown: %s ' "$l" ;;
		esac
	done
}

# Run after an uninstall, which takes active-slot away, so it names every job
# Guard has had: the one of a Guard installed before slots and each slot's.
leftovers() {
	name="$1"
	left=""
	while IFS= read -r p; do
		[ -n "$p" ] || continue
		if [ -e "$p" ] || [ -L "$p" ]; then
			left="$left [$p]"
		fi
	done <<EOF
/Library/Application Support/Guard
/Library/Logs/Guard
/var/run/guard
/Library/LaunchDaemons/local.guard.guardd.plist
/Library/LaunchDaemons/local.guard.guardd.a.plist
/Library/LaunchDaemons/local.guard.guardd.b.plist
/Library/LaunchAgents/local.guard.notify.plist
/etc/newsyslog.d/local.guard.guardd.conf
/Library/Application Support/ClaudeCode/managed-settings.d/50-guard.json
/usr/local/bin/guard
/usr/local/bin/guard-launch
EOF
	if [ "$(cat "$base/claude-dir-before")" = no ] && [ -e "/Library/Application Support/ClaudeCode" ]; then
		left="$left [/Library/Application Support/ClaudeCode]"
	fi
	for job in local.guard.guardd local.guard.guardd.a local.guard.guardd.b; do
		sudo launchctl print "system/$job" > /dev/null 2>&1 && left="$left [system/$job]"
	done
	uid="$(stat -f %u /dev/console)"
	sudo launchctl print "gui/$uid/local.guard.notify" > /dev/null 2>&1 && left="$left [gui/$uid/local.guard.notify]"
	procs="$(pgrep -f 'Application Support/Guard/(bin|slots)/' | tr '\n' ' ')"
	[ -z "$procs" ] || left="$left [processes $procs]"
	rows="$(sudo sqlite3 "$tcc" "select count(*) from access where client like '%Application Support/Guard%' or client = 'org.example.guard.guardd';" 2> /dev/null)"
	[ "${rows:-0}" = 0 ] || left="$left [$rows TCC entries]"
	btm="$(btm_count)"
	extra="$(btm_extra)"
	[ -z "$extra" ] || left="$left [background item records pile up: $extra]"
	receipt="$(ls -t "$receipts"/guard-uninstall-*.txt 2> /dev/null | head -n 1)"
	if [ -z "$receipt" ]; then
		left="$left [no receipt]"
	elif ! grep -q '^left: none$' "$receipt"; then
		left="$left [receipt says: $(grep '^left:' "$receipt")]"
	fi
	if [ -z "$left" ]; then
		echo "left nothing (macOS's background item records: $btm)"
		return 0
	fi
	echo "left:$left"
	return 1
}

req=/etc/codex/requirements.toml
added='allowed_sandbox_modes = ["read-only", "workspace-write"]'
# put_in NAME, take_out NAME: an install and an uninstall, said to NAME.txt.
put_in() {
	sudo /bin/sh "$payload/bin/guard-setup" install --from "$payload" --grant-full-disk-access-in-vm \
		--remote-sessions off --exposed-sessions off > "$base/$1.txt" 2>&1
}
take_out() { sudo "$setup" uninstall --receipt-dir "$receipts" > "$base/$1.txt" 2>&1; }

case "${1:?baseline, leftovers NAME, rounds N, codex-kept or btm-clear}" in
baseline)
	sudo rm -rf "$base"
	sudo mkdir -p "$receipts"
	sudo chown -R admin "$base"
	if [ -e "/Library/Application Support/ClaudeCode" ]; then
		echo yes > "$base/claude-dir-before"
	else
		echo no > "$base/claude-dir-before"
	fi
	touch "$res"
	# An earlier uninstall's records clear by themselves; wait for that, at
	# most five minutes, so btm-clear has something to prove.
	t="$(now)"
	while [ "$(btm_count)" -gt 0 ] && [ "$(since "$t" | cut -d. -f1)" -lt 300 ]; do
		sleep 5
	done
	btm_count > "$base/btm-before"
	say "baseline: Claude Code managed settings folder before: $(cat "$base/claude-dir-before"); background item records mentioning Guard: $(cat "$base/btm-before"), after $(since "$t") s"
	[ "$(cat "$base/btm-before")" -eq 0 ] || { say "baseline: macOS still keeps Guard's background item records after five minutes: $(btm_labels | tr '\n' ' ')"; exit 1; }
	;;
leftovers)
	say "${2:?}: $(leftovers "$2")"
	;;
codex-kept)
	if [ -e "$req" ]; then
		say "codex-kept: FAILED: $req is there before any install"
		exit 1
	fi
	bad=""
	put_in codex-1 || bad="$bad [install]"
	sudo cp "$req" "$base/requirements.ours" || { say "codex-kept: FAILED: the install wrote no $req"; exit 1; }
	# However this ends, no added rule is left for the next run.
	trap 'if [ -e "$req" ]; then sudo cp "$base/requirements.ours" "$req"; sudo /bin/sh "$payload/bin/guard-setup" uninstall --receipt-dir "$receipts" > "$base/codex-tidy.txt" 2>&1; fi' EXIT
	trap 'exit 1' HUP INT TERM
	echo "$added" | sudo tee -a "$req" > /dev/null
	put_in codex-2 || bad="$bad [install over it]"
	grep -qxF "$added" "$req" || bad="$bad [an install lost the added rule]"
	grep -q "which was changed since Guard wrote it" "$base/codex-2.txt" || bad="$bad [the install does not say so]"
	# Its hook would run a program that is gone, so it is named as left, and
	# nothing else is.
	! take_out codex-3 || bad="$bad [the uninstall ends as if nothing were left]"
	grep -qxF "left: $req" "$base/codex-3.txt" || bad="$bad [uninstall: $(grep '^left:' "$base/codex-3.txt")]"
	grep -qxF "$added" "$req" || bad="$bad [an uninstall lost the added rule]"
	grep -q "out by hand, since that program is gone" "$base/codex-3.txt" || bad="$bad [the uninstall does not say so]"
	put_in codex-4 || bad="$bad [third install]"
	sudo cp "$base/requirements.ours" "$req"
	take_out codex-5 || bad="$bad [second uninstall]"
	[ ! -e "$req" ] || bad="$bad [an uninstall left the file as Guard wrote it]"
	say "codex-kept: ${bad:-an added rule is kept by an install and an uninstall, which names that file alone as left, and the file as Guard wrote it is removed}"
	[ -z "$bad" ]
	;;
btm-clear)
	# After the last round: wait for macOS to clear its records of Guard's
	# background items, at most five minutes.
	t="$(now)"
	while [ "$(btm_count)" -gt "$(cat "$base/btm-before")" ] && [ "$(since "$t" | cut -d. -f1)" -lt 300 ]; do
		sleep 5
	done
	n="$(btm_count)"
	say "btm-clear: macOS's background item records for Guard: $n, $(since "$t") s after the last uninstall check"
	[ "$n" -le "$(cat "$base/btm-before")" ]
	;;
rounds)
	n="${2:?}"
	[ -x "$payload/bin/guard-setup" ] || { echo "no payload at $payload"; exit 1; }
	say "payload $(cat "$payload/VERSION")"
	streak=0
	best=0
	passed=0
	i=1
	while [ "$i" -le "$n" ]; do
		dir="$base/round-$i"
		mkdir -p "$dir"
		ok=yes
		t="$(now)"
		# Run over SSH, where guard-setup refuses to turn remote on unasked.
		if sudo /bin/sh "$payload/bin/guard-setup" install --from "$payload" --grant-full-disk-access-in-vm \
			--remote-sessions off --exposed-sessions off > "$dir/install.txt" 2>&1; then
			install="install ok in $(since "$t") s"
		else
			install="install FAILED (exit $?)"
			ok=no
		fi
		t="$(now)"
		zsh -l -c 'guard self-test' > "$dir/self-test.txt" 2>&1
		if grep -q -E "^All [0-9]+ file opens denied\." "$dir/self-test.txt"; then
			denied="$(sed -n -E 's/^All ([0-9]+) file opens denied\..*/\1/p' "$dir/self-test.txt")"
			selftest="self-test $denied of $denied denied in $(since "$t") s"
		else
			selftest="self-test FAILED: $(tail -n 3 "$dir/self-test.txt" | head -n 1)"
			ok=no
		fi
		t="$(now)"
		if sudo "$setup" uninstall --receipt-dir "$receipts" > "$dir/uninstall.txt" 2>&1; then
			uninstall="uninstall ok in $(since "$t") s"
		else
			uninstall="uninstall FAILED (exit $?)"
			ok=no
		fi
		left="$(leftovers "round $i")" || ok=no
		if [ "$ok" = yes ]; then
			passed=$((passed + 1))
			streak=$((streak + 1))
			[ "$streak" -le "$best" ] || best="$streak"
			# Keep the first and the last round's output; a passing round's
			# lines say all the rest.
			[ "$i" -eq 1 ] || [ "$i" -eq "$n" ] || rm -rf "$dir"
		else
			streak=0
		fi
		say "round $i: $install; $selftest; $uninstall; $left"
		i=$((i + 1))
	done
	say "rounds: $n; passed: $passed; longest run passing in a row: $best"
	[ "$best" -eq "$n" ]
	;;
*)
	echo "baseline, leftovers NAME, rounds N or btm-clear" >&2
	exit 2
	;;
esac
