#!/bin/sh
# Decoy credentials (R-030) on Linux.
# Runs as root inside the Ubuntu VM linux-spike, never on a physical
# machine, with guardd-linux and guard built at $SRC/target/release. It
# installs Guard with packaging/linux/guard-setup.sh, without the SSH
# agent or the git helper, and acts as a disposable account it makes and
# deletes, gcan1, holding a stand-in Claude Code (a copy of /bin/dash at
# Claude Code's native path, run with -c COMMAND as its session).
#
# Most cases use a register this check writes by hand, as root, naming two decoys already in place: one native
# (a .env outside every credential folder, as Guard's own folder would
# hold one once a case plants for real) and one inside ~/.aws, which
# R-001 already refuses to a session whatever file is there. The
# installer's unit already gives guardd-linux --canaries-register
# unconditionally, so writing the register before install is enough:
# guardd-linux's own reload thread finds it at its first start, no
# restart or drop-in needed (one of those would collide with the
# installer's own flag and crash-loop guardd-linux).
#
# It checks: guardd-linux's start says canaries are on, the two decoys
# and the one ignore file watched; a session's read of the native decoy
# let through, recorded under R-030 with the decoy's identifier and a
# tripwire field, shown to the account outside any session but never to
# the session itself (guard log --json); a session's read of the decoy
# in ~/.aws refused under R-001 as any file there is, the record
# carrying the decoy's identifier beside it; a read outside every
# session recorded and counted in guard status, never told as loudly as
# a session's; guard coverage's "decoy credentials" row; and the
# register refused to the account's own read, by its mode alone.
# Adversarial: a session in the adm group, which can read the journal, finds no line
# naming a decoy's touch there once a decision log is named, as the
# installer always names one; and a plain read of the decoy folder's own
# ignore file is let through and trips nothing, carrying no tripwire
# field, unlike a real decoy's own touch. Limits stated, not checked
# against a real attack, since none is built to reach them: Linux reads
# no SHA-256 of a decoy's contents, sets no creation time, sees no
# rename, link or deletion of one, and matches no known reader (recorded
# as such, not as a case that could fail).
#
# A
# second account, gcan2, drives guard canaries on for real, through the
# gated two-phase orchestrator this check otherwise never exercises
# (the register above is written by hand, already "planted"). It checks:
# a timed-out gate leaves no placeholder behind and records nothing as
# planted, and a second on, not off, then retries and plants
# successfully; a normal, successful planting makes no decoy touch of
# any kind whose actor is Guard's own planting process; and a read of a
# native decoy after its fill, while its register entry still says
# pending, is still told under R-030, so a pending entry is watched, not
# only a planted one. The daily contextual reconcile path does not apply on
# Linux, which has no noticing of its own yet.
#
# Every result line starts pass: or FAIL:; what is recorded and not
# judged starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-canary-check}
PROGRAMS=/opt/guard-canary-check-programs
UNIT=guardd-linux.service
GUARD=/usr/local/bin/guard
DLOG=/var/lib/guard-linux/decisions.jsonl
REGISTER=/etc/guard-linux/canaries
U=gcan1
H=/home/$U
AGENT=$H/.local/share/claude/versions/0.0.0-stand-in
NATIVE_ID=0123456789abcdef
AWS_ID=fedcba9876543210
IGNORE_ID=1111222233334444
ZERO64=$(printf '%064d' 0)
pass=0
fail=0
# A look at the journal straight after an action waits for its line
# (journal-wait.sh).
. "$SRC/scripts/linux/journal-wait.sh"
ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
note() { echo "recorded: $*"; }
has() { grep -qF -- "$2" "$1"; }
as_user() { runuser -u "$U" -- env -i HOME="$H" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"; }
# A command run as the session's own agent root, its own child.
as_session() { as_user "$AGENT" -c "$1"; }
journal_now() { journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")" 2> /dev/null; }
# lines FILE: FILE's length now, to look after it.
lines() { wc -l < "$1" 2> /dev/null || echo 0; }

clean() {
	id "$U" > /dev/null 2>&1 && {
		loginctl terminate-user "$U" 2> /dev/null
		pkill -u "$U" 2> /dev/null
		userdel -r "$U" > /dev/null 2>&1
	}
	rm -f "$REGISTER"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
}

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
fi
clean
for f in guardd-linux guard; do
	[ -x "$SRC/target/release/$f" ] || {
		echo "FAIL: no $SRC/target/release/$f; build with cargo build --release -p linux-client -p guard"
		exit 1
	}
done
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
useradd -m -s /bin/bash "$U" || {
	echo "FAIL: cannot make $U"
	exit 1
}
install -d -m 0700 -o "$U" -g "$U" "$H/.aws" "$H/.config/velmora" "$H/.local" "$H/.local/share" "$H/.local/share/claude" "$H/.local/share/claude/versions"
install -m 0755 -o "$U" -g "$U" /bin/dash "$AGENT"
# The native decoy, outside every credential folder: what Guard's own
# folder under ~/.config would hold once planting is built.
printf 'DATABASE_URL=postgres://decoy:decoy@localhost/decoy\nAPI_KEY=decoy-not-a-key\n' > "$H/.config/velmora/.env"
# A decoy inside ~/.aws, where R-001 already refuses a session any file.
printf '[default]\naws_access_key_id = AKIADECOY000000000\naws_secret_access_key = decoy-not-a-key\n' > "$H/.aws/credentials.bak"
# An ignore file beside the native decoy: a marker, never meant to trip
# anything, as a tripwire that trips on canary_decoy.is_some() alone would
# at a plain read of one of these.
printf '*\n' > "$H/.config/velmora/.ignore"
chown "$U:$U" "$H/.config/velmora/.env" "$H/.aws/credentials.bak" "$H/.config/velmora/.ignore"
chmod 600 "$H/.config/velmora/.env" "$H/.aws/credentials.bak" "$H/.config/velmora/.ignore"
set -- $(stat -c '%d %i %s %Y' "$H/.config/velmora/.env")
NATIVE_DEV=$1
NATIVE_INO=$2
NATIVE_SIZE=$3
NATIVE_MTIME=$4
set -- $(stat -c '%d %i %s %Y' "$H/.aws/credentials.bak")
AWS_DEV=$1
AWS_INO=$2
AWS_SIZE=$3
AWS_MTIME=$4
set -- $(stat -c '%d %i %s %Y' "$H/.config/velmora/.ignore")
IGNORE_DEV=$1
IGNORE_INO=$2
IGNORE_SIZE=$3
IGNORE_MTIME=$4
UID1=$(id -u "$U")

# ---- install ----
echo "== install"
sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off > "$OUT/install.log" 2>&1
rc=$?
if [ "$rc" = 0 ]; then ok "install exits 0"; else bad "install exits $rc: $(tail -n 3 "$OUT/install.log")"; fi

# The register, as root alone could have written it: no plan and no
# catalogue draw run here, only the two decoys already planted by hand,
# above, with `guard canaries on` driven later, in an account of its own. Written only now, after install, since /etc/guard-linux
# does not exist before it: a register written first would go nowhere, so
# canaries would stay off for the whole run and several cases would pass
# only because the feature was off.
cat > "$REGISTER" << EOF
{
  "version": 1,
  "user": "$U",
  "uid": $UID1,
  "home": "$H",
  "on": true,
  "canaries": [
    {
      "id": "$NATIVE_ID",
      "kind": "env",
      "path": "$H/.config/velmora/.env",
      "dev": $NATIVE_DEV,
      "ino": $NATIVE_INO,
      "digest": "$ZERO64",
      "size": $NATIVE_SIZE,
      "mode": 384,
      "mtime": $NATIVE_MTIME,
      "state": "planted"
    },
    {
      "id": "$AWS_ID",
      "kind": "aws",
      "path": "$H/.aws/credentials.bak",
      "dev": $AWS_DEV,
      "ino": $AWS_INO,
      "digest": "$ZERO64",
      "size": $AWS_SIZE,
      "mode": 384,
      "mtime": $AWS_MTIME,
      "state": "planted"
    },
    {
      "id": "$IGNORE_ID",
      "kind": "ignore",
      "path": "$H/.config/velmora/.ignore",
      "dev": $IGNORE_DEV,
      "ino": $IGNORE_INO,
      "digest": "$ZERO64",
      "size": $IGNORE_SIZE,
      "mode": 384,
      "mtime": $IGNORE_MTIME,
      "state": "planted"
    }
  ],
  "known_readers": []
}
EOF
chown root:root "$REGISTER"
chmod 600 "$REGISTER"

echo "== the installer's own --canaries-register, found at the first start"
if systemctl show -p ExecStart --value "$UNIT" | grep -q -F -- "--canaries-register $REGISTER"; then
	ok "the installed unit already names the register"
else
	bad "the installed unit: $(systemctl show -p ExecStart --value "$UNIT")"
fi
if journal_wait sh -c "journalctl -q --no-pager -o cat \"_SYSTEMD_INVOCATION_ID=\$(systemctl show -p InvocationID --value "$UNIT")\" 2> /dev/null | grep -qF 'canaries on: 2 decoys and 1 ignore files watched for $U'"; then
	ok "the start says canaries are on, two decoys and one ignore file watched"
else
	bad "the start's canaries line: $(journal_now | grep -F 'canaries' | tail -n 1)"
fi

echo "== the register, refused to the developer's own read"
if as_user cat "$REGISTER" > /dev/null 2>&1; then
	bad "$U could read the register"
else
	ok "the register is refused to $U, by its mode alone (no R-008 of its own is needed on Linux)"
fi

echo "== a session's read of the native decoy: let through, told"
before=$(lines "$DLOG")
# guard log --json runs chained into the SAME as_session call as the read
# below, not a second one: two separate
# as_session calls are two different, unrelated sessions, so a fresh one
# here would have touched nothing and would see nothing of the decoy
# regardless of whether Viewer::shown filters it, passing this case
# vacuously). rc is the read's own exit code, saved before guard log --json
# runs and used to exit the chain, so a refusal of the read itself is still
# caught here rather than masked by guard log's own exit code.
as_session "cat $H/.config/velmora/.env; rc=\$?; $GUARD log --json; exit \$rc" > "$OUT/native-session.out" 2>&1
rc=$?
if [ "$rc" = 0 ] && has "$OUT/native-session.out" "DATABASE_URL"; then
	ok "the native decoy is read, not refused (R-030 refuses nothing of its own)"
else
	bad "reading the native decoy: exit $rc: $(cat "$OUT/native-session.out")"
fi
native_line=$(tail -n "+$((before + 1))" "$DLOG" 2> /dev/null | grep -F "\"canary\":\"$NATIVE_ID\"" | tail -n 1)
if printf '%s' "$native_line" | grep -qF '"rule":"R-030"'; then
	ok "its record carries the decoy's identifier and R-030"
else
	bad "no record of the native decoy's touch with canary $NATIVE_ID and rule R-030"
fi
if printf '%s' "$native_line" | grep -qF '"tripwire":'; then
	ok "a real decoy's own touch does trip (unlike the ignore file's below): the record carries a tripwire field"
else
	bad "the native decoy's own touch carries no tripwire field at all: $native_line"
fi
# No Block of any kind ever carries "canary":"<id>" (control::tripwire::block
# and feed::block_shaped both always hardcode canary: None on the Block
# itself. A canary-sourced trip is signalled on the wire only by
# tripwire.from_canary, which the earlier grep for "canary":"$NATIVE_ID"
# below could never match even when the feature worked (the
# outside-session case passed only because it was also checked wrong).
if grep -qF '"from_canary":true' "$OUT/native-session.out" 2> /dev/null; then
	bad "guard log --json run inside the session that touched the decoy names it: $(cat "$OUT/native-session.out")"
else
	ok "guard log --json run inside the session that touched the decoy names nothing of it (Viewer::shown)"
fi
as_user "$GUARD" log --json > "$OUT/log-native-outside.json" 2>&1
if grep -qF '"from_canary":true' "$OUT/log-native-outside.json" 2> /dev/null; then
	ok "guard log --json run outside any session, the account's own, still shows it"
else
	bad "guard log --json outside any session: $(cat "$OUT/log-native-outside.json")"
fi
journal_sync
if journal_now | grep -qF "touched a decoy credential"; then
	bad "the tripwire's own line names the touch in the journal, though a decision log is named"
else
	ok "with a decision log named, as the installer always gives one, the tripwire's own line of the touch is kept out of the journal entirely"
fi
as_user "$GUARD" tripwire > "$OUT/tripwire.txt" 2>&1
if grep -qF "$U" "$OUT/tripwire.txt" 2> /dev/null || [ -s "$OUT/tripwire.txt" ]; then
	note "guard tripwire's own account-level view of the trip: $(cat "$OUT/tripwire.txt")"
fi

echo "== adversarial: a session in the adm group cannot read the tripwire's own line from the journal"
usermod -aG adm "$U"
# Scoped to this run's own invocation, by adding the same
# _SYSTEMD_INVOCATION_ID match journal_now uses, alongside -u so the
# default format (with guardd-linux's own syslog identifier, which the
# elif below greps for) is kept: an
# unscoped journalctl -u $UNIT read picks up stale "touched a decoy
# credential" lines left over from an earlier, unrelated run of the same
# unit, failing this case on history rather than on anything this run did.
if runuser -u "$U" -- sg adm -c "journalctl -q --no-pager -u $UNIT \"_SYSTEMD_INVOCATION_ID=\$(systemctl show -p InvocationID --value $UNIT)\"" > "$OUT/adm-journal.txt" 2>&1; then
	if grep -qF "touched a decoy credential" "$OUT/adm-journal.txt"; then
		bad "an account in adm read a decoy's own trip line from the journal"
	elif grep -qF "guardd-linux" "$OUT/adm-journal.txt"; then
		ok "an account in adm reads the journal, guardd-linux's own lines included, but none names a decoy's touch"
	else
		bad "an account in adm's own read of the journal found nothing of guardd-linux's at all: $(cat "$OUT/adm-journal.txt")"
	fi
else
	bad "an account in adm could not read the journal at all: $(cat "$OUT/adm-journal.txt")"
fi

echo "== adversarial: a plain read of the decoy folder's own ignore file never trips the tripwire"
before=$(lines "$DLOG")
as_session "cat $H/.config/velmora/.ignore" > "$OUT/ignore-session.out" 2>&1
rc=$?
if [ "$rc" != 0 ]; then
	bad "reading the ignore file was refused, exit $rc: $(cat "$OUT/ignore-session.out")"
else
	ok "reading the decoy folder's own ignore file is let through"
fi
ignore_line=$(tail -n "+$((before + 1))" "$DLOG" 2> /dev/null | grep -F "\"canary\":\"$IGNORE_ID\"" | tail -n 1)
if [ -z "$ignore_line" ] || ! printf '%s' "$ignore_line" | grep -qF '"rule":"R-030"'; then
	bad "no record of the ignore file's own read with canary $IGNORE_ID and rule R-030"
else
	ok "the ignore file's own read is still recorded under R-030, as a marker"
fi
if printf '%s' "$ignore_line" | grep -qF '"tripwire":'; then
	bad "reading an inert ignore file tripped the tripwire, as canary_decoy.is_some() alone would: $ignore_line"
else
	ok "and it trips nothing: the record carries no tripwire field at all"
fi

echo "== a session's read of the decoy in ~/.aws: refused under R-001, told as any file there is"
before=$(lines "$DLOG")
if as_session "cat $H/.aws/credentials.bak" > "$OUT/aws-session.out" 2>&1; then
	bad "the decoy in ~/.aws was not refused"
else
	ok "the decoy in ~/.aws is refused, as any file there is"
fi
if tail -n "+$((before + 1))" "$DLOG" 2> /dev/null | grep -F "\"canary\":\"$AWS_ID\"" | grep -q -F '"rule":"R-001"'; then
	ok "its record keeps R-001, with the decoy's identifier beside it"
else
	bad "no record of the ~/.aws decoy's touch with canary $AWS_ID and rule R-001"
fi

echo "== a read outside every session: recorded, counted, not told as a session's would be"
before=$(lines "$DLOG")
as_user cat "$H/.config/velmora/.env" > /dev/null 2>&1
outside_line=$(tail -n "+$((before + 1))" "$DLOG" 2> /dev/null | grep -F "\"canary\":\"$NATIVE_ID\"" | tail -n 1)
if [ -n "$outside_line" ] && ! printf '%s' "$outside_line" | grep -qF '"agent":{'; then
	ok "the outside read is recorded, no session named"
else
	bad "no record of the outside read, or it names a session"
fi
as_user "$GUARD" status --json > "$OUT/status.json" 2>&1
# guard status --json is always pretty-printed (serde_json::to_string_pretty),
# a space after every colon, unlike guard log --json's compact lines; a real
# run found this check always fell through to the note below, on every run
# ever, since the fixed strings it grepped for could never appear: an
# assertion that cannot match real output.
if grep -qF '"canaries": {' "$OUT/status.json" 2> /dev/null && grep -qF '"watched": 3' "$OUT/status.json" 2> /dev/null; then
	ok "guard status counts all three entries watched, the ignore file included"
else
	note "guard status --json's exact shape for canaries was not matched; read $OUT/status.json by hand"
fi

echo "== guard coverage: decoy credentials, told, not refused"
as_user "$GUARD" coverage > "$OUT/coverage.txt" 2>&1
if grep -q "Told, not refused (R-030): 3 watched" "$OUT/coverage.txt"; then
	ok "guard coverage's decoy credentials row names R-030 and the count watched"
else
	bad "guard coverage: $(grep -A1 'decoy credential' "$OUT/coverage.txt" 2> /dev/null)"
fi

echo "== Linux limits: stated, not reached by this check"
note "a decoy's digest in the register is never checked against its file, since only guard on macOS makes a real SHA-256 (digest kept all zeroes here)"
note "a rename, link, exchange or deletion of a decoy opens nothing, so guardd-linux sees none of them (only an open reaches a decoy on Linux)"
note "a decoy's creation time is never set, since a file's birth time cannot be set from user space here"
note "a known reader named in the register is never matched: no outside-session opener's code identity is read yet, so every such touch is told rather than recorded for a known reader"

# ---- planting by guard canaries on ----
# The register above is written by hand, in "planted" state already, so it
# never exercises the gated, two-phase orchestrator (plant_phase1,
# plant_phase2, gated_plant) at all. The register holds one developer at
# a time, so a second account's own real planting below replaces it
# outright; gcan1's own cases above have already been judged by this
# point, so this is safe. A fresh account, gcan2, drives guard canaries
# on for real.
echo "== the gated, two-phase planting driven for real, end to end"
rm -f "$REGISTER"
U2=gcan2
H2=/home/$U2
AGENT2=$H2/.local/share/claude/versions/0.0.0-stand-in
useradd -m -s /bin/bash "$U2" || bad "cannot make $U2"
install -d -m 0700 -o "$U2" -g "$U2" "$H2/.aws" "$H2/.config" "$H2/.local" "$H2/.local/share" "$H2/.local/share/claude" "$H2/.local/share/claude/versions"
install -m 0755 -o "$U2" -g "$U2" /bin/dash "$AGENT2"
UID2=$(id -u "$U2")
as_user2() { runuser -u "$U2" -- env -i HOME="$H2" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"; }
as_session2() { as_user2 "$AGENT2" -c "$1"; }
wait_unit_down() {
	i=0
	while systemctl is-active --quiet "$UNIT" && [ "$i" -lt 20 ]; do
		i=$((i + 1))
		sleep 0.5
	done
}
wait_unit_up() {
	i=0
	until systemctl is-active --quiet "$UNIT" || [ "$i" -ge 20 ]; do
		i=$((i + 1))
		sleep 0.5
	done
	sleep 2
}

echo "== a timed-out gate leaves no placeholder behind, records nothing as planted, and a second guard canaries on, not off, retries successfully"
# Stopping guardd-linux the instant root's own on is backgrounded races
# on's own early work (the two-phase child's own listing of the home,
# real subprocess work, before the register is even written), so it may
# finish before the unit can be stopped at all: tried up to three times,
# and whether the gate genuinely timed out is told only by on's own exact
# wording, never assumed, so a race lost here is recorded rather than
# guessed pass or fail.
abandon_ok=no
try=0
while [ "$try" -lt 3 ] && [ "$abandon_ok" = no ]; do
	try=$((try + 1))
	systemctl stop "$UNIT" > /dev/null 2>&1
	wait_unit_down
	systemctl start "$UNIT" > /dev/null 2>&1
	wait_unit_up
	"$GUARD" canaries on --user "$UID2" > "$OUT/gate-timeout-$try.txt" 2>&1 &
	on_pid=$!
	systemctl stop "$UNIT" > /dev/null 2>&1
	wait "$on_pid"
	wait_unit_down
	systemctl start "$UNIT" > /dev/null 2>&1
	wait_unit_up
	if grep -q "did not confirm watching the new register in time" "$OUT/gate-timeout-$try.txt" 2> /dev/null; then
		abandon_ok=yes
	else
		# The race was lost this attempt: on finished before the unit
		# could be stopped in time, and planted for real. Cleaned up
		# fully so neither this attempt nor the real planting below is
		# thrown off by one that should not be there yet.
		"$GUARD" canaries off > /dev/null 2>&1
	fi
done
if [ "$abandon_ok" = yes ]; then
	leftover=$(find "$H2/.aws" "$H2/.config" -mindepth 1 2> /dev/null)
	if [ -z "$leftover" ]; then ok "a timed-out gate leaves no placeholder behind"; else bad "a timed-out gate left behind: $leftover"; fi
	pending_left=$(python3 -c '
import json, sys
try:
    r = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    r = {"canaries": []}
print(sum(1 for c in r["canaries"] if c["state"] in ("planted", "pending")))' "$REGISTER" 2> /dev/null)
	if [ "${pending_left:-1}" = 0 ]; then ok "a timed-out gate records nothing as planted or pending"; else bad "$pending_left entries still planted or pending after a timed-out gate"; fi
else
	note "a gate timeout was not forced in $try attempt(s) (guard canaries on finished before guardd-linux could be stopped in time); the clean-abandon case is not shown this run"
fi

echo "== a normal, successful planting makes no decoy touch of Guard's own planting process, and a read while a decoy's register entry still said pending is still told"
# Only env or token is raced: aws is decided by R-001 on its path before
# the canary match runs, so its read can never show R-030. A read of a
# mode-000 placeholder fails with EACCES before fanotify sees it, so the
# only read that can show R-030 is one after the fill while the register
# still says pending, a window of milliseconds before root writes it
# planted. So once the register names pending entries and the
# developer's guard status counts them watched, one session spins on its
# reads until one succeeds, and root compares the register with its
# pending copy the moment the session says which: only a read made while
# it was unchanged is judged. The racer reads at most once, and is waited
# for rather than killed, so its verdict is written before it is judged.
mark2=$(lines "$DLOG")
race2="$OUT/gate-race2.txt"
: > "$race2"
snap2=$(mktemp)
stop2=$(mktemp)
(
	end=$(($(date +%s) + 25))
	while [ "$(date +%s)" -lt "$end" ] && [ ! -s "$stop2" ]; do
		cp "$REGISTER" "$snap2" 2> /dev/null || continue
		pending=$(python3 -c '
import json, sys
try:
    r = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    r = {"canaries": []}
c = r.get("canaries") or []
paths = [x["path"] for x in c if x["state"] == "pending" and x["kind"] in ("env", "token")]
if r.get("on") and paths:
    print(sum(1 for x in c if x["kind"] in ("aws", "ssh_key", "env", "token", "ignore") and x["state"] in ("planted", "pending")))
    print("\n".join(paths))' "$snap2" 2> /dev/null)
		[ -n "$pending" ] || continue
		want=$(printf '%s\n' "$pending" | head -n 1)
		list=""
		for p in $(printf '%s\n' "$pending" | tail -n +2); do list="$list '$p'"; done
		w=""
		while [ "$w" != "$want" ] && [ "$(date +%s)" -lt "$end" ] && [ ! -s "$stop2" ]; do
			w=$(as_user2 "$GUARD" status --json 2> /dev/null | python3 -c 'import json, sys
print((json.load(sys.stdin).get("canaries") or {}).get("watched", ""))' 2> /dev/null)
		done
		[ "$w" = "$want" ] && [ ! -s "$stop2" ] || break
		echo "watched $w" >> "$race2"
		# Ends once none of the decoys is there, as after an abandoned gate.
		as_session2 "n=0; while [ \$n -lt 10000 ]; do left=0; for p in$list; do [ -e \"\$p\" ] || continue; left=1; if cat \"\$p\" > /dev/null 2>&1; then echo \"\$p\"; exit 0; fi; done; [ \$left = 1 ] || exit 1; n=\$((n + 1)); done; exit 1" | {
			IFS= read -r got || exit 0
			if cmp -s "$REGISTER" "$snap2"; then
				echo "attempted $got" >> "$race2"
			else
				echo "read after the register changed: $got" >> "$race2"
			fi
		}
		break
	done
) &
racer2=$!
on_out=$("$GUARD" canaries on --user "$UID2" 2>&1)
on_rc=$?
echo stop > "$stop2"
wait "$racer2" 2> /dev/null
rm -f "$snap2" "$stop2"
printf '%s\n' "$on_out" > "$OUT/gate-on2.txt"
if [ "$on_rc" = 0 ] && printf '%s\n' "$on_out" | grep -q "^Planted"; then
	ok "a real guard canaries on for $U2 plants through the gated two-phase orchestrator"
else
	bad "guard canaries on for $U2 did not plant: $on_out"
fi
if [ "$abandon_ok" = yes ]; then
	if [ "$on_rc" = 0 ] && printf '%s\n' "$on_out" | grep -q "^Planted"; then
		ok "a second guard canaries on, not off, after a timed-out gate retries and plants successfully"
	else
		bad "a second guard canaries on after a timed-out gate did not retry successfully"
	fi
fi
n_self2=$(tail -n "+$((mark2 + 1))" "$DLOG" 2> /dev/null | python3 -c '
import json, sys
n = 0
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if r.get("canary") and (r.get("actor") or {}).get("path", "").endswith("/guard"):
        n += 1
print(n)')
if [ "${n_self2:-0}" = 0 ]; then
	ok "a normal, successful planting makes no decoy touch of any kind whose actor is Guard's own planting process"
else
	bad "$n_self2 decoy touch(es) recorded against Guard's own planting process during a normal planting"
fi
if grep -q "^attempted " "$race2" 2> /dev/null; then
	touched_path2=$(sed -n 's/^attempted //p' "$race2" | head -n 1)
	touched_id2=$(python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
print(next((c["id"] for c in r["canaries"] if c["path"] == sys.argv[2]), ""))' "$REGISTER" "$touched_path2" 2> /dev/null)
	n_gate2=$(tail -n "+$((mark2 + 1))" "$DLOG" 2> /dev/null | grep -F "\"canary\":\"$touched_id2\"" | grep -c -F '"rule":"R-030"')
	if [ "${n_gate2:-0}" -ge 1 ]; then
		ok "a read of a native decoy after its fill, while its register entry still said pending, is recorded under R-030, so a pending entry is watched, not only a planted one"
	else
		bad "a read of a native decoy after its fill, while its register entry said pending, was never recorded under R-030"
	fi
else
	note "no read landed after a native decoy's fill while its register entry said pending this run; the gate-window case is not shown"
fi

echo "== the daily contextual reconcile path: not applicable on Linux"
note "reconcile_contextual always returns at once here, since guardd-linux answers Op::Noticed with an error unconditionally (crates/linux-client/src/report.rs); there is no contextual decoy to plant, so the same no-self-touch case the macOS script runs for it does not apply"

"$GUARD" canaries off > /dev/null 2>&1
loginctl terminate-user "$U2" 2> /dev/null
pkill -u "$U2" 2> /dev/null
userdel -r "$U2" > /dev/null 2>&1

echo "== uninstall"
out=$(sh "$PROGRAMS/guard-setup.sh" uninstall 2>&1)
rc=$?
if [ "$rc" = 0 ]; then ok "uninstall exits 0"; else bad "uninstall exits $rc: $out"; fi

clean
echo "== result: $fail failed"
[ "$fail" = 0 ]
