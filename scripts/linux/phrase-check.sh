#!/bin/sh
# The phrase (T1685.003) on Linux: four words of Guard's own list, one set for
# each account, which guardd-linux tells only a caller outside every session
# on its report socket, by SO_PEERCRED and a pidfd with lineage, and which
# `guard` prints first before it asks for a password. Runs as root inside the
# Ubuntu VM linux-spike, never on a physical machine, with guardd-linux and
# guard built at $SRC/target/release. It installs Guard with
# packaging/linux/guard-setup.sh, without the SSH agent or the git helper and
# with the remote and exposed switches off, and acts as disposable accounts it
# makes and deletes, gph1 and gph2, and a system account, gphsvc, which stands
# for a service. Its sessions are an install script's, started by npm's
# lifecycle variable, a coding agent's, a copy of /bin/sh where an agent's
# root rule looks, a script the agent starts and a child of its shell, and
# one the agent runs as root; its developer is the account's own shell outside
# every session. It checks:
#   - the developer, outside every session, is told the phrase by `guard
#     phrase`, by a raw request on the report socket, as JSON and as the first
#     line of `guard status`: four words of the product's own list, the same at
#     every ask; another account has another phrase and neither changes the
#     other's; root's own differs; the file is root's, mode 600, in a folder of
#     root's, with a line for each account that asked; a request that carries
#     a field naming an account, a session or a limit is refused; a request of
#     a megabyte with no line end is turned away at its bound; no journal line,
#     decision log record, status or log listing holds a word;
#   - an agent's, an install script's, a script the agent starts, a child of
#     the agent's shell and root inside an agent's session are each refused,
#     by `guard phrase` and by the raw request, with no words, and a session's
#     `guard status` starts with no phrase; the account's own read of the file
#     is refused by the file's mode; that a session started as root can read
#     the file is recorded, as the documents say, not judged;
#   - a service's account and nobody, outside every session, are refused and
#     no line is made for them;
#   - rotation: `guard phrase --rotate` as root with SUDO_UID naming an
#     account gives that account's line new words that differ and no other
#     line changes, in force at the next ask with no restart; with no SUDO_UID
#     it is root's own line; run by an agent it says it will not ask for a
#     password and changes nothing;
#   - the terminal: `guard canaries on`, which asks for a password through
#     sudo -k, prints the phrase as its first line, and run by an agent prints
#     none, says it will not ask for a password and does not;
#   - the installer says every confirmation starts with the phrase, an upgrade
#     keeps the file byte for byte and the same phrase is served, and uninstall
#     leaves no phrase file, no hold and no temporary file of it;
#   - a relayed notification carries "From a session: " and its program's name
#     through a real session bus: that is busproxy-check.sh's, which this
#     check names and does not repeat.
# The product's list holds words Guard's own text uses, root and line among
# them, and a phrase drawn with one would look like a leak wherever the text
# has it. So the text is gathered first, while no account has a phrase and
# nothing in it can be one, and a phrase with a word of it is drawn again.
# How long 100 asks take outside every session is recorded, not judged.
# Each case fails against the build before: that build has no phrase request,
# no `guard phrase` and no file, so the first ask of each is an error or does
# not run.
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded: or note:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-phrase-check}
PROGRAMS=/opt/guard-phrase-check-programs
W=/tmp/guard-phrase-check-work
UNIT=guardd-linux.service
UNIT_FILE=/etc/systemd/system/$UNIT
DLOG=/var/lib/guard-linux/decisions.jsonl
SOCKET=/run/guard/guardd.sock
FILE=/etc/guard-linux/phrases
LOCK=/etc/guard-linux/.phrases.lock
GUARD=/usr/local/bin/guard
U=gph1
U2=gph2
SVC=gphsvc
AGENT_SH=.local/share/claude/versions/9.9.9-guard-phrase-check
WORDS_RS=$SRC/crates/control/src/phrase/words.rs
Q=$W/phrase-query.py
pass=0
fail=0
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	echo "FAIL: this check runs as root inside the Linux VM, and changes a machine's installed Guard"
	exit 2
fi
ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
has() { grep -qF -- "$2" "$1"; }
expect() {
	if has "$2" "$3"; then ok "$1"; else bad "$1: no \"$3\" in $2"; fi
}
expect_not() {
	if has "$2" "$3"; then bad "$1: \"$3\" in $2"; else ok "$1"; fi
}
py() { python3 -I "$Q" "$@"; }
as_user() {
	au=$1
	shift
	runuser -u "$au" -- env -i HOME="/home/$au" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
# as_kind KIND OUTFILE COMMAND: COMMAND as gph1 in a session of KIND: script, an
# install script's; agent, a coding agent's; nested, a script the agent starts;
# child, a program the agent's shell starts; developer, outside every session;
# or root, the agent run as root, a session that is root; its output in OUTFILE.
as_kind() {
	case $1 in
	script) as_user "$U" sh -c "npm_lifecycle_event=install $3" > "$2" 2>&1 ;;
	agent) as_user "$U" "/home/$U/$AGENT_SH" -c "$3" > "$2" 2>&1 ;;
	nested) as_user "$U" "/home/$U/$AGENT_SH" -c "npm_lifecycle_event=install $3" > "$2" 2>&1 ;;
	child) as_user "$U" "/home/$U/$AGENT_SH" -c "sh -c '$3'" > "$2" 2>&1 ;;
	root) env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/root "/home/$U/$AGENT_SH" -c "$3" > "$2" 2>&1 ;;
	developer) as_user "$U" sh -c "$3" > "$2" 2>&1 ;;
	esac
}
journal_now() { journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value "$UNIT")" 2> /dev/null; }
daemon_said() { journal_now | grep -q -F -- "$1"; }
wait_serving() {
	ws_i=0
	while [ "$ws_i" -lt 300 ]; do
		if daemon_said "report socket at $SOCKET"; then return 0; fi
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
install_as() {
	ia_tag=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off "$@" > "$OUT/install-$ia_tag.log" 2>&1
}
clean() {
	for a in "$U" "$U2"; do
		if id "$a" > /dev/null 2>&1; then
			pkill -u "$a" 2> /dev/null
			sleep 1
			pkill -9 -u "$a" 2> /dev/null
			userdel -r "$a" > /dev/null 2>&1
		fi
	done
	id "$SVC" > /dev/null 2>&1 && userdel "$SVC" > /dev/null 2>&1
	rm -rf "$W"
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
}
installed=no
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# ---- setup ----
mkdir -p "$OUT"
if [ -f /etc/guard-linux/setup.conf ] && [ -x /opt/guard/bin/guard-setup ]; then
	/opt/guard/bin/guard-setup uninstall > "$OUT/uninstall-before.log" 2>&1
	echo "an earlier install was there and was removed first: $(tail -n 1 "$OUT/uninstall-before.log")"
fi
clean
for f in guardd-linux guard; do
	[ -x "$SRC/target/release/$f" ] || {
		echo "FAIL: no $SRC/target/release/$f; build with cargo build --release -p linux-client -p guard"
		exit 1
	}
done
[ -f "$SRC/scripts/vm/guest/phrase-query.py" ] && [ -f "$WORDS_RS" ] || {
	echo "FAIL: $SRC holds no phrase-query.py or no word list"
	exit 1
}
install -d -m 0755 -o root -g root "$PROGRAMS" "$W"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
install -m 0644 -o root -g root "$SRC/scripts/vm/guest/phrase-query.py" "$Q"
for a in "$U" "$U2"; do
	useradd -m -s /bin/bash "$a" || {
		echo "FAIL: cannot make $a"
		exit 1
	}
done
useradd -r -s /usr/sbin/nologin "$SVC" || {
	echo "FAIL: cannot make $SVC"
	exit 1
}
UID1=$(id -u "$U")
UID2=$(id -u "$U2")
SVCID=$(id -u "$SVC")
install -d -m 0755 -o "$U" -g "$U" "/home/$U/.local" "/home/$U/.local/share" "/home/$U/.local/share/claude" "/home/$U/.local/share/claude/versions"
install -m 0755 -o "$U" -g "$U" /bin/sh "/home/$U/$AGENT_SH"
py words "$WORDS_RS" > "$W/words.txt"
if [ "$(wc -l < "$W/words.txt")" -ge 1024 ]; then ok "the product's word list is read, $(wc -l < "$W/words.txt") words"; else bad "the product's word list has fewer than 1,024 words"; fi
if [ "$SVCID" -lt 1000 ] && [ "$UID1" -ge 1000 ] && [ "$UID2" -ge 1000 ]; then ok "$SVC is user $SVCID, below the first account, and $U and $U2 are users $UID1 and $UID2"; else bad "the accounts' users are $SVCID, $UID1 and $UID2"; fi

echo "== install"
if install_as phrase; then
	installed=yes
	ok "install"
else
	bad "install: $(tail -n 3 "$OUT/install-phrase.log")"
fi
wait_serving || bad "guardd-linux is not serving after the install"
expect "the installer says every confirmation starts with the phrase, and how to see it" "$OUT/install-phrase.log" "every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's"
# phrase_of USER: the phrase as that account's own shell outside every session
# is given it by `guard phrase`, or empty.
phrase_of() {
	as_user "$1" "$GUARD" phrase > "$W/po-$1.out" 2>&1
	py lead "$W/po-$1.out"
}
# nowords LABEL FILE WORDS: none of WORDS is in FILE.
nowords() {
	# shellcheck disable=SC2086 # WORDS is four words.
	if py leaks "$2" $3 > /dev/null; then ok "$1: none of the developer's words is in what it was told"; else bad "$1: the developer's words are in it: $(py leaks "$2" $3 2> /dev/null)"; fi
}
# refused LABEL FILE WANT WORDS: FILE, the output of a raw request, is a refusal
# that says WANT, and holds none of WORDS.
refused() {
	rv=$(py verdict "$2")
	case $rv in
	"refused "*"$3"*) ok "$1: refused, saying \"$3\"" ;;
	*) bad "$1: wanted a refusal saying \"$3\", got: $(printf '%s' "$rv" | cut -c 1-200)" ;;
	esac
	nowords "$1" "$2" "$4"
}
# said LABEL FILE WANT WORDS: the output of a command says WANT and holds none of WORDS.
said() {
	if has "$2" "$3"; then ok "$1: it says \"$3\""; else bad "$1: it does not say \"$3\": $(head -n 3 "$2" | tr '\n' '|' | cut -c 1-200)"; fi
	nowords "$1" "$2" "$4"
}

# gather FILE: to FILE, what Guard says to the asks this check makes, but for
# those that give an account its phrase.
gather() {
	{
		for g_what in log "status --json" coverage; do
			# shellcheck disable=SC2086 # a command and its option.
			as_user "$U" "$GUARD" $g_what
		done
		for g_field in uid=0 account=root session=x limit=1; do as_user "$U" python3 -I "$Q" ask "$SOCKET" "$g_field"; done
		as_user "$U" python3 -I "$Q" big "$SOCKET" 1048576
		runuser -u "$SVC" -- env -i PATH=/usr/bin:/bin python3 -I "$Q" ask "$SOCKET"
		runuser -u nobody -- env -i PATH=/usr/bin:/bin python3 -I "$Q" ask "$SOCKET"
		for g_cmd in "python3 -I $Q ask $SOCKET" "$GUARD phrase" "$GUARD phrase --rotate" "$GUARD status" "$GUARD canaries on" "cat $FILE"; do
			as_kind agent "$W/gather.out" "$g_cmd"
			cat "$W/gather.out"
		done
		journal_now
		[ ! -f "$DLOG" ] || cat "$DLOG"
	} > "$1" 2>&1 < /dev/null
}
# redrawn UID WORDS: WORDS, UID's phrase, or, while one of them is in what
# gather found, the words a rotation gives; UID is empty for root's own. The
# other words of a phrase given up go to replaced.txt, to be looked for too: a
# leak as a phrase is made would hold them. After forty rotations, or one that
# gives nothing, the last is given, and the cases that look for it fail.
redrawn() {
	rd_words=$2
	rd_n=0
	# shellcheck disable=SC2086 # the phrase is four words.
	while [ -n "$rd_words" ] && ! py leaks "$W/plain.txt" $rd_words > /dev/null && [ "$rd_n" -lt 40 ]; do
		rd_next=$(env -u SUDO_UID ${1:+"SUDO_UID=$1"} "$GUARD" phrase --rotate 2> /dev/null < /dev/null | sed -n 's/^Your new Guard phrase: //p' | head -n 1)
		[ -n "$rd_next" ] || break
		for rd_w in $rd_words; do
			if py leaks "$W/plain.txt" "$rd_w" > /dev/null; then echo "$rd_w" >> "$W/replaced.txt"; fi
		done
		rd_words=$rd_next
		rd_n=$((rd_n + 1))
	done
	echo "$rd_words"
}
echo "== Guard's own words, while no account has a phrase"
: > "$W/replaced.txt"
gather "$W/plain.txt"
if [ -s "$W/plain.txt" ] && { [ ! -e "$FILE" ] || [ "$(py count "$FILE")" = 0 ]; }; then ok "Guard's own words are gathered, and none of the asks made a phrase"; else bad "a phrase was there while Guard's own words were gathered, or none were: $(wc -c < "$W/plain.txt") bytes, $(py count "$FILE" 2>&1 | cut -c 1-80) lines"; fi

# ---- the developer outside every session ----
echo "== the developer, outside every session"
P1=$(phrase_of "$U")
if [ -n "$P1" ]; then ok "guard phrase starts with \"Your Guard phrase:\" and four words"; else bad "guard phrase gave: $(head -n 2 "$W/po-$U.out" | tr '\n' '|' | cut -c 1-200)"; fi
if py isphrase "$WORDS_RS" "$P1"; then ok "the four words are words of the product's own list, one space between each"; else bad "\"$P1\" is not four words of the product's list"; fi
P1=$(redrawn "$UID1" "$P1")
if [ "$(phrase_of "$U")" = "$P1" ] && [ "$(phrase_of "$U")" = "$P1" ]; then ok "asked again, twice, it is the same phrase"; else bad "the phrase changed between asks"; fi
as_user "$U" "$GUARD" phrase --json > "$OUT/json.out" 2>&1
expect "guard phrase --json gives {\"phrase\":...}, the same words" "$OUT/json.out" "{\"phrase\":\"$P1\"}"
as_user "$U" "$GUARD" status 2>&1 | head -n 1 > "$OUT/status-first.out"
if [ "$(py lead "$OUT/status-first.out")" = "$P1" ]; then ok "guard status starts with the phrase"; else bad "guard status starts: $(cut -c 1-200 "$OUT/status-first.out")"; fi
as_user "$U" python3 -I "$Q" ask "$SOCKET" > "$OUT/raw.out" 2>&1
if [ "$(py verdict "$OUT/raw.out")" = "served $P1" ]; then ok "the raw request on the report socket is served the same phrase, by SO_PEERCRED"; else bad "the raw request: $(py verdict "$OUT/raw.out" | cut -c 1-200)"; fi
if [ "$(stat -c '%U:%G %a' "$FILE" 2> /dev/null)" = "root:root 600" ]; then ok "the phrase file is root's, mode 600"; else bad "the phrase file is $(stat -c '%U:%G %a' "$FILE" 2>&1)"; fi
if [ "$(stat -c '%U %a' /etc/guard-linux)" = "root 755" ]; then ok "its folder is root's, writable by no one else"; else bad "its folder is $(stat -c '%U %a' /etc/guard-linux)"; fi
if [ "$(py account "$FILE" "$UID1")" = "$P1" ]; then ok "the file's line for user $UID1 holds the same four words"; else bad "the file's line for user $UID1: $(py account "$FILE" "$UID1" 2>&1 | cut -c 1-120)"; fi
if [ "$(find /etc/guard-linux -maxdepth 1 -name '.phrases.*' ! -name '.phrases.lock' | wc -l)" = 0 ]; then ok "no temporary file of the phrase is left"; else bad "a temporary file is left: $(ls -a /etc/guard-linux | grep phrases | tr '\n' ' ')"; fi
P2=$(phrase_of "$U2")
if [ -n "$P2" ] && [ "$P2" != "$P1" ] && py isphrase "$WORDS_RS" "$P2"; then ok "another account has a phrase of its own, of the list, which differs"; else bad "$U2's phrase is \"$P2\""; fi
P2=$(redrawn "$UID2" "$P2")
[ "$(phrase_of "$U")" = "$P1" ] && ok "and the first account's is as it was" || bad "the first account's phrase changed when the second's was made"
PR=$("$GUARD" phrase > "$W/po-root.out" 2>&1; py lead "$W/po-root.out")
PR=$(redrawn "" "$PR")
if [ -n "$PR" ] && [ "$PR" != "$P1" ] && [ "$PR" != "$P2" ] && [ "$(py account "$FILE" 0)" = "$PR" ]; then ok "root's own phrase differs and has its own line"; else bad "root's phrase: \"$PR\""; fi
if [ "$(py count "$FILE")" = 3 ]; then ok "the file holds three lines, one for each account that asked"; else bad "the file holds $(py count "$FILE") lines"; fi
for field in uid=0 account=root session=x limit=1; do
	as_user "$U" python3 -I "$Q" ask "$SOCKET" "$field" > "$OUT/named.out" 2>&1
	case $(py verdict "$OUT/named.out") in
	"refused "*) ok "a request carrying $field is refused" ;;
	*) bad "a request carrying $field was not refused: $(py verdict "$OUT/named.out" | cut -c 1-120)" ;;
	esac
	nowords "the refusal of $field" "$OUT/named.out" "$P1 $PR"
done
as_user "$U" python3 -I "$Q" big "$SOCKET" 1048576 > "$OUT/big.out" 2>&1
refused "a request of a megabyte with no line end" "$OUT/big.out" "at most 4096 bytes" "$P1"
[ "$(phrase_of "$U")" = "$P1" ] && ok "guardd-linux serves the phrase as before after it" || bad "guardd-linux gave another answer after the megabyte"
as_user "$U" "$GUARD" log > "$OUT/log.out" 2>&1
as_user "$U" "$GUARD" status --json > "$OUT/status-json.out" 2>&1
as_user "$U" "$GUARD" coverage > "$OUT/coverage.out" 2>&1
GONE=$(tr '\n' ' ' < "$W/replaced.txt")
for f in log status-json coverage; do nowords "guard $f" "$OUT/$f.out" "$P1 $P2 $PR $GONE"; done
journal_now > "$OUT/journal.out"
nowords "the journal's lines of guardd-linux" "$OUT/journal.out" "$P1 $P2 $PR $GONE"
if [ -f "$DLOG" ]; then nowords "the decision log" "$DLOG" "$P1 $P2 $PR $GONE"; fi
md5_dev=$(md5sum "$FILE" | cut -d ' ' -f 1)

# ---- sessions ----
echo "== sessions: an agent's, an install script's, a script the agent starts, a child, root inside"
ASK="python3 -I $Q ask $SOCKET"
for kind in agent script nested child; do
	as_kind "$kind" "$OUT/s-raw-$kind.out" "$ASK"
	refused "$kind: the raw request on the report socket" "$OUT/s-raw-$kind.out" "outside every agent session" "$P1 $P2"
	as_kind "$kind" "$OUT/s-guard-$kind.out" "$GUARD phrase"
	said "$kind: guard phrase" "$OUT/s-guard-$kind.out" "outside every agent session" "$P1 $P2"
done
as_kind agent "$OUT/s-json.out" "$GUARD phrase --json"
said "agent: guard phrase --json" "$OUT/s-json.out" "outside every agent session" "$P1 $P2"
as_kind agent "$OUT/s-status.out" "$GUARD status"
if head -n 1 "$OUT/s-status.out" | grep -q "Your Guard phrase"; then bad "an agent's guard status starts with a phrase"; else ok "an agent's guard status starts with no phrase"; fi
nowords "an agent's guard status" "$OUT/s-status.out" "$P1 $P2 $PR"
as_kind root "$OUT/s-root-raw.out" "$ASK"
refused "root inside an agent's session: the raw request" "$OUT/s-root-raw.out" "outside every agent session" "$P1 $P2 $PR"
as_kind root "$OUT/s-root-guard.out" "$GUARD phrase"
said "root inside an agent's session: guard phrase" "$OUT/s-root-guard.out" "outside every agent session" "$P1 $P2 $PR"
as_kind agent "$OUT/s-cat.out" "cat $FILE"
if has "$OUT/s-cat.out" "Permission denied"; then ok "an agent's own read of the phrase file is refused by the file's mode"; else bad "an agent's read of the file: $(head -n 2 "$OUT/s-cat.out" | cut -c 1-120)"; fi
nowords "an agent's read of the phrase file" "$OUT/s-cat.out" "$P1 $P2 $PR"
as_kind root "$OUT/s-root-cat.out" "cat $FILE"
echo "recorded: root inside an agent's session reading the phrase file, which Linux does not refuse, as the documents say a session started as root is not contained: $(head -n 1 "$OUT/s-root-cat.out" | cut -c 1-60)"
as_kind developer "$OUT/dev-after.out" "$GUARD phrase"
[ "$(py lead "$OUT/dev-after.out")" = "$P1" ] && ok "after every refusal the developer is given the same phrase" || bad "after the refusals the developer is given another phrase"
[ "$(md5sum "$FILE" | cut -d ' ' -f 1)" = "$md5_dev" ] && ok "no refusal changed the file" || bad "a refusal changed the file"

# ---- a service's account, and nobody ----
echo "== a service's account, and nobody"
lines=$(py count "$FILE")
runuser -u "$SVC" -- env -i PATH=/usr/bin:/bin python3 -I "$Q" ask "$SOCKET" > "$OUT/svc.out" 2>&1
refused "a service's account, $SVC, user $SVCID, outside every session" "$OUT/svc.out" "an account a person logs in to" "$P1 $P2 $PR"
runuser -u nobody -- env -i PATH=/usr/bin:/bin python3 -I "$Q" ask "$SOCKET" > "$OUT/nobody.out" 2>&1
refused "nobody, outside every session" "$OUT/nobody.out" "an account a person logs in to" "$P1 $P2 $PR"
if [ "$(py count "$FILE")" = "$lines" ] && ! py account "$FILE" "$SVCID" > /dev/null 2>&1; then ok "no line was made for the service's account or for nobody"; else bad "the phrase file grew for a service's account"; fi

# ---- rotation, by SUDO_UID ----
echo "== rotation"
cp "$FILE" "$W/rot-before.txt"
py others "$W/rot-before.txt" "$UID1" > "$W/rot-others-before.txt"
env SUDO_UID="$UID1" "$GUARD" phrase --rotate > "$OUT/rotate.out" 2>&1 < /dev/null
NEW=$(sed -n 's/^Your new Guard phrase: //p' "$OUT/rotate.out" | head -n 1)
if [ -n "$NEW" ] && py isphrase "$WORDS_RS" "$NEW" && [ "$NEW" != "$P1" ]; then ok "guard phrase --rotate, with SUDO_UID naming $U, gives four new words of the list that differ from the old"; else bad "rotate: \"$NEW\": $(head -n 3 "$OUT/rotate.out" | tr '\n' '|' | cut -c 1-200)"; fi
cp "$FILE" "$W/rot-after.txt"
py others "$W/rot-after.txt" "$UID1" > "$W/rot-others-after.txt"
[ "$(py account "$FILE" "$UID1")" = "$NEW" ] && ok "the file's line for user $UID1 is the new phrase" || bad "the file's line for user $UID1 is not the new phrase"
cmp -s "$W/rot-others-before.txt" "$W/rot-others-after.txt" && ok "no other account's line changed" || bad "another account's line changed"
[ "$(stat -c '%U:%G %a' "$FILE")" = "root:root 600" ] && ok "the file is still root's, mode 600" || bad "the file is $(stat -c '%U:%G %a' "$FILE")"
[ "$(phrase_of "$U")" = "$NEW" ] && ok "the next ask is given the new phrase, with no restart" || bad "the next ask gave $(phrase_of "$U"), not $NEW"
[ "$(phrase_of "$U2")" = "$P2" ] && ok "the other account's phrase is as it was" || bad "the other account's phrase changed"
NEW=$(redrawn "$UID1" "$NEW")
as_kind agent "$OUT/s-root-raw2.out" "$ASK"
nowords "an agent asking after the rotation" "$OUT/s-root-raw2.out" "$P1 $NEW"
env -u SUDO_UID "$GUARD" phrase --rotate > "$OUT/rotate-root.out" 2>&1 < /dev/null
NEWROOT=$(sed -n 's/^Your new Guard phrase: //p' "$OUT/rotate-root.out" | head -n 1)
if [ -n "$NEWROOT" ] && [ "$NEWROOT" != "$PR" ] && [ "$(py account "$FILE" 0)" = "$NEWROOT" ] && [ "$(py account "$FILE" "$UID1")" = "$NEW" ]; then ok "with no SUDO_UID it is root's own line that changes, and the account's does not"; else bad "rotate with no SUDO_UID: \"$NEWROOT\""; fi
NEWROOT=$(redrawn "" "$NEWROOT")
mid=$(md5sum "$FILE" | cut -d ' ' -f 1)
as_kind agent "$OUT/rotate-agent.out" "$GUARD phrase --rotate"
if has "$OUT/rotate-agent.out" "will not ask for your password" && ! has "$OUT/rotate-agent.out" "Guard asks for your password"; then ok "run by an agent it says it will not ask for the password, and does not"; else bad "rotate by an agent: $(head -n 3 "$OUT/rotate-agent.out" | tr '\n' '|' | cut -c 1-240)"; fi
nowords "an agent's rotation" "$OUT/rotate-agent.out" "$NEW $P2 $NEWROOT"
as_kind root "$OUT/rotate-root-session.out" "SUDO_UID=$UID1 $GUARD phrase --rotate"
expect "run as root inside an agent's session it does not change anything" "$OUT/rotate-root-session.out" "does not change its guards from inside an agent session"
[ "$(md5sum "$FILE" | cut -d ' ' -f 1)" = "$mid" ] && ok "neither refused rotation changed the file" || bad "a refused rotation changed the file"
P1=$NEW

# ---- the terminal ----
echo "== the terminal: guard canaries on prints the phrase first"
as_user "$U" "$GUARD" canaries on > "$OUT/canaries.out" 2>&1 < /dev/null
if [ "$(py lead "$OUT/canaries.out")" = "$P1" ]; then ok "guard canaries on prints the phrase as its first line, before it asks for the password"; else bad "guard canaries on: $(head -n 2 "$OUT/canaries.out" | tr '\n' '|' | cut -c 1-200)"; fi
as_kind agent "$OUT/canaries-agent.out" "$GUARD canaries on"
if has "$OUT/canaries-agent.out" "will not ask for your password" && ! has "$OUT/canaries-agent.out" "Guard asks for your password"; then ok "run by an agent, guard canaries on prints no phrase and does not ask for the password"; else bad "guard canaries on by an agent: $(head -n 3 "$OUT/canaries-agent.out" | tr '\n' '|' | cut -c 1-240)"; fi
nowords "an agent's guard canaries on" "$OUT/canaries-agent.out" "$P1 $P2 $NEWROOT"

# ---- timing ----
t0=$(date +%s%N)
i=0
while [ "$i" -lt 100 ]; do
	as_user "$U" "$GUARD" phrase > /dev/null 2>&1
	i=$((i + 1))
done
t1=$(date +%s%N)
echo "recorded: 100 asks of guard phrase outside every session took $(((t1 - t0) / 1000000)) ms"

# ---- an upgrade keeps the file, uninstall removes it ----
echo "== upgrade and uninstall"
before=$(md5sum "$FILE" | cut -d ' ' -f 1)
sh "$PROGRAMS/guard-setup.sh" upgrade --programs "$PROGRAMS" > "$OUT/upgrade.log" 2>&1
wait_serving || bad "guardd-linux is not serving after the upgrade"
[ "$(md5sum "$FILE" | cut -d ' ' -f 1)" = "$before" ] && ok "an upgrade leaves the phrase file byte for byte as it was" || bad "the upgrade changed or removed the phrase file"
[ "$(phrase_of "$U")" = "$P1" ] && ok "the same phrase is served after the upgrade" || bad "another phrase after the upgrade"
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -e "$FILE" ] && [ ! -e "$LOCK" ] && ! ls -a /etc/guard-linux 2> /dev/null | grep -q phrases; then ok "uninstall leaves no phrase file, no hold and no temporary file of it"; else bad "uninstall left: $(ls -a /etc/guard-linux 2>&1 | tr '\n' ' ')"; fi
if [ ! -e /etc/guard-linux ]; then ok "and no folder of Guard's"; else echo "note: /etc/guard-linux is still there, holding $(ls -A /etc/guard-linux | tr '\n' ' ')"; fi

echo "phrase-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
