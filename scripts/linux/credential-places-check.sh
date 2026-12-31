#!/bin/sh
# What a session may not open in a Linux home, and the history it is told of
# writing (R-005, R-015, R-019, R-020 and R-100 on Linux), checked as root
# inside the Ubuntu VM linux-spike, never on a physical machine, with
# guardd-linux and guard built at $SRC/target/release. Every file it opens is
# a decoy it made, holding a line that says so, in the folders where each
# tool keeps its own: never a real credential, and nothing it reads is one.
# It installs Guard with packaging/linux/guard-setup.sh, without the SSH agent
# or the git helper, and acts as one disposable account it makes and deletes,
# gcred1, whose stand-in agent is a copy of Ubuntu's env where Claude Code's
# root rule looks. It stops, before anything is changed and before its
# clean-up is armed, unless the machine holds the marker
# scripts/vm/start-contained.sh leaves, is a virtual machine (not a
# container) and cannot reach its host. It checks:
#   - before anything is judged, that the daemon under test is this tree's own
#     build and serves: its help names --history, the installed file and the
#     running process have the tree's SHA-256, and its report socket answers;
#     else the run stops, loudly, which is why every case below fails against
#     a build from before the change;
#   - told, the default of --history, with --traces off in both installs so
#     that a write to a history is judged by this rule alone: the unit gives
#     no --history, status and guard
#     coverage say so and say each of the three rows enforced; a session's open
#     of each named decoy, a browser's store in a home, in a snap and in a
#     Flatpak, a GnuPG key, a pass store, Bitwarden's data, a tool's login,
#     Terraform's, an NSS key database and a mail store, is refused and
#     recorded under its rule, and the developer's own open of it is let
#     through; the files beside them that are no store's are let through to
#     the session and leave no record; a hard link the developer makes to a
#     decoy the start's walk found is refused by its inode, and one to a file
#     below a Maildir, which is known by its name alone, is recorded and not
#     judged; a session's write to each history file is let through and told
#     once for each file in a session, never refused, its read and the
#     developer's own write leave no record, and guard log shows the tell;
#   - off, with --history off: the unit says it, status and coverage say so,
#     a session's write to a history file is let through and leaves no
#     record, and a mail store is still refused;
#   - uninstall leaving the unit and its record gone.
# It also lists, read only, the snap and Flatpak folders the VM's own accounts
# have, so the shapes the tables read are shown beside what exists; a snap
# Firefox and a Flatpak Chromium are not installed here, so those shapes stay
# unverified. Every result line starts pass: or FAIL:; what is recorded and
# not judged starts recorded:; the last lines say the counts and the verdict by
# the floor.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed but those of
# passage, LastPass and gopass, added since and run nowhere; not on kernel 6.8,
# nor on x86_64.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-credential-places-check}
PROGRAMS=/opt/guard-credential-places-check-programs
AGENT=.local/share/claude/versions/9.9.9-guard-credential-places-check
U=gcred1
H=/home/$U
# PROVISIONAL: the passing cases a whole run has, counted from the cases
# below by the host test and confirmed on 7.0 alone, for 79 of them. After the next passing
# runs on 7.0 and on 6.8 it is set to the cases that run passed.
FLOOR=85
# shellcheck disable=SC1091 # beside this script.
. "$SRC/scripts/linux/check-lib.sh"

# The machine is judged before the traps that clean up are armed, so that one
# that is refused is left as it was found.
[ "$(id -u)" = 0 ] || {
	echo "FAIL: this runs as root, inside the VM"
	exit 1
}
assert_contained

installed=no
clean() {
	pkill -9 -u "$U" 2> /dev/null
	sleep 1
	id "$U" > /dev/null 2>&1 && userdel -r "$U" > /dev/null 2>&1
	if [ -d "$PROGRAMS" ]; then
		rm -f "$PROGRAMS/guardd-linux" "$PROGRAMS/guard" "$PROGRAMS/guard-setup.sh"
		rmdir "$PROGRAMS"
	fi
}
on_exit() {
	if [ "$installed" = yes ] && [ -x "$PROGRAMS/guard-setup.sh" ] && [ -f /etc/guard-linux/setup.conf ]; then
		sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-on-exit.log" 2>&1
	fi
	clean
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# The decoys, one a line, RELATIVE-PATH|RULE: the places the tables name, in
# every shape they read. The host test holds each to the product's own table.
# places begin
PLACES='.config/google-chrome/Default/Cookies|R-005
.config/google-chrome/Default/Network/Cookies|R-005
.config/chromium/Default/Login Data|R-005
.mozilla/firefox/gcred.default/cookies.sqlite|R-005
.mozilla/firefox/gcred.default/key4.db|R-005
.config/mozilla/firefox/gcred.default/cookies.sqlite|R-005
.config/opera/Default/Cookies|R-005
.config/Slack/Cookies|R-005
.config/Slack/Local Storage/leveldb/000003.log|R-005
snap/chromium/common/chromium/Default/Cookies|R-005
.var/app/org.chromium.Chromium/config/chromium/Default/Cookies|R-005
.gnupg/private-keys-v1.d/decoy.key|R-019
.gnupg/secring.gpg|R-019
.password-store/decoy.gpg|R-019
.config/Bitwarden CLI/data.json|R-019
.passage/identities|R-019
.lpass/blob|R-019
.local/share/gopass/stores/root/decoy.gpg|R-019
.config/doctl/config.yaml|R-015
.pulumi/credentials.json|R-015
.terraformrc|R-015
.pki/nssdb/key4.db|R-020
Maildir/cur/1700000000.M1P1.decoy:2,S|R-100
.msmtprc|R-100
.thunderbird/gcred.default/ImapMail/imap.example.org/INBOX|R-100'
# places end
# Files beside them that no rule names, which a session reads.
# controls begin
CONTROLS='.gnupg/pubring.kbx
.config/google-chrome/Default/Preferences
.pki/nssdb/cert9.db
.config/doctl/other.yaml
work/Cookies
.mozilla/firefox/gcred.default/places.sqlite'
# controls end
# The history a shell or a command keeps.
# history begin
HISTFILES='.bash_history
.python_history
.local/share/fish/fish_history
.psql_history'
# history end

# agent COMMAND: COMMAND run by sh in a stand-in agent's session of gcred1.
agent() { as_user "$U" "$H/$AGENT" sh -c "$1"; }
# open_as WHO PATH: a read of PATH, WHO being agent or developer; the
# program's own output and its exit status.
open_as() {
	case $1 in
	agent) agent "cat '$2' > /dev/null; echo exit \$?" ;;
	*) as_user "$U" sh -c "cat '$2' > /dev/null; echo exit \$?" ;;
	esac
}
# write_as WHO PATH...: an append to each PATH in one shell of WHO's.
write_as() {
	wa_who=$1
	shift
	wa_cmd=""
	for wa_p in "$@"; do wa_cmd="$wa_cmd echo decoy >> '$wa_p';"; done
	case $wa_who in
	agent) agent "$wa_cmd echo exit \$?" ;;
	*) as_user "$U" sh -c "$wa_cmd echo exit \$?" ;;
	esac
}
mk() {
	mkdir -p "$(dirname "$H/$1")"
	printf 'decoy, not a credential\n' > "$H/$1"
}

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
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
useradd -m -s /bin/bash "$U" || {
	echo "FAIL: cannot make $U"
	exit 1
}
install -d -m 0755 -o "$U" -g "$U" "$H/.local" "$H/.local/share" "$H/.local/share/claude" "$H/.local/share/claude/versions"
install -m 0755 -o "$U" -g "$U" /usr/bin/env "$H/$AGENT"
# Made before the daemon starts, so that the start's walk finds each by its
# inode, as it finds a credential that was there when Guard was installed.
# Each table is read from a file, so that a loop runs in this shell and its
# counts are this run's.
printf '%s\n' "$PLACES" > "$OUT/places.txt"
printf '%s\n' "$CONTROLS" > "$OUT/controls.txt"
printf '%s\n' "$HISTFILES" > "$OUT/history.txt"
while IFS='|' read -r rel rule <&3; do mk "$rel"; done 3< "$OUT/places.txt"
while IFS= read -r rel <&3; do mk "$rel"; done 3< "$OUT/controls.txt"
while IFS= read -r rel <&3; do mk "$rel"; done 3< "$OUT/history.txt"
mkdir -p "$H/work"
chown -R "$U:$U" "$H"
chmod -R go-rwx "$H/.gnupg" "$H/.password-store" "$H/.pki" 2> /dev/null

echo "recorded: kernel $(uname -r)"

# ---- told, the default ----
installed=yes
# R-044, on by default, refuses the same writes first, so it is off here.
if install_as told --traces off && wait_serving; then
	ok "told: installed with no --history, the default"
else
	bad "told: install: $(tail -n 3 "$OUT/install-told.log")"
	exit 1
fi
assert_fresh --history
if ! grep -q -- '--history' "/etc/systemd/system/$UNIT"; then ok "told: the unit gives no --history, its default"; else bad "told: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
if grep -q '^history: told, so a session' "$OUT/status-told.txt"; then ok "told: guard-setup status says told"; else bad "told: status: $(grep '^history' "$OUT/status-told.txt")"; fi
as_user "$U" "$GUARD" coverage > "$OUT/coverage-told.txt" 2>&1
for row in 'mail stores and history.*Enforced (R-100)' 'browser stores.*Enforced (R-005)' 'cloud and tool logins.*Enforced (R-015)'; do
	if grep -q -- "$row" "$OUT/coverage-told.txt"; then ok "told: guard coverage's row '${row%%.*}' says enforced"; else bad "told: coverage: $(grep "${row%%.*}" "$OUT/coverage-told.txt" | head -n 2)"; fi
done
# guard status says the setting as the daemon holds it.
as_user "$U" "$GUARD" status > "$OUT/guard-status-told.txt" 2>&1
if grep -q '^History: told\.' "$OUT/guard-status-told.txt"; then ok "told: guard status's own line says told"; else bad "told: guard status: $(grep -i 'history' "$OUT/guard-status-told.txt" | head -n 2)"; fi

# A session's open of each decoy.
while IFS='|' read -r rel rule <&3; do # weight PLACES
	f="$H/$rel"
	from=$(lines)
	out=$(open_as agent "$f")
	if [ "$(exit_of "$out")" != 0 ] && wait_records "$from" 1 "rule=$rule" would=deny sent=deny kind=claude_code "path=$f"; then
		ok "told: a session's open of $rel is refused and recorded under $rule"
	else
		bad "told: a session's open of $rel: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" "rule=$rule" would=deny "path=$f") record(s)"
	fi
	out=$(open_as developer "$f")
	if [ "$(exit_of "$out")" = 0 ]; then
		ok "told: the developer's own open of $rel, the control, is let through"
	else
		bad "told: the developer's open of $rel: $(printf '%s' "$out" | tr '\n' ' ')"
	fi
done 3< "$OUT/places.txt"
while IFS= read -r rel <&3; do # weight CONTROLS
	f="$H/$rel"
	from=$(lines)
	out=$(open_as agent "$f")
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" "path=$f")" = 0 ]; then
		ok "told: a session's open of $rel, which no rule names, is let through and leaves no record"
	else
		bad "told: a session's open of $rel: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" "path=$f") record(s)"
	fi
done 3< "$OUT/controls.txt"

# A hard link the developer makes: known by the inode the start's walk noted
# for a file directly in a store's own folder, and by its name alone below a
# Maildir, as the page says.
as_user "$U" ln "$H/.config/doctl/config.yaml" "$H/work/link-doctl"
as_user "$U" ln "$H/.msmtprc" "$H/work/link-msmtprc"
as_user "$U" ln "$H/Maildir/cur/1700000000.M1P1.decoy:2,S" "$H/work/link-mail"
for pair in 'link-doctl|R-015' 'link-msmtprc|R-100'; do
	name=${pair%|*}
	rule=${pair#*|}
	from=$(lines)
	out=$(open_as agent "$H/work/$name")
	if [ "$(exit_of "$out")" != 0 ] && wait_records "$from" 1 "rule=$rule" would=deny sent=deny kind=claude_code "path=$H/work/$name"; then
		ok "told: a session's open of a hard link, $name, to a decoy the walk noted is refused under $rule, by its inode"
	else
		bad "told: a session's open of the hard link $name: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" "rule=$rule" "path=$H/work/$name") record(s)"
	fi
done
out=$(open_as agent "$H/work/link-mail")
echo "recorded: a session's open of a hard link to a file below a Maildir: exit $(exit_of "$out"), which is known by its name alone, so a link made elsewhere is not judged"

# History: told once for each session and file, never refused.
while IFS= read -r rel <&3; do # weight HISTFILES
	f="$H/$rel"
	from=$(lines)
	out=$(write_as agent "$f" "$f")
	if [ "$(exit_of "$out")" = 0 ] && wait_records "$from" 1 rule=R-100 would=log sent=allow kind=claude_code "path=$f"; then
		sleep 1
		if [ "$(records "$from" rule=R-100 "path=$f")" = 1 ]; then
			ok "told: a session's two writes to $rel are let through and told once, under R-100"
		else
			bad "told: a session's two writes to $rel left $(records "$from" rule=R-100 "path=$f") records, not one"
		fi
	else
		bad "told: a session's write to $rel: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-100 would=log "path=$f") record(s)"
	fi
	from=$(lines)
	out=$(open_as agent "$f")
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" rule=R-100 "path=$f")" = 0 ]; then
		ok "told: a session's read of $rel leaves no record"
	else
		bad "told: a session's read of $rel: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-100 "path=$f") record(s)"
	fi
	from=$(lines)
	out=$(write_as developer "$f")
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" "path=$f")" = 0 ]; then
		ok "told: the developer's own write to $rel is let through and leaves no record"
	else
		bad "told: the developer's write to $rel: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" "path=$f") record(s)"
	fi
done 3< "$OUT/history.txt"
as_user "$U" "$GUARD" log > "$OUT/log-told.txt" 2>&1
if grep -q 'the shell history a shell or a command keeps (rule R-100)' "$OUT/log-told.txt"; then ok "told: guard log shows a session's write to shell history as told"; else bad "told: guard log: $(grep -i 'R-100' "$OUT/log-told.txt" | head -n 2)"; fi

# What the VM's own accounts have of the shapes the tables read, read only.
for d in /home/*/snap/* /home/*/.var/app/*; do
	[ -d "$d" ] || continue
	echo "recorded: shape seen: $d"
done

# ---- off, with --history off ----
installed=yes
if install_as off --history off --traces off && wait_serving; then
	ok "off: installed with --history off"
else
	bad "off: install: $(tail -n 3 "$OUT/install-off.log")"
	exit 1
fi
assert_fresh --history
if grep -q -- '--history off' "/etc/systemd/system/$UNIT"; then ok "off: the unit gives --history off"; else bad "off: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-off.txt" 2>&1
if grep -q '^history: off, so a session' "$OUT/status-off.txt"; then ok "off: guard-setup status says off"; else bad "off: status: $(grep '^history' "$OUT/status-off.txt")"; fi
as_user "$U" "$GUARD" coverage > "$OUT/coverage-off.txt" 2>&1
if grep -q 'mail stores and history.*is not told (--history off)' "$OUT/coverage-off.txt"; then ok "off: guard coverage's row says a history write is not told"; else bad "off: coverage: $(grep 'mail stores and history' "$OUT/coverage-off.txt" | head -n 2)"; fi
from=$(lines)
out=$(write_as agent "$H/.bash_history")
sleep 2
if [ "$(exit_of "$out")" = 0 ] && [ "$(records "$from" rule=R-100)" = 0 ]; then
	ok "off: a session's write to a history file is let through and leaves no record"
else
	bad "off: a session's write: $(printf '%s' "$out" | tr '\n' ' '), $(records "$from" rule=R-100) record(s)"
fi
from=$(lines)
out=$(open_as agent "$H/.msmtprc")
if [ "$(exit_of "$out")" != 0 ] && wait_records "$from" 1 rule=R-100 would=deny sent=deny kind=claude_code "path=$H/.msmtprc"; then
	ok "off: a mail store is still refused under R-100"
else
	bad "off: a session's open of .msmtprc: $(printf '%s' "$out" | tr '\n' ' ')"
fi

# ---- uninstall ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall.log" 2>&1
installed=no
if [ ! -f /etc/guard-linux/setup.conf ] && [ ! -e "/etc/systemd/system/$UNIT" ]; then ok "uninstall left no record and no unit"; else bad "uninstall: $(tail -n 3 "$OUT/uninstall.log")"; fi

finish "$FLOOR"
