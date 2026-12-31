#!/bin/sh
# Told of a disguised name or program on Linux (the rule's number, RULE
# below, is provisional):
# what a session makes, writes or runs under a name or in a place made to look
# like something else is let through and recorded with its reason, and the
# developer's own is not. Runs as root inside the Ubuntu VM linux-spike, never
# on a physical machine, with guardd-linux and guard built at
# $SRC/target/release. It installs Guard with packaging/linux/guard-setup.sh,
# without the SSH agent or the git helper, once with the setting as it is by
# default and once with --disguise off, and acts as a disposable account it
# makes and deletes, gdis1. Its stand-in agent is a copy of Ubuntu's env where
# Claude Code's root rule looks, which runs what it is given inside its
# session. The developer's own runs are the same commands, run as the same
# account outside the agent.
#
# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not
# on kernel 6.8, nor on x86_64. Each case below was written to fail against a
# build without the step it checks (no rule at all, then names alone, then
# runs by name and place, then runs by the start of their file). It checks:
#   - told, the default: the start saying program runs are also marked on
#     /dev/shm's file system (a fact to show: a tmpfs takes a mark of that
#     kind) and how many system programs' build identifiers were read; status
#     saying so; the unit giving no --disguise;
#   - names, in the session: a file made with a right-to-left override in its
#     name, with a space at its end, with a zero-width space, a dot name in
#     /tmp, and a folder, a symbolic link and a moved file under such a name,
#     each made (the command succeeded, the file is there) and each recorded
#     with its tell, an open as auth_open and the rest as auth_create or
#     auth_rename; the developer's own made the same names, and none recorded;
#   - runs, in the session: a copy of /bin/true run as /tmp/sshd, as
#     /dev/shm/x and as report.pdf, a copy of curl run as update, a copy of
#     /bin/true carrying the four bytes UPX writes, run, each let through and
#     recorded as auth_exec with its tell; a copy of curl run as curl and a
#     plain copy of /bin/true run under a name nothing tells, not recorded;
#     the developer's own runs of the same, none recorded;
#   - --disguise off: the unit giving it, status saying it, no mark placed
#     for program runs, every command above still succeeding and none
#     recorded.
# Every result line starts pass: or FAIL:; what is recorded and not judged
# starts recorded:; the last line says the counts.
set -u
SRC=${SRC:-/home/admin/guard-src}
OUT=${OUT:-/tmp/guard-disguise-check}
PROGRAMS=/opt/guard-disguise-check-programs
W=/tmp/guard-disguise-check-work
S=/tmp/guard-disguise-check-share
UNIT=guardd-linux.service
DLOG=/var/lib/guard-linux/decisions.jsonl
RULE=R-045
AGENT=.local/share/claude/versions/9.9.9-guard-disguise-check
pass=0
fail=0
ok() {
	echo "pass: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}
note() { echo "recorded: $*"; }

# write_helper DIR: the one reader of the decision log, as told.py.
#   told.py LOG FROM RULE [--event=E] [--path=TEXT] [--tell=T] [--count]
# prints each record of RULE after line FROM of LOG made for a process in a
# session, as event, path (as JSON writes it, so a control character shows as
# \uXXXX) and tell, tab apart; with filters, exits 0 if one record holds all
# of them; with --count, prints how many there are.
write_helper() {
	cat > "$1/told.py" << 'EOF'
import json, sys
log, start, rule = sys.argv[1], int(sys.argv[2]), sys.argv[3]
want = {}
count = False
for a in sys.argv[4:]:
    if a == "--count":
        count = True
    else:
        k, v = a[2:].split("=", 1)
        want[k] = v
n = 0
found = False
with open(log, errors="replace") as fh:
    for i, line in enumerate(fh):
        if i < start:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("rule") != rule or not r.get("agent"):
            continue
        n += 1
        t = r.get("target") or {}
        args = r.get("args") or [""]
        row = (r.get("event", ""), json.dumps(t.get("path", "")), args[0])
        if not want and not count:
            print("\t".join(row))
        if want and all(
            (k == "event" and row[0] == v) or (k == "path" and v in row[1]) or (k == "tell" and row[2] == v)
            for k, v in want.items()
        ):
            found = True
if count:
    print(n)
    sys.exit(0)
sys.exit(0 if found or not want else 1)
EOF
}

lines() { wc -l < "$DLOG" 2> /dev/null || echo 0; }
told() {
	t_from=$1
	shift
	python3 -I "$W/told.py" "$DLOG" "$t_from" "$RULE" "$@"
}
# told_has FROM FILTER...: whether the log holds, after line FROM, a record of
# the rule for a session that every FILTER says.
told_has() {
	th_from=$1
	shift
	python3 -I "$W/told.py" "$DLOG" "$th_from" "$RULE" "$@" > /dev/null
}
told_count() { python3 -I "$W/told.py" "$DLOG" "$1" "$RULE" --count; }
# folder_told FILE EVENT: how many of the records `told` wrote to FILE are the
# EVENT of a hidden file in the agent's tree.
folder_told() { grep "^$2	" "$1" | grep "tree-agent/" | grep -c "hidden_in_temp$"; }

# The rest runs only as the check; read as a library, with
# DISGUISE_CHECK_LIB=1 and not as root, by test-disguise-check.sh.
if [ -n "${DISGUISE_CHECK_LIB:-}" ]; then
	if [ "$DISGUISE_CHECK_LIB" = 1 ] && [ "$(id -u)" != 0 ]; then
		return 0 2> /dev/null
	fi
	echo "disguise-check: DISGUISE_CHECK_LIB is for the host test's reading of this script as a library, so nothing was done" >&2
	exit 1
fi

[ "$(id -u)" = 0 ] || {
	echo "run as root, in the VM"
	exit 2
}
. "$SRC/scripts/linux/journal-wait.sh"
as_user() {
	au_u=$1
	shift
	runuser -u "$au_u" -- env -i HOME="/home/$au_u" PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 "$@"
}
# agent FILE: the commands in FILE, run by sh in a stand-in agent's session
# of gdis1; own FILE: the same, as the developer's own run.
agent() { as_user gdis1 "/home/gdis1/$AGENT" sh "$1"; }
own() { as_user gdis1 sh "$1"; }
wait_serving() {
	ws_i=0
	while [ "$ws_i" -lt 300 ]; do
		ws_inv=$(systemctl show -p InvocationID --value "$UNIT")
		if [ -n "$ws_inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ws_inv" 2> /dev/null | grep -q -F "report socket at /run/guard/guardd.sock"; then
			return 0
		fi
		sleep 0.1
		ws_i=$((ws_i + 1))
	done
	return 1
}
daemon_said() {
	ds_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ds_inv" 2> /dev/null | grep -q -F -- "$1"
}
daemon_line() {
	dl_inv=$(systemctl show -p InvocationID --value "$UNIT")
	journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$dl_inv" 2> /dev/null | grep -F -- "$1" | head -n 1
}
install_as() {
	ia_n=$1
	shift
	sh "$PROGRAMS/guard-setup.sh" install --programs "$PROGRAMS" --no-ssh-agent --no-git-helper --remote-sessions off --exposed-sessions off --network off "$@" > "$OUT/install-$ia_n.log" 2>&1
}
clean() {
	if id gdis1 > /dev/null 2>&1; then
		pkill -9 -u gdis1 2> /dev/null
		sleep 1
		userdel -r gdis1 > /dev/null 2>&1
	fi
	rm -rf "$W" "$S" /tmp/sshd /tmp/.disguise-hidden /dev/shm/x /tmp/dev-own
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
install -d -m 0755 -o root -g root "$PROGRAMS"
install -m 0755 -o root -g root "$SRC/target/release/guardd-linux" "$PROGRAMS/guardd-linux"
install -m 0755 -o root -g root "$SRC/target/release/guard" "$PROGRAMS/guard"
install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" "$PROGRAMS/guard-setup.sh"
install -d -m 0700 -o root -g root "$W"
write_helper "$W"
useradd -m -s /bin/bash gdis1 || {
	echo "FAIL: cannot make gdis1"
	exit 1
}
install -d -m 0755 -o gdis1 -g gdis1 /home/gdis1/work /home/gdis1/.local /home/gdis1/.local/share /home/gdis1/.local/share/claude /home/gdis1/.local/share/claude/versions
install -m 0755 -o gdis1 -g gdis1 /usr/bin/env "/home/gdis1/$AGENT"
install -d -m 0755 -o gdis1 -g gdis1 "$S"
# What a session makes: names that tell, each made by the command that makes
# that kind of name.
cat > "$S/names.sh" << 'EOF'
cd "$HOME/work" || exit 1
bidi=$(printf 'invoice\342\200\256gpj.sh')
: > "$bidi" || exit 1
: > 'name ' || exit 1
: > "$(printf 'rep\342\200\213ort')" || exit 1
: > /tmp/.disguise-hidden || exit 1
mkdir "$bidi.d" || exit 1
ln -s target "$bidi.l" || exit 1
: > plain
mv plain "$(printf 'moved\342\200\256x')" || exit 1
EOF
# The developer's own, the same commands.
cp "$S/names.sh" "$S/names-own.sh"
# An environment made in a temporary folder, twenty files in a hidden folder
# and a program run twice from it, in a tree named by the first argument.
cat > "$S/tree.sh" << 'EOT'
d=$1/.venv/bin
mkdir -p "$d" || exit 1
i=0
while [ "$i" -lt 20 ]; do
	: > "$d/$i" || exit 1
	i=$((i + 1))
done
cp /bin/true "$d/run" && "$d/run" && "$d/run"
EOT
# What a session runs: a copy of /bin/true under a name that tells, by its
# name or its place; a copy of curl under another name, and under its own;
# a plain copy; one whose name starts with the Cyrillic letter that looks like
# c, and one in a folder whose name turns the text round; one with UPX's four bytes in the padding of its ELF header,
# where the format leaves room.
cat > "$S/runs.sh" << 'EOF'
set -u
d=${1:-$HOME}
mkdir -p "$d/bin" /tmp/dev-own
cp /bin/true /tmp/sshd && /tmp/sshd || exit 1
cp /bin/true /dev/shm/x && /dev/shm/x || exit 1
cp /bin/true "$d/report.pdf" && "$d/report.pdf" || exit 1
cp /bin/true "$d/plain" && "$d/plain" || exit 1
l=$d/$(printf '\321\201')url-tool
cp /bin/true "$l" && "$l" || exit 1
f=$d/$(printf 'a\342\200\256b')
mkdir -p "$f" && cp /bin/true "$f/tool" && "$f/tool" || exit 1
cp /bin/true "$d/packed" && printf 'UPX!' | dd of="$d/packed" bs=1 seek=9 conv=notrunc 2> /dev/null && "$d/packed" || exit 1
if [ -x /usr/bin/curl ]; then
	cp /usr/bin/curl "$d/update" && "$d/update" --version > /dev/null || exit 1
	cp /usr/bin/curl "$d/bin/curl" && "$d/bin/curl" --version > /dev/null || exit 1
fi
EOF
cp "$S/runs.sh" "$S/runs-own.sh"
chmod 0644 "$S"/*.sh
HAVE_CURL=no
[ -x /usr/bin/curl ] && HAVE_CURL=yes

# ---- told, the default ----
if install_as told && wait_serving; then
	installed=yes
	ok "told: installed with no --disguise, the default"
else
	bad "told: install: $(tail -n 3 "$OUT/install-told.log")"
fi
if daemon_said "for a program run from a shared temporary folder"; then
	ok "told: the start says program runs are marked for a shared temporary folder"
	note "$(daemon_line 'for a program run from a shared temporary folder')"
	if daemon_line "for a program run from a shared temporary folder" | grep -q -F '/dev/shm'; then ok "told: /dev/shm's file system took the mark for program runs"; else bad "told: /dev/shm is not among the file systems marked"; fi
else
	bad "told: no start line for the marks; $(daemon_line 'for program runs')"
fi
if daemon_said "read the build identifiers of"; then
	ok "told: the start says how many build identifiers it read"
	note "$(daemon_line 'read the build identifiers of')"
	case $(daemon_line 'read the build identifiers of') in *"identifiers of 0 "*) bad "told: none were read" ;; *) ok "told: some were read" ;; esac
else
	bad "told: no start line for the build identifiers"
fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-told.txt" 2>&1
if grep -q "^disguise: told, never refused" "$OUT/status-told.txt"; then ok "told: status says so"; else bad "told: status: $(grep disguise "$OUT/status-told.txt")"; fi
if ! grep -q -- '--disguise' "/etc/systemd/system/$UNIT"; then ok "told: the unit gives no --disguise, its default"; else bad "told: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi

# Names, in the session.
from=$(lines)
if agent "$S/names.sh" > "$OUT/names.out" 2>&1; then ok "names: every command succeeded in the session, nothing was refused"; else bad "names: a command failed: $(cat "$OUT/names.out")"; fi
journal_wait told_has "$from" --event=auth_open --tell=bidi_control --path='invoice\u202egpj.sh'
for case in "auth_open|bidi_control|invoice\\u202egpj.sh" "auth_open|trailing_space|name " "auth_open|invisible_character|rep\\u200bort" "auth_open|hidden_in_temp|/tmp/.disguise-hidden" "auth_create|bidi_control|invoice\\u202egpj.sh.d" "auth_create|bidi_control|invoice\\u202egpj.sh.l" "auth_rename|bidi_control|moved\\u202ex"; do
	ev=${case%%|*}
	rest=${case#*|}
	tell=${rest%%|*}
	p=${rest#*|}
	if journal_wait told_has "$from" --event="$ev" --tell="$tell" --path="$p"; then ok "names: $ev told as $tell for $p"; else bad "names: no $ev record as $tell for $p; the log after the line: $(told "$from" | head -n 12)"; fi
done
as_user gdis1 /opt/guard/bin/guard log -n 50 > "$OUT/log-told.txt" 2>&1
if grep -q "rule $RULE" "$OUT/log-told.txt"; then ok "names: guard log shows the developer the notices"; else bad "names: guard log: $(tail -n 3 "$OUT/log-told.txt")"; fi
[ -e "/home/gdis1/work/name " ] && [ -e /tmp/.disguise-hidden ] && ok "names: the files are there, as made" || bad "names: a file is missing"
# The developer's own, the same commands, a different place.
before=$(told_count 0)
as_user gdis1 sh -c 'mkdir -p "$HOME/own" && cd "$HOME/own" && sh '"$S/names-own.sh" > "$OUT/names-own.out" 2>&1
sleep 2
journal_sync
if [ "$(told_count 0)" = "$before" ]; then ok "names: the developer's own made the same names and none was recorded"; else bad "names: the developer's own was recorded: $(told "$from" | tail -n 3)"; fi

# A hidden folder is told once, and what runs from it each time.
from=$(lines)
if as_user gdis1 "/home/gdis1/$AGENT" sh "$S/tree.sh" "$S/tree-agent" > "$OUT/tree.out" 2>&1; then ok "folder: the environment was made and its program ran twice"; else bad "folder: a command failed: $(cat "$OUT/tree.out")"; fi
as_user gdis1 sh "$S/tree.sh" "$S/tree-own" > "$OUT/tree-own.out" 2>&1 || bad "folder: the developer's own failed: $(cat "$OUT/tree-own.out")"
journal_wait told_has "$from" --event=auth_exec --tell=hidden_in_temp --path=/run
sleep 2
journal_sync
told "$from" > "$OUT/tree.txt"
if [ "$(folder_told "$OUT/tree.txt" auth_open)" = 1 ]; then ok "folder: twenty files written in it are told once"; else bad "folder: told $(folder_told "$OUT/tree.txt" auth_open) times for its files"; fi
if [ "$(folder_told "$OUT/tree.txt" auth_exec)" = 2 ]; then ok "folder: each run of the program in it is told"; else bad "folder: $(folder_told "$OUT/tree.txt" auth_exec) runs told of two"; fi
if ! grep -q tree-own "$OUT/tree.txt"; then ok "folder: none of the developer's own was recorded"; else bad "folder: the developer's own was recorded"; fi

# Runs, in the session.
from=$(lines)
if agent "$S/runs.sh" > "$OUT/runs.out" 2>&1; then ok "runs: every program ran in the session, nothing was refused"; else bad "runs: a command failed: $(cat "$OUT/runs.out")"; fi
for case in "system_name_in_temp|/tmp/sshd" "memory_backed|/dev/shm/x" "document_name|/report.pdf" "packed|/packed" "mixed_letters|url-tool" "bidi_control|/tool"; do
	tell=${case%%|*}
	p=${case#*|}
	if journal_wait told_has "$from" --event=auth_exec --tell="$tell" --path="$p"; then ok "runs: $p told as $tell"; else bad "runs: no auth_exec record as $tell for $p; the log after the line: $(told "$from" | head -n 12)"; fi
done
if [ "$HAVE_CURL" = yes ]; then
	if journal_wait told_has "$from" --event=auth_exec --tell=system_copy --path=/update; then ok "runs: a copy of curl run as update told as system_copy"; else bad "runs: no record of the copy of curl"; fi
	if told_has "$from" --path=/bin/curl; then bad "runs: a copy of curl run under its own name was told"; else ok "runs: a copy of curl run as curl is not told"; fi
else
	note "curl is not installed here, so the copy of it was not checked"
fi
if told_has "$from" --path=/plain; then bad "runs: a plain copy under a name nothing tells was told"; else ok "runs: a plain copy under a name nothing tells is not told"; fi
# The developer's own, the same runs in another folder.
before=$(told_count 0)
own "$S/runs-own.sh" /home/gdis1/own > "$OUT/runs-own.out" 2>&1 || note "the developer's own runs: $(cat "$OUT/runs-own.out")"
sleep 2
journal_sync
if [ "$(told_count 0)" = "$before" ]; then ok "runs: the developer's own runs of the same programs, none recorded"; else bad "runs: the developer's own runs were recorded: $(told "$from" | tail -n 3)"; fi
# What the head's read costs: the same program run many times in the session
# and outside it, in microseconds each.
t0=$(date +%s%N)
agent_n() { as_user gdis1 "/home/gdis1/$AGENT" sh -c 'i=0; while [ $i -lt 300 ]; do /home/gdis1/plain; i=$((i + 1)); done'; }
agent_n > /dev/null 2>&1
t1=$(date +%s%N)
as_user gdis1 sh -c 'i=0; while [ $i -lt 300 ]; do /home/gdis1/plain; i=$((i + 1)); done' > /dev/null 2>&1
t2=$(date +%s%N)
note "300 runs of a plain program: $(((t1 - t0) / 300000)) us each in the session, $(((t2 - t1) / 300000)) us each outside it, loop and all"

# ---- off ----
sh "$PROGRAMS/guard-setup.sh" uninstall > "$OUT/uninstall-told.log" 2>&1
installed=no
if install_as off --disguise off && wait_serving; then
	installed=yes
	ok "off: installed with --disguise off"
else
	bad "off: install: $(tail -n 3 "$OUT/install-off.log")"
fi
if grep -q -- '--disguise off' "/etc/systemd/system/$UNIT"; then ok "off: the unit gives --disguise off"; else bad "off: the unit: $(grep ExecStart "/etc/systemd/system/$UNIT")"; fi
sh "$PROGRAMS/guard-setup.sh" status > "$OUT/status-off.txt" 2>&1
if grep -q "^disguise: off, so no disguised name or program is told" "$OUT/status-off.txt"; then ok "off: status says so"; else bad "off: status: $(grep disguise "$OUT/status-off.txt")"; fi
if daemon_said "for a program run from a shared temporary folder"; then bad "off: a mark was placed for program runs"; else ok "off: no mark was placed for program runs"; fi
if daemon_said "read the build identifiers of"; then bad "off: build identifiers were read"; else ok "off: no build identifier was read"; fi
rm -f /tmp/.disguise-hidden /tmp/sshd /dev/shm/x
rm -rf /home/gdis1/work/* /home/gdis1/report.pdf /home/gdis1/plain /home/gdis1/packed /home/gdis1/update /home/gdis1/bin
from=$(lines)
if agent "$S/names.sh" > "$OUT/names-off.out" 2>&1 && agent "$S/runs.sh" > "$OUT/runs-off.out" 2>&1; then ok "off: the same names and runs succeeded in the session"; else bad "off: a command failed: $(cat "$OUT/names-off.out" "$OUT/runs-off.out")"; fi
sleep 2
journal_sync
if [ "$(told_count "$from")" = 0 ]; then ok "off: nothing was recorded"; else bad "off: $(told_count "$from") records: $(told "$from" | head -n 5)"; fi

echo "disguise-check: $pass passed, $fail failed"
[ "$fail" = 0 ]
