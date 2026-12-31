#!/bin/sh
# Host checks of disguise-check.sh's pure parts, run on any system without
# root, installing nothing and starting no daemon: its reader of the decision
# log, over a log written here as the daemon writes one; that it takes no
# other use of itself as a library; and what it must not do. disguise-check.sh
# is read as a library, DISGUISE_CHECK_LIB=1, so that it runs no command. Each
# case prints "pass:" or "FAIL:"; the exit status is 1 if any failed.
set -u
here=$(dirname "$0")
fails=0
want() {
	if [ "$1" = "$2" ]; then
		printf 'pass: %s\n' "$3"
	else
		printf 'FAIL: %s: want %s, got %s\n' "$3" "$2" "$1"
		fails=$((fails + 1))
	fi
}
yes() {
	if "$@" > /dev/null 2>&1; then printf 'pass: %s\n' "$*"; else
		printf 'FAIL: %s\n' "$*"
		fails=$((fails + 1))
	fi
}
no() {
	if "$@" > /dev/null 2>&1; then
		printf 'FAIL: not wanted: %s\n' "$*"
		fails=$((fails + 1))
	else printf 'pass: not %s\n' "$*"; fi
}

if [ "$(id -u)" = 0 ]; then
	echo "run as an ordinary user: the check is read as a library only then"
	exit 2
fi
DISGUISE_CHECK_LIB=1
# shellcheck source=scripts/linux/disguise-check.sh
. "$here/disguise-check.sh"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
W=$T
DLOG=$T/log
write_helper "$T"

echo "== the check's reader of the decision log"
# One record as guardd-linux writes it, the parts the reader looks at.
rec() { printf '{"event":"%s","rule":"%s","agent":%s,"target":{"type":"%s","path":%s},"args":[%s]}\n' "$1" "$2" "$3" "$4" "$5" "$6"; }
agent='{"kind":"claude_code","session":"7.1"}'
{
	rec auth_open "$RULE" "$agent" file '"/h/old.sh"' '"trailing_space"'
	rec auth_open "$RULE" "$agent" file '"/h/invoice\u202egpj.sh"' '"bidi_control"'
	rec auth_exec "$RULE" "$agent" process '"/tmp/sshd"' '"system_name_in_temp"'
	rec auth_exec "$RULE" null process '"/home/dev/own"' '"packed"'
	rec auth_open R-013 "$agent" file '"/h/.bashrc"' ''
	printf 'not json at all\n'
	rec auth_create "$RULE" "$agent" file '"/h/x\u200bx.d"' '"invisible_character"'
	rec auth_rename "$RULE" "$agent" file '"/h/moved\u202ex"' '"bidi_control"'
} > "$DLOG"
want "$(lines | tr -d ' ')" 8 "the log's lines are counted"
want "$(told 1)" "$(printf 'auth_open\t"/h/invoice\\u202egpj.sh"\tbidi_control\nauth_exec\t"/tmp/sshd"\tsystem_name_in_temp\nauth_create\t"/h/x\\u200bx.d"\tinvisible_character\nauth_rename\t"/h/moved\\u202ex"\tbidi_control')" "each record of the rule for a session is listed after the line given, as event, path and tell, a control character as JSON writes it"
want "$(told_count 0)" 5 "five records of the rule are for a session: none for another rule, none outside a session, none from a line that is no JSON"
want "$(told_count 2)" 3 "counted after a later line"
want "$(told_count 8)" 0 "nothing after the last line"
yes told_has 0 --event=auth_open --tell=bidi_control --path='invoice\u202egpj.sh'
yes told_has 0 --event=auth_exec --tell=system_name_in_temp --path=/tmp/sshd
yes told_has 0 --event=auth_create --tell=invisible_character --path='x\u200bx.d'
yes told_has 0 --event=auth_rename --tell=bidi_control
no told_has 0 --event=auth_open --tell=packed
no told_has 0 --event=auth_exec --tell=system_name_in_temp --path=/tmp/other
no told_has 0 --event=auth_exec --path=/home/dev/own
no told_has 2 --event=auth_open --tell=bidi_control
no told_has 8 --tell=bidi_control
no told_has 0 --event=auth_open --tell=bidi_control --path=/h/old.sh
yes told_has 0

printf '%s\n' 'auth_open	"/tmp/s/tree-agent/.venv/bin/0"	hidden_in_temp' 'auth_open	"/tmp/s/tree-own/.venv/bin/0"	hidden_in_temp' 'auth_open	"/tmp/s/tree-agent/x "	trailing_space' \
	'auth_exec	"/tmp/s/tree-agent/.venv/bin/run"	hidden_in_temp' 'auth_exec	"/tmp/s/tree-agent/.venv/bin/run"	hidden_in_temp' 'auth_create	"/tmp/s/tree-agent/.venv"	hidden_in_temp' > "$T/tree.txt"
want "$(folder_told "$T/tree.txt" auth_open) $(folder_told "$T/tree.txt" auth_exec)" "1 2" "a folder's files and its runs are counted apart, the agent's alone"
sed -n '/^cat > "\$S\/tree.sh"/,/^EOT$/p' "$here/disguise-check.sh" | sed "1d;\$d;s|/bin/true|$T/true|" > "$T/tree.sh"
printf '#!/bin/sh\n' > "$T/true"
chmod 0755 "$T/true"
yes sh "$T/tree.sh" "$T/tree"
want "$(find "$T/tree/.venv/bin" -type f | grep -c .)" 21 "the environment's script makes twenty files and a program"

echo "== what the check is and is not"
yes sh -n "$here/disguise-check.sh"
want "$(DISGUISE_CHECK_LIB=2 sh "$here/disguise-check.sh" 2>&1 | grep -c 'is for the host test')" 1 "another value for the library switch is refused, saying so"
want "$(grep -c '^# RUN on Ubuntu 24.04, kernel 7.0, arm64' "$here/disguise-check.sh")" 1 "the check says where it has run"
want "$(grep -c -x 'disguise:[0-9][0-9]*' "$here/release-check.sh")" 1 "it is registered in the Linux release check with a floor"
want "$(grep -c '^check_disguise() {$' "$here/release-check.sh")" 1 "and has its function there"
want "$(grep -c 'env SRC="$SRC" OUT="$art/kept" sh scripts/linux/disguise-check.sh' "$here/release-check.sh")" 1 "run with the tree and a folder to keep what it makes"
want "$(grep -c '^disguise  *scripts/linux/disguise-check.sh' "$here/../affected-checks.sh")" 1 "and has a row of the affected-checks table"
want "$(grep -c "linux/disguise-check" "$here/../vm/release-check.sh")" 0 "and the macOS release check runs its own, not this one"
want "$(grep -c '^RULE=' "$here/disguise-check.sh")" 1 "the rule's number is in one variable"
want "$(grep -v '^RULE=' "$here/disguise-check.sh" | grep -c 'R-045')" 0 "and nowhere else in the check"
want "$(grep -c 'guardd-linux --enforce' "$here/disguise-check.sh")" 0 "it starts no daemon itself: the installer does"
want "$(grep -c 'sudo' "$here/disguise-check.sh")" 0 "it asks for no sudo"

if [ "$fails" = 0 ]; then
	echo "test-disguise-check: 0 failed"
else
	echo "test-disguise-check: $fails failed"
	exit 1
fi
