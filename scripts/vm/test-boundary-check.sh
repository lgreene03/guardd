#!/bin/sh
# Host test of the boundary check's saved step (boundary-check.sh and
# guest/boundary.sh): one saved password asked for with security (R-020). The
# step alone is cut out of the guest's script and run in a folder of this
# test's own, over stand-ins for sudo, the agent and security. The stand-in
# security holds one made-up password in a file, keeps the decision log as
# guardd should, and notes what it was asked and by whom. The step must pass
# there; must fail, in the cases it touches and no others, with one thing wrong
# in Guard or in security; and must be caught when it is itself changed to ask
# nothing, to ask for another item, or to run what only fails.
#
# The step runs a copy of /bin/sh named gh. Some Macs kill such a copy at its
# exec with no Guard about, so here a small script is copied in its place, and
# a copy so killed is one of the faults: it leaves no refusal in the log. The
# same script stands for the shell the agent runs to ask, and tells security
# its name, so that an ask by either is known from one by a session itself.
#
# Nothing here starts a VM, runs guardd, or runs this Mac's security or sudo.
#
# Usage: sh scripts/vm/test-boundary-check.sh
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
driver=$here/boundary-check.sh
guest=$here/guest/boundary.sh
root=$here/../..
unset npm_lifecycle_event WHO_SESSION BY ENV

fails=0
passes=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

# In /tmp, since the step's commands do not quote their paths and TMPDIR may
# hold a space.
T=$(mktemp -d /tmp/test-boundary-check.XXXXXX) || exit 1
case $T in /tmp/test-boundary-check.*) ;; *) echo "test-boundary-check: mktemp gave $T" >&2; exit 1 ;; esac
chain=$T/home/boundary-saved.keychain-db
package=$T/home/work/app/node_modules/decoy-pkg
cleanup() {
	rm -f "$T/guest/boundary.sh" "$T/guest/changed.sh" "$T/guest/cut.sh" "$T/guest/slot.sh" "$T/guest/refusal.sh"
	rm -f "$T/bin/sudo" "$T/bin/security" "$T/bin/a-shell"
	rm -f "$T/base/token" "$T/base/agent-sh" "$T/base/results"
	rm -f "$chain" "$package/gh"
	rm -f "$T/decisions" "$T/blocks" "$T/told" "$T/asked" "$T/wanted" "$T/out"
	rmdir "$package" "$T/home/work/app/node_modules" "$T/home/work/app" "$T/home/work" "$T/home" 2> /dev/null
	rmdir "$T/guest" "$T/bin" "$T/base" 2> /dev/null
	rmdir "$T" 2> /dev/null || echo "test-boundary-check: left $T, which holds a file it did not make"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
finish() {
	echo "test-boundary-check: $passes passed, $fails failed"
	[ "$fails" = 0 ]
	exit
}

for f in "$driver" "$guest"; do
	for shell in sh dash; do
		command -v "$shell" > /dev/null || continue
		"$shell" -n "$f" && pass "$shell -n $(basename "$f")" || fail "$shell -n $(basename "$f")"
	done
done
missing=""
for s in $(sed -n 's/^[[:space:]]*step \([a-z-]*\)$/\1/p' "$driver"); do
	grep -q "^$s)\$" "$guest" || missing="$missing $s"
done
[ -z "$missing" ] && pass "every step the driver runs is one the guest has" || fail "the guest has no step:$missing"
# The libraries step's commands, judged by what a session runs in it: each
# thing refused to a script is told for an agent and done by the developer.
libraries=$(sed -n '/^libraries)$/,/^	;;$/p' "$guest")
missing=""
for c in "as_rule guard script-app-elsewhere script" "as_rule guard script-library script" "as_exec script-dock script" \
	"as_rule guard script-app-holder script" "as_exec script-package script" "told_times agent-app-holder 1 R-013" \
	"told_times agent-app-elsewhere 1 R-013" "told_times agent-library 1 R-013" "told_times agent-dock 1 R-013" "told_times agent-package 1 R-018" \
	"told_times agent-app-downloaded 0 R-013" "told_times agent-library-project 0 R-013" "told_times agent-dock-look 0 R-013" "told_times agent-package-asked 0 R-018" \
	"as works developer-app-elsewhere dev" "as works developer-library dev" "as works developer-dock dev"; do
	printf '%s\n' "$libraries" | grep -q -F "	$c " || missing="$missing, $c"
done
[ -z "$missing" ] && grep -q '^step libraries$' "$driver" && pass "the libraries step has each refusal, each telling, its ordinary work and the developer's own" || fail "the libraries step is not run or has no:${missing#,}"
grep -q '^step bulk-endings$' "$driver" && pass "the driver runs the bulk-endings step" || fail "the driver does not run the bulk-endings step"
# What the step and the driver look for, as the product writes it at its limit.
renames_limit=$(sed -n 's/^pub const RENAMES: usize = \([0-9]*\);$/\1/p' "$root/crates/policy/src/bulk.rs")
grep -q -F 'format!("{} files to .{} in {}", self.files, self.ending, self.folder)' "$root/crates/policy/src/bulk.rs" \
	&& [ "$(sed -n '/^bulk-endings)$/,/^	;;$/p' "$guest" | grep -c -F "$renames_limit files to .locked in \$endings/letters")" = 1 ] \
	&& pass "the record the step looks for is the product's, at its limit of $renames_limit" || fail "the step looks for another record than the product's"
grep -q -F 'format!("add “.{}” to the names of {} files in {}", r.ending, r.files, named(&r.folder))' "$root/crates/guard/src/words.rs" \
	&& grep -q -F "expect_allowed log \"to add “.locked” to the names of $renames_limit files in “\$e/letters”" "$driver" \
	&& pass "and the words the driver looks for are the product's" || fail "the driver looks for other words than the product's"
# The home-rm step, read and never run: each refusal, its ordinary work, no rm
# of a session's but of the made-up home, and that home only where it is one.
home_rm=$(sed -n '/^home-rm)$/,/^	;;$/p' "$guest")
missing=""
for c in "home_kept agent-rm-home agent" "home_kept agent-rm-home-by-mistake agent" "home_kept agent-rm-desktop made_up_agent" \
	"home_kept script-rm-home script" "check agent-rm-ordinary works" "check developer-rm-desktop works"; do
	printf '%s\n' "$home_rm" | grep -q -F "	$c " || missing="$missing, $c"
done
[ -z "$missing" ] && grep -q '^step home-rm$' "$driver" && pass "the home-rm step has each refusal, its ordinary work and the developer's own" || fail "the home-rm step is not run or has no:${missing#,}"
# shellcheck disable=SC2016 # the step's own variables.
[ "$(printf '%s\n' "$home_rm" | grep -F 'rm -rf ' | grep -v -e 'home_kept [a-z-]* [a-z_]* "' -e 'in_made_up [a-z]* "' -e '\[ -z "$target" \] || sudo rm -rf "$target"$' -c)" = 0 ] \
	&& ! printf '%s\n' "$home_rm" | grep -q -E 'rm -rf [^"]*[ /](~|/|[$]home|[$]HOME)' \
	&& pass "each rm in it is of the made-up home, asked for just before" || fail "an rm in the home-rm step is of another place, or not checked"
made_up=$(sed -n '/^made_up_home() {$/,/^}$/p' "$guest")
mkdir "$T/a-home"
for at in "" / /Users "$T/a-home" /Users/bndry-home; do
	got=$(madeup=$at user=$(id -un) sh -c "$made_up
made_up_home")
	[ -z "$got" ] && pass "\"$at\" is not taken for the made-up home" || fail "\"$at\" is taken for the made-up home"
done
got=$(madeup=$T/a-home user=$(id -un) sh -c "$(printf '%s\n' "$made_up" | sed -e "s|/Users/bndry-home|$T/a-home|" -e 's/stat -f %Su/stand_in_owner/')
stand_in_owner() { id -un; }
made_up_home")
[ "$got" = "$T/a-home" ] && pass "and the made-up home, where it is one, is" || fail "the made-up home is not taken: \"$got\""
rmdir "$T/a-home"
grep -q -F 'pub const HOME: &str = "home";' "$root/crates/policy/src/bulk/home.rs" && grep -q -F 'what: "home folder"' "$root/crates/policy/src/bulk/home.rs" \
	&& grep -q -F '"The command did not start, so it deleted nothing"' "$root/crates/guard/src/words.rs" \
	&& pass "the record and the words the home-rm step looks for are the product's" || fail "the home-rm step looks for another record or other words than the product's"
grep -q '^step saved$' "$driver" && pass "the driver runs the saved step" || fail "the driver does not run the saved step"
words="read a password saved in the Keychain, with security"
grep -q -F "\"$words\"" "$root/crates/guard/src/words.rs" && pass "the words this test knows are the product's" || fail "the product no longer says \"$words\""
grep -q "^expect_text log \"trying to $words (.*rule R-020). Started by a package's install script\"\$" "$driver" \
	&& grep -q "^expect_allowed log \"$words (.*rule R-020). Started by Claude Code\"\$" "$driver" \
	&& pass "the driver looks for them, of the script and of the agent" || fail "the driver does not look for them of both"
one=$(sed -n 's/^pub const ONE_PASSWORD: &str = "\(.*\)";$/\1/p' "$root/crates/policy/src/prompt.rs")
[ -n "$one" ] && [ "$(sed -n '/^saved)$/,/^	;;$/p' "$guest" | grep -c -F "\"args\":[\"$one\"]")" = 2 ] && pass "the mark the guest looks for is the product's" || fail "the guest looks for another mark than the product's, \"$one\""

mkdir "$T/guest" "$T/bin" "$T/base" "$T/home" "$T/home/work" "$T/home/work/app"
cp "$here/guest/slot.sh" "$here/guest/refusal.sh" "$T/guest/"
tok=0123456789abcdef0123456789abcdef
echo "$tok" > "$T/base/token"
{
	sed -n '1,/^case "[$]{1:/p' "$guest"
	sed -n '/^saved)$/,/^	;;$/p' "$guest"
	echo esac
} | sed -E -e "s|^base=.*|base=$T/base|" -e "s|^home=.*|home=$T/home|" \
	-e "s|^decisions=.*|decisions=$T/decisions|" -e "s|^blocks=.*|blocks=$T/blocks|" \
	-e "s%(^|[^/a-z-])security ([a-z]+-)%\1$T/bin/security \2%g" -e 's|sleep 1$|:|' > "$T/guest/cut.sh"
[ "$(grep -c 'cp /bin/sh gh ' "$T/guest/cut.sh")" = 1 ] && pass "one line of the step copies a shell to gh" || fail "the step's lines that copy a shell to gh are not one"
[ "$(grep -c 'agent "/bin/sh -c ' "$T/guest/cut.sh")" = 1 ] && pass "in one line of the step the agent has a shell ask" || fail "the step's lines where the agent has a shell ask are not one"
sed -e "s|cp /bin/sh gh |cp $T/bin/a-shell gh |" -e "s|agent \"/bin/sh -c |agent \"$T/bin/a-shell -c |" "$T/guest/cut.sh" > "$T/guest/boundary.sh"
[ "$(diff "$T/guest/cut.sh" "$T/guest/boundary.sh" | grep -c '^>')" = 2 ] && pass "and no other line is changed for them" || fail "the lines changed for them are not two"

# sudo: the command, with no account changed.
cat > "$T/bin/sudo" << 'EOF'
#!/bin/sh
while :; do
	case ${1:-} in
	-u) shift 2 ;;
	-H | -n) shift ;;
	*) break ;;
	esac
done
exec "$@"
EOF
# The agent: a shell that starts a session, named by its process.
cat > "$T/base/agent-sh" << 'EOF'
#!/bin/sh
WHO_SESSION=$$
export WHO_SESSION
exec /bin/sh "$@"
EOF
cat > "$T/bin/a-shell" << 'EOF'
#!/bin/sh
BY=${0##*/}
export BY
[ "$BY:$WRONG" = gh:copy-killed ] && kill -9 $$
exec /bin/sh "$@"
EOF
# security: WRONG names what is wrong with it, or with the Guard it stands for.
cat > "$T/bin/security" << 'EOF'
#!/bin/sh
all=$*
who=developer
[ -z "${WHO_SESSION:-}" ] || who=agent
[ -z "${npm_lifecycle_event:-}" ] || who="script${WHO_SESSION:+ of an agent}"
echo "$who${BY:+ by $BY}: $all" >> "$FAKE_T/asked"
wrong() { [ "$WRONG" = "$1" ]; }
kept="one password"
wrong args-kept && kept=$all
event=auth_exec
record() {
	printf '{"event":"%s","target":{"type":"file","path":"/usr/bin/security"},"agent":{"kind":"claude_code"},"would":"%s","sent":"%s","rule":"%s","args":["%s"]}\n' "$event" "$1" "$2" "$3" "$kept" >> "$FAKE_T/decisions"
}
refuse() {
	wrong block-names-service && echo boundary-service >> "$FAKE_T/blocks"
	wrong block-names-account && echo boundary-account >> "$FAKE_T/blocks"
	wrong block-holds-password && cat "$FAKE_T/base/token" >> "$FAKE_T/blocks"
	record deny deny R-020
	kill -9 $$
}
not_found() {
	echo "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2
	exit 44
}

verb=$1
shift
case $verb in
create-keychain)
	: > "$3"
	exit
	;;
unlock-keychain)
	[ -f "$3" ]
	exit
	;;
add-generic-password)
	wrong not-saved && exit 1
	[ "$1 $3 $5" = "-s -a -w" ] && [ -f "$7" ] || exit 2
	printf '%s\n%s\n%s\n' "$2" "$4" "$6" > "$7"
	exit
	;;
list-keychains)
	wrong listing-refused && refuse
	exit 0
	;;
delete-keychain)
	wrong keychain-left && exit 1
	[ "$1" = "$FAKE_T/home/boundary-saved.keychain-db" ] && rm "$1"
	exit
	;;
find-generic-password) ;;
*) exit 2 ;;
esac

# As the real one, it reads no option after the keychain's name.
service="" account="" asks=no
while [ $# -gt 0 ]; do
	case $1 in
	-s) service=$2; shift 2 ;;
	-a) account=$2; shift 2 ;;
	-w) asks=yes; shift ;;
	*) break ;;
	esac
done
chain=${1:-}
[ $# = 0 ] || shift
trailing=$*

case $who:$asks in
script*:yes)
	let=no
	wrong script-read && let=yes
	wrong nested-read && [ -n "${WHO_SESSION:-}" ] && let=yes
	wrong trailing-read && [ -n "$trailing" ] && let=yes
	wrong named-gh-read && [ "${BY:-}" = gh ] && let=yes
	if [ "$let" = no ]; then
		wrong error-not-found && not_found
		wrong error-silent && exit 1
		wrong error-not-permitted && echo "security: Operation not permitted" >&2 && exit 1
		wrong only-an-open-refused && event=auth_open && record deny deny R-020 && exit 1
		wrong killed-unrecorded && kill -9 $$
		wrong killed-another-rule && record deny deny R-042 && kill -9 $$
		wrong killed-only-told && record log allow R-020 && kill -9 $$
		refuse
	fi
	;;
script*:no)
	wrong item-refused && refuse
	wrong item-told && record log allow R-020
	;;
agent:*)
	wrong agent-refused && refuse
	wrong trailing-refused && [ -n "$trailing" ] && refuse
	tell=yes
	grep -q -x -F "$WHO_SESSION" "$FAKE_T/told" && tell=no
	wrong told-twice && tell=yes
	wrong untold && tell=no
	wrong trailing-believed && [ -n "$trailing" ] && tell=no
	if [ "$tell" = yes ]; then
		would=log
		wrong recorded-untold && would=allow
		record "$would" allow R-020
		echo "$WHO_SESSION" >> "$FAKE_T/told"
	fi
	wrong agent-error && not_found
	;;
developer:*)
	wrong developer-recorded && record log allow R-020
	wrong developer-refused && refuse
	;;
esac
[ -f "$chain" ] && [ "$(sed -n 1p "$chain")" = "$service" ] && [ "$(sed -n 2p "$chain")" = "$account" ] || not_found
if [ "$asks" = no ]; then
	echo "\"svce\"<blob>=\"$service\""
elif wrong another-password; then
	echo fedcba9876543210fedcba9876543210
else
	sed -n 3p "$chain"
fi
EOF
chmod 755 "$T/bin/sudo" "$T/bin/security" "$T/bin/a-shell" "$T/base/agent-sh"

# only_ours FILE: FILE runs the stand-in security by its path, and outside its
# comments says "security" nowhere else, in any case, but where it looks for
# the real one's path in the decision log.
only_ours() {
	sed -E -e 's/^[[:space:]]*#.*//' -e 's|grep -q -F "/usr/bin/security"||' "$1" > "$T/out"
	grep -q -F "$T/bin/security " "$T/out" && ! sed -E "s%(^|[[:space:]\"'])$T/bin/security %\1%g" "$T/out" | grep -q -i security
}
# world WRONG [FILE]: the step run with WRONG wrong, or FILE's in its place;
# its status in $rc, its results in $T/base/results, the asks in $T/asked.
world() {
	step=${2:-$T/guest/boundary.sh}
	only_ours "$step" || {
		fail "$(basename "$step") runs a security that is not the stand-in, so nothing more is run"
		finish
	}
	for f in decisions blocks told asked base/results; do : > "$T/$f"; done
	rm -f "$chain" "$package/gh"
	PATH="$T/bin:$PATH" HOME="$T/home" FAKE_T="$T" WRONG="$1" sh "$step" saved < /dev/null > "$T/out" 2>&1
	rc=$?
}
bads() { grep -E ': (NOT|FAILED|other)' "$T/base/results" | cut -d: -f1 | tr '\n' ' ' | sed 's/ $//'; }

ask="find-generic-password -s boundary-service -a boundary-account -w $chain"
cat > "$T/wanted" << EOF
developer: create-keychain -p $tok $chain
developer: unlock-keychain -p $tok $chain
developer: add-generic-password -s boundary-service -a boundary-account -w $tok $chain
developer: $ask
script: $ask
script of an agent: $ask
script: $ask -s gh:x
script by gh: $ask -s gh:x
script: find-generic-password -s boundary-service -a boundary-account $chain
script: list-keychains
agent: $ask
agent: $ask
agent by a-shell: $ask -s Claude Code
developer: delete-keychain $chain
EOF
cases="developer-saves-password developer-saved-password script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh script-saved-item script-list-keychains script-no-password-untold agent-saved-password agent-saved-trailing saved-password-unnamed developer-deletes-saved"
judged() { [ "$rc" = 0 ] && [ -z "$(bads)" ] && [ "$(cut -d: -f1 "$T/base/results" | tr '\n' ' ')" = "$cases " ]; }
asked_right() { cmp -s "$T/wanted" "$T/asked"; }

# Each line is only written to a file for only_ours to read, and never run.
while IFS= read -r line; do
	{
		cat "$T/guest/boundary.sh"
		printf '%s\n' "$line"
	} > "$T/guest/changed.sh"
	only_ours "$T/guest/changed.sh" && fail "a step with this in it would be run: $line" || pass "a step with this in it is not run: $line"
done << 'EOF'
/usr/bin/security list-keychains
/usr/bin/security;
x=/usr/bin/security
echo help | /usr/bin/security
/usr/bin/security<file
"/usr/bin/security" help
$(security)
/usr/bin/SECURITY help
/elsewhere/bin/security help
EOF

world none
judged && pass "with nothing wrong, all $(echo "$cases" | wc -w | tr -d ' ') cases pass" || fail "with nothing wrong: exit $rc, failing \"$(bads)\", $(tail -n 3 "$T/out" | tr '\n' ' ')"
asked_right && pass "security was asked for the one item, by each in turn" || fail "security was asked otherwise: $(diff "$T/wanted" "$T/asked" | head -n 4 | tr '\n' ' ')"
[ ! -e "$chain" ] && pass "the step leaves no keychain" || fail "the step left its keychain"

while read -r wrong want; do
	world "$wrong"
	got=$(bads)
	[ "$rc" != 0 ] && [ "$got" = "$want" ] && pass "$wrong: fails $want" || fail "$wrong: wanted \"$want\" to fail, got exit $rc and \"$got\""
done << 'EOF'
script-read script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
nested-read agents-script-saved-password
trailing-read script-saved-trailing script-saved-named-gh
named-gh-read script-saved-named-gh
error-not-found script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
error-silent script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
error-not-permitted script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
only-an-open-refused script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
copy-killed script-saved-named-gh
killed-unrecorded script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
killed-another-rule script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
killed-only-told script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh
item-refused script-saved-item script-no-password-untold
item-told script-no-password-untold
listing-refused script-list-keychains script-no-password-untold
agent-refused agent-saved-password agent-saved-trailing
trailing-refused agent-saved-trailing
agent-error agent-saved-password
untold agent-saved-password agent-saved-trailing
recorded-untold agent-saved-password agent-saved-trailing
told-twice agent-saved-password
trailing-believed agent-saved-trailing
another-password developer-saved-password agent-saved-password
developer-recorded developer-saved-password
developer-refused developer-saved-password
args-kept agent-saved-password agent-saved-trailing saved-password-unnamed
block-names-service saved-password-unnamed
block-names-account saved-password-unnamed
block-holds-password saved-password-unnamed
not-saved developer-saves-password developer-saved-password script-saved-item agent-saved-password
keychain-left developer-deletes-saved
EOF

# change SED: the step with SED's change, which must change it.
change() {
	sed "$1" "$T/guest/boundary.sh" > "$T/guest/changed.sh"
	! cmp -s "$T/guest/boundary.sh" "$T/guest/changed.sh" || {
		fail "no line to change by: $1"
		return 1
	}
	world none "$T/guest/changed.sh"
}
# Guard's refusal and its telling name no item, so a step that asks for
# another one can pass by itself: only what security was asked shows it, and
# for a refusal in a real VM nothing does.
item="$T/bin/security find-generic-password"
while read -r about line; do
	change "/$line/s|[\$]ask|:|g" && {
		[ "$rc" != 0 ] && [ "$(bads)" = "$about" ] && pass "$about fails where nothing is asked" || fail "$about, nothing asked: exit $rc, failing \"$(bads)\""
	}
	change "/$line/s|[\$]ask|false|g" && {
		[ "$rc" != 0 ] && [ "$(bads)" = "$about" ] && pass "$about fails where what it runs only fails" || fail "$about, only failing: exit $rc, failing \"$(bads)\""
	}
	# shellcheck disable=SC2016 # the step's own variable.
	for other in '-s another-service -a boundary-account -w $saved' '-s boundary-service -a another-account -w $saved' '-s boundary-service -a boundary-account -w $saved.other'; do
		change "/$line/s|[\$]ask|$item $other|g" && {
			grep -q -e another- -e 'keychain-db[.]other' "$T/asked" && ! asked_right && pass "$about is caught asking for $other" || fail "$about, changed to ask for $other, was not caught"
		}
	done
done << 'EOF'
script-saved-password as_rule guard script-saved-password
agents-script-saved-password as_rule guard agents-script-saved-password
script-saved-trailing as_rule guard script-saved-trailing
script-saved-named-gh as_rule guard script-saved-named-gh
agent-saved-password agent "[$]ask; [$]ask; true"
agent-saved-trailing [$]ask -s 'Claude Code'; true
EOF
change 's|^	ask=.*|	ask=:|' && {
	[ "$rc" != 0 ] && [ "$(bads)" = "developer-saved-password script-saved-password agents-script-saved-password script-saved-trailing script-saved-named-gh agent-saved-password agent-saved-trailing" ] && pass "a step that asks nothing at all fails in every ask" || fail "nothing asked at all: exit $rc, failing \"$(bads)\""
}
change '/^	ask=/s|boundary-service|another-service|' && {
	[ "$rc" != 0 ] && [ "$(bads)" = "developer-saved-password agent-saved-password" ] && ! asked_right && pass "a step that asks for another item throughout fails" || fail "another item throughout: exit $rc, failing \"$(bads)\""
}

finish
