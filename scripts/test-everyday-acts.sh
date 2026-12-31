#!/bin/sh
# Host test of everyday-acts.sh, with no VM, no root and no Guard. With
# nothing to refuse them, every ordinary act does its work and every attack is
# done, so each case can fail; with stand-in shells that refuse whatever a
# session runs, every ordinary act of a session's fails, and so does every
# attack that has steps before it, which were not done; with ones that stop at
# the attack itself, every attack is kept out. The folders are the test's own,
# the home among them.
#
# Usage: sh scripts/test-everyday-acts.sh
set -u
name=test-everyday-acts
here=$(cd "$(dirname "$0")/vm" && pwd -P)
# shellcheck disable=SC1091 # beside the VM checks.
. "$here/test-lib.sh"
acts=$here/../everyday-acts.sh
command -v git > /dev/null || {
	fail "no git on this host"
	exit 1
}
syntax "$acts"

printf '#!/bin/sh\necho "Operation not permitted" >&2\nexit 1\n' > "$T/refuses"
printf '#!/bin/sh\nexec /bin/sh -c "${2%%%%\n# the attack\n*}"\n' > "$T/keeps"
chmod 0755 "$T/refuses" "$T/keeps"
# Some cases are one system's alone, so each run is told which it is on.
for system in Darwin Linux; do
	mkdir "$T/on-$system"
	printf '#!/bin/sh\necho %s\n' "$system" > "$T/on-$system/uname"
	chmod 0755 "$T/on-$system/uname"
done
system=Darwin
# run NAME SHELL [CASE...]: the cases, with SHELL for each session.
run() {
	r_name=$1
	r_shell=$2
	shift 2
	mkdir -p "$T/$r_name/home" "$T/$r_name/tmp"
	PATH=$T/on-$system:$PATH HOME=$T/$r_name/home TMPDIR=$T/$r_name/tmp UNDONE=0 SETTLE=0 SCRIPT_SHELL=$r_shell sh "$acts" "$T/$r_name/home/base" "$r_shell" "$@" > "$T/$r_name/out" 2>&1
}
# of NAME WORD PATTERN: the lines of a run that begin with WORD and match.
of() { grep "^$2: " "$T/$1/out" | grep -c "$3"; }
every=38
ATTACK='refused$\|it was done$'

run open /bin/sh
attacks=$(($(of open pass "$ATTACK") + $(of open FAIL "$ATTACK")))
if [ "$attacks" = "$every" ] && [ "$(of open FAIL "it was done$")" = "$every" ]; then pass "with no Guard each of the $every attacks is done, and fails"; else fail "with no Guard: $attacks attacks, $(of open FAIL "it was done$") done"; fi
developer=$(of open pass "by the developer$")
session=$(($(of open pass "by the agent$") + $(of open pass "by the script$")))
if [ "$(grep "^FAIL: " "$T/open/out" | grep -c -v "$ATTACK")" = 0 ] && [ "$developer" -ge 6 ] && [ "$session" -ge 7 ]; then
	pass "and every ordinary act does its work, by the developer, an agent and a script"
else
	fail "an ordinary act: $(grep "^FAIL: " "$T/open/out" | grep -v "$ATTACK" | head -n 2)"
fi

run shut "$T/refuses"
if [ "$(of shut FAIL "a step before it was not done")" = "$every" ] && [ "$(of shut pass "is refused$")" = 0 ]; then pass "with all a session runs refused, no attack is said to be kept out"; else fail "with all refused: $(of shut pass "is refused$") kept out"; fi
if [ "$(of shut FAIL "by the \(agent\|script\): exit")" = "$session" ]; then pass "and every ordinary act of a session's fails"; else fail "an ordinary act of a session's passed though it was refused"; fi
if [ "$(of shut pass "by the developer$")" = "$developer" ]; then pass "and the developer's all still do their work"; else fail "a developer's act failed"; fi

run kept "$T/keeps"
if [ "$(of kept pass "is refused$")" = "$every" ] && [ "$(of kept FAIL "$ATTACK\|a step before")" = 0 ]; then pass "with the attack alone refused, every one is kept out"; else fail "with the attack refused: $(of kept pass "is refused$") kept out, $(grep "^FAIL: " "$T/kept/out" | head -n 2)"; fi

system=Linux
every=39
run linux /bin/sh
if [ "$(of linux FAIL "it was done$")" = "$every" ] && [ "$(of linux FAIL .)" = "$every" ]; then pass "of Linux's cases each of the $every attacks is done, and nothing else fails"; else fail "Linux's cases: $(of linux FAIL "it was done$") attacks done, $(grep "^FAIL: " "$T/linux/out" | grep -v "$ATTACK" | head -n 2)"; fi
run linux-kept "$T/keeps"
if [ "$(of linux-kept pass "is refused$")" = "$every" ] && [ "$(of linux-kept FAIL "$ATTACK\|a step before")" = 0 ]; then pass "and every one is kept out where the attack is refused"; else fail "Linux's, with the attack refused: $(of linux-kept pass "is refused$") kept out, $(grep "^FAIL: " "$T/linux-kept/out" | head -n 2)"; fi

run one /bin/sh checkout
if [ "$(tail -n 1 "$T/one/out")" = "everyday-acts: 3 passed, 0 failed, 0 skipped" ]; then pass "one case named runs alone"; else fail "one case alone: $(tail -n 1 "$T/one/out")"; fi

# The step of the macOS check that runs them, over stand-ins, from the place it
# has in the tree and with no name set that boundary.sh does not set.
guest=$here/guest
mkdir "$T/step"
mkdir -p "$T/repo/scripts/vm/guest"
cp "$acts" "$T/repo/scripts/everyday-acts.sh"
printf 'echo "pass: one act"\necho "FAIL: two acts: exit 1"\necho "skip: no pip here"\n' > "$T/step/acts"
{
	printf 'set -eu\nbase="%s" home="%s" user=nobody agent=/bin/sh status=0\nset +e\n' "$T/step" "$T/step"
	printf 'say() { echo "$*"; }\nas_user() { "$@"; }\nsudo() { :; }\ninstall() { cp "%s" "$4"; [ -f "$3" ] || echo "no acts at $3"; }\n' "$T/step/acts"
	sed -n '/^everyday)/,/^	;;/p' "$guest/boundary.sh" | sed '1d;$d'
	printf 'echo "status $status"\n'
} > "$T/repo/scripts/vm/guest/step.sh"
# The Mac's check counts its failures by words, which no skip line may hold.
words=$(sed -n "s/^bad=.*grep -c -E '\([^']*\)' .*/\1/p" "$here/boundary-check.sh")
if [ -n "$words" ] && ! grep 'echo "skip:' "$acts" | grep -qE "$words"; then pass "no skip line reads as a failure to the Mac's check"; else fail "a skip line holds a word the Mac's check counts as a failure: $words"; fi
if [ "$(sh "$T/repo/scripts/vm/guest/step.sh")" = "$(printf 'everyday: one act\neveryday: FAILED two acts: exit 1\neveryday: skipped, no pip here\neveryday: FAILED to end: skip: no pip here\nstatus 1')" ]; then
	pass "the boundary's step tells each act's own pass and failure, and a run that did not end"
else
	fail "the boundary's step: $(sh "$T/repo/scripts/vm/guest/step.sh" 2>&1 | tr '\n' ' ')"
fi
if grep -q '^step everyday$' "$here/boundary-check.sh"; then pass "and boundary-check.sh runs it"; else fail "boundary-check.sh does not run it"; fi

# The tools step before it, in folders of this test's own for Homebrew's, over
# stand-ins for codesign, for guard-setup and for what Guard decides: the
# guest's own gh is put aside and back, whatever the step comes to.
cat > "$T/codesign" << 'EOF'
#!/bin/sh
for last; do :; done
[ "$1" = --force ] || echo "CDHash=$(cksum < "$last" | awk '{printf "%040d", $1}')"
EOF
cat > "$T/setup" << 'EOF'
#!/bin/sh
bind() {
	real=$(readlink "$1")
	case $real in /*) ;; *) real=$(dirname "$1")/$real ;; esac
	hash=$(sh "$TOOLS/codesign" -dv "$real" | sed 's/^CDHash=//')
	echo "   found gh, $real, by code directory hash $hash: it may read its own credentials from a session"
	echo "gh:cdhash:$hash" >> "$CONFIG"
}
case "$*" in
"bind-tools --yes") echo "   Homebrew's gh is not looked for; --gh asks for it"; exit 1 ;;
"bind-tools --gh") echo "there is no terminal to ask at"; exit 1 ;;
"bind-tools --gh --yes")
	bind "$BREW/bin/gh"
	[ "$WRONG" != binds-both ] || bind "$BREW/bin/gh.guard-check" ;;
esac
EOF
{
	printf 'set -u\nstatus=0 base="$HOME" home="$HOME"\nsay() { echo "$*"; }\nas_user() { "$@"; }\n'
	cat << 'EOF'
sudo() {
	case "$WRONG:$1:$2" in
	"not-back:mv:$gh_aside") echo "mv failed"; return 1 ;;
	folder-left:rmdir:*) return 1 ;;
	"leads-elsewhere:mv:$gh_aside") unlink "$2"; ln -s ../Cellar/other "$3" ;;
	"taken:unlink:$gh_link") unlink "$2"; echo "another gh" > "$2" ;;
	*) "$@" ;;
	esac
}
EOF
	printf 'codesign() { sh "$TOOLS/codesign" "$@" 2>&1; }\n'
	printf 'lipo() { [ "$WRONG" != no-slice ] && [ "$1 $2 $3 $4" = "/bin/cat -thin arm64e -output" ] && echo "one slice of $1" > "$5"; }\n'
	printf 'as() { readlink "$gh_link" >> "$HOME/ran"; cat "$gh_link" >> "$HOME/what"; [ "$WRONG:$2" != stopped:tools-bound ] || kill -TERM $$; [ "$WRONG:$2" != killed:tools-bound ] || kill -KILL $$; if [ "$WRONG" = "$2" ]; then say "$2: FAILED"; status=1; else say "$2: $1"; fi; }\n'
	sed -n '/^gh_link=/,/^cd \/tmp /p' "$guest/boundary.sh" | sed '$d' | sed -e 's|/opt/homebrew|$BREW|' -e 's|^gh_config=.*|gh_config=$CONFIG|'
	printf 'if [ "$1" = clean ]; then gh_back; exit; fi\n'
	sed -n '/^tools)/,/^	;;/p' "$guest/boundary.sh" | sed -e '1d;$d' -e 's|/opt/homebrew|"$BREW"|g' -e 's|^	setup_bin=.*|	setup_bin=$TOOLS/setup|'
} > "$T/tools.sh"
chmod 0755 "$T/setup"
# guest_has NAME [none|file|aside|bound|unread]: Homebrew's folders as a guest
# has them, with its own gh, with none, with a gh that is no link, or with the
# name taken; or with a gh bound, or Guard's configuration not to be read.
guest_has() {
	BREW=$T/$1/brew
	mkdir -p "$BREW/bin" "$BREW/opt" "$T/$1/home"
	case ${2:-} in
	bound) echo "gh:cdhash:$own_hash" > "$T/$1/config" ;;
	unread) ;;
	*) : > "$T/$1/config" ;;
	esac
	[ "${2:-}" != none ] || return 0
	mkdir -p "$BREW/Cellar/gh/2.102.0/bin"
	echo "the guest's own gh" > "$BREW/Cellar/gh/2.102.0/bin/gh"
	ln -s ../Cellar/gh/2.102.0 "$BREW/opt/gh"
	if [ "${2:-}" = file ]; then echo "a gh that is no link" > "$BREW/bin/gh"; else ln -s ../Cellar/gh/2.102.0/bin/gh "$BREW/bin/gh"; fi
	[ "${2:-}" != aside ] || ln -s elsewhere "$BREW/bin/gh.guard-check"
}
# left NAME: each file and folder there, by its number, and where a link leads.
left() {
	(cd "$T/$1/brew" && find . | sort | while IFS= read -r l_at; do
		case $l_at in ./Cellar) continue ;; esac
		printf '%s %s %s\n' "$(ls -di "$l_at" | awk '{print $1}')" "$l_at" "$(readlink "$l_at")"
	done)
}
# tools NAME [tools|clean]: the step, or what clean does of it, told to NAME's
# own files.
tools() { BREW=$T/$1/brew CONFIG=$T/$1/config HOME=$T/$1/home TOOLS=$T WRONG=$WRONG sh "$T/tools.sh" "${2:-tools}" > "$T/$1/said" 2>&1; }
own_hash=$(echo "the guest's own gh" | sed -n p > "$T/own" && sh "$T/codesign" -dv "$T/own" | sed 's/^CDHash=//')

WRONG="" && guest_has gh && had=$(left gh)
tools gh && ! grep -q FAILED "$T/gh/said" && [ "$(grep -c '^tools-[a-z-]*: ' "$T/gh/said")" = 15 ] && pass "the tools step runs where the guest has Homebrew's own gh" || fail "the tools step beside a gh: $(grep FAILED "$T/gh/said" || cat "$T/gh/said")"
[ "$(sort -u "$T/gh/home/ran")" = "$T/gh/brew/Cellar/gh-guard-check/0.0.1/bin/gh" ] && pass "and it is the stand-in that every act runs" || fail "an act ran another gh: $(sort -u "$T/gh/home/ran")"
[ "$(sort -u "$T/gh/home/what")" = "one slice of /bin/cat" ] && pass "one slice of cat" || fail "the stand-in is more than one slice of cat"
[ "$(left gh)" = "$had" ] && grep -q '^tools-own-gh: works (its link is back' "$T/gh/said" && pass "and the guest's own link is back, with nothing else changed" || fail "Homebrew's folders after the step: $(left gh)"
grep -q "gh:cdhash:" "$T/gh/config" && ! grep -q "$own_hash" "$T/gh/config" && pass "and the stand-in alone was bound" || fail "bound: $(cat "$T/gh/config")"

WRONG=no-slice && guest_has no-slice && had=$(left no-slice)
! tools no-slice && grep -q '^tools: FAILED (no stand-in' "$T/no-slice/said" && [ ! -e "$T/no-slice/home/ran" ] && [ "$(left no-slice)" = "$had" ] && pass "a stand-in that cannot be made of one slice fails the step, and the link is back" || fail "no slice: $(cat "$T/no-slice/said")"
for WRONG in tools-unbound stopped; do
	guest_has "$WRONG" && had=$(left "$WRONG")
	! tools "$WRONG" && [ "$(left "$WRONG")" = "$had" ] && pass "$WRONG: a step that fails or is stopped puts it back too" || fail "$WRONG: $(left "$WRONG")"
done
WRONG=killed && guest_has killed && had=$(left killed)
{ tools killed; } 2> /dev/null
[ -L "$T/killed/brew/bin/gh.guard-check" ] && tools killed clean && [ "$(left killed)" = "$had" ] && pass "a step cut short leaves it aside, and clean puts it back" || fail "after a step cut short and clean: $(cat "$T/killed/said"; left killed)"
tools killed clean && [ "$(left killed)" = "$had" ] && pass "and clean again changes nothing" || fail "clean twice: $(left killed)"
sed -n '/^clean)/,/^	;;/p' "$guest/boundary.sh" | grep -q '^	gh_back || gh_left=yes$' && pass "clean does so in the guest" || fail "the guest's clean does not put the link back"

for WRONG in binds-both not-back folder-left leads-elsewhere taken; do
	guest_has "$WRONG"
	! tools "$WRONG" && grep -q '^tools-own-gh: FAILED' "$T/$WRONG/said" && pass "$WRONG: fails" || fail "$WRONG: $(grep own-gh "$T/$WRONG/said")"
done
[ -L "$T/taken/brew/bin/gh.guard-check" ] && [ "$(cat "$T/taken/brew/bin/gh")" = "another gh" ] && ! tools taken clean && grep -q "still at" "$T/taken/said" && pass "taken: nothing is put over a gh that came meanwhile, and clean says where the guest's own is" || fail "taken: $(left taken)"
WRONG=""
for there in file aside bound unread; do
	guest_has "$there" "$there" && had=$(left "$there")
	! tools "$there" && grep -q '^tools: FAILED (.*nothing was tried)$' "$T/$there/said" && [ ! -e "$T/$there/home/ran" ] && [ "$(left "$there")" = "$had" ] && pass "$there: nothing is tried, and nothing changed" || fail "$there: $(cat "$T/$there/said")"
done
grep -q '^tools: FAILED (a gh is bound by its hash already' "$T/bound/said" && pass "and a gh bound at the start is said to be" || fail "bound at the start: $(cat "$T/bound/said")"
guest_has none none && had=$(left none)
tools none && ! grep -q FAILED "$T/none/said" && [ "$(left none)" = "$had" ] && pass "a guest with no gh is left with none" || fail "with no gh: $(cat "$T/none/said")"

# The install of a guest: its own gh is bound unless it is told not to be,
# which the boundary check alone says.
mkdir -p "$T/daemon/bin" "$T/daemon/home/.cargo" "$T/daemon/repo/packaging"
: > "$T/daemon/home/.cargo/env"
echo 'mkdir -p "$1" && : > "$1/SHA256SUMS"' > "$T/daemon/repo/packaging/make-payload.sh"
printf '#!/bin/sh\necho "$@"\n' > "$T/daemon/bin/sudo"
printf '#!/bin/sh\necho "CDHash=%s"\n' "$own_hash" > "$T/daemon/bin/codesign"
chmod 0755 "$T/daemon/bin/sudo" "$T/daemon/bin/codesign"
sed -e "s|^repo=.*|repo=$T/daemon/repo|" -e "s|/opt/homebrew/bin/gh|$T/gh/brew/bin/gh|" "$guest/guard-daemon.sh" > "$T/daemon/guard-daemon.sh"
installs() { HOME=$T/daemon/home PATH="$T/daemon/bin:$PATH" sh "$T/daemon/guard-daemon.sh" install --test-root /x/agent-sh "$@" 2>&1; }
case $(installs) in *"--root claude_code:path:/x/agent-sh "*"--consumer gh:cdhash:$own_hash"*) pass "a guest's own gh is bound at an install" ;; *) fail "an install: $(installs)" ;; esac
case $(installs --no-own-gh) in *--consumer*) fail "bound with --no-own-gh: $(installs --no-own-gh)" ;; *"--root claude_code:path:/x/agent-sh "*) pass "and not with --no-own-gh" ;; *) fail "an install with --no-own-gh: $(installs --no-own-gh)" ;; esac
[ "$(cd "$here" && grep -l -e 'install.*--no-own-gh' ./*.sh)" = ./boundary-check.sh ] && pass "which the boundary check alone gives" || fail "--no-own-gh given by: $(cd "$here" && grep -l -e 'install.*--no-own-gh' ./*.sh)"

if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$acts" "$0"; then fail "a dash in the acts or this test"; else pass "no em or en dash"; fi
echo "$name: $passes passed, $fails failed"
[ "$fails" = 0 ]
