#!/bin/sh
# Host test of scripts/linux/kernel-parts-check.sh. Runs on the host, with no
# VM and no root, loads no module, makes no account and starts no
# guardd-linux: the check refuses to run off Linux or as another user than
# root, which is tested; its helpers, written inside it, are taken out and
# run here; how it picks a trigger, unloads a module and judges a request is
# run over stand-ins for modprobe and the list of modules, and each of six
# mutants of it is caught; its floor is recomputed from the cases it holds;
# and the words it looks for are in the product's own source.
#
# Usage: sh scripts/linux/test-kernel-parts-check.sh
set -u

here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
script=$here/kernel-parts-check.sh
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

[ -f "$script" ] || {
	fail "kernel-parts-check.sh is not beside this test, at $script"
	echo "test-kernel-parts-check: $passes passed, $fails failed"
	exit 1
}
PY=$(command -v python3 || true)
[ -n "$PY" ] || {
	fail "no python3 on this host"
	exit 1
}
T=$(mktemp -d "${TMPDIR:-/tmp}/kpc.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-kernel-parts-check: mktemp gave no absolute path" >&2; exit 1 ;; esac
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The syntax, under sh and under dash where it is there.
sh -n "$script" && pass "sh -n kernel-parts-check.sh" || fail "sh -n kernel-parts-check.sh"
if command -v dash > /dev/null; then
	dash -n "$script" && pass "dash -n kernel-parts-check.sh" || fail "dash -n kernel-parts-check.sh"
fi

# 2. Off Linux, or not as root, it stops at once, saying so and making
# nothing; on a Linux host run as root it is not run here.
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	OUT=$T/out SRC=$T/src sh "$script" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "runs as root inside the Linux VM" "$T/refuse.out" && [ ! -e "$T/out" ] && [ ! -e /opt/guard-kernel-parts-check ] && [ ! -e /dev/guard-kernel-parts-check ]; then
		pass "the check refuses to run on this host, exit 2, and makes nothing"
	else
		fail "the check on this host: exit $rc: $(head -n 3 "$T/refuse.out")"
	fi
else
	echo "note: this host is Linux and root: the check itself is not run by this test"
fi

# 3. The helpers, taken out of the check as it writes them.
helper() { sed -n "/^cat > \"\$W\/$1\" << 'EOF'\$/,/^EOF\$/p" "$script" | sed '1d;$d' > "$T/$1"; }
for h in want.py serve.py ask.py; do
	helper "$h"
	if [ -s "$T/$h" ] && "$PY" -I -c 'import ast, sys; ast.parse(open(sys.argv[1]).read())' "$T/$h" 2> "$T/ast.err"; then
		pass "$h is taken out of the check and is Python that parses"
	else
		fail "$h: $(head -n 2 "$T/ast.err" 2> /dev/null)"
	fi
done

# want.py asks for a family and opens a node, says done or what refused it,
# and waits for its go where it is given one. Family 2 is the internet's.
"$PY" -I "$T/want.py" family 2:1:0 > "$T/w.out" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(cat "$T/w.out")" = "asked: done" ]; then pass "the asking helper makes a socket of a family the system has"; else fail "want.py on family 2: exit $rc, $(cat "$T/w.out")"; fi
"$PY" -I "$T/want.py" family 250:1:0 > "$T/w.out" 2>&1
rc=$?
if [ "$rc" = 1 ] && grep -q '^asked: refused: ' "$T/w.out"; then pass "the asking helper says what refused a family the system has not, and exits 1"; else fail "want.py on family 250: exit $rc, $(cat "$T/w.out")"; fi
"$PY" -I "$T/want.py" node /dev/null > "$T/w.out" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ "$(cat "$T/w.out")" = "asked: done" ]; then pass "the asking helper opens a node"; else fail "want.py on a node: exit $rc, $(cat "$T/w.out")"; fi
"$PY" -I "$T/want.py" family 2:1:0 "$T/go" > "$T/w.out" 2>&1 &
wp=$!
i=0
while [ $i -lt 50 ] && ! grep -q '^ready$' "$T/w.out"; do
	sleep 0.1
	i=$((i + 1))
done
held=$(cat "$T/w.out")
: > "$T/go"
wait "$wp"
if [ "$held" = ready ] && grep -q '^asked: done$' "$T/w.out"; then pass "the asking helper waits for its go before it asks"; else fail "want.py with a go: it said \"$held\" before it and \"$(tr '\n' ' ' < "$T/w.out")\" after"; fi

# serve.py runs the line it is sent in a child of its own, and ask.py prints
# what that said.
"$PY" -I "$T/serve.py" 127.0.0.1 0 "$T/serve.at" > "$T/serve.log" 2>&1 &
sp=$!
i=0
while [ $i -lt 50 ] && [ ! -s "$T/serve.at" ]; do
	sleep 0.1
	i=$((i + 1))
done
# shellcheck disable=SC2046 # the pid and the port are words.
set -- $(cat "$T/serve.at" 2> /dev/null)
said=$("$PY" -I "$T/ask.py" 127.0.0.1 "${2:-1}" 'echo heard; echo parent $PPID' 2>&1)
kill "$sp" 2> /dev/null
wait "$sp" 2> /dev/null
if printf '%s\n' "$said" | grep -q '^heard$' && printf '%s\n' "$said" | grep -q "^parent ${1:-none}\$"; then pass "the stand-in listener runs the line it is sent in a child of its own"; else fail "the stand-in listener: $said; $(head -n 2 "$T/serve.log")"; fi

# 4. How it picks, unloads and judges, over stand-ins: MODS is the list of
# modules, modprobe -R names net-pf-38 taken, net-pf-41 dull, which the
# request does not load, and net-pf-30 good, and modprobe -r takes one out.
block() { sed -n "/^$1() {\$/,/^}\$/p" "$script"; }
for f in loaded unload pick judge; do
	block "$f" > "$T/$f.sh"
	[ -s "$T/$f.sh" ] || fail "the check has no function $f"
done
cat "$T/loaded.sh" "$T/unload.sh" "$T/pick.sh" "$T/judge.sh" > "$T/funcs.sh"
cat > "$T/scene.sh" << 'EOF'
# scene.sh FUNCS NAME: one scene over the check's functions.
set -u
MODS=$T/mods
W=$T
said=""
ok() { echo "ok: $*"; }
bad() { echo "bad: $*"; }
sleep() { :; }
modprobe() {
	case "$1 $2" in
	"-R net-pf-38") echo taken ;;
	"-R net-pf-41") echo dull ;;
	"-R net-pf-30") echo the-good ;;
	"-R "*) return 1 ;;
	"-r "*) [ "$sticks" = yes ] || { grep -v "^$2 " "$MODS" > "$MODS.new"; mv "$MODS.new" "$MODS"; } ;;
	esac
}
lines() { echo 7; }
records() { shift; printf '%s\n' "$*" > "$T/asked-records"; echo "$n_records"; }
wait_records() { shift 2; printf '%s\n' "$*" > "$T/asked-records"; [ "$n_records" -ge 1 ]; }
sticks=no
n_records=0
answer="asked: done"
loads=yes
run_from() {
	case $2 in *30:*) [ "$loads" = yes ] && echo "the_good 1 0 - Live 0x0" >> "$MODS" ;; esac
	echo "$answer"
}
. "$1"
echo "taken 1 0 - Live 0x0" > "$MODS"
case $2 in
pick) pick family net-pf- 38:5:0 41:2:0 30:4:0; echo "picked=$picked module=$module asked=$asked left=$(wc -l < "$MODS" | tr -d ' ')" ;;
none) pick family net-pf- 38:5:0 41:2:0 || echo "none picked" ;;
told) n_records=1; judge told login remote "want family 30:4:0" the_good net-pf-30 ;;
told-unloaded) n_records=1; loads=no; judge told login remote "want family 30:4:0" the_good net-pf-30 ;;
told-unrecorded) judge told login remote "want family 30:4:0" the_good net-pf-30 ;;
refused) n_records=1; loads=no; answer="asked: refused: x"; judge refused login remote "want family 30:4:0" the_good net-pf-30 ;;
refused-loaded) n_records=1; answer="asked: refused: x"; judge refused login remote "want family 30:4:0" the_good net-pf-30 ;;
free) judge free root - "want family 30:4:0" the_good net-pf-30 ;;
free-recorded) n_records=1; judge free root - "want family 30:4:0" the_good net-pf-30 ;;
sticks) echo "the_good 1 0 - Live 0x0" >> "$MODS"; sticks=yes; unload the_good && echo gone || echo stuck ;;
esac
EOF
scene() { T=$T sh "$T/scene.sh" "$1" "$2" 2>&1; }
# scenes FUNCS: every scene's answer as it should be; what is not, said.
scenes() {
	[ "$(scene "$1" pick)" = "picked=30:4:0 module=the_good asked=net-pf-30 left=1" ] || echo "pick: $(scene "$1" pick)"
	[ "$(scene "$1" none)" = "none picked" ] || echo "none: $(scene "$1" none)"
	[ "$(scene "$1" told | grep -c '^ok: ')" = 2 ] && grep -q '^rule=R-047 would=log sent=allow kind=remote path=net-pf-30$' "$T/asked-records" || echo "told: $(scene "$1" told) $(cat "$T/asked-records")"
	scene "$1" told-unloaded | grep -q '^bad: ' || echo "told-unloaded"
	scene "$1" told-unrecorded | grep -q '^bad: ' || echo "told-unrecorded"
	[ "$(scene "$1" refused | grep -c '^ok: ')" = 2 ] && grep -q '^rule=R-047 would=deny sent=deny kind=remote path=net-pf-30$' "$T/asked-records" || echo "refused: $(scene "$1" refused) $(cat "$T/asked-records")"
	scene "$1" refused-loaded | grep -q '^bad: ' || echo "refused-loaded"
	[ "$(scene "$1" free | grep -c '^ok: ')" = 1 ] || echo "free: $(scene "$1" free)"
	scene "$1" free-recorded | grep -q '^bad: ' || echo "free-recorded"
	[ "$(scene "$1" sticks)" = stuck ] || echo "sticks: $(scene "$1" sticks)"
}
wrong=$(scenes "$T/funcs.sh")
if [ -z "$wrong" ]; then pass "a trigger is picked only where its module is absent and the request loads it, and told, refused and untouched requests are judged by the answer, the list of modules and the log"; else fail "the scenes: $wrong"; fi
mutate() {
	# $1 a name, $2 the text, $3 its replacement: some scene must change.
	"$PY" -I -c '
import sys
text = open(sys.argv[1]).read()
if sys.argv[2] not in text:
    sys.exit(3)
open(sys.argv[4], "w").write(text.replace(sys.argv[2], sys.argv[3], 1))
' "$T/funcs.sh" "$2" "$3" "$T/mut.sh" || {
		fail "mutant $1: its text is not in the check"
		return
	}
	if [ -n "$(scenes "$T/mut.sh")" ]; then pass "mutant $1 is caught"; else fail "mutant $1 survives"; fi
}
mutate "a module already loaded is picked" '! loaded "$pk_m" || continue' ':'
mutate "the request need not load it" 'if loaded "$pk_m"; then' 'if true; then'
mutate "told need not load" 'grep -q "^asked: done\$" "$W/j.out" && loaded "$5"; then ok "told' 'grep -q "^asked: done\$" "$W/j.out"; then ok "told'
mutate "a refused module may load" '"$W/j.out" && ! loaded "$5"; then ok "refused' '"$W/j.out"; then ok "refused'
mutate "an untouched request may be recorded" '&& [ "$(records "$j_from" rule=R-047)" = 0 ]' ''
mutate "a module that stays is called gone" '! loaded "$1"' 'true'

# What is there before it is another's: with its folder, its node or its
# account there it does not start, and so takes none of them away at its end.
block none_there > "$T/none.sh"
there() {
	# $1 what is there; $2 the function's file.
	at=$(mktemp -d "$T/there.XXXXXX")
	case $1 in folder) mkdir "$at/d" ;; node) : > "$at/n" ;; link) ln -s "$at/none" "$at/n" ;; esac
	WHAT=$1 D=$at/d NODE=$at/n U=gkp1 sh -c 'id() { [ "$WHAT" = account ]; }; . "$1"; none_there' there "$2" > "$T/there.out" 2>&1
}
refuses() {
	there nothing "$1" && [ ! -s "$T/there.out" ] || echo "nothing there: $(cat "$T/there.out")"
	for what in folder node link account; do
		if there "$what" "$1" || ! grep -q "^FAIL: .* is here already, another's" "$T/there.out"; then echo "$what there: $(cat "$T/there.out")"; fi
	done
}
wrong=$([ -s "$T/none.sh" ] && refuses "$T/none.sh" || echo "no function none_there")
if [ -z "$wrong" ]; then pass "it does not start where its folder, its node or its account is there already"; else fail "what is there already: $wrong"; fi
sed 's/if id /if false /' "$T/none.sh" > "$T/none-mut.sh"
if [ -s "$T/none.sh" ] && [ -n "$(refuses "$T/none-mut.sh")" ]; then pass "a check that does not look for the account is caught"; else fail "a check that does not look for the account survives"; fi
asks=$(grep -n '^none_there || exit 2$' "$script" | cut -d: -f1)
if [ "${asks:-9999}" -lt "$(grep -n '^trap on_exit EXIT$' "$script" | cut -d: -f1)" ]; then pass "it looks before its clean-up is set"; else fail "none_there is not asked before the clean-up is set"; fi

# 5. The floor is recomputed from the cases it holds: the address, the
# control's one for each trigger, each arm's own lines, two for each source
# judged told or refused, and one for each left alone. The upgrade's two are
# not in it: they run only where an older build is given.
sources=$(sed -n 's/^SOURCES="\(.*\)"$/\1/p' "$script")
n_src=$(printf '%s\n' "$sources" | wc -w | tr -d ' ')
[ "$n_src" = 7 ] && pass "the sources are the three from outside, a package script, and a script inside each of the three" || fail "the sources: $sources"
untouched=$(sed -n 's/^UNTOUCHED="\(.*\)"$/\1/p' "$script")
n_un=$(printf '%s\n' "$untouched" | wc -w | tr -d ' ')
[ "$untouched" = "account root agent" ] && pass "the account and root outside every session and an agent's session are left alone" || fail "left alone: $untouched"
want=$((1 + 2 + (3 + 2 * n_src + 2) + (1 + 2 * n_src + 2 + n_un + 1) + 2 + 3 + 1 + 1))
floor=$(sed -n 's/^FLOOR=\([0-9]*\)$/\1/p' "$script")
if [ "$floor" = "$want" ]; then pass "the floor, $floor, is the cases the check holds"; else fail "the floor is ${floor:-none}, the cases make $want"; fi
if grep -q "^kernelparts:$floor\$" "$here/release-check.sh"; then pass "release-check.sh holds the same floor"; else fail "release-check.sh's floor: $(grep '^kernelparts:' "$here/release-check.sh")"; fi

# 6. The seven things it is for, each an arm; and what it leaves.
for arm in "the control, with Guard absent" "told" "refused" "the daemon killed" "an upgrade over an older daemon's pins" "off, as by default" "the conflict" "what is left"; do
	if grep -q -F -x -e "echo \"== $arm\"" "$script"; then pass "an arm: $arm"; else fail "no arm: $arm"; fi
done
upgrade=$(sed -n '/^echo "== an upgrade over/,/^echo "== off, as by default"$/p' "$script")
if [ "$(printf '%s\n' "$upgrade" | grep -c 'start older ')" = 1 ] && printf '%s\n' "$upgrade" | grep -q '^if \[ -n "$OLD_GUARDD" \]; then$' && printf '%s\n' "$upgrade" | grep -q 'recorded: the upgrade was not run'; then pass "the upgrade is run over an older build alone, and is said not to have run without one"; else fail "the upgrade is claimed with no older build"; fi
if [ "$(grep -n '^assert_contained$' "$script" | cut -d: -f1)" -lt "$(grep -n '^trap on_exit EXIT$' "$script" | cut -d: -f1)" ]; then pass "it asks that the machine is contained before it changes anything"; else fail "assert_contained does not come first"; fi
if grep -q 'Written to fail against the build before' "$script" && grep -q '^# RUN on Ubuntu 24.04, kernel 7.0, arm64, where every case passed; not$' "$script"; then pass "it says what it is written against and where it has run"; else fail "it does not say where it has run"; fi

# 7. The words it looks for are in the product's own source, and in the check.
words() {
	w_file=$root/$1
	shift
	for phrase in "$@"; do
		if grep -q -F -- "$phrase" "$w_file" && grep -q -F -- "$phrase" "$script"; then
			pass "in the check and in $(basename "$w_file"): $phrase"
		else
			fail "not in both the check and $(basename "$w_file"): $phrase"
		fi
	done
}
words crates/linux-client/src/outside/tell.rs \
	"is let through and told by Guard's BPF program (modreq)" \
	"is refused by Guard's BPF program (modreq)" \
	"is neither told nor refused, as Guard's BPF program for it (modreq) is off"
words crates/linux-client/src/outside/load.rs "Guard's BPF programs run " "as tracing programs"
words crates/linux-client/src/config.rs "--module-loads" "--remote-sessions" "--exposed-sessions" "--content-sessions"
words crates/linux-client/src/exposed.rs ") marked "
if grep -q 'hooked("modreq"' "$root/crates/linux-client/src/outside/load.rs" && grep -q 'link-modreq' "$script"; then pass "the pin it looks for is the program's name in load.rs"; else fail "the pin's name differs from the program's"; fi

# 8. No em or en dash, in the check or in this test.
if grep -q -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" "$script" "$here/test-kernel-parts-check.sh"; then fail "a dash in the check or its test"; else pass "no em or en dash in the check or its test"; fi

echo "test-kernel-parts-check: $passes passed, $fails failed"
[ "$fails" = 0 ]
