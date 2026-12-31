#!/bin/sh
# Host test of the volume probe (scripts/vm/volume-probe.sh, guest/
# volume-probe.sh, guest/statfs-flags.c and the Linux probe, scripts/linux/
# volume-probe.sh, which has its own test in scripts/linux/test-probes.sh):
# the syntax of each script, the reader of mounts built and run on this host
# (it only reads), read for what it says of the host's own volume and caught
# by two mutants, and the driver, with a stand-in tart and ssh, running its
# probes in order, refusing a probe it does not have, stopping where the guest
# can reach the host or an eslogger runs, and saying which probe wrote no fact,
# with four mutants of it. Nothing here starts a VM, runs eslogger, attaches
# an image or mounts anything.
#
# Usage: sh scripts/vm/test-volume-probe.sh
set -u
name=test-volume-probe
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/volume-probe.sh
guestdir=$here/guest

for f in "$driver" "$guestdir/volume-probe.sh" "$guestdir/batch-lib.sh" "$guestdir/statfs-flags.c" "$guestdir/probe-fields.py"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$driver" "$guestdir/volume-probe.sh"

# The reader of mounts: it builds with warnings as errors, a usage it does not
# have is exit 2, and on this host it says of the root volume what the kernel
# does (a local, fixed volume); it reads and prints.
if command -v cc > /dev/null && [ "$(uname -s)" = Darwin ]; then
	if cc -Wall -Wextra -Werror -o "$T/statfs-flags" "$guestdir/statfs-flags.c" 2> "$T/cc.txt"; then
		pass "statfs-flags.c builds with -Wall -Wextra -Werror"
		"$T/statfs-flags" a b > /dev/null 2>&1
		[ "$?" = 2 ] && pass "statfs-flags: two arguments are a usage, exit 2" || fail "statfs-flags: two arguments were not refused"
		root=$("$T/statfs-flags" /)
		case $root in
		"mount: / type "*" flags=0x"*" removable=no local=yes") pass "statfs-flags: the root volume is local and not removable: $root" ;;
		*) fail "statfs-flags: the root volume reads as: $root" ;;
		esac
		[ "$("$T/statfs-flags" /no/such/mount)" = "mount: none found at /no/such/mount" ] && pass "statfs-flags: a mount point that is not one is said" || fail "statfs-flags: no word for a mount point that is not one"
		[ "$("$T/statfs-flags" | wc -l | tr -d ' ')" -ge 2 ] && pass "statfs-flags with no argument lists every mount" || fail "statfs-flags listed fewer than two mounts"
		for m in 'MNT_REMOVABLE) ? "yes" : "no"|MNT_REMOVABLE) ? "no" : "yes"' 'MNT_LOCAL) ? "yes" : "no"|MNT_LOCAL) ? "no" : "yes"'; do
			old=${m%%|*}
			new=${m#*|}
			printf '%s\n===\n%s\n' "$old" "$new" | mutate "$guestdir/statfs-flags.c" "$T/mutant-flags.c" || {
				fail "statfs-flags mutant (${old%%)*}): its text is not in the reader exactly once"
				continue
			}
			if cc -o "$T/mutant-flags" "$T/mutant-flags.c" 2> /dev/null && [ "$("$T/mutant-flags" /)" != "$root" ]; then
				pass "statfs-flags mutant (${old%%)*} inverted): caught by the root volume's reading"
			else
				fail "statfs-flags mutant (${old%%)*} inverted): not caught"
			fi
		done
	else
		fail "statfs-flags.c does not build: $(head -n 3 "$T/cc.txt" | tr '\n' ' ')"
	fi
else
	echo "note: not macOS, or no cc, so the reader of mounts is not built"
fi
grep -q 'getfsstat' "$guestdir/statfs-flags.c" && ! grep -q -E 'mount\(|unmount\(|umount' "$guestdir/statfs-flags.c" && pass "statfs-flags only reads: it names getfsstat and no call that mounts or unmounts" || fail "statfs-flags.c names a call that changes mounts"

# The driver, with a stand-in tart and ssh: the steps in order, an unknown
# probe refused, a guest that reaches the host or an eslogger already running
# stops it before the guest is touched, a failing step fails the run, and a
# probe that wrote no fact is named.
mkfake
printf 'fact: images.HFS+.attach = mounted at x\nfact: network.mount = failed: y\n' > "$T/facts"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && pass "the driver ran every probe and passed on two facts, one from each" || fail "the driver's run ended $rc: $(tail -n 3 "$T/out")"
order=$(grep -o 'volume-probe.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "volume-probe.sh setup volume-probe.sh images volume-probe.sh network volume-probe.sh clean " ] && pass "the steps ran in order: setup, images, network, clean" || fail "the steps ran as: $order"
called "sync tahoe-base" && pass "the tree was synced to the guest first" || fail "no sync"
grep -q 'The volume probes in tahoe-base: 2 facts recorded from 2 probe(s)' "$T/out" && pass "the summary counts the facts and the probes" || fail "the summary: $(tail -n 2 "$T/out")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out2" network
[ "$rc" != 0 ] && grep -q 'no fact from capture' "$T/out" 2> /dev/null && fail "a named probe was judged by another's" || pass "a run of one probe asks of that probe alone"
: > "$T/calls"
drive "" "$driver" tahoe-base "$T/out3" nonsense
[ "$rc" = 2 ] && ! called "ssh" && pass "an unknown probe is refused before the guest is touched" || fail "an unknown probe: exit $rc, calls: $(cat "$T/calls")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_PING=0" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && grep -q 'STOP: the guest can reach the host' "$T/out" && ! called "volume-probe.sh setup" && pass "a guest that reaches the host stops the run before anything is run in it" || fail "a guest that reaches the host: exit $rc, calls: $(cat "$T/calls")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_ESLOGGER=0" "$driver" tahoe-base "$T/out5"
[ "$rc" = 1 ] && grep -q 'eslogger is running' "$T/out" && ! called "volume-probe.sh setup" && pass "an eslogger already running stops the run" || fail "eslogger running: exit $rc"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=images" "$driver" tahoe-base "$T/out6"
[ "$rc" = 1 ] && called "volume-probe.sh network" && pass "a failing step fails the run, and the steps after it still run" || fail "a failing step: exit $rc"
: > "$T/calls"
printf 'fact: images.a = 1\n' > "$T/facts-short"
drive "FAKE_FACTS=$T/facts-short" "$driver" tahoe-base "$T/out7"
[ "$rc" = 1 ] && grep -q 'no fact from network' "$T/out" && pass "a probe that wrote no fact is named, and the run fails" || fail "a silent probe: exit $rc: $(tail -n 2 "$T/out")"
: > "$T/calls"
printf 'fact: images.a = 1\nfact: network.b = 2\nFAIL: setup: x\n' > "$T/facts-fail"
drive "FAKE_FACTS=$T/facts-fail" "$driver" tahoe-base "$T/out8"
[ "$rc" = 1 ] && grep -q '1 failure(s)' "$T/out" && pass "a FAIL line in the facts fails the run" || fail "a FAIL line: exit $rc"

# Mutants of the driver. The four stand-in scenarios, each as the driver
# should meet it: the guest reaches the host, an eslogger is running, a probe
# wrote no fact, a step fails. scenarios DRIVER gives what it did in each.
scenarios() {
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short FAKE_PING=0" "$1" tahoe-base "$T/outs"
	sc1="$rc $(called 'volume-probe.sh setup' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short FAKE_ESLOGGER=0" "$1" tahoe-base "$T/outs"
	sc2="$rc $(called 'volume-probe.sh setup' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short" "$1" tahoe-base "$T/outs"
	sc3=$rc
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=images" "$1" tahoe-base "$T/outs"
	sc4=$rc
	echo "$sc1 | $sc2 | $sc3 | $sc4"
}
right=$(scenarios "$driver")
[ "$right" = "1 stopped | 1 stopped | 1 | 1" ] && pass "the driver meets the four scenarios as it should: $right" || fail "the driver's scenarios: $right"
drivercaught() {
	dc_name=$1
	if mutate "$driver" "$T/mutant-driver.sh"; then
		dc_got=$(scenarios "$T/mutant-driver.sh")
		[ "$dc_got" != "$right" ] && pass "driver mutant $dc_name: caught ($dc_got)" || fail "driver mutant $dc_name: not caught"
	else
		fail "driver mutant $dc_name: its text is not in the driver exactly once"
	fi
}
drivercaught "no containment check" << 'EOF'
if g 'ping -c 2
===
if false && g 'ping -c 2
EOF
drivercaught "an eslogger running is let be" << 'EOF'
if g 'pgrep -x eslogger'; then
===
if false; then
EOF
drivercaught "a silent probe is let be" << 'EOF'
[ -z "$silent" ]
===
true
EOF
drivercaught "a failing step does not fail the run" << 'EOF'
	g "sh $guest/volume-probe.sh $p" || status=1
===
	g "sh $guest/volume-probe.sh $p" || true
EOF

# The driver's traps, run: killed by TERM, INT or HUP in the middle of its run,
# in dash where the host has it, it calls its guest's clean step, goes no further.
[ "$(trapsmet "$driver")" = 0 ] && pass "the driver, killed by TERM, INT or HUP mid-run, calls its guest's clean step and goes no further" || fail "the driver's traps: $(trapsmet "$driver") clean-up(s) undone"
trapcaught "$driver" "the trap on exit is gone" << 'EOF'
trap cleanup EXIT
===
true
EOF
trapcaught "$driver" "the trap on a signal is gone" << 'EOF'
trap 'exit 130' INT TERM HUP
===
true
EOF
trapcaught "$driver" "the guest's clean step is not called on exit" << 'EOF'
		g "sh $guest/volume-probe.sh clean" > "$out/clean-on-exit.txt" 2>&1 || true
===
	true
EOF

# What the clean step does to nfsd: the export it wrote removed and nothing of
# another's, and nfsd stopped only if it was found not running and disabled
# only if it was found disabled, run over stand-ins, with three mutants.
[ "$(nfsd_unmet "$guestdir/volume-probe.sh")" = 0 ] && pass "the clean step puts nfsd back as it was found, and removes only the export the script wrote" || fail "the clean step's nfsd: $(nfsd_unmet "$guestdir/volume-probe.sh") of five cases wrong"
nfsd_caught "$guestdir/volume-probe.sh" "nfsd is stopped and disabled whatever it was" << 'EOF'
		case $was in *"is not running"*) sudo nfsd stop > /dev/null 2>&1 ;; esac
		case $was in *"service is disabled"*) sudo nfsd disable > /dev/null 2>&1 ;; esac
===
		sudo nfsd stop > /dev/null 2>&1
		sudo nfsd disable > /dev/null 2>&1
EOF
nfsd_caught "$guestdir/volume-probe.sh" "an export that is another's is removed" << 'EOF'
	if [ -e "$exports" ] && cmp -s "$exports" "$work/exports.new" 2> /dev/null; then
===
	if [ -e "$exports" ]; then
EOF
nfsd_caught "$guestdir/volume-probe.sh" "nfsd is disabled where it was enabled" << 'EOF'
		case $was in *"service is disabled"*) sudo nfsd disable > /dev/null 2>&1 ;; esac
===
		case $was in *"service is"*) sudo nfsd disable > /dev/null 2>&1 ;; esac
EOF

done_with
