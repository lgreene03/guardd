#!/bin/sh
# Host test of the system settings probe (scripts/vm/system-settings-probe.sh,
# guest/system-settings-probe.sh): the syntax of each script, what the guest
# script does and does not do (each of the fourteen tools it reads, the
# firewall's stealth mode set back, the probe's certificate removed, `dd`
# never run without an operand, and none of the verbs that change the machine
# for good), and the driver, with a stand-in tart and ssh, running its probes
# in order, refusing a probe it does not have, stopping where the guest can
# reach the host or an eslogger runs, and saying which probe wrote no fact,
# with four mutants of it. The query tools these probes use are tested in
# test-input-probe.sh. Nothing here starts a VM, runs eslogger, or asks any
# of the tools for anything.
#
# Usage: sh scripts/vm/test-system-settings-probe.sh
set -u
name=test-system-settings-probe
here=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck disable=SC1091 # beside this script.
. "$here/test-lib.sh"
driver=$here/system-settings-probe.sh
guestdir=$here/guest
guest=$guestdir/system-settings-probe.sh

for f in "$driver" "$guest" "$guestdir/batch-lib.sh" "$guestdir/probe-fields.py"; do
	[ -f "$f" ] || {
		fail "$f is not there"
		done_with
	}
done
syntax "$driver" "$guest"

# The tools the usage step reads: each of the fourteen, once, with its path.
for t in socketfilterfw pfctl spctl csrutil nvram security diskutil dd asr newfs_apfs newfs_hfs log xattr tmutil; do
	[ "$(grep -c "^$t|" "$guest")" = 1 ] && pass "the usage step reads $t, once" || fail "the usage step does not read $t exactly once"
done
grep -q 'if \[ "\$name" = dd \]' "$guest" && pass "dd is never asked for its usage: it reads its input when given no operand" || fail "dd may be run with no operand"
grep -q '^dd|/bin/dd|$' "$guest" && pass "dd's line in the table asks for no argument that does anything" || fail "dd's line is not as expected"
# The verbs of security the shortest-beginning question covers.
for v in add-trusted-cert remove-trusted-cert trust-settings-import user-trust-settings-enable dump-trust-settings verify-cert trust-settings-export; do
	grep -q -w -- "$v" "$guest" && pass "the usage step asks of security's $v" || fail "the usage step does not ask of security's $v"
done
# What changes the machine, and is undone: the stealth mode back, the
# certificate out. What would change it for good is nowhere.
grep -q 'setstealthmode "\$back"' "$guest" && pass "the writers step sets the firewall's stealth mode back" || fail "the writers step does not set the stealth mode back"
grep -q 'remove-trusted-cert -d' "$guest" && [ "$(grep -c 'delete-certificate -c guard-settings-probe' "$guest")" = 2 ] && pass "the certificate is removed after the writers step and again at clean" || fail "the certificate is not removed twice"
# Written as a pattern each, with the table's lines of paths left out: a verb
# that changes the machine for good, or a removal of a system folder.
for bad in 'setglobalstate' 'global-disable' 'csrutil disable' 'csrutil enable' 'nvram -c' 'nvram -d' 'eraseDisk' 'eraseVolume' 'zeroDisk' 'secureErase' 'deleteVolume' 'pfctl -[edF]' 'trust-settings-import$' 'xattr -c /' 'rm -r -f /Library' 'tmutil delete'; do
	if grep -v '^[[:space:]]*#' "$guest" | grep -v '^[a-z_]*|/' | grep -q -- "$bad"; then
		fail "the guest script holds the change that is not undone: $bad"
	else
		pass "the guest script holds no $bad"
	fi
done
# Each step has a mark of its own, a fact at least, for the driver's check of silence.
for step in usage events devices writers; do
	awk -v s="$step" '$0 ~ "^"s"\\)" {f=1} f && $0 ~ "fact \"?" s "\\." {found=1} END {exit !found}' "$guest" && pass "the $step step writes facts named $step.*" || fail "the $step step writes no fact named $step.*"
done
# The events step: both events, idle and used, by program and by name.
grep -q 'cap_start events deleteextattr setextattr' "$guest" && grep -q 'q rate "\$cap" events.idle' "$guest" && grep -q 'q rate "\$cap" events.use' "$guest" && pass "the events step counts both events, idle and used" || fail "the events step does not count both"
grep -q 'qf by "\$cap" events deleteextattr extattr' "$guest" && grep -q 'qf writes "\$work/devices.scrubbed.jsonl" devices /dev/' "$guest" && pass "the by-name and device questions are asked" || fail "a question of the capture is not asked"
grep -q "eslogger --list-events" "$guest" && pass "the guest asks which events this eslogger knows" || fail "no list of events asked"

# The driver, with a stand-in tart and ssh: the steps in order, an unknown
# probe refused, a guest that reaches the host or an eslogger already running
# stops it before the guest is touched, a failing step fails the run, and a
# probe that wrote no fact is named.
mkfake
printf 'fact: usage.pfctl.identifier = com.apple.pfctl\nfact: events.idle.deleteextattr.per minute = 0\nfact: devices.nodes = x\nfact: writers.firewall.names = y\n' > "$T/facts"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out1"
[ "$rc" = 0 ] && pass "the driver ran every probe and passed on four facts, one from each" || fail "the driver's run ended $rc: $(tail -n 3 "$T/out")"
order=$(grep -o 'system-settings-probe.sh [a-z]*' "$T/calls" | tr '\n' ' ')
[ "$order" = "system-settings-probe.sh setup system-settings-probe.sh usage system-settings-probe.sh events system-settings-probe.sh devices system-settings-probe.sh writers system-settings-probe.sh clean " ] && pass "the steps ran in order: setup, usage, events, devices, writers, clean" || fail "the steps ran as: $order"
called "sync tahoe-base" && pass "the tree was synced to the guest first" || fail "no sync"
grep -q 'The system settings probes in tahoe-base: 4 facts recorded from 4 probe(s)' "$T/out" && pass "the summary counts the facts and the probes" || fail "the summary: $(tail -n 2 "$T/out")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out2" writers
[ "$rc" != 0 ] && grep -q 'no fact from capture' "$T/out" 2> /dev/null && fail "a named probe was judged by another's" || pass "a run of one probe asks of that probe alone"
: > "$T/calls"
drive "" "$driver" tahoe-base "$T/out3" nonsense
[ "$rc" = 2 ] && ! called "ssh" && pass "an unknown probe is refused before the guest is touched" || fail "an unknown probe: exit $rc, calls: $(cat "$T/calls")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_PING=0" "$driver" tahoe-base "$T/out4"
[ "$rc" = 1 ] && grep -q 'STOP: the guest can reach the host' "$T/out" && ! called "system-settings-probe.sh setup" && pass "a guest that reaches the host stops the run before anything is run in it" || fail "a guest that reaches the host: exit $rc, calls: $(cat "$T/calls")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_ESLOGGER=0" "$driver" tahoe-base "$T/out5"
[ "$rc" = 1 ] && grep -q 'eslogger is running' "$T/out" && ! called "system-settings-probe.sh setup" && pass "an eslogger already running stops the run" || fail "eslogger running: exit $rc"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=usage" "$driver" tahoe-base "$T/out6"
[ "$rc" = 1 ] && called "system-settings-probe.sh writers" && pass "a failing step fails the run, and the steps after it still run" || fail "a failing step: exit $rc"
: > "$T/calls"
printf 'fact: usage.a = 1\nfact: events.b = 2\nfact: devices.c = 3\n' > "$T/facts-short"
drive "FAKE_FACTS=$T/facts-short" "$driver" tahoe-base "$T/out7"
[ "$rc" = 1 ] && grep -q 'no fact from writers' "$T/out" && pass "a probe that wrote no fact is named, and the run fails" || fail "a silent probe: exit $rc: $(tail -n 2 "$T/out")"
: > "$T/calls"
printf 'fact: usage.a = 1\nfact: events.b = 2\nfact: devices.c = 3\nfact: writers.d = 4\nFAIL: setup: x\n' > "$T/facts-fail"
drive "FAKE_FACTS=$T/facts-fail" "$driver" tahoe-base "$T/out8"
[ "$rc" = 1 ] && grep -q '1 failure(s)' "$T/out" && pass "a FAIL line in the facts fails the run" || fail "a FAIL line: exit $rc"
# A clean step that fails fails the run, is said whole, and leaves the folder a
# second clean needs, which holds the stealth mode as found; and a run whose
# clean step passes removes it.
: > "$T/calls"
drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=clean" "$driver" tahoe-base "$T/out9"
[ "$rc" = 1 ] && grep -q '^CLEAN FAILED: ' "$T/out" && grep -q 'the clean-up failed, so the guest is not as it was found' "$T/out" && ! grep -q 'none failed' "$T/out" && ! called "rm -r -f" && pass "a clean step that fails fails the run, says so, and keeps the folder in the guest" || fail "a failing clean step: exit $rc, calls: $(grep -c 'rm -r -f' "$T/calls") removal(s): $(tail -n 3 "$T/out")"
: > "$T/calls"
drive "FAKE_FACTS=$T/facts" "$driver" tahoe-base "$T/out10"
[ "$rc" = 0 ] && called "rm -r -f" && ! grep -q 'CLEAN FAILED' "$T/out" && pass "a clean step that passes leaves the run as it was, and removes the folder in the guest" || fail "a passing clean step: exit $rc"

# Mutants of the driver. The four stand-in scenarios, each as the driver
# should meet it: the guest reaches the host, an eslogger is running, a probe
# wrote no fact, a step fails. scenarios DRIVER gives what it did in each.
scenarios() {
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short FAKE_PING=0" "$1" tahoe-base "$T/outs"
	sc1="$rc $(called 'system-settings-probe.sh setup' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short FAKE_ESLOGGER=0" "$1" tahoe-base "$T/outs"
	sc2="$rc $(called 'system-settings-probe.sh setup' && echo ran || echo stopped)"
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts-short" "$1" tahoe-base "$T/outs"
	sc3=$rc
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=usage" "$1" tahoe-base "$T/outs"
	sc4=$rc
	: > "$T/calls"
	drive "FAKE_FACTS=$T/facts FAKE_FAIL_STEP=clean" "$1" tahoe-base "$T/outs"
	sc5="$rc $(called 'rm -r -f' && echo removed || echo kept)"
	echo "$sc1 | $sc2 | $sc3 | $sc4 | $sc5"
}
right=$(scenarios "$driver")
[ "$right" = "1 stopped | 1 stopped | 1 | 1 | 1 kept" ] && pass "the driver meets the five scenarios as it should: $right" || fail "the driver's scenarios: $right"
drivercaught() {
	dc_name=$1
	if mutate "$driver" "$T/mutant-driver.sh"; then
		dc_got=$(scenarios "$T/mutant-driver.sh")
		[ "$dc_got" != "$right" ] && pass "driver mutant $dc_name: caught ($dc_got)" || fail "driver mutant $dc_name: not caught"
	else
		fail "driver mutant $dc_name: its text is not in the driver exactly once"
	fi
}
drivercaught "a failing clean step is no failure" << 'EOF'
g "sh $guest/system-settings-probe.sh clean" > "$out/clean.txt" 2>&1 || clean_ok=no
===
g "sh $guest/system-settings-probe.sh clean" > "$out/clean.txt" 2>&1 || true
EOF
drivercaught "the guest's folder is removed though its clean step failed" << 'EOF'
if [ "$clean_ok" = yes ]; then
	g "sudo rm -r -f $base" || true
===
if true; then
	g "sudo rm -r -f $base" || true
EOF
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
	g "sh $guest/system-settings-probe.sh $p" || status=1
===
	g "sh $guest/system-settings-probe.sh $p" || true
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
		g "sh $guest/system-settings-probe.sh clean" > "$out/clean-on-exit.txt" 2>&1
===
	true
EOF

# What the guest's clean step puts back, run over stand-in commands that log
# what they are asked: the firewall's stealth mode as the probe found it, the
# certificate's trust taken away before the certificate is, and nothing of the
# firewall where the probe never read it (an interruption before the step).
settings_guest=$guestdir/system-settings-probe.sh
awk '/^clean\)$/ {f = 1; next} f && /^\t;;$/ {exit} f {print}' "$settings_guest" > "$T/settings-clean-arm.sh"
cleanlog() {
	# cleanlog ARM FOUND CERT: what the arm asked of the machine.
	# A fourth word is what is to fail: stealth, trust or image; a fifth, any
	# word, a certificate that is still in the keychain after its delete. The
	# step's words are left in $T/clean.out and its status in $T/clean.status.
	cl_dir="$T/cleantest"
	mkdir -p "$cl_dir"
	rm -f "$cl_dir/found-stealth" "$cl_dir/probe-cert.pem" "$T/clean.out" "$T/clean.status"
	[ -z "$2" ] || echo "$2" > "$cl_dir/found-stealth"
	[ "$3" != cert ] || : > "$cl_dir/probe-cert.pem"
	: > "$T/clean.log"
	(
		base="$cl_dir"
		cert="$cl_dir/probe-cert"
		facts="$cl_dir/facts"
		status=0
		fail_on=${4:-}
		still=${5:-}
		sudo() {
			echo "sudo $*" >> "$T/clean.log"
			case $* in
			*setstealthmode*) [ "$fail_on" != stealth ] ;;
			*remove-trusted-cert*) [ "$fail_on" != trust ] ;;
			*find-certificate*) [ -n "$still" ] ;;
			*) true ;;
			esac
		}
		pkill() { :; }
		hdiutil() {
			case $1 in
			info) printf 'GuardSettingsDev\n/dev/disk9 GUID_partition_scheme\n' ;;
			detach) [ "$fail_on" != image ] ;;
			esac
		}
		# shellcheck disable=SC1090 # the step's own text.
		. "$1"
		echo "$status" > "$T/clean.status"
	) > "$T/clean.out" 2>&1
	tr '\n' ';' < "$T/clean.log"
}
cleanunmet() {
	cu_bad=0
	cu_alf=/usr/libexec/ApplicationFirewall/socketfilterfw
	cu_sec=/usr/bin/security
	cu_find="sudo $cu_sec find-certificate -c guard-settings-probe /Library/Keychains/System.keychain;"
	[ "$(cleanlog "$1" on cert)" = "sudo $cu_alf --setstealthmode on;sudo $cu_sec remove-trusted-cert -d $T/cleantest/probe-cert.pem;sudo $cu_sec delete-certificate -c guard-settings-probe /Library/Keychains/System.keychain;$cu_find" ] || cu_bad=$((cu_bad + 1))
	[ "$(cat "$T/clean.status")" = 0 ] && grep -q '^clean: the stand-ins are stopped, the probe.s certificate, its trust and its image are removed, and the firewall.s stealth mode is put back as found' "$T/clean.out" && ! grep -q 'NOT DONE' "$T/clean.out" || cu_bad=$((cu_bad + 1))
	[ "$(cleanlog "$1" off cert)" = "sudo $cu_alf --setstealthmode off;sudo $cu_sec remove-trusted-cert -d $T/cleantest/probe-cert.pem;sudo $cu_sec delete-certificate -c guard-settings-probe /Library/Keychains/System.keychain;$cu_find" ] || cu_bad=$((cu_bad + 1))
	[ "$(cleanlog "$1" "" "")" = "sudo $cu_sec delete-certificate -c guard-settings-probe /Library/Keychains/System.keychain;$cu_find" ] || cu_bad=$((cu_bad + 1))
	# What fails is said, with a failing status, and what was put back is never
	# said to be: each of the four restores, and a certificate that is still
	# there after its delete.
	cleanlog "$1" on cert stealth > /dev/null
	[ "$(cat "$T/clean.status")" = 1 ] && grep -q "^clean: NOT DONE: the firewall's stealth mode is not put back as found, on;" "$T/clean.out" && ! grep -q 'is put back as found; the facts' "$T/clean.out" || cu_bad=$((cu_bad + 1))
	cleanlog "$1" on cert trust > /dev/null
	[ "$(cat "$T/clean.status")" = 1 ] && grep -q "^clean: NOT DONE: the certificate's trust was not removed" "$T/clean.out" && ! grep -q 'are removed' "$T/clean.out" || cu_bad=$((cu_bad + 1))
	cleanlog "$1" "" "" image > /dev/null
	[ "$(cat "$T/clean.status")" = 1 ] && grep -q "^clean: NOT DONE: the image /dev/disk9 is still attached;" "$T/clean.out" || cu_bad=$((cu_bad + 1))
	cleanlog "$1" "" "" "" still > /dev/null
	[ "$(cat "$T/clean.status")" = 1 ] && grep -q "^clean: NOT DONE: the probe's certificate is still in the System keychain;" "$T/clean.out" || cu_bad=$((cu_bad + 1))
	echo "$cu_bad"
}
[ "$(cleanunmet "$T/settings-clean-arm.sh")" = 0 ] && pass "the probe's clean step puts the stealth mode back as found, takes the certificate's trust away before the certificate, and leaves the firewall be where it never read it" || fail "the probe's clean step: $(cleanunmet "$T/settings-clean-arm.sh") of three cases wrong"
cleancaught() {
	cc_name=$1
	if mutate "$T/settings-clean-arm.sh" "$T/mutant-clean-arm.sh"; then
		[ "$(cleanunmet "$T/mutant-clean-arm.sh")" != 0 ] && pass "clean mutant $cc_name: caught" || fail "clean mutant $cc_name: not caught"
	else
		fail "clean mutant $cc_name: its text is not in the step exactly once"
	fi
}
cleancaught "a stealth mode that could not be put back is said done" << 'EOF'
 || undone="$undone the firewall's stealth mode is not put back as found, $(cat "$base/found-stealth");"
===

EOF
cleancaught "a trust that could not be removed is said done" << 'EOF'
 || undone="$undone the certificate's trust was not removed, and may still be set, or may never have been;"
===

EOF
cleancaught "an image that stays attached is said done" << 'EOF'
 || undone="$undone the image $d is still attached;"
===

EOF
cleancaught "a certificate still in the keychain is said removed" << 'EOF'
	if sudo /usr/bin/security find-certificate -c guard-settings-probe /Library/Keychains/System.keychain > /dev/null 2>&1; then
===
	if false; then
EOF
cleancaught "a failure leaves the status alone" << 'EOF'
		status=1
		echo "clean: NOT DONE
===
		echo "clean: NOT DONE
EOF
cleancaught "the stealth mode is not put back" << 'EOF'
	if [ -s "$base/found-stealth" ]; then
===
	if false; then
EOF
cleancaught "the stealth mode is put back as the opposite" << 'EOF'
--setstealthmode "$(cat "$base/found-stealth")" > /dev/null 2>&1
===
--setstealthmode off > /dev/null 2>&1
EOF
cleancaught "the certificate's trust is not taken away" << 'EOF'
	if [ -e "$cert.pem" ]; then
===
	if false; then
EOF
# The stealth mode is kept as found before the first change, in the step that
# changes it.
grep -n 'found-stealth\|firewall-set' "$settings_guest" | awk -F: '/found-stealth" ;;/ {f = $1} /firewall-set/ {c = $1} END {exit !(f > 0 && c > 0 && f < c)}' && pass "the stealth mode is read and kept before the probe changes it" || fail "the stealth mode is kept after it is changed, or not at all"

done_with
