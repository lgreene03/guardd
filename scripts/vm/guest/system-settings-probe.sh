#!/bin/sh
# Runs inside the guest as admin, with Guard not installed (scripts/vm/
# system-settings-probe.sh). Records what the system's own tools and `eslogger`
# say of the tools that change the machine's settings, as lines "fact: KEY =
# VALUE" in /Users/Shared/settingsprobe/facts: no product code, no judgement,
# and a fact it could not read is said as such. A failure is of the harness
# only ("FAIL: ..."), such as an eslogger that would not start.
#
#   setup    the folders, the stand-in session, the events this eslogger knows
#   usage    for each tool a change of the machine's settings can be made with
#            (socketfilterfw, pfctl, spctl, csrutil, nvram, security,
#            diskutil, dd, asr, newfs_apfs, newfs_hfs, log, xattr, tmutil):
#            whether it is there, its signing identifier and whether Apple's
#            platform signs it, the hash of its usage text and of its manual,
#            and for `security` the shortest beginning of each verb that runs
#            it, since `security` runs the first command whose name begins
#            with the word given
#   events   the extended-attribute events a minute, deleteextattr and
#            setextattr, idle and under a script's ordinary use of `xattr`,
#            and by which programs and for which names
#   devices  whether an open of /dev/disk* or /dev/rdisk* for writing appears,
#            with a disk image attached and a block written to it
#   writers  who writes the firewall's preferences, the trust settings and the
#            log stores when `socketfilterfw`, `security add-trusted-cert` and
#            `log erase` change them: the tool's own process or a daemon that
#            Guard's default mute set keeps muted; and the firewall plist's
#            real name
#   facts    print the facts
#   clean    the stand-ins, the captures, and every setting the probe changed
#
# Benign by construction: reads, a firewall stealth mode set and set back, a
# certificate made for the probe, trusted for the system and removed, a disk
# image of a few megabytes written one block, and the VM's logs erased, which
# is why it runs only in a VM started contained, never on a Mac in daily use.
# Idle windows are PROBE_IDLE_S seconds (120).
# Usage: sh system-settings-probe.sh STEP
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

# The path a host test moves, to run clean-up over stand-ins.
base="${GUARD_PROBE_BASE:-/Users/Shared/settingsprobe}"
guest="$(cd "$(dirname "$0")" && pwd)"
idle="${PROBE_IDLE_S:-120}"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"
cert="$base/probe-cert"
alf_plists="/Library/Preferences/com.apple.alf.plist /Library/Preferences/com.apple.alf"

# tools: each tool and the way its usage is asked for without a change: a
# word, then the arguments, none of which changes anything.
tool_list() {
	cat << 'EOF'
socketfilterfw|/usr/libexec/ApplicationFirewall/socketfilterfw|-h
pfctl|/sbin/pfctl|-h
spctl|/usr/sbin/spctl|-h
csrutil|/usr/bin/csrutil|
nvram|/usr/sbin/nvram|-h
security|/usr/bin/security|-h
diskutil|/usr/sbin/diskutil|
dd|/bin/dd|
asr|/usr/sbin/asr|
newfs_apfs|/sbin/newfs_apfs|
newfs_hfs|/sbin/newfs_hfs|
log|/usr/bin/log|
xattr|/usr/bin/xattr|-h
tmutil|/usr/bin/tmutil|
EOF
}

# sha TEXT: its hash, first twelve characters.
sha() { printf '%s' "$1" | shasum -a 256 | cut -c 1-12; }
# bounded COMMAND...: a command that gives up in five seconds, its input empty.
bounded() { perl -e 'alarm 5; exec @ARGV' "$@" < /dev/null 2>&1; }

case "${1:?setup, usage, events, devices, writers, facts or clean}" in
setup)
	sudo mkdir -p "$base" "$work"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base" "$work"
	: > "$facts"
	: > "$work/runs.txt"
	cp /bin/bash "$agent"
	eslogger --list-events > "$work/events.txt" 2> "$work/events.err" || harness_fail "setup: eslogger --list-events failed: $(head -n 2 "$work/events.err" | tr '\n' ' ')"
	fact setup.macos "$(sw_vers -productVersion) ($(sw_vers -buildVersion))"
	fact setup.eslogger.knows "deleteextattr: $(grep -c -x deleteextattr "$work/events.txt"), setextattr: $(grep -c -x setextattr "$work/events.txt"), open: $(grep -c -x open "$work/events.txt")"
	if pgrep -x guardd > /dev/null; then
		harness_fail "setup: guardd is running, so what the probes read would be Guard's doing"
	fi
	exit "$status"
	;;
usage)
	tool_list | while IFS='|' read -r name path args; do
		if [ ! -x "$path" ]; then
			fact "usage.$name" "not in this macOS ($path)"
			continue
		fi
		sig="$(codesign -dv --verbose=2 "$path" 2>&1)"
		fact "usage.$name.identifier" "$(printf '%s\n' "$sig" | sed -n 's/^Identifier=//p' | head -n 1)"
		fact "usage.$name.platform" "$(printf '%s\n' "$sig" | grep -c 'Platform identifier') platform line(s); authority: $(printf '%s\n' "$sig" | sed -n 's/^Authority=//p' | head -n 1)"
		# dd reads its input if given nothing, so its usage is not asked for.
		if [ "$name" = dd ]; then
			fact "usage.$name.text" "not asked for: dd with no operand reads its input"
		else
			# shellcheck disable=SC2086 # args is a few whole words, or none.
			text="$(bounded "$path" $args)"
			fact "usage.$name.text" "$(printf '%s\n' "$text" | wc -l | tr -d ' ') lines, hash $(sha "$text"); first: $(printf '%s\n' "$text" | head -n 1 | cut -c 1-100)"
		fi
		man="$(man -P cat "$name" 2> /dev/null | col -b)"
		fact "usage.$name.manual" "$(printf '%s\n' "$man" | wc -l | tr -d ' ') lines, hash $(sha "$man")"
	done
	# The verbs of `security` that change what the Mac trusts, and the
	# shortest beginning of each that runs it: security runs the first command
	# whose name begins with the word it is given.
	for verb in add-trusted-cert remove-trusted-cert trust-settings-import user-trust-settings-enable dump-trust-settings verify-cert trust-settings-export; do
		found=""
		i=1
		while [ "$i" -le "${#verb}" ]; do
			prefix=$(printf '%s' "$verb" | cut -c "1-$i")
			first="$(bounded /usr/bin/security "$prefix" -h | head -n 1)"
			case $first in
			*"$verb"*)
				found="$prefix"
				break
				;;
			esac
			i=$((i + 1))
		done
		if [ -n "$found" ]; then
			fact "usage.security.prefix.$verb" "'$found' runs it ($i characters); its usage line: $(bounded /usr/bin/security "$found" -h | head -n 1 | cut -c 1-100)"
		else
			fact "usage.security.prefix.$verb" "no beginning of it ran it: the first line for the whole word was: $(bounded /usr/bin/security "$verb" -h | head -n 1 | cut -c 1-100)"
		fi
	done
	exit "$status"
	;;
events)
	: > "$work/runs.txt"
	mkdir -p "$work/xa"
	n=0
	while [ "$n" -lt 40 ]; do
		: > "$work/xa/f$n"
		n=$((n + 1))
	done
	cap_start events deleteextattr setextattr
	t0="$(date +%s)"
	sleep "$idle"
	t1="$(date +%s)"
	# A script's ordinary use of the tool and of programs that set attributes
	# beside it: a download's quarantine mark set and cleared, a copy of a
	# folder, an archive taken out, a clearing of every attribute.
	t2="$(date +%s)"
	run_as user xattr-use 120 /bin/sh -c "
		cd '$work/xa' || exit 1
		for f in f*; do /usr/bin/xattr -w com.apple.quarantine '0081;00000000;Probe;' \"\$f\"; done
		for f in f*; do /usr/bin/xattr -d com.apple.quarantine \"\$f\"; done
		for f in f*; do /usr/bin/xattr -w com.guard.probe x \"\$f\"; done
		/usr/bin/xattr -c f1 f2 f3
		cp -R '$work/xa' '$work/xa-copy'
		/usr/bin/tar -cf '$work/xa.tar' f1 f2 f3 && mkdir -p '$work/xa-tar' && /usr/bin/tar -xf '$work/xa.tar' -C '$work/xa-tar'
		rm -r -f '$work/xa-copy' '$work/xa-tar'
	"
	t3="$(date +%s)"
	cap_stop events
	cap="$work/events.scrubbed.jsonl"
	q rate "$cap" events.idle "$t0" "$t1" deleteextattr setextattr
	q rate "$cap" events.use "$t2" "$t3" deleteextattr setextattr
	q events "$cap" events deleteextattr setextattr
	qf by "$cap" events deleteextattr extattr
	qf by "$cap" events setextattr extattr
	qf flat "$cap" events deleteextattr 2
	fact events.note "eslogger subscribes to the notify forms, so a message's deadline is not what an authorisation client has; guardd's timing line has the queue. The two counts are of this guest's idle and of one script's use, not of a Mac in daily use (unverified)"
	exit "$status"
	;;
devices)
	: > "$work/runs.txt"
	img="$work/dev.dmg"
	rm -f "$img"
	hdiutil create -size 6m -fs HFS+ -volname GuardSettingsDev -ov "$img" > "$work/create.out" 2>&1 || {
		fact devices.image "could not be made: $(tr '\n' ' ' < "$work/create.out" | cut -c 1-200)"
		exit "$status"
	}
	attach="$(hdiutil attach -nomount -nobrowse "$img" 2> "$work/attach.err")"
	dev="$(printf '%s\n' "$attach" | awk 'NR == 1 {print $1}')"
	if [ -z "$dev" ]; then
		fact devices.attach "failed: $(tr '\n' ' ' < "$work/attach.err" | cut -c 1-200)"
		exit "$status"
	fi
	raw="/dev/r${dev#/dev/}"
	fact devices.nodes "$(ls -l "$dev" "$raw" 2> /dev/null | awk '{print $1, $3, $4, $NF}' | tr '\n' ';')"
	cap_start devices open
	run_as user dd-account 20 /bin/dd if=/dev/zero "of=$raw" bs=512 count=1
	run_as root dd-root 20 /bin/dd if=/dev/zero "of=$raw" bs=512 count=1
	run_as root dd-block 20 /bin/dd if=/dev/zero "of=$dev" bs=512 count=1
	cap_stop devices
	hdiutil detach "$dev" -force > /dev/null 2>&1
	fact devices.dd-account "$(tr '\n' ' ' < "$work/run-dd-account.out" | cut -c 1-160)"
	fact devices.dd-root "$(tr '\n' ' ' < "$work/run-dd-root.out" | cut -c 1-160)"
	fact devices.dd-block "$(tr '\n' ' ' < "$work/run-dd-block.out" | cut -c 1-160)"
	qf writes "$work/devices.scrubbed.jsonl" devices /dev/
	exit "$status"
	;;
writers)
	for f in $alf_plists; do
		fact "writers.firewall.file" "$f: $(ls -ld "$f" 2> /dev/null | awk '{print $1, $3}' || true)$([ -e "$f" ] || echo absent)"
	done
	fact writers.firewall.names "files in /Library/Preferences whose name holds alf: $(ls /Library/Preferences 2> /dev/null | grep -i alf | tr '\n' ' ')"
	fact writers.firewall.strings "$(strings /usr/libexec/ApplicationFirewall/socketfilterfw 2> /dev/null | grep -i -E 'plist|Preferences' | head -n 4 | tr '\n' ';')"
	openssl req -x509 -newkey rsa:2048 -nodes -keyout "$cert.key" -out "$cert.pem" -subj "/CN=guard-settings-probe" -days 1 > /dev/null 2>&1 || harness_fail "writers: the probe's certificate could not be made"
	: > "$work/runs.txt"
	cap_start writers create rename unlink write close setattrlist
	mode="$(sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode 2>&1 | tr '\n' ' ')"
	fact writers.firewall.stealth-before "$mode"
	# As found, kept before anything is changed, so that clean, run after an
	# interruption too, puts it back.
	case $mode in *"is on"* | *enabled*) echo on > "$base/found-stealth" ;; *) echo off > "$base/found-stealth" ;; esac
	case $mode in *"is on"* | *enabled*) other=off back=on ;; *) other=on back=off ;; esac
	run_as root firewall-set 20 /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode "$other"
	sleep 2
	run_as root firewall-back 20 /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode "$back"
	sleep 2
	run_as root trust-add 40 /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$cert.pem"
	sleep 2
	run_as root trust-remove 40 /usr/bin/security remove-trusted-cert -d "$cert.pem"
	sleep 2
	sudo /usr/bin/security delete-certificate -c guard-settings-probe /Library/Keychains/System.keychain > /dev/null 2>&1
	run_as root log-erase 60 /usr/bin/log erase
	sleep 3
	cap_stop writers
	cap="$work/writers.scrubbed.jsonl"
	while IFS='|' read -r label _ _ _ code; do
		fact "writers.$label.said" "$(tr '\n' ' ' < "$work/run-$label.out" | cut -c 1-160) (exit $code)"
	done < "$work/runs.txt"
	q paths "$cap" writers.firewall "Library/Preferences/com.apple.alf"
	q paths "$cap" writers.trust "Trust Settings"
	q paths "$cap" writers.logs "/private/var/db/diagnostics"
	q paths "$cap" writers.logs-var "/private/var/log"
	q paths "$cap" writers.uuidtext "/private/var/db/uuidtext"
	fact writers.note "each path's events are listed in order with the program that made them: a daemon such as cfprefsd, trustd, securityd or logd in that list, and none of the tool's own, is a write made for the tool, which Guard's default mute set may keep out of its sight"
	exit "$status"
	;;
facts)
	cat "$facts"
	;;
clean)
	pkill -f "$base/" 2> /dev/null
	undone=""
	for d in $(hdiutil info 2> /dev/null | awk '/GuardSettingsDev/ {found = 1} found && /^\/dev\/disk/ {print $1; found = 0}'); do
		hdiutil detach "$d" -force > /dev/null 2>&1 || undone="$undone the image $d is still attached;"
	done
	# The firewall's stealth mode as it was found, if the probe got as far as
	# reading it, and the certificate's trust taken away before the
	# certificate is. What `log erase` erased cannot be put back, and the
	# header says it is erased. A restore that fails is said, with a failing
	# exit, and never reported as done; a certificate that is not there
	# afterwards is gone, whatever the delete said.
	if [ -s "$base/found-stealth" ]; then
		sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode "$(cat "$base/found-stealth")" > /dev/null 2>&1 || undone="$undone the firewall's stealth mode is not put back as found, $(cat "$base/found-stealth");"
	fi
	if [ -e "$cert.pem" ]; then
		sudo /usr/bin/security remove-trusted-cert -d "$cert.pem" > /dev/null 2>&1 || undone="$undone the certificate's trust was not removed, and may still be set, or may never have been;"
	fi
	sudo /usr/bin/security delete-certificate -c guard-settings-probe /Library/Keychains/System.keychain > /dev/null 2>&1
	if sudo /usr/bin/security find-certificate -c guard-settings-probe /Library/Keychains/System.keychain > /dev/null 2>&1; then
		undone="$undone the probe's certificate is still in the System keychain;"
	fi
	if [ -n "$undone" ]; then
		status=1
		echo "clean: NOT DONE:$undone remove or put back by hand, or run this step again; the facts are in $facts"
	else
		echo "clean: the stand-ins are stopped, the probe's certificate, its trust and its image are removed, and the firewall's stealth mode is put back as found; the facts are in $facts"
	fi
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
