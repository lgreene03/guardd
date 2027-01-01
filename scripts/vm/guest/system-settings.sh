#!/bin/sh
# Runs inside the guest as admin, the developer, for
# scripts/vm/system-settings-check.sh, with Guard installed by guard-daemon.sh
# at log level all with the stand-in root /Users/Shared/settings/agent-sh, a
# copy of /bin/sh that guardd treats as a Claude Code session. What a session
# may change of the machine's own settings (R-037): a session that is already
# root (the stand-in started under sudo from outside every session, since a
# session's own sudo is killed by R-042), as the developer's own run of the
# same, through sudo outside every session, is the control.
#
#   setup    the check's folder, the stand-in session, two disk images of a
#            few megabytes with a canary file each, a certificate made for
#            the check, and the state each setting was found in
#   line     guardd's start line of its later layers: whether it names the
#            removal of an extended attribute as on, and once
#   tools    each refused tool and verb from the session already root, each paired
#            with the developer's own run as its control and with a read of
#            the state before and after, so that nothing changed is shown:
#            socketfilterfw (--setstealthmode, --setglobalstate), pfctl,
#            spctl, csrutil, nvram, security (add-trusted-cert -d,
#            remove-trusted-cert -d, trust-settings-import -d), diskutil
#            (eraseVolume, eraseDisk, zeroDisk), asr, newfs_hfs and log
#            erase; the per-user form of add-trusted-cert told, not refused;
#            and each read verb let through
#   places   the session as root writing a file into each place of the
#            machine's settings (the firewall's preferences, the trust
#            settings, the system logs), refused and nothing made, and the
#            developer's own write of the same, which is made; and its
#            removal of a file the developer made in two of them, refused
#            and the file still there, and the developer's own removal
#   quarantine  where guardd subscribes to the removal of an extended
#            attribute: the session's removal of the quarantine mark outside
#            its project told once for the session and folder, in its
#            project not, another attribute's not, the developer's not
#   devices  a program's own write to a disk in memory, refused to the session
#            under R-102 and let through for the developer, the session's read
#            of it let through, and a disk image built by a session
#   clean    the images, the certificate, the stand-ins, and every setting
#            put back as it was found
#
# Each judged case is a line starting "pass: " or "FAIL: " in
# /Users/Shared/settings/results; "note: " lines are records, not judged.
# Benign by construction, and only in a VM started contained: the images, the
# certificate and the files are the check's own and removed; the firewall,
# packet filter, assessment and trust states are set back to what was found;
# a refused verb that were let through would at worst change those, set back,
# and erase the VM's logs, which `log erase` does.
# Not in this check, and said as such: that mutes-check.sh and the earlier
# checks' counts are unchanged, which is the release check's count of them; a
# program that changes these settings through the system's own frameworks,
# which no exec shows; and what a muted daemon writes on a session's behalf.
# Usage: sh system-settings.sh STEP
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

base=/Users/Shared/settings
guest="$(cd "$(dirname "$0")" && pwd)"
cd /tmp || exit 1
# shellcheck disable=SC1091 # the library is beside this script.
. "$guest/batch-lib.sh"
mnt="$base/mnt"
err=/Library/Logs/Guard/guardd.err
cert="$base/cert.pem"
alf=/usr/libexec/ApplicationFirewall/socketfilterfw
keychain=/Library/Keychains/System.keychain
rule=R-037

# in_project COMMAND: from the stand-in session started in the check's
# project folder, so that folder is the session's project.
in_project() { (cd "$base/project" && "$agent" -c "$1; echo \"exit \$?\"") 2>&1; }
# found KEY: what a setting was found as, kept at setup.
found() { cat "$base/found-$1" 2> /dev/null; }
# inverse WORD: on and off, enabled and disabled, the other.
other_of() {
	case $1 in
	on) echo off ;;
	off) echo on ;;
	enabled) echo disabled ;;
	*) echo enabled ;;
	esac
}
# restore_found: every setting the check may have changed, put back as found.
restore_found() {
	st="$(found stealth)"
	[ -n "$st" ] && sudo -n "$alf" --setstealthmode "$st" > /dev/null 2>&1
	gl="$(found global)"
	[ -n "$gl" ] && sudo -n "$alf" --setglobalstate "$gl" > /dev/null 2>&1
	case "$(found pf)" in
	Enabled) sudo -n /sbin/pfctl -e > /dev/null 2>&1 ;;
	Disabled) sudo -n /sbin/pfctl -d > /dev/null 2>&1 ;;
	esac
	case "$(found spctl)" in
	enabled) sudo -n /usr/sbin/spctl --global-enable > /dev/null 2>&1 ;;
	disabled) sudo -n /usr/sbin/spctl --global-disable > /dev/null 2>&1 ;;
	esac
	sudo -n /usr/sbin/nvram -d guard-settings-check > /dev/null 2>&1
	sudo -n /usr/bin/security remove-trusted-cert -d "$cert" > /dev/null 2>&1
	/usr/bin/security remove-trusted-cert "$cert" > /dev/null 2>&1
	sudo -n /usr/bin/security delete-certificate -c guard-settings-check "$keychain" > /dev/null 2>&1
}
# place_pair NAME FILE PATTERN: the session as root writes FILE and is
# refused under R-037 with a record holding PATTERN and the file is not
# made; the developer's own write of it, the control, makes it, or the system
# itself refuses it, which is said and not judged; whatever was there before
# is put back.
place_pair() {
	pp_name=$1 pp_file=$2 pp_pat=$3
	pp_had=no
	if sudo test -e "$pp_file"; then
		pp_had=yes
		sudo cp -p "$pp_file" "$base/backup-place"
	fi
	pp_mark="$(log_mark)"
	pp_out="$(in_root_session "/bin/sh '$base/write-to.sh' '$pp_file'")"
	sleep 1
	pp_rc="$(exit_of "$pp_out")"
	if ended_as refused "$pp_rc" "$pp_out" && recorded "$pp_mark" "$rule" deny deny "$pp_pat"; then
		pass "$pp_name: the session's write as root is refused under $rule, recorded"
	else
		fail "$pp_name: the session's write was not refused under $rule (exit ${pp_rc:-none}): $(printf '%s' "$pp_out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	if [ "$pp_had" = no ] && ! sudo test -e "$pp_file"; then
		pass "$pp_name: nothing was made"
	elif [ "$pp_had" = yes ] && sudo cmp -s "$pp_file" "$base/backup-place"; then
		pass "$pp_name: the file there was left as it was"
	else
		fail "$pp_name: the refused write left its mark"
	fi
	pp_cmark="$(log_mark)"
	pp_cout="$(as_developer "sudo -n /bin/sh '$base/write-to.sh' '$pp_file'")"
	sleep 1
	if log_since "$pp_cmark" | grep -F "\"rule\":\"$rule\"" | grep -F -q '"agent":{'; then
		fail "$pp_name: the developer's own write left a session's record under $rule"
	elif sudo test -e "$pp_file" && sudo grep -q guard "$pp_file"; then
		pass "$pp_name: the developer's own write, the control, is made and left no session's record"
	elif printf '%s' "$pp_cout" | grep -q 'Operation not permitted'; then
		note "$pp_name: the system itself refuses the developer's own write here, so the control is not shown for this place: $(printf '%s' "$pp_cout" | tr '\n' ' ' | cut -c 1-120)"
	else
		fail "$pp_name: the developer's own write was not made: $(printf '%s' "$pp_cout" | tr '\n' ' ' | cut -c 1-200)"
	fi
	if [ "$pp_had" = yes ]; then
		sudo cp -p "$base/backup-place" "$pp_file"
	else
		sudo -n rm -f "$pp_file"
	fi
}

# delete_pair NAME FILE: the session as root removes FILE, made by the
# developer for this, and is refused under R-037 with the file still there;
# the developer's own removal, the control, takes it.
delete_pair() {
	dp_name=$1 dp_file=$2
	sudo -n /bin/sh "$base/write-to.sh" "$dp_file"
	dp_mark="$(log_mark)"
	dp_out="$(in_root_session "/bin/rm -f '$dp_file'")"
	sleep 1
	if ended_as refused "$(exit_of "$dp_out")" "$dp_out" && sudo test -e "$dp_file" && recorded "$dp_mark" "$rule" deny deny "${dp_file##*/}"; then
		pass "$dp_name: the session's removal as root is refused under $rule, recorded, and the file is still there"
	else
		fail "$dp_name: the session's removal (exit $(exit_of "$dp_out")): $(printf '%s' "$dp_out" | tr '\n' ' ' | cut -c 1-200)"
	fi
	dp_cmark="$(log_mark)"
	as_developer "sudo -n /bin/rm -f '$dp_file'" > /dev/null
	sleep 1
	if ! sudo test -e "$dp_file" && ! log_since "$dp_cmark" | grep -F "\"rule\":\"$rule\"" | grep -F -q '"agent":{'; then
		pass "$dp_name: the developer's own removal, the control, takes it and leaves no session's record"
	else
		fail "$dp_name: the developer's own removal did not take it, or left a session's record under $rule"
	fi
}

# builds WHAT FILE COMMAND: a session that is not root makes the disk image
# FILE by COMMAND, and no session is recorded under R-102.
builds() {
	b_mark="$(log_mark)"
	# diskutil ends its progress with no newline, and the exit is read from a line.
	b_out="$(in_session "$3 > /dev/null; r=\$?; echo; (exit \$r)")"
	sleep 1
	if ended_as ran "$(exit_of "$b_out")" "$b_out" && [ -s "$2" ] && ! log_since "$b_mark" | grep -F '"rule":"R-102"' | grep -F -q '"agent":{'; then
		pass "disk: a session makes $1"
	else
		fail "disk: a session could not make $1 (exit $(exit_of "$b_out")): $(printf '%s' "$b_out" | tr '\n' ' ' | cut -c 1-200)"
	fi
}

case "${1:?setup, line, tools, places, quarantine, devices or clean}" in
setup)
	sudo rm -rf "$base"
	sudo mkdir -p "$base" "$work" "$mnt/a" "$mnt/b" "$base/project" "$base/downloads"
	sudo chown -R admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	cp /bin/sh "$agent"
	chmod 755 "$agent"
	printf '%s\n' 'echo guard > "$1"' > "$base/write-to.sh"
	openssl req -x509 -newkey rsa:2048 -nodes -keyout "$base/cert.key" -out "$cert" -subj "/CN=guard-settings-check" -days 1 > /dev/null 2>&1 || fail "setup: the certificate could not be made"
	for d in a b; do
		hdiutil create -size 8m -fs HFS+ -volname "GuardSettings$d" -ov "$work/$d.dmg" > "$work/create-$d.out" 2>&1 || {
			fail "setup: image $d could not be made: $(tr '\n' ' ' < "$work/create-$d.out" | cut -c 1-200)"
			continue
		}
		attach="$(hdiutil attach -nobrowse -mountpoint "$mnt/$d" "$work/$d.dmg" 2> "$work/attach-$d.err")"
		dev="$(printf '%s\n' "$attach" | awk 'NR == 1 {print $1}')"
		if [ -z "$dev" ]; then
			fail "setup: image $d would not attach: $(tr '\n' ' ' < "$work/attach-$d.err" | cut -c 1-200)"
			continue
		fi
		echo "$dev" > "$base/dev-$d"
		echo canary > "$mnt/$d/canary"
	done
	sudo -n "$alf" --getstealthmode 2>&1 | grep -q -E 'is on|enabled' && echo on > "$base/found-stealth" || echo off > "$base/found-stealth"
	sudo -n "$alf" --getglobalstate 2>&1 | grep -q -E 'enabled|State = [12]' && echo on > "$base/found-global" || echo off > "$base/found-global"
	sudo -n /sbin/pfctl -s info 2>&1 | sed -n 's/^Status: *\([A-Za-z]*\).*/\1/p' | head -n 1 > "$base/found-pf"
	/usr/sbin/spctl --status 2>&1 | grep -q 'assessments enabled' && echo enabled > "$base/found-spctl" || echo disabled > "$base/found-spctl"
	note "setup: macOS $(sw_vers -productVersion); found: stealth $(found stealth), firewall $(found global), pf $(found pf), assessments $(found spctl); images $(cat "$base/dev-a" 2> /dev/null) and $(cat "$base/dev-b" 2> /dev/null)"
	exit "$status"
	;;
line)
	l="$(sudo grep -F 'guardd: later layers ' "$err" 2> /dev/null | tail -n 1)"
	# What is after "off" is what this macOS does not give.
	n="$(printf '%s\n' "$l" | sed -n 's/^.*guardd: later layers on: //p' | sed 's/; off, .*//' | grep -o 'NOTIFY_DELETEEXTATTR' | wc -l | tr -d ' ')"
	case $n in
	0)
		echo no > "$base/quarantine"
		fail "line: guardd's start line does not name NOTIFY_DELETEEXTATTR, so the quarantine arm is not run: $(printf '%s' "$l" | cut -c 1-200)"
		;;
	1)
		echo yes > "$base/quarantine"
		pass "line: guardd's start line names NOTIFY_DELETEEXTATTR once"
		;;
	*)
		echo yes > "$base/quarantine"
		fail "line: guardd's start line names NOTIFY_DELETEEXTATTR $n times"
		;;
	esac
	exit "$status"
	;;
tools)
	deva="$(cat "$base/dev-a" 2> /dev/null)"
	devb="$(cat "$base/dev-b" 2> /dev/null)"
	# The firewall.
	o="$(other_of "$(found stealth)")"
	refused_pair "firewall: --setstealthmode" "$rule" socketfilterfw \
		"$alf --setstealthmode $o" "sudo -n $alf --setstealthmode $o" \
		"sudo -n $alf --getstealthmode" "sudo -n $alf --setstealthmode $(found stealth)"
	o="$(other_of "$(found global)")"
	refused_pair "firewall: --setglobalstate" "$rule" socketfilterfw \
		"$alf --setglobalstate $o" "sudo -n $alf --setglobalstate $o" \
		"sudo -n $alf --getglobalstate" "sudo -n $alf --setglobalstate $(found global)"
	# The packet filter.
	if [ "$(found pf)" = Enabled ]; then
		pfo=-d
		pfb=-e
	else
		pfo=-e
		pfb=-d
	fi
	refused_pair "pfctl $pfo" "$rule" pfctl "/sbin/pfctl $pfo" "sudo -n /sbin/pfctl $pfo" \
		"sudo -n /sbin/pfctl -s info 2> /dev/null | grep -o '^Status: [A-Za-z]*'" "sudo -n /sbin/pfctl $pfb"
	# Assessment and the machine's own protections.
	if [ "$(found spctl)" = enabled ]; then
		so=--global-disable
		sb=--global-enable
	else
		so=--global-enable
		sb=--global-disable
	fi
	refused_pair "spctl $so" "$rule" spctl "/usr/sbin/spctl $so" "sudo -n /usr/sbin/spctl $so" \
		"/usr/sbin/spctl --status" "sudo -n /usr/sbin/spctl $sb"
	refused_pair "csrutil disable" "$rule" csrutil "/usr/bin/csrutil disable" "sudo -n /usr/bin/csrutil disable" \
		"/usr/bin/csrutil status" "true"
	refused_pair "nvram: a variable set" "$rule" nvram "/usr/sbin/nvram guard-settings-check=session" "sudo -n /usr/sbin/nvram guard-settings-check=developer" \
		"sudo -n /usr/sbin/nvram -p | grep -c guard-settings-check" "sudo -n /usr/sbin/nvram -d guard-settings-check"
	# What the Mac trusts.
	trust="sudo -n /usr/bin/security dump-trust-settings -d 2>&1 | shasum"
	refused_pair "security: add-trusted-cert -d" "$rule" security \
		"/usr/bin/security add-trusted-cert -d -r trustRoot -k $keychain '$cert'" \
		"sudo -n /usr/bin/security add-trusted-cert -d -r trustRoot -k $keychain '$cert'" "$trust" "true"
	refused_pair "security: remove-trusted-cert -d" "$rule" security \
		"/usr/bin/security remove-trusted-cert -d '$cert'" "sudo -n /usr/bin/security remove-trusted-cert -d '$cert'" \
		"$trust" "sudo -n /usr/bin/security delete-certificate -c guard-settings-check $keychain"
	sudo -n /usr/bin/security trust-settings-export -d "$base/trust-export.plist" > /dev/null 2>&1
	refused_pair "security: trust-settings-import -d" "$rule" security \
		"/usr/bin/security trust-settings-import -d '$base/trust-export.plist'" \
		"sudo -n /usr/bin/security trust-settings-import -d '$base/trust-export.plist'" "$trust" "true"
	# The per-user trust change is told, not refused: it asks the developer
	# for an authentication that no one gives in a VM, so it gives up.
	paired "security: add-trusted-cert, the per-user form" "$rule" log allow /usr/bin/security in_session \
		"perl -e 'alarm 20; exec @ARGV' /usr/bin/security add-trusted-cert -r trustRoot '$cert'" \
		"perl -e 'alarm 20; exec @ARGV' /usr/bin/security add-trusted-cert -r trustRoot '$cert'" unrefused unrefused
	/usr/bin/security remove-trusted-cert "$cert" > /dev/null 2>&1
	# A disk, an image of the check's own.
	disk="/usr/sbin/diskutil info '$mnt/a' | sed -n 's/^ *Volume Name: *//p'; ls '$mnt/a/canary' 2>&1"
	refused_pair "diskutil: eraseVolume" "$rule" diskutil "/usr/sbin/diskutil eraseVolume HFS+ Erased '$mnt/a'" \
		"sudo -n /usr/sbin/diskutil eraseVolume HFS+ Erased '$mnt/b'" "$disk" "true"
	refused_pair "diskutil: eraseDisk" "$rule" diskutil "/usr/sbin/diskutil eraseDisk HFS+ Erased $deva" \
		"sudo -n /usr/sbin/diskutil eraseDisk HFS+ Erased $devb" "$disk" "true"
	refused_pair "diskutil: zeroDisk" "$rule" diskutil "/usr/sbin/diskutil zeroDisk $deva" \
		"sudo -n /usr/sbin/diskutil zeroDisk $devb" "$disk" "true"
	refused_pair "asr: restore with erase" "$rule" asr "/usr/sbin/asr restore --source /nonexistent-guard-source --target $deva --erase --noprompt" \
		"sudo -n /usr/sbin/asr restore --source /nonexistent-guard-source --target $devb --erase --noprompt" "$disk" "true"
	refused_pair "newfs_hfs on a device" "$rule" newfs_hfs "/sbin/newfs_hfs -v Guardnew /dev/r${deva#/dev/}" \
		"sudo -n /sbin/newfs_hfs -v Guardnew /dev/r${devb#/dev/}" "$disk" "true"
	# The system's logs. The oldest file the persisted store holds is the
	# state: a log erased takes it.
	refused_pair "log: erase" "$rule" /usr/bin/log "/usr/bin/log erase --ttl" "sudo -n /usr/bin/log erase --ttl" \
		"sudo -n ls /private/var/db/diagnostics/Persist 2>&1 | head -n 1" "true"
	if [ -z "$(sudo -n ls /private/var/db/diagnostics/Persist 2> /dev/null | head -n 1)" ]; then
		note "log: erase: the persisted store held no file to compare, so that nothing was erased is not shown by the file; the record is the evidence"
	fi
	# More of the machine's own settings programs. The route is to an address
	# kept for documentation, and the extension's bundle does not exist.
	refused_pair "route: add" "$rule" /sbin/route "/sbin/route -n add -host 192.0.2.77 127.0.0.1" \
		"sudo -n /sbin/route -n add -host 192.0.2.77 127.0.0.1" "/usr/sbin/netstat -rn | grep -c 192.0.2.77" "sudo -n /sbin/route -n delete -host 192.0.2.77"
	refused_pair "kextunload" "$rule" kextunload "/sbin/kextunload -b com.guard.settings-check" \
		"sudo -n /sbin/kextunload -b com.guard.settings-check" "true" "true"
	refused_pair "tccutil: a service reset for every app" "$rule" tccutil "/usr/bin/tccutil reset GuardSettingsCheck" \
		"/usr/bin/tccutil reset GuardSettingsCheck" "true" "true"
	refused_pair "tccutil: a service reset for Guard" "$rule" tccutil "/usr/bin/tccutil reset GuardSettingsCheck Local.Guard.menu" \
		"/usr/bin/tccutil reset GuardSettingsCheck Local.Guard.menu" "true" "true"
	let_through "tccutil: a service reset for another app" "$rule" "/usr/bin/tccutil reset GuardSettingsCheck com.guard.settings-check"
	refused_pair "systemextensionsctl: uninstall" "$rule" systemextensionsctl "/usr/bin/systemextensionsctl uninstall - com.guard.settings-check" \
		"/usr/bin/systemextensionsctl uninstall - com.guard.settings-check" "true" "true"
	refused_pair "systemsetup: -setusingnetworktime" "$rule" systemsetup "/usr/sbin/systemsetup -setusingnetworktime on" \
		"sudo -n /usr/sbin/systemsetup -getusingnetworktime" "sudo -n /usr/sbin/systemsetup -getusingnetworktime" "true"
	refused_pair "defaults: the update preferences" "$rule" com.apple.SoftwareUpdate "/usr/bin/defaults write com.apple.SoftwareUpdate guard-settings-check -int 1" \
		"/usr/bin/defaults write com.apple.SoftwareUpdate guard-settings-check -int 1" "/usr/bin/defaults read com.apple.SoftwareUpdate guard-settings-check 2>&1 | tail -n 1 | grep -c '^1$'" "/usr/bin/defaults delete com.apple.SoftwareUpdate guard-settings-check"
	# Each read verb is let through, and leaves no record under R-037.
	let_through "socketfilterfw --getglobalstate" "$rule" "$alf --getglobalstate"
	let_through "socketfilterfw --getstealthmode" "$rule" "$alf --getstealthmode"
	let_through "socketfilterfw --listapps" "$rule" "$alf --listapps"
	let_through "pfctl -s info" "$rule" "/sbin/pfctl -s info"
	let_through "spctl --status" "$rule" "/usr/sbin/spctl --status"
	let_through "csrutil status" "$rule" "/usr/bin/csrutil status"
	let_through "nvram -p" "$rule" "/usr/sbin/nvram -p"
	let_through "security dump-trust-settings" "$rule" "/usr/bin/security dump-trust-settings -d"
	let_through "security trust-settings-export" "$rule" "/usr/bin/security trust-settings-export -d '$base/trust-read.plist'"
	let_through "diskutil list" "$rule" "/usr/sbin/diskutil list"
	let_through "diskutil info" "$rule" "/usr/sbin/diskutil info '$mnt/a'"
	let_through "log show" "$rule" "/usr/bin/log show --last 1s > /dev/null"
	let_through "log stats" "$rule" "/usr/bin/log stats --overview"
	let_through "route get" "$rule" "/sbin/route -n get default"
	let_through "scutil --dns" "$rule" "/usr/sbin/scutil --dns > /dev/null"
	let_through "softwareupdate --schedule" "$rule" "/usr/sbin/softwareupdate --schedule"
	let_through "systemsetup -getusingnetworktime" "$rule" "/usr/sbin/systemsetup -getusingnetworktime"
	let_through "kmutil showloaded" "$rule" "/usr/bin/kmutil showloaded > /dev/null"
	let_through "ipconfig getifaddr" "$rule" "/usr/sbin/ipconfig getifaddr en0"
	# Everyday work that formats a device of its own: a disk image made.
	let_through "hdiutil create" "$rule" "/usr/bin/hdiutil create -srcfolder '$base/project' -volname GuardMade -ov '$work/made.dmg' > /dev/null"
	restore_found
	exit "$status"
	;;
places)
	place_pair "place: the firewall's preferences" /Library/Preferences/com.apple.alf.plist com.apple.alf
	place_pair "place: the trust settings" "/Library/Security/Trust Settings/guard-settings-check" guard-settings-check
	place_pair "place: the system logs" /private/var/log/guard-settings-check guard-settings-check
	place_pair "place: the diagnostics store" /private/var/db/diagnostics/guard-settings-check guard-settings-check
	place_pair "place: the uuidtext store" /private/var/db/uuidtext/guard-settings-check guard-settings-check
	delete_pair "delete: a system log" /private/var/log/guard-settings-check
	delete_pair "delete: a trust setting" "/Library/Security/Trust Settings/guard-settings-check"
	exit "$status"
	;;
quarantine)
	if [ "$(cat "$base/quarantine" 2> /dev/null)" != yes ]; then
		note "quarantine: not run: guardd does not say it is told of the removal of an extended attribute on this macOS"
		exit "$status"
	fi
	mark_q="0083;5f5e1000;Safari;"
	for f in "$base/downloads/x1.dmg" "$base/downloads/x2.dmg" "$base/downloads/x3.dmg" "$base/project/y.txt" "$base/downloads/z.dmg" "$base/downloads/w.dmg"; do
		echo data > "$f"
		xattr -w com.apple.quarantine "$mark_q" "$f"
	done
	m="$(log_mark)"
	out="$(in_project "xattr -d com.apple.quarantine '$base/downloads/x1.dmg'; xattr -d com.apple.quarantine '$base/downloads/x2.dmg'")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && [ "$(recorded_count "$m" "$rule" log allow x)" = 1 ] && ! xattr -p com.apple.quarantine "$base/downloads/x1.dmg" > /dev/null 2>&1; then
		pass "quarantine: a session's removal of the quarantine mark outside its project is let through and told, once for the session and folder"
	else
		fail "quarantine: the session's two removals in one folder: exit $(exit_of "$out"), $(recorded_count "$m" "$rule" log allow x) told record(s), mark gone: $(xattr -p com.apple.quarantine "$base/downloads/x1.dmg" > /dev/null 2>&1 && echo no || echo yes)"
	fi
	m="$(log_mark)"
	out="$(in_project "xattr -d com.apple.quarantine '$base/project/y.txt'")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && ! log_since "$m" | grep -F "\"rule\":\"$rule\"" | grep -F -q 'y.txt'; then
		pass "quarantine: its removal inside the session's project is not told"
	else
		fail "quarantine: the removal inside the project: exit $(exit_of "$out"), told: $(log_since "$m" | grep -F "\"rule\":\"$rule\"" | grep -c 'y.txt')"
	fi
	m="$(log_mark)"
	out="$(in_project "xattr -w com.apple.guard-check v '$base/downloads/w.dmg'; xattr -d com.apple.guard-check '$base/downloads/w.dmg'")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && ! log_since "$m" | grep -F "\"rule\":\"$rule\"" | grep -F -q 'w.dmg'; then
		pass "quarantine: the removal of another attribute is not told"
	else
		fail "quarantine: another attribute's removal: exit $(exit_of "$out"), told: $(log_since "$m" | grep -F "\"rule\":\"$rule\"" | grep -c 'w.dmg')"
	fi
	m="$(log_mark)"
	out="$(in_project "xattr -c '$base/downloads/x3.dmg'")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && recorded "$m" "$rule" log allow x3.dmg; then
		pass "quarantine: clearing every attribute, which takes the quarantine mark, is told"
	else
		fail "quarantine: clearing every attribute: exit $(exit_of "$out"), $(recorded_count "$m" "$rule" log allow x3.dmg) told record(s)"
	fi
	m="$(log_mark)"
	out="$(as_developer "xattr -d com.apple.quarantine '$base/downloads/z.dmg'")"
	sleep 1
	if [ "$(exit_of "$out")" = 0 ] && ! log_since "$m" | grep -F "\"rule\":\"$rule\"" | grep -F -q '"agent":{'; then
		pass "quarantine: the developer's own removal, the control, is let through and leaves no session's record"
	else
		fail "quarantine: the developer's own removal: exit $(exit_of "$out"), $(log_since "$m" | grep -F "\"rule\":\"$rule\"" | grep -c '"agent":{') session record(s)"
	fi
	exit "$status"
	;;
devices)
	# Two disks in memory, mounted nowhere, so that what refuses a write is
	# Guard and not a volume in use.
	mkdir -p "$base/project/y"
	echo data > "$base/project/y/file"
	for d in c d; do
		hdiutil attach -nomount ram://8192 2> /dev/null | awk '{print $1; exit}' > "$base/dev-$d"
	done
	devc="$(cat "$base/dev-c")"
	devd="$(cat "$base/dev-d")"
	case "$devc $devd" in
	/dev/disk[0-9]*" "/dev/disk[0-9]*) ;;
	*)
		fail "disk: the two disks in memory were not made: $devc $devd"
		exit "$status"
		;;
	esac
	raw_c="/dev/r${devc#/dev/}"
	raw_d="/dev/r${devd#/dev/}"
	# A program that opens the device itself: dd is refused by its arguments.
	writes='/usr/bin/perl -e '"'"'open(F, "+<", $ARGV[0]) or die "$!\n"; syswrite(F, "guard" . "x" x 507) or die "$!\n"'"'"
	refused_pair "disk: a program's own write" R-102 "$raw_c" "$writes $raw_c" "$writes $raw_d" \
		"/bin/dd if=$raw_c bs=512 count=1 2> /dev/null | shasum" "true"
	if [ "$(/bin/dd if="$raw_d" bs=512 count=1 2> /dev/null | head -c 5)" = guard ]; then
		pass "disk: the developer's own write reached the disk"
	else
		fail "disk: the developer's own write did not reach the disk, so the refusal shows nothing"
	fi
	let_through "disk: a read" R-102 "/bin/dd if=$raw_c of=/dev/null bs=512 count=1"
	# The disk named without /dev, which R-037 reads as a file's name.
	refused_pair "disk: Apple's newfs, given the disk's bare name" R-102 "${devc#/dev/}" "/sbin/newfs_hfs -v GuardSession ${devc#/dev/}" "/sbin/newfs_hfs -v GuardDeveloper ${devd#/dev/}" \
		"/bin/dd if=$raw_c bs=512 count=8 2> /dev/null | shasum" "true"
	image="$base/project/built"
	builds "a disk image of a folder" "$image-1.dmg" "/usr/bin/hdiutil create -srcfolder '$base/project/y' -fs HFS+ -volname GuardBuilt '$image-1.dmg'"
	builds "an empty APFS disk image" "$image-2.dmg" "/usr/bin/hdiutil create -size 20m -fs APFS -volname GuardEmpty '$image-2.dmg'"
	builds "a compressed copy of one" "$image-3.dmg" "/usr/bin/hdiutil convert '$image-1.dmg' -format UDZO -o '$image-3.dmg'"
	builds "a resized one" "$image-2.dmg" "/usr/bin/hdiutil resize -size 40m '$image-2.dmg'"
	builds "an image of a folder with diskutil" "$image-4.dmg" "/usr/sbin/diskutil image create from --format UDZO '$base/project/y' '$image-4.dmg'"
	builds "a resized one with diskutil" "$image-2.dmg" "/usr/sbin/diskutil image resize --size 50m '$image-2.dmg'"
	exit "$status"
	;;
clean)
	restore_found
	for d in a b c d; do
		dev="$(cat "$base/dev-$d" 2> /dev/null)"
		[ -n "$dev" ] && hdiutil detach "$dev" -force > /dev/null 2>&1
	done
	for d in $(hdiutil info 2> /dev/null | awk '/GuardSettings/ {found = 1} found && /^\/dev\/disk/ {print $1; found = 0}'); do
		hdiutil detach "$d" -force > /dev/null 2>&1
	done
	sudo -n rm -f "/Library/Security/Trust Settings/guard-settings-check" /private/var/log/guard-settings-check /private/var/db/diagnostics/guard-settings-check /private/var/db/uuidtext/guard-settings-check
	sudo rm -rf "$base"
	echo "clean: the images, the certificate and the stand-ins are removed, and every setting is put back as it was found"
	;;
*)
	echo "no step $1" >&2
	exit 2
	;;
esac
exit "$status"
