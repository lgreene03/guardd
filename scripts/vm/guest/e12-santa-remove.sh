#!/bin/sh
# Runs inside the guest as admin. Removes Santa, which E12 leaves running,
# so that later guardd runs are the only Endpoint Security client.
#
# It follows Santa's own uninstaller (Conf/uninstall.sh in
# github.com/northpolesec/santa): unload the system
# extension through Santa's app, remove the helper services and the GUI agent,
# delete the files, forget the package receipt. Two differences:
#
# - Unloading the extension needs the com.apple.system-extensions.admin
#   authorisation, which normally prompts an administrator, and the VMs have
#   no screen. The right is set to allow only around the unload, then restored
#   from the copy taken first.
# - Santa's daemon refuses signals and keeps running after its extension is
#   unloaded (seen in E12), and it guards its own files. So the files go only
#   after a reboot: `before`, reboot, then `after`.
#
# It also removes what E12's install added beyond the package: the immutable
# managed preferences file, the file access policy, Santa's row in the TCC
# database and the downloaded package.
#
# Usage: sh e12-santa-remove.sh before|after
set -u

phase="${1:?before or after}"
right=com.apple.system-extensions.admin
backup=/Users/Shared/e12/authdb-sysext-admin.before.plist
mp="/Library/Managed Preferences/com.northpolesec.santa.plist"
tcc="/Library/Application Support/com.apple.TCC/TCC.db"
cd /tmp || exit 1

case "$phase" in
before)
	sudo mkdir -p /Users/Shared/e12
	if [ ! -s "$backup" ]; then
		security authorizationdb read "$right" 2>/dev/null | sudo tee "$backup" > /dev/null
	fi
	grep -q authenticate-admin "$backup" || { echo "STOP: no good copy of $right to restore"; exit 1; }
	restore() {
		sudo security authorizationdb write "$right" < "$backup" > /dev/null 2>&1
		if security authorizationdb read "$right" 2>/dev/null | grep -q authenticate-admin-nonshared; then
			echo "   $right restored to authenticate-admin-nonshared"
		else
			echo "STOP: $right was not restored; restore it from $backup"
		fi
	}
	trap restore EXIT INT TERM
	echo "1. Santa's configuration, so it cannot start with a policy again"
	if [ -e "$mp" ]; then sudo chflags noschg "$mp"; sudo rm -f "$mp"; fi
	sudo rm -f /var/db/santa/e12-faa.plist
	echo "2. Unload the extension, with $right allowed for the moment"
	sudo security authorizationdb write "$right" allow > /dev/null 2>&1
	sudo perl -e 'alarm shift; exec @ARGV' 90 /Applications/Santa.app/Contents/MacOS/Santa --unload-system-extension > /tmp/santa-unload.out 2>&1
	restore
	trap - EXIT INT TERM
	echo "3. Helper services and the GUI agent"
	for s in bundleservice metricservice syncservice; do
		sudo launchctl remove "com.northpolesec.santa.$s" 2>/dev/null || true
	done
	user="$(stat -f '%u' /dev/console)"
	[ -n "$user" ] && sudo launchctl asuser "$user" launchctl remove com.northpolesec.santa 2>/dev/null
	systemextensionsctl list 2>/dev/null | grep northpolesec || echo "   no Santa extension listed"
	echo "Reboot the guest, then run: sh e12-santa-remove.sh after"
	;;
after)
	if pgrep -f com.northpolesec.santa.daemon > /dev/null; then
		echo "STOP: Santa's daemon is still running"
		systemextensionsctl list | grep northpolesec
		exit 1
	fi
	echo "1. Files, as Santa's uninstaller lists them"
	sudo rm -rf /Applications/Santa.app
	sudo rm -f /Library/LaunchAgents/com.northpolesec.santa.plist \
		/Library/LaunchDaemons/com.northpolesec.santa.bundleservice.plist \
		/Library/LaunchDaemons/com.northpolesec.santa.metricservice.plist \
		/Library/LaunchDaemons/com.northpolesec.santa.syncservice.plist \
		/Library/LaunchDaemons/com.northpolesec.santa-migration.plist \
		/private/etc/asl/com.northpolesec.santa.asl.conf \
		/private/etc/newsyslog.d/com.northpolesec.santa.newsyslog.conf \
		/usr/local/bin/santactl /usr/local/share/zsh/site-functions/_santactl
	sudo pkgutil --forget com.northpolesec.santa > /dev/null 2>&1 || true
	echo "2. What E12 added: databases and logs, Full Disk Access row, package"
	if [ -e "$mp" ]; then sudo chflags noschg "$mp"; sudo rm -f "$mp"; fi
	sudo rm -rf /var/db/santa
	sudo sh -c 'rm -f /var/log/santa*'
	sudo sqlite3 "$tcc" "delete from access where client = 'com.northpolesec.santa.daemon';"
	sudo rm -rf /Users/Shared/e12/dl
	echo "3. Check"
	left="$(ls -d /Applications/Santa.app /var/db/santa /usr/local/bin/santactl "$mp" 2>/dev/null)"
	ext="$(systemextensionsctl list 2>/dev/null | grep -c northpolesec)"
	procs="$(pgrep -l -f northpolesec | grep -v pgrep | wc -l | tr -d ' ')"
	echo "   files left: ${left:-none}; extensions listed: $ext; Santa processes: $procs"
	[ -z "$left" ] && [ "$ext" -eq 0 ] && [ "$procs" -eq 0 ]
	;;
*)
	echo "phase must be before or after" >&2
	exit 2
	;;
esac
