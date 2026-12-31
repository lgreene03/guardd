#!/bin/sh
# Runs inside the guest as admin (E12). Installs Santa 2026.9 for its File
# Access Authorization only, in Monitor mode, so that binary authorisation
# blocks nothing. Disposable test VM only: it records two approvals by hand
# that a person or an MDM gives on a real Mac, because the VM has no screen.
#
# 1. Download the release package, check its SHA-256 against the digest
#    GitHub publishes for the asset, and check it is signed by North Pole
#    Security (team ZMCG7MLDV9) and notarised.
# 2. Write Santa's configuration (ClientMode 1, the policy file, a 15 s
#    policy update interval) to /Library/Managed Preferences, and an
#    audit-only policy. Santa reads only enforced preferences, which on a real
#    Mac come from a configuration profile. Without MDM, macOS deletes this
#    file at boot, so it is made immutable. Santa's
#    daemon reads its configuration only when it starts, and it refuses every
#    signal and launchctl request aimed at it, so the configuration must be in
#    place before the daemon first runs.
# 3. Install the package. Its postinstall asks for the system extension.
# 4. The two approvals: Full Disk Access for Santa's daemon (the row
#    endpointsecurityd adds as denied is set to allowed in the system TCC
#    database), and the extension itself (its entry in sysextd's database is
#    set to activated_enabling and sysextd restarted, which carries it on to
#    activated_enabled and launches it). SIP is off in these VMs, which is
#    what lets root write either file.
#
# Usage: sh e12-santa-install.sh
set -eu

version=2026.9
sha=96821b6439d51ece2991e1d9a8ddd9969c6278391325d8e73904ff0961dff6ea
url="https://github.com/northpolesec/santa/releases/download/$version/santa-$version.pkg"
dl=/Users/Shared/e12/dl
pkg="$dl/santa-$version.pkg"
santactl=/usr/local/bin/santactl
mp="/Library/Managed Preferences/com.northpolesec.santa.plist"
policy=/var/db/santa/e12-faa.plist
guest=/Users/admin/guard/scripts/vm/guest
cd /tmp

if [ -x "$santactl" ] && "$santactl" status 2>/dev/null | grep -q "Policy Version"; then
	echo "Santa is already running with a file access policy:"
	"$santactl" status | sed -n '/Watch Items/,/Telemetry/p'
	exit 0
fi

echo "1. Download and check the package"
mkdir -p "$dl"
[ -f "$pkg" ] || curl -sSL --max-time 300 -o "$pkg" "$url"
got="$(shasum -a 256 "$pkg" | awk '{print $1}')"
[ "$got" = "$sha" ] || { echo "STOP: SHA-256 $got is not the published $sha"; exit 1; }
pkgutil --check-signature "$pkg" > "$dl/signature.txt"
grep -q 'Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)' "$dl/signature.txt" || { cat "$dl/signature.txt"; echo "STOP: not signed by North Pole Security"; exit 1; }
grep -q 'Notarization: trusted by the Apple notary service' "$dl/signature.txt" || { echo "STOP: not notarised"; exit 1; }
echo "   SHA-256 matches; signed by North Pole Security (ZMCG7MLDV9); notarised"

echo "2. Configuration and an audit-only policy, before the daemon first runs"
gh_cdhash="$(codesign -dvvv "$(perl -MCwd=realpath -e 'print realpath(shift)' /opt/homebrew/bin/gh)" 2>&1 | awk -F= '/^CDHash=/ {print $2}')"
sudo mkdir -p /var/db/santa "/Library/Managed Preferences"
sudo /usr/bin/python3 -I "$guest/e12-santa-policy.py" audit e12-audit-0 "$gh_cdhash" "$policy"
if [ -f "$mp" ]; then sudo chflags noschg "$mp"; fi
sudo /usr/bin/python3 -I -c 'import plistlib, sys; plistlib.dump({"ClientMode": 1, "FileAccessPolicyPlist": sys.argv[2], "FileAccessPolicyUpdateIntervalSec": 15}, open(sys.argv[1], "wb"))' "$mp" "$policy"
sudo chmod 644 "$mp"
sudo chflags schg "$mp"

echo "3. Install"
sudo installer -pkg "$pkg" -tgt / | tail -n 1
n=0
until systemextensionsctl list 2>/dev/null | grep -q 'com.northpolesec.santa.daemon.*activated waiting for user'; do
	n=$((n + 1)); [ "$n" -lt 60 ] || { systemextensionsctl list; echo "STOP: the extension never asked for approval"; exit 1; }
	sleep 1
done
echo "   the extension waits for approval"

echo "4. Approvals: Full Disk Access, then the extension"
tcc="/Library/Application Support/com.apple.TCC/TCC.db"
n=0
until [ -n "$(sudo sqlite3 "$tcc" "select client from access where service = 'kTCCServiceSystemPolicyAllFiles' and client = 'com.northpolesec.santa.daemon';")" ]; do
	n=$((n + 1)); [ "$n" -lt 30 ] || { echo "STOP: no Full Disk Access row for Santa's daemon"; exit 1; }
	sleep 1
done
sudo sqlite3 "$tcc" "update access set auth_value = 2 where service = 'kTCCServiceSystemPolicyAllFiles' and client = 'com.northpolesec.santa.daemon';"
db=/Library/SystemExtensions/db.plist
sudo cp "$db" /Users/Shared/e12/sysext-db.before.plist
i=0
while :; do
	id="$(sudo /usr/libexec/PlistBuddy -c "Print :extensions:$i:identifier" "$db" 2>/dev/null)" || { echo "STOP: Santa's extension is not in $db"; exit 1; }
	[ "$id" = com.northpolesec.santa.daemon ] && break
	i=$((i + 1))
done
sudo /usr/libexec/PlistBuddy -c "Set :extensions:$i:state activated_enabling" "$db"
sudo pkill -9 -x sysextd || true
systemextensionsctl list > /dev/null 2>&1 || true
n=0
until "$santactl" status 2>/dev/null | grep -q "Policy Version"; do
	n=$((n + 1)); [ "$n" -lt 90 ] || { systemextensionsctl list; "$santactl" status; echo "STOP: Santa did not start with its policy"; exit 1; }
	sleep 1
done
systemextensionsctl list | grep northpolesec
"$santactl" version | head -n 1
"$santactl" status | sed -n '/Daemon Info/,/Log Type/p;/Watch Items/,/Telemetry/p'
