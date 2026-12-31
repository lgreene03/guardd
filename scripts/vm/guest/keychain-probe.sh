#!/bin/sh
# Which processes open the files under ~/Library/Keychains during ordinary
# Keychain use: the security command and git's keychain helper, with a
# throwaway item that is removed at the end. Benign; run in a test VM.
fsu=/tmp/kc-fsu.txt
rm -f "$fsu"
sudo fs_usage -w -f pathname > "$fsu" 2>&1 &
sleep 3
echo "== security add, find, delete"
security add-generic-password -a guard-probe -s guard-probe -w probe-value -U 2>&1 | head -n 2
security find-generic-password -s guard-probe -w 2>&1 | sed 's/probe-value/(value read)/' | head -n 2
security delete-generic-password -s guard-probe > /dev/null 2>&1
echo "== git credential-osxkeychain get"
printf 'protocol=https\nhost=probe.invalid\n\n' | git credential-osxkeychain get 2>&1 | head -n 2
echo "== security list-keychains"
security list-keychains 2>&1 | head -n 4
sleep 3
sudo pkill -INT -x fs_usage
sleep 2
echo "== processes that touched files under Keychains/, by call"
grep -i 'Keychains/' "$fsu" | awk '{print $2, $NF}' | sed 's/\.[0-9]*$//' | sort | uniq -c | sort -rn | head -n 30
echo "== files touched"
grep -io 'Keychains/[^ ]*' "$fsu" | sort | uniq -c | sort -rn | head -n 20
