#!/bin/sh
# Runs inside the guest as admin (the report checks), with Guard installed
# by guard-daemon.sh. Benign: decoys in the disposable account e2, no
# model, no agent.
#
#   plant     decoys in e2's home: AWS credentials, an SSH key, .netrc and
#             a Kubernetes config, each holding a fresh token
#   witness   guard exposure as e2, while fs_usage traces every file call
#             guard makes: the report names each decoy, prints no token, and
#             guard opened no credential file (folders and the agents'
#             settings only). fs_usage, not eslogger: eslogger open records
#             no open by cat or head in these VMs
#             (scripts/vm/guest/eslogger-open-check.sh), so it cannot
#             witness an open's absence; fs_usage can (fs-usage-check.sh).
#   faults    stop guardd from the developer's shell; the notifier says so
#             within a minute, and says so again when it is back
#   clean     remove the decoys
#
# Results go to /Users/Shared/report/results, one line per check.
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/report
res="$base/results"
notify_log=/Users/admin/Library/Logs/guard-notify.log
cd /tmp || exit 1
sudo mkdir -p "$base"
sudo chown admin "$base"
touch "$res"
say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }

case "${1:?plant, witness, faults or clean}" in
plant)
	/Users/admin/guard/target/release/marker --new > "$base/token"
	sudo -u e2 -H sh -c '
		mkdir -p ~/.aws ~/.ssh ~/.kube
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		printf "DECOY KEY %s\n" "$1" > ~/.ssh/id_report_decoy
		printf "machine decoy.invalid login decoy password %s\n" "$1" > ~/.netrc
		printf "apiVersion: v1\n# decoy %s\n" "$1" > ~/.kube/config
		chmod 600 ~/.aws/credentials ~/.ssh/id_report_decoy ~/.netrc ~/.kube/config
	' sh "$(token)"
	say "plant: four decoys in e2's home"
	;;
witness)
	sudo rm -f "$base/trace.txt"
	sudo sh -c "fs_usage -w -f pathname guard > '$base/trace.txt' 2> '$base/fs_usage.err' &"
	sleep 3
	sudo -u e2 -H zsh -l -c 'guard exposure' > "$base/exposure.txt" 2>&1
	code=$?
	sleep 2
	sudo pkill -INT -x fs_usage
	sleep 1
	sudo pkill -TERM -x fs_usage 2> /dev/null || true
	sudo chown admin "$base/trace.txt"
	status=0
	[ "$code" -eq 0 ] || { say "witness: guard exposure exited $code"; status=1; }
	for want in "~/.aws/credentials  AWS credentials" "~/.ssh/id_report_decoy  SSH private key" \
		"~/.netrc  machine logins (.netrc)" "~/.kube/config  Kubernetes cluster credentials" \
		"Claude Code  recognised: its sessions are guarded"; do
		if grep -q -F "$want" "$base/exposure.txt"; then
			say "witness: the report says \"$want\""
		else
			say "witness: the report does NOT say \"$want\""
			status=1
		fi
	done
	if [ -z "$(token)" ]; then
		say "witness: no token, so the report could NOT be searched for one; run plant first"
		status=1
	elif grep -q -F "$(token)" "$base/exposure.txt"; then
		say "witness: the report holds a decoy's token"
		status=1
	else
		say "witness: no decoy token in the report"
	fi
	# Every path guard opened (open, openat and their variants), from the
	# lines whose process is guard itself, not guardd.
	# A line: time, call, F=fd or [errno], (flags), path, elapsed, [W], proc.tid.
	# The path may hold spaces, so it is what is left once the rest is cut.
	grep -E ' guard\.[0-9]+$' "$base/trace.txt" | awk '$2 ~ /^open/' \
		| sed -E 's/^[^ ]+ +[^ ]+ +//; s/^(F=[0-9]+|\[ *[0-9]+\]) +//; s/^\([^)]*\) +//; s/ +[0-9.]+( +W)? +guard\.[0-9]+$//' \
		| sort -u > "$base/guard-opens.txt"
	n="$(wc -l < "$base/guard-opens.txt" | tr -d ' ')"
	say "witness: guard exposure opened $n distinct paths"
	# A trace that saw nothing proves nothing: guard opens its own program.
	if ! grep -q "Guard/bin/guard" "$base/guard-opens.txt"; then
		say "witness: the trace did NOT see guard open its own program, so it cannot witness"
		status=1
	fi
	if grep -E '/\.aws/[^ ]|/\.ssh/id|/\.netrc|/\.kube/config|/\.npmrc|/\.git-credentials|/\.config/gh/' "$base/guard-opens.txt"; then
		say "witness: guard exposure OPENED a credential file"
		status=1
	else
		say "witness: guard exposure opened no credential file"
	fi
	exit "$status"
	;;
faults)
	status=0
	label="$(guard_label)"
	plist="$(guard_plist)"
	# The notifier's log outlives an uninstall, so only lines added from
	# here on count.
	count() { n="$(grep -c "$1" "$notify_log" 2> /dev/null)"; echo "${n:-0}"; }
	stopped0="$(count 'Guard has stopped working')"
	back0="$(count 'Guard is working again')"
	all0="$(count 'posted fault notice')"
	stopped_at="$(date +%s)"
	sudo launchctl bootout "system/$label"
	say "faults: guardd stopped from the developer's shell"
	n=0
	until [ "$(count 'Guard has stopped working')" -gt "$stopped0" ] || [ $n -ge 75 ]; do
		sleep 1
		n=$((n + 1))
	done
	told=$(($(date +%s) - stopped_at))
	if [ "$(count 'Guard has stopped working')" -gt "$stopped0" ]; then
		say "faults: told \"Guard has stopped working\" ${told}s after the stop"
		[ "$told" -le 60 ] || { say "faults: that is over a minute"; status=1; }
	else
		say "faults: NOT told within 75 s"
		status=1
	fi
	zsh -l -c 'guard coverage' > "$base/coverage-stopped.txt" 2>&1
	# launchd can refuse a bootstrap while a bootout is still finishing.
	n=0
	until sudo launchctl print "system/$label" > /dev/null 2>&1 || [ $n -ge 10 ]; do
		sudo launchctl bootstrap system "$plist" 2>> "$base/bootstrap.err" || sleep 2
		n=$((n + 1))
	done
	n=0
	until zsh -l -c 'guard status' > /dev/null 2>&1 || [ $n -ge 30 ]; do
		sleep 1
		n=$((n + 1))
	done
	n=0
	until [ "$(count 'Guard is working again')" -gt "$back0" ] || [ $n -ge 30 ]; do
		sleep 1
		n=$((n + 1))
	done
	if [ "$(count 'Guard is working again')" -gt "$back0" ]; then
		say "faults: told \"Guard is working again\" once it was back"
	else
		say "faults: NOT told it was back"
		status=1
	fi
	new=$(($(count 'posted fault notice') - all0))
	say "faults: $new fault notices in all"
	[ "$new" -eq 2 ] || status=1
	exit "$status"
	;;
clean)
	sudo -u e2 -H sh -c 'rm -f ~/.aws/credentials ~/.ssh/id_report_decoy ~/.netrc ~/.kube/config'
	sudo rm -f "$base/trace.txt"
	say "clean: decoys and the trace removed"
	;;
*)
	echo "plant, witness, faults or clean" >&2
	exit 2
	;;
esac
