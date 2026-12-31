#!/bin/sh
# The guest side of scripts/vm/netfilter-probe.sh: the probes F0, F1, F2, F5,
# F6 and F7 of the content filter, each writing a file of facts in the run's
# folder and one case for each fact it must have recorded. A probe judges
# nothing of Guard: it records what the system does, and a case fails where a
# fact was not recorded, as a run in which the filter or the harness never ran
# records none of them.
#
# Each case fails against a guest where its probe did not run or could not:
# the file it names is not written, or does not hold what the case looks for.
#
# F3 and F4, turning AMFI off and the two approvals, are done by a person at the
# guest's own console and are not scripted: the step `owner` only records
# `nvram boot-args` and `systemextensionsctl list` afterwards.
#
# Benign: the harness and the filter are built here, never run on the
# development host, and a probe is never packaged; one web server on the
# guest's own address, port 8089, serving an empty folder; at most two
# processes that spin for twenty seconds. Nothing is downloaded. Nothing is
# deleted recursively: the run's folder is left, its files named.
#
# Usage: NFP_RUN=ID sh netfilter-probe.sh STEP
#   before   F0: the version, SIP, the boot arguments, the developer mode and
#            the list of system extensions; the harness built
#   f1       F1: activate run with AMFI on, its output and exit status, the
#            list before and after, deactivate run to put the guest back
#   f2       F2: the developer mode turned on, activate run again, the mode
#            put back as found, deactivate run
#   f5       F5: with the probe build active, one flow each from curl, git,
#            python3, node, cargo and a stand-in agent's shell, the probe's
#            log line for each
#   f6       F6: a hundred connections' times idle and under load
#   f7       F7: a new flow's fate with the filter not approved, active,
#            disabled, killed and removed
#   owner    the boot arguments and the list as the steps done by hand left them
#   clean    the server and the load stopped, the harness deactivated
set -u
umask 077

step="${1:?usage: netfilter-probe.sh STEP}"
base=${NFP_BASE:-/Users/Shared/netfilter-probe}
R="$base/run-${NFP_RUN:?NFP_RUN names the run}"
results="$base/results"
repo=${NFP_REPO:-/Users/admin/guard}
H="$R/harness-build/GuardFilterHarness.app/Contents/MacOS/GuardFilterHarness"
PROBE_ID=local.guard.filter.probe
REAL_ID=local.guard.filter
PORT=8089
addr="$(ipconfig getifaddr en0 2> /dev/null || echo 127.0.0.1)"
mkdir -p "$R"

ok() { echo "$1: ok $2" | tee -a "$results"; }
bad() { echo "$1: FAILED $2" | tee -a "$results"; }
note() { echo "$1: noted $2" | tee -a "$results"; }
check() { # NAME WHAT CONDITION...
	n="$1"
	d="$2"
	shift 2
	if "$@"; then ok "$n" "$d"; else bad "$n" "$d"; fi
}
# Runs a command for at most SECS seconds, its output and status to FILE.
bounded() { # SECS FILE COMMAND...
	b_s=$1
	b_f=$2
	shift 2
	{
		perl -e 'alarm shift; exec @ARGV' "$b_s" "$@" 2>&1
		echo "exit=$?"
	} > "$b_f" 2>&1
}
has() { grep -q -e "$2" "$1" 2> /dev/null; }
filled() { [ -s "$1" ]; }
listing() { systemextensionsctl list 2>&1; }
active_id() { listing | grep -F "$1" | grep -q 'activated enabled'; }
not_active() { ! active_id "$1"; }
serve() {
	mkdir -p "$R/www"
	python3 -m http.server --bind "$addr" --directory "$R/www" "$PORT" > "$R/www.log" 2>&1 &
	echo $! > "$R/www.pid"
	sleep 1
}
stop_serve() { [ -f "$R/www.pid" ] && kill "$(cat "$R/www.pid")" 2> /dev/null; rm -f "$R/www.pid"; }
stopped() { [ ! -f "$R/www.pid" ] && ! pgrep -f "http.server --bind $addr" > /dev/null && ! pgrep -x yes > /dev/null; }
probe_lines() { # SINCE_SECS: the filter's probe log lines of the last SINCE seconds
	log show --last "${1}s" --style compact --predicate 'subsystem == "local.guard" AND category == "filter"' 2> /dev/null | grep 'probe flow'
}
F5_LINE='app pid .*process pid .*name .*address .*port '
# One flow from TOOL to the server, and the probe's log lines for its address.
flow_for() { # TOOL
	t0=$(date +%s)
	case $1 in
	curl) curl -s -m 5 -o /dev/null "http://$addr:$PORT/" ;;
	git) git ls-remote "http://$addr:$PORT/x.git" > /dev/null 2>&1 ;;
	python3) python3 -c "import urllib.request as u; u.urlopen('http://$addr:$PORT/', timeout=5)" > /dev/null 2>&1 ;;
	node) node -e "require('http').get('http://$addr:$PORT/', r => r.resume()).on('error', () => {})" > /dev/null 2>&1 ;;
	cargo) CARGO_HOME="$R/cargo-home" cargo install --index "sparse+http://$addr:$PORT/" guard-probe-nothing > /dev/null 2>&1 ;;
	agent) /bin/bash -c "curl -s -m 5 -o /dev/null http://$addr:$PORT/" ;;
	esac
	sleep 2
	probe_lines $(($(date +%s) - t0 + 5)) | grep -F "address $addr" > "$R/F5-$1.txt"
	cat "$R/F5-$1.txt" >> "$R/F5.txt"
}
percentile() { # FILE P: the P-th percentile of a column of numbers
	sort -n "$1" | awk -v p="$2" '{ a[NR] = $1 } END { if (NR) { i = int(NR * p / 100); if (i < 1) i = 1; print a[i] } }'
}

case $step in
before)
	{
		sw_vers
		echo "csrutil: $(csrutil status 2>&1)"
		echo "boot-args: $(nvram boot-args 2>&1)"
		echo "developer: $(systemextensionsctl developer 2>&1)"
		echo "list: $(listing)"
	} > "$R/F0.txt"
	check f0 "F0.txt holds the version" has "$R/F0.txt" '^ProductVersion'
	check f0 "F0.txt holds csrutil's answer" has "$R/F0.txt" '^csrutil: '
	check f0 "F0.txt holds the boot arguments, or says there are none" has "$R/F0.txt" '^boot-args: '
	check f0 "F0.txt holds the developer mode's state" has "$R/F0.txt" '^developer: '
	check f0 "F0.txt holds the list of system extensions" has "$R/F0.txt" '^list: '
	command -v swiftc > /dev/null || note f0 "no swiftc in the guest"
	sh "$repo/harness/build.sh" "$R/harness-build" > "$R/harness-build.txt" 2>&1
	check f0 "the harness is built here, the real filter embedded" test -x "$H"
	;;
f1)
	listing > "$R/F1-list-before.txt"
	bounded 25 "$R/F1-activate.txt" "$H" activate
	listing > "$R/F1-list-after.txt"
	bounded 25 "$R/F1-deactivate.txt" "$H" deactivate
	listing > "$R/F1-list-clean.txt"
	check f1 "activate's output and its exit status are recorded" has "$R/F1-activate.txt" '^exit='
	check f1 "the list before and after is recorded" filled "$R/F1-list-after.txt"
	check f1 "deactivate was run to put the guest back, its status recorded" has "$R/F1-deactivate.txt" '^exit='
	check f1 "the guest is as it was: no activated $REAL_ID in the list" not_active "$REAL_ID"
	;;
f2)
	echo "before: $(systemextensionsctl developer 2>&1)" > "$R/F2.txt"
	systemextensionsctl developer on >> "$R/F2.txt" 2>&1
	echo "on: $(systemextensionsctl developer 2>&1)" >> "$R/F2.txt"
	bounded 25 "$R/F2-activate.txt" "$H" activate
	listing > "$R/F2-list-after.txt"
	bounded 25 "$R/F2-deactivate.txt" "$H" deactivate
	systemextensionsctl developer off >> "$R/F2.txt" 2>&1
	echo "after: $(systemextensionsctl developer 2>&1)" >> "$R/F2.txt"
	check f2 "the developer mode's state is recorded before, on and after" test "$(grep -c -e '^before: ' -e '^on: ' -e '^after: ' "$R/F2.txt")" = 3
	check f2 "activate under the developer mode is recorded, with its exit status" has "$R/F2-activate.txt" '^exit='
	check f2 "the developer mode is put back as it was found" test "$(sed -n 's/^before: //p' "$R/F2.txt")" = "$(sed -n 's/^after: //p' "$R/F2.txt")"
	check f2 "deactivate was run after, its status recorded" has "$R/F2-deactivate.txt" '^exit='
	;;
f5)
	check f5 "the active extension is the probe's, $PROBE_ID" active_id "$PROBE_ID"
	active_id "$PROBE_ID" || exit 0
	serve
	: > "$R/F5.txt"
	flow_for curl
	check f5 "curl: a probe line gives the flow's tokens, whether a name is present, address and port" has "$R/F5-curl.txt" "$F5_LINE"
	flow_for git
	check f5 "git: a probe line gives the flow's tokens, whether a name is present, address and port" has "$R/F5-git.txt" "$F5_LINE"
	flow_for python3
	check f5 "python3: a probe line gives the flow's tokens, whether a name is present, address and port" has "$R/F5-python3.txt" "$F5_LINE"
	flow_for node
	check f5 "node: a probe line gives the flow's tokens, whether a name is present, address and port" has "$R/F5-node.txt" "$F5_LINE"
	flow_for cargo
	check f5 "cargo: a probe line gives the flow's tokens, whether a name is present, address and port" has "$R/F5-cargo.txt" "$F5_LINE"
	flow_for agent
	check f5 "a stand-in agent's shell: a probe line gives the flow's tokens, whether a name is present, address and port" has "$R/F5-agent.txt" "$F5_LINE"
	;;
f6)
	serve
	: > "$R/F6-idle.txt"
	i=0
	while [ $i -lt 100 ]; do
		curl -s -m 5 -o /dev/null -w '%{time_total}\n' "http://$addr:$PORT/" >> "$R/F6-idle.txt"
		i=$((i + 1))
	done
	yes > /dev/null &
	l1=$!
	yes > /dev/null &
	l2=$!
	: > "$R/F6-load.txt"
	i=0
	while [ $i -lt 100 ]; do
		curl -s -m 5 -o /dev/null -w '%{time_total}\n' "http://$addr:$PORT/" >> "$R/F6-load.txt"
		i=$((i + 1))
	done
	kill "$l1" "$l2" 2> /dev/null
	{
		echo "idle: p50 $(percentile "$R/F6-idle.txt" 50) p95 $(percentile "$R/F6-idle.txt" 95) p99 $(percentile "$R/F6-idle.txt" 99)"
		echo "load: p50 $(percentile "$R/F6-load.txt" 50) p95 $(percentile "$R/F6-load.txt" 95) p99 $(percentile "$R/F6-load.txt" 99)"
	} > "$R/F6.txt"
	check f6 "a hundred connections' times, idle, are recorded" test "$(wc -l < "$R/F6-idle.txt" | tr -d ' ')" = 100
	check f6 "a hundred connections' times, under load, are recorded" test "$(wc -l < "$R/F6-load.txt" | tr -d ' ')" = 100
	check f6 "the percentiles of both are recorded" test "$(grep -c -e '^idle: p50 [0-9.]* p95' -e '^load: p50 [0-9.]* p95' "$R/F6.txt")" = 2
	;;
f7)
	serve
	: > "$R/F7.txt"
	flow() { # STATE
		f0=$(date +%s)
		curl -s -m 10 -o /dev/null "http://$addr:$PORT/"
		echo "$1: exit=$? seconds=$(($(date +%s) - f0)) list=$(listing | grep -F "$REAL_ID" | tr -s ' \t' ' ' | head -n 1)" >> "$R/F7.txt"
	}
	flow not-approved
	bounded 30 "$R/F7-activate.txt" "$H" activate
	flow active
	bounded 30 "$R/F7-disable.txt" "$H" disable
	flow disabled
	bounded 30 "$R/F7-enable.txt" "$H" enable
	pkill -9 -f 'GuardFilter.systemextension' 2> /dev/null
	flow killed
	bounded 30 "$R/F7-deactivate.txt" "$H" deactivate
	flow removed
	check f7 "a flow with the filter not approved is recorded" has "$R/F7.txt" '^not-approved: exit='
	check f7 "a flow with the filter active is recorded" has "$R/F7.txt" '^active: exit='
	check f7 "a flow with the filter disabled is recorded" has "$R/F7.txt" '^disabled: exit='
	check f7 "a flow with the filter killed is recorded" has "$R/F7.txt" '^killed: exit='
	check f7 "a flow with the filter removed is recorded" has "$R/F7.txt" '^removed: exit='
	note f7 "the boot window needs a restart by hand"
	;;
owner)
	{
		echo "boot-args: $(nvram boot-args 2>&1)"
		echo "list: $(listing)"
	} > "$R/owner.txt"
	check owner "the boot arguments after the steps done by hand are recorded" has "$R/owner.txt" '^boot-args: '
	check owner "the list of system extensions after the steps done by hand is recorded" has "$R/owner.txt" '^list: '
	;;
clean)
	stop_serve
	pkill -x yes 2> /dev/null
	[ -x "$H" ] && bounded 30 "$R/clean-deactivate.txt" "$H" deactivate
	check clean "the server and the load are stopped" stopped
	;;
*)
	echo "netfilter-probe: unknown step $step" >&2
	exit 2
	;;
esac
exit 0
