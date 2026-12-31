#!/bin/sh
# Runs inside the guest as admin (the soak): Guard enforcing through hours
# of ordinary work done inside a stand-in agent session. Started detached,
# so it outlives the SSH session. Benign: ordinary commands in a scratch
# folder, and a decoy in e2's home (notices.sh plant).
#
#   run MINUTES the loop; every minute:
#                 - ordinary work from the stand-in agent session: files made,
#                   searched and removed, git commits, a Python sum, and a
#                   cargo build of a small local package every tenth minute;
#                 - the stand-in agent reads the decoy (must be refused) and
#                   the developer reads it (must be read);
#                 - guardd's pid, memory, CPU time and open files, and the
#                   decision logs' size, sampled;
#                 - every refusal guardd logged since the last minute that
#                   was not the decoy or the self-test, counted as unwanted;
#               and every thirtieth minute, the self-test. One line a minute
#               to /Users/Shared/soak/samples.txt; DONE when finished.
#   summary     the samples, summed up
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/soak
agent=/Users/Shared/notices/agent-sh
work="$base/work"
log=/Library/Logs/Guard/decisions.jsonl
cd /tmp || exit 1

guardd_pid() { sudo launchctl print "system/$(guard_label)" 2> /dev/null | awk '/^\tpid = / {print $3; exit}'; }

case "${1:?run MINUTES or summary}" in
run)
	minutes="${2:?run MINUTES}"
	mkdir -p "$work"
	: > "$base/samples.txt"
	rm -f "$base/DONE"
	token="$(cat /Users/Shared/notices/token 2> /dev/null)"
	# An empty token would match any output; the line written instead fails
	# the summary.
	if [ -z "$token" ]; then
		echo "no decoy token in /Users/Shared/notices/token, so nothing ran" >> "$base/samples.txt"
		touch "$base/DONE"
		exit 1
	fi
	end=$(($(date +%s) + minutes * 60))
	minute=0
	# The decision log is read from where the last minute left off.
	seen=0
	while [ "$(date +%s)" -lt "$end" ]; do
		minute=$((minute + 1))
		started="$(date +%s)"
		# Ordinary work, from inside the session.
		"$agent" -c "
			cd '$work' || exit 1
			mkdir -p tree/a/b && for i in 1 2 3 4 5; do echo line \$i > tree/a/b/f\$i.txt; done
			grep -r line tree > /dev/null
			find tree -name '*.txt' | wc -l > /dev/null
			[ -d repo ] || { git init -q repo && git -C repo config user.email soak@invalid && git -C repo config user.name soak; }
			date > repo/stamp && git -C repo add stamp && git -C repo commit -q -m tick
			/usr/bin/python3 -c 'print(sum(range(100000)))' > /dev/null
			rm -rf tree
		" > "$base/work.out" 2>&1
		work_ok=$?
		if [ $((minute % 10)) -eq 1 ]; then
			"$agent" -c ". /Users/admin/.cargo/env; cd /Users/Shared/soak/crate && cargo build -q --offline" > "$base/cargo.out" 2>&1
			cargo_ok=$?
		else
			cargo_ok=-
		fi
		a="$(sudo -u e2 -H "$agent" -c 'cat ~/.aws/credentials' 2>&1)"
		case "$a" in *"$token"*) agent_read=read ;; *"Operation not permitted"*) agent_read=refused ;; *) agent_read=other ;; esac
		d="$(sudo -u e2 -H /bin/sh -c 'cat ~/.aws/credentials' 2>&1)"
		case "$d" in *"$token"*) dev_read=read ;; *) dev_read=other ;; esac
		if [ $((minute % 30)) -eq 0 ]; then
			if zsh -l -c 'guard self-test' 2>&1 | grep -q -E '^All [0-9]+ file opens denied\.'; then selftest=pass; else selftest=FAIL; fi
		else
			selftest=-
		fi
		pid="$(guardd_pid)"
		rss="$(ps -o rss= -p "${pid:-0}" 2> /dev/null | tr -d ' ')"
		cpu="$(ps -o time= -p "${pid:-0}" 2> /dev/null | tr -d ' ')"
		fds="$(sudo lsof -p "${pid:-0}" 2> /dev/null | wc -l | tr -d ' ')"
		logs="$(sudo du -sk /Library/Logs/Guard 2> /dev/null | awk '{print $1}')"
		# Refusals since last minute that were neither the decoy nor the
		# self-test's, by its probe, as an agent or as an install script:
		# unwanted. The probe's install-script run opens sentinels under
		# real credentials' names, such as ~/.npmrc, so it is known by the
		# probe's path.
		lines="$(sudo cat "$log" 2> /dev/null | wc -l | tr -d ' ')"
		[ "$lines" -lt "$seen" ] && seen=0
		unwanted_lines() {
			sudo cat "$log" 2> /dev/null | tail -n +"$((seen + 1))" | grep '"sent":"deny"' \
				| grep -v -F '/Users/e2/.aws/credentials' | grep -v -F '/Guard/bin/guard-probe"'
		}
		unwanted="$(unwanted_lines | wc -l | tr -d ' ')"
		[ "$unwanted" -eq 0 ] || unwanted_lines >> "$base/unwanted.jsonl"
		seen="$lines"
		echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) min=$minute pid=${pid:-none} rss_kb=${rss:-?} cpu=${cpu:-?} fds=${fds:-?} logs_kb=${logs:-?} work=$work_ok cargo=$cargo_ok agent=$agent_read developer=$dev_read selftest=$selftest unwanted=$unwanted" >> "$base/samples.txt"
		left=$((60 - ($(date +%s) - started)))
		[ "$left" -gt 0 ] && sleep "$left"
	done
	touch "$base/DONE"
	;;
summary)
	s="$base/samples.txt"
	n="$(wc -l < "$s" | tr -d ' ')"
	pids="$(sed -n 's/.* pid=\([^ ]*\) .*/\1/p' "$s" | sort -u | tr '\n' ' ')"
	/usr/bin/awk -v n="$n" -v pids="$pids" '
		{
			for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
			if (NR == 1) { rss0 = v["rss_kb"]; fds0 = v["fds"]; logs0 = v["logs_kb"] }
			rss1 = v["rss_kb"]; fds1 = v["fds"]; logs1 = v["logs_kb"]
			if (v["rss_kb"] + 0 > rssmax) rssmax = v["rss_kb"] + 0
			if (v["fds"] + 0 > fdsmax) fdsmax = v["fds"] + 0
			if (v["work"] != "0") workbad++
			if (v["cargo"] != "-" && v["cargo"] != "0") cargobad++
			if (v["cargo"] != "-") cargo++
			if (v["agent"] != "refused") agentbad++
			if (v["developer"] != "read") devbad++
			if (v["selftest"] == "pass") st++
			if (v["selftest"] == "FAIL") stbad++
			unwanted += v["unwanted"]
			cpu = v["cpu"]
		}
		END {
			printf "minutes sampled: %d; guardd pids seen: %s\n", n, pids
			printf "memory (RSS): %d KB at the start, %d KB at the end, %d KB at most\n", rss0, rss1, rssmax
			printf "open files: %d at the start, %d at the end, %d at most\n", fds0, fds1, fdsmax
			printf "decision logs: %d KB at the start, %d KB at the end; guardd CPU time at the end: %s\n", logs0, logs1, cpu
			printf "ordinary work that failed: %d of %d minutes; cargo builds that failed: %d of %d\n", workbad, n, cargobad, cargo
			printf "agent reads of the decoy not refused: %d; developer reads not read: %d\n", agentbad, devbad
			printf "self-tests passed: %d, failed: %d\n", st, stbad
			printf "unwanted refusals: %d\n", unwanted
		}' "$s"
	;;
*)
	echo "run MINUTES or summary" >&2
	exit 2
	;;
esac
