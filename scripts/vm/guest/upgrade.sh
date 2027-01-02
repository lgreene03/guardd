#!/bin/sh
# Runs inside the guest as admin. Helpers for upgrade-check.sh. Benign.
#
#   old-payload TAR    unpack TAR (git archive of the earlier build) into ~/guard-main and
#                      build its payload there: the version to upgrade from
#   broken-payload     a copy of this build's payload whose guardd exits at
#                      once, signed as guardd is, so the installer accepts it
#                      and the upgrade fails only when guardd does not answer
#   weak-payload       a copy of this build's payload whose own guard-setup
#                      writes guardd's configuration in observe mode, so
#                      the new guardd starts, binds its socket and answers
#                      guard status exactly as a good build does, but
#                      refuses nothing: the upgrade must fail only once the
#                      self-test's probe is tried and not refused. This
#                      case is caught by selftest.rs's own mode-string
#                      check before any sentinel is even opened.
#   weak-payload-2     as weak-payload, but mode stays enforce (the mode
#                      string alone would show "enforcing"): the
#                      credential boundary itself (cli.rs's
#                      credential_boundary) is turned off instead, so
#                      guardd subscribes none of the events it would
#                      refuse an open through. The self-test's mode-string
#                      check alone cannot catch this one: only its own
#                      open-probe path, trying a sentinel and finding it
#                      not refused, does
#   version-payload NAME VERSION
#                      a copy of this build's payload in $base/NAME whose
#                      VERSION is VERSION, with SHA256SUMS true to the files,
#                      so the installer accepts it and refuses or takes it
#                      only for its version: the rollback floor's own cases
#   occupy-sentinels   as e2: something other than guard self-test's own
#                      sentinel at each of its 9 protected-location paths
#                      under e2's home, so the probe can try none of them
#                      (a session occupying every one
#                      ahead of an upgrade's self-test must not force a
#                      silent rollback of an otherwise healthy install)
#   clear-sentinels    removes what occupy-sentinels made
#   kill-probe-watch TRY COUNT
#                      builds kill-probe.c and starts it as a stand-in
#                      session (sudo -u e2 through the notices check's agent root): it
#                      ends, by SIGKILL, the probe of the next COUNT
#                      self-tests by which the installer asks of a new guardd
#                      before it takes over, and no other process. Returns once
#                      it is watching; it ends by itself after COUNT, or 300 s
#   kill-probe-stop TRY
#                      ends that watcher if it is still there and prints what
#                      it did, a line each; fails if one is left running
#   state              one line each: the guards file's hash, the decision
#                      log's line count and first line's hash, the manifest
#   log-counts         one line: how many records the guardd that answers says
#                      it has written, how many lines of its run the decision
#                      log and the files beside it hold, and how many of those
#                      are in the file it wrote before it took over
#   layout DIR         one word: bundle or bare, how the payload in DIR has its
#                      guardd; fails where it has neither, or both
#   daemon-files       what is installed of guardd, a line each: active-slot, the
#                      recorded hash, the job's property list, the program it
#                      runs and the copy in bin, each by its hash, and every
#                      bundle in a slot
#   access             what macOS's access database holds of Full Disk Access
#                      for guardd, a line for each entry: the client, whether it
#                      is a path or an identifier, whether it is allowed and
#                      whether it has a code requirement. Read only
set -u
cd /tmp || exit 1
old=/Users/admin/guard-main
new=/Users/admin/guard
base=/Users/Shared/upgrade

case "${1:?old-payload, broken-payload, weak-payload, weak-payload-2, version-payload, occupy-sentinels, clear-sentinels, kill-probe-watch, kill-probe-stop, state, log-counts, layout, daemon-files or access}" in
old-payload)
	tar="${2:?old-payload TAR}"
	rm -rf "$old"
	mkdir -p "$old"
	tar -x -f "$tar" -C "$old"
	. "$HOME/.cargo/env"
	(cd "$old" && sh packaging/make-payload.sh "$old/target/payload")
	;;
broken-payload)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	rm -rf "$base/broken"
	cp -R "$new/target/payload" "$base/broken"
	printf 'int main(void) { return 1; }\n' > "$base/stub.c"
	cc -o "$base/broken/guardd.app/Contents/MacOS/guardd" "$base/stub.c"
	codesign --force --sign - --entitlements "$new/crates/es-client/guardd.entitlements" "$base/broken/guardd.app"
	echo "0.0.1+broken" > "$base/broken/VERSION"
	# SHA256SUMS stays true to the files, as make-payload.sh writes it, so an
	# integrity check passes and the upgrade fails only at guardd's start.
	(cd "$base/broken" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
		shasum -a 256 "$f"
	done) > "$base/broken/SHA256SUMS"
	echo "broken payload in $base/broken"
	;;
weak-payload)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	rm -rf "$base/weak"
	cp -R "$new/target/payload" "$base/weak"
	# The one line write_config always writes, changed so the configuration
	# this build's own installer writes has guardd record blocks but
	# refuse nothing (crates/es-client/src/cli.rs, Mode::Observe).
	perl -pi -e 's/\\"mode\\": \\"enforce\\"/\\"mode\\": \\"observe\\"/' "$base/weak/bin/guard-setup"
	grep -q '\\"mode\\": \\"observe\\"' "$base/weak/bin/guard-setup" || { echo "the patch did not take" >&2; exit 1; }
	echo "0.0.1+weak" > "$base/weak/VERSION"
	(cd "$base/weak" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
		shasum -a 256 "$f"
	done) > "$base/weak/SHA256SUMS"
	echo "weak payload in $base/weak"
	;;
weak-payload-2)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	rm -rf "$base/weak2"
	cp -R "$new/target/payload" "$base/weak2"
	# mode stays enforce, so selftest.rs's own mode-string check passes;
	# credential_boundary off is what genuinely stops any open being
	# refused (crates/es-client/src/cli.rs, es.rs's subscriptions).
	# consumers, guards, other_process, path_lookalike and traces only mean
	# something with credential_boundary on (cli.rs's own checks), so the
	# first is emptied and the rest left out, to keep the
	# configuration guard-setup writes here parsing at all. Install this
	# with --no-ssh-agent, --remote-sessions off and --exposed-sessions off,
	# and no --content-sessions: a foothold switch on is a field the same
	# checks refuse too.
	perl -pi -e 's/\\"mode\\": \\"enforce\\",/\\"mode\\": \\"enforce\\", \\"credential_boundary\\": false,/' "$base/weak2/bin/guard-setup"
	perl -pi -e 's/\\"guards\\": \\"\$guards\\",\n?//' "$base/weak2/bin/guard-setup"
	perl -pi -e 's/\\"consumers\\": \$consumers/\\"consumers\\": []/' "$base/weak2/bin/guard-setup"
	perl -pi -e 's/\$wc_(other|lookalike|traces)_field//g' "$base/weak2/bin/guard-setup"
	grep -q '\$wc_\(other\|lookalike\|traces\)_field' "$base/weak2/bin/guard-setup" && { echo "the patch of what needs the boundary did not take" >&2; exit 1; }
	grep -q '\\"credential_boundary\\": false' "$base/weak2/bin/guard-setup" || { echo "the credential_boundary patch did not take" >&2; exit 1; }
	grep -q '\\"consumers\\": \[\]' "$base/weak2/bin/guard-setup" || { echo "the consumers patch did not take" >&2; exit 1; }
	grep -q '\\"guards\\"' "$base/weak2/bin/guard-setup" && { echo "the guards field is still there" >&2; exit 1; }
	echo "0.0.1+weak2" > "$base/weak2/VERSION"
	(cd "$base/weak2" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
		shasum -a 256 "$f"
	done) > "$base/weak2/SHA256SUMS"
	echo "weak payload (credential_boundary off) in $base/weak2"
	;;
version-payload)
	name="${2:?version-payload NAME VERSION}"
	version="${3:?version-payload NAME VERSION}"
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	rm -rf "$base/$name"
	cp -R "$new/target/payload" "$base/$name"
	echo "$version" > "$base/$name/VERSION"
	(cd "$base/$name" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
		shasum -a 256 "$f"
	done) > "$base/$name/SHA256SUMS"
	echo "payload $version in $base/$name"
	;;
occupy-sentinels)
	sudo -u e2 mkdir -p /Users/e2/.aws /Users/e2/.ssh /Users/e2/.config/gh /Users/e2/.cargo /Users/e2/.gem
	sudo -u e2 mkdir -p /Users/e2/.aws/guard-self-test /Users/e2/.ssh/guard-self-test
	sudo -u e2 touch /Users/e2/.npmrc /Users/e2/.git-credentials /Users/e2/.config/gh/hosts.yml /Users/e2/.netrc /Users/e2/.cargo/credentials.toml /Users/e2/.pypirc /Users/e2/.gem/credentials
	echo "occupied"
	;;
clear-sentinels)
	sudo -u e2 rm -rf /Users/e2/.aws/guard-self-test /Users/e2/.ssh/guard-self-test /Users/e2/.npmrc /Users/e2/.git-credentials /Users/e2/.config/gh/hosts.yml /Users/e2/.netrc /Users/e2/.cargo/credentials.toml /Users/e2/.pypirc /Users/e2/.gem/credentials
	echo "cleared"
	;;
kill-probe-watch)
	guest="$(cd "$(dirname "$0")" && pwd)"
	agent=/Users/Shared/notices/agent-sh
	guard_bin="/Library/Application Support/Guard/bin"
	try="$base/kill-probe-${2:?kill-probe-watch TRY COUNT}"
	count="${3:?kill-probe-watch TRY COUNT}"
	if pgrep -x kill-probe > /dev/null; then
		echo "an earlier watcher is still running" >&2
		exit 1
	fi
	# In $base, since e2 cannot go into admin's home, where this script is.
	cc -Wall -Wextra -Werror -O2 -o "$base/kill-probe" "$guest/kill-probe.c" || exit 1
	rm -f "$try.result" "$try.stop"
	nohup sudo -u e2 -H "$agent" -c "'$base/kill-probe' '$guard_bin/guard' '$guard_bin/guard-probe' $count 300 '$try.stop'; exit" < /dev/null > "$try.result" 2>&1 &
	waits=0
	until grep -q '^watching$' "$try.result" 2> /dev/null; do
		if [ "$waits" -ge 100 ]; then
			echo "the watcher did not start: $(head -n 3 "$try.result")" >&2
			touch "$try.stop"
			exit 1
		fi
		waits=$((waits + 1))
		sleep 0.1
	done
	echo "watching for the probes of $count self-tests"
	;;
kill-probe-stop)
	try="$base/kill-probe-${2:?kill-probe-stop TRY}"
	touch "$try.stop"
	waits=0
	while pgrep -x kill-probe > /dev/null && [ "$waits" -lt 100 ]; do
		waits=$((waits + 1))
		sleep 0.1
	done
	cat "$try.result"
	if pgrep -x kill-probe > /dev/null; then
		echo "left running"
		exit 1
	fi
	;;
state)
	g="/Library/Application Support/Guard/guards.json"
	log=/Library/Logs/Guard/decisions.jsonl
	echo "guards $(sudo shasum -a 256 "$g" 2> /dev/null | cut -c1-16 || echo none)"
	echo "log-lines $(sudo cat "$log"* 2> /dev/null | wc -l | tr -d ' ')"
	echo "log-first $(sudo head -n 1 "$log" 2> /dev/null | shasum -a 256 | cut -c1-16)"
	echo "manifest $(head -n 1 '/Library/Application Support/Guard/manifest.txt' 2> /dev/null || echo none)"
	;;
log-counts)
	log=/Library/Logs/Guard/decisions.jsonl
	# said FIELD: what guard status --json gives for it, or nothing.
	said() {
		sudo /usr/local/bin/guard status --json 2> /dev/null | /usr/bin/python3 -I -c 'import json, sys
d = json.load(sys.stdin)
print(d["run"] if sys.argv[1] == "run" else d["decision_log"]["written"])' "$1" 2> /dev/null
	}
	run="$(said run)"
	[ -n "$run" ] || { echo "guard status gives no run"; exit 1; }
	lines_now() { sudo /bin/sh -c 'cat "$1"*' sh "$log" | grep -c -F "\"run\":\"$run\""; }
	before="$(sudo /bin/sh -c 'cat "$1.pending-$2-"*' sh "$log" "$run" 2> /dev/null | wc -l | tr -d ' ')"
	# A count that began again at the change of log is short by $before, which
	# as many lines written while it is asked would hide: so the lines before
	# and after it, and another try where they grew by that.
	for _ in 1 2 3 4 5; do
		lines="$(lines_now)"
		written="$(said written)"
		grew=$(($(lines_now) - lines))
		if [ "$grew" -ge 0 ] && { [ "$grew" -lt "$before" ] || [ "$before" -eq 0 ]; }; then
			echo "written $written lines $lines before $before"
			exit 0
		fi
	done
	echo "not shown: $lines lines, $grew more once the count was read, and $before from before it took over"
	;;
layout)
	dir="${2:?layout DIR}"
	if [ -f "$dir/guardd.app/Contents/MacOS/guardd" ] && [ ! -e "$dir/bin/guardd" ]; then
		echo bundle
	elif [ -f "$dir/bin/guardd" ] && [ ! -e "$dir/guardd.app" ]; then
		echo bare
	else
		echo "no guardd, or two, in $dir" >&2
		exit 1
	fi
	;;
daemon-files)
	. "$(dirname "$0")/slot.sh"
	home="/Library/Application Support/Guard"
	sum() { sudo shasum -a 256 "$1" 2> /dev/null | cut -c 1-16 | grep . || echo none; }
	echo "active-slot $(guard_slot)"
	echo "recorded-hash $(sudo cat "$home/slots/$(guard_slot)/cdhash" 2> /dev/null || echo none)"
	echo "job $(sum "$(guard_plist)")"
	echo "job-runs $(sudo plutil -extract ProgramArguments.0 raw -o - "$(guard_plist)" 2> /dev/null || echo none)"
	echo "program $(sum "$(guard_program)")"
	echo "bin-copy $(sum "$home/bin/guardd")"
	echo "bundles $(sudo find "$home/slots" -name 'guardd.app*' -prune 2> /dev/null | wc -l | tr -d ' ')"
	;;
access)
	sudo sqlite3 -readonly "/Library/Application Support/com.apple.TCC/TCC.db" "select client || ', ' || case client_type when 0 then 'an identifier' when 1 then 'a path' else 'type ' || client_type end || ', ' || case auth_value when 2 then 'allowed' else 'auth_value ' || auth_value end || ', ' || case when csreq is null then 'no code requirement' else 'a code requirement of ' || length(csreq) || ' bytes' end from access where service = 'kTCCServiceSystemPolicyAllFiles' and (client like '%Application Support/Guard%' or client = 'org.example.guard.guardd') order by client;" > "$base/access" || { echo "the access database could not be read"; exit 1; }
	if [ -s "$base/access" ]; then cat "$base/access"; else echo "no entry for guardd"; fi
	;;
*)
	echo "old-payload, broken-payload, weak-payload, weak-payload-2, version-payload, occupy-sentinels, clear-sentinels, kill-probe-watch, kill-probe-stop, state, log-counts, layout, daemon-files or access" >&2
	exit 2
	;;
esac
