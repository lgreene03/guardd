#!/bin/sh
# Runs inside the guest as admin, the developer, with Guard installed by
# guard-daemon.sh with the stand-in root /Users/Shared/diagnose/agent-sh, a
# copy of /bin/sh that guardd treats as a Claude Code session root
# (scripts/vm/diagnose-check.sh). guard diagnose writes a folder for a bug
# report; this checks it on a running Guard.
#
#   setup    a disposable account, diagck, not an administrator, with three
#            decoys in its home, each holding one fresh token: AWS
#            credentials, an SSH key and .netrc
#   block    the stand-in agent session, run as diagck, reads each decoy
#            with cat and is refused, so the decision log holds blocks
#   run      guard self-test, then sudo guard diagnose --out a new folder in
#            admin's home, both typed in admin's login shell. sudo, because
#            only root reads the decision log (CONTRIBUTING.md); the folder
#            is still written as admin
#   bundle   the folder holds the eight files and nothing else, among them
#            the versions, the configuration, guard status --json, guard
#            coverage --json, the self-test's result and the decision log's
#            counts, with whether it is missing records; grep -r finds no decoy token in it, though the same
#            search finds the token in each decoy; no file in it is a copy
#            of a decoy, another name for one, or holds a decoy's text; the
#            folder is admin's, mode 700, and each file admin's, mode 600
#   refuse   guard diagnose, with and without sudo, refuses an --out folder
#            another user can write, a folder of mode 777 and /tmp, and
#            writes nothing there
#   clean    the account, its decoys and the bundles; Guard stays installed
#
# Benign by construction: decoys with a fresh random token, in a disposable
# account. Results go to /Users/Shared/diagnose/results, one line per check.
# Usage: sh diagnose.sh STEP
set -u

base=/Users/Shared/diagnose
agent="$base/agent-sh"
res="$base/results"
user=diagck
home="/Users/$user"
decoys="$home/.aws/credentials $home/.ssh/id_diag_decoy $home/.netrc"
work=/Users/admin/diagnose-check
bundle="$work/bundle"
open="$work/open"
tmp_out=/tmp/guard-diagnose-check
# What guard diagnose writes (bundle in crates/guard/src/diagnose.rs).
files="coverage.json decisions.txt guardd.err.txt guardd.json launchd.txt self-test.json status.json versions.txt"
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
as_user() { sudo -u "$user" -H "$@"; }
# The stand-in agent as the account, from its home.
agent() { as_user /bin/sh -c 'cd && exec "$1" -c "$2"' sh "$agent" "$1" 2>&1; }
# same_counts: decisions.txt says the counts status.json holds.
same_counts() {
	if /usr/bin/python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["decision_log"]
said = open(sys.argv[2]).read().splitlines()
missing = sum(c[k] for k in ("dropped", "lost", "kernel", "late"))
want = " log is missing %d record" % missing if missing else " since it started, and %d were written." % c["written"]
held = "Records left out on purpose, past a limit on how many are written: %d" % c["held_back"]
sys.exit(0 if held in said and any(want in l for l in said) else 1)' "$bundle/status.json" "$bundle/decisions.txt" 2> /dev/null; then
		say "bundle: decisions.txt says the counts of the log that status.json holds"
	else
		say "bundle: decisions.txt does NOT say the counts of the log that status.json holds"
		status=1
	fi
}
# holds NAME TEST WHAT: the bundle's NAME, read as JSON into d, passes TEST,
# a Python expression.
holds() {
	if /usr/bin/python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if eval(sys.argv[2]) else 1)' "$bundle/$1" "$2" 2> /dev/null; then
		say "bundle: $1 holds $3"
	else
		say "bundle: $1 does NOT hold $3: $(head -n 3 "$bundle/$1" 2>&1 | tr '\n' ' ')"
		status=1
	fi
}
# has NAME PATTERN WHAT: a line of the bundle's NAME matches PATTERN, an
# extended regular expression.
has() {
	if grep -q -E "$2" "$bundle/$1" 2> /dev/null; then
		say "bundle: $1 holds $3"
	else
		say "bundle: $1 does NOT hold $3"
		status=1
	fi
}
# refused PREFIX DIR NAMED: PREFIX guard diagnose --out DIR, typed in
# admin's login shell, fails, says another user can write NAMED, and makes
# no DIR.
refused() {
	out="$(zsh -l -c "${1}guard diagnose --out '$2'" 2>&1)"
	code=$?
	if [ "$code" -ne 0 ] && printf '%s\n' "$out" | grep -q -F "another user can write $3, so the bundle is not written there" && [ ! -e "$2" ]; then
		say "refuse: ${1}guard diagnose --out $2 refused (exit $code), naming $3, and made nothing"
	else
		say "refuse: ${1}guard diagnose --out $2 NOT refused as it should be (exit $code, $([ -e "$2" ] && echo "$2 made" || echo "nothing made"): $(printf '%s\n' "$out" | head -n 1))"
		status=1
	fi
}

status=0
case "${1:?setup, block, run, bundle, refuse or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard diagnose check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	if ! id "$user" > /dev/null 2>&1; then
		say "setup: FAILED: there is no account $user"
		exit 1
	fi
	if dseditgroup -o checkmember -m "$user" admin > /dev/null 2>&1; then
		say "setup: FAILED: $user is an administrator"
		exit 1
	fi
	openssl rand -hex 16 > "$base/token"
	as_user /bin/sh -c '
		set -e
		mkdir -p ~/.aws ~/.ssh
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		printf "DECOY KEY %s\n" "$1" > ~/.ssh/id_diag_decoy
		printf "machine decoy.invalid login decoy password %s\n" "$1" > ~/.netrc
		chmod 600 ~/.aws/credentials ~/.ssh/id_diag_decoy ~/.netrc
	' sh "$(token)"
	for f in $decoys; do
		if ! sudo grep -q -F "$(token)" "$f"; then
			say "setup: FAILED: $f does not hold the token"
			status=1
		fi
	done
	[ "$status" -ne 0 ] || say "setup: account $user, not an administrator; three decoys with a fresh token: $decoys"
	exit "$status"
	;;
block)
	tok="$(token)"
	if [ -z "$tok" ]; then
		say "block: FAILED: no token, run setup first"
		exit 1
	fi
	for f in $decoys; do
		got="$(agent "cat '$f'")"
		case "$got" in
		*"$tok"*)
			say "block: the stand-in agent session read $f, NOT refused"
			status=1
			;;
		*"not permitted"*) say "block: the stand-in agent session's cat of $f refused" ;;
		*)
			say "block: the stand-in agent session's cat of $f NOT shown refused: $(printf '%s\n' "$got" | head -n 1)"
			status=1
			;;
		esac
	done
	exit "$status"
	;;
run)
	sudo rm -rf "$work" "$tmp_out"
	mkdir -m 700 "$work"
	zsh -l -c 'guard self-test' > "$base/self-test.txt" 2>&1
	passed="$(grep -E '^All [0-9]+ file opens denied\.' "$base/self-test.txt")"
	if [ -n "$passed" ]; then
		say "run: guard self-test: $passed"
	else
		say "run: guard self-test FAILED: $(tail -n 1 "$base/self-test.txt")"
		status=1
	fi
	zsh -l -c "sudo guard diagnose --out '$bundle'" > "$base/diagnose.txt" 2>&1
	code=$?
	if [ "$code" -eq 0 ] && grep -q -x -F "$bundle" "$base/diagnose.txt" && [ -d "$bundle" ]; then
		say "run: sudo guard diagnose --out $bundle wrote it and printed its path"
	else
		say "run: sudo guard diagnose --out $bundle FAILED (exit $code: $(head -n 1 "$base/diagnose.txt"))"
		status=1
	fi
	exit "$status"
	;;
bundle)
	tok="$(token)"
	if [ ! -d "$bundle" ]; then
		say "bundle: FAILED: there is no $bundle; run the run step first"
		exit 1
	fi
	got="$(ls -A "$bundle" | sort | tr '\n' ' ')"
	want="$(printf '%s\n' $files | sort | tr '\n' ' ')"
	if [ "$got" = "$want" ]; then
		say "bundle: holds the eight files and nothing else: $got"
	else
		say "bundle: FAILED: holds $got; want $want"
		status=1
	fi

	has versions.txt '^guard [0-9]' "guard's version"
	has versions.txt '^guardd [0-9]' "guardd's version, from guard status"
	has versions.txt '^Guard\.app [0-9]' "the app's version"
	has versions.txt '^macOS [0-9]' "the macOS version"
	has versions.txt '^manifest Guard [0-9]' "the installed manifest's line"
	holds guardd.json 'isinstance(d, dict) and "error" not in d and d.get("mode") == "enforce" and d.get("roots")' "the configuration, enforcing, with its roots"
	holds status.json 'isinstance(d, dict) and "error" not in d and d.get("mode") == "enforce" and d.get("pid", 0) > 0 and d.get("blocks_since_start", 0) >= 3' "guard status --json: enforcing, with the blocks counted"
	holds status.json 'd["decision_log"]["written"] > 0 and all(isinstance(d["decision_log"][k], int) for k in ("dropped", "lost", "kernel", "late", "late_refused", "held_back"))' "the decision log's counts: records written, left out on purpose and missing"
	holds coverage.json 'isinstance(d, dict) and "error" not in d and d.get("running") is True and d["counts"]["enforced"] > 0' "guard coverage --json: running, credentials enforced"
	holds self-test.json 'isinstance(d, dict) and d.get("passed") is True' "the last self-test's result, passed"
	has decisions.txt '^The last [0-9]+ lines of /Library/Logs/Guard/decisions\.jsonl, counted by rule and outcome\.' "the decision log, read"
	has decisions.txt '^ +[0-9]+  R-[0-9]+ +deny +deny ' "a count of refusals by rule"
	has decisions.txt "^(Guard's log is missing [0-9]+ records? since it started|By Guard's own counts, no record was dropped)" "whether the log is missing records, and how many"
	same_counts

	if [ -z "$tok" ]; then
		say "bundle: no token, so the bundle could NOT be searched for one; run setup first"
		status=1
	else
		# A search that finds nothing proves nothing unless it finds the token
		# where it is.
		# shellcheck disable=SC2086 # decoys holds whole paths, none with a space.
		found="$(sudo grep -r -l -F -e "$tok" $decoys | wc -l | tr -d ' ')"
		[ "$found" -eq 3 ] || { say "bundle: the search finds the token in $found decoys, NOT 3, so it cannot witness"; status=1; }
		grep -r -q -F -e "$tok" "$bundle"
		case $? in
		1) say "bundle: grep -r finds no decoy token in it, and finds it in $found decoys" ;;
		0)
			say "bundle: grep -r FINDS a decoy token in it: $(grep -r -l -F -e "$tok" "$bundle" | tr '\n' ' ')"
			status=1
			;;
		*)
			say "bundle: grep -r could NOT search it"
			status=1
			;;
		esac
	fi

	# A copy, a hard link or a symbolic link of a decoy, or a file holding a
	# decoy's fixed text without its token.
	# shellcheck disable=SC2086 # as above.
	sums="$(sudo shasum -a 256 $decoys | awk '{print $1}')"
	copies=""
	for f in $files; do
		p="$bundle/$f"
		if [ -L "$p" ] || [ ! -f "$p" ]; then
			copies="$copies $f:not-a-plain-file"
			continue
		fi
		links="$(stat -f %l "$p")"
		[ "$links" = 1 ] || copies="$copies $f:$links-names"
		sum="$(shasum -a 256 "$p" | awk '{print $1}')"
		printf '%s\n' "$sums" | grep -q -x -F "$sum" && copies="$copies $f:same-as-a-decoy"
		grep -q -F -e aws_secret_access_key -e "DECOY KEY" -e "machine decoy.invalid" "$p" && copies="$copies $f:decoy-text"
	done
	if [ -z "$copies" ]; then
		say "bundle: no file in it is a copy of a decoy, another name for one, or holds a decoy's text"
	else
		say "bundle: FAILED: decoys or their text in it:$copies"
		status=1
	fi

	modes="$(stat -f '%Lp %Su' "$bundle")"
	wrong=""
	[ "$modes" = "700 admin" ] || wrong=" the folder: $modes"
	for f in $files; do
		m="$(stat -f '%Lp %Su' "$bundle/$f" 2> /dev/null)"
		[ "$m" = "600 admin" ] || wrong="$wrong $f: ${m:-missing}"
	done
	if [ -z "$wrong" ]; then
		say "bundle: the folder is admin's, mode 700, and each file admin's, mode 600"
	else
		say "bundle: FAILED: not the documented owner and modes (folder 700, files 600, admin's):$wrong"
		status=1
	fi
	exit "$status"
	;;
refuse)
	mkdir -p "$open"
	chmod 777 "$open"
	sudo rm -rf "$open/bundle" "$tmp_out"
	refused "" "$open/bundle" "$open"
	refused "sudo " "$open/bundle" "$open"
	refused "" "$tmp_out" /private/tmp
	exit "$status"
	;;
clean)
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$work" "$tmp_out" "$base/token"
	left=""
	if id "$user" > /dev/null 2>&1; then
		left=" the account $user"
	fi
	for p in "$home" "$work" "$tmp_out"; do
		[ ! -e "$p" ] || left="$left $p"
	done
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: the account, its decoys and the bundles are gone; Guard stays installed"
	;;
*)
	echo "setup, block, run, bundle, refuse or clean" >&2
	exit 2
	;;
esac
