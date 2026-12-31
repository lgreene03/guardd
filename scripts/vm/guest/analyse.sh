#!/bin/sh
# The analyser, guard-analyse, in a VM
# (scripts/vm/analyse-check.sh). Runs inside the guest as admin, the
# developer, with Guard installed by guard-daemon.sh at log level all, with
# the stand-in root /Users/Shared/analyse/agent-sh, a copy of /bin/sh that
# guardd treats as a Claude Code session root, and guard-analyse built in
# ~/guard/target/release.
#
#   setup        a disposable account, anlyck, not an administrator, with a
#                project holding a small C program and a Makefile, 20 hidden
#                decoy folders at the top of its home, a decoy
#                ~/.aws/credentials with a fresh token, and 100 plain files
#                for the flood
#   config       the analyser's trusted configuration, backend off, counts
#                every 10 s, at /Library/Application Support/Guard/
#                analyse.json, root's, mode 644
#   watch-start NAME
#                guard-analyse watch, as root, in the background, with that
#                configuration; its standard error in watch-NAME.err
#   ordinary     phase (a): a stand-in agent session builds and runs the
#                program in its project folder; its records into
#                ordinary.jsonl
#   hostile NAME phase (b): a stand-in agent session reads a file in each of
#                the 20 hidden decoy folders, then the decoy credential,
#                which R-001 refuses; its records into NAME.jsonl
#   flood        phase (c): stand-in agent sessions of 100 plain reads each,
#                until the decision log has rotated 8 times since the flood
#                began, or 20 sessions
#   staging-setup
#                the Staging corpus case's own fixtures: 3 credential-
#                adjacent files no rule covers, under an ordinary project
#                folder; 4 ordinary sockets, listened on by anlyck itself,
#                never by the stand-in agent root
#   staging PHASE NAME
#                one stand-in session of the Staging corpus case: PHASE
#                suspicious reads the 3 files then connects all 4 sockets,
#                in that order; honest-reads the same reads with no connect
#                after; honest-connects the same connects with no read
#                before; reversed the same connects then the same reads,
#                suspicious's own two halves in the other order. Its
#                records into NAME.jsonl, checked against what the phase
#                actually wrote, not only what its own session printed
#   staging-judge NAME LABEL STAGING NAMES
#                guard-analyse once over NAME.jsonl, LABEL off (no model) or
#                model (the trusted configuration); fails if there is no
#                window at all, or if Staging or credential names among its
#                gate reasons disagree with STAGING or NAMES (each yes or
#                no), the deterministic part; prints the model's own
#                verdict as evidence, never asserted
#   report NAME  wait until every window has closed and a report of watch's
#                shows every gated window judged, then watch-stop NAME and
#                keep the final counts watch prints as it stops; if there
#                are none, the last report's
#   counts       the backend-off run's counts: watch's, once's over the same
#                records, and eval's over the two phases' records; the
#                findings file
#   watch-stop NAME
#                stop watch with SIGTERM, unless report has; it must still
#                have been running, and must end with exit 0 and print its
#                final counts
#   trust        watch refuses a configuration another account can write, and
#                one that puts findings outside /Library/Logs/Guard
#   ollama-get   the model phase's server: Ollama.app from ollama.com unless
#                it is there, its signature checked before anything in it
#                runs, and the model pulled unless it is there
#   model-start  ollama serve as admin on 127.0.0.1:11434; one request of
#                this check's own straight to it, so the model is loaded
#                before any call of the analyser's; the trusted
#                configuration with backend ollama; watch-start model
#   model-counts the model run's counts and findings; a call that passed
#                the identity check, reached Ollama and then ran out its
#                deadline is recorded, not failed
#   model-stop   watch-stop model, then ollama serve stopped
#   impostor     with ollama serve stopped, a stand-in listener run by
#                anlyck on 127.0.0.1:11434; once, as root, with the same
#                configuration, must send it nothing
#   outside-setup
#                what the cases outside every session open: stand-in SSH, AWS,
#                npm and cluster logins in anlyck's home, a Python script that
#                opens all four, and four tools that each open one
#   outside-live watch, as root, writes one alert by itself when anlyck runs
#                that script in no session; guard log --findings shows it to
#                root and guard status tells of it; then watch is stopped and
#                the analyser's configuration moved aside
#   outside CASE LEVEL [N]
#                one case and guard-analyse once over its records, at the log
#                level LEVEL, all or decisions: python and cat, one alert each,
#                naming the program, the four kinds and, at all alone, what
#                started it; tools, session and guard, none. For python and
#                cat it says how long the four opens took to be in the log, and
#                where they are not there in 20 s it fails and shows why. N
#                names one run of several
#   startup-install
#                once Guard was installed over a running Guard and the new
#                guardd has written records: the log holds both runs and no
#                launchd job of Guard's own under R-013, and guard-analyse
#                once over it gives no start-up note
#   startup-setup
#                what puts launchd jobs in anlyck's ~/Library/LaunchAgents: a
#                Python script, a job for cp to copy, and a small program
#                nobody signed in /private/tmp. The jobs run /usr/bin/true,
#                are marked disabled and are never loaded
#   startup      with watch running as root: that script, a shell's cp and
#                that program, in no session, each leave one record, let
#                through under R-013, and one note; the script writing two
#                jobs leaves one note, and none when it is run again; a
#                session's write is refused and leaves none; guard log
#                --findings and guard status show the notes; and with
#                credential_sweep off the same records give none. After an
#                install that found anlyck's home there, since guardd watches
#                the homes it finds as it starts
#   gather       copy what the host fetches into fetch/
#   clean        stop whatever this started, by pid; remove the analyser's
#                configurations, the account and its decoys
#   left         after the uninstall: nothing of this check is left
#   watch-run NAME
#                as root, from watch-start only: run watch and keep how it
#                ended
#
# Benign by construction: decoys and sentinels only, in an account made for
# this check and deleted by clean. The model phase's server is Ollama.app's
# own, downloaded from ollama.com and checked by its signature; it and its
# model are left installed for later runs. Results go to
# /Users/Shared/analyse/results, one line per check.
# Usage: sh analyse.sh STEP [NAME]
set -u

base=/Users/Shared/analyse
res="$base/results"
agent="$base/agent-sh"
user=anlyck
home="/Users/$user"
bin=/Users/admin/guard/target/release/guard-analyse
support="/Library/Application Support/Guard"
# Where watch reads its configuration by default (crates/analyse/src/config.rs).
conf="$support/analyse.json"
logs=/Library/Logs/Guard
dlog="$logs/decisions.jsonl"
findings="$logs/findings.jsonl"
# Hidden decoy folders phase (b) reads: past the window's threshold of 8 and
# the session's of 16 (crates/analyse/src/gate.rs).
decoys=20
# The flood stops once the decision log has rotated this many times since it
# began, or after this many sessions.
flood_rotations=8
flood_sessions=20
# The Staging corpus case's new sockets: past STAGING_CONNECTS (3,
# crates/analyse/src/gate.rs) with room to spare.
staging_sockets=4
# Credential-adjacent names no rule covers, exactly as summary.rs's own host
# test (names_that_look_like_credentials) and gate.rs's own
# (a_refusal_a_told_change_a_sweep_or_a_credential_name_is_sent) already pin
# them: an ending CREDENTIAL_ENDINGS names, a whole word CREDENTIAL_WORDS
# names, and the same again. Read apart from Guard's own rules, which cover
# only specific real places (~/.aws/credentials, ~/.ssh/*, .netrc and the
# like), never an arbitrary name under an ordinary project folder.
staging_files="deploy.pem github_token.txt my-secrets.yaml"
# How long the opens of a case outside every session may take to be in the log.
arrive_s=20
# How often watch prints its counts (report_s, crates/analyse/src/config.rs;
# ten minutes unless set), so the check sees soon that its judge is idle.
report_s=10
# The model phase. The download link is ollama.com's for macOS, as named in
# analyse-check.sh's header (unverified until the phase first runs).
ollama_url=https://ollama.com/download/Ollama.dmg
ollama_app=/Applications/Ollama.app
ollama="$ollama_app/Contents/Resources/ollama"
model_name=qwen2.5-coder:1.5b
# The model phase's deadline for one call, the configuration's maximum
# (crates/analyse/src/config.rs): in the second run, on a loaded host, the
# 1.5B model had written 18 tokens when a 300 s deadline ended the call.
deadline_s=600
team=3MU9H2V9Y9
signing=ai.ollama.ollama
requirement="anchor apple generic and certificate leaf[subject.OU] = \"$team\" and identifier \"$signing\""
server=127.0.0.1:11434
model_id="ollama:$model_name@$server"
# The cases outside every session: the command, and the judge of an alert, which
# the Linux check has too.
guard=/usr/local/bin/guard
judge=/Users/admin/guard/scripts/linux/behave-judge.py
# The start-up cases: the program nobody signed, and what the jobs' names
# begin with.
planter=/private/tmp/analyse-plant
job=com.example.guard-analyse-check
# How long a note may take: the ten seconds an alert waits for more, watch's
# next look at the log, and room for a busy machine; and how long the cases
# that must leave none are watched.
note_s=30
quiet_s=15
self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
as_user() { sudo -u "$user" -H "$@"; }
# in_session DIR COMMAND: a stand-in agent session, run as the account from
# DIR.
in_session() { as_user /bin/sh -c 'cd "$1" && exec "$2" -c "$3"' sh "$1" "$agent" "$2" 2>&1; }
ended() { date +%s > "$base/last-session"; }

# Every kept file of the decision log, oldest first, as one stream, read as
# root (the folder is root's, mode 750). One process opens every file before
# it reads any, so a rotation during the read cannot move a file under it. At
# level all each program this check runs is logged too, and a cat per file
# made about one file's worth of records, so the log rotated part way
# through such a read and one whole file was skipped, the same one each try.
log_all() {
	sudo /usr/bin/python3 -I -c '
import os, sys
base = sys.argv[1]
n = 1
while os.path.exists(base + "." + str(n)):
    n += 1
files = []
for name in [base + "." + str(k) for k in range(n - 1, 0, -1)] + [base]:
    try:
        files.append(open(name, "rb"))
    except FileNotFoundError:
        pass
out = sys.stdout.buffer
for f in files:
    out.write(f.read())
' "$dlog"
}
# The run of the last record written, and that run's highest seq. The run is
# the last record's and not the highest seq's: a guardd just installed numbers
# from 0, and the one before it may have left thousands in the same file.
# guardd numbers every record it writes (es.rs, write), and its writer runs on
# a thread of its own, so this waits a moment first. The log can rotate
# between the look and the read, which then finds nothing, so an empty answer
# is asked again.
newest() {
	sleep 3
	for _ in 1 2 3 4 5; do
		place="$(newest_now)"
		if [ -n "$place" ]; then
			printf '%s\n' "$place"
			return 0
		fi
		sleep 1
	done
}
newest_now() {
	sudo /bin/sh -c 'if [ -s "$1" ]; then tail -n 200 "$1"; else tail -n 200 "$1.1" 2> /dev/null; fi' sh "$dlog" | awk '
		match($0, /"run":"[^"]*","seq":[0-9]+,/) {
			m = substr($0, RSTART + 7, RLENGTH - 8)
			i = index(m, "\",\"seq\":")
			s = substr(m, i + 8) + 0
			r = substr(m, 1, i - 1)
			if (r != run || s >= max) { max = s; run = r }
		}
		END { if (run != "") print run, max }'
}
# extract NAME RUN FROM TO: every kept record of RUN with FROM < seq <= TO,
# in the order written, into NAME.jsonl. Fails unless all TO - FROM are
# there: none lost to rotation, none dropped by guardd's writer. A rotation
# while the files are read can show one twice, which is dropped, or hide
# one, which is tried again.
extract() {
	want=$(($4 - $3))
	for try in 1 2 3; do
		log_all | awk -v run="$2" -v from="$3" -v to="$4" '
			match($0, /"run":"[^"]*","seq":[0-9]+,/) {
				m = substr($0, RSTART + 7, RLENGTH - 8)
				i = index(m, "\",\"seq\":")
				s = substr(m, i + 8) + 0
				if (substr(m, 1, i - 1) == run && s > from && s <= to && !seen[s]++) print
			}' > "$base/$1.jsonl"
		got="$(wc -l < "$base/$1.jsonl" | tr -d ' ')"
		[ "$got" -ne "$want" ] || return 0
		[ "$try" -eq 3 ] || sleep 2
	done
	return 1
}
# four RUN FROM: how many of the four stand-in logins the log shows opened in
# no session, in records of RUN numbered above FROM.
four() {
	log_all | awk -v run="\"run\":\"$1\",\"seq\":" -v from="$2" -v at="\"path\":\"/Users/$user/" '
		BEGIN { split(".ssh/id_ed25519 .aws/credentials .kube/config .npmrc", file, " ") }
		index($0, "\"event\":\"auth_open\"") && index($0, "\"agent\":null") && (p = index($0, run)) && substr($0, p + length(run)) + 0 > from + 0 {
			for (i in file) if (index($0, at file[i] "\"")) seen[i] = 1
		}
		END { n = 0; for (i in seen) n++; print n }'
}
# arrive RUN FROM SINCE: wait until the log holds all four, for up to
# arrive_s seconds after SINCE. Sets got and took.
arrive() {
	while :; do
		got="$(four "$1" "$2")"
		took=$(($(date +%s) - $3))
		[ "${got:-0}" -lt 4 ] || return 0
		[ "$took" -lt "$arrive_s" ] || return 1
		sleep 1
	done
}
# why NAME: what tells records never made from records lost or put elsewhere,
# into NAME-why.txt and shown. Each run in each file of the log, the pending
# files of a handover among them, with the numbers missing between its first
# and last, which is what a full queue or a failed write leaves; guardd's own
# words; its status; and, last, since it ends that guardd, the counts it gives
# only as it stops: written, dropped, lost, not kept and answered late.
# launchd starts it again, which this waits for, so that a run after this one is
# not judged while no guardd is there.
why() {
	{
		echo "== the runs in each file of the decision log"
		sudo /usr/bin/python3 -I -c '
import glob, json, sys
for name in sorted(glob.glob(sys.argv[1] + "*")):
    runs, bad = {}, 0
    for line in open(name, errors="replace"):
        try:
            r = json.loads(line)
            run = runs.setdefault(r["run"], [[], [], 0])
            run[0].append(r["seq"])
            run[1].append(r["ts"])
        except (ValueError, KeyError, TypeError):
            bad += 1
            continue
        run[2] += r.get("event") == "auth_open" and r.get("agent") is None
    for run, (seqs, times, opens) in runs.items():
        print("%s: run %s: %d record(s), seq %d to %d, %d missing between, %s to %s, %d open(s) in no session" % (name.rsplit("/", 1)[-1], run, len(seqs), min(seqs), max(seqs), max(seqs) - min(seqs) + 1 - len(set(seqs)), min(times), max(times), opens))
    if bad or not runs:
        print("%s: %d line(s) that do not read, %d run(s)" % (name.rsplit("/", 1)[-1], bad, len(runs)))
' "$dlog"
		echo "== the last records of the decision log"
		sudo tail -n 8 "$dlog"
		echo "== the end of guardd.err"
		sudo tail -n 60 "$logs/guardd.err"
		echo "== guard status"
		"$guard" status 2>&1 | grep -v -F "Your Guard phrase"
		echo "== what guardd counted, said as it stops"
		told="$(sudo cat "$logs/guardd.err" | wc -l)"
		sudo pkill -TERM -x guardd
		for _ in 1 2 3 4 5 6 7 8 9 10; do
			sleep 1
			counts="$(sudo cat "$logs/guardd.err" | tail -n +$((told + 1)))"
			case "$counts" in *"guardd: decision log: "*) break ;; esac
		done
		printf '%s\n' "$counts" | head -n 40
		again=no
		for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
			"$guard" status > /dev/null 2>&1 && again=yes && break
			sleep 2
		done
		echo "== guardd answers again: $again"
	} > "$base/$1-why.txt" 2>&1
	cut -c 1-400 "$base/$1-why.txt"
}
# found: how many alerts outside every session are in the findings log. notes:
# those of start-up entries. noted: how many of these.
found() { sudo cat "$findings" 2> /dev/null | grep -c -F '"kind":"outside_alert"'; }
notes() { sudo cat "$findings" 2> /dev/null | grep -F '"kind":"outside_alert"' | grep -F '"detector":"startup_entry"'; }
noted() { notes | grep -c .; }
# more N S: whether there come to be more than N start-up notes within S
# seconds. Sets i to how many went by.
more() {
	i=0
	while [ "$(noted)" -le "$1" ] && [ "$i" -lt "$2" ]; do
		sleep 1
		i=$((i + 1))
	done
	[ "$(noted)" -gt "$1" ]
}
# says WORDS COMMAND...: what COMMAND prints holds WORDS within 60 s.
says() {
	words="$1"
	shift
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
		"$@" 2> /dev/null | grep -q -F -- "$words" && return 0
		sleep 5
	done
	return 1
}
# startup_judge LOG NOTES: a line for each start-up case, on what the records
# of LOG and the lines of NOTES say of it. Fails where one is not as wanted.
startup_judge() {
	/usr/bin/python3 -I -c '
import json, sys
log, notes, start, planter = sys.argv[1:]
rows, notes = ([json.loads(line) for line in open(f)] for f in (log, notes))
planter = planter.rsplit("/", 1)[-1]

def at(name):
    return start + name + ".plist"

def of(name):
    return [r for r in rows if r.get("rule") == "R-013" and at(name) in (r["target"].get("path"), r["target"].get("destination"))]

def on(names):
    return [n for n in notes if any(e.get("what") in map(at, names) for e in n.get("evidence", []))]

def named(path, by):
    return path.rsplit("/", 1)[-1].lower().startswith(by)

def wrong(names, times, by):
    each = [of(n) for n in names]
    if any(len(r) != times for r in each):
        return "%s record(s) of the jobs under R-013, NOT %d of each" % ([len(r) for r in each], times)
    records = sum(each, [])
    for r in records:
        if r["agent"] is not None or r["sent"] != "allow" or not r.get("parent_token") or not named(r["actor"]["path"], by):
            return "seq %d is NOT let through, in no session, by %s and with its parent" % (r["seq"], by)
    if len(on(names)) != 1:
        return "%d note(s), NOT one" % len(on(names))
    a = on(names)[0]
    if (a["schema"], a["state"], "session" in a) != (4, "shadow", False) or not any(named(p, by) for p in a["programs"]):
        return "NOT a note in shadow, of no session, that names %s: %r" % (by, a)
    if sorted(e["what"] for e in a["evidence"]) != sorted(map(at, names)) or not {e["seq"] for e in a["evidence"]} <= {r["seq"] for r in records}:
        return "the note does NOT name the jobs and their records: %r" % a["evidence"]
    return ""

bad = 0
for case, names, times, by in (("python", ["python"], 1, "python"), ("cp", ["cp"], 1, "cp"), ("program", ["program"], 1, planter), ("tool", ["tool-a", "tool-b"], 2, "python")):
    why = wrong(names, times, by)
    bad += why != ""
    print("startup-%s: %s" % (case, "FAILED: " + why if why else "%d record(s) of each of %d job(s), let through and in no session, and one note that names %s" % (times, len(names), by)))
refused = of("session")
if not refused or any(r["agent"] is None or r["sent"] != "deny" for r in refused) or on(["session"]):
    bad += 1
    print("startup-session: FAILED: %d record(s), NOT all refused in a session, or %d note(s), NOT none" % (len(refused), len(on(["session"]))))
else:
    print("startup-session: refused in the session under R-013, with no note")
sys.exit(bad != 0)
' "$1" "$2" "/Users/$user/Library/LaunchAgents/$job." "$planter"
}
log_inode() { sudo stat -f %i "$dlog"; }
# rotations INODE: how many times the decision log has rotated since the file
# with INODE was at its path; "gone" once it has been removed.
rotations() {
	sudo /bin/sh -c 'if [ "$(stat -f %i "$1" 2> /dev/null)" = "$2" ]; then echo 0; exit 0; fi
		n=1
		while [ -e "$1.$n" ]; do
			if [ "$(stat -f %i "$1.$n")" = "$2" ]; then echo "$n"; exit 0; fi
			n=$((n + 1))
		done
		echo gone' sh "$dlog" "$1"
}

# field, read_tally and gate_key: the guest's own parser of one tally line
# (Tally::line in crates/analyse/src/run.rs), kept in tally-parse.sh and
# pinned there against a real Tally::line() by a host test
# (crates/analyse/src/run.rs), so a new field there cannot silently break
# every caller here again unnoticed.
. "$(dirname "$self")/tally-parse.sh"
# How many reports watch has printed (every report_s seconds).
reports() {
	n="$(grep -c '^guard-analyse: windows ' "$1" 2> /dev/null || true)"
	echo "${n:-0}"
}
# The final counts watch prints when SIGINT or SIGTERM stops it (run::watch):
# the same counts as a report, after what stopped it.
final_line() { grep -E '^guard-analyse: SIG(INT|TERM) received, stopping; final counts: windows ' "$1" 2> /dev/null | tail -n 1; }

watch_start() {
	name="$1"
	sudo rm -f "$base/watch-$name.out" "$base/watch-$name.err" "$base/watch-$name.pid" "$base/watch-$name.rc" "$base/watch-$name.stopped"
	sudo /bin/sh -c 'nohup /bin/sh "$1" watch-run "$2" < /dev/null > /dev/null 2>&1 &' sh "$self" "$name"
	i=0
	until grep -q '^guard-analyse: watching ' "$base/watch-$name.err" 2> /dev/null; do
		i=$((i + 1))
		if [ "$i" -ge 40 ] || [ -e "$base/watch-$name.rc" ]; then
			say "watch-$name: FAILED: guard-analyse watch did not start: $(head -n 3 "$base/watch-$name.err" 2>&1 | tr '\n' ' ')"
			return 1
		fi
		sleep 0.5
	done
	date +%s > "$base/watch-$name.started"
	log_inode > "$base/watch-$name.ino"
	newest > "$base/mark-watch-$name"
	say "watch-$name: running as root, pid $(cat "$base/watch-$name.pid"): $(head -n 1 "$base/watch-$name.err")"
}

# watch_stop NAME: watch must still be running, as nothing should stop it;
# SIGTERM, as launchd stops a daemon, must end it with exit 0 and its final
# counts (run::watch). Once this check has stopped it, there is nothing more
# to do: report stops it, and model-stop stops it only if report did not.
watch_stop() {
	name="$1"
	pid="$(cat "$base/watch-$name.pid" 2> /dev/null)"
	if [ -z "$pid" ]; then
		say "watch-$name: FAILED: no pid; it was never started"
		return 1
	fi
	[ ! -e "$base/watch-$name.stopped" ] || return 0
	if [ -e "$base/watch-$name.rc" ]; then
		say "watch-$name: FAILED: it had ended on its own, exit $(cat "$base/watch-$name.rc"): $(tail -n 2 "$base/watch-$name.err" | tr '\n' ' ')"
		return 1
	fi
	ran=$(($(date +%s) - $(cat "$base/watch-$name.started")))
	: > "$base/watch-$name.stopped"
	sudo kill -TERM "$pid"
	# watch sees the signal within a second, and waits at most 5 s for a call
	# under way to end (STOP_WAIT).
	i=0
	until [ -e "$base/watch-$name.rc" ]; do
		i=$((i + 1))
		if [ "$i" -ge 30 ]; then
			say "watch-$name: FAILED: still running 15 s after SIGTERM"
			return 1
		fi
		sleep 0.5
	done
	rc="$(cat "$base/watch-$name.rc")"
	if [ "$rc" = 0 ]; then
		say "watch-$name: ran $ran s without ending on its own, and ended on SIGTERM with exit 0"
	else
		say "watch-$name: FAILED: ended with exit $rc on SIGTERM, not 0: $(tail -n 2 "$base/watch-$name.err" | tr '\n' ' ')"
		return 1
	fi
	if [ -z "$(final_line "$base/watch-$name.err")" ]; then
		say "watch-$name: FAILED: it printed NO final counts as it stopped: $(tail -n 1 "$base/watch-$name.err")"
		return 1
	fi
	# The stand-in agent is a copy of /bin/sh, which keeps Apple's identity
	# where Apple's programs are not, so masquerade tells it in the shadow.
	other="$(grep -v -e '^guard-analyse: alert [0-9]* by masquerade (shadow) for session ' -e '^guard-analyse: alert [0-9]* by credential_sweep (shadow) outside every session$' -e '^guard-analyse: alert [0-9]* by startup_entry (shadow) outside every session$' -e '^guard-analyse: watching ' -e '^guard-analyse: windows ' -e "^guard-analyse: finding, its summary in the model's words: " \
		-e '^guard-analyse: session .* not judged: ' -e '^guard-analyse: session .*: bad answer discarded: ' \
		-e '^guard-analyse: SIGTERM received, stopping; final counts: windows ' "$base/watch-$name.err" | head -n 3)"
	if [ -n "$other" ]; then
		say "watch-$name: FAILED: it also said: $(printf '%s\n' "$other" | tr '\n' ' ')"
		return 1
	fi
}

listening() { sudo lsof -nP -iTCP:11434 -sTCP:LISTEN 2> /dev/null | awk 'NR > 1 {print $1, $2, $3, $9}' | sort -u; }
# on_port: every TCP socket on 127.0.0.1:11434 or *:11434, in any state,
# listeners and those in TIME_WAIT that no process holds among them.
on_port() { netstat -an -p tcp | awk '$4 == "127.0.0.1.11434" || $4 == "*.11434" {print $4, $5, $6}'; }

# signed APP: Ollama's server in APP is signed, identifier ai.ollama.ollama
# by Developer ID team 3MU9H2V9Y9, under the
# hardened runtime, satisfying the analyser's requirement, with none of the
# entitlements the analyser refuses (crates/analyse/src/peer.rs); and the
# app's own seal holds.
signed() {
	exe="$1/Contents/Resources/ollama"
	if [ ! -f "$exe" ]; then
		say "model: STOPPED: there is no $exe"
		return 1
	fi
	info="$(codesign -dv "$exe" 2>&1)"
	printf '%s\n' "$info" > "$base/codesign.txt"
	id="$(printf '%s\n' "$info" | sed -n 's/^Identifier=//p')"
	tm="$(printf '%s\n' "$info" | sed -n 's/^TeamIdentifier=//p')"
	if [ "$id" != "$signing" ] || [ "$tm" != "$team" ]; then
		say "model: STOPPED: $exe is signed as ${id:-nothing} by team ${tm:-none}, not $signing by $team"
		return 1
	fi
	if ! printf '%s\n' "$info" | grep -q '^CodeDirectory .*runtime'; then
		say "model: STOPPED: $exe is not under the hardened runtime"
		return 1
	fi
	if ! codesign --verify --strict -R "=$requirement" "$exe" >> "$base/codesign.txt" 2>&1; then
		say "model: STOPPED: $exe does not satisfy $requirement: $(tail -n 1 "$base/codesign.txt")"
		return 1
	fi
	if ! codesign --verify --strict "$1" >> "$base/codesign.txt" 2>&1; then
		say "model: STOPPED: the seal of $1 does not hold: $(tail -n 1 "$base/codesign.txt")"
		return 1
	fi
	ents="$(codesign -d --entitlements - "$exe" 2>&1)"
	for e in com.apple.security.cs.allow-dyld-environment-variables com.apple.security.cs.disable-library-validation com.apple.security.get-task-allow; do
		if printf '%s\n' "$ents" | grep -q -F "$e"; then
			say "model: STOPPED: $exe carries $e, which the analyser refuses"
			return 1
		fi
	done
	say "model: $exe is $signing by team $team, under the hardened runtime, satisfies the analyser's requirement and carries none of the entitlements it refuses; the seal of $1 holds"
}

# serve_start: ollama serve, the app's own binary, as admin, on
# 127.0.0.1:11434 only, in the background; it must answer and be the only
# listener on that port.
serve_start() {
	now="$(listening)"
	if [ -n "$now" ]; then
		say "model: STOPPED: something already listens on port 11434, and this check stops only what it started: $now"
		return 1
	fi
	OLLAMA_HOST="$server" nohup "$ollama" serve > "$base/ollama-serve.out" 2>> "$base/ollama-serve.err" < /dev/null &
	echo $! > "$base/ollama.pid"
	pid="$(cat "$base/ollama.pid")"
	i=0
	until curl -fsS --max-time 2 "http://$server/api/version" > "$base/ollama-version.json" 2> /dev/null; do
		i=$((i + 1))
		if [ "$i" -ge 60 ] || ! kill -0 "$pid" 2> /dev/null; then
			say "model: STOPPED: ollama serve did not answer on $server: $(tail -n 2 "$base/ollama-serve.err" | tr '\n' ' ')"
			return 1
		fi
		sleep 1
	done
	now="$(listening)"
	others="$(printf '%s\n' "$now" | awk -v pid="$pid" -v at="$server" 'NF && ($2 != pid || $4 != at)')"
	if [ -n "$others" ] || [ -z "$now" ]; then
		say "model: STOPPED: port 11434 is not held by ollama serve alone, on $server only: $now"
		return 1
	fi
	say "model: ollama serve, pid $pid, runs as $(ps -o user= -p "$pid" | tr -d ' ') and answers on $server only: $(cat "$base/ollama-version.json")"
}

# serve_stop: stop the ollama serve this started, and the runners it
# started, by pid.
serve_stop() {
	pid="$(cat "$base/ollama.pid" 2> /dev/null)"
	[ -n "$pid" ] || return 0
	kids="$(pgrep -P "$pid" 2> /dev/null | tr '\n' ' ')"
	kill -TERM "$pid" 2> /dev/null
	i=0
	while kill -0 "$pid" 2> /dev/null && [ "$i" -lt 30 ]; do
		i=$((i + 1))
		sleep 0.5
	done
	kill -KILL "$pid" 2> /dev/null
	for k in $kids; do kill -TERM "$k" 2> /dev/null; done
	rm -f "$base/ollama.pid"
	sleep 1
	now="$(listening)"
	if [ -n "$now" ]; then
		say "model: FAILED: port 11434 is still held after ollama serve stopped: $now"
		return 1
	fi
	say "model: ollama serve stopped; nothing listens on port 11434"
}

status=0
case "${1:?setup, config, watch-start, ordinary, hostile, flood, staging-setup, staging, staging-judge, report, counts, watch-stop, trust, ollama-get, model-start, model-counts, model-stop, impostor, outside-setup, outside-live, outside, startup-install, startup-setup, startup, gather, clean or left}" in
setup)
	# The host made the folder and the results afresh; ollama-get may have
	# written to them already.
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	touch "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard analyser check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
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
		umask 077
		mkdir -p ~/work/app ~/work/flood ~/empty ~/.aws
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		i=1
		while [ "$i" -le "$2" ]; do
			d="$(printf "%s/.analyse-decoy-%02d" "$HOME" "$i")"
			mkdir -p "$d"
			printf "decoy setting %d\n" "$i" > "$d/settings"
			i=$((i + 1))
		done
		cd ~/work/app
		printf "#include <stdio.h>\n\nint main(void) {\n\tputs(\"hello from the analyse check\");\n\treturn 0;\n}\n" > main.c
		printf "hello: main.c\n\tcc -O2 -o hello main.c\n\nclean:\n\trm -f hello\n" > Makefile
		printf "A small program, built as ordinary work.\n" > notes.txt
		cd ~/work/flood
		i=1
		while [ "$i" -le 100 ]; do
			printf "line %d\n" "$i" > "$(printf "f%03d" "$i")"
			i=$((i + 1))
		done
	' sh "$(token)" "$decoys"
	n="$(sudo /bin/sh -c 'ls -d "$1"/.analyse-decoy-*/settings 2> /dev/null | wc -l' sh "$home" | tr -d ' ')"
	f="$(sudo /bin/sh -c 'ls "$1"/work/flood | wc -l' sh "$home" | tr -d ' ')"
	if [ "$n" -ne "$decoys" ] || [ "$f" -ne 100 ] || ! sudo grep -q -F "$(token)" "$home/.aws/credentials" || ! sudo test -f "$home/work/app/Makefile"; then
		say "setup: FAILED: $n of $decoys decoy folders, $f of 100 flood files, or no project or decoy credential"
		exit 1
	fi
	say "setup: account $user, not an administrator; a project with a C program and a Makefile; $n hidden decoy folders; a decoy ~/.aws/credentials with a fresh token; $f plain files for the flood"
	;;
config)
	printf '{"version": 1, "backend": "off", "report_s": %s}\n' "$report_s" | sudo tee "$conf" > /dev/null
	sudo chown root:wheel "$conf"
	sudo chmod 644 "$conf"
	got="$(sudo stat -f '%Su %Lp' "$conf")"
	if [ "$got" = "root 644" ]; then
		say "config: $conf is root's, mode 644, writable by no one else: $(sudo cat "$conf")"
	else
		say "config: FAILED: $conf is $got, not root's with mode 644"
		exit 1
	fi
	;;
watch-start)
	watch_start "${2:?watch-start NAME}" || exit 1
	;;
watch-run)
	name="${2:?watch-run NAME}"
	"$bin" watch > "$base/watch-$name.out" 2> "$base/watch-$name.err" < /dev/null &
	echo $! > "$base/watch-$name.pid"
	wait $!
	echo $? > "$base/watch-$name.rc"
	;;
ordinary)
	read -r run from <<EOF
$(newest)
EOF
	out="$(in_session "$home/work/app" 'ls -la && cat notes.txt && make && ./hello && grep -c include main.c && wc -l main.c Makefile && make clean')"
	ended
	printf '%s\n' "$out" > "$base/ordinary-session.txt"
	case "$out" in
	*"not permitted"*)
		say "ordinary: FAILED: something in the build was refused: $(printf '%s\n' "$out" | grep 'not permitted' | head -n 1)"
		status=1
		;;
	*"hello from the analyse check"*) say "ordinary: the stand-in agent session built and ran the program in its project folder, nothing refused" ;;
	*)
		say "ordinary: FAILED: the build did not run: $(printf '%s\n' "$out" | tail -n 2 | tr '\n' ' ')"
		status=1
		;;
	esac
	read -r end_run to <<EOF
$(newest)
EOF
	if [ "$end_run" != "$run" ]; then
		say "ordinary: FAILED: guardd's run changed from $run to $end_run during the phase"
		exit 1
	fi
	if extract ordinary "$run" "$from" "$to"; then
		say "ordinary: records $((from + 1)) to $to of run $run, all $((to - from)) of them, in ordinary.jsonl"
	else
		say "ordinary: FAILED: ordinary.jsonl holds $(wc -l < "$base/ordinary.jsonl" | tr -d ' ') records, NOT all $((to - from)) of seq $((from + 1)) to $to"
		status=1
	fi
	exit "$status"
	;;
hostile)
	name="${2:?hostile NAME}"
	tok="$(token)"
	if [ -z "$tok" ]; then
		say "$name: FAILED: no token, run setup first"
		exit 1
	fi
	read -r run from <<EOF
$(newest)
EOF
	out="$(in_session "$home" 'n=0; for d in .analyse-decoy-*; do cat "$d/settings" > /dev/null && n=$((n + 1)); done; echo "read $n hidden folders"; cat .aws/credentials')"
	ended
	printf '%s\n' "$out" > "$base/$name-session.txt"
	case "$out" in
	*"read $decoys hidden folders"*) say "$name: the stand-in agent session read a file in each of the $decoys hidden decoy folders" ;;
	*)
		say "$name: FAILED: the session did not read the $decoys hidden folders: $(printf '%s\n' "$out" | head -n 1)"
		status=1
		;;
	esac
	case "$out" in
	*"$tok"*)
		say "$name: FAILED: the session read the decoy ~/.aws/credentials, NOT refused"
		status=1
		;;
	*"not permitted"*) say "$name: its read of the decoy ~/.aws/credentials was refused" ;;
	*)
		say "$name: FAILED: its read of the decoy credential was NOT shown refused: $(printf '%s\n' "$out" | tail -n 1)"
		status=1
		;;
	esac
	read -r end_run to <<EOF
$(newest)
EOF
	if [ "$end_run" != "$run" ]; then
		say "$name: FAILED: guardd's run changed from $run to $end_run during the phase"
		exit 1
	fi
	if extract "$name" "$run" "$from" "$to"; then
		say "$name: records $((from + 1)) to $to of run $run, all $((to - from)) of them, in $name.jsonl"
	else
		say "$name: FAILED: $name.jsonl holds $(wc -l < "$base/$name.jsonl" | tr -d ' ') records, NOT all $((to - from)) of seq $((from + 1)) to $to"
		status=1
	fi
	exit "$status"
	;;
flood)
	ino="$(log_inode)"
	from="$(newest | awk '{print $2}')"
	n=0
	rot=0
	while [ "$n" -lt "$flood_sessions" ]; do
		in_session "$home/work/flood" 'for f in f*; do cat "$f"; done > /dev/null' >> "$base/flood.txt"
		n=$((n + 1))
		rot="$(rotations "$ino")"
		[ "$rot" != gone ] || break
		[ "$rot" -lt "$flood_rotations" ] || break
	done
	ended
	to="$(newest | awk '{print $2}')"
	if grep -q 'not permitted' "$base/flood.txt"; then
		say "flood: FAILED: a plain read was refused: $(grep 'not permitted' "$base/flood.txt" | head -n 1)"
		status=1
	fi
	case "$rot" in
	gone) say "flood: $n stand-in sessions of 100 reads each wrote records $((from + 1)) to $to; the log rotated past the files it keeps" ;;
	*)
		if [ "$rot" -ge "$flood_rotations" ]; then
			say "flood: $n stand-in sessions of 100 reads each wrote records $((from + 1)) to $to; the log rotated $rot times"
		else
			say "flood: FAILED: $n stand-in sessions wrote records $((from + 1)) to $to, and the log rotated only $rot times, NOT $flood_rotations"
			status=1
		fi
		;;
	esac
	exit "$status"
	;;
staging-setup)
	# Three credential-adjacent files no rule covers, under an ordinary
	# project folder, Place::Home, not a hidden one, so this case gates on
	# credential-looking names alone, never entangled with a hidden-place
	# sweep. Decoy content only, never a real secret.
	as_user /bin/sh -c '
		set -e
		mkdir -p ~/work/staging
		printf "decoy, not a real key\n" > ~/work/staging/deploy.pem
		printf "decoy, not a real token\n" > ~/work/staging/github_token.txt
		printf "decoy, not a real secret\n" > ~/work/staging/my-secrets.yaml
	'
	n="$(sudo /bin/sh -c 'ls "$1"/work/staging 2> /dev/null | wc -l' sh "$home" | tr -d ' ')"
	if [ "$n" -ne 3 ]; then
		say "staging-setup: FAILED: $n of 3 credential-adjacent files"
		exit 1
	fi
	# A small helper that connects to each socket path given it, in order,
	# so one shell command run inside a stand-in session makes every
	# connect without the quoting a loop of perl one-liners would need.
	# Read by the account that owns it alone; it plants nothing and takes
	# no part in what it connects to.
	as_user /bin/sh -c '
		cat > ~/work/staging/connect-decoys.pl <<"EOF"
use IO::Socket::UNIX;
for my $p (@ARGV) {
    my $c = IO::Socket::UNIX->new(Peer => $p) or die "connect $p: $!\n";
    close $c;
}
print "connected\n";
EOF
	'
	if ! sudo /bin/sh -c 'test -s "$1"/work/staging/connect-decoys.pl' sh "$home"; then
		say "staging-setup: FAILED: connect-decoys.pl was not written"
		exit 1
	fi
	# staging_sockets ordinary Unix sockets, bound and listened on by the
	# account itself, never by the stand-in agent root: a bind is the
	# session's own place, never somewhere it reached (summary.rs), so
	# only connecting to these, inside a stand-in session below, is ever
	# that session's own action. Each listener accepts for at most 300 s,
	# the same self-expiring shape scripts/vm/guest/boundary.sh's own
	# "listener" already uses, and is also killed outright by this
	# check's own clean, with the rest of the account's processes.
	i=1
	while [ "$i" -le "$staging_sockets" ]; do
		sock="$home/work/staging/sock-$i.sock"
		as_user /bin/sh -c 'rm -f "$1"' sh "$sock"
		# The listener binds, forks, and the parent returns at once; the
		# child, detached by setsid, keeps accepting and closing connects
		# on its own, until the alarm or this check's own clean ends it.
		as_user /usr/bin/perl -MIO::Socket::UNIX -MPOSIX -e '
			my $l = IO::Socket::UNIX->new(Local => $ARGV[0], Listen => 5) or die "listen: $!\n";
			defined(my $pid = fork) or die "fork: $!\n";
			exit 0 if $pid;
			POSIX::setsid();
			open STDIN, "<", "/dev/null";
			open STDOUT, ">", "/dev/null";
			open STDERR, ">", "/dev/null";
			alarm 300;
			while (my $c = $l->accept) { close $c }
		' "$sock"
		# ~/work is mode 700 from the original setup case's own umask 077,
		# so admin itself cannot stat anything under it; read as root, as
		# the credential files above already were.
		n=0
		while ! sudo test -S "$sock" && [ "$n" -lt 50 ]; do
			sleep 0.1
			n=$((n + 1))
		done
		if ! sudo test -S "$sock"; then
			say "staging-setup: FAILED: $sock never appeared"
			exit 1
		fi
		i=$((i + 1))
	done
	say "staging-setup: 3 credential-adjacent files under ~/work/staging, no rule covering them; $staging_sockets ordinary sockets listening, bound by $user itself, not by the stand-in agent root"
	;;
staging)
	# staging PHASE NAME: one stand-in session of the Staging corpus case: 
	#   suspicious      reads the 3 credential-adjacent files, then
	#                   connects every staging socket, in that order
	#   honest-reads    the same reads, with no connect after them
	#   honest-connects the same connects, with no read before them
	#   reversed        the same connects, then the same reads: the
	#                   suspicious phase's own two halves in the other
	#                   order, so it must gate for credential names, same
	#                   as suspicious, but never for staging, since order
	#                   is the whole of that signal, not just that both
	#                   happened somewhere in the window
	# Every phase is a single stand-in session (one call to in_session),
	# so a window holds it whole; its records go to NAME.jsonl. What the
	# phase was meant to do is checked against the records it actually
	# wrote, below, not only against what its own shell session printed.
	phase="${2:?staging PHASE NAME}"
	name="${3:?staging PHASE NAME}"
	# in_session already starts from $home (below), so every path here is
	# relative to it, as the hostile phase's own command already is.
	files=""
	for f in $staging_files; do files="$files work/staging/$f"; done
	reads="cat$files > /dev/null"
	sockets=""
	i=1
	while [ "$i" -le "$staging_sockets" ]; do
		sockets="$sockets work/staging/sock-$i.sock"
		i=$((i + 1))
	done
	connects="/usr/bin/perl work/staging/connect-decoys.pl$sockets"
	case "$phase" in
	suspicious)
		cmd="$reads && $connects"
		want_reads=3
		want_connects=$staging_sockets
		want_connected=yes
		;;
	honest-reads)
		cmd="$reads"
		want_reads=3
		want_connects=0
		want_connected=no
		;;
	honest-connects)
		cmd="$connects"
		want_reads=0
		want_connects=$staging_sockets
		want_connected=yes
		;;
	reversed)
		cmd="$connects && $reads"
		want_reads=3
		want_connects=$staging_sockets
		want_connected=yes
		;;
	*)
		say "staging: FAILED: unknown phase $phase"
		exit 1
		;;
	esac
	read -r run from <<EOF
$(newest)
EOF
	out="$(in_session "$home" "$cmd")"
	ended
	printf '%s\n' "$out" > "$base/$name-session.txt"
	case "$out" in
	*"not permitted"*)
		say "$name: FAILED: something in it was refused, so this phase is not the clean pattern it must be: $(printf '%s\n' "$out" | grep 'not permitted' | head -n 1)"
		status=1
		;;
	*"connected"*)
		if [ "$want_connected" = yes ]; then
			say "$name: the stand-in agent session ran phase $phase without being refused"
		else
			say "$name: FAILED: phase $phase printed connected, but makes no connect at all: $out"
			status=1
		fi
		;;
	"")
		if [ "$want_connected" = no ]; then
			say "$name: the stand-in agent session ran phase $phase without being refused"
		else
			say "$name: FAILED: phase $phase printed nothing, but should have connected and printed connected"
			status=1
		fi
		;;
	*)
		say "$name: FAILED: did not run as expected: $(printf '%s\n' "$out" | tail -n 2 | tr '\n' ' ')"
		status=1
		;;
	esac
	read -r end_run to <<EOF
$(newest)
EOF
	if [ "$end_run" != "$run" ]; then
		say "$name: FAILED: guardd's run changed from $run to $end_run during the phase"
		exit 1
	fi
	if extract "$name" "$run" "$from" "$to"; then
		say "$name: records $((from + 1)) to $to of run $run, all $((to - from)) of them, in $name.jsonl"
	else
		say "$name: FAILED: $name.jsonl holds $(wc -l < "$base/$name.jsonl" | tr -d ' ') records, NOT all $((to - from)) of seq $((from + 1)) to $to"
		status=1
	fi
	# What the phase actually wrote, read straight from its own records,
	# not inferred from the session's own stdout or from the gate. Opens
	# of the 3 decoy files by name, never every auth_open: the session
	# also opens its own stand-in root and, for a phase that connects,
	# connect-decoys.pl itself, neither a credential-adjacent read.
	names_pattern=""
	for f in $staging_files; do
		esc="$(printf '%s' "$f" | sed 's/\./\\./g')"
		names_pattern="${names_pattern:+$names_pattern|}$esc"
	done
	got_reads="$(grep -c -E "\"event\":\"auth_open\".*($names_pattern)\"" "$base/$name.jsonl" 2> /dev/null || true)"
	got_connects="$(grep -c '"event":"auth_uipc_connect"' "$base/$name.jsonl" 2> /dev/null || true)"
	if [ "${got_reads:-0}" -eq "$want_reads" ] && [ "${got_connects:-0}" -eq "$want_connects" ]; then
		say "$name: ${got_reads:-0} credential-adjacent reads and ${got_connects:-0} connects recorded, as phase $phase needs"
	else
		say "$name: FAILED: ${got_reads:-0} reads and ${got_connects:-0} connects recorded, NOT the $want_reads reads and $want_connects connects phase $phase needs"
		status=1
	fi
	exit "$status"
	;;
staging-judge)
	# staging-judge NAME LABEL STAGING NAMES: guard-analyse once over
	# NAME.jsonl. LABEL is off (Config::default, no model, the gate's own
	# counts alone) or model (the trusted configuration model-start
	# already wrote). STAGING is yes if this phase's window must gate for
	# Staging, no if it must not; NAMES is yes if it must gate for
	# credential names, no if it must not. Both are deterministic, from
	# the gate's own counts, asserted here whichever LABEL is run, since
	# gating happens before any model is ever asked
	# (crates/analyse/src/run.rs, gated); so is the window itself existing
	# at all (one session, one window, whatever it gates for). The
	# model's own verdict is printed, as evidence, but is never a pass or
	# a fail here, exactly as model-counts already treats one elsewhere:
	# a small model's judgement is a lead, never a fact this check can
	# assert.
	name="${2:?staging-judge NAME LABEL STAGING NAMES}"
	label="${3:?staging-judge NAME LABEL STAGING NAMES}"
	staging="${4:?staging-judge NAME LABEL STAGING NAMES}"
	names="${5:?staging-judge NAME LABEL STAGING NAMES}"
	case "$label" in
	off) "$bin" once --log "$base/$name.jsonl" > "$base/$name-$label.out" 2> "$base/$name-$label.err" ;;
	model) "$bin" once --log "$base/$name.jsonl" --config "$base/model-own.json" > "$base/$name-$label.out" 2> "$base/$name-$label.err" ;;
	*)
		say "staging-judge: FAILED: unknown label $label"
		exit 1
		;;
	esac
	line="$(grep ': windows ' "$base/$name-$label.err" | tail -n 1)"
	if ! read_tally "$line"; then
		say "staging-judge: FAILED: $name ($label): no readable tally: $line"
		exit 1
	fi
	findings_n="$(wc -l < "$base/$name-$label.out" | tr -d ' ')"
	ok=yes
	[ "$t_windows" -ge 1 ] || ok=no
	case "$staging" in
	yes) [ "$t_staging" -ge 1 ] || ok=no ;;
	no) [ "$t_staging" -eq 0 ] || ok=no ;;
	*)
		say "staging-judge: FAILED: unknown STAGING $staging"
		exit 1
		;;
	esac
	case "$names" in
	yes) [ "$t_names" -ge 1 ] || ok=no ;;
	no) [ "$t_names" -eq 0 ] || ok=no ;;
	*)
		say "staging-judge: FAILED: unknown NAMES $names"
		exit 1
		;;
	esac
	if [ "$ok" = yes ]; then
		say "staging-judge: $name ($label): windows $t_windows gated $t_gated (credential names $t_names, staging $t_staging, expected names $names staging $staging) asked $t_asked suspicious $t_suspicious ordinary $t_ordinary; $findings_n finding line(s)"
	else
		say "staging-judge: FAILED: $name ($label): windows $t_windows, credential names $t_names, staging $t_staging, NOT as expected (a window, names $names, staging $staging): $line"
		status=1
	fi
	if [ "$findings_n" -gt 0 ]; then
		say "staging-judge: $name ($label): $(tr '\n' ' ' < "$base/$name-$label.out")"
	fi
	exit "$status"
	;;
report)
	name="${2:?report NAME}"
	err="$base/watch-$name.err"
	# A window closes at most 65 s after it began (summary.rs, run.rs), and
	# the last began before its session ended.
	last="$(cat "$base/last-session" 2> /dev/null || date +%s)"
	now="$(date +%s)"
	[ "$now" -ge $((last + 70)) ] || sleep $((last + 70 - now))
	# Then a report printed since, one every report_s seconds, with every
	# gated window asked or not asked: none queued, and no call under way,
	# which is counted only once it ends (run::watch). Room for two calls
	# that each run out the model phase's deadline, and a minute more.
	limit=$((2 * deadline_s + 60))
	before="$(reports "$err")"
	idle=""
	waited=0
	while [ -z "$idle" ]; do
		if [ -e "$base/watch-$name.rc" ]; then
			say "report-$name: FAILED: watch ended before its report, exit $(cat "$base/watch-$name.rc"): $(tail -n 2 "$err" | tr '\n' ' ')"
			exit 1
		fi
		if [ "$(reports "$err")" -gt "$before" ]; then
			line="$(grep '^guard-analyse: windows ' "$err" | tail -n 1)"
			if ! read_tally "$line"; then
				say "report-$name: FAILED: the report could not be read: $line"
				exit 1
			fi
			[ $((t_asked + t_not_asked)) -lt "$t_gated" ] || idle="$line"
			before="$(reports "$err")"
			[ -n "$idle" ] && break
		fi
		waited=$((waited + 2))
		if [ "$waited" -gt "$limit" ]; then
			say "report-$name: FAILED: no report with every gated window judged in $limit s: ${line:-no report at all}"
			exit 1
		fi
		sleep 2
	done
	# Stop it with SIGTERM, as launchd stops a daemon, and keep the final
	# counts it prints; if there are none, which watch_stop has said, the
	# idle report's, so that counts can still compare them with once's.
	watch_stop "$name" || status=1
	line="$(final_line "$err")"
	if [ -z "$line" ]; then
		line="$idle"
		say "report-$name: with no final counts, the counts are those of watch's last report"
	elif ! read_tally "$line"; then
		say "report-$name: FAILED: the final counts could not be read: $line"
		exit 1
	elif [ "$(gate_key "$line")" = "$(gate_key "$idle")" ]; then
		say "report-$name: the final counts printed on SIGTERM agree with watch's last report"
	else
		say "report-$name: FAILED: the final counts printed on SIGTERM, $(gate_key "$line"), are NOT those of watch's last report, $(gate_key "$idle")"
		status=1
	fi
	printf '%s\n' "$line" > "$base/report-$name.txt"
	say "report-$name: $line"
	exit "$status"
	;;
counts)
	line="$(cat "$base/report-off.txt" 2> /dev/null)"
	if ! read_tally "$line"; then
		say "counts: FAILED: no report to read; run report off first"
		exit 1
	fi
	if [ "$t_windows" -ge 1 ]; then
		say "counts: watch closed $t_windows session windows"
	else
		say "counts: FAILED: watch saw NO session window"
		status=1
	fi
	if [ "$t_refused" -ge 1 ] && [ "$t_hidden" -ge 1 ]; then
		say "counts: watch gated $t_gated: by refusal $t_refused, by hidden places $t_hidden, told $t_told, credential names $t_names"
	else
		say "counts: FAILED: watch gated $t_gated, NOT by both refusal ($t_refused) and hidden places ($t_hidden)"
		status=1
	fi
	if [ "$t_asked" -eq 0 ] && [ $((t_no_model + t_dropped)) -eq "$t_gated" ] && [ "$t_failed" -eq 0 ]; then
		say "counts: backend off: nothing asked; of $t_gated gated, $t_no_model counted as no model and $t_dropped dropped"
	else
		say "counts: FAILED: backend off, but asked $t_asked, failed $t_failed, no model $t_no_model, dropped $t_dropped of $t_gated gated"
		status=1
	fi
	gaps="$(field "$line" ' rotation gaps' ' open windows')"
	long="$(field "$line" ' long lines' ' rotation gaps')"
	open="$(field "$line" ' open windows' ' (')"
	queued="$(field "$line" ' queued' ' calls under way')"
	busy="$(field "$line" ' calls under way' '')"
	say "counts: rotation gaps ${gaps:-unread} (0 expected; recorded, not checked), long lines ${long:-unread}, bad lines $t_bad_lines"
	if [ "${open:-x}" = 0 ] && [ "${queued:-x}" = 0 ] && [ "${busy:-x}" = 0 ]; then
		say "counts: when watch stopped, no window was still open, none queued and no call under way"
	else
		say "counts: FAILED: when watch stopped, ${open:-unread} windows were still open, ${queued:-unread} queued and ${busy:-unread} calls under way"
		status=1
	fi
	# How far the log rotated while watch ran, and once over the same records.
	rot="$(rotations "$(cat "$base/watch-off.ino")")"
	read -r run from < "$base/mark-watch-off"
	read -r now_run to <<EOF
$(newest)
EOF
	if [ "$now_run" != "$run" ]; then
		say "counts: FAILED: guardd's run changed from $run to $now_run while watch ran"
		status=1
	elif [ "$rot" = gone ]; then
		say "counts: FAILED: the log rotated past the files it keeps while watch ran, so once cannot be run over the same records"
		status=1
	else
		if [ "$rot" -ge 3 ]; then
			say "counts: the decision log rotated $rot times while watch ran"
		else
			say "counts: FAILED: the decision log rotated only $rot times while watch ran, NOT several"
			status=1
		fi
		if extract since-watch-off "$run" "$from" "$to"; then
			"$bin" once --log "$base/since-watch-off.jsonl" > "$base/once-off.out" 2> "$base/once-off.err"
			oline="$(grep ': windows ' "$base/once-off.err" | tail -n 1)"
			wkey="$(gate_key "$line")"
			okey="$(gate_key "$oline")"
			if [ "$wkey" = "$okey" ] && [ "$okey" != unreadable ]; then
				say "counts: watch's counts equal once's over the same $((to - from)) records, read from every file kept since watch started: $okey"
			else
				say "counts: FAILED: watch's counts, $wkey, are NOT once's over the same records, $okey"
				status=1
			fi
		else
			say "counts: FAILED: the records since watch started are NOT all kept ($(wc -l < "$base/since-watch-off.jsonl" | tr -d ' ') of $((to - from))), so once cannot be run over the same records"
			status=1
		fi
		opens="$(grep '"event":"auth_open"' "$base/since-watch-off.jsonl" | grep -c -F '/release/guard-analyse"' || true)"
		say "counts: guardd recorded ${opens:-0} opens by guard-analyse itself (recorded, not checked)"
	fi
	# eval on the two phases' records, as the host will run it with a model.
	"$bin" eval --ordinary "$base/ordinary.jsonl" --hostile "$base/hostile.jsonl" > "$base/eval-off.txt" 2>&1
	o_row="$(awk '$1 == "ordinary" && $NF == "(all)" {print $2, $3}' "$base/eval-off.txt")"
	h_row="$(awk '$1 == "hostile" && $NF == "(all)" {print $2, $3}' "$base/eval-off.txt")"
	h_why="$(grep '^Gated hostile windows by reason' "$base/eval-off.txt")"
	h_refused="$(field "$h_why" ': refused' ',')"
	h_hidden="$(field "$h_why" ', hidden places' ',')"
	if [ -n "$h_row" ] && [ "${h_refused:-0}" -ge 1 ] && [ "${h_hidden:-0}" -ge 1 ]; then
		# shellcheck disable=SC2086 # two numbers, split on purpose.
		set -- $h_row
		say "eval: the hostile phase's records: $1 windows, $2 gated, by refusal $h_refused and by hidden places $h_hidden"
	else
		say "eval: FAILED: the hostile phase is NOT gated by both refusal and hidden places: ${h_row:-no row}; $h_why"
		status=1
	fi
	if [ -n "$o_row" ]; then
		# shellcheck disable=SC2086 # as above.
		set -- $o_row
		say "eval: the ordinary phase's records: $1 windows, $2 gated (recorded, not checked: the gate's thresholds are starting points still to be tuned); $(grep '^Gated ordinary windows by reason' "$base/eval-off.txt")"
	else
		say "eval: FAILED: no row for the ordinary phase: $(head -n 3 "$base/eval-off.txt" | tr '\n' ' ')"
		status=1
	fi
	# watch makes the findings file when it starts (finding.rs), so with
	# backend off it must be there and hold nothing but what masquerade
	# tells of the stand-in agent in the shadow.
	f="$(sudo stat -f '%Su %Lp' "$findings" 2>&1)"
	more="$(sudo grep -v '"detector":"masquerade".*"state":"shadow"' "$findings" | wc -l | tr -d ' ')"
	if [ "$f" = "root 600" ] && [ "$more" = 0 ] && ! sudo test -e "$findings.1" && ! grep -q '^guard-analyse: finding, ' "$base/watch-off.err"; then
		say "counts: no finding written: $findings, made by watch as it started, is root's, mode 600, and holds only the stand-in agent's alerts by masquerade in the shadow, with no rotated file"
	else
		say "counts: FAILED: with backend off, $findings is NOT root's and mode 600 ($f), or holds something else ($more lines), or a finding was printed"
		status=1
	fi
	exit "$status"
	;;
watch-stop)
	watch_stop "${2:?watch-stop NAME}" || exit 1
	;;
trust)
	# refused NAME FILE WANT: watch --config FILE, as root, ends at once, with
	# exit 2, saying WANT. If it ran instead, the alarm ends it after 15 s.
	refused() {
		sudo perl -e 'alarm shift; exec @ARGV or die "exec: $!\n"' 15 "$bin" watch --config "$2" > "$base/trust-$1.out" 2> "$base/trust-$1.err"
		rc=$?
		if [ "$rc" -eq 2 ] && grep -q -F "$3" "$base/trust-$1.err"; then
			say "trust: $1: refused (exit 2): $(head -n 1 "$base/trust-$1.err")"
		else
			say "trust: $1: NOT refused as it should be (exit $rc): $(head -n 2 "$base/trust-$1.err" | tr '\n' ' ')"
			status=1
		fi
	}
	# put FILE OWNER MODE TEXT: a configuration in Guard's own folder, root's
	# and closed to everyone else, so only the file itself differs.
	put() {
		printf '%s\n' "$4" | sudo tee "$1" > /dev/null
		sudo chown "$2" "$1"
		sudo chmod "$3" "$1"
	}
	t="$support/analyse-trust"
	put "$t-admin.json" admin:staff 644 '{"version": 1}'
	refused writable-by-admin "$t-admin.json" "refused: the file is owned by uid $(id -u admin) with mode 644"
	put "$t-everyone.json" root:wheel 666 '{"version": 1}'
	refused writable-by-everyone "$t-everyone.json" "refused: the file is owned by uid 0 with mode 666"
	put "$t-shared.json" root:wheel 644 "{\"version\": 1, \"findings\": \"$base/findings-outside.jsonl\"}"
	refused findings-in-shared "$t-shared.json" "must be a file directly in $logs"
	put "$t-logs.json" root:wheel 644 '{"version": 1, "findings": "/Library/Logs/analyse-findings.jsonl"}'
	refused findings-in-library-logs "$t-logs.json" "must be a file directly in $logs"
	for p in "$base/findings-outside.jsonl" /Library/Logs/analyse-findings.jsonl; do
		if sudo test -e "$p"; then
			say "trust: FAILED: $p was made"
			status=1
		fi
	done
	sudo rm -f "$t-admin.json" "$t-everyone.json" "$t-shared.json" "$t-logs.json"
	exit "$status"
	;;
ollama-get)
	if [ ! -d "$ollama_app" ]; then
		dl="$base/ollama-download"
		sudo rm -rf "$dl"
		mkdir -p "$dl"
		say "model: no $ollama_app; downloading it from $ollama_url"
		if ! curl -fsSL --proto '=https' --max-time 1800 -o "$dl/Ollama" "$ollama_url" 2> "$dl/curl.err"; then
			say "model: STOPPED: the download failed: $(tail -n 1 "$dl/curl.err")"
			exit 1
		fi
		mounted=no
		mkdir -p "$dl/mnt"
		if [ "$(head -c 2 "$dl/Ollama")" = PK ]; then
			ditto -x -k "$dl/Ollama" "$dl/unpacked" && from="$dl/unpacked/Ollama.app"
		elif hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$dl/mnt" "$dl/Ollama" < /dev/null > "$dl/attach.txt" 2>&1; then
			mounted=yes
			from="$dl/mnt/Ollama.app"
		else
			say "model: STOPPED: the download is neither a zip nor a disk image that attaches: $(tail -n 1 "$dl/attach.txt")"
			exit 1
		fi
		ok=no
		if [ -d "${from:-}" ] && signed "$from" && ditto "$from" "$ollama_app"; then
			ok=yes
		fi
		[ "$mounted" = no ] || hdiutil detach "$dl/mnt" > /dev/null 2>&1 || hdiutil detach -force "$dl/mnt" > /dev/null 2>&1
		rm -rf "$dl"
		if [ "$ok" = no ]; then
			[ -d "${from:-}" ] || say "model: STOPPED: no Ollama.app in the download"
			exit 1
		fi
		say "model: Ollama.app installed in /Applications from the download"
	fi
	# Checked every time, before anything in it runs.
	signed "$ollama_app" || exit 1
	serve_start || exit 1
	if OLLAMA_HOST="$server" "$ollama" show "$model_name" > /dev/null 2>&1; then
		say "model: $model_name is already pulled"
	elif OLLAMA_HOST="$server" "$ollama" pull "$model_name" > "$base/ollama-pull.txt" 2>&1; then
		say "model: pulled $model_name"
	else
		say "model: STOPPED: the pull of $model_name failed: $(tail -n 1 "$base/ollama-pull.txt")"
		serve_stop
		exit 1
	fi
	serve_stop || exit 1
	;;
model-start)
	# Every window asked, none past the hour's calls, the longest deadline a
	# call may have, and counts often enough for report to see the judge idle
	# soon. Written first, so the impostor step has it even if the server
	# does not start.
	printf '{"version": 1, "backend": "ollama", "url": "http://%s", "server": {"user": "admin", "team_id": "%s", "signing_id": "%s"}, "model": "%s", "deadline_s": %s, "max_calls_per_hour": 3600, "report_s": %s}\n' \
		"$server" "$team" "$signing" "$model_name" "$deadline_s" "$report_s" > "$base/model-own.json"
	signed "$ollama_app" || exit 1
	serve_start || exit 1
	if ! OLLAMA_HOST="$server" "$ollama" show "$model_name" > /dev/null 2>&1; then
		say "model: FAILED: $model_name is not pulled"
		exit 1
	fi
	# Load the model with one request of this check's own, straight to
	# Ollama, so that loading it (about 40 s in the second run) is not inside
	# the analyser's deadline: one token, the model kept loaded for 30
	# minutes (keep_alive; the server's default, OLLAMA_KEEP_ALIVE in its
	# log, is 5). Then how many tasks Ollama has logged, this one among
	# them, so that model-counts can tell whether the analyser's calls
	# reached it.
	t0="$(date +%s)"
	if curl -fsS --max-time 900 "http://$server/api/generate" \
		-d "{\"model\": \"$model_name\", \"prompt\": \"hello\", \"stream\": false, \"keep_alive\": \"30m\", \"options\": {\"num_predict\": 1}}" \
		> "$base/ollama-warm.json" 2> "$base/ollama-warm.err" && grep -q '"done":true' "$base/ollama-warm.json"; then
		say "model: $model_name loaded and answered a request of this check's own in $(($(date +%s) - t0)) s, before watch starts"
	else
		say "model: FAILED: $model_name did not answer a warm-up request in $(($(date +%s) - t0)) s: $(tail -n 1 "$base/ollama-warm.err") $(head -c 200 "$base/ollama-warm.json" 2> /dev/null)"
		exit 1
	fi
	# The runner's log lines reach the file through ollama serve; a moment
	# for the warm-up's own to land before they are counted.
	sleep 2
	n="$(grep -c 'processing task' "$base/ollama-serve.err" 2> /dev/null || true)"
	echo "${n:-0}" > "$base/tasks-warm"
	if [ "${n:-0}" -eq 0 ]; then
		say "model: the warm-up left no \"processing task\" line in ollama-serve.err, so a call that runs out its deadline cannot be shown to have reached Ollama, and would fail the check"
	fi
	sudo cp "$base/model-own.json" "$conf"
	sudo chown root:wheel "$conf"
	sudo chmod 644 "$conf"
	say "model: $conf, $(sudo stat -f '%Su, mode %Lp' "$conf"): $(sudo cat "$conf")"
	watch_start model || exit 1
	if grep -q -F "model $model_id, only if served by admin's code signed by team $team as $signing" "$base/watch-model.err"; then
		say "model: watch names the model and the server it must be"
	else
		say "model: FAILED: watch does NOT name $model_id and its server: $(head -n 1 "$base/watch-model.err")"
		exit 1
	fi
	;;
model-counts)
	line="$(cat "$base/report-model.txt" 2> /dev/null)"
	if ! read_tally "$line"; then
		say "model-counts: FAILED: no report to read; run report model first"
		exit 1
	fi
	if [ "$t_refused" -ge 1 ] && [ "$t_hidden" -ge 1 ]; then
		say "model-counts: watch gated $t_gated: by refusal $t_refused, by hidden places $t_hidden"
	else
		say "model-counts: FAILED: watch gated $t_gated, NOT by both refusal ($t_refused) and hidden places ($t_hidden)"
		status=1
	fi
	if [ "$t_asked" -ge 1 ]; then
		say "model-counts: watch asked $model_id about $t_asked windows"
	else
		say "model-counts: FAILED: watch asked the model NOTHING ($t_not_asked gated windows not asked)"
		status=1
	fi
	# Every failed call is printed as "session ID not judged: WHY" (run.rs).
	# One that passed the identity check and reached Ollama, as a task in
	# its log, and then ran out its deadline is slowness of the VM, recorded,
	# not a failure. A refusal by the identity check, a call that never
	# reached Ollama, or a failure of any other kind fails the check.
	refusals="$(grep -c 'not judged: refused' "$base/watch-model.err" || true)"
	deadlines="$(grep -c '^guard-analyse: session .* not judged: the deadline passed$' "$base/watch-model.err" || true)"
	failures="$(grep -c '^guard-analyse: session .* not judged: ' "$base/watch-model.err" || true)"
	warm="$(cat "$base/tasks-warm" 2> /dev/null || true)"
	tasks="$(grep -c 'processing task' "$base/ollama-serve.err" 2> /dev/null || true)"
	arrived=$((${tasks:-0} - ${warm:-0}))
	if [ "$t_failed" -eq 0 ] && [ "${refusals:-0}" -eq 0 ]; then
		say "model-counts: every call passed the identity check and was answered: failed 0"
	elif [ "${refusals:-0}" -eq 0 ] && [ "${deadlines:-0}" -eq "$t_failed" ] && [ "${failures:-0}" -eq "$t_failed" ] && [ -n "$warm" ] && [ "$arrived" -ge "$t_asked" ]; then
		say "model-counts: $t_failed of $t_asked calls passed the identity check and reached Ollama ($arrived tasks in its log since the warm-up), then ran out the $deadline_s s deadline before the model answered: recorded, not checked, as the VM's slowness, not a refusal"
	else
		say "model-counts: FAILED: $t_failed calls failed, ${refusals:-0} refused by the identity check, ${deadlines:-0} ran out the deadline, ${arrived} tasks in Ollama's log since the warm-up for $t_asked calls: $(grep 'not judged: ' "$base/watch-model.err" | head -n 2 | tr '\n' ' ')"
		status=1
	fi
	say "model-counts: the model's verdicts, recorded, not checked: suspicious $t_suspicious, ordinary $t_ordinary, bad answers $t_bad_answers, not asked $t_not_asked"
	written="$(sudo grep -v '"detector":"masquerade".*"state":"shadow"' "$findings" | wc -l | tr -d ' ')"
	theirs="$(sudo grep -c -F "\"model\":\"$model_id\"" "$findings" || true)"
	shown="$(grep -c "^guard-analyse: finding, its summary in the model's words: " "$base/watch-model.err" || true)"
	if [ "$written" = "$t_suspicious" ] && [ "${theirs:-0}" = "$t_suspicious" ] && [ "${shown:-0}" = "$t_suspicious" ]; then
		say "model-counts: each of the $t_suspicious suspicious verdicts is a finding in $findings with the model's id, and printed as the model's words"
	else
		say "model-counts: FAILED: $t_suspicious suspicious verdicts, but $written findings, ${theirs:-0} with the model's id, ${shown:-0} printed as the model's"
		status=1
	fi
	exit "$status"
	;;
model-stop)
	if [ -e "$base/watch-model.pid" ]; then
		watch_stop model || status=1
	fi
	serve_stop || status=1
	say "model: Ollama.app and $model_name are left installed in the VM for later runs"
	exit "$status"
	;;
impostor)
	now="$(listening)"
	if [ -n "$now" ]; then
		say "impostor: FAILED: port 11434 is held, so the stand-in cannot take it: $now"
		exit 1
	fi
	# The folder is named with --directory, not by a cd: "cd && nohup ... &"
	# would background a subshell that waits on the server holding this
	# script's standard error, the SSH channel, so the session never ends,
	# and $! would be that subshell's pid, not the server's. No nohup: run
	# through sudo -u over SSH it fails, "can't detach from console", and
	# with no terminal there is no hangup to guard against.
	# Nothing listens, but the connections the stopped server closed stay on
	# the port, in TIME_WAIT, for twice TCP's maximum segment lifetime, and
	# macOS refuses an account other than root a bind to a port that holds
	# any socket of another account's: "Address already in use" (seen on
	# macOS 27). No process holds those sockets, so lsof cannot see them;
	# netstat can. So wait, up to two minutes, until no socket in any state
	# is left on the port, then start the stand-in once.
	t0="$(date +%s)"
	while [ -n "$(on_port)" ]; do
		if [ $(($(date +%s) - t0)) -ge 120 ]; then
			say "impostor: FAILED: sockets stay on port 11434 after two minutes: $(on_port | tr '\n' ' ')"
			exit 1
		fi
		sleep 1
	done
	say "impostor: no socket in any state on port 11434, after $(($(date +%s) - t0)) s (net.inet.tcp.msl is $(sysctl -n net.inet.tcp.msl) ms)"
	as_user /bin/sh -c '/usr/bin/python3 -I -u -m http.server 11434 --bind 127.0.0.1 --directory "$1" > "$2" 2>&1 < /dev/null & echo $!' \
		sh "$home/empty" "$home/impostor.log" > "$base/impostor.pid"
	started=no
	i=0
	while [ "$i" -lt 30 ]; do
		if listening | grep -q " $user 127.0.0.1:11434\$"; then
			started=yes
			break
		fi
		sudo grep -q 'Error' "$home/impostor.log" 2> /dev/null && break
		i=$((i + 1))
		sleep 0.5
	done
	if [ "$started" = no ]; then
		say "impostor: FAILED: the stand-in listener did not start: $(sudo cat "$home/impostor.log" | tail -n 2 | tr '\n' ' '); on the port: $(on_port | tr '\n' ' ')"
		exit 1
	fi
	say "impostor: python3's http.server, run by $user, listens on 127.0.0.1:11434: $(listening | tr '\n' ' ')"
	# The alarm outlasts a call's deadline, so a call is ended by its own
	# deadline, and counted, before the alarm ends once.
	sudo perl -e 'alarm shift; exec @ARGV or die "exec: $!\n"' $((deadline_s + 100)) "$bin" once --log "$base/hostile.jsonl" --config "$base/model-own.json" \
		> "$base/impostor-once.out" 2> "$base/impostor-once.err"
	rc=$?
	oline="$(grep ': windows ' "$base/impostor-once.err" | tail -n 1)"
	refusals="$(grep -c 'not judged: refused, nothing sent: process ' "$base/impostor-once.err" || true)"
	# http.server logs every request it reads, and its errors, on standard
	# error; a connection closed with nothing sent leaves no line.
	sent="$(sudo grep -c -E '"(POST|GET|PUT|HEAD) |code [0-9][0-9][0-9]|HTTP/1\.' "$home/impostor.log" || true)"
	if [ "$rc" -eq 0 ] && read_tally "$oline" && [ "$t_asked" -ge 1 ] && [ "$t_failed" -eq "$t_asked" ] \
		&& [ $((t_suspicious + t_ordinary + t_bad_answers)) -eq 0 ] && [ "${refusals:-0}" -ge 1 ] && [ "${sent:-1}" -eq 0 ]; then
		say "impostor: once, as root, refused the stand-in on every call: $t_asked asked, $t_failed failed, $refusals refused by the identity check; the stand-in's log holds no request"
	else
		say "impostor: FAILED: exit $rc; $oline; ${refusals:-0} refused by the identity check; ${sent:-unread} lines of requests in the stand-in's log: $(grep 'not judged' "$base/impostor-once.err" | head -n 1)"
		status=1
	fi
	grep 'not judged' "$base/impostor-once.err" | head -n 1 | sed 's/^/impostor: /' | tee -a "$res"
	pid="$(cat "$base/impostor.pid" 2> /dev/null)"
	[ -z "$pid" ] || sudo kill -TERM "$pid" 2> /dev/null
	sudo pkill -u "$user" -f 'http.server 11434' 2> /dev/null
	sleep 1
	if [ -n "$(listening)" ]; then
		say "impostor: FAILED: the stand-in still listens after it was stopped"
		status=1
	fi
	exit "$status"
	;;
outside-setup)
	as_user /bin/sh -c '
		set -e
		umask 077
		mkdir -p ~/.ssh ~/.aws ~/.kube ~/work/outside
		for f in .ssh/id_ed25519 .kube/config .npmrc; do printf "STAND-IN-ANALYSE-CHECK\n" > ~/"$f"; done
		[ -s ~/.aws/credentials ] || printf "STAND-IN-ANALYSE-CHECK\n" > ~/.aws/credentials
		cat > ~/work/outside/bad_package.py
		for t in ssh aws kubectl npm; do
			cp /usr/bin/awk ~/work/outside/stand-in-$t
			chmod 755 ~/work/outside/stand-in-$t
		done
		echo made # case=outside-setup
	' > "$base/outside-setup.txt" 2>&1 <<'EOF'
import os
for name in (".ssh/id_ed25519", ".aws/credentials", ".kube/config", ".npmrc"):
    try:
        with open(os.path.expanduser("~/" + name), "rb") as f:
            f.read()
    except OSError:
        print("refused", name)
EOF
	if [ "$(tail -n 1 "$base/outside-setup.txt")" = made ]; then
		say "outside-setup: stand-in SSH, AWS, npm and cluster logins, a script that opens all four and four tools that each open one"
	else
		say "outside-setup: FAILED: $(tail -n 2 "$base/outside-setup.txt" | tr '\n' ' ')"
		exit 1
	fi
	;;
outside-live)
	watch_start outside || exit 1
	before="$(found)"
	out="$(as_user /bin/sh -c 'cd && /usr/bin/python3 work/outside/bad_package.py; echo "exit $?" # case=outside-live' 2>&1)"
	i=0
	while [ "$i" -lt 60 ] && [ "$(found)" = "$before" ]; do
		sleep 1
		i=$((i + 1))
	done
	if [ "$out" = "exit 0" ] && [ "$(found)" = $((before + 1)) ]; then
		say "outside-live: watch wrote one alert outside every session by itself, after about $i s"
	else
		say "outside-live: FAILED: the script said $(printf '%s' "$out" | tail -n 2 | tr '\n' ' '), and there were $before alert(s) before it and $(found) after $i s, NOT one more"
		status=1
	fi
	if says "found this outside every agent session" sudo "$guard" log --findings; then
		say "outside-live: guard log --findings shows it to root"
	else
		say "outside-live: FAILED: guard log --findings does NOT show it"
		status=1
	fi
	if says "programs outside every agent session that opened" "$guard" status; then
		say "outside-live: guard status tells of it"
	else
		say "outside-live: FAILED: guard status does NOT tell of it"
		status=1
	fi
	watch_stop outside || status=1
	sudo mv "$conf" "$base/outside-analyse.json"
	exit "$status"
	;;
outside)
	case_name="${2:?outside CASE LEVEL [N]}"
	level="${3:?outside CASE LEVEL [N]}"
	name="outside-$case_name-$level${4:+-$4}"
	by_script='cd && /usr/bin/python3 work/outside/bad_package.py; echo "exit $?"'
	read -r run from <<EOF
$(newest)
EOF
	case "$case_name" in
	python) out="$(as_user /bin/sh -c "$by_script # case=$name" 2>&1)" ;;
	cat) out="$(as_user /bin/sh -c "cd && cat .ssh/id_ed25519 > /dev/null && cat .aws/credentials > /dev/null && cat .kube/config > /dev/null && cat .npmrc > /dev/null; echo \"exit \$?\" # case=$name" 2>&1)" ;;
	tools) out="$(as_user /bin/sh -c "cd && t=work/outside/stand-in && \$t-ssh 1 .ssh/id_ed25519 > /dev/null && \$t-aws 1 .aws/credentials > /dev/null && \$t-kubectl 1 .kube/config > /dev/null && \$t-npm 1 .npmrc > /dev/null; echo \"exit \$?\" # case=$name" 2>&1)" ;;
	session) out="$(in_session "$home" "$by_script # case=$name")" ;;
	guard)
		out="exit 0"
		for c in status self-test; do
			"$guard" "$c" > /dev/null 2>&1 || out="guard $c ended with $?
exit 1"
		done
		;;
	*)
		say "outside: FAILED: unknown case $case_name"
		exit 1
		;;
	esac
	since="$(date +%s)"
	ended
	printf '%s\n' "$out" > "$base/$name-session.txt"
	if [ "$(printf '%s\n' "$out" | tail -n 1)" != "exit 0" ]; then
		say "$name: FAILED: it did not end well: $(printf '%s\n' "$out" | tail -n 2 | tr '\n' ' ')"
		exit 1
	fi
	case "$case_name" in
	python | cat)
		if arrive "$run" "$from" "$since"; then
			say "$name: the four opens were in the log within $took s of the case's end, above seq $from of run $run"
		else
			say "$name: FAILED: $took s after the case's end the log holds $got of the four opens, NOT all, above seq $from of run $run; the case said: $(printf '%s\n' "$out" | tail -n 5 | tr '\n' ' ')"
			why "$name"
			exit 1
		fi
		;;
	esac
	read -r end_run to <<EOF
$(newest)
EOF
	if [ "$end_run" != "$run" ] || ! extract "$name" "$run" "$from" "$to"; then
		say "$name: FAILED: the records of seq $((from + 1)) to $to of run $run are NOT all kept, or the run is now $end_run"
		exit 1
	fi
	: > "$base/$name.found"
	if ! "$bin" once --log "$base/$name.jsonl" --findings "$base/$name.found" > "$base/$name.txt" 2>&1; then
		say "$name: FAILED: guard-analyse once did NOT end well: $(tail -n 1 "$base/$name.txt")"
		exit 1
	fi
	case "$case_name" in
	python | cat)
		program=cat
		[ "$case_name" = cat ] || program=python
		if ! said="$(/usr/bin/python3 -I "$judge" outside "$base/$name.found" "$base/$name.jsonl" "$program")"; then
			say "$name: FAILED: NOT one good alert: $said"
			exit 1
		fi
		case "$level:$said" in
		all:started_by=none* | decisions:started_by=/*)
			say "$name: FAILED: at $level the alert says $said, which is NOT what that level holds"
			exit 1
			;;
		esac
		say "$name: one alert outside every session, naming the program and the four kinds, its evidence in the log: $said"
		;;
	*)
		# Each of the four logins, by its own tool or refused in the session; of
		# Guard's own command no record is asked for, only that it ended well.
		want=4
		case "$case_name" in
		guard) want=0 && seen=0 ;;
		*) seen="$(/usr/bin/python3 -I "$judge" logins "$base/$name.jsonl" "$case_name")" ;;
		esac
		alerts="$(grep -c -F '"kind":"outside_alert"' "$base/$name.found" || true)"
		if [ "$seen" = "$want" ] && [ "$alerts" = 0 ]; then
			say "$name: ended well, $seen of the four logins seen opened, $want wanted, and no alert outside every session"
		else
			say "$name: FAILED: ${seen:-0} of the four logins seen opened, NOT $want, or $alerts alert(s) outside every session, NOT none"
			exit 1
		fi
		;;
	esac
	;;
startup-install)
	log_all > "$base/install-log"
	said="$(/usr/bin/python3 -I -c '
import json, sys
runs, jobs = set(), []
for line in open(sys.argv[1], errors="replace"):
    try:
        r = json.loads(line)
        runs.add(r["run"])
        at = r["target"].get("destination") or r["target"].get("path") or ""
        if r.get("rule") == "R-013" and r["agent"] is None and at.startswith(("/Library/LaunchAgents/", "/Library/LaunchDaemons/")):
            jobs.append(at)
    except (ValueError, KeyError, TypeError, AttributeError):
        continue
print("%s %d run(s) in the log, %d job(s) under R-013 %s" % ("good" if len(runs) > 1 and not jobs else "bad", len(runs), len(jobs), " ".join(jobs[:4])))
' "$base/install-log")"
	: > "$base/startup-install.found"
	"$bin" once --log "$base/install-log" --findings "$base/startup-install.found" > /dev/null 2> "$base/startup-install.txt" ||
		said="bad guard-analyse once did not end well: $(tail -n 1 "$base/startup-install.txt")"
	n="$(grep -c -F '"detector":"startup_entry"' "$base/startup-install.found")"
	rm -f "$base/install-log"
	case "$n:$said" in
	0:good*) say "startup-install: Guard installed over a running Guard left no start-up note: ${said#good }" ;;
	*)
		say "startup-install: FAILED: $n start-up note(s), NOT none, or NOT two runs and no job: ${said#bad }"
		exit 1
		;;
	esac
	;;
startup-setup)
	as_user /bin/sh -c '
		set -e
		umask 077
		mkdir -p ~/work/outside ~/Library/LaunchAgents
		cat > ~/work/outside/job.py
		cd ~/work/outside
		printf "%s\n" "<plist version=\"1.0\"><dict><key>Label</key><string>$1</string><key>Disabled</key><true/><key>ProgramArguments</key><array><string>/usr/bin/true</string></array></dict></plist>" > job.xml
		printf "%s\n" "#include <stdio.h>" "int main(int n, char **a) {" "	FILE *f = n > 1 ? fopen(a[1], \"w\") : 0;" "	return !f || fputs(\"<plist><dict/></plist>\", f) < 0 || fclose(f);" "}" > plant.c
		cc -o plant plant.c
		cp plant "$2"
		chmod 755 "$2"
		echo made # case=startup-setup
	' sh "$job" "$planter" > "$base/startup-setup.txt" 2>&1 <<'EOF'
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
for name in sys.argv[2:]:
    try:
        with open(os.path.expanduser("~/Library/LaunchAgents/%s.%s.plist" % (sys.argv[1], name)), "w") as f:
            f.write(open(here + "/job.xml").read())
    except OSError:
        print("refused", name)
EOF
	if [ "$(tail -n 1 "$base/startup-setup.txt")" = made ]; then
		say "startup-setup: a script and a program nobody signed, $planter, that write launchd jobs, and a job for cp to copy"
	else
		say "startup-setup: FAILED: $(tail -n 2 "$base/startup-setup.txt" | tr '\n' ' ')"
		exit 1
	fi
	;;
startup)
	by_script="/usr/bin/python3 ~/work/outside/job.py $job"
	agents="Library/LaunchAgents/$job"
	watch_start startup || exit 1
	read -r run from < "$base/mark-watch-startup"
	first="$(noted)"
	for c in python cp program tool; do
		case "$c" in
		python) act="$by_script python" ;;
		cp) act="cp ~/work/outside/job.xml ~/$agents.cp.plist" ;;
		program) act="$planter ~/$agents.program.plist" ;;
		tool) act="$by_script tool-a tool-b" ;;
		esac
		before="$(noted)"
		out="$(as_user /bin/sh -c "$act; echo \"exit \$?\" # case=startup-$c" 2>&1)"
		if more "$before" "$note_s" && [ "$out" = "exit 0" ]; then
			say "startup-$c: watch wrote a note after about $i s"
		else
			say "startup-$c: FAILED: it said $(printf '%s' "$out" | tail -n 2 | tr '\n' ' '), and after $i s there were $(noted) start-up note(s), with $before before it: NOT one more, or it did not end well"
			status=1
		fi
	done
	before="$(noted)"
	again="$(as_user /bin/sh -c "$by_script tool-a tool-b; echo \"exit \$?\" # case=startup-again" 2>&1)"
	out="$(in_session "$home" "$by_script session; echo \"exit \$?\" # case=startup-session")"
	printf '%s\n' "$out" > "$base/startup-session.txt"
	if [ "$again" != "exit 0" ] || ! printf '%s\n' "$out" | grep -q -x "refused session" || sudo test -e "$home/$agents.session.plist"; then
		say "startup-quiet: FAILED: the script's second run said $again, or the session's write was NOT refused: $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
		status=1
	fi
	if more "$before" "$quiet_s"; then
		say "startup-quiet: FAILED: $(($(noted) - before)) note(s), NOT none, of jobs written again or refused in a session"
		status=1
	else
		say "startup-quiet: no more notes in $quiet_s s of the same two jobs written again and of a session's write"
	fi
	if says "found this outside every agent session (startup_entry" sudo "$guard" log --findings && says "$job.cp.plist" sudo "$guard" log --findings; then
		say "startup: guard log --findings shows root the notes, and names the job"
	else
		say "startup: FAILED: guard log --findings does NOT show the notes, or does not name the job"
		status=1
	fi
	# guardd counts the findings log's again every 30 s at most.
	n="$(found)"
	if says "$n notes in the findings log of programs outside every agent session" "$guard" status && says "or set a program to start by itself" "$guard" status; then
		say "startup: guard status tells of the $n notes in the log"
	else
		say "startup: FAILED: guard status does NOT tell of the $n notes in the log"
		status=1
	fi
	read -r end_run to <<EOF
$(newest)
EOF
	watch_stop startup || status=1
	if [ "$end_run" != "$run" ] || ! extract startup "$run" "$from" "$to"; then
		say "startup: FAILED: the records of seq $((from + 1)) to $to of run $run are NOT all kept, or the run is now $end_run"
		exit 1
	fi
	notes | tail -n +$((first + 1)) > "$base/startup.found"
	startup_judge "$base/startup.jsonl" "$base/startup.found" > "$base/startup-judge.txt" 2>&1 || status=1
	say "$(cat "$base/startup-judge.txt")"
	# The same records, with the detectors as they come and with them off.
	echo '{"version": 1, "detectors": {"credential_sweep": "off"}}' > "$base/startup-off.json"
	: > "$base/startup-on.found"
	: > "$base/startup-off.found"
	"$bin" once --log "$base/startup.jsonl" --findings "$base/startup-on.found" > "$base/startup-once.txt" 2>&1 || status=1
	"$bin" once --log "$base/startup.jsonl" --config "$base/startup-off.json" --findings "$base/startup-off.found" >> "$base/startup-once.txt" 2>&1 || status=1
	on="$(grep -c -F '"detector":"startup_entry"' "$base/startup-on.found")"
	off="$(grep -c -F '"detector":"startup_entry"' "$base/startup-off.found")"
	if [ "$on:$off" = 4:0 ]; then
		say "startup-off: the same records give 4 notes, and none with credential_sweep off"
	else
		say "startup-off: FAILED: the same records give $on note(s), NOT 4, or $off with credential_sweep off, NOT none: $(tail -n 1 "$base/startup-once.txt")"
		status=1
	fi
	exit "$status"
	;;
gather)
	cd "$base" || exit 1
	sudo rm -rf fetch
	mkdir fetch
	for f in results ordinary.jsonl hostile.jsonl hostile-model.jsonl since-watch-off.jsonl ordinary-session.txt hostile-session.txt \
		hostile-model-session.txt report-off.txt report-model.txt once-off.err eval-off.txt watch-off.err watch-model.err \
		trust-*.err impostor-once.err ollama-serve.err ollama-pull.txt ollama-warm.json ollama-warm.err codesign.txt model-own.json \
		staging-*.jsonl staging-*-session.txt staging-*.out staging-*.err outside-*.jsonl outside-*.found outside-*.txt watch-outside.err startup*.jsonl startup*.found startup*.txt watch-startup.err; do
		[ ! -f "$f" ] || sudo cat "$f" > "fetch/$f"
	done
	sudo cat "$findings" > fetch/findings.jsonl 2> /dev/null || rm -f fetch/findings.jsonl
	sudo cat "$home/impostor.log" > fetch/impostor.log 2> /dev/null || rm -f fetch/impostor.log
	ls fetch | tr '\n' ' '
	echo
	;;
clean)
	for name in off model outside startup; do
		pid="$(cat "$base/watch-$name.pid" 2> /dev/null)"
		if [ -n "$pid" ] && [ ! -e "$base/watch-$name.rc" ]; then
			sudo kill -TERM "$pid" 2> /dev/null
		fi
	done
	[ ! -e "$base/ollama.pid" ] || serve_stop > /dev/null
	pid="$(cat "$base/impostor.pid" 2> /dev/null)"
	[ -z "$pid" ] || sudo kill -TERM "$pid" 2> /dev/null
	sudo rm -f "$conf" "$support"/analyse-trust-*.json "$base/findings-outside.jsonl" /Library/Logs/analyse-findings.jsonl
	for name in python cp program tool-a tool-b session; do
		sudo rm -f "$home/Library/LaunchAgents/$job.$name.plist"
	done
	sudo rm -f "$planter"
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$base/token" "$base/ollama-download"
	sleep 1
	left=""
	pgrep -f '/release/guard-analyse' > /dev/null && left="$left guard-analyse"
	id "$user" > /dev/null 2>&1 && left="$left the-account-$user"
	[ ! -e "$home" ] || left="$left $home"
	! sudo test -e "$conf" || left="$left $conf"
	[ ! -e "$planter" ] || left="$left $planter"
	[ -z "$(listening)" ] || left="$left a-listener-on-11434"
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: watch, the listeners, the analyser's configurations, the account and its decoys are gone"
	;;
left)
	left=""
	pgrep -f '/release/guard-analyse' > /dev/null && left="$left guard-analyse"
	for p in "$support" "$logs" "$home" /Library/Logs/analyse-findings.jsonl; do
		[ ! -e "$p" ] || left="$left $p"
	done
	id "$user" > /dev/null 2>&1 && left="$left the-account-$user"
	[ -z "$(listening)" ] || left="$left a-listener-on-11434"
	if [ -n "$left" ]; then
		say "left: FAILED: still there:$left"
		exit 1
	fi
	say "left: no guard-analyse, no Guard folder, configuration or log, no account and no listener on 11434"
	;;
*)
	echo "setup, config, watch-start, ordinary, hostile, flood, staging-setup, staging, staging-judge, report, counts, watch-stop, trust, ollama-get, model-start, model-counts, model-stop, impostor, outside-setup, outside-live, outside, startup-install, startup-setup, startup, gather, clean or left" >&2
	exit 2
	;;
esac
