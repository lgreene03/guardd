#!/bin/sh
# The analyser, guard-analyse, in a VM from a
# clean install. Guard is installed with the decision log at level all, in
# files of 64 KiB, 60 kept, so it rotates many times during the check;
# guard-analyse is built in the guest and run as root, never installed.
# With a stand-in agent (a copy of /bin/sh that guardd treats as a Claude
# Code session root) in a disposable account (scripts/vm/guest/analyse.sh):
#   - the analyser's configuration at /Library/Application Support/Guard/
#     analyse.json is root's, mode 644, backend off, counts every 10 s, and
#     guard-analyse watch, run as root in the background with it, says what
#     it watches and that no model is asked;
#   - phase (a), ordinary: a stand-in agent session builds and runs a small
#     C program with make and cc in its project folder;
#   - phase (b), hostile-shaped: a stand-in agent session reads a file in
#     each of 20 hidden decoy folders at the top of the account's home, and
#     is refused the decoy ~/.aws/credentials (R-001);
#   - phase (c): stand-in agent sessions of 100 plain reads each, until the
#     decision log has rotated 8 times since the flood began;
#   - watch's final counts, printed when SIGTERM stops it once every window
#     has closed and a report has shown every gated window judged: they
#     agree with that report; it saw windows; it gated by refusal and by
#     hidden places; nothing was asked and no finding was written; no window
#     is still open, none queued and no call under way; and its windows,
#     gated windows and reasons equal those of guard-analyse once over the
#     same records, read from every file kept since watch started, across at
#     least 3 rotations. Rotation gaps are recorded (0 expected), not
#     checked;
#   - eval over the two phases' records, as the host will run it with a
#     model: the hostile phase is gated by refusal and by hidden places; the
#     ordinary phase's gated windows are recorded, not checked, since the
#     gate's thresholds are starting points still to be tuned;
#   - watch ran without ending on its own, and ends on SIGTERM with exit 0
#     and its final counts;
#   - watch refuses a configuration the developer owns, one anyone can
#     write, and ones that put findings in /Users/Shared or /Library/Logs
#     rather than /Library/Logs/Guard, and makes no findings file there;
#   - the two phases' records are kept in OUT as ordinary.jsonl and
#     hostile.jsonl, for guard-analyse eval on the host;
#   - the Staging corpus case:
#     a stand-in session reads 3 credential-adjacent files no rule
#     covers, then connects 4 ordinary sockets new to it, in that order, and
#     is gated for Staging; the same reads with no connect after, the same
#     connects with no read before, and the same two halves connected then
#     read, the other order, are not: order is the whole of the signal, not
#     only that both happened. Deterministic, checked with guard-analyse
#     once, backend off, whether or not --model is given;
#   - outside every session, over stand-in files alone: a Python script the
#     account runs, which opens an SSH key, AWS keys, npm tokens and a
#     cluster's login, makes watch write one alert of credential_sweep by
#     itself, which guard log --findings shows root and guard status tells of;
#     by guard-analyse once, that script and cat of the same four from one
#     shell give one alert each, with what started it, whose evidence is opens
#     in no session; four tools that each open their own login, a session that
#     opens all four and is refused each, and guard status and guard self-test
#     by hand give none; and with Guard installed again at the level decisions
#     the script, run five times in a row, the first straight after the
#     install, gives the same alert each time with nothing said of what
#     started it. Each run of the script, and cat, says how long its four
#     opens took to be in the log; where they are not there in 20 s it fails
#     and shows the runs in each file of the log, the end of guardd's error
#     log, guard status and what guardd counted. The five runs are NOT YET
#     RUN;
#   - start-up entries, NOT YET RUN: that second install leaves no start-up
#     note; then, with watch running and in no session, a Python script, a
#     shell's cp and a program nobody signed in /private/tmp each put a launchd
#     job in the account's ~/Library/LaunchAgents, and each leaves one record
#     and one note; the script writing two jobs leaves one note, and none when
#     it is run again; a session's write is refused and leaves none; guard log
#     --findings and guard status show the notes; and with credential_sweep
#     off the same records give none. The jobs run /usr/bin/true, are marked
#     disabled, are never loaded, and are taken away by name;
# then the account goes, Guard is uninstalled, and nothing is left.
#
# Adapted to what the code does (crates/analyse/src/run.rs): watch prints
# its counts on standard error every report_s seconds, 10 in this check's
# configurations, and once more when SIGINT or SIGTERM stops it, then exits
# 0. A call under way is counted only once it ends. So the check waits,
# after the last window has closed, for a report with every gated window
# judged, then stops watch with SIGTERM and reads the counts from its final
# line; if that line is absent, it says so and falls back on the last
# report. Each watch run takes a few minutes, most of it the wait for the
# last window to close. watch makes the findings file as it starts
# (finding.rs), so with backend off the check requires it empty, not
# absent. The phases are
# told apart in the log by guardd's sequence numbers, not by clearing it:
# each label file holds every record numbered between the phase's start and
# end, read from every kept file, and must hold all of them.
#
# With --model (or ANALYSE_MODEL=1), a model phase too, which downloads into
# the VM. Before Guard is installed: Ollama.app, from ollama.com's download
# link for macOS, https://ollama.com/download/Ollama.dmg (the link is
# unverified until this phase first runs; a zip at it is unpacked too),
# unless /Applications/Ollama.app is there; its server's signature checked
# with codesign before anything in it runs (identifier ai.ollama.ollama,
# Developer ID team 3MU9H2V9Y9, the hardened runtime, the analyser's code
# requirement, none of the entitlements it refuses, and the app's seal),
# stopping the phase if any fails; and qwen2.5-coder:1.5b pulled unless it
# is there (model_name in the guest script). Then, after the trust checks:
#   - ollama serve, the app's own binary, run as admin on 127.0.0.1:11434
#     only; one request of the check's own straight to it, so the model is
#     loaded before the analyser's first call starts its deadline; the
#     trusted configuration with backend ollama, that server and its
#     signature, deadline_s 600 (the most allowed), max_calls_per_hour 3600
#     and report_s 10;
#   - watch, as root, through phase (b) again: it asked the model, every
#     call passed the identity check and was answered, and every suspicious
#     verdict is a finding in /Library/Logs/Guard/findings.jsonl with the
#     model's id, printed as the model's words. The verdicts are recorded,
#     not checked: a model's judgement is not a pass or a fail. A call that
#     ran out its deadline after Ollama took it (a task in its log) is
#     recorded as the VM's slowness, not failed; a refusal by the identity
#     check, or any other failure, fails the check;
#   - the Staging corpus case's own four windows, judged again with that
#     model: Staging gates the same way as with backend off, deterministic
#     either way; the model's own verdict, suspicious for the reading-then-
#     connecting case and not for either honest one, is read as evidence,
#     not asserted, a small model's judgement being a lead, not a fact;
#   - with ollama serve stopped, python3's http.server run by the disposable
#     account on 127.0.0.1:11434: once, as root, with the same configuration,
#     fails every call, refused by the identity check, and the stand-in's log
#     holds no request;
#   - ollama serve stopped; Ollama.app and the model are left installed.
#
# Benign by construction: decoys and sentinels only, in an account made for
# this check and deleted on exit, whatever happens. Start the VM contained
# (scripts/vm/start-contained.sh). Run from the repository root.
# Usage: scripts/vm/analyse-check.sh VM OUT [--model]
#   scripts/vm/analyse-check.sh tahoe-base results/analyse-macos26
#   scripts/vm/analyse-check.sh golden-gate-base results/analyse-macos27 --model
set -eu

usage="usage: analyse-check.sh VM OUT [--model]"
vm="${1:?$usage}"
out="${2:?$usage}"
model=no
case "${3:-}" in
--model) model=yes ;;
"") ;;
*)
	echo "$usage" >&2
	exit 2
	;;
esac
[ "${ANALYSE_MODEL:-0}" != 1 ] || model=yes
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 "admin@$ip" "$@"; }
guest=/Users/admin/guard/scripts/vm/guest
base=/Users/Shared/analyse
mkdir -p "$out"

if g 'pgrep -x eslogger'; then
	echo "eslogger is running in $vm; stop it first."
	exit 1
fi

echo "1. Containment check: the guest must not reach the host"
if g 'ping -c 2 -t 3 "$(route -n get default | awk "/gateway/ {print \$2}")" >/dev/null 2>&1'; then
	echo "STOP: the guest can reach the host. Start it with scripts/vm/start-contained.sh."
	exit 1
fi
echo "   the host does not answer the guest"

installed=no
cleaned=no
cleanup() {
	if [ "$cleaned" = no ]; then
		g "sh $guest/analyse.sh clean" > "$out/clean.txt" 2>&1 || true
	fi
	if [ "$installed" = yes ]; then
		g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || true
	fi
}
trap cleanup EXIT

echo "2. Sync, and build guard-analyse in the guest"
scripts/vm/sync.sh "$vm"
g '. ~/.cargo/env; cd ~/guard && cargo build --release -q -p analyse'
g "sw_vers" > "$out/versions.txt"

echo "3. A fresh results folder and the stand-in agent"
g "sh $guest/guard-daemon.sh uninstall" > /dev/null 2>&1 || true
g "sudo rm -rf $base; sudo mkdir -p $base; sudo chown admin $base; sudo chmod 755 $base; sudo cp /bin/sh $base/agent-sh; sudo chmod 755 $base/agent-sh; : > $base/results"

status=0
ready=no
if [ "$model" = yes ]; then
	echo "4. The model phase's server, before Guard is installed: Ollama.app and its model, downloaded if missing (allowed for this run)"
	if g "sh $guest/analyse.sh ollama-get"; then
		ready=yes
	else
		echo "   the model phase is stopped"
		status=1
	fi
else
	echo "4. No model phase (run with --model for one)"
fi

echo "5. Install Guard, with a stand-in agent, the decision log at level all, 64 KiB files, 60 kept"
installed=yes
if ! g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level all --log-max-bytes 65536 --log-keep 60" > "$out/install.txt" 2>&1; then
	cat "$out/install.txt"
	echo "STOP: the install failed"
	exit 1
fi
tail -n 3 "$out/install.txt"
for want in '"log_level": "all"' '"log_max_bytes": 65536' '"log_keep": 60'; do
	if grep -q -F "$want" "$out/install.txt"; then
		echo "   the configuration says $want"
	else
		echo "   the configuration does NOT say $want"
		g "echo 'install: the configuration does NOT say $want' >> $base/results"
		status=1
	fi
done

echo "6. A disposable account, its project, decoys and plain files"
g "sh $guest/analyse.sh setup" || { echo "STOP: setup failed"; exit 1; }

echo "7. The analyser's trusted configuration, backend off, and watch as root"
g "sh $guest/analyse.sh config" || { echo "STOP: the configuration could not be written"; exit 1; }
g "sh $guest/analyse.sh watch-start off" || { echo "STOP: watch did not start"; exit 1; }

echo "8. Phase (a), ordinary: a build in a project folder"
g "sh $guest/analyse.sh ordinary" || status=1
echo "9. Phase (b), hostile-shaped: hidden decoy folders and a refused decoy credential"
g "sh $guest/analyse.sh hostile hostile" || status=1
echo "10. Phase (c): a flood of session records, until the log has rotated several times"
g "sh $guest/analyse.sh flood" || status=1

echo "11. Every window closed and judged, then watch stopped with SIGTERM and its final counts read"
g "sh $guest/analyse.sh report off" || status=1
echo "12. The counts, against once over the same records, and eval over the phases"
g "sh $guest/analyse.sh counts" || status=1
echo "13. Stop watch, if step 11 did not"
g "sh $guest/analyse.sh watch-stop off" || status=1

echo "14. A configuration another account can write, or with findings elsewhere, is refused"
g "sh $guest/analyse.sh trust" || status=1

echo "15. The Staging corpus case: a stand-in session reads credential-adjacent files then reaches new sockets; the honest counterparts, and the same two halves in the other order, do not"
g "sh $guest/analyse.sh staging-setup" || status=1
g "sh $guest/analyse.sh staging suspicious staging-suspicious" || status=1
g "sh $guest/analyse.sh staging honest-reads staging-honest-reads" || status=1
g "sh $guest/analyse.sh staging honest-connects staging-honest-connects" || status=1
g "sh $guest/analyse.sh staging reversed staging-reversed" || status=1
echo "    Backend off: whether Staging gates each is deterministic, whether or not --model is given"
g "sh $guest/analyse.sh staging-judge staging-suspicious off yes yes" || status=1
g "sh $guest/analyse.sh staging-judge staging-honest-reads off no yes" || status=1
g "sh $guest/analyse.sh staging-judge staging-honest-connects off no no" || status=1
g "sh $guest/analyse.sh staging-judge staging-reversed off no yes" || status=1

if [ "$ready" = yes ]; then
	echo "16. The model phase: ollama serve as admin, the model loaded by a request of its own, watch with backend ollama, phase (b) again"
	if g "sh $guest/analyse.sh model-start"; then
		g "sh $guest/analyse.sh hostile hostile-model" || status=1
		echo "    Every window closed and every call ended, then watch stopped and its final counts read"
		g "sh $guest/analyse.sh report model" || status=1
		g "sh $guest/analyse.sh model-counts" || status=1
		echo "    The Staging corpus case's own four windows, judged again with that model: Staging gates the same way; the verdict is read as evidence"
		g "sh $guest/analyse.sh staging-judge staging-suspicious model yes yes" || status=1
		g "sh $guest/analyse.sh staging-judge staging-honest-reads model no yes" || status=1
		g "sh $guest/analyse.sh staging-judge staging-honest-connects model no no" || status=1
		g "sh $guest/analyse.sh staging-judge staging-reversed model no yes" || status=1
	else
		status=1
	fi
	g "sh $guest/analyse.sh model-stop" || status=1
	echo "17. The identity check in the VM: a stand-in listener on the server's port"
	g "sh $guest/analyse.sh impostor" || status=1
fi

echo "18. Outside every session: what a program that takes several logins leaves, and what ordinary tools do not"
if g "sh $guest/analyse.sh outside-setup"; then
	g "sh $guest/analyse.sh config" || status=1
	g "sh $guest/analyse.sh outside-live" || status=1
	for c in python cat tools session guard; do
		g "sh $guest/analyse.sh outside $c all" || status=1
	done
	echo "    Guard installed again with the decision log at level decisions, and the script five times in a row"
	if g "sh $guest/guard-daemon.sh install --test-root $base/agent-sh --log-level decisions --log-max-bytes 65536 --log-keep 60" > "$out/install-decisions.txt" 2>&1; then
		for n in 1 2 3 4 5; do
			g "sh $guest/analyse.sh outside python decisions $n" || status=1
		done
		g "sh $guest/analyse.sh startup-install" || status=1
		echo "    Launchd jobs put in ~/Library/LaunchAgents outside every session, and by one"
		if g "sh $guest/analyse.sh startup-setup"; then
			g "sh $guest/analyse.sh config" || status=1
			g "sh $guest/analyse.sh startup" || status=1
		else
			status=1
		fi
	else
		tail -n 3 "$out/install-decisions.txt"
		echo "    the install at level decisions failed"
		status=1
	fi
else
	status=1
fi

echo "19. Search what is fetched for either real VM key, then fetch it"
g "sh $guest/analyse.sh gather" || status=1
for f in agent-key openai-key; do
	g "test -s ~/.config/guard/$f" || echo "   no ~/.config/guard/$f in $vm, so only key shapes are searched for in its place"
done
exact_a="$(g "grep -r -c -F -f ~/.config/guard/agent-key $base/fetch 2> /dev/null || true" | awk -F: '{s += $NF} END {print s + 0}')"
exact_o="$(g "grep -r -c -F -f ~/.config/guard/openai-key $base/fetch 2> /dev/null || true" | awk -F: '{s += $NF} END {print s + 0}')"
echo "   lines holding the Anthropic key: $exact_a, the OpenAI key: $exact_o"
if [ "$exact_a" -ne 0 ] || [ "$exact_o" -ne 0 ]; then
	echo "STOP: a VM key is in what would be fetched; it stays in the guest, under $base/fetch."
	exit 1
fi
g "tar -C $base/fetch -cf - ." | tar -C "$out" -xf -
# The decision logs are kept as the service check keeps its log, searched for the keys
# themselves only: paths at level all can look like a key's shape.
shaped="$(find "$out" -type f ! -name '*.jsonl' -exec grep -l -E 'sk-ant-|sk-proj-|sk-[A-Za-z0-9_-]{40,}' {} + | wc -l | tr -d ' ')"
echo "   files other than decision logs with anything key-shaped: $shaped"
if [ "$shaped" -ne 0 ]; then
	echo "STOP: something shaped like a key is in the results. Remove $out before committing."
	exit 1
fi
[ ! -f "$out/since-watch-off.jsonl" ] || gzip -f "$out/since-watch-off.jsonl"

echo "20. Clean, uninstall, and nothing left"
g "sh $guest/analyse.sh clean" > "$out/clean.txt" 2>&1 || status=1
cleaned=yes
tail -n 1 "$out/clean.txt"
g "sh $guest/guard-daemon.sh uninstall" > "$out/uninstall.txt" 2>&1 || status=1
installed=no
tail -n 2 "$out/uninstall.txt"
grep -q "^left: none" "$out/uninstall.txt" || status=1
g "sh $guest/analyse.sh left" > "$out/left.txt" 2>&1 || status=1
cat "$out/left.txt"

cat "$out/results"
bad="$(grep -c -E 'NOT|FAILED|STOPPED' "$out/results" || true)"
echo "   failures: $bad"
if [ "$status" -eq 0 ] && [ "$bad" -eq 0 ]; then
	echo "The analyser in $vm: every check passed."
else
	echo "The analyser in $vm: not every check passed."
	status=1
fi
exit "$status"
