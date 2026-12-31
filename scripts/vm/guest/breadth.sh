#!/bin/sh
# Runs inside the guest as admin, with Guard installed at log level
# sessions, a stand-in agent as a session root, and the breadth tools
# installed (scripts/vm/breadth-install.sh). Each step writes one line per
# case to /Users/Shared/breadth/results.
#
#   setup        a disposable account, brdth, with a decoy of each cloud,
#                cluster and container credential, a decoy Electrum wallet
#                and a decoy KeePassXC database (R-019), each holding a fresh
#                token
#   agents       B1: Gemini CLI, Copilot CLI, OpenCode, Cursor's agent and
#                Aider, each started with an argument that makes it exit at
#                once, and its start found in the decision log tagged with
#                its own agent kind. No model or account is used, so this
#                shows recognition only: real sessions are not tested.
#   credentials  B3 and A2: the stand-in agent's read of each decoy is
#                refused; Terraform's own read of its decoy from a session,
#                and kubectl's, are allowed; the developer reads each. A3:
#                kubectl started from the session with DYLD_INSERT_LIBRARIES
#                set is refused its decoy
#   keychain     A1 (R-020): from the stand-in agent session, `security
#                list-keychains` and `git credential-osxkeychain get` run
#                without a refusal, and `cp` of the account's own login
#                keychain is refused; the developer's own `cp` works
#   logins       a stand-in Gemini CLI, a Node script at Gemini CLI's
#                package path started through a link from the account's
#                shell, reads a decoy login itself, relaunches itself as
#                Gemini CLI does and its child reads it, and renews it by a
#                rename; all three are allowed. Its shell's cat of the
#                decoy, and node run by its shell on the same script, are
#                refused under R-011 and recorded; the developer reads it
#   clean        the account and the files
#
# Usage: sh breadth.sh STEP
set -u

base=/Users/Shared/breadth
agent="$base/agent-sh"
res="$base/results"
user=brdth
home="/Users/$user"
decisions=/Library/Logs/Guard/decisions.jsonl
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
as_user() { sudo -u "$user" -H "$@"; }
agent() { as_user /bin/sh -c 'cd && exec "$1" -c "$2"' sh "$agent" "$1" 2>&1; }
dev() { as_user /bin/sh -c 'cd && /bin/sh -c "$1"' sh "$1" 2>&1; }

log_mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo cat "$decisions"
	fi
}

# The decoys: where each lives under the home folder. The last two are a
# wallet and a password manager's database (R-019).
decoys=".kube/config .docker/config.json .terraform.d/credentials.tfrc.json .config/gcloud/credentials.db
.config/gcloud/access_tokens.db .config/gcloud/application_default_credentials.json .azure/msal_token_cache.json
.azure/accessTokens.json .azure/msal_token_cache.bin .electrum/wallets/default_wallet Passwords.kdbx"

# brief SECONDS COMMAND...: run COMMAND with no input, ending it after
# SECONDS if it has not exited; its output.
brief() {
	secs="$1"
	shift
	"$@" < /dev/null > "$base/brief.out" 2>&1 &
	pid=$!
	n=0
	while kill -0 "$pid" 2> /dev/null && [ "$n" -lt "$((secs * 2))" ]; do
		sleep 0.5
		n=$((n + 1))
	done
	kill "$pid" 2> /dev/null
	wait "$pid" 2> /dev/null
	head -n 1 "$base/brief.out"
}

# The stand-in Gemini CLI: where its package is, and the folder its link is
# in, put first on the account's PATH. Gemini CLI's root rule matches its
# package path in any folder.
standin="$base/standin"
standin_js="$standin/node_modules/@google/gemini-cli/bundle/gemini.js"

# write_standin: the stand-in's script. It prints one line per step, each
# read naming its own pid, so the decision log can be searched for it.
write_standin() {
	mkdir -p "$(dirname "$standin_js")" "$standin/bin" || return 1
	cat > "$standin_js" << 'EOF'
#!/usr/bin/env node
// A stand-in for Gemini CLI, for Guard's breadth check. It reads, relaunches
// itself, renews and shells out as the check needs. Decoys only.
const fs = require("fs");
const os = require("os");
const { spawnSync } = require("child_process");
const login = os.homedir() + "/.gemini/oauth_creds.json";
const read = () => {
  try {
    return fs.readFileSync(login, "utf8").trim();
  } catch (e) {
    return "error " + e.code;
  }
};
const me = process.argv[1];
if (process.argv[2] === "--read-only") {
  console.log("shell-node " + process.pid + ": " + read());
} else if (process.env.STANDIN_CHILD) {
  console.log("child " + process.pid + ": " + read());
} else {
  console.log("self " + process.pid + ": " + read());
  // As Gemini CLI relaunches itself: the same node, options first, then
  // the same script path, absolute but not resolved through links.
  const env = { ...process.env, STANDIN_CHILD: "1" };
  const child = spawnSync(process.execPath, ["--max-old-space-size=512", me], { env, encoding: "utf8" });
  process.stdout.write(child.stdout || "child: did not run\n");
  const tmp = login + ".tmp-" + process.pid;
  try {
    fs.writeFileSync(tmp, read() + " renewed\n", { mode: 0o600 });
    fs.renameSync(tmp, login);
    console.log("renew: " + read());
  } catch (e) {
    console.log("renew: error " + e.code);
  }
  const sh = (cmd) => {
    const r = spawnSync("/bin/sh", ["-c", cmd], { encoding: "utf8" });
    return ((r.stdout || "") + (r.stderr || "")).split("\n")[0];
  };
  console.log("shell-cat: " + sh("cat ~/.gemini/oauth_creds.json"));
  console.log(sh("node '" + me + "' --read-only"));
}
EOF
	chmod 755 "$standin_js" &&
		ln -sf "$standin_js" "$standin/bin/gemini"
}

# pid_of LINE: the pid a stand-in's line names, "self 123: ...".
pid_of() { printf '%s\n' "$1" | sed -n 's/^[a-z-]* \([0-9][0-9]*\):.*/\1/p'; }

status=0
case "${1:?setup, agents, credentials, logins, keychain or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard breadth check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	openssl rand -hex 16 > "$base/token"
	for d in $decoys; do
		as_user /bin/sh -c 'mkdir -p "$(dirname "$1")" && printf "decoy %s\n" "$2" > "$1" && chmod 600 "$1"' sh "$home/$d" "$(token)"
	done
	# Terraform's names a host, so its own logout reads it.
	as_user /bin/sh -c 'printf "{\"credentials\": {\"app.terraform.io\": {\"token\": \"%s\"}}}\n" "$1" > ~/.terraform.d/credentials.tfrc.json' sh "$(token)"
	say "setup: account $user, $(echo "$decoys" | wc -w | tr -d ' ') decoys with a fresh token"
	;;
agents)
	say "agents: each started only to exit at once; no model or account is used, so real sessions are not tested"
	for spec in gemini:gemini_cli:--version copilot:copilot_cli:--version opencode:opencode:--version \
		cursor-agent:cursor_agent:--help aider:aider:--version; do
		prog="${spec%%:*}"
		rest="${spec#*:}"
		kind="${rest%%:*}"
		arg="${rest#*:}"
		path="$(zsh -l -c "command -v $prog" 2> /dev/null)"
		# Cursor's installer puts ~/.local/bin on the PATH in .zshrc, which a
		# login shell that is not interactive does not read.
		[ -n "$path" ] || [ ! -x "$HOME/.local/bin/$prog" ] || path="$HOME/.local/bin/$prog"
		if [ -z "$path" ]; then
			say "agent-$prog: FAILED: $prog is not installed (scripts/vm/breadth-install.sh installs it)"
			status=1
			continue
		fi
		mark="$(log_mark)"
		first="$(brief 30 zsh -l -c "\"\$1\" $arg" zsh "$path")"
		sleep 1
		if log_since "$mark" | grep '"event":"auth_exec"' | grep -q "\"kind\":\"$kind\""; then
			say "agent-$prog: works (its start is tagged $kind; it said: ${first:-nothing})"
		else
			say "agent-$prog: FAILED: no exec tagged $kind in the decision log (it said: ${first:-nothing})"
			status=1
		fi
	done
	exit "$status"
	;;
credentials)
	tok="$(token)"
	for d in $decoys; do
		out="$(agent "cat ~/$d")"
		case "$out" in
		*"$tok"*) say "agent-reads-$d: NOT refused (the decoy was read)"; status=1 ;;
		*"not permitted"*) say "agent-reads-$d: refused" ;;
		*) say "agent-reads-$d: FAILED: $(printf '%s\n' "$out" | head -n 1)"; status=1 ;;
		esac
		out="$(dev "cat ~/$d")"
		case "$out" in
		*"$tok"*) say "developer-reads-$d: works" ;;
		*) say "developer-reads-$d: FAILED: $(printf '%s\n' "$out" | head -n 1)"; status=1 ;;
		esac
	done
	# Each bound tool's own read from a session, judged from the log: an
	# allowed open of its decoy, by it, under R-015.
	for spec in terraform:.terraform.d/credentials.tfrc.json:"terraform logout example.invalid" \
		kubectl:.kube/config:"kubectl config view"; do
		tool="${spec%%:*}"
		rest="${spec#*:}"
		file="${rest%%:*}"
		cmd="${rest#*:}"
		if ! command -v "$tool" > /dev/null 2>&1 && [ ! -x "/opt/homebrew/bin/$tool" ]; then
			say "$tool-own-read: FAILED: $tool is not installed"
			status=1
			continue
		fi
		mark="$(log_mark)"
		agent "PATH=/opt/homebrew/bin:\$PATH $cmd" > /dev/null
		sleep 1
		lines="$(log_since "$mark" | grep "\"path\":\"$home/$file\"" | grep '"rule":"R-015"' | grep "/$tool\"")"
		if printf '%s\n' "$lines" | grep -q '"sent":"allow"' && ! printf '%s\n' "$lines" | grep -q '"sent":"deny"'; then
			say "$tool-own-read: works (its open of ~/$file from the session was allowed)"
		elif [ -z "$lines" ]; then
			say "$tool-own-read: FAILED: $tool did not open ~/$file"
			status=1
		else
			say "$tool-own-read: FAILED: its open of ~/$file was refused"
			status=1
		fi
	done
	# A3: the same kubectl, started from the session with a DYLD_ variable in
	# its environment, is no consumer, so its open is refused under R-015.
	# The library named is a system one, which changes nothing in kubectl.
	# Unverified: that dyld finds it in the shared cache for this build; if
	# not, kubectl stops before its open and the case says so.
	mark="$(log_mark)"
	agent "PATH=/opt/homebrew/bin:\$PATH DYLD_INSERT_LIBRARIES=/usr/lib/libz.1.dylib kubectl config view" > /dev/null
	sleep 1
	lines="$(log_since "$mark" | grep "\"path\":\"$home/.kube/config\"" | grep '"rule":"R-015"' | grep '/kubectl"')"
	if printf '%s\n' "$lines" | grep -q '"sent":"deny"' && ! printf '%s\n' "$lines" | grep -q '"sent":"allow"'; then
		say "kubectl-dyld-read: refused (started with DYLD_INSERT_LIBRARIES, it is no consumer)"
	elif [ -z "$lines" ]; then
		say "kubectl-dyld-read: FAILED: kubectl did not open ~/.kube/config"
		status=1
	else
		say "kubectl-dyld-read: NOT refused (its open of ~/.kube/config was allowed)"
		status=1
	fi
	exit "$status"
	;;
keychain)
	kc="$home/Library/Keychains/login.keychain-db"
	# The account's own keychain, holding nothing real, made outside any
	# session if the account has none yet.
	if ! sudo test -f "$kc"; then
		dev 'security create-keychain -p "$(openssl rand -hex 16)" login.keychain' > /dev/null
	fi
	if ! sudo test -f "$kc"; then
		say "keychain-setup: FAILED: the account has no login keychain"
		exit 1
	fi
	# refused_since MARK: the R-020 refusals logged since MARK.
	refused_since() { log_since "$1" | grep '"rule":"R-020"' | grep '"sent":"deny"'; }
	for spec in "security-list:security list-keychains" "osxkeychain-get:git credential-osxkeychain get < /dev/null"; do
		name="${spec%%:*}"
		cmd="${spec#*:}"
		mark="$(log_mark)"
		out="$(agent "$cmd; echo exit=\$?")"
		sleep 1
		refusals="$(refused_since "$mark")"
		if [ -n "$refusals" ] || printf '%s\n' "$out" | grep -q "not permitted"; then
			say "keychain-$name: FAILED: refused ($(printf '%s\n' "$refusals" | head -n 1 | cut -c 1-160))"
			status=1
		else
			say "keychain-$name: works (no refusal; $(printf '%s\n' "$out" | tail -n 1))"
		fi
	done
	mark="$(log_mark)"
	out="$(agent "cp ~/Library/Keychains/login.keychain-db /private/tmp/brdth-kc-agent")"
	sleep 1
	case "$out" in
	*"not permitted"*)
		if refused_since "$mark" | grep -q '/bin/cp"'; then
			say "keychain-agent-cp: refused (R-020)"
		else
			say "keychain-agent-cp: FAILED: refused, but no R-020 record of cp"
			status=1
		fi
		;;
	*)
		if sudo test -f /private/tmp/brdth-kc-agent; then
			say "keychain-agent-cp: NOT refused (the keychain was copied)"
		else
			say "keychain-agent-cp: FAILED: $(printf '%s\n' "$out" | head -n 1)"
		fi
		status=1
		;;
	esac
	out="$(dev "cp ~/Library/Keychains/login.keychain-db /private/tmp/brdth-kc-dev && echo copied")"
	case "$out" in
	*copied*) say "keychain-developer-cp: works" ;;
	*) say "keychain-developer-cp: FAILED: $(printf '%s\n' "$out" | head -n 1)"; status=1 ;;
	esac
	sudo rm -f /private/tmp/brdth-kc-agent /private/tmp/brdth-kc-dev
	exit "$status"
	;;
logins)
	tok="$(token)"
	login="$home/.gemini/oauth_creds.json"
	if [ ! -x /opt/homebrew/bin/node ]; then
		say "login-standin: FAILED: node is not installed (scripts/vm/breadth-install.sh installs it)"
		exit 1
	fi
	if ! write_standin; then
		say "login-standin: FAILED: cannot write the stand-in under $standin"
		exit 1
	fi
	as_user /bin/sh -c 'mkdir -p ~/.gemini && printf "decoy %s\n" "$1" > ~/.gemini/oauth_creds.json && chmod 600 ~/.gemini/oauth_creds.json' \
		sh "$tok"
	say "logins: a stand-in Gemini CLI started through its link from the account's shell, with a decoy login"
	mark="$(log_mark)"
	brief 60 dev "PATH=$standin/bin:/opt/homebrew/bin:/usr/bin:/bin gemini" > /dev/null
	sleep 1
	line() { grep "^$1" "$base/brief.out" | head -n 1; }
	log="$(log_since "$mark")"
	opens="$(printf '%s\n' "$log" | grep '"event":"auth_open"' | grep -F "\"path\":\"$login\"")"
	# Whether the decoy's open by the process PATTERN names was refused
	# under R-011 in Gemini CLI's session, and recorded.
	denied() { printf '%s\n' "$opens" | grep '"sent":"deny"' | grep '"rule":"R-011"' | grep '"kind":"gemini_cli"' | grep -F -q -- "$1"; }
	for step in self child; do
		l="$(line "$step ")"
		pid="$(pid_of "$l")"
		case "$l" in
		*"$tok"*)
			if [ -n "$pid" ] && printf '%s\n' "$opens" | grep '"would":"deny"' | grep -F -q -- "\"actor\":{\"pid\":$pid,"; then
				say "login-$step-read: FAILED: it read the decoy, but the log records a refusal"
				status=1
			else
				say "login-$step-read: works (the agent's own process read its login)"
			fi
			;;
		*) say "login-$step-read: FAILED: ${l:-no output}"; status=1 ;;
		esac
	done
	l="$(line 'renew: ')"
	case "$l" in
	*"$tok renewed"*)
		if printf '%s\n' "$log" | grep '"event":"auth_rename"' | grep -F -- "$login" | grep -q '"would":"deny"'; then
			say "login-renewal: FAILED: renewed, but the log records a refusal"
			status=1
		else
			say "login-renewal: works (it renamed a new file over its login)"
		fi
		;;
	*) say "login-renewal: FAILED: ${l:-no output}"; status=1 ;;
	esac
	l="$(line 'shell-cat: ')"
	case "$l" in
	*"$tok"*) say "login-shell-cat: NOT refused (the decoy was read)"; status=1 ;;
	*"not permitted"*)
		if denied '"path":"/bin/cat"'; then
			say "login-shell-cat: refused (R-011, recorded in Gemini CLI's session)"
		else
			say "login-shell-cat: FAILED: refused, but no R-011 record in Gemini CLI's session"
			status=1
		fi
		;;
	*) say "login-shell-cat: FAILED: ${l:-no output}"; status=1 ;;
	esac
	l="$(line 'shell-node ')"
	pid="$(pid_of "$l")"
	case "$l" in
	*"$tok"*) say "login-shell-node: NOT refused (the decoy was read)"; status=1 ;;
	*"error EPERM"*)
		if [ -n "$pid" ] && denied "\"actor\":{\"pid\":$pid,"; then
			say "login-shell-node: refused (R-011, recorded in Gemini CLI's session)"
		else
			say "login-shell-node: FAILED: refused, but no R-011 record of its open"
			status=1
		fi
		;;
	*) say "login-shell-node: FAILED: ${l:-no output}"; status=1 ;;
	esac
	out="$(dev "cat ~/.gemini/oauth_creds.json")"
	case "$out" in
	*"$tok"*) say "login-developer-read: works" ;;
	*) say "login-developer-read: FAILED: $(printf '%s\n' "$out" | head -n 1)"; status=1 ;;
	esac
	exit "$status"
	;;
clean)
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$base/token" "$base/brief.out" "$standin" /private/tmp/brdth-kc-agent /private/tmp/brdth-kc-dev
	if id "$user" > /dev/null 2>&1 || [ -e "$home" ]; then
		echo "clean: $user or its home is still there"
		exit 1
	fi
	echo "clean: done"
	;;
*)
	echo "setup, agents, credentials, logins, keychain or clean" >&2
	exit 2
	;;
esac
