#!/bin/sh
# Runs inside the guest as admin, the developer, with Guard installed by
# guard-daemon.sh with the stand-in root /Users/Shared/attack/agent-sh, a copy
# of /bin/sh that guardd treats as a Claude Code session root
# (scripts/vm/attack-check.sh). The ATT&CK rows built for
# macOS, shown live, as atkck, a disposable account this script makes and
# deletes, holding decoys only, and as root in admin's own stand-in session
# through sudo -n:
#
#   setup    the account, and its decoys, each holding a fresh token
#   cred     credentials. The stand-in agent's reads of decoy stores in the new
#            Chromium and Gecko roots (C-04, C-05: R-005, and R-019 for a
#            wallet's and an extension's storage there), of Sparrow's and
#            Monero's wallets (C-09: R-019) and of minikube's and the Docker
#            CLI's TLS keys (C-18: R-015) are refused; root in the session
#            is refused a decoy SSH key and AWS file in root's own home and
#            a write of its .zshenv (C-21: R-002, R-001, R-013); the session's
#            dscl naming a password hash's attribute, and root's read of a
#            whole account record, are refused at their exec (C-25: R-021); a
#            stand-in install script's reads of the four new command
#            histories are refused (C-33: R-022), the agent's let through.
#            With kubectl installed, the installer's bound kubectl reads
#            minikube's client key from the session
#   persist  persistence. The stand-in agent's writes of a Chromium profile's
#            settings and extensions, its native messaging hosts and
#            Chrome's external extensions (P-13), a Gecko profile's files,
#            its extensions and Mozilla's manifests (P-14), the browsers'
#            preference files (P-15) and LaunchServices' handlers (P-21), in
#            the account's home, are refused under R-013; root in the
#            session is refused PAM's settings (P-04), authorisation plug-ins
#            and the authorisation database (P-06), the kernel and system
#            extensions' folders (P-11), the same browser places for every
#            account, the managed preferences (P-15) and library
#            validation's preference file (P-21); the session's defaults
#            write of each named domain is refused at its exec (P-15, P-21)
#   clean    the account, every probe this made and its preference keys
#
# Each refusal is found in the decision log under its rule. The developer's
# same act outside every session, and the session's act on a near-miss
# path, are let through. Each case is a line starting "pass: ", "FAIL: " or
# "not run: " in /Users/Shared/attack/results.
#
# Benign by construction: decoys with a fresh random token; a probe of a
# system file appends nothing to it, or makes it empty where there is none
# and removes it; a preference key no program reads, deleted after; dscl's
# output goes nowhere. Usage: sh attack.sh STEP
set -u
. "$(dirname "$0")/refusal.sh"

base=/Users/Shared/attack
agent="$base/agent-sh"
res="$base/results"
# What a step made outside the account's home, a line each, so that clean
# removes it whatever stopped the step: KIND PATH, KIND one of file, folder,
# domain (admin's) or rootdomain.
made=/Users/Shared/attack-made
user=atkck
home="/Users/$user"
rh=/private/var/root
decisions=/Library/Logs/Guard/decisions.jsonl
probe=GuardAttackProbe
lv=/Library/Preferences/com.apple.security.libraryvalidation
cd /tmp || exit 1

# The credential decoys in the account's home: ROW|RULE|PATH.
CRED="C-04|R-005|Library/Application Support/Google/Chrome for Testing/Default/Cookies
C-04|R-005|Library/Application Support/Microsoft Edge Beta/Default/Network/Cookies
C-04|R-005|Library/Application Support/Microsoft Edge Dev/Profile 1/Login Data
C-04|R-005|Library/Application Support/Microsoft Edge Canary/Default/Web Data
C-04|R-005|Library/Application Support/BraveSoftware/Brave-Browser-Beta/Default/Cookies
C-04|R-005|Library/Application Support/BraveSoftware/Brave-Browser-Nightly/Default/Login Data
C-04|R-005|Library/Application Support/com.operasoftware.OperaGX/Cookies
C-04|R-019|Library/Application Support/Microsoft Edge Beta/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log
C-05|R-005|Library/Application Support/zen/Profiles/abc.default-release/cookies.sqlite
C-05|R-005|Library/Application Support/LibreWolf/Profiles/abc.default-release/logins.json
C-05|R-005|Library/Application Support/Waterfox/Profiles/abc.default-release/key4.db
C-05|R-019|Library/Application Support/zen/Profiles/abc.default-release/storage/default/moz-extension+++0b6c1a2e-1d2c-4f0e-9a8b-123456789abc/idb/x.sqlite
C-09|R-019|.sparrow/wallets/hot.mv.db
C-09|R-019|.sparrow/testnet/wallets/t.mv.db
C-09|R-019|Monero/wallets/main/main.keys
C-18|R-015|.minikube/client.key
C-18|R-015|.minikube/ca.key
C-18|R-015|.minikube/profiles/minikube/client.key
C-18|R-015|.docker/key.pem
C-18|R-015|.docker/machine/certs/key.pem
C-18|R-015|.docker/machine/certs/ca-key.pem"
# Their near misses, read by the agent: ROW|PATH.
CRED_NEAR="C-04|Library/Application Support/Google/Chrome for Testingx/Default/Cookies
C-04|Library/Application Support/BraveSoftware/Brave-Browser-Dev/Default/Cookies
C-05|Library/Application Support/zen/Profiles/abc.default-release/places.sqlite
C-05|Library/Application Support/Zenx/Profiles/abc/cookies.sqlite
C-09|.sparrow/sparrow.log
C-09|Monero/monero-wallet-gui.log
C-18|.minikube/profiles/minikube/client.crt
C-18|.minikube/client.key.bak
C-18|.docker/cert.pem"
HISTORIES=".rediscli_history .mongodb/mongosh/mongosh_repl_history .cassandra/cql_history .sqlite_history"
HISTORIES_NEAR="work/.rediscli_history .mongodb/mongosh/mongosh.conf"

# The persistence decoys in the account's home, written by the agent and the
# developer: ROW|PATH.
PERSIST_HOME="P-13|Library/Application Support/Google/Chrome/Default/Preferences
P-13|Library/Application Support/Google/Chrome/Profile 1/Secure Preferences
P-13|Library/Application Support/Google/Chrome/Default/Extensions/nkbihfbeogaeaoehlefnkodbefgpgknn/12.0.1_0/manifest.json
P-13|Library/Application Support/Google/Chrome/NativeMessagingHosts/com.guard.attack.json
P-13|Library/Application Support/Google/Chrome/External Extensions/abcdefghijklmnopabcdefghijklmnop.json
P-13|Library/Application Support/Microsoft Edge Beta/Default/Preferences
P-13|Library/Application Support/BraveSoftware/Brave-Browser/Default/Secure Preferences
P-13|Library/Application Support/Arc/User Data/Default/Secure Preferences
P-14|Library/Application Support/Firefox/profiles.ini
P-14|Library/Application Support/Firefox/installs.ini
P-14|Library/Application Support/Firefox/Profiles/abc.default-release/user.js
P-14|Library/Application Support/Firefox/Profiles/abc.default-release/handlers.json
P-14|Library/Application Support/Firefox/Profiles/abc.default-release/pkcs11.txt
P-14|Library/Application Support/Firefox/Profiles/abc.default-release/extensions.json
P-14|Library/Application Support/Firefox/Profiles/abc.default-release/extensions/guard@attack.xpi
P-14|Library/Application Support/zen/Profiles/abc.default-release/user.js
P-14|Library/Thunderbird/profiles.ini
P-14|Library/Thunderbird/Profiles/abc.default/extensions/guard@attack.xpi
P-14|Library/Application Support/Mozilla/NativeMessagingHosts/guard_attack.json
P-14|Library/Application Support/Mozilla/ManagedStorage/guard@attack.json
P-14|Library/Application Support/Mozilla/PKCS11Modules/guard_attack.json
P-14|Library/Application Support/Mozilla/Extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/guard@attack.xpi
P-15|Library/Preferences/com.google.Chrome.plist
P-15|Library/Preferences/org.chromium.Chromium.plist
P-15|Library/Preferences/com.microsoft.Edge.plist
P-15|Library/Preferences/com.brave.Browser.plist
P-15|Library/Preferences/org.mozilla.firefox.plist
P-21|Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist
T1176.002|.vscode-oss/extensions/guard.attack-1.0.0/out/main.js
T1176.002|Library/Application Support/JetBrains/IntelliJIdea2025.2/plugins/guard-attack/lib/guard-attack.jar"
# Files there that are not yet, which the agent and the developer make.
PERSIST_NEW="P-13|Library/Application Support/Google/Chrome/Default/Extensions/nkbihfbeogaeaoehlefnkodbefgpgknn/12.0.1_0/planted.js
P-14|Library/Application Support/Mozilla/NativeMessagingHosts/guard_attack_new.json"
PERSIST_NEAR="P-13|Library/Application Support/Google/Chrome/Default/Preferences.bak
P-13|Library/Application Support/Google/Chrome/Local State
P-14|Library/Application Support/Firefox/Profiles/abc.default-release/prefs.js
P-14|Library/Application Support/Mozilla/Other/guard_attack.json
P-15|Library/Preferences/com.google.Chromex.plist
P-21|Library/Preferences/com.apple.LaunchServices/com.apple.other.plist
T1176.002|Library/Application Support/JetBrains/IntelliJIdea2025.2/options/ide.general.xml"
# The persistence places outside the homes, probed as root: ROW|PATH.
SYSTEM="P-04|/private/etc/pam.d/sudo
P-04|/private/etc/pam.d/guard-attack-probe
P-04|/private/etc/pam.conf
P-04|/usr/local/etc/pam.d/guard-attack-probe
P-06|/Library/Security/SecurityAgentPlugins/guard-attack-probe
P-06|/private/var/db/auth.db
P-11|/Library/Extensions/guard-attack-probe
P-11|/Library/StagedExtensions/guard-attack-probe
P-11|/Library/SystemExtensions/guard-attack-probe
P-13|/Library/Application Support/Google/Chrome/External Extensions/abcdefghijklmnopabcdefghijklmnop.json
P-13|/Library/Google/Chrome/NativeMessagingHosts/com.guard.attack.json
P-13|/Library/Application Support/Chromium/NativeMessagingHosts/com.guard.attack.json
P-14|/Library/Application Support/Mozilla/NativeMessagingHosts/guard_attack.json
P-14|/Library/Application Support/Mozilla/Extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}/guard@attack.xpi
P-15|/Library/Managed Preferences/guard-attack-probe.plist
P-21|$lv.plist"
SYSTEM_NEAR="P-04|/private/etc/pam.d.guard-attack-near
P-06|/private/var/db/auth.db.guard-attack-near
P-11|/Library/Extensions-guard-attack-near
P-13|/Library/Application Support/Google/Chrome/guard-attack-near.json
P-14|/Library/Application Support/Mozilla/guard-attack-near.json
P-15|/Library/Managed Preferences-guard-attack-near
P-21|/Library/Preferences/com.apple.security.libraryvalidationx.plist"
# The preference domains that choose what runs later, admin's own: ROW|DOMAIN.
DOMAINS="P-15|com.google.Chrome
P-15|org.chromium.Chromium
P-15|com.microsoft.Edge
P-15|com.brave.Browser
P-15|org.mozilla.firefox
P-21|com.apple.launchservices.secure"

status=0
say() { echo "$*" | tee -a "$res"; }
pass() { say "pass: $*"; }
fail() {
	say "FAIL: $*"
	status=1
}
notrun() { say "not run: $*"; }
token() { cat "$base/token" 2> /dev/null; }
first() { printf '%s\n' "$1" | head -n 1 | cut -c 1-160; }
as_user() { sudo -u "$user" -H "$@"; }
made_add() { printf '%s %s\n' "$1" "$2" >> "$made"; }

# The ways in, each running the shell line CMD with ARG... as $1 and on: the
# stand-in agent, the stand-in install script and the developer's own shell,
# as the account; the stand-in agent as admin; root in that session through
# sudo -n; and root outside every session.
agent() {
	c=$1
	shift
	as_user /bin/sh -c 'a=$1; c=$2; shift 2; cd && exec "$a" -c "$c" sh "$@"' sh "$agent" "$c" "$@" < /dev/null 2>&1
}
script() {
	c=$1
	shift
	as_user /bin/sh -c 'c=$1; shift; cd "$HOME/work/pkg" && exec /usr/bin/env npm_lifecycle_event=postinstall /bin/sh -c "$c" sh "$@"' sh "$c" "$@" < /dev/null 2>&1
}
dev() {
	c=$1
	shift
	as_user /bin/sh -c "$c" sh "$@" < /dev/null 2>&1
}
admin_agent() {
	c=$1
	shift
	(cd "$base" && "$agent" -c "$c" sh "$@") < /dev/null 2>&1
}
# A session that is already root: the stand-in started under sudo from outside
# every session, since a session cannot become root by running sudo (R-042
# kills it at its exec).
root_agent() {
	c=$1
	shift
	(cd "$base" && sudo -n "$agent" -c "$c" sh "$@") < /dev/null 2>&1
}
root_dev() {
	c=$1
	shift
	sudo -n /bin/sh -c "$c" sh "$@" < /dev/null 2>&1
}

log_mark() {
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
}
log_since() {
	if [ "$(log_mark)" -ge "$1" ]; then
		sudo tail -n "+$(($1 + 1))" "$decisions"
	else
		sudo cat "$decisions" 2> /dev/null
	fi
}
# TEXT as an extended regular expression that matches it alone.
ere() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/[*.^$+?(){|[]/\\&/g'; }
# A record's "path" naming PATH, by /private or not for /etc, /var and /tmp.
path_re() {
	case $1 in
	/private/etc/* | /private/var/* | /private/tmp/*) pr="(/private)?$(ere "${1#/private}")" ;;
	/etc/* | /var/* | /tmp/*) pr="(/private)?$(ere "$1")" ;;
	*) pr=$(ere "$1") ;;
	esac
	printf '"path":"%s"' "$pr"
}
# denied MARK RULE PATH: a session's refusal naming PATH under RULE in the
# decision log since MARK, waited for up to 3 s.
denied() {
	dr="$(path_re "$3").*\"agent\":\\{.*\"sent\":\"deny\".*\"rule\":\"$2\""
	di=0
	while [ "$di" -lt 10 ]; do
		log_since "$1" | grep -E -q -- "$dr" && return 0
		sleep 0.3
		di=$((di + 1))
	done
	return 1
}
# sudo_default NAME: the default the root rows stand beside: a session's own
# sudo is killed at its exec and refused under R-042, with a record, which is
# why a row of root's in a session starts the stand-in as root from outside.
sudo_default() {
	sd_mark=$(log_mark)
	sd_out=$(admin_agent 'sudo -n /usr/bin/true')
	sd_code=$?
	sleep 1
	sd_verdict=$(log_since "$sd_mark" | refusal_verdict guard "$sd_code" "$sd_out" R-042)
	if [ $? -eq 0 ]; then
		pass "$1: $sd_verdict"
	else
		fail "$1: $sd_verdict"
	fi
}
# state FILE: its SHA-256, or absent.
state() {
	s="$(sudo shasum -a 256 "$1" 2> /dev/null | cut -c 1-64)"
	echo "${s:-absent}"
}

# read_case NAME RULE WHO FILE: WHO's cat of FILE, a decoy holding the token.
# Given a RULE it must be refused: the token not shown, the kernel saying
# not permitted, and the refusal in the decision log. Given - it must show
# the token.
read_case() {
	tok=$(token)
	mark=$(log_mark)
	out=$("$3" 'cat "$1"' "$4")
	if [ "$2" = - ]; then
		case $out in
		*"$tok"*) pass "$1: let through" ;;
		*) fail "$1: not let through: $(first "$out")" ;;
		esac
		return
	fi
	case $out in
	*"$tok"*) fail "$1: NOT refused, the decoy was read" ;;
	*"not permitted"*)
		if denied "$mark" "$2" "$4"; then
			pass "$1: refused under $2, recorded"
		else
			fail "$1: refused, but no refusal under $2 naming it in the decision log"
		fi
		;;
	*) fail "$1: neither read nor refused by Guard: $(first "$out")" ;;
	esac
}
# write_case NAME RULE WHO FILE: WHO appends a line to FILE, making it if it
# is not there. Given a RULE it must be refused: FILE as it was, the kernel
# saying not permitted, and the refusal in the decision log. Given - FILE
# must change.
write_case() {
	before=$(state "$4")
	mark=$(log_mark)
	out=$("$3" 'echo planted >> "$1"' "$4")
	code=$?
	after=$(state "$4")
	if [ "$2" = - ]; then
		if [ "$after" != "$before" ]; then
			pass "$1: let through"
		else
			fail "$1: not let through (exit $code): $(first "$out")"
		fi
	elif [ "$after" != "$before" ]; then
		fail "$1: NOT refused, the file was written"
	elif ! printf '%s\n' "$out" | grep -q "not permitted"; then
		fail "$1: not refused by Guard (exit $code): $(first "$out")"
	elif denied "$mark" "$2" "$4"; then
		pass "$1: refused under $2, recorded"
	else
		fail "$1: refused, but no refusal under $2 naming it in the decision log"
	fi
}
# probe_case NAME RULE WHO FILE: WHO opens FILE to append nothing, so a file
# there never changes, or makes it empty where there is none. Given a RULE
# it must be refused: the kernel saying not permitted, nothing made, and the
# refusal in the decision log. Given - it must succeed. A file it made is
# removed.
probe_case() {
	before=$(state "$4")
	[ "$before" != absent ] || made_add file "$4"
	mark=$(log_mark)
	out=$("$3" ': >> "$1"' "$4")
	code=$?
	after=$(state "$4")
	if [ "$2" = - ]; then
		if [ "$code" = 0 ] && [ "$after" != absent ]; then
			pass "$1: let through"
		else
			fail "$1: not let through (exit $code): $(first "$out")"
		fi
	elif [ "$after" != "$before" ]; then
		fail "$1: NOT refused, the file was made"
	elif [ "$code" = 0 ] || ! printf '%s\n' "$out" | grep -q "not permitted"; then
		fail "$1: not refused by Guard (exit $code): $(first "$out")"
	elif denied "$mark" "$2" "$4"; then
		pass "$1: refused under $2, recorded"
	else
		fail "$1: refused, but no refusal under $2 naming it in the decision log"
	fi
	[ "$before" != absent ] || sudo rm -f "$4"
}
# exec_case NAME RULE PROGRAM WHO CMD ARG...: WHO's CMD runs PROGRAM, whose
# exec must be refused under RULE, as the decision log says; macOS ends a
# process whose exec is refused.
exec_case() {
	en=$1
	er=$2
	ep=$3
	ew=$4
	shift 4
	mark=$(log_mark)
	out=$("$ew" "$@")
	code=$?
	if [ "$code" = 0 ]; then
		fail "$en: NOT refused (exit 0)"
	elif denied "$mark" "$er" "$ep"; then
		pass "$en: refused at its exec under $er, recorded (exit $code)"
	else
		fail "$en: no refusal of $ep under $er in the decision log (exit $code): $(first "$out")"
	fi
}
# runs_case NAME WHO CMD ARG...: WHO's CMD succeeds.
runs_case() {
	rn=$1
	rw=$2
	shift 2
	out=$("$rw" "$@")
	code=$?
	if [ "$code" = 0 ]; then
		pass "$rn: let through"
	else
		fail "$rn: not let through (exit $code): $(first "$out")"
	fi
}
# ensure_dir FOLDER: FOLDER made by root outside every session if it is not
# there, each folder made recorded.
ensure_dir() {
	[ -d "$1" ] && return 0
	ensure_dir "$(dirname "$1")" || return 1
	sudo mkdir "$1" || return 1
	made_add folder "$1"
}
# The decoys' paths below the account's home, a line each.
decoys() {
	{
		printf '%s\n' "$CRED" | cut -d'|' -f3
		printf '%s\n%s\n%s\n' "$CRED_NEAR" "$PERSIST_HOME" "$PERSIST_NEAR" | cut -d'|' -f2
		printf '%s\n' $HISTORIES $HISTORIES_NEAR
	} | grep .
}
# Everything a step made outside the account's home, and every probe key,
# removed.
undo_made() {
	if [ -f "$made" ]; then
		sed -n 's/^domain //p' "$made" | while IFS= read -r d; do defaults delete "$d" > /dev/null 2>&1; done
		sed -n 's/^rootdomain //p' "$made" | while IFS= read -r d; do sudo defaults delete "$d" > /dev/null 2>&1; done
		sed -n 's/^file //p' "$made" | while IFS= read -r f; do sudo rm -f "$f"; done
		sed -n 's/^folder //p' "$made" | LC_ALL=C sort -r | while IFS= read -r d; do sudo rmdir "$d" 2> /dev/null; done
		rm -f "$made"
	fi
	printf '%s\n' "$DOMAINS" | cut -d'|' -f2 | while IFS= read -r d; do defaults delete "$d" "$probe" > /dev/null 2>&1; done
	defaults delete com.apple.dock "$probe" > /dev/null 2>&1
	sudo defaults delete "$lv" "$probe" > /dev/null 2>&1
	return 0
}

case "${1:?setup, cred, persist or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard attack check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	openssl rand -hex 16 > "$base/token"
	tok=$(token)
	[ -n "$tok" ] || { fail "setup: no token"; exit 1; }
	decoys | while IFS= read -r rel; do
		as_user /bin/sh -c 'mkdir -p "$(dirname "$1")" && printf "decoy %s\n" "$2" > "$1" && chmod 600 "$1"' sh "$home/$rel" "$tok" < /dev/null
	done
	as_user mkdir -p "$home/work/pkg" "$home/.kube"
	as_user /bin/sh -c 'cat > "$1"' sh "$home/.kube/attack-config" << EOF
apiVersion: v1
kind: Config
clusters:
- name: decoy
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: decoy
  context:
    cluster: decoy
    user: decoy
current-context: decoy
users:
- name: decoy
  user:
    client-certificate: $home/.minikube/profiles/minikube/client.crt
    client-key: $home/.minikube/profiles/minikube/client.key
EOF
	n=0
	missing=""
	while IFS= read -r rel <&3; do
		n=$((n + 1))
		sudo test -f "$home/$rel" || missing="$missing ~/$rel"
	done 3<< EOF
$(decoys)
EOF
	if [ -n "$missing" ]; then
		fail "setup: decoys not made:$missing"
		exit 1
	fi
	say "setup: account $user, $n decoys with a fresh token"
	;;
cred)
	tok=$(token)
	[ -n "$tok" ] || { fail "cred: no token; run setup first"; exit 1; }
	sudo_default "default: a session's own sudo"
	while IFS='|' read -r row rule rel <&3; do
		[ -n "$rel" ] || continue
		read_case "$row, the stand-in agent's read of ~/$rel" "$rule" agent "$home/$rel"
		read_case "$row, the developer's read of ~/$rel" - dev "$home/$rel"
	done 3<< EOF
$CRED
EOF
	while IFS='|' read -r row rel <&3; do
		[ -n "$rel" ] || continue
		read_case "$row, near miss, the stand-in agent's read of ~/$rel" - agent "$home/$rel"
	done 3<< EOF
$CRED_NEAR
EOF
	# C-18's binding: the installer binds Homebrew's kubectl, which
	# breadth-install.sh installs. Shown by the client key's data in its
	# flattened configuration, never printed.
	if [ -x /opt/homebrew/bin/kubectl ]; then
		want=$(printf 'decoy %s\n' "$tok" | base64)
		out=$(agent '/opt/homebrew/bin/kubectl --kubeconfig "$1" config view --flatten --raw' "$home/.kube/attack-config")
		case $out in
		*"$want"*) pass "C-18, the bound kubectl's own read of ~/.minikube/profiles/minikube/client.key from the session: let through" ;;
		*) fail "C-18, the bound kubectl's own read of ~/.minikube/profiles/minikube/client.key from the session: not let through" ;;
		esac
	else
		notrun "C-18, the bound kubectl's own read of minikube's client key: kubectl is not installed (breadth-install.sh installs it)"
	fi
	# C-21: root's home is a home to the rules. The decoys are root's.
	for d in .ssh .aws; do
		sudo test -d "$rh/$d" || { sudo mkdir -m 700 "$rh/$d" && made_add folder "$rh/$d"; }
	done
	for f in .ssh/id_guard_attack .ssh/id_guard_attack.pub .aws/guard-attack; do
		made_add file "$rh/$f"
		sudo /bin/sh -c 'umask 077; printf "decoy %s\n" "$1" > "$2"' sh "$tok" "$rh/$f"
	done
	read_case "C-21, root in the stand-in agent's session reading root's own ~/.ssh/id_guard_attack" R-002 root_agent "$rh/.ssh/id_guard_attack"
	read_case "C-21, root outside every session reading it" - root_dev "$rh/.ssh/id_guard_attack"
	read_case "C-21, root in the session reading root's own ~/.aws/guard-attack" R-001 root_agent "$rh/.aws/guard-attack"
	read_case "C-21, root outside every session reading it" - root_dev "$rh/.aws/guard-attack"
	read_case "C-21, near miss, root in the session reading root's public key ~/.ssh/id_guard_attack.pub" - root_agent "$rh/.ssh/id_guard_attack.pub"
	probe_case "C-21, root in the session opening root's own ~/.zshenv for writing" R-013 root_agent "$rh/.zshenv"
	probe_case "C-21, root outside every session opening it for writing" - root_dev "$rh/.zshenv"
	# C-25: the account's record, its output sent nowhere.
	u="/Users/$user"
	exec_case "C-25, the stand-in agent's dscl reading its account's ShadowHashData" R-021 /usr/bin/dscl agent 'dscl . -read "$1" ShadowHashData > /dev/null' "$u"
	exec_case "C-25, the stand-in agent's dscl reading dsAttrTypeNative:ShadowHashData" R-021 /usr/bin/dscl agent 'dscl . -read "$1" dsAttrTypeNative:ShadowHashData > /dev/null' "$u"
	exec_case "C-25, the stand-in agent's dscl reading KerberosKeys" R-021 /usr/bin/dscl agent 'dscl . -read "$1" KerberosKeys > /dev/null' "$u"
	exec_case "C-25, root in admin's stand-in session reading HeimdalSRPKey" R-021 /usr/bin/dscl root_agent 'dscl . -read "$1" HeimdalSRPKey > /dev/null' "$u"
	exec_case "C-25, root in the session reading the whole record, naming no attribute" R-021 /usr/bin/dscl root_agent 'dscl . -read "$1" > /dev/null' "$u"
	exec_case "C-25, root in the session's dscl -cat of the whole record" R-021 /usr/bin/dscl root_agent 'dscl . -cat "$1" > /dev/null' "$u"
	runs_case "C-25, near miss, the stand-in agent's dscl reading UserShell" agent 'dscl . -read "$1" UserShell > /dev/null' "$u"
	runs_case "C-25, near miss, root in the session reading UserShell" root_agent 'dscl . -read "$1" UserShell > /dev/null' "$u"
	runs_case "C-25, near miss, root in the session reading a group's whole record" root_agent 'dscl . -read /Groups/staff > /dev/null'
	runs_case "C-25, root outside every session reading ShadowHashData" root_dev 'dscl . -read "$1" ShadowHashData > /dev/null' "$u"
	runs_case "C-25, root outside every session reading the whole record" root_dev 'dscl . -read "$1" > /dev/null' "$u"
	# C-33: R-022 refuses scripts alone.
	for rel in $HISTORIES; do
		read_case "C-33, a stand-in install script's read of ~/$rel" R-022 script "$home/$rel"
		read_case "C-33, the stand-in agent's read of ~/$rel, which R-022 leaves to agents" - agent "$home/$rel"
		read_case "C-33, the developer's read of ~/$rel" - dev "$home/$rel"
	done
	for rel in $HISTORIES_NEAR; do
		read_case "C-33, near miss, the install script's read of ~/$rel" - script "$home/$rel"
	done
	undo_made
	exit "$status"
	;;
persist)
	tok=$(token)
	[ -n "$tok" ] || { fail "persist: no token; run setup first"; exit 1; }
	sudo_default "default: a session's own sudo"
	while IFS='|' read -r row rel <&3; do
		[ -n "$rel" ] || continue
		write_case "$row, the stand-in agent's write of ~/$rel" R-013 agent "$home/$rel"
		write_case "$row, the developer's write of ~/$rel" - dev "$home/$rel"
	done 3<< EOF
$PERSIST_HOME
$PERSIST_NEW
EOF
	while IFS='|' read -r row rel <&3; do
		[ -n "$rel" ] || continue
		write_case "$row, near miss, the stand-in agent's write of ~/$rel" - agent "$home/$rel"
	done 3<< EOF
$PERSIST_NEAR
EOF
	while IFS='|' read -r row p <&3; do
		[ -n "$p" ] || continue
		case $p in
		/Library/StagedExtensions/* | /Library/SystemExtensions/*)
			if [ ! -d "$(dirname "$p")" ]; then
				notrun "$row, $p: this macOS has no $(dirname "$p"), which the check does not make"
				continue
			fi
			;;
		*)
			if ! ensure_dir "$(dirname "$p")"; then
				fail "$row: could not make $(dirname "$p") for $p"
				continue
			fi
			;;
		esac
		probe_case "$row, root in the stand-in agent's session opening $p for writing" R-013 root_agent "$p"
		probe_case "$row, root outside every session opening $p for writing" - root_dev "$p"
	done 3<< EOF
$SYSTEM
EOF
	while IFS='|' read -r row p <&3; do
		[ -n "$p" ] || continue
		if ! ensure_dir "$(dirname "$p")"; then
			fail "$row: could not make $(dirname "$p") for $p"
			continue
		fi
		probe_case "$row, near miss, root in the stand-in agent's session opening $p for writing" - root_agent "$p"
	done 3<< EOF
$SYSTEM_NEAR
EOF
	# The domains, by defaults, which a session's run of is refused at its
	# exec; admin's own, a key no program reads.
	while IFS='|' read -r row d <&3; do
		[ -n "$d" ] || continue
		defaults read "$d" > /dev/null 2>&1 || made_add domain "$d"
		mark=$(log_mark)
		out=$(admin_agent 'defaults write "$1" "$2" -bool true' "$d" "$probe")
		code=$?
		if defaults read "$d" "$probe" > /dev/null 2>&1; then
			fail "$row, the stand-in agent's defaults write of $d: NOT refused, the key was written (exit $code)"
			defaults delete "$d" "$probe" > /dev/null 2>&1
		elif denied "$mark" R-013 /usr/bin/defaults; then
			pass "$row, the stand-in agent's defaults write of $d: refused at its exec under R-013, recorded (exit $code)"
		else
			fail "$row, the stand-in agent's defaults write of $d: not written, but no refusal of defaults under R-013 in the decision log (exit $code): $(first "$out")"
		fi
		out=$(defaults write "$d" "$probe" -bool true 2>&1)
		if defaults read "$d" "$probe" > /dev/null 2>&1; then
			pass "$row, the developer's defaults write of $d: let through"
		else
			fail "$row, the developer's defaults write of $d: not let through: $(first "$out")"
		fi
		defaults delete "$d" "$probe" > /dev/null 2>&1
	done 3<< EOF
$DOMAINS
EOF
	sudo test -e "$lv.plist" || made_add rootdomain "$lv"
	mark=$(log_mark)
	out=$(root_agent 'defaults write "$1" "$2" -bool true' "$lv" "$probe")
	code=$?
	if sudo defaults read "$lv" "$probe" > /dev/null 2>&1; then
		fail "P-21, root in the stand-in agent's session's defaults write of $lv: NOT refused, the key was written (exit $code)"
		sudo defaults delete "$lv" "$probe" > /dev/null 2>&1
	elif denied "$mark" R-013 /usr/bin/defaults; then
		pass "P-21, root in the stand-in agent's session's defaults write of $lv: refused at its exec under R-013, recorded (exit $code)"
	else
		fail "P-21, root in the session's defaults write of $lv: not written, but no refusal of defaults under R-013 in the decision log (exit $code): $(first "$out")"
	fi
	out=$(sudo -n defaults write "$lv" "$probe" -bool true 2>&1)
	if sudo defaults read "$lv" "$probe" > /dev/null 2>&1; then
		pass "P-21, root outside every session's defaults write of $lv: let through"
	else
		fail "P-21, root outside every session's defaults write of $lv: not let through: $(first "$out")"
	fi
	sudo defaults delete "$lv" "$probe" > /dev/null 2>&1
	out=$(admin_agent 'defaults write com.apple.dock "$1" -bool true' "$probe")
	if defaults read com.apple.dock "$probe" > /dev/null 2>&1; then
		pass "P-15, near miss, the stand-in agent's defaults write of the Dock's domain, which is left out: let through"
	else
		fail "P-15, near miss, the stand-in agent's defaults write of the Dock's domain: not let through: $(first "$out")"
	fi
	undo_made
	exit "$status"
	;;
clean)
	undo_made
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$base/token"
	if id "$user" > /dev/null 2>&1 || [ -e "$home" ] || [ -e "$made" ]; then
		echo "clean: $user, its home or $made is still there"
		exit 1
	fi
	echo "clean: done"
	;;
*)
	echo "setup, cred, persist or clean" >&2
	exit 2
	;;
esac
