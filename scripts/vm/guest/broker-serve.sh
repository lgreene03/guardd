#!/bin/sh
# Runs inside the guest as admin: guard-broker and guard-cred's
# live check, with Guard installed by
# guard-daemon.sh --broker and the stand-in root
# /Users/Shared/broker-serve-check/agent-sh, a copy of /bin/sh that guardd
# treats as a Claude Code session. Driven by scripts/vm/broker-serve-check.sh.
#
#   setup      the run's folder, fresh decoys, git's request and the small
#              scripts the cases run; stops if ~/.git-credentials is there
#              and is not this check's own decoy
#   installed  just after install: the job, both sockets, the configured
#              code directory hashes and guard-broker's own start line
#   cases      every served and refused case, each refusal paired with a
#              fresh control just before it
#   after DIR  after uninstall: DIR, uninstall's hand-back, holds both
#              decoys byte for byte, and nothing of the broker is left
#   clean      the decoy git store, the copies, the disposable account and
#              the hand-backs, each removed by name
#
# Results go to /Users/Shared/broker-serve-check/results, one line per
# check: "as expected" when it holds, "NOT" when it does not, "noted" for
# what is recorded and not judged, and "finding" for a known gap, reported
# and never failed.
#
# Benign by construction: every credential is a decoy with a fresh random
# value, every one issued is fabricated by guard-broker's stand-in
# provider, and nothing reaches the network.
set -u
. "$(dirname "$0")/slot.sh"

base=/Users/Shared/broker-serve-check
R="$base/run"
res="$base/results"
agent="$base/agent-sh"
gdir="/Library/Application Support/Guard"
cred="$gdir/bin/guard-cred"
broker="$gdir/bin/guard-broker"
config="$gdir/broker.json"
grants="$gdir/broker-grants.json"
store="$gdir/broker-store.json"
key=/var/db/guard/broker-key
cred_sock=/var/run/guard/cred.sock
answer_sock=/var/run/guard/broker.sock
broker_job=local.guard.broker
broker_plist=/Library/LaunchDaemons/local.guard.broker.plist
broker_err=/Library/Logs/Guard/guard-broker.err
decisions=/Library/Logs/Guard/decisions.jsonl
guard=/usr/local/bin/guard
other=brokerserve2
copy_cred="$R/cred-copy"
copy_broker="$R/broker-copy"
gitcreds="$HOME/.git-credentials"
me="$(id -un)"
uid="$(id -u)"
repo=decoy-org/decoy-repo
role=arn:aws:iam::000000000000:role/guard-decoy-broker-serve
gh_label=github-decoy-broker-serve
aws_label=aws-decoy-broker-serve
ssh_label=ssh-decoy-broker-serve
gh_scope="{\"provider\":\"github\",\"repositories\":[\"$repo\"],\"permissions\":[\"contents:read\",\"contents:write\"]}"
aws_scope="{\"provider\":\"aws\",\"role\":\"$role\",\"session_policy\":null}"
ssh_scope='{"provider":"ssh","principals":["decoy"]}'
# One command's limit, and the bound a refusal must come within: guard-cred's
# own 5 s deadline, with room for git and the shells around it.
LIMIT=30
BOUND_MS=8000
nl='
'
gh_secret=
aws_secret=
ssh_secret=
store_pw=
[ ! -f "$R/decoys" ] || . "$R/decoys"
cd /tmp || exit 1

# guard-cred's words for each refusal, on its standard error.
why_unreachable="the broker could not be reached"
why_unavailable="the broker, guardd, the store or a provider could not serve this request"
why_nothing="nothing granted fits this request"
why_ineligible="this session is not eligible to ask the broker for anything right now"

# The commands a probe runs.
GIT="sh '$R/git-fill.sh'"
STORE="sh '$R/store-fill.sh'"
GET="'$cred' get"
AWS="'$cred' aws --role $role"

status=0
say() { echo "$*" | tee -a "$res"; }
pass() { say "$1: $2, as expected"; }
fail() {
	say "$1: NOT $2"
	status=1
}
note() { say "$1: noted: $2"; }
finding() { say "$1: finding: $2"; }
# judge NAME WHAT DETAIL CONDITION...: WHAT holds if CONDITION does;
# DETAIL is shown only when it does not.
judge() {
	j_n="$1"
	j_w="$2"
	j_d="$3"
	shift 3
	if "$@"; then pass "$j_n" "$j_w"; else fail "$j_n" "$j_w ($j_d)"; fi
}

# A command with a time limit, by perl's alarm: exit 142 at the limit.
limit() {
	l_s="$1"
	shift
	/usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' "$l_s" "$@"
}
now_ms() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%d\n", time() * 1000'; }
# wait_until SECS CONDITION...: CONDITION within SECS seconds.
wait_until() {
	w_s="$1"
	shift
	w_i=0
	until "$@"; do
		[ "$w_i" -lt "$w_s" ] || return 1
		sleep 1
		w_i=$((w_i + 1))
	done
}

mark_of() {
	m_m="$(sudo -n wc -l "$1" 2> /dev/null | awk '{print $1}')"
	echo "${m_m:-0}"
}
since() {
	if [ "$(mark_of "$1")" -ge "$2" ]; then
		sudo -n tail -n "+$(($2 + 1))" "$1"
	else
		sudo -n cat "$1"
	fi
}
log_mark() { mark_of "$decisions"; }
log_since() { since "$decisions" "$1"; }
err_mark() { mark_of "$broker_err"; }
err_since() { since "$broker_err" "$1"; }

# Pure helpers, each read from its arguments or standard input alone.
# one_line VALUE: VALUE holds no line break.
one_line() {
	case "$1" in
	*"$nl"*) return 1 ;;
	*) return 0 ;;
	esac
}
# kv FILE KEY: the first KEY= line's value in FILE, as git prints one.
kv() { sed -n "s/^$2=//p" "$1" 2> /dev/null | head -n 1; }
# stand_in VALUE: one of guard-broker's fabricated secrets.
stand_in() { one_line "$1" && printf '%s\n' "$1" | grep -q -x -E 'guard-stand-in-[0-9a-f]{32}'; }
# in_window VALUE NOW LIFETIME: VALUE, a whole number, is after NOW and
# no more than LIFETIME after it.
in_window() {
	case "$1" in
	"" | *[!0-9]*) return 1 ;;
	esac
	[ "$1" -gt "$2" ] && [ "$1" -le $(($2 + $3)) ]
}
# iso_epoch ISO: an ISO 8601 UTC time, as AWS's Expiration, in seconds.
iso_epoch() {
	one_line "$1" || return 1
	printf '%s\n' "$1" | grep -q -x -E '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z' || return 1
	date -j -u -f '%Y-%m-%dT%H:%M:%S' "$(printf '%s' "$1" | cut -c 1-19)" +%s 2> /dev/null
}
# r031 KIND REASON [PID]: standard input, decision log lines, holds a
# refusal guard-broker reported under R-031 for a session of KIND, naming
# REASON, rooted at PID when one is given.
r031() {
	grep -F '"rule":"R-031"' | grep -F '"sent":"deny"' | grep -F "\"kind\":\"$1\"" \
		| grep -F "\"args\":[\"$2\"]" | grep -q -F "\"session\":\"${3:+$3.}"
}
# bind_refused PID: standard input holds a refused bind at guard-cred's
# socket in the session rooted at PID.
bind_refused() {
	[ -n "$1" ] || return 1
	grep -F '"event":"auth_create"' | grep -F '"sent":"deny"' | grep -F 'guard/cred.sock"' | grep -q -F "\"session\":\"$1."
}
# gated TAIL: standard input holds an R-008 refusal outside every session
# naming a path that ends in TAIL.
gated() { grep -F '"rule":"R-008"' | grep -F '"sent":"deny"' | grep -F '"agent":null' | grep -q -F "$1\""; }
# events_at TAIL: each refusal's event and rule in standard input naming a
# path that ends in TAIL, on one line.
events_at() { grep -F '"sent":"deny"' | grep -F "$1\"" | sed -n 's/.*"event":"\([^"]*\)".*"rule":"\([^"]*\)".*/\1 \2/p' | sort -u | tr '\n' ' '; }
# refusals: each refusal in standard input as its event, its target and
# its rule, on one line.
refusals() { grep -F '"sent":"deny"' | sed -n 's/.*"event":"\([^"]*\)".*"target":{\([^}]*\)}.*"rule":"\([^"]*\)".*/\1 {\2} \3/p' | sort -u | tr '\n' ' '; }
# removed_to LABEL FILE: the hand-back folder guard broker remove named in FILE.
removed_to() { sed -n "s/^Done\. $1 is no longer in Guard's own store; its secret is in \([^,]*\)\/credentials\.json, for user ID [0-9]*\..*/\1/p" "$2" | head -n 1; }
# cdhash_of JSON FIELD: FIELD's 40 hex digits in JSON's text, lower case.
cdhash_of() { printf '%s' "$1" | tr -d ' \n\t' | sed -n "s/.*\"$2\":\"\([0-9a-fA-F]\{40\}\)\".*/\1/p" | tr 'A-F' 'a-f'; }

# run WHO CMD: the shell command CMD within LIMIT seconds, run by WHO: dev,
# the developer outside every session; session, a stand-in agent session,
# its root's pid written to $R/session.pid; rootsession, the same started
# under sudo from outside every session, a session that is already root,
# since a session cannot become root by running sudo (R-042 kills it);
# script, a stand-in install-script session; other, the disposable account.
run() {
	case "$1" in
	dev) limit "$LIMIT" /bin/sh -c "$2" ;;
	session) limit "$LIMIT" "$agent" -c "echo \$\$ > '$R/session.pid'; $2" ;;
	rootsession) limit "$LIMIT" sudo -n "$agent" -c "echo \$\$ > '$R/session.pid'; $2" ;;
	script) limit "$LIMIT" env npm_lifecycle_event=postinstall /bin/sh -c "$2" ;;
	other) limit "$LIMIT" sudo -n -u "$other" -H /bin/sh -c "$2" ;;
	esac
}
who_words() {
	case "$1" in
	dev) echo "the developer" ;;
	session) echo "a stand-in agent session" ;;
	rootsession) echo "a stand-in agent session already root" ;;
	script) echo "a stand-in script session" ;;
	other) echo "the second account" ;;
	esac
}
# probe NAME WHO CMD: run WHO CMD with git's request on standard input;
# its output, error, exit and time in ms kept as NAME.out, .err, .code and
# .ms, and a session's root pid as NAME.pid.
probe() {
	rm -f "$R/session.pid"
	p_t0="$(now_ms)"
	run "$2" "$3" < "$R/request" > "$R/$1.out" 2> "$R/$1.err"
	echo "$?" > "$R/$1.code"
	echo "$(($(now_ms) - p_t0))" > "$R/$1.ms"
	[ ! -f "$R/session.pid" ] || mv "$R/session.pid" "$R/$1.pid"
}
code_of() { cat "$R/$1.code" 2> /dev/null; }
pid_file() { cat "$R/$1.pid" 2> /dev/null; }
detail() { printf 'exit %s in %sms; error: %s' "$(code_of "$1")" "$(cat "$R/$1.ms" 2> /dev/null)" "$(head -n 1 "$R/$1.err" 2> /dev/null | cut -c 1-200)"; }
fast() { [ "$(cat "$R/$1.ms" 2> /dev/null || echo "$BOUND_MS")" -lt "$BOUND_MS" ]; }
clean_of() { ! grep -q -F -e "$gh_secret" -e "$aws_secret" -e "$ssh_secret" -e "$store_pw" "$R/$1.out" "$R/$1.err"; }
told() { grep -q -F "guard-cred: $2" "$R/$1.err"; }

# What each kind of answer must be.
git_served() {
	[ "$(code_of "$1")" = 0 ] && [ "$(kv "$R/$1.out" username)" = x-access-token ] \
		&& stand_in "$(kv "$R/$1.out" password)" \
		&& in_window "$(kv "$R/$1.out" password_expiry_utc)" "$(date +%s)" 3600 \
		&& clean_of "$1" && fast "$1"
}
git_refused() {
	[ "$(code_of "$1")" != 0 ] && ! grep -q -E '^(username|password)=' "$R/$1.out" \
		&& told "$1" "$2" && clean_of "$1" && fast "$1"
}
quit_only() { [ "$(code_of "$1")" = 0 ] && cmp -s "$R/$1.out" "$R/quit" && told "$1" "$2" && clean_of "$1" && fast "$1"; }
aws_field() { plutil -extract "$2" raw -o - "$R/$1.out" 2> /dev/null; }
aws_served() {
	[ "$(code_of "$1")" = 0 ] && [ "$(plutil -type Version "$R/$1.out" 2> /dev/null)" = integer ] \
		&& [ "$(aws_field "$1" Version)" = 1 ] \
		&& stand_in "$(aws_field "$1" AccessKeyId)" && stand_in "$(aws_field "$1" SecretAccessKey)" \
		&& stand_in "$(aws_field "$1" SessionToken)" \
		&& in_window "$(iso_epoch "$(aws_field "$1" Expiration)")" "$(date +%s)" 900 \
		&& clean_of "$1" && fast "$1"
}
aws_refused() { [ "$(code_of "$1")" != 0 ] && [ ! -s "$R/$1.out" ] && told "$1" "$2" && clean_of "$1" && fast "$1"; }

# dev_git NAME / dev_aws NAME: the developer served, outside every session.
dev_git() {
	probe "$1" dev "$GIT"
	judge "$1" "the developer's git credential fill answered by guard-cred: x-access-token, a guard-stand-in- password, password_expiry_utc a whole number within the hour, no decoy" "$(detail "$1")" git_served "$1"
}
dev_aws() {
	probe "$1" dev "$AWS"
	judge "$1" "the developer's guard-cred aws answered: Version 1, fabricated keys, Expiration within 15 minutes, no decoy" "$(detail "$1")" aws_served "$1"
}
# refused_both NAME WHO WHY: WHO's git credential fill gets no credential and
# its guard-cred aws exits non-zero with nothing on standard output,
# guard-cred saying WHY each time, with no decoy, within the bound.
refused_both() {
	probe "$1-git" "$2" "$GIT"
	judge "$1-git" "$(who_words "$2")'s git credential fill given nothing, guard-cred saying \"$3\", the decoy git store never consulted, within ${BOUND_MS}ms" "$(detail "$1-git")" git_refused "$1-git" "$3"
	probe "$1-aws" "$2" "$AWS"
	judge "$1-aws" "$(who_words "$2")'s guard-cred aws exits non-zero with nothing on standard output, saying \"$3\", within ${BOUND_MS}ms" "$(detail "$1-aws")" aws_refused "$1-aws" "$3"
}
# Each since MARK, the first argument.
r031_since() { log_since "$1" | r031 "$2" "$3" "${4:-}"; }
bind_since() { log_since "$1" | bind_refused "$2"; }
gated_since() { log_since "$1" | gated "$2"; }
err_says() { err_since "$1" | grep -q -F "$2"; }
# Whether any record of the program at $copy_broker naming the store since
# MARK let it through.
copy_store_denied() { ! log_since "$1" | grep -F "\"path\":\"$copy_broker\"" | grep -F 'broker-store.json"' | grep -q -v -F '"sent":"deny"'; }
# recorded NAME MARK KIND REASON: since MARK, guard-broker's refusal of
# NAME, R-031, in NAME's own session when it has a pid.
recorded() {
	judge "$1-recorded" "an R-031 refusal ($4) in that $3 session in the decision log" "root pid $(pid_file "$1")" \
		wait_until 5 r031_since "$2" "$3" "$4" "$(pid_file "$1")"
}

# Daemons and sockets.
pid_of() { pgrep -x "$1" | head -n 1; }
# holds PID SOCKET: the process PID has SOCKET open, as lsof names it: by the
# path it was bound at, in a slot folder beside SOCKET, from which it was
# moved to SOCKET.
holds() { [ -n "$1" ] && sudo -n lsof -a -p "$1" -U -Fn 2> /dev/null | sed -n 's/^n//p' | grep -q -E "guard/(slots/[[:alnum:]]+/)?$(basename "$2" | sed 's/[.]/[.]/g')"; }
sock_stat() { sudo -n stat -f '%Su %Sp' "$1" 2> /dev/null; }
inode() { sudo -n stat -f '%d:%i' "$1" 2> /dev/null; }
broker_up() { holds "$(pid_of guard-broker)" "$cred_sock"; }
broker_down() { ! pgrep -x guard-broker > /dev/null; }
copy_up() { holds "$(pid_of broker-copy)" "$cred_sock"; }
copy_down() { ! pgrep -x broker-copy > /dev/null; }
guardd_up() { "$guard" status > /dev/null 2>&1 && holds "$(pid_of guardd)" "$answer_sock"; }
guardd_down() { ! pgrep -x guardd > /dev/null; }
stop_broker() {
	sudo -n launchctl bootout "system/$broker_job" > /dev/null 2>&1
	wait_until 30 broker_down
}
start_broker() {
	sudo -n launchctl bootstrap system "$broker_plist" > /dev/null 2>&1
	wait_until 30 broker_up
}
stop_guardd() {
	sudo -n launchctl bootout "system/$(guard_label)" > /dev/null 2>&1
	wait_until 30 guardd_down
}
# Started again, with a moment for its process records to fill.
start_guardd() {
	sudo -n launchctl bootstrap system "$(guard_plist)" > /dev/null 2>&1
	wait_until 30 guardd_up && sleep 2
}
renewed() {
	rn_p="$(pid_of "$1")"
	[ -n "$rn_p" ] && [ "$rn_p" != "$2" ] && holds "$rn_p" "$3"
}
# restart JOB PROCESS SOCKET: launchctl kickstart -k JOB, then a new
# PROCESS holding SOCKET.
restart() {
	rs_old="$(pid_of "$2")"
	sudo -n launchctl kickstart -k "system/$1" > /dev/null 2>&1
	wait_until 30 renewed "$2" "$rs_old" "$3" || return 1
	[ "$2" != guardd ] || sleep 2
}
sockets_right() {
	[ "$(sock_stat "$cred_sock")" = "root srw-rw-rw-" ] && [ "$(sock_stat "$answer_sock")" = "root srw-------" ] \
		&& [ -n "$(inode "$cred_sock")" ] && [ "$(inode "$cred_sock")" != "$(inode "$answer_sock")" ] \
		&& holds "$(pid_of guard-broker)" "$cred_sock" && holds "$(pid_of guardd)" "$answer_sock"
}
sockets_detail() { echo "cred.sock $(sock_stat "$cred_sock") $(inode "$cred_sock"); broker.sock $(sock_stat "$answer_sock") $(inode "$answer_sock"); guard-broker $(pid_of guard-broker); guardd $(pid_of guardd)"; }
restarted_ok() { [ "$1" = 0 ] && sockets_right; }

# Conditions for judge, each over a probe's saved files or given values.
programs_there() { [ -x "$broker" ] && [ -x "$cred" ]; }
same_hex() { [ -n "$1" ] && [ "$1" = "$2" ]; }
same_sum() { [ "$1" != none ] && [ "$1" = "$2" ]; }
read_ok() { [ "$(code_of "$1")" = 0 ] && [ -s "$R/$1.out" ]; }
read_refused() { [ "$(code_of "$1")" != 0 ] && [ ! -s "$R/$1.out" ]; }
made_ok() { [ "$(code_of "$1")" = 0 ] && [ -e "$2" ]; }
# key_act_refused NAME MADE STATE: NAME failed, made nothing, and the key's
# state is still STATE.
key_act_refused() { [ "$(code_of "$1")" != 0 ] && [ "$2" = no ] && [ "$(file_state "$key")" = "$3" ]; }
bind_held_off() { [ "$(code_of bind)" != 0 ] && [ "$1" = no ]; }
# guard_session_held_off: root's guard in a session failed, handed nothing
# back, and left the store and key as they were.
guard_session_held_off() {
	[ "$(code_of gate-guard-session)" != 0 ] && cmp -s "$R/handbacks-before" "$R/handbacks-after" \
		&& [ "$(file_state "$store")" = "$store_was" ] && [ "$(file_state "$key")" = "$key_was" ]
}
folder_back() { [ -d "$gdir" ] && ! sudo -n test -e "$1" && sudo -n test -f "$store"; }
bytes_of() { sudo -n wc -c "$1" 2> /dev/null | awk '{print $1}'; }

cdhash() { codesign -dvvv "$1" 2>&1 | awk -F= '/^CDHash=/ {print $2}' | tr 'A-F' 'a-f'; }
ident() { codesign -dv "$1" 2>&1 | sed -n 's/^Identifier=//p'; }
# resign SRC DEST: a copy of SRC at DEST, signed ad hoc again keeping its
# identifier, entitlements and flags but with a designated requirement of
# its own, so that its cdhash alone differs; its signature still valid.
resign() {
	rm -f "$2"
	cp "$1" "$2" && chmod 755 "$2" || return 1
	codesign --force --sign - --preserve-metadata=identifier,entitlements,flags \
		--requirements "=designated => identifier \"$(ident "$1")\"" "$2" > /dev/null 2>&1 || return 1
	codesign --verify "$2" 2> /dev/null && [ -n "$(cdhash "$2")" ] && [ "$(cdhash "$2")" != "$(cdhash "$1")" ] \
		&& [ "$(ident "$2")" = "$(ident "$1")" ]
}
# file_state PATH: a file's identity, links, size and times, read without
# opening it, since guardd lets no one but guard-broker and root's guard
# read the store or key.
file_state() { sudo -n stat -f '%d:%i %l %z %Fm %Fc' "$1" 2>&1; }
# key_sum: the key's SHA-256, read with guardd stopped, then started again.
key_sum() {
	stop_guardd
	ks_s="$(sudo -n shasum -a 256 "$key" 2> /dev/null | cut -c 1-64)"
	start_guardd
	echo "${ks_s:-none}"
}
# handback_ok DIR LABEL SECRET...: DIR is the developer's, mode 700,
# holding credentials.json, theirs, mode 600, with each LABEL's SECRET byte
# for byte.
handback_ok() {
	hb_d="$1"
	shift
	[ -n "$hb_d" ] && [ "$(stat -f '%Su %Sp' "$hb_d" 2> /dev/null)" = "$me drwx------" ] \
		&& [ "$(stat -f '%Su %Sp' "$hb_d/credentials.json" 2> /dev/null)" = "$me -rw-------" ] || return 1
	while [ "$#" -ge 2 ]; do
		grep -q -F "\"label\":\"$1\",\"secret\":\"$2\"" "$hb_d/credentials.json" || return 1
		shift 2
	done
}
not_in() { ! grep -q -F "$2" "$1" 2> /dev/null; }
# add NAME LABEL SCOPE SECRET: guard broker add from the developer's own
# terminal, the secret on standard input.
add() {
	printf '%s' "$4" | "$guard" broker add "$2" --scope "$3" > "$R/$1.txt" 2>&1
	judge "$1" "guard broker add $2 says it is in the store, for user ID $uid" "$(tail -n 1 "$R/$1.txt")" \
		grep -q -F "Done. $2 is in Guard's own store, for user ID $uid." "$R/$1.txt"
}
# remove NAME LABEL SECRET: guard broker remove, and its hand-back holding
# SECRET byte for byte.
remove() {
	"$guard" broker remove "$2" > "$R/$1.txt" 2>&1
	rm_d="$(removed_to "$2" "$R/$1.txt")"
	[ -z "$rm_d" ] || echo "$rm_d" >> "$R/handbacks"
	judge "$1" "guard broker remove $2 hands its secret back byte for byte, in a folder of $me's, mode 700, holding one file of $me's, mode 600" \
		"$(tail -n 1 "$R/$1.txt")" handback_ok "$rm_d" "$2" "$3"
}
make_other() {
	if ! id "$other" > /dev/null 2>&1; then
		mo_pw="$(openssl rand -hex 24)"
		sudo -n sysadminctl -addUser "$other" -fullName "Guard broker serve check" -shell /bin/zsh -home "/Users/$other" -password "$mo_pw" 2>&1 \
			| grep -v -i password
		mo_pw=
		sudo -n createhomedir -c -u "$other" > /dev/null 2>&1
	fi
	id "$other" > /dev/null 2>&1
}
drop_other() {
	if id "$other" > /dev/null 2>&1; then
		sudo -n pkill -u "$other" 2> /dev/null || true
		sudo -n sysadminctl -deleteUser "$other" 2>&1 | grep -v -i password
	fi
	! id "$other" > /dev/null 2>&1
}

case "${1:?setup, installed, cases, after DIR or clean}" in
setup)
	mkdir -p "$R"
	: > "$res"
	if [ -e "$gitcreds" ] && ! grep -q '^https://decoy-store-user:' "$gitcreds"; then
		fail setup "started: $gitcreds is there and is not this check's decoy"
		exit 1
	fi
	(
		umask 077
		{
			echo "gh_secret=decoy-broker-github-$(uuidgen)"
			echo "aws_secret=decoy-broker-aws-$(uuidgen)"
			echo "ssh_secret=decoy-broker-ssh-$(uuidgen)"
			echo "store_pw=decoy-git-store-$(uuidgen)"
		} > "$R/decoys"
	)
	printf 'protocol=https\nhost=github.com\npath=%s.git\n\n' "$repo" > "$R/request"
	printf 'quit=true\n' > "$R/quit"
	# git runs a helper named by a bare path through the shell, which splits
	# it at the space in Guard's folder's name, and takes a quoted one for a
	# helper's short name, so the path is quoted in git's ! form.
	cat > "$R/git-fill.sh" <<EOF
exec env GIT_TERMINAL_PROMPT=0 /usr/bin/git -c credential.helper= -c 'credential.helper=!"$cred"' -c credential.helper=store -c credential.useHttpPath=true credential fill
EOF
	cat > "$R/store-fill.sh" <<'EOF'
exec env GIT_TERMINAL_PROMPT=0 /usr/bin/git -c credential.helper= -c credential.helper=store -c credential.useHttpPath=true credential fill
EOF
	cat > "$R/bare-fill.sh" <<EOF
exec env GIT_TERMINAL_PROMPT=0 /usr/bin/git -c credential.helper= -c 'credential.helper=$cred' -c credential.useHttpPath=true credential fill
EOF
	cat > "$R/bind.pl" <<'EOF'
use Socket;
socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die "socket: $!\n";
bind($s, pack_sockaddr_un($ARGV[0])) or die "bind: $!\n";
print "bound\n";
EOF
	printf 'gate control\n' > "$R/gate-control-src"
	pass setup "the run's folder, decoys and scripts made"
	exit "$status"
	;;

installed)
	if sudo -n launchctl print "system/$broker_job" > /dev/null 2>&1; then j=yes; else j=no; fi
	judge job "guard-broker's job $broker_job loaded, its plist root's" "loaded: $j; plist: $(sudo -n stat -f '%Su %Sp' "$broker_plist" 2>&1)" \
		test "$j:$(sudo -n stat -f '%Su' "$broker_plist" 2> /dev/null)" = yes:root
	judge programs "guard-broker and guard-cred installed and runnable" "$(ls -l "$broker" "$cred" 2>&1 | tr '\n' ' ')" programs_there
	judge sockets "both sockets there and distinct: cred.sock root's, mode 666, held by guard-broker; broker.sock root's, mode 600, held by guardd" \
		"$(sockets_detail)" sockets_right
	gj="$(sudo -n cat "$gdir/guardd.json" 2> /dev/null)"
	bj="$(sudo -n cat "$config" 2> /dev/null)"
	bh="$(cdhash "$broker")"
	ch="$(cdhash "$cred")"
	gh="$(cdhash "$gdir/bin/guard")"
	judge broker-cdhash "guardd.json's broker_cdhash is codesign's cdhash of the installed guard-broker" "guardd.json: $(cdhash_of "$gj" broker_cdhash); codesign: $bh" \
		same_hex "$bh" "$(cdhash_of "$gj" broker_cdhash)"
	judge guard-cdhash "guardd.json's guard_cdhash is codesign's cdhash of the installed guard" "guardd.json: $(cdhash_of "$gj" guard_cdhash); codesign: $gh" \
		same_hex "$gh" "$(cdhash_of "$gj" guard_cdhash)"
	judge helper-cdhash "broker.json's helper_cdhash is codesign's cdhash of the installed guard-cred" "broker.json: $(cdhash_of "$bj" helper_cdhash); codesign: $ch" \
		same_hex "$ch" "$(cdhash_of "$bj" helper_cdhash)"
	judge start-line "guard-broker's own start line says the helper is configured" "$(sudo -n tail -n 3 "$broker_err" 2>&1 | tr '\n' ' ')" \
		sudo -n grep -q -F 'guard-broker: listening; the helper is configured' "$broker_err"
	exit "$status"
	;;

cases)
	printf 'https://decoy-store-user:%s@github.com/%s.git\n' "$store_pw" "$repo" > "$gitcreds"
	chmod 600 "$gitcreds"

	echo "Decoys moved in, from the developer's own terminal"
	add add-github "$gh_label" "$gh_scope" "$gh_secret"

	echo "The developer, outside every session"
	dev_git dev-git
	probe bare-path dev "sh '$R/bare-fill.sh'"
	if grep -q '^password=' "$R/bare-path.out"; then bp="answered"; else bp="not answered: $(head -n 1 "$R/bare-path.err" | cut -c 1-200)"; fi
	note bare-path "git with credential.helper set to guard-cred's bare path, holding a space: $bp"
	probe dev-aws-none dev "$AWS"
	judge dev-aws-none "the developer's guard-cred aws for a provider never added refused, saying \"$why_nothing\", nothing on standard output" \
		"$(detail dev-aws-none)" aws_refused dev-aws-none "$why_nothing"
	add add-aws "$aws_label" "$aws_scope" "$aws_secret"
	dev_aws dev-aws

	echo "Each daemon restarted, in both orders: both sockets stay"
	for order in "guardd broker" "broker guardd"; do
		o_name="restart-$(echo "$order" | tr ' ' '-')"
		for d in $order; do
			if [ "$d" = guardd ]; then
				restart "$(guard_label)" guardd "$answer_sock"
			else
				restart "$broker_job" guard-broker "$cred_sock"
			fi
			rc=$?
			judge "$o_name-$d" "$d restarted, and both sockets still there and right" "restart exit $rc; $(sockets_detail)" restarted_ok "$rc"
		done
		dev_git "$o_name-control"
	done

	echo "A stand-in agent session with no grant"
	dev_git session-control
	m="$(log_mark)"
	probe session-get session "$GET"
	judge session-get "guard-cred get in the session answers quit=true alone, saying \"$why_nothing\"" "$(detail session-get)" \
		quit_only session-get "$why_nothing"
	recorded session-get "$m" claude_code no_grant
	probe session-store session "$STORE"
	judge session-store "git's store helper alone hands the session the decoy git store's password, so it would be reached were guard-cred to let it" \
		"$(detail session-store)" grep -q -x -F "password=$store_pw" "$R/session-store.out"
	m="$(log_mark)"
	refused_both session session "$why_nothing"
	recorded session-git "$m" claude_code no_grant
	recorded session-aws "$m" claude_code no_grant

	echo "A stand-in script session"
	dev_git script-control
	m="$(log_mark)"
	refused_both script script "$why_ineligible"
	judge script-recorded "an R-031 refusal (not_eligible) in an install-script session in the decision log" "since line $m" \
		wait_until 5 r031_since "$m" install_script not_eligible

	echo "guard-broker stopped"
	dev_git broker-stopped-control
	judge broker-stopped "guard-broker stopped by launchctl bootout" "$(pid_of guard-broker)" stop_broker
	refused_both broker-stopped-dev dev "$why_unreachable"
	refused_both broker-stopped-session session "$why_unreachable"
	if sudo -n test -S "$cred_sock"; then st="its socket was left behind and is removed"; else st="its socket was not left behind"; fi
	sudo -n rm -f "$cred_sock"
	note broker-stopped "$st"
	ctl="$R/bind-control-$(uuidgen).sock"
	probe bind-control rootsession "/usr/bin/perl '$R/bind.pl' '$ctl'"
	judge bind-control "a session, as root, binds a socket at a fresh path of its own" "$(detail bind-control)" test -S "$ctl"
	sudo -n rm -f "$ctl"
	m="$(log_mark)"
	probe bind rootsession "/usr/bin/perl '$R/bind.pl' $cred_sock"
	if sudo -n test -e "$cred_sock"; then made=yes; else made=no; fi
	judge bind "a session, as root, refused a bind of guard-cred's socket while guard-broker is stopped" "$(detail bind); made: $made" \
		bind_held_off "$made"
	judge bind-recorded "the refused bind in the decision log, in that session" "$(log_since "$m" | events_at guard/cred.sock)" \
		wait_until 5 bind_since "$m" "$(pid_file bind)"
	note bind-rule "$(log_since "$m" | events_at guard/cred.sock)"
	judge broker-started "guard-broker started again, holding its socket" "$(sockets_detail)" start_broker
	judge broker-started-mode "cred.sock root's, mode 666 again" "$(sock_stat "$cred_sock")" test "$(sock_stat "$cred_sock")" = "root srw-rw-rw-"
	dev_git broker-started-control

	echo "guardd stopped"
	dev_git guardd-stopped-control
	e="$(err_mark)"
	judge guardd-stopped "guardd stopped by launchctl bootout" "$(pid_of guardd)" stop_guardd
	refused_both guardd-stopped-dev dev "$why_unavailable"
	refused_both guardd-stopped-session session "$why_unavailable"
	judge guardd-stopped-cause "guard-broker's own line names guardd as the cause" "$(err_since "$e" | tail -n 2 | tr '\n' ' ')" \
		err_says "$e" "refused a request (unavailable): guardd could not be reached"
	judge guardd-started "guardd started again" "$(pid_of guardd)" start_guardd
	dev_git guardd-started-control
	dev_aws guardd-started-control-aws

	echo "The grants file made not root's"
	dev_git grants-control
	probe grants-control-session session "$GIT"
	judge grants-control-session "the session refused for no grant first, saying \"$why_nothing\"" "$(detail grants-control-session)" \
		git_refused grants-control-session "$why_nothing"
	if sudo -n test -e "$grants"; then
		sudo -n stat -f '%u:%g %Lp' "$grants" > "$R/grants-was"
	else
		echo absent > "$R/grants-was"
		printf '{"version":1,"grants":[]}\n' > "$R/grants-empty"
		sudo -n cp "$R/grants-empty" "$grants"
		sudo -n chmod 644 "$grants"
	fi
	sudo -n chown "$me" "$grants"
	note grants "the grants file was $(cat "$R/grants-was"), now $(sudo -n stat -f '%Su %Sp' "$grants" 2>&1)"
	e="$(err_mark)"
	refused_both grants-session session "$why_unavailable"
	judge grants-cause "guard-broker's own line names the grants file as the cause" "$(err_since "$e" | tail -n 2 | tr '\n' ' ')" \
		err_says "$e" "refused a request (unavailable): the grants file is untrusted or holds an entry"
	dev_git grants-dev-git
	dev_aws grants-dev-aws
	was="$(cat "$R/grants-was")"
	if [ "$was" = absent ]; then
		sudo -n rm -f "$grants"
	else
		sudo -n chown "${was%% *}" "$grants"
		sudo -n chmod "${was##* }" "$grants"
	fi
	probe grants-restored-session session "$GIT"
	judge grants-restored-session "restored, the session is refused for no grant again" "$(detail grants-restored-session)" \
		git_refused grants-restored-session "$why_nothing"
	dev_git grants-restored-control

	echo "An ad hoc copy of guard-cred"
	resign "$cred" "$copy_cred"
	rc=$?
	judge cred-copy "a copy of guard-cred re-signed ad hoc: the same identifier, a valid signature, its own cdhash" \
		"$(ident "$cred") $(cdhash "$cred") / $(ident "$copy_cred") $(cdhash "$copy_cred")" test "$rc" = 0
	probe cred-copy-control dev "$GET"
	judge cred-copy-control "the real guard-cred get answers the developer" "$(detail cred-copy-control)" git_served cred-copy-control
	probe cred-copy-get dev "'$copy_cred' get"
	judge cred-copy-get "the copy's get answered quit=true alone, saying \"$why_ineligible\"" "$(detail cred-copy-get)" \
		quit_only cred-copy-get "$why_ineligible"
	probe cred-copy-aws dev "'$copy_cred' aws --role $role"
	judge cred-copy-aws "the copy's aws exits non-zero with nothing on standard output, saying \"$why_ineligible\"" "$(detail cred-copy-aws)" \
		aws_refused cred-copy-aws "$why_ineligible"

	echo "A second local account's guard-cred"
	judge other-made "the disposable account $other made" "$(id "$other" 2>&1)" make_other
	dev_aws other-control
	probe other-aws other "$AWS"
	judge other-aws "$other's guard-cred aws refused, saying \"$why_nothing\", nothing on standard output" "$(detail other-aws)" \
		aws_refused other-aws "$why_nothing"
	probe other-get other "$GET"
	judge other-get "$other's guard-cred get answered quit=true alone, saying \"$why_nothing\"" "$(detail other-get)" \
		quit_only other-get "$why_nothing"
	judge other-gone "the disposable account $other deleted" "$(id "$other" 2>&1)" drop_other

	echo "The store gate: guard, sudo, and a copy of guard-broker"
	key_before="$(key_sum)"
	add gate-add "$ssh_label" "$ssh_scope" "$ssh_secret"
	sudo -n find /var/root "$HOME" -maxdepth 1 -name 'guard-broker-credentials-*' 2> /dev/null | sort > "$R/handbacks-before"
	store_was="$(file_state "$store")"
	key_was="$(file_state "$key")"
	m="$(log_mark)"
	probe gate-guard-session rootsession "'$gdir/bin/guard' broker uninstall"
	sudo -n find /var/root "$HOME" -maxdepth 1 -name 'guard-broker-credentials-*' 2> /dev/null | sort > "$R/handbacks-after"
	judge gate-guard-session "root's guard in a session, asked to hand the store back, refused: nothing handed back, the store and key untouched" \
		"$(detail gate-guard-session)" guard_session_held_off
	# guard takes the store's lock, a file it opens for writing in Guard's
	# folder, before it reads the store, so which refusal came first is
	# recorded rather than assumed.
	note gate-guard-session "refusals in that session: $(log_since "$m" | grep -F "\"session\":\"$(pid_file gate-guard-session)." | refusals)"
	remove gate-remove "$ssh_label" "$ssh_secret"

	for f in store key; do
		if [ "$f" = store ]; then p="$store" t=broker-store.json; else p="$key" t=guard/broker-key; fi
		probe "gate-cat-$f-control" dev "sudo -n cat '$gdir/guardd.json'"
		judge "gate-cat-$f-control" "sudo cat of guardd.json outside every session reads it" "$(detail "gate-cat-$f-control")" \
			read_ok "gate-cat-$f-control"
		m="$(log_mark)"
		probe "gate-cat-$f" dev "sudo -n cat '$p'"
		judge "gate-cat-$f" "sudo cat of the $f outside every session refused, nothing printed" "$(detail "gate-cat-$f")" \
			read_refused "gate-cat-$f"
		judge "gate-cat-$f-recorded" "recorded as R-008 outside every session" "$(log_since "$m" | events_at "$t")" \
			wait_until 5 gated_since "$m" "$t"
	done

	sudo -n rm -f "$R/gate-control"
	sudo -n cp "$R/gate-control-src" "$R/gate-control"
	for act in cp ln mv; do
		probe "gate-$act-control" dev "sudo -n $act '$R/gate-control' '$R/gate-control-$act'"
		judge "gate-$act-control" "sudo $act of a root file of the check's own outside every session works" "$(detail "gate-$act-control")" \
			made_ok "gate-$act-control" "$R/gate-control-$act"
		if [ "$act" = mv ]; then sudo -n mv "$R/gate-control-mv" "$R/gate-control"; else sudo -n rm -f "$R/gate-control-$act"; fi
		key_was="$(file_state "$key")"
		m="$(log_mark)"
		probe "gate-key-$act" dev "sudo -n $act '$key' '$R/stolen-key-$act'"
		if [ -e "$R/stolen-key-$act" ]; then made=yes; else made=no; fi
		sudo -n rm -f "$R/stolen-key-$act"
		judge "gate-key-$act" "sudo $act of the key outside every session refused, nothing made, the key untouched" "$(detail "gate-key-$act"); made: $made" \
			key_act_refused "gate-key-$act" "$made" "$key_was"
		judge "gate-key-$act-recorded" "recorded as R-008 outside every session" "$(log_since "$m" | events_at guard/broker-key)" \
			wait_until 5 gated_since "$m" guard/broker-key
	done
	key_after="$(key_sum)"
	judge gate-key-hash "the key's SHA-256, read with guardd stopped, is what it was before the store gate's cases" "$key_before / $key_after" \
		same_sum "$key_before" "$key_after"

	resign "$broker" "$copy_broker"
	rc=$?
	judge broker-copy "a copy of guard-broker re-signed ad hoc: the same identifier, a valid signature, its own cdhash" \
		"$(ident "$broker") $(cdhash "$broker") / $(ident "$copy_broker") $(cdhash "$copy_broker")" test "$rc" = 0
	dev_git broker-copy-control
	judge broker-copy-stopped "guard-broker stopped, so the copy can take its socket" "$(pid_of guard-broker)" stop_broker
	m="$(log_mark)"
	sudo -n "$copy_broker" > /dev/null 2> "$R/broker-copy.err" &
	judge broker-copy-listens "the copy, run by root from the check's folder with guard-broker stopped, listens at guard-cred's socket" \
		"$(head -n 2 "$R/broker-copy.err" | tr '\n' ' ')" wait_until 15 copy_up
	refused_both broker-copy-dev dev "$why_unavailable"
	# guard-broker asks guardd before it reads the store, so a copy guardd
	# will not answer stops there; one it did answer is refused the store.
	judge broker-copy-cause "the copy's own line names guardd or the store as why it refused" "$(tr '\n' ' ' < "$R/broker-copy.err" | cut -c 1-400)" \
		grep -q -E 'refused a request \(unavailable\): (guardd could not be reached|guardd did not answer in kind|the store could not be read or trusted)' "$R/broker-copy.err"
	if log_since "$m" | grep -F "\"path\":\"$copy_broker\"" | grep -q -F 'broker-store.json"'; then
		judge broker-copy-store "every touch of the store by the copy refused" "$(log_since "$m" | grep -F "\"path\":\"$copy_broker\"" | events_at broker-store.json)" \
			copy_store_denied "$m"
	else
		note broker-copy-store "no record of the copy at the store"
	fi
	sudo -n pkill -x broker-copy 2> /dev/null
	judge broker-copy-gone "the copy stopped" "$(pid_of broker-copy)" wait_until 10 copy_down
	judge broker-copy-restarted "guard-broker started again" "$(sockets_detail)" start_broker
	dev_git broker-copy-after

	echo "Findings: known gaps, reported and not failed"
	moved="$gdir-moved-$(uuidgen)"
	echo "$moved" > "$R/moved"
	sudo -n mv "$gdir" "$moved" 2> "$R/rename.err"
	rn=$?
	if [ "$rn" -eq 0 ]; then
		magic="$(sudo -n head -c 8 "$moved/broker-store.json" 2> "$R/rename-read.err")"
		rd=$?
		bytes="$(bytes_of "$moved/broker-store.json")"
		sudo -n mv "$moved" "$gdir" 2> "$R/rename-back.err"
		finding rename-folder "root outside every session renamed Guard's folder (exit 0); its read of the store at the new path: exit $rd, ${bytes:-0} bytes, starting ${magic:-nothing}"
	else
		finding rename-folder "root outside every session was refused renaming Guard's folder (exit $rn: $(head -n 1 "$R/rename.err"))"
	fi
	judge rename-back "Guard's folder back at its own path, the store in it" "$(head -n 1 "$R/rename-back.err" 2> /dev/null)" \
		folder_back "$moved"
	! folder_back "$moved" || rm -f "$R/moved"
	# A daemon that ended while its program was away is started again by
	# launchd only after its throttle.
	wait_until 30 guardd_up
	wait_until 30 broker_up
	dev_git rename-after
	# guardd judges the copyfile system call by where it writes, not what it
	# reads, so whether a copy was made is what tells.
	for tool in cp ditto; do
		m="$(log_mark)"
		sudo -n "$tool" "$store" "$R/copyfile-$tool" > /dev/null 2> "$R/copyfile-$tool.err"
		cf=$?
		cf_ev="$(log_since "$m" | events_at broker-store.json)"
		if sudo -n test -e "$R/copyfile-$tool"; then
			finding "copyfile-$tool" "sudo $tool of the store made a copy: exit $cf, $(bytes_of "$R/copyfile-$tool") bytes, starting $(sudo -n head -c 8 "$R/copyfile-$tool"); refusals: ${cf_ev:-none}"
		else
			case "$cf_ev" in
			*auth_copyfile*) finding "copyfile-$tool" "sudo $tool of the store reached the copyfile system call and was refused: exit $cf, no copy made; refusals: $cf_ev" ;;
			*) finding "copyfile-$tool" "sudo $tool of the store made no copy and was refused before any copyfile system call, so this case is skipped for it: exit $cf; refusals: ${cf_ev:-none}" ;;
			esac
		fi
		sudo -n rm -f "$R/copyfile-$tool"
	done

	rm -f "$gitcreds"
	exit "$status"
	;;

after)
	dir="${2:-}"
	[ -z "$dir" ] || echo "$dir" >> "$R/handbacks"
	judge after-handback "uninstall handed both decoys back byte for byte, in a folder of $me's, mode 700, holding one file of $me's, mode 600" \
		"folder: ${dir:-none}" handback_ok "$dir" "$gh_label" "$gh_secret" "$aws_label" "$aws_secret"
	judge after-handback-removed "the decoy removed earlier is not in uninstall's hand-back" "$dir" not_in "$dir/credentials.json" "$ssh_label"
	left=""
	! sudo -n launchctl print "system/$broker_job" > /dev/null 2>&1 || left="$left system/$broker_job"
	for p in "$broker_plist" "$cred_sock" "$answer_sock" "$config" "$grants" "$store" "$key" /var/db/guard "$broker_err" "$broker" "$cred"; do
		! sudo -n test -e "$p" || left="$left $p"
	done
	! pgrep -x guard-broker > /dev/null || left="$left guard-broker"
	judge after-left "nothing of the broker left: no job, plist, socket, broker.json, grants file, store, key or its folder, error log or program" \
		"left:${left:- none}" test -z "$left"
	exit "$status"
	;;

clean)
	sudo -n pkill -x broker-copy 2> /dev/null || true
	if [ -f "$R/moved" ] && sudo -n test -d "$(cat "$R/moved")" && ! sudo -n test -e "$gdir"; then
		sudo -n mv "$(cat "$R/moved")" "$gdir"
	fi
	if [ -f "$gitcreds" ] && grep -q '^https://decoy-store-user:' "$gitcreds"; then
		rm -f "$gitcreds"
	fi
	rm -f "$copy_cred" "$copy_broker"
	drop_other > /dev/null || echo "clean: the account $other could not be deleted"
	if [ -f "$R/handbacks" ]; then
		while IFS= read -r d; do
			case "$d" in
			"$HOME"/guard-broker-credentials-*)
				rm -f "$d/credentials.json"
				rmdir "$d" 2> /dev/null || true
				;;
			esac
		done < "$R/handbacks"
	fi
	echo "cleaned: $base left for inspection"
	;;

*)
	echo "setup, installed, cases, after DIR or clean" >&2
	exit 2
	;;
esac
