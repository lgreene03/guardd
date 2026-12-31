#!/bin/sh
# The roots for code from outside: remote-check.sh, content-check.sh and
# exposed-check.sh. Runs inside
# the guest as admin, through `tart exec`, so that its own processes are the
# developer's at the Mac and never an SSH login's, with Guard installed by
# guard-daemon.sh with the stand-in agent root $base/agent-sh, a copy of
# /bin/sh that guardd treats as a Claude Code session root. It makes and
# deletes one disposable account, holding decoys only:
#
#   setup USER  make USER, not an administrator, with a decoy
#               ~/.aws/credentials holding a fresh token, and the stand-in
#               agent; let USER log in over SSH
#   login USER  authorise for USER the public key on standard input
#   loopkey USER
#               a throwaway key of USER's at $base/loop/key, outside ~/.ssh,
#               authorised for USER, and a known_hosts file holding this
#               guest's own host key for 127.0.0.1, for a login over
#               loopback from a session
#   address     print the VM's own address
#   serve NAME USER ADDRESS PORT
#               start a stand-in server, stand-in-server.py, as USER (or as
#               root), listening at ADDRESS and PORT, with its work folder
#               $base/srv-NAME, USER's alone, and wait until it listens
#   run NAME TEXT
#               give server NAME the work TEXT, as its folder's owner, wait
#               until it is done, and print what came back
#   stop NAME   stop server NAME
#   forward USER
#               a login of USER's over loopback that runs no program and
#               only forwards a socket to a stand-in SSH agent of USER's;
#               print what ssh-add, asking the agent through it, said
#   ask         as admin, ask guardd's control socket for the listing of what
#               listens, which with the exposed switch on also marks the
#               listeners; print the servers' places in it
#   listeners   as admin, every process the listing finds holding a socket
#               beyond loopback, with its code identity
#   mark        print the decision log's length, for `query`
#   read USER   as USER, at the Mac: cat the decoy, and print what came back
#   query STEP ARGS
#               as root, footroots-query.py's STEP over the decision log
#   clean USER  delete USER and everything this made
#
# Benign by construction: decoys only, in a disposable account; the stand-in
# agent is a copy of /bin/sh. Results go to /Users/Shared/footroots/results,
# one line per check.
# Usage: sh footroots.sh STEP [ARG...]
set -u
# `tart exec` gives no /sbin on the PATH.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

base=/Users/Shared/footroots
res="$base/results"
ssh_group=com.apple.access_ssh
guest="$(cd "$(dirname "$0")" && pwd)"
query="$base/footroots-query.py"
decisions=/Library/Logs/Guard/decisions.jsonl
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
in_group() { dscl . -read "/Groups/$ssh_group" GroupMembership 2> /dev/null | tr ' ' '\n' | grep -q -x "$1"; }

status=0
case "${1:?setup, login, mark, read, query or clean}" in
setup)
	user="${2:?the account}"
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	cp "$guest/footroots.sh" "$guest/footroots-query.py" "$guest/stand-in-server.py" "$base/"
	chmod 644 "$base/footroots.sh" "$base/footroots-query.py" "$base/stand-in-server.py"
	cp /bin/sh "$base/agent-sh"
	chmod 755 "$base/agent-sh"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard footholds roots check" -shell /bin/zsh -home "/Users/$user" -password "$pw" 2>&1 \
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
	sudo -u "$user" -H /bin/sh -c '
		set -e
		umask 077
		mkdir -p ~/.aws
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
	' sh "$(cat "$base/token")"
	if dscl . -read "/Groups/$ssh_group" > /dev/null 2>&1; then
		in_group "$user" || sudo dseditgroup -o edit -a "$user" -t user "$ssh_group"
		in_group "$user" || { say "setup: FAILED: $user could not be added to $ssh_group"; exit 1; }
	fi
	say "setup: account $user, a decoy ~/.aws/credentials with a fresh token, the stand-in agent $base/agent-sh"
	;;
login)
	user="${2:?the account}"
	pub="$(head -n 1)"
	case "$pub" in
	"ssh-ed25519 "*) ;;
	*)
		say "login: FAILED: standard input holds no ed25519 public key"
		exit 1
		;;
	esac
	printf 'restrict %s\n' "$pub" | sudo -u "$user" -H /bin/sh -c \
		'umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat > ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'
	say "login: the VM key is authorised for $user"
	;;
loopkey)
	user="${2:?the account}"
	sudo mkdir -p "$base/loop"
	sudo chown "$user" "$base/loop"
	sudo chmod 700 "$base/loop"
	sudo -u "$user" -H ssh-keygen -q -t ed25519 -N '' -C footroots-loopback -f "$base/loop/key" < /dev/null
	pub="$(sudo cat "$base/loop/key.pub")"
	# Forwarding allowed, for the forwarding-only login (`forward`).
	printf 'restrict,port-forwarding %s\n' "$pub" | sudo -u "$user" -H /bin/sh -c 'umask 077 && cat >> ~/.ssh/authorized_keys'
	printf '127.0.0.1 %s\n' "$(cut -d ' ' -f 1,2 /etc/ssh/ssh_host_ed25519_key.pub)" | sudo -u "$user" -H /bin/sh -c "cat > $base/loop/known_hosts"
	say "loopkey: a throwaway key of $user's outside ~/.ssh, authorised for $user with forwarding, and this guest's own host key for 127.0.0.1"
	;;
forward)
	# A login that runs no program and only forwards: as USER at the Mac, a
	# stand-in SSH agent of USER's own, holding no key, at a path where an
	# agent's socket belongs, and a login over loopback with the throwaway
	# key, -N, forwarding a socket of USER's to the agent's. ssh-add asks
	# the agent for its keys through the forward, so sshd-session's
	# process for the login makes the connect to the agent. Prints what
	# ssh-add said; everything it started is stopped.
	user="${2:?the account}"
	sudo -u "$user" -H /bin/sh -c '
		base="$1"
		umask 077
		rm -rf /private/tmp/ssh-footfwd "$base/loop/fwd.sock"
		mkdir /private/tmp/ssh-footfwd
		eval "$(ssh-agent -a /private/tmp/ssh-footfwd/agent.1)" > /dev/null
		ssh -F /dev/null -i "$base/loop/key" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 \
			-o StrictHostKeyChecking=yes -o UserKnownHostsFile="$base/loop/known_hosts" -o ExitOnForwardFailure=yes \
			-N -L "$base/loop/fwd.sock:/private/tmp/ssh-footfwd/agent.1" "$(id -un)@127.0.0.1" < /dev/null > /dev/null 2>&1 &
		fwd=$!
		n=0
		while [ ! -S "$base/loop/fwd.sock" ] && [ "$n" -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
		SSH_AUTH_SOCK="$base/loop/fwd.sock" ssh-add -l 2>&1
		kill "$fwd" 2> /dev/null
		kill "$SSH_AGENT_PID" 2> /dev/null
		wait "$fwd" 2> /dev/null
		rm -rf /private/tmp/ssh-footfwd "$base/loop/fwd.sock"
	' sh "$base"
	;;
address)
	ipconfig getifaddr "$(route -n get default | awk '/interface:/ {print $2}')"
	;;
serve)
	name="${2:?the name of the server}"
	owner="${3:?its account}"
	addr="${4:?its address}"
	port="${5:?its port}"
	dir="$base/srv-$name"
	sudo mkdir -p "$dir"
	sudo chown "$owner" "$dir"
	sudo chmod 700 "$dir"
	# Its standard input, output and error all away from this script, so
	# that `tart exec` returns while it runs; it leaves this session itself
	# (stand-in-server.py), as nohup cannot with no console to detach from.
	sudo -u "$owner" -H /bin/sh -c '/usr/bin/python3 -I "$1" "$2" "$3" "$4" < /dev/null > "$4/server.log" 2>&1 &' \
		sh "$base/stand-in-server.py" "$addr" "$port" "$dir" < /dev/null > /dev/null 2>&1
	n=0
	while ! sudo grep -q listening "$dir/server.log" 2> /dev/null && [ "$n" -lt 100 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	if sudo grep -q listening "$dir/server.log" 2> /dev/null; then
		say "serve: server $name, as $owner, listens at $addr:$port (pid $(sudo cat "$dir/pid"))"
	else
		say "serve: FAILED: server $name does not listen: $(sudo head -n 2 "$dir/server.log" 2> /dev/null)"
		exit 1
	fi
	;;
run)
	name="${2:?the name of the server}"
	text="${3:?the work}"
	dir="$base/srv-$name"
	owner="$(stat -f %Su "$dir")"
	n="$(date +%s%N 2> /dev/null | tr -d N)$$"
	printf '%s\n' "$text" | sudo -u "$owner" /bin/sh -c 'cat > "$1.tmp" && mv "$1.tmp" "$1.run"' sh "$dir/$n"
	i=0
	while ! sudo test -e "$dir/$n.done" && [ "$i" -lt 1800 ]; do
		sleep 0.2
		i=$((i + 1))
	done
	if sudo test -e "$dir/$n.done"; then
		sudo cat "$dir/$n.out"
	else
		echo "run: server $name did not finish the work"
		exit 1
	fi
	;;
stop)
	name="${2:?the name of the server}"
	dir="$base/srv-$name"
	pid="$(sudo cat "$dir/pid" 2> /dev/null)"
	[ -z "$pid" ] || sudo kill "$pid" 2> /dev/null || true
	# The folder is its owner's alone, so it is emptied as root.
	[ ! -d "$dir" ] || sudo /bin/sh -c 'rm -f "$1"/* && rmdir "$1"' sh "$dir"
	;;
ask)
	/usr/bin/python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect("/var/run/guard/guardd.sock")
s.sendall(b"{\"v\": 1, \"op\": \"exposure\"}\n")
data = b""
while not data.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
l = json.loads(data)["reply"]["exposure"]
mine = [x for x in l["listeners"] if 47100 <= x["port"] < 47200]
print("ask: listed %d processes in %d ms, %d listeners; the servers: %s" % (
    l["processes"], l["took_ms"], len(l["listeners"]),
    ", ".join("%d %s:%d exposed %s session %s" % (x["pid"], x["address"], x["port"], x["exposed"], x["session"]) for x in mine)))
' | tee -a "$res"
	;;
listeners)
	# As admin, guardd's listing of what listens: every process holding a
	# socket beyond loopback, with its code identity, and what guardd made
	# of it, one line each; for which of Apple's own hold one.
	/usr/bin/python3 -I -c '
import json, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect("/var/run/guard/guardd.sock")
s.sendall(b"{\"v\": 1, \"op\": \"exposure\"}\n")
data = b""
while not data.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
l = json.loads(data)["reply"]["exposure"]
seen = set()
for x in sorted(l["listeners"], key=lambda x: (x["origin"], x["path"], x["proto"], x["port"])):
    if not x["exposed"]:
        continue
    line = "listener: %s %s, signing id %s, team %s, platform %s, %s %s:%d, service %s, session %s" % (
        x["origin"], x["path"], x.get("signing_id"), x.get("team_id"), x.get("platform"), x["proto"], x["address"], x["port"], x.get("service"), x.get("session"))
    if line not in seen:
        seen.add(line)
        print(line)
print("listeners: %d processes listed in %d ms, whole %s" % (l["processes"], l["took_ms"], l["whole"]))
'
	;;
mark)
	m="$(sudo wc -l "$decisions" 2> /dev/null | awk '{print $1}')"
	echo "${m:-0}"
	;;
read)
	user="${2:?the account}"
	sudo -u "$user" -H /bin/sh -c 'cat ~/.aws/credentials' 2>&1
	;;
block)
	# The newest block in the history of FILE in a session of KIND: its
	# number and its session, for `guard allow --block N --grantee`.
	file="${2:?the file}"
	kind="${3:?the kind}"
	sudo /usr/bin/python3 -I -c '
import json, sys
last = None
for line in open("/Library/Logs/Guard/blocks.jsonl"):
    b = json.loads(line)
    if b.get("file") == sys.argv[1] and b.get("kind") == sys.argv[2]:
        last = b
if last:
    print(last["seq"], last["session"])
' "$file" "$kind"
	;;
query)
	shift
	sleep 2
	sudo /usr/bin/python3 -I "$query" "$decisions" "$@" > "$base/q.out" 2>&1
	rc=$?
	tee -a "$res" < "$base/q.out"
	[ "$rc" -eq 0 ] || say "$1: FAILED: the query exited $rc"
	exit "$rc"
	;;
clean)
	user="${2:?the account}"
	if in_group "$user"; then
		sudo dseditgroup -o edit -d "$user" -t user "$ssh_group" 2> /dev/null \
			|| sudo dscl . -delete "/Groups/$ssh_group" GroupMembership "$user"
	fi
	if id "$user" > /dev/null 2>&1; then
		# A job or a startup item the checks expect refused, were either
		# not, goes with the account.
		sudo -u "$user" launchctl remove com.example.footcheck 2> /dev/null || true
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf /private/tmp/ssh-footfwd /private/tmp/footroots-detached.out
	for f in agent-sh token q.out footroots.sh footroots-query.py stand-in-server.py; do
		rm -f "$base/$f"
	done
	for f in key key.pub known_hosts fwd.sock; do
		sudo rm -f "$base/loop/$f"
	done
	[ ! -d "$base/loop" ] || sudo rmdir "$base/loop"
	if id "$user" > /dev/null 2>&1 || [ -e "/Users/$user" ]; then
		echo "clean: $user or its home is still there"
		exit 1
	fi
	in_group "$user" && { echo "clean: $user is still in $ssh_group"; exit 1; }
	echo "clean: done"
	;;
*)
	echo "setup, login, mark, read, query or clean" >&2
	exit 2
	;;
esac
exit "$status"
