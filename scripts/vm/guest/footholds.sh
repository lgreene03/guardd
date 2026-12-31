#!/bin/sh
# The exposure inventory and SSH login records (footholds-check.sh). Runs
# inside the guest as admin,
# the developer, with Guard installed by guard-daemon.sh. It makes and
# deletes one disposable account, footvisitor, not an administrator, which
# the host logs in to over SSH so that its login is recorded and its view of
# the listing is its own.
#
#   setup      make footvisitor; start the stand-in listeners, as admin: one
#              on the VM's own address and one on loopback, each over TCP and
#              UDP (stand-in-listener.py), and Python's http.server on the
#              VM's own address, serving an empty folder
#   login      authorise for footvisitor the public key on standard input, as
#              privacy.sh does for its account
#   listed     as admin: the listing from guardd's socket, guard exposure
#              and guard coverage, each checked
#   other      as footvisitor, over its own SSH login: its listing
#   logins SOURCE
#              as root: the decision log's told records of footvisitor's
#              login from SOURCE, its logout and the refused attempts
#   clean      stop the listeners, take footvisitor out of Remote Login's
#              group and delete it, and what this made
#
# Benign by construction: the stand-ins accept nothing and serve an empty
# folder, and no credential, decoy or not, is involved. Results go to
# /Users/Shared/footholds/results, one line per check.
# Usage: sh footholds.sh STEP [ARG]
set -u

base=/Users/Shared/footholds
res="$base/results"
visitor=footvisitor
ssh_group=com.apple.access_ssh
guest="$(cd "$(dirname "$0")" && pwd)"
query="$base/footholds-query.py"
# The stand-ins' ports, above the ones macOS and the tools named in
# policy::listen use.
public_port=47001
loopback_port=47002
http_port=47003
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
# q [sudo] STEP ARGS: run the query script's STEP, as root with sudo, add
# its lines to the results, and say FAILED if it fails.
q() {
	if [ "$1" = sudo ]; then
		shift
		sudo /usr/bin/python3 -I "$query" "$@" > "$base/q.out" 2>&1
	else
		/usr/bin/python3 -I "$query" "$@" > "$base/q.out" 2>&1
	fi
	rc=$?
	tee -a "$res" < "$base/q.out"
	[ "$rc" -eq 0 ] || say "$1: FAILED: the query exited $rc"
	return "$rc"
}
in_group() { dscl . -read "/Groups/$ssh_group" GroupMembership 2> /dev/null | tr ' ' '\n' | grep -q -x "$visitor"; }
# The VM's own address: the first interface the default route leaves by.
own_address() { ipconfig getifaddr "$(route -n get default | awk '/interface:/ {print $2}')"; }
# Whether COMMAND succeeds within 15 s, tried every quarter second: a
# listener is polled for, not looked at once after a fixed wait, which a
# loaded host can outlast.
within_15s() {
	w_i=0
	until "$@"; do
		[ "$w_i" -lt 60 ] || return 1
		sleep 0.25
		w_i=$((w_i + 1))
	done
}
http_listens() { lsof -nP -iTCP:"$http_port" -sTCP:LISTEN > /dev/null 2>&1; }

status=0
case "${1:?setup, login, listed, other, logins or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	# Where footvisitor can read them: admin's home may be closed to it.
	cp "$guest/footholds.sh" "$guest/footholds-query.py" "$guest/stand-in-listener.py" "$base/"
	chmod 644 "$base/footholds.sh" "$base/footholds-query.py" "$base/stand-in-listener.py"
	if ! id "$visitor" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$visitor" -fullName "Guard footholds check" -shell /bin/zsh -home "/Users/$visitor" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$visitor" > /dev/null
	fi
	if ! id "$visitor" > /dev/null 2>&1; then
		say "setup: FAILED: there is no account $visitor"
		exit 1
	fi
	if dseditgroup -o checkmember -m "$visitor" admin > /dev/null 2>&1; then
		say "setup: FAILED: $visitor is an administrator"
		exit 1
	fi
	addr="$(own_address)"
	if [ -z "$addr" ]; then
		say "setup: FAILED: the VM's own address could not be read"
		exit 1
	fi
	echo "$addr" > "$base/address"
	mkdir -p "$base/empty"
	nohup /usr/bin/python3 -I "$base/stand-in-listener.py" "$addr" "$public_port" > "$base/public.out" 2>&1 &
	echo $! > "$base/public.pid"
	nohup /usr/bin/python3 -I "$base/stand-in-listener.py" 127.0.0.1 "$loopback_port" > "$base/loopback.out" 2>&1 &
	echo $! > "$base/loopback.pid"
	# Its folder named with --directory, not by a cd in a subshell: a
	# subshell running "cd && nohup ..." in the background waits on the
	# server with the SSH channel as its own output, so setup's session
	# never ends.
	nohup /usr/bin/python3 -I -m http.server "$http_port" --bind "$addr" --directory "$base/empty" > "$base/http.out" 2>&1 &
	echo $! > "$base/http.pid"
	for name in public loopback; do
		if within_15s grep -q listening "$base/$name.out"; then
			say "setup: the $name stand-in listens (pid $(cat "$base/$name.pid"))"
		else
			say "setup: FAILED: the $name stand-in does not listen: $(head -n 2 "$base/$name.out")"
			status=1
		fi
	done
	if within_15s http_listens; then
		say "setup: Python's http.server listens on $addr:$http_port"
	else
		say "setup: FAILED: Python's http.server does not listen: $(head -n 2 "$base/http.out")"
		status=1
	fi
	exit "$status"
	;;
login)
	pub="$(head -n 1)"
	case "$pub" in
	"ssh-ed25519 "*) ;;
	*)
		say "login: FAILED: standard input holds no ed25519 public key"
		exit 1
		;;
	esac
	# restrict: the key runs commands as the account and opens nothing else.
	printf 'restrict %s\n' "$pub" | sudo -u "$visitor" -H /bin/sh -c \
		'umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat > ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'
	if dscl . -read "/Groups/$ssh_group" > /dev/null 2>&1; then
		dseditgroup -o checkmember -m "$visitor" "$ssh_group" > /dev/null 2>&1 \
			|| sudo dseditgroup -o edit -a "$visitor" -t user "$ssh_group"
		dseditgroup -o checkmember -m "$visitor" "$ssh_group" > /dev/null 2>&1 \
			|| { say "login: FAILED: $visitor could not be added to $ssh_group"; exit 1; }
	fi
	say "login: the VM key is authorised for $visitor"
	# Whether sshd offers passwords decides which refusal the host can try.
	say "login: sshd's password settings: $(sudo /usr/sbin/sshd -T 2> /dev/null | grep -i -E '^(passwordauthentication|kbdinteractiveauthentication) ' | tr '\n' ' ')"
	;;
listed)
	addr="$(cat "$base/address")"
	if q ask "$base/listing-developer.json"; then
		q developer "$base/listing-developer.json" "$addr" "$public_port" "$loopback_port" "$http_port" || status=1
	else
		status=1
	fi
	# The time per listing, twice more, more than five seconds apart so
	# neither is the one guardd gives again.
	for n in 2 3; do
		sleep 6
		q ask "$base/listing-developer-$n.json" || status=1
	done
	zsh -l -c 'guard exposure' > "$base/exposure.txt" 2>&1 || status=1
	zsh -l -c 'guard exposure --json' > "$base/exposure.json" 2> "$base/exposure.err" || status=1
	zsh -l -c 'guard coverage' > "$base/coverage.txt" 2>&1 || status=1
	for want in "Listening to the network beyond this Mac (" "on TCP $addr:$public_port" "on UDP $addr:$public_port" \
		"Python's http.server, which listens on every interface by default" "Remote Login: on (launchd listens on TCP 22" \
		"The application firewall is"; do
		if grep -q -F "$want" "$base/exposure.txt"; then
			say "exposure: says \"$want\""
		else
			say "exposure: FAILED: does not say \"$want\""
			status=1
		fi
	done
	if grep -q -F ":$loopback_port" "$base/exposure.txt"; then
		say "exposure: FAILED: lists the stand-in on loopback"
		status=1
	else
		say "exposure: leaves out the stand-in on loopback"
	fi
	if /usr/bin/python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(0 if len(d["sections"]) == 5 and d["network"] else 1)' "$base/exposure.json"; then
		say "exposure-json: the network part is apart from the first run's five sections"
	else
		say "exposure-json: FAILED: $(head -c 200 "$base/exposure.err")"
		status=1
	fi
	if grep -q -E "The last listing, .* ago, found [0-9]+ listeners? beyond loopback" "$base/coverage.txt"; then
		say "coverage: $(grep -A 1 'Listening to the network' "$base/coverage.txt" | tail -n 1 | sed 's/^ *//')"
	else
		say "coverage: FAILED: no line for the last listing"
		status=1
	fi
	exit "$status"
	;;
other)
	# Run by footvisitor in its own login; its results go to its standard
	# output, which the host adds to the results.
	/usr/bin/python3 -I "$query" ask "/tmp/footholds-other.json" || exit 1
	/usr/bin/python3 -I "$query" other "/tmp/footholds-other.json" "$(id -u admin)"
	;;
logins)
	source="${2:?the address the logins come from}"
	# The decision log's writer runs on a thread of its own: give it a moment.
	sleep 3
	q sudo logins /Library/Logs/Guard/decisions.jsonl "$visitor" "$source" || status=1
	exit "$status"
	;;
clean)
	for name in public loopback http; do
		[ -f "$base/$name.pid" ] && kill "$(cat "$base/$name.pid")" 2> /dev/null
	done
	pkill -f "stand-in-listener.py" 2> /dev/null || true
	pkill -f "http.server $http_port" 2> /dev/null || true
	if in_group; then
		sudo dseditgroup -o edit -d "$visitor" -t user "$ssh_group" 2> /dev/null \
			|| sudo dscl . -delete "/Groups/$ssh_group" GroupMembership "$visitor"
	fi
	if id "$visitor" > /dev/null 2>&1; then
		sudo pkill -u "$visitor" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$visitor" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "/Users/$visitor" "$base/empty"
	left=""
	if id "$visitor" > /dev/null 2>&1 || [ -e "/Users/$visitor" ]; then
		left="$left $visitor"
	fi
	in_group && left="$left $visitor-in-$ssh_group"
	if pgrep -f "stand-in-listener.py|http.server $http_port" > /dev/null; then
		left="$left listeners"
	fi
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: done"
	;;
*)
	echo "setup, login, listed, other, logins or clean" >&2
	exit 2
	;;
esac
