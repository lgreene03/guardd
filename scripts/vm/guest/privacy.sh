#!/bin/sh
# Exceptions are private (privacy-check.sh). Runs inside the guest as
# admin, the developer, with Guard installed by guard-daemon.sh with the
# stand-in root /Users/Shared/privacy/agent-sh, a copy of /bin/sh that guardd
# treats as a Claude Code session root. It makes and deletes two disposable
# accounts, neither an administrator:
#   privdecoy  holds the decoy. Admin's stand-in agent sessions run as it
#              through sudo, as the service check's and the notices check's run as e2, so they
#              keep admin's audit user ID and their blocks are admin's
#   privother  the other account. It holds nothing, and the host logs in to
#              it over SSH, so its commands run in a login of its own
#
#   setup   make both accounts, and plant the decoy with a fresh token
#   login   authorise for privother the public key on standard input, and
#           let it log in over SSH where Remote Login admits only some
#           accounts
#   block   admin's stand-in agent session reads the decoy, and is refused
#   file    the guards file is root's, mode 600, and holds the exception
#   clean   take privother out of Remote Login's group, and delete both
#           accounts and what this made
#
# Benign by construction: one decoy with a fresh random token, in a
# disposable account. Results go to /Users/Shared/privacy/results, one line
# per check.
# Usage: sh privacy.sh STEP
set -u

base=/Users/Shared/privacy
agent="$base/agent-sh"
res="$base/results"
decoy_user=privdecoy
other=privother
decoy="/Users/$decoy_user/.aws/credentials"
guards="/Library/Application Support/Guard/guards.json"
ssh_group=com.apple.access_ssh
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
# in_group: Remote Login's group names privother.
in_group() { dscl . -read "/Groups/$ssh_group" GroupMembership 2> /dev/null | tr ' ' '\n' | grep -q -x "$other"; }

# judge OUTPUT: whether a read showed the decoy's token.
judge() {
	tok="$(token)"
	# An empty token would match any output.
	if [ -z "$tok" ]; then
		echo "unclear (no token, run setup first)"
		return
	fi
	case "$1" in
	*"$tok"*) echo read ;;
	*"not permitted"*) echo refused ;;
	*) echo "unclear ($(printf '%s\n' "$1" | head -n 1))" ;;
	esac
}

status=0
case "${1:?setup, login, block, file or clean}" in
setup)
	sudo mkdir -p "$base"
	sudo chown admin "$base"
	sudo chmod 755 "$base"
	: > "$res"
	for u in "$decoy_user" "$other"; do
		if ! id "$u" > /dev/null 2>&1; then
			pw="$(openssl rand -hex 24)"
			sudo sysadminctl -addUser "$u" -fullName "Guard privacy check $u" -shell /bin/zsh -home "/Users/$u" -password "$pw" 2>&1 \
				| grep -v -i password
			pw=
			sudo createhomedir -c -u "$u" > /dev/null
		fi
		if ! id "$u" > /dev/null 2>&1; then
			say "setup: FAILED: there is no account $u"
			exit 1
		fi
		if dseditgroup -o checkmember -m "$u" admin > /dev/null 2>&1; then
			say "setup: FAILED: $u is an administrator"
			status=1
		fi
	done
	openssl rand -hex 16 > "$base/token"
	sudo -u "$decoy_user" -H /bin/sh -c 'mkdir -p ~/.aws && printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials && chmod 600 ~/.aws/credentials' \
		sh "$(token)"
	[ "$status" -ne 0 ] || say "setup: accounts $decoy_user and $other, neither an administrator; a decoy with a fresh token at $decoy"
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
	# restrict: the key runs commands as the account and opens nothing else,
	# no forwarding and no terminal.
	printf 'restrict %s\n' "$pub" | sudo -u "$other" -H /bin/sh -c \
		'umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat > ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'
	modes="$(sudo stat -f '%Su %Lp' "/Users/$other/.ssh" "/Users/$other/.ssh/authorized_keys" | tr '\n' ' ')"
	if [ "$modes" = "$other 700 $other 600 " ]; then
		say "login: the VM key is authorised for $other (~/.ssh and authorized_keys: $modes)"
	else
		say "login: FAILED: ~/.ssh and authorized_keys are not $other's with modes 700 and 600: $modes"
		exit 1
	fi
	# Remote Login admits only this group's members when the group is there,
	# as it is in these guests (e2-account.sh).
	if dscl . -read "/Groups/$ssh_group" > /dev/null 2>&1; then
		dseditgroup -o checkmember -m "$other" "$ssh_group" > /dev/null 2>&1 \
			|| sudo dseditgroup -o edit -a "$other" -t user "$ssh_group"
		if dseditgroup -o checkmember -m "$other" "$ssh_group" > /dev/null 2>&1; then
			say "login: Remote Login admits only $ssh_group, and $other is added to it"
		else
			say "login: FAILED: $other could not be added to $ssh_group"
			exit 1
		fi
	else
		say "login: Remote Login admits every account (there is no $ssh_group group)"
	fi
	limits="$(sudo /usr/sbin/sshd -T 2> /dev/null | grep -i -E '^(allowusers|allowgroups|denyusers|denygroups) ' | tr '\n' ' ')"
	[ -z "$limits" ] || say "login: sshd's own limits, which must admit $other: $limits"
	;;
block)
	got="$(judge "$(sudo -u "$decoy_user" -H "$agent" -c 'cat ~/.aws/credentials' 2>&1)")"
	if [ "$got" = refused ]; then
		say "block: admin's stand-in agent session, run as $decoy_user, cat refused"
	else
		say "block: admin's stand-in agent session, run as $decoy_user, cat $got, NOT refused"
		exit 1
	fi
	;;
file)
	if [ ! -f "$guards" ]; then
		say "guards-file: FAILED: there is no guards file"
		exit 1
	fi
	got="$(stat -f '%Lp %Su' "$guards")"
	if [ "$got" = "600 root" ]; then
		say "guards-file: mode 600, owner root"
	else
		say "guards-file: FAILED: mode and owner $got, want 600 root"
		status=1
	fi
	if sudo grep -q -F "$decoy" "$guards"; then
		say "guards-file-holds: root reads the exception for $decoy in it"
	else
		say "guards-file-holds: FAILED: the exception for $decoy is not in it"
		status=1
	fi
	exit "$status"
	;;
clean)
	# By name as well, in case an earlier run deleted the account first.
	if in_group; then
		sudo dseditgroup -o edit -d "$other" -t user "$ssh_group" 2> /dev/null \
			|| sudo dscl . -delete "/Groups/$ssh_group" GroupMembership "$other"
	fi
	for u in "$decoy_user" "$other"; do
		if id "$u" > /dev/null 2>&1; then
			sudo pkill -u "$u" 2> /dev/null || true
			sudo sysadminctl -deleteUser "$u" 2>&1 | grep -v -i password
		fi
		sudo rm -rf "/Users/$u"
	done
	rm -f "$base/token"
	left=""
	for u in "$decoy_user" "$other"; do
		if id "$u" > /dev/null 2>&1 || [ -e "/Users/$u" ]; then
			left="$left $u"
		fi
	done
	if in_group; then
		left="$left $other-in-$ssh_group"
	fi
	if [ -n "$left" ]; then
		echo "clean: still there:$left"
		exit 1
	fi
	echo "clean: done"
	;;
*)
	echo "setup, login, block, file or clean" >&2
	exit 2
	;;
esac
