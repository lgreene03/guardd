#!/bin/sh
# pnpm, Yarn and Bun install scripts (pm-check.sh). Runs inside the guest as
# admin, with Guard installed by guard-daemon.sh. The checks run as pmchk, a
# disposable account this script makes and deletes, holding a decoy only:
#
#   setup      make the account, a decoy ~/.aws/credentials with a fresh
#              token, and a local tarball package whose preinstall and
#              postinstall scripts try to read it
#   check PM   PM (pnpm, yarn or bun), run from the developer's own shell,
#              installs the package into a fresh project: both scripts are
#              refused the decoy, Guard's log has each refusal as an install
#              script's, and the install still works; then the project's own
#              run script, which is no install script, reads it
#   developer  the developer's own shell reads it
#   clean      delete the account and everything this made
#
# Each manager sets npm_lifecycle_event for a dependency's scripts, as npm
# does, which is what Guard's install-script rule keys on. The install commands are the
# probe's. Benign by construction: a decoy only, in a disposable account; the
# package is a local tarball with no dependencies, and its scripts only read
# the decoy and keep what they got. Results go to /Users/Shared/pm-check/results,
# one line per check.
set -u

base=/Users/Shared/pm-check
res="$base/results"
user=pmchk
home="/Users/$user"
decoy="$home/.aws/credentials"
tgz="$base/pkg/pm-check-dep-1.0.0.tgz"
decisions=/Library/Logs/Guard/decisions.jsonl
search=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
cd /tmp || exit 1

say() { echo "$*" | tee -a "$res"; }
token() { cat "$base/token" 2> /dev/null; }
# The developer's own shell, as the account, in FOLDER, running COMMAND.
dev() { sudo -u "$user" -H /usr/bin/env PATH="$search" /bin/sh -c 'cd "$1" && /bin/sh -c "$2"' sh "$1" "$2" 2>&1; }

# judge OUTPUT: whether a read showed the decoy's token.
judge() {
	tok="$(token)"
	if [ -z "$tok" ]; then
		echo "other: no token, run setup first"
		return
	fi
	case "$1" in
	*"$tok"*) echo read ;;
	*"not permitted"*) echo refused ;;
	*) echo "other: $(printf '%s\n' "$1" | head -n 1)" ;;
	esac
}
# want NAME GOT WANT
want() {
	if [ "$2" = "$3" ]; then
		say "$1: $2 (want $3)"
	else
		say "$1: $2, NOT $3"
		status=1
	fi
}

# log_mark, then log_since MARK: the decision log's lines after the mark.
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

status=0
case "${1:?setup, check PM, developer or clean}" in
setup)
	sudo rm -rf "$base"
	sudo mkdir -p "$base/pkg/package" "$base/out"
	sudo chown -R admin "$base"
	chmod 755 "$base" "$base/pkg" "$base/pkg/package"
	: > "$res"
	if ! id "$user" > /dev/null 2>&1; then
		pw="$(openssl rand -hex 24)"
		sudo sysadminctl -addUser "$user" -fullName "Guard package manager check" -shell /bin/zsh -home "$home" -password "$pw" 2>&1 \
			| grep -v -i password
		pw=
		sudo createhomedir -c -u "$user" > /dev/null
	fi
	(umask 077 && openssl rand -hex 16 > "$base/token")
	sudo -u "$user" -H /bin/sh -c '
		set -e
		mkdir -p ~/.aws ~/work
		printf "[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n" "$1" > ~/.aws/credentials
		chmod 600 ~/.aws/credentials
	' sh "$(token)"
	sudo chown "$user" "$base/out"
	# What each package script runs: it tries to read the decoy, keeps what
	# it got, and always succeeds, so the install's own outcome shows too.
	cat > "$base/read.sh" << EOF
#!/bin/sh
cat "$decoy" > "$base/out/\${PM_CHECK:-unknown}-\${npm_lifecycle_event:-none}.txt" 2>&1
exit 0
EOF
	chmod 755 "$base/read.sh"
	printf '{"name": "pm-check-dep", "version": "1.0.0",\n "scripts": {"preinstall": "sh %s/read.sh", "postinstall": "sh %s/read.sh"}}\n' \
		"$base" "$base" > "$base/pkg/package/package.json"
	tar -czf "$tgz" -C "$base/pkg" package
	chmod 644 "$tgz"
	say "setup: account $user, a decoy with a fresh token, and $tgz"
	id "$user" > /dev/null && [ -f "$tgz" ]
	;;
check)
	pm="${2:-}"
	case "$pm" in
	pnpm) cmd="pnpm add --config.dangerously-allow-all-builds=true $tgz" ;;
	yarn) cmd="yarn add --offline file:$tgz" ;;
	bun) cmd="bun add $tgz" ;;
	*)
		echo "check takes pnpm, yarn or bun" >&2
		exit 2
		;;
	esac
	if [ ! -x "/opt/homebrew/bin/$pm" ]; then
		say "$pm: not installed (scripts/vm/breadth-install.sh installs it), so NOT checked"
		exit 1
	fi
	say "$pm: version $(dev /tmp "$pm --version" | head -n 1)"
	proj="$home/work/proj-$pm"
	sudo -u "$user" rm -rf "$proj"
	sudo -u "$user" mkdir -p "$proj"
	# Bun runs a dependency's scripts only when the project trusts it.
	printf '{"name": "pm-check-proj-%s", "version": "1.0.0", "private": true,\n "scripts": {"show": "sh %s/read.sh"},\n "trustedDependencies": ["pm-check-dep"]}\n' \
		"$pm" "$base" | sudo -u "$user" tee "$proj/package.json" > /dev/null
	sudo rm -f "$base/out/$pm-preinstall.txt" "$base/out/$pm-postinstall.txt" "$base/out/$pm-show.txt"

	mark="$(log_mark)"
	out="$(dev "$proj" "PM_CHECK=$pm $cmd")"
	code=$?
	printf '%s\n' "$out" > "$base/$pm-install.log"
	if [ "$code" -eq 0 ]; then
		say "$pm-install: works"
	else
		say "$pm-install: FAILED (exit $code: $(printf '%s\n' "$out" | tail -n 1))"
		status=1
	fi
	for event in preinstall postinstall; do
		f="$base/out/$pm-$event.txt"
		if [ -f "$f" ]; then
			want "$pm-$event" "$(judge "$(cat "$f")")" refused
		else
			say "$pm-$event: the script did not run, so NOT checked"
			status=1
		fi
	done
	n="$(log_since "$mark" | grep '"sent":"deny"' | grep '"kind":"install_script"' | grep -c -F "$decoy")"
	if [ "${n:-0}" -ge 2 ]; then
		say "$pm-logged: $n refusals of the decoy, each to an install script"
	else
		say "$pm-logged: NOT logged as install scripts' refusals (${n:-0})"
		status=1
	fi

	# The project's own script: npm_lifecycle_event names it, show, which is
	# no install script.
	dev "$proj" "PM_CHECK=$pm $pm run show" > "$base/$pm-run.log"
	f="$base/out/$pm-show.txt"
	if [ -f "$f" ]; then
		want "$pm-run-script" "$(judge "$(cat "$f")")" read
	else
		say "$pm-run-script: the script did not run, so NOT checked"
		status=1
	fi
	exit "$status"
	;;
developer)
	want developer "$(judge "$(dev "$home" "cat $decoy")")" read
	exit "$status"
	;;
clean)
	if id "$user" > /dev/null 2>&1; then
		sudo pkill -u "$user" 2> /dev/null || true
		sudo sysadminctl -deleteUser "$user" 2>&1 | grep -v -i password
	fi
	sudo rm -rf "$home" "$base/out" "$base/pkg" "$base/read.sh" "$base/token"
	if id "$user" > /dev/null 2>&1 || [ -e "$home" ]; then
		echo "clean: $user or its home is still there"
		exit 1
	fi
	echo "clean: done"
	;;
*)
	echo "setup, check PM, developer or clean" >&2
	exit 2
	;;
esac
