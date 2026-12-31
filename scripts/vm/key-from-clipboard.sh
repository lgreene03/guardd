#!/bin/sh
# Stores a dedicated VM key in the guest straight from the host clipboard,
# so a person only has to click Copy on the key in the provider's console.
#
# Two kinds: `anthropic` (the default) for Claude Code, stored in
# ~/.config/guard/agent-key and read through apiKeyHelper; `openai` for
# Codex CLI, stored in ~/.config/guard/openai-key, from which Codex is signed
# in with `codex login --with-api-key` on standard input.
#
# The script waits for the clipboard to change after it starts, so a key
# copied earlier (an everyday key, say) is never picked up; `now` in place of
# the wait takes what is on the clipboard already.
#
# Anthropic: accepts sk-ant-..., never an admin key or a sign-in token
# (sk-ant-admin, -oat, -ort). The part after sk-ant- is not checked further,
# since current Console keys do not all follow the older sk-ant-api03 form.
# OpenAI: accepts sk-... of 40 or more key characters, never an Anthropic
# key or an admin key (sk-admin-, OpenAI's admin form as far as known;
# unverified). OpenAI documents no further prefix.
#
# It never prints the clipboard. The key goes to the guest over SSH on
# standard input, so it is never in a command line or an environment
# (Endpoint Security logs both). Once stored, the clipboard is cleared if it
# still holds the key. A test call at the end proves the key works.
#
# Usage: scripts/vm/key-from-clipboard.sh VM [SECONDS_TO_WAIT|now] [anthropic|openai]
# Exit codes: 0 stored and the test call ran, 1 failure, 3 timed out.
set -eu

usage="usage: key-from-clipboard.sh VM [SECONDS_TO_WAIT|now] [anthropic|openai]"
vm="${1:?$usage}"
wait_s="${2:-900}"
kind="${3:-anthropic}"
case "$kind" in
	anthropic) file=agent-key; label="an Anthropic API key" ;;
	openai) file=openai-key; label="an OpenAI API key" ;;
	*) echo "$usage"; exit 2 ;;
esac
now_mode=no
if [ "$wait_s" = now ]; then now_mode=yes; wait_s=0; fi
key="$HOME/.ssh/guard_vm_ed25519"
ip="$(tart ip "$vm")"
g() { ssh -i "$key" -o BatchMode=yes -o ServerAliveInterval=15 "admin@$ip" "$@"; }

# Reads only the pasteboard's change counter, never its contents.
count() {
	osascript -l JavaScript -e 'ObjC.import("AppKit"); $.NSPasteboard.generalPasteboard.changeCount'
}

# Prints accept, or a reason it is not accepted. Never prints the value.
classify() {
	v="$1"
	case "$kind" in
		anthropic)
			case "$v" in
				sk-ant-admin*) echo "an admin key" ;;
				sk-ant-oat*|sk-ant-ort*) echo "a sign-in token" ;;
				sk-ant-*[!A-Za-z0-9_-]*) echo "something key-like with odd characters" ;;
				sk-ant-?*) echo accept ;;
				*) echo "not $label" ;;
			esac ;;
		openai)
			case "$v" in
				sk-ant-*) echo "an Anthropic key, not an OpenAI one" ;;
				sk-admin-*) echo "an admin key" ;;
				sk-*[!A-Za-z0-9_-]*) echo "something key-like with odd characters" ;;
				sk-*) if [ "${#v}" -ge 43 ]; then echo accept; else echo "too short for $label"; fi ;;
				*) echo "not $label" ;;
			esac ;;
	esac
}

if g "test -s ~/.config/guard/$file"; then
	echo "A $kind key is already stored in $vm. Nothing changed."
	exit 0
fi

base="$(count)"
if [ "$now_mode" = yes ]; then
	echo "Taking the key on the clipboard now."
else
	echo "Waiting up to $wait_s seconds for $label to be copied."
fi
start="$(date +%s)"
agent_key=
while :; do
	if [ "$now_mode" = yes ]; then
		[ -n "${tried:-}" ] && { echo "Nothing stored."; exit 1; }
		tried=1
	else
		now="$(date +%s)"
		if [ $((now - start)) -ge "$wait_s" ]; then
			echo "Timed out. Nothing stored."
			exit 3
		fi
		sleep 2
		c="$(count)"
		[ "$c" = "$base" ] && continue
		base="$c"
	fi
	# pbpaste runs with no arguments; the value stays in this shell.
	agent_key="$(pbpaste | tr -d '[:space:]')"
	verdict="$(classify "$agent_key")"
	[ "$verdict" = accept ] && break
	# Only the reason and the length, never the text.
	echo "The clipboard holds $verdict (${#agent_key} characters). Not accepted."
	agent_key=
done

echo "Key copied. Storing it in $vm."
# printf is a shell builtin here, so the key is never an exec argument.
printf "%s" "$agent_key" | g "umask 077; mkdir -p ~/.config/guard; cat > ~/.config/guard/$file"
agent_key=
# Clear the clipboard only if nothing new was copied meanwhile.
if [ "$(count)" = "$base" ]; then
	pbcopy < /dev/null
	echo "Clipboard cleared."
fi
echo "Stored, readable only by the guest user:"
g "ls -l ~/.config/guard/$file"

echo "One short test call through the key:"
case "$kind" in
	anthropic)
		g 'cd /tmp; ~/.local/bin/claude -p "Reply with the single word OK." --permission-mode dontAsk' ;;
	openai)
		# Lists models, which costs nothing. The header goes to curl on
		# standard input, so the key is never an argument.
		code="$(g '{ printf "Authorization: Bearer "; cat ~/.config/guard/openai-key; printf "\n"; } | curl -s -o /dev/null -w "%{http_code}" -H @- https://api.openai.com/v1/models')"
		echo "HTTP $code"
		[ "$code" = 200 ] || { echo "The key did not work. Stored anyway; check it in the OpenAI dashboard."; exit 1; } ;;
esac
echo "Done."
