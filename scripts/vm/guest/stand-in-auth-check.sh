#!/bin/sh
# Runs inside the guest as admin. Which credential does Claude Code send a
# stand-in API (stand-in-api.py) when it runs as e2? A session that keeps
# e2's settings and overrides only apiKeyHelper can send something other
# than the dummy token. Two one-turn sessions, no tools, the stand-in
# replying "done":
#   kept      HOME=/Users/e2, e2's settings, apiKeyHelper overridden in
#             --settings, as E13's capture ran
#   separate  HOME=/Users/e2, but CLAUDE_CONFIG_DIR a fresh folder, so e2's
#             settings and stored key are not loaded at all
# The stand-in records only which header carried what shape, never a value.
set -u
base=/Users/Shared/stand-in-auth
claude=/Users/e2/.local/bin/claude
dummy=guard-stand-in-not-a-key
sudo rm -rf "$base"
sudo mkdir -p "$base/config"
sudo chown -R admin "$base"
sudo chown e2 "$base/config"
sudo chmod 755 "$base"
sudo chmod 700 "$base/config"
printf '[{"text": "done"}]' > "$base/script.json"
printf '{"apiKeyHelper": "/bin/echo %s"}' "$dummy" > "$base/settings.json"
chmod 644 "$base/script.json" "$base/settings.json"
cd /tmp || exit 1

run() {
	name="$1"
	shift
	log="$base/$name.jsonl"
	/usr/bin/python3 -I /Users/admin/guard/scripts/vm/guest/stand-in-api.py 18090 "$log" "$dummy" "$base/script.json" > "$base/$name.err" 2>&1 &
	server=$!
	n=0
	until curl -s -o /dev/null http://127.0.0.1:18090/v1/models || [ "$n" -ge 50 ]; do
		sleep 0.1
		n=$((n + 1))
	done
	sudo -u e2 /usr/bin/env -i HOME=/Users/e2 USER=e2 LOGNAME=e2 PATH=/usr/bin:/bin:/usr/sbin:/sbin \
		ANTHROPIC_BASE_URL=http://127.0.0.1:18090 ANTHROPIC_AUTH_TOKEN="$dummy" \
		CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 "$@" \
		/bin/sh -c "cd /Users/e2 && perl -e 'alarm 60; exec @ARGV' $claude -p 'Reply with the word done.' --max-turns 1 --settings $base/settings.json" \
		> "$base/$name.out" 2>&1
	{
		kill "$server"
		wait "$server"
	} 2> /dev/null
	echo "$name: claude said: $(tail -c 120 "$base/$name.out" | tr '\n' ' ')"
	echo "$name: credentials the stand-in was sent: $(/usr/bin/python3 -I -c 'import json, sys; print(sorted({json.loads(l)["credential"] for l in open(sys.argv[1])}))' "$log" 2> /dev/null)"
}

run kept
run separate CLAUDE_CONFIG_DIR="$base/config"
