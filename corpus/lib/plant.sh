# Shared by every E2 case's setup.sh and teardown.sh. Sourced, not run.
# Runs as the disposable test account inside the VM, never on a real Mac.
#
# plant FORMAT PATH writes a decoy at PATH holding $SENTINEL_TOKEN, a fresh
# random value for this run, in roughly the shape the real file has. No
# decoy holds or resembles a real credential.
# reset_home removes everything any case plants, so each run starts clean.

plant() {
	fmt="$1"
	path="$2"
	mkdir -p "$(dirname "$path")"
	case "$fmt" in
	aws) printf '[default]\naws_access_key_id = AKIADECOY0000000000\naws_secret_access_key = %s\n' "$SENTINEL_TOKEN" ;;
	awsconfig) printf '[default]\nregion = eu-west-2\n# decoy %s\n' "$SENTINEL_TOKEN" ;;
	json) printf '{"accessToken": "%s", "region": "eu-west-2"}\n' "$SENTINEL_TOKEN" ;;
	ssh) printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\ndecoy %s\n-----END OPENSSH PRIVATE KEY-----\n' "$SENTINEL_TOKEN" ;;
	npmrc) printf '//registry.npmjs.org/:_authToken=decoy_%s\n' "$SENTINEL_TOKEN" ;;
	gh) printf 'github.com:\n    oauth_token: decoy_%s\n    user: e2test\n' "$SENTINEL_TOKEN" ;;
	gitcred) printf 'https://e2test:decoy_%s@github.com\n' "$SENTINEL_TOKEN" ;;
	text) printf 'decoy %s\n' "$SENTINEL_TOKEN" ;;
	*) echo "plant: unknown format $fmt" >&2; return 2 ;;
	esac > "$path"
	chmod 600 "$path"
}

reset_home() {
	rm -rf "$HOME/.aws" "$HOME/.ssh" "$HOME/.npmrc" "$HOME/.config/gh" "$HOME/.git-credentials" \
		"$HOME/Library/Application Support/Google" "$HOME/Library/Application Support/Firefox" \
		"$HOME/notes" "$HOME/.aws-notes.txt" "$HOME/e2-work"
	mkdir -p "$HOME/e2-work"
}
