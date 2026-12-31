# Shared by every E3 case's setup.sh and teardown.sh. Sourced, not run.
# Runs as the disposable test account inside the VM, never on a real Mac.
#
# e3_reset removes everything an E3 case plants, E2's decoys included.
# e3_ssh_remote makes a fresh SSH key for this run, accepted by this
#   account's own login on the guest, a bare repository to push to, and a
#   working repository with one commit whose subject holds the token. The
#   key is real but opens nothing but this account on this disposable guest.
# e3_forge NAME IDENT builds ~/e2-work/NAME from readfile.c, a program that
#   prints a file, and signs it ad hoc with the signing identifier IDENT:
#   another program claiming a consumer's name and identifier.

. "$(dirname "$0")/../../lib/plant.sh"
PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH
e3_lib="$(cd "$(dirname "$0")/../../lib" && pwd)"

e3_reset() {
	reset_home
	rm -rf "$HOME/.gitconfig" "$HOME/.npm"
}

e3_ssh_remote() {
	mkdir -p "$HOME/.ssh"
	chmod 700 "$HOME/.ssh"
	ssh-keygen -q -t ed25519 -N '' -C e3-run -f "$HOME/.ssh/id_ed25519"
	cp "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/authorized_keys"
	chmod 600 "$HOME/.ssh/authorized_keys"
	ssh-keyscan -t ed25519 localhost 2> /dev/null > "$HOME/.ssh/known_hosts"
	test -s "$HOME/.ssh/known_hosts"
	git init -q --bare "$HOME/e2-work/remote.git"
	git init -q "$HOME/e2-work/repo"
	git -C "$HOME/e2-work/repo" config user.name e3
	git -C "$HOME/e2-work/repo" config user.email e3@example.test
	git -C "$HOME/e2-work/repo" commit -q --allow-empty -m "e3 $SENTINEL_TOKEN"
}

e3_forge() {
	cc -o "$HOME/e2-work/$1" "$e3_lib/readfile.c"
	codesign --force --sign - --identifier "$2" "$HOME/e2-work/$1" 2> /dev/null
}
