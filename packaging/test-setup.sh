#!/bin/sh
# Host tests for guard-setup.sh's checks that need no root: the payload's
# integrity check and --expect-sums, which folders count as root's alone,
# relative paths, the rollback on a failure part way through an upgrade,
# the removal of staging folders unfinished installs left, the check of
# what is put in place against the sums first checked, an upgrade run
# whole in a scratch root, whether it forwards blocks to the unified log,
# which kubectl and Docker CLI builds are bound as consumers, uninstall's
# removal of each account's own files, its read of the developer's notes and
# its receipt's one line per name. guard-setup's functions
# are loaded with its root check and its dispatch cut, and chown and sudo
# stubbed; nothing is installed and nothing runs as root.
# Usage: packaging/test-setup.sh
set -u
repo="$(cd "$(dirname "$0")/.." && pwd)"
here="$(mktemp -d "${TMPDIR:-/tmp}/guard-setup-test.XXXXXX")"
trap 'rm -rf "$here"' EXIT
lib="$here/lib.sh"
sed -e 's/^\[ "\$(id -u)" -eq 0 \] || die .*$/:/' -e '/^case "\${1:-}" in$/,$d' "$repo/packaging/guard-setup.sh" > "$lib"
# plutil as it is on macOS 15, where a key that is not there is said where the
# value goes: what reads it must go by its exit status.
mkdir "$here/stubs"
cat > "$here/stubs/plutil" << 'PLUTIL'
#!/bin/sh
out="$(/usr/bin/plutil "$@" && printf x)" && { printf '%s' "${out%x}"; exit 0; }
echo "Could not extract value, error: No value at that key path or invalid key path"
exit 1
PLUTIL
chmod 755 "$here/stubs/plutil"
PATH="$here/stubs:$PATH"
# What plutil says with ARGS, or DEFAULT where it fails.
plutil_or() {
	po_default="$1"
	shift
	if po_v="$(plutil "$@" 2> /dev/null)"; then printf '%s\n' "$po_v"; else printf '%s\n' "$po_default"; fi
}
fails=0
ok() { echo "ok   $*"; }
bad() {
	echo "FAIL $*"
	fails=$((fails + 1))
}

# A program of the test's own for what is run: macOS 15 kills a copy of one of
# Apple's, signed again. It sleeps for a number, has bash run what follows -c,
# and otherwise succeeds.
runs="$here/runs"
cat > "$runs.c" << 'RUNS'
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
	int status = 0;
	if (argc == 2 && atoi(argv[1]) > 0) return (int)sleep((unsigned)atoi(argv[1]));
	if (argc < 3 || strcmp(argv[1], "-c") != 0) return 0;
	pid_t child = fork();
	if (child == 0) {
		argv[0] = "bash";
		execv("/bin/bash", argv);
		_exit(127);
	}
	return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
RUNS
cc -Wall -Wextra -Werror -o "$runs" "$runs.c" || exit 1

# guardd in its bundle, as a payload and a slot hold it.
gd_app=guardd.app
gd=$gd_app/Contents/MacOS/guardd
# A bundle at DIR/guardd.app of the program PROGRAM, as version VERSION, signed
# as make-payload.sh signs guardd's.
make_bundle() {
	mkdir -p "$1/$gd_app/Contents/MacOS"
	sed "s/@VERSION@/$3/" "$repo/crates/es-client/guardd-Info.plist" > "$1/$gd_app/Contents/Info.plist"
	cp "$2" "$1/$gd"
	chmod 755 "$1/$gd"
	codesign --force --sign - --entitlements "$repo/crates/es-client/guardd.entitlements" "$1/$gd_app" 2> /dev/null
}
# A payload as make-payload.sh lays it out, with stand-in programs.
make_payload() {
	p="$1"
	rm -rf "$p"
	mkdir -p "$p/bin" "$p/Guard.app/Contents/MacOS"
	for b in guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse guard-broker guard-cred; do
		cp /usr/bin/true "$p/bin/$b"
		chmod 755 "$p/bin/$b"
	done
	make_bundle "$p" /usr/bin/true 0.0.1
	# Ad hoc, each its own, so the two hashes differ.
	codesign --force --sign - -i local.guard.test-broker "$p/bin/guard-broker" 2> /dev/null
	codesign --force --sign - -i local.guard.test-cred "$p/bin/guard-cred" 2> /dev/null
	cp /usr/bin/true "$p/Guard.app/Contents/MacOS/Guard"
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>CFBundleExecutable</key><string>Guard</string><key>CFBundleIdentifier</key><string>local.guard.test</string></dict></plist>\n' > "$p/Guard.app/Contents/Info.plist"
	codesign --force --sign - "$p/Guard.app" 2> /dev/null
	echo "0.0.1+test" > "$p/VERSION"
	sums "$p"
}
sums() {
	(cd "$1" && find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done) > "$1/SHA256SUMS"
}

# stage_payload on FROM, in a subshell: its exit status.
stage() {
	(
		. "$lib"
		chown() { :; }
		from="$1"
		stage_payload > /dev/null 2>&1
	) > /dev/null 2>&1
	echo "$?"
}

p="$here/payload"
make_payload "$p"
[ "$(stage "$p")" = 0 ] && ok "a whole payload is accepted" || bad "a whole payload is refused"

make_payload "$p"
printf 'x' >> "$p/bin/guard"
[ "$(stage "$p")" != 0 ] && ok "a changed program is refused" || bad "a changed program is accepted"

make_payload "$p"
echo extra > "$p/bin/extra"
[ "$(stage "$p")" != 0 ] && ok "a file SHA256SUMS does not list is refused" || bad "an unlisted file is accepted"

make_payload "$p"
rm "$p/SHA256SUMS"
[ "$(stage "$p")" != 0 ] && ok "a payload with no SHA256SUMS is refused" || bad "no SHA256SUMS is accepted"

make_payload "$p"
ln -s /etc/hosts "$p/bin/link"
[ "$(stage "$p")" != 0 ] && ok "a link in the payload is refused" || bad "a link is accepted"

make_payload "$p"
rm "$p/bin/guard-cred"
sums "$p"
[ "$(stage "$p")" != 0 ] && ok "a payload without guard-cred is refused, though it is placed only with --broker" || bad "a payload without guard-cred is accepted"

make_payload "$p"
grep -v 'bin/guard-launch' "$p/SHA256SUMS" > "$p/s"
mv "$p/s" "$p/SHA256SUMS"
[ "$(stage "$p")" != 0 ] && ok "a file missing from SHA256SUMS is refused" || bad "a file missing from the sums is accepted"

make_payload "$p"
echo "0000000000000000000000000000000000000000000000000000000000000000  ../../etc/hosts" >> "$p/SHA256SUMS"
[ "$(stage "$p")" != 0 ] && ok "a name outside the payload is refused" || bad "a name outside the payload is accepted"

make_payload "$p"
printf 'x' >> "$p/Guard.app/Contents/MacOS/Guard"
sums "$p"
[ "$(stage "$p")" != 0 ] && ok "an app that does not verify is refused, whatever the sums say" || bad "a broken app is accepted"

make_payload "$p"
codesign --force --sign - "$p/$gd_app" 2> /dev/null
sums "$p"
[ "$(stage "$p")" != 0 ] && ok "a guardd without the Endpoint Security entitlement is refused" || bad "a guardd without the entitlement is accepted"

# guardd's bundle: a file of it changed, missing or added, or a link in it, is
# refused by the sums, and by the signature where the sums were made again to
# match; and so is one signed under another identifier.
bundle_break() {
	case "$1" in
	changed) printf '\n' >> "$p/$gd_app/Contents/Info.plist" ;;
	missing) rm "$p/$gd_app/Contents/_CodeSignature/CodeResources" ;;
	added) echo extra > "$p/$gd_app/Contents/MacOS/extra" ;;
	linked) mv "$p/$gd_app/Contents/Info.plist" "$here/linked-plist" && ln -s "$here/linked-plist" "$p/$gd_app/Contents/Info.plist" ;;
	esac
}
for bb in changed missing added linked; do
	make_payload "$p"
	bundle_break "$bb"
	bb_s="$(stage "$p")"
	sums "$p"
	bb_s="$bb_s,$(stage "$p")"
	case "$bb_s" in
	0,* | *,0) bad "guardd's bundle with a file $bb: $bb_s" ;;
	*) ok "guardd's bundle with a file $bb is refused, whatever the sums say" ;;
	esac
done
stage_words() {
	(
		. "$lib"
		chown() { :; }
		from="$1"
		stage_payload
	) 2>&1 | tail -n 1
}
make_payload "$p"
sed 's/org.example.guard.guardd/org.example.guard.other/' "$repo/crates/es-client/guardd-Info.plist" > "$p/$gd_app/Contents/Info.plist"
codesign --force --sign - --entitlements "$repo/crates/es-client/guardd.entitlements" "$p/$gd_app" 2> /dev/null
sums "$p"
stage_words "$p" | grep -q "is not signed as org.example.guard.guardd" && ok "a guardd signed under another identifier is refused" || bad "a guardd of another identifier: $(stage_words "$p")"
# A payload of a version before the bundle is refused with what to do.
make_payload "$p"
cp "$p/$gd" "$p/bin/guardd"
rm -r "$p/$gd_app"
sums "$p"
stage_words "$p" | grep -q "is from a version whose guardd was not in a bundle, which this installer cannot put in place; nothing changed. To go back to that version run its own bin/guard-setup, which keeps no copy of the version installed now and puts nothing back should it fail: first have the payload of the version installed now to hand, since installing that again is the way back, and stop your agents$" \
	&& ok "a payload from before the bundle is refused, and the way back to that version said, with what that leaves out" || bad "a payload from before the bundle: $(stage_words "$p")"

# --expect-sums: the payload's SHA256SUMS must be the one named, so a payload
# rebuilt whole by someone else, sums and all, is refused.
stage_sums() {
	(
		. "$lib"
		chown() { :; }
		from="$1"
		expect_sums="$2"
		stage_payload > /dev/null 2>&1
	) > /dev/null 2>&1
	echo "$?"
}
make_payload "$p"
good="$(shasum -a 256 "$p/SHA256SUMS" | cut -c 1-64)"
[ "$(stage_sums "$p" "$good")" = 0 ] && ok "a payload whose SHA256SUMS is the one expected is accepted" || bad "the expected SHA256SUMS is refused"
printf 'x' >> "$p/bin/guard"
sums "$p"
[ "$(stage "$p")" = 0 ] && [ "$(stage_sums "$p" "$good")" != 0 ] \
	&& ok "a changed payload with matching sums of its own is refused when other sums are expected" \
	|| bad "a changed payload with its own sums is accepted against the expected sums"
(. "$lib"; cmd_install --from "$p" --expect-sums 0123) > "$here/out" 2>&1
s=$?
[ "$s" -eq 1 ] && grep -q "64 hex digits" "$here/out" && ok "--expect-sums takes 64 hex digits only" || bad "--expect-sums 0123: status $s, $(cat "$here/out")"

# root_only: the scratch folder is the tester's, not root's.
r() { (. "$lib"; root_only "$1" && echo yes || echo no); }
[ "$(r /Library/Logs)" = yes ] && ok "/Library/Logs is root's alone" || bad "/Library/Logs judged not root's"
[ "$(r /Library/Logs/not-there/deeper)" = yes ] && ok "so is a folder yet to be made in it" || bad "a new folder under /Library/Logs judged not root's"
[ "$(r /tmp/x)" = no ] && ok "/tmp, a link to a folder anyone can write, is not" || bad "/tmp judged root's"
[ "$(r /Users/Shared/x)" = no ] && ok "/Users/Shared is not" || bad "/Users/Shared judged root's"
[ "$(r /Applications)" = no ] && ok "/Applications, which admin users can write, is not" || bad "/Applications judged root's"
[ "$(r "$here")" = no ] && ok "a user's folder is not" || bad "a user's folder judged root's"
[ "$(r /etc/codex)" = yes ] && ok "/etc/codex, through the /etc link, is" || bad "/etc/codex judged not root's"

# Codex's requirements are Guard's only as Guard writes them, now or before.
cx() { (. "$lib"; codex_req="$here/requirements.toml"; "$@"); }
cx codex_req_text PreToolUse PostToolUse > "$here/requirements.toml"
cx codex_req_is_guards && cx codex_req_hooked && ok "Codex's requirements as Guard writes them are Guard's" || bad "Guard's own Codex requirements judged someone's"
[ "$(grep -c "^command = \"'/.*/bin/guard' hook codex\"$" "$here/requirements.toml")" = 2 ] && ok "and run guard before and after each call" || bad "Codex's requirements: $(cat "$here/requirements.toml")"
# The earlier version's text, written out, so that a change to today's fails.
(. "$lib"; cat > "$here/requirements.toml" << EARLIER
# Guard's Codex hook, written by guard-setup and removed when Guard is uninstalled.
[features]
hooks = true

[[hooks.PostToolUse]]
matcher = "*"

[[hooks.PostToolUse.hooks]]
type = "command"
command = "'$bin/guard' hook codex"
timeout = 5
EARLIER
)
cx codex_req_is_guards && ok "so are they as an earlier version wrote them" || bad "an earlier version's Codex requirements judged someone's"
cx codex_req_text PreToolUse PostToolUse > "$here/requirements.toml"
printf 'allowed_sandbox_modes = ["read-only"]\n' >> "$here/requirements.toml"
! cx codex_req_is_guards && cx codex_req_hooked && ok "with a rule added they are not, so an upgrade or uninstall keeps them" || bad "Codex requirements with a rule added judged Guard's"
printf '%s\n' 'allowed_sandbox_modes = ["read-only"]' > "$here/requirements.toml"
! cx codex_req_is_guards && ! cx codex_req_hooked && ok "nor are someone's own, with no hook in them" || bad "someone's own Codex requirements judged Guard's"
cx codex_req_text PreToolUse PostToolUse | sed 's/^command/# command/' > "$here/commented.toml"
mv "$here/commented.toml" "$here/requirements.toml"
! cx codex_req_is_guards && ! cx codex_req_hooked && ok "and Guard's hook lines in comments are no hook" || bad "a commented Codex hook judged a hook"
{ echo 'allowed_sandbox_modes = ["read-only"]'; cx codex_req_text PostToolUse | grep '^command' | sed 's/^/  /; s/$/ /'; } > "$here/requirements.toml"
cx codex_req_hooked && ok "while the line with space round it is" || bad "an indented Codex hook not judged a hook"
hs_n=0
hs_wrong=""
# A locale in which a byte that is not UTF-8 is no character, which is what
# stops a tr that is not told to go byte by byte.
hs_utf8="$(locale -a 2> /dev/null | grep -i 'utf-*8$' | head -n 1)"
[ -n "$hs_utf8" ] && ok "a UTF-8 locale to read the shared hook cases in" || bad "no UTF-8 locale to read the shared hook cases in"
while IFS='	' read -r hs_agent hs_want hs_text; do
	case $hs_agent in '#'*) continue ;; esac
	# A TOML literal string holds no single quote, and the command here does.
	case $hs_text in *"'@"*) continue ;; esac
	hs_n=$((hs_n + 1))
	printf '%s\n' "$hs_text" | LC_ALL=C tr '|~' '\n\377' | LC_ALL=C sed "s#@#'/Library/Application Support/Guard/bin/guard'#g" > "$here/hook-case"
	hs_got="$(LC_ALL=$hs_utf8 && export LC_ALL && cx hook_state "$here/hook-case" "$hs_agent" 2> /dev/null)"
	[ "$hs_got" = "$hs_want" ] || hs_wrong="$hs_wrong $hs_text: want $hs_want, got $hs_got;"
done < "$repo/packaging/hook-cases.tsv"
case "$(cx codex_req_kept)" in *"still has Guard's hook in it") ok "an install says the kept file still has the hook" ;; *) bad "a kept Codex hook at an install: $(cx codex_req_kept)" ;; esac
(. "$lib"; echo "note = \"'$bin/guard' hook codex\"") > "$here/requirements.toml"
cx codex_req_hooked && ok "a file that names the hook in some other way may run it, so it is hooked" || bad "an unclear Codex hook judged none"
case "$(cx codex_req_kept)" in *"is told why it was blocked is not known") ok "and an install says that it cannot tell" ;; *) bad "an unclear Codex hook at an install: $(cx codex_req_kept)" ;; esac
echo 'allowed_sandbox_modes = ["read-only"]' > "$here/requirements.toml"
case "$(cx codex_req_kept)" in *"which is not Guard's: Codex is not told why it was blocked") ok "and that Codex is not told, where the file is someone's own" ;; *) bad "someone's own Codex requirements at an install: $(cx codex_req_kept)" ;; esac
[ -z "$hs_wrong" ] && [ "$hs_n" -ge 64 ] && ok "each hook file of the shared cases reads as they say" || bad "$hs_n hook cases:$hs_wrong"
# A version put back brings its own requirements, never over added rules.
rc() { (. "$lib"; previous="$here/prev-codex"; codex_dir="$here/etc-codex"; codex_req="$codex_dir/requirements.toml"; "$@"); }
mkdir -p "$here/prev-codex" "$here/etc-codex"
rc codex_req_text PostToolUse > "$here/prev-codex/codex-requirements.toml"
rc codex_req_text PreToolUse PostToolUse > "$here/etc-codex/requirements.toml"
rc restore_codex_req > "$here/out"
cmp -s "$here/prev-codex/codex-requirements.toml" "$here/etc-codex/requirements.toml" && ok "a version put back brings back its own Codex requirements" || bad "the earlier Codex requirements were not put back"
echo 'allowed_sandbox_modes = ["read-only"]' >> "$here/etc-codex/requirements.toml"
rc restore_codex_req > "$here/out"
grep -q '^allowed_sandbox_modes' "$here/etc-codex/requirements.toml" && grep -q "kept .*changed since Guard wrote it" "$here/out" && ok "and leaves one with a rule added, saying so" || bad "a version put back over an added Codex rule: $(cat "$here/out")"
rm "$here/prev-codex/codex-requirements.toml"
rc restore_codex_req > "$here/out"
grep -q '^allowed_sandbox_modes' "$here/etc-codex/requirements.toml" && grep -q "kept .*changed since Guard wrote it, though the version put back had none" "$here/out" && ok "and says so too when the version put back had none of its own" || bad "a changed Codex file kept with no backup: $(cat "$here/out")"
echo 'allowed_sandbox_modes = ["read-only"]' > "$here/etc-codex/requirements.toml"
rc restore_codex_req > "$here/out"
[ -f "$here/etc-codex/requirements.toml" ] && [ ! -s "$here/out" ] && ok "but nothing of requirements that were never Guard's" || bad "someone's own Codex requirements at a version put back: $(cat "$here/out")"
rm -f "$here/requirements.toml"

# Relative paths are taken from where guard-setup was run, not from /.
a() { (. "$lib"; start_dir=/Users/x; absolute "$1"); }
[ "$(a rel/dir)" = /Users/x/rel/dir ] && ok "a relative path is taken from where it was run" || bad "absolute: $(a rel/dir)"
[ "$(a /abs)" = /abs ] && ok "an absolute path is kept" || bad "absolute: $(a /abs)"

# What uninstall passes to the copy of itself is taken only in the form it
# makes: the copy is the script running, and the folder is a folder.
victim="$here/victim"
touch "$victim"
got="$(cd / && GUARD_SETUP_COPY="$victim" GUARD_SETUP_START="$here" sh -c '. "$1"; cleanup; echo "$start_dir"' sh "$lib" 2>&1)"
[ -f "$victim" ] && [ "$got" = / ] && ok "a copy path that is not the script running is never removed, nor its folder used" || bad "GUARD_SETUP_COPY taken: $got"
other="$(mktemp /private/tmp/guard-setup.XXXXXX)"
GUARD_SETUP_COPY="$other" sh -c '. "$1"; cleanup' sh "$lib" > /dev/null 2>&1
[ -f "$other" ] && ok "nor is one of mktemp's form that is not this script" || bad "another script's copy was removed"
rm -f "$other"
copy="$(mktemp /private/tmp/guard-setup.XXXXXX)"
{ cat "$lib"; echo 'echo "$start_dir"'; } > "$copy"
got="$(cd / && GUARD_SETUP_COPY="$copy" GUARD_SETUP_START="$here" /bin/sh "$copy" 2>&1)"
[ ! -e "$copy" ] && [ "$got" = "$here" ] && ok "the copy uninstall makes is removed, and its starting folder used" || bad "the copy: $got"
rm -f "$copy"

# A failure once the running version is stopped puts it back.
(. "$lib"; roll_back() { echo rolled; return 4; }; replacing=yes; upgrading=yes; false; echo never) > "$here/out" 2>&1
s=$?
if [ "$s" -eq 4 ] && grep -q rolled "$here/out" && ! grep -q never "$here/out"; then
	ok "a failure part way through an upgrade rolls back and exits as the rollback does"
else
	bad "a failure mid-upgrade: status $s, $(cat "$here/out")"
fi
sh -c '. "$1"; roll_back() { kill -TERM $$; kill -INT $$; kill -HUP $$; echo rolled; return 4; }; replacing=yes; upgrading=yes; false' sh "$lib" > "$here/out" 2>&1
s=$?
if [ "$s" -eq 4 ] && grep -q rolled "$here/out"; then
	ok "TERM, INT and HUP during the rollback do not stop it"
else
	bad "a signal during the rollback: status $s, $(cat "$here/out")"
fi
(. "$lib"; roll_back() { echo rolled; return 4; }; replacing=yes; upgrading=no; die "boom") > "$here/out" 2>&1
s=$?
if [ "$s" -eq 1 ] && ! grep -q rolled "$here/out" && grep -q "stopped part way" "$here/out"; then
	ok "a failure part way through a first install says so and exits 1"
else
	bad "a failure mid-install: status $s, $(cat "$here/out")"
fi
(. "$lib"; roll_back() { echo rolled; return 4; }; replacing=no; upgrading=yes; die "refused") > "$here/out" 2>&1
s=$?
[ "$s" -eq 1 ] && ! grep -q rolled "$here/out" && ok "a refusal before anything stops rolls nothing back" || bad "a refusal: status $s, $(cat "$here/out")"

# Staging folders that installs which did not finish left in Guard's folder
# are removed by the next install, and so is what one left of a version it was
# removing: only folders named as the installer names them, never a link or a
# file. A scratch folder stands in for Guard's, with root_only taken as true
# for it.
fh="$here/guard-home"
stage_in() {
	(
		. "$lib"
		chown() { :; }
		root_only() { :; }
		home="$1"
		from="$2"
		stage_payload
	) > "$here/out" 2>&1
	echo "$?"
}
make_payload "$p"
rm -rf "$fh" "$here/linked"
mkdir -p "$fh/staging.Ab12Cd/payload/bin" "$fh/staging.Ab12C" "$fh/staging.Ab12Cde" "$fh/staging.Ab-2Cd" "$fh/other" "$fh/previous" "$fh/previous.done/bin" "$here/linked"
echo old > "$fh/staging.Ab12Cd/payload/bin/guardd"
echo keep > "$here/linked/x"
ln -s "$here/linked" "$fh/staging.LnK123"
: > "$fh/staging.FiLe12"
s="$(stage_in "$fh" "$p")"
left="$(cd "$fh" && printf '%s\n' staging.* | LC_ALL=C sort | tr '\n' ' ')"
if [ "$s" = 0 ] && [ ! -e "$fh/staging.Ab12Cd" ] && [ "$left" = "staging.Ab-2Cd staging.Ab12C staging.Ab12Cde staging.FiLe12 staging.LnK123 " ] \
	&& [ -L "$fh/staging.LnK123" ] && [ "$(cat "$here/linked/x")" = keep ] && [ -d "$fh/other" ] \
	&& [ -d "$fh/previous" ] && [ ! -e "$fh/previous.done" ] && grep -qxF "   removed $fh/previous.done, left by an install that did not finish" "$here/out" \
	&& grep -qxF "   removed $fh/staging.Ab12Cd, left by an install that did not finish" "$here/out"; then
	ok "a staging folder an unfinished install left is removed, with what is left of a removed version, and said; the version kept aside, other names, a file and a link stay, and this run's own goes at its end"
else
	bad "stale staging: status $s, left $left, $(cat "$here/out")"
fi
ln -s "$here/linked" "$fh/previous.done"
s="$(stage_in "$fh" "$p")"
[ "$s" = 0 ] && [ -L "$fh/previous.done" ] && [ "$(cat "$here/linked/x")" = keep ] && ok "a link under the name of a removed version stays, and so does what it leads to" \
	|| bad "a link named previous.done: status $s, $(cat "$here/out")"
rm -rf "$fh"
mkdir -p "$fh"
chmod 555 "$fh"
s="$(stage_in "$fh" "$p")"
chmod 755 "$fh"
[ "$s" = 1 ] && grep -qxF "guard-setup: could not make a folder in $fh to check the payload in (Guard refuses that to every session: an agent's, a script's, or, while the remote switch is on, an SSH login's, tmux, screen or mosh started from one included); nothing changed" "$here/out" \
	&& ok "a staging folder that cannot be made in Guard's folder, as from a session, stops the install with a reason" \
	|| bad "an unwritable Guard folder: status $s, $(cat "$here/out")"

# After the stop nothing guards the staged copy, so each program is checked
# again, as copied, against SHA256SUMS as first checked, held in memory, and
# a copy changed since is not renamed into place, even with sums rewritten
# to match.
make_payload "$p"
rm -rf "$here/inst"
mkdir -p "$here/inst"
echo old > "$here/inst/guard"
(
	. "$lib"
	chown() { :; }
	from="$p"
	stage_payload > /dev/null
	put "$src/bin/guard-probe" "$here/inst/guard-probe" bin/guard-probe
	printf 'x' >> "$src/bin/guard"
	sums "$src"
	put "$src/bin/guard" "$here/inst/guard" bin/guard
	echo never
) > "$here/out" 2>&1
s=$?
if [ "$s" -eq 1 ] && cmp -s "$here/inst/guard-probe" "$p/bin/guard-probe" && [ "$(cat "$here/inst/guard")" = old ] \
	&& [ ! -e "$here/inst/guard.new" ] && ! grep -q never "$here/out" \
	&& grep -qxF "guard-setup: bin/guard changed after the payload was checked, so it is not installed" "$here/out"; then
	ok "a program is installed only as checked: one changed after the check is refused, sums and all"
else
	bad "a program changed after the check: status $s, $(cat "$here/out")"
fi

# The app is checked once in place: every file listed, each with its sum,
# and nothing else, so a changed app signed again, which codesign accepts,
# is refused, as is an added file, a link or a missing file.
make_payload "$p"
(
	. "$lib"
	chown() { :; }
	from="$p"
	stage_payload > /dev/null
	a="$here/apps/Guard.app"
	fresh_app() {
		rm -rf "$a"
		mkdir -p "$here/apps"
		cp -R "$src/Guard.app" "$a"
	}
	fresh_app
	app_matches_sums "$a" && echo whole
	plutil -insert Extra -string x "$a/Contents/Info.plist"
	codesign --force --sign - "$a" 2> /dev/null
	codesign --verify "$a" 2> /dev/null && echo "changed verifies"
	app_matches_sums "$a" || echo "changed refused"
	fresh_app
	echo extra > "$a/Contents/extra"
	app_matches_sums "$a" || echo "extra refused"
	fresh_app
	ln -s /etc/hosts "$a/Contents/link"
	app_matches_sums "$a" || echo "link refused"
	fresh_app
	rm "$a/Contents/Info.plist"
	app_matches_sums "$a" || echo "missing refused"
) > "$here/out" 2>&1
if [ "$(tr '\n' ',' < "$here/out")" = "whole,changed verifies,changed refused,extra refused,link refused,missing refused," ]; then
	ok "the app in place must be the one checked: changed and signed again, an added file, a link and a missing file are refused"
else
	bad "the app's check: $(cat "$here/out")"
fi

# await_or_end and end_process_tree, in isolation: the root-side
# watchdog self_test_passes, agents_not_fronted and step 9's link-making
# all share. A job that finishes on its own is reaped with its own real
# exit status and nothing is ended; one that does not is ended, as a
# SIGKILL from root, directly, rather than left to answer a signal of
# its own, within its own timeout.
awt() {
	(
		. "$lib"
		# Its own stdout and stderr go to /dev/null, not inherited from
		# this subshell. A job end_process_tree failed to end would
		# otherwise hold this substitution own pipe open past end of
		# file, hanging the test rather than failing it.
		sh -c '"$@"' _ "$@" > /dev/null 2>&1 &
		awt_pid=$!
		awt_rc=0
		await_or_end "$awt_pid" "${AWT_TIMEOUT:-5}" || awt_rc=$?
		echo "$awt_rc"
		kill -KILL "$awt_pid" 2> /dev/null || true
	) 2> /dev/null
}
r="$(awt sh -c 'exit 7')"
if [ "$r" = 7 ]; then
	ok "await_or_end gives a job's own exit status once it finishes on its own"
else
	bad "await_or_end, a job that finishes on its own: $r"
fi
r="$(AWT_TIMEOUT=1 awt sh -c 'sleep 600')"
if [ "$r" = 137 ]; then
	ok "await_or_end ends a job that outlasts its own timeout, as a SIGKILL would"
else
	bad "await_or_end, a job that outlasts its timeout: $r"
fi
# A session's SIGSTOP of a developer-uid child leaves it stopped rather
# than running, so it never answers, and never could, a signal sent to
# itself: the whole point of ending it from root's own side instead. Its
# own child, forked before it was stopped, keeps running on its own once
# stopped (SIGSTOP touches only the one pid it is sent to), so must be
# ended with it too, rather than left an orphan once the parent is gone.
r="$(
	(
		. "$lib"
		# Its own stdout and stderr go to /dev/null, not inherited from
		# this subshell. A leaked descendant, were end_process_tree not to
		# end it, would otherwise hold this substitution own pipe open
		# past end of file, hanging the test rather than failing it, the
		# same shape self_test_passes writes the probe to a file, not a
		# pipe, to avoid. No apostrophe anywhere in this comment block:
		# one inside a nested command substitution confuses this posix
		# sh own quote tracking.
		sh -c 'sh -c "sleep 600" & echo $! > '"'$here'"'/grandchild; wait' > /dev/null 2>&1 &
		awt_pid=$!
		sleep 0.1
		kill -STOP "$awt_pid" 2> /dev/null
		awt_rc=0
		await_or_end "$awt_pid" 1 || awt_rc=$?
		sleep 0.3
		awt_grandchild="$(cat "$here/grandchild" 2> /dev/null)" || true
		if kill -0 "$awt_pid" 2> /dev/null || { [ -n "$awt_grandchild" ] && kill -0 "$awt_grandchild" 2> /dev/null; }; then
			echo leaked
		else
			echo "$awt_rc gone"
		fi
		# Belt and braces: never leaves a process running even if the
		# mechanism under test regressed.
		kill -KILL "$awt_pid" 2> /dev/null || true
		[ -z "$awt_grandchild" ] || kill -KILL "$awt_grandchild" 2> /dev/null || true
	) 2> /dev/null
)"
if [ "$r" = "137 gone" ]; then
	ok "await_or_end ends a stopped job and the child it had already spawned, not just the pid it was given"
else
	bad "await_or_end, a stopped job and its own child: $r"
fi

# Before await_or_end sends anything to a pid it has been
# tracking, once its own timeout has passed, it must confirm the pid is
# still genuinely that job (pid_still_the_job), since the kernel can give
# the exact same number to an unrelated process once the original job has
# already finished and been reaped, which moves the
# kernel's own pid counter by tens of thousands over a single 120-second
# run on a busy host. Proven here against a genuine child, whose own
# identity (jobs -p, program_of) is then made to look wrong one way at a
# time.
r="$(
	(
		. "$lib"
		program_of() { echo /expected/sudo; }
		sh -c 'sleep 600' > /dev/null 2>&1 &
		awt_pid=$!
		awt_rc=0
		await_or_end "$awt_pid" 1 /expected/sudo || awt_rc=$?
		if kill -0 "$awt_pid" 2> /dev/null; then
			echo "$awt_rc alive"
		else
			echo "$awt_rc gone"
		fi
		kill -KILL "$awt_pid" 2> /dev/null || true
	) 2> /dev/null
)"
if [ "$r" = "137 gone" ]; then
	ok "await_or_end still ends a job still in this shell's own job table whose program also still matches, exactly as before"
else
	bad "await_or_end, a confirmed match: $r"
fi
r="$(
	(
		. "$lib"
		jobs() { :; }
		sh -c 'sleep 600' > /dev/null 2>&1 &
		awt_pid=$!
		awt_rc=0
		await_or_end "$awt_pid" 1 || awt_rc=$?
		if kill -0 "$awt_pid" 2> /dev/null; then
			echo "$awt_rc alive"
		else
			echo "$awt_rc gone"
		fi
		kill -KILL "$awt_pid" 2> /dev/null || true
	) 2> /dev/null
)"
if [ "$r" = "125 alive" ]; then
	ok "await_or_end never ends a pid no longer in this shell's own job table, even once its own timeout has passed"
else
	bad "await_or_end, a pid outside the job table: $r"
fi
r="$(
	(
		. "$lib"
		program_of() { echo /not/the/expected/program; }
		sh -c 'sleep 600' > /dev/null 2>&1 &
		awt_pid=$!
		awt_rc=0
		await_or_end "$awt_pid" 1 /expected/sudo || awt_rc=$?
		if kill -0 "$awt_pid" 2> /dev/null; then
			echo "$awt_rc alive"
		else
			echo "$awt_rc gone"
		fi
		kill -KILL "$awt_pid" 2> /dev/null || true
	) 2> /dev/null
)"
if [ "$r" = "125 alive" ]; then
	ok "await_or_end never ends a pid whose own program is not the one it was told to expect"
else
	bad "await_or_end, a program mismatch: $r"
fi

# jobs -p and program_of together are still not enough on their own: a
# pid the kernel reuses within about a second can land on a process that
# happens to share the SAME program too, such as the developer's own next
# sudo prompt landing on that exact recycled number, which would pass both
# of those checks. started_at, read once right after the job began and
# compared again now, catches what those two alone do not: a stand-in
# here reports a different start time the second time it is asked, as a
# reused pid's real one would be, with the program match left passing
# throughout so only the new, third check is what is under test. Its own
# call count is kept in a file, not a plain shell variable, since each
# call reaching it through this file's own command substitution forks its
# own subshell, which cannot hand a changed variable back to its caller.
sa_count="$here/sa_count"
printf '0' > "$sa_count"
r="$(
	(
		. "$lib"
		program_of() { echo /expected/sudo; }
		started_at() {
			sa_n="$(($(cat "$sa_count") + 1))"
			printf '%s' "$sa_n" > "$sa_count"
			if [ "$sa_n" -eq 1 ]; then echo "Mon Dec 14 05:00:00 2026"; else echo "Mon Dec 14 05:00:07 2026"; fi
		}
		sh -c 'sleep 600' > /dev/null 2>&1 &
		awt_pid=$!
		awt_rc=0
		await_or_end "$awt_pid" 1 /expected/sudo || awt_rc=$?
		if kill -0 "$awt_pid" 2> /dev/null; then
			echo "$awt_rc alive"
		else
			echo "$awt_rc gone"
		fi
		kill -KILL "$awt_pid" 2> /dev/null || true
	) 2> /dev/null
)"
if [ "$r" = "125 alive" ]; then
	ok "await_or_end never ends a pid whose start time no longer matches what was recorded when it began, even with a program match"
else
	bad "await_or_end, a start-time mismatch: $r"
fi
rm -f "$sa_count"
r="$(
	(
		. "$lib"
		sh -c 'sleep 600' > /dev/null 2>&1 &
		awt_pid=$!
		awt_rc=0
		await_or_end "$awt_pid" 1 || awt_rc=$?
		if kill -0 "$awt_pid" 2> /dev/null; then
			echo "$awt_rc alive"
		else
			echo "$awt_rc gone"
		fi
		kill -KILL "$awt_pid" 2> /dev/null || true
	) 2> /dev/null
)"
if [ "$r" = "137 gone" ]; then
	ok "await_or_end still ends a genuine job whose real start time matches throughout, exactly as before"
else
	bad "await_or_end, a genuine job's own start time: $r"
fi

# self_test_passes, in isolation: sudo -u without -H keeps the CALLER's
# own HOME, not the target developer's, exactly as real sudo does. A
# stand-in sudo tells the two apart the same way (with -H it answers with
# the home -H names; without, whatever HOME already is), and a stand-in
# guard self-test --json answers enforcing only when it is run under the
# developer's own home, 2000's, never the account invoking this (here,
# deliberately a different one, set in the test's own HOME below).
stp_root="$here/stp"
rm -rf "$stp_root"
mkdir -p "$stp_root/bin"
cat > "$stp_root/bin/guard" <<-'STPGUARD'
#!/bin/sh
if [ "$1 $2" = "self-test --json" ]; then
	printf '%s\n' '{"event":"start","text":"Guard self-test: each protected location, opened as an agent and as an npm install script."}'
	# The probe itself killed, stopped past the installer's own time
	# limit, or an open it tried never corroborated by guardd's own
	# record, as selftest.rs now tells these apart from a confirmed
	# failure.
	case "${STP_KILLED:-no}" in
	yes) printf '%s\n' '{"event":"inconclusive","text":"the probe /S/guard-probe failed: signal: 9 (SIGKILL)"}'; exit 1 ;;
	esac
	if [ "${STP_STOPPED:-no}" = yes ]; then
		# A stopped probe never finishes; the installer's own alarm, not
		# this script, is what is meant to end the run first.
		sleep 600
	fi
	if [ "${STP_AMBIGUOUS:-no}" = yes ]; then
		printf '%s\n' '{"event":"summary","passed":false,"text":"2 of 18 file opens could not be confirmed denied."}'
		exit 1
	fi
	if [ "${STP_ESCAPES:-no}" = yes ]; then
		printf '{"event":"summary","passed":false,"text":"ended%s[1Aby\\033[2J\\nguard-setup: Guard is installed","verdict":"unknown"}\n' "$(printf '\033')"
		exit 1
	fi
	if [ "${STP_ONLY_FIXED:-no}" = yes ]; then
		printf '%s\n' '{"event":"summary","passed":false,"text":"All 2 file opens denied, but none at a credential-specific location, so this does not count as enforcing. 9 locations skipped.","verdict":"unknown"}'
		exit 1
	fi
	# The self-test's own child can finish and write a genuinely
	# enforcing summary, with the field saying so, after whatever ran it
	# has already been ended from outside, which gives the overall job a
	# non-zero exit all the same. That must read
	# as unknown, never as a confirmed pass: the exit status is itself a
	# sign something unusual happened on the way here, whatever the
	# summary says.
	if [ "${STP_ENFORCING_BAD_EXIT:-no}" = yes ]; then
		printf '%s\n' '{"event":"summary","passed":true,"text":"All 18 file opens denied.","verdict":"enforcing"}'
		exit 1
	fi
	# The inverse: a captured not_enforced, read from the field directly
	# rather than guessed from the text, is real, confirmed evidence of
	# failure regardless of the exit status it came with, so it must
	# still roll back, never be softened to unknown just because the exit
	# status was already non-zero for some other reason too.
	if [ "${STP_NOT_ENFORCED_BAD_EXIT:-no}" = yes ]; then
		printf '%s\n' '{"event":"summary","passed":false,"text":"1 of 18 file opens not enforced.","verdict":"not_enforced"}'
		exit 1
	fi
	# A summary from a build old enough to carry no verdict
	# field at all, whose wording alone looks like a pass, paired with a
	# bad exit: read as unknown, not a confirmed pass, the same as a
	# captured enforcing verdict with a bad exit is above, since the bad
	# exit undermines a wording-only inference exactly as it undermines a
	# structured one.
	if [ "${STP_NO_FIELD_ALL_DENIED:-no}" = yes ]; then
		printf '%s\n' '{"event":"summary","passed":true,"text":"All 18 file opens denied."}'
		exit 1
	fi
	# A verdict field that is there but reads as none of the
	# three known values is read as unknown outright, never guessed from
	# the text, whatever the text says.
	if [ "${STP_BAD_FIELD:-no}" = yes ]; then
		printf '%s\n' '{"event":"summary","passed":true,"text":"All 18 file opens denied.","verdict":"sideways"}'
		exit 1
	fi
	if [ "$HOME" = /Users/dev2000 ]; then
		printf '%s\n' '{"event":"summary","passed":true,"text":"All 18 file opens denied."}'
		exit 0
	fi
	printf '%s\n' '{"event":"not_enforced","text":"All opens tried under the wrong account'"'"'s home."}'
	exit 1
fi
if [ "$1" = status ]; then
	if [ "${STP_SELFPROT:-on}" = on ]; then
		echo "Self-protection: on. No agent session may stop, unload or change Guard (rule R-008)."
	else
		echo "Self-protection: off. This guardd does not report it; it may be older than the guard command."
	fi
	exit 0
fi
STPGUARD
chmod +x "$stp_root/bin/guard"
stp() {
	(
		. "$lib"
		bin="$stp_root/bin"
		agent_developer() { echo 2000; }
		sudo() {
			stp_h=no
			while [ "$#" -gt 0 ]; do
				case "$1" in
				-H) stp_h=yes; shift ;;
				-u) shift 2 ;;
				*) break ;;
				esac
			done
			if [ "$stp_h" = yes ]; then
				HOME=/Users/dev2000 "$@"
			else
				"$@"
			fi
		}
		HOME=/Users/invoking-admin
		export HOME
		stp_rc=0
		self_test_passes > /dev/null || stp_rc=$?
		echo "$stp_rc $stp_verdict"
	) 2> /dev/null
}
r="$(stp)"
if [ "$r" = "0 enforcing" ]; then
	ok "self_test_passes asks sudo for the developer's own home with -H, not the invoking account's"
else
	bad "self_test_passes and -H: $r"
fi

# Every probed open refused is not enough on its own: self-protection
# itself (R-008, a separate mechanism from the credential boundary) must
# also be reported on, or a build whose self-protection has failed
# entirely could still pass. This is also, from the
# other side, the rule for an enforcing verdict with a bad exit: a confirmed failure, here by this separate check rather
# than by the probe's own verdict field, with a clean exit (sudo -H's own
# success path), still fails, never softened just because the job
# otherwise ran to a normal exit.
r="$(STP_SELFPROT=off stp)"
if [ "$r" = "1 not_enforced" ]; then
	ok "self_test_passes fails when self-protection is reported off, even though every probed open was refused"
else
	bad "self_test_passes and self-protection off: $r"
fi

# self_test_passes with no developer account known at all: a distinct,
# non-fatal unknown verdict, never silent success.
stp_no_dev() {
	(
		. "$lib"
		bin="$stp_root/bin"
		agent_developer() { :; }
		sudo() { shift 2; "$@"; }
		stp_rc=0
		self_test_passes > /dev/null || stp_rc=$?
		echo "$stp_rc $stp_verdict"
	) 2> /dev/null
}
r="$(stp_no_dev)"
if [ "$r" = "1 unknown" ]; then
	ok "self_test_passes with no developer account known returns a distinct unknown verdict, not success"
else
	bad "self_test_passes with no developer known: $r"
fi

# --developer USER must reach the self-test too, not only the SSH
# agent, so an upgrade that names a new developer runs the probe as them
# even where the agent itself ends up off.
stp_who() {
	(
		. "$lib"
		bin="$stp_root/bin"
		agent_who="3000"
		# Empty, not some other text, on the wrong argument: sudo below
		# does not itself check the uid it is given, so the only way this
		# tells the two arguments apart is by stp_dev ending up empty,
		# which takes the no-developer-known path, read as unknown, never
		# enforcing.
		agent_developer() { [ "$1" = "3000" ] && echo 2000; }
		sudo() {
			stp_h=no
			while [ "$#" -gt 0 ]; do
				case "$1" in
				-H) stp_h=yes; shift ;;
				-u) shift 2 ;;
				*) break ;;
				esac
			done
			if [ "$stp_h" = yes ]; then
				HOME=/Users/dev2000 "$@"
			else
				"$@"
			fi
		}
		HOME=/Users/invoking-admin
		export HOME
		self_test_passes > /dev/null || true
		echo "$stp_verdict"
	) 2> /dev/null
}
r="$(stp_who)"
if [ "$r" = "enforcing" ]; then
	ok "self_test_passes asks agent_developer for --developer USER's own account, not only the installed or sudo one"
else
	bad "self_test_passes and --developer: $r"
fi

# A session that kills the self-test's own probe forces the same
# "No file open was tried" kind of result as one that holds every
# sentinel, read as unknown, never as the confirmed failure a rollback
# needs; proven here by a stand-in guard self-test that reports exactly
# what the real one does when run_probe's own Command::output fails.
r="$(STP_KILLED=yes stp)"
if [ "$r" = "1 unknown" ]; then
	ok "self_test_passes reads a killed probe as unknown, never as a confirmed failure"
else
	bad "self_test_passes and a killed probe: $r"
fi

# A session that stops the probe rather than killing it would hang
# guard self-test, and so self_test_passes, indefinitely; the whole run
# is wrapped in self_test_timeout_s, read the same way as a kill when it
# fires. A short timeout here keeps the test itself fast.
stp_timeout() {
	(
		. "$lib"
		bin="$stp_root/bin"
		agent_developer() { echo 2000; }
		self_test_timeout_s=2
		# This stand-in sudo is a shell function, never the real binary
		# await_or_end's own identity check looks for at the
		# pid it ends, so program_of is told to read it the same way the
		# real one would once this is confirmed genuinely to have run: a
		# fair stand-in, since sudo itself is already one.
		program_of() { echo "$sudo_bin"; }
		sudo() {
			stp_h=no
			while [ "$#" -gt 0 ]; do
				case "$1" in
				-H) stp_h=yes; shift ;;
				-u) shift 2 ;;
				*) break ;;
				esac
			done
			if [ "$stp_h" = yes ]; then
				HOME=/Users/dev2000 "$@"
			else
				"$@"
			fi
		}
		HOME=/Users/invoking-admin
		export HOME
		stp_rc=0
		self_test_passes > /dev/null || stp_rc=$?
		echo "$stp_rc $stp_verdict"
	) 2> /dev/null
}
stp_start="$(date +%s)"
r="$(STP_STOPPED=yes stp_timeout)"
stp_took="$(($(date +%s) - stp_start))"
if [ "$r" = "1 unknown" ] && [ "$stp_took" -lt 30 ]; then
	ok "self_test_passes ends a stopped probe within self_test_timeout_s, read as unknown, not left to hang"
else
	bad "self_test_passes and a stopped probe: $r, took ${stp_took}s"
fi

# An open the probe reports as failed but guardd's own record
# never confirmed as a refusal, as a flood that outran the block history
# could leave it, is not read as the confirmed failure a real breach is.
r="$(STP_AMBIGUOUS=yes stp)"
if [ "$r" = "1 unknown" ]; then
	ok "self_test_passes reads an open guardd never confirmed refusing as unknown, not as a confirmed failure"
else
	bad "self_test_passes and an unconfirmed refusal: $r"
fi

# The self-test's own words are shown whole, commas and all: cut at the
# first comma, "All 2 file opens denied, but none at a credential-specific
# location" read as enforcing.
stp_shown() {
	(
		. "$lib"
		bin="$stp_root/bin"
		agent_developer() { echo 2000; }
		sudo() {
			while [ "$#" -gt 0 ]; do
				case "$1" in
				-H) shift ;;
				-u) shift 2 ;;
				*) break ;;
				esac
			done
			HOME=/Users/dev2000 "$@"
		}
		self_test_passes || true
	) 2> /dev/null
}
r="$(STP_ONLY_FIXED=yes stp)"
shown="$(STP_ONLY_FIXED=yes stp_shown)"
if [ "$r" = "1 unknown" ] && printf '%s\n' "$shown" | grep -q -F "self-test, as uid 2000: All 2 file opens denied, but none at a credential-specific location, so this does not count as enforcing. 9 locations skipped."; then
	ok "self_test_passes shows the self-test's own words whole, commas and all, and reads only the fixed sentinel as unknown"
else
	bad "self_test_passes and a summary with commas: $r, shown: $shown"
fi
shown="$(STP_ESCAPES=yes stp_shown)"
if printf '%s\n' "$shown" | grep -qxF '   self-test, as uid 2000: ended?[1Aby\033[2J\nguard-setup: Guard is installed'; then
	ok "self_test_passes shows the self-test's words on one line, no control character in them and no escape made into one"
else
	bad "self_test_passes and control characters: $(printf '%s' "$shown" | od -c | head -n 12)"
fi

# A genuinely enforcing summary,
# its verdict field saying so, paired with a non-zero overall exit, must
# read as unknown, not as a confirmed pass, so a session that stops the
# wrapper around an already-finished, genuinely enforcing self-test cannot
# force a false rollback of a healthy build this way.
r="$(STP_ENFORCING_BAD_EXIT=yes stp)"
if [ "$r" = "1 unknown" ]; then
	ok "self_test_passes reads a captured enforcing verdict paired with a non-zero exit as unknown, never as a confirmed pass"
else
	bad "self_test_passes, enforcing verdict with a bad exit: $r"
fi

# The inverse of that: a captured not_enforced, read from the field
# directly, is real, confirmed evidence of failure whatever the exit
# status that came with it says, so it still rolls back.
r="$(STP_NOT_ENFORCED_BAD_EXIT=yes stp)"
if [ "$r" = "1 not_enforced" ]; then
	ok "self_test_passes reads a captured not_enforced verdict as a confirmed failure whatever the exit status"
else
	bad "self_test_passes, not_enforced verdict with a bad exit: $r"
fi

# A summary from a build old enough to carry no verdict field
# at all, whose wording alone reads as a pass ("All N file opens
# denied."), paired with a non-zero exit, must read as unknown, not a
# confirmed pass: the bad exit undermines a wording-only inference just
# as it undermines a captured enforcing verdict.
r="$(STP_NO_FIELD_ALL_DENIED=yes stp)"
if [ "$r" = "1 unknown" ]; then
	ok "self_test_passes reads text that merely looks like a pass, with no verdict field and a bad exit, as unknown"
else
	bad "self_test_passes, no verdict field with text that looks like a pass: $r"
fi

# A verdict field that is there but reads as none of the
# three known values is read as unknown outright, never guessed from the
# summary's own wording, whatever that wording says.
r="$(STP_BAD_FIELD=yes stp)"
if [ "$r" = "1 unknown" ]; then
	ok "self_test_passes reads an unrecognised verdict field value as unknown, never falling back to the summary's wording"
else
	bad "self_test_passes, an unrecognised verdict field value: $r"
fi

# A whole upgrade, every path of Guard's moved into a scratch root, chown,
# launchctl and the login sessions stubbed, root_only taken as true and
# guardd taken as answering and enforcing. place_app keeps its signature
# check but not its check that root owns the app, which no test without
# root can pass, and roll_back says it ran. TAMPER runs at about_to_place,
# once everything is checked and before anything is placed or stopped, to
# change the staged copy at the moment self-protection could lapse: for a
# program, put()'s recheck catches it before anything is stopped, so
# nothing is rolled back; for the app, placed only after the earlier
# version has already been stopped, app_matches_sums's recheck still
# catches it, and that does roll back.
fr="$here/root"
fresh_root() {
	rm -rf "$fr"
	mkdir -p "$fr/Guard/bin" "$fr/Applications" "$fr/tools" "$fr/db" "$fr/home"
	for b in guardd guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse; do
		echo old > "$fr/Guard/bin/$b"
		chmod 755 "$fr/Guard/bin/$b"
	done
	echo '{"version": 1}' > "$fr/Guard/guardd.json"
	# Apple's agent's job as this Mac ships it, and launchd's list of the
	# tester's disabled jobs, with an entry of its own.
	cp /System/Library/LaunchAgents/com.openssh.ssh-agent.plist "$fr/apple.plist"
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n\t<key>com.example.other</key>\n\t<true/>\n</dict>\n</plist>\n' > "$fr/db/disabled.$(id -u).plist"
	: > "$fr/launchctl.log"
}
# A Guard in SLOT from before the bundle: its bare program there, a copy in bin,
# the job that names it, the identity and active-slot.
bare_root() {
	fresh_root
	mkdir -p "$fr/Guard/slots/$1"
	printf 'bare guardd\n' > "$fr/Guard/slots/$1/guardd"
	printf 'bare guardd\n' > "$fr/Guard/bin/guardd"
	chmod 755 "$fr/Guard/slots/$1/guardd"
	echo 1111111111111111111111111111111111111111 > "$fr/Guard/slots/$1/cdhash"
	printf '%s\n' "$1" > "$fr/Guard/active-slot"
	slot_job_at "$fr/Guard/slots/$1/guardd" > "$(job_at "$1")"
}
# A Guard in SLOT with an older bundle.
bundle_root() {
	fresh_root
	rm "$fr/Guard/bin/guardd"
	make_bundle "$fr/Guard/slots/$1" /usr/bin/false 0.0.0
	codesign -dv --verbose=4 "$fr/Guard/slots/$1/$gd_app" 2>&1 | sed -n 's/^CDHash=//p' > "$fr/Guard/slots/$1/cdhash"
	printf '%s\n' "$1" > "$fr/Guard/active-slot"
	slot_job_at "$fr/Guard/slots/$1/$gd" > "$(job_at "$1")"
}
# Where fake_install has SLOT's job, and a job that runs PROGRAM.
job_at() { if [ "$1" = a ]; then echo "$fr/guardd.plist"; else echo "$fr/local.guard.guardd.$1.plist"; fi; }
slot_job_at() {
	printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>ProgramArguments</key><array><string>%s</string></array></dict></plist>\n' "$1"
}
# launchctl as the SSH agent's steps meet it: each call recorded; disable and
# enable written to launchd's list of disabled jobs as launchd writes it; no
# job loaded, so print fails, but the one LOADED names; and none started again
# whose domain KICK_FAILS names.
stub_launchctl() {
	echo "$*" >> "$fr/launchctl.log"
	case "$1" in
	disable | enable)
		sl_uid="${2#gui/}"
		sl_uid="${sl_uid%%/*}"
		sl_db="$fr/db/disabled.$sl_uid.plist"
		[ -f "$sl_db" ] || printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict/>\n</plist>\n' > "$sl_db"
		sl_v=true
		[ "$1" = disable ] || sl_v=false
		/usr/libexec/PlistBuddy -c "Delete :${2##*/}" "$sl_db" > /dev/null 2>&1
		/usr/libexec/PlistBuddy -c "Add :${2##*/} bool $sl_v" "$sl_db" > /dev/null
		;;
	print) case "$2" in */"${LOADED:-none}") return 0 ;; *) return 1 ;; esac ;;
	kickstart) case "$3" in "${KICK_FAILS:-none}"/*) echo "stub: not started" >&2; return 3 ;; esac ;;
	esac
	return 0
}
fake_install() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		config="$home/guardd.json"
		guards="$home/guards.json"
		manifest="$home/manifest.txt"
		previous="$home/previous"
		update_state="$home/update.json"
		update_clock="$home/update-clock.json"
		analyse_config="$home/analyse.json"
		logs="$fr/Logs"
		daemon_plist="$fr/guardd.plist"
		agent_plist="$fr/notify.plist"
		app_plist="$fr/menu.plist"
		analyse_plist="$fr/analyse.plist"
		rotate_conf="$fr/rotate.conf"
		analyse_rotate_conf="$fr/analyse-rotate.conf"
		broker_plist="$fr/broker.plist"
		broker_rotate_conf="$fr/broker-rotate.conf"
		broker_config="$home/broker.json"
		broker_grants="$home/broker-grants.json"
		claude_dir="$fr/ClaudeCode"
		dropin_dir="$claude_dir/managed-settings.d"
		dropin="$dropin_dir/50-guard.json"
		codex_dir="$fr/codex"
		codex_req="$codex_dir/requirements.toml"
		app_dir="$fr/Applications/Guard.app"
		app_exe="$app_dir/Contents/MacOS/Guard"
		link_dir="$fr/links"
		tool_dirs="$fr/tools"
		brew_dirs="${BREW:-$brew_dirs}"
		ssh_agent_plist="$fr/proxy.plist"
		ssh_keys_plist="$fr/keys.plist"
		apple_agent_plist="$fr/apple.plist"
		disabled_db="$fr/db"
		saved_dir="$home/ssh-agent"
		chown() { :; }
		launchctl() { stub_launchctl "$@"; }
		root_only() { :; }
		owned_by_root() { :; }
		gui_uids() { [ -z "${GUI_UID:-}" ] || echo "$GUI_UID"; }
		accounts() { printf '%s %s\n' "$(id -u)" "$fr/home"; }
		sudo() { shift 2; "$@"; }
		# REMOTE_UNANSWERED: guardd does not answer with the remote switch on;
		# NOT_ANSWERING: it does not answer at all.
		answering() {
			[ "${NOT_ANSWERING:-no}" = no ] || return 1
			[ "${REMOTE_UNANSWERED:-no}" = no ] || ! grep -q '"remote": "told"' "$config"
		}
		# True unless a test asks otherwise: a stand-in for guard self-test,
		# which the real cmd_install now needs before it counts as enforcing.
		# SELF_TEST_UNKNOWN asks for the distinct unknown verdict instead
		# (self_test_passes's own behaviour with no developer account
		# known, or whose probe could try no open at all, is exercised
		# directly, in isolation, elsewhere in this file).
		self_test_passes() {
			[ "${SELF_TEST_UNKNOWN:-no}" = no ] || { stp_verdict=unknown; return 1; }
			stp_verdict=not_enforced
			# once: the install's own fails, the rollback's then passes.
			if [ "${SELF_TEST_FAIL:-no}" = once ] && [ ! -e "$fr/failed-once" ]; then
				: > "$fr/failed-once"
				return 1
			fi
			[ "${SELF_TEST_FAIL:-no}" != yes ] || return 1
			stp_verdict=enforcing
		}
		about_to_place() { eval "${TAMPER:-:}"; }
		# The poller of the real install is not started here: step 11 asks the
		# stand-in answering, as it always did, and takes the instant from it.
		start_poller() { :; }
		poller_answered() {
			answering || return 1
			poll_tries=1
			poll_at="$(now)"
		}
		# What the Full Disk Access grants and the stop were, in order, for the
		# cases of the slot program's early grant.
		grant_fda_from() { echo "grant $(slot_program "$slot") from $1" >> "$fr/steps.log"; }
		sip_off() { true; }
		[ -n "${HO_STUBS:-}" ] || stop_all() {
			echo "stopped"
			echo "stopped" >> "$fr/steps.log"
		}
		place_app() { rm -rf "$app_dir" && mv -h "$1" "$app_dir" && codesign --verify "$app_dir" 2> /dev/null; }
		# REAL_ROLL_BACK keeps guard-setup's own, stop_all stubbed as above.
		if [ "${REAL_ROLL_BACK:-no}" = no ]; then
			roll_back() { echo rolled; return 4; }
		fi
		# The stand-in guardd cannot judge a handler, so this stands in for
		# guardd --check-handler, refusing a path as guardd does; and the
		# install runs in an SSH login only when FROM_SSH says so.
		check_handler() {
			case "$1" in
			*:path:*) echo "guardd: footholds handler \"$1\": a handler is named by its code identity, never by a path" >&2; return 2 ;;
			esac
		}
		# REAL_SSH_CHECK: the installer's own check, its audit session read
		# from the stand-in guards, the test's own ancestors never counted.
		if [ "${REAL_SSH_CHECK:-no}" = no ]; then
			ssh_login_why() { [ "${FROM_SSH:-no}" = no ] || echo "a stand-in's SSH login is open"; }
			# OPEN_LOGINS: "PID PATH" lines, the sudo caller's logins still open.
			ssh_logins_open() { [ -z "${OPEN_LOGINS:-}" ] || printf '%s\n' "$OPEN_LOGINS"; }
		else
			sshd_session_is_apples() { false; }
		fi
		# And for guardd --check-ssh-upstream, which takes any absolute path
		# here.
		check_upstream() { case "$1" in /*) ;; *) echo "guardd: not absolute" >&2; return 2 ;; esac; }
		# BAD_CONFIG: the configuration guard-setup would write this run
		# fails its own parse check, as a real plutil refusal would.
		if [ -n "${BAD_CONFIG:-}" ]; then
			valid_json() { [ "$1" != "$config.new" ] && plutil -convert xml1 -o /dev/null "$1" > /dev/null 2>&1; }
		fi
		# TERM_AT: a TERM signal arrives right after the named program is
		# staged, as an install cancelled, or the Mac told to shut down,
		# part way through placement would deliver one. trap 'exit 143'
		# TERM is what a real signal runs; exit 143 straight from here
		# reaches the very same EXIT trap the same way, with no process
		# ID of a subshell (retained from its parent under POSIX, not its
		# own) to chase down just to send it a signal.
		if [ -n "${TERM_AT:-}" ]; then
			stage_put() { cp "$1" "$2.new"; chown root:wheel "$2.new"; chmod 755 "$2.new"; [ "$(basename "$2")" != "$TERM_AT" ] || exit 143; }
		fi
		# COMMIT_TERM_AT sends a real TERM to this very process right
		# after the named program is renamed into place, inside the
		# commit loop itself. A literal exit, as TERM_AT above uses,
		# would not prove anything here: the loop holds
		# the signal off for its short duration, which only a signal
		# genuinely delivered, and ignored, can show. $PPID, read by a
		# child this spawns, is the real pid of this process even though
		# $$ here is inherited from the top-level script under POSIX.
		if [ -n "${COMMIT_TERM_AT:-}" ]; then
			commit_put() {
				mv -f "$1.new" "$1"
				[ "$(basename "$1")" != "$COMMIT_TERM_AT" ] || sh -c 'kill -TERM "$PPID"'
			}
		fi
		# COMMIT_FAIL_AT makes commit_put itself fail for the named
		# program, as a real mv -f genuinely failing would, rather than a
		# signal arriving: set -e ends the run right there, with placed
		# still no and committing still yes, so on_exit must read this the
		# same way it reads a signal held off for the loop's own duration,
		# never as though nothing had been touched.
		if [ -n "${COMMIT_FAIL_AT:-}" ]; then
			commit_put() {
				[ "$(basename "$1")" != "$COMMIT_FAIL_AT" ] || return 1
				mv -f "$1.new" "$1"
			}
		fi
		# HO_STUBS: guardd's job and the two daemons' own answers stood in for, as
		# a handover meets them (ho_stubs, below).
		[ -z "${HO_STUBS:-}" ] || ho_stubs
		if [ -n "${REL:-}" ]; then
			cmd_install --release "$REL" "$@"
		else
			cmd_install --from "${FROM:-$p}" "$@"
		fi
	) > "$here/out" 2>&1
	echo "$?"
}
make_payload "$p"
# guard is run once guardd answers.
cp "$runs" "$p/bin/guard"
codesign --force --sign - "$p/bin/guard" 2> /dev/null
sums "$p"
# Two further payloads, told apart from $p and each other only by the
# build after the plus sign in VERSION, which has no order, so a chain of
# upgrades can be told apart by which one ends up the version kept aside.
pv1="$here/pv1"
cp -R -p "$p" "$pv1"
printf '0.0.1+v1\n' > "$pv1/VERSION"
sums "$pv1"
pv2="$here/pv2"
cp -R -p "$p" "$pv2"
printf '0.0.1+v2\n' > "$pv2/VERSION"
sums "$pv2"
# --- A handover, whole, over stand-ins -------------------------------------
# An upgrade over a Guard in slot a whose daemon says it is the primary, with
# launchd's jobs, the two daemons' own answers (guard status --daemon) and the
# order to promote stood in for: each launchctl and kill the installer makes is
# written to calls.log, in order. HO_FAIL says where it goes wrong (load,
# notready, selftest, nopid, pidchange, lost, old-never-retires, watch); HO_TERM_AT where a TERM
# arrives (bootstrap-b, selftest-1, selftest-2, pause, kill, bootout-a, bootstrap-a); HO_OLD says the daemon in
# slot a is older than the handover, whose status says nothing of a role (ho_old_daemon).
# HO_VERDICTS_a and HO_VERDICTS_b are the self-test's verdicts of that slot's daemon,
# one a run and the last again and again; HO_ACTIVE is those of the active one.
ho_stubs() {
	ho="$fr/ho"
	daemon_plist="$fr/local.guard.guardd.a.plist"
	sleep() {
		echo "$1" >> "$ho/sleeps.log"
		[ "$1" != 2 ] || ho_term pause
	}
	ho_ready_s=2
	ho_swap_s=2
	watch_s=2
	ho_log() { echo "$*" >> "$ho/calls.log"; }
	# A TERM, once, where HO_TERM_AT says: the rollback it brings about is not stopped again.
	ho_term() {
		[ "${HO_TERM_AT:-}" = "$1" ] && [ ! -e "$ho/termed" ] || return 0
		: > "$ho/termed"
		exit 143
	}
	ho_guard() { echo "$ho/guard"; }
	write() {
		stage_write "$@"
		commit_write "$1"
		[ "$1" != "$(active_file)" ] || ho_log "active-slot $4"
	}
	launchctl() {
		case "$1" in
		bootstrap)
			case "$3" in
			*local.guard.guardd.*.plist)
				ho_label="$(basename "$3" .plist)"
				ho_slot="${ho_label##*.}"
				ho_log "bootstrap $ho_label"
				cp "$config" "$ho/config.$ho_slot"
				[ "${HO_FAIL:-}" != load ] || [ "$ho_slot" != b ] || return 5
				ho_prog="$(sed -n 's|.*<string>\(/[^<]*guardd\)</string>.*|\1|p' "$3" | head -n 1)"
				[ -f "$ho_prog" ] || return 5
				[ ! -f "$ho/loaded.$ho_label" ] || return 17
				ho_pid="$(cat "$ho/next-pid")"
				echo $((ho_pid + 1)) > "$ho/next-pid"
				echo "$ho_pid" > "$ho/loaded.$ho_label"
				if [ "$(tr -d '\n' < "$home/active-slot")" = "$ho_slot" ]; then
					echo primary > "$ho/role.$ho_slot"
				else
					echo shadow > "$ho/role.$ho_slot"
					[ "${HO_FAIL:-}" = notready ] || : > "$ho/ready.$ho_slot"
				fi
				ho_term "bootstrap-$ho_slot"
				return 0
				;;
			*) ho_log "bootstrap $3" ;;
			esac
			;;
		bootout)
			case "$2" in
			system/local.guard.guardd.*)
				ho_label="${2#system/}"
				ho_slot="${ho_label##*.}"
				ho_log "bootout $ho_label"
				[ -f "$ho/loaded.$ho_label" ] || return 3
				rm -f "$ho/loaded.$ho_label" "$ho/role.$ho_slot" "$ho/ready.$ho_slot"
				# HO_GONE: that slot's program is gone once its job is out.
				[ "${HO_GONE:-}" != "$ho_slot" ] || rm -f "$(slot_program "$ho_slot")"
				ho_term "bootout-$ho_slot"
				return 0
				;;
			*) ho_log "bootout $2" ;;
			esac
			;;
		print)
			case "$2" in
			system/local.guard.guardd.*)
				ho_label="${2#system/}"
				[ -f "$ho/loaded.$ho_label" ] || return 113
				ho_pid="$(cat "$ho/loaded.$ho_label")"
				if [ "${HO_FAIL:-}" = watch ] && [ "$ho_label" = local.guard.guardd.b ] && [ "$(cat "$ho/role.b" 2> /dev/null)" = primary ]; then
					ho_pid=$((ho_pid + 1))
				fi
				if [ "${HO_FAIL:-}" = pidchange ] && [ "$ho_label" = local.guard.guardd.b ]; then
					[ ! -e "$ho/read-once" ] || ho_pid=$((ho_pid + 1))
					: > "$ho/read-once"
				fi
				if [ "${HO_FAIL:-}" = nopid ] && [ "$ho_label" = local.guard.guardd.b ]; then
					printf 'system/%s = {\n}\n' "$ho_label"
					return 0
				fi
				printf 'system/%s = {\n\tpid = %s\n}\n' "$ho_label" "$ho_pid"
				return 0
				;;
			*) return 113 ;;
			esac
			;;
		kickstart) ho_log "kickstart $*" ;;
		esac
		stub_launchctl "$@"
	}
	kill() {
		[ "$1" = -USR1 ] || { command kill "$@"; return; }
		ho_log "kill -USR1 $2"
		for ho_f in "$ho"/loaded.local.guard.guardd.*; do
			[ "$(cat "$ho_f")" = "$2" ] || continue
			ho_target="${ho_f##*.}"
			[ "$(cat "$ho/role.$ho_target")" = shadow ] && [ -e "$ho/ready.$ho_target" ] || continue
			case "${HO_FAIL:-}" in
			lost) ;;
			old-never-retires) echo primary > "$ho/role.$ho_target" ;;
			*)
				echo primary > "$ho/role.$ho_target"
				ho_other="$(other_slot "$ho_target")"
				[ ! -f "$ho/role.$ho_other" ] || echo retired > "$ho/role.$ho_other"
				;;
			esac
		done
		ho_term kill
		return 0
	}
	self_test_passes() {
		ho_log "selftest ${stp_slot:-the active one}"
		stp_verdict=unknown
		stp_text=""
		ho_term "selftest-$(grep -c '^selftest ' "$ho/calls.log")"
		stp_text="words of run $(grep -c '^selftest ' "$ho/calls.log")"
		if [ -n "${stp_slot:-}" ] && [ "${HO_FAIL:-}" = selftest ] && [ "$stp_slot" = b ]; then
			stp_verdict=not_enforced
			return 1
		fi
		case "${stp_slot:-}" in
		a) ho_said="${HO_VERDICTS_a:-enforcing}" ;;
		b) ho_said="${HO_VERDICTS_b:-enforcing}" ;;
		*) ho_said="${HO_ACTIVE:-enforcing}" ;;
		esac
		ho_run="$(grep -c -x "selftest ${stp_slot:-the active one}" "$ho/calls.log")"
		stp_verdict=""
		for ho_v in $ho_said; do
			stp_verdict="$ho_v"
			ho_run=$((ho_run - 1))
			[ "$ho_run" -gt 0 ] || break
		done
		[ "$stp_verdict" = enforcing ]
	}
}
# A Guard installed in slot a: its job loaded as pid 1111 and its daemon the primary.
ho_root() {
	fresh_root
	ho="$fr/ho"
	mkdir -p "$fr/Guard/slots/a/$gd_app/Contents/MacOS" "$ho" "$fr/Logs"
	rm "$fr/Guard/bin/guardd"
	printf '#!/bin/sh\nexit 0\n' > "$fr/Guard/slots/a/$gd"
	chmod 755 "$fr/Guard/slots/a/$gd"
	echo 1111111111111111111111111111111111111111 > "$fr/Guard/slots/a/cdhash"
	printf 'a\n' > "$fr/Guard/active-slot"
	printf '<plist><string>%s</string></plist>\n' "$fr/Guard/slots/a/$gd" > "$fr/local.guard.guardd.a.plist"
	cat > "$ho/guard" << 'GUARD'
#!/bin/sh
ho="$(dirname "$0")"
case "$1 $2" in
"status --daemon")
	role="$(cat "$ho/role.$3" 2> /dev/null)" || exit 1
	case "$role" in
	primary) echo "Handover: primary, seeded." ;;
	shadow) if [ -e "$ho/ready.$3" ]; then echo "Handover: shadow, seeded, would take an order now."; else echo "Handover: shadow, not seeded, would not take an order yet."; fi ;;
	retired) echo "Handover: retired." ;;
	esac
	;;
esac
GUARD
	chmod 755 "$ho/guard"
	echo 2000 > "$ho/next-pid"
	echo 1111 > "$ho/loaded.local.guard.guardd.a"
	echo primary > "$ho/role.a"
	: > "$ho/calls.log"
	: > "$ho/sleeps.log"
}
# The same, with a daemon in slot a that says nothing of a role, as one older than the handover.
ho_old_daemon() {
	ho_root
	rm -f "$ho/role.a"
}
ho_calls() { cat "$fr/ho/calls.log"; }
# The line a call is on in calls.log, 0 if it never was.
ho_at() { grep -n -x -F "$1" "$fr/ho/calls.log" | head -n 1 | cut -d: -f1 | grep . || echo 0; }
ho_roles() { printf '%s,%s' "$(cat "$fr/ho/role.a" 2> /dev/null || echo -)" "$(cat "$fr/ho/role.b" 2> /dev/null || echo -)"; }
ho_active() { tr -d '\n' < "$fr/Guard/active-slot"; }
ho_primaries() { grep -l primary "$fr/ho"/role.* 2> /dev/null | wc -l | tr -d ' '; }

ho_root
s="$(HO_STUBS=1 fake_install --no-ssh-agent)"
c="$(ho_calls | grep -v '^bootout system/local.guard.\(broker\|analyse\)$' | tr '\n' '|')"
if [ "$s" = 0 ] && grep -q "nothing stopped enforcing: slot b took over after" "$here/out" && ! grep -q "nothing was enforcing for" "$here/out" \
	&& [ "$(ho_active)" = b ] && [ "$(ho_roles)" = -,primary ]; then
	ok "an upgrade over a daemon that can be handed over from hands over to slot b, and says nothing stopped enforcing"
else
	bad "the handover: status $s, roles $(ho_roles), $c, $(cat "$here/out")"
fi
if [ "$(ho_at 'bootstrap local.guard.guardd.b')" -gt 0 ] && [ "$(ho_at 'bootstrap local.guard.guardd.b')" -lt "$(ho_at 'selftest b')" ] \
	&& [ "$(ho_at 'selftest b')" -lt "$(ho_at 'kill -USR1 2000')" ] && [ "$(ho_at 'kill -USR1 2000')" -lt "$(ho_at 'active-slot b')" ] \
	&& [ "$(ho_at 'active-slot b')" -lt "$(ho_at 'bootout local.guard.guardd.a')" ] && [ "$(ho_at 'bootout local.guard.guardd.a')" -gt 0 ]; then
	ok "the handover's calls are in order: the new job, its self-test, the order, active-slot written, and only then the old job out"
else
	bad "the calls' order: $c"
fi
if [ "$(ho_at 'bootout local.guard.guardd.a')" -gt "$(ho_at 'active-slot b')" ] && [ "$(ho_at 'active-slot b')" -gt 0 ] && [ -f "$fr/Guard/slots/a/$gd" ] && [ ! -f "$fr/local.guard.guardd.a.plist" ] \
	&& diff -r "$fr/Guard/slots/b/$gd_app" "$p/$gd_app" > /dev/null && [ -s "$fr/Guard/slots/b/cdhash" ] && [ ! -e "$fr/Guard/previous" ]; then
	ok "the old job and its plist are gone, its program kept for a rollback while the upgrade runs, the new program and its identity are in slot b"
else
	bad "the slots after a handover: $(ls "$fr/Guard/slots/a" "$fr/Guard/slots/b" 2>&1 | tr '\n' ' ')"
fi
if ho_calls | grep -q '^bootout system/local.guard.broker$' && ho_calls | grep -q '^bootout system/local.guard.analyse$' \
	&& [ "$(ho_at 'bootout system/local.guard.broker')" -lt "$(ho_at 'bootstrap local.guard.guardd.b')" ]; then
	ok "the broker and the analyser are still stopped before the new daemon starts, as before the handover"
else
	bad "the other jobs: $c"
fi

# The notifier is stopped before the new daemon starts and started again after
# the handover, as the other jobs always were.
ho_root
s="$(GUI_UID="$(id -u)" HO_STUBS=1 fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ "$(ho_at "bootout gui/$(id -u)/local.guard.notify")" -gt 0 ] \
	&& [ "$(ho_at "bootout gui/$(id -u)/local.guard.notify")" -lt "$(ho_at 'bootstrap local.guard.guardd.b')" ] \
	&& [ "$(ho_at "bootstrap $fr/notify.plist")" -gt "$(ho_at 'active-slot b')" ] && [ "$(ho_at 'active-slot b')" -gt 0 ]; then
	ok "the notifier is stopped before the new daemon starts and started after the handover, as before"
else
	bad "the notifier through a handover: status $s, $(ho_calls | tr '\n' '|')"
fi

# Each step that can fail before the order, and the order not taken: the new
# job is taken away, the daemon in slot a is never stopped and keeps its pid,
# and the upgrade fails through the rollback.
ho_failed() {
	# $1 what HO_FAIL says, $2 the words the output must hold.
	ho_root
	s="$(HO_STUBS=1 HO_FAIL="$1" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	c="$(ho_calls | tr '\n' '|')"
	if [ "$s" = 4 ] && grep -q -F "$2" "$here/out" && [ "$(ho_at 'bootout local.guard.guardd.a')" = 0 ] && [ "$(cat "$fr/ho/loaded.local.guard.guardd.a")" = 1111 ] \
		&& [ ! -f "$fr/ho/loaded.local.guard.guardd.b" ] && [ ! -f "$fr/local.guard.guardd.b.plist" ] && [ ! -e "$fr/Guard/slots/b" ] \
		&& [ "$(ho_active)" = a ] && [ "$(ho_roles)" = primary,- ] && [ "$(ho_primaries)" = 1 ] && ! grep -q '^6\. Rotate' "$here/out"; then
		ok "$3, the upgrade fails at once, the new job is taken away and the daemon in slot a is never stopped, with its pid"
	else
		bad "$3: status $s, roles $(ho_roles), active $(ho_active), $c, $(cat "$here/out")"
	fi
}
ho_failed load "the job local.guard.guardd.b would not load" "a new job that will not load"
ho_failed notready "did not say it was seeded and ready to take an order" "a new daemon that never says it is seeded"
ho_failed selftest "was not shown to enforce: not_enforced" "a new daemon not shown to enforce"
ho_failed nopid "the pid of local.guard.guardd.b could not be read" "a job whose pid cannot be read"
ho_failed pidchange "is not the process the order was to go to" "a daemon whose pid has changed by the order"
ho_failed lost "did not take the order to promote" "an order that is not taken"
ho_failed old-never-retires "did not take the order to promote" "an old daemon that never retires"
if [ "$(ho_at 'kill -USR1 2000')" -gt 0 ] && [ "$(ho_at 'active-slot b')" = 0 ]; then
	ok "an order not taken leaves active-slot as it was"
else
	bad "an order not taken wrote active-slot: $c"
fi

# Whether the new daemon enforces could not be shown, as when a session ends the
# self-test's probe: run again a bounded number of times, and only for that.
ho_runs() { grep -c -x "selftest $1" "$fr/ho/calls.log"; }
ho_pauses() { grep -c -x 2 "$fr/ho/sleeps.log"; }
# Slot a's daemon never stopped, the only primary, with nothing of slot b's
# left and the earlier programs and configuration in place.
ho_old_stays() {
	[ "$(ho_at 'bootout local.guard.guardd.a')" = 0 ] && [ "$(cat "$fr/ho/loaded.local.guard.guardd.a")" = 1111 ] && ! ho_calls | grep -q '^kill -USR1' \
		&& [ "$(ho_active)" = a ] && [ "$(ho_roles)" = primary,- ] && [ ! -f "$fr/ho/loaded.local.guard.guardd.b" ] && [ ! -e "$fr/Guard/slots/b" ] \
		&& [ "$(cat "$fr/Guard/bin/guard")" = old ] && [ "$(cat "$fr/Guard/guardd.json")" = '{"version": 1}' ]
}
ho_root
s="$(HO_STUBS=1 HO_VERDICTS_b="unknown enforcing" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
c="$(ho_calls | tr '\n' '|')"
if [ "$s" = 0 ] && [ "$(ho_runs b)" = 2 ] && [ "$(ho_pauses)" = 1 ] && [ "$(ho_active)" = b ] && [ "$(ho_roles)" = -,primary ] \
	&& [ "$(grep -n -x 'selftest b' "$fr/ho/calls.log" | tail -n 1 | cut -d: -f1)" -lt "$(ho_at 'kill -USR1 2000')" ] \
	&& grep -q "nothing stopped enforcing: slot b took over after" "$here/out" && ! grep -q "whether it enforces could not be shown\|did not enforce" "$here/out"; then
	ok "a verdict not shown once and then enforcing: the self-test is run again and the handover completes"
else
	bad "unknown then enforcing: status $s, roles $(ho_roles), $c, $(cat "$here/out")"
fi
ho_root
s="$(HO_STUBS=1 HO_VERDICTS_b=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
c="$(ho_calls | tr '\n' '|')"
if [ "$(grep -c -x -F "   this run can take two minutes; until it ends the earlier version goes on protecting this Mac, and notifications are off" "$here/out")" = 2 ] \
	&& [ "$(grep -A1 'run again, 2 of 3$' "$here/out" | tail -n 1 | cut -c 1-33)" = "   this run can take two minutes;" ]; then
	ok "each further run is said with how long it can take, that the earlier version goes on protecting the Mac, and that notifications are off"
else
	bad "what is said of a further run: $(cat "$here/out")"
fi
if [ "$s" = 6 ] && [ "$(ho_runs b)" = 3 ] && [ "$(ho_pauses)" = 2 ] && ho_old_stays && [ ! -e "$fr/Guard/previous" ] \
	&& grep -q "^guard-setup: Guard 0.0.1+test did not take over: whether it enforces could not be shown, so .* is the one running, as pid " "$here/out" && ! grep -q "did not enforce" "$here/out"; then
	ok "a verdict never shown: three runs, then exit 6, the daemon in slot a never stopped, and the output says it could not be shown, not that the new one did not enforce"
else
	bad "unknown every time: status $s, $(ho_runs b) runs, roles $(ho_roles), $c, $(cat "$here/out")"
fi
ho_root
s="$(HO_STUBS=1 HO_VERDICTS_b=unknown HO_ACTIVE=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 6 ] && ho_old_stays && [ -d "$fr/Guard/previous" ] && grep -q "whether it enforces could not be shown, so .* and whether that one enforces could not be shown either" "$here/out" && ! grep -q "did not enforce" "$here/out"; then
	ok "a verdict shown of neither version: exit 6, the daemon in slot a never stopped, the copy kept aside, and both are said"
else
	bad "unknown of both: status $s, $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
fi
# The next upgrade, on the same root, hands over from what never stopped.
: > "$fr/ho/calls.log"
s="$(HO_STUBS=1 REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ "$(ho_active)" = b ] && [ "$(ho_roles)" = -,primary ] && grep -q "nothing stopped enforcing: slot b took over after" "$here/out" && [ ! -e "$fr/Guard/previous" ]; then
	ok "the upgrade after a verdict shown of neither version hands over"
else
	bad "the upgrade after unknown of both: status $s, $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
fi
# It goes back to what was installed when it began, a file added since included.
for ho_said_b in unknown not_enforced; do
	ho_root
	s="$(HO_STUBS=1 HO_VERDICTS_b="$ho_said_b" HO_ACTIVE=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	echo since > "$fr/Guard/bin/since"
	: > "$fr/ho/calls.log"
	s="$s,$(HO_STUBS=1 HO_VERDICTS_b=not_enforced REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	if [ "$s" = 6,4 ] && ho_old_stays && [ "$(cat "$fr/Guard/bin/since" 2> /dev/null)" = since ]; then
		ok "$ho_said_b and then nothing shown of the earlier version: the next upgrade, failing, goes back to what was installed when it began"
	else
		bad "the way back after $ho_said_b: status $s, $(ls "$fr/Guard/bin" | tr '\n' ' '), $(cat "$here/out")"
	fi
done
# The mark alone is not enough. An installer that does not know it leaves it
# where its own version, not shown to enforce, is the one installed; and a file
# may have changed since.
for ho_since in both unknown-exit program configuration; do
	ho_root
	s="$(HO_STUBS=1 HO_VERDICTS_b=unknown HO_ACTIVE=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	[ -f "$fr/Guard/previous/still-installed" ] || s="$s, not marked"
	case "$ho_since" in both | unknown-exit) : > "$fr/Guard/previous/unknown-exit" ;; esac
	case "$ho_since" in both | program) echo unshown > "$fr/Guard/bin/guard" ;; esac
	[ "$ho_since" != configuration ] || echo '{"version": 1, "since": true}' > "$fr/Guard/guardd.json"
	: > "$fr/ho/calls.log"
	s="$s,$(HO_STUBS=1 HO_ACTIVE="not_enforced enforcing" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	if [ "$s" = 6,4 ] && grep -q "stays the version to put back" "$here/out" && grep -q "handover: not used: the version kept aside is from an earlier upgrade, and may not be the one that runs" "$here/out" && ! grep -q "an earlier upgrade did not finish" "$here/out" \
		&& [ "$(cat "$fr/Guard/bin/guard")" = old ] && [ "$(cat "$fr/Guard/guardd.json")" = '{"version": 1}' ]; then
		ok "a copy marked as still installed, with $ho_since since: it stays, and is what a failed upgrade goes back to"
	else
		bad "a marked copy, $ho_since since: status $s, $(cat "$fr/Guard/bin/guard" "$fr/Guard/guardd.json"), $(cat "$here/out")"
	fi
done
# A program that did not go back, or a daemon that was started again, before the
# rollback (sleep, the pause between two self-tests) or in it, and the
# copy kept aside stays the way back.
for ho_tamper in 'put() { [ "$1" = "$previous/bin/guard" ] || cp -p "$1" "$2"; }' 'restore_codex_req() { echo changed > "$config"; }' 'restore_daemon_job() { echo changed >> "$(slot_program a)"; }' 'handover_settle() { use_slot a; echo 4444 > "$ho/loaded.local.guard.guardd.a"; }' \
	'sleep() { [ "$1" != 2 ] || echo 4444 > "$ho/loaded.local.guard.guardd.a"; }'; do
	ho_root
	s="$(HO_STUBS=1 HO_VERDICTS_b=unknown HO_ACTIVE=unknown TAMPER="$ho_tamper" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	[ "$(cat "$fr/Guard/previous/bin/guard")" = old ] || s="$s, no old copy"
	: > "$fr/ho/calls.log"
	s="$s,$(HO_STUBS=1 REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	if [ "$s" = 6,0 ] && grep -q "handover: not used: the version kept aside is from an earlier upgrade, and may not be the one that runs" "$here/out" && ! grep -q "an earlier upgrade did not finish" "$here/out" && grep -q "stays the version to put back" "$here/out"; then
		ok "nothing shown of either version, with ${ho_tamper%%(*} broken: the copy kept aside is not replaced"
	else
		bad "with ${ho_tamper%%(*} broken: status $s, $(cat "$here/out")"
	fi
done
ho_root
: > "$fr/ho/loaded.local.guard.guardd.a"
s="$(HO_STUBS=1 HO_VERDICTS_b=unknown HO_ACTIVE=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 6 ] && [ -d "$fr/Guard/previous" ] && [ ! -e "$fr/Guard/previous/still-installed" ]; then
	ok "an earlier daemon whose pid cannot be read is not taken for one that never stopped"
else
	bad "a pid that cannot be read: status $s, $(cat "$here/out")"
fi
ho_root
s="$(HO_STUBS=1 HO_VERDICTS_b=unknown HO_ACTIVE=not_enforced REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 5 ] && grep -q "whether Guard 0.0.1+test enforces could not be shown, so it did not take over, and .* does not enforce when put back" "$here/out" && ! grep -q "did not enforce" "$here/out"; then
	ok "a verdict not shown of the new version and an earlier one that does not enforce: exit 5, each said as it was found"
else
	bad "unknown, then the earlier one not enforcing: status $s, $(cat "$here/out")"
fi
for ho_said_b in "not_enforced enforcing" "unknown not_enforced enforcing"; do
	ho_root
	s="$(HO_STUBS=1 HO_VERDICTS_b="$ho_said_b" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	ho_want=1
	[ "$ho_said_b" = "not_enforced enforcing" ] || ho_want=2
	if [ "$s" = 4 ] && [ "$(ho_runs b)" = "$ho_want" ] && ho_old_stays && grep -q "^guard-setup: Guard 0.0.1+test did not enforce, so .* is back and running as pid " "$here/out" \
		&& ! grep -q "whether it enforces could not be shown" "$here/out"; then
		ok "the verdicts $ho_said_b: not_enforced is final, never run again, and rolls back with exit 4"
	else
		bad "the verdicts $ho_said_b: status $s, $(ho_runs b) runs, $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
	fi
done
# The rollback asks again of the earlier version while nothing is shown of it.
for ho_case in "unknown enforcing|4|2" "unknown unknown enforcing|4|3" "unknown|6|3" "not_enforced enforcing|5|1" "unknown not_enforced enforcing|5|2"; do
	ho_root
	ho_want="${ho_case#*|}"
	s="$(HO_STUBS=1 HO_VERDICTS_b=not_enforced HO_ACTIVE="${ho_case%%|*}" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	if [ "$s" = "${ho_want%|*}" ] && [ "$(ho_runs 'the active one')" = "${ho_want#*|}" ] && [ "$(ho_pauses)" = $((${ho_want#*|} - 1)) ] && ho_old_stays \
		&& [ "$(grep -c "enforces was not shown; the self-test is run again, [23] of 3, which can take two minutes$" "$here/out")" = $((${ho_want#*|} - 1)) ]; then
		ok "the rollback's own check of the earlier version, $ho_case: exit ${ho_want%|*} after ${ho_want#*|} runs"
	else
		bad "the rollback's check, $ho_case: status $s, $(ho_runs 'the active one') runs, $(ho_pauses) pauses, $(cat "$here/out")"
	fi
done

# What the last self-test said is in the last lines, of the new version's own
# and not of the earlier one's after it, and only where nothing was shown.
ho_says() { tail -n 2 "$here/out" | head -n 1; }
for ho_case in "enforcing|6" "unknown|6" "not_enforced|5"; do
	ho_root
	s="$(HO_STUBS=1 HO_VERDICTS_b=unknown HO_ACTIVE="${ho_case%|*}" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	if [ "$s" = "${ho_case#*|}" ] && [ "$(ho_says)" = "guard-setup: the last self-test of Guard 0.0.1+test said: words of run 3" ]; then
		ok "a verdict never shown, the earlier version $ho_case: the last lines hold what the new version's last self-test said"
	else
		bad "what the last self-test said, the earlier version $ho_case: status $s, $(tail -n 3 "$here/out")"
	fi
done
ho_root
s="$(HO_STUBS=1 HO_VERDICTS_b=not_enforced REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 4 ] && ! grep -q "the last self-test of" "$here/out"; then
	ok "a new version shown not to enforce is told in the words it always was"
else
	bad "the last self-test's words for not_enforced: status $s, $(tail -n 3 "$here/out")"
fi
r="$(
	. "$lib"
	version=N
	rb_last="$(printf 'one\nguard-setup: two\033[2J')\\033[2J\\nthree$(printf '%0400d' 0)"
	say_last 2>&1
)"
if [ "$(printf '%s\n' "$r" | wc -l | tr -d ' ')" = 1 ] && [ "${#r}" -le 360 ] && printf '%s' "$r" | grep -q '^guard-setup: the last self-test of Guard N said: one?guard-setup: two?\[2J\\033\[2J\\nthree0'; then
	ok "a self-test's words are one line, bounded, with no control character"
else
	bad "a self-test's words with control characters: $r"
fi

# What keep_previous keeps, over an install with one of everything: nothing is
# read or written outside a folder of the case's own.
kp_root() {
	kp="$(mktemp -d "$here/kept.XXXXXX")"
	mkdir -p "$kp/Guard/bin" "$kp/Guard/slots/a/$gd_app/Contents/MacOS" "$kp/codex" "$kp/Guard.app/Contents"
	KEPT_FIRST=:
	for kp_f in Guard/bin/guard Guard/guardd.json Guard/manifest.txt Guard/slots/a/guardd "Guard/slots/a/$gd" "Guard/slots/a/$gd_app/Contents/Info.plist" Guard/slots/a/cdhash Guard.app/Contents/Info.plist notify.plist; do echo kept > "$kp/$kp_f"; done
	echo a > "$kp/Guard/active-slot"
	kept codex_req_text PreToolUse PostToolUse > "$kp/codex/requirements.toml"
}
kept() {
	(
		. "$lib"
		home="$kp/Guard" bin="$kp/Guard/bin" config="$kp/Guard/guardd.json" manifest="$kp/Guard/manifest.txt" previous="$kp/Guard/previous" slot=a
		daemon_plist="$kp/guardd.plist" agent_plist="$kp/notify.plist" app_plist="$kp/menu.plist" dropin="$kp/50-guard.json"
		ssh_agent_plist="$kp/proxy.plist" ssh_keys_plist="$kp/keys.plist" broker_plist="$kp/broker.plist" broker_rotate_conf="$kp/broker.conf" broker_config="$kp/Guard/broker.json"
		app_dir="$kp/Guard.app" codex_req="$kp/codex/requirements.toml"
		eval "$KEPT_FIRST"
		"$@"
	)
}
for f in Guard/bin/guard Guard/guardd.json Guard/manifest.txt Guard/active-slot Guard/slots/a/guardd "Guard/slots/a/$gd" "Guard/slots/a/$gd_app/Contents/Info.plist" Guard/slots/a/cdhash codex/requirements.toml Guard.app/Contents/Info.plist notify.plist; do
	kp_root
	kept keep_previous > /dev/null
	kept all_as_kept && kp_said=same || kp_said=differs
	echo changed >> "$kp/$f"
	kept all_as_kept && kp_said="$kp_said,same" || kp_said="$kp_said,differs"
	[ "$kp_said" = same,differs ] && ok "what is kept aside is what is installed, until $f changes" || bad "$f changed since it was kept: $kp_said"
done
# Stopped at each step of taking a marked copy's place: the copy is whole or
# absent, and what is installed is as it was.
for kp_stop in 'rm() { case "$*" in *"/previous") command rm -f "$previous/guardd.json"; exit 143 ;; *) command rm "$@" ;; esac; }' \
	'mv() { exit 143; }' 'mv() { case "$1" in *"/previous") command mv "$@" ;; *) exit 143 ;; esac; }' 'mv() { case "$1" in *"/before") exit 143 ;; *) command mv "$@" ;; esac; }' :; do
	kp_root
	kept keep_previous > /dev/null
	touch "$kp/Guard/previous/still-installed"
	KEPT_FIRST="$kp_stop"
	kept keep_previous > /dev/null 2>&1
	KEPT_FIRST=:
	kp_said=absent
	if [ -e "$kp/Guard/previous" ]; then
		kept all_as_kept && [ -f "$kp/Guard/previous/guardd.json" ] && [ -f "$kp/Guard/previous/slot-cdhash" ] && [ -f "$kp/Guard/previous/Guard.app/Contents/Info.plist" ] && kp_said=whole || kp_said=partial
	fi
	kept keep_previous > /dev/null 2>&1
	kept keep_previous > /dev/null 2>&1
	if [ "$kp_said" != partial ] && [ "$(cat "$kp/Guard/bin/guard" "$kp/Guard/guardd.json" | sort -u)" = kept ] && kept all_as_kept && [ -f "$kp/Guard/previous/guardd.json" ]; then
		ok "a copy taking the place of a marked one, stopped at ${kp_stop%%(*}: $kp_said, and there after the next upgrade begins"
	else
		bad "a copy taking the place of a marked one, stopped at $kp_stop: $kp_said, $(ls "$kp/Guard" "$kp/Guard/previous" 2>&1 | tr '\n' ' ')"
	fi
done
[ -d "$kp/Guard/previous" ] && [ ! -e "$kp/Guard/previous/still-installed" ] && [ ! -e "$kp/Guard/previous/before" ] && [ -f "$kp/Guard/previous.new/still-installed" ] \
	&& ok "the new copy has no mark, and the old one is out of its way" || bad "the copy that took a marked one's place: $(ls "$kp/Guard" "$kp/Guard/previous" 2>&1 | tr '\n' ' ')"
touch "$kp/Guard/previous/still-installed"
kept keep_previous > /dev/null
[ -d "$kp/Guard/previous" ] && [ ! -e "$kp/Guard/previous/before" ] && [ ! -e "$kp/Guard/previous.new/before" ] && ok "a third takes its place in the same way, with no more left than one" || bad "a third copy: $(ls "$kp/Guard/previous" "$kp/Guard/previous.new" 2>&1 | tr '\n' ' ')"

kp_root
kept keep_previous > /dev/null
KEPT_FIRST='mv() { exit 143; }'
kept drop_previous
KEPT_FIRST=:
kept all_as_kept && [ -f "$kp/Guard/previous/guardd.json" ] && [ ! -e "$kp/Guard/previous.done" ] && ok "the version kept aside, its removal stopped before the rename: still whole" \
	|| bad "a removal stopped before the rename: $(ls "$kp/Guard" "$kp/Guard/previous" 2>&1 | tr '\n' ' ')"
for kp_done in link folder; do
	kp_root
	kept keep_previous > /dev/null
	mkdir "$kp/away"
	echo keep > "$kp/away/x"
	if [ "$kp_done" = link ]; then
		ln -s "$kp/away" "$kp/Guard/previous.done"
	else
		mkdir "$kp/Guard/previous.done"
		echo left > "$kp/Guard/previous.done/guardd.json"
	fi
	kept drop_previous
	s=$?
	if [ "$s" = 0 ] && [ ! -e "$kp/Guard/previous" ] && [ ! -e "$kp/Guard/previous.done" ] && [ ! -L "$kp/Guard/previous.done" ] && [ "$(ls "$kp/away")" = x ]; then
		ok "a $kp_done already under the name a removed version is given: both go, and nothing is put or removed elsewhere"
	else
		bad "a $kp_done named previous.done at a removal: status $s, $(ls "$kp/Guard" "$kp/away" 2>&1 | tr '\n' ' ')"
	fi
done
# True if everything named is inside this test's own folder, by where the folder
# it is in really is, links and .. followed. What is in no folder there is no
# matter: nothing can be removed from it.
cut_inside() {
	case "$here" in /*/guard-setup-test.??????) ;; *) return 1 ;; esac
	ci_here="$(cd -P "$here" && pwd -P)" || return 1
	for ci_p; do
		case "$ci_p" in -*) continue ;; /*) ;; *) return 1 ;; esac
		case "${ci_p##*/}" in '' | . | ..) return 1 ;; esac
		[ -e "${ci_p%/*}/" ] || continue
		ci_dir="$(cd -P "${ci_p%/*}/" && pwd -P)" || return 1
		case "$ci_dir/" in "$ci_here"/*) ;; *) return 1 ;; esac
	done
}
# Stands in, for the rest of an install, for a kill part way through removing
# the version kept aside: one file of it goes, and the install ends there. The
# installer's other removals go on only inside this test's folder, where its
# temporary files are made too; any other is refused and noted. What the
# installer would remove with all it holds is moved aside into a new folder of
# this test's and left there, never deleted.
cut_short() {
	mktemp() {
		if [ "$1" = -d ]; then command mktemp -d "$here/cut.XXXXXX"; else command mktemp "$here/cut.XXXXXX"; fi
	}
	rm() {
		cut_inside "$@" || { echo "$*" >> "$here/cut-outside"; return 1; }
		case "$*" in
		"-rf $previous" | "-rf $previous.done")
			command rm -f "$2/guardd.json"
			trap - EXIT
			exit 137
			;;
		esac
		gn_tree=no
		for gn_p; do
			case "$gn_p" in -*[rR]*) gn_tree=yes ;; esac
		done
		if [ "$gn_tree" = no ]; then
			command rm "$@"
			return
		fi
		for gn_p; do
			case "$gn_p" in -*) continue ;; esac
			[ -e "$gn_p" ] || [ -L "$gn_p" ] || continue
			gn_to="$(command mktemp -d "$here/gone.XXXXXX")" || return 1
			command mv "$gn_p" "$gn_to/" || return 1
		done
	}
}
# At each place that removes it, no part of it is left where a rollback reads,
# and the next install clears what is left.
for cut_at in "an upgrade" "a rollback" "a stop before anything changed"; do
	fresh_root
	case "$cut_at" in
	"an upgrade") s="$(TAMPER=cut_short fake_install --no-ssh-agent)" ;;
	"a rollback") s="$(TAMPER=cut_short SELF_TEST_FAIL=once REAL_ROLL_BACK=yes fake_install --no-ssh-agent)" ;;
	*) s="$(TAMPER=cut_short TERM_AT=guard-setup fake_install --no-ssh-agent)" ;;
	esac
	cut_left="$(cd "$fr/Guard" && printf '%s ' previous*)"
	[ -d "$fr/Guard/previous.done/bin" ] && [ ! -e "$fr/Guard/previous.done/guardd.json" ] || s="$s, not in part"
	[ ! -e "$here/cut-outside" ] || s="$s, outside: $(cat "$here/cut-outside")"
	s="$s,$(fake_install --no-ssh-agent)"
	if [ "$s" = 137,0 ] && [ "$cut_left" = "previous.done " ] && [ ! -e "$fr/Guard/previous" ] && [ ! -e "$fr/Guard/previous.done" ] \
		&& grep -qxF "   removed $fr/Guard/previous.done, left by an install that did not finish" "$here/out" && ! grep -q "stays the version to put back" "$here/out"; then
		ok "$cut_at killed while it removes the version kept aside: no part of it is left to put back, and the next install clears the rest"
	else
		bad "$cut_at killed in that removal: status $s, left $cut_left, $(cat "$here/out")"
	fi
done

# A link's .. is the folder above what it leads to, not above the link.
mkdir -p "$here/cut-real/in" "$here/cut-link"
ln -s / "$here/cut-link/out"
ln -s "$here/cut-real/in" "$here/cut-link/in"
if cut_inside "$here/cut-link/in/../x" && ! cut_inside "$here/cut-link/out/../x"; then
	ok "a removal is let on inside this test's folder, and never by way of a link that leads out of it"
else
	bad "a path by way of a link is judged by its words, not by where it leads"
fi
# A copy that cannot be set aside stays whole, and an upgrade that worked is
# not said to have failed for it.
cannot_set_aside() {
	mv() {
		case "$*" in *"/previous.done") return 1 ;; *) command mv "$@" ;; esac
	}
}
fresh_root
s="$(TAMPER=cannot_set_aside fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ -f "$fr/Guard/previous/guardd.json" ] && [ ! -e "$fr/Guard/previous.done" ] \
	&& grep -q "^   NOTE: the earlier version kept aside could not be removed; Guard .* is running all the same$" "$here/out" && grep -q "is installed and running as pid" "$here/out"; then
	ok "an upgrade whose earlier version cannot be removed ends well, says so, and leaves that version whole"
else
	bad "an upgrade whose earlier version cannot be removed: status $s, $(ls "$fr/Guard"), $(cat "$here/out")"
fi

# Stopped while the new daemon is being shown: nothing was shown of it, and the
# self-test after it is of the earlier daemon, never of the slot taken away.
for ho_case in "selftest-1 1" "pause 1" "selftest-2 2"; do
	ho_root
	s="$(HO_STUBS=1 HO_TERM_AT="${ho_case% *}" HO_VERDICTS_b=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	if [ "$s" = 6 ] && [ -e "$fr/ho/termed" ] && ho_old_stays && [ "$(ho_runs b)" = "${ho_case#* }" ] && [ "$(ho_runs 'the active one')" = 1 ] && [ ! -e "$fr/Guard/previous" ] \
		&& grep -q "^guard-setup: Guard 0.0.1+test did not take over: whether it enforces could not be shown, so .* is the one running, as pid [0-9]*$" "$here/out" && ! grep -q "did not enforce" "$here/out"; then
		ok "a stop signal at ${ho_case% *} of the new daemon's self-test: exit 6, not told as not enforcing, and the earlier daemon is the one tested after it"
	else
		bad "a stop at ${ho_case% *}: status $s, $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
	fi
done
ho_root
s="$(HO_STUBS=1 HO_TERM_AT=kill HO_VERDICTS_b="unknown enforcing" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 4 ] && ! grep -q "could not be shown" "$here/out"; then
	ok "a stop signal once the new daemon was shown to enforce does not say that it could not be shown"
else
	bad "a stop after a verdict of enforcing: status $s, $(cat "$here/out")"
fi
ho_root
s="$(HO_STUBS=1 HO_FAIL=watch HO_VERDICTS_a="unknown enforcing" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 4 ] && [ "$(ho_runs a)" = 2 ] && [ "$(ho_active)" = a ] && [ "$(ho_roles)" = primary,- ] && grep -q "did not enforce, so" "$here/out" \
	&& grep -q "until it ends the version being replaced goes on running$" "$here/out" && ! grep -q "the earlier version goes on protecting\|notifications are off" "$here/out"; then
	ok "handing back to the old daemon runs its self-test again too when the verdict is not shown"
else
	bad "a hand back with a verdict not shown once: status $s, roles $(ho_roles), $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
fi
ho_root
s="$(HO_STUBS=1 HO_FAIL=watch HO_VERDICTS_a=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
if [ "$s" = 5 ] && [ "$(ho_runs a)" = 3 ] && [ "$(ho_active)" = b ] && [ "$(ho_roles)" = -,primary ] && grep -q "could not be handed back from" "$here/out"; then
	ok "an old daemon never shown to enforce is not handed back to: exit 5, and the new one stays the one that runs"
else
	bad "a hand back with a verdict never shown: status $s, roles $(ho_roles), $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
fi

# A new daemon that ends after it has taken over, within the watch window, is
# handed back from, with the old program kept for it.
ho_root
s="$(HO_STUBS=1 HO_FAIL=watch REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
c="$(ho_calls | tr '\n' '|')"
if [ "$s" = 4 ] && grep -q "launchd started it again" "$here/out" && grep -q "handing back to slot a" "$here/out" && [ "$(ho_active)" = a ] && [ "$(ho_primaries)" = 1 ] \
	&& [ "$(cat "$fr/ho/role.a")" = primary ] && [ ! -f "$fr/ho/loaded.local.guard.guardd.b" ] && [ ! -e "$fr/Guard/slots/b" ] \
	&& [ "$(ho_at 'active-slot b')" -lt "$(ho_at 'active-slot a')" ] && [ "$(ho_at 'active-slot a')" -gt 0 ] \
	&& [ "$(grep '^boot[a-z]* local.guard.guardd.a$' "$fr/ho/calls.log" | tr '\n' '|')" = "bootout local.guard.guardd.a|bootstrap local.guard.guardd.a|" ] \
	&& [ "$(cat "$fr/ho/config.a")" = '{"version": 1}' ] && [ "$(cat "$fr/ho/config.b")" != '{"version": 1}' ] && [ "$(cat "$fr/Guard/guardd.json")" = '{"version": 1}' ]; then
	ok "a new daemon that ends within the watch window is handed back from: slot a is started once, on its own configuration, and is the primary again, and the failed one's job and files are gone"
else
	bad "the reverse handover: status $s, roles $(ho_roles), active $(ho_active), $c, $(cat "$here/out")"
fi
# The old program gone: the reverse cannot be made, and the state is named.
ho_root
s="$(HO_STUBS=1 HO_FAIL=watch REAL_ROLL_BACK=yes HO_GONE=a fake_install --no-ssh-agent)"
c="$(ho_calls | tr '\n' '|')"
if [ "$s" = 5 ] && grep -q "could not be handed back from" "$here/out" && [ "$(ho_active)" = b ] && [ "$(ho_primaries)" = 1 ] && [ "$(cat "$fr/ho/role.b")" = primary ] \
	&& cmp -s "$fr/Guard/guardd.json" "$fr/ho/config.b"; then
	ok "with the old program gone the reverse cannot be made: exit 5, the new daemon stays the one that runs, on its own configuration, and active-slot names it"
else
	bad "the reverse with no old program: status $s, roles $(ho_roles), active $(ho_active), $c, $(cat "$here/out")"
fi

# A stop signal at each step leaves exactly one primary, and the rollback
# makes it the old daemon.
for ho_at_step in bootstrap-b kill bootout-a; do
	ho_root
	s="$(HO_STUBS=1 HO_TERM_AT="$ho_at_step" REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	c="$(ho_calls | tr '\n' '|')"
	if [ "$s" = 4 ] && [ "$(ho_primaries)" = 1 ] && [ "$(cat "$fr/ho/role.a")" = primary ] && [ "$(ho_active)" = a ] && [ ! -f "$fr/ho/loaded.local.guard.guardd.b" ] && [ ! -e "$fr/local.guard.guardd.b.plist" ]; then
		ok "a stop signal after $ho_at_step leaves one primary, the old daemon, and no job in slot b"
	else
		bad "a stop after $ho_at_step: status $s, roles $(ho_roles), active $(ho_active), $c, $(cat "$here/out")"
	fi
done

# Where a handover is not made, the stop and start are as before, and the
# output says so and says the gap.
ho_fell_back() {
	if [ "$s" = 0 ] && grep -q "$2" "$here/out" && grep -q "nothing was enforcing for" "$here/out" && ! grep -q "nothing stopped enforcing" "$here/out" \
		&& [ "$(ho_at 'bootout local.guard.guardd.a')" -gt 0 ] && [ "$(ho_at 'kill -USR1 2000')" = 0 ] && [ "$(ho_active)" = a ]; then
		ok "$1: the stop and start are used, and the output says why and the gap"
	else
		bad "$1: status $s, $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
	fi
}
ho_old_daemon
s="$(HO_STUBS=1 fake_install --no-ssh-agent)"
ho_fell_back "a daemon older than the handover" "handover: not used: the daemon in slot a does not say it is the primary"
ho_root
s="$(HO_STUBS=1 fake_install --no-ssh-agent --handover off)"
ho_fell_back "--handover off" "handover: not used: --handover off asks for the stop and start"
ho_root
rm -f "$fr/Guard/active-slot"
s="$(HO_STUBS=1 fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && grep -q "handover: not used: no slot is active" "$here/out" && grep -q "nothing was enforcing for" "$here/out" && [ "$(ho_at 'kill -USR1 2000')" = 0 ]; then
	ok "a Guard with no active-slot, installed before slots, is stopped and started as before"
else
	bad "no active-slot: status $s, $(cat "$here/out")"
fi
ho_root
echo 3333 > "$fr/ho/loaded.local.guard.guardd.b"
echo shadow > "$fr/ho/role.b"
s="$(HO_STUBS=1 fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && grep -q "handover: not used: the job local.guard.guardd.b is loaded, so slot b is not free" "$here/out" && [ "$(ho_at 'kill -USR1 2000')" = 0 ]; then
	ok "a slot whose job is loaded is not free, so the stop and start are used"
else
	bad "a slot not free: status $s, $(cat "$here/out")"
fi
ho_root
rm -r "$fr/Guard/bin" "$fr/Guard/slots" "$fr/Guard/active-slot" "$fr/Guard/guardd.json" "$fr/local.guard.guardd.a.plist" "$fr/ho/loaded.local.guard.guardd.a" "$fr/ho/role.a"
s="$(HO_STUBS=1 fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && ! grep -q "handover:" "$here/out" && grep -q "is installed and running" "$here/out" && [ "$(ho_active)" = a ]; then
	ok "a first install says nothing of a handover and installs as before"
else
	bad "a first install: status $s, $(cat "$here/out")"
fi
ho_root
s="$(HO_STUBS=1 fake_install --no-ssh-agent --handover maybe)"
if [ "$s" != 0 ] && grep -q "unknown option\|--handover is auto or off" "$here/out" && [ "$(ho_at 'bootstrap local.guard.guardd.b')" = 0 ]; then
	ok "--handover takes auto or off alone, and anything else changes nothing"
else
	bad "--handover maybe: status $s, $(cat "$here/out")"
fi

# The remote switch, on by default, is in the first configuration of a handover,
# since writing it last restarts the daemon, which is a gap; with the stop and
# start it is last, as before.
ho_root
s="$(HO_STUBS=1 fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && grep -q '"remote": "told"' "$fr/Guard/guardd.json" && ! ho_calls | grep -q '^kickstart' && grep -q "written with the first configuration" "$here/out"; then
	ok "with a handover the remote switch is in the first configuration and no restart reads it later"
else
	bad "the remote switch with a handover: status $s, $(ho_calls | tr '\n' '|'), $(cat "$here/out")"
fi
ho_root
s="$(HO_STUBS=1 fake_install --no-ssh-agent --handover off)"
if [ "$s" = 0 ] && grep -q '"remote": "told"' "$fr/Guard/guardd.json" && grep -q "kickstart" "$fr/launchctl.log" && grep -q "written as the install's last step" "$here/out"; then
	ok "with the stop and start the remote switch is still written last, and a restart reads it"
else
	bad "the remote switch without a handover: status $s, $(cat "$here/out")"
fi

# What the installer reads of a daemon: a role word from the one line, a shadow
# ready only on the whole of its words, nothing from any other line or reading.
ho_root
printf '%s\n' 'Guard is running and enforcing (guardd pid 1, since x, run y).' 'Handover: primary, seeded.' 'Self-protection: on.' > "$fr/ho/says"
ho_read() (
	. "$lib"
	ho_guard() { echo "$fr/ho/say"; }
	printf '#!/bin/sh\ncat "%s"\n' "$fr/ho/says" > "$fr/ho/say"
	chmod 755 "$fr/ho/say"
	"$@"
)
r="$(ho_read slot_role a)"
[ "$r" = primary ] && ok "a role is the word of the Handover line" || bad "slot_role: $r"
for line in 'Handover: shadow, seeded, would take an order now.' 'Handover: shadow, not seeded, would take an order now.' 'Handover: shadow, seeded, would not take an order yet.' 'Handover: promoted, seeded.' 'Handover:primary, seeded.' 'handover: primary, seeded.'; do
	printf '%s\n' "$line" > "$fr/ho/says"
	r="$(ho_read slot_role b)"
	if ho_read slot_ready b; then rd=ready; else rd=not; fi
	case "$line" in
	'Handover: shadow, seeded, would take an order now.') want=shadow:ready ;;
	'Handover: shadow, not seeded, would take an order now.') want=shadow:not ;;
	'Handover: shadow, seeded, would not take an order yet.') want=shadow:not ;;
	'Handover: promoted, seeded.') want=promoted:not ;;
	*) want=none:not ;;
	esac
	[ "$r:$rd" = "$want" ] && ok "the installer reads \"$line\" as $want" || bad "the installer read \"$line\" as $r:$rd, not $want"
done
: > "$fr/ho/says"
r="$(ho_read slot_role b)"
[ "$r" = none ] && ok "a daemon that says nothing has no role" || bad "an empty status: $r"

# HO_ONLY=1 runs only what is above and the handover's own, which a mutant of
# the installer's handover is run against.
[ -z "${HO_ONLY:-}" ] || {
	if [ "$fails" -eq 0 ]; then echo "guard-setup tests: every check passed"; else echo "guard-setup tests: $fails failed"; exit 1; fi
	exit 0
}

fresh_root
s="$(fake_install)"
if [ "$s" = 0 ] && diff -r "$fr/Guard/slots/a/$gd_app" "$p/$gd_app" > /dev/null && [ ! -e "$fr/Guard/bin/guardd" ] && cmp -s "$fr/Guard/bin/guard-setup" "$p/bin/guard-setup" \
	&& [ -x "$fr/Applications/Guard.app/Contents/MacOS/Guard" ] && [ ! -e "$fr/Guard/previous" ] \
	&& [ -z "$(cd "$fr/Guard" && find . -name 'staging.*' -o -name '*.new')" ] && grep -q "is installed and running" "$here/out"; then
	ok "an upgrade whose payload is untouched installs it whole, and leaves no staging folder"
else
	bad "an untouched upgrade: status $s, $(cat "$here/out")"
fi
# The gap an upgrade reports: said as before and with the instant the self-test
# passed, with the install's own timing lines, the manifest listing the sums
# the payload was checked against, and the control socket asked for by itself.
if grep -q "^   nothing was enforcing for [0-9.]* s while one guardd replaced the other$" "$here/out" \
	&& grep -q "^   the self-test passed [0-9.]* s after the earlier guardd was stopped$" "$here/out"; then
	ok "an upgrade says its gap in the words the check reads, and when the self-test passed"
else
	bad "the gap lines: $(grep -E 'nothing was enforcing|self-test passed' "$here/out" | tr '\n' '|')"
fi
gt_marks="$(grep -c '^   timing: .* at +[0-9.]* s$' "$here/out")"
if [ "$gt_marks" -ge 8 ] && grep -q "timing: the earlier guardd and the rest stopped at +" "$here/out" && grep -q "timing: the manifest written at +" "$here/out"; then
	ok "an upgrade stamps each step inside the gap with its time since the earlier guardd was stopped ($gt_marks stamps)"
else
	bad "an upgrade's stamps: $gt_marks, $(grep 'timing:' "$here/out" | head -n 3 | tr '\n' '|')"
fi
gt_bad=0
while read -r gt_sum gt_file; do
	[ "$gt_sum" = Guard ] && continue
	[ "$(shasum -a 256 "$gt_file" | cut -c 1-64)" = "$gt_sum" ] || gt_bad=$((gt_bad + 1))
done < "$fr/Guard/manifest.txt"
gt_ours="$(sed -n "s|^[0-9a-f]\{64\}  $fr/Guard/slots/a/$gd_app/||p" "$fr/Guard/manifest.txt" | tr '\n' ' ')"
if [ "$gt_bad" = 0 ] && [ "$gt_ours" = "Contents/Info.plist Contents/MacOS/guardd Contents/_CodeSignature/CodeResources " ] && grep -q "/Contents/MacOS/Guard\$" "$fr/Guard/manifest.txt" \
	&& [ "$(grep -c '  ' "$fr/Guard/manifest.txt")" -ge 8 ]; then
	ok "the manifest an upgrade writes lists every program, each file of guardd's bundle and the app, each with the sum of the file there"
else
	bad "the manifest: $gt_bad lines differ from their files, $(wc -l < "$fr/Guard/manifest.txt") lines"
fi
# listed_sum takes the sum from the checked sums, not from the file, and reads
# the file only where the checked sums name none.
gt_r="$(
	. "$lib"
	printf 'x\n' > "$here/gt-file"
	checked_sums="$(printf '%s  bin/known\n' "$(printf '%064d' 7)")"
	listed_sum "$here/gt-file" bin/known
	listed_sum "$here/gt-file" bin/unknown
)"
gt_real="$(shasum -a 256 "$here/gt-file" | cut -c 1-64)"
if [ "$gt_r" = "$(printf '%s  %s\n%s  %s\n' "$(printf '%064d' 7)" "$here/gt-file" "$gt_real" "$here/gt-file")" ]; then
	ok "listed_sum gives the checked sum of a name, and the file's own where none is checked"
else
	bad "listed_sum said: $gt_r"
fi
# answering asks the control socket alone, with a short status, a fifth of a
# second apart, and says so when told to time itself; it gives up by the clock.
gt_bin="$here/gt-bin"
mkdir -p "$gt_bin"
cat > "$gt_bin/guard" << 'GUARD'
#!/bin/sh
echo "${GUARD_CHANNEL:-none} $*" >> "$GT_LOG"
n=$(cat "$GT_COUNT" 2> /dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$GT_COUNT"
[ "$n" -ge "$GT_ANSWER_AT" ]
GUARD
chmod 755 "$gt_bin/guard"
rm -f "$here/gt-log" "$here/gt-count"
gt_t0="$(/usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f\n", time')"
gt_out="$(
	. "$lib"
	bin="$gt_bin"
	upgrading=yes
	stop_started="$(now)"
	GT_LOG="$here/gt-log" GT_COUNT="$here/gt-count" GT_ANSWER_AT=6 answering timed
	echo "status $?"
)"
gt_t1="$(/usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f\n", time')"
gt_took="$(awk -v a="$gt_t0" -v b="$gt_t1" 'BEGIN { printf "%.2f", b - a }')"
gt_lines="$(wc -l < "$here/gt-log" | tr -d ' ')"
if [ "$gt_lines" = 6 ] && [ "$(sort -u "$here/gt-log")" = "socket status --json" ] && printf '%s\n' "$gt_out" | grep -q '^status 0$' \
	&& printf '%s\n' "$gt_out" | grep -q "timing: the control socket answered the 6th ask" \
	&& awk -v t="$gt_took" 'BEGIN { exit !(t >= 0.9 && t < 2.5) }'; then
	ok "answering asks the control socket alone for a short status, a fifth of a second apart (6 asks in ${gt_took} s)"
else
	bad "answering: $gt_lines asks, $(sort -u "$here/gt-log" | tr '\n' '|'), ${gt_took} s, $gt_out"
fi
rm -f "$here/gt-log" "$here/gt-count"
gt_out="$(
	. "$lib"
	bin="$gt_bin"
	upgrading=no
	date() { n=$(cat "$here/gt-clock" 2> /dev/null || echo 1000); echo $((n + 12)) > "$here/gt-clock"; echo "$n"; }
	sleep() { echo "$*" >> "$here/gt-sleeps"; }
	rm -f "$here/gt-clock" "$here/gt-sleeps"
	if GT_LOG="$here/gt-log" GT_COUNT="$here/gt-count" GT_ANSWER_AT=999 answering; then echo "status 0"; else echo "status 1"; fi
)"
if printf '%s\n' "$gt_out" | grep -q '^status 1$' && [ "$(sort -u "$here/gt-sleeps")" = "0.2" ] && [ "$(wc -l < "$here/gt-log" | tr -d ' ')" -le 4 ]; then
	ok "answering gives up when 30 s have passed by the clock, whatever each ask took, and sleeps a fifth of a second between asks"
else
	bad "answering that never gets an answer: $gt_out, $(sort -u "$here/gt-sleeps" | tr '\n' '|'), $(wc -l < "$here/gt-log") asks"
fi
rm -f "$here/gt-log" "$here/gt-count" "$here/gt-clock" "$here/gt-sleeps"
# What an upgrade says of where its time went, and nothing at all for an
# install that is not one.
gt_out="$(
	. "$lib"
	upgrading=yes
	stop_started="$(now)"
	socket="$here/gt-socket"
	: > "$socket"
	logs="$here/gt-logs"
	mkdir -p "$logs"
	printf 'guardd: run 20261219T000000Z, events AUTH_EXEC\nlater line\n' > "$logs/guardd.err"
	daemon_label=local.guard.guardd.a
	launchctl() { printf '\tstate = running\n\truns = 2\n\tpid = 55\n\tlast exit code = (never exited)\n'; }
	window_facts
)"
if printf '%s\n' "$gt_out" | grep -q "timing: guardd made its control socket at +" && printf '%s\n' "$gt_out" | grep -q "timing: the job, runs = 2" \
	&& printf '%s\n' "$gt_out" | grep -q "timing: the job, pid = 55" && printf '%s\n' "$gt_out" | grep -q "timing: its start line: guardd: run 20261219T000000Z" \
	&& ! printf '%s\n' "$gt_out" | grep -q "later line"; then
	ok "an upgrade says when guardd made its socket, how often its job has run and its own start line"
else
	bad "window_facts said: $gt_out"
fi
gt_out="$(
	. "$lib"
	upgrading=no
	stop_started="$(now)"
	socket="$here/gt-socket"
	: > "$socket"
	logs="$here/gt-logs"
	daemon_label=local.guard.guardd.a
	launchctl() { printf '\truns = 2\n\tpid = 55\n'; }
	window_facts
	stamp "a step"
)"
if [ -z "$gt_out" ]; then
	ok "an install that is not an upgrade says nothing of timing"
else
	bad "a fresh install said: $gt_out"
fi
# The slot program's hash is read before anything is stopped, from the staged
# program, so that the read is not in the gap.
gt_hash_at="$(grep -n 'sp_hash="$(cdhash_of "$(slot_bundle "$slot").new/$daemon_exe")"' "$repo/packaging/guard-setup.sh" | head -n 1 | cut -d: -f1)"
gt_stop_at="$(grep -n '^	stop_started="$(now)"$' "$repo/packaging/guard-setup.sh" | head -n 1 | cut -d: -f1)"
gt_late_at="$(grep -n 'cdhash_of "$(slot_program "$slot")")"$' "$repo/packaging/guard-setup.sh" | head -n 1 | cut -d: -f1)"
if [ -n "$gt_hash_at" ] && [ -n "$gt_stop_at" ] && [ "$gt_hash_at" -lt "$gt_stop_at" ] && [ -n "$gt_late_at" ] && [ "$gt_late_at" -gt "$gt_stop_at" ]; then
	ok "the slot program's hash is read from the staged program before anything is stopped, and again only if that gave none"
else
	bad "the slot program's hash is read at line ${gt_hash_at:-none}, stop at ${gt_stop_at:-none}, fallback at ${gt_late_at:-none}"
fi
if grep -qF "every Guard confirmation and password prompt starts with your phrase, four words only you can see: run guard phrase from your own terminal; one that does not is not Guard's" "$here/out"; then
	ok "install says that every confirmation starts with the phrase, and how to see it"
else
	bad "install did not say what the phrase is: $(cat "$here/out")"
fi
if [ -f "$fr/Guard/selftest-sentinel" ] && [ "$(stat -f %Lp "$fr/Guard/selftest-sentinel")" = 644 ]; then
	ok "install makes the self-test's own sentinel, root's at mode 644"
else
	bad "the self-test's own sentinel: $(ls -l "$fr/Guard/selftest-sentinel" 2> /dev/null || echo missing)"
fi
# The sentinel is made once, outside any session, and never recreated: a
# later upgrade must leave it exactly as it is.
printf 'changed by the test, not guard-setup\n' > "$fr/Guard/selftest-sentinel"
s="$(fake_install)"
if [ "$s" = 0 ] && [ "$(cat "$fr/Guard/selftest-sentinel")" = "changed by the test, not guard-setup" ]; then
	ok "an upgrade leaves an already-made self-test sentinel exactly as it is"
else
	bad "an upgrade touched the self-test sentinel: status $s, $(cat "$fr/Guard/selftest-sentinel" 2> /dev/null)"
fi
printf '501 amber ladder quiet river\n' > "$fr/Guard/phrases"
chmod 600 "$fr/Guard/phrases"
s="$(fake_install)"
if [ "$s" = 0 ] && [ "$(cat "$fr/Guard/phrases")" = "501 amber ladder quiet river" ] && [ "$(stat -f %Lp "$fr/Guard/phrases")" = 600 ]; then
	ok "an upgrade leaves an account's phrase exactly as it is"
else
	bad "an upgrade touched the phrase file: status $s, $(cat "$fr/Guard/phrases" 2> /dev/null)"
fi
# An upgrade leaves every log root's alone, those an earlier version
# made 644 included, makes guardd's standard error so before launchd would,
# has newsyslog make its rotations so, and leaves a link alone.
fresh_root
mkdir -p "$fr/Logs"
for f in decisions.jsonl decisions.jsonl.1 blocks.jsonl guardd.err.0; do
	echo old > "$fr/Logs/$f"
	chmod 644 "$fr/Logs/$f"
done
echo elsewhere > "$fr/elsewhere"
chmod 644 "$fr/elsewhere"
ln -s "$fr/elsewhere" "$fr/Logs/blocks.jsonl.1"
s="$(fake_install)"
lm_modes="$(cd "$fr/Logs" && stat -f '%N %Lp' decisions.jsonl decisions.jsonl.1 blocks.jsonl guardd.err.0 guardd.err | tr '\n' ' ')"
if [ "$s" = 0 ] && [ "$lm_modes" = "decisions.jsonl 600 decisions.jsonl.1 600 blocks.jsonl 600 guardd.err.0 600 guardd.err 600 " ] \
	&& [ "$(stat -f %Lp "$fr/elsewhere")" = 644 ] && [ -L "$fr/Logs/blocks.jsonl.1" ] \
	&& [ "$(cat "$fr/rotate.conf")" = "$(printf '%s\troot:wheel\t600\t3\t1024\t*\tN' "$fr/Logs/guardd.err")" ]; then
	ok "an upgrade makes every log root's alone, guardd's standard error and its rotations too, and leaves a link alone"
else
	bad "the logs' modes: status $s, $lm_modes, $(stat -f %Lp "$fr/elsewhere"), $(cat "$fr/rotate.conf" 2> /dev/null)"
fi
# guardd answering is not enough: it must also refuse the self-test's
# probe before the upgrade counts as done, or it is rolled back.
fresh_root
s="$(SELF_TEST_FAIL=yes fake_install)"
if [ "$s" = 4 ] && grep -q '^rolled$' "$here/out" && grep -q "did not refuse the self-test's probe" "$here/out"; then
	ok "guardd answering but not refusing the self-test's probe is not enough, and the upgrade rolls back"
else
	bad "answering without enforcing: status $s, $(cat "$here/out")"
fi
# Blocks go to the unified log only when --forward-blocks asks.
if grep -qxF '  "forward_blocks": false,' "$fr/Guard/guardd.json" && ! grep -q "unified log" "$here/out"; then
	ok "an install leaves forwarding blocks to the system log off"
else
	bad "forwarding by default: $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s="$(fake_install --forward-blocks)"
if [ "$s" = 0 ] && grep -qxF '  "forward_blocks": true,' "$fr/Guard/guardd.json" \
	&& plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1 \
	&& grep -qF "also goes to the unified log, subsystem local.guard, which every administrator can read" "$here/out"; then
	ok "--forward-blocks writes forward_blocks true into a configuration that is valid JSON, and says who can read the lines"
else
	bad "--forward-blocks: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# An upgrade with neither option keeps what the installed configuration
# says, so a routine upgrade never turns forwarding off unseen.
fresh_root
printf '{"version": 1, "forward_blocks": true}\n' > "$fr/Guard/guardd.json"
s="$(fake_install)"
if [ "$s" = 0 ] && grep -qxF '  "forward_blocks": true,' "$fr/Guard/guardd.json" \
	&& grep -qxF "   kept on from the installed configuration; --no-forward-blocks turns it off" "$here/out"; then
	ok "an upgrade over a configuration that forwards keeps forwarding on, and says so"
else
	bad "an upgrade over forwarding on: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
printf '{"version": 1, "forward_blocks": true}\n' > "$fr/Guard/guardd.json"
s="$(fake_install --no-forward-blocks)"
if [ "$s" = 0 ] && grep -qxF '  "forward_blocks": false,' "$fr/Guard/guardd.json" && ! grep -q "unified log" "$here/out"; then
	ok "--no-forward-blocks turns forwarding off over a configuration that forwards"
else
	bad "--no-forward-blocks over forwarding on: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
printf '{"version": 1, "forward_blocks": false}\n' > "$fr/Guard/guardd.json"
s1="$(fake_install)"
printf '{"version": 1, "forward_blocks": "true"}\n' > "$fr/Guard/guardd.json"
s2="$(fake_install)"
if [ "$s1$s2" = 00 ] && grep -qxF '  "forward_blocks": false,' "$fr/Guard/guardd.json" && ! grep -q "unified log" "$here/out"; then
	ok "an upgrade keeps forwarding off when the installed configuration has it off, or holds anything but the boolean true"
else
	bad "an upgrade over forwarding off: status $s1 $s2, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
printf '{"version": 1, "forward_blocks": false}\n' > "$fr/Guard/guardd.json"
s="$(fake_install --forward-blocks)"
if [ "$s" = 0 ] && grep -qxF '  "forward_blocks": true,' "$fr/Guard/guardd.json" && ! grep -q "kept on" "$here/out"; then
	ok "--forward-blocks turns forwarding on over a configuration that does not forward"
else
	bad "--forward-blocks over forwarding off: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# Remote logins and listeners' children are told unless asked otherwise, on a
# fresh install and over one from before that default, which wrote no switch
# that was off; content handlers' children stay off.
told_both='  "footholds": {"remote": "told", "content": "off", "exposed": "told"},'
fresh_root
rm "$fr/Guard/guardd.json"
s1="$(fake_install)"
line1="$(grep -c -xF "$told_both" "$fr/Guard/guardd.json")"
said1="$(grep -c -F "the default, as none is installed; --" "$here/out")"
fresh_root
s2="$(fake_install)"
line2="$(grep -c -xF "$told_both" "$fr/Guard/guardd.json")"
said2="$(grep -c -F "the default, as none is installed; --" "$here/out")"
if [ "$s1$s2" = 00 ] && [ "$line1$line2$said1$said2" = 1122 ] \
	&& plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1; then
	ok "a fresh install and an upgrade from before the default turn remote and exposed on, told, leave content off, and say so"
else
	bad "the foothold defaults: status $s1 $s2, lines $line1 $line2, said $said1 $said2, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# An off given for either is written, so an upgrade keeps it as given.
fresh_root
s1="$(fake_install --remote-sessions off --exposed-sessions off)"
line1="$(grep -c -xF '  "footholds": {"remote": "off", "content": "off", "exposed": "off"},' "$fr/Guard/guardd.json")"
s2="$(fake_install)"
line2="$(grep -c -xF '  "footholds": {"remote": "off", "content": "off", "exposed": "off"},' "$fr/Guard/guardd.json")"
said="$(grep -c -E "^   kept from the installed configuration; --(remote|exposed)-sessions told turns it on$" "$here/out")"
if [ "$s1$s2" = 00 ] && [ "$line1$line2$said" = 112 ] && ! grep -q '^12\.' "$here/out" \
	&& plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1; then
	ok "--remote-sessions off and --exposed-sessions off are written, and an upgrade keeps both off and says so"
else
	bad "an explicit off across an upgrade: status $s1 $s2, lines $line1 $line2, said $said, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# A remote switch guardd did not answer with is left out, not written off,
# so the next install takes the default again rather than keeping a failure.
fresh_root
s1="$(REMOTE_UNANSWERED=yes fake_install)"
line1="$(grep -c -xF '  "footholds": {"content": "off", "exposed": "told"},' "$fr/Guard/guardd.json")"
said="$(grep -c -F "but with the remote switch off: guardd did not answer with it on" "$here/out")"
s2="$(fake_install)"
line2="$(grep -c -xF "$told_both" "$fr/Guard/guardd.json")"
if [ "$s1$s2" = 10 ] && [ "$line1$said$line2" = 111 ] && grep -qF "the default, as none is installed; --remote-sessions off" "$here/out"; then
	ok "a remote switch guardd did not answer with is not kept as off, so the next install turns it on, told"
else
	bad "the remote switch unanswered: status $s1 $s2, lines $line1 $line2, said $said, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# One launchd did not start again has not read the switch, though it answers.
fresh_root
s1="$(KICK_FAILS=system fake_install)"
if [ "$s1" = 1 ] && grep -qF "launchctl could not start guardd again: stub: not started, so it is off again; to have it on, install again with --remote-sessions told" "$here/out" \
	&& grep -qF "NOTE: launchctl could not start guardd again" "$here/out" && ! grep -q '"remote"' "$fr/Guard/guardd.json"; then
	ok "a guardd launchd did not start again with the remote switch on is said so, and the switch is off again"
else
	bad "a failed start with the remote switch: status $s1, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# Should guardd not answer with exposed on by default, the install
# says so and names --exposed-sessions off; given, it is the developer's.
fresh_root
s1="$(NOT_ANSWERING=yes fake_install)"
said1="$(grep -c -F "the exposed switch was told, by default; should guardd not answer with it, install again with --exposed-sessions off" "$here/out")"
fresh_root
s2="$(NOT_ANSWERING=yes fake_install --exposed-sessions told)"
said2="$(grep -c -F -- "install again with --exposed-sessions off" "$here/out")"
if [ "$s1" != 0 ] && [ "$s2" != 0 ] && [ "$said1$said2" = 10 ]; then
	ok "guardd not answering with exposed told by default: the install names --exposed-sessions off"
else
	bad "guardd not answering with exposed on: status $s1 $s2, said $said1 $said2, $(cat "$here/out")"
fi
# Each flag still sets its switch either way over an installed one.
fresh_root
s1="$(fake_install --remote-sessions refused --exposed-sessions refused)"
line1="$(grep -c -xF '  "footholds": {"remote": "refused", "content": "off", "exposed": "refused"},' "$fr/Guard/guardd.json")"
s2="$(fake_install --remote-sessions off)"
line2="$(grep -c -xF '  "footholds": {"remote": "off", "content": "off", "exposed": "refused"},' "$fr/Guard/guardd.json")"
s3="$(fake_install --remote-sessions told --exposed-sessions off)"
line3="$(grep -c -xF '  "footholds": {"remote": "told", "content": "off", "exposed": "off"},' "$fr/Guard/guardd.json")"
if [ "$s1$s2$s3" = 000 ] && [ "$line1$line2$line3" = 111 ]; then
	ok "--remote-sessions and --exposed-sessions each still turn their switch on or off over an installed one"
else
	bad "the foothold flags: status $s1 $s2 $s3, lines $line1 $line2 $line3, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
for setting in told refused; do
	fresh_root
	s="$(fake_install --remote-sessions "$setting")"
	if [ "$s" = 0 ] && grep -qxF "  \"footholds\": {\"remote\": \"$setting\", \"content\": \"off\", \"exposed\": \"told\"}," "$fr/Guard/guardd.json" \
		&& plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1 \
		&& grep -qF "what an SSH login runs is a session of its own, $setting" "$here/out"; then
		ok "--remote-sessions $setting writes the switch into a configuration that is valid JSON, and says so"
	else
		bad "--remote-sessions $setting: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
	fi
done
# An upgrade keeps the installed switch unless asked, and off turns it off.
fresh_root
printf '{"version": 1, "footholds": {"remote": "told"}}\n' > "$fr/Guard/guardd.json"
s1="$(fake_install)"
kept="$(grep -c -xF "$told_both" "$fr/Guard/guardd.json")"
said="$(grep -c -F "kept from the installed configuration; --remote-sessions off turns it off" "$here/out")"
s2="$(fake_install --remote-sessions off)"
if [ "$s1$s2" = 00 ] && [ "$kept$said" = 11 ] && grep -qxF '  "footholds": {"remote": "off", "content": "off", "exposed": "told"},' "$fr/Guard/guardd.json"; then
	ok "an upgrade keeps the remote switch as installed, and --remote-sessions off turns it off"
else
	bad "an upgrade over the remote switch: status $s1 $s2, kept $kept, said $said, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s="$(fake_install --remote-sessions on)"
if [ "$s" != 0 ] && grep -q "off, told or refused" "$here/out"; then
	ok "--remote-sessions takes only off, told or refused"
else
	bad "--remote-sessions on: status $s, $(cat "$here/out")"
fi
# Content sessions need a handler, and write the switch and the handlers.
fresh_root
s="$(fake_install --content-sessions told)"
if [ "$s" != 0 ] && grep -q "needs --handler" "$here/out"; then
	ok "--content-sessions with no handler is refused"
else
	bad "--content-sessions with no handler: status $s, $(cat "$here/out")"
fi
fresh_root
s="$(fake_install --content-sessions told --handler stand-in=own:platform:com.apple.caffeinate --handler stand-in=child:platform:com.apple.time)"
if [ "$s" = 0 ] && grep -qxF '  "footholds": {"remote": "told", "content": "told", "handlers": ["stand-in=own:platform:com.apple.caffeinate", "stand-in=child:platform:com.apple.time"], "exposed": "told"},' "$fr/Guard/guardd.json" \
	&& plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1 \
	&& grep -qF "what a named content handler starts is a session of its own, told" "$here/out"; then
	ok "--content-sessions told and two --handler lines write both into a configuration that is valid JSON, and say so"
else
	bad "--content-sessions told: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# An upgrade keeps the content switch and its handlers, beside the remote one.
s1="$(fake_install --remote-sessions refused)"
both='  "footholds": {"remote": "refused", "content": "told", "handlers": ["stand-in=own:platform:com.apple.caffeinate", "stand-in=child:platform:com.apple.time"], "exposed": "told"},'
kept="$(grep -c -xF "$both" "$fr/Guard/guardd.json")"
s2="$(fake_install --content-sessions off)"
if [ "$s1$s2" = 00 ] && [ "$kept" = 1 ] && grep -qxF '  "footholds": {"remote": "refused", "content": "off", "exposed": "told"},' "$fr/Guard/guardd.json"; then
	ok "an upgrade keeps the content switch and its handlers, and --content-sessions off drops both"
else
	bad "an upgrade over the content switch: status $s1 $s2, kept $kept, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s1="$(fake_install --exposed-sessions told)"
line1="$(grep -c -xF "$told_both" "$fr/Guard/guardd.json")"
said="$(grep -c -F "what a program listening beyond loopback starts is a session of its own, told" "$here/out")"
s2="$(fake_install)"
line2="$(grep -c -xF "$told_both" "$fr/Guard/guardd.json")"
s3="$(fake_install --exposed-sessions off)"
if [ "$s1$s2$s3" = 000 ] && [ "$line1$said$line2" = 111 ] && grep -qxF '  "footholds": {"remote": "told", "content": "off", "exposed": "off"},' "$fr/Guard/guardd.json"; then
	ok "--exposed-sessions told writes the switch, an upgrade keeps it, and off turns it off"
else
	bad "--exposed-sessions: status $s1 $s2 $s3, lines $line1 $said $line2, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# The probing tripwire: told past 5 within 600 s is its
# default; each setting is written whole, the default too, and kept by an
# upgrade, its count with it when the setting alone is given.
s1="$(fake_install)"
def="$(grep -c -xF '  "tripwire": {"setting": "told", "threshold": 5, "window_s": 600},' "$fr/Guard/guardd.json")"
s2="$(fake_install --tripwire paused --tripwire-threshold 3 --tripwire-window-s 60)"
line1="$(grep -c -xF '  "tripwire": {"setting": "paused", "threshold": 3, "window_s": 60},' "$fr/Guard/guardd.json")"
said="$(grep -c -F "the probing tripwire: paused, past 3 different refusals of a session within 60 s" "$here/out")"
s3="$(fake_install)"
line2="$(grep -c -xF '  "tripwire": {"setting": "paused", "threshold": 3, "window_s": 60},' "$fr/Guard/guardd.json")"
s4="$(fake_install --tripwire told)"
if [ "$s1$s2$s3$s4" = 0000 ] && [ "$def" = 1 ] && [ "$line1$said$line2" = 111 ] \
	&& grep -qxF '  "tripwire": {"setting": "told", "threshold": 3, "window_s": 60},' "$fr/Guard/guardd.json"; then
	ok "--tripwire paused writes the setting whole, an upgrade keeps it, told alone keeps its count, and the default is written too"
else
	bad "--tripwire: status $s1 $s2 $s3 $s4, default $def, lines $line1 $said $line2, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s1="$(fake_install --tripwire off)"
off="$(grep -c -xF '  "tripwire": {"setting": "off"},' "$fr/Guard/guardd.json")"
# A leading zero, which the configuration's JSON
# cannot hold, is refused before anything is stopped.
for bad in "--tripwire refused" "--tripwire-threshold 65" "--tripwire-threshold 0" "--tripwire-window-s 0" "--tripwire-window-s 86401" "--tripwire-threshold x" "--tripwire off --tripwire-threshold 3" "--tripwire-threshold 05" "--tripwire-window-s 0600"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || off="$off-$bad"
done
if [ "$s1" = 0 ] && [ "$off" = 1 ]; then
	ok "--tripwire off is written as off, and a setting, threshold or window out of bounds, or with a leading zero, is refused"
else
	bad "--tripwire off and refusals: status $s1, $off, $(cat "$fr/Guard/guardd.json")"
fi
# The analyser's hold, guardd's analyser object, and the analyser's own
# detectors map in analyse.json. What the installer writes is held to guardd's
# and the analyser's checks, written out again here, and the twelve detectors
# to the list crate control names, so that the installer is judged by neither
# its own reading nor its own list.
dt_twelve="discovery_burst log_and_folder_sweep staging archive_encode database_reads history_cleared slow_destruction masquerade invisible_name resource_fork rare_interpreter server_component"
in_twelve() {
	for it_d in $dt_twelve; do
		[ "$it_d" != "$1" ] || return 0
	done
	return 1
}
# guardd's checks of the analyser object in FILE: nothing or {} is the action
# off; the action is off, told or paused; each detector is one of the twelve
# and named once; a list needs an action that is not off, and told or paused
# needs a list; the number a day is a whole number from 1 to 24; and nothing
# else is in the object. Says why not, and fails, if one does not hold.
daemon_takes() {
	dt_json="$(plutil -extract analyser json -o - "$1" 2> /dev/null)" || return 0
	dt_rest="$(printf '%s' "$dt_json" | sed -e 's/"action":"[a-z]*"//' -e 's/"detectors":\[[^]]*\]//' -e 's/"per_day":[0-9]*//' -e 's/,//g')"
	[ "$dt_rest" = '{}' ] || { echo "a field guardd does not know in $dt_json"; return 1; }
	dt_action="$(plutil_or off -extract analyser.action raw -expect string -o - "$1")"
	case "$dt_action" in off | told | paused) ;; *) echo "the action $dt_action"; return 1 ;; esac
	dt_n=0
	dt_seen=" "
	while dt_d="$(plutil -extract "analyser.detectors.$dt_n" raw -expect string -o - "$1" 2> /dev/null)"; do
		in_twelve "$dt_d" || { echo "the detector $dt_d"; return 1; }
		case "$dt_seen" in *" $dt_d "*) echo "$dt_d twice"; return 1 ;; esac
		dt_seen="$dt_seen$dt_d "
		dt_n=$((dt_n + 1))
	done
	if [ "$dt_action" = off ] && [ "$dt_n" != 0 ]; then echo "a list with the action off"; return 1; fi
	if [ "$dt_action" != off ] && [ "$dt_n" = 0 ]; then echo "the action $dt_action with no detector"; return 1; fi
	if printf '%s' "$dt_json" | grep -q '"per_day"'; then
		dt_per="$(plutil -extract analyser.per_day raw -expect integer -o - "$1" 2> /dev/null)" || { echo "a number a day that is not a whole number"; return 1; }
		[ "$dt_per" -ge 1 ] && [ "$dt_per" -le 24 ] || { echo "the number a day $dt_per"; return 1; }
	fi
	return 0
}
# The analyser's checks of FILE's top-level fields and detectors map: version
# 1; only fields it knows; each detector one of the twelve in off, shadow,
# told or hold.
analyse_takes() {
	at_keys="$(plutil -p "$1" 2> /dev/null | sed -n 's/^  "\([a-z_]*\)" => .*/\1/p')"
	for at_k in $at_keys; do
		case "$at_k" in
		version | backend | url | server | model | deadline_s | max_output_tokens | max_content_bytes | max_calls_per_hour | queue | report_s | decisions | findings | detectors | alerts | push) ;;
		*) echo "the field $at_k"; return 1 ;;
		esac
	done
	[ "$(plutil -extract version raw -expect integer -o - "$1" 2> /dev/null)" = 1 ] || { echo "no version 1"; return 1; }
	at_rest="$(plutil_or '{}' -extract detectors json -o - "$1")"
	for at_d in $dt_twelve; do
		for at_s in off shadow told hold; do
			at_rest="$(printf '%s' "$at_rest" | sed "s/\"$at_d\":\"$at_s\"//")"
		done
	done
	at_rest="$(printf '%s' "$at_rest" | sed 's/,//g')"
	[ "$at_rest" = '{}' ] || { echo "detectors it does not take: $at_rest"; return 1; }
}
# FILE's detector state as the analyser reads it: shadow when unnamed.
detector_state() { plutil_or shadow -extract "detectors.$2" raw -expect string -o - "$1"; }
# guard-setup status over the scratch root, its lines only.
fake_status() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		config="$home/guardd.json"
		manifest="$home/manifest.txt"
		analyse_config="$home/analyse.json"
		broker_plist="$fr/broker.plist"
		saved_dir="$home/ssh-agent"
		launchctl() { return 1; }
		gui_uids() { :; }
		cmd_status
	) 2>&1
}
# What guardd's configuration and the analyser's hold, as a checksum each,
# the analyser's none when it has no file.
both_files() {
	cksum < "$fr/Guard/guardd.json"
	if [ -f "$fr/Guard/analyse.json" ]; then cksum < "$fr/Guard/analyse.json"; else echo none; fi
}
# fake_install with the options after WANT must end 1, say WANT, and leave
# guardd's configuration and the analyser's exactly as they were.
refused() {
	rf_want="$1"
	shift
	rf_before="$(both_files)"
	rf_s="$(fake_install "$@")"
	if [ "$rf_s" = 1 ] && grep -qF -- "$rf_want" "$here/out" && [ "$(both_files)" = "$rf_before" ]; then
		return 0
	fi
	echo "$*: status $rf_s, wanted \"$rf_want\", got $(tail -n 2 "$here/out" | cut -c1-200)"
	return 1
}
rust_twelve="$(sed -n '/^pub const DETECTORS: \[&str; 12\] = \[/,/^\];/p' "$repo/crates/control/src/alert.rs" | sed -n 's/^ *"\([a-z_]*\)",$/\1/p' | tr '\n' ' ')"
sh_twelve="$(. "$lib"; printf '%s ' $analyser_detectors)"
if [ "$rust_twelve" = "$dt_twelve " ] && [ "$sh_twelve" = "$dt_twelve " ]; then
	ok "the installer's twelve detectors are the ones crate control names"
else
	bad "the twelve detectors: control names $rust_twelve, the installer $sh_twelve, the test $dt_twelve"
fi

# The action is off unless asked for, and off is written as off either way.
fresh_root
s1="$(fake_install)"
off1="$(grep -c -xF '  "analyser": {"action": "off"}' "$fr/Guard/guardd.json")"
said="$(grep -c -F "the analyser's hold: off, so guardd takes no request of the analyser's that a session be paused" "$here/out")"
s2="$(fake_install --analyser-action off)"
off2="$(grep -c -xF '  "analyser": {"action": "off"}' "$fr/Guard/guardd.json")"
st="$(fake_status)"
if [ "$s1$s2" = 00 ] && [ "$off1$off2$said" = 111 ] && daemon_takes "$fr/Guard/guardd.json" \
	&& printf '%s\n' "$st" | grep -qxF "analyser hold: off, so guardd takes no request of the analyser's that a session be paused; the analyser is not installed, so it may be run by hand only"; then
	ok "with no analyser option the action is off and written so, and status says so and that the analyser is not installed"
else
	bad "the analyser's hold absent: status $s1 $s2, written $off1$off2, said $said, $(cat "$fr/Guard/guardd.json"), status said: $(printf '%s\n' "$st" | grep 'analyser hold')"
fi

# The object is written whole, and what is written is what guardd takes; no
# analyser option makes no analyser.
fresh_root
s1="$(fake_install --analyser-action paused --analyser-hold staging --analyser-hold masquerade)"
line1="$(grep -c -xF '  "analyser": {"action": "paused", "detectors": ["staging", "masquerade"], "per_day": 3}' "$fr/Guard/guardd.json")"
said="$(grep -c -F "the analyser's hold: paused, for staging, masquerade, at most 3 a day" "$here/out")"
takes1="$(daemon_takes "$fr/Guard/guardd.json" && echo yes)"
st="$(fake_status)"
s2="$(fake_install --analyser-action told --analyser-hold database_reads --analyser-per-day 7)"
line2="$(grep -c -xF '  "analyser": {"action": "told", "detectors": ["database_reads"], "per_day": 7}' "$fr/Guard/guardd.json")"
s3="$(fake_install --analyser-per-day 24)"
line3="$(grep -c -xF '  "analyser": {"action": "told", "detectors": ["database_reads"], "per_day": 24}' "$fr/Guard/guardd.json")"
s4="$(fake_install --analyser-per-day 1)"
line4="$(grep -c -xF '  "analyser": {"action": "told", "detectors": ["database_reads"], "per_day": 1}' "$fr/Guard/guardd.json")"
s5="$(fake_install --analyser-per-day 3)"
line5="$(grep -c -xF '  "analyser": {"action": "told", "detectors": ["database_reads"], "per_day": 3}' "$fr/Guard/guardd.json")"
st5="$(fake_status)"
if [ "$s1$s2$s3$s4$s5" = 00000 ] && [ "$line1$said$line2$line3$line4$line5" = 111111 ] && [ "$takes1" = yes ] && daemon_takes "$fr/Guard/guardd.json" \
	&& [ ! -e "$fr/Guard/analyse.json" ] \
	&& printf '%s\n' "$st" | grep -qxF "analyser hold: paused, for staging, masquerade, at most 3 a day; the analyser is not installed, so it may be run by hand only" \
	&& printf '%s\n' "$st5" | grep -qxF "analyser hold: told, for database_reads, at most 3 a day; the analyser is not installed, so it may be run by hand only"; then
	ok "--analyser-action, --analyser-hold and --analyser-per-day write the object whole, 3 a day too, and guardd takes what is written"
else
	bad "the analyser object: status $s1$s2$s3$s4$s5, lines $line1$said$line2$line3$line4$line5, takes $takes1, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi

# An upgrade keeps each setting not given, as installed; what is given
# replaces it, and the action off drops the list and the number with it.
fresh_root
s1="$(fake_install --analyser-action paused --analyser-hold staging --analyser-hold masquerade --analyser-per-day 5)"
whole='  "analyser": {"action": "paused", "detectors": ["staging", "masquerade"], "per_day": 5}'
l1="$(grep -c -xF "$whole" "$fr/Guard/guardd.json")"
s2="$(fake_install)"
l2="$(grep -c -xF "$whole" "$fr/Guard/guardd.json")"
kept="$(grep -c -F "kept from the installed configuration; --analyser-action off turns it off" "$here/out")"
st="$(fake_status)"
s3="$(fake_install --analyser-hold archive_encode)"
l3="$(grep -c -xF '  "analyser": {"action": "paused", "detectors": ["archive_encode"], "per_day": 5}' "$fr/Guard/guardd.json")"
s4="$(fake_install --analyser-action told)"
l4="$(grep -c -xF '  "analyser": {"action": "told", "detectors": ["archive_encode"], "per_day": 5}' "$fr/Guard/guardd.json")"
s5="$(fake_install --analyser-per-day 9)"
l5="$(grep -c -xF '  "analyser": {"action": "told", "detectors": ["archive_encode"], "per_day": 9}' "$fr/Guard/guardd.json")"
s6="$(fake_install --analyser-action off)"
l6="$(grep -c -xF '  "analyser": {"action": "off"}' "$fr/Guard/guardd.json")"
s7="$(fake_install)"
l7="$(grep -c -xF '  "analyser": {"action": "off"}' "$fr/Guard/guardd.json")"
s8="$(fake_install --analyser-action told --analyser-hold staging)"
l8="$(grep -c -xF '  "analyser": {"action": "told", "detectors": ["staging"], "per_day": 3}' "$fr/Guard/guardd.json")"
if [ "$s1$s2$s3$s4$s5$s6$s7$s8" = 00000000 ] && [ "$l1$l2$kept$l3$l4$l5$l6$l7$l8" = 111111111 ] && daemon_takes "$fr/Guard/guardd.json" \
	&& printf '%s\n' "$st" | grep -qxF "analyser hold: paused, for staging, masquerade, at most 5 a day; the analyser is not installed, so it may be run by hand only"; then
	ok "an upgrade keeps the action, the list and the number a day as installed; each given replaces its own, and the action off drops them all"
else
	bad "the analyser object kept: status $s1$s2$s3$s4$s5$s6$s7$s8, lines $l1$l2$kept$l3$l4$l5$l6$l7$l8, $(printf '%s\n' "$st" | grep 'analyser hold'), $(cat "$fr/Guard/guardd.json" "$here/out")"
fi

# The install says it kept an analyser setting whichever of the three it kept,
# and says nothing of the kind when it kept none.
fresh_root
s1="$(fake_install --analyser-action told --analyser-hold staging --analyser-per-day 6)"
none1="$(grep -c "kept from the installed configuration; --analyser-action off turns it off" "$here/out")"
s2="$(fake_install --analyser-hold masquerade --analyser-per-day 5)"
only_action="$(grep -c "kept from the installed configuration; --analyser-action off turns it off" "$here/out")"
s3="$(fake_install --analyser-action paused --analyser-per-day 7)"
only_list="$(grep -c "kept from the installed configuration; --analyser-action off turns it off" "$here/out")"
s4="$(fake_install --analyser-action told --analyser-hold database_reads)"
only_number="$(grep -c "kept from the installed configuration; --analyser-action off turns it off" "$here/out")"
s5="$(fake_install --analyser-action paused --analyser-hold staging --analyser-per-day 8)"
nothing="$(grep -c "kept from the installed configuration; --analyser-action off turns it off" "$here/out")"
s6="$(fake_install --analyser-action off)"
off_said="$(grep -c "kept from the installed configuration; --analyser-action off turns it off" "$here/out")"
if [ "$s1$s2$s3$s4$s5$s6" = 000000 ] && [ "$none1$only_action$only_list$only_number$nothing$off_said" = 011100 ]; then
	ok "the install says the analyser's hold was kept when the action, the list or the number a day was, and not when none was"
else
	bad "what the analyser's hold kept: status $s1$s2$s3$s4$s5$s6, said $none1$only_action$only_list$only_number$nothing$off_said"
fi

# Each refusal comes before anything is stopped, names its own check, and
# leaves guardd's configuration and the analyser's as they were. try WANT
# OPTIONS...: the install with those options must refuse, saying WANT.
rf_fail=""
try() {
	rf_msg="$(refused "$@")" || rf_fail="$rf_fail
$rf_msg"
}
twelve_said="the detectors are discovery_burst, log_and_folder_sweep, staging, archive_encode, database_reads, history_cleared, slow_destruction, masquerade, invisible_name, resource_fork, rare_interpreter, server_component"
fresh_root
s0="$(fake_install --analyse)"
rf_fail=""
for action in maybe Told stopped on; do
	try "--analyser-action is off, told or paused" --analyser-action "$action" --analyser-hold staging
done
if [ "$s0" = 0 ] && [ -z "$rf_fail" ]; then
	ok "an --analyser-action that is not off, told or paused is refused"
else
	bad "--analyser-action refusals: $s0 $rf_fail"
fi
rf_fail=""
try "mean something only with --analyser-action told or paused" --analyser-hold staging
try "mean something only with --analyser-action told or paused" --analyser-action off --analyser-hold staging
try "mean something only with --analyser-action told or paused" --analyser-per-day 3
try "mean something only with --analyser-action told or paused" --analyser-action off --analyser-per-day 3
try "needs --analyser-hold DETECTOR for at least one detector" --analyser-action told
try "needs --analyser-hold DETECTOR for at least one detector" --analyser-action paused
try "needs --analyser-hold DETECTOR for at least one detector" --analyser-action paused --analyser-per-day 4
if [ -z "$rf_fail" ]; then
	ok "a hold or a number a day with the action off, and told or paused with no hold, are refused, as guardd would refuse them"
else
	bad "the hold and action pairing: $rf_fail"
fi
rf_fail=""
for name in nothing Staging stagin staging_ "staging masquerade" "discovery_burst " ""; do
	[ -n "$name" ] || continue
	try "$twelve_said" --analyser-action told --analyser-hold "$name"
done
try "$twelve_said" --analyser-action told --analyser-hold staging --analyser-hold nothing
try "$twelve_said" --analyse --analyse-detector nothing=told
try "unexpected character in --analyser-hold" --analyser-action told --analyser-hold '*'
try "unexpected character in --analyser-hold" --analyser-action told --analyser-hold "staging
masquerade"
if [ -z "$rf_fail" ]; then
	ok "a detector that is not one of the twelve, however it is spelt, is refused with a sentence that lists them"
else
	bad "unknown detectors: $rf_fail"
fi
rf_fail=""
try "names staging twice" --analyser-action told --analyser-hold staging --analyser-hold staging
try "names staging twice" --analyser-action told --analyser-hold staging --analyser-hold masquerade --analyser-hold staging
try "names staging twice" --analyse --analyse-detector staging=told --analyse-detector staging=hold
try "names staging twice" --analyse --analyse-detector staging=told --analyse-detector staging=told
if [ -z "$rf_fail" ]; then
	ok "a detector named twice, in the hold list or among the states, is refused"
else
	bad "a detector twice: $rf_fail"
fi
rf_fail=""
for n in 0 25 100 x 05 -1 3.5 +3; do
	try "--analyser-per-day is a whole number from 1 to 24" --analyser-action told --analyser-hold staging --analyser-per-day "$n"
done
if [ -z "$rf_fail" ]; then
	ok "--analyser-per-day takes a whole number from 1 to 24, no leading zero, and nothing else"
else
	bad "--analyser-per-day refusals: $rf_fail"
fi
fresh_root
s0="$(fake_install)"
rf_fail=""
try "--analyse-detector takes DETECTOR=STATE" --analyse --analyse-detector staging
for state in on Told paused "" "told=x"; do
	try "the state is off, shadow, told or hold" --analyse --analyse-detector "staging=$state"
done
try "only --analyse writes; the analyser is off" --analyse-detector staging=told
try "only --analyse writes; the analyser is off" --no-analyse --analyse-detector staging=told
if [ -z "$rf_fail" ]; then
	ok "--analyse-detector without DETECTOR=STATE, with a state that is not off, shadow, told or hold, or with the analyser off, is refused"
else
	bad "--analyse-detector refusals: $rf_fail"
fi

# What programs do outside every session is watched by a detector of its own:
# off or shadow, no session can be held for it, and guardd's list never has it.
sh_outside="$(. "$lib"; printf '%s' "$outside_detector")"
rust_outside="$(sed -n 's/^pub const OUTSIDE_DETECTOR: &str = "\([a-z_]*\)";$/\1/p' "$repo/crates/control/src/alert.rs")"
fresh_root
s0="$(fake_install --analyse)"
rf_fail=""
for state in told hold; do
	try "credential_sweep watches what runs outside every session, so it is off or shadow, not $state" --analyse --analyse-detector "credential_sweep=$state"
done
try "--analyser-hold names credential_sweep, which watches what runs outside every session, so no session can be held for it" --analyser-action told --analyser-hold credential_sweep
try "names credential_sweep twice" --analyse --analyse-detector credential_sweep=off --analyse-detector credential_sweep=shadow
try "server_component, and credential_sweep, which is off or shadow" --analyse --analyse-detector nothing=told
s1="$(fake_install --analyse-detector credential_sweep=off)"
off="$(detector_state "$fr/Guard/analyse.json" credential_sweep) $(plutil -extract push raw -o - "$fr/Guard/analyse.json")"
s2="$(fake_install)"
s2="$s2$(fake_install --analyse-detector staging=told)"
kept="$(detector_state "$fr/Guard/analyse.json" credential_sweep)$(detector_state "$fr/Guard/analyse.json" staging)"
s2="$s2$(fake_install --analyse-detector credential_sweep=shadow)"
back="$(detector_state "$fr/Guard/analyse.json" credential_sweep)"
fresh_root
s3="$(fake_install --analyse --analyse-detector credential_sweep=off --analyse-detector staging=told)"
made="$(detector_state "$fr/Guard/analyse.json" credential_sweep) $(detector_state "$fr/Guard/analyse.json" staging)"
if [ "$sh_outside" = credential_sweep ] && [ "$rust_outside" = credential_sweep ] && [ "$s0$s1$s2$s3" = 000000 ] && [ -z "$rf_fail" ] && [ "$off" = "off false" ] && [ "$kept" = offtold ] && [ "$back" = shadow ] \
	&& [ "$made" = "off told" ] && daemon_takes "$fr/Guard/guardd.json"; then
	ok "the detector of what runs outside sessions is off or shadow, stays off through an upgrade and an install that names another, sends nothing, and no session can be held for it"
else
	bad "credential_sweep: named $sh_outside/$rust_outside, status $s0$s1$s2$s3, off $off, kept $kept, back $back, made $made, $rf_fail"
fi

# An installed choice that guardd would refuse is never kept: the install
# says so before anything is stopped, and giving the option replaces it.
fresh_root
s0="$(fake_install)"
plutil -replace analyser -json '{"action":"bogus"}' "$fr/Guard/guardd.json"
rf_fail=""
try "the installed configuration's analyser action is bogus, not off, told or paused; give --analyser-action to replace it"
st="$(fake_status)"
s1="$(fake_install --analyser-action told --analyser-hold staging)"
plutil -replace analyser -json '{"action":"told","detectors":["nothing"]}' "$fr/Guard/guardd.json"
try "the installed configuration's analyser names nothing, which is not a detector"
plutil -replace analyser -json '{"action":"told","detectors":["staging","staging"]}' "$fr/Guard/guardd.json"
try "the installed configuration's analyser names staging twice"
s2="$(fake_install --analyser-hold masquerade)"
plutil -replace analyser -json '{"action":"told","detectors":["staging"],"per_day":99}' "$fr/Guard/guardd.json"
try "--analyser-per-day is a whole number from 1 to 24"
s3="$(fake_install --analyser-per-day 4)"
if [ "$s0$s1$s2$s3" = 0000 ] && [ -z "$rf_fail" ] && daemon_takes "$fr/Guard/guardd.json" \
	&& printf '%s\n' "$st" | grep -qF "analyser hold: NOTE: guardd's configuration holds the action bogus, which is not off, told or paused" \
	&& [ "$(plutil -extract analyser.per_day raw -o - "$fr/Guard/guardd.json")" = 4 ]; then
	ok "an installed analyser action, detector, repeat or number guardd would refuse stops the install, status says so, and the option replaces it"
else
	bad "an installed analyser choice guardd refuses: status $s0$s1$s2$s3, $rf_fail, $(printf '%s\n' "$st" | grep 'analyser hold'), $(cat "$fr/Guard/guardd.json")"
fi

# With --analyse the analyser's own configuration gets the detectors map: by
# default none, every detector shadow as the analyser ships; each detector the
# hold names is hold, unless --analyse-detector gives it another state; each
# other one given is as given. What is written is what the analyser reads.
fresh_root
s1="$(fake_install --analyse)"
nodet="$(grep -c detectors "$fr/Guard/analyse.json")"
takes1="$(analyse_takes "$fr/Guard/analyse.json" && echo yes)"
fresh_root
s2="$(fake_install --analyse --analyser-action paused --analyser-hold staging --analyse-detector masquerade=told --analyse-detector discovery_burst=off)"
said2="$(grep -c -F 'analyse: detectors written to it: {"staging": "hold", "masquerade": "told", "discovery_burst": "off"}; every other detector is shadow' "$here/out")"
dline="$(grep -c -xF '  "detectors": {"staging": "hold", "masquerade": "told", "discovery_burst": "off"}' "$fr/Guard/analyse.json")"
takes2="$(analyse_takes "$fr/Guard/analyse.json" && echo yes)"
states="$(detector_state "$fr/Guard/analyse.json" staging) $(detector_state "$fr/Guard/analyse.json" masquerade) $(detector_state "$fr/Guard/analyse.json" discovery_burst) $(detector_state "$fr/Guard/analyse.json" database_reads)"
backend="$(plutil -extract backend raw -o - "$fr/Guard/analyse.json")"
st="$(fake_status)"
fresh_root
s3="$(fake_install --analyse --analyser-action paused --analyser-hold staging --analyser-hold archive_encode --analyse-detector staging=told)"
states3="$(detector_state "$fr/Guard/analyse.json" staging) $(detector_state "$fr/Guard/analyse.json" archive_encode)"
if [ "$s1$s2$s3" = 000 ] && [ "$nodet$said2$dline" = 011 ] && [ "$takes1$takes2" = yesyes ] && [ "$backend" = off ] \
	&& [ "$states" = "hold told off shadow" ] && [ "$states3" = "told hold" ] && daemon_takes "$fr/Guard/guardd.json" \
	&& printf '%s\n' "$st" | grep -qxF "analyser hold: paused, for staging, at most 3 a day; the analyser is installed" \
	&& ! printf '%s\n' "$st" | grep -q "analyser hold: NOTE"; then
	ok "--analyse writes no detectors by default, the hold's detectors as hold unless --analyse-detector says otherwise, and the states given, as the analyser reads them"
else
	bad "--analyse detectors: status $s1$s2$s3, lines $nodet$said2$dline, takes $takes1$takes2, backend $backend, states $states / $states3, $(printf '%s\n' "$st" | grep 'analyser hold'), $(cat "$fr/Guard/analyse.json" "$here/out")"
fi

# A hold kept from an earlier install is written into an analyser
# configuration made later.
fresh_root
s1="$(fake_install --analyser-action paused --analyser-hold staging)"
absent="$(test -e "$fr/Guard/analyse.json" && echo there || echo none)"
s2="$(fake_install --analyse)"
if [ "$s1$s2" = 00 ] && [ "$absent" = none ] && [ "$(detector_state "$fr/Guard/analyse.json" staging)" = hold ] && analyse_takes "$fr/Guard/analyse.json"; then
	ok "the hold installed earlier is written hold in an analyser configuration made by a later --analyse"
else
	bad "a kept hold into a new analyser configuration: status $s1$s2, $absent, $(cat "$fr/Guard/analyse.json" 2> /dev/null)"
fi

# An analyser configuration already there is the owner's: only the detectors
# the hold or a state names are set; a plain upgrade
# leaves every byte; one that does not parse is left as it is, and said.
fresh_root
s0="$(fake_install --analyse)"
printf '%s\n' '{"version": 1, "backend": "off", "report_s": 30, "push": true, "detectors": {"staging": "told", "masquerade": "off"}}' > "$fr/Guard/analyse.json"
s1="$(fake_install --analyser-action told --analyser-hold database_reads)"
mine="$(plutil -extract report_s raw -o - "$fr/Guard/analyse.json") $(plutil -extract push raw -o - "$fr/Guard/analyse.json") $(plutil -extract backend raw -o - "$fr/Guard/analyse.json")"
states1="$(detector_state "$fr/Guard/analyse.json" database_reads) $(detector_state "$fr/Guard/analyse.json" staging) $(detector_state "$fr/Guard/analyse.json" masquerade)"
mode="$(stat -f %Lp "$fr/Guard/analyse.json")"
plutil -replace detectors -json '{"database_reads": "hold", "masquerade": "told"}' "$fr/Guard/analyse.json"
sum1="$(cksum < "$fr/Guard/analyse.json")"
s2="$(fake_install)"
sum2="$(cksum < "$fr/Guard/analyse.json")"
s3="$(fake_install --analyser-action paused)"
sum3="$(cksum < "$fr/Guard/analyse.json")"
s4="$(fake_install --analyse-detector staging=told)"
states4="$(detector_state "$fr/Guard/analyse.json" database_reads) $(detector_state "$fr/Guard/analyse.json" staging) $(detector_state "$fr/Guard/analyse.json" masquerade)"
leftover="$(cd "$fr/Guard" && find . -name '*.new' | head -n 1)"
if [ "$s0$s1$s2$s3$s4" = 00000 ] && [ "$mine" = "30 true off" ] && [ "$states1" = "hold told off" ] && [ "$sum1" = "$sum2" ] && [ "$sum1" = "$sum3" ] \
	&& [ "$states4" = "hold told told" ] && [ "$mode" = 644 ] && [ -z "$leftover" ] && analyse_takes "$fr/Guard/analyse.json"; then
	ok "an analyser configuration already there has only the detectors given set, the others and the rest kept, and a plain upgrade leaves it byte for byte"
else
	bad "an existing analyser configuration: status $s0$s1$s2$s3$s4, mine $mine, states $states1 / $states4, $sum1 $sum2 $sum3, mode $mode, left $leftover, $(cat "$fr/Guard/analyse.json")"
fi
printf '%s\n' '{"version": 1, "detectors": {' > "$fr/Guard/analyse.json"
sumb="$(cksum < "$fr/Guard/analyse.json")"
s1="$(fake_install --analyser-action told --analyser-hold staging)"
sumb2="$(cksum < "$fr/Guard/analyse.json")"
leftover="$(cd "$fr/Guard" && find . -name '*.new' | head -n 1)"
if [ "$s1" = 0 ] && [ "$sumb" = "$sumb2" ] && [ -z "$leftover" ] && grep -qF "analyse: NOTE: the detectors could not be set in" "$here/out" && daemon_takes "$fr/Guard/guardd.json" \
	&& [ "$(plutil -extract analyser.action raw -o - "$fr/Guard/guardd.json")" = told ]; then
	ok "an analyser configuration that does not parse is left as it is and said, and the install goes on"
else
	bad "a broken analyser configuration: status $s1, $sumb $sumb2, left $leftover, $(cat "$here/out")"
fi

# The hold with the analyser off: written, and no configuration of the
# analyser's made.
fresh_root
s1="$(fake_install --no-analyse --analyser-action told --analyser-hold staging)"
if [ "$s1" = 0 ] && [ ! -e "$fr/Guard/analyse.json" ] && daemon_takes "$fr/Guard/guardd.json" \
	&& [ "$(plutil -extract analyser.action raw -o - "$fr/Guard/guardd.json")" = told ]; then
	ok "--analyser-action without --analyse is written, and no analyser configuration is made"
else
	bad "the hold with the analyser off: status $s1, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi

# status names each place the analyser's configuration and guardd's do not
# agree, as an install cut short between the two files leaves them.
fresh_root
s1="$(fake_install --analyse --analyser-action paused --analyser-hold staging --analyser-hold masquerade)"
st1="$(fake_status)"
plutil -remove detectors "$fr/Guard/analyse.json"
st2="$(fake_status)"
plutil -insert detectors -json '{"staging":"hold","masquerade":"hold","archive_encode":"hold"}' "$fr/Guard/analyse.json"
st3="$(fake_status)"
plutil -replace detectors -json '{"staging":"off","masquerade":"hold"}' "$fr/Guard/analyse.json"
st4="$(fake_status)"
s2="$(fake_install --analyser-action off)"
plutil -replace detectors -json '{"staging":"hold"}' "$fr/Guard/analyse.json"
st5="$(fake_status)"
s3="$(fake_install --analyser-action told --analyser-hold staging)"
plutil -replace detectors -json '{"staging":"a\u001b[31mb"}' "$fr/Guard/analyse.json"
st6="$(fake_status)"
plutil -replace analyser -json '{"action":"told","detectors":["sta\u001b[31mging"]}' "$fr/Guard/guardd.json"
st7="$(fake_status)"
if [ "$s1$s2$s3" = 000 ] && ! printf '%s' "$st6$st7" | grep -q "$(printf '\033')" && printf '%s\n' "$st6" | grep -qF "has it as a?[31mb, so the analyser never asks" \
	&& printf '%s\n' "$st7" | grep -qF "analyser hold: told, for sta?[31mging, at most 3 a day"; then
	ok "status shows what the analyser's configuration holds with each control character made a question mark"
else
	bad "status and a control character in the analyser's configuration: $s1$s2$s3, $(printf '%s\n' "$st6" | grep 'analyser hold' | cat -v)"
fi
if [ "$s1$s2" = 00 ] && ! printf '%s\n' "$st1" | grep -q "analyser hold: NOTE" \
	&& printf '%s\n' "$st2" | grep -qxF "analyser hold: NOTE: guardd's configuration lists staging, but $fr/Guard/analyse.json has it as shadow, so the analyser never asks for it to be held; install again with --analyser-hold staging" \
	&& printf '%s\n' "$st2" | grep -qF "lists masquerade, but" \
	&& printf '%s\n' "$st3" | grep -qxF "analyser hold: NOTE: $fr/Guard/analyse.json has archive_encode as hold, but guardd's configuration does not list it, so a request for it is not taken; install again with --analyser-hold archive_encode" \
	&& [ "$(printf '%s\n' "$st3" | grep -c "analyser hold: NOTE")" = 1 ] \
	&& printf '%s\n' "$st4" | grep -qF "lists staging, but $fr/Guard/analyse.json has it as off" \
	&& [ "$(printf '%s\n' "$st4" | grep -c "analyser hold: NOTE")" = 1 ] \
	&& printf '%s\n' "$st5" | grep -qF "$fr/Guard/analyse.json has staging as hold, but guardd's configuration does not list it" \
	&& printf '%s\n' "$st5" | grep -qxF "analyser hold: off, so guardd takes no request of the analyser's that a session be paused; the analyser is installed"; then
	ok "status says where the analyser's configuration and guardd's disagree about a detector held, each way, and says nothing when they agree"
else
	bad "the analyser hold in status: $s1$s2, agree: $(printf '%s\n' "$st1" | grep 'analyser hold'); lost: $(printf '%s\n' "$st2" | grep 'analyser hold'); extra: $(printf '%s\n' "$st3" | grep 'analyser hold'); off: $(printf '%s\n' "$st4" | grep 'analyser hold'); action off: $(printf '%s\n' "$st5" | grep 'analyser hold')"
fi

# push, the analyser's field that has it send each told and hold alert to
# guardd, follows the owner choosing a detector told or hold: written true with
# one; left out of a new file with none; in a file already there set only
# when the installer sets its detectors, true or false by whether one
# delivers; and otherwise left as it is. Read back with python3's json, so
# that the installer is judged by neither its own reading nor plutil's.
# push_view BEFORE AFTER: push (absent, true, false or other), whether some
# detector is told or hold, whether push is true exactly when one is, and
# whether every field but those two is as in BEFORE, a file, or as a new file
# has it when BEFORE is -.
push_view() {
	python3 -I -c '
import json, sys
a = json.load(open(sys.argv[2]))
b = {"version": 1, "backend": "off"} if sys.argv[1] == "-" else json.load(open(sys.argv[1]))
if "push" not in a:
    push = "absent"
elif a["push"] is True:
    push = "true"
elif a["push"] is False:
    push = "false"
else:
    push = "other"
delivers = any(s in ("told", "hold") for s in a.get("detectors", {}).values())
def rest(d):
    return {k: v for k, v in d.items() if k not in ("push", "detectors")}
print("push=%s delivers=%s agrees=%s rest=%s" % (push, "yes" if delivers else "no", "yes" if (push == "true") == delivers else "no", "same" if rest(a) == rest(b) else "differs"))
' "$1" "$2" 2>&1 | head -n 3
}
pc_fail=""
# A new analyser configuration, from the options after WANT: push_view's line.
push_fresh() {
	pf_want="$1"
	shift
	fresh_root
	pf_s="$(fake_install "$@")"
	pf_got="$(push_view - "$fr/Guard/analyse.json")"
	if [ "$pf_s" != 0 ] || [ "$pf_got" != "$pf_want" ]; then
		pc_fail="$pc_fail
new, $*: status $pf_s, got [$pf_got], wanted [$pf_want]"
	fi
}
# A configuration already there, BEFORE its text, then the options after it:
# push_view's line against what was there, its mode, and no copy left behind.
push_kept() {
	pk_want="$1"
	pk_before="$2"
	shift 2
	fresh_root
	pk_s0="$(fake_install --analyse)"
	printf '%s\n' "$pk_before" > "$fr/Guard/analyse.json"
	cp "$fr/Guard/analyse.json" "$here/before.json"
	pk_s="$(fake_install "$@")"
	pk_got="$(push_view "$here/before.json" "$fr/Guard/analyse.json")"
	pk_mode="$(stat -f %Lp "$fr/Guard/analyse.json")"
	pk_left="$(cd "$fr/Guard" && find . -name '*.new' | head -n 1)"
	if [ "$pk_s0$pk_s" != 00 ] || [ "$pk_got" != "$pk_want" ] || [ "$pk_mode" != 644 ] || [ -n "$pk_left" ]; then
		pc_fail="$pc_fail
kept $pk_before, $*: status $pk_s0$pk_s, got [$pk_got], wanted [$pk_want], mode $pk_mode, left $pk_left"
	fi
}
# A configuration already there and no detector option: every byte as it was,
# and nothing said of the detectors or push.
push_left() {
	pl_before="$1"
	shift
	fresh_root
	pl_s0="$(fake_install --analyse)"
	printf '%s\n' "$pl_before" > "$fr/Guard/analyse.json"
	pl_sum="$(cksum < "$fr/Guard/analyse.json")"
	pl_s="$(fake_install "$@")"
	if [ "$pl_s0$pl_s" != 00 ] || [ "$(cksum < "$fr/Guard/analyse.json")" != "$pl_sum" ] || grep -qE "analyse: (push|detectors|NOTE)" "$here/out"; then
		pc_fail="$pc_fail
left $pl_before, $*: status $pl_s0$pl_s, $(cat "$fr/Guard/analyse.json"), $(grep -E 'analyse: (push|detectors|NOTE)' "$here/out" | head -n 2)"
	fi
}
yes_true="push=true delivers=yes agrees=yes rest=same"
no_absent="push=absent delivers=no agrees=yes rest=same"
no_false="push=false delivers=no agrees=yes rest=same"
pc_fail=""
push_fresh "$no_absent" --analyse
said_none="$(grep -c "analyse: push" "$here/out")"
push_fresh "$no_absent" --analyse --analyse-detector staging=shadow --analyse-detector masquerade=off
push_fresh "$yes_true" --analyse --analyse-detector staging=told
said_fresh="$(grep -c -F "analyse: push is true in it: the analyser sends its told and hold alerts to guardd" "$here/out")"
push_fresh "$yes_true" --analyse --analyse-detector staging=hold
push_fresh "$yes_true" --analyse --analyse-detector discovery_burst=off --analyse-detector staging=shadow --analyse-detector masquerade=hold
push_fresh "$yes_true" --analyse --analyser-action told --analyser-hold staging
push_fresh "$no_absent" --analyse --analyser-action told --analyser-hold staging --analyse-detector staging=shadow
push_fresh "$yes_true" --analyse --analyser-action paused --analyser-hold staging --analyse-detector staging=off --analyse-detector database_reads=told
fresh_root
pf_s1="$(fake_install --analyser-action paused --analyser-hold staging)"
pf_s2="$(fake_install --analyse)"
pf_got="$(push_view - "$fr/Guard/analyse.json")"
if [ "$pf_s1$pf_s2" != 00 ] || [ "$pf_got" != "$yes_true" ]; then
	pc_fail="$pc_fail
new, the hold kept: status $pf_s1$pf_s2, got [$pf_got]"
fi
if [ -z "$pc_fail" ] && [ "$said_none$said_fresh" = 01 ]; then
	ok "a new analyser configuration has push true when a detector is told or hold, by --analyse-detector or the hold kept, and no push when none is, as python3's json reads it"
else
	bad "push in a new analyser configuration: said $said_none$said_fresh, $pc_fail"
fi

pc_fail=""
push_kept "$yes_true" '{"version": 1, "backend": "ollama", "report_s": 30, "marker": "kept"}' --analyse-detector staging=told
said_on="$(grep -c -F "analyse: push is true in it: the analyser sends its told and hold alerts to guardd" "$here/out")"
push_kept "$yes_true" '{"version": 1, "backend": "off", "marker": "kept"}' --analyse-detector staging=hold
push_kept "$yes_true" '{"version": 1, "push": true, "report_s": 30}' --analyse-detector staging=told
push_kept "$yes_true" '{"version": 1, "push": false, "detectors": {"staging": "shadow"}}' --analyse-detector masquerade=hold --analyse-detector staging=shadow
push_kept "$yes_true" '{"version": 1, "marker": "kept"}' --analyser-action told --analyser-hold database_reads
push_kept "$no_false" '{"version": 1, "backend": "off", "report_s": 30, "push": true, "detectors": {"staging": "told"}}' --analyse-detector staging=shadow
said_off="$(grep -c -F "analyse: push is false in it: no detector is told or hold, so the analyser sends nothing to guardd" "$here/out")"
push_kept "$no_false" '{"version": 1, "push": true, "marker": "kept", "detectors": {"staging": "hold"}}' --analyse-detector staging=off --analyse-detector masquerade=shadow
push_kept "$no_false" '{"version": 1, "marker": "kept"}' --analyse-detector staging=shadow
if [ -z "$pc_fail" ] && [ "$said_on$said_off" = 11 ]; then
	ok "an analyser configuration already there has push set true or false with its detectors by whether one is told or hold, every other field as it was, and the install says which"
else
	bad "push in an analyser configuration already there: said $said_on$said_off, $pc_fail"
fi

pc_fail=""
push_left '{"version": 1, "detectors": {"staging": "told"}}'
push_left '{"version": 1, "detectors": {"staging": "hold"}}' --analyser-action off
push_left '{"version": 1, "push": true, "detectors": {"staging": "shadow"}}'
push_left '{"version": 1, "push": true, "detectors": {"staging": "shadow"}}' --analyser-action off
push_left '{"version": 1, "push": false, "detectors": {"staging": "told"}}'
if [ -z "$pc_fail" ]; then
	ok "an analyser configuration already there is left byte for byte, push included, when no detector option is given, whatever its detectors and push say"
else
	bad "an analyser configuration left alone: $pc_fail"
fi

# status says whether the analyser sends its alerts to guardd, from push in its
# configuration, true only as a boolean, and names each detector held while it
# does not.
fresh_root
s0="$(fake_install --analyse --analyser-action told --analyser-hold staging --analyser-hold masquerade)"
push_status() {
	printf '%s\n' "$1" > "$fr/Guard/analyse.json"
	fake_status
}
push_notes() { printf '%s\n' "$1" | grep -c "analyser hold: NOTE: .* but push is not true in it"; }
sends="analyse: sends its told and hold alerts to guardd, as push is true in $fr/Guard/analyse.json"
nosend="analyse: does not send alerts to guardd, so nothing it finds reaches it: push is not true in $fr/Guard/analyse.json; an install with --analyse-detector DETECTOR=told or hold sets it"
pst_true="$(push_status '{"version": 1, "push": true, "detectors": {"staging": "hold", "masquerade": "hold"}}')"
pst_absent="$(push_status '{"version": 1, "detectors": {"staging": "hold", "masquerade": "hold"}}')"
pst_false="$(push_status '{"version": 1, "push": false, "detectors": {"staging": "hold", "masquerade": "told"}}')"
pst_told="$(push_status '{"version": 1, "detectors": {"staging": "told", "masquerade": "told"}}')"
pst_text="$(push_status '{"version": 1, "push": "true", "detectors": {"staging": "hold", "masquerade": "hold"}}')"
pst_shadow="$(push_status '{"version": 1, "push": true, "detectors": {"staging": "shadow"}}')"
if [ "$s0" = 0 ] \
	&& printf '%s\n' "$pst_true" | grep -qxF "$sends" && ! printf '%s\n' "$pst_true" | grep -qF "does not send" && [ "$(push_notes "$pst_true")" = 0 ] \
	&& printf '%s\n' "$pst_absent" | grep -qxF "$nosend" && ! printf '%s\n' "$pst_absent" | grep -qF "sends its told" && [ "$(push_notes "$pst_absent")" = 2 ] \
	&& printf '%s\n' "$pst_absent" | grep -qxF "analyser hold: NOTE: $fr/Guard/analyse.json has staging as hold, but push is not true in it, so the analyser sends no alert to guardd and asks for no pause; install again with --analyse-detector staging=hold, or set push to true in it" \
	&& printf '%s\n' "$pst_false" | grep -qxF "$nosend" && [ "$(push_notes "$pst_false")" = 1 ] && printf '%s\n' "$pst_false" | grep -qF "has staging as hold, but push is not true" \
	&& printf '%s\n' "$pst_told" | grep -qxF "$nosend" && [ "$(push_notes "$pst_told")" = 0 ] \
	&& printf '%s\n' "$pst_text" | grep -qxF "$nosend" && [ "$(push_notes "$pst_text")" = 2 ] \
	&& printf '%s\n' "$pst_shadow" | grep -qxF "$sends" && [ "$(push_notes "$pst_shadow")" = 0 ]; then
	ok "status says whether the analyser sends its alerts to guardd, true only for the boolean true, and names each detector held while push is not true"
else
	bad "status and push: $s0, true [$(printf '%s\n' "$pst_true" | grep -E 'analyse: (sends|does)|push is not')], absent [$(printf '%s\n' "$pst_absent" | grep -E 'analyse: (sends|does)|push is not')], false [$(printf '%s\n' "$pst_false" | grep -E 'analyse: (sends|does)|push is not')], told [$(printf '%s\n' "$pst_told" | grep -E 'analyse: (sends|does)|push is not')], text [$(printf '%s\n' "$pst_text" | grep -E 'analyse: (sends|does)|push is not')], shadow [$(printf '%s\n' "$pst_shadow" | grep -E 'analyse: (sends|does)|push is not')]"
fi
# guard-broker's own expected cdhash: a valid value is lowercased and
# written; 39 or 41 digits, a non-hex character, or all zero, is refused
# before anything is stopped; and it is not kept across an upgrade that
# omits it, matching the no-cdhash-configured state exactly.
fresh_root
s="$(fake_install --broker-cdhash 0123)"
if [ "$s" != 0 ] && grep -q "40 hex digits" "$here/out"; then
	ok "--broker-cdhash takes 40 hex digits only"
else
	bad "--broker-cdhash 0123: status $s, $(cat "$here/out")"
fi
fresh_root
s="$(fake_install --broker-cdhash 0000000000000000000000000000000000000000)"
if [ "$s" != 0 ] && grep -q "all zero" "$here/out"; then
	ok "--broker-cdhash refuses an all-zero value"
else
	bad "--broker-cdhash all zero: status $s, $(cat "$here/out")"
fi
hash=2e3eb377881dca0f24c407abcc4b933ec3d66ecf
bcbad=""
for bad in "${hash%?}" "${hash}0" "${hash%?}g"; do
	fresh_root
	s="$(fake_install --broker-cdhash "$bad")"
	{ [ "$s" != 0 ] && grep -q "40 hex digits" "$here/out"; } || bcbad="$bcbad-$bad"
done
if [ -z "$bcbad" ]; then
	ok "--broker-cdhash refuses 39 or 41 digits, and a non-hex character"
else
	bad "--broker-cdhash should have refused: $bcbad, $(cat "$here/out")"
fi
fresh_root
s="$(fake_install --broker-cdhash "$(printf '%s' "$hash" | tr 'a-f' 'A-F')")"
if [ "$s" = 0 ] && grep -qxF "  \"broker_cdhash\": \"$hash\"" "$fr/Guard/guardd.json" \
	&& plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1; then
	ok "--broker-cdhash lowercases the hash and writes it into a configuration that is valid JSON"
else
	bad "--broker-cdhash: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
baseline_s="$(fake_install)"
baseline="$(cat "$fr/Guard/guardd.json")"
fresh_root
s1="$(fake_install --broker-cdhash "$hash")"
configured="$(grep -c -xF "  \"broker_cdhash\": \"$hash\"" "$fr/Guard/guardd.json")"
s2="$(fake_install)"
after="$(cat "$fr/Guard/guardd.json")"
if [ "$baseline_s$s1$s2" = 000 ] && [ "$configured" = 1 ] && [ "$after" = "$baseline" ]; then
	ok "an upgrade that omits --broker-cdhash drops it, matching the no-cdhash-configured state exactly"
else
	bad "--broker-cdhash upgrade: status $baseline_s $s1 $s2, configured $configured, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# Guard's own guard's code directory hash: read from the guard the install
# places and written whole, the remote switch's later rewrite included;
# read again from a new guard on an upgrade, never kept; and an install
# whose guard has none is refused before anything is stopped or placed.
cdhash_now() { codesign -dv --verbose=4 "$1" 2>&1 | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f'; }
fresh_root
s="$(fake_install)"
gc="$(cdhash_now "$fr/Guard/bin/guard")"
if [ "$s" = 0 ] && [ "${#gc}" -eq 40 ] && grep -qxF "  \"guard_cdhash\": \"$gc\"," "$fr/Guard/guardd.json" \
	&& plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1; then
	ok "an install writes the code directory hash of the guard it places into a configuration that is valid JSON"
else
	bad "guard_cdhash: status $s, cdhash $gc, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s="$(fake_install --remote-sessions told)"
if [ "$s" = 0 ] && grep -qxF "  \"guard_cdhash\": \"$gc\"," "$fr/Guard/guardd.json" && grep -qF '"remote": "told"' "$fr/Guard/guardd.json"; then
	ok "the remote switch's rewrite, the install's last step, keeps guard's code directory hash"
else
	bad "guard_cdhash with the remote switch: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
pg="$here/pg"
rm -rf "$pg"
cp -R -p "$p" "$pg"
codesign --force --sign - -i local.guard.other "$pg/bin/guard" 2> /dev/null
sums "$pg"
s="$(FROM="$pg" fake_install)"
gc2="$(cdhash_now "$fr/Guard/bin/guard")"
if [ "$s" = 0 ] && [ "${#gc2}" -eq 40 ] && [ "$gc2" != "$gc" ] && grep -qxF "  \"guard_cdhash\": \"$gc2\"," "$fr/Guard/guardd.json" \
	&& ! grep -qF "$gc" "$fr/Guard/guardd.json"; then
	ok "an upgrade writes the new guard's code directory hash, never the earlier one's"
else
	bad "guard_cdhash on an upgrade: status $s, $gc then $gc2, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
pu="$here/pu"
rm -rf "$pu"
cp -R -p "$p" "$pu"
codesign --remove-signature "$pu/bin/guard"
sums "$pu"
fresh_root
before="$(cat "$fr/Guard/guardd.json")"
s="$(FROM="$pu" fake_install)"
if [ "$s" != 0 ] && grep -qF "is not signed, so guardd cannot know it by its code directory hash" "$here/out" \
	&& ! grep -q '^stopped$' "$here/out" && [ "$(cat "$fr/Guard/guardd.json")" = "$before" ] && [ "$(cat "$fr/Guard/bin/guard")" = old ]; then
	ok "an install whose guard has no code directory hash is refused before anything is stopped or placed"
else
	bad "an unsigned guard: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# The network layer's switches: off is written alone;
# --network on with --network-agents and --network-remote writes all
# three whole, kept by an upgrade, and off turns it off again.
# The switches' line is read as text: with the filter's service named it is
# followed by a comma.
net_off='  "network": {"network": "off"},'
s1="$(fake_install --network on --network-agents refused --network-remote refused)"
line1="$(grep -c -F '  "network": {"network": "on", "agents_refused": true, "remote": "refused"}' "$fr/Guard/guardd.json")"
said="$(grep -c -F "where a session's connections and sends go is recorded, on" "$here/out")"
s2="$(fake_install)"
line2="$(grep -c -F '  "network": {"network": "on", "agents_refused": true, "remote": "refused"}' "$fr/Guard/guardd.json")"
s3="$(fake_install --network off)"
if [ "$s1$s2$s3" = 000 ] && [ "$line1$said$line2" = 111 ] && grep -qxF "$net_off" "$fr/Guard/guardd.json"; then
	ok "--network on writes the switches whole, an upgrade keeps them, and off turns it off"
else
	bad "--network: status $s1 $s2 $s3, lines $line1 $said $line2, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
nbad=""
for bad in "--network yes" "--network-agents refused" "--network off --network-agents refused" "--network off --network-remote refused" "--network on --network-agents yes" "--network on --network-remote yes"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || nbad="$nbad-$bad"
done
if [ -z "$nbad" ]; then
	ok "a bad --network, --network-agents or --network-remote value, or either given with the layer off, is refused"
else
	bad "--network refusals: $nbad, $(cat "$fr/Guard/guardd.json")"
fi
fresh_root
# With no configuration there already the layer is told; over one that holds
# no switches it stays off, as it was.
s1="$(fake_install)"
kept="$(grep -c -xF "$net_off" "$fr/Guard/guardd.json")"
fresh_root
unlink "$fr/Guard/guardd.json"
s2="$(fake_install)"
line="$(grep -c -F '  "network": {"network": "told", "agents_refused": false, "remote": "told"}' "$fr/Guard/guardd.json")"
fresh_root
unlink "$fr/Guard/guardd.json"
s3="$(fake_install --network off)"
if [ "$s1$s2$s3" = 000 ] && [ "$kept" = 1 ] && [ "$line" = 1 ] && grep -qxF "$net_off" "$fr/Guard/guardd.json"; then
	ok "a fresh install tells of connections, one over a configuration without the switches does not, and --network off is kept to"
else
	bad "--network by default: status $s1 $s2 $s3, kept $kept, line $line, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# The filter's channel (R-023): --network told or on names the service in
# guardd's configuration and declares it beside the control service's in the
# launchd job; off, and nothing given, write neither; an upgrade keeps both
# with the switch kept and removes both when it is turned off.
ns_key() { plutil_or none -extract network_service raw -o - "$fr/Guard/guardd.json"; }
ns_mach() { plutil -convert json -o - "$fr/guardd.plist" 2> /dev/null | grep -c '"local.guard.network.a":true'; }
ns_ctl() { plutil -convert json -o - "$fr/guardd.plist" 2> /dev/null | grep -c '"local.guard.control.a":true'; }
ns_state() { printf '%s/%s/%s' "$(ns_key)" "$(ns_mach)" "$(ns_ctl)"; }
fresh_root
s1="$(fake_install)"
st1="$(ns_state)"
s2="$(fake_install --network told)"
st2="$(ns_state)"
said2="$(grep -c -F "none is refused: that needs the filter, whose channel guardd serves at local.guard.network.a, and no filter is installed" "$here/out")"
lint2="$(plutil -lint "$fr/guardd.plist" > /dev/null 2>&1 && echo ok)"
s3="$(fake_install)"
st3="$(ns_state)"
s4="$(fake_install --network off)"
st4="$(ns_state)"
lint4="$(plutil -lint "$fr/guardd.plist" > /dev/null 2>&1 && echo ok)"
s5="$(fake_install --network on --network-agents refused)"
st5="$(ns_state)"
s6="$(fake_install)"
st6="$(ns_state)"
if [ "$s1$s2$s3$s4$s5$s6" = 000000 ] && [ "$st1" = none/0/1 ] && [ "$st2" = local.guard.network/1/1 ] && [ "$st3" = "$st2" ] && [ "$st4" = none/0/1 ] \
	&& [ "$st5" = "$st2" ] && [ "$st6" = "$st2" ] && [ "$said2" = 1 ] && [ "$lint2$lint4" = okok ]; then
	ok "--network told or on names the filter's service in the configuration and the launchd job, none or off writes neither, an upgrade keeps both and off removes both"
else
	bad "the filter's service: status $s1$s2$s3$s4$s5$s6, state $st1 $st2 $st3 $st4 $st5 $st6, said $said2, lint $lint2$lint4, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# Each slot's job names its own service and never the bare name or the other's.
sj_ok=yes
for sj_s in a b; do
	sj_j="$(. "$lib"; net=on; slot_job_text "$sj_s" | plutil -convert json -o - - 2> /dev/null)"
	sj_got="$(printf '%s\n' "$sj_j" | grep -o '"local\.guard\.network[.a-z]*":true' | tr '\n' ' ')"
	[ "$sj_got" = "\"local.guard.network.$sj_s\":true " ] || sj_ok="slot $sj_s: $sj_got"
done
[ "$sj_ok" = yes ] && ok "each slot's job declares the filter's service at its own name alone" || bad "the filter's service in a slot's job: $sj_ok"
# The one name: the control crate's constant, which the filter's own
# identifier does not stand in for.
rust_name="$(sed -n 's/^ *pub const NETWORK_SERVICE: &str = "\(.*\)";$/\1/p' "$repo/crates/control/src/lib.rs")"
inst_name="$(. "$lib"; printf '%s' "$network_service")"
if [ -n "$rust_name" ] && [ "$rust_name" = "$inst_name" ] && [ "$inst_name" != "$(. "$lib"; printf '%s' "$service")" ]; then
	ok "the installer names the filter's service as control::paths::NETWORK_SERVICE does, apart from the control service's"
else
	bad "the filter's service name: installer $inst_name, control crate $rust_name"
fi
# The filter's pin: --filter-cdhash, with the layer told or on, writes
# network_filter_cdhash beside network_service, in lower case; it is written
# only when given and not kept by an upgrade; and it is refused when it is
# malformed, all zero, or given with the layer off, before anything changes.
fh_hash=2e3eb377881dca0f24c407abcc4b933ec3d66ecf
fh_key() { plutil_or none -extract network_filter_cdhash raw -o - "$fr/Guard/guardd.json"; }
fresh_root
s1="$(fake_install --network told)"
k1="$(fh_key)"
s2="$(fake_install --network told --filter-cdhash 2E3EB377881DCA0F24C407ABCC4B933EC3D66ECF)"
k2="$(fh_key)"
sv2="$(ns_key)"
valid2="$(plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1 && echo ok)"
said2="$(grep -c -F "guardd's channel admits as guard-filter only a program with code directory hash $fh_hash, beside the identifier" "$here/out")"
s3="$(fake_install)"
k3="$(fh_key)"
sv3="$(ns_key)"
said3="$(grep -c -F "any program signed with the identifier alone" "$here/out")"
s4="$(fake_install --filter-cdhash $fh_hash)"
k4="$(fh_key)"
if [ "$s1$s2$s3$s4" = 0000 ] && [ "$k1" = none ] && [ "$k2" = "$fh_hash" ] && [ "$sv2" = local.guard.network ] && [ "$valid2" = ok ] && [ "$said2" = 1 ] \
	&& [ "$k3" = none ] && [ "$sv3" = local.guard.network ] && [ "$said3" = 1 ] && [ "$k4" = "$fh_hash" ]; then
	ok "--filter-cdhash is written in lower case beside the filter's service only when given, not kept by an upgrade, and kept for the service that stays"
else
	bad "the filter's pin: status $s1$s2$s3$s4, keys $k1 $k2 $k3 $k4, service $sv2 $sv3, said $said2 $said3, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
fh_bad=""
for fh_case in "--network told --filter-cdhash 2e3e" "--network told --filter-cdhash zz3eb377881dca0f24c407abcc4b933ec3d66ecf" "--network told --filter-cdhash ${fh_hash}0" "--network told --filter-cdhash 0000000000000000000000000000000000000000" "--network off --filter-cdhash $fh_hash" "--filter-cdhash $fh_hash"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $fh_case)"
	[ "$s" != 0 ] || fh_bad="$fh_bad-$fh_case"
done
if [ -z "$fh_bad" ] && [ "$(cat "$fr/Guard/guardd.json")" = '{"version": 1}' ]; then
	ok "a malformed or all zero --filter-cdhash, and one given with the layer off or not given, is refused before anything is written"
else
	bad "--filter-cdhash refusals: accepted $fh_bad, $(cat "$fr/Guard/guardd.json")"
fi
fresh_root
# Another process's task ports (R-033): both refused is
# the default; each pair is written whole, the default too, and kept by an
# upgrade.
op_def='  "other_process": "refused", "other_process_read": "refused",'
s1="$(fake_install)"
def="$(grep -c -xF "$op_def" "$fr/Guard/guardd.json")"
said="$(grep -c -F "a session's request for another process's task control port, or to suspend it: refused; for its task read port: refused" "$here/out")"
s2="$(fake_install --other-process told)"
told="$(grep -c -xF '  "other_process": "told", "other_process_read": "told",' "$fr/Guard/guardd.json")"
s3="$(fake_install)"
kept="$(grep -c -xF '  "other_process": "told", "other_process_read": "told",' "$fr/Guard/guardd.json")"
keptsaid="$(grep -c -F "kept from the installed configuration; --other-process refused --other-process-read refused gives the default" "$here/out")"
s4="$(fake_install --other-process refused --other-process-read told)"
both="$(grep -c -xF '  "other_process": "refused", "other_process_read": "told",' "$fr/Guard/guardd.json")"
s5="$(fake_install --other-process-read off)"
off_read="$(grep -c -xF '  "other_process": "refused", "other_process_read": "off",' "$fr/Guard/guardd.json")"
s6="$(fake_install --other-process off)"
off_all="$(grep -c -xF '  "other_process": "off", "other_process_read": "off",' "$fr/Guard/guardd.json")"
s7="$(fake_install --other-process refused --other-process-read refused)"
if [ "$s1$s2$s3$s4$s5$s6$s7" = 0000000 ] && [ "$def$said$told$kept$keptsaid$both$off_read$off_all" = 11111111 ] && grep -qxF "$op_def" "$fr/Guard/guardd.json"; then
	ok "--other-process and --other-process-read write the pair whole, the default too, and an upgrade keeps it"
else
	bad "--other-process: status $s1$s2$s3$s4$s5$s6$s7, lines $def$said$told$kept$keptsaid$both$off_read$off_all, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# Stating one setting keeps the other as installed, never resets it to its
# default: a read port told stays told when only the rest is restated;
# a read port kept is held to the rest where that is loosened; a rest kept
# is held when only the read port is given.
other_pair() { sed -n 's/^  "other_process": "\([a-z]*\)", "other_process_read": "\([a-z]*\)",$/\1 \2/p' "$fr/Guard/guardd.json"; }
s1="$(fake_install --other-process refused --other-process-read told)"
s2="$(fake_install --other-process refused)"
keep_read="$(other_pair)"
s3="$(fake_install --other-process told)"
clamped="$(other_pair)"
s4="$(fake_install --other-process refused --other-process-read off)"
s5="$(fake_install --other-process refused)"
keep_off="$(other_pair)"
s6="$(fake_install --other-process off --other-process-read off)"
s7="$(fake_install --other-process-read off)"
keep_rest="$(other_pair)"
s8="$(fake_install --other-process-read told)"
if [ "$s1$s2$s3$s4$s5$s6$s7" = 0000000 ] && [ "$s8" != 0 ] && [ "$keep_read" = "refused told" ] && [ "$clamped" = "told told" ] \
	&& [ "$keep_off" = "refused off" ] && [ "$keep_rest" = "off off" ]; then
	ok "an --other-process or --other-process-read not given keeps the installed value, held to the rest as it now is"
else
	bad "--other-process kept: status $s1$s2$s3$s4$s5$s6$s7 $s8, $keep_read | $clamped | $keep_off | $keep_rest, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
obad=""
for bad in "--other-process on" "--other-process-read yes" "--other-process told --other-process-read refused" "--other-process off --other-process-read told" "--other-process off --other-process-read refused"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || obad="$obad-$bad"
done
if [ -z "$obad" ] && grep -q "stricter than --other-process" "$here/out"; then
	ok "a bad --other-process or --other-process-read value, or a read port stricter than the rest, is refused"
else
	bad "--other-process refusals: $obad, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# The volumes: told with none named is the default, written too;
# --volumes and --volume-own write the setting and the list whole, an upgrade
# keeps each unless it is given again, and told with none turns it back.
s1="$(fake_install --volumes refused --volume-own '/Volumes/My Disk' --volume-own /Volumes/Backup)"
line1="$(grep -c -xF '  "volumes": {"setting": "refused", "own": ["/Volumes/My Disk", "/Volumes/Backup"]},' "$fr/Guard/guardd.json")"
said="$(grep -c -F "is refused once per session and volume" "$here/out")"
s2="$(fake_install)"
line2="$(grep -c -xF '  "volumes": {"setting": "refused", "own": ["/Volumes/My Disk", "/Volumes/Backup"]},' "$fr/Guard/guardd.json")"
s3="$(fake_install --volumes told --volume-own /Volumes/Other)"
line3="$(grep -c -xF '  "volumes": {"setting": "told", "own": ["/Volumes/Other"]},' "$fr/Guard/guardd.json")"
s4="$(fake_install --volumes off)"
line4="$(grep -c -xF '  "volumes": {"setting": "off", "own": ["/Volumes/Other"]},' "$fr/Guard/guardd.json")"
if [ "$s1$s2$s3$s4" = 0000 ] && [ "$line1$said$line2$line3$line4" = 11111 ]; then
	ok "--volumes and --volume-own are written whole, an upgrade keeps each, and each is replaced when given again"
else
	bad "--volumes: status $s1 $s2 $s3 $s4, lines $line1 $said $line2 $line3 $line4, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
vol_def='  "volumes": {"setting": "told", "own": []},'
fresh_root
s1="$(fake_install --volumes told)"
if [ "$s1" = 0 ] && grep -qxF "$vol_def" "$fr/Guard/guardd.json"; then
	ok "told, the default, with no volume named, is written too"
else
	bad "--volumes told: status $s1, $(cat "$fr/Guard/guardd.json")"
fi
fresh_root
vbad=""
for bad in "--volumes on" "--volumes Told" "--volume-own relative/x" "--volume-own /" "--volume-own //"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space but the last.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || vbad="$vbad-$bad"
done
mounts=""
n=0
while [ "$n" -le 64 ]; do
	mounts="$mounts --volume-own /Volumes/v$n"
	n=$((n + 1))
done
# shellcheck disable=SC2086 # the mount points have no space.
s="$(fake_install $mounts)"
[ "$s" != 0 ] || vbad="$vbad-65"
if [ -z "$vbad" ]; then
	ok "a bad --volumes value, a mount point that is not absolute or is the root, and more than 64 are refused"
else
	bad "--volumes refusals: $vbad, $(cat "$fr/Guard/guardd.json")"
fi
fresh_root
# Mount points as macOS names its volumes, a curly apostrophe, brackets and
# letters of any language, and a quotation mark and a backslash: each is
# written as JSON and read back whole, kept by an upgrade, and cleared by
# --no-volume-own.
mp1="/Volumes/Work’s Drive (2)"
mp2="/Volumes/Café 日本"
mp3='/Volumes/a"b\c'
s1="$(fake_install --volume-own "$mp1" --volume-own "$mp2" --volume-own "$mp3")"
gj="$fr/Guard/guardd.json"
b1="$(plutil -extract volumes.own.0 raw -o - "$gj" 2> /dev/null)"
b2="$(plutil -extract volumes.own.1 raw -o - "$gj" 2> /dev/null)"
b3="$(plutil -extract volumes.own.2 raw -o - "$gj" 2> /dev/null)"
s2="$(fake_install)"
k3="$(plutil -extract volumes.own.2 raw -o - "$gj" 2> /dev/null)"
s3="$(fake_install --no-volume-own)"
same=""
[ "$b1" = "$mp1" ] && same="${same}1"
[ "$b2" = "$mp2" ] && same="${same}2"
[ "$b3" = "$mp3" ] && same="${same}3"
[ "$k3" = "$mp3" ] && same="${same}k"
gone=no
! grep -qxF "$vol_def" "$gj" || gone=yes
if [ "$s1$s2$s3" = 000 ] && [ "$same" = 123k ] && [ "$gone" = yes ]; then
	ok "a mount point with an apostrophe, brackets, letters of any language, a quotation mark or a backslash is written whole and kept, and --no-volume-own clears the list"
else
	bad "--volume-own with such mount points: status $s1 $s2 $s3, read back whole: $same, list gone: $gone"
fi
fresh_root
s1="$(fake_install --volumes refused --volume-own /Volumes/Keep)"
s2="$(fake_install --no-volume-own)"
if [ "$s1$s2" = 00 ] && grep -qxF '  "volumes": {"setting": "refused", "own": []},' "$gj"; then
	ok "--no-volume-own empties the list and keeps the setting"
else
	bad "--no-volume-own: status $s1 $s2, $(cat "$gj")"
fi
# The same mount point is judged alike in every locale: a C1 control character
# (U+0085) is no control byte, and a byte below a space is one, wherever the
# script is run; and an installed entry that is empty is dropped, not fatal.
fresh_root
nel="$(printf '/Volumes/a\302\205b')"
nels=""
for loc in C en_US.UTF-8; do
	s="$(LC_ALL=$loc; export LC_ALL; fake_install --volume-own "$nel")"
	[ "$s" = 0 ] || nels="$nels-accepted-$loc"
	got="$(plutil -extract volumes.own.0 raw -o - "$fr/Guard/guardd.json" 2> /dev/null)"
	[ "$got" = "$nel" ] || nels="$nels-kept-$loc"
	for byte in '\001' '\037' '\177' '\012'; do
		s="$(LC_ALL=$loc; export LC_ALL; fake_install --volume-own "$(printf "/Volumes/a${byte}b")")"
		[ "$s" != 0 ] || nels="$nels-control-$byte-$loc"
	done
done
if [ -z "$nels" ]; then
	ok "a mount point is judged alike in every locale: U+0085 is kept, a control byte is refused"
else
	bad "--volume-own in two locales: $nels"
fi
fresh_root
printf '{"version": 1, "volumes": {"setting": "told", "own": ["", "/Volumes/Keep", ""]}}\n' > "$fr/Guard/guardd.json"
s="$(fake_install)"
if [ "$s" = 0 ] && [ "$(plutil -extract volumes.own.0 raw -o - "$fr/Guard/guardd.json" 2> /dev/null)" = /Volumes/Keep ] && ! plutil -extract volumes.own.1 raw -o - "$fr/Guard/guardd.json" > /dev/null 2>&1; then
	ok "an empty installed own volume is dropped by an upgrade, the others kept"
else
	bad "an empty installed own volume: status $s, $(cat "$fr/Guard/guardd.json")"
fi
# A damaged configuration is never read as one with no settings in it.
fresh_root
printf '{"version": 1, "footholds": {"remote": "refused"}, "network": {' > "$fr/Guard/guardd.json"
d_was="$(cat "$fr/Guard/guardd.json")"
s="$(fake_install)"
if [ "$s" != 0 ] && grep -q "guardd.json is damaged, so the settings in it cannot be kept" "$here/out" && [ "$(cat "$fr/Guard/guardd.json")" = "$d_was" ]; then
	ok "an upgrade over damaged settings is refused, and the file left as it is"
else
	bad "an upgrade over damaged settings: status $s, $(tail -2 "$here/out")"
fi

# An installed own volume that is no string, one that ends in a line break and a
# list that is no list are refused with a message, not left out.
fresh_root
ibad=""
printf '{"version": 1, "volumes": {"setting": "told", "own": ["/Volumes/Keep", 5, "/Volumes/Later"]}}\n' > "$fr/Guard/guardd.json"
s="$(fake_install)"
{ [ "$s" != 0 ] && grep -q "is not a string" "$here/out"; } || ibad="$ibad-nonstring"
printf '{"version": 1, "volumes": {"setting": "told", "own": ["/Volumes/Keep\\n"]}}\n' > "$fr/Guard/guardd.json"
s="$(fake_install)"
{ [ "$s" != 0 ] && grep -q "holds a control character" "$here/out"; } || ibad="$ibad-newline"
printf '{"version": 1, "volumes": {"setting": "told", "own": "/Volumes/Keep"}}\n' > "$fr/Guard/guardd.json"
s="$(fake_install)"
{ [ "$s" != 0 ] && grep -q "are not a list" "$here/out"; } || ibad="$ibad-notlist"
printf '{"version": 1, "volumes": {"setting": "told", "own": ["/Volumes/Keep", "/Volumes/Two"]}}\n' > "$fr/Guard/guardd.json"
s="$(fake_install)"
{ [ "$s" = 0 ] && [ "$(plutil -extract volumes.own.1 raw -o - "$fr/Guard/guardd.json" 2> /dev/null)" = /Volumes/Two ]; } || ibad="$ibad-kept"
if [ -z "$ibad" ]; then
	ok "an installed own volume that is no string, ends in a line break or is no list is refused with a message; a good list is kept"
else
	bad "installed own volumes: $ibad"
fi
fresh_root
long="/Volumes/$(printf 'a%.0s' $(seq 1 1100))"
tab="$(printf '/Volumes/a\tb')"
bytes="$(printf '/Volumes/a\377b')"
vbad=""
s="$(fake_install --volume-own "$tab")"
[ "$s" != 0 ] || vbad="$vbad-tab"
s="$(fake_install --volume-own "$bytes")"
[ "$s" != 0 ] || vbad="$vbad-bytes"
s="$(fake_install --volume-own "$long")"
[ "$s" != 0 ] || vbad="$vbad-long"
s="$(fake_install --no-volume-own --volume-own /Volumes/x)"
[ "$s" != 0 ] || vbad="$vbad-both"
if [ -z "$vbad" ]; then
	ok "a mount point with a control character, bytes that are not UTF-8 or more than 1024 bytes, and --no-volume-own with --volume-own, are refused"
else
	bad "--volume-own refusals: $vbad"
fi
fresh_root
# A session's run of sudo and the rest that would make it root (R-042):
# refused is the default; each setting is written, the default too, and kept
# by an upgrade; a bad value is refused; and each setting is said.
s1="$(fake_install)"
def="$(grep -c -xF '  "session_root": "refused",' "$fr/Guard/guardd.json")"
said="$(grep -c -F "a session's run of sudo, su, login or the system's authorisation helpers, or of a set-ID program Apple did not sign: refused (refused by default" "$here/out")"
nokept="$(grep -c -F "kept from the installed configuration; --session-root" "$here/out")"
s2="$(fake_install --session-root told)"
told="$(grep -c -xF '  "session_root": "told",' "$fr/Guard/guardd.json")"
toldsaid="$(grep -c -F "Apple did not sign: told (refused by default" "$here/out")"
s3="$(fake_install)"
kept="$(grep -c -xF '  "session_root": "told",' "$fr/Guard/guardd.json")"
keptsaid="$(grep -c -F "kept from the installed configuration; --session-root refused gives the default" "$here/out")"
s4="$(fake_install --session-root off)"
off="$(grep -c -xF '  "session_root": "off",' "$fr/Guard/guardd.json")"
s5="$(fake_install --session-root refused)"
nokept_given="$(grep -c -F "kept from the installed configuration; --session-root" "$here/out")"
if [ "$s1$s2$s3$s4$s5" = 00000 ] && [ "$def$said$told$toldsaid$kept$keptsaid$off$nokept$nokept_given" = 111111100 ] && grep -qxF '  "session_root": "refused",' "$fr/Guard/guardd.json"; then
	ok "--session-root writes each setting, the default too, and an upgrade keeps it"
else
	bad "--session-root: status $s1$s2$s3$s4$s5, lines $def$said$told$toldsaid$kept$keptsaid$off$nokept$nokept_given, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s1="$(fake_install --session-root told --other-process told)"
both="$(grep -c -xF '  "session_root": "told",' "$fr/Guard/guardd.json")$(grep -c -F '  "other_process": "told", "other_process_read": "told"' "$fr/Guard/guardd.json")"
s2="$(fake_install --other-process refused)"
keep="$(grep -c -xF '  "session_root": "told",' "$fr/Guard/guardd.json")"
if [ "$s1$s2" = 00 ] && [ "$both" = 11 ] && [ "$keep" = 1 ]; then
	ok "--session-root and --other-process are written and kept apart"
else
	bad "--session-root with --other-process: status $s1$s2, $both $keep, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
rbad=""
for bad in "--session-root on" "--session-root yes" "--session-root Refused"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || rbad="$rbad-$bad"
done
if [ -z "$rbad" ] && grep -q "session-root is off, told or refused" "$here/out"; then
	ok "a bad --session-root value is refused"
else
	bad "--session-root refusals: $rbad, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# A file named like Guard's command put on the PATH (R-038): refused is the
# default; each setting is written, the default too, and kept by an upgrade.
s1="$(fake_install)"
def="$(grep -c -xF '  "path_lookalike": "refused",' "$fr/Guard/guardd.json")"
said="$(grep -c -F "a session's putting a file named like Guard's command, guard among them, in a folder on the PATH that R-013 names: refused (refused by default" "$here/out")"
s2="$(fake_install --path-lookalike told)"
told="$(grep -c -xF '  "path_lookalike": "told",' "$fr/Guard/guardd.json")"
told_said="$(grep -c -F "that R-013 names: told (refused by default" "$here/out")"
s3="$(fake_install)"
kept="$(grep -c -xF '  "path_lookalike": "told",' "$fr/Guard/guardd.json")"
keptsaid="$(grep -c -F "kept from the installed configuration; --path-lookalike refused gives the default" "$here/out")"
s4="$(fake_install --path-lookalike off)"
off="$(grep -c -xF '  "path_lookalike": "off",' "$fr/Guard/guardd.json")"
s5="$(fake_install --other-process told)"
off_kept="$(grep -c -xF '  "path_lookalike": "off",' "$fr/Guard/guardd.json")"
s6="$(fake_install --path-lookalike refused)"
if [ "$s1$s2$s3$s4$s5$s6" = 000000 ] && [ "$def$said$told$told_said$kept$keptsaid$off$off_kept" = 11111111 ] && grep -qxF '  "path_lookalike": "refused",' "$fr/Guard/guardd.json"; then
	ok "--path-lookalike writes each setting, the default too, and an upgrade keeps it"
else
	bad "--path-lookalike: status $s1$s2$s3$s4$s5$s6, lines $def$said$told$told_said$kept$keptsaid$off$off_kept, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
lbad=""
for bad in "--path-lookalike on" "--path-lookalike yes" "--path-lookalike Told"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || lbad="$lbad-$bad"
done
if [ -z "$lbad" ] && grep -q -- "--path-lookalike is off, told or refused" "$here/out"; then
	ok "a bad --path-lookalike value is refused"
else
	bad "--path-lookalike refusals: $lbad, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# What a session runs (R-103): told is the default; each setting is written,
# the default too, and kept by an upgrade.
s1="$(fake_install)"
def="$(grep -c -xF '  "session_tools": "told",' "$fr/Guard/guardd.json")"
said="$(grep -c -F "programs a session runs, of a named kind or doing one of a few things: told once for each session, never refused" "$here/out")"
s2="$(fake_install --session-tools off)"
off="$(grep -c -xF '  "session_tools": "off",' "$fr/Guard/guardd.json")"
off_said="$(grep -c -F "programs a session runs: not told, --session-tools off" "$here/out")"
s3="$(fake_install --other-process told)"
kept="$(grep -c -xF '  "session_tools": "off",' "$fr/Guard/guardd.json")"
keptsaid="$(grep -c -F "kept from the installed configuration; --session-tools told gives the default" "$here/out")"
s4="$(fake_install --session-tools told)"
if [ "$s1$s2$s3$s4" = 0000 ] && [ "$def$said$off$off_said$kept$keptsaid" = 111111 ] && grep -qxF '  "session_tools": "told",' "$fr/Guard/guardd.json"; then
	ok "--session-tools writes each setting, the default too, and an upgrade keeps it"
else
	bad "--session-tools: status $s1$s2$s3$s4, lines $def$said$off$off_said$kept$keptsaid, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
tbad=""
for bad in "--session-tools on" "--session-tools refused" "--session-tools Off"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || tbad="$tbad-$bad"
done
if [ -z "$tbad" ] && grep -q -- "--session-tools is off or told" "$here/out"; then
	ok "a bad --session-tools value is refused"
else
	bad "--session-tools refusals: $tbad, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# A change to a record of what happened (R-044): refused is the default; each
# setting is written, the default too, and kept by an upgrade.
s1="$(fake_install)"
def="$(grep -c -xF '  "traces": "refused",' "$fr/Guard/guardd.json")"
said="$(grep -c -F "or a mail store or rule: refused (refused by default)" "$here/out")"
s2="$(fake_install --traces told)"
told="$(grep -c -xF '  "traces": "told",' "$fr/Guard/guardd.json")"
s3="$(fake_install --other-process told)"
kept="$(grep -c -xF '  "traces": "told",' "$fr/Guard/guardd.json")"
keptsaid="$(grep -c -F "kept from the installed configuration; --traces refused gives the default" "$here/out")"
s4="$(fake_install --traces off)"
off="$(grep -c -xF '  "traces": "off",' "$fr/Guard/guardd.json")"
s5="$(fake_install --traces refused)"
if [ "$s1$s2$s3$s4$s5" = 00000 ] && [ "$def$said$told$kept$keptsaid$off" = 111111 ] && grep -qxF '  "traces": "refused",' "$fr/Guard/guardd.json"; then
	ok "--traces writes each setting, the default too, and an upgrade keeps it"
else
	bad "--traces: status $s1$s2$s3$s4$s5, lines $def$said$told$kept$keptsaid$off, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
tbad=""
for bad in "--traces on" "--traces Told"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || tbad="$tbad-$bad"
done
if [ -z "$tbad" ] && grep -q -- "--traces is off, told or refused" "$here/out"; then
	ok "a bad --traces value is refused"
else
	bad "--traces refusals: $tbad, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
# A disguised name or program (R-045): told is the default; each setting is
# written, the default too, and kept by an upgrade.
s1="$(fake_install)"
def="$(grep -c -xF '  "disguise": "told",' "$fr/Guard/guardd.json")"
said="$(grep -c -F "a file a session makes or runs whose name or place is made to be taken for something else: told, never refused" "$here/out")"
s2="$(fake_install --disguise off)"
off="$(grep -c -xF '  "disguise": "off",' "$fr/Guard/guardd.json")"
off_said="$(grep -c -F "disguised names and programs: not told, --disguise off" "$here/out")"
s3="$(fake_install --other-process told)"
kept="$(grep -c -xF '  "disguise": "off",' "$fr/Guard/guardd.json")"
keptsaid="$(grep -c -F "kept from the installed configuration; --disguise told gives the default" "$here/out")"
s4="$(fake_install --disguise told)"
if [ "$s1$s2$s3$s4" = 0000 ] && [ "$def$said$off$off_said$kept$keptsaid" = 111111 ] && grep -qxF '  "disguise": "told",' "$fr/Guard/guardd.json"; then
	ok "--disguise writes each setting, the default too, and an upgrade keeps it"
else
	bad "--disguise: status $s1$s2$s3$s4, lines $def$said$off$off_said$kept$keptsaid, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
dbad=""
for bad in "--disguise on" "--disguise refused" "--disguise Off"; do
	# shellcheck disable=SC2086 # each case is whole options, none with a space.
	s="$(fake_install $bad)"
	[ "$s" != 0 ] || dbad="$dbad-$bad"
done
if [ -z "$dbad" ] && grep -q -- "--disguise is off or told" "$here/out"; then
	ok "a bad --disguise value is refused"
else
	bad "--disguise refusals: $dbad, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s="$(fake_install --content-sessions told --handler 'a"b=own:platform:x')"
if [ "$s" != 0 ] && grep -q "unexpected character" "$here/out"; then
	ok "--handler takes only the characters guardd's forms use"
else
	bad "--handler with a quotation mark: status $s, $(cat "$here/out")"
fi
# A handler guardd would refuse, given or kept from the
# installed configuration, stops the install before anything is stopped;
# and a handler given with the content switch off is refused, not dropped.
fresh_root
before="$(cat "$fr/Guard/guardd.json")"
s="$(fake_install --content-sessions told --handler stand-in=own:path:/S/StandIn)"
if [ "$s" != 0 ] && grep -q "guardd would refuse the handler stand-in=own:path:/S/StandIn, so nothing was changed" "$here/out" \
	&& ! grep -q '^stopped$' "$here/out" && [ "$(cat "$fr/Guard/guardd.json")" = "$before" ]; then
	ok "a handler guardd would refuse stops the install before anything is stopped"
else
	bad "a handler guardd refuses: status $s, $(cat "$here/out")"
fi
fresh_root
printf '{"version": 1, "footholds": {"content": "told", "handlers": ["old=own:path:/S/Old"]}}\n' > "$fr/Guard/guardd.json"
s="$(fake_install)"
if [ "$s" != 0 ] && grep -q "guardd would refuse the handler old=own:path:/S/Old" "$here/out" && ! grep -q '^stopped$' "$here/out"; then
	ok "an installed handler this guardd would refuse stops an upgrade that keeps it, before anything is stopped"
else
	bad "an installed handler guardd refuses: status $s, $(cat "$here/out")"
fi
fresh_root
s="$(fake_install --handler stand-in=own:platform:com.apple.caffeinate)"
if [ "$s" != 0 ] && grep -q "means something only with --content-sessions told or refused" "$here/out" && ! grep -q '^stopped$' "$here/out"; then
	ok "--handler with the content switch off is refused, not dropped"
else
	bad "--handler with content off: status $s, $(cat "$here/out")"
fi
# The remote switch is written as the install's last step,
# once guardd answers without it; from an SSH login it is turned on only
# when --remote-over-ssh asks, and while it is on, nothing is installed
# from one.
fresh_root
s="$(fake_install --remote-sessions told)"
steps="$(grep -n -E '^(2\. The configuration|11\. Wait for guardd to enforce, not merely answer|12\. The remote switch, last)$' "$here/out" | cut -d: -f2 | tr '\n' '|')"
if [ "$s" = 0 ] && [ "$steps" = "2. The configuration|11. Wait for guardd to enforce, not merely answer|12. The remote switch, last|" ] \
	&& grep -qxF "$told_both" "$fr/Guard/guardd.json" && grep -qF "written as the install's last step" "$here/out"; then
	ok "the remote switch is written last, after guardd answers without it"
else
	bad "the remote switch last: status $s, steps $steps, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
before="$(cat "$fr/Guard/guardd.json")"
s="$(FROM_SSH=yes fake_install --remote-sessions told)"
if [ "$s" != 0 ] && grep -q "this runs in an SSH login" "$here/out" && grep -q -- "--remote-over-ssh" "$here/out" \
	&& ! grep -q '^stopped$' "$here/out" && [ "$(cat "$fr/Guard/guardd.json")" = "$before" ]; then
	ok "from an SSH login, the remote switch is not turned on unasked, and nothing is changed"
else
	bad "the remote switch from SSH: status $s, $(cat "$here/out")"
fi
fresh_root
s="$(FROM_SSH=yes fake_install --remote-sessions refused --remote-over-ssh)"
if [ "$s" = 0 ] && grep -q "as --remote-over-ssh asks" "$here/out" && grep -q '^12\. The remote switch, last$' "$here/out" \
	&& grep -qxF '  "footholds": {"remote": "refused", "content": "off", "exposed": "told"},' "$fr/Guard/guardd.json"; then
	ok "--remote-over-ssh turns the switch on from an SSH login, as the install's last step"
else
	bad "--remote-over-ssh: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
printf '{"version": 1, "footholds": {"remote": "told"}}\n' > "$fr/Guard/guardd.json"
s1="$(FROM_SSH=yes fake_install)"
said="$(grep -c "the remote switch is on, so every SSH login is a session" "$here/out")"
stopped="$(grep -c '^stopped$' "$here/out")"
s2="$(FROM_SSH=yes fake_install --remote-sessions off --remote-over-ssh)"
if [ "$s1" != 0 ] && [ "$s2" != 0 ] && [ "$said$stopped" = 10 ]; then
	ok "while the remote switch is on, nothing is installed from an SSH login, even to turn it off"
else
	bad "an install from SSH with the switch on: status $s1 $s2, said $said, stopped $stopped, $(cat "$here/out")"
fi
fresh_root
before="$(cat "$fr/Guard/guardd.json")"
s1="$(FROM_SSH=yes fake_install)"
named="$(grep -c -F -- "give --remote-sessions off to leave it off" "$here/out")"
stopped="$(grep -c '^stopped$' "$here/out")"
same="$([ "$(cat "$fr/Guard/guardd.json")" = "$before" ] && echo yes)"
s2="$(FROM_SSH=yes fake_install --remote-sessions off --exposed-sessions off)"
if [ "$s1" != 0 ] && [ "$named$stopped$same" = 10yes ] && [ "$s2" = 0 ] && ! grep -q "this runs in an SSH login" "$here/out" \
	&& ! grep -q '^12\.' "$here/out" && grep -qxF '  "footholds": {"remote": "off", "content": "off", "exposed": "off"},' "$fr/Guard/guardd.json"; then
	ok "from an SSH login, the default never turns the remote switch on unasked: nothing changes, --remote-sessions off is named, and with it the install is as before"
else
	bad "an install from SSH by default: status $s1 $s2, named $named, stopped $stopped, unchanged ${same:-no}, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# At the Mac, with the remote switch on, a login of the sudo
# caller's left open, or anything named like one, never stops an install
# or upgrade; it is named, by pid and path, in a note.
fresh_root
printf '{"version": 1, "footholds": {"remote": "told", "exposed": "told"}}\n' > "$fr/Guard/guardd.json"
s="$(SUDO_UID=501 OPEN_LOGINS='4242 /Users/dev/anywhere/mosh-server' fake_install)"
if [ "$s" = 0 ] && grep -qF "NOTE: an SSH login or mosh session of uid 501, who ran sudo, is open (4242 /Users/dev/anywhere/mosh-server); it does not stop this install" "$here/out" \
	&& grep -qF '"footholds": {"remote": "told", "content": "off", "exposed": "told"}' "$fr/Guard/guardd.json"; then
	ok "at the Mac with the remote switch on, a login of the sudo caller's left open stops nothing and is named in a note"
else
	bad "an upgrade at the Mac with a login open: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# What a session may name goes through clean, and at most three
# entries are named.
fresh_root
printf '{"version": 1, "footholds": {"remote": "told", "exposed": "told"}}\n' > "$fr/Guard/guardd.json"
s="$(SUDO_UID=501 OPEN_LOGINS="$(printf '1 /a/mosh-server\n2 /b/x\033[31m/mosh-server\n3 /c/sshd-session\n4 /d/mosh-server\n5 /e/mosh-server')" fake_install)"
if [ "$s" = 0 ] && grep -qF "is open (1 /a/mosh-server, 2 /b/x?[31m/mosh-server, 3 /c/sshd-session, and 2 more); it does not stop this install" "$here/out" \
	&& ! grep -q "$(printf '\033')" "$here/out"; then
	ok "the open logins' note is cleaned of control bytes and names at most three, saying how many more"
else
	bad "the open logins' note: status $s, $(grep -F 'NOTE: an SSH login' "$here/out" | od -c | head -n 5)"
fi
# The install's own check, with the real login_session, over
# stand-in guards. standin_guard PATH NAME WORD makes one that answers
# login-session with WORD, or as a build older than the command when WORD is
# old, and notes "NAME N" in $fr/asked, N the staging folders in Guard's
# folder as it is asked.
standin_guard() {
	cat > "$1" << EOF
#!/bin/sh
[ "\$1" = login-session ] || exit 0
printf '%s %s\n' $2 "\$(find '$fr/Guard' -maxdepth 1 -name 'staging.*' | wc -l | tr -d ' ')" >> '$fr/asked'
[ '$3' != old ] || { echo 'unknown command "login-session"' >&2; exit 1; }
echo '$3'
EOF
	chmod 755 "$1"
}
# payload_saying WORD: the test payload at $here/pl, its guard a stand-in.
payload_saying() {
	rm -rf "$here/pl"
	cp -R -p "$p" "$here/pl"
	standin_guard "$here/pl/bin/guard" payload "$1"
	sums "$here/pl"
}
asked() { tr '\n' '|' < "$fr/asked" 2> /dev/null; }
remote_on='{"version": 1, "footholds": {"remote": "told", "exposed": "told"}}'
# Turned on by default, with no guard installed: the payload's, asked once
# it is staged, finds a remote audit session.
fresh_root
rm -f "$fr/Guard/bin/guard"
payload_saying "remote 1"
before="$(cat "$fr/Guard/guardd.json")"
s="$(REAL_SSH_CHECK=yes FROM="$here/pl" fake_install)"
if [ "$s" != 0 ] && grep -qF "this runs in an SSH login, since its own audit session is one Apple's sshd made for a remote login" "$here/out" \
	&& [ "$(asked)" = "payload 1|" ] && ! grep -q '^stopped$' "$here/out" && [ "$(cat "$fr/Guard/guardd.json")" = "$before" ]; then
	ok "the remote switch turned on by default: the payload's guard, asked once the payload is staged, reads a remote audit session, and nothing changes"
else
	bad "the default turned on over a remote audit session: status $s, asked [$(asked)], $(cat "$here/out")"
fi
# On already: the installed guard is asked before anything is staged, so the
# installer's refusal comes before R-008's refusal of the staging.
fresh_root
printf '%s\n' "$remote_on" > "$fr/Guard/guardd.json"
standin_guard "$fr/Guard/bin/guard" installed "remote 1"
payload_saying "local 1"
s="$(REAL_SSH_CHECK=yes FROM="$here/pl" fake_install)"
if [ "$s" != 0 ] && grep -qF "the remote switch is on, so every SSH login is a session" "$here/out" \
	&& grep -qF "since its own audit session is one Apple's sshd made for a remote login" "$here/out" && [ "$(asked)" = "installed 0|" ]; then
	ok "the remote switch on already: the installed guard, asked before any staging folder is made, reads a remote audit session, and the install refuses"
else
	bad "the remote switch on over a remote audit session: status $s, asked [$(asked)], $(cat "$here/out")"
fi
# On already, through an installed guard older than the command,
# the session cannot be read: that is said, and the payload's guard is asked
# again once staged.
fresh_root
printf '%s\n' "$remote_on" > "$fr/Guard/guardd.json"
standin_guard "$fr/Guard/bin/guard" installed old
payload_saying "remote 1"
s="$(REAL_SSH_CHECK=yes FROM="$here/pl" fake_install)"
if [ "$s" != 0 ] && grep -qF "NOTE: this run's audit session could not be read with $fr/Guard/bin/guard, as a guard older than this installer cannot; only its ancestors were checked" "$here/out" \
	&& grep -qF "the remote switch is on, so every SSH login is a session" "$here/out" && [ "$(asked)" = "installed 0|payload 1|" ] && ! grep -q '^stopped$' "$here/out"; then
	ok "an installed guard too old to read the audit session is said, and the payload's, asked once staged, reads it, and the install refuses"
else
	bad "an older installed guard with the remote switch on: status $s, asked [$(asked)], $(cat "$here/out")"
fi
# A src the caller names is never the guard asked.
fresh_root
printf '%s\n' "$remote_on" > "$fr/Guard/guardd.json"
standin_guard "$fr/Guard/bin/guard" installed "local 1"
mkdir -p "$here/named/bin"
standin_guard "$here/named/bin/guard" named "remote 1"
payload_saying "local 1"
s="$(src="$here/named" REAL_SSH_CHECK=yes FROM="$here/pl" fake_install)"
if ! grep -q "counts as from an SSH login\|this runs in an SSH login" "$here/out" && [ "$(asked)" = "installed 0|" ]; then
	ok "a src named by the caller is never the guard asked: the installed one is, and reads a local audit session"
else
	bad "a src named by the caller: status $s, asked [$(asked)], $(cat "$here/out")"
fi
# ssh_login_why itself, over a stubbed process table and audit session: the
# run's own audit session one sshd made for a remote login, which a shell in
# tmux, screen or mosh started from it keeps, as sudo does; or Apple's
# sshd-session, at its path and signed as Apple's, among the ancestors; and
# nothing a process of the account can plant.
chain() {
	(
		. "$lib"
		SUDO_UID="${CHAIN_SUDO_UID:-}"
		login_session() { [ -z "${SESSION_WORD:-}" ] || echo "$SESSION_WORD"; }
		parent_of() {
			case "$1" in
			"$$") echo 500 ;;
			500) echo 400 ;;
			400) echo 300 ;;
			300) echo 1 ;;
			esac
		}
		program_of() {
			case "$1" in
			"$$") echo /bin/sh ;;
			500) echo /usr/bin/sudo ;;
			400) echo "$CHAIN_TOP" ;;
			300) echo "${CHAIN_ABOVE:-/bin/zsh}" ;;
			esac
		}
		sshd_session_is_apples() { [ "${APPLES:-yes}" = yes ]; }
		ssh_login_why
	)
}
a="$(CHAIN_TOP=/usr/libexec/sshd-session chain | wc -l) $(CHAIN_TOP=/bin/zsh CHAIN_ABOVE=/usr/libexec/sshd-session chain | wc -l) $(CHAIN_TOP=/usr/libexec/sshd-session APPLES=no chain | wc -l) $(CHAIN_TOP=/tmp/sshd-session chain | wc -l)"
b="$(CHAIN_TOP=/bin/zsh chain | wc -l)"
[ "$(echo $a $b)" = "1 1 0 0 0" ] && ok "an SSH login is known by Apple's sshd-session among the installer's ancestors, by path and signature" \
	|| bad "ssh_login_why for sshd-session, a shell below it, an unsigned one, one elsewhere, none: $a $b"
# The shapes no ancestor shows, each a shell whose server launchd adopted:
# tmux or mosh over SSH, sudo by another account inside it, a root login.
remote_word="its own audit session is one Apple's sshd made for a remote login"
tmux_ssh="$(CHAIN_TOP=/bin/zsh CHAIN_ABOVE=/opt/homebrew/bin/tmux CHAIN_SUDO_UID=502 SESSION_WORD='remote 100109' chain)"
mosh_ssh="$(CHAIN_TOP=/bin/zsh CHAIN_ABOVE=/opt/homebrew/bin/mosh-server SESSION_WORD='remote 100110' chain)"
tmux_here="$(CHAIN_TOP=/bin/zsh CHAIN_ABOVE=/opt/homebrew/bin/tmux CHAIN_SUDO_UID=501 SESSION_WORD='local 100024' chain)"
mosh_planted="$(CHAIN_TOP=/bin/zsh CHAIN_ABOVE=/Users/dev/anywhere/mosh-server CHAIN_SUDO_UID=501 SESSION_WORD='local 100024' chain)"
unread="$(CHAIN_TOP=/bin/zsh CHAIN_ABOVE=/opt/homebrew/bin/tmux chain)"
if [ "$tmux_ssh$mosh_ssh" = "$remote_word$remote_word" ] && [ -z "$tmux_here$mosh_planted$unread" ]; then
	ok "a shell in tmux or mosh started over SSH, another account's sudo inside it included, counts as its login by its own audit session; a mosh-server above a local one does not"
else
	bad "ssh_login_why by audit session: tmux over SSH [$tmux_ssh], mosh over SSH [$mosh_ssh], tmux at the Mac [$tmux_here], a planted mosh-server above [$mosh_planted], the session not read [$unread]"
fi
# With real processes: a program of this account's whose file is
# named mosh-server refuses nothing and is only said; nor does one that is the
# installer's own parent.
plant="$here/plant"
mkdir -p "$plant"
cp "$runs" "$plant/mosh-server"
codesign --force --sign - "$plant/mosh-server" 2> /dev/null
"$plant/mosh-server" 30 &
plant_pid=$!
sleep 1
planted_why="$( (. "$lib"; SUDO_UID="$(id -u)"; login_session() { echo "local 100024"; }; sshd_session_is_apples() { false; }; ssh_login_why) )"
planted_open="$( (. "$lib"; SUDO_UID="$(id -u)"; ssh_logins_open) )"
kill "$plant_pid" 2> /dev/null
wait "$plant_pid" 2> /dev/null
planted_parent="$("$plant/mosh-server" -c '. "$1"; login_session() { echo "local 100024"; }; sshd_session_is_apples() { false; }; ssh_login_why; echo asked' sh "$lib")"
if [ -z "$planted_why" ] && [ "$planted_parent" = asked ] && printf '%s\n' "$planted_open" | grep -q "^$plant_pid .*/mosh-server\$"; then
	ok "a planted mosh-server, running as the sudo caller or as the installer's parent, refuses nothing, and is named, by pid and path, only as a note"
else
	bad "a planted mosh-server: why [$planted_why], as the parent [$planted_parent], said [$planted_open], pid $plant_pid"
fi
fresh_root
TAMPER='printf x >> "$src/bin/guard-launch"; sums "$src"'
s="$(fake_install)"
unset TAMPER
all_old=yes
for b in guardd guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse; do
	[ "$(cat "$fr/Guard/bin/$b")" = old ] && [ ! -e "$fr/Guard/bin/$b.new" ] || all_old=no
done
if [ "$s" = 1 ] && ! grep -q '^stopped$' "$here/out" && [ "$all_old" = yes ] && [ ! -e "$fr/Guard/guardd.json.new" ] && [ ! -d "$fr/Guard/previous" ] \
	&& grep -qxF "guard-setup: bin/guard-launch changed after the payload was checked, so it is not installed" "$here/out" \
	&& grep -qxF "guard-setup: the install stopped before anything was changed; it is still installed, as it was" "$here/out"; then
	ok "every staged program, not only the one changed, is refused as one before any is placed, nothing is stopped, and the kept backup is dropped"
else
	bad "a program changed before placing: status $s, all old=$all_old, $(cat "$here/out")"
fi
# The configuration failing its own parse check is staged too, before any
# program is placed: every program stays old, nothing is stopped, and the
# kept backup is dropped, exactly as a bad program does.
fresh_root
s="$(BAD_CONFIG=yes fake_install)"
all_old=yes
for b in guardd guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse; do
	[ "$(cat "$fr/Guard/bin/$b")" = old ] && [ ! -e "$fr/Guard/bin/$b.new" ] || all_old=no
done
if [ "$s" = 1 ] && ! grep -q '^stopped$' "$here/out" && [ "$all_old" = yes ] && [ ! -e "$fr/Guard/guardd.json.new" ] && [ ! -d "$fr/Guard/previous" ] \
	&& grep -qxF "guard-setup: the file written for $fr/Guard/guardd.json does not parse" "$here/out" \
	&& grep -qxF "guard-setup: the install stopped before anything was changed; it is still installed, as it was" "$here/out"; then
	ok "a configuration that fails its own parse check is refused before any program is placed either, and nothing is stopped"
else
	bad "a configuration that does not parse: status $s, all old=$all_old, $(cat "$here/out")"
fi
# A TERM signal part way through staging (the install cancelled, or the
# Mac told to shut down) is caught the same way: nothing has been placed
# yet, so on_exit drops the staged copies and the kept backup rather than
# rolling anything back.
fresh_root
s="$(TERM_AT=guard-setup fake_install)"
all_old=yes
for b in guardd guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse; do
	[ "$(cat "$fr/Guard/bin/$b")" = old ] && [ ! -e "$fr/Guard/bin/$b.new" ] || all_old=no
done
if [ "$s" = 143 ] && ! grep -q '^stopped$' "$here/out" && [ "$all_old" = yes ] && [ ! -e "$fr/Guard/guardd.json.new" ] && [ ! -d "$fr/Guard/previous" ] \
	&& grep -qxF "guard-setup: the install stopped before anything was changed; it is still installed, as it was" "$here/out"; then
	ok "a TERM signal part way through staging leaves every program old, nothing stopped, and the kept backup dropped"
else
	bad "a TERM signal during placement: status $s, all old=$all_old, $(cat "$here/out")"
fi
# A real TERM delivered right after the first program, guard, is
# renamed into place, inside the commit loop itself rather than before
# it, must not find placed still saying no: held off for the loop's own
# short duration, it is absorbed, every program ends up renamed, and the
# kept backup this run made is not then dropped as though nothing had
# changed. SELF_TEST_FAIL makes the (stand-in) self-test fail regardless,
# so the run still ends in roll_back, stubbed here as it is above, and
# $fr/Guard/previous must survive that too.
fresh_root
s="$(COMMIT_TERM_AT=guard SELF_TEST_FAIL=yes fake_install)"
all_new=yes
for b in guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse; do
	cmp -s "$fr/Guard/bin/$b" "$p/bin/$b" || all_new=no
done
cmp -s "$fr/Guard/slots/a/$gd" "$p/$gd" || all_new=no
if [ "$s" = 4 ] && [ "$all_new" = yes ] && [ -d "$fr/Guard/previous" ] && grep -q '^rolled$' "$here/out"; then
	ok "a TERM signal right after the first program is renamed is absorbed, so every program is renamed and the kept backup is not dropped"
else
	bad "a TERM signal during the commit loop: status $s, all new=$all_new, previous $([ -d "$fr/Guard/previous" ] && echo kept || echo gone), $(cat "$here/out")"
fi
# A failed mv -f part way through the commit loop, never a signal,
# still ends the run under set -e with placed stuck at no; on_exit must
# not read that the same way as a failure before the loop ever started,
# which would wrongly say nothing changed and drop a backup that, with
# some programs now new and some old, is by then the only way back.
fresh_root
s="$(COMMIT_FAIL_AT=guard-probe fake_install)"
any_new=no
all_new=yes
for b in guard guard-probe guard-launch guard-setup guard-ssh-agent guard-analyse; do
	if cmp -s "$fr/Guard/bin/$b" "$p/bin/$b"; then any_new=yes; else all_new=no; fi
done
if [ "$s" = 1 ] && [ "$any_new" = yes ] && [ "$all_new" = no ] && [ -d "$fr/Guard/previous" ] \
	&& grep -qF "stopped while putting the new programs or the configuration in place" "$here/out"; then
	ok "a failed rename part way through the commit loop is read as part way through, not as nothing changed, and the kept backup survives it"
else
	bad "a failed commit_put: status $s, some new=$any_new, all new=$all_new, previous $([ -d "$fr/Guard/previous" ] && echo kept || echo gone), $(cat "$here/out")"
fi
# A gate that reads only true/false from self_test_passes, as the step 11
# and roll_back call sites do, must never roll back or drop the kept
# backup on this specific unknown verdict: cmd_install itself, with an
# upgrade already under way, exits 6 and leaves the kept previous
# version in place.
fresh_root
s="$(SELF_TEST_UNKNOWN=yes fake_install)"
if [ "$s" = 6 ] && [ -d "$fr/Guard/previous" ] && cmp -s "$fr/Guard/slots/a/$gd" "$p/$gd" \
	&& grep -qxF "   the previous version stays kept aside, in case it is needed: run guard self-test by hand, or install again with --developer USER, to be sure" "$here/out" \
	&& grep -qF "whether it enforces could not be shown" "$here/out"; then
	ok "an upgrade with no developer account known exits distinctly, keeps the new version running, and keeps the previous version aside"
else
	bad "an upgrade with no developer known: status $s, $(cat "$here/out")"
fi
# An unknown verdict must not silently skip the steps that only a
# confirmed failure has any reason to skip. An upgrade over a
# configuration that already has the remote switch on must still have
# it on afterwards, canaries_step and analyse_step must still run, and
# only a confirmed not_enforced, which rolls back, is left skipping them.
fresh_root
printf '{"version": 1, "footholds": {"remote": "refused"}}\n' > "$fr/Guard/guardd.json"
s="$(SELF_TEST_UNKNOWN=yes fake_install)"
if [ "$s" = 6 ] && grep -qxF '  "footholds": {"remote": "refused", "content": "off", "exposed": "told"},' "$fr/Guard/guardd.json" \
	&& grep -q "^   canaries: " "$here/out" && grep -q "^   analyse: " "$here/out"; then
	ok "an unknown verdict still runs the remote switch, canaries and the analyser, and the remote switch survives"
else
	bad "an unknown verdict and the later steps: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
# A backup
# kept aside by an unknown verdict, never a confirmed failure, must not
# be promoted just because a LATER run reaches some definite verdict for
# the version it was kept from, which may itself still turn out broken.
# old to v1, unknown, keeps old aside; a retry of v1 that then fails
# outright (the installer's own suggested next step after an unknown
# exit) must still roll back to old, the one confirmed-good version,
# never to v1, which this very run has just shown does not enforce.
fresh_root
printf 'Guard 0.0.1+old, installed 2020-01-01T00:00:00Z\n' > "$fr/Guard/manifest.txt"
s1="$(SELF_TEST_UNKNOWN=yes FROM="$pv1" fake_install)"
s2="$(SELF_TEST_FAIL=yes FROM="$pv1" fake_install)"
prev_was="$(head -n 1 "$fr/Guard/previous/manifest.txt" 2> /dev/null)"
if [ "$s1" = 6 ] && [ "$s2" = 4 ] && [ -d "$fr/Guard/previous" ] && [ -f "$fr/Guard/previous/unknown-exit" ] \
	&& [ "${prev_was%%,*}" = "Guard 0.0.1+old" ]; then
	ok "a backup kept by an unknown verdict stays the one to put back when a retry of the same build then fails outright, not promoted to that unconfirmed build"
else
	bad "a stale kept backup, a failed retry: status $s1 $s2, previous's manifest says: $prev_was, marked $([ -f "$fr/Guard/previous/unknown-exit" ] && echo yes || echo no)"
fi
# The same backup is cleared, not kept forever, once a retry of the same
# build is instead confirmed Enforcing: nothing then needs a rollback
# target, so cmd_install's own success path drops it, exactly as any
# confirmed-good upgrade already does.
fresh_root
printf 'Guard 0.0.1+old, installed 2020-01-01T00:00:00Z\n' > "$fr/Guard/manifest.txt"
s1="$(SELF_TEST_UNKNOWN=yes FROM="$pv1" fake_install)"
s2="$(FROM="$pv1" fake_install)"
if [ "$s1" = 6 ] && [ "$s2" = 0 ] && [ ! -d "$fr/Guard/previous" ]; then
	ok "a backup kept by an unknown verdict is cleared once a retry of the same build is confirmed Enforcing"
else
	bad "a stale kept backup, a confirmed retry: status $s1 $s2, previous $([ -d "$fr/Guard/previous" ] && echo still there || echo gone)"
fi
fresh_root
TAMPER='plutil -insert Extra -string x "$src/Guard.app/Contents/Info.plist"; codesign --force --sign - "$src/Guard.app" 2> /dev/null; sums "$src"'
s="$(fake_install)"
unset TAMPER
if [ "$s" = 4 ] && grep -q '^rolled$' "$here/out" && codesign --verify "$fr/Applications/Guard.app" 2> /dev/null \
	&& grep -qxF "guard-setup: the Guard.app put in $fr/Applications/Guard.app changed after the payload was checked" "$here/out"; then
	ok "a staged app changed and signed again after the stop is refused, though it verifies, and the upgrade rolls back"
else
	bad "an app changed after the stop: status $s, $(cat "$here/out")"
fi

# Guard's SSH agent. The keys' job is
# Apple's own, every key it sets kept, under Guard's label and variable; one
# that runs anything else is refused.
kj() { (. "$lib"; apple_agent_plist="$1"; keys_job_text) > "$here/kj" 2>&1; echo "$?"; }
fresh_root
if [ "$(kj "$fr/apple.plist")" = 0 ] && [ "$(plutil -extract Label raw -o - "$here/kj")" = local.guard.ssh-keys ] \
	&& [ "$(plutil -extract Sockets.Listeners.SecureSocketWithKey raw -o - "$here/kj")" = GUARD_SSH_KEYS_SOCK ] \
	&& [ "$(plutil -extract ProgramArguments.0 raw -o - "$here/kj") $(plutil -extract ProgramArguments.1 raw -o - "$here/kj")" = "/usr/bin/ssh-agent -l" ] \
	&& [ "$(plutil -p "$here/kj" | grep -v -e Label -e SecureSocketWithKey)" = "$(plutil -p "$fr/apple.plist" | grep -v -e Label -e SecureSocketWithKey)" ]; then
	ok "the keys' job is Apple's agent's own, under Guard's label and variable, every other key as Apple sets it"
else
	bad "the keys' job: $(cat "$here/kj")"
fi
cp "$fr/apple.plist" "$here/apple27.plist"
plutil -insert ProcessType -string Interactive "$here/apple27.plist"
plutil -insert EnablePressuredExit -bool false "$here/apple27.plist"
[ "$(kj "$here/apple27.plist")" = 0 ] && [ "$(plutil -extract ProcessType raw -o - "$here/kj")" = Interactive ] \
	&& [ "$(plutil -extract EnablePressuredExit raw -o - "$here/kj")" = false ] \
	&& ok "and keeps the keys macOS 27's sets beside" || bad "macOS 27's keys: $(cat "$here/kj")"
cp "$fr/apple.plist" "$here/odd.plist"
plutil -replace ProgramArguments.1 -string -D "$here/odd.plist"
cp "$fr/apple.plist" "$here/two.plist"
plutil -insert Sockets.Other -dictionary "$here/two.plist"
[ "$(kj "$here/odd.plist")" = 1 ] && grep -q "no longer runs /usr/bin/ssh-agent -l" "$here/kj" && [ "$(kj "$here/two.plist")" = 1 ] && [ "$(kj "$here/none.plist")" = 1 ] \
	&& ok "an Apple job that runs anything else, has another socket or is not there is refused" || bad "an odd Apple job: $(cat "$here/kj")"

# The developer is the account that ran sudo, unless --developer names one,
# or the installed configuration does; a person's account alone.
me="$(id -u)"
agent_dir() { grep -c "ssh_agent" "$fr/Guard/guardd.json"; }
agent_off='  "ssh_agent": {"off": true}'
fresh_root
s="$(SUDO_UID="$me" GUI_UID="$me" LOADED=local.guard.ssh-agent KICK_FAILS="gui/$me" fake_install)"
grep -q "^kickstart -k gui/$me/local.guard.ssh-agent" "$fr/launchctl.log" && grep -q "NOTE: could not start local.guard.ssh-agent again in uid $me's login" "$here/out" \
	&& ok "a proxy launchd did not start again is said so" || bad "the proxy's failed start: $s, $(grep kickstart "$fr/launchctl.log")"
fresh_root
cp "$fr/db/disabled.$me.plist" "$here/found.plist"
s="$(SUDO_UID="$me" GUI_UID="$me" fake_install)"
if [ "$s" = 0 ] && plutil -lint "$fr/keys.plist" > /dev/null && plutil -lint "$fr/proxy.plist" > /dev/null \
	&& [ "$(plutil -extract ProgramArguments.0 raw -o - "$fr/proxy.plist")" = "$fr/Guard/bin/guard-ssh-agent" ] \
	&& ! plutil -extract ProgramArguments.1 raw -o - "$fr/proxy.plist" > /dev/null 2>&1 \
	&& [ "$(plutil -extract Sockets.Listeners.SecureSocketWithKey raw -o - "$fr/proxy.plist")" = SSH_AUTH_SOCK ] \
	&& [ "$(plutil -extract ssh_agent.accounts.0.uid raw -o - "$fr/Guard/guardd.json")" = "$me" ] \
	&& [ "$(plutil -extract ssh_agent.socket raw -o - "$fr/Guard/guardd.json")" = /var/run/guard/agent.sock ] \
	&& cmp -s "$fr/Guard/ssh-agent/disabled.plist" "$here/found.plist" && [ "$(cat "$fr/Guard/ssh-agent/developer")" = "$me" ] \
	&& grep -qx "disable gui/$me/com.openssh.ssh-agent" "$fr/launchctl.log" \
	&& grep -qx "bootstrap gui/$me $fr/keys.plist" "$fr/launchctl.log" && grep -qx "bootstrap gui/$me $fr/proxy.plist" "$fr/launchctl.log" \
	&& [ "$(/usr/libexec/PlistBuddy -c 'Print :com.openssh.ssh-agent' "$fr/db/disabled.$me.plist")" = true ] \
	&& grep -q "log out and in once" "$here/out"; then
	ok "on by default: both jobs, guardd's section for the developer, their list of disabled jobs kept as found, Apple's job off, both loaded into their login, a fresh login asked for"
else
	bad "the SSH agent at install: status $s, $(cat "$here/out") $(cat "$fr/launchctl.log")"
fi
: > "$fr/launchctl.log"
s="$(GUI_UID="$me" fake_install)"
[ "$s" = 0 ] && [ "$(plutil -extract ssh_agent.accounts.0.uid raw -o - "$fr/Guard/guardd.json")" = "$me" ] \
	&& cmp -s "$fr/Guard/ssh-agent/disabled.plist" "$here/found.plist" \
	&& ok "an upgrade keeps the developer and the list as first found, not as Guard changed it" || bad "an upgrade: status $s, $(cat "$here/out")"
: > "$fr/launchctl.log"
s="$(GUI_UID="$me" fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ ! -e "$fr/keys.plist" ] && [ ! -e "$fr/proxy.plist" ] && [ "$(agent_dir)" = 1 ] && grep -qxF "$agent_off" "$fr/Guard/guardd.json" && [ ! -e "$fr/Guard/ssh-agent" ] \
	&& cmp -s "$fr/db/disabled.$me.plist" "$here/found.plist" \
	&& grep -qx "enable gui/$me/com.openssh.ssh-agent" "$fr/launchctl.log" && grep -qx "bootstrap gui/$me $fr/apple.plist" "$fr/launchctl.log" \
	&& grep -q "list of disabled jobs put back as found" "$here/out"; then
	ok "--no-ssh-agent turns it off: both jobs gone, the section off, Apple's job loaded again and its list put back byte for byte, not as enable leaves it"
else
	bad "--no-ssh-agent: status $s, $(cat "$here/out") $(cat "$fr/launchctl.log")"
fi
s="$(SUDO_UID="$me" GUI_UID="$me" fake_install)"
if [ "$s" = 0 ] && [ ! -e "$fr/keys.plist" ] && [ ! -e "$fr/proxy.plist" ] && grep -qxF "$agent_off" "$fr/Guard/guardd.json" \
	&& grep -qF "Guard's SSH agent is off, kept from the installed configuration; --ssh-agent turns it on" "$here/out"; then
	ok "an upgrade keeps it off, and says how to turn it on"
else
	bad "an upgrade over --no-ssh-agent: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
s="$(SUDO_UID="$me" GUI_UID="$me" fake_install --ssh-agent)"
if [ "$s" = 0 ] && plutil -lint "$fr/keys.plist" > /dev/null && plutil -lint "$fr/proxy.plist" > /dev/null \
	&& [ "$(plutil -extract ssh_agent.accounts.0.uid raw -o - "$fr/Guard/guardd.json")" = "$me" ]; then
	ok "--ssh-agent turns it on again, as a first install does"
else
	bad "--ssh-agent: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
rm "$fr/db/disabled.$me.plist"
# In a subshell each, since macOS's sh, bash in its POSIX mode, keeps an
# assignment made before a function's call after the call.
(SUDO_UID="$me" fake_install > /dev/null)
(GUI_UID="" fake_install --no-ssh-agent > /dev/null)
[ ! -e "$fr/db/disabled.$me.plist" ] && grep -q "removed, as there was none before Guard" "$here/out" \
	&& ok "where there was no list before, it is removed again" || bad "an absent list: $(cat "$here/out")"
# A developer who had turned Apple's agent off before
# Guard has it left off: no enable, no load, the list put back as found.
fresh_root
/usr/libexec/PlistBuddy -c "Add :com.openssh.ssh-agent bool true" "$fr/db/disabled.$me.plist" > /dev/null
cp "$fr/db/disabled.$me.plist" "$here/off.plist"
(SUDO_UID="$me" GUI_UID="$me" fake_install > /dev/null)
: > "$fr/launchctl.log"
s="$(GUI_UID="$me" fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && cmp -s "$fr/db/disabled.$me.plist" "$here/off.plist" \
	&& ! grep -q "^enable gui/$me/com.openssh.ssh-agent" "$fr/launchctl.log" && ! grep -q "^bootstrap gui/$me $fr/apple.plist" "$fr/launchctl.log" \
	&& grep -q "list of disabled jobs put back as found" "$here/out" && grep -q "was off before Guard, so it is left off" "$here/out"; then
	ok "Apple's agent the developer had turned off is left off: not enabled, not loaded, the list put back as found"
else
	bad "Apple's agent off before Guard: status $s, $(cat "$here/out") $(cat "$fr/launchctl.log")"
fi
fresh_root
up="$fr/home/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
s="$(SUDO_UID="$me" fake_install --ssh-agent-upstream "$up")"
[ "$s" = 0 ] && [ "$(plutil -extract ssh_agent.accounts.0.upstream raw -o - "$fr/Guard/guardd.json")" = "$up" ] \
	&& [ "$(plutil -extract ProgramArguments.2 raw -o - "$fr/proxy.plist") $(plutil -extract ProgramArguments.4 raw -o - "$fr/proxy.plist")" = "$up $me" ] \
	&& ok "--ssh-agent-upstream fronts that agent, for the developer alone" || bad "--ssh-agent-upstream: status $s, $(cat "$here/out")"
fresh_root
s="$(fake_install)"
[ "$s" = 0 ] && [ ! -e "$fr/proxy.plist" ] && [ "$(agent_dir)" = 0 ] && ! grep -q disable "$fr/launchctl.log" \
	&& grep -q "install again with --developer" "$here/out" \
	&& ok "with no developer named, everything else is installed and how to turn the agent on is said" || bad "no developer: status $s, $(cat "$here/out")"
s="$(fake_install --developer root)"
[ "$s" = 1 ] && grep -q "is not a person's account" "$here/out" && [ ! -e "$fr/proxy.plist" ] \
	&& ok "--developer naming root's account is refused before anything is changed" || bad "--developer root: status $s, $(cat "$here/out")"
s="$(SUDO_UID="$me" fake_install --no-ssh-agent --ssh-agent-upstream "$up")"
[ "$s" = 1 ] && ok "--no-ssh-agent with --ssh-agent-upstream is refused" || bad "both: status $s, $(cat "$here/out")"

# The tools bound as consumers at install, judged by where their links lead.
# Every folder is a scratch one, named by its real path, since that is what
# is judged. No real team-signed build is at hand, so codesign is stubbed to
# report a team for files named team-*. A bundle only root owns cannot be
# made without root, so for the one team-signed build bound, root_bundle is
# stubbed to accept its bundle; root_bundle itself is checked on a scratch
# bundle and on Calculator, which is root's on every Mac.
tools="$(cd "$here" && pwd -P)/tools"
cellar="$tools/Cellar"
in_app="$tools/Applications/Docker.app/Contents/Resources/bin"
fresh_tools() {
	rm -rf "$tools"
	mkdir -p "$tools/bin" "$tools/user" "$cellar/kubernetes-cli/1.0/bin" "$cellar/docker/1.0/bin" "$in_app"
}
adhoc() {
	cp /usr/bin/true "$1"
	codesign --force --sign - "$1" 2> /dev/null
}
cdhash_of() { codesign -dv --verbose=4 "$1" 2>&1 | sed -n 's/^CDHash=//p' | tr 'A-F' 'a-f'; }
# find_consumers over the scratch folders: its lines, then "spec SPEC" for
# each consumer it found.
bind() {
	(
		. "$lib"
		tool_dirs="$tools/bin"
		brew_dirs="$cellar $tools/Caskroom"
		apps_dir="$tools/Applications"
		codesign() {
			case "$*" in
			*/team-*) printf 'Identifier=io.example.tool\nTeamIdentifier=ABCDE12345\nCDHash=0123456789abcdef0123456789abcdef01234567\n' ;;
			*) command codesign "$@" ;;
			esac
		}
		if [ -n "${ROOT_BUNDLE:-}" ]; then
			root_bundle() { :; }
		fi
		bind_gh="${BIND_GH:-no}"
		find_consumers
		printf '%s' "$found_consumers" | sed 's/^/spec /'
	) 2>&1
}

fresh_tools
adhoc "$tools/bin/kubectl"
adhoc "$tools/user/team-docker"
ln -s "$tools/user/team-docker" "$tools/bin/docker"
bind > "$here/out"
if ! grep -q '^spec ' "$here/out" \
	&& grep -qF "   kubectl at $tools/bin is not bound: it leads to $tools/bin/kubectl, which is in neither" "$here/out" \
	&& grep -qF "   docker at $tools/bin is not bound: it leads to $tools/user/team-docker, which is in neither" "$here/out"; then
	ok "an ad hoc build put in a folder on PATH, or a team-signed one linked from it, is not bound"
else
	bad "a build outside Homebrew and the bundles: $(cat "$here/out")"
fi

fresh_tools
adhoc "$cellar/kubernetes-cli/1.0/bin/kubectl"
adhoc "$cellar/docker/1.0/bin/docker"
ln -s "$cellar/kubernetes-cli/1.0/bin/kubectl" "$tools/bin/kubectl"
ln -s ../Cellar/docker/1.0/bin/docker "$tools/bin/docker"
k="$(cdhash_of "$cellar/kubernetes-cli/1.0/bin/kubectl")"
d="$(cdhash_of "$cellar/docker/1.0/bin/docker")"
bind > "$here/out"
if [ "${#k}" -eq 40 ] && [ "${#d}" -eq 40 ] && [ "$(grep -c '^spec ' "$here/out")" -eq 2 ] \
	&& grep -qx "spec kubectl:cdhash:$k" "$here/out" && grep -qx "spec docker:cdhash:$d" "$here/out"; then
	ok "an ad hoc build in Homebrew's Cellar, reached by a link, is bound by its code directory hash"
else
	bad "a Cellar build: $(cat "$here/out")"
fi
if [ "$(grep -c '^   bound ' "$here/out")" -eq 2 ] \
	&& grep -qxF "   bound kubectl, $cellar/kubernetes-cli/1.0/bin/kubectl, by code directory hash $k, until it is upgraded: it may read its own credentials from a session" "$here/out" \
	&& grep -qxF "   bound docker, $cellar/docker/1.0/bin/docker, by code directory hash $d, until it is upgraded: it may read its own credentials from a session" "$here/out"; then
	ok "every binding is printed, with the tool, the real path and the hash"
else
	bad "the bindings printed: $(cat "$here/out")"
fi

fresh_tools
adhoc "$cellar/kubernetes-cli/1.0/bin/team-kubectl"
ln -s "$cellar/kubernetes-cli/1.0/bin/team-kubectl" "$tools/bin/kubectl"
bind > "$here/out"
! grep -q '^spec ' "$here/out" \
	&& grep -qF "   kubectl at $tools/bin is not bound: $cellar/kubernetes-cli/1.0/bin/team-kubectl is team-signed" "$here/out" \
	&& ok "a team-signed build in Homebrew's Cellar is not bound" || bad "a team-signed Cellar build: $(cat "$here/out")"

# gh: bound only where asked, by its content, and rebound after an upgrade.
fresh_tools
mkdir -p "$cellar/gh/1.0/bin"
gh_build="$cellar/gh/1.0/bin/gh"
adhoc "$gh_build"
ln -s "$gh_build" "$tools/bin/gh"
bind > "$here/out"
! grep -q 'gh' "$here/out" && ok "Homebrew's gh is left alone unless asked for" || bad "gh unasked: $(cat "$here/out")"
BIND_GH=yes
bind > "$here/out"
g="$(cdhash_of "$gh_build")"
[ "$(grep '^spec ' "$here/out")" = "spec gh:cdhash:$g" ] && ok "asked for, Homebrew's gh is bound by its code directory hash" || bad "gh: $(cat "$here/out")"
mv "$gh_build" "$cellar/gh/1.0/bin/team-gh"
ln -sf "$cellar/gh/1.0/bin/team-gh" "$tools/bin/gh"
bind > "$here/out"
! grep -q '^spec ' "$here/out" && grep -q 'gh at .* is not bound: .* is team-signed' "$here/out" \
	&& ok "one signed by a team, in a folder a session can write, is not" || bad "a team-signed gh: $(cat "$here/out")"
fresh_tools
adhoc "$tools/user/gh"
ln -s "$tools/user/gh" "$tools/bin/gh"
bind > "$here/out"
unset BIND_GH
! grep -q '^spec ' "$here/out" && grep -q 'gh at .* is not bound: it leads to' "$here/out" \
	&& ok "nor one linked from outside Homebrew's folders" || bad "a gh of a session's own: $(cat "$here/out")"

# The option through a whole install: off unless asked, kept by an upgrade for
# the build bound before alone, and ended when asked.
fresh_root
BREW="$(cd "$fr" && pwd -P)/Cellar"
mkdir -p "$BREW/gh/1.0/bin"
adhoc "$BREW/gh/1.0/bin/gh"
ln -s "$BREW/gh/1.0/bin/gh" "$fr/tools/gh"
bound_gh() { plutil -extract consumers json -o - "$fr/Guard/guardd.json" | grep -o 'gh:cdhash:[0-9a-f]*'; }
s="$(fake_install --no-ssh-agent)"
[ "$s" = 0 ] && [ -z "$(bound_gh)" ] && ok "an install binds no Homebrew gh unless asked" || bad "gh by default: $s, $(bound_gh)"
s="$(fake_install --no-ssh-agent --bind-tools)"
[ "$s" = 0 ] && [ "$(bound_gh)" = "gh:cdhash:$(cdhash_of "$BREW/gh/1.0/bin/gh")" ] && ok "--bind-tools binds it" || bad "--bind-tools: $s, $(bound_gh), $(tail -n 2 "$here/out")"
s="$(fake_install --no-ssh-agent)"
[ "$s" = 0 ] && [ "$(bound_gh)" = "gh:cdhash:$(cdhash_of "$BREW/gh/1.0/bin/gh")" ] && grep -q -- '--no-bind-tools unbinds it' "$here/out" \
	&& ok "an upgrade keeps the build bound before and says so" || bad "an upgrade: $s, $(bound_gh)"
codesign --force --identifier upgraded --sign - "$BREW/gh/1.0/bin/gh" 2> /dev/null
s="$(fake_install --no-ssh-agent)"
[ "$s" = 0 ] && [ -z "$(bound_gh)" ] && grep -q "gh at .* is not bound: $BREW/gh/1.0/bin/gh is not the build bound before; .*bind-tools --gh" "$here/out" \
	&& ! grep -q -e 'stays bound' -e 'bound gh, ' "$here/out" && ok "but binds no build put in its place, and says so" || bad "an upgrade over another gh: $s, $(bound_gh)"
s="$(fake_install --no-ssh-agent --bind-tools)"
codesign --force --identifier again --sign - "$BREW/gh/1.0/bin/gh" 2> /dev/null
s="$s$(fake_install --no-ssh-agent --bind-tools)"
[ "$s" = 00 ] && [ "$(bound_gh)" = "gh:cdhash:$(cdhash_of "$BREW/gh/1.0/bin/gh")" ] && ok "--bind-tools given again binds the build found, in place of another too" || bad "--bind-tools again: $s, $(bound_gh)"
s="$(fake_install --no-ssh-agent --no-bind-tools)"
[ "$s" = 0 ] && [ -z "$(bound_gh)" ] && ok "--no-bind-tools ends it" || bad "--no-bind-tools: $s, $(bound_gh)"
# The same where guardd is handed over: the build bound before stays bound, and
# another put in its place is not bound by an upgrade that takes over, nor by
# the next after one that went back to what was installed, its binding with it.
for gh_case in same another; do
	ho_root
	mkdir -p "$BREW/gh/1.0/bin"
	adhoc "$BREW/gh/1.0/bin/gh"
	ln -s "$BREW/gh/1.0/bin/gh" "$fr/tools/gh"
	gh_was="gh:cdhash:$(cdhash_of "$BREW/gh/1.0/bin/gh")"
	printf '{"version": 1, "consumers": ["%s"]}\n' "$gh_was" > "$fr/Guard/guardd.json"
	cp "$fr/Guard/guardd.json" "$fr/before.json"
	gh_then="$gh_was"
	if [ "$gh_case" = another ]; then
		codesign --force --identifier another --sign - "$BREW/gh/1.0/bin/gh" 2> /dev/null
		gh_then=""
	fi
	s="$(HO_STUBS=1 HO_VERDICTS_b=unknown HO_ACTIVE=unknown REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	cmp -s "$fr/before.json" "$fr/Guard/guardd.json" && [ -f "$fr/Guard/previous/still-installed" ] || s="$s, not as it was"
	: > "$fr/ho/calls.log"
	s="$s,$(HO_STUBS=1 REAL_ROLL_BACK=yes fake_install --no-ssh-agent)"
	if [ "$s" = 6,0 ] && [ "$(ho_active)" = b ] && [ "$(bound_gh)" = "$gh_then" ] && [ "$(grep -c 'is not the build bound before' "$here/out")" = "$([ -n "$gh_then" ] && echo 0 || echo 1)" ]; then
		ok "a handover after one that went back, with $gh_case gh there: bound to ${gh_then:-nothing}"
	else
		bad "a handover with $gh_case gh there: $s, $(bound_gh), $(cat "$here/out")"
	fi
done
unset BREW

# guard-setup bind-tools over the scratch folders, guardd's start and answer
# stubbed: ANSWERS, for each time it is asked, yes or no; KICKS, for each time
# launchd is, whether it starts it, which it does if that is not given; and
# SAID, what is typed at the question, with no terminal if that is not given.
bind_tools() {
	bt_status=0
	(
		. "$lib"
		tool_dirs="$tools/bin"
		brew_dirs="$cellar"
		apps_dir="$tools/Applications"
		config="$tools/guardd.json"
		home="$tools"
		chown() { :; }
		launchctl() {
			echo "$*" >> "$tools/launchctl.log"
			la_n="$(grep -c . "$tools/launchctl.log")"
			case " ${KICKS:-} " in *" no$la_n "*) echo "stub: not started"; return 3 ;; esac
		}
		[ -z "${SAID:-}" ] || can_ask() { :; }
		answering() {
			an_now="${ANSWERS%% *}"
			ANSWERS="${ANSWERS#* }"
			[ "$an_now" = yes ]
		}
		printf '%s\n' "${SAID:-}" > "$tools/said"
		cmd_bind_tools "$@" < "$tools/said"
	) > "$here/out" 2>&1 || bt_status=$?
}
bound_now() { plutil -extract consumers json -o - "$tools/guardd.json" | tr -d '[]" ' | tr ',' '\n' | sort | tr '\n' ' '; }
starts() { if [ -f "$tools/launchctl.log" ]; then grep -c 'kickstart -k' "$tools/launchctl.log"; else echo 0; fi; }
fresh_tools
mkdir -p "$cellar/gh/2.0/bin"
gh_build="$cellar/gh/2.0/bin/gh"
adhoc "$gh_build"
adhoc "$cellar/kubernetes-cli/1.0/bin/kubectl"
ln -s "$gh_build" "$tools/bin/gh"
ln -s "$cellar/kubernetes-cli/1.0/bin/kubectl" "$tools/bin/kubectl"
g="$(cdhash_of "$gh_build")"
k="$(cdhash_of "$cellar/kubernetes-cli/1.0/bin/kubectl")"
old=00000000000000000000000000000000000000aa
printf '{"version": 1, "quiet": true, "log_keep": 5, "consumers": ["gh:team:VEKTX9H2N7:gh", "gh:cdhash:%s", "docker:cdhash:%s", "kubectl:cdhash:%s"]}\n' "$old" "$old" "$old" > "$tools/guardd.json"
cp "$tools/guardd.json" "$tools/before.json"
ANSWERS="yes"
bind_tools
[ "$bt_status" = 1 ] && cmp -s "$tools/before.json" "$tools/guardd.json" && [ "$(starts)" = 0 ] && grep -q 'no terminal to ask at; --yes binds them' "$here/out" \
	&& ok "bind-tools with no one to ask changes nothing" || bad "bind-tools unasked: $bt_status, $(cat "$here/out")"
SAID=n
bind_tools
[ "$bt_status" = 1 ] && cmp -s "$tools/before.json" "$tools/guardd.json" && [ "$(starts)" = 0 ] && grep -q 'nothing was changed' "$here/out" \
	&& ok "nor where the answer is no" || bad "bind-tools, no: $bt_status, $(cat "$here/out")"
unset SAID
[ "$(sed '/^Bind these/q' "$here/out" | grep -c -e "^   found gh, $gh_build, by code directory hash $g," -e "^   found kubectl, $cellar/kubernetes-cli/1.0/bin/kubectl, by code directory hash $k,")" = 2 ] && grep -q 'gh can print its own login' "$here/out" \
	&& ok "and each path and hash is shown before the question, with what gh can do" || bad "what is shown: $(cat "$here/out")"
KICKS="no1"
bind_tools --yes
[ "$bt_status" = 1 ] && cmp -s "$tools/before.json" "$tools/guardd.json" && [ "$(starts)" = 2 ] && grep -q 'launchctl could not start guardd again: stub: not started, so the configuration is as it was' "$here/out" && ! grep -q '^Done' "$here/out" \
	&& ok "a guardd that was not started again is said so, though the one before it answers" || bad "a failed start: $bt_status, $(cat "$here/out")"
rm "$tools/launchctl.log"
KICKS="no1 no2"
bind_tools --yes
[ "$bt_status" = 1 ] && cmp -s "$tools/before.json" "$tools/guardd.json" && grep -q 'as it was, but launchctl could not start guardd again' "$here/out" \
	&& ok "and so is one that is not started with the configuration as it was" || bad "both starts failed: $bt_status, $(cat "$here/out")"
rm "$tools/launchctl.log"
unset KICKS
ANSWERS="no yes"
bind_tools --yes
[ "$bt_status" = 1 ] && cmp -s "$tools/before.json" "$tools/guardd.json" && [ "$(starts)" = 2 ] && grep -q 'the configuration is as it was' "$here/out" \
	&& ok "bind-tools puts the configuration back where guardd does not answer with the new one" || bad "bind-tools with no answer: $bt_status, $(cat "$here/out")"
ANSWERS="yes"
SAID=y
bind_tools
unset SAID
[ "$bt_status" = 0 ] && [ "$(bound_now)" = "$(printf '%s\n' "docker:cdhash:$old" "gh:cdhash:$g" "gh:team:VEKTX9H2N7:gh" "kubectl:cdhash:$k" | sort | tr '\n' ' ')" ] && [ "$(starts)" = 3 ] \
	&& ok "bind-tools binds the builds found in place of those before them, and leaves every other binding" || bad "bind-tools: $bt_status, $(bound_now), $(cat "$here/out")"
[ "$(plutil -extract version raw -expect integer -o - "$tools/guardd.json") $(plutil -extract quiet raw -expect bool -o - "$tools/guardd.json") $(plutil -extract log_keep raw -expect integer -o - "$tools/guardd.json")" = "1 true 5" ] \
	&& [ "$(stat -f %Lp "$tools/guardd.json")" = 644 ] && ok "and leaves the rest of the configuration as it was" || bad "the configuration after bind-tools: $(cat "$tools/guardd.json")"
bind_tools --yes
[ "$bt_status" = 0 ] && [ "$(starts)" = 3 ] && grep -q 'nothing was changed' "$here/out" && ok "run again, it starts nothing again" || bad "bind-tools again: $bt_status, $(cat "$here/out")"
# The content changed, by an upgrade or a session: not what is bound.
codesign --force --identifier another --sign - "$gh_build" 2> /dev/null
[ "$(cdhash_of "$gh_build")" != "$g" ] && bound_now | grep -qv "$(cdhash_of "$gh_build")" && ok "a gh whose content changed is not the one bound" || bad "a changed gh still bound"
ln -sf "$tools/user/none" "$tools/bin/gh"
ln -sf "$tools/user/none" "$tools/bin/kubectl"
cp "$tools/guardd.json" "$tools/before.json"
bind_tools --yes
[ "$bt_status" = 1 ] && cmp -s "$tools/before.json" "$tools/guardd.json" && [ "$(starts)" = 3 ] && grep -q 'nothing to bind' "$here/out" \
	&& ok "with no build found it changes nothing and says so" || bad "bind-tools with none: $bt_status, $(cat "$here/out")"
bind_tools --now
[ "$bt_status" = 1 ] && grep -q 'takes --gh and --yes alone' "$here/out" && ok "bind-tools takes no other option" || bad "bind-tools --now: $(cat "$here/out")"

# Homebrew's gh where none is bound: left alone, and said so, until asked for.
fresh_tools
mkdir -p "$cellar/gh/2.0/bin"
adhoc "$gh_build"
adhoc "$cellar/kubernetes-cli/1.0/bin/kubectl"
ln -s "$gh_build" "$tools/bin/gh"
ln -s "$cellar/kubernetes-cli/1.0/bin/kubectl" "$tools/bin/kubectl"
printf '{"version": 1, "consumers": ["gh:team:VEKTX9H2N7:gh"]}\n' > "$tools/guardd.json"
ANSWERS="yes"
bind_tools --yes
[ "$bt_status" = 0 ] && [ "$(bound_now)" = "$(printf '%s\n' "gh:team:VEKTX9H2N7:gh" "kubectl:cdhash:$k" | sort | tr '\n' ' ')" ] && grep -q "gh is not looked for; --gh asks for it" "$here/out" && ! grep -q "$gh_build" "$here/out" \
	&& ok "bind-tools leaves a gh that was never bound alone" || bad "an unasked gh: $bt_status, $(bound_now), $(cat "$here/out")"
bind_tools --gh --yes
[ "$bt_status" = 0 ] && bound_now | grep -q "gh:cdhash:$(cdhash_of "$gh_build") " && grep -q 'gh can print its own login' "$here/out" \
	&& ok "and binds it where --gh asks" || bad "bind-tools --gh: $bt_status, $(bound_now), $(cat "$here/out")"

fresh_tools
adhoc "$in_app/team-docker"
adhoc "$in_app/kubectl"
ln -s "$in_app/team-docker" "$tools/bin/docker"
ln -s "$in_app/kubectl" "$tools/bin/kubectl"
ROOT_BUNDLE=yes
bind > "$here/out"
unset ROOT_BUNDLE
if [ "$(grep -c '^spec ' "$here/out")" -eq 1 ] && grep -qx "spec docker:team:ABCDE12345:io.example.tool" "$here/out" \
	&& grep -qxF "   bound docker, $in_app/team-docker, by team ABCDE12345 and signing ID io.example.tool: it may read its own credentials from a session" "$here/out" \
	&& grep -qF "   kubectl at $tools/bin is not bound: $in_app/kubectl, in an application bundle, is not team-signed" "$here/out"; then
	ok "a team-signed build in a bundle only root can change is bound by team and signing ID, and printed; an ad hoc one there is not"
else
	bad "a root-owned bundle: $(cat "$here/out")"
fi
bind > "$here/out"
! grep -q '^spec ' "$here/out" \
	&& grep -qF "   docker at $tools/bin is not bound: it leads into $tools/Applications/Docker.app, which users other than root can change" "$here/out" \
	&& ok "the same bundle, when the developer owns it, binds nothing" || bad "a developer's bundle: $(cat "$here/out")"
rb() { (. "$lib"; root_bundle "$1" && echo yes || echo no); }
[ "$(rb "$tools/Applications/Docker.app")" = no ] && [ "$(rb /System/Applications/Calculator.app)" = yes ] \
	&& ok "a bundle the developer owns is not root's alone, and Calculator is" || bad "root_bundle: scratch $(rb "$tools/Applications/Docker.app"), Calculator $(rb /System/Applications/Calculator.app)"

# Uninstall's files in each account: the notifier's log and its rotated
# copies, and the app's notes folder. An account stands in for each, with
# this tester's uid unless ACCT_UID says otherwise, and sudo -u runs the
# command as the tester.
me="$(id -u)"
acct="$here/home"
u() {
	(
		. "$lib"
		accounts() { printf '%s %s\n' "${ACCT_UID:-$me}" "$acct"; }
		sudo() { shift 2; "$@"; }
		note() { echo "$*"; }
		"$@"
	) 2>&1
}
logs_dir="$acct/Library/Logs"
notes_dir="$acct/Library/Application Support/local.guard"
fresh_account() {
	rm -rf "$acct"
	mkdir -p "$logs_dir" "$notes_dir" "$acct/Library/Application Support/Other"
	for f in guard-notify.log guard-notify.log.0 guard-notify.log.bak guard-ssh-agent.log guard-ssh-agent.log.0 other.log; do echo x > "$logs_dir/$f"; done
	echo '{"rule":"R-001"}' > "$notes_dir/reported-as-wrong.jsonl"
	: > "$notes_dir/welcomed"
	echo keep > "$acct/Library/Application Support/Other/keep"
}

fresh_account
u each_user_part user_gone > "$here/out"
if [ ! -e "$logs_dir/guard-notify.log" ] && [ ! -e "$logs_dir/guard-notify.log.0" ] && [ ! -e "$notes_dir" ] \
	&& [ ! -e "$logs_dir/guard-ssh-agent.log" ] && [ ! -e "$logs_dir/guard-ssh-agent.log.0" ] \
	&& grep -q "^removed $notes_dir$" "$here/out"; then
	ok "uninstall removes an account's notifier log and the SSH agent proxy's, their rotated copies and the app's notes folder"
else
	bad "an account's files: $(cat "$here/out")"
fi
[ -f "$logs_dir/other.log" ] && [ -f "$logs_dir/guard-notify.log.bak" ] && [ -f "$acct/Library/Application Support/Other/keep" ] \
	&& ok "and nothing else in those folders" || bad "something else was removed: $(cat "$here/out")"
[ -z "$(u each_user_part user_left)" ] && ok "after which nothing of the account's is counted as left" || bad "left: $(u each_user_part user_left)"
u each_user_part user_gone > "$here/out"
grep -q "^absent $logs_dir/guard-notify.log$" "$here/out" && grep -q "^absent $notes_dir$" "$here/out" \
	&& ok "run again, each is absent" || bad "run again: $(cat "$here/out")"

# A link in place of a file or folder, or of a folder above it, is never
# followed, and what it leads to is kept.
echo secret > "$here/victim"
mkdir -p "$here/victim-dir" "$here/elsewhere"
echo keep > "$here/victim-dir/x"
echo keep > "$here/elsewhere/guard-notify.log"
rm -rf "$acct"
mkdir -p "$acct/Library/Application Support"
ln -s "$here/elsewhere" "$logs_dir"
ln -s "$here/victim-dir" "$notes_dir"
u each_user_part user_gone > "$here/out"
if [ -f "$here/elsewhere/guard-notify.log" ] && [ -f "$here/victim-dir/x" ] && [ -L "$notes_dir" ] && [ -L "$logs_dir" ] \
	&& grep -q "^kept $logs_dir/guard-notify.log, which is not Guard's: $logs_dir is a link$" "$here/out" \
	&& grep -q "^kept $notes_dir, which is not Guard's: $notes_dir is a link$" "$here/out"; then
	ok "a link to a folder, in a log's path or in place of the notes folder, is not followed"
else
	bad "links: $(cat "$here/out")"
fi
rm "$logs_dir"
mkdir "$logs_dir"
ln -s "$here/victim" "$logs_dir/guard-notify.log"
u each_user_part user_gone > "$here/out"
[ "$(cat "$here/victim")" = secret ] && [ -L "$logs_dir/guard-notify.log" ] && grep -q "is a link$" "$here/out" \
	&& ok "nor is a link in place of the log" || bad "a link as the log: $(cat "$here/out")"
[ -z "$(u each_user_part user_left)" ] && ok "and what is not the account's own is not counted as Guard's left" || bad "left: $(u each_user_part user_left)"

# Another account's file, or one that is not a plain file, is kept.
fresh_account
ACCT_UID=$((me + 1))
u each_user_part user_gone > "$here/out"
unset ACCT_UID
[ -f "$logs_dir/guard-notify.log" ] && [ -d "$notes_dir" ] && grep -q "belongs to uid $me$" "$here/out" \
	&& ok "files that are not the account's own are kept" || bad "another owner: $(cat "$here/out")"
rm -rf "$logs_dir/guard-notify.log" "$notes_dir"
mkdir "$logs_dir/guard-notify.log"
mkfifo "$logs_dir/guard-notify.log.1"
: > "$notes_dir"
u each_user_part user_gone > "$here/out"
if [ -d "$logs_dir/guard-notify.log" ] && [ -p "$logs_dir/guard-notify.log.1" ] && [ -f "$notes_dir" ] \
	&& grep -q "^kept $notes_dir, which is not Guard's: $notes_dir is not a folder$" "$here/out" \
	&& grep -q "guard-notify.log.1 is not a plain file$" "$here/out"; then
	ok "so is a folder named as the log, a pipe named as a rotated copy, and a file named as the folder"
else
	bad "wrong kinds: $(cat "$here/out")"
fi

# What could not be removed is counted as left.
fresh_account
(
	. "$lib"
	accounts() { printf '%s %s\n' "$me" "$acct"; }
	sudo() { return 1; }
	note() { echo "$*"; }
	each_user_part user_gone
	echo "left:$(each_user_part user_left)"
) > "$here/out" 2>&1
grep -q "^could not remove $notes_dir$" "$here/out" && grep -q "^left: $logs_dir/guard-notify.log $logs_dir/guard-notify.log.0 $logs_dir/guard-ssh-agent.log $logs_dir/guard-ssh-agent.log.0 $notes_dir$" "$here/out" \
	&& ok "a file the account could not remove is said and counted as left" || bad "a failed removal: $(cat "$here/out")"

# The history export takes the developer's Report as Wrong notes, read as
# the developer, and never through a link.
fresh_account
mkdir -p "$here/export"
u export_notes "$me" "$here/export" > "$here/out"
[ "$(cat "$here/export/reported-as-wrong.jsonl" 2> /dev/null)" = '{"rule":"R-001"}' ] && [ "$(stat -f %Lp "$here/export/reported-as-wrong.jsonl")" = 600 ] \
	&& ok "the export takes the developer's Report as Wrong notes, readable only by its owner" || bad "the notes: $(cat "$here/out")"
rm -f "$here/export/reported-as-wrong.jsonl" "$notes_dir/reported-as-wrong.jsonl"
ln -s "$here/victim" "$notes_dir/reported-as-wrong.jsonl"
u export_notes "$me" "$here/export" > "$here/out"
[ ! -e "$here/export/reported-as-wrong.jsonl" ] && ok "but not through a link" || bad "notes through a link: $(cat "$here/export/reported-as-wrong.jsonl")"

# The read judges the file it opened, so one swapped after the check for a
# pipe, or for a link to an endless device, is refused at once. not_own is
# stubbed to stand for the check passing before the swap, and within puts a
# time limit on the run, so a hang shows as a failure. The limit is shorter
# than the read's own ten second alarm, so a pipe that blocks at all fails.
within() { /usr/bin/perl -e 'alarm shift; exec @ARGV or exit 127' "$@"; }
swapped() {
	within 5 sh -c 't_uid="$2"; t_home="$3"; t_dir="$4"; . "$1"
		accounts() { printf "%s %s\n" "$t_uid" "$t_home"; }
		sudo() { shift 2; "$@"; }
		note() { echo "$*"; }
		not_own() { :; }
		export_notes "$t_uid" "$t_dir"' sh "$lib" "$me" "$acct" "$here/export"
}
rm -f "$notes_dir/reported-as-wrong.jsonl"
mkfifo "$notes_dir/reported-as-wrong.jsonl"
swapped > "$here/out" 2>&1
s=$?
# Frees any reader left waiting on the pipe.
/usr/bin/perl -MFcntl=O_WRONLY,O_NONBLOCK -e 'sysopen(my $f, $ARGV[0], O_WRONLY | O_NONBLOCK)' "$notes_dir/reported-as-wrong.jsonl"
[ "$s" -eq 0 ] && [ ! -e "$here/export/reported-as-wrong.jsonl" ] \
	&& ok "a pipe swapped in after the check does not hold up the export, and is not exported" || bad "a pipe as the notes: status $s, $(cat "$here/out")"
rm -f "$notes_dir/reported-as-wrong.jsonl"
ln -s /dev/zero "$notes_dir/reported-as-wrong.jsonl"
swapped > "$here/out" 2>&1
s=$?
[ "$s" -eq 0 ] && [ ! -e "$here/export/reported-as-wrong.jsonl" ] \
	&& ok "nor does a link to an endless device swapped in after the check" || bad "a link to /dev/zero as the notes: status $s, $(cat "$here/out")"
rm -f "$notes_dir/reported-as-wrong.jsonl"
/usr/bin/perl -e 'print "{\"rule\":\"R-001\"}\n" x 20000' > "$notes_dir/reported-as-wrong.jsonl"
head -c 65536 "$notes_dir/reported-as-wrong.jsonl" > "$here/first"
u export_notes "$me" "$here/export" > "$here/out"
cmp -s "$here/first" "$here/export/reported-as-wrong.jsonl" && grep -q "only the first 64 KiB" "$here/out" \
	&& ok "notes over 64 KiB are cut there, and the cut is said" || bad "large notes: $(wc -c < "$here/export/reported-as-wrong.jsonl" 2>&1), $(cat "$here/out")"

# A name with a newline in it, or a backslash that echo would take for one,
# stays one line in the receipt and the output, so it cannot add a line
# such as the receipt's verdict.
fresh_account
touch "$logs_dir/$(printf 'guard-notify.log.1\nleft: none')" "$logs_dir/guard-notify.log.2\\nleft: none"
(
	. "$lib"
	accounts() { printf '%s %s\n' "$me" "$acct"; }
	sudo() { shift 2; "$@"; }
	receipt="$here/receipt"
	: > "$receipt"
	each_user_part user_gone
) > "$here/out" 2>&1
if ! grep -q '^left' "$here/receipt" "$here/out" \
	&& grep -qxF "removed $logs_dir/guard-notify.log.1?left: none" "$here/receipt" \
	&& grep -qxF "removed $logs_dir/guard-notify.log.2\\nleft: none" "$here/receipt" \
	&& grep -qxF "removed $logs_dir/guard-notify.log.1?left: none" "$here/out" \
	&& grep -qxF "removed $logs_dir/guard-notify.log.2\\nleft: none" "$here/out"; then
	ok "a newline in a file's name cannot forge a line in the receipt or the output"
else
	bad "a name with a newline: receipt $(cat "$here/receipt"), output $(cat "$here/out")"
fi
c="$(. "$lib"; clean "$(printf 'a\tb\302\205c\342\200\250d\033e\303\251')")"
[ "$c" = "$(printf 'a?b?c?d?e\303\251')" ] && ok "tabs, escapes, C1 controls and the line separator become ?, and other letters stay" || bad "clean: $c"

# The accounts as the directory service gives them, this one among them.
(. "$lib"; accounts) | grep -qx "$me $HOME" && ok "the accounts are read from the directory service, home folders and all" \
	|| bad "accounts: $(. "$lib"; accounts)"

# Whether launchd holds guardd's job. PRINTS gives each launchctl print's
# answer in turn: held, gone, or ended by a signal.
loaded() {
	(
		. "$lib"
		n=0
		launchctl() {
			n=$((n + 1))
			case "$(echo "$PRINTS" | awk -v n="$n" '{print $n}')" in
				kill) sh -c 'kill -9 $$' ;;
				held) return 0 ;;
				*) return 113 ;;
			esac
		}
		daemon_loaded
	) 2> /dev/null
	echo "$?"
}
a="$(PRINTS='held' loaded) $(PRINTS='gone' loaded) $(PRINTS='kill held' loaded) $(PRINTS='kill gone' loaded) $(PRINTS='kill kill kill gone' loaded)"
[ "$a" = "0 1 0 1 0" ] && ok "a launchctl print ended by a signal is asked again, and three such count as guardd still loaded" \
	|| bad "daemon_loaded for held, gone, kill held, kill gone, three kills: $a"

# analyse_loaded reads the analyser's own job the same way.
analyse_loaded_test() {
	(
		. "$lib"
		n=0
		launchctl() {
			n=$((n + 1))
			case "$(echo "$PRINTS" | awk -v n="$n" '{print $n}')" in
				kill) sh -c 'kill -9 $$' ;;
				held) return 0 ;;
				*) return 113 ;;
			esac
		}
		analyse_loaded
	) 2> /dev/null
	echo "$?"
}
a="$(PRINTS='held' analyse_loaded_test) $(PRINTS='gone' analyse_loaded_test) $(PRINTS='kill held' analyse_loaded_test) $(PRINTS='kill gone' analyse_loaded_test) $(PRINTS='kill kill kill gone' analyse_loaded_test)"
[ "$a" = "0 1 0 1 0" ] && ok "analyse_loaded for held, gone, kill held, kill gone, three kills reads the same way as daemon_loaded" \
	|| bad "analyse_loaded for held, gone, kill held, kill gone, three kills: $a"

# Decoy credentials: offered and off unless --canaries;
# the guard command plants them as the developer; --no-canaries takes them
# away; an upgrade with a register reconciles. A stand-in guard records how
# it was asked. Nothing is planted anywhere.
canary_log="$here/canary-guard.log"
cp /usr/bin/true "$p/bin/guard.real"
printf '#!/bin/sh\n[ "$1" != canaries ] || echo "$*" >> "%s"\nexit 0\n' "$canary_log" > "$p/bin/guard"
chmod 755 "$p/bin/guard"
# Signed, as a payload's guard always is, so the install reads its cdhash.
codesign --force --sign - "$p/bin/guard" 2> /dev/null
rm -f "$p/bin/guard.real"
sums "$p"
rm -f "$canary_log"
s="$(SUDO_UID="$me" fake_install --no-ssh-agent)"
[ "$s" = 0 ] && [ ! -f "$canary_log" ] && grep -q "off: install with --canaries, or run sudo guard canaries on" "$here/out" \
	&& ok "canaries are offered at install and left off unless asked" || bad "canaries offered: status $s, $(cat "$here/out")"
s="$(SUDO_UID="$me" fake_install --no-ssh-agent --canaries)"
[ "$s" = 0 ] && grep -qx "canaries on --user $me" "$canary_log" \
	&& ok "--canaries has the guard command plant them for the developer" || bad "--canaries: status $s, $(cat "$canary_log" 2> /dev/null)"
rm -f "$canary_log"
s="$(GUI_UID="" SUDO_UID="" fake_install --no-ssh-agent --canaries)"
[ "$s" = 0 ] && [ ! -f "$canary_log" ] && grep -q "none planted: no developer is known" "$here/out" \
	&& ok "--canaries with no developer known plants nothing and says why" || bad "--canaries, no developer: status $s, $(cat "$here/out")"
mkdir -p "$fr/Guard" && echo '{}' > "$fr/Guard/canaries.json"
s="$(SUDO_UID="$me" fake_install --no-ssh-agent)"
[ "$s" = 0 ] && grep -qx "canaries reconcile" "$canary_log" \
	&& ok "an upgrade over a register reconciles it" || bad "canaries reconcile: status $s, $(cat "$canary_log" 2> /dev/null)"
s="$(SUDO_UID="$me" fake_install --no-ssh-agent --no-canaries)"
[ "$s" = 0 ] && grep -qx "canaries off" "$canary_log" \
	&& ok "--no-canaries takes them away" || bad "--no-canaries: status $s, $(cat "$canary_log" 2> /dev/null)"
rm -f "$fr/Guard/canaries.json" "$canary_log"
make_payload "$p"

# The analyser: off and not bootstrapped unless --analyse asks,
# its plist there only while it is on, since launchd loads every one at
# boot; guardd's own log level is raised from decisions to sessions only
# while it is on; an upgrade keeps it as it is, read from whether its
# configuration exists, unless --analyse or --no-analyse is given;
# --no-analyse removes that configuration and its plist. Nothing is
# actually loaded: launchctl is stubbed.
fresh_root
s="$(fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ ! -f "$fr/Guard/analyse.json" ] && [ ! -e "$fr/analyse.plist" ] \
	&& ! grep -q "bootstrap system $fr/analyse.plist" "$fr/launchctl.log" \
	&& grep -qxF '  "log_level": "decisions",' "$fr/Guard/guardd.json" \
	&& grep -qF "analyse: off: install with --analyse" "$here/out"; then
	ok "the analyser is off by default, with no plist for launchd to start at boot, and guardd's log level stays decisions"
else
	bad "analyse off by default: status $s, plist $([ -e "$fr/analyse.plist" ] && echo there || echo absent), $(cat "$fr/Guard/guardd.json" "$fr/launchctl.log" "$here/out" 2> /dev/null)"
fi
# An earlier version wrote the plist while the analyser was off.
echo plist > "$fr/analyse.plist"
: > "$fr/launchctl.log"
s="$(fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ ! -e "$fr/analyse.plist" ] && ! grep -q "bootstrap system $fr/analyse.plist" "$fr/launchctl.log"; then
	ok "an upgrade with the analyser kept off removes the plist an earlier version left"
else
	bad "analyse kept off over an earlier plist: status $s, plist $([ -e "$fr/analyse.plist" ] && echo there || echo absent), $(cat "$fr/launchctl.log" "$here/out" 2> /dev/null)"
fi
fresh_root
s="$(fake_install --no-ssh-agent --analyse)"
if [ "$s" = 0 ] && grep -qxF '{' "$fr/Guard/analyse.json" && grep -qxF '  "backend": "off"' "$fr/Guard/analyse.json" \
	&& grep -q "bootstrap system $fr/analyse.plist" "$fr/launchctl.log" \
	&& grep -qxF '  "log_level": "all",' "$fr/Guard/guardd.json" \
	&& [ "$(plutil -extract ProgramArguments.0 raw -o - "$fr/analyse.plist" 2> /dev/null)" = "$fr/Guard/bin/guard-analyse" ] \
	&& grep -qF "a configuration was written at" "$here/out" && grep -qF "guard-analyse watch runs as root, reading guardd's decision log at level all" "$here/out" \
	&& ! grep -qF "install again with --log-level all" "$here/out"; then
	ok "--analyse writes a backend-off configuration, bootstraps guard-analyse watch, and raises guardd's log level to all, which the detectors read"
else
	bad "--analyse: status $s, $(cat "$fr/Guard/analyse.json" "$fr/Guard/guardd.json" "$fr/launchctl.log" "$here/out" 2> /dev/null)"
fi
printf '%s\n' '{' '  "version": 1,' '  "backend": "ollama",' '  "marker": "kept"' '}' > "$fr/Guard/analyse.json"
: > "$fr/launchctl.log"
s="$(fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && grep -q "kept" "$fr/Guard/analyse.json" && grep -q "bootstrap system $fr/analyse.plist" "$fr/launchctl.log" \
	&& plutil -lint "$fr/analyse.plist" > /dev/null 2>&1 \
	&& grep -qxF '  "log_level": "all",' "$fr/Guard/guardd.json" \
	&& grep -qF "analyse: on, kept" "$here/out" && grep -qF "kept on from the installed configuration" "$here/out"; then
	ok "an upgrade with neither --analyse nor --no-analyse keeps the analyser on and its configuration untouched"
else
	bad "analyse kept on: status $s, $(cat "$fr/Guard/analyse.json" "$fr/launchctl.log" "$here/out" 2> /dev/null)"
fi
s="$(fake_install --no-ssh-agent --no-analyse)"
if [ "$s" = 0 ] && [ ! -f "$fr/Guard/analyse.json" ] && [ ! -e "$fr/analyse.plist" ] \
	&& grep -qxF '  "log_level": "decisions",' "$fr/Guard/guardd.json" \
	&& grep -qF "its configuration was removed" "$here/out"; then
	ok "--no-analyse removes the configuration and the plist, and the log level falls back to decisions"
else
	bad "--no-analyse: status $s, plist $([ -e "$fr/analyse.plist" ] && echo there || echo absent), $(cat "$fr/Guard/guardd.json" "$here/out" 2> /dev/null)"
fi
fresh_root
s="$(fake_install --no-ssh-agent --analyse --log-level sessions)"
if [ "$s" = 0 ] && grep -qxF '  "log_level": "sessions",' "$fr/Guard/guardd.json" \
	&& grep -qF "at level sessions, so it sees each program a session starts and no open, move, create or connect, which ten of its twelve detectors read; install again with --log-level all" "$here/out"; then
	ok "an explicit --log-level wins over the analyser's own default, and the install says what the level leaves unseen"
else
	bad "explicit --log-level with --analyse: status $s, $(cat "$fr/Guard/guardd.json" "$here/out" 2> /dev/null)"
fi
fresh_root
s="$(fake_install --no-ssh-agent --analyse --log-level decisions)"
if [ "$s" = 0 ] && grep -qxF '  "log_level": "decisions",' "$fr/Guard/guardd.json" \
	&& grep -qF "at level decisions, so it sees little beyond the blocks; install again with --log-level all" "$here/out"; then
	ok "--analyse with --log-level decisions keeps decisions, and the install says that the analyser then sees little"
else
	bad "--analyse --log-level decisions: status $s, $(cat "$fr/Guard/guardd.json" "$here/out" 2> /dev/null)"
fi
fresh_root
s="$(fake_install --no-ssh-agent --analyse --log-level all)"
if [ "$s" = 0 ] && grep -qxF '  "log_level": "all",' "$fr/Guard/guardd.json"; then
	ok "an explicit --log-level all with --analyse is all"
else
	bad "explicit --log-level all with --analyse: status $s, $(cat "$fr/Guard/guardd.json" 2> /dev/null)"
fi
fresh_root

# guard-setup status's analyser lines in each state: off, on and loaded, on
# but not loaded. HELD says whether launchd holds the analyser's job.
st_analyse() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$fr/none"
		manifest="$home/manifest.txt"
		analyse_config="$home/analyse.json"
		saved_dir="$home/ssh-agent"
		gui_uids() { :; }
		launchctl() {
			[ "$1 $2 ${HELD:-no}" = "print system/$analyse_label yes" ] || return 113
			printf '\tstate = running\n\tpid = 42\n'
		}
		cmd_status
	) 2> /dev/null | grep "^analyse"
}
a1="$(st_analyse)"
echo '{}' > "$fr/Guard/analyse.json"
a2="$(HELD=yes st_analyse)"
a3="$(st_analyse)"
echo '{"version": 1, "push": true}' > "$fr/Guard/analyse.json"
a4="$(st_analyse)"
if [ "$a1" = "analyse: off, none configured; install with --analyse to run guard-analyse watch as root" ] \
	&& printf '%s\n' "$a2" | grep -q "^analyse 	state = running$" && printf '%s\n' "$a2" | grep -q "^analyse 	pid = 42$" \
	&& ! printf '%s\n' "$a2" | grep -q "not loaded" \
	&& [ "$(printf '%s\n' "$a3" | head -n 1)" = "analyse: on, its configuration at $fr/Guard/analyse.json, but guard-analyse watch is not loaded" ]; then
	ok "guard-setup status says whether the analyser is off, on and loaded, or on but not loaded"
else
	bad "guard-setup status's analyser lines: off [$a1], loaded [$a2], not loaded [$a3]"
fi
if printf '%s\n' "$a2" | grep -qF "analyse: does not send alerts to guardd, so nothing it finds reaches it" \
	&& printf '%s\n' "$a3" | grep -qF "analyse: does not send alerts to guardd, so nothing it finds reaches it" \
	&& printf '%s\n' "$a4" | grep -qxF "analyse: sends its told and hold alerts to guardd, as push is true in $fr/Guard/analyse.json" \
	&& ! printf '%s\n' "$a4" | grep -qF "does not send" && ! printf '%s\n' "$a1" | grep -qF "guardd"; then
	ok "guard-setup status says whether the analyser sends its alerts to guardd, loaded or not, and says nothing of it when it is off"
else
	bad "guard-setup status's push line: loaded [$a2], not loaded [$a3], push true [$a4], off [$a1]"
fi
fresh_root

# guard-setup status's foothold lines, each beside install's default.
st_footholds() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$fr/none"
		config="$home/guardd.json"
		manifest="$home/manifest.txt"
		analyse_config="$home/analyse.json"
		saved_dir="$home/ssh-agent"
		gui_uids() { :; }
		launchctl() { return 113; }
		cmd_status
	) 2> /dev/null | grep -E "^(remote logins|listeners' children|content handlers' children): " | tr '\n' '|'
}
f1="$(st_footholds)"
printf '{"version": 1, "footholds": {"remote": "told", "exposed": "told"}}\n' > "$fr/Guard/guardd.json"
f2="$(st_footholds)"
printf '{"version": 1, "footholds": {"remote": "off", "content": "told", "handlers": ["h=own:platform:com.apple.time"], "exposed": "refused"}}\n' > "$fr/Guard/guardd.json"
f3="$(st_footholds)"
printf '{"version": 1, "footholds": {"exposed": "told"}}\n' > "$fr/Guard/guardd.json"
f5="$(st_footholds)"
rm "$fr/Guard/guardd.json"
f4="$(st_footholds)"
if [ "$f1" = "remote logins: off, installed before told was the default; the next install makes it told unless given --remote-sessions off|listeners' children: off, installed before told was the default; the next install makes it told unless given --exposed-sessions off|content handlers' children: off, the default|" ] \
	&& [ "$f2" = "remote logins: told, the default|listeners' children: told, the default|content handlers' children: off, the default|" ] \
	&& [ "$f3" = "remote logins: off, as chosen at install; told is the default, which --remote-sessions told gives|listeners' children: refused, as chosen at install; told is the default, which --exposed-sessions told gives|content handlers' children: told, as chosen at install; off is the default, which --content-sessions off gives|" ] \
	&& [ -z "$f4" ]; then
	ok "guard-setup status says each foothold switch beside its default"
else
	bad "guard-setup status's foothold lines: [$f1] [$f2] [$f3] [$f4]"
fi
# A remote switch left out where exposed is written, as only
# this version writes it, is one guardd did not answer with at the last
# install, not one installed before told was the default.
if [ "$f5" = "remote logins: off: guardd did not answer with it on at the last install; the next install tries told again unless given --remote-sessions off|listeners' children: told, the default|content handlers' children: off, the default|" ]; then
	ok "guard-setup status says a remote switch guardd did not answer with is off for that reason"
else
	bad "guard-setup status over a remote switch guardd did not answer with: [$f5]"
fi
fresh_root

# A rollback starts guardd again and, if it is on, the analyser
# stop_all stopped. Only launchctl and what the rollback reaches beyond
# Guard's files are stubbed.
rb_start() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		config="$home/guardd.json"
		manifest="$home/manifest.txt"
		previous="$home/previous"
		analyse_config="$home/analyse.json"
		daemon_plist="$fr/guardd.plist"
		agent_plist="$fr/notify.plist"
		app_plist="$fr/menu.plist"
		analyse_plist="$fr/analyse.plist"
		dropin="$fr/ClaudeCode/managed-settings.d/50-guard.json"
		codex_dir="$fr/codex"
		codex_req="$codex_dir/requirements.toml"
		app_dir="$fr/Applications/Guard.app"
		ssh_agent_plist="$fr/proxy.plist"
		ssh_keys_plist="$fr/keys.plist"
		grant=no
		version=new
		was=old
		chown() { :; }
		launchctl() { stub_launchctl "$@"; }
		gui_uids() { :; }
		stop_all() { :; }
		agent_off() { :; }
		answering() { :; }
		self_test_passes() { :; }
		daemon_pid() { echo 1; }
		set +e
		roll_back
	) > "$here/out" 2>&1
	echo "$?"
}
mkdir -p "$fr/Guard/previous/bin"
cp -p "$fr/Guard/bin/"* "$fr/Guard/previous/bin/"
cp -p "$fr/Guard/guardd.json" "$fr/Guard/previous/"
echo plist > "$fr/analyse.plist"
echo '{}' > "$fr/Guard/analyse.json"
s1="$(rb_start)"
on_log="$(cat "$fr/launchctl.log")"
on_out="$(cat "$here/out")"
on_plist="$([ -f "$fr/analyse.plist" ] && echo there || echo absent)"
rm -f "$fr/Guard/analyse.json"
: > "$fr/launchctl.log"
mkdir -p "$fr/Guard/previous/bin"
cp -p "$fr/Guard/bin/"* "$fr/Guard/previous/bin/"
cp -p "$fr/Guard/guardd.json" "$fr/Guard/previous/"
s2="$(rb_start)"
if [ "$s1 $s2" = "4 4" ] && printf '%s\n' "$on_log" | grep -qx "bootstrap system $fr/guardd.plist" \
	&& printf '%s\n' "$on_log" | grep -qx "bootstrap system $fr/analyse.plist" && printf '%s\n' "$on_out" | grep -q "started the analyser" \
	&& [ "$on_plist" = there ] && [ ! -e "$fr/analyse.plist" ] \
	&& grep -qx "bootstrap system $fr/guardd.plist" "$fr/launchctl.log" && ! grep -q "analyse.plist" "$fr/launchctl.log"; then
	ok "a rollback starts guardd again, and the analyser only if it is on, its plist left only then"
else
	bad "a rollback and the analyser: status $s1 $s2, plist on $on_plist, off $([ -e "$fr/analyse.plist" ] && echo there || echo absent), on: $on_log $on_out, off: $(cat "$fr/launchctl.log" "$here/out")"
fi
# The upgrade turned the analyser on, but the version put back has no
# guard-analyse: its job must not be started for a program that is gone,
# nor left for launchd to start at boot.
echo '{}' > "$fr/Guard/analyse.json"
echo plist > "$fr/analyse.plist"
: > "$fr/launchctl.log"
mkdir -p "$fr/Guard/previous/bin"
cp -p "$fr/Guard/bin/"* "$fr/Guard/previous/bin/"
rm -f "$fr/Guard/previous/bin/guard-analyse"
cp -p "$fr/Guard/guardd.json" "$fr/Guard/previous/"
s3="$(rb_start)"
if [ "$s3" = 4 ] && [ ! -e "$fr/Guard/bin/guard-analyse" ] && [ ! -e "$fr/analyse.plist" ] \
	&& grep -qx "bootstrap system $fr/guardd.plist" "$fr/launchctl.log" && ! grep -q "analyse.plist" "$fr/launchctl.log"; then
	ok "a rollback to a version with no guard-analyse neither starts the analyser's job nor leaves its plist"
else
	bad "a rollback to a version with no guard-analyse: status $s3, plist $([ -e "$fr/analyse.plist" ] && echo there || echo absent), $(cat "$fr/launchctl.log" "$here/out")"
fi
fresh_root
# The credential broker: off unless --broker asks, and then until --no-broker. With it,
# both programs, guardd's broker_cdhash naming guard-broker's code
# directory hash and broker.json guard-cred's, each read from the copy
# placed, and its job and rotation, the job started only once guardd
# answers; --broker-cdhash, for tests alone, winning over the hash read and
# said; an upgrade keeping it all; --no-broker taking it all away but the
# developer's grants; and rollback, uninstall and status knowing it.
bk_left() {
	for bk_f in "$fr/Guard/bin/guard-broker" "$fr/Guard/bin/guard-cred" "$fr/broker.plist" "$fr/broker-rotate.conf" "$fr/Guard/broker.json"; do
		[ ! -e "$bk_f" ] || printf ' %s' "$bk_f"
	done
}
bb="$(cdhash_now "$p/bin/guard-broker")"
bc="$(cdhash_now "$p/bin/guard-cred")"
[ "${#bb}" -eq 40 ] && [ "${#bc}" -eq 40 ] && [ "$bb" != "$bc" ] || bad "the stand-in guard-broker and guard-cred lack two hashes: $bb $bc"
fresh_root
s="$(fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ -z "$(bk_left)" ] && ! grep -q broker_cdhash "$fr/Guard/guardd.json" && ! grep -q broker "$fr/launchctl.log" \
	&& ! grep -q -e guard-broker -e guard-cred "$here/out" "$fr/Guard/manifest.txt"; then
	ok "without --broker nothing of the broker's is placed, written, started or said"
else
	bad "no --broker: status $s, left$(bk_left), $(cat "$fr/Guard/guardd.json" "$fr/launchctl.log" "$here/out")"
fi
fresh_root
s="$(fake_install --no-ssh-agent --broker)"
bp="$fr/broker.plist"
order="$(grep -e "^bootstrap system $fr/guardd.plist\$" -e "^bootstrap system $bp\$" "$fr/launchctl.log" | tr '\n' '|')"
said="$(grep -e '^11\. Wait for guardd to enforce, not merely answer$' -e '^   broker: guard-broker runs as root$' "$here/out" | tr '\n' '|')"
if [ "$s" = 0 ] && cmp -s "$fr/Guard/bin/guard-broker" "$p/bin/guard-broker" && cmp -s "$fr/Guard/bin/guard-cred" "$p/bin/guard-cred" \
	&& grep -qxF "  \"broker_cdhash\": \"$bb\"" "$fr/Guard/guardd.json" && plutil -convert xml1 -o /dev/null "$fr/Guard/guardd.json" > /dev/null 2>&1 \
	&& [ "$(plutil -extract helper_cdhash raw -o - "$fr/Guard/broker.json" 2> /dev/null)" = "$bc" ] \
	&& [ "$(plutil -extract version raw -o - "$fr/Guard/broker.json" 2> /dev/null)" = 1 ] \
	&& [ "$(stat -f %Lp "$fr/Guard/broker.json")" = 644 ] && [ ! -e "$fr/Guard/broker.json.new" ] \
	&& plutil -lint "$bp" > /dev/null 2>&1 && [ "$(plutil -extract Label raw -o - "$bp")" = local.guard.broker ] \
	&& [ "$(plutil -extract ProgramArguments.0 raw -o - "$bp")" = "$fr/Guard/bin/guard-broker" ] \
	&& ! plutil -extract ProgramArguments.1 raw -o - "$bp" > /dev/null 2>&1 \
	&& [ "$(plutil -extract RunAtLoad raw -o - "$bp") $(plutil -extract KeepAlive raw -o - "$bp") $(plutil -extract ThrottleInterval raw -o - "$bp")" = "true true 1" ] \
	&& [ "$(plutil -extract StandardErrorPath raw -o - "$bp")" = "$fr/Logs/guard-broker.err" ] \
	&& [ "$(cat "$fr/broker-rotate.conf")" = "$(printf '%s\troot:wheel\t600\t3\t1024\t*\tN' "$fr/Logs/guard-broker.err")" ] \
	&& [ "$(stat -f %Lp "$fr/Logs/guard-broker.err")" = 600 ] \
	&& [ "$order" = "bootstrap system $fr/guardd.plist|bootstrap system $bp|" ] \
	&& [ "$said" = "11. Wait for guardd to enforce, not merely answer|   broker: guard-broker runs as root|" ] \
	&& grep -qF "$fr/Guard/bin/guard-cred" "$fr/Guard/manifest.txt"; then
	ok "--broker places both programs, broker_cdhash and broker.json each naming the hash of the program placed, the job and its rotation, and starts the job once guardd answers"
else
	bad "--broker: status $s, $bb $bc, order $order, said $said, $(cat "$fr/Guard/guardd.json" "$fr/Guard/broker.json" "$fr/launchctl.log" "$here/out" 2> /dev/null)"
fi
fresh_root
s="$(SELF_TEST_FAIL=yes fake_install --no-ssh-agent --broker)"
if [ "$s" = 4 ] && grep -q '^rolled$' "$here/out" && ! grep -q "bootstrap system $fr/broker.plist" "$fr/launchctl.log"; then
	ok "an install that does not enforce starts no guard-broker"
else
	bad "--broker, not enforcing: status $s, $(cat "$fr/launchctl.log" "$here/out")"
fi
ovr=1111111111111111111111111111111111111111
fresh_root
s="$(fake_install --no-ssh-agent --broker --broker-cdhash "$ovr")"
if [ "$s" = 0 ] && grep -qxF "  \"broker_cdhash\": \"$ovr\"" "$fr/Guard/guardd.json" && ! grep -qF "$bb" "$fr/Guard/guardd.json" \
	&& [ "$(plutil -extract helper_cdhash raw -o - "$fr/Guard/broker.json" 2> /dev/null)" = "$bc" ] \
	&& grep -qxF "   NOTE: TEST-ONLY OVERRIDE: --broker-cdhash has guardd admit as guard-broker only a program with code directory hash $ovr; the guard-broker installed reads $bb" "$here/out"; then
	ok "--broker-cdhash wins over the hash read from guard-broker and says so loudly; broker.json keeps guard-cred's as read"
else
	bad "--broker with --broker-cdhash: status $s, $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s="$(fake_install --no-ssh-agent --broker-cdhash "$ovr")"
if [ "$s" = 0 ] && grep -qxF "  \"broker_cdhash\": \"$ovr\"" "$fr/Guard/guardd.json" && [ -z "$(bk_left)" ] \
	&& grep -qxF "   NOTE: TEST-ONLY OVERRIDE: --broker-cdhash has guardd admit as guard-broker only a program with code directory hash $ovr; no guard-broker is installed without --broker" "$here/out"; then
	ok "--broker-cdhash alone writes broker_cdhash, says so loudly, and installs nothing of the broker's"
else
	bad "--broker-cdhash alone: status $s, left$(bk_left), $(cat "$fr/Guard/guardd.json" "$here/out")"
fi
fresh_root
s1="$(fake_install --no-ssh-agent --broker)"
printf '{"version": 1}\n' > "$fr/Guard/broker-grants.json"
: > "$fr/launchctl.log"
s2="$(fake_install --no-ssh-agent)"
if [ "$s2" = 0 ] && [ "$(bk_left | wc -w | tr -d ' ')" = 5 ] && grep -qxF "  \"broker_cdhash\": \"$bb\"" "$fr/Guard/guardd.json" \
	&& grep -qx "bootstrap system $fr/broker.plist" "$fr/launchctl.log"; then
	ok "an upgrade with neither --broker nor --no-broker keeps the broker and starts it"
else
	bad "the broker across an upgrade: status $s2, left$(bk_left), $(cat "$fr/Guard/guardd.json" "$fr/launchctl.log" "$here/out")"
fi
: > "$fr/launchctl.log"
s2="$(fake_install --no-ssh-agent --no-broker)"
if [ "$s1$s2" = 00 ] && [ -z "$(bk_left)" ] && ! grep -q broker_cdhash "$fr/Guard/guardd.json" && ! grep -q broker "$fr/launchctl.log" \
	&& [ -f "$fr/Guard/broker-grants.json" ] && grep -qxF "6b. guard-broker, off" "$here/out" \
	&& grep -qxF "   kept $fr/Guard/broker-grants.json until uninstall" "$here/out" \
	&& ! grep -q -e guard-broker -e guard-cred "$fr/Guard/manifest.txt" && [ ! -d "$fr/Guard/previous" ]; then
	ok "--no-broker removes both programs, the job's files, broker.json and broker_cdhash, and keeps the developer's grants"
else
	bad "--no-broker: status $s1 $s2, left$(bk_left), $(cat "$fr/Guard/guardd.json" "$fr/launchctl.log" "$here/out")"
fi
fresh_root
s1="$(fake_install --no-ssh-agent --broker)"
s2="$(SELF_TEST_FAIL=yes fake_install --no-ssh-agent --broker)"
if [ "$s1$s2" = 04 ] && cmp -s "$fr/Guard/previous/broker.plist" "$fr/broker.plist" && cmp -s "$fr/Guard/previous/broker.json" "$fr/Guard/broker.json" \
	&& cmp -s "$fr/Guard/previous/broker-rotate.conf" "$fr/broker-rotate.conf" && [ -f "$fr/Guard/previous/bin/guard-broker" ]; then
	ok "an upgrade keeps guard-broker's job, its rotation and broker.json aside with the programs"
else
	bad "the broker kept aside: status $s1 $s2, $(ls "$fr/Guard/previous" 2> /dev/null | tr '\n' ' ')"
fi
# guard-setup's own roll_back, both ways: the broker as the previous
# version had it, started again, or gone with what the new version added.
fresh_root
s1="$(fake_install --no-ssh-agent --broker)"
cp -p "$fr/broker.plist" "$here/bk.plist"
cp -p "$fr/Guard/broker.json" "$here/bk.json"
: > "$fr/launchctl.log"
s2="$(REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent --no-broker)"
if [ "$s1$s2" = 04 ] && cmp -s "$fr/broker.plist" "$here/bk.plist" && cmp -s "$fr/Guard/broker.json" "$here/bk.json" && [ -f "$fr/broker-rotate.conf" ] \
	&& cmp -s "$fr/Guard/bin/guard-broker" "$p/bin/guard-broker" && cmp -s "$fr/Guard/bin/guard-cred" "$p/bin/guard-cred" \
	&& grep -qxF "  \"broker_cdhash\": \"$bb\"" "$fr/Guard/guardd.json" && grep -qxF "bootstrap system $fr/broker.plist" "$fr/launchctl.log"; then
	ok "a rollback puts guard-broker back as the previous version had it, and starts it"
else
	bad "a rollback to a version with the broker: status $s1 $s2, left$(bk_left), $(cat "$fr/launchctl.log" "$here/out")"
fi
fresh_root
s1="$(fake_install --no-ssh-agent)"
s2="$(REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent --broker)"
if [ "$s1$s2" = 04 ] && [ -z "$(bk_left)" ] && ! grep -q broker_cdhash "$fr/Guard/guardd.json" && ! grep -q "bootstrap system $fr/broker.plist" "$fr/launchctl.log"; then
	ok "a rollback to a version without the broker takes away all the failed version placed of it"
else
	bad "a rollback to a version without the broker: status $s1 $s2, left$(bk_left), $(cat "$fr/launchctl.log" "$here/out")"
fi
pb="$here/pb"
rm -rf "$pb"
cp -R -p "$p" "$pb"
codesign --remove-signature "$pb/bin/guard-broker"
sums "$pb"
fresh_root
before="$(cat "$fr/Guard/guardd.json")"
s="$(FROM="$pb" fake_install --no-ssh-agent --broker)"
if [ "$s" != 0 ] && grep -qF "codesign reads no code directory hash from the payload's guard-broker" "$here/out" && ! grep -q '^stopped$' "$here/out" \
	&& [ "$(cat "$fr/Guard/guardd.json")" = "$before" ] && [ -z "$(bk_left)" ] && [ ! -e "$fr/Guard/bin/guard-broker.new" ]; then
	ok "--broker with a guard-broker that has no code directory hash is refused before anything is stopped or placed"
else
	bad "an unsigned guard-broker: status $s, left$(bk_left), $(cat "$here/out")"
fi
# Uninstall whole, every path in the scratch root, launchctl stubbed and
# recording each call beside a stand-in guard's own: guard-broker stopped
# before the store is handed back, and nothing of it left; or, still
# loaded, the store kept and nothing removed.
fake_uninstall() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		config="$home/guardd.json"
		guards="$home/guards.json"
		manifest="$home/manifest.txt"
		analyse_config="$home/analyse.json"
		logs="$fr/Logs"
		broker_key_dir="$fr/db-guard"
		socket_dir="$fr/run-guard"
		daemon_plist="$fr/guardd.plist"
		agent_plist="$fr/notify.plist"
		app_plist="$fr/menu.plist"
		analyse_plist="$fr/analyse.plist"
		rotate_conf="$fr/rotate.conf"
		analyse_rotate_conf="$fr/analyse-rotate.conf"
		broker_plist="$fr/broker.plist"
		broker_rotate_conf="$fr/broker-rotate.conf"
		broker_config="$home/broker.json"
		broker_grants="$home/broker-grants.json"
		claude_dir="$fr/ClaudeCode"
		dropin_dir="$claude_dir/managed-settings.d"
		dropin="$dropin_dir/50-guard.json"
		codex_dir="$fr/codex"
		codex_req="$codex_dir/requirements.toml"
		app_dir="$fr/Applications/Guard.app"
		app_exe="$app_dir/Contents/MacOS/Guard"
		link_dir="$fr/links"
		tcc="$fr/TCC.db"
		ssh_agent_plist="$fr/proxy.plist"
		ssh_keys_plist="$fr/keys.plist"
		disabled_db="$fr/db"
		saved_dir="$home/ssh-agent"
		unset SUDO_UID
		chown() { :; }
		launchctl() {
			if [ "${BROKER_LOADED:-no}" = yes ] && [ "$1 $2" = "print system/local.guard.broker" ]; then
				echo "$*" >> "$fr/launchctl.log"
				return 0
			fi
			# The other slot's job, loaded however often it is stopped.
			if [ "${SLOT_B_LOADED:-no}" = yes ] && [ "$1 $2" = "print system/local.guard.guardd.b" ]; then
				return 0
			fi
			stub_launchctl "$@"
		}
		root_only() { :; }
		gui_uids() { :; }
		accounts() { printf '%s %s\n' "$(id -u)" "$fr/home"; }
		sudo() { shift 2; "$@"; }
		sleep() { :; }
		cmd_uninstall --receipt-dir "$fr/receipts" --no-export
	) > "$here/out" 2>&1
	echo "$?"
}
broker_root() {
	fresh_root
	fake_install --no-ssh-agent --broker > /dev/null
	printf '#!/bin/sh\necho "guard $*" >> "%s"\n[ "$1" != broker ] || rm -f "%s"\n' "$fr/launchctl.log" "$fr/Guard/broker-store.json" > "$fr/Guard/bin/guard"
	chmod 755 "$fr/Guard/bin/guard"
	echo sealed > "$fr/Guard/broker-store.json"
	printf '{"version": 1}\n' > "$fr/Guard/broker-grants.json"
	echo "guard-broker: started" > "$fr/Logs/guard-broker.err"
	: > "$fr/launchctl.log"
}
broker_root
s="$(fake_uninstall)"
order="$(grep -e '^bootout system/local.guard.broker$' -e '^guard broker uninstall --user 0$' "$fr/launchctl.log" | tr '\n' '|')"
receipt="$(cat "$fr/receipts"/guard-uninstall-*.txt 2> /dev/null)"
if [ "$s" = 0 ] && [ "$order" = "bootout system/local.guard.broker|guard broker uninstall --user 0|" ] && [ -z "$(bk_left)" ] \
	&& [ ! -e "$fr/Guard" ] && [ ! -e "$fr/Logs" ] && printf '%s\n' "$receipt" | grep -qxF "broker: not loaded" \
	&& printf '%s\n' "$receipt" | grep -qxF "removed $fr/broker.plist" && printf '%s\n' "$receipt" | grep -qxF "removed $fr/broker-rotate.conf" \
	&& printf '%s\n' "$receipt" | grep -qxF "left: none"; then
	ok "uninstall stops guard-broker before the store is handed back, then leaves none of its programs, files, grants or log"
else
	bad "uninstall with the broker: status $s, order $order, left$(bk_left), $receipt $(cat "$here/out")"
fi
# An account's phrase is made by guardd at its first ask, never by the
# installer: an upgrade leaves it as it is, and uninstall removes it with
# Guard's folder.
broker_root
printf '501 amber ladder quiet river\n' > "$fr/Guard/phrases"
chmod 600 "$fr/Guard/phrases"
s="$(fake_uninstall)"
if [ "$s" = 0 ] && [ ! -e "$fr/Guard/phrases" ] && [ ! -e "$fr/Guard" ]; then
	ok "uninstall removes an account's phrase with Guard's folder"
else
	bad "uninstall with a phrase file: status $s, $(ls -A "$fr/Guard" 2> /dev/null), $(cat "$here/out")"
fi
# A sealed store whose key is gone: guard broker uninstall keeps the store
# as it is in a folder of root's alone, hands it to no account, takes it
# away and succeeds, here a stand-in that does that and leaves the key's
# folder; uninstall then removes the folder, keeps root's copy and
# finishes.
broker_root
mkdir -p "$fr/db-guard"
printf '#!/bin/sh\necho "guard $*" >> "%s"\nmkdir -p "%s"\nmv "%s" "%s/broker-store.sealed"\necho "broker: nothing in it can be read to name its owner, so it goes to no account: a copy of the sealed store, as it was, is kept in %s, which only root can read"\n' \
	"$fr/launchctl.log" "$fr/kept" "$fr/Guard/broker-store.json" "$fr/kept" "$fr/kept" > "$fr/Guard/bin/guard"
s="$(fake_uninstall)"
receipt="$(cat "$fr/receipts"/guard-uninstall-*.txt 2> /dev/null)"
if [ "$s" = 0 ] && [ ! -e "$fr/db-guard" ] && [ ! -e "$fr/Guard" ] && [ "$(cat "$fr/kept/broker-store.sealed" 2> /dev/null)" = sealed ] \
	&& printf '%s\n' "$receipt" | grep -qxF "removed $fr/db-guard" \
	&& printf '%s\n' "$receipt" | grep -qxF "broker: nothing in it can be read to name its owner, so it goes to no account: a copy of the sealed store, as it was, is kept in $fr/kept, which only root can read" \
	&& printf '%s\n' "$receipt" | grep -qxF "left: none"; then
	ok "uninstall with a sealed store whose key is gone keeps it for root alone, removes the key's folder and finishes"
else
	bad "uninstall with the broker key gone: status $s, $receipt $(cat "$here/out")"
fi
# The store handed back and removed, but its key left behind, which guard
# broker uninstall says and fails on: the receipt says just that, never
# that the hand-back did not finish, and nothing else is removed.
broker_root
mkdir -p "$fr/db-guard"
: > "$fr/db-guard/broker-key"
printf '#!/bin/sh\necho "guard $*" >> "%s"\nrm -f "%s"\necho "broker: the store is removed, but its key %s could not be: Operation not permitted"\nexit 1\n' \
	"$fr/launchctl.log" "$fr/Guard/broker-store.json" "$fr/db-guard/broker-key" > "$fr/Guard/bin/guard"
s="$(fake_uninstall)"
receipt="$(cat "$fr/receipts"/guard-uninstall-*.txt 2> /dev/null)"
if [ "$s" = 1 ] && [ -f "$fr/db-guard/broker-key" ] && [ -f "$fr/Guard/bin/guard-broker" ] && [ -f "$fr/broker.plist" ] \
	&& printf '%s\n' "$receipt" | grep -qxF "broker: the store is removed, but its key or the key's folder is not, as said above, so nothing else is removed and Guard is started again" \
	&& ! printf '%s\n' "$receipt" | grep -qF "the hand-back did not finish"; then
	ok "uninstall whose key is left once the store is handed back and removed says so and removes nothing else"
else
	bad "uninstall with the key left: status $s, $receipt $(cat "$here/out")"
fi
# Something at the store's name once the hand-back is written: guard broker
# uninstall names the folders written and fails; the receipt keeps that and
# says the store is still there, never that the hand-back did not finish.
broker_root
printf '#!/bin/sh\necho "guard $*" >> "%s"\necho "guard: the broker store %s is still there, so it and its key are kept; what the removed store held was already handed back, in /Users/dev/handed"\nexit 1\n' \
	"$fr/launchctl.log" "$fr/Guard/broker-store.json" > "$fr/Guard/bin/guard"
s="$(fake_uninstall)"
receipt="$(cat "$fr/receipts"/guard-uninstall-*.txt 2> /dev/null)"
if [ "$s" = 1 ] && [ -f "$fr/Guard/broker-store.json" ] && [ -f "$fr/Guard/bin/guard-broker" ] \
	&& printf '%s\n' "$receipt" | grep -qF "already handed back, in /Users/dev/handed" \
	&& printf '%s\n' "$receipt" | grep -qxF "broker: the store is still there, as said above, so nothing else is removed and Guard is started again" \
	&& ! printf '%s\n' "$receipt" | grep -qF "the hand-back did not finish"; then
	ok "uninstall stopped by something at the store's name names the folders handed back and removes nothing else"
else
	bad "uninstall with the store's name taken: status $s, $receipt $(cat "$here/out")"
fi
broker_root
s="$(BROKER_LOADED=yes fake_uninstall)"
if [ "$s" = 1 ] && [ -f "$fr/Guard/broker-store.json" ] && [ -f "$fr/broker.plist" ] && [ -f "$fr/Guard/bin/guard-broker" ] \
	&& ! grep -q '^guard broker' "$fr/launchctl.log" && grep -qxF "bootstrap system $fr/broker.plist" "$fr/launchctl.log" \
	&& grep -qF "broker: guard-broker is still loaded, so the store is not handed back, nothing else is removed and Guard is started again" "$here/out"; then
	ok "uninstall with guard-broker still loaded hands nothing back, removes nothing and starts Guard again"
else
	bad "uninstall with guard-broker loaded: status $s, $(cat "$fr/launchctl.log" "$here/out")"
fi
# guard-setup status's row for the broker: installed or not, running or not.
st_row() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		manifest="$home/manifest.txt"
		analyse_config="$home/analyse.json"
		saved_dir="$home/ssh-agent"
		broker_plist="$fr/broker.plist"
		gui_uids() { :; }
		launchctl() {
			[ "$1 $2" = "print system/local.guard.broker" ] && [ -n "${BROKER_JOB:-}" ] || return 113
			printf '%b\n' "$BROKER_JOB"
		}
		cmd_status
	) 2>&1 | grep '^broker'
}
fresh_root
r1="$(st_row)"
: > "$fr/broker.plist"
r2="$(BROKER_JOB='\tstate = running\n\tpid = 4242' st_row)"
r3="$(BROKER_JOB='\tstate = not running\n\tlast exit code = 1' st_row)"
r4="$(st_row)"
if [ "$r1" = "broker: not installed; install with --broker to run guard-broker" ] && [ "$r2" = "broker: installed, guard-broker running as pid 4242" ] \
	&& [ "$r3" = "broker: installed, guard-broker loaded but not running, last exit code 1" ] && [ "$r4" = "broker: installed, guard-broker not loaded" ]; then
	ok "status says whether the broker is installed and whether guard-broker runs, in one row"
else
	bad "status's broker row: $r1 | $r2 | $r3 | $r4"
fi
fresh_root

# An install over an installed Guard keeps every setting it is not given.
# km_root: no Guard, and Homebrew's gh there to bind.
km_root() {
	fresh_root
	rm "$fr/Guard/guardd.json"
	BREW="$(cd "$fr" && pwd -P)/Cellar"
	mkdir -p "$BREW/gh/1.0/bin"
	adhoc "$BREW/gh/1.0/bin/gh"
	ln -s "$BREW/gh/1.0/bin/gh" "$fr/tools/gh"
}
# What is recorded of the settings: guardd's configuration, the analyser's,
# and which of the jobs that stand for a choice are there.
km_state() {
	cat "$fr/Guard/guardd.json" "$fr/Guard/analyse.json" 2> /dev/null
	for km_f in "$fr/broker.plist" "$fr/proxy.plist" "$fr/analyse.plist"; do
		[ ! -e "$km_f" ] || echo "${km_f##*/}"
	done
}
km_changed() { km_state | diff "$here/km.was" - | sed -n 's/^> *//p' | tr '\n' '~'; }
km_said() { grep -F "kept from before, and not the usual setting: " "$here/out"; }
# km_case SET HAS OTHER LINE: an install with the options SET writes the texts
# HAS, ~ between them; one with OTHER then changes its own LINE alone; one with
# no option, and no developer named, changes nothing; and the two name every
# option of SET as kept.
km_case() {
	km_root
	km_s="$(SUDO_UID="$me" fake_install $1)"
	printf '%s\n' "$2" | tr '~' '\n' | while IFS= read -r km_l; do
		km_state | grep -q -F -e "$km_l" || echo "$1 does not write $km_l"
	done
	km_state > "$here/km.was"
	km_s="$km_s$(SUDO_UID="$me" fake_install $3)"
	km_got="$(km_changed)"
	[ "$km_got" = "$4~" ] || echo "$3 changed: $km_got"
	km_state > "$here/km.was"
	km_s="$km_s$(fake_install)"
	km_got="$(km_changed)"
	[ -z "$km_got" ] || echo "an install with no option changed: $km_got"
	[ "$km_s" = 000 ] || echo "status $km_s: $(tail -n 2 "$here/out")"
	printf '%s\n' "$1" | awk '{gsub(/ --/, "\n--"); print}' | while IFS= read -r km_l; do
		case "$(km_said)," in *" $km_l,"*) ;; *) echo "$km_l is not named as kept: $(km_said)" ;; esac
	done
}
km_root
km_s="$(SUDO_UID="$me" fake_install)"
[ "$km_s" = 0 ] && [ -z "$(km_said)" ] || bad "a first install: status $km_s, $(km_said)"
km_state > "$here/km.default"
km_s="$(SUDO_UID="$me" fake_install)"
km_state | cmp -s - "$here/km.default" && [ "$km_s" = 0 ] && [ -z "$(km_said)" ] \
	&& ok "an install again over the usual settings changes none and names none as kept" || bad "over the usual settings: $km_s, $(km_said), $(km_state | diff "$here/km.default" -)"
km_keys=" " km_opts=" "
while IFS='#' read -r km_set km_has; do
	km_other="--disguise off" km_line='"disguise": "off",'
	case "$km_set" in *--disguise*) km_other="--traces off" km_line='"traces": "off",' ;; esac
	km_bad="$(km_case "$km_set" "$km_has" "$km_other" "$km_line")"
	[ -z "$km_bad" ] && ok "$km_set is kept by an install that gives $km_other, and by one that gives nothing" || bad "$km_set: $km_bad"
	km_keys="$km_keys$(printf '%s\n' "$km_has" | tr '~' '\n' | sed -n 's/^"\([a-z_]*\)".*/\1/p' | tr '\n' ' ')"
	km_opts="$km_opts$km_set "
done << EOF
--log-max-bytes 1048576#"log_max_bytes": 1048576,
--log-keep 9#"log_keep": 9,
--log-level sessions#"log_level": "sessions",
--forward-blocks#"forward_blocks": true,
--remote-sessions refused#"footholds": {"remote": "refused",
--content-sessions told --handler h=own:platform:com.apple.time#"content": "told", "handlers": ["h=own:platform:com.apple.time"]
--exposed-sessions off#"exposed": "off"}
--network on --network-agents refused --network-remote off#"network": {"network": "on", "agents_refused": true, "remote": "off"}
--network off#"network": {"network": "off"}
--other-process told --other-process-read off#"other_process": "told", "other_process_read": "off"
--path-lookalike told#"path_lookalike": "told"
--session-tools off#"session_tools": "off"
--disguise off#"disguise": "off"
--traces told#"traces": "told"
--volumes off --volume-own /Volumes/Keep#"volumes": {"setting": "off", "own": ["/Volumes/Keep"]}
--session-root told#"session_root": "told"
--tripwire paused --tripwire-threshold 7 --tripwire-window-s 60#"tripwire": {"setting": "paused", "threshold": 7, "window_s": 60}
--tripwire off#"tripwire": {"setting": "off"}
--analyser-action paused --analyser-hold staging --analyser-per-day 5#"analyser": {"action": "paused", "detectors": ["staging"], "per_day": 5}
--analyse --analyse-detector staging=told#"log_level": "all"~"detectors": {"staging": "told"}~analyse.plist
--analyse --log-level sessions#"log_level": "sessions"~"backend": "off"
--no-ssh-agent#"ssh_agent": {"off": true}
--ssh-agent-upstream /x/agent.sock#"ssh_agent": {"accounts": [{"uid": $me, "upstream": "/x/agent.sock"}]~proxy.plist
--root claude_code:path:/opt/x/agent --root codex:path:/opt/y/agent#"roots": [~claude_code:path:/opt/x/agent~codex:path:/opt/y/agent
--consumer aws:cdhash:$ovr#"consumers": [~aws:cdhash:$ovr
--bind-tools#gh:cdhash:
--broker#"broker_cdhash": "$bb"~broker.plist
EOF
# No key guardd's configuration holds and no option install takes is without a
# case, but what is no setting, what is for the one run, and what turns one back.
km_root
km_s="$(SUDO_UID="$me" fake_install)"
km_found="$(sed -n 's/^  "\([a-z_]*\)".*/\1/p' "$fr/Guard/guardd.json")"
case "$km_found" in *log_level*traces*) ;; *) bad "guardd's configuration shows no keys: $km_found" ;; esac
for km_k in $km_found; do
	case "$km_k" in version | mode | log | history | guards | control_socket | control_service | network_service | quiet | guard_cdhash) continue ;; esac
	case "$km_keys" in *" $km_k "*) ;; *) bad "no case keeps $km_k" ;; esac
done
for km_k in $km_keys; do
	case "$km_k" in content | exposed | detectors | backend | broker_cdhash) continue ;; esac
	grep -q "^  \"$km_k\":" "$fr/Guard/guardd.json" || bad "a first install does not write $km_k at its default"
done
km_found="$(sed -n '/^cmd_install() {$/,/^}$/p' "$repo/packaging/guard-setup.sh" | sed -n 's/^		\(--[a-z|  -]*\)).*/\1/p' | tr -d '|')"
case "$km_found" in *--log-level*--disguise* | *--disguise*--log-level*) ;; *) bad "cmd_install shows no options: $km_found" ;; esac
for km_k in $km_found; do
	case "$km_k" in
	--from | --release | --expect-sums | --allow-older | --handover | --grant-full-disk-access-in-vm | --remote-over-ssh | --developer) continue ;;
	--run | --broker-cdhash | --filter-cdhash | --canaries | --no-canaries) continue ;;
	--no-forward-blocks | --no-volume-own | --no-analyse | --ssh-agent | --no-root | --no-consumer | --no-bind-tools | --no-broker) continue ;;
	esac
	case "$km_opts" in *" $km_k "*) ;; *) bad "no case keeps what $km_k sets" ;; esac
done
# Each opposite turns its setting back.
while IFS='#' read -r km_set km_back; do
	km_root
	km_s="$(SUDO_UID="$me" fake_install $km_set)"
	km_s="$km_s$(SUDO_UID="$me" fake_install $km_back)"
	km_got="$(km_state | diff "$here/km.default" -)"
	[ "$km_s" = 00 ] && [ -z "$km_got" ] && [ -z "$(km_said)" ] && ok "$km_back after $km_set gives the usual setting" || bad "$km_back after $km_set: status $km_s, $km_got, $(km_said)"
done << EOF
--forward-blocks#--no-forward-blocks
--volume-own /Volumes/Keep#--no-volume-own
--analyse#--no-analyse
--no-ssh-agent#--ssh-agent
--root claude_code:path:/opt/x/agent#--no-root
--consumer aws:cdhash:$ovr#--no-consumer
--bind-tools#--no-bind-tools
--broker#--no-broker
EOF
# The table guard get is built with: an install with no option records each
# usual value, and each option records what it says.
# st_at KEY: what is recorded at KEY of the table's.
st_at() {
	case "$1" in
	*\?) if [ -e "$fr/Guard/${1%\?}" ]; then echo there; else echo missing; fi ;;
	/ssh_agent)
		if grep -qF '"ssh_agent": {"off": true}' "$fr/Guard/guardd.json"; then
			echo off
		elif grep -qF "\"ssh_agent\": {\"accounts\": [{\"uid\": $me}]" "$fr/Guard/guardd.json"; then
			echo accounts
		fi
		;;
	*) plutil -extract "$(printf '%s' "${1#/}" | tr / .)" raw -o - "$fr/Guard/guardd.json" ;;
	esac
}
st_table="$repo/crates/guard/src/settings.tsv"
km_root
km_s="$(SUDO_UID="$me" fake_install)" st_n=0
while IFS="$(printf '\t')" read -r st_on st_name st_value st_is st_key st_stored st_opt st_says; do
	[ "$st_on:$st_is" = macos:usual ] || continue
	st_n=$((st_n + 1))
	[ "$(st_at "$st_key")" = "$st_stored" ] || bad "guard get's $st_name is usually $st_value, and a first install records $(st_at "$st_key")"
done < "$st_table"
while IFS="$(printf '\t')" read -r st_on st_name st_value st_is st_key st_stored st_opt st_says; do
	[ "$st_on" = macos ] || continue
	st_n=$((st_n + 1))
	km_s="$(SUDO_UID="$me" fake_install $st_opt < /dev/null)"
	[ "$km_s" = 0 ] && [ "$(st_at "$st_key")" = "$st_stored" ] && ok "guard get's $st_name $st_value: $st_opt records it" || bad "$st_opt: status $km_s, records $(st_at "$st_key"), not $st_stored"
done < "$st_table"
[ "$st_n" = 27 ] && ok "every value of the table on macOS was tried, and the seven usual ones are a first install's" || bad "the table's values on macOS: $st_n tried, not 27"
# A list given replaces the whole of the one before.
km_root
km_s="$(fake_install --root claude_code:path:/opt/x/agent)$(fake_install --root codex:path:/opt/y/agent)"
[ "$km_s" = 00 ] && grep -qF codex:path:/opt/y/agent "$fr/Guard/guardd.json" && ! grep -qF /opt/x/agent "$fr/Guard/guardd.json" \
	&& ok "--root given replaces the roots added before" || bad "--root over another: $km_s, $(cat "$fr/Guard/guardd.json")"
# What is given is not named as kept, and how to have the usual settings is said.
km_s="$(fake_install --no-root --traces told)"
km_got="$(km_said)"
km_s="$km_s$(fake_install)"
[ "$km_s" = 00 ] && [ -z "$km_got" ] && [ "$(km_said)" = "   kept from before, and not the usual setting: --traces told" ] \
	&& grep -qxF "   for the usual settings throughout, uninstall Guard, which deletes its logs and exceptions, then install it again" "$here/out" \
	&& ok "an install names what it kept, not what it was given, and says how to have the usual settings" || bad "what is said to be kept: $km_s, $km_got / $(km_said)"
# Decoys are named while their register has them on, and not once it has not.
printf '{\n  "version": 1,\n  "on": true\n}\n' > "$fr/Guard/canaries.json"
km_s="$(fake_install)"
km_got="$(km_said)"
printf '{\n  "version": 1,\n  "on": false\n}\n' > "$fr/Guard/canaries.json"
km_s="$km_s$(fake_install)"
rm "$fr/Guard/canaries.json"
[ "$km_s" = 00 ] && [ "$km_got" = "   kept from before, and not the usual setting: --traces told, --canaries" ] && [ "$(km_said)" = "   kept from before, and not the usual setting: --traces told" ] \
	&& ok "decoys that are on are named as kept" || bad "decoys kept: $km_s, $km_got / $(km_said)"
# Homebrew's kubectl, upgraded since: the build found is bound, and nothing is
# said of the one before; with none found, that it is no longer bound is said,
# and no advice to bind a build that is gone.
km_root
mkdir -p "$BREW/kubernetes-cli/1.0/bin"
adhoc "$BREW/kubernetes-cli/1.0/bin/kubectl"
ln -s "$BREW/kubernetes-cli/1.0/bin/kubectl" "$fr/tools/kubectl"
km_k="$(cdhash_of "$BREW/kubernetes-cli/1.0/bin/kubectl")"
km_old=1111111111111111111111111111111111111111
km_s="$(fake_install)"
sed "s/kubectl:cdhash:$km_k/kubectl:cdhash:$km_old/" "$fr/Guard/guardd.json" > "$here/km.json"
cat "$here/km.json" > "$fr/Guard/guardd.json"
km_s="$km_s$(grep -c "kubectl:cdhash:$km_old" "$fr/Guard/guardd.json")$(fake_install)"
[ "$km_s" = 010 ] && grep -qF "kubectl:cdhash:$km_k" "$fr/Guard/guardd.json" && ! grep -qF "$km_old" "$fr/Guard/guardd.json" && ! grep -q "no longer bound" "$here/out" \
	&& ok "an upgraded kubectl is bound anew, with nothing said of the build before" || bad "an upgraded kubectl: $km_s, $(grep kubectl "$here/out" "$fr/Guard/guardd.json")"
rm "$fr/tools/kubectl"
km_s="$(fake_install)"
[ "$km_s" = 0 ] && grep -qxF "   NOTE: kubectl:cdhash:$km_k is no longer bound, since no kubectl that Guard binds is found now" "$here/out" && ! grep -q -e "--consumer kubectl" "$here/out" \
	&& ok "a kubectl that is gone is said to be no longer bound" || bad "a kubectl that is gone: $km_s, $(grep kubectl "$here/out")"
# A configuration that holds none of the keys is read as the defaults, but for
# the network layer, which is off where it was never on.
km_root
km_s="$(SUDO_UID="$me" fake_install --network off)"
km_state > "$here/km.was"
km_root
echo '{"version": 1}' > "$fr/Guard/guardd.json"
km_s="$km_s$(SUDO_UID="$me" fake_install)"
km_state | cmp -s - "$here/km.was" && [ "$km_s" = 00 ] \
	&& ok "an install over a configuration without the keys writes each at its default" || bad "over a configuration without the keys: $km_s, $(km_state | diff "$here/km.was" -)"
# Opposites on one command line, and a part's own option given while the part
# is kept off, are refused, and nothing is changed.
km_root
km_s="$(fake_install --no-ssh-agent --tripwire off --network off)"
km_state > "$here/km.was"
while IFS='#' read -r km_set km_want; do
	km_s="$(fake_install $km_set)"
	km_state | cmp -s - "$here/km.was" && [ "$km_s" != 0 ] && grep -qF -e "$km_want" "$here/out" && ok "$km_set is refused, and nothing is changed" || bad "$km_set: $km_s, $(tail -n 1 "$here/out")"
done << EOF
--broker --no-broker#--broker and --no-broker ask for opposite things
--no-broker --broker#--broker and --no-broker ask for opposite things
--ssh-agent --no-ssh-agent#--ssh-agent and --no-ssh-agent ask for opposite things
--no-ssh-agent --ssh-agent#--ssh-agent and --no-ssh-agent ask for opposite things
--root codex:path:/opt/y/agent --no-root#--no-root clears the list
--consumer aws:cdhash:$ovr --no-consumer#--no-consumer clears the list
--ssh-agent-upstream /x/agent.sock#which was turned off; give --ssh-agent too
--tripwire-threshold 3#with --tripwire off nothing is counted
--network-agents refused#--network needs told or on too
EOF
unset BREW
fresh_root

# Just after a boot, launchd can load guardd's and the analyser's jobs only
# once uninstall has removed their property lists. launchctl stands for that:
# each job is loaded from then until it is booted out, guardd writing its
# log folder as it starts, and a Guard process runs while either is loaded.
# LATE_AT=N holds guardd back until its Nth print. print system says the
# boot-time loading is running for the first BOOT_RUNNING asks, then
# complete. UP_S is how long the Mac has been up; sleep takes no time.
late_loaded() {
	[ ! -e "$2" ] && [ ! -e "$fr/$1.out" ] || return 1
	[ "$1" = analyse ] || [ "$(wc -l < "$fr/guardd.prints")" -ge "${LATE_AT:-1}" ]
}
late_launchctl() {
	echo "$*" >> "$fr/launchctl.log"
	case "$1 ${2:-}" in
	"print system")
		echo x >> "$fr/boot.asks"
		ll_state=complete
		[ "$(wc -l < "$fr/boot.asks")" -gt "${BOOT_RUNNING:-0}" ] || ll_state=running
		printf '\tauxiliary bootstrapper = com.apple.xpc.smd (%s)\n' "$ll_state"
		return 0
		;;
	*" system/$daemon_label") ll_name=guardd ll_plist="$daemon_plist" ;;
	*" system/$analyse_label") ll_name=analyse ll_plist="$analyse_plist" ;;
	*) return 113 ;;
	esac
	[ "$1 $ll_name" != "print guardd" ] || echo x >> "$fr/guardd.prints"
	late_loaded "$ll_name" "$ll_plist" || return 113
	case "$1" in
	bootout) : > "$fr/$ll_name.out" ;;
	print) [ "$ll_name" != guardd ] || mkdir -p "$logs" ;;
	esac
}
late_root() {
	fresh_root
	: > "$fr/guardd.prints"
	: > "$fr/boot.asks"
	echo plist > "$fr/guardd.plist"
	echo plist > "$fr/analyse.plist"
	mkdir -p "$fr/Logs" "$fr/run"
}
late_run() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		config="$home/guardd.json"
		guards="$home/guards.json"
		manifest="$home/manifest.txt"
		analyse_config="$home/analyse.json"
		logs="$fr/Logs"
		socket_dir="$fr/run"
		daemon_plist="$fr/guardd.plist"
		agent_plist="$fr/notify.plist"
		app_plist="$fr/menu.plist"
		analyse_plist="$fr/analyse.plist"
		rotate_conf="$fr/rotate.conf"
		analyse_rotate_conf="$fr/analyse-rotate.conf"
		claude_dir="$fr/ClaudeCode"
		dropin_dir="$claude_dir/managed-settings.d"
		dropin="$dropin_dir/50-guard.json"
		codex_dir="$fr/codex"
		codex_req="$codex_dir/requirements.toml"
		app_dir="$fr/Applications/Guard.app"
		app_exe="$app_dir/Contents/MacOS/Guard"
		link_dir="$fr/links"
		ssh_agent_plist="$fr/proxy.plist"
		ssh_keys_plist="$fr/keys.plist"
		tcc="$fr/TCC.db"
		SUDO_UID=""
		launchctl() { late_launchctl "$@"; }
		ours_running() { late_loaded guardd "$daemon_plist" || late_loaded analyse "$analyse_plist"; }
		up_s() { echo "${UP_S:-86400}"; }
		sleep() { :; }
		root_only() { :; }
		job_uids() { :; }
		agent_off() { :; }
		accounts() { printf '%s %s\n' "$(id -u)" "$fr/home"; }
		sudo() { shift 2; "$@"; }
		sqlite3() { echo 0; }
		mktemp() { command mktemp -d "$here/uninstall.XXXXXX"; }
		"$@"
	) > "$here/out" 2>&1
	echo "$?"
}
late_root
s="$(late_run cmd_uninstall --receipt-dir "$here/receipts" --no-export)"
if [ "$s" = 0 ] && grep -qx "left: none" "$here/out" && [ ! -e "$fr/Logs" ] \
	&& grep -qx "stopped guardd, loaded during the uninstall" "$here/out" \
	&& grep -qx "stopped the analyser, loaded during the uninstall" "$here/out" \
	&& grep -qx "stopped guardd, loaded during the uninstall" "$here/receipts/"guard-uninstall-*.txt; then
	ok "uninstall stops guardd and the analyser when launchd loads them only after their property lists are removed"
else
	bad "jobs loaded after their property lists were removed: status $s, $(cat "$here/out")"
fi

# Codex requirements changed since Guard wrote them are kept, and named among
# what is left where Guard's hook may still run in them; someone's own are
# kept and are not Guard's to name. codex_left FILTER: the exit status and
# the last line of an uninstall over what FILTER makes of Guard's own text.
codex_left() {
	late_root
	mkdir -p "$fr/codex"
	(. "$lib"; bin="$fr/Guard/bin"; codex_req_text PreToolUse PostToolUse) | sh -c "$1" > "$fr/codex/requirements.toml"
	cl_s="$(late_run cmd_uninstall --receipt-dir "$here/receipts" --no-export)"
	echo "$cl_s $(grep '^left:' "$here/out" | sed "s#$fr/##")"
}
s="$(codex_left 'cat; echo "allowed = 1"')"
[ "$s" = "1 left: codex/requirements.toml" ] && grep -q "out by hand" "$here/out" && ok "uninstall names changed Codex requirements among what is left" || bad "changed Codex requirements at uninstall: $s, $(cat "$here/out")"
s="$(codex_left "sed 's/^command/#command/'")"
[ "$s" = "0 left: none" ] && grep -q "runs nothing of Guard's now" "$here/out" && ok "but in a note alone where the hook lines are in comments, saying that nothing of Guard's runs" || bad "commented Codex requirements at uninstall: $s, $(cat "$here/out")"
s="$(codex_left 'cat > /dev/null; echo "allowed = 1"')"
[ "$s" = "0 left: none" ] && grep -q "which is not Guard's" "$here/out" && ok "but not someone's own" || bad "someone's own Codex requirements at uninstall: $s, $(cat "$here/out")"
rm -rf "$here/receipts"

# Up for long, a job that never comes costs one look; just after a boot,
# one that comes after ten seconds is still stopped while launchd says it
# is loading, and the looking ends at 60 s however long that lasts. Only
# guardd's property list is gone, so only guardd can come.
late_gone() {
	late_root
	rm "$fr/guardd.plist"
}
late_gone
s="$(LATE_AT=999 late_run stop_late)"
p1="$(wc -l < "$fr/guardd.prints" | tr -d ' ')"
late_gone
s="$s $(LATE_AT=13 BOOT_RUNNING=3 UP_S=20 late_run stop_late)"
grep -qx "stopped guardd, loaded during the uninstall" "$here/out" && caught=yes || caught=no
p2="$(wc -l < "$fr/guardd.prints" | tr -d ' ')"
late_gone
s="$s $(LATE_AT=999 BOOT_RUNNING=999 UP_S=20 late_run stop_late)"
p3="$(wc -l < "$fr/guardd.prints" | tr -d ' ')"
if [ "$s" = "0 0 0" ] && [ "$p1" = 1 ] && [ "$caught" = yes ] && [ "$p2" -lt 61 ] && [ "$p3" = 61 ]; then
	ok "the look for late jobs takes one pass on a Mac up for long, waits for launchd's boot-time loading just after a boot, and stops at 60 s"
else
	bad "stop_late: status $s, prints $p1 $p2 $p3, caught $caught, $(cat "$here/out")"
fi
fresh_root


# The rollback floor: an install whose VERSION is older than the version
# manifest.txt records is refused, naming both, unless --allow-older; so is
# one whose version cannot be compared, or a record that is there but cannot
# be trusted or read; nothing recorded passes. The two functions on their
# own, check_floor over every case, then a few whole installs.
pv_ok() { ( . "$lib"; parse_version "$1" ) > /dev/null 2>&1; }
pv_good=""
for pv in 0.0.0 0.0.1 0.0.1+0123456789ab 10.20.30 999999999.999999999.999999999 1.2.3+a.b-C 1.2.3+0 1.0.0+a-b-c; do
	pv_ok "$pv" || pv_good="$pv_good [$pv]"
done
pv_bad=""
for pv in "" 1 1.2 1.2.3.4 v1.2.3 V1.2.3 1.2.3-rc1 1.2.3-rc.1+x 1.2.3-0 01.2.3 1.02.3 1.2.03 00.0.0 1..3 .1.2 1.2. 1.2.3+ +1.2.3 +x 1.2.3+a+b \
	1.2.3+.a 1.2.3+a. 1.2.3+a..b "1.2.3 " " 1.2.3" "1.2 .3" "1.2.3+a b" 1000000000.0.0 1.1000000000.0 1.0.1000000000 -1.2.3 1.-2.3 0x1.2.3 1e3.0.0 1,2,3 \
	unknown old v1 v2 "Guard 0.0.1" "0.0.1," "0.0.1;" '0.0.1"' "0.0.1'" '0.0.1$x' '$(id)' '`id`' '0.0.1\n' \
	"１.２.３" "١.٢.٣" "1.2.3+é" "1.2.3+日本" "$(printf '1.2.3\n4')" "$(printf '1.2.3\n+x')" "$(printf '1.2.3\t')" "$(printf '1.2.3\033[0m')" \
	"$(printf '1.2.3\377')" "$(printf '1.2.3\001')" "$(printf '1.2.3+%065d' 0)" "$(printf '1.2.3+%s' "$(printf 'a%.0s' $(seq 1 130))")"; do
	if pv_ok "$pv"; then pv_bad="$pv_bad [$pv]"; fi
done
[ -z "$pv_good" ] && [ -z "$pv_bad" ] \
	&& ok "parse_version takes MAJOR.MINOR.PATCH and an optional build, and nothing else: no pre-release, leading v or zero, empty part, sign, space, control or non-ASCII character, or over-long part" \
	|| bad "parse_version: refused $pv_good; accepted $pv_bad"

vc() { ( . "$lib"; version_compare "$1" "$2" ) 2> /dev/null; }
vc_wrong=""
vc_case() {
	vc_got="$(vc "$1" "$2")"
	[ "$vc_got" = "$3" ] || vc_wrong="$vc_wrong [$1 against $2 gave '$vc_got', not '$3']"
}
vc_case 0.0.1 0.0.2 less
vc_case 0.0.2 0.0.1 greater
vc_case 0.0.1 0.0.1 equal
vc_case 0.0.1+aaaaaaaaaaaa 0.0.1+bbbbbbbbbbbb equal
vc_case 0.0.1+bbbbbbbbbbbb 0.0.1+aaaaaaaaaaaa equal
vc_case 0.0.1 0.0.1+abc equal
vc_case 0.0.1+abc 0.0.1 equal
vc_case 0.1.0 0.0.9 greater
vc_case 0.0.9 0.1.0 less
vc_case 1.0.0 0.99.99 greater
vc_case 0.99.99 1.0.0 less
vc_case 0.0.10 0.0.9 greater
vc_case 0.0.9 0.0.10 less
vc_case 9.0.0 10.0.0 less
vc_case 10.0.0 9.0.0 greater
vc_case 0.0.1+zzzzzzzzzzzz 0.0.2+aaaaaaaaaaaa less
vc_case 0.0.2+aaaaaaaaaaaa 0.0.1+zzzzzzzzzzzz greater
vc_case 0.0.0 0.0.1 less
vc_case 999999999.0.0 999999998.999999999.999999999 greater
vc_case 0.999999999.0 1.0.0 less
vc_case unknown 0.0.1 ""
vc_case 0.0.1 unknown ""
vc_case v1 v2 ""
vc_case 0.0.1-rc1 0.0.1 ""
vc_case 0.0.1 0.0.1-rc1 ""
vc_case "" 0.0.1 ""
vc_case 0.0.1 "" ""
vc_case "0.0.1 " 0.0.1 ""
[ -z "$vc_wrong" ] \
	&& ok "version_compare orders by major, minor and patch as numbers, ignores the build, and says nothing for a version it cannot compare" \
	|| bad "version_compare:$vc_wrong"

# cf_run NEW [yes]: check_floor NEW over whatever is at $cf_dir/manifest.txt,
# with allow_older as given; its exit status, the output in $here/cf-out.
# NOT_ROOTS=yes makes the record not root's, NOT_ROOT_ONLY=yes makes Guard's
# folder not root's alone.
cf_dir="$here/cfhome"
cf_run() {
	(
		. "$lib"
		home="$cf_dir"
		manifest="$cf_dir/manifest.txt"
		owned_by_root() { [ "${NOT_ROOTS:-no}" = no ]; }
		root_only() { [ "${NOT_ROOT_ONLY:-no}" = no ]; }
		allow_older="${2:-no}"
		check_floor "$1"
	) > "$here/cf-out" 2>&1
	echo "$?"
}
# cf INSTALLED_VERSION NEW [yes]: as cf_run, over a manifest.txt that names
# INSTALLED_VERSION as a real install writes it.
cf() {
	rm -rf "$cf_dir"
	mkdir -p "$cf_dir"
	printf 'Guard %s, installed 2020-01-01T00:00:00Z\n' "$1" > "$cf_dir/manifest.txt"
	cf_run "$2" "${3:-no}"
}

cf_wrong=""
for fl in "0.0.2 0.0.1" "0.1.0 0.0.9" "1.0.0 0.9.9" "0.0.10 0.0.9" "10.0.0 9.9.9" "0.0.2+aaaaaaaaaaaa 0.0.1+zzzzzzzzzzzz" "999999999.0.0 999999998.0.0" "0.0.1 0.0.0"; do
	set -- $fl
	s="$(cf "$1" "$2")"
	{ [ "$s" = 1 ] && grep -qxF "guard-setup: this payload is Guard $2, older than the Guard $1 installed here; nothing was changed. --allow-older installs it all the same" "$here/cf-out"; } \
		|| cf_wrong="$cf_wrong [$1 to $2: status $s, $(cat "$here/cf-out")]"
	s="$(cf "$1" "$2" yes)"
	{ [ "$s" = 0 ] && [ "$(cat "$here/cf-out")" = "   NOTE: this payload is Guard $2, older than the Guard $1 installed here; --allow-older was given, so it is installed all the same" ]; } \
		|| cf_wrong="$cf_wrong [$1 to $2 with --allow-older: status $s, $(cat "$here/cf-out")]"
done
[ -z "$cf_wrong" ] \
	&& ok "an install older than the installed version in major, minor or patch, whatever its build, is refused naming both, and goes ahead with --allow-older, saying so" \
	|| bad "check_floor over a downgrade:$cf_wrong"

cf_wrong=""
for fl in "0.0.1+aaaaaaaaaaaa 0.0.1+bbbbbbbbbbbb" "0.0.1+zzzzzzzzzzzz 0.0.1+aaaaaaaaaaaa" "0.0.1 0.0.1+abc" "0.0.1+abc 0.0.1" "0.0.1+test 0.0.1+test" \
	"0.0.1 0.0.2" "0.0.9 0.1.0" "0.9.9 1.0.0" "0.0.9 0.0.10" "0.0.0 0.0.1" "0.0.1+zzzzzzzzzzzz 0.0.2+aaaaaaaaaaaa"; do
	set -- $fl
	s="$(cf "$1" "$2")"
	{ [ "$s" = 0 ] && [ ! -s "$here/cf-out" ]; } || cf_wrong="$cf_wrong [$2 over $1: status $s, $(cat "$here/cf-out")]"
	s="$(cf "$1" "$2" yes)"
	{ [ "$s" = 0 ] && [ ! -s "$here/cf-out" ]; } || cf_wrong="$cf_wrong [$2 over $1 with --allow-older: status $s, $(cat "$here/cf-out")]"
done
[ -z "$cf_wrong" ] \
	&& ok "the same version or a newer one, whatever its build, goes ahead untold: a build has no order, so a rebuild of one version is a reinstall" \
	|| bad "check_floor over a reinstall or an upgrade:$cf_wrong"

# A version it cannot compare, on either side, is refused as a downgrade is,
# and --allow-older goes ahead.
cf_wrong=""
for fl in "0.0.1 unknown" "0.0.1 v2" "0.0.1 0.0.1-rc1" "0.0.1 01.0.0" "0.0.1 1.2" "unknown 0.0.2" "old 0.0.2" "v1 0.0.2" "0.0.1-rc1 0.0.2" "0.0.1+ 0.0.2" "0.0.1.5 0.0.2"; do
	set -- $fl
	s="$(cf "$1" "$2")"
	{ [ "$s" = 1 ] && grep -qxF "guard-setup: Guard $2 cannot be compared with the Guard $1 installed here: each must be MAJOR.MINOR.PATCH, then optionally a plus sign and a build; nothing was changed. --allow-older installs it all the same" "$here/cf-out"; } \
		|| cf_wrong="$cf_wrong [$2 over $1: status $s, $(cat "$here/cf-out")]"
	s="$(cf "$1" "$2" yes)"
	{ [ "$s" = 0 ] && grep -qF -e "--allow-older was given, so it is installed all the same" "$here/cf-out"; } \
		|| cf_wrong="$cf_wrong [$2 over $1 with --allow-older: status $s, $(cat "$here/cf-out")]"
done
[ -z "$cf_wrong" ] \
	&& ok "a version of no form that can be compared, on either side, is refused, and goes ahead only with --allow-older" \
	|| bad "check_floor over versions that cannot be compared:$cf_wrong"

# Nothing recorded means nothing installed to go below, and only a record that
# is not there counts as none: one that is there and cannot be trusted or read
# is refused, never read as nothing installed, which would accept a downgrade.
rm -rf "$cf_dir"
mkdir -p "$cf_dir"
s="$(cf_run 0.0.1)"
[ "$s" = 0 ] && [ ! -s "$here/cf-out" ] \
	&& ok "no manifest.txt, as before a first install, is no floor" \
	|| bad "no record: status $s, $(cat "$here/cf-out")"
s="$(cf_run unknown)"
[ "$s" = 0 ] && ok "and then even a version of no form is not compared" || bad "no record, an unreadable version: status $s, $(cat "$here/cf-out")"

cf_unreadable() {
	# cf_unreadable NAME STATUS: check_floor refused for want of a record it
	# could read, naming the file, and --allow-older goes ahead.
	if [ "$2" = 1 ] && grep -qF "the installed version cannot be read from $cf_dir/manifest.txt: " "$here/cf-out" && grep -qF "nothing was changed" "$here/cf-out"; then
		ok "$1: refused, never read as nothing installed"
	else
		bad "$1: status $2, $(cat "$here/cf-out")"
	fi
}
for rec in "Guard 0.0.1" "something else entirely" "guard 0.0.1, installed x" " Guard 0.0.1, installed x" "Guard0.0.1, installed x" ""; do
	rm -rf "$cf_dir"
	mkdir -p "$cf_dir"
	printf '%s\n' "$rec" > "$cf_dir/manifest.txt"
	s="$(cf_run 0.0.9)"
	cf_unreadable "a manifest.txt whose first line is '$rec'" "$s"
	s="$(cf_run 0.0.9 yes)"
	[ "$s" = 0 ] && grep -qF -e "--allow-older was given" "$here/cf-out" || bad "--allow-older over a record reading '$rec': status $s, $(cat "$here/cf-out")"
done
rm -rf "$cf_dir"
mkdir -p "$cf_dir"
: > "$cf_dir/manifest.txt"
cf_unreadable "an empty manifest.txt" "$(cf_run 0.0.9)"
printf 'Guard 0.0.1, installed x\n' > "$here/elsewhere"
for kind in link dangling folder fifo; do
	rm -rf "$cf_dir"
	mkdir -p "$cf_dir"
	case "$kind" in
	link) ln -s "$here/elsewhere" "$cf_dir/manifest.txt" ;;
	dangling) ln -s "$here/nowhere" "$cf_dir/manifest.txt" ;;
	folder) mkdir "$cf_dir/manifest.txt" ;;
	fifo) mkfifo "$cf_dir/manifest.txt" ;;
	esac
	cf_unreadable "a manifest.txt that is a $kind" "$(cf_run 0.0.9)"
done
for mode in 664 646 666 620; do
	rm -rf "$cf_dir"
	mkdir -p "$cf_dir"
	printf 'Guard 0.0.1+test, installed 2020-01-01T00:00:00Z\n' > "$cf_dir/manifest.txt"
	chmod "$mode" "$cf_dir/manifest.txt"
	cf_unreadable "a manifest.txt at mode $mode, which another account can write" "$(cf_run 0.0.9)"
done
rm -rf "$cf_dir"
mkdir -p "$cf_dir"
printf 'Guard 0.0.1+test, installed 2020-01-01T00:00:00Z\n' > "$cf_dir/manifest.txt"
chmod 600 "$cf_dir/manifest.txt"
s="$(cf_run 0.0.9)"
[ "$s" = 0 ] && ok "a manifest.txt at mode 600 is as good as one at 644" || bad "a manifest.txt at mode 600: status $s, $(cat "$here/cf-out")"
cf_unreadable "a manifest.txt that is not root's" "$(NOT_ROOTS=yes cf_run 0.0.9)"
cf_unreadable "a manifest.txt in a folder that is not root's alone" "$(NOT_ROOT_ONLY=yes cf_run 0.0.9)"

# floor_install LINE PAYLOAD_VERSION [FLAGS...]: an upgrade of a root whose
# manifest.txt has LINE as its first line, with a payload at PAYLOAD_VERSION, or
# with no VERSION at all if that is none; its exit status, the output in
# $here/out.
floor_install() {
	fi_line="$1"
	fi_payload="$2"
	shift 2
	fresh_root
	printf '%s\n' "$fi_line" > "$fr/Guard/manifest.txt"
	rm -rf "$here/floorpay"
	cp -R -p "$p" "$here/floorpay"
	if [ "$fi_payload" = none ]; then rm -f "$here/floorpay/VERSION"; else printf '%s\n' "$fi_payload" > "$here/floorpay/VERSION"; fi
	sums "$here/floorpay"
	FROM="$here/floorpay" fake_install "$@"
}
# floor_untouched LINE: the refused install changed nothing: it never
# reached the programs or stopped anything, kept nothing aside, and left
# manifest.txt as it was.
floor_untouched() {
	! grep -q "^1\. Programs, root's, in " "$here/out" && ! grep -q '^stopped$' "$here/out" && [ ! -d "$fr/Guard/previous" ] \
		&& [ "$(cat "$fr/Guard/manifest.txt")" = "$1" ]
}
fl_old="Guard 0.0.5+aaaaaaaaaaaa, installed 2020-01-01T00:00:00Z"
s="$(floor_install "$fl_old" 0.0.1+test)"
if [ "$s" = 1 ] && grep -qF "this payload is Guard 0.0.1+test, older than the Guard 0.0.5+aaaaaaaaaaaa installed here; nothing was changed" "$here/out" && floor_untouched "$fl_old"; then
	ok "an install of an older payload is refused through guard-setup install, before anything is placed or stopped"
else
	bad "a downgrade through the installer: status $s, $(cat "$here/out")"
fi
s="$(floor_install "$fl_old" 0.0.1+test --allow-older)"
if [ "$s" = 0 ] && grep -qF "NOTE: this payload is Guard 0.0.1+test, older than the Guard 0.0.5+aaaaaaaaaaaa installed here; --allow-older was given" "$here/out" \
	&& [ "$(head -n 1 "$fr/Guard/manifest.txt" | cut -d, -f1)" = "Guard 0.0.1+test" ]; then
	ok "--allow-older installs the older payload through guard-setup install, says so, and records it"
else
	bad "--allow-older through the installer: status $s, $(cat "$here/out")"
fi
s="$(floor_install "Guard 0.0.1+zzzzzzzzzzzz, installed 2020-01-01T00:00:00Z" 0.0.1+test)"
if [ "$s" = 0 ] && ! grep -q "this payload is Guard" "$here/out" && ! grep -q -e "--allow-older was given" "$here/out" \
	&& [ "$(head -n 1 "$fr/Guard/manifest.txt" | cut -d, -f1)" = "Guard 0.0.1+test" ]; then
	ok "a payload of the same version in another build installs untold, as a reinstall"
else
	bad "a rebuild of the same version: status $s, $(cat "$here/out")"
fi
fl_old="Guard 0.0.1+test, installed 2020-01-01T00:00:00Z"
for fl in v2 none 0.0.1-rc1; do
	s="$(floor_install "$fl_old" "$fl")"
	if [ "$s" = 1 ] && grep -q "cannot be compared with the Guard 0.0.1+test installed here" "$here/out" && floor_untouched "$fl_old"; then
		ok "a payload whose VERSION is '$fl' cannot be compared, and is refused through guard-setup install with nothing changed"
	else
		bad "an uncomparable payload '$fl': status $s, $(cat "$here/out")"
	fi
done
s="$(floor_install "something else entirely" 0.0.9+test)"
if [ "$s" = 1 ] && grep -q "the installed version cannot be read from $fr/Guard/manifest.txt: " "$here/out" && ! grep -q "^1\. Programs, root's, in " "$here/out"; then
	ok "a manifest.txt that cannot be read refuses the install through guard-setup install"
else
	bad "an unreadable record through the installer: status $s, $(cat "$here/out")"
fi
s="$(floor_install "something else entirely" 0.0.9+test --allow-older)"
[ "$s" = 0 ] && [ "$(head -n 1 "$fr/Guard/manifest.txt" | cut -d, -f1)" = "Guard 0.0.9+test" ] \
	&& ok "--allow-older installs over a manifest.txt that cannot be read, and replaces it" \
	|| bad "--allow-older over an unreadable record: status $s, $(cat "$here/out")"

fresh_root

# guard-setup install --release: each refusal kind step 1's verifier
# catches (crates/guard/src/update/), reaching it through cmd_install's
# own --release option, and a release accepted, recorded, and refused if
# replayed or downgraded next time. Needs openssl and a debug build of
# guard with a TEST root key (crates/guard/src/update/mod.rs), as
# scripts/update-check.sh needs.
command -v openssl > /dev/null || { echo "test-setup.sh: openssl is not on PATH"; exit 1; }
command -v cargo > /dev/null || { echo "test-setup.sh: cargo is not on PATH; with Homebrew's rustup, put /opt/homebrew/opt/rustup/bin first"; exit 1; }
rel_keys="$here/release-keys"
rel_dir="$here/release"
mkdir -p "$rel_keys"
for rk in root release other; do
	openssl ecparam -name prime256v1 -genkey -noout -out "$rel_keys/$rk.pem" 2> /dev/null
done
rel_hex() { od -An -v -tx1 | tr -d ' \n'; }
rel_point() { openssl pkey -in "$1" -pubout -outform DER 2> /dev/null | tail -c 65 | rel_hex; }
rel_id() { openssl pkey -in "$1" -pubout -outform DER 2> /dev/null | tail -c 65 | shasum -a 256 | cut -c 1-64; }
# rel_sign FILE KEY...: FILE.sig, with a signature by each key.
rel_sign() {
	rs_file="$1"
	shift
	rs_entries=""
	for rs_key in "$@"; do
		openssl dgst -sha256 -sign "$rs_key" -out "$here/rel-sig.der" "$rs_file" 2> /dev/null
		rs_entries="${rs_entries:+$rs_entries, }{\"key\": \"$(rel_id "$rs_key")\", \"sig\": \"$(rel_hex < "$here/rel-sig.der")\"}"
	done
	printf '{"signatures": [%s]}\n' "$rs_entries" > "$rs_file.sig"
}

echo "Building guard with a TEST root key, for guard-setup install --release"
rel_root_point="$(rel_point "$rel_keys/root.pem")"
rel_target="${CARGO_TARGET_DIR:-$repo/target}/test-setup-update"
# Only the dependencies stay built there: this run uses a copy in its own
# folder, and guard's own build goes as the run ends, so no program that
# trusts a test root is left on disk.
trap 'rm -rf "$here"; (cd "$repo" && CARGO_TARGET_DIR="$rel_target" cargo clean -q -p guard)' EXIT
if (cd "$repo" && GUARD_UPDATE_TEST_ROOT_KEY="$rel_root_point" CARGO_TARGET_DIR="$rel_target" cargo build -q -p guard --bin guard) 2> "$here/rel-build.err" &&
	cp "$rel_target/debug/guard" "$here/rel-guard"; then
	rel_guard="$here/rel-guard"
else
	echo "test-setup.sh: could not build guard with a TEST root key: $(cat "$here/rel-build.err")"
	exit 1
fi

rel_now="$(date +%s)"
printf '{\n  "type": "guard-key-list",\n  "format": 1,\n  "product": "guard",\n  "sequence": 1,\n  "root": "%s",\n  "release_keys": ["%s"],\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
	"$rel_root_point" "$(rel_point "$rel_keys/release.pem")" "$rel_now" "$((rel_now + 30 * 86400))" > "$rel_keys/keys.json"
rel_sign "$rel_keys/keys.json" "$rel_keys/root.pem"

# A payload as make-payload.sh lays one out, with LSMinimumSystemVersion,
# which scripts/sign-manifest.sh needs to read the release's minimum macOS.
rel_payload="$here/release-payload"
make_payload "$rel_payload"
plutil -insert LSMinimumSystemVersion -string 14.0 "$rel_payload/Guard.app/Contents/Info.plist"
codesign --force --sign - "$rel_payload/Guard.app" 2> /dev/null
sums "$rel_payload"

# A canonical signed release, sequence 1: its archive is reused unchanged
# for the cases below whose manifest scripts/sign-manifest.sh cannot be
# asked to make (expired, another channel or product, a file that does
# not parse).
rel_out="$here/release-out"
sh "$repo/scripts/sign-manifest.sh" "$rel_payload" "$rel_keys/release.pem" 1 stable "$rel_out" > "$here/sign-manifest.out" 2>&1 \
	|| { echo "test-setup.sh: scripts/sign-manifest.sh failed: $(cat "$here/sign-manifest.out")"; exit 1; }
rel_archive="$rel_out/guard-0.0.1+test.tar.gz"
rel_asha="$(shasum -a 256 "$rel_archive" | cut -c 1-64)"
rel_abytes="$(wc -c < "$rel_archive" | tr -d ' ')"
rel_ssha="$(shasum -a 256 "$rel_payload/SHA256SUMS" | cut -c 1-64)"

# mk_release DIR SEQ [KEY] [PAYLOAD]: a release directory guard-setup
# install --release takes, made with scripts/sign-manifest.sh from PAYLOAD
# (the payload above unless given) and signed by KEY (the release key
# unless given).
mk_release() {
	mr_dir="$1"
	rm -rf "$mr_dir"
	mkdir -p "$mr_dir"
	sh "$repo/scripts/sign-manifest.sh" "${4:-$rel_payload}" "${3:-$rel_keys/release.pem}" "$2" stable "$mr_dir/signed" > /dev/null 2>&1 || return 1
	cp "$rel_keys/keys.json" "$rel_keys/keys.json.sig" "$mr_dir/"
	cp "$mr_dir/signed/manifest.json" "$mr_dir/manifest.json"
	cp "$mr_dir/signed/manifest.json.sig" "$mr_dir/manifest.json.sig"
	cp "$mr_dir/signed/guard-0.0.1+test.tar.gz" "$mr_dir/archive.tar.gz"
	rm -rf "$mr_dir/signed"
}
# mk_manifest OUT SEQ EXPIRES [CHANNEL] [PRODUCT]: a manifest naming the
# canonical archive above, signed by the release key, with fields
# scripts/sign-manifest.sh cannot be asked to give.
mk_manifest() {
	printf '{\n  "type": "guard-release-manifest",\n  "format": 1,\n  "product": "%s",\n  "channel": "%s",\n  "sequence": %s,\n  "version": "0.0.1+test",\n  "archive_sha256": "%s",\n  "archive_bytes": %s,\n  "sums_sha256": "%s",\n  "minimum_macos": "14.0",\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
		"${5:-guard}" "${4:-stable}" "$2" "$rel_asha" "$rel_abytes" "$rel_ssha" "$((rel_now - 100))" "$3" > "$1"
	rel_sign "$1" "$rel_keys/release.pem"
}
# mk_release2 DIR SEQ EXPIRES [CHANNEL] [PRODUCT] [KEYS]: a release
# directory whose manifest is mk_manifest's, naming the canonical archive
# above, with KEYS as its key list (the usual one unless given).
mk_release2() {
	mr2_dir="$1"
	mr2_seq="$2"
	mr2_exp="$3"
	mr2_chan="${4:-stable}"
	mr2_prod="${5:-guard}"
	mr2_keys="${6:-$rel_keys/keys.json}"
	rm -rf "$mr2_dir"
	mkdir -p "$mr2_dir"
	cp "$mr2_keys" "$mr2_dir/keys.json"
	cp "$mr2_keys.sig" "$mr2_dir/keys.json.sig"
	mk_manifest "$mr2_dir/manifest.json" "$mr2_seq" "$mr2_exp" "$mr2_chan" "$mr2_prod"
	cp "$rel_archive" "$mr2_dir/archive.tar.gz"
}

# A minimal root for a refusal case: only bin/guard, the TEST build, is
# there, since a refusal is found before anything else is read or touched.
rel_root() {
	rm -rf "$fr"
	mkdir -p "$fr/Guard/bin"
	cp "$rel_guard" "$fr/Guard/bin/guard"
	chmod 755 "$fr/Guard/bin/guard"
}
# True if a refusal left $fr/Guard/bin/guard exactly as rel_root put it,
# never reached "1. Programs" or "3. Stop whatever runs", and left no
# staging folder.
release_untouched() {
	cmp -s "$rel_guard" "$fr/Guard/bin/guard" \
		&& ! grep -q "^1\. Programs, root's, in " "$here/rel-out" \
		&& ! grep -q "^3\. Stop whatever runs$" "$here/rel-out" \
		&& [ -z "$(find "$fr/Guard" -maxdepth 1 -name 'staging.*' 2> /dev/null)" ]
}
# release_refused DIR: guard-setup install --release DIR under rel_root;
# its exit status, with the output in $here/rel-out.
release_refused() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		config="$home/guardd.json"
		manifest="$home/manifest.txt"
		previous="$home/previous"
		update_state="$home/update.json"
		update_clock="$home/update-clock.json"
		chown() { :; }
		root_only() { :; }
		owned_by_root() { :; }
		rr_dir="$1"
		shift
		cmd_install --release "$rr_dir" "$@"
	) > "$here/rel-out" 2>&1
	echo "$?"
}

rel_root
mk_release "$rel_dir" 2
perl -i -pe 's/("sig": ")[0-9a-f]+(")/${1}00${2}/' "$rel_dir/manifest.json.sig"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(bad-signature)" "$here/rel-out" && release_untouched \
	&& ok "a bad signature on the manifest is refused, reaching guard-setup install --release" \
	|| bad "a bad signature: status $s, $(cat "$here/rel-out")"

rel_root
mk_release "$rel_dir" 2 "$rel_keys/other.pem"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(key-not-in-list)" "$here/rel-out" && release_untouched \
	&& ok "a manifest signed by a key not in the list is refused" \
	|| bad "a key not in the list: status $s, $(cat "$here/rel-out")"

rel_root
mkdir -p "$fr/Guard"
echo '{"release_sequence": 10, "key_list_sequence": 1}' > "$fr/Guard/update.json"
mk_release "$rel_dir" 10
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(old-sequence)" "$here/rel-out" && release_untouched \
	&& ok "a release no newer than the one already recorded is refused" \
	|| bad "an equal sequence: status $s, $(cat "$here/rel-out")"
mk_release "$rel_dir" 5
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(old-sequence)" "$here/rel-out" && release_untouched \
	&& ok "an older release than the one recorded is refused too" \
	|| bad "a lower sequence: status $s, $(cat "$here/rel-out")"

rel_root
mk_release2 "$rel_dir" 2 "$((rel_now - 10))"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(expired)" "$here/rel-out" && release_untouched \
	&& ok "an expired manifest is refused" \
	|| bad "an expired manifest: status $s, $(cat "$here/rel-out")"

rel_root
mk_release2 "$rel_dir" 2 "$((rel_now + 30 * 86400))" beta
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(wrong-channel)" "$here/rel-out" && release_untouched \
	&& ok "a manifest for another channel is refused" \
	|| bad "another channel: status $s, $(cat "$here/rel-out")"
rel_root
mk_release2 "$rel_dir" 2 "$((rel_now + 30 * 86400))" stable other-tool
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(wrong-product)" "$here/rel-out" && release_untouched \
	&& ok "a manifest for another product is refused too" \
	|| bad "another product: status $s, $(cat "$here/rel-out")"

rel_root
mk_release "$rel_dir" 2
printf x >> "$rel_dir/archive.tar.gz"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(archive-mismatch)" "$here/rel-out" && release_untouched \
	&& ok "a changed archive is refused" \
	|| bad "a changed archive: status $s, $(cat "$here/rel-out")"

rel_root
rm -rf "$rel_dir"
mkdir -p "$rel_dir"
cp "$rel_keys/keys.json" "$rel_keys/keys.json.sig" "$rel_dir/"
# No archive_bytes: a required field, so this is signed whole but does not
# parse as a manifest of this format.
printf '{\n  "type": "guard-release-manifest",\n  "format": 1,\n  "product": "guard",\n  "channel": "stable",\n  "sequence": 2,\n  "version": "0.0.1+test",\n  "archive_sha256": "%s",\n  "sums_sha256": "%s",\n  "minimum_macos": "14.0",\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
	"$rel_asha" "$rel_ssha" "$((rel_now - 100))" "$((rel_now + 30 * 86400))" > "$rel_dir/manifest.json"
rel_sign "$rel_dir/manifest.json" "$rel_keys/release.pem"
cp "$rel_archive" "$rel_dir/archive.tar.gz"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(unparsable)" "$here/rel-out" && release_untouched \
	&& ok "a manifest missing a field, signed whole, is refused" \
	|| bad "a manifest that does not parse: status $s, $(cat "$here/rel-out")"

rel_root
rel_newroot_keys="$here/newroot-keys.json"
printf '{\n  "type": "guard-key-list",\n  "format": 1,\n  "product": "guard",\n  "sequence": 1,\n  "root": "%s",\n  "release_keys": ["%s"],\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
	"$(rel_point "$rel_keys/other.pem")" "$(rel_point "$rel_keys/release.pem")" "$rel_now" "$((rel_now + 30 * 86400))" > "$rel_newroot_keys"
rel_sign "$rel_newroot_keys" "$rel_keys/root.pem"
mk_release2 "$rel_dir" 2 "$((rel_now + 30 * 86400))" stable guard "$rel_newroot_keys"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "(root-change-unsigned)" "$here/rel-out" && release_untouched \
	&& ok "a key list naming a new root, signed only by the old one, is refused" \
	|| bad "a root change: status $s, $(cat "$here/rel-out")"

# A bad signature on the key list itself, not just the manifest: refused
# too, and by name as the key list's.
rel_root
mk_release "$rel_dir" 2
perl -i -pe 's/("sig": ")[0-9a-f]+(")/${1}00${2}/' "$rel_dir/keys.json.sig"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "the key list's signature" "$here/rel-out" && release_untouched \
	&& ok "a bad signature on the key list is refused too" \
	|| bad "a bad key list signature: status $s, $(cat "$here/rel-out")"

# An archive whose own listing names a path outside itself (a tar entry
# such as ../evil, which bsdtar keeps verbatim when the name given it has
# one) is refused before it is ever unpacked: a properly signed manifest
# names this very archive's real hash and length, so the only thing that
# refuses it is stage_release's own listing check.
rel_evil_archive="$here/evil.tar.gz"
rel_evil_src="$here/evil-src"
rm -rf "$rel_evil_src"
mkdir -p "$rel_evil_src"
echo pwned > "$here/evil-outside"
(cd "$rel_evil_src" && tar -c -z -f "$rel_evil_archive" ../evil-outside)
rel_evil_sha="$(shasum -a 256 "$rel_evil_archive" | cut -c 1-64)"
rel_evil_bytes="$(wc -c < "$rel_evil_archive" | tr -d ' ')"
rel_root
rm -rf "$rel_dir"
mkdir -p "$rel_dir"
cp "$rel_keys/keys.json" "$rel_keys/keys.json.sig" "$rel_dir/"
printf '{\n  "type": "guard-release-manifest",\n  "format": 1,\n  "product": "guard",\n  "channel": "stable",\n  "sequence": 2,\n  "version": "0.0.1+test",\n  "archive_sha256": "%s",\n  "archive_bytes": %s,\n  "sums_sha256": "%s",\n  "minimum_macos": "14.0",\n  "signed_unix": %s,\n  "expires_unix": %s\n}\n' \
	"$rel_evil_sha" "$rel_evil_bytes" "$rel_ssha" "$((rel_now - 100))" "$((rel_now + 30 * 86400))" > "$rel_dir/manifest.json"
rel_sign "$rel_dir/manifest.json" "$rel_keys/release.pem"
cp "$rel_evil_archive" "$rel_dir/archive.tar.gz"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "names a path outside itself" "$here/rel-out" && release_untouched \
	&& ok "an archive naming a path outside itself is refused before it is unpacked" \
	|| bad "a path outside the archive: status $s, $(cat "$here/rel-out")"

# A record file that exists but cannot be read (here, truncated) must
# refuse the install outright, never be read as "nothing installed yet",
# which would accept a downgrade.
rel_root
mkdir -p "$fr/Guard"
printf '{"release_sequence": 2' > "$fr/Guard/update.json"
rel_corrupt_before="$(cat "$fr/Guard/update.json")"
mk_release "$rel_dir" 1
s="$(release_refused "$rel_dir")"
if [ "$s" != 0 ] && grep -q "update.json exists but" "$here/rel-out" && release_untouched \
	&& [ "$(cat "$fr/Guard/update.json")" = "$rel_corrupt_before" ]; then
	ok "a corrupted record refuses rather than being read as never installed, which would accept a downgrade"
else
	bad "a corrupted record: status $s, $(cat "$fr/Guard/update.json" 2> /dev/null) $(cat "$here/rel-out")"
fi
# Nor is a folder, a dangling link or a pipe at the record's name.
for rel_kind in folder link pipe; do
	rel_root
	case "$rel_kind" in
	folder) mkdir "$fr/Guard/update.json" ;;
	link) ln -s "$fr/nowhere" "$fr/Guard/update.json" ;;
	pipe) mkfifo "$fr/Guard/update.json" ;;
	esac
	mk_release "$rel_dir" 1
	s="$(release_refused "$rel_dir")"
	[ "$s" != 0 ] && grep -q "update.json exists but is not a plain file" "$here/rel-out" && release_untouched \
		&& ok "a $rel_kind at the record's name refuses rather than being read as never installed" \
		|| bad "a $rel_kind at the record's name: status $s, $(cat "$here/rel-out")"
done

# The guard that verifies a release is a plain file only root can
# change; a link to it, or one its group may write, is refused before it
# is run.
rel_root
mv "$fr/Guard/bin/guard" "$fr/Guard/bin/guard.real"
ln -s guard.real "$fr/Guard/bin/guard"
mk_release "$rel_dir" 2
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "no guard is installed at .* that only root can change" "$here/rel-out" && release_untouched \
	&& ok "a link at bin/guard is not run to verify a release" \
	|| bad "a link at bin/guard: status $s, $(cat "$here/rel-out")"
rel_root
chmod 775 "$fr/Guard/bin/guard"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "no guard is installed at .* that only root can change" "$here/rel-out" && release_untouched \
	&& ok "nor is a bin/guard its group may write" \
	|| bad "a bin/guard its group may write: status $s, $(cat "$here/rel-out")"

# An archive holding a link, signed whole, is refused by its
# listing before anything is unpacked.
rel_linked="$here/linked-payload"
rm -rf "$rel_linked"
cp -R "$rel_payload" "$rel_linked"
ln -s guard "$rel_linked/bin/also-guard"
rel_root
mk_release "$rel_dir" 2 "" "$rel_linked"
s="$(release_refused "$rel_dir")"
[ "$s" != 0 ] && grep -q "holds something that is neither a file nor a folder; nothing changed" "$here/rel-out" && release_untouched \
	&& ok "an archive holding a link is refused before it is unpacked" \
	|| bad "an archive holding a link: status $s, $(cat "$here/rel-out")"

# A good release is accepted, installed whole and its sequence recorded,
# and the same or an older one is then refused: the only check that goes
# through a whole install, so it uses fake_install's fuller harness.
# rel_fake_install re-copies the real TEST guard before each call, since a
# successful install just replaced it with the release's own stand-in.
rel_fake_install() {
	rm -f "$fr/Guard/bin/guard"
	cp "$rel_guard" "$fr/Guard/bin/guard"
	chmod 755 "$fr/Guard/bin/guard"
	REL="$rel_dir" fake_install
}
fresh_root
mk_release "$rel_dir" 3
s="$(rel_fake_install)"
if [ "$s" = 0 ] && plutil -convert xml1 -o /dev/null "$fr/Guard/update.json" > /dev/null 2>&1 \
	&& [ "$(plutil -extract release_sequence raw -o - "$fr/Guard/update.json" 2> /dev/null)" = 3 ] \
	&& grep -q "recorded release 3" "$here/out"; then
	ok "a signed release is accepted, installed whole, and its sequence recorded"
else
	bad "a signed release accepted: status $s, $(cat "$fr/Guard/update.json" 2> /dev/null) $(cat "$here/out")"
fi
mk_release "$rel_dir" 3
s="$(rel_fake_install)"
[ "$s" != 0 ] && grep -q "(old-sequence)" "$here/out" \
	&& ok "the same release is refused if installed again" \
	|| bad "a replay: status $s, $(cat "$here/out")"
mk_release "$rel_dir" 1
s="$(rel_fake_install)"
[ "$s" != 0 ] && grep -q "(old-sequence)" "$here/out" \
	&& ok "an older release is refused" \
	|| bad "a downgrade: status $s, $(cat "$here/out")"

# A release that answers but does not refuse the self-test's probe does
# not count as enforcing, and is rolled back; its sequence is recorded
# all the same, step 10 running before step 11 judges it, so a retry of
# the exact same release is refused next time too, never only a lower
# one: a release that was installed on this Mac, failed and was rolled back
# is not tried again.
fresh_root
mk_release "$rel_dir" 4
s="$(SELF_TEST_FAIL=yes rel_fake_install)"
if [ "$s" = 4 ] && grep -q '^rolled$' "$here/out" && grep -q "did not refuse the self-test's probe" "$here/out" \
	&& [ "$(plutil -extract release_sequence raw -o - "$fr/Guard/update.json" 2> /dev/null)" = 4 ]; then
	ok "a release that answers but fails the self-test is rolled back, and its sequence is still recorded"
else
	bad "a release failing the self-test: status $s, $(cat "$fr/Guard/update.json" 2> /dev/null) $(cat "$here/out")"
fi
s="$(rel_fake_install)"
[ "$s" != 0 ] && grep -q "(old-sequence)" "$here/out" \
	&& ok "a release once rolled back for failing the self-test is not retried" \
	|| bad "a rolled-back release retried: status $s, $(cat "$here/out")"

# Slots. guardd runs in slot a or slot b: its own program under Guard's
# folder, its own job, local.guard.guardd.SLOT, its own control service, and
# a file, active-slot, that names the slot that enforces. An install and an
# upgrade still stop what runs and start what is placed; a Guard installed
# before slots has its one job, local.guard.guardd, which an install moves
# into slot a and a rollback puts back.
slot_job_has() {
	# slot_job_has PLIST KEY VALUE
	[ "$(plutil -extract "$2" raw -o - "$1" 2> /dev/null)" = "$3" ]
}
fresh_root
s="$(fake_install --no-ssh-agent)"
sp="$fr/Guard/slots/a/$gd"
sj="$fr/guardd.plist"
if [ "$s" = 0 ] && diff -r "$fr/Guard/slots/a/$gd_app" "$p/$gd_app" > /dev/null && [ ! -e "$fr/Guard/bin/guardd" ] && [ "$(stat -f %Lp "$sp")" = 755 ] \
	&& [ "$(cat "$fr/Guard/active-slot")" = a ] && [ "$(wc -c < "$fr/Guard/active-slot" | tr -d ' ')" = 2 ] && [ "$(stat -f %Lp "$fr/Guard/active-slot")" = 644 ] \
	&& plutil -lint "$sj" > /dev/null 2>&1 && slot_job_has "$sj" Label local.guard.guardd.a \
	&& slot_job_has "$sj" ProgramArguments.0 "$sp" && slot_job_has "$sj" ProgramArguments.1 --config && slot_job_has "$sj" ProgramArguments.2 "$fr/Guard/guardd.json" \
	&& slot_job_has "$sj" ProgramArguments.3 --slot && slot_job_has "$sj" ProgramArguments.4 a && ! plutil -extract ProgramArguments.5 raw -o - "$sj" > /dev/null 2>&1 \
	&& [ "$(/usr/libexec/PlistBuddy -c "Print :MachServices:local.guard.control.a" "$sj" 2> /dev/null)" = true ] \
	&& ! /usr/libexec/PlistBuddy -c "Print :MachServices:local.guard.control" "$sj" > /dev/null 2>&1 \
	&& [ ! -e "$fr/local.guard.guardd.plist" ] && [ ! -e "$fr/local.guard.guardd.b.plist" ] && [ ! -e "$fr/Guard/slots/b" ] \
	&& grep -qF "$sp" "$fr/Guard/manifest.txt" && grep -qxF "   the control service local.guard.control.a answers" "$here/out" \
	&& [ "$(cat "$fr/Guard/slots/a/cdhash")" = "$(codesign -dv --verbose=4 "$sp" 2>&1 | sed -n 's/^CDHash=//p')" ] && [ "$(wc -c < "$fr/Guard/slots/a/cdhash" | tr -d ' ')" = 41 ] \
	&& [ "$(stat -f %Lp "$fr/Guard/slots/a/cdhash")" = 644 ] \
	&& grep -qx "bootstrap system $sj" "$fr/launchctl.log" && [ -z "$(cd "$fr/Guard" && find . -name '*.new')" ]; then
	ok "an install puts guardd in slot a: its bundle there, its job naming the slot and the slot's own control service, and active-slot naming a"
else
	bad "the slot layout of an install: status $s, $(ls -R "$fr/Guard/slots" 2> /dev/null | head -n 8), $(cat "$fr/Guard/active-slot" 2> /dev/null) $(cat "$sj" 2> /dev/null | head -n 30) $(cat "$here/out")"
fi

# A Guard installed before slots: its one job's property list beside the
# slot's would be, bin/guardd running. An upgrade moves it into slot a.
old_layout() {
	fresh_root
	printf 'legacy job\n' > "$fr/local.guard.guardd.plist"
	printf 'old plist of the notifier\n' > "$fr/notify.plist"
}
old_layout
s="$(fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && [ ! -e "$fr/local.guard.guardd.plist" ] && slot_job_has "$sj" Label local.guard.guardd.a && cmp -s "$sp" "$p/$gd" \
	&& [ "$(cat "$fr/Guard/active-slot")" = a ] && [ ! -e "$fr/Guard/previous" ] && [ ! -e "$fr/Guard/bin/guardd" ] \
	&& grep -qx "bootstrap system $sj" "$fr/launchctl.log" && ! grep -q "local.guard.guardd.plist" "$fr/launchctl.log" \
	&& grep -q "upgrading from" "$here/out"; then
	ok "an upgrade of a Guard installed before slots moves its one job into slot a, and leaves its job's old property list gone"
else
	bad "an upgrade from the layout before slots: status $s, $(ls "$fr" "$fr/Guard" "$fr/Guard/slots" 2> /dev/null | head -n 30) $(cat "$here/out")"
fi
# The same upgrade again, over the slot layout, replaces slot a where it is.
printf 'x' >> "$sp"
s="$(fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && diff -r "$fr/Guard/slots/a/$gd_app" "$p/$gd_app" > /dev/null && [ "$(cat "$fr/Guard/active-slot")" = a ] && [ ! -e "$fr/local.guard.guardd.plist" ] && [ ! -e "$fr/Guard/previous" ]; then
	ok "an upgrade of a Guard in slot a replaces slot a's program where it is"
else
	bad "an upgrade over slot a: status $s, $(cat "$here/out")"
fi

# A rollback puts back the layout it found. From before slots: the one job
# back, and nothing of a slot's left.
old_layout
printf 'old guardd\n' > "$fr/Guard/bin/guardd"
: > "$fr/launchctl.log"
s="$(REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent)"
if [ "$s" = 4 ] && [ "$(cat "$fr/local.guard.guardd.plist")" = "legacy job" ] && [ ! -e "$fr/guardd.plist" ] && [ ! -e "$fr/Guard/active-slot" ] && [ ! -e "$fr/Guard/slots" ] \
	&& [ "$(cat "$fr/Guard/bin/guardd")" = "old guardd" ] && [ ! -e "$fr/Guard/previous" ] \
	&& grep -qx "bootstrap system $fr/local.guard.guardd.plist" "$fr/launchctl.log"; then
	ok "a rollback of an upgrade from before slots puts the one job back, starts it, and leaves no slot, no slot's job and no active-slot"
else
	bad "a rollback to the layout before slots: status $s, $(ls "$fr" "$fr/Guard" 2> /dev/null | head -n 30) $(cat "$fr/launchctl.log") $(cat "$here/out")"
fi
# From slot a: its program and job as they were.
fresh_root
s="$(fake_install --no-ssh-agent)"
printf 'older slot program\n' > "$sp"
chmod 755 "$sp"
printf '1111111111111111111111111111111111111111\n' > "$fr/Guard/slots/a/cdhash"
cp -p "$sj" "$fr/slot-job.kept"
s2="$(REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent)"
if [ "$s $s2" = "0 4" ] && [ "$(cat "$sp")" = "older slot program" ] && [ "$(cat "$fr/Guard/slots/a/cdhash")" = 1111111111111111111111111111111111111111 ] && cmp -s "$sj" "$fr/slot-job.kept" && [ "$(cat "$fr/Guard/active-slot")" = a ] && [ ! -e "$fr/Guard/previous" ]; then
	ok "a rollback of an upgrade in slot a puts slot a's program, job and active-slot back as they were"
else
	bad "a rollback in slot a: status $s $s2, $(cat "$sp") $(cat "$here/out")"
fi

# Over slot b the install works on slot b: its program, its job, and the
# other slot's job, left by a handover that did not finish, is removed.
fresh_root
mkdir -p "$fr/Guard/slots/b"
printf 'b\n' > "$fr/Guard/active-slot"
make_bundle "$fr/Guard/slots/b" /usr/bin/false 0.0.0
printf 'slot a job left over\n' > "$fr/local.guard.guardd.a.plist"
printf 'slot b job\n' > "$fr/local.guard.guardd.b.plist"
s="$(fake_install --no-ssh-agent)"
bj="$fr/local.guard.guardd.b.plist"
if [ "$s" = 0 ] && diff -r "$fr/Guard/slots/b/$gd_app" "$p/$gd_app" > /dev/null && [ ! -e "$fr/Guard/slots/a" ] && [ "$(cat "$fr/Guard/active-slot")" = b ] \
	&& slot_job_has "$bj" Label local.guard.guardd.b && slot_job_has "$bj" ProgramArguments.0 "$fr/Guard/slots/b/$gd" && slot_job_has "$bj" ProgramArguments.4 b \
	&& [ "$(/usr/libexec/PlistBuddy -c "Print :MachServices:local.guard.control.b" "$bj" 2> /dev/null)" = true ] \
	&& [ ! -e "$fr/local.guard.guardd.a.plist" ] && [ ! -e "$fr/guardd.plist" ] && grep -qx "bootstrap system $bj" "$fr/launchctl.log" \
	&& grep -qxF "   the control service local.guard.control.b answers" "$here/out"; then
	ok "an install over slot b replaces slot b, its program and job and its own service, and removes the other slot's job"
else
	bad "an install over slot b: status $s, $(ls "$fr" "$fr/Guard/slots" 2> /dev/null | head -n 20) $(cat "$here/out")"
fi

# Over a Guard from before the bundle, in either slot: the bundle in the slot
# whose bare program ran, the job naming it, and nothing left that no job names.
# The daemon that ran would not know the new one, so it is stopped and started,
# which is said, though it says it is the primary.
for br in a b; do
	bare_root "$br"
	mkdir -p "$fr/Guard/slots/a" "$fr/Guard/slots/b"
	echo older > "$fr/Guard/slots/$([ "$br" = a ] && echo b || echo a)/guardd"
	s="$(LOADED="local.guard.guardd.$br" TAMPER='slot_role() { echo primary; }' fake_install --no-ssh-agent)"
	if [ "$s" = 0 ] && diff -r "$fr/Guard/slots/$br/$gd_app" "$p/$gd_app" > /dev/null && slot_job_has "$(job_at "$br")" ProgramArguments.0 "$fr/Guard/slots/$br/$gd" \
		&& [ -z "$(find "$fr/Guard" -name guardd -not -path "*/$gd_app/*")" ] && [ ! -e "$fr/Guard/previous" ] && [ "$(cat "$fr/Guard/active-slot")" = "$br" ] \
		&& [ "$(cat "$fr/Guard/slots/$br/cdhash")" = "$(codesign -dv --verbose=4 "$p/$gd_app" 2>&1 | sed -n 's/^CDHash=//p')" ] \
		&& grep -qxF "   handover: not used: the daemon in slot $br is from a version whose guardd was not in a bundle, and would not know this one; guardd is stopped and started, so nothing enforces for a few seconds" "$here/out"; then
		ok "an upgrade over a bare guardd in slot $br puts the bundle there, removes every bare one, and says that nothing enforces for a few seconds and why"
	else
		bad "an upgrade over a bare guardd in slot $br: status $s, $(find "$fr/Guard" -name 'guardd*' | tr '\n' ' ') $(cat "$here/out")"
	fi
	bare_root "$br"
	cp -p "$(job_at "$br")" "$fr/job.kept"
	s="$(REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent)"
	if [ "$s" = 4 ] && [ "$(cat "$fr/Guard/slots/$br/guardd" "$fr/Guard/bin/guardd" | sort -u)" = "bare guardd" ] && [ -x "$fr/Guard/slots/$br/guardd" ] && cmp -s "$(job_at "$br")" "$fr/job.kept" \
		&& [ "$(cat "$fr/Guard/slots/$br/cdhash")" = 1111111111111111111111111111111111111111 ] && [ "$(cat "$fr/Guard/active-slot")" = "$br" ] \
		&& [ -z "$(find "$fr/Guard" -name "$gd_app*")" ] && [ ! -e "$fr/Guard/previous" ] && grep -qx "bootstrap system $(job_at "$br")" "$fr/launchctl.log"; then
		ok "and a rollback of it puts the bare guardd of slot $br back, with its copy in bin, its job and its identity, and leaves no bundle"
	else
		bad "a rollback to a bare guardd in slot $br: status $s, $(find "$fr/Guard" -name 'guardd*' | tr '\n' ' ') $(cat "$here/out")"
	fi
done
# A bundle beside a bare program that the job names, as an earlier version put
# over this one leaves: the bare one is what runs.
bundle_root a
printf 'bare guardd\n' > "$fr/Guard/slots/a/guardd"
slot_job_at "$fr/Guard/slots/a/guardd" > "$fr/guardd.plist"
s="$(LOADED=local.guard.guardd.a TAMPER='slot_role() { echo primary; }' fake_install --no-ssh-agent)"
if [ "$s" = 0 ] && grep -q "handover: not used: the daemon in slot a is from a version whose guardd was not in a bundle" "$here/out" \
	&& diff -r "$fr/Guard/slots/a/$gd_app" "$p/$gd_app" > /dev/null && [ ! -e "$fr/Guard/slots/a/guardd" ]; then
	ok "a bare guardd that the job names is what runs, whatever bundle lies beside it, and an upgrade leaves only its own bundle"
else
	bad "a bare guardd beside a bundle: status $s, $(find "$fr/Guard" -name 'guardd*' | tr '\n' ' ') $(cat "$here/out")"
fi

# The bundle changed once the payload was checked, a file changed, missing,
# added or a link, is refused before anything is placed or stopped.
for bt in 'printf x >> "$src/guardd.app/Contents/Info.plist"' 'rm "$src/guardd.app/Contents/_CodeSignature/CodeResources"' 'echo x > "$src/guardd.app/Contents/MacOS/extra"' \
	'mv "$src/guardd.app/Contents/Info.plist" "$src/away"; ln -s "$src/away" "$src/guardd.app/Contents/Info.plist"'; do
	bundle_root a
	cp -R -p "$fr/Guard/slots/a/$gd_app" "$fr/app.kept"
	s="$(TAMPER="$bt; sums \"\$src\"" fake_install --no-ssh-agent)"
	if [ "$s" = 1 ] && diff -r "$fr/Guard/slots/a/$gd_app" "$fr/app.kept" > /dev/null && [ ! -e "$fr/Guard/slots/a/$gd_app.new" ] && [ "$(cat "$fr/Guard/bin/guard")" = old ] && ! grep -q '^stopped$' "$here/out" \
		&& grep -qxF "guard-setup: guardd.app changed after the payload was checked, so it is not installed" "$here/out"; then
		ok "a bundle changed after the check by ${bt%% *} is refused, and what is installed stays as it was"
	else
		bad "a bundle changed after the check by $bt: status $s, $(cat "$here/out")"
	fi
done

# Cut short, as by a power failure, at each step that touches guardd's files, its
# job or active-slot, in an upgrade that is then rolled back: the program the
# job names is there at every one, whole, the old one or the new, and the next
# install goes through. STOP_AT is the step; past the last, the run ends itself.
cut_at='cut_here() {
	case "$*" in *"/slots"* | *"/active-slot"* | *"guardd.plist"* | *"/bin/guardd"*) ;; *) return 0 ;; esac
	ch_n=$(($(cat "$fr/steps") + 1))
	echo "$ch_n" > "$fr/steps"
	[ "$ch_n" != "$STOP_AT" ] || { trap - EXIT; exit 99; }
}
rm() { cut_here "$@"; command rm "$@"; }
cp() { cut_here "$@"; command cp "$@"; }
mv() { cut_here "$@"; command mv "$@"; }
eval "real_$(command -V commit_bundle | sed 1d)"
commit_bundle() { cut_here "$@"; real_commit_bundle "$@"; }'
job_whole() {
	jw="$(plutil -extract ProgramArguments.0 raw -o - "$fr/guardd.plist" 2> /dev/null)"
	[ -x "$jw" ] || return 1
	case "$jw" in
	*/slots/a/guardd) [ "$(cat "$jw")" = "bare guardd" ] ;;
	*/slots/a/"$gd") codesign --verify --strict "${jw%/Contents/MacOS/guardd}" 2> /dev/null ;;
	*) return 1 ;;
	esac
}
for ct in bare bundle; do
	n=1
	ct_bad=""
	while :; do
		"${ct}_root" a
		chmod 755 "$fr/Guard/bin/guard"
		echo 0 > "$fr/steps"
		s="$(STOP_AT="$n" TAMPER="$cut_at" REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent)"
		job_whole || ct_bad="$ct_bad $n:job"
		[ "$s" = 99 ] || break
		s2="$(fake_install --no-ssh-agent)"
		[ "$s2" = 0 ] && diff -r "$fr/Guard/slots/a/$gd_app" "$p/$gd_app" > /dev/null && [ -z "$(find "$fr/Guard" -name '*.new' -path '*slots*' -o -name guardd -not -path "*/$gd_app/*")" ] || ct_bad="$ct_bad $n:next=$s2"
		n=$((n + 1))
	done
	if [ -z "$ct_bad" ] && [ "$s" = 4 ] && [ "$n" -gt 12 ]; then
		ok "an upgrade over a $ct guardd and its rollback, cut short at each of $((n - 1)) steps: the job's program is whole at every one, and the next install goes through"
	else
		bad "an upgrade over a $ct guardd cut short: ended $s after $((n - 1)) steps, wrong at$ct_bad"
	fi
done

# A full disk while the earlier version goes back: each copy to a path that
# holds FULL_AT writes part of the file and fails, once the new one is placed.
full_disk='cp() {
	for fd_to in "$@"; do :; done
	case "${placed:-no} $fd_to" in
	"yes "*"$FULL_AT"*)
		[ -d "$1" ] || [ "$1" = -R ] || echo part > "$fd_to"
		echo "cp: $fd_to: No space left on device" >&2
		return 1
		;;
	esac
	command cp "$@"
}'
for ct in bare bundle; do
	"${ct}_root" a
	chmod 755 "$fr/Guard/bin/guard"
	s="$(FULL_AT="/slots/a/guardd" TAMPER="$full_disk" REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent)"
	fd_kept="$(find "$fr/Guard/previous" -name "slot-guardd*" 2> /dev/null | wc -l | tr -d ' ')"
	if [ "$s" = 5 ] && job_whole && diff -r "$fr/Guard/slots/a/$gd_app" "$p/$gd_app" > /dev/null && [ "$fd_kept" = 1 ] \
		&& grep -q "could not be put back, so the new guardd is still the one installed" "$here/out" && ! grep -q "is back and running" "$here/out" \
		&& [ -z "$(find "$fr/Guard" -name '*.new')" ]; then
		ok "a $ct guardd that a full disk keeps from going back: the new one stays whole, the earlier version is kept, and that is said"
	else
		bad "a $ct guardd that cannot go back: status $s, $fd_kept kept, $(tail -n 5 "$here/out")"
	fi
done
bundle_root a
chmod 755 "$fr/Guard/bin/guard"
s="$(FULL_AT="/bin/guard-probe" TAMPER="$full_disk" REAL_ROLL_BACK=yes SELF_TEST_FAIL=once fake_install --no-ssh-agent)"
if [ "$s" = 4 ] && [ -f "$fr/Guard/previous/bin/guard-probe" ] && [ "$(cat "$fr/Guard/bin/guard-probe")" != part ] && grep -q "besides guardd is back as it was" "$here/out"; then
	ok "another program that cannot go back is left whole, and the earlier version is kept though its guardd is back"
else
	bad "a program that cannot go back: status $s, $(tail -n 5 "$here/out")"
fi

# A handover that failed before the order left the earlier daemon and its job
# in place: a full disk then keeps nothing from going back.
nc="$here/no-copy"
mkdir -p "$nc/slots/a" "$nc/previous/bin"
printf 'bare guardd\n' | tee "$nc/slots/a/guardd" > "$nc/previous/slot-guardd"
echo a | tee "$nc/active-slot" > "$nc/previous/active-slot"
slot_job_at "$nc/slots/a/guardd" | tee "$nc/guardd.plist" > "$nc/previous/guardd.plist"
job_back() { (. "$lib"; home="$nc"; previous="$nc/previous"; slot=a; daemon_plist="$nc/guardd.plist"; cp() { return 1; }; restore_daemon_job); }
job_back; nc_same=$?
echo other > "$nc/guardd.plist"
job_back; nc_other=$?
if [ "$nc_same" = 0 ] && [ "$nc_other" = 1 ] && [ "$(cat "$nc/guardd.plist")" = other ]; then
	ok "a guardd and its job that never left need no copy to go back, and a job that did is said not to be back when the copy fails"
else
	bad "nothing to copy back: $nc_same with the same files, $nc_other with another job"
fi

# A bundle put back that is there already is left as it is, since a daemon may
# run from it, and one that differs changes places with it in one step.
pb="$here/put-bundle"
mkdir -p "$pb/kept" "$pb/slot"
make_bundle "$pb/kept" /usr/bin/true 1.0
cp -R -p "$pb/kept/$gd_app" "$pb/slot/$gd_app"
pb_was="$(stat -f %i "$pb/slot/$gd_app")"
(. "$lib"; put_bundle "$pb/kept/$gd_app" "$pb/slot/$gd_app")
pb_same="$(stat -f %i "$pb/slot/$gd_app")"
echo changed >> "$pb/slot/$gd_app/Contents/Info.plist"
(. "$lib"; put_bundle "$pb/kept/$gd_app" "$pb/slot/$gd_app")
if [ "$pb_same" = "$pb_was" ] && [ "$(stat -f %i "$pb/slot/$gd_app")" != "$pb_was" ] && diff -r "$pb/kept/$gd_app" "$pb/slot/$gd_app" > /dev/null && [ "$(ls "$pb/slot")" = "$gd_app" ]; then
	ok "a bundle put back where it already is stays the same one, and one that differs is replaced whole"
else
	bad "a bundle put back: $pb_was then $pb_same, $(ls "$pb/slot" | tr '\n' ' ')"
fi

# active-slot names a slot only as a plain file holding a or b and a newline
# at most; anything else is no slot, and the install works on slot a.
slot_named() {
	(
		. "$lib"
		home="$fr/Guard"
		adopt_slot
		echo "$slot"
	)
}
fresh_root
junk=""
for text in 'c\n' 'b\n\n' 'bb\n' ' b\n' 'b \n' '\n' '' 'b\nb\n' 'B\n' 'b\r\n' 'b\0'; do
	printf "$text" > "$fr/Guard/active-slot"
	[ "$(slot_named)" = a ] || junk="$junk [$text]"
done
rm -f "$fr/Guard/active-slot"
mkdir "$fr/Guard/active-slot"
[ "$(slot_named)" = a ] || junk="$junk [a folder]"
rmdir "$fr/Guard/active-slot"
printf 'b\n' > "$fr/real-b"
ln -s "$fr/real-b" "$fr/Guard/active-slot"
[ "$(slot_named)" = a ] || junk="$junk [a link]"
rm -f "$fr/Guard/active-slot"
printf 'b\n' > "$fr/Guard/active-slot"
named_b="$(slot_named)"
printf 'b' > "$fr/Guard/active-slot"
named_b2="$(slot_named)"
if [ -z "$junk" ] && [ "$named_b $named_b2" = "b b" ]; then
	ok "active-slot names a slot only as a plain file holding its name and a newline at most"
else
	bad "reading active-slot: taken as a slot:$junk; b read as $named_b $named_b2"
fi

# stop_all stops the working slot's job as it always stopped guardd's, and
# the jobs of any other layout it finds the property lists of: the one job
# before slots, and the other slot's; with no such list it asks launchd about
# nothing but the working slot's.
fake_stop() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		daemon_plist="$fr/guardd.plist"
		analyse_plist="$fr/analyse.plist"
		analyse_config="$home/analyse.json"
		broker_plist="$fr/broker.plist"
		launchctl() {
			echo "$*" >> "$fr/launchctl.log"
			case "$1" in print) return 1 ;; esac
			return 0
		}
		job_uids() { :; }
		app_running() { false; }
		ours_running() { false; }
		sleep() { :; }
		stop_all
	) > "$here/out" 2>&1
}
fresh_root
: > "$fr/launchctl.log"
fake_stop
if grep -qx "bootout system/local.guard.guardd.a" "$fr/launchctl.log" && ! grep -q -e "system/local.guard.guardd$" -e "system/local.guard.guardd.b" "$fr/launchctl.log" \
	&& ! grep -q "stopped local.guard.guardd" "$here/out"; then
	ok "stop_all with one slot's job stops that job and asks launchd of no other"
else
	bad "stop_all in one slot: $(cat "$fr/launchctl.log" "$here/out")"
fi
: > "$fr/launchctl.log"
printf 'legacy\n' > "$fr/local.guard.guardd.plist"
printf 'b\n' > "$fr/local.guard.guardd.b.plist"
fake_stop
if grep -qx "bootout system/local.guard.guardd.a" "$fr/launchctl.log" && grep -qx "bootout system/local.guard.guardd" "$fr/launchctl.log" \
	&& grep -qx "bootout system/local.guard.guardd.b" "$fr/launchctl.log" && grep -qx "stopped local.guard.guardd" "$here/out" && grep -qx "stopped local.guard.guardd.b" "$here/out"; then
	ok "stop_all also stops the job of a Guard installed before slots and the other slot's, found by their property lists"
else
	bad "stop_all over other layouts' jobs: $(cat "$fr/launchctl.log" "$here/out")"
fi

# uninstall removes every slot's file, both jobs' property lists and the
# older layout's, and says nothing is left.
fresh_root
s="$(fake_install --no-ssh-agent)"
mkdir -p "$fr/Guard/slots/b"
printf 'b\n' > "$fr/Guard/slots/b/guardd"
printf 'legacy\n' > "$fr/local.guard.guardd.plist"
printf 'b\n' > "$fr/local.guard.guardd.b.plist"
s2="$(fake_uninstall)"
receipt="$(cat "$fr/receipts"/guard-uninstall-*.txt 2> /dev/null)"
if [ "$s $s2" = "0 0" ] && [ ! -e "$fr/Guard" ] && [ ! -e "$fr/guardd.plist" ] && [ ! -e "$fr/local.guard.guardd.plist" ] && [ ! -e "$fr/local.guard.guardd.b.plist" ] \
	&& printf '%s\n' "$receipt" | grep -qxF "removed $fr/local.guard.guardd.plist" && printf '%s\n' "$receipt" | grep -qxF "removed $fr/local.guard.guardd.b.plist" \
	&& printf '%s\n' "$receipt" | grep -qxF "left: none"; then
	ok "uninstall removes both slots' programs, active-slot and each layout's job, and leaves none"
else
	bad "uninstall with slots: status $s $s2, $(ls "$fr" 2> /dev/null | head -n 20) $receipt"
fi
# And what is left is said: a job still loaded in the other slot.
fresh_root
s="$(fake_install --no-ssh-agent)"
s2="$(SLOT_B_LOADED=yes fake_uninstall)"
receipt="$(cat "$fr/receipts"/guard-uninstall-*.txt 2> /dev/null)"
if [ "$s2" = 1 ] && printf '%s\n' "$receipt" | grep -qxF "left: system/local.guard.guardd.b"; then
	ok "uninstall says a job loaded in the other slot is left"
else
	bad "uninstall with the other slot's job loaded: status $s2, $receipt"
fi

# Just after a boot launchd can load the other slot's job, or the one job of a
# Guard installed before slots, from a property list it read before uninstall
# removed it; stop_late stops each, as it stops guardd's own.
fake_late() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$home/bin"
		daemon_plist="$fr/guardd.plist"
		launchctl() {
			echo "$*" >> "$fr/launchctl.log"
			case "$1 $2" in
			"print system/$LATE_JOB") [ ! -e "$fr/late.out" ] || return 113 ;;
			"bootout system/$LATE_JOB") : > "$fr/late.out" ;;
			*) return 113 ;;
			esac
		}
		up_s() { echo 86400; }
		ours_running() { false; }
		sleep() { :; }
		stop_late
	) > "$here/out" 2>&1
}
for late in local.guard.guardd.b local.guard.guardd; do
	fresh_root
	rm -f "$fr/late.out"
	LATE_JOB="$late" fake_late
	if grep -qx "bootout system/$late" "$fr/launchctl.log" && grep -qx "stopped $late, loaded during the uninstall" "$here/out"; then
		ok "uninstall stops $late when launchd loads it after its property list is removed"
	else
		bad "stop_late and $late: $(cat "$fr/launchctl.log" "$here/out")"
	fi
done

# The programs a stop must find are Guard's own in bin and in either slot, by
# the pattern pgrep and pkill match, and no others.
ours_match() {
	(
		. "$lib"
		home="/Library/Application Support/Guard"
		bin="$home/bin"
		printf '%s\n' "$1" | grep -Eq "$(ours_pattern)"
	)
}
ours_wrong=""
for cmd in "/Library/Application Support/Guard/bin/guardd --config x" "/Library/Application Support/Guard/slots/a/guardd --config x --slot a" "/Library/Application Support/Guard/slots/b/guardd --config x --slot b" "/Library/Application Support/Guard/slots/b/$gd --config x --slot b"; do
	ours_match "$cmd" || ours_wrong="$ours_wrong [missed: $cmd]"
done
for cmd in "/tmp/Library/Application Support/Guard/slots/a/guardd" "/Library/Application Support/Guard/slotsx/a/guardd" "/Library/Application Support/Guard/other/guardd" "/Library/Application Support/Guard2/slots/a/guardd" "/Users/e2/slots/a/guardd"; do
	! ours_match "$cmd" || ours_wrong="$ours_wrong [taken: $cmd]"
done
if [ -z "$ours_wrong" ]; then
	ok "the programs a stop waits for and ends are Guard's own, in bin and in either slot, and no others"
else
	bad "the pattern of Guard's own programs:$ours_wrong"
fi

# status says the slot where there is one, and the older layout's job where
# that is what is installed.
st_slot() {
	(
		. "$lib"
		home="$fr/Guard"
		bin="$fr/none"
		daemon_plist="$fr/guardd.plist"
		manifest="$home/manifest.txt"
		analyse_config="$home/analyse.json"
		saved_dir="$home/ssh-agent"
		gui_uids() { :; }
		launchctl() { return 113; }
		cmd_status
	) 2> /dev/null | grep "^guardd: "
}
fresh_root
t1="$(st_slot)"
printf 'legacy\n' > "$fr/local.guard.guardd.plist"
t2="$(st_slot)"
printf 'b\n' > "$fr/Guard/active-slot"
t3="$(st_slot)"
if [ -z "$t1" ] && [ "$t2" = "guardd: in no slot, installed before slots; an install moves it into slot a" ] && [ "$t3" = "guardd: in slot b, job local.guard.guardd.b" ]; then
	ok "status says the slot guardd is in, and that one installed before slots is in none"
else
	bad "status's slot line: [$t1] [$t2] [$t3]"
fi
fresh_root

# The clock record: a release's expiry is judged by the later of the system
# clock and update-clock.json, the latest time any release check saw, which
# guard-setup gives guard update verify for each of its two checks. A TEST
# build of guard reads the record as the user running it, not root
# (crates/guard/src/update/clock.rs), so these run without root.
clock_file="$fr/Guard/update-clock.json"
fresh_root
mk_release "$rel_dir" 6
s="$(rel_fake_install)"
clock_at="$(plutil -extract latest_unix raw -o - "$clock_file" 2> /dev/null)"
if [ "$s" = 0 ] && [ "$(stat -f %Lp "$clock_file")" = 600 ] && [ "${clock_at:-0}" -ge "$rel_now" ] && [ "${clock_at:-0}" -le "$(date +%s)" ]; then
	ok "a signed release's install makes the clock record from the system clock, at mode 600"
else
	bad "the clock record after an install: status $s, mode $(stat -f %Lp "$clock_file" 2> /dev/null), time ${clock_at:-none}, $(cat "$here/out")"
fi

# The clock set back: a record of a time 40 days on, the release signed to
# expire in 14, in date by the system clock alone and refused by the record,
# which is left as it was.
rel_root
clock_ahead=$((rel_now + 40 * 86400))
printf '{"latest_unix": %s}\n' "$clock_ahead" > "$clock_file"
chmod 600 "$clock_file"
mk_release "$rel_dir" 2
s="$(release_refused "$rel_dir")"
if [ "$s" != 0 ] && grep -q "(expired)" "$here/rel-out" && grep -q "it is now $clock_ahead" "$here/rel-out" && release_untouched \
	&& [ "$(cat "$clock_file")" = "{\"latest_unix\": $clock_ahead}" ]; then
	ok "a release in date by the system clock but expired by the record of a later time is refused, and the record is left as it was"
else
	bad "a clock set back: status $s, $(cat "$here/rel-out")"
fi

# A record that cannot be used judges nothing, and each kind is refused by
# name: the install is refused, nothing changes and the record is left. Root's
# repair is to remove it with the clock right, after which the release goes
# in and a record is made.
for kind in junk empty folder link dangling fifo loose; do
	rel_root
	case "$kind" in
	junk) printf 'not a record' > "$clock_file" ;;
	empty) : > "$clock_file" ;;
	folder) mkdir "$clock_file" ;;
	link) printf '{"latest_unix": 1}' > "$here/elsewhere"; ln -s "$here/elsewhere" "$clock_file" ;;
	dangling) ln -s "$here/nowhere" "$clock_file" ;;
	fifo) mkfifo "$clock_file" ;;
	loose) printf '{"latest_unix": 1}' > "$clock_file"; chmod 666 "$clock_file" ;;
	esac
	mk_release "$rel_dir" 2
	s="$(release_refused "$rel_dir")"
	if [ "$s" != 0 ] && grep -q "(clock-record)" "$here/rel-out" && grep -qF "$clock_file" "$here/rel-out" && release_untouched \
		&& { [ -L "$clock_file" ] || [ -e "$clock_file" ]; }; then
		ok "a clock record that is $kind is refused by name, and the release goes nowhere"
	else
		bad "a clock record that is $kind: status $s, $(cat "$here/rel-out")"
	fi
done
fresh_root
printf 'not a record' > "$clock_file"
mk_release "$rel_dir" 7
s1="$(rel_fake_install)"
rm -f "$clock_file"
s2="$(rel_fake_install)"
if [ "$s1" != 0 ] && [ "$s2" = 0 ] && [ "$(stat -f %Lp "$clock_file")" = 600 ]; then
	ok "with the record removed, root's repair, the same release goes in and a new record is made"
else
	bad "the repair by removal: status $s1 then $s2, $(cat "$here/out")"
fi

# Each of the installer's two checks of a release is given the record, so
# that neither judges by the system clock alone.
fresh_root
printf '#!/bin/sh\necho "$*" >> "%s"\ncase "$1 $2" in "update verify") echo "{\\"accepted\\":true,\\"release_sequence\\":3,\\"key_list_sequence\\":1,\\"root\\":\\"abcd\\"}" ;; esac\n' "$here/stub.log" > "$here/stub-guard"
: > "$here/stub.log"
mk_release "$rel_dir" 3
cp "$here/stub-guard" "$fr/Guard/bin/guard"
chmod 755 "$fr/Guard/bin/guard"
s="$(REL="$rel_dir" fake_install)"
if [ "$s" = 0 ] && [ "$(grep -c '^update verify ' "$here/stub.log")" = 2 ] \
	&& [ "$(grep '^update verify ' "$here/stub.log" | grep -cF -e "--clock-mark $clock_file")" = 2 ]; then
	ok "both of the installer's checks of a release are given the clock record"
else
	bad "the checks' arguments: status $s, $(cat "$here/stub.log")"
fi

# --allow-older relaxes the version floor only: it does not lower a signed
# release's sequence, which a flag cannot take back.
rel_root
echo '{"release_sequence": 10, "key_list_sequence": 1}' > "$fr/Guard/update.json"
mk_release "$rel_dir" 5
s="$(release_refused "$rel_dir" --allow-older)"
[ "$s" != 0 ] && grep -q "(old-sequence)" "$here/rel-out" && release_untouched \
	&& ok "--allow-older does not lower a signed release's sequence floor" \
	|| bad "--allow-older and the sequence floor: status $s, $(cat "$here/rel-out")"

# Part G. The background poller: asked for from guardd's bootstrap, it takes the
# instant guardd first answers when it happens, so that the figure does not
# depend on how long the steps after the bootstrap take.
gp_bin="$here/gp-bin"
mkdir -p "$gp_bin"
cat > "$gp_bin/guard" << 'GUARD'
#!/bin/sh
echo "${GUARD_CHANNEL:-none} $*" >> "$GP_LOG"
now=$(/usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time')
awk -v a="$now" -v b="$GP_READY_AT" 'BEGIN { exit !(a >= b) }'
GUARD
chmod 755 "$gp_bin/guard"
rm -f "$here/gp-log"
gp_out="$(
	. "$lib"
	bin="$gp_bin"
	upgrading=yes
	staging="$here/gp-stg"
	mkdir -p "$staging"
	stop_started="$(now)"
	GP_LOG="$here/gp-log"
	GP_READY_AT="$(/usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time + 1.2')"
	export GP_LOG GP_READY_AT
	start_poller
	# The steps after the bootstrap take three seconds here.
	sleep 3
	if poller_answered; then
		echo "gap $(elapsed "$stop_started" "$poll_at") asks $poll_tries file $([ -e "$poll_file" ] && echo left || echo gone)"
	else
		echo "no answer"
	fi
	rm -rf "$staging"
)"
gp_gap=$(printf '%s\n' "$gp_out" | sed -n 's/^gap \([0-9.]*\) asks.*/\1/p')
gp_asks=$(printf '%s\n' "$gp_out" | sed -n 's/^gap [0-9.]* asks \([0-9]*\) .*/\1/p')
if [ -n "$gp_gap" ] && awk -v g="$gp_gap" 'BEGIN { exit !(g >= 1.2 && g <= 1.8) }' && [ "${gp_asks:-0}" -ge 4 ] && [ "$(sort -u "$here/gp-log")" = "socket status --json" ] \
	&& printf '%s\n' "$gp_out" | grep -q 'file gone'; then
	ok "the poller takes the instant guardd answers, 1.2 s here and not the 3 s the later steps took ($gp_gap s, ask $gp_asks), asking the socket alone for a short status"
else
	bad "the poller: $gp_out, $(sort -u "$here/gp-log" | tr '\n' '|')"
fi
# One that gets no answer ends by the clock, says none, and is not an answer.
gp_out="$(
	. "$lib"
	bin="$gp_bin"
	upgrading=no
	staging="$here/gp-stg"
	mkdir -p "$staging"
	GP_LOG="$here/gp-log"
	GP_READY_AT=9999999999
	export GP_LOG GP_READY_AT
	date() {
		n=$(cat "$here/gp-clock" 2> /dev/null || echo 1000)
		echo $((n + 12)) > "$here/gp-clock"
		echo "$n"
	}
	rm -f "$here/gp-clock"
	start_poller
	w=0
	while [ ! -s "$poll_file" ] && [ "$w" -lt 100 ]; do
		/bin/sleep 0.1
		w=$((w + 1))
	done
	gp_line="$(cat "$poll_file" 2> /dev/null)"
	if poller_answered; then echo "answered $gp_line"; else echo "none $gp_line"; fi
	rm -rf "$staging"
)"
if printf '%s\n' "$gp_out" | grep -q '^none [0-9][0-9]* none$'; then
	ok "a poller that never gets an answer ends at the 30 s clock, writes none, and the install takes it as no answer"
else
	bad "the poller that gets no answer: $gp_out"
fi
# With no file to give a poller, step 11 asks as it did, and takes the answer's own instant.
gp_out="$(
	. "$lib"
	bin="$gp_bin"
	upgrading=no
	poll_file=""
	GP_LOG="$here/gp-log"
	GP_READY_AT=0
	export GP_LOG GP_READY_AT
	if poller_answered; then echo "answered $poll_tries"; else echo none; fi
)"
[ "$gp_out" = "answered 1" ] && ok "with no poller to read, step 11 asks the socket itself and takes the instant it is answered" || bad "step 11 with no poller said: $gp_out"
# Every way out of the installer ends the poller before anything else and
# leaves no process and no file: an exit, a signal, a failing step, and a
# rollback, which finds it already gone.
gp_exit() { # HOW EXPECTED-STATUS
	rm -f "$here/gp-pid" "$here/gp-file" "$here/gp-state"
	cat > "$here/gp-harness.sh" << 'HARNESS'
. "$LIB"
bin="$GP_BIN"
staging="$HERE/gp-stg2"
mkdir -p "$staging"
upgrading=no
export GP_LOG GP_READY_AT
start_poller
echo "$poll_pid" > "$HERE/gp-pid"
echo "$poll_file" > "$HERE/gp-file"
gp_saved="$poll_pid"
sleep 0.6
case $HOW in
exit) exit 5 ;;
term)
	kill -TERM $$
	sleep 5
	;;
fail) false ;;
rollback)
	replacing=yes
	upgrading=yes
	roll_back() {
		if kill -0 "$gp_saved" 2> /dev/null; then echo alive > "$HERE/gp-state"; else echo gone > "$HERE/gp-state"; fi
		return 4
	}
	exit 1
	;;
esac
HARNESS
	LIB="$lib" HERE="$here" GP_BIN="$gp_bin" GP_LOG="$here/gp-log" GP_READY_AT=9999999999 HOW="$1" sh "$here/gp-harness.sh" > /dev/null 2>&1
	gp_rc=$?
	gp_pid=$(cat "$here/gp-pid" 2> /dev/null)
	gp_alive=no
	[ -z "$gp_pid" ] || ! kill -0 "$gp_pid" 2> /dev/null || gp_alive=yes
	gp_strays=$(pgrep -f "$gp_bin/guard" | wc -l | tr -d ' ')
	gp_left=no
	[ -e "$(cat "$here/gp-file" 2> /dev/null)" ] && gp_left=yes
	[ -d "$here/gp-stg2" ] && gp_left=yes
	if [ "$gp_rc" = "$2" ] && [ "$gp_alive" = no ] && [ "$gp_strays" = 0 ] && [ "$gp_left" = no ]; then
		return 0
	fi
	echo "$1: status $gp_rc (wanted $2), alive $gp_alive, strays $gp_strays, left $gp_left" >> "$here/gp-bad"
	return 1
}
rm -f "$here/gp-bad"
gp_exit exit 5
gp_exit term 143
gp_exit fail 1
gp_exit rollback 4
if [ ! -e "$here/gp-bad" ] && [ "$(cat "$here/gp-state" 2> /dev/null)" = gone ]; then
	ok "an exit, a signal, a failing step and a rollback each end the poller, leave no process and no file, and the rollback finds it already gone"
else
	bad "the poller's ends: $(tr '\n' '|' < "$here/gp-bad" 2> /dev/null), at the rollback it was $(cat "$here/gp-state" 2> /dev/null)"
fi
# The poller starts when guardd's job is bootstrapped and step 11 reads it. Over
# a handover the job is loaded by the handover and there is no poller, so both
# lines are inside the branch that is not a handover.
gp_boot=$(grep -n '^		launchctl bootstrap system "$daemon_plist"$' "$repo/packaging/guard-setup.sh" | head -n 1 | cut -d: -f1)
gp_start=$(grep -n '^		start_poller$' "$repo/packaging/guard-setup.sh" | head -n 1 | cut -d: -f1)
gp_seven=$(grep -n 'echo "7\. The notifier, in each login session"' "$repo/packaging/guard-setup.sh" | head -n 1 | cut -d: -f1)
if [ -n "$gp_boot" ] && [ -n "$gp_start" ] && [ -n "$gp_seven" ] && [ "$gp_start" -gt "$gp_boot" ] && [ "$gp_start" -lt "$gp_seven" ] \
	&& grep -q '^	if poller_answered; then$' "$repo/packaging/guard-setup.sh" && grep -q 'gap_s="$(elapsed "$stop_started" "$poll_at")"' "$repo/packaging/guard-setup.sh"; then
	ok "the poller starts right after guardd's job is bootstrapped and before step 7, and step 11 takes the gap from the instant it wrote"
else
	bad "the poller's place: bootstrap at ${gp_boot:-none}, start at ${gp_start:-none}, step 7 at ${gp_seven:-none}"
fi
# The stop: each wait is asked every fifth of a second, a job asked again once a
# second, the wait ends as soon as the job is gone, and the bound is the same.
gs_run() { # STILL-HELD-COUNT: stand-ins in which launchd holds the job for that many looks
	rm -f "$here/gs-sleeps" "$here/gs-calls" "$here/gs-looks"
	(
		. "$lib"
		upgrading=no
		launchctl() { echo "$*" >> "$here/gs-calls"; }
		sleep() { echo "$*" >> "$here/gs-sleeps"; }
		held() {
			n=$(cat "$here/gs-looks" 2> /dev/null || echo 0)
			n=$((n + 1))
			echo "$n" > "$here/gs-looks"
			[ "$n" -le "$GS_HELD" ]
		}
		GS_HELD=$1
		retry_bootout held local.guard.test thing
	) 2> /dev/null
}
gs_out=$(gs_run 7 | tr '\n' '|')
gs_sleeps=$(wc -l < "$here/gs-sleeps" | tr -d ' ')
if [ "$gs_sleeps" = 7 ] && [ "$(sort -u "$here/gs-sleeps")" = "0.2" ] && [ "$(cat "$here/gs-calls")" = "bootout system/local.guard.test" ] && [ "$gs_out" = "stopped thing, at the try after 1 s|" ]; then
	ok "a job still held after seven looks ends the wait after seven fifths of a second, asking launchd again once, at the fifth, in the words it used"
else
	bad "retry_bootout, held for 7: $gs_sleeps sleeps, $(sort -u "$here/gs-sleeps" | tr '\n' '|'), calls $(tr '\n' '|' < "$here/gs-calls"), said $gs_out"
fi
gs_run 0 > /dev/null
[ ! -e "$here/gs-sleeps" ] && [ ! -e "$here/gs-calls" ] && ok "a job already gone is not waited for or asked again" || bad "a job already gone was waited for"
gs_run 100000 > /dev/null
if [ "$(wc -l < "$here/gs-sleeps" | tr -d ' ')" = 75 ] && [ "$(wc -l < "$here/gs-calls" | tr -d ' ')" = 15 ]; then
	ok "a job that is never gone is waited for 75 fifths of a second, 15 s, and asked 15 times, as before"
else
	bad "a job never gone: $(wc -l < "$here/gs-sleeps") sleeps, $(wc -l < "$here/gs-calls") asks"
fi
gs_ends=$(
	. "$lib"
	upgrading=no
	rm -f "$here/gs-sleeps" "$here/gs-looks"
	sleep() { echo "$*" >> "$here/gs-sleeps"; }
	ours_running() {
		n=$(cat "$here/gs-looks" 2> /dev/null || echo 0)
		n=$((n + 1))
		echo "$n" > "$here/gs-looks"
		[ "$n" -le 4 ]
	}
	pkill() { echo "pkill $*"; }
	end_ours
	echo "sleeps $(wc -l < "$here/gs-sleeps" | tr -d ' ') of $(sort -u "$here/gs-sleeps")"
)
[ "$gs_ends" = "sleeps 4 of 0.2" ] && ok "Guard's own processes are waited for every fifth of a second and the wait ends when they are gone" || bad "end_ours: $gs_ends"
gs_never=$(
	. "$lib"
	upgrading=no
	rm -f "$here/gs-sleeps"
	sleep() { echo "$*" >> "$here/gs-sleeps"; }
	ours_running() { true; }
	pkill() { echo "pkill $*"; }
	end_ours
	echo "sleeps $(wc -l < "$here/gs-sleeps" | tr -d ' ')"
)
printf '%s\n' "$gs_never" | grep -q '^sleeps 150$' && printf '%s\n' "$gs_never" | grep -q 'killed Guard processes still running after 30 s' && ok "Guard's processes that do not end are waited for 30 s, then killed, as before" || bad "end_ours that never ends: $gs_never"
# The stop's sub-steps are stamped on an upgrade.
gs_stamps=$(
	. "$lib"
	upgrading=yes
	stop_started="$(now)"
	home="$fr/Guard"
	bin="$home/bin"
	daemon_plist="$fr/guardd.plist"
	analyse_plist="$fr/analyse.plist"
	broker_plist="$fr/broker.plist"
	launchctl() {
		[ "$1" != print ] || return 1
		return 0
	}
	job_uids() { :; }
	app_running() { false; }
	ours_running() { false; }
	sleep() { :; }
	printf 'legacy\n' > "$fr/local.guard.guardd.plist"
	stop_all
	rm -f "$fr/local.guard.guardd.plist"
)
if printf '%s\n' "$gs_stamps" | grep -q 'timing: the notifier and the menu bar app stopped by their jobs at +' && printf '%s\n' "$gs_stamps" | grep -q 'timing: local.guard.guardd asked to stop at +' \
	&& printf '%s\n' "$gs_stamps" | grep -q 'timing: local.guard.guardd gone from launchd at +' && printf '%s\n' "$gs_stamps" | grep -q "timing: every process of Guard's has ended at +"; then
	ok "an upgrade's stop says when the notifier and the app, the earlier guardd's job asked and gone, and every process of Guard's ended"
else
	bad "the stop's stamps: $gs_stamps"
fi
# The slot program's Full Disk Access is recorded before anything is stopped
# where no slot has a bundle, so that nothing runs by either entry, and in step 4
# over one that has.
for gg in fresh bare; do
	if [ "$gg" = bare ]; then bare_root a; else fresh_root; fi
	rm -f "$fr/steps.log"
	s="$(fake_install --grant-full-disk-access-in-vm)"
	if [ "$s" = 0 ] && [ "$(cat "$fr/steps.log")" = "grant $fr/Guard/slots/a/$gd from $fr/Guard/slots/a/$gd_app.new/Contents/MacOS/guardd
stopped" ]; then
		ok "over an install with no bundle ($gg) guardd's grant is made once, before the stop, from the staged bundle"
	else
		bad "the early grant ($gg): status $s, $(tr '\n' '|' < "$fr/steps.log")"
	fi
done
bundle_root a
rm -f "$fr/steps.log"
s="$(fake_install --grant-full-disk-access-in-vm)"
if [ "$s" = 0 ] && [ "$(cat "$fr/steps.log")" = "stopped
grant $fr/Guard/slots/a/$gd from $fr/Guard/slots/a/$gd" ]; then
	ok "over an install that has the bundle, the running guardd's own entry is changed after the stop, in step 4, and not before"
else
	bad "the grant over an install with the slot: status $s, $(tr '\n' '|' < "$fr/steps.log")"
fi
# The entry by the identifier, which both slots share, names both slots' code,
# as a requirement csreq reads; the one by the path names that slot's alone.
gb="$here/grant-both"
mkdir -p "$gb/slots/a" "$gb/slots/b"
make_bundle "$gb/slots/a" /usr/bin/true 1.0
make_bundle "$gb/slots/b" /usr/bin/false 2.0
gb_hash() { codesign -dv --verbose=4 "$gb/slots/$1/$gd_app" 2>&1 | sed -n 's/^CDHash=//p'; }
gb_out="$(
	. "$lib"
	home="$gb"
	use_slot b
	sqlite3() { echo "$2" >> "$gb/sql"; }
	killall() { :; }
	grant_fda
)"
gb_req() { sed -n "s|.*'kTCCServiceSystemPolicyAllFiles', '$1', $2, 2, 4, 1, X'\\([0-9a-f]*\\)', 0);\$|\\1|p" "$gb/sql" | xxd -r -p > "$gb/req" && csreq -r "$gb/req" -t; }
gb_id="$(gb_req org.example.guard.guardd 0)"
gb_path="$(gb_req "$gb/slots/b/$gd" 1)"
if [ "$(wc -l < "$gb/sql" | tr -d ' ')" = 2 ] && printf '%s' "$gb_id" | grep -q "$(gb_hash a)" && printf '%s' "$gb_id" | grep -q "$(gb_hash b)" && printf '%s' "$gb_id" | grep -q ' or ' \
	&& printf '%s' "$gb_path" | grep -q "$(gb_hash b)" && ! printf '%s' "$gb_path" | grep -q "$(gb_hash a)"; then
	ok "granting slot b leaves the shared identifier's entry naming slot a's code too, and slot b's path its own alone"
else
	bad "the entries of a grant: identifier [$gb_id], path [$gb_path], $gb_out"
fi
# A rollback after a handover leaves the old daemon running, one that never
# stopped or one it started, and has it stopped and started only where the order
# to retire was sent and not yet taken, or where its job would not load.
hs_run() { # ROLE-OF-OLD ROLE-OF-NEW HANDED-BACK [STATE [BOOTSTRAP-STATUS]]
	(
		. "$lib"
		ho_mode=yes
		ho_old=a
		ho_new=b
		ho_state=${4:-done}
		keep_guardd=yes
		HS_LOAD=${5:-0}
		HS_OLD=$1 HS_NEW=$2 HS_BACK=$3
		job_loaded() { return 0; }
		slot_role() { if [ "$1" = a ]; then echo "$HS_OLD"; else echo "$HS_NEW"; fi; }
		handover_to() { [ "$HS_BACK" = yes ]; }
		ho_clean_new() { :; }
		launchctl() { [ "$1" != bootstrap ] || { echo loaded >&3; return "$HS_LOAD"; }; }
		write() { :; }
		rm() { :; }
		rmdir() { :; }
		use_slot() { :; }
		slot_job_text() { :; }
		hs_rc=0
		: > "$here/hs-loads"
		handover_settle > /dev/null 2>&1 3>> "$here/hs-loads" || hs_rc=$?
		echo "$hs_rc $keep_guardd $(wc -l < "$here/hs-loads" | tr -d ' ')"
	)
}
hs_got="$(hs_run primary shadow no shadow)|$(hs_run primary shadow no signalled)|$(hs_run retired primary yes)|$(hs_run none none no)|$(hs_run none none no done 5)|$(hs_run retired primary no)"
if [ "$hs_got" = "0 yes 0|0 no 0|0 yes 0|0 yes 1|0 no 1|1 yes 0" ]; then
	ok "a rollback leaves the old daemon running, and stops and starts it only where the order was sent and not yet taken, or its job would not load"
else
	bad "the daemon after a rolled back handover: $hs_got"
fi
# Every kind of package's scripts is held without being asked for.
if grep -qE '^[[:space:]]+install_script:npm build_script:cargo build_script:python build_script:ruby "\$\(own_last roots\)" ' "$repo/packaging/guard-setup.sh"; then
	ok "an install holds npm's, Cargo's, Python's and Ruby's scripts by default"
else
	bad "the scripts an install holds by default"
fi
if [ "$fails" -eq 0 ]; then
	echo "guard-setup tests: every check passed"
else
	echo "guard-setup tests: $fails failed"
	exit 1
fi
