#!/bin/sh
# Host test of packaging/make-payload.sh's build step, the script read as a
# library: the pinned toolchain's cargo builds a small crate as the payload
# is built, stripped, its strip tool loading the toolchain's own LLVM and
# never a library of that name in the target folder; a strip that fails
# fails the build; a program that carries debugging symbols is refused; and a
# folder first on PATH supplies neither the linker nor the nm that looks for
# debugging symbols; and guardd's bundle has its layout, its identifier and
# its entitlement, with one sum for each file of it.
# Builds nothing of Guard's and changes nothing outside a folder of its own.
# Needs the toolchain rust-toolchain.toml pins and the Command Line Tools.
# Usage: sh packaging/test-make-payload.sh
here=$(cd "$(dirname "$0")" && pwd -P)
lib=$here/make-payload.sh
passes=0
fails=0
pass() {
	printf 'pass: %s\n' "$1"
	passes=$((passes + 1))
}
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}

T=$(mktemp -d "${TMPDIR:-/tmp}/test-make-payload.XXXXXX") || exit 1
case $T in /*) ;; *) echo "test-make-payload: mktemp gave no absolute path" >&2; exit 1 ;; esac
T=$(cd "$T" && pwd -P)
cleanup() {
	[ -n "$T" ] && [ -d "$T" ] && rm -r -f -- "${T:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# A crate with no dependencies, pinned as the repository is.
mkdir -p "$T/tiny/src"
printf '[package]\nname = "tiny"\nversion = "0.1.0"\nedition = "2021"\n' > "$T/tiny/Cargo.toml"
printf 'version = 4\n\n[[package]]\nname = "tiny"\nversion = "0.1.0"\n' > "$T/tiny/Cargo.lock"
printf 'fn main() {\n    println!("tiny");\n}\n' > "$T/tiny/src/main.rs"
cp "$here/../rust-toolchain.toml" "$T/tiny/"

# The functions, and the toolchain the build would use.
GUARD_PAYLOAD_LIB=1
. "$lib"
if ! (cd "$T/tiny" && payload_toolchain && echo "$toolchain" > "$T/toolchain"); then
	echo "test-make-payload: make-payload.sh refuses to build here; nothing tested" >&2
	exit 1
fi
toolchain=$(cat "$T/toolchain")

# A library named as the strip tool's LLVM, where Cargo puts dyld's
# fallback folders first for rustc and what it runs, the target folder's
# deps: loaded, it notes so, and hands the strip tool the real one.
mkdir -p "$T/target/release/deps"
cat > "$T/plant.c" << 'EOF'
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((constructor)) static void planted(void) {
	const char *m = getenv("GUARD_TEST_PLANT");
	if (!m) return;
	int fd = open(m, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd < 0) return;
	write(fd, "loaded\n", 7);
	close(fd);
}
EOF
if cc -dynamiclib -install_name @rpath/libplant.dylib -Wl,-reexport_library,"$toolchain/lib/libLLVM.dylib" -Wl,-rpath,"$toolchain/lib" \
	-o "$T/target/release/deps/libLLVM.dylib" "$T/plant.c" 2> "$T/cc.log"; then
	pass "a stand-in LLVM library is in the target folder's deps"
else
	fail "could not build the stand-in LLVM library: $(cat "$T/cc.log")"
fi

# The build, as make-payload.sh runs it.
(
	cd "$T/tiny" || exit 99
	export GUARD_TEST_PLANT="$T/planted"
	payload_cargo build --locked --offline --release -q --target-dir "$T/target" --message-format=json-render-diagnostics > "$T/build.json"
) > "$T/build.log" 2>&1
rc=$?
if [ "$rc" = 0 ] && ! grep -q "stripping debug info" "$T/build.log"; then
	pass "the pinned toolchain's cargo builds as the payload is built, its strip with no failure"
else
	fail "the build: exit $rc: $(cat "$T/build.log")"
fi
if [ -x "$T/target/release/tiny" ] && payload_stripped "$T/target/release/tiny"; then
	pass "the program it builds is stripped"
else
	fail "the program it builds is not stripped, or not there"
fi
if [ ! -e "$T/planted" ]; then
	pass "the library in the target folder is never loaded into the build"
else
	fail "the library in the target folder was loaded into the build"
fi

# A program with debugging symbols, as an unstripped build leaves one, is
# refused; one without is not.
printf 'int main(void) { return 0; }\n' > "$T/hello.c"
if cc -g -o "$T/with-debug" "$T/hello.c" 2> "$T/cc.log" && ! payload_stripped "$T/with-debug"; then
	pass "a program with debugging symbols is refused as unstripped"
else
	fail "a program with debugging symbols: $(cat "$T/cc.log")"
fi
if ! payload_stripped "$T/hello.c" 2> /dev/null; then
	pass "a file nm cannot read is refused as unstripped"
else
	fail "a file nm cannot read passed as stripped"
fi

# A folder first on PATH, as a session could write, with a cc that notes it
# was run and a nm that finds nothing. The script, read as a library, puts the
# system's tools first, so the build links with the system's cc and the
# program with debugging symbols is still refused; and payload_stripped runs
# the system's nm by its path, whatever PATH holds when it is called.
mkdir -p "$T/plant-bin"
cat > "$T/plant-bin/cc" << EOF
#!/bin/sh
echo called >> "$T/cc-called"
exec /usr/bin/cc "\$@"
EOF
printf '#!/bin/sh\nexit 0\n' > "$T/plant-bin/nm"
chmod 755 "$T/plant-bin/cc" "$T/plant-bin/nm"
(
	PATH="$T/plant-bin:$PATH"
	GUARD_PAYLOAD_LIB=1
	. "$lib"
	cd "$T/tiny" || exit 99
	payload_toolchain || exit 98
	payload_cargo build --locked --offline --release -q --target-dir "$T/target-path" --message-format=json-render-diagnostics > /dev/null
) > "$T/path-build.log" 2>&1
rc=$?
if [ "$rc" = 0 ] && [ -x "$T/target-path/release/tiny" ] && [ ! -e "$T/cc-called" ]; then
	pass "a cc first on PATH is not the linker of the build"
else
	fail "a cc first on PATH: exit $rc, called: $([ -e "$T/cc-called" ] && echo yes || echo no): $(cat "$T/path-build.log")"
fi
if ! (
	PATH="$T/plant-bin:$PATH"
	GUARD_PAYLOAD_LIB=1
	. "$lib"
	payload_stripped "$T/with-debug"
) 2> /dev/null; then
	pass "a nm that finds nothing, first on PATH when the script is read, does not pass a program with debugging symbols"
else
	fail "a nm first on PATH when the script is read passed a program with debugging symbols"
fi
if ! (
	PATH="$T/plant-bin:$PATH"
	payload_stripped "$T/with-debug"
) 2> /dev/null; then
	pass "a nm that finds nothing, first on PATH when it is called, does not pass a program with debugging symbols"
else
	fail "a nm first on PATH when it is called passed a program with debugging symbols"
fi

# guardd's bundle, made of a stand-in program, twice into one payload's folder
# each: its files, and no other; its name, program and identifier; what it is
# signed with; the same bytes both times; and one sum for each file.
for n in 1 2; do
	(cd "$here/.." && payload_daemon /usr/bin/true "$T/out-$n" 1.2.3) > "$T/daemon-$n.log" 2>&1 || fail "guardd's bundle was not made: $(cat "$T/daemon-$n.log")"
	payload_sums "$T/out-$n" > "$T/out-$n/SHA256SUMS"
done
app=$T/out-1/guardd.app
files=$(cd "$T/out-1" && find . ! -type d ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort)
want="guardd.app/Contents/Info.plist
guardd.app/Contents/MacOS/guardd
guardd.app/Contents/_CodeSignature/CodeResources"
if [ "$files" = "$want" ] && [ -x "$app/Contents/MacOS/guardd" ]; then
	pass "guardd's bundle holds its Info.plist, its program and its seal, and nothing else"
else
	fail "guardd's bundle holds: $files"
fi
plist_says() { plutil -extract "$1" raw -o - "$app/Contents/Info.plist" 2> /dev/null; }
signed=$(codesign -dv "$app" 2>&1 | sed -n 's/^Identifier=//p')
setup_id=$(sed -n 's/^daemon_id=//p' "$here/guard-setup.sh")
if [ -n "$signed" ] && [ "$signed" = "$(plist_says CFBundleIdentifier)" ] && [ "$signed" = "$setup_id" ]; then
	pass "it is signed with its Info.plist's identifier, the one guard-setup looks for"
else
	fail "its identifiers: signed ${signed:-none}, Info.plist $(plist_says CFBundleIdentifier), guard-setup ${setup_id:-none}"
fi
if [ "$(plist_says CFBundleExecutable)" = guardd ] && [ "$(plist_says CFBundleDisplayName)" = "Guard Daemon" ] && [ "$(plist_says CFBundleVersion)" = 1.2.3 ]; then
	pass "its Info.plist names the program, the name shown and the version"
else
	fail "its Info.plist: $(plutil -p "$app/Contents/Info.plist" 2>&1)"
fi
if codesign -d --entitlements - "$app" 2> /dev/null | grep -q com.apple.developer.endpoint-security.client && codesign --verify --strict "$app" 2> /dev/null; then
	pass "it holds the Endpoint Security entitlement and verifies"
else
	fail "its signature: $(codesign -dv "$app" 2>&1)"
fi
if [ "$(cut -c 67- "$T/out-1/SHA256SUMS")" = "$files" ] && (cd "$T/out-1" && shasum -a 256 -c --strict -q SHA256SUMS) > /dev/null 2>&1; then
	pass "SHA256SUMS has one right line for each of its files"
else
	fail "SHA256SUMS: $(cat "$T/out-1/SHA256SUMS")"
fi
if [ -s "$T/out-1/SHA256SUMS" ] && cmp -s "$T/out-1/SHA256SUMS" "$T/out-2/SHA256SUMS"; then
	pass "made again of the same program, it is the same to the byte"
else
	fail "made twice, it differs: $(diff "$T/out-1/SHA256SUMS" "$T/out-2/SHA256SUMS")"
fi

# A build whose strip fails, by a stand-in toolchain whose cargo says so as
# rustc does and succeeds, fails.
case $(uname -m) in arm64 | aarch64) arch=aarch64 ;; *) arch=$(uname -m) ;; esac
channel=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$T/tiny/rust-toolchain.toml")
st=$T/rustup/toolchains/$channel-$arch-apple-darwin/bin
mkdir -p "$st"
printf '#!/bin/sh\necho "warning: stripping debug info with \\`rust-objcopy\\` failed: signal: 6 (SIGABRT)" >&2\nexit 0\n' > "$st/cargo"
printf '#!/bin/sh\nexit 0\n' > "$st/rustc"
chmod 755 "$st/cargo" "$st/rustc"
(
	cd "$T/tiny" || exit 99
	RUSTUP_HOME=$T/rustup
	export RUSTUP_HOME
	payload_toolchain
	payload_cargo build
) > "$T/strip.log" 2>&1
rc=$?
if [ "$rc" != 0 ] && grep -q "rustc could not strip a program" "$T/strip.log"; then
	pass "a build whose strip failed fails, saying so"
else
	fail "a build whose strip failed: exit $rc: $(cat "$T/strip.log")"
fi

# A payload may be built over an earlier one, and over nothing else.
mkdir -p "$T/earlier/bin" "$T/earlier/guardd.app" "$T/earlier/Guard.app"
for f in VERSION TOOLCHAIN SHA256SUMS $LICENCES; do : > "$T/earlier/$f"; done
if (payload_out_ok "$T/earlier" && payload_out_ok "$T/none") 2> /dev/null; then
	pass "a payload may be built over an earlier one, and into a new folder"
else
	fail "an earlier payload, or a new folder, is refused"
fi
: > "$T/earlier/notes.txt"
if (payload_out_ok "$T/earlier") 2> /dev/null; then
	fail "a folder that holds something else is taken for a payload"
else
	pass "a folder that holds something else is refused"
fi

echo "test-make-payload: $passes passed, $fails failed"
[ "$fails" = 0 ]
