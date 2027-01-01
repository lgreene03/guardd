#!/bin/sh
# Tests for third-party-notices.py: the notices are up to date with
# Cargo.lock, an edited copy is refused, and both packages carry the file.
# Usage: scripts/test-third-party-notices.sh
set -u
cd "$(dirname "$0")/.." || exit 1
fails=0
pass() { printf 'pass: %s\n' "$1"; }
fail() {
	printf 'FAIL: %s\n' "$1"
	fails=$((fails + 1))
}
check() { python3 -I scripts/third-party-notices.py --check "$@" > /dev/null 2>&1; }

if check; then pass "the notices are up to date"; else fail "the notices are out of date"; fi
if check - < THIRD-PARTY-NOTICES; then pass "the same text on standard input passes"; else fail "the same text on standard input is refused"; fi
if sed 's/^serde_json .*/serde_json 0.0.1/' THIRD-PARTY-NOTICES | check -; then fail "a wrong version passed"; else pass "a wrong version is refused"; fi

all=$(grep -c '^name = ' Cargo.lock)
theirs=$(grep -c '^source = ' Cargo.lock)
named=$(sed '/^The MIT licence$/,$d' THIRD-PARTY-NOTICES | grep -cE '^[a-z0-9_-]+ [0-9]')
if [ "$named" = "$theirs" ] && [ "$all" -gt "$theirs" ]; then pass "all $named packages from elsewhere are named"; else fail "$named named, of $theirs"; fi

for f in packaging/make-payload.sh packaging/linux/build-deb.sh; do
	if grep -q THIRD-PARTY-NOTICES "$f"; then pass "$f carries the notices"; else fail "$f does not carry the notices"; fi
done

[ "$fails" = 0 ] || exit 1
echo "all passed"
