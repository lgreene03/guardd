#!/bin/sh
# Test scripts/docs-site.py over a small tree of its own, then over the
# repository: the guide first in the menu and in reading order, the journal,
# the archive and a moved page left out, two documents never one page, and
# every link between pages leading somewhere. The folder it works in is left,
# and named.
# Usage: sh scripts/test-docs-site.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/docs-site-test.XXXXXX") || exit 2
fails=0

pass() { echo "ok: $1"; }
fail() {
	echo "FAIL: $1"
	fails=$((fails + 1))
}
check() {
	if [ "$2" = "$3" ]; then pass "$1"; else
		fail "$1"
		printf '  wanted: %s\n  got:    %s\n' "$2" "$3"
	fi
}

# The pages the menu of page $1 lists, in order, on one line.
menu() {
	sed -n '/^<nav/,/^<\/nav>/s/.*<a href="\([^"]*\)".*/\1/p' "$1" | tr '\n' ' '
}

# Each link in the site $1 to a page or a heading that is not there.
broken() {
	python3 -I - "$1" <<'EOF'
import html, pathlib, re, sys
site = pathlib.Path(sys.argv[1])
pages = {p.name: p.read_text(encoding="utf-8") for p in site.glob("*.html")}
ids = {name: set(re.findall(r' id="([^"]*)"', text)) for name, text in pages.items()}
for name, text in sorted(pages.items()):
    for href in re.findall(r'<a href="([^"]*)"', text):
        href = html.unescape(href)
        if re.match(r"(https?|mailto):", href):
            continue
        page, _, heading = href.partition("#")
        page = page or name
        if page not in pages:
            if not (site / page).is_file():
                print(f"{name}: {href}")
        elif heading and heading not in ids[page]:
            print(f"{name}: {href}")
EOF
}

tree=$work/tree
mkdir -p "$tree/scripts" "$tree/docs/guide" "$tree/docs/design" "$tree/docs/archive/journal"
cp "$here/docs-site.py" "$tree/scripts/docs-site.py"
printf '# Guard\n\nStart with [the guide](docs/guide/index.md).\n' > "$tree/README.md"
printf '# Architecture\n\nSee `docs/privacy.md`.\n' > "$tree/docs/architecture.md"
printf '# Privacy\n' > "$tree/docs/privacy.md"
printf '# Another\n\nSee `docs/design/ci.md`.\n' > "$tree/docs/another.md"
printf '# CI\n\n[What is kept](../privacy.md)\n' > "$tree/docs/design/ci.md"
printf '# Moved: CI\n\nNow `docs/design/ci.md`.\n' > "$tree/docs/ci.md"
printf '# Journal\n' > "$tree/docs/JOURNAL.md"
printf '# Old work\n' > "$tree/docs/archive/old.md"
printf '# Moved: Old work\n\nNow `docs/archive/old.md`.\n' > "$tree/docs/old.md"
printf '# Journal, November\n' > "$tree/docs/archive/journal/2026-11.md"
printf '# Start here\n\n[Limits](limits.md#not-this), [the README](../../README.md) and [privacy](../privacy.md).\n' > "$tree/docs/guide/index.md"
printf '# Limits\n\n## Not this\n\n[Back](index.md)\n' > "$tree/docs/guide/limits.md"
printf '# How it works\n' > "$tree/docs/guide/how-it-works.md"
printf '# Extra\n' > "$tree/docs/guide/extra.md"

if python3 -I "$tree/scripts/docs-site.py" "$work/site" > "$work/said.txt" 2>&1; then pass "a small tree builds"; else fail "a small tree builds: $(cat "$work/said.txt")"; fi
wanted="guide.html guide-how-it-works.html guide-limits.html guide-extra.html index.html architecture.html privacy.html ci.html another.html "
check "the guide is first, in reading order, then the project" "$wanted" "$(menu "$work/site/index.html")"
check "the menu is the same on a page of the guide" "$wanted" "$(menu "$work/site/guide-limits.html")"
check "the menu's two groups are named" "Guide The project " "$(sed -n '/^<nav/,/^<\/nav>/s/^<p>\(.*\)<\/p>$/\1/p' "$work/site/index.html" | tr '\n' ' ')"
check "a page of the guide is marked as the one shown" 1 "$(grep -c '<a href="guide-limits.html" aria-current="page">' "$work/site/guide-limits.html")"
check "the journal, the archive and a moved page are left out" "" "$(ls "$work/site" | grep -i -e journal -e old -e 2026)"
check "a link within the guide keeps its heading" 1 "$(grep -c '<a href="guide-limits.html#not-this">Limits</a>' "$work/site/guide.html")"
check "links lead out of the guide and into it" "1 1" "$(grep -c '<a href="index.html">the README</a> and <a href="privacy.html">privacy</a>' "$work/site/guide.html") $(grep -c '<a href="guide.html">the guide</a>' "$work/site/index.html")"
check "a design page takes the place of the pointer at its old path" 1 "$(grep -c '<a href="privacy.html">What is kept</a>' "$work/site/ci.html")"
check "no link in the small tree is broken" "" "$(broken "$work/site")"
check "nothing was warned of" "" "$(grep warning "$work/said.txt")"

printf '\n[Nowhere](guide-limits.md)\n' >> "$tree/docs/guide/extra.md"
python3 -I "$tree/scripts/docs-site.py" "$work/site" > "$work/said.txt" 2>&1
check "a link to no document is warned of" 1 "$(grep -c "warning: docs/guide/extra.md: link 'guide-limits.md' names nothing" "$work/said.txt")"

printf '# Clash\n' > "$tree/docs/guide-limits.md"
if python3 -I "$tree/scripts/docs-site.py" "$work/clash" > "$work/said.txt" 2>&1; then fail "two documents for one page are refused"; else
	check "two documents for one page are refused" 1 "$(grep -c 'would both become guide-limits.html' "$work/said.txt")"
fi

# The checks above, able to fail: a site with a link broken on purpose.
mkdir "$work/broken"
printf '<a href="b.html">x</a> <a href="#no">y</a> <a href="a.html">z</a>\n' > "$work/broken/a.html"
check "a broken link is found" "a.html: b.html a.html: #no " "$(broken "$work/broken" | tr '\n' ' ')"

if python3 -I "$here/docs-site.py" "$work/real" > "$work/real.txt" 2>&1; then pass "the repository's own documents build"; else fail "the repository's own documents build: $(tail -n 3 "$work/real.txt")"; fi
missing=""
for doc in "$here"/../docs/guide/*.md; do
	name=$(basename "$doc" .md)
	name=guide-$name.html
	[ "$name" != guide-index.html ] || name=guide.html
	case " $(menu "$work/real/index.html")" in *" $name "*) ;; *) missing="$missing $name" ;; esac
done
check "every page of the guide is in the menu" "" "$missing"
check "the menu starts with the guide" "guide.html" "$(menu "$work/real/index.html" | cut -d' ' -f1)"
check "no link in the guide is left unlinked" "" "$(grep 'warning: docs/guide/' "$work/real.txt")"
check "no link on a page of the guide is broken" "" "$(broken "$work/real" | grep '^guide')"

echo "left in $work"
[ "$fails" = 0 ] || {
	echo "$fails failed"
	exit 1
}
echo "all passed"
