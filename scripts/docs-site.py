"""Build a static documentation site from docs/guide/, README.md, docs/*.md
and docs/design/*.md.

One HTML page per document, a shared navigation listing them, the guide
first, and one stylesheet inline in each page, light and dark by the
reader's system setting. Links between documents are rewritten from .md to
.html, and a code span that names a document, such as `docs/roadmap.md`,
links to its page. Images the documents use are copied beside the pages.
Nothing is fetched from the network, no page needs JavaScript, and only
the standard library is used: a small Markdown converter here handles what
the project's documents use (headings, paragraphs, bold and italic, inline
code, fenced code, links, images, bullet and numbered lists, pipe tables).
docs/JOURNAL.md and docs/archive/ are left out, and so is a page whose title
begins “Moved: ”.

Usage: python3 -I scripts/docs-site.py [OUT]
  OUT defaults to site/ in the repository. It must be a new or empty
  folder, or one this script wrote before; a run replaces what the run
  before it wrote there and touches nothing else.
"""
from __future__ import annotations

import html
import posixpath
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MARKER = ".docs-site"
SITE_NAME = "Guard documentation"
LEFT_OUT = {"JOURNAL.md"}
MOVED = "# Moved: "
GUIDE = "docs/guide/"
DESIGN = "docs/design/"
# The order of the navigation, the guide's pages in the order they are read;
# in each of the two groups, documents not named here follow, by name.
ORDER = [
    GUIDE + "index.md",
    GUIDE + "how-it-works.md",
    GUIDE + "limits.md",
    GUIDE + "install-linux.md",
    GUIDE + "install-macos.md",
    GUIDE + "everyday-use.md",
    GUIDE + "when-guard-stops-something.md",
    GUIDE + "was-i-hit.md",
    GUIDE + "recovery-linux.md",
    GUIDE + "what-guard-sees.md",
    GUIDE + "remove.md",
    GUIDE + "commands.md",
    GUIDE + "glossary.md",
    "README.md",
    "docs/threat-model.md",
    "docs/where-each-os-stands.md",
    "docs/architecture.md",
    "docs/security-model.md",
    "docs/privacy.md",
    "docs/attack-coverage.md",
    "docs/decision-log.md",
    "docs/testing.md",
    "docs/roadmap.md",
    DESIGN + "network.md",
    DESIGN + "ci.md",
    DESIGN + "broker.md",
    DESIGN + "windows.md",
    DESIGN + "kubernetes.md",
]

CSS = """
:root {
  --bg: #ffffff; --ink: #1d2126; --muted: #5b6470; --accent: #1f4f8a;
  --rule: #d5dae1; --shade: #f2f4f7; --code-bg: #eef1f5; --nav-bg: #f7f8fa;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #15181c; --ink: #e3e6ea; --muted: #9aa3ae; --accent: #8ab4f0;
    --rule: #333a43; --shade: #1c2026; --code-bg: #232830; --nav-bg: #1a1d22;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Helvetica Neue", Arial, sans-serif;
}
a { color: var(--accent); }
a:hover { text-decoration-thickness: 2px; }
header.site {
  padding: 0.9rem 1.25rem; border-bottom: 1px solid var(--rule); background: var(--nav-bg);
}
header.site a { color: var(--ink); font-weight: 600; text-decoration: none; }
.layout { display: flex; align-items: flex-start; max-width: 76rem; margin: 0 auto; }
nav {
  flex: 0 0 15rem; position: sticky; top: 0; max-height: 100vh; overflow-y: auto;
  padding: 1.25rem 1rem; border-right: 1px solid var(--rule); font-size: 0.92rem;
}
nav ul { list-style: none; margin: 0; padding: 0; }
nav li { margin: 0.15rem 0; }
nav p { margin: 0 0 0.3rem; padding: 0 0.5rem; color: var(--muted); font-weight: 600; }
nav ul + p { margin-top: 1.1rem; }
nav a { display: block; padding: 0.25rem 0.5rem; border-radius: 4px; color: var(--ink); text-decoration: none; }
nav a:hover { background: var(--shade); }
nav a[aria-current="page"] { background: var(--shade); color: var(--accent); font-weight: 600; }
main { flex: 1 1 auto; min-width: 0; max-width: 50rem; padding: 1.5rem 2rem 3rem; }
h1, h2, h3, h4, h5, h6 { line-height: 1.25; margin: 1.8em 0 0.6em; }
h1 { font-size: 2rem; margin-top: 0.4em; }
h2 { font-size: 1.45rem; padding-bottom: 0.25em; border-bottom: 1px solid var(--rule); }
h3 { font-size: 1.15rem; }
p, ul, ol, pre, .table { margin: 0 0 1em; }
ul, ol { padding-left: 1.6em; }
li { margin: 0.25em 0; }
li > p { margin: 0.4em 0; }
code {
  font: 0.88em/1.4 ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  background: var(--code-bg); padding: 0.1em 0.35em; border-radius: 3px; overflow-wrap: anywhere;
}
a code { color: inherit; }
pre { background: var(--code-bg); padding: 0.9rem 1rem; border-radius: 6px; overflow-x: auto; }
pre code { background: none; padding: 0; overflow-wrap: normal; font-size: 0.86em; }
.table { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 0.92rem; }
th, td { border: 1px solid var(--rule); padding: 0.45rem 0.6rem; vertical-align: top; text-align: left; }
th { background: var(--shade); }
tbody tr:nth-child(even) td { background: var(--shade); }
img { max-width: 100%; height: auto; }
hr { border: 0; border-top: 1px solid var(--rule); margin: 2em 0; }
blockquote { margin: 0 0 1em; padding: 0 1em; border-left: 3px solid var(--rule); color: var(--muted); }
footer { max-width: 76rem; margin: 0 auto; padding: 1rem 1.25rem 2rem; color: var(--muted); font-size: 0.85rem; }
@media (max-width: 52rem) {
  .layout { display: block; }
  nav { position: static; max-height: none; border-right: 0; border-bottom: 1px solid var(--rule); }
  nav ul { display: flex; flex-wrap: wrap; gap: 0.2rem 0.4rem; }
  main { padding: 1.25rem 1rem 2.5rem; }
}
"""


def page_name(src: str) -> str:
    """The page a document becomes. The guide's are named apart, since its
    index and README.md would both be index.html."""
    if src == "README.md":
        return "index.html"
    if src == GUIDE + "index.md":
        return "guide.html"
    return ("guide-" if src.startswith(GUIDE) else "") + posixpath.basename(src)[:-3] + ".html"


class Site:
    """The documents, by their path from the repository root, and the page
    each becomes."""

    def __init__(self, sources: list[str]):
        self.pages: dict[str, str] = {}
        for src in sources:
            page = page_name(src)
            if page in self.pages.values():
                raise SystemExit(f"docs-site: two documents would both become {page}")
            self.pages[src] = page
        # Files copied in, by their path from the repository root.
        self.assets: set[str] = set()
        self.warnings: list[str] = []


class Doc:
    """One document being converted: where it lives, for relative links,
    and the anchors its headings have taken."""

    def __init__(self, site: Site, src: str):
        self.site = site
        self.src = src
        self.dir = posixpath.dirname(src)
        self.ids: dict[str, int] = {}

    def warn(self, text: str) -> None:
        self.site.warnings.append(f"{self.src}: {text}")

    def slug(self, text: str) -> str:
        base = re.sub(r"[^\w\- ]", "", text.lower(), flags=re.UNICODE).strip().replace(" ", "-") or "section"
        n = self.ids.get(base, 0)
        self.ids[base] = n + 1
        return base if n == 0 else f"{base}-{n}"

    def resolve(self, target: str) -> str | None:
        """A relative target as a path from the repository root, or None if
        it leaves the repository."""
        path = posixpath.normpath(posixpath.join(self.dir, target))
        return None if path.startswith("../") or path == ".." or path.startswith("/") else path

    def link(self, url: str) -> str | None:
        """The href for a link, or None to leave the text unlinked."""
        if re.match(r"(?i)^(https?:|mailto:)", url):
            return url
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", url) or url.startswith("//"):
            self.warn(f"link {url!r} has a scheme other than http, https or mailto; left unlinked")
            return None
        if url.startswith("#"):
            return url
        path, _, fragment = url.partition("#")
        fragment = "#" + fragment if fragment else ""
        repo_path = self.resolve(path)
        if repo_path in self.site.pages:
            return self.site.pages[repo_path] + fragment
        if repo_path is not None and (ROOT / repo_path).is_file() and not path.endswith(".md"):
            return self.asset(repo_path)
        self.warn(f"link {url!r} names nothing in the site; left unlinked")
        return None

    def asset(self, repo_path: str) -> str | None:
        """Copy a file the document uses into the site; its href."""
        file = ROOT / repo_path
        if file.is_symlink() or not file.is_file():
            self.warn(f"{repo_path} is not a plain file in the repository; left out")
            return None
        self.site.assets.add(repo_path)
        return "assets/" + repo_path


# Inline text ------------------------------------------------------------

PUNCT = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"


def find_closing_bracket(text: str, start: int) -> int:
    """The index of the `]` that closes the `[` at `start`, or -1."""
    depth, i = 0, start
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "`":
            run = len(text[i:]) - len(text[i:].lstrip("`"))
            end = text.find("`" * run, i + run)
            i = end + run if end >= 0 else i + run
            continue
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def find_destination(text: str, start: int) -> int:
    """The index of the `)` that closes the `(` at `start`, allowing
    balanced parentheses inside, or -1."""
    depth, i = 0, start
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        elif c in " \t" and depth == 1 and not text[i:].lstrip().startswith(('"', "'")):
            return -1
        i += 1
    return -1


def inline(doc: Doc, text: str) -> str:
    """Markdown inline text to HTML. Code spans, links and images are cut
    out first, so nothing inside them is read as emphasis; the rest is
    escaped, then emphasis is applied."""
    held: list[str] = []

    def hold(fragment: str) -> str:
        held.append(fragment)
        return f"\x00{len(held) - 1}\x00"

    out: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in PUNCT:
            out.append(hold(html.escape(text[i + 1])))
            i += 2
            continue
        if c == "`":
            run = len(text[i:]) - len(text[i:].lstrip("`"))
            end = text.find("`" * run, i + run)
            while end >= 0 and text[end + run : end + run + 1] == "`":
                end = text.find("`" * run, end + run + 1)
            if end < 0:
                out.append(hold(html.escape("`" * run)))
                i += run
                continue
            code = text[i + run : end]
            if code.startswith(" ") and code.endswith(" ") and code.strip():
                code = code[1:-1]
            out.append(hold(code_span(doc, code)))
            i = end + run
            continue
        if c == "!" and text[i + 1 : i + 2] == "[":
            parsed = link_at(text, i + 1)
            if parsed:
                label, url, end = parsed
                out.append(hold(image(doc, label, url)))
                i = end
                continue
        if c == "[":
            parsed = link_at(text, i)
            if parsed:
                label, url, end = parsed
                href = doc.link(url)
                inner = inline(doc, label)
                out.append(hold(f'<a href="{html.escape(href)}">{inner}</a>' if href else inner))
                i = end
                continue
        if c == "<":
            m = re.match(r"<(https?://[^\s<>]+)>", text[i:])
            if m:
                url = m.group(1)
                out.append(hold(f'<a href="{html.escape(url)}">{html.escape(url)}</a>'))
                i += m.end()
                continue
        out.append(c)
        i += 1

    body = html.escape("".join(out), quote=False)
    body = re.sub(r"\*\*(?=\S)(.+?)(?<=\S)\*\*", r"<strong>\1</strong>", body)
    body = re.sub(r"(?<![\w*])\*(?=[^\s*])(.+?)(?<=[^\s*])\*(?![\w*])", r"<em>\1</em>", body)
    body = re.sub(r"(?<![\w_])__(?=\S)(.+?)(?<=\S)__(?![\w_])", r"<strong>\1</strong>", body)
    body = re.sub(r"(?<![\w_])_(?=[^\s_])(.+?)(?<=[^\s_])_(?![\w_])", r"<em>\1</em>", body)
    # Held fragments may hold others (a link's label holds its code).
    while "\x00" in body:
        body = re.sub(r"\x00(\d+)\x00", lambda m: held[int(m.group(1))], body)
    return body


def link_at(text: str, start: int) -> tuple[str, str, int] | None:
    """A link `[label](url "title")` starting at `start`: its label, its
    url and where it ends; or None."""
    close = find_closing_bracket(text, start)
    if close < 0 or text[close + 1 : close + 2] != "(":
        return None
    end = find_destination(text, close + 1)
    if end < 0:
        return None
    dest = text[close + 2 : end].strip()
    url = dest.split()[0] if dest else ""
    if url.startswith("<") and url.endswith(">"):
        url = url[1:-1]
    return text[start + 1 : close], url, end + 1


def code_span(doc: Doc, code: str) -> str:
    """A code span; one that names a document in the site links to it."""
    rendered = f"<code>{html.escape(code, quote=False)}</code>"
    page = doc.site.pages.get(code)
    return f'<a href="{page}">{rendered}</a>' if page else rendered


def image(doc: Doc, alt: str, url: str) -> str:
    """A local image is copied in; a remote one is only linked, so that
    reading a page fetches nothing from the network."""
    if re.match(r"(?i)^https?:", url):
        return f'<a href="{html.escape(url)}">{html.escape(alt or url)}</a>'
    repo_path = doc.resolve(url.partition("#")[0])
    href = doc.asset(repo_path) if repo_path else None
    if not href:
        return html.escape(alt)
    return f'<img src="{html.escape(href)}" alt="{html.escape(alt)}">'


# Blocks -----------------------------------------------------------------

FENCE = re.compile(r"^( {0,3})(`{3,}|~{3,})\s*([^`\s]*)[^`]*$")
HEADING = re.compile(r"^ {0,3}(#{1,6})(?:\s+(.*?))?\s*#*\s*$")
RULE = re.compile(r"^ {0,3}([-*_])(?:\s*\1){2,}\s*$")
ITEM = re.compile(r"^( *)([-*+]|\d{1,9}[.)])( +|$)(.*)$")
DELIMITER = re.compile(r"^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$")
QUOTE = re.compile(r"^ {0,3}> ?(.*)$")


def split_row(line: str) -> list[str]:
    """A table row's cells, split on pipes outside code spans and not
    escaped."""
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    cells, cell, i, in_code = [], [], 0, 0
    while i < len(line):
        c = line[i]
        if c == "\\" and line[i + 1 : i + 2] == "|":
            cell.append("|")
            i += 2
            continue
        if c == "`":
            run = len(line[i:]) - len(line[i:].lstrip("`"))
            if in_code == 0:
                in_code = run
            elif in_code == run:
                in_code = 0
            cell.append("`" * run)
            i += run
            continue
        if c == "|" and not in_code:
            cells.append("".join(cell).strip())
            cell = []
        else:
            cell.append(c)
        i += 1
    cells.append("".join(cell).strip())
    return cells


def starts_block(lines: list[str], i: int) -> bool:
    """Whether line `i` starts a block other than a paragraph, so it ends
    the paragraph before it."""
    line = lines[i]
    return bool(
        FENCE.match(line)
        or HEADING.match(line)
        or RULE.match(line)
        or QUOTE.match(line)
        or ITEM.match(line) and ITEM.match(line).group(4).strip()
        or is_table(lines, i)
    )


def is_table(lines: list[str], i: int) -> bool:
    return "|" in lines[i] and i + 1 < len(lines) and "-" in lines[i + 1] and bool(DELIMITER.match(lines[i + 1]))


def blocks(doc: Doc, lines: list[str]) -> list[tuple[str, str]]:
    """Markdown lines to HTML blocks, each as (kind, html)."""
    out: list[tuple[str, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        m = FENCE.match(line)
        if m:
            indent, fence, lang = len(m.group(1)), m.group(2), m.group(3)
            body: list[str] = []
            i += 1
            while i < len(lines):
                closing = lines[i].strip()
                if closing.startswith(fence[0] * len(fence)) and not closing.strip(fence[0]):
                    i += 1
                    break
                text = lines[i]
                body.append(text[min(indent, len(text) - len(text.lstrip(" "))) :])
                i += 1
            else:
                doc.warn("a fenced code block is not closed")
            cls = f' class="language-{html.escape(lang)}"' if lang else ""
            out.append(("pre", f"<pre><code{cls}>{html.escape(chr(10).join(body), quote=False)}</code></pre>"))
            continue
        m = HEADING.match(line)
        if m:
            level, text = len(m.group(1)), (m.group(2) or "").strip()
            rendered = inline(doc, text)
            plain = html.unescape(re.sub(r"<[^>]+>", "", rendered))
            out.append(("h", f'<h{level} id="{doc.slug(plain)}">{rendered}</h{level}>'))
            i += 1
            continue
        if RULE.match(line):
            out.append(("hr", "<hr>"))
            i += 1
            continue
        if is_table(lines, i):
            i = table(doc, lines, i, out)
            continue
        if QUOTE.match(line):
            quoted: list[str] = []
            while i < len(lines) and QUOTE.match(lines[i]):
                quoted.append(QUOTE.match(lines[i]).group(1))
                i += 1
            inner = "\n".join(h for _, h in blocks(doc, quoted))
            out.append(("blockquote", f"<blockquote>\n{inner}\n</blockquote>"))
            continue
        m = ITEM.match(line)
        if m and m.group(4).strip():
            i = list_block(doc, lines, i, out)
            continue
        para = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not starts_block(lines, i):
            para.append(lines[i].strip())
            i += 1
        out.append(("p", f"<p>{inline(doc, chr(10).join(para))}</p>"))
    return out


def table(doc: Doc, lines: list[str], i: int, out: list[tuple[str, str]]) -> int:
    header = split_row(lines[i])
    aligns = []
    for cell in split_row(lines[i + 1]):
        left, right = cell.startswith(":"), cell.endswith(":")
        aligns.append("center" if left and right else "right" if right else "left" if left else "")
    i += 2
    rows = []
    while i < len(lines) and lines[i].strip() and "|" in lines[i]:
        rows.append(split_row(lines[i]))
        i += 1

    def cell(tag: str, text: str, col: int) -> str:
        align = aligns[col] if col < len(aligns) else ""
        style = f' style="text-align: {align}"' if align else ""
        return f"<{tag}{style}>{inline(doc, text)}</{tag}>"

    width = len(header)
    head = "".join(cell("th", h, n) for n, h in enumerate(header))
    body = []
    for row in rows:
        row = (row + [""] * width)[:width]
        body.append("<tr>" + "".join(cell("td", c, n) for n, c in enumerate(row)) + "</tr>")
    out.append(
        (
            "table",
            f'<div class="table"><table>\n<thead><tr>{head}</tr></thead>\n<tbody>\n'
            + "\n".join(body)
            + "\n</tbody>\n</table></div>",
        )
    )
    return i


def list_block(doc: Doc, lines: list[str], i: int, out: list[tuple[str, str]]) -> int:
    """A bullet or numbered list starting at line `i`. An item's further
    lines are those indented as far as its text; a blank line between items
    or inside one makes the list loose, its items' text then in
    paragraphs."""
    first = ITEM.match(lines[i])
    indent = len(first.group(1))
    ordered = first.group(2)[0].isdigit()
    start = int(first.group(2)[:-1]) if ordered else 1
    items: list[list[str]] = []
    loose = False
    while i < len(lines):
        m = ITEM.match(lines[i])
        if not m or len(m.group(1)) != indent or m.group(2)[0].isdigit() != ordered:
            break
        spaces = len(m.group(3)) or 1
        content = indent + len(m.group(2)) + (spaces if spaces <= 4 else 1)
        body = [m.group(4)]
        i += 1
        while i < len(lines):
            line = lines[i]
            if not line.strip():
                # A blank line: the item goes on only if what follows is
                # indented as far as its text.
                j = i
                while j < len(lines) and not lines[j].strip():
                    j += 1
                if j < len(lines) and len(lines[j]) - len(lines[j].lstrip(" ")) >= content:
                    body.extend([""] * (j - i))
                    loose = True
                    i = j
                    continue
                break
            lead = len(line) - len(line.lstrip(" "))
            if lead >= content:
                body.append(line[content:])
            elif ITEM.match(line) or starts_block(lines, i):
                break
            else:
                body.append(line.strip())
            i += 1
        items.append(body)
        # A blank line before the next item of this list makes it loose.
        j = i
        while j < len(lines) and not lines[j].strip():
            j += 1
        nxt = ITEM.match(lines[j]) if j < len(lines) else None
        if j > i and nxt and len(nxt.group(1)) == indent and nxt.group(2)[0].isdigit() == ordered:
            loose = True
            i = j
    rendered = []
    for body in items:
        parts = blocks(doc, body)
        if not loose:
            parts = [(k, h[3:-4] if k == "p" else h) for k, h in parts]
        rendered.append("<li>" + "\n".join(h for _, h in parts) + "</li>")
    tag = "ol" if ordered else "ul"
    attr = f' start="{start}"' if ordered and start != 1 else ""
    out.append((tag, f"<{tag}{attr}>\n" + "\n".join(rendered) + f"\n</{tag}>"))
    return i


# Pages ------------------------------------------------------------------


def title_of(text: str, fallback: str) -> str:
    for line in text.splitlines():
        m = HEADING.match(line)
        if m and len(m.group(1)) == 1 and m.group(2):
            return re.sub(r"[`*_\\]", "", m.group(2)).strip()
    return fallback


def page(site: Site, titles: dict[str, str], src: str, body: str) -> str:
    nav = []
    group = None
    for other, name in site.pages.items():
        heading = "Guide" if other.startswith(GUIDE) else "The project"
        if heading != group:
            nav += ["</ul>"] * bool(group) + [f"<p>{heading}</p>", "<ul>"]
            group = heading
        current = ' aria-current="page"' if other == src else ""
        label = "Overview" if other == "README.md" else titles[other]
        nav.append(f'<li><a href="{name}"{current}>{html.escape(label)}</a></li>')
    nav.append("</ul>")
    title = "Overview" if src == "README.md" else titles[src]
    return f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta http-equiv="Content-Security-Policy" content="script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<title>{html.escape(title)}: {SITE_NAME}</title>
<style>{CSS}</style>
</head>
<body>
<header class="site"><a href="index.html">{SITE_NAME}</a></header>
<div class="layout">
<nav aria-label="Documents">
{chr(10).join(nav)}
</nav>
<main>
{body}
</main>
</div>
<footer>Built from <code>{html.escape(src)}</code> by <code>scripts/docs-site.py</code>.</footer>
</body>
</html>
"""


def sources() -> list[str]:
    found = ["README.md"] + [
        f"docs/{p.name}"
        for p in (ROOT / "docs").glob("*.md")
        if p.is_file() and p.name not in LEFT_OUT and not p.read_text(encoding="utf-8").startswith(MOVED)
    ]
    found += [folder + p.name for folder in (GUIDE, DESIGN) for p in (ROOT / folder).glob("*.md") if p.is_file()]
    rank = {name: n for n, name in enumerate(ORDER)}
    return sorted(found, key=lambda s: (not s.startswith(GUIDE), rank.get(s, len(ORDER)), s))


def prepare(out: Path) -> None:
    """Make `out` ready: new, empty, or written by this script before, in
    which case what it wrote last is removed and nothing else."""
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise SystemExit(f"docs-site: {out} is not a folder")
    if out.resolve() in (ROOT, ROOT / "docs") or ROOT.is_relative_to(out.resolve()):
        raise SystemExit(f"docs-site: {out} would hold the repository itself")
    out.mkdir(parents=True, exist_ok=True)
    marker = out / MARKER
    entries = [p for p in out.iterdir()]
    if not entries:
        return
    if not marker.is_file() or marker.is_symlink():
        raise SystemExit(f"docs-site: {out} holds files this script did not write; give a new or empty folder")
    for rel in marker.read_text(encoding="utf-8").splitlines():
        path = out / rel
        if rel and ".." not in Path(rel).parts and (path.is_file() or path.is_symlink()):
            path.unlink()
    # Empty folders the last run made, deepest first.
    for folder in sorted((p for p in out.rglob("*") if p.is_dir() and not p.is_symlink()), reverse=True):
        if not any(folder.iterdir()):
            folder.rmdir()
    marker.unlink()


def main(argv: list[str]) -> int:
    if len(argv) > 2 or (len(argv) == 2 and argv[1] in ("-h", "--help")):
        print(__doc__.strip().split("\n\n")[-1], file=sys.stderr)
        return 2
    out = Path(argv[1]) if len(argv) == 2 else ROOT / "site"
    srcs = sources()
    site = Site(srcs)
    texts = {src: (ROOT / src).read_text(encoding="utf-8") for src in srcs}
    titles = {src: title_of(text, src) for src, text in texts.items()}
    rendered = {}
    for src, text in texts.items():
        doc = Doc(site, src)
        rendered[src] = "\n".join(h for _, h in blocks(doc, text.splitlines()))
    prepare(out)
    written = []
    for src, body in rendered.items():
        name = site.pages[src]
        (out / name).write_text(page(site, titles, src, body), encoding="utf-8")
        written.append(name)
    for repo_path in sorted(site.assets):
        dest = out / "assets" / repo_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / repo_path, dest)
        written.append(f"assets/{repo_path}")
    (out / MARKER).write_text("\n".join(written) + "\n", encoding="utf-8")
    for w in site.warnings:
        print(f"docs-site: warning: {w}", file=sys.stderr)
    print(f"docs-site: {len(rendered)} pages and {len(site.assets)} images written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
