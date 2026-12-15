#!/usr/bin/env python3
"""Keep the integrity hashes of the vault's own pages in step with the files they load.

Every page under ``static/`` (``index.html`` and the public pages) loads its scripts and stylesheets from the vault's
own ``/static/`` with an ``integrity="sha384-..."`` attribute: the browser runs a script or applies a stylesheet only
when its bytes have that hash, so a file changed on the way, or on a server that serves something else to the
browser's own load, does not run. A hash goes stale with every edit of its file, so this tool writes them:

    python scripts/sri.py            rewrite every stale or missing hash in place
    python scripts/sri.py --check    change nothing; list what is stale or missing and exit 1 if anything is

It touches only the ``integrity`` attribute of a ``<script src="/static/...">`` or a
``<link rel="stylesheet" href="/static/...">``: it adds one right after the address, or replaces the one there. The
page is read as a browser reads it (Python's ``html.parser``), so a tag counts however its attributes are quoted,
spaced or cased, and the text of a comment or a script does not. Everything else, the cache-buster (``?v=``) included, stays byte for byte as it was. After a merge that
added tags or changed files, run it once and commit what it changed (in a conflict on an ``integrity`` value, take
either side and run it). tests/test_sri.py fails, naming the page, the file and this command, while a hash is stale.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
COMMAND = "python scripts/sri.py"

# One attribute in a tag's own text: its name and the value as written. The values come from the parser; this only
# says where each attribute stands, and _Tags refuses a tag the two read differently.
_ATTRIBUTE = re.compile(r"""([^\s/>=]+)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>"'][^\s>]*))?""")


def digest(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def pages(static: Path = STATIC) -> List[Path]:
    """The vault's pages: every HTML file under ``static/``, as the release's list of web files takes them."""
    return sorted(p for p in static.rglob("*.html") if p.is_file())


class _Tags(HTMLParser):
    """The tags of one page that load the vault's own scripts and stylesheets: for each, the file's address, the
    integrity it carries (None without one), and where in the text to write the right one."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.found: List[Tuple[str, Optional[str], int, int]] = []
        self._text = text
        self._lines = [0] + [m.end() for m in re.finditer("\n", text)]
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag not in ("script", "link"):
            return
        values = {}
        for name, value in reversed(attrs):     # of two attributes with one name, a browser reads the first
            values[name] = value or ""
        if tag == "link" and "stylesheet" not in values.get("rel", "").lower().split():
            return
        wanted = "src" if tag == "script" else "href"
        address = values.get(wanted, "").strip()
        if not address.startswith("/static/"):
            return
        line, column = self.getpos()
        start, raw = self._lines[line - 1] + column, self.get_starttag_text()
        spans = list(_ATTRIBUTE.finditer(raw, 1 + len(tag)))
        if not self._text.startswith(raw, start) or [m.group(1).lower() for m in spans] != [n for n, _v in attrs]:
            raise ValueError(f"cannot read this tag: {raw}")
        names = [name for name, _value in attrs]
        if "integrity" in names:
            at = spans[names.index("integrity")]
            where = (start + at.start(), start + at.end())
        else:
            end = start + spans[names.index(wanted)].end()
            where = (end, end)
        self.found.append((address.split("?", 1)[0].split("#", 1)[0], values.get("integrity"), *where))


def rewrite(text: str, static: Path = STATIC) -> Tuple[str, List[Tuple[str, str]]]:
    """``text`` with every own-origin script and stylesheet tag carrying the integrity of the file it loads, and the
    tags that changed as (address, why): "missing" or "stale". Raises FileNotFoundError for a file that is not there."""
    changed: List[Tuple[str, str]] = []
    parts, done = [], 0
    for address, integrity, start, end in _Tags(text).found:
        path = static / address[len("/static/"):]
        if not path.is_file():
            raise FileNotFoundError(f"{address} is loaded but not under static/")
        value = digest(path.read_bytes())
        if integrity == value:
            continue
        changed.append((address, "missing" if integrity is None else "stale"))
        parts += [text[done:start], " " if integrity is None else "", f'integrity="{value}"']
        done = end
    return "".join(parts) + text[done:], changed


def check(static: Path = STATIC) -> List[str]:
    """One line for each tag whose integrity is missing or stale, naming the page, the file and the command."""
    problems = []
    for page in pages(static):
        _, changed = rewrite(page.read_bytes().decode("utf-8"), static)
        for address, why in changed:
            problems.append(f"static/{page.relative_to(static).as_posix()}: {address}: integrity is {why} (run: {COMMAND})")
    return problems


def write(static: Path = STATIC) -> List[str]:
    """Rewrite every page that needs it; the pages changed, by name."""
    written = []
    for page in pages(static):
        before = page.read_bytes().decode("utf-8")
        after, changed = rewrite(before, static)
        if changed:
            page.write_bytes(after.encode("utf-8"))
            written.append(page.relative_to(static).as_posix())
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="change nothing; exit 1 when a hash is stale or missing")
    parser.add_argument("--static", type=Path, default=STATIC, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.check:
        problems = check(args.static)
        for line in problems:
            print(line)
        return 1 if problems else 0
    for name in write(args.static):
        print(f"static/{name}: integrity updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
