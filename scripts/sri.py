#!/usr/bin/env python3
"""Keep the integrity hashes of the vault's own pages in step with the files they load.

Every page under ``static/`` (``index.html`` and the public pages) loads its scripts and stylesheets from the vault's
own ``/static/`` with an ``integrity="sha384-..."`` attribute: the browser runs a script or applies a stylesheet only
when its bytes have that hash, so a file changed on the way, or on a server that serves something else to the
browser's own load, does not run. A hash goes stale with every edit of its file, so this tool writes them:

    python scripts/sri.py            rewrite every stale or missing hash in place
    python scripts/sri.py --check    change nothing; list what is stale or missing and exit 1 if anything is

It touches only the ``integrity`` attribute of a ``<script src="/static/...">`` or a
``<link rel="stylesheet" href="/static/...">``: it adds one right after the address, or replaces the value of the
one there. Everything else, the cache-buster (``?v=``) included, stays byte for byte as it was. After a merge that
added tags or changed files, run it once and commit what it changed (in a conflict on an ``integrity`` value, take
either side and run it). tests/test_sri.py fails, naming the page, the file and this command, while a hash is stale.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
COMMAND = "python scripts/sri.py"

# A tag the page loads code or styles with: a script with a src, or a link whose rel is stylesheet.
_TAG = re.compile(r"<(script|link)\b[^>]*>", re.IGNORECASE)
_ADDRESS = re.compile(r'\b(src|href)="([^"]*)"')
_REL = re.compile(r'\brel="([^"]*)"', re.IGNORECASE)
_INTEGRITY = re.compile(r'\sintegrity="[^"]*"')


def digest(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def pages(static: Path = STATIC) -> List[Path]:
    """The vault's pages: the HTML files at the top of ``static/``."""
    return sorted(p for p in static.glob("*.html") if p.is_file())


def _target(tag: str, kind: str):
    """(the attribute's span end, the address) of a tag that loads the vault's own script or stylesheet, else None."""
    if kind == "link":
        rel = _REL.search(tag)
        if rel is None or "stylesheet" not in rel.group(1).lower().split():
            return None
    for found in _ADDRESS.finditer(tag):
        wanted = "src" if kind == "script" else "href"
        if found.group(1) != wanted:
            continue
        address = found.group(2)
        if not address.startswith("/static/"):
            return None
        return found.end(), address.split("?", 1)[0].split("#", 1)[0]
    return None


def rewrite(text: str, static: Path = STATIC) -> Tuple[str, List[Tuple[str, str]]]:
    """``text`` with every own-origin script and stylesheet tag carrying the integrity of the file it loads, and the
    tags that changed as (address, why): "missing" or "stale". Raises FileNotFoundError for a file that is not there."""
    changed: List[Tuple[str, str]] = []

    def one(match):
        tag, kind = match.group(0), match.group(1).lower()
        target = _target(tag, kind)
        if target is None:
            return tag
        end, address = target
        path = static / address[len("/static/"):]
        if not path.is_file():
            raise FileNotFoundError(f"{address} is loaded but not under static/")
        value = digest(path.read_bytes())
        present = _INTEGRITY.search(tag)
        if present is None:
            changed.append((address, "missing"))
            return tag[:end] + f' integrity="{value}"' + tag[end:]
        if present.group(0) == f' integrity="{value}"':
            return tag
        changed.append((address, "stale"))
        return tag[:present.start()] + f' integrity="{value}"' + tag[present.end():]

    return _TAG.sub(one, text), changed


def check(static: Path = STATIC) -> List[str]:
    """One line for each tag whose integrity is missing or stale, naming the page, the file and the command."""
    problems = []
    for page in pages(static):
        _, changed = rewrite(page.read_bytes().decode("utf-8"), static)
        for address, why in changed:
            problems.append(f"static/{page.name}: {address}: integrity is {why} (run: {COMMAND})")
    return problems


def write(static: Path = STATIC) -> List[str]:
    """Rewrite every page that needs it; the pages changed, by name."""
    written = []
    for page in pages(static):
        before = page.read_bytes().decode("utf-8")
        after, changed = rewrite(before, static)
        if changed:
            page.write_bytes(after.encode("utf-8"))
            written.append(page.name)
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
