#!/usr/bin/env python3
"""Keep the address and the integrity of the vault's own pages in step with the files they load.

Every page under ``static/`` (``index.html`` and the public pages) loads its scripts, stylesheets, fonts and
pictures from the vault's own ``/static/``. Two things on each load are kept here:

* the **integrity** of a ``<script src="/static/...">`` or a ``<link rel="stylesheet" href="/static/...">`` is the
  SHA-384 of the file (``integrity="sha384-..."``): the browser runs a script, or applies a stylesheet, only when
  its bytes have that hash, so a file changed on the way, or by a server that answers the browser's own load with
  something else, does not run;
* the **address** carries that same file's checksum as a ``?h=<16 hex of the SHA-384>`` query
  (``/static/js/app.js?h=1b2c...``), so the static mount may let the browser keep the file for a year under that
  address and only that address. There is no date to bump.

An address stands in a page's tag (one that waits in a ``<template>`` too), in a stylesheet's ``url(...)``, or in a
script as a quoted text that is nothing but the address of a file under ``static/`` (``'/static/js/x.worker.js'``).
Third-party scripts under ``js/vendor/`` are never written to.

The ``?h`` is written **inside-out**: a page's ``?h`` for a stylesheet is the checksum of the stylesheet *after* the
stylesheet's own ``url(/static/.../x.woff2)`` fonts carry their ``?h``, so a font's edit moves the stylesheet's
checksum, which moves the page's. In the same way a worker's edit moves the script that starts it, and that the page.

    python scripts/sri.py            write every stale or missing address and integrity in place
    python scripts/sri.py --check    change nothing; list what is stale or missing and exit 1 if anything is

It touches only the ``?h`` query of a ``/static/`` address and the ``integrity`` next to it: it replaces the query
with ``?h=...`` (any other query goes), and adds or replaces the integrity. The page is read as a browser
reads it (Python's ``html.parser``), so a tag counts however its attributes are quoted, spaced or cased, and the text
of a comment or a script does not. Everything else stays byte for byte as it was, and running it twice changes
nothing. After a merge that added tags or changed files, run it once and commit what it changed; in a conflict on a
``?h`` query **or** on an ``integrity`` value, take either side and run it. tests/test_sri.py fails, naming the page,
stylesheet or script, the file and this command, while an address or a hash is stale.

A page from before an update asks for addresses that no longer match: it gets the new bytes, not kept for longer than
the next question, and refuses the scripts and styles by their integrity.

Two files are addressed without ``?h`` and carry no integrity: the service worker ``download-sw.js`` (served
``no-store``, at an address of its own), and ``whats-new.json`` (fetched at
run time at ``?v=${version}`` by ``whats-new.js``, an address no tool can stamp).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from collections import namedtuple
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
COMMAND = "python scripts/sri.py"

# Files whose own /static references are rewritten; everything else (fonts, pictures, what others wrote) is an inner
# leaf, carried by its bytes alone.
_REWRITABLE = {".html", ".css", ".js"}


def _rewritable(path: Path, static: Path) -> bool:
    return path.suffix in _REWRITABLE and "vendor" not in path.relative_to(static).parts

# One attribute in a tag's own text: its name and the value as written. The values come from the parser; this only
# says where each attribute stands, and _Tags refuses a tag the two read differently.
_ATTRIBUTE = re.compile(r"""([^\s/>=]+)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>"'][^\s>]*))?""")

# A /static address inside a stylesheet's url(...), quoted or bare.
_CSS_URL = re.compile(r"""url\(\s*(['"]?)(/static/[^'")\s]+)\1\s*\)""")

# A quoted text in a script that is a file's address and nothing else. One put together at run time is not read.
_JS_ADDRESS = re.compile(r"""(['"])(/static/[A-Za-z0-9_./-]+\.[a-z0-9]+(?:[?#][^'"\s]*)?)\1""")

# base: the /static path, no query or fragment. frag: the fragment, "" if none. addr: the value's span in the text.
# integ: None for a reference that carries no integrity (a font, a picture, an icon); ("insert", at) to add one at
# ``at``; ("replace", start, end, current) to replace the one at start..end whose current SHA value is ``current``.
Ref = namedtuple("Ref", "base frag addr_start addr_end integ")


def digest(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def h16(data: bytes) -> str:
    """The 16 hex of the SHA-384 the address carries; the static mount compares its answer's bytes against it."""
    return hashlib.sha384(data).hexdigest()[:16]


def pages(static: Path = STATIC) -> List[Path]:
    """The vault's pages: every HTML file under ``static/``, as the release's list of web files takes them."""
    return sorted(p for p in static.rglob("*.html") if p.is_file())


def _files(static: Path) -> List[Path]:
    """Every file that may load another of the vault's own: the pages, the stylesheets and the scripts."""
    return sorted(p for p in static.rglob("*") if p.is_file() and _rewritable(p, static))


def _value_span(attr_text: str, offset: int) -> Tuple[int, int]:
    """Where in the document the value of one attribute stands (inside the quotes, if any)."""
    i = attr_text.index("=") + 1
    while i < len(attr_text) and attr_text[i] in " \t\r\n":
        i += 1
    if i < len(attr_text) and attr_text[i] in "\"'":
        close = attr_text.index(attr_text[i], i + 1)
        return offset + i + 1, offset + close
    end = i
    while end < len(attr_text) and attr_text[end] not in " \t\r\n>":
        end += 1
    return offset + i, offset + end


class _Tags(HTMLParser):
    """The references of one page to the vault's own files: for each, the file's address, its fragment, where the
    address value stands, and where (and whether) an integrity is to be written."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=True)
        self.found: List[Ref] = []
        self._text = text
        self._lines = [0] + [m.end() for m in re.finditer("\n", text)]
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag not in ("script", "link", "img"):
            return
        values = {}
        for name, value in reversed(attrs):     # of two attributes with one name, a browser reads the first
            values[name] = value or ""
        wanted = "src" if tag in ("script", "img") else "href"
        address = values.get(wanted, "").strip()
        if not address.startswith("/static/"):
            return
        line, column = self.getpos()
        start, raw = self._lines[line - 1] + column, self.get_starttag_text()
        spans = list(_ATTRIBUTE.finditer(raw, 1 + len(tag)))
        if not self._text.startswith(raw, start) or [m.group(1).lower() for m in spans] != [n for n, _v in attrs]:
            raise ValueError(f"cannot read this tag: {raw}")
        names = [name for name, _value in attrs]
        at = spans[names.index(wanted)]
        addr_start, addr_end = _value_span(raw[at.start():at.end()], start + at.start())
        nofrag, _hash, frag = address.partition("#")
        base = nofrag.split("?", 1)[0]
        wants_integrity = tag == "script" or (tag == "link" and "stylesheet" in values.get("rel", "").lower().split())
        if not wants_integrity:
            integ: Optional[tuple] = None
        elif "integrity" in names:
            where = spans[names.index("integrity")]
            integ = ("replace", start + where.start(), start + where.end(), values.get("integrity"))
        else:
            integ = ("insert", start + at.end())
        self.found.append(Ref(base, frag, addr_start, addr_end, integ))


def _plain_refs(pattern, text: str) -> List[Ref]:
    out: List[Ref] = []
    for m in pattern.finditer(text):
        nofrag, _hash, frag = m.group(2).partition("#")
        out.append(Ref(nofrag.split("?", 1)[0], frag, m.start(2), m.end(2), None))
    return out


def _refs(path: Path, text: str) -> List[Ref]:
    if path.suffix == ".html":
        return _Tags(text).found
    return _plain_refs(_CSS_URL if path.suffix == ".css" else _JS_ADDRESS, text)


def _final(path: Path, static: Path, cache: Dict[str, bytes], stack: List[str]) -> bytes:
    """The file's bytes as they are served: every ``/static`` reference it holds carrying the ``?h`` of what it loads,
    so the checksum is of the finished file."""
    key = str(path.resolve())
    if key in cache:
        return cache[key]
    raw = path.read_bytes()
    if not _rewritable(path, static):
        cache[key] = raw
        return raw
    if key in stack:
        raise ValueError("these files load one another in a loop: " + " -> ".join(stack + [key]))
    stack.append(key)
    out, _changed = _apply(path, raw.decode("utf-8"), static, cache, stack)
    stack.pop()
    cache[key] = out
    return out


def _apply(path: Path, text: str, static: Path, cache: Dict[str, bytes], stack: List[str]):
    """``text`` with each reference carrying the right ``?h`` (and, for a script or stylesheet, the right integrity),
    and the references that changed as ``(base, address_stale, had_h, integrity)`` where integrity is None, "missing"
    or "stale". Raises FileNotFoundError for a file that is not there."""
    edits: List[Tuple[int, int, str]] = []
    changed: List[Tuple[str, bool, bool, Optional[str]]] = []
    for ref in _refs(path, text):
        target = static / ref.base[len("/static/"):]
        if not target.is_file():
            raise FileNotFoundError(f"{ref.base} is loaded but not under static/")
        final = _final(target, static, cache, stack)
        current = text[ref.addr_start:ref.addr_end]
        query = current.partition("#")[0].partition("?")[2]
        had_h = any(part.startswith("h=") for part in query.split("&"))
        new_value = f"{ref.base}?h={h16(final)}" + (f"#{ref.frag}" if ref.frag else "")
        address_stale = new_value != current
        if address_stale:
            edits.append((ref.addr_start, ref.addr_end, new_value))
        integrity: Optional[str] = None
        if ref.integ is not None:
            want = digest(final)
            if ref.integ[0] == "replace":
                _kind, start, end, has = ref.integ
                if has != want:
                    edits.append((start, end, f'integrity="{want}"'))
                    integrity = "stale"
            else:
                _kind, at = ref.integ
                edits.append((at, at, f' integrity="{want}"'))
                integrity = "missing"
        if address_stale or integrity is not None:
            changed.append((ref.base, address_stale, had_h, integrity))
    edits.sort()
    parts, done = [], 0
    for start, end, value in edits:
        parts += [text[done:start], value]
        done = end
    return ("".join(parts) + text[done:]).encode("utf-8"), changed


def _problems(name: str, changed) -> List[str]:
    lines = []
    for base, address_stale, had_h, integrity in changed:
        if address_stale:
            lines.append(f"static/{name}: {base}: the address is {'stale' if had_h else 'missing a ?h'} "
                         f"(run: {COMMAND})")
        if integrity is not None:
            lines.append(f"static/{name}: {base}: integrity is {integrity} (run: {COMMAND})")
    return lines


def check(static: Path = STATIC) -> List[str]:
    """One line for each reference whose address or integrity is stale or missing, naming the file and the command."""
    problems, cache = [], {}
    for item in _files(static):
        _out, changed = _apply(item, item.read_bytes().decode("utf-8"), static, cache, [str(item.resolve())])
        problems += _problems(item.relative_to(static).as_posix(), changed)
    return problems


def write(static: Path = STATIC) -> List[str]:
    """Write the right address and integrity through every file that needs it; the files changed, by name."""
    written, cache = [], {}
    for item in _files(static):
        before = item.read_bytes()
        after, _changed = _apply(item, before.decode("utf-8"), static, cache, [str(item.resolve())])
        if after != before:
            item.write_bytes(after)
            written.append(item.relative_to(static).as_posix())
    return written


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="change nothing; exit 1 when an address or hash is stale")
    parser.add_argument("--static", type=Path, default=STATIC, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.check:
        problems = check(args.static)
        for line in problems:
            print(line)
        return 1 if problems else 0
    for name in write(args.static):
        print(f"static/{name}: updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
