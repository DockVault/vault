"""Every page loads what its own scripts use. A script finds another by a name that file makes for the whole page; where
the page does not load the file, the script goes on without it, or fails at the moment somebody needs it. Under Node a
library may still find its parts by itself, so a test there does not notice."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

STATIC = Path(__file__).resolve().parents[1] / "static"
SCRIPTS = {p.relative_to(STATIC / "js").as_posix(): p.read_text(encoding="utf-8")
           for p in (STATIC / "js").rglob("*.js") if "sw" != p.stem}
PAGES = sorted(p.name for p in STATIC.glob("*.html"))

# (page, script, name): not to be had there, on purpose, with the reason.
WITHOUT = {
    **{("note-link.html", script, "DockVaultNoble"): "only a hybrid key needs it, and a visitor has none"
       for script in ("crypto_providers.js", "ecc_crypto.js")},
    **{("note-link.html", "ecc_crypto.js", word): "for uploads of a person who signed in; a visitor makes none"
       for word in ("authToken", "authHeaders")},
    **{("note-link.html", "ecc_crypto.js", word): "a parameter and a method of the library's own"
       for word in ("state", "_pqLibrary")},
}

MADE = (re.compile(r"^(?:const|let|var|class|function\*?|async function)\s+([A-Za-z_$][\w$]*)", re.M),
        re.compile(r"\b(?:window|globalThis|self|root|global)\.([A-Z][\w$]*)\s*=[^=]"))
NOT_CODE = re.compile(r"/\*.*?\*/|(?<![:\\\"'`/])//[^\n]*|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"", re.S)
# A method where it is written, `inTurn(one, step) {`: a name of its own object's, not one that another file makes.
METHOD = re.compile(r"^(\s+(?:(?:async|static|get|set)\s+)*)[A-Za-z_$][\w$]*(?=\([^()\n]*\)\s*\{)", re.M)


def _made_by():
    made = {}
    for name, code in SCRIPTS.items():
        for pattern in MADE:
            for word in pattern.findall(code):
                made.setdefault(word, set()).add(name)
    return made


def _loads(html):
    return re.findall(r'<script[^>]* src="/static/js/([^"?]+)', html)


def _missing(page, html, scripts=SCRIPTS):
    """(the script, the name, who makes it), for each name that only files the page does not load make."""
    loaded, made = _loads(html), _made_by()
    found = set()
    for script in loaded:
        code = METHOD.sub(r"\1", NOT_CODE.sub(" ", scripts[script]))
        for word in set(re.findall(r"(?<![\w$.])(?:window\.|globalThis\.|self\.)?([A-Za-z_$][\w$]*)", code)):
            makers = made.get(word)
            if (not makers or makers & set(loaded) or (page, script, word) in WITHOUT
                    or re.search(r"\b(?:const|let|var|function|class)\s+" + re.escape(word) + r"\b", code)):
                continue
            found.add((script, word, *sorted(makers)))
    return found


@pytest.mark.parametrize("page", PAGES)
def test_a_page_loads_what_its_scripts_use(page):
    assert _missing(page, (STATIC / page).read_text(encoding="utf-8")) == set()


@pytest.mark.parametrize("left_out", ["crypto_suites.js", "crypto_providers.js", "ecc_crypto.js"])
def test_a_file_left_out_is_found(left_out):
    """The control: the page a visitor opens a note on, without one part of the library."""
    html = (STATIC / "note-link.html").read_text(encoding="utf-8")
    cut = re.sub(r"<script[^>]*/" + re.escape(left_out) + r"[^>]*></script>", "", html)
    assert cut != html and any(left_out in makers for _script, _word, *makers in _missing("note-link.html", cut))


def test_the_exceptions_are_still_used():
    for page, script, word in WITHOUT:
        assert script in _loads((STATIC / page).read_text(encoding="utf-8")) and word in SCRIPTS[script]
