"""Every kind of button the pages ask for by its class (btn-...) has a style of its own.

A class that no stylesheet names gives the browser's own button: a light grey one, also in the dark theme.
"""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

STATIC = Path(__file__).resolve().parents[1] / "static"
KIND = re.compile(r"btn-[a-z0-9-]+")


def named_in(sheet):
    """The kinds with a rule for the class alone, not only for a button in one certain place."""
    text = re.sub(r"/\*.*?\*/", "", (STATIC / "css" / sheet).read_text(encoding="utf-8"), flags=re.S)
    return {m.group(1) for selectors in re.findall(r"([^{}]+)\{", text) for one in selectors.split(",")
            if (m := re.fullmatch(r"\s*(?:button)?\.(btn-[a-z0-9-]+)\s*", one))}


def styled():
    """In the sheet that both looks of the page share, or in the sheet of each look: only one of the two is loaded."""
    return named_in("components.css") | (named_in("redesign.css") & named_in("ui-v2.css"))


def asked_for():
    """The kinds in the class lists of the pages and scripts, with a file that asks for each."""
    kinds = {}
    for page in [*STATIC.rglob("*.html"), *STATIC.rglob("*.js")]:
        for words in re.findall(r"""["'`]([^"'`\n]*\bbtn-[^"'`\n]*)["'`]""", page.read_text(encoding="utf-8")):
            for word in words.split():
                if KIND.fullmatch(word):
                    kinds.setdefault(word, page.relative_to(STATIC).as_posix())
    return kinds


def test_a_button_of_every_kind_has_its_style():
    asked, there = asked_for(), styled()
    assert {"btn-primary", "btn-secondary", "btn-link"} <= set(asked)          # the pages are really read
    assert {kind: where for kind, where in asked.items() if kind not in there} == {}
